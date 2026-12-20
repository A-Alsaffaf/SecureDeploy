
"""
serializers.py — handles user registration and user data.
"""

from django.contrib.auth import get_user_model
from django.conf import settings
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers
from .models import Finding, Report, Scan, ScanRule, Project, Feedback
import zipfile
import rarfile
from .workspace import DEFAULT_LIMITS
from .tool_runner import TOOLS

User = get_user_model()


class SignUpSerializer(serializers.ModelSerializer):

    password = serializers.CharField(write_only=True)
    password_confirm = serializers.CharField(write_only=True)

    class Meta:
        model = User
        fields = ['id', 'username', 'email', 'password', 'password_confirm']

    def validate(self, attrs):

        if attrs['password'] != attrs['password_confirm']:
            raise serializers.ValidationError({
                'password_confirm': ['Passwords do not match.']
            })

        validate_password(
            attrs['password'],
            user=User(username=attrs['username'])
        )

        return attrs

    def create(self, validated_data):

        validated_data.pop('password_confirm')

        return User.objects.create_user(**validated_data)


class UserSerializer(serializers.ModelSerializer):

    class Meta:
        model = User
        fields = ['id', 'username', 'email', 'is_staff', 'date_joined']

        read_only_fields = ['id', 'is_staff', 'date_joined']

class ScanRuleSerializer(serializers.ModelSerializer):
    timeout_seconds = serializers.IntegerField(min_value=30, max_value=900)

    class Meta:
        model = ScanRule
        fields = [
            "id",
            "tool",
            "level",
            "enabled",
            "config",
            "timeout_seconds",
            "min_severity",
        ]
        read_only_fields = ["id", "tool", "level"]

    def validate(self, attrs):
        rule = self.instance
        level = attrs.get("level", rule.level if rule else None)
        enabled = attrs.get("enabled", rule.enabled if rule else False)
        timeout = attrs.get("timeout_seconds", rule.timeout_seconds if rule else 0)
        if enabled:
            # Same ceiling as tool_runner: all enabled tools of a level must finish inside one Celery task.
            limit = getattr(settings, "CELERY_TASK_SOFT_TIME_LIMIT", 600) - 30
            others = ScanRule.objects.filter(level=level, enabled=True)
            if rule:
                others = others.exclude(pk=rule.pk)
            total = sum(others.values_list("timeout_seconds", flat=True)) + timeout
            if total > limit:
                raise serializers.ValidationError(
                    f"Enabled tools for the {level} level would total {total} s; the limit is {limit} s."
                )
        return attrs


        
class ProjectSerializer(serializers.ModelSerializer):

    class Meta:
        model = Project
        fields = [
            'id',
            'owner',
            'name',
            'description',
            'zip_file',
            'created_at',
        ]

        read_only_fields = ['id', 'owner', 'created_at']

    def validate_zip_file(self, value):

        max_size = getattr(settings, 'SCAN_MAX_UPLOAD_BYTES', DEFAULT_LIMITS['SCAN_MAX_UPLOAD_BYTES'])
        if value.size > max_size:
            raise serializers.ValidationError(
                f'The uploaded file must be no larger than {max_size} bytes.'
            )

        filename = value.name.lower()

        if not filename.endswith(('.zip', '.rar')):
            raise serializers.ValidationError(
                'Only ZIP and RAR files are allowed.'
            )

        if value.size == 0:
            raise serializers.ValidationError(
                'The uploaded file is empty.'
            )

        try:
            value.seek(0)

            if filename.endswith('.zip'):
                if not zipfile.is_zipfile(value):
                    raise serializers.ValidationError(
                        'The uploaded ZIP file is invalid.'
                    )

            elif filename.endswith('.rar'):
                if not rarfile.is_rarfile(value):
                    raise serializers.ValidationError(
                        'The uploaded RAR file is invalid.'
                    )

        finally:
            value.seek(0)

        return value


class ScanRuleCreateSerializer(ScanRuleSerializer):
    class Meta(ScanRuleSerializer.Meta):
        read_only_fields = ["id"]
        # The duplicate check is in validate() so it comes back as a field error.
        validators = []

    def validate_tool(self, value):
        if value not in TOOLS:
            raise serializers.ValidationError(f"Unknown tool. Choose one of: {', '.join(sorted(TOOLS))}.")
        return value

    def validate(self, attrs):
        if ScanRule.objects.filter(tool=attrs["tool"], level=attrs["level"]).exists():
            raise serializers.ValidationError({"tool": "A rule for this tool and level already exists."})
        return super().validate(attrs)


class ReportSerializer(serializers.ModelSerializer):
    pdf_file = serializers.HyperlinkedIdentityField(
        view_name="report-download",
        lookup_field="scan_id",
        lookup_url_kwarg="scan_id",
    )

    class Meta:
        model = Report
        fields = ["pdf_file", "generated_at"]
        read_only_fields = ["generated_at"]



class FeedbackSerializer(serializers.ModelSerializer):

    class Meta:
        model = Feedback
        fields = [
            'id',
            'user',
            'scan',
            'type',
            'stars',
            'message',
            'admin_status',
            'created_at',
        ]
        read_only_fields = [
            'id',
            'user',
            'admin_status',
            'created_at',
        ]

    def validate_scan(self, value):
        if value is not None:
            request = self.context.get('request')

            if request and value.project.owner_id != request.user.id:
                raise serializers.ValidationError(
                    "You can only submit feedback for your own scans."
                )

        return value

    def validate_stars(self, value):
        if value is not None and not 1 <= value <= 5:
            raise serializers.ValidationError(
                "Stars must be between 1 and 5."
            )

        return value

    def validate(self, attrs):

        feedback_type = attrs.get('type')
        stars = attrs.get('stars')
        message = attrs.get('message')

        if feedback_type == 'rating' and stars is None:
            raise serializers.ValidationError({
                'stars': 'A rating needs stars.'
            })

        if feedback_type in ('issue', 'proposal'):
            if not message or not message.strip():
                raise serializers.ValidationError({
                    'message': 'Please write a message.'
                })

            if stars is not None:
                raise serializers.ValidationError({
                    'stars': 'Stars are only allowed for rating feedback.'
                })

        return attrs


class FeedbackAdminUpdateSerializer(serializers.ModelSerializer):

    class Meta:
        model = Feedback
        fields = ['admin_status']


class GoogleSignInSerializer(serializers.Serializer):
    credential = serializers.CharField(write_only=True, trim_whitespace=False)


class ScanSerializer(serializers.ModelSerializer):
    # Shown on the scan list so React doesn't need a second request for the name.
    project_name = serializers.CharField(source='project.name', read_only=True)

    class Meta:
        model = Scan
        fields = [
            'id',
            'project',
            'project_name',
            'level',
            'status',
            'score',
            'tool_runs',
            'ai_summary',
            'error',
            'started_at',
            'finished_at',
            'created_at',
        ]
        # React only sends project and level. The worker owns everything else.
        read_only_fields = [
            'id',
            'status',
            'score',
            'tool_runs',
            'ai_summary',
            'error',
            'started_at',
            'finished_at',
            'created_at',
        ]

    def validate_project(self, value):
        request = self.context.get('request')

        if request and value.owner_id != request.user.id:
            # Same message as a missing project, so we don't reveal other users' project ids.
            raise serializers.ValidationError('Project not found.')

        return value


class FindingSerializer(serializers.ModelSerializer):

    class Meta:
        model = Finding
        fields = '__all__'
        read_only_fields = [f.name for f in Finding._meta.fields]


class FindingStatusUpdateSerializer(serializers.ModelSerializer):

    class Meta:
        model = Finding
        fields = ['status']
        extra_kwargs = {'status': {'required': True}}
