"""
serializers.py — handles user registration and user data.
"""

from django.contrib.auth import get_user_model
from django.contrib.auth.password_validation import validate_password
from rest_framework import serializers
from .models import Report, ScanRule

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


class ScanRuleCreateSerializer(ScanRuleSerializer):
    class Meta(ScanRuleSerializer.Meta):
        read_only_fields = ["id"]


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