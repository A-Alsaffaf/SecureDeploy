"""
views.py — DRF version. Every view returns JSON; none renders HTML.

Original view            ->  DRF view                     ->  URL
home()                   ->  (React page, no API needed)
signup()                 ->  SignUpView                   ->  POST /api/auth/signup/
auth.urls LoginView      ->  TokenObtainPairView (urls.py)->  POST /api/auth/login/
auth.urls LogoutView     ->  LogoutView                   ->  POST /api/auth/logout/
dashboard() (@login_required) -> DashboardView           ->  GET  /api/dashboard/
{{ user }} in templates  ->  me()                         ->  GET  /api/auth/me/
"""
from datetime import datetime, time, timedelta

from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.db.models import Avg, Count, Q
from django.db.models.functions import TruncDate
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404
from django.utils import timezone
from google.auth.exceptions import GoogleAuthError
from google.auth.transport.requests import Request as GoogleRequest
from google.oauth2 import id_token
from rest_framework import generics, mixins, permissions, status, viewsets
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken
from .reports import get_or_create_scan_report

from .serializers import (
    ReportSerializer,
    ScanRuleCreateSerializer,
    ScanRuleSerializer,
    SignUpSerializer,
    UserSerializer,
    FeedbackAdminUpdateSerializer,
    FeedbackSerializer,
    FindingSerializer,
    FindingStatusUpdateSerializer,
    GoogleSignInSerializer,
    ProjectSerializer,
    ScanSerializer,
)
from .models import Finding, Report, Scan, ScanRule, Feedback, Project, User
from .tasks import run_scan
from .owasp import OWASP_NAMES, cwe_name
from rest_framework.parsers import MultiPartParser, FormParser, JSONParser



def verify_google_credential(credential):
    client_id = settings.GOOGLE_CLIENT_ID
    if not client_id:
        raise ImproperlyConfigured("GOOGLE_CLIENT_ID is missing.")

    return id_token.verify_oauth2_token(
        credential,
        GoogleRequest(),
        audience=client_id,
    )


def tokens_for(user):
    refresh = RefreshToken.for_user(user)
    return {'refresh': str(refresh), 'access': str(refresh.access_token)}


def google_username_from_claims(name, email, exclude_user_id=None):
    base = (name or "").strip() or email.split("@", 1)[0].strip() or "google-user"
    base = base[:150].strip() or "google-user"
    username = base
    suffix = 1
    existing_users = User.objects.all()
    if exclude_user_id is not None:
        existing_users = existing_users.exclude(pk=exclude_user_id)

    while existing_users.filter(username=username).exists():
        suffix_text = str(suffix)
        username = f"{base[:150 - len(suffix_text)]}{suffix_text}"
        suffix += 1

    return username


class GoogleSignInView(APIView):
    permission_classes = [permissions.AllowAny]

    def post(self, request):
        serializer = GoogleSignInSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        try:
            claims = verify_google_credential(
                serializer.validated_data["credential"]
            )
        except (GoogleAuthError, ValueError):
            return Response(
                {"detail": "Invalid Google credential."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        google_sub = claims.get("sub")
        email = claims.get("email")
        google_name = claims.get("name")
        email_verified = claims.get("email_verified")

        if not google_sub:
            return Response(
                {"detail": "Google account ID is missing."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        if not email or email_verified is not True:
            return Response(
                {"detail": "A verified Google email is required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user = User.objects.filter(google_sub=google_sub).first()

        if user is None:
            user = User.objects.filter(email__iexact=email).first()

            if user is None:
                user = User.objects.create(
                    username=google_username_from_claims(google_name, email),
                    email=email,
                    google_sub=google_sub,
                )
                user.set_unusable_password()
                user.save(update_fields=["password"])
            else:
                if user.google_sub and user.google_sub != google_sub:
                    return Response(
                        {
                            "detail":
                            "This email is linked to a different Google account."
                        },
                        status=status.HTTP_409_CONFLICT,
                    )

                user.google_sub = google_sub
                user.save(update_fields=["google_sub"])
        elif google_name and user.username == email.split("@", 1)[0]:
            # Replace the email-derived username created by the earlier version.
            user.username = google_username_from_claims(
                google_name,
                email,
                exclude_user_id=user.pk,
            )
            user.save(update_fields=["username"])

        return Response(
            {
                "user": UserSerializer(user).data,
                **tokens_for(user),
            },
            status=status.HTTP_200_OK,
        )


class SignUpView(generics.CreateAPIView):
    """Original signup() saved the user then called login(request, user).
    Here we save the user and return tokens, so React is logged in straight away."""
    serializer_class = SignUpSerializer
    permission_classes = [permissions.AllowAny]

    def create(self, request, *args, **kwargs):
        # Original: `if request.user.is_authenticated: redirect('/dashboard')` — React handles that redirect now.
        serializer = self.get_serializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        user = serializer.save()
        return Response(
            {'user': UserSerializer(user).data, **tokens_for(user)},
            status=status.HTTP_201_CREATED,
        )


class LogoutView(APIView):
    permission_classes = [permissions.IsAuthenticated]

    def post(self, request):
        try:
            RefreshToken(request.data.get('refresh')).blacklist()
        except TokenError:
            return Response(
                {'detail': 'Invalid or expired token.'},
                status=status.HTTP_400_BAD_REQUEST
            )
        return Response(status=status.HTTP_205_RESET_CONTENT)


@api_view(['GET'])
@permission_classes([permissions.IsAuthenticated])
def me(request):
    return Response(UserSerializer(request.user).data)




class DashboardView(APIView):
    """Replaces @login_required dashboard(). IsAuthenticated (the default in settings) does the job
    of @login_required: no valid token -> 401 instead of a redirect to /login."""

    def get(self, request):
        return Response({'message': f'Welcome {request.user.username}!'})

#  get and post by using generics Library
class ProjectListCreateView(generics.ListCreateAPIView):

    serializer_class = ProjectSerializer
    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser]

    def get_queryset(self):
        return Project.objects.filter(
            owner=self.request.user).order_by('-created_at')

    def perform_create(self, serializer):
        serializer.save(owner=self.request.user)

    


class ProjectDetailView(generics.RetrieveUpdateDestroyAPIView):
    serializer_class = ProjectSerializer
    permission_classes = [permissions.IsAuthenticated]
    parser_classes = [MultiPartParser, FormParser, JSONParser]

    def get_queryset(self):
        return Project.objects.filter(owner=self.request.user)


class ScanListCreateView(generics.ListCreateAPIView):
    """GET /api/scans/ lists your scans (?project=<id> for one project's history).
    POST /api/scans/ creates a scan and queues run_scan."""
    serializer_class = ScanSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        scans = Scan.objects.filter(
            project__owner=self.request.user
        ).select_related('project')

        project_id = self.request.query_params.get('project')
        if project_id and project_id.isdigit():
            scans = scans.filter(project_id=project_id)

        return scans

    def perform_create(self, serializer):
        scan = serializer.save()
        # Queue the job only after the row is committed, so the worker can find it.
        transaction.on_commit(lambda: run_scan.delay(scan.id))


class ScanDetailView(generics.RetrieveDestroyAPIView):
    """GET /api/scans/<id>/ returns one scan (page 9 polls it for progress).
    DELETE /api/scans/<id>/ removes it, unless it is still queued or running."""
    serializer_class = ScanSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return Scan.objects.filter(
            project__owner=self.request.user
        ).select_related('project')

    def destroy(self, request, *args, **kwargs):
        scan = self.get_object()

        if scan.status in ('queued', 'running'):
            return Response(
                {'detail': 'A scan cannot be deleted while it is queued or running.'},
                status=status.HTTP_409_CONFLICT,
            )

        self.perform_destroy(scan)
        return Response(status=status.HTTP_204_NO_CONTENT)

    def perform_destroy(self, scan):
        # Deleting the scan cascades to its findings and its Report row,
        # but not to the PDF file on disk, so remove that after the commit.
        report = Report.objects.filter(scan=scan).first()
        scan.delete()

        if report and report.pdf_file:
            storage, name = report.pdf_file.storage, report.pdf_file.name
            transaction.on_commit(lambda: storage.delete(name))


class FindingViewSet(mixins.ListModelMixin, mixins.RetrieveModelMixin,
                     mixins.UpdateModelMixin, viewsets.GenericViewSet):
    """GET /api/scans/<scan_id>/findings/ lists a scan's findings (?severity=, ?status=).
    GET /api/findings/<id>/ returns one. PUT /api/findings/<id>/ updates its status only."""
    permission_classes = [permissions.IsAuthenticated]
    http_method_names = ['get', 'put', 'options']

    def get_queryset(self):
        findings = Finding.objects.filter(
            scan__project__owner=self.request.user
        ).order_by('id')

        if self.action == 'list':
            scan = get_object_or_404(
                Scan, pk=self.kwargs['scan_id'], project__owner=self.request.user
            )
            findings = findings.filter(scan=scan)

            for field in ('severity', 'status'):
                value = self.request.query_params.get(field)
                if value:
                    findings = findings.filter(**{field: value})

        return findings

    def get_serializer_class(self):
        if self.action == 'update':
            return FindingStatusUpdateSerializer
        return FindingSerializer


class ScanRuleListView(generics.ListCreateAPIView):
    queryset = ScanRule.objects.order_by("tool", "level")
    serializer_class = ScanRuleSerializer
    permission_classes = [permissions.IsAdminUser]


    def get_serializer_class(self):
        if self.request.method == "POST":
            return ScanRuleCreateSerializer
        return super().get_serializer_class()


class ScanRuleUpdateView(generics.RetrieveUpdateDestroyAPIView):
    queryset = ScanRule.objects.all()
    serializer_class = ScanRuleSerializer
    permission_classes = [permissions.IsAdminUser]
    http_method_names = ["put", "delete", "options"]


class ScanLevelsView(APIView):
    """GET /api/scan-levels/ -> {level: [enabled tool names]} for the new scan page."""
    permission_classes = [permissions.IsAuthenticated]

    def get(self, request):
        levels = {level: [] for level, _ in Scan._meta.get_field("level").choices}
        rules = ScanRule.objects.filter(enabled=True).order_by("tool").values_list("level", "tool")
        for level, tool in rules:
            levels.setdefault(level, []).append(tool)
        return Response(levels)


class ScanReportView(generics.RetrieveAPIView):
    serializer_class = ReportSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "scan_id"

    def get_queryset(self):
        return Report.objects.filter(scan__project__owner=self.request.user)

    def lock_owned_scan(self, scan_id):
        return get_object_or_404(
            Scan.objects.select_related("project").select_for_update(of=("self",)),
            pk=scan_id, project__owner=self.request.user,
        )

    def post(self, request, scan_id):
        with transaction.atomic():
            scan = self.lock_owned_scan(scan_id)
            if scan.status not in ("completed", "partial"):
                return Response(
                    {"detail": "A completed or partial scan is required."},
                    status=status.HTTP_409_CONFLICT,
                )

            report, created = get_or_create_scan_report(scan)

        return Response(
            self.get_serializer(report).data,
            status=status.HTTP_201_CREATED if created else status.HTTP_200_OK,
        )


    def delete(self, request, scan_id):
        with transaction.atomic():
            self.lock_owned_scan(scan_id)
            report = self.get_object()
            storage, name = report.pdf_file.storage, report.pdf_file.name
            report.delete()
            transaction.on_commit(lambda: storage.delete(name))
        return Response(status=status.HTTP_204_NO_CONTENT)


class ScanReportDownloadView(ScanReportView):
    http_method_names = ["get", "head", "options"]

    def get(self, request, *args, **kwargs):
        report = self.get_object()
        try:
            pdf = report.pdf_file.open("rb")
        except FileNotFoundError:
            raise Http404("Report PDF is missing.")
        return FileResponse(pdf, as_attachment=True, content_type="application/pdf")



# Create Feedback - Authenticated Users
class FeedbackCreateView(generics.CreateAPIView):

    serializer_class = FeedbackSerializer
    permission_classes = [permissions.IsAuthenticated]

    def perform_create(self, serializer):
        serializer.save(user=self.request.user)


class MyFeedbackListView(generics.ListAPIView):
    serializer_class = FeedbackSerializer
    permission_classes = [permissions.IsAuthenticated]

    def get_queryset(self):
        return Feedback.objects.filter(user=self.request.user).order_by('-created_at', '-id')


# List Feedback - Admin Only
class FeedbackListView(generics.ListAPIView):

    queryset = Feedback.objects.all().order_by('-created_at')
    serializer_class = FeedbackSerializer
    permission_classes = [permissions.IsAdminUser]


# Update Feedback Status - Admin Only
class FeedbackUpdateView(generics.UpdateAPIView):

    queryset = Feedback.objects.all()
    serializer_class = FeedbackAdminUpdateSerializer
    permission_classes = [permissions.IsAdminUser]
    http_method_names = ['put', 'options']


class AdminAnalyticsOverviewView(APIView):
    permission_classes = [permissions.IsAdminUser]

    def get(self, request):
        scan_statuses = [value for value, label in Scan._meta.get_field('status').choices]
        severities = [value for value, label in Finding._meta.get_field('severity').choices]

        scan_counts = Scan.objects.aggregate(
            total=Count('id'),
            **{value: Count('id', filter=Q(status=value)) for value in scan_statuses},
        )
        finding_counts = Finding.objects.aggregate(
            **{value: Count('id', filter=Q(severity=value)) for value in severities},
        )
        rating = Feedback.objects.filter(type='rating').aggregate(average=Avg('stars'))

        today = timezone.localdate()
        first_day = today - timedelta(days=29)
        current_timezone = timezone.get_current_timezone()
        start = timezone.make_aware(datetime.combine(first_day, time.min), current_timezone)
        end = timezone.make_aware(datetime.combine(today + timedelta(days=1), time.min), current_timezone)
        daily_counts = (
            Scan.objects.filter(created_at__gte=start, created_at__lt=end)
            .order_by()
            .annotate(day=TruncDate('created_at', tzinfo=current_timezone))
            .values('day')
            .annotate(count=Count('id'))
            .order_by('day')
        )
        counts_by_day = {row['day']: row['count'] for row in daily_counts}
        scans_per_day = []
        for offset in range(30):
            day = first_day + timedelta(days=offset)
            scans_per_day.append({'date': day.isoformat(), 'count': counts_by_day.get(day, 0)})

        return Response({
            'total_users': User.objects.count(),
            'total_projects': Project.objects.count(),
            'total_scans': scan_counts['total'],
            'scans_by_status': {value: scan_counts[value] for value in scan_statuses},
            'findings_by_severity': finding_counts,
            'average_feedback_rating': rating['average'] if rating['average'] is not None else 0,
            'scans_per_day': scans_per_day,
        })


class AdminAnalyticsCommonRisksView(APIView):
    permission_classes = [permissions.IsAdminUser]

    def get(self, request):
        counts = {'findings': Count('id'), 'projects': Count('scan__project', distinct=True)}
        top_cwes = (
            Finding.objects.exclude(cwe='')
            .values('cwe')
            .annotate(**counts)
            .order_by('-findings', 'cwe')[:10]
        )
        top_owasp = (
            Finding.objects.exclude(owasp_category='')
            .values('owasp_category')
            .annotate(**counts)
            .order_by('-findings', 'owasp_category')
        )
        return Response({
            'top_cwes': [
                {**row, 'name': cwe_name(row['cwe'])} for row in top_cwes
            ],
            'top_owasp_categories': [
                {**row, 'name': OWASP_NAMES.get(row['owasp_category'], '')} for row in top_owasp
            ],
        })
