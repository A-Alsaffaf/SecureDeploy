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
from io import BytesIO
from uuid import uuid4
from xml.sax.saxutils import escape

from django.core.files.base import ContentFile
from django.db import transaction
from django.http import FileResponse, Http404
from django.shortcuts import get_object_or_404
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate
from rest_framework import generics, permissions, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import (
    ReportSerializer,
    ScanRuleCreateSerializer,
    ScanRuleSerializer,
    SignUpSerializer,
    UserSerializer,
    FeedbackAdminUpdateSerializer,
    FeedbackSerializer,
    ProjectSerializer,
)
from .models import Report, Scan, ScanRule, Feedback, Project
from rest_framework.parsers import MultiPartParser, FormParser



def tokens_for(user):
    refresh = RefreshToken.for_user(user)
    return {'refresh': str(refresh), 'access': str(refresh.access_token)}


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


def build_report_pdf(scan):
    buffer = BytesIO()
    styles = getSampleStyleSheet()
    score = scan.score if scan.score is not None else "Unavailable"
    sections = [
        Paragraph(f"SecureDeploy scan {scan.pk}", styles["Title"]),
        Paragraph(escape(scan.project.name), styles["Heading2"]),
        Paragraph(f"Level: {scan.level} | Status: {scan.status} | Score: {score}", styles["BodyText"]),
        Paragraph("Findings", styles["Heading2"]),
    ]
    findings = scan.findings.order_by("pk")
    if not findings:
        sections.append(Paragraph("No findings recorded.", styles["BodyText"]))
    for finding in findings:
        title = f"{finding.severity.upper()} - {finding.title}"
        sections.append(Paragraph(escape(title), styles["Heading3"]))
        sections.append(Paragraph(escape(finding.description), styles["BodyText"]))
    SimpleDocTemplate(buffer).build(sections)
    return ContentFile(buffer.getvalue())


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
                return Response({"detail": "A completed or partial scan is required."},
                                status=status.HTTP_409_CONFLICT)
            existing_report = Report.objects.filter(scan=scan).first()
            if existing_report:
                return Response(self.get_serializer(existing_report).data)
            report = Report(scan=scan)
            filename = f"scan-{scan.pk}-{uuid4().hex}.pdf"
            report.pdf_file.save(filename, build_report_pdf(scan), save=False)
            try:
                report.save()
            except Exception:
                report.pdf_file.delete(save=False)
                raise
        return Response(self.get_serializer(report).data, status=status.HTTP_201_CREATED)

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
