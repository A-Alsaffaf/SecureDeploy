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
from django.http import FileResponse, Http404
from rest_framework import generics, permissions, status
from rest_framework.decorators import api_view, permission_classes
from rest_framework.response import Response
from rest_framework.views import APIView
from rest_framework_simplejwt.exceptions import TokenError
from rest_framework_simplejwt.tokens import RefreshToken

from .serializers import ReportSerializer, ScanRuleCreateSerializer, ScanRuleSerializer, SignUpSerializer, UserSerializer
from .models import Report, ScanRule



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
    """JWTs live in the browser, so "logout" = forget them in React + blacklist the refresh token here,
    so a stolen refresh token can't mint new access tokens."""

    def post(self, request):
        try:
            RefreshToken(request.data.get('refresh')).blacklist()
        except TokenError:
            return Response({'detail': 'Invalid or expired token.'}, status=status.HTTP_400_BAD_REQUEST)
        return Response(status=status.HTTP_205_RESET_CONTENT)


@api_view(['GET'])
def me(request):
    """Who is logged in. React calls this on page load to rebuild its user state."""
    return Response(UserSerializer(request.user).data)




class DashboardView(APIView):
    """Replaces @login_required dashboard(). IsAuthenticated (the default in settings) does the job
    of @login_required: no valid token -> 401 instead of a redirect to /login."""

    def get(self, request):
        return Response({'message': f'Welcome {request.user.username}!'})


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


class ScanReportView(generics.RetrieveAPIView):
    serializer_class = ReportSerializer
    permission_classes = [permissions.IsAuthenticated]
    lookup_field = "scan_id"

    def get_queryset(self):
        return Report.objects.filter(scan__project__owner=self.request.user)


class ScanReportDownloadView(ScanReportView):
    def get(self, request, *args, **kwargs):
        report = self.get_object()
        try:
            pdf = report.pdf_file.open("rb")
        except FileNotFoundError:
            raise Http404("Report PDF is missing.")
        return FileResponse(pdf, as_attachment=True, content_type="application/pdf")
