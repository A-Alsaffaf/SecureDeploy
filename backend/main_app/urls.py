from django.urls import path
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

from . import views
from .faq import FAQView
from .scan_ai import FindingExplanationView

# Mounted under /api/ in project/urls.py
urlpatterns = [
    path('findings/<int:pk>/explain/', FindingExplanationView.as_view(), name='finding-explain'),
    path('ai/faq/', FAQView.as_view(), name='ai-faq'),
    path('auth/signup/', views.SignUpView.as_view()),
    path('auth/login/', TokenObtainPairView.as_view()),   # {username, password} -> {access, refresh}
    path('auth/google/', views.GoogleSignInView.as_view()),
    path('auth/refresh/', TokenRefreshView.as_view()),    # {refresh} -> {access, refresh}
    path('auth/logout/', views.LogoutView.as_view()),     # {refresh} -> blacklisted
    path('auth/me/', views.me),
    path('dashboard/', views.DashboardView.as_view()),
    path('admin/analytics/overview/', views.AdminAnalyticsOverviewView.as_view(), name='admin-analytics-overview'),
    path('admin/analytics/common-risks/', views.AdminAnalyticsCommonRisksView.as_view(), name='admin-analytics-common-risks'),
    path('scan-rules/', views.ScanRuleListView.as_view()),
    path('scan-rules/<int:pk>/', views.ScanRuleUpdateView.as_view()),
    path('scan-levels/', views.ScanLevelsView.as_view(), name='scan-levels'),
    path('scans/', views.ScanListCreateView.as_view(), name='scan-list-create'),   # GET list, POST create + queue
    path('scans/<int:pk>/', views.ScanDetailView.as_view(), name='scan-detail'),  # GET one (polling), DELETE
    path('scans/<int:scan_id>/report/', views.ScanReportView.as_view(), name='report-detail'),
    path('scans/<int:scan_id>/report/download/', views.ScanReportDownloadView.as_view(), name='report-download'),
    path('scans/<int:scan_id>/findings/', views.FindingViewSet.as_view({'get': 'list'}), name='finding-list'),
    path('findings/<int:pk>/', views.FindingViewSet.as_view({'get': 'retrieve', 'put': 'update'}), name='finding-detail'),
    path('feedback/submit/', views.FeedbackCreateView.as_view()),
    path('feedback/mine/', views.MyFeedbackListView.as_view(), name='my-feedback'),
    path('feedback/', views.FeedbackListView.as_view()),
    path('feedback/<int:pk>/', views.FeedbackUpdateView.as_view()), 
    path('projects/',views.ProjectListCreateView.as_view(),name='project-list-create'),
    path('projects/<int:pk>/', views.ProjectDetailView.as_view(), name='project-detail'),

]
