from django.conf import settings
from django.conf.urls.static import static
from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path('admin/', admin.site.urls),
    # Everything React talks to lives under /api/.
    # The original also had path("auth/", include("django.contrib.auth.urls")) — those views render
    # HTML templates, so they're replaced by the JWT endpoints in main_app/urls.py.
    path('api/', include('main_app.urls')),
]

if settings.DEBUG:
    urlpatterns += static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
