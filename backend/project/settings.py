"""
Django settings — DRF + React version of the auth template.

Changed from the original template:
- SECRET_KEY / DB come only from .env.
- Added: rest_framework, simplejwt (+ token blacklist for logout), corsheaders.
- Uses custom User model from main_app.
- Removed: LOGIN_URL / LOGIN_REDIRECT_URL / LOGOUT_REDIRECT_URL.
"""

import os
from datetime import timedelta
from pathlib import Path

from dotenv import load_dotenv


BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')
LANDING_BOT_MODEL = os.getenv("LANDING_BOT_MODEL", "gemini-3.1-flash-lite")
SCAN_BOT_MODEL = os.getenv("SCAN_BOT_MODEL", "gemini-3.1-flash-lite")
GOOGLE_CLIENT_ID = os.getenv("GOOGLE_CLIENT_ID", "")

SECRET_KEY = os.getenv('SECRET_KEY', 'dev-only-change-me')
DEBUG = os.getenv('DEBUG', 'True') == 'True'
ALLOWED_HOSTS = os.getenv(
    'ALLOWED_HOSTS',
    'localhost,127.0.0.1'
).split(',')


INSTALLED_APPS = [
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'django.contrib.staticfiles',

    # Third-party apps
    'rest_framework',
    'rest_framework_simplejwt.token_blacklist',
    'corsheaders',

    # Our apps
    'main_app',
]


# Use our custom User model instead of Django's default User model.
AUTH_USER_MODEL = 'main_app.User'


MIDDLEWARE = [
    'corsheaders.middleware.CorsMiddleware',
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]


ROOT_URLCONF = 'project.urls'


# Still needed for /admin and DRF's browsable API.
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'DIRS': [],
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ],
        },
    },
]


WSGI_APPLICATION = 'project.wsgi.application'


# Database configuration
# PostgreSQL when DB_NAME is set in .env.
# Otherwise, use SQLite for local development.

if os.getenv('DB_NAME'):
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.postgresql',
            'NAME': os.getenv('DB_NAME'),
            'USER': os.getenv('DB_USER', 'postgres'),
            'PASSWORD': os.getenv('DB_PASSWORD', ''),
            'HOST': os.getenv('DB_HOST', 'localhost'),
            'PORT': os.getenv('DB_PORT', '5432'),
        }
    }
else:
    DATABASES = {
        'default': {
            'ENGINE': 'django.db.backends.sqlite3',
            'NAME': BASE_DIR / 'db.sqlite3',
        }
    }


# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator'
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator'
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator'
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator'
    },
]


LANGUAGE_CODE = 'en-us'
TIME_ZONE = 'Asia/Bahrain'

USE_I18N = True
USE_TZ = True


STATIC_URL = 'static/'

DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'


# Django REST Framework
REST_FRAMEWORK = {
    # Every request is checked for:
    # Authorization: Bearer <access token>
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ],

    # All endpoints require authentication by default.
    # Public views such as signup and login opt out explicitly.
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
}


# JWT configuration
SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=30),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True,
}


# React development server (Vite)
CORS_ALLOWED_ORIGINS = os.getenv(
    'CORS_ALLOWED_ORIGINS',
    'http://localhost:5173'
).split(',')


# Uploaded project zips and generated report PDFs
MEDIA_URL = 'media/'
MEDIA_ROOT = BASE_DIR / 'media'

# Celery / Redis
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379/0')
CELERY_BROKER_URL = REDIS_URL
CELERY_RESULT_BACKEND = REDIS_URL
CELERY_TASK_ACKS_LATE = True            # re-queue if the worker dies mid-scan
CELERY_WORKER_PREFETCH_MULTIPLIER = 1   # one scan at a time per worker process
CELERY_TASK_SOFT_TIME_LIMIT = 600       # seconds: raises SoftTimeLimitExceeded
CELERY_TASK_TIME_LIMIT = 660            # seconds: worker kills the task
# With acks_late, Redis gives an unacknowledged task to another worker after this many seconds.
# It must be longer than a task can wait reserved plus run (about 2 x 660), or a scan that is
# still running gets started a second time. After a worker crash the scan is re-run within this time.
CELERY_BROKER_TRANSPORT_OPTIONS = {"visibility_timeout": 3600}
CELERY_TASK_ALWAYS_EAGER = os.getenv('CELERY_EAGER', 'False') == 'True'
CELERY_TIMEZONE = TIME_ZONE

# Scan workspaces and runner ('docker' or 'fake')
SCAN_WORKSPACE = os.getenv('SCAN_WORKSPACE', str(BASE_DIR / 'scan-workspaces'))
SCAN_RUNNER = os.getenv('SCAN_RUNNER', 'fake')

# Tool containers (Semgrep, ...): pinned image, offline rules file and sandbox limits
SEMGREP_IMAGE = os.getenv(
    'SEMGREP_IMAGE',
    'semgrep/semgrep@sha256:6b9720fe4840fd9469f9189ce61a8cfa5ff6200c786e7ef5a822c3ec58f880c8',
)
SEMGREP_RULES_PATH = os.getenv(
    'SEMGREP_RULES_PATH', str(BASE_DIR.parent / 'infra' / 'semgrep' / 'p-default.yml'))
# TODO: version tags only (no digests known yet). Pin each to the digest you tested on the hand run.
TRUFFLEHOG_IMAGE = os.getenv('TRUFFLEHOG_IMAGE', 'trufflesecurity/trufflehog:3.94.1')
TRIVY_IMAGE = os.getenv('TRIVY_IMAGE', 'aquasec/trivy:0.77.0')
CLAMAV_IMAGE = os.getenv('CLAMAV_IMAGE', 'clamav/clamav:1.5.5')
# Preloaded data, filled once by an administrator (see README). Never downloaded at scan time.
TRIVY_CACHE_PATH = os.getenv('TRIVY_CACHE_PATH', str(BASE_DIR / 'tool-data' / 'trivy-cache'))
CLAMAV_DB_PATH = os.getenv('CLAMAV_DB_PATH', str(BASE_DIR / 'tool-data' / 'clamav-db'))
# Memory is a first guess, not measured yet (timings and memory are #35).
TRUFFLEHOG_MEMORY_LIMIT = os.getenv('TRUFFLEHOG_MEMORY_LIMIT', '1g')
TRIVY_MEMORY_LIMIT = os.getenv('TRIVY_MEMORY_LIMIT', '2g')
CLAMAV_MEMORY_LIMIT = os.getenv('CLAMAV_MEMORY_LIMIT', '2g')
TOOL_MEMORY_LIMIT = os.getenv('TOOL_MEMORY_LIMIT', '4g')
TOOL_CPUS = float(os.getenv('TOOL_CPUS', '2'))
TOOL_PIDS_LIMIT = int(os.getenv('TOOL_PIDS_LIMIT', '128'))
TOOL_TIMEOUT_SECONDS = int(os.getenv('TOOL_TIMEOUT_SECONDS', '300'))
TOOL_RUN_USER = os.getenv('TOOL_RUN_USER', '1000:1000')
MAX_TOOL_OUTPUT_BYTES = int(os.getenv('MAX_TOOL_OUTPUT_BYTES', str(50 * 1024 * 1024)))
MAX_TOOL_OUTPUT_LINES = int(os.getenv('MAX_TOOL_OUTPUT_LINES', '100000'))
MAX_TOOL_OUTPUT_LINE_BYTES = int(os.getenv('MAX_TOOL_OUTPUT_LINE_BYTES', '8192'))
ALLOW_FAKE_RUNNER = os.getenv('ALLOW_FAKE_RUNNER', 'False') == 'True'  # fake runner is refused when DEBUG is off, unless this is set
MAX_FINDINGS_PER_TOOL = int(os.getenv('MAX_FINDINGS_PER_TOOL', '2000'))
MAX_ACTIVE_SCANS_PER_USER = int(os.getenv('MAX_ACTIVE_SCANS_PER_USER', '1'))
MAX_SCANS_PER_USER_PER_DAY = int(os.getenv('MAX_SCANS_PER_USER_PER_DAY', '10'))
STUCK_SCAN_HOURS = float(os.getenv('STUCK_SCAN_HOURS', '2'))
ZIP_RETENTION_DAYS = int(os.getenv('ZIP_RETENTION_DAYS', '7'))
