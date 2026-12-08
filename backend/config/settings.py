"""
Django Settings — AI Code Review Assistant
=================================================================
This configuration handles both development (SQLite, DEBUG=True) and
production (PostgreSQL, DEBUG=False) environments via environment
variables loaded from .env.

To run in development:
    1. Copy .env.example to .env and fill in values
    2. Run: python manage.py runserver

Author: Smart Review Team
"""

import os
import base64
from pathlib import Path
from dotenv import load_dotenv

from config.secrets import (          # strict secret handling — no insecure
    require_secret,                   # fallbacks, actionable failure messages
    load_aes_key,
    SECRET_KEY_HINT,
)

# ---------------------------------------------------------------------------
# Base directory — this is /backend/
# ---------------------------------------------------------------------------
BASE_DIR = Path(__file__).resolve().parent.parent

# Load environment variables from the project root's .env file
# (one level up from /backend/)
load_dotenv(BASE_DIR.parent / ".env")


# ---------------------------------------------------------------------------
# Security
# ---------------------------------------------------------------------------
# REQUIRED. There is deliberately no fallback: a missing or placeholder
# SECRET_KEY aborts startup (ImproperlyConfigured) instead of silently
# running with a publicly-known key. See config/secrets.py.
SECRET_KEY = require_secret("SECRET_KEY", os.environ.get("SECRET_KEY"), SECRET_KEY_HINT)

DEBUG = os.environ.get("DEBUG", "True").lower() in ("true", "1", "yes")

ALLOWED_HOSTS_ENV = os.environ.get("ALLOWED_HOSTS", "localhost,127.0.0.1")
ALLOWED_HOSTS = [h.strip() for h in ALLOWED_HOSTS_ENV.split(",") if h.strip()]

# On Render the public hostname is injected at runtime — add it automatically
# so API calls and admin logins work without per-service env edits.
RENDER_EXTERNAL_HOSTNAME = os.environ.get("RENDER_EXTERNAL_HOSTNAME", "")
if RENDER_EXTERNAL_HOSTNAME:
    ALLOWED_HOSTS.append(RENDER_EXTERNAL_HOSTNAME)

# Always include testserver for Django test client compatibility
if "testserver" not in ALLOWED_HOSTS:
    ALLOWED_HOSTS.append("testserver")

# Django runs behind Render's HTTPS-terminating proxy. Trust X-Forwarded-Proto
# so request.is_secure() and CSRF's HTTPS referer checks behave correctly.
SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")

# Security headers (applied in production only — plain-http localhost must
# keep working for local development).
if not DEBUG:
    SECURE_REFERRER_POLICY = "strict-origin-when-cross-origin"
    SECURE_CONTENT_TYPE_NOSNIFF = True
    SESSION_COOKIE_SECURE = True
    CSRF_COOKIE_SECURE = True
    X_FRAME_OPTIONS = "SAMEORIGIN"

# CSRF requires the full origin (scheme + host) for POSTs such as admin login.
CSRF_TRUSTED_ORIGINS = [
    o.strip()
    for o in os.environ.get("CSRF_TRUSTED_ORIGINS", "").split(",")
    if o.strip()
]
if RENDER_EXTERNAL_HOSTNAME:
    CSRF_TRUSTED_ORIGINS.append(f"https://{RENDER_EXTERNAL_HOSTNAME}")

# Local development origins — session-authenticated POSTs (login, upload)
# from the runserver origin must pass CSRF's Origin check.
if DEBUG:
    for _dev_origin in ("http://localhost:8000", "http://127.0.0.1:8000"):
        if _dev_origin not in CSRF_TRUSTED_ORIGINS:
            CSRF_TRUSTED_ORIGINS.append(_dev_origin)


# ---------------------------------------------------------------------------
# Application definition
# ---------------------------------------------------------------------------
INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",

    "rest_framework",
    "drf_spectacular",   # OpenAPI schema + Swagger/Redoc templates (APP_DIRS)
    "corsheaders",

    "core",
    "api",
    "ml",
    "security",
]

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    # Compresses HTML/CSS/JS/JSON responses (the frontend pages and their
    # assets are served directly by Django, so WhiteNoise's own compression
    # does not cover them). Typical saving: 60-75% of the transferred bytes.
    "django.middleware.gzip.GZipMiddleware",
    "whitenoise.middleware.WhiteNoiseMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "config.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "config.wsgi.application"


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------
_DATABASE_URL = os.environ.get("DATABASE_URL", "")

if _DATABASE_URL.startswith("postgresql://") or _DATABASE_URL.startswith("postgres://"):
    import urllib.parse as _up
    _parsed = _up.urlparse(_DATABASE_URL)
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.postgresql",
            "NAME": _parsed.path.lstrip("/"),
            "USER": _parsed.username,
            "PASSWORD": _parsed.password,
            "HOST": _parsed.hostname,
            "PORT": _parsed.port,
        }
    }
else:
    DATABASES = {
        "default": {
            "ENGINE": "django.db.backends.sqlite3",
            "NAME": BASE_DIR / "db.sqlite3",
        }
    }


# ---------------------------------------------------------------------------
# Password validation
# ---------------------------------------------------------------------------
AUTH_PASSWORD_VALIDATORS = [
    {
        # NB: the correct class name is UserAttributeSimilarityValidator —
        # the previous "UserAttributePasswordValidator" did not exist, so
        # ANY call to validate_password() raised ImproperlyConfigured.
        "NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.CommonPasswordValidator",
    },
    {
        "NAME": "django.contrib.auth.password_validation.NumericPasswordValidator",
    },
]


# ---------------------------------------------------------------------------
# Internationalization
# ---------------------------------------------------------------------------
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# ---------------------------------------------------------------------------
# Static files (CSS, JavaScript, Images)
# ---------------------------------------------------------------------------
STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
STATICFILES_STORAGE = "whitenoise.storage.CompressedManifestStaticFilesStorage"

MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"


# ---------------------------------------------------------------------------
# Default primary key field type
# ---------------------------------------------------------------------------
DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"


# ---------------------------------------------------------------------------
# File upload limits
# ---------------------------------------------------------------------------
# Maximum size of a single uploaded code file (1 MB by default)
MAX_CODE_FILE_SIZE_BYTES = int(os.environ.get("MAX_CODE_FILE_SIZE_BYTES", 1_048_576))
# Bulk-upload guard rails — a single request must not be able to queue
# unbounded files/bytes (each file is analysed synchronously in-request,
# so these also bound request duration).
MAX_BULK_FILE_COUNT = int(os.environ.get("MAX_BULK_FILE_COUNT", 50))
MAX_BULK_TOTAL_BYTES = int(os.environ.get("MAX_BULK_TOTAL_BYTES", 20 * 1024 * 1024))


# ---------------------------------------------------------------------------
# AI review (local Ollama inference)
# ---------------------------------------------------------------------------
# A separate, opt-in engine next to the rule-based analyzers in ml/.
# Nothing here is a secret: the default provider runs on loopback and
# needs no credentials. AI review runs only when a user explicitly asks
# for it — static analysis never depends on it.
AI_ENABLED = os.environ.get("AI_ENABLED", "True").lower() in ("true", "1", "yes")
AI_PROVIDER = os.environ.get("AI_PROVIDER", "ollama").strip() or "ollama"
AI_BASE_URL = (
    os.environ.get("AI_BASE_URL", "http://127.0.0.1:11434").strip().rstrip("/")
)
AI_MODEL = os.environ.get("AI_MODEL", "qwen3:8b").strip()
# Privacy guard: source code is only ever sent to a loopback endpoint
# unless this is explicitly enabled (see ai/config.py).
AI_ALLOW_REMOTE = os.environ.get("AI_ALLOW_REMOTE", "False").lower() in (
    "true", "1", "yes"
)
AI_CONNECT_TIMEOUT_SECONDS = float(
    os.environ.get("AI_CONNECT_TIMEOUT_SECONDS", "5")
)
# Budget: CPU inference measured ~7.7 tok/s for qwen3:8b here, and
# gunicorn kills workers at 120s — so the worst case (prompt eval +
# decode) must fit inside 110s or the request would die mid-review.
AI_TIMEOUT_SECONDS = float(os.environ.get("AI_TIMEOUT_SECONDS", "110"))
# Source larger than this is truncated (and flagged) before being sent.
# 8000 chars ≈ 2k tokens of prompt — keeps prompt evaluation bounded too.
AI_MAX_SOURCE_CHARS = int(os.environ.get("AI_MAX_SOURCE_CHARS", "8000"))
# 600 tokens ≈ 78s worst case at the measured decode speed — enough for
# ~10 findings, and it leaves headroom before the worker timeout.
AI_MAX_TOKENS = int(os.environ.get("AI_MAX_TOKENS", "600"))
AI_MAX_FINDINGS = int(os.environ.get("AI_MAX_FINDINGS", "25"))
# qwen3-class models spend tokens on an internal thinking pass by default;
# disabling it measured ~2x lower wall-clock latency for this task.
AI_THINK = os.environ.get("AI_THINK", "False").lower() in ("true", "1", "yes")
AI_TEMPERATURE = float(os.environ.get("AI_TEMPERATURE", "0.1"))


# ---------------------------------------------------------------------------
# AES Encryption key (AES-256-GCM at rest)
# ---------------------------------------------------------------------------
# REQUIRED, validated strictly: must be base64 that decodes to exactly 32
# bytes, and must not be a placeholder or a value that was ever committed
# to the repository (those are public and treated as compromised).
# Failure raises ImproperlyConfigured at startup — fail safely, never guess.
AES_SECRET_KEY = os.environ.get("AES_SECRET_KEY")
AES_SECRET_KEY_BYTES = load_aes_key(AES_SECRET_KEY)


# ---------------------------------------------------------------------------
# Django REST Framework Configuration
# ---------------------------------------------------------------------------
REST_FRAMEWORK = {
    # Session auth (cookie) with a WWW-Authenticate header so unauthenticated
    # callers get 401 ("log in") rather than 403 ("forbidden").
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "api.authentication.SessionAuthentication",
    ],
    # DENY BY DEFAULT: every endpoint requires a logged-in user unless it
    # explicitly opts out with permission_classes=[AllowAny] (health check,
    # auth endpoints, schema/docs).
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    # drf-spectacular builds the OpenAPI document; without this the schema
    # endpoint raises AssertionError (500) and /api/docs/ cannot fetch its
    # spec. CI's `manage.py check` surfaces it as drf_spectacular.E001.
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 25,
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "50/minute",
        "user": "100/minute",
        # Login/registration brute-force protection (ScopedRateThrottle).
        "auth": "10/minute",
        # AI reviews are expensive (CPU inference takes seconds-to-minutes
        # per file) — a dedicated scope keeps them off the shared user
        # budget without weakening the other limits.
        "ai": "10/minute",
    },
}

# Session-authenticated requests must carry a CSRF token for unsafe methods.
# The frontend reads the csrftoken cookie set by the auth endpoints.
# CORS: only the explicitly allowed origins may send credentials.
CORS_ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get("CORS_ALLOWED_ORIGINS", "").split(",")
    if o.strip()
]
CORS_ALLOW_CREDENTIALS = True

SPECTACULAR_SETTINGS = {
    "TITLE": "Smart Review API",
    "VERSION": "2.0.0",
    # Accurate description — rule-based static analysis, not a trained model.
    "DESCRIPTION": (
        "Smart Review API — rule-based multi-language static analysis with "
        "illustrative SHAP/LIME-style explanations. "
        "All data endpoints require login (session cookie) and are scoped "
        "to the owning user."
    ),
    "SECRET_KEY": os.environ.get("SECRET_KEY"),
    "SERVE_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],
    "SWAGGER_UI_URL": "/api/docs/",
    "REDOC_URL": "/api/redoc/",
}


# ---------------------------------------------------------------------------
# Logging configuration
# ---------------------------------------------------------------------------
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "[{levelname}] {asctime} {module} {process:d} {thread:d} {message}",
            "style": "{",
        },
        "simple": {
            "format": "[{levelname}] {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
        },
    },
    "loggers": {
        "django": {
            "handlers": ["console"],
            "level": os.environ.get("DJANGO_LOG_LEVEL", "INFO"),
            "propagate": True,
        },
        "api": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": True,
        },
        "ml": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": True,
        },
        # AI engine: durations and counts only — never source code.
        "ai": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": True,
        },
    },
}