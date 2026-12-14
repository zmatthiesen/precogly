"""
Production settings for Precogly backend.
"""

from django.core.exceptions import ImproperlyConfigured

from .base import *  # noqa: F403

DEBUG = False

if (
    len(SECRET_KEY) < 50  # noqa: F405
    or len(set(SECRET_KEY)) < 5  # noqa: F405
    or SECRET_KEY.startswith("django-insecure-")  # noqa: F405
):
    raise ImproperlyConfigured(
        "Production requires a strong, independently generated SECRET_KEY."
    )
if len(PASSWORD_PEPPER) < 32 or PASSWORD_PEPPER == SECRET_KEY:  # noqa: F405
    raise ImproperlyConfigured(
        "Production requires a separate PASSWORD_PEPPER of at least 32 characters."
    )
if DATABASES["default"].get("PASSWORD", "") in ("", "precogly_dev_password"):  # noqa: F405
    raise ImproperlyConfigured("Production requires a non-default database password.")

# Security settings
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_BROWSER_XSS_FILTER = True
SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
X_FRAME_OPTIONS = "DENY"

# Stricter CORS in production
CORS_ALLOW_ALL_ORIGINS = False

REST_FRAMEWORK = {
    **REST_FRAMEWORK,  # noqa: F405
    "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.ScopedRateThrottle"],
    "DEFAULT_THROTTLE_RATES": {"dj_rest_auth": "20/min"},
}

# No loopback model endpoints on an exposed deployment. A deployment that really does
# run its model on the same host sets AI_PROVIDER_URL_POLICY back to allow-loopback.
AI_PROVIDER_URL_POLICY = env.str(  # noqa: F405
    "AI_PROVIDER_URL_POLICY", default="deny-private"
)

# Email backend for production
EMAIL_BACKEND = "django.core.mail.backends.smtp.EmailBackend"

# Logging
LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "{levelname} {asctime} {module} {process:d} {thread:d} {message}",
            "style": "{",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "verbose",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "WARNING",
    },
    "loggers": {
        "django": {
            "handlers": ["console"],
            "level": "WARNING",
            "propagate": False,
        },
        "apps": {
            "handlers": ["console"],
            "level": "INFO",
            "propagate": False,
        },
    },
}
