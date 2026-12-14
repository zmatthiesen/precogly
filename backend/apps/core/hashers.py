"""Versioned password peppering before Django's salted PBKDF2."""

import hashlib
import hmac

from django.conf import settings
from django.contrib.auth.hashers import PBKDF2PasswordHasher
from django.core.exceptions import ImproperlyConfigured


class PepperedPBKDF2PasswordHasher(PBKDF2PasswordHasher):
    algorithm = "peppered_pbkdf2_sha256_v1"

    def encode(self, password, salt, iterations=None):
        pepper = settings.PASSWORD_PEPPER
        if not pepper:
            raise ImproperlyConfigured(
                "PASSWORD_PEPPER is required for peppered passwords."
            )
        password = hmac.new(
            pepper.encode(), password.encode(), hashlib.sha256
        ).hexdigest()
        return super().encode(password, salt, iterations)
