"""A disabled account is refused on the REST API whichever credential it presents.

simplejwt refuses an inactive user; django-oauth-toolkit's authentication class does
not, so `ActiveUserOAuth2Authentication` adds the check (#306). The tokens are built
rows with no `resource`, like those issued before `/o/authorize/` started requiring
one: a token bound to the MCP endpoint is refused on `/api/` anyway, which the last
test pins.
"""

import secrets
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.contrib.auth.hashers import (
    PBKDF2PasswordHasher,
    check_password,
    make_password,
)
from django.core.exceptions import ImproperlyConfigured
from django.test import SimpleTestCase, TestCase, override_settings
from django.utils import timezone
from oauth2_provider.models import get_access_token_model, set_token_value
from rest_framework_simplejwt.tokens import AccessToken as JwtAccessToken
from rest_framework_simplejwt.tokens import RefreshToken

from apps.core.hashers import PepperedPBKDF2PasswordHasher
from apps.organizations.models import Organization

User = get_user_model()
OAuthAccessToken = get_access_token_model()

ENDPOINT = "/api/auth/user/"
RESOURCE = "https://precogly.example/mcp"


class ADisabledAccount(TestCase):
    @classmethod
    def setUpTestData(cls):
        cls.user = User.objects.create_user(
            username="disabled", email="disabled@test.org", password="testpass123"
        )

    def issue_oauth_token(self, resource=(), with_user=True):
        raw_token = secrets.token_urlsafe(30)
        access_token = OAuthAccessToken(
            user=self.user if with_user else None,
            scope="read write",
            expires=timezone.now() + timedelta(hours=1),
            resource=list(resource),
        )
        set_token_value(access_token, raw_token)
        access_token.save()
        return raw_token

    def get_with(self, bearer_token):
        return self.client.get(ENDPOINT, HTTP_AUTHORIZATION=f"Bearer {bearer_token}")

    def disable(self):
        self.user.is_active = False
        self.user.save(update_fields=["is_active"])

    def test_an_oauth_token_works_while_the_account_is_enabled(self):
        assert self.get_with(self.issue_oauth_token()).status_code == 200

    def test_an_oauth_token_is_refused_once_the_account_is_disabled(self):
        oauth_token = self.issue_oauth_token()
        self.disable()

        response = self.get_with(oauth_token)

        assert response.status_code == 401

    def test_both_credentials_get_the_same_refusal(self):
        oauth_token = self.issue_oauth_token()
        jwt = str(JwtAccessToken.for_user(self.user))
        self.disable()

        oauth_response = self.get_with(oauth_token)
        jwt_response = self.get_with(jwt)

        assert oauth_response.status_code == jwt_response.status_code == 401
        assert oauth_response.json() == jwt_response.json()

    def test_a_token_that_names_no_user_is_refused_without_a_server_error(self):
        # A client-credentials grant issues tokens with no user. Reading `is_active`
        # off None used to raise and answer 500.
        response = self.get_with(self.issue_oauth_token(with_user=False))

        assert response.status_code == 401
        assert response.json()["code"] == "user_not_found"

    @override_settings(MCP_RESOURCE_URL=RESOURCE)
    def test_a_token_for_the_mcp_endpoint_is_refused_on_the_rest_api(self):
        # Tokens /o/authorize/ issues today name the MCP endpoint as their audience.
        # django-oauth-toolkit compares it with the request URL, so they never reach
        # the is_active check on /api/: that check is for older, unbound tokens.
        oauth_token = self.issue_oauth_token(resource=[RESOURCE])

        assert self.get_with(oauth_token).status_code == 401


@override_settings(
    PASSWORD_PEPPER="independent-test-pepper-not-a-real-secret",
    PASSWORD_HASHERS=[
        "apps.core.hashers.PepperedPBKDF2PasswordHasher",
        "django.contrib.auth.hashers.PBKDF2PasswordHasher",
    ],
)
class PepperedPasswordTests(SimpleTestCase):
    def test_passwords_have_independent_salts_and_require_the_pepper(self):
        first = make_password("A unique password with spaces")
        second = make_password("A unique password with spaces")
        self.assertNotEqual(first, second)
        self.assertTrue(first.startswith("peppered_pbkdf2_sha256_v1$"))
        self.assertTrue(check_password("A unique password with spaces", first))
        self.assertFalse(check_password("wrong password", first))
        with override_settings(PASSWORD_PEPPER="different-independent-pepper"):
            self.assertFalse(check_password("A unique password with spaces", first))

    @override_settings(PASSWORD_PEPPER="")
    def test_missing_pepper_is_an_explicit_configuration_error(self):
        hasher = PepperedPBKDF2PasswordHasher()
        with self.assertRaises(ImproperlyConfigured):
            hasher.encode("password", hasher.salt())


class SecureAuthenticationTests(TestCase):
    @override_settings(ALLOW_REGISTRATION=True, ACCOUNT_EMAIL_VERIFICATION="none")
    def test_open_signup_is_isolated(self):
        Organization.objects.filter(is_primary=True).update(is_primary=False)
        primary = Organization.objects.create(name="Existing tenant", is_primary=True)
        response = self.client.post(
            "/api/auth/registration/",
            {
                "username": "new@test.org",
                "email": "new@test.org",
                "password1": "A unique password with spaces",
                "password2": "A unique password with spaces",
            },
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 201, response.content)
        user = User.objects.get(email="new@test.org")
        self.assertFalse(primary.members.filter(user=user).exists())
        self.assertTrue(response.json()["access"])

    def test_rest_login_does_not_create_a_parallel_django_session(self):
        User.objects.create_user(
            username="login",
            email="login@test.org",
            password="unique-long-test-password",
        )
        response = self.client.post(
            "/api/auth/login/",
            {"email": "login@test.org", "password": "unique-long-test-password"},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 200, response.content)
        self.assertNotIn("sessionid", response.cookies)

    def test_logout_revokes_refresh_even_without_an_access_token(self):
        user = User.objects.create_user(username="logout", email="logout@test.org")
        refresh = str(RefreshToken.for_user(user))
        response = self.client.post(
            "/api/auth/logout/", {"refresh": refresh}, content_type="application/json"
        )
        self.assertEqual(response.status_code, 200)
        response = self.client.post(
            "/api/auth/token/refresh/",
            {"refresh": refresh},
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 401)

    @override_settings(ALLOW_REGISTRATION=False)
    def test_closed_registration_creates_no_account(self):
        response = self.client.post(
            "/api/auth/registration/",
            {
                "email": "new@test.org",
                "password1": "A unique password with spaces",
                "password2": "A unique password with spaces",
            },
            content_type="application/json",
        )
        self.assertEqual(response.status_code, 403)
        self.assertFalse(User.objects.filter(email="new@test.org").exists())

    @override_settings(
        PASSWORD_PEPPER="independent-test-pepper-not-a-real-secret",
        PASSWORD_HASHERS=[
            "apps.core.hashers.PepperedPBKDF2PasswordHasher",
            "django.contrib.auth.hashers.PBKDF2PasswordHasher",
        ],
    )
    def test_legacy_password_is_upgraded_on_successful_authentication(self):
        user = User.objects.create_user(username="legacy")
        legacy_hasher = PBKDF2PasswordHasher()
        user.password = legacy_hasher.encode(
            "long legacy password", legacy_hasher.salt()
        )
        user.save(update_fields=["password"])
        self.assertTrue(user.check_password("long legacy password"))
        user.refresh_from_db()
        self.assertTrue(user.password.startswith("peppered_pbkdf2_sha256_v1$"))

    def test_password_change_invalidates_previously_issued_access_token(self):
        user = User.objects.create_user(username="changed", password="old password")
        access = str(JwtAccessToken.for_user(user))
        user.set_password("a different new password")
        user.save(update_fields=["password"])
        response = self.client.get(ENDPOINT, HTTP_AUTHORIZATION=f"Bearer {access}")
        self.assertEqual(response.status_code, 401)
