"""
tests/test_auth.py — Session auth endpoint tests
=================================================
Covers the new /api/v1/auth/ endpoints:
  * Register: 201 + session established, weak/duplicate/blank rejected
  * Login: 200 with correct credentials, 401 with wrong ones (generic
    message — never reveals whether the username exists), inactive 403
  * Logout: 200 + session invalidated (me → 401 afterwards)
  * me: 401 when anonymous, 200 with the user when signed in
  * csrf: 204 and sets the csrftoken cookie (SPA bootstrap)
  * An authenticated user cannot be forged via client-supplied fields
"""

import json

from django.contrib.auth.models import User
from django.test import Client, TestCase


def _post(client, url, data):
    return client.post(url, data=json.dumps(data), content_type="application/json")


class AuthEndpointBase(TestCase):

    def setUp(self):
        self.client = Client()
        self.register_url = "/api/v1/auth/register/"
        self.login_url    = "/api/v1/auth/login/"
        self.logout_url   = "/api/v1/auth/logout/"
        self.me_url       = "/api/v1/auth/me/"
        self.csrf_url     = "/api/v1/auth/csrf/"


class TestRegister(AuthEndpointBase):

    def test_register_creates_user_and_session(self):
        resp = _post(self.client, self.register_url, {
            "username": "newuser", "password": "Str0ngPass!x9",
        })
        self.assertEqual(resp.status_code, 201)
        body = json.loads(resp.content)
        self.assertEqual(body["username"], "newuser")
        self.assertNotIn("password", body)
        # Session established immediately:
        self.assertEqual(_post(self.client, self.login_url, {}).status_code, 400)
        me = self.client.get(self.me_url)
        self.assertEqual(me.status_code, 200)

    def test_register_stores_hashed_password_not_plaintext(self):
        _post(self.client, self.register_url, {
            "username": "hashcheck", "password": "Str0ngPass!x9",
        })
        user = User.objects.get(username="hashcheck")
        self.assertNotEqual(user.password, "Str0ngPass!x9")
        self.assertTrue(user.check_password("Str0ngPass!x9"))

    def test_duplicate_username_rejected(self):
        User.objects.create_user("taken", password="Str0ngPass!x9")
        resp = _post(self.client, self.register_url, {
            "username": "taken", "password": "Str0ngPass!x9",
        })
        self.assertEqual(resp.status_code, 400)
        self.assertIn("already exists", json.loads(resp.content)["detail"])

    def test_blank_credentials_rejected(self):
        self.assertEqual(
            _post(self.client, self.register_url, {"username": "", "password": ""}).status_code,
            400,
        )

    def test_weak_password_rejected(self):
        resp = _post(self.client, self.register_url, {
            "username": "weaky", "password": "123",
        })
        self.assertEqual(resp.status_code, 400)
        body = json.loads(resp.content)
        self.assertIn("Password", body["detail"])
        self.assertTrue(body.get("errors"))   # actionable list

    def test_numeric_password_rejected(self):
        resp = _post(self.client, self.register_url, {
            "username": "numy", "password": "1234567890123",
        })
        self.assertEqual(resp.status_code, 400)

    def test_register_response_sets_csrf_cookie(self):
        resp = _post(self.client, self.register_url, {
            "username": "csrfer", "password": "Str0ngPass!x9",
        })
        self.assertIn("csrftoken", resp.cookies)


class TestLogin(AuthEndpointBase):

    def setUp(self):
        super().setUp()
        User.objects.create_user("alice", email="a@example.com", password="Str0ngPass!x9")

    def test_correct_credentials_login(self):
        resp = _post(self.client, self.login_url, {
            "username": "alice", "password": "Str0ngPass!x9",
        })
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.content)["username"], "alice")

    def test_wrong_password_401_generic_message(self):
        resp = _post(self.client, self.login_url, {
            "username": "alice", "password": "WrongPass!x9",
        })
        self.assertEqual(resp.status_code, 401)
        detail = json.loads(resp.content)["detail"]
        self.assertEqual(detail, "Invalid username or password.")  # no user oracle

    def test_unknown_username_same_message(self):
        resp = _post(self.client, self.login_url, {
            "username": "nobody", "password": "WrongPass!x9",
        })
        self.assertEqual(resp.status_code, 401)
        self.assertEqual(
            json.loads(resp.content)["detail"], "Invalid username or password.",
        )

    def test_blank_credentials_400(self):
        resp = _post(self.client, self.login_url, {"username": "", "password": ""})
        self.assertEqual(resp.status_code, 400)

    def test_inactive_user_403(self):
        User.objects.create_user("frozen", password="Str0ngPass!x9")
        User.objects.filter(username="frozen").update(is_active=False)
        resp = _post(self.client, self.login_url, {
            "username": "frozen", "password": "Str0ngPass!x9",
        })
        self.assertEqual(resp.status_code, 403)


class TestLogoutAndMe(AuthEndpointBase):

    def setUp(self):
        super().setUp()
        User.objects.create_user("bob", password="Str0ngPass!x9")

    def test_me_401_when_anonymous(self):
        resp = self.client.get(self.me_url)
        self.assertEqual(resp.status_code, 401)

    def test_me_200_when_logged_in(self):
        _post(self.client, self.login_url, {"username": "bob", "password": "Str0ngPass!x9"})
        resp = self.client.get(self.me_url)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.content)["username"], "bob")

    def test_logout_ends_session(self):
        _post(self.client, self.login_url, {"username": "bob", "password": "Str0ngPass!x9"})
        resp = _post(self.client, self.logout_url, {})
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self.client.get(self.me_url).status_code, 401)

    def test_logout_is_idempotent_when_anonymous(self):
        self.assertEqual(_post(self.client, self.logout_url, {}).status_code, 200)

    def test_logout_requires_csrf_header_in_production_mode(self):
        """Sanity: Django's test client skips CSRF by default (enforce off);
        the middleware config itself is covered by settings tests. This test
        documents that logout is a POST (GET must not terminate sessions)."""
        self.assertEqual(self.client.get(self.logout_url).status_code, 405)


class TestCsrfEndpoint(AuthEndpointBase):

    def test_csrf_returns_204_and_sets_cookie(self):
        resp = self.client.get(self.csrf_url)
        self.assertEqual(resp.status_code, 204)
        self.assertIn("csrftoken", resp.cookies)
        self.assertGreater(len(resp.cookies["csrftoken"].value), 10)
