"""
tests/test_profile.py — /api/v1/auth/profile/ security & behaviour
==================================================================
Regression suite for the profile endpoint behind the /profile/ page.

Covers:
  * Anonymous callers get 401 (with a WWW-Authenticate header) on both
    GET and PATCH
  * The signed-in user sees exactly their own account data, and never a
    password hash, role flags, or anyone else's record
  * Valid updates (email / first name / last name) are validated and saved
  * Invalid updates produce per-field errors and change nothing
  * Privilege escalation is impossible: username, password, is_staff and
    is_superuser are rejected, not silently applied
  * A manipulated payload cannot address another user's account — the
    endpoint only ever reads and writes request.user
  * CSRF is enforced for the session-authenticated PATCH
"""

import json

from django.contrib.auth import get_user_model
from django.test import TestCase, Client

PROFILE_URL = "/api/v1/auth/profile/"
User = get_user_model()


def _login(username="alice", email="alice@example.com"):
    user = User.objects.create_user(
        username=username, email=email, password="Str0ngPass!x9",
    )
    client = Client()
    client.force_login(user)
    return user, client


class ProfileAnonymousAccess(TestCase):
    """No session → 401, never 403 and never data."""

    def setUp(self):
        self.anon = Client()

    def test_anonymous_get_401(self):
        resp = self.anon.get(PROFILE_URL)
        self.assertEqual(resp.status_code, 401)

    def test_anonymous_patch_401(self):
        resp = self.anon.patch(
            PROFILE_URL, data=json.dumps({"email": "x@example.com"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 401)

    def test_401_advertises_auth_realm(self):
        """Clients must be able to tell 'log in' from 'forbidden'."""
        resp = self.anon.get(PROFILE_URL)
        self.assertIn("WWW-Authenticate", resp)

    def test_profile_page_route_exists_and_needs_no_api_leak(self):
        """The HTML page is served; the data still requires a session."""
        self.assertEqual(self.anon.get("/profile/").status_code, 200)
        self.assertEqual(self.anon.get(PROFILE_URL).status_code, 401)


class ProfileRead(TestCase):
    """GET returns the caller's own, non-sensitive account data."""

    def setUp(self):
        self.user, self.client_ = _login("alice", "alice@example.com")
        self.user.first_name = "Alice"
        self.user.last_name = "Ng"
        self.user.save(update_fields=["first_name", "last_name"])
        self.bob, _ = _login("bob", "bob@example.com")

    def test_returns_own_account(self):
        data = json.loads(self.client_.get(PROFILE_URL).content)
        self.assertEqual(data["username"], "alice")
        self.assertEqual(data["email"], "alice@example.com")
        self.assertEqual(data["first_name"], "Alice")
        self.assertEqual(data["last_name"], "Ng")
        self.assertEqual(data["id"], str(self.user.pk))

    def test_includes_account_creation_date(self):
        data = json.loads(self.client_.get(PROFILE_URL).content)
        self.assertIn("date_joined", data)
        self.assertTrue(data["date_joined"].startswith(str(self.user.date_joined.year)))

    def test_never_exposes_password_hash_or_role_flags(self):
        body = self.client_.get(PROFILE_URL).content.decode()
        for forbidden in ("password", "is_superuser", "session", "token"):
            self.assertNotIn(forbidden, body)
        self.assertNotIn("pbkdf2", body)

    def test_never_returns_another_user(self):
        data = json.loads(self.client_.get(PROFILE_URL).content)
        self.assertNotEqual(data["username"], "bob")
        self.assertNotEqual(data["id"], str(self.bob.pk))


class ProfileUpdate(TestCase):
    """PATCH validates, saves, and reports errors honestly."""

    def setUp(self):
        self.user, self.client_ = _login("alice", "alice@example.com")
        self.bob, self.bob_client = _login("bob", "bob@example.com")

    def _patch(self, payload, client=None):
        return (client or self.client_).patch(
            PROFILE_URL, data=json.dumps(payload), content_type="application/json",
        )

    def test_valid_update_is_saved(self):
        resp = self._patch({
            "email": "new@example.com",
            "first_name": "Al",
            "last_name": "Ice",
        })
        self.assertEqual(resp.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "new@example.com")
        self.assertEqual(self.user.first_name, "Al")
        self.assertEqual(self.user.last_name, "Ice")

    def test_response_reflects_saved_state(self):
        data = json.loads(self._patch({"email": "after@example.com"}).content)
        self.assertEqual(data["email"], "after@example.com")

    def test_invalid_email_rejected_and_not_saved(self):
        resp = self._patch({"email": "definitely-not-an-email"})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("email", json.loads(resp.content))
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "alice@example.com")

    def test_overlong_name_rejected(self):
        resp = self._patch({"first_name": "x" * 151})
        self.assertEqual(resp.status_code, 400)
        self.assertIn("first_name", json.loads(resp.content))

    def test_empty_email_is_allowed(self):
        """Registration treats email as optional; clearing it is valid."""
        self.assertEqual(self._patch({"email": ""}).status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "")

    def test_blanket_whitespace_email_is_stored_empty_not_garbage(self):
        self._patch({"email": "   "})
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "")

    def test_empty_body_is_a_400_not_a_silent_noop(self):
        self.assertEqual(self._patch({}).status_code, 400)


class ProfilePrivilegeEscalation(TestCase):
    """A user can never change identity, password, or role through this API."""

    def setUp(self):
        self.user, self.client_ = _login("alice", "alice@example.com")
        self.bob, self.bob_client = _login("bob", "bob@example.com")

    def _patch(self, payload, client=None):
        return (client or self.client_).patch(
            PROFILE_URL, data=json.dumps(payload), content_type="application/json",
        )

    def test_role_flags_are_rejected(self):
        resp = self._patch({"is_staff": True, "is_superuser": True})
        self.assertEqual(resp.status_code, 400)
        self.user.refresh_from_db()
        self.bob.refresh_from_db()
        self.assertFalse(self.user.is_staff)
        self.assertFalse(self.user.is_superuser)

    def test_username_cannot_be_changed(self):
        resp = self._patch({"username": "administrator"})
        self.assertEqual(resp.status_code, 400)
        self.user.refresh_from_db()
        self.assertEqual(self.user.username, "alice")

    def test_password_cannot_be_set_here(self):
        resp = self._patch({"password": "attacker-chosen"})
        self.assertEqual(resp.status_code, 400)
        self.user.refresh_from_db()
        self.assertFalse(self.user.check_password("attacker-chosen"))
        self.assertTrue(self.user.check_password("Str0ngPass!x9"))

    def test_cannot_target_another_user_by_id(self):
        """There is no id parameter: a foreign id is an unknown field."""
        resp = self._patch({"id": str(self.bob.pk), "email": "stolen@example.com"})
        self.assertEqual(resp.status_code, 400)
        self.bob.refresh_from_db()
        self.assertEqual(self.bob.email, "bob@example.com")
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "alice@example.com")

    def test_cannot_target_another_user_by_username(self):
        resp = self._patch({"username": "bob", "email": "taken@example.com"})
        self.assertEqual(resp.status_code, 400)
        self.bob.refresh_from_db()
        self.assertEqual(self.bob.email, "bob@example.com")

    def test_editing_mine_leaves_theirs_untouched(self):
        self._patch({"email": "alice-new@example.com"})
        self.bob.refresh_from_db()
        self.assertEqual(self.bob.email, "bob@example.com")
        self.assertEqual(self.bob.first_name, "")

    def test_date_joined_is_read_only(self):
        original = self.user.date_joined
        resp = self._patch({"date_joined": "2000-01-01T00:00:00Z"})
        self.assertEqual(resp.status_code, 400)
        self.user.refresh_from_db()
        self.assertEqual(self.user.date_joined, original)


class ProfileCSRF(TestCase):
    """Session-authenticated writes must carry the CSRF token."""

    def setUp(self):
        self.user = User.objects.create_user(
            username="alice", email="alice@example.com", password="Str0ngPass!x9",
        )

    def test_patch_without_csrf_token_is_rejected(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        resp = client.patch(
            PROFILE_URL, data=json.dumps({"email": "x@example.com"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 403)
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "alice@example.com")

    def test_patch_with_csrf_token_succeeds(self):
        client = Client(enforce_csrf_checks=True)
        client.force_login(self.user)
        token = client.cookies["csrftoken"].value if "csrftoken" in client.cookies else None
        if token is None:                       # seed the cookie, like the SPA does
            client.get("/api/v1/auth/csrf/")
            token = client.cookies["csrftoken"].value
        resp = client.patch(
            PROFILE_URL, data=json.dumps({"email": "ok@example.com"}),
            content_type="application/json", HTTP_X_CSRFTOKEN=token,
        )
        self.assertEqual(resp.status_code, 200)
        self.user.refresh_from_db()
        self.assertEqual(self.user.email, "ok@example.com")
