"""
tests/test_authorization.py — Authentication & cross-user access control
========================================================================
Regression suite for the security fix that made every data endpoint
require login and scoped all querysets to the owning user.

Covers:
  * Unauthenticated requests receive 401 on every data endpoint
  * User B can never read, modify, re-analyze, download, or delete
    User A's projects / files / source / vulnerabilities / explanations
    (all return 404 — indistinguishable from non-existent IDs, so UUIDs
    cannot be probed for existence)
  * User B cannot upload into User A's project
  * Project lists only ever contain the requesting user's projects
  * Project creation binds ownership to the session, never client input
  * Public endpoints (health, api root) stay reachable without login
"""

import io
import json

from django.contrib.auth.models import User
from django.test import TestCase, Client

from core.models import Project, CodeFile, Vulnerability, ReviewStatus


PYTHON_SNIPPET = '''
import sqlite3
def login(username):
    conn = sqlite3.connect("users.db")
    query = "SELECT * FROM users WHERE name='" + username + "'"
    conn.execute(query)
'''


def _make_user(username):
    return User.objects.create_user(
        username=username, email=f"{username}@example.com", password="Str0ngPass!x9",
    )


class AuthorizationBase(TestCase):
    """Two users; user A owns a project with one analyzed file."""

    def setUp(self):
        self.alice = _make_user("alice")
        self.bob   = _make_user("bob")

        self.project = Project.objects.create(owner=self.alice, name="Alice Secret Project")
        self.code_file = CodeFile.objects.create(
            project=self.project, filename="secret.py", language="python",
            status=ReviewStatus.PENDING,
        )
        self.code_file.set_source(PYTHON_SNIPPET)

        self.alice_client = Client()
        self.alice_client.force_login(self.alice)
        self.bob_client = Client()
        self.bob_client.force_login(self.bob)
        self.anon = Client()

        self.anon_project_url = f"/api/v1/projects/{self.project.id}/"
        self.anon_file_url    = f"/api/v1/files/{self.code_file.id}/"
        self.anon_source_url  = f"/api/v1/files/{self.code_file.id}/source/"
        self.anon_analyze_url = f"/api/v1/files/{self.code_file.id}/analyze/"

        # A vulnerability belonging to alice (for vuln-endpoint checks)
        self.vuln = Vulnerability.objects.create(
            code_file=self.code_file, line_start=3, title="SQLi",
            description="Concatenated SQL.", severity="critical",
        )
        self.anon_vuln_url        = f"/api/v1/vulnerabilities/{self.vuln.id}/"
        self.anon_explanation_url = f"/api/v1/vulnerabilities/{self.vuln.id}/explanation/"

    # ── Unauthenticated access ────────────────────────────────────────────

    def test_anonymous_project_list_401(self):
        self.assertEqual(self.anon.get("/api/v1/projects/").status_code, 401)

    def test_anonymous_project_create_401(self):
        resp = self.anon.post(
            "/api/v1/projects/", data=json.dumps({"name": "Pwn"}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 401)

    def test_anonymous_project_detail_401(self):
        self.assertEqual(self.anon.get(self.anon_project_url).status_code, 401)

    def test_anonymous_project_delete_401(self):
        self.assertEqual(self.anon.delete(self.anon_project_url).status_code, 401)

    def test_anonymous_file_detail_401(self):
        self.assertEqual(self.anon.get(self.anon_file_url).status_code, 401)

    def test_anonymous_source_download_401(self):
        """The decrypted source must never be served without a session."""
        self.assertEqual(self.anon.get(self.anon_source_url).status_code, 401)

    def test_anonymous_reanalyze_401(self):
        self.assertEqual(self.anon.post(self.anon_analyze_url).status_code, 401)

    def test_anonymous_vuln_detail_401(self):
        self.assertEqual(self.anon.get(self.anon_vuln_url).status_code, 401)

    def test_anonymous_explanation_401(self):
        self.assertEqual(self.anon.get(self.anon_explanation_url).status_code, 401)

    def test_401_carries_www_authenticate_header(self):
        """DRF should advertise auth (not silently 403) when logged out."""
        resp = self.anon.get("/api/v1/projects/")
        self.assertEqual(resp.status_code, 401)
        self.assertIn("WWW-Authenticate", resp)

    def test_anonymous_upload_401(self):
        url = f"/api/v1/projects/{self.project.id}/upload/"
        f = io.BytesIO(b"print(1)\n"); f.name = "x.py"
        self.assertEqual(self.anon.post(url, {"file": f}).status_code, 401)

    # ── Public endpoints stay public ──────────────────────────────────────

    def test_health_is_public(self):
        self.assertEqual(self.anon.get("/api/v1/health/").status_code, 200)

    def test_api_root_is_public(self):
        self.assertEqual(self.anon.get("/api/v1/").status_code, 200)

    # ── Cross-user: bob vs alice's project ────────────────────────────────

    def test_bob_cannot_read_alice_project(self):
        self.assertEqual(self.bob_client.get(self.anon_project_url).status_code, 404)

    def test_bob_cannot_delete_alice_project(self):
        resp = self.bob_client.delete(self.anon_project_url)
        self.assertEqual(resp.status_code, 404)
        # …and the project must still exist
        self.assertTrue(Project.objects.filter(pk=self.project.id).exists())

    def test_bob_cannot_upload_into_alice_project(self):
        url = f"/api/v1/projects/{self.project.id}/upload/"
        f = io.BytesIO(b"print('hi')\n"); f.name = "evil.py"
        resp = self.bob_client.post(url, {"file": f})
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(self.project.code_files.count(), 1)  # unchanged

    # ── Cross-user: bob vs alice's file & source ──────────────────────────

    def test_bob_cannot_read_alice_file(self):
        self.assertEqual(self.bob_client.get(self.anon_file_url).status_code, 404)

    def test_bob_cannot_download_alice_source(self):
        """The crown jewel: another user must never decrypt/read source."""
        resp = self.bob_client.get(self.anon_source_url)
        self.assertEqual(resp.status_code, 404)
        self.assertNotIn("SELECT", resp.content.decode())

    def test_bob_cannot_reanalyze_alice_file(self):
        self.assertEqual(self.bob_client.post(self.anon_analyze_url).status_code, 404)

    # ── Cross-user: bob vs alice's vulnerability & explanation ────────────

    def test_bob_cannot_read_alice_vulnerability(self):
        self.assertEqual(self.bob_client.get(self.anon_vuln_url).status_code, 404)

    def test_bob_cannot_read_alice_explanation(self):
        self.assertEqual(
            self.bob_client.get(self.anon_explanation_url).status_code, 404,
        )

    # ── Anti-enumeration: identical response shape ────────────────────────

    def test_foreign_uuid_indistinguishable_from_missing(self):
        """A UUID owned by someone else must look exactly like no such UUID."""
        foreign = self.bob_client.get(self.anon_project_url)
        missing = self.bob_client.get(
            "/api/v1/projects/00000000-0000-0000-0000-000000000000/",
        )
        self.assertEqual(foreign.status_code, missing.status_code)
        self.assertEqual(foreign.content, missing.content)

    # ── Owner still has full access ───────────────────────────────────────

    def test_owner_can_read_project(self):
        self.assertEqual(self.alice_client.get(self.anon_project_url).status_code, 200)

    def test_owner_can_download_source(self):
        resp = self.alice_client.get(self.anon_source_url)
        self.assertEqual(resp.status_code, 200)
        self.assertIn("sqlite3", self.json(resp)["source"])

    def test_owner_can_reanalyze(self):
        resp = self.alice_client.post(self.anon_analyze_url)
        self.assertEqual(resp.status_code, 200)
        self.code_file.refresh_from_db()
        self.assertEqual(self.code_file.status, ReviewStatus.COMPLETE)

    # ── Scoping: lists and ownership binding ──────────────────────────────

    def test_project_list_scoped_to_owner(self):
        Project.objects.create(owner=self.bob, name="Bob Project")
        data = json.loads(self.bob_client.get("/api/v1/projects/").content)
        names = [p["name"] for p in data["results"]]
        self.assertEqual(names, ["Bob Project"])
        self.assertNotIn("Alice Secret Project", names)

    def test_create_project_binds_session_owner(self):
        resp = self.alice_client.post(
            "/api/v1/projects/",
            data=json.dumps({"name": "Owned", "owner": str(self.bob.id)}),
            content_type="application/json",
        )
        self.assertEqual(resp.status_code, 201)
        created = Project.objects.get(pk=json.loads(resp.content)["id"])
        # Client-supplied "owner" must be ignored — session wins.
        self.assertEqual(created.owner, self.alice)

    # ── Helpers ───────────────────────────────────────────────────────────

    @staticmethod
    def json(resp):
        return json.loads(resp.content)
