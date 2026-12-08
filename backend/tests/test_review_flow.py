"""
tests/test_review_flow.py — the API behind the Review page
==========================================================
Regression suite for every backend response the review page depends on,
i.e. the states the frontend must distinguish (results / no results /
failed / rejected input / unauthenticated).

Covers:
  * A successful upload returns status=complete with a vulnerability list
  * Code with no detectable issues still returns 201 and an empty list
  * Empty and unsupported files are rejected with a *readable* message
    (the frontend used to render DRF field errors as "Unknown error")
  * A failed analysis is reported as status=failed with the real error
    rather than as a clean, empty success
  * Unauthenticated callers cannot submit or read anything
  * /health/ reports whether the optional compiler services are enabled
    (the review page shows the "compiler diagnostics unavailable" note)
"""

import io
import json
from unittest import mock

from django.test import TestCase, Client

CLEAN_PYTHON = '''\
def add(a, b):
    """Return the sum of two numbers."""
    return a + b
'''

VULNERABLE_PYTHON = '''\
import subprocess

def run(cmd):
    subprocess.call(cmd, shell=True)
    eval(cmd)
'''

CLEAN_JS = "export const add = (a, b) => a + b;\n"
CLEAN_JAVA = "class A { int f() { return 1; } }\n"
CLEAN_CSHARP = "class A { static int F() { return 1; } }\n"


def _upload(client, project_id, name, content, field="file"):
    handle = io.BytesIO(content.encode("utf-8"))
    handle.name = name
    return client.post(
        f"/api/v1/projects/{project_id}/upload/", {field: handle},
    )


class ReviewFlowBase(TestCase):
    def setUp(self):
        from django.contrib.auth import get_user_model
        from core.models import Project

        user = get_user_model().objects.create_user(
            username="alice", email="alice@example.com", password="Str0ngPass!x9",
        )
        self.client_ = Client()
        self.client_.force_login(user)
        self.anon = Client()
        self.project = Project.objects.create(owner=user, name="Review Flow")
        self.upload_url = f"/api/v1/projects/{self.project.id}/upload/"


class SuccessfulAnalysis(ReviewFlowBase):
    """Criterion 1 & 5: valid code with detectable issues."""

    def test_python_upload_returns_completed_analysis(self):
        resp = _upload(self.client_, self.project.id, "vuln.py", VULNERABLE_PYTHON)
        self.assertEqual(resp.status_code, 201)
        data = json.loads(resp.content)
        self.assertEqual(data["status"], "complete")
        self.assertEqual(data["language"], "python")
        self.assertIsInstance(data["vulnerabilities"], list)
        self.assertGreater(len(data["vulnerabilities"]), 0)

        first = data["vulnerabilities"][0]
        for key in ("title", "severity"):
            self.assertIn(key, first)
        self.assertIn("risk_score", data)

    def test_valid_response_shape_for_the_frontend(self):
        """Everything review.js reads must be present, even when empty."""
        data = json.loads(
            _upload(self.client_, self.project.id, "clean.py", CLEAN_PYTHON).content
        )
        for key in ("id", "filename", "language", "status", "risk_score",
                    "vulnerabilities", "error_message", "line_count"):
            self.assertIn(key, data)

    def test_supported_languages_are_all_accepted(self):
        for name, content in [
            ("a.py", CLEAN_PYTHON), ("A.java", CLEAN_JAVA),
            ("A.cs", CLEAN_CSHARP), ("a.js", CLEAN_JS),
        ]:
            with self.subTest(name=name):
                resp = _upload(self.client_, self.project.id, name, content)
                self.assertIn(resp.status_code, (201, 207))
                self.assertEqual(json.loads(resp.content)["status"], "complete")

    def test_clean_file_reports_zero_findings_not_an_error(self):
        data = json.loads(
            _upload(self.client_, self.project.id, "clean.py", CLEAN_PYTHON).content
        )
        self.assertEqual(data["status"], "complete")
        self.assertEqual(data["vulnerabilities"], [])
        self.assertFalse(data["error_message"])   # empty, not an error


class RejectedInput(ReviewFlowBase):
    """Criteria 7 & 8: empty / invalid input must produce readable errors."""

    def test_empty_file_is_rejected_with_readable_message(self):
        resp = _upload(self.client_, self.project.id, "empty.py", "")
        self.assertEqual(resp.status_code, 400)
        body = json.loads(resp.content)
        # DRF shape is {"file": ["…"]}; the API client flattens it. Assert the
        # message itself is human-readable, not "Unknown error".
        text = json.dumps(body)
        self.assertIn("empty", text.lower())
        self.assertNotIn("Unknown error", text)

    def test_unsupported_extension_is_rejected(self):
        resp = _upload(self.client_, self.project.id, "notes.txt", "hello")
        self.assertEqual(resp.status_code, 400)
        self.assertIn("Unsupported file type", json.dumps(json.loads(resp.content)))

    def test_upload_to_missing_project_is_404(self):
        url = "/api/v1/projects/00000000-0000-0000-0000-000000000000/upload/"
        handle = io.BytesIO(b"print(1)")
        handle.name = "x.py"
        self.assertEqual(self.client_.post(url, {"file": handle}).status_code, 404)


class FailedAnalysisIsNeverReportedAsSuccess(ReviewFlowBase):
    """Criterion: distinguish an analysis failure from a clean result."""

    def test_failed_analysis_returns_failed_status_with_error(self):
        with mock.patch("api.views.run_analysis", return_value=False):
            resp = _upload(self.client_, self.project.id, "boom.py", CLEAN_PYTHON)
        self.assertEqual(resp.status_code, 201)
        data = json.loads(resp.content)
        self.assertEqual(data["status"], "failed")
        self.assertTrue(data["error_message"])       # a real reason, not null

    def test_failed_analysis_is_not_presented_as_clean(self):
        with mock.patch("api.views.run_analysis", return_value=False):
            data = json.loads(
                _upload(self.client_, self.project.id, "boom.py", CLEAN_PYTHON).content
            )
        self.assertNotEqual(
            (data["status"], data["error_message"]), ("complete", None),
        )


class ReviewAuthentication(ReviewFlowBase):
    """Criterion: authentication and permissions on the review endpoints."""

    def test_anonymous_upload_is_401(self):
        handle = io.BytesIO(b"print(1)")
        handle.name = "x.py"
        self.assertEqual(
            self.anon.post(self.upload_url, {"file": handle}).status_code, 401,
        )

    def test_anonymous_cannot_read_file_or_source(self):
        from core.models import CodeFile
        code_file = CodeFile.objects.create(
            project=self.project, filename="x.py", language="python",
        )
        code_file.set_source("print(1)")
        for url in (f"/api/v1/files/{code_file.id}/",
                    f"/api/v1/files/{code_file.id}/source/",
                    f"/api/v1/files/{code_file.id}/analyze/"):
            with self.subTest(url=url):
                resp = self.anon.get(url) if not url.endswith("analyze/") \
                    else self.anon.post(url)
                self.assertEqual(resp.status_code, 401)

    def test_other_user_cannot_read_or_trigger(self):
        from django.contrib.auth import get_user_model
        from core.models import CodeFile

        stranger = get_user_model().objects.create_user(
            username="mallory", email="m@example.com", password="Str0ngPass!x9",
        )
        other = Client()
        other.force_login(stranger)

        code_file = CodeFile.objects.create(
            project=self.project, filename="x.py", language="python",
        )
        code_file.set_source("print(1)")
        self.assertEqual(other.get(f"/api/v1/files/{code_file.id}/").status_code, 404)
        self.assertEqual(
            other.get(f"/api/v1/files/{code_file.id}/source/").status_code, 404,
        )
        self.assertEqual(
            other.post(f"/api/v1/files/{code_file.id}/analyze/").status_code, 404,
        )


class HealthReportsAnalyzerAvailability(ReviewFlowBase):
    """The review page's 'compiler diagnostics unavailable' note depends on
    this flag being present and honest."""

    def test_health_exposes_microservices_enabled_flag(self):
        data = json.loads(self.anon.get("/api/v1/health/").content)
        self.assertIn("microservices_enabled", data)
        self.assertIsInstance(data["microservices_enabled"], bool)

    def test_health_stays_public(self):
        self.assertEqual(self.anon.get("/api/v1/health/").status_code, 200)

    def test_services_probe_is_opt_in(self):
        default = json.loads(self.anon.get("/api/v1/health/").content)
        self.assertNotIn("microservices", default)
