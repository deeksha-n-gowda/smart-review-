"""
tests/test_reliability.py — Bulk upload & failure-handling regressions
======================================================================
Covers the reliability fixes:
  * Bulk uploads enforce count and total-byte caps (settings-driven) and
    are rejected with 413 BEFORE any work is done.
  * Partial failures are reported honestly: 201 = all good, 207 = partial,
    400 = nothing succeeded; per-file errors name the offending file.
  * A per-file analysis failure is surfaced in the payload
    (analysis_failed count + per-file status), never hidden.
  * Single-file size limit still enforced (400).
  * Trigger-analysis reports 500 with the real error when analysis fails
    instead of claiming success.
"""

import io
import json
from unittest import mock

from django.conf import settings
from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings

from core.models import Project, ReviewStatus


CLEAN_PY = "def add(a, b):\n    return a + b\n"


def _file(name, content):
    buf = io.BytesIO(content.encode() if isinstance(content, str) else content)
    buf.name = name
    return buf


class ReliabilityBase(TestCase):

    def setUp(self):
        self.user = User.objects.create_user("rely", password="Str0ngPass!x9")
        self.client = Client()
        self.client.force_login(self.user)
        self.project = Project.objects.create(owner=self.user, name="Reliability")
        self.url = f"/api/v1/projects/{self.project.id}/bulk-upload/"

    def post_files(self, files, url=None):
        return self.client.post(url or self.url, {"files": files})


class TestBulkCaps(ReliabilityBase):

    def test_too_many_files_rejected_413(self):
        max_n = settings.MAX_BULK_FILE_COUNT
        files = [_file(f"f{i}.py", CLEAN_PY) for i in range(max_n + 1)]
        with override_settings(MAX_BULK_FILE_COUNT=3):
            resp = self.post_files([_file(f"f{i}.py", CLEAN_PY) for i in range(4)])
        self.assertEqual(resp.status_code, 413)
        self.assertIn("Too many files", json.loads(resp.content)["detail"])
        # Nothing was created
        self.assertEqual(self.project.code_files.count(), 0)

    def test_total_bytes_cap_rejected_413(self):
        big = "x = 1\n" * 500  # ~3 KB
        with override_settings(MAX_BULK_TOTAL_BYTES=100):
            resp = self.post_files([_file("a.py", big), _file("b.py", big)])
        self.assertEqual(resp.status_code, 413)
        self.assertIn("too large", json.loads(resp.content)["detail"].lower())
        self.assertEqual(self.project.code_files.count(), 0)

    def test_within_caps_succeeds(self):
        with override_settings(MAX_BULK_FILE_COUNT=5, MAX_BULK_TOTAL_BYTES=10_000):
            resp = self.post_files([_file("a.py", CLEAN_PY), _file("b.py", CLEAN_PY)])
        self.assertEqual(resp.status_code, 201)
        body = json.loads(resp.content)
        self.assertEqual(body["total_created"], 2)
        self.assertEqual(body["analysis_failed"], 0)


class TestBulkPartialFailure(ReliabilityBase):

    def test_mixed_batch_reports_207_and_names_errors(self):
        """One good file + one bad extension must be 207 with the file named."""
        resp = self.post_files([
            _file("good.py", CLEAN_PY),
            _file("bad.md", "# not code"),
        ])
        self.assertEqual(resp.status_code, 207)
        body = json.loads(resp.content)
        self.assertEqual(body["total_created"], 1)
        self.assertEqual(body["total_errors"], 1)
        self.assertIn("bad.md", body["errors"][0]["filename"])

    def test_all_bad_returns_400(self):
        resp = self.post_files([_file("a.md", "x"), _file("b.md", "y")])
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(json.loads(resp.content)["total_created"], 0)

    def test_analysis_failure_is_counted_not_hidden(self):
        """A file whose analysis crashes is created with status=failed AND
        counted in analysis_failed; the batch reports 207, not 201."""
        with mock.patch("api.views.run_analysis", return_value=False):
            resp = self.post_files([_file("a.py", CLEAN_PY)])
        body = json.loads(resp.content)
        self.assertEqual(resp.status_code, 207)
        self.assertEqual(body["analysis_failed"], 1)
        stored = self.project.code_files.get(filename="a.py")
        self.assertEqual(stored.status, ReviewStatus.FAILED)


class TestSingleUploadLimits(ReliabilityBase):

    def test_oversized_single_file_rejected(self):
        url = f"/api/v1/projects/{self.project.id}/upload/"
        blob = b"x" * (settings.MAX_CODE_FILE_SIZE_BYTES + 1)
        resp = self.client.post(url, {"file": _file("huge.py", blob)})
        self.assertEqual(resp.status_code, 400)

    def test_upload_response_reports_failed_analysis(self):
        """If analysis throws, the stored file says so; no fake success."""
        with mock.patch(
            "api.views.run_analysis",
            side_effect=lambda cf, src, lang: cf.mark_failed("boom") or False,
        ):
            url = f"/api/v1/projects/{self.project.id}/upload/"
            resp = self.client.post(url, {"file": _file("a.py", CLEAN_PY)})
        body = json.loads(resp.content)
        self.assertEqual(resp.status_code, 201)   # file record was created…
        self.assertEqual(body["status"], "failed")  # …and says it failed
        self.assertIn("boom", body["error_message"])


class TestTriggerAnalysisHonesty(ReliabilityBase):

    def test_failed_reanalysis_returns_500_with_error(self):
        from core.models import CodeFile
        f = CodeFile(project=self.project, filename="c.py", language="python")
        f.set_source(CLEAN_PY)

        with mock.patch("api.views.run_analysis", return_value=False):
            resp = self.client.post(f"/api/v1/files/{f.id}/analyze/")
        self.assertEqual(resp.status_code, 500)
        body = json.loads(resp.content)
        self.assertIn("FAILED", body["message"])

    def test_successful_reanalysis_returns_200(self):
        from core.models import CodeFile
        f = CodeFile(project=self.project, filename="d.py", language="python")
        f.set_source(CLEAN_PY)
        resp = self.client.post(f"/api/v1/files/{f.id}/analyze/")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(json.loads(resp.content)["status"], "complete")
