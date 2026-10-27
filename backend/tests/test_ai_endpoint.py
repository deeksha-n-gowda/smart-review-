"""
tests/test_ai_endpoint.py — AI review REST endpoint (MOCKED model)
===================================================================

The model call is always mocked here (labelled MOCKED); a genuine
inference test lives in tests/test_ai_real_inference.py.

Covers:
  * Authentication: 401 without a session (both verbs)
  * Isolation: another user's file UUID → 404, identical to missing
  * Success: structured findings stored on AIReview (never as
    Vulnerability rows), engine labels applied, merge counts returned
  * Failure honesty: provider down → 503, timeout → 504, unusable
    output → 502, disabled → 400 — in every case status='failed' and
    NO fabricated findings
  * GET: 404 before a review exists, 200 after
  * Throttle scope is configured (10/min in production)
"""

import json
from unittest import mock

from django.contrib.auth.models import User
from django.test import Client, TestCase, override_settings

from ai.review import AiReviewResult
from core.models import AIReview, Project, CodeFile, ReviewStatus, Vulnerability


SNIPPET = "import hashlib\n\ndef hash_it(p):\n    return hashlib.md5(p.encode()).hexdigest()\n"


def _result(findings=None, **overrides):
    defaults = dict(
        status="ok", provider="ollama", model="qwen3:8b",
        findings=findings if findings is not None else [],
        duration_ms=1234, source_truncated=False, source_chars=42,
        rejected_items=0, raw_items=len(findings or []),
    )
    defaults.update(overrides)
    return AiReviewResult(**defaults)


class AiEndpointBase(TestCase):

    def setUp(self):
        self.alice = User.objects.create_user(
            "alice", email="alice@example.com", password="Str0ngPass!x9",
        )
        self.bob = User.objects.create_user(
            "bob", email="bob@example.com", password="Str0ngPass!x9",
        )
        self.project = Project.objects.create(owner=self.alice, name="Alice P")
        self.code_file = CodeFile.objects.create(
            project=self.project, filename="hash.py", language="python",
            status=ReviewStatus.COMPLETE,
        )
        self.code_file.set_source(SNIPPET)

        # A static finding the AI review will corroborate…
        self.vuln_match = Vulnerability.objects.create(
            code_file=self.code_file, line_start=4,
            title="MD5 used for password hashing",
            description="md5 is broken.", severity="high",
        )
        # …and one it will not.
        self.vuln_other = Vulnerability.objects.create(
            code_file=self.code_file, line_start=1,
            title="Module docstring missing",
            description="Style.", severity="low",
        )

        self.url = f"/api/v1/files/{self.code_file.id}/ai-review/"
        self.anon = Client()
        self.alice_client = Client()
        self.alice_client.force_login(self.alice)
        self.bob_client = Client()
        self.bob_client.force_login(self.bob)

    @staticmethod
    def json(resp):
        return json.loads(resp.content)

    def _mock_run(self, result=None, error=None):
        """Patch the package-level entry point the view imports."""
        if error is not None:
            patcher = mock.patch("ai.run_ai_review", side_effect=error)
        else:
            patcher = mock.patch("ai.run_ai_review", return_value=result)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _run(self, findings=None):
        """Run a mocked successful review with one corroborated + one novel finding."""
        if findings is None:
            findings = [
                {
                    "language": "python",
                    "title": "MD5 used for password hashing",
                    "description": "MD5 is not collision resistant.",
                    "severity": "high",
                    "evidence": "hashlib.md5(p.encode()).hexdigest()",
                    "suggested_correction": "Use hashlib.sha256 or better.",
                    "line_start": 4, "line_end": None,
                    "confidence": 0.85, "uncertainty": "",
                    "engine_source": "ai",
                },
                {
                    "language": "python",
                    "title": "Missing input length validation",
                    "description": "User input is unbounded.",
                    "severity": "medium",
                    "evidence": "def hash_it(p):",
                    "suggested_correction": "Bound the input length.",
                    "line_start": None, "line_end": None,
                    "confidence": 0.4, "uncertainty": "May be out of scope.",
                    "engine_source": "ai",
                },
            ]
        self._mock_run(result=_result(findings=findings))
        return self.alice_client.post(self.url)


class TestAuthenticationAndIsolation(AiEndpointBase):

    def test_anonymous_post_401(self):
        self.assertEqual(self.anon.post(self.url).status_code, 401)

    def test_anonymous_get_401(self):
        self.assertEqual(self.anon.get(self.url).status_code, 401)

    def test_bob_cannot_run_ai_review_on_alice_file(self):
        resp = self.bob_client.post(self.url)
        self.assertEqual(resp.status_code, 404)
        self.assertFalse(AIReview.objects.exists())

    def test_bob_cannot_read_alice_ai_review(self):
        AIReview.objects.create(
            code_file=self.code_file, status=AIReview.Status.COMPLETE,
            findings=[{"title": "secret finding"}],
        )
        resp = self.bob_client.get(self.url)
        self.assertEqual(resp.status_code, 404)
        self.assertNotIn("secret finding", resp.content.decode())

    def test_foreign_uuid_indistinguishable_from_missing(self):
        """Anti-enumeration: foreign and missing must be byte-identical."""
        foreign = self.bob_client.post(self.url)
        missing = self.bob_client.post(
            "/api/v1/files/00000000-0000-0000-0000-000000000000/ai-review/",
        )
        self.assertEqual(foreign.status_code, missing.status_code)
        self.assertEqual(foreign.content, missing.content)


class TestSuccessfulReview(AiEndpointBase):

    def test_success_returns_200_with_structured_payload(self):
        resp = self._run()
        self.assertEqual(resp.status_code, 200)
        data = self.json(resp)
        self.assertEqual(data["status"], "complete")
        self.assertEqual(data["model"], "qwen3:8b")
        self.assertEqual(data["finding_count"], 2)
        self.assertEqual(data["duration_ms"], 1234)
        self.assertIn("merge", data)
        self.assertEqual(data["merge"]["counts"]["corroborated"], 1)

    def test_findings_are_stored_on_review_not_as_vulnerabilities(self):
        """Model output must never become a confirmed Vulnerability row."""
        before = self.code_file.vulnerabilities.count()
        self._run()
        self.assertEqual(self.code_file.vulnerabilities.count(), before)

        review = AIReview.objects.get(code_file=self.code_file)
        self.assertEqual(review.status, AIReview.Status.COMPLETE)
        self.assertEqual(len(review.findings), 2)
        self.assertTrue(
            all(f["engine_source"] == "ai" for f in review.findings),
        )

    def test_matching_static_finding_is_labelled_corroborated(self):
        self._run()
        self.vuln_match.refresh_from_db()
        self.vuln_other.refresh_from_db()
        self.assertEqual(self.vuln_match.engine_source, "corroborated")
        self.assertEqual(self.vuln_other.engine_source, "static")

    def test_owner_can_read_stored_review_after_run(self):
        self._run()
        resp = self.alice_client.get(self.url)
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(self.json(resp)["status"], "complete")

    def test_get_before_any_review_is_404(self):
        resp = self.alice_client.get(self.url)
        self.assertEqual(resp.status_code, 404)
        self.assertIn("No AI review", self.json(resp)["detail"])

    def test_engine_receives_this_files_language_and_source(self):
        """The endpoint must decrypt and pass *this* file to the engine."""
        with mock.patch("ai.run_ai_review", return_value=_result(findings=[])) as m:
            resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 200)
        kwargs = m.call_args.kwargs
        self.assertEqual(kwargs["language"], "python")
        self.assertEqual(kwargs["filename"], "hash.py")
        self.assertIn("hashlib", kwargs["source"])       # real decrypted source

    def test_failed_rerun_clears_stale_corroboration_labels(self):
        """A later review with no matches must remove old badges."""
        self._run()
        self.vuln_match.refresh_from_db()
        self.assertEqual(self.vuln_match.engine_source, "corroborated")

        self._mock_run(result=_result(findings=[]))
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 200)
        self.vuln_match.refresh_from_db()
        self.assertEqual(self.vuln_match.engine_source, "static")


class TestHonestFailures(AiEndpointBase):
    """Failures must be reported as failures — never as empty success."""

    def test_provider_down_returns_503_and_failed_status(self):
        from ai import AiUnavailable
        self._mock_run(error=AiUnavailable("provider unreachable"))
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 503)
        data = self.json(resp)
        self.assertEqual(data["status"], "failed")
        self.assertEqual(data["error_type"], "AiUnavailable")
        # No fabricated findings anywhere in the payload
        self.assertEqual(data["review"]["findings"], [])

        review = AIReview.objects.get(code_file=self.code_file)
        self.assertEqual(review.status, AIReview.Status.FAILED)
        self.assertIn("unreachable", review.error_message)

    def test_timeout_returns_504(self):
        from ai import AiTimeout
        self._mock_run(error=AiTimeout("too slow"))
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 504)
        self.assertEqual(self.json(resp)["status"], "failed")

    def test_unusable_model_output_returns_502(self):
        from ai import AiProtocolError
        self._mock_run(error=AiProtocolError("not JSON"))
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 502)
        self.assertEqual(self.json(resp)["status"], "failed")

    def test_all_items_invalid_returns_502(self):
        from ai import AiResponseInvalid
        self._mock_run(error=AiResponseInvalid("nothing usable"))
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 502)

    @override_settings(AI_ENABLED=False)
    def test_disabled_returns_400_without_calling_provider(self):
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(self.json(resp)["status"], "failed")
        self.assertEqual(self.json(resp)["error_type"], "AiDisabled")
        # The attempt is recorded honestly — and it produced nothing.
        review = AIReview.objects.get(code_file=self.code_file)
        self.assertEqual(review.status, AIReview.Status.FAILED)
        self.assertEqual(review.findings, [])

    def test_failure_preserves_previous_good_review(self):
        """A failed attempt must not wipe an earlier successful review."""
        self._run()
        self.assertEqual(
            AIReview.objects.get(code_file=self.code_file).status,
            AIReview.Status.COMPLETE,
        )

        from ai import AiUnavailable
        self._mock_run(error=AiUnavailable("down now"))
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 503)

        review = AIReview.objects.get(code_file=self.code_file)
        self.assertEqual(review.status, AIReview.Status.FAILED)
        self.assertEqual(len(review.findings), 2)      # earlier data kept

    def test_source_error_returns_500_not_fake_results(self):
        self.code_file.encrypted_source = b"corrupt"
        self.code_file.save(update_fields=["encrypted_source"])
        resp = self.alice_client.post(self.url)
        self.assertEqual(resp.status_code, 500)
        self.assertFalse(AIReview.objects.exists())


class TestThrottleConfiguration(AiEndpointBase):

    def test_endpoint_uses_dedicated_ai_scope(self):
        from api.views import AIReviewView
        self.assertEqual(AIReviewView.throttle_scope, "ai")

    def test_ai_scope_rate_is_configured(self):
        # Read the pristine module value: conftest.py raises every rate to
        # 10000/minute on the settings *wrapper* for test runs, so the
        # production default is only visible on the settings module itself.
        import config.settings as raw_settings
        rate = raw_settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["ai"]
        self.assertEqual(rate, "10/minute")

        # …and the effective (test) settings still expose a valid rate for
        # the scope the view declares.
        from django.conf import settings as live_settings
        effective = live_settings.REST_FRAMEWORK["DEFAULT_THROTTLE_RATES"]["ai"]
        self.assertTrue(effective.endswith("/minute"))
