"""
tests/test_ai_real_inference.py — GENUINE inference (not mocked)
=================================================================

This is the one test that really talks to the local Ollama server and
the configured model (qwen3:8b by default). It is skipped — not faked —
when the server or model is unavailable, so CI (which has no model)
stays green while a local run still proves real inference end-to-end.

Marker: ``genuine_inference`` (registered in pytest.ini).
Run it with:  pytest -m genuine_inference tests/test_ai_real_inference.py
"""

import json
import socket

import pytest

from ai.config import get_config
from ai.review import run_ai_review


def _ollama_reachable(host: str, port: int, timeout: float = 1.5) -> bool:
    """Cheap TCP probe — avoids hanging a test suite on a dead server."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _server_up() -> bool:
    try:
        cfg = get_config()
    except Exception:
        return False
    from urllib.parse import urlparse
    parsed = urlparse(cfg.base_url)
    return _ollama_reachable(parsed.hostname or "127.0.0.1", parsed.port or 11434)


pytestmark = [
    pytest.mark.genuine_inference,
    pytest.mark.skipif(
        not _server_up(),
        reason="Ollama is not reachable — genuine inference unavailable here",
    ),
]


VULNERABLE_SOURCE = """\
import hashlib
import os

def make_hash(password: str) -> str:
    # weak, broken hash
    return hashlib.md5(password.encode()).hexdigest()

def run(cmd: str) -> None:
    os.system("ls " + cmd)
"""


class TestGenuineInference:

    def test_real_model_review_returns_valid_structure(self):
        """One real end-to-end inference against the local model."""
        cfg = get_config()
        result = run_ai_review(
            language="python",
            source=VULNERABLE_SOURCE,
            filename="vulnerable.py",
        )

        # Structural guarantees (same contract the API relies on)
        assert result.status == "ok"
        assert result.model == cfg.model
        assert result.provider == cfg.provider
        assert result.duration_ms > 0
        assert isinstance(result.findings, list)
        assert result.source_truncated is False

        required = {
            "language", "title", "description", "severity", "evidence",
            "suggested_correction", "line_start", "line_end", "confidence",
            "uncertainty", "engine_source",
        }
        for finding in result.findings:
            assert required.issubset(finding), finding
            assert finding["engine_source"] == "ai"
            assert finding["severity"] in {
                "critical", "high", "medium", "low", "info",
            }
            if finding["line_start"] is not None:
                assert 1 <= finding["line_start"] <= (
                    VULNERABLE_SOURCE.count("\n") + 1
                )

        # Round-trip: the payload must be JSON-serialisable for storage
        assert json.loads(json.dumps(result.as_dict()))

    def test_real_model_reports_something_for_clearly_bad_code(self):
        """A file with two textbook vulnerabilities should not review clean."""
        result = run_ai_review(
            language="python",
            source=VULNERABLE_SOURCE,
            filename="vulnerable.py",
        )
        # Not asserting a specific rule fired (models are non-deterministic),
        # but a silent [] on os.system + md5 would be a bad sign.
        assert len(result.findings) >= 1, (
            "The model returned no findings for code containing "
            "os.system(...) and hashlib.md5 — check the prompt/model."
        )
