"""
ai — Real AI code-review engine (local Ollama inference)
=========================================================

This package is deliberately separate from Django views and from the
rule-based analyzers in ``ml/``:

    ai/client.py   HTTP transport to the local inference server (no creds)
    ai/config.py   settings/env driven configuration
    ai/schema.py   strict validation of model output into structured findings
    ai/review.py   prompt construction + orchestration of one review
    ai/merge.py    correlation of static findings with AI findings

Nothing here fabricates results: when the provider is unreachable, times
out, or returns unusable output, an ``AiError`` subclass is raised and the
caller reports the failure instead of showing invented findings.

Source code leaves the process only when a review is explicitly requested,
and only to the configured provider endpoint (loopback by default — see
``config.AI_ALLOW_REMOTE``).
"""

from .exceptions import (               # noqa: F401
    AiError,
    AiDisabled,
    AiConfigError,
    AiUnavailable,
    AiTimeout,
    AiProtocolError,
    AiResponseInvalid,
)
from .review import run_ai_review, AiReviewResult   # noqa: F401
from .schema import parse_findings                  # noqa: F401
from .merge import correlate                        # noqa: F401
