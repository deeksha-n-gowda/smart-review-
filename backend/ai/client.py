"""
ai/client.py — HTTP transport to the local inference server
=============================================================

Uses the ``requests`` library that is already a project dependency.
There are no API keys: the default provider is a local Ollama server.

Failure mapping (each becomes an ``AiError`` subclass):

    connect/read timeout      → AiTimeout
    connection refused/reset  → AiUnavailable
    non-200 response          → AiUnavailable (status only, no body dump)
    response is not JSON      → AiProtocolError
    empty/absent ``response`` → AiProtocolError

Source code is passed only in the request body to the configured
endpoint; it is never logged.
"""

import logging
from typing import Optional

import requests

from .config import AiConfig, get_config
from .exceptions import (
    AiProtocolError,
    AiTimeout,
    AiUnavailable,
)

logger = logging.getLogger(__name__)

# Body of an error is never logged or returned: it could contain echoed
# prompt text (i.e. user source code).
_MAX_BODY_CHARS = 200


class OllamaClient:
    """Minimal, timeout-bounded client for Ollama's /api/generate."""

    def __init__(self, config: Optional[AiConfig] = None):
        self.config = config or get_config()

    # ------------------------------------------------------------------
    def generate(self, prompt: str) -> str:
        """Send one prompt and return the raw model text.

        Raises:
            AiTimeout | AiUnavailable | AiProtocolError
        """
        cfg = self.config
        url = f"{cfg.base_url}/api/generate"
        payload = {
            "model": cfg.model,
            "prompt": prompt,
            "stream": False,
            "think": cfg.think,
            "options": {
                "temperature": cfg.temperature,
                "num_predict": cfg.max_tokens,
            },
        }

        try:
            resp = requests.post(
                url,
                json=payload,
                timeout=(cfg.connect_timeout_seconds, cfg.timeout_seconds),
                headers={"Content-Type": "application/json"},
            )
        except requests.exceptions.ConnectTimeout:
            raise AiTimeout(
                f"Could not reach the AI provider at {cfg.base_url} "
                f"within {cfg.connect_timeout_seconds:.0f}s."
            ) from None
        except requests.exceptions.ReadTimeout:
            raise AiTimeout(
                f"The AI provider did not finish within "
                f"{cfg.timeout_seconds:.0f}s."
            ) from None
        except requests.exceptions.Timeout:
            raise AiTimeout(
                f"The AI provider did not answer within {cfg.timeout_seconds:.0f}s."
            ) from None
        except requests.exceptions.ConnectionError:
            raise AiUnavailable(
                f"The AI provider at {cfg.base_url} is unreachable. "
                "Start it with: ollama serve (and pull the configured model)."
            ) from None
        except requests.exceptions.RequestException as err:
            # Deliberately omits the prompt/response bodies.
            raise AiUnavailable(
                f"AI provider request failed: {type(err).__name__}."
            ) from None

        if resp.status_code != 200:
            raise AiUnavailable(
                f"AI provider returned HTTP {resp.status_code} for {url}."
            )

        try:
            data = resp.json()
        except ValueError:
            raise AiProtocolError("AI provider returned a non-JSON body.") from None

        if not isinstance(data, dict):
            raise AiProtocolError("AI provider returned an unexpected JSON shape.")

        text = data.get("response")
        if not isinstance(text, str) or not text.strip():
            # Ollama reports model-side failures in `error`.
            if isinstance(data.get("error"), str) and data["error"].strip():
                raise AiUnavailable(
                    f"AI provider error: {data['error'][:_MAX_BODY_CHARS]}"
                )
            raise AiProtocolError("AI provider returned an empty response.")

        done_reason = data.get("done_reason")
        if done_reason == "length":
            logger.info(
                "AI response truncated at the token limit (%d tokens).",
                cfg.max_tokens,
            )

        return text
