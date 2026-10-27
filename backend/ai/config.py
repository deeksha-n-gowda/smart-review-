"""
ai/config.py — Configuration for the AI review engine
======================================================

All values come from Django settings (which read the environment). There
are no secrets here: the default provider is a local Ollama server that
needs no credentials. Nothing is ever sent to a browser.

Privacy guard
-------------
``AI_ALLOW_REMOTE=false`` (the default) refuses to send source code to
anything but a loopback endpoint, so a typo in AI_BASE_URL cannot quietly
exfiltrate a user's code to a third party.
"""

from dataclasses import dataclass
from urllib.parse import urlparse

from django.conf import settings

from .exceptions import AiConfigError, AiDisabled

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "[::1]"}


@dataclass(frozen=True)
class AiConfig:
    enabled: bool
    provider: str
    base_url: str
    model: str
    allow_remote: bool
    connect_timeout_seconds: float
    timeout_seconds: float
    max_source_chars: int
    max_tokens: int
    max_findings: int
    think: bool
    temperature: float

    @property
    def is_loopback(self) -> bool:
        host = (urlparse(self.base_url).hostname or "").lower()
        return host in LOOPBACK_HOSTS


def _flag(name: str, default: bool) -> bool:
    raw = getattr(settings, name, None)
    if raw is None:
        return default
    if isinstance(raw, bool):
        return raw
    return str(raw).strip().lower() in ("true", "1", "yes", "on")


def get_config() -> AiConfig:
    """Build the effective configuration, validating the risky parts.

    Raises:
        AiDisabled:   AI review is switched off.
        AiConfigError: unusable configuration (bad URL, missing model).
    """
    cfg = AiConfig(
        enabled=_flag("AI_ENABLED", True),
        provider=str(getattr(settings, "AI_PROVIDER", "ollama")).strip() or "ollama",
        base_url=str(
            getattr(settings, "AI_BASE_URL", "http://127.0.0.1:11434")
        ).strip().rstrip("/"),
        model=str(getattr(settings, "AI_MODEL", "")).strip(),
        allow_remote=_flag("AI_ALLOW_REMOTE", False),
        connect_timeout_seconds=float(
            getattr(settings, "AI_CONNECT_TIMEOUT_SECONDS", 5)
        ),
        timeout_seconds=float(getattr(settings, "AI_TIMEOUT_SECONDS", 120)),
        max_source_chars=int(getattr(settings, "AI_MAX_SOURCE_CHARS", 20000)),
        max_tokens=int(getattr(settings, "AI_MAX_TOKENS", 1200)),
        max_findings=int(getattr(settings, "AI_MAX_FINDINGS", 25)),
        think=_flag("AI_THINK", False),
        temperature=float(getattr(settings, "AI_TEMPERATURE", 0.1)),
    )

    if not cfg.enabled:
        raise AiDisabled("AI review is disabled (AI_ENABLED=false).")

    if cfg.provider.lower() != "ollama":
        raise AiConfigError(
            f"Unsupported AI_PROVIDER '{cfg.provider}' — only 'ollama' is implemented."
        )

    parsed = urlparse(cfg.base_url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise AiConfigError(
            "AI_BASE_URL must be an absolute http(s) URL, "
            "e.g. http://127.0.0.1:11434"
        )

    if not cfg.is_loopback and not cfg.allow_remote:
        # Privacy: never transmit source code off-machine without an
        # explicit, deliberate opt-in.
        raise AiConfigError(
            f"AI_BASE_URL host '{parsed.hostname}' is not loopback. "
            "Set AI_ALLOW_REMOTE=true to explicitly allow sending source "
            "code to a remote provider, or point AI_BASE_URL at a local "
            "Ollama instance (default http://127.0.0.1:11434)."
        )

    if not cfg.model:
        raise AiConfigError("AI_MODEL is not set (e.g. AI_MODEL=qwen3:8b).")

    if cfg.timeout_seconds <= 0 or cfg.connect_timeout_seconds <= 0:
        raise AiConfigError("AI timeouts must be positive numbers of seconds.")

    if cfg.max_source_chars < 500:
        raise AiConfigError("AI_MAX_SOURCE_CHARS must be at least 500.")

    return cfg
