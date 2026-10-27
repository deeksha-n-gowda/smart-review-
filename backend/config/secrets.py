"""
config/secrets.py — Strict secret loading & validation
======================================================
Single place that resolves SECRET_KEY and AES_SECRET_KEY from the
environment. There are **no insecure fallbacks**: a missing, empty,
placeholder, or previously-leaked value raises ``ImproperlyConfigured``
with actionable instructions, so a misconfigured deployment refuses to
boot instead of silently running with a guessable key.

Values that are rejected outright
---------------------------------
1. Missing / empty values.
2. Strings that look like placeholders ("change-this", "your-...",
   "example", "insecure", ...).
3. The exact values that used to be hard-coded in settings.py /
   .env.example and were therefore published in the public git history.
   Those keys must be treated as compromised forever.
4. AES keys that are not valid base64, or do not decode to exactly
   32 bytes (AES-256).

Usage (from config/settings.py)::

    from config.secrets import require_secret, load_aes_key

    SECRET_KEY = require_secret("SECRET_KEY", hint=SECRET_KEY_HINT)
    AES_SECRET_KEY_BYTES = load_aes_key(os.environ.get("AES_SECRET_KEY"))
"""

import base64
import binascii
import os

from django.core.exceptions import ImproperlyConfigured

# ---------------------------------------------------------------------------
# Values that were ever committed to the repository. They are public
# knowledge (git history) and must never be used again.
# ---------------------------------------------------------------------------
LEAKED_SECRETS = frozenset(
    {
        # Old settings.py fallback for SECRET_KEY
        "django-insecure-change-this-in-production",
        # Old settings.py fallback + .env.example value for AES_SECRET_KEY
        "gV9r02DLBMHdCLyfZNeRqKc7sAMA5hmkkdKYKqCy8R8=",
        # Common template placeholders (defence in depth)
        "change-this-in-production",
        "changeme",
        "secret",
    }
)

# Substrings that mark a value as a placeholder rather than a real secret.
_PLACEHOLDER_MARKERS = (
    "change-this",
    "change_me",
    "changeme",
    "your-",
    "your_",
    "example",
    "placeholder",
    "insecure",
    "<",
    ">",
)

GENERATE_AES_HINT = (
    'Generate one with:\n'
    '    python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"\n'
    'then set AES_SECRET_KEY in your .env (local) / Render Dashboard → Env (production).\n'
    'NOTE: if this value was ever committed or shared, rotate it — old ciphertext\n'
    'must be re-encrypted with the new key.'
)

SECRET_KEY_HINT = (
    'Generate one with:\n'
    '    python -c "import django; from django.core.management.utils import '
    'get_random_secret_key; print(get_random_secret_key())"\n'
    'then set SECRET_KEY in your .env (local) / Render Dashboard → Env (production).'
)


def _looks_like_placeholder(value: str) -> bool:
    lowered = value.lower()
    return any(marker in lowered for marker in _PLACEHOLDER_MARKERS)


def require_secret(name: str, value: str | None, hint: str) -> str:
    """
    Return a usable secret or raise ImproperlyConfigured.

    Args:
        name: Environment variable name (for the error message).
        value: Raw value from the environment (may be None/empty).
        hint: Multi-line instructions appended to the error message.

    Raises:
        ImproperlyConfigured: when the value is missing, empty, a known
            placeholder, or a value previously leaked in the repository.
    """
    raw = "" if value is None else value.strip()

    if not raw:
        raise ImproperlyConfigured(
            f"Required secret '{name}' is not set.\n{hint}"
        )
    if raw in LEAKED_SECRETS or _looks_like_placeholder(raw):
        raise ImproperlyConfigured(
            f"Required secret '{name}' is set to an insecure placeholder or a "
            f"value that was previously committed to the repository "
            f"(and must therefore be treated as compromised).\n{hint}"
        )
    return raw


def load_aes_key(raw: str | None, name: str = "AES_SECRET_KEY") -> bytes:
    """
    Validate and decode the AES-256 key.

    Args:
        raw: Base64-encoded key from the environment.
        name: Environment variable name (for the error message).

    Returns:
        Exactly 32 bytes.

    Raises:
        ImproperlyConfigured: when missing, not base64, not 32 bytes,
            or a previously-leaked value.
    """
    value = require_secret(name, raw, GENERATE_AES_HINT)

    try:
        key = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ImproperlyConfigured(
            f"'{name}' is not valid base64 ({exc}).\n{GENERATE_AES_HINT}"
        ) from exc

    if len(key) != 32:
        raise ImproperlyConfigured(
            f"'{name}' decodes to {len(key)} bytes; AES-256 requires exactly "
            f"32 bytes (256 bits).\n{GENERATE_AES_HINT}"
        )
    return key


def redact(value: str | None) -> str:
    """Log-safe rendering of a secret (never returns the value)."""
    if not value:
        return "<unset>"
    return f"<set, {len(value)} chars>"
