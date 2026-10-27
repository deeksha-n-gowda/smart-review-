"""
ai/exceptions.py — Error hierarchy for the AI review engine
============================================================

Every failure mode maps to one class so the API layer can translate it
into an honest HTTP response (400/502/503/504) without ever inventing
findings. All messages are safe to show to the caller: they never include
source code, credentials, or provider internals beyond host/port.
"""


class AiError(Exception):
    """Base class for every AI-engine failure."""


class AiDisabled(AiError):
    """AI review is switched off (AI_ENABLED=false) — not an error condition."""


class AiConfigError(AiError):
    """Configuration is unusable (bad URL scheme, missing model name, …)."""


class AiUnavailable(AiError):
    """The provider could not be reached or answered with an error status."""


class AiTimeout(AiError):
    """The provider did not answer within the configured timeout."""


class AiProtocolError(AiError):
    """The provider answered, but not in a form we can interpret (bad JSON,
    missing fields, empty response)."""


class AiResponseInvalid(AiError):
    """The model produced JSON, but no usable findings could be extracted
    from it (every item failed validation)."""
