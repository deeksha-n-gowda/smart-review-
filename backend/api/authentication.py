"""
api/authentication.py — Session authentication with a proper 401
================================================================
DRF's built-in SessionAuthentication returns no ``WWW-Authenticate``
header, so DRF falls back to **403** for unauthenticated requests.
Clients then cannot tell "log in first" (401) apart from "you may never
access this" (403).

This subclass advertises a non-challenging ``Session`` realm. Browsers
only auto-prompt for ``Basic``/``Digest`` realms, so no native login
dialog appears; API clients just receive an honest 401.

CSRF behaviour is unchanged from DRF's SessionAuthentication: unsafe
methods from an authenticated session must carry the ``X-CSRFToken``
header matching the ``csrftoken`` cookie.
"""

from rest_framework.authentication import SessionAuthentication as DRFSessionAuthentication


class SessionAuthentication(DRFSessionAuthentication):
    """DRF SessionAuthentication that lets DRF return 401 (not 403)."""

    def authenticate_header(self, request):
        return 'Session realm="api"'
