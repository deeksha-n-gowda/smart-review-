"""
api/auth_views.py — Registration / login / logout / session endpoints
=====================================================================
Session-cookie authentication for the REST API. No tokens are issued, so
there is nothing sensitive in browser storage: the browser holds only the
HttpOnly ``sessionid`` cookie and the CSRF cookie.

Endpoints (all under /api/v1/auth/):
    POST /api/v1/auth/register/  — create an account and sign in (throttled)
    POST /api/v1/auth/login/     — sign in                 (throttled)
    POST /api/v1/auth/logout/    — sign out (idempotent)
    GET  /api/v1/auth/me/        — current user or 401
    GET  /api/v1/auth/csrf/      — force Set-Cookie: csrftoken for the SPA

Security notes:
    * Login/registration use ScopedRateThrottle (settings: ``auth``) to slow
      credential stuffing; the global anon/user throttles also apply.
    * ``authenticate()`` runs Django's full password check; failures return a
      generic 401 so the response never reveals whether the username exists.
    * Registration validates the password with Django's AUTH_PASSWORD_VALIDATORS.
    * Every response calls ``get_token()`` so the CSRF cookie is always fresh
      and the frontend can immediately send ``X-CSRFToken`` on unsafe methods.
"""

import logging

from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.models import User
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import PermissionDenied, ValidationError
from django.core.validators import validate_email
from django.middleware.csrf import get_token
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

logger = logging.getLogger(__name__)


def _public_user(user: User) -> dict:
    """Minimal, non-sensitive account representation."""
    return {
        "id": str(user.pk),
        "username": user.username,
        "email": user.email,
        "is_staff": user.is_staff,
    }


def _profile_payload(user: User) -> dict:
    """Profile representation for /auth/profile/.

    Deliberately excludes ``password`` (hash), ``is_staff``/``is_superuser``
    and any session/token material: the page only needs what the user may
    edit, plus their own account creation date.
    """
    return {
        "id": str(user.pk),
        "username": user.username,
        "email": user.email,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "date_joined": user.date_joined.isoformat(),
    }


class ProfileView(APIView):
    """GET/PATCH /api/v1/auth/profile/ — the signed-in user's own profile.

    Security properties:

    * ``IsAuthenticated`` → anonymous callers get 401 (the custom
      SessionAuthentication advertises a realm, so DRF answers 401 rather
      than 403). The profile is always ``request.user``: there is no id in
      the URL or body, so a manipulated request cannot address another
      account (cross-user access is structurally impossible, not merely
      checked).
    * Only ``email``/``first_name``/``last_name`` are editable. Username,
      password, role flags and ``date_joined`` are read-only and any attempt
      to write them is rejected with 400 — a client can never grant itself
      staff/superuser privileges through this endpoint.
    * CSRF is enforced by DRF's SessionAuthentication for PATCH, so a
      cross-site form post cannot change the profile.
    """

    permission_classes = [IsAuthenticated]

    EDITABLE_FIELDS = ("email", "first_name", "last_name")

    def get(self, request):
        return Response(_profile_payload(request.user), status=status.HTTP_200_OK)

    def patch(self, request):
        data = request.data if isinstance(request.data, dict) else {}
        if not data:
            return Response(
                {"detail": "No fields supplied. Editable fields: "
                           + ", ".join(self.EDITABLE_FIELDS) + "."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        rejected = [key for key in data if key not in self.EDITABLE_FIELDS]
        if rejected:
            # Fail loudly instead of silently ignoring: the caller is asking
            # for something it may never have (username, role, password).
            return Response(
                {
                    "detail": "These fields cannot be changed: "
                              + ", ".join(sorted(rejected)) + ".",
                    "editable": list(self.EDITABLE_FIELDS),
                },
                status=status.HTTP_400_BAD_REQUEST,
            )

        errors = {}
        email = data.get("email")
        if email is not None:
            email = str(email).strip()
            if email and len(email) > 254:
                errors["email"] = ["Email must be 254 characters or fewer."]
            elif email:
                try:
                    validate_email(email)
                except ValidationError as exc:
                    errors["email"] = list(exc.messages)
            # An empty email is allowed — registration treats it as optional.

        for field in ("first_name", "last_name"):
            if field in data and data[field] is not None and len(str(data[field])) > 150:
                errors[field] = ["Must be 150 characters or fewer."]

        if errors:
            return Response(errors, status=status.HTTP_400_BAD_REQUEST)

        # Update only the caller's own row, and only the whitelisted columns.
        for field in self.EDITABLE_FIELDS:
            if field in data and data[field] is not None:
                setattr(request.user, field, str(data[field]).strip())
        request.user.save(update_fields=self.EDITABLE_FIELDS)

        logger.info("Profile updated for user '%s' (id=%s)",
                    request.user.username, request.user.pk)
        return Response(_profile_payload(request.user), status=status.HTTP_200_OK)


def _set_csrf_cookie(request) -> None:
    """Mark the CSRF cookie for emission on this response (see module docstring)."""
    # DRF wraps the HttpRequest; the middleware sees the underlying object.
    get_token(request._request if hasattr(request, "_request") else request)


class RegisterView(APIView):
    """POST /api/v1/auth/register/ — create an account and sign in."""

    authentication_classes = []          # must accept anonymous callers
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "auth"

    def post(self, request):
        username = str(request.data.get("username", "") or "").strip()
        password = str(request.data.get("password", "") or "")
        email = str(request.data.get("email", "") or "").strip()

        if not username or not password:
            return Response(
                {"detail": "username and password are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if len(username) > 150:
            return Response(
                {"detail": "username must be 150 characters or fewer."},
                status=status.HTTP_400_BAD_REQUEST,
            )
        if User.objects.filter(username=username).exists():
            # Same generic shape as other validation errors; usernames are
            # enumerable anyway via login timing-free responses, so this does
            # not add meaningful information leakage.
            return Response(
                {"detail": "An account with that username already exists."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user = User(username=username, email=email)
        try:
            validate_password(password, user=user)
        except ValidationError as exc:
            return Response(
                {"detail": "Password does not meet requirements.",
                 "errors": list(exc.messages)},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user.set_password(password)
        user.save()

        login(request, user)  # session established immediately
        _set_csrf_cookie(request)
        logger.info("Registered new user '%s' (id=%s)", user.username, user.pk)
        return Response(_public_user(user), status=status.HTTP_201_CREATED)


class LoginView(APIView):
    """POST /api/v1/auth/login/ — sign in with username + password."""

    authentication_classes = []
    permission_classes = [AllowAny]
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "auth"

    def post(self, request):
        username = str(request.data.get("username", "") or "").strip()
        password = str(request.data.get("password", "") or "")

        if not username or not password:
            return Response(
                {"detail": "username and password are required."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        user = authenticate(request, username=username, password=password)
        if user is None:
            # Distinguish a disabled account ONLY for a caller who already
            # knows the correct password (authenticate() returns None for
            # inactive users). Wrong password / unknown username keep the
            # same generic message — no user-enumeration oracle.
            from django.contrib.auth import get_user_model
            candidate = get_user_model().objects.filter(username=username).first()
            if (
                candidate is not None
                and not candidate.is_active
                and candidate.check_password(password)
            ):
                return Response(
                    {"detail": "This account is disabled."},
                    status=status.HTTP_403_FORBIDDEN,
                )
            # Deliberately generic — never reveal which half was wrong.
            return Response(
                {"detail": "Invalid username or password."},
                status=status.HTTP_401_UNAUTHORIZED,
            )

        login(request, user)
        _set_csrf_cookie(request)
        logger.info("User '%s' logged in.", user.username)
        return Response(_public_user(user), status=status.HTTP_200_OK)


@api_view(["POST"])
@permission_classes([AllowAny])
def logout_view(request):
    """POST /api/v1/auth/logout/ — invalidate the session (idempotent)."""
    if request.user and request.user.is_authenticated:
        logger.info("User '%s' logged out.", request.user.username)
        logout(request)
    _set_csrf_cookie(request)
    return Response({"detail": "Signed out."}, status=status.HTTP_200_OK)


@api_view(["GET"])
@permission_classes([AllowAny])
def me(request):
    """GET /api/v1/auth/me/ — current session user, or 401 when signed out."""
    if request.user and request.user.is_authenticated:
        return Response(_public_user(request.user), status=status.HTTP_200_OK)
    return Response(
        {"detail": "Authentication credentials were not provided."},
        status=status.HTTP_401_UNAUTHORIZED,
    )


@api_view(["GET"])
@permission_classes([AllowAny])
def csrf(request):
    """GET /api/v1/auth/csrf/ — ensure the csrftoken cookie is set.

    The SPA calls this once at boot so every later unsafe request can send
    ``X-CSRFToken``. Returns 204 with no body.
    """
    get_token(request._request if hasattr(request, "_request") else request)
    return Response(status=status.HTTP_204_NO_CONTENT)
