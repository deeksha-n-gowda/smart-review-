"""
api/views.py — REST API Views
================================

This module exposes the public REST API for the Smart Review platform.

Endpoints are organized by resource and follow consistent patterns:
  • HTTP method verbs match REST conventions
  • All responses use DRF ``Response`` with appropriate status codes
  • Errors return a ``{"detail": "..."}`` payload
  • Rate limiting is applied via DRF throttles (configured in settings)
  • OpenAPI schema is generated automatically by ``drf-spectacular``

Endpoint Index
----------------
GET  /api/v1/health/                              Health check (with optional microservice probe)
GET  /api/v1/projects/                            List projects
POST /api/v1/projects/                            Create project
GET  /api/v1/projects/<uuid>/                     Project detail + file list
DEL  /api/v1/projects/<uuid>/                     Delete project
POST /api/v1/projects/<uuid>/upload/              Upload + encrypt + analyze a file
GET  /api/v1/files/<uuid>/                        File detail + vulnerability list
POST  /api/v1/files/<uuid>/analyze/               (Re-)trigger analysis
GET  /api/v1/files/<uuid>/source/                 Decrypted source code
GET  /api/v1/vulnerabilities/<uuid>/              Vulnerability detail
GET  /api/v1/vulnerabilities/<uuid>/explanation/  XAI explanation
"""

import time
import logging
from typing import Any, Dict

from django.conf import settings
from django.db import connection, transaction
from rest_framework import status
from rest_framework.decorators import api_view, permission_classes, throttle_classes
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from core.models import (
    Project, CodeFile, Vulnerability, Explanation, AIReview,
    ReviewStatus, ExplanationType,
)
from rest_framework.throttling import ScopedRateThrottle
from .serializers import (
    ProjectListSerializer, ProjectDetailSerializer, ProjectCreateSerializer,
    CodeFileDetailSerializer, FileUploadSerializer,
    VulnerabilityDetailSerializer, ExplanationSerializer, AIReviewSerializer,
)

logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Ownership helpers (authorisation)
# ---------------------------------------------------------------------------
#
# Every data endpoint resolves objects through ``request.user`` so one user
# can never read, modify, re-analyze, or delete another user's data.
# Cross-tenant lookups return **404** (not 403) so a valid UUID belonging to
# someone else is indistinguishable from a UUID that does not exist — this
# prevents ID enumeration through response-code probing.

def _owned_projects(request):
    """Projects owned by the requesting user (never anyone else's)."""
    return Project.objects.filter(owner=request.user)


def _get_owned_project(request, pk):
    """Return the user's project or None (404 semantics for the caller)."""
    return _owned_projects(request).filter(pk=pk).first()


def _get_owned_code_file(request, pk):
    """Return a CodeFile owned by the requesting user, or None."""
    return CodeFile.objects.filter(
        project__owner=request.user, pk=pk,
    ).select_related("project").first()


def _get_owned_vulnerability(request, pk):
    """Return a Vulnerability in a file owned by the requesting user, or None."""
    return Vulnerability.objects.filter(
        code_file__project__owner=request.user, pk=pk,
    ).select_related("code_file__project").first()


# ---------------------------------------------------------------------------
# Shared Analysis Function
# ---------------------------------------------------------------------------

def run_analysis(code_file, source_code, language):
    """Runs the full rule-based analysis pipeline and persists results.

    Returns True when analysis completed, False when it failed (the file is
    marked status=FAILED with the error recorded — a failed analysis never
    masquerades as a successful, empty one).
    """
    code_file.mark_analyzing()
    start_ms = int(time.time() * 1000)

    try:
        from ml.analyzer import CodeAnalyzer
        from ml.explainer import ExplanationGenerator

        analyzer = CodeAnalyzer(language)
        result = analyzer.analyze(source_code)
        source_lines = source_code.splitlines()

        # Merge microservice findings (javac / Roslyn) into the local
        # result. Never raises; no-ops when services are disabled.
        from .enrichment import enrich_analysis_result
        result = enrich_analysis_result(
            language, source_code, code_file.filename, result, analyzer,
        )

        gen = ExplanationGenerator()

        with transaction.atomic():
            for finding in result["vulnerabilities"]:
                # Create Vulnerability record
                from core.models import Vulnerability
                vuln = Vulnerability.objects.create(
                    code_file=code_file,
                    line_start=finding["line_start"],
                    line_end=finding.get("line_end"),
                    title=finding["title"],
                    description=finding["description"],
                    category=finding["category"],
                    severity=finding["severity"],
                    confidence_score=finding["confidence_score"],
                    rule_id=finding["rule_id"],
                    recommendation=finding["recommendation"],
                    code_snippet=finding["code_snippet"],
                    fixed_snippet=finding.get("fixed_snippet", ""),
                    cwe_id=finding.get("cwe_id", ""),
                    owasp_category=finding.get("owasp_category", ""),
                )

                # Generate SHAP + LIME explanations
                try:
                    shap_data = gen.generate_shap(finding, source_lines)
                    summary = gen.generate_summary(finding, shap_data)
                    top_name, top_importance = gen.generate_top_feature(shap_data)

                    explanation_payload = dict(shap_data)
                    explanation_payload["lime"] = gen.generate_lime(
                        finding, source_lines,
                    )

                    Explanation.objects.create(
                        vulnerability=vuln,
                        method=ExplanationType.SHAP,
                        explanation_data=explanation_payload,
                        summary=summary,
                        top_feature_name=top_name,
                        top_feature_importance=top_importance,
                    )
                except Exception as exp_err:
                    logger.warning(
                        "Could not generate explanation for vuln %s: %s",
                        vuln.id, exp_err,
                    )

            duration_ms = int(time.time() * 1000) - start_ms
            code_file.mark_complete(result["risk_score"], duration_ms)

        logger.info(
            "Analysis complete for '%s': %d findings, risk=%.2f, %dms",
            code_file.filename,
            len(result["vulnerabilities"]),
            result["risk_score"],
            duration_ms,
        )
        return True

    except Exception as err:
        logger.error(
            "Analysis failed for '%s': %s", code_file.filename, err,
            exc_info=True,
        )
        code_file.mark_failed(str(err))
        return False


# ---------------------------------------------------------------------------
# Health Check
# ---------------------------------------------------------------------------

@api_view(["GET"])
@permission_classes([AllowAny])
def health_check(request):
    """
    GET /api/v1/health/

    Returns backend service status. Used by Docker health checks and
    the frontend ``/health`` poll. Publicly readable (no sensitive data)
    so orchestrators and the login screen can probe it without a session.

    Query params:
        services=1 — also probe the Java and C# microservices in parallel.
        Opt-in because it can take a few seconds when a service is down;
        the default response stays fast for the Docker healthcheck
        (interval 30s, timeout 10s).
    """
    db_ok = True
    try:
        connection.ensure_connection()
    except Exception:
        db_ok = False

    payload = {
        "status": "ok" if db_ok else "degraded",
        # Honest naming: analysis is rule-based static analysis, not a
        # trained model (see ml/analyzer.py and README § Limitations).
        "service": "Smart Review — Rule-Based Code Review Service",
        "version": "1.0.0",
        "database": "connected" if db_ok else "unreachable",
        "debug": settings.DEBUG,
        # Whether the optional Java/C# compiler services are wired in at all.
        # The frontend uses this to tell "compiler diagnostics disabled" apart
        # from "compiler service unreachable" — both are shown honestly rather
        # than implying compiler-level results were produced.
        "microservices_enabled": bool(getattr(settings, "MICROSERVICES_ENABLED", False)),
    }

    if request.query_params.get("services") in ("1", "true", "yes"):
        try:
            from .microservice_client import check_all_services
            payload["microservices"] = check_all_services()
        except Exception as svc_err:
            logger.warning("Microservice health probe failed: %s", svc_err)
            payload["microservices"] = {"error": str(svc_err)}

    return Response(
        payload,
        status=status.HTTP_200_OK if db_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
    )


# ---------------------------------------------------------------------------
# Project Views
# ---------------------------------------------------------------------------

class ProjectListCreateView(APIView):
    """
    GET  /api/v1/projects/ — list the requesting user's projects (newest first)
    POST /api/v1/projects/ — create a project owned by the requesting user
    """

    def get(self, request):
        projects = _owned_projects(request)
        serializer = ProjectListSerializer(projects, many=True)
        return Response(
            {"count": projects.count(), "results": serializer.data},
            status=status.HTTP_200_OK,
        )

    def post(self, request):
        serializer = ProjectCreateSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(
                serializer.errors,
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Ownership comes from the session — never from client-supplied data.
        project = serializer.save(owner=request.user)
        logger.info(
            "Created project '%s' (id=%s) for user '%s'",
            project.name, project.id, request.user.username,
        )
        return Response(
            ProjectListSerializer(project).data,
            status=status.HTTP_201_CREATED,
        )


class ProjectDetailView(APIView):
    """
    GET    /api/v1/projects/<uuid>/ — full project with file list (owner only)
    DELETE /api/v1/projects/<uuid>/ — delete project and all files (owner only)

    Projects owned by another user return 404, identical to a UUID that
    does not exist, so UUIDs cannot be probed for existence.
    """

    def get(self, request, pk):
        project = _get_owned_project(request, pk)
        if not project:
            return Response(
                {"detail": "Project not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        return Response(ProjectDetailSerializer(project).data)

    def delete(self, request, pk):
        project = _get_owned_project(request, pk)
        if not project:
            return Response(
                {"detail": "Project not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        name = project.name
        project.delete()
        logger.info(
            "User '%s' deleted project '%s' (id=%s)",
            request.user.username, name, pk,
        )
        return Response(status=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# File Upload + Analysis
# ---------------------------------------------------------------------------

class CodeFileUploadView(APIView):
    """
    POST /api/v1/projects/<uuid>/upload/

    Accepts multipart/form-data with a ``file`` field (owner's project only).
    Encrypts the source code, runs analysis, and creates Vulnerability records.
    The encrypted ciphertext is persisted before analysis runs, so a file is
    never stored without its source.
    """

    def post(self, request, project_pk):
        # Validate project exists AND is owned by the requester (404 otherwise)
        project = _get_owned_project(request, project_pk)
        if not project:
            return Response(
                {"detail": "Project not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        # Validate uploaded file
        serializer = FileUploadSerializer(data=request.data)
        if not serializer.is_valid():
            return Response(
                serializer.errors,
                status=status.HTTP_400_BAD_REQUEST,
            )

        uploaded_file = serializer.validated_data["file"]
        language = serializer.validated_data.get("language") or \
            serializer.detect_language(uploaded_file.name)

        # Read source code
        try:
            raw_bytes = uploaded_file.read()
            source_code = raw_bytes.decode("utf-8")
        except UnicodeDecodeError:
            return Response(
                {"detail": "File must be valid UTF-8 encoded text."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Create CodeFile record with encrypted source
        with transaction.atomic():
            code_file = CodeFile.objects.create(
                project=project,
                filename=uploaded_file.name,
                language=language,
                status=ReviewStatus.PENDING,
            )
            code_file.set_source(source_code)

        logger.info(
            "Uploaded '%s' (%d bytes, lang=%s) to project '%s'",
            uploaded_file.name, len(source_code), language, project.name,
        )

        # Run analysis synchronously; surface failure on the file record.
        if not run_analysis(code_file, source_code, language):
            code_file.refresh_from_db()
            if code_file.status != ReviewStatus.FAILED:
                code_file.mark_failed("Analysis failed.")

        return Response(
            CodeFileDetailSerializer(code_file).data,
            status=status.HTTP_201_CREATED,
        )


# ---------------------------------------------------------------------------
# Bulk File Upload
# ---------------------------------------------------------------------------

class CodeFileBulkUploadView(APIView):
    """
    POST /api/v1/projects/<uuid>/bulk-upload/

    Accepts multipart/form-data with multiple 'files' fields (owner's project
    only). Enforces bulk caps (count + total bytes from settings) so one
    request cannot queue unbounded work.
    Processes each file: encrypts, analyzes, and creates Vulnerability records.
    Returns a list of created files with their analysis results.
    """

    # No per-view throttling; relies on global DEFAULT_THROTTLE_CLASSES

    def post(self, request, project_pk):
        # Validate project exists AND is owned by the requester (404 otherwise)
        project = _get_owned_project(request, project_pk)
        if not project:
            return Response(
                {"detail": "Project not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        # Get all uploaded files
        uploaded_files = request.FILES.getlist("files")
        if not uploaded_files:
            return Response(
                {"detail": "No files provided. Use 'files' field for multipart upload."},
                status=status.HTTP_400_BAD_REQUEST,
            )

        # Bulk caps — reject the whole request before doing any work
        max_count = settings.MAX_BULK_FILE_COUNT
        if len(uploaded_files) > max_count:
            return Response(
                {"detail": f"Too many files ({len(uploaded_files)}). Maximum per request: {max_count}."},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        total_bytes = sum(f.size for f in uploaded_files)
        max_total = settings.MAX_BULK_TOTAL_BYTES
        if total_bytes > max_total:
            return Response(
                {"detail": f"Bulk upload too large ({total_bytes:,} bytes). Maximum total: {max_total:,} bytes."},
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )

        results = []
        errors = []
        failed_analysis = 0

        for uploaded_file in uploaded_files:
            try:
                # Validate each file
                serializer = FileUploadSerializer(data={"file": uploaded_file})
                if not serializer.is_valid():
                    errors.append({"filename": uploaded_file.name, "errors": serializer.errors})
                    continue

                language = serializer.validated_data.get("language") or \
                    serializer.detect_language(uploaded_file.name)

                # Read source code
                try:
                    raw_bytes = uploaded_file.read()
                    source_code = raw_bytes.decode("utf-8")
                except UnicodeDecodeError:
                    errors.append({"filename": uploaded_file.name, "errors": "File must be valid UTF-8 encoded text."})
                    continue

                # Create CodeFile record with encrypted source
                with transaction.atomic():
                    code_file = CodeFile.objects.create(
                        project=project,
                        filename=uploaded_file.name,
                        language=language,
                        status=ReviewStatus.PENDING,
                    )
                    code_file.set_source(source_code)

                logger.info(
                    "Uploaded '%s' (%d bytes, lang=%s) to project '%s'",
                    uploaded_file.name, len(source_code), language,                    project.name,
                )

                # Run analysis synchronously; a failure is recorded on the
                # file (status=failed) and reported below, never hidden.
                if not run_analysis(code_file, source_code, language):
                    failed_analysis += 1
                    # Invariant: analysis_failed>0 ⇒ those files are failed.
                    code_file.refresh_from_db()
                    if code_file.status != ReviewStatus.FAILED:
                        code_file.mark_failed("Analysis failed.")

                results.append(CodeFileDetailSerializer(code_file).data)

            except Exception as e:
                logger.error("Bulk upload failed for '%s': %s", uploaded_file.name, e)
                errors.append({"filename": uploaded_file.name, "errors": str(e)})

        # Honest status code: 201 = all good, 207 = partial (some files
        # failed validation or analysis), 400 = nothing succeeded.
        if results and not errors and failed_analysis == 0:
            resp_status = status.HTTP_201_CREATED
        elif results:
            resp_status = status.HTTP_207_MULTI_STATUS
        else:
            resp_status = status.HTTP_400_BAD_REQUEST

        return Response(
            {
                "created": results,
                "errors": errors,
                "total_created": len(results),
                "total_errors": len(errors),
                "analysis_failed": failed_analysis,
            },
            status=resp_status,
        )


# ---------------------------------------------------------------------------
# File Detail + Re-analysis
# ---------------------------------------------------------------------------

class CodeFileDetailView(APIView):
    """
    GET /api/v1/files/<uuid>/ — file detail with all vulnerabilities (owner only).
    """

    def get(self, request, pk):
        code_file = _get_owned_code_file(request, pk)
        if not code_file:
            return Response(
                {"detail": "File not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        code_file = CodeFile.objects.prefetch_related("vulnerabilities").get(pk=code_file.pk)
        return Response(CodeFileDetailSerializer(code_file).data)


class TriggerAnalysisView(APIView):
    """
    POST /api/v1/files/<uuid>/analyze/

    Re-triggers analysis on an existing file (e.g. after rule updates).
    Deletes existing vulnerabilities and explanations, then re-runs.
    """

    def post(self, request, pk):
        code_file = _get_owned_code_file(request, pk)
        if not code_file:
            return Response(
                {"detail": "File not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        if code_file.status == ReviewStatus.ANALYZING:
            return Response(
                {"detail": "Analysis already in progress."},
                status=status.HTTP_409_CONFLICT,
            )

        # Decrypt source
        try:
            source_code = code_file.get_decrypted_source()
        except ValueError as e:
            return Response(
                {"detail": f"Could not decrypt source: {e}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        # Clear existing findings
        with transaction.atomic():
            code_file.vulnerabilities.all().delete()

        # Re-run analysis — report the real outcome
        ok = run_analysis(code_file, source_code, code_file.language)
        code_file.refresh_from_db()

        if not ok:
            return Response(
                {
                    "status": code_file.status,
                    "message": f"Analysis FAILED for '{code_file.filename}'.",
                    "error": code_file.error_message,
                },
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        return Response(
            {
                "status": code_file.status,
                "message": f"Analysis complete for '{code_file.filename}'.",
                "risk_score": code_file.risk_score,
                "vulnerability_count": code_file.vulnerabilities.count(),
            },
            status=status.HTTP_200_OK,
        )


class CodeFileSourceView(APIView):
    """
    GET /api/v1/files/<uuid>/source/

    Returns the decrypted source code — owner only. This is the most
    sensitive endpoint in the API: it decrypts and returns the user's
    source, so it resolves the file through the owner-scoped queryset
    (another user's UUID yields 404, identical to a non-existent file).
    """

    def get(self, request, pk):
        code_file = _get_owned_code_file(request, pk)
        if not code_file:
            return Response(
                {"detail": "File not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        try:
            source = code_file.get_decrypted_source()
        except Exception as e:
            import traceback
            logger.error("Decryption error: %s", e, exc_info=True)
            return Response(
                {"detail": f"Decryption failed: {type(e).__name__}: {e}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        return Response({
            "id": str(code_file.id),
            "filename": code_file.filename,
            "language": code_file.language,
            "line_count": code_file.line_count,
            "source": source,
        })


# ---------------------------------------------------------------------------
# AI review (opt-in, local inference)
# ---------------------------------------------------------------------------
#
# Static analysis (run_analysis above) stays fully deterministic and never
# waits on the model. This endpoint runs a *separate* AI review when the
# user explicitly asks for one, stores its structured suggestions, and
# labels which static findings the model independently corroborated.
# Failures are reported as failures — no fabricated findings, ever.

_AI_ERROR_STATUS = {
    "AiDisabled":        (400, "AI review is disabled on this server."),
    "AiConfigError":     (503, "AI review is misconfigured on this server."),
    "AiUnavailable":     (503, "The AI provider is unavailable."),
    "AiTimeout":         (504, "The AI provider did not answer in time."),
    "AiProtocolError":   (502, "The AI provider returned an unusable response."),
    "AiResponseInvalid": (502, "The AI provider returned no usable findings."),
}


def _corroborate(code_file, ai_findings):
    """Label static findings the AI review independently agrees with.

    Runs after a *successful* AI review only. Every static finding is
    re-labelled from scratch so a re-review can never leave stale
    "corroborated" badges behind.
    """
    from ai import correlate

    static = [
        {"id": str(vuln.id), "title": vuln.title, "line_start": vuln.line_start}
        for vuln in code_file.vulnerabilities.all()
    ]
    merge = correlate(static, ai_findings)

    with transaction.atomic():
        for vuln in code_file.vulnerabilities.all():
            label = merge.static_labels.get(str(vuln.id), "static")
            if vuln.engine_source != label:
                vuln.engine_source = label
                vuln.save(update_fields=["engine_source"])

    logger.info(
        "AI corroboration for '%s': %s",
        code_file.filename, merge.as_dict()["counts"],
    )
    return merge


def _record_ai_failure(code_file, error):
    """Persist a failed attempt without destroying earlier good findings.

    ``status='failed'`` means *the most recent attempt failed*; any
    findings still present are from the last successful review and are
    labelled as such by ``updated_at``. Callers must key their display
    off ``status`` — a failed review is never shown as a fresh result.
    """
    provider = model = ""
    try:
        from ai.config import get_config
        cfg = get_config()
        provider, model = cfg.provider, cfg.model
    except Exception:
        pass  # configuration itself may be what failed

    review, _created = AIReview.objects.update_or_create(
        code_file=code_file,
        defaults={
            "status": AIReview.Status.FAILED,
            "error_message": str(error)[:2000],
            "provider": provider,
            "model": model,
        },
    )
    return review


class AIReviewView(APIView):
    """
    GET  /api/v1/files/<uuid>/ai-review/ — the stored AI review (owner only)
    POST /api/v1/files/<uuid>/ai-review/ — run an AI review now  (owner only)

    Owner-scoped like every other data endpoint: another user's file UUID
    yields 404, identical to a file that does not exist.
    """

    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "ai"   # CPU inference is expensive — 10/min per user

    def get(self, request, pk):
        code_file = _get_owned_code_file(request, pk)
        if not code_file:
            return Response(
                {"detail": "File not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        review = AIReview.objects.filter(code_file=code_file).first()
        if not review:
            return Response(
                {"detail": "No AI review has been run for this file."},
                status=status.HTTP_404_NOT_FOUND,
            )
        return Response(AIReviewSerializer(review).data)

    def post(self, request, pk):
        code_file = _get_owned_code_file(request, pk)
        if not code_file:
            return Response(
                {"detail": "File not found."},
                status=status.HTTP_404_NOT_FOUND,
            )

        # The review needs the plaintext source — same owner-only path the
        # /source/ endpoint uses.
        try:
            source_code = code_file.get_decrypted_source()
        except Exception as err:
            logger.error(
                "AI review could not decrypt '%s': %s",
                code_file.filename, err,
            )
            return Response(
                {"detail": "Could not decrypt the stored source."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

        from ai import run_ai_review
        from ai.exceptions import AiError

        try:
            result = run_ai_review(
                language=code_file.language,
                source=source_code,
                filename=code_file.filename,
            )
        except AiError as err:
            http_status, public_detail = _AI_ERROR_STATUS.get(
                type(err).__name__, (503, "AI review failed."),
            )
            logger.warning(
                "AI review failed for '%s' (%s): %s",
                code_file.filename, type(err).__name__, err,
            )
            review = _record_ai_failure(code_file, err)
            payload = AIReviewSerializer(review).data
            return Response(
                {
                    "status": "failed",
                    "detail": public_detail,
                    "error_type": type(err).__name__,
                    "review": payload,
                },
                status=http_status,
            )

        # Persist the structured suggestions (never as Vulnerability rows).
        review, _ = AIReview.objects.update_or_create(
            code_file=code_file,
            defaults={
                "status": AIReview.Status.COMPLETE,
                "provider": result.provider,
                "model": result.model,
                "findings": result.findings,
                "error_message": "",
                "duration_ms": result.duration_ms,
                "source_truncated": result.source_truncated,
                "total_items": result.raw_items,
                "rejected_items": result.rejected_items,
            },
        )
        merge = _corroborate(code_file, result.findings)

        payload = AIReviewSerializer(review).data
        payload["merge"] = merge.as_dict()
        return Response(payload, status=status.HTTP_200_OK)


# ---------------------------------------------------------------------------
# Vulnerability + Explanation
# ---------------------------------------------------------------------------

class VulnerabilityDetailView(APIView):
    """GET /api/v1/vulnerabilities/<uuid>/ — full vulnerability detail (owner only)."""

    def get(self, request, pk):
        vuln = _get_owned_vulnerability(request, pk)
        if not vuln:
            return Response(
                {"detail": "Vulnerability not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        vuln = Vulnerability.objects.select_related("explanation").get(pk=vuln.pk)
        return Response(VulnerabilityDetailSerializer(vuln).data)


class ExplanationDetailView(APIView):
    """
    GET /api/v1/vulnerabilities/<uuid>/explanation/

    Returns the XAI explanation for a vulnerability.
    If no explanation exists yet, generates one on-the-fly.
    """

    def get(self, request, pk):
        vuln = _get_owned_vulnerability(request, pk)
        if not vuln:
            return Response(
                {"detail": "Vulnerability not found."},
                status=status.HTTP_404_NOT_FOUND,
            )
        vuln = Vulnerability.objects.select_related("explanation").get(pk=vuln.pk)

        # Return existing explanation
        if hasattr(vuln, "explanation"):
            return Response(ExplanationSerializer(vuln.explanation).data)

        # Generate on-the-fly if missing (e.g. old records without explanations)
        try:
            source_code = vuln.code_file.get_decrypted_source()
            source_lines = source_code.splitlines()

            from ml.explainer import ExplanationGenerator
            gen = ExplanationGenerator()

            finding = {
                "rule_id": vuln.rule_id,
                "title": vuln.title,
                "severity": vuln.severity,
                "line_start": vuln.line_start,
                "confidence_score": vuln.confidence_score,
                "shap_features": [],  # No shap_features stored on model
            }

            shap_data = gen.generate_shap(finding, source_lines)
            summary = gen.generate_summary(finding, shap_data)
            top_name, top_importance = gen.generate_top_feature(shap_data)

            # LIME-style data rides along under a separate key so the
            # top-level SHAP schema stays unchanged.
            explanation_payload = dict(shap_data)
            explanation_payload["lime"] = gen.generate_lime(finding, source_lines)

            exp = Explanation.objects.create(
                vulnerability=vuln,
                method=ExplanationType.SHAP,
                explanation_data=explanation_payload,
                summary=summary,
                top_feature_name=top_name,
                top_feature_importance=top_importance,
            )
            return Response(ExplanationSerializer(exp).data)

        except Exception as e:
            logger.error("On-the-fly explanation failed for vuln %s: %s", pk, e)
            return Response(
                {"detail": "Explanation could not be generated."},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


# ---------------------------------------------------------------------------
# API Root / OpenAPI Schema
# ---------------------------------------------------------------------------

@api_view(["GET"])
@permission_classes([AllowAny])
def api_root(request):
    """
    GET /api/

    Returns a human-readable API root linking to the schema and key
    entry points. Public: it exposes no data, only route discovery.
    """
    return Response({
        "name": "Smart Review API",
        "version": "2.0.0",
        "description": "Rule-based code review assistant (static analysis)",
        "documentation": {
            "swagger": "/api/docs/",
            "redoc": "/api/redoc/",
            "openapi": "/api/schema/.json",
        },
        "endpoints": {
            "health": "/api/v1/health/",
            "projects": "/api/v1/projects/",
            "files": "/api/v1/files/",
            "vulnerabilities": "/api/v1/vulnerabilities/",
        },
    })


@api_view(["GET"])
@permission_classes([AllowAny])
def schema_view(request):
    """
    GET /api/schema/.json — Raw OpenAPI 3.0 schema.
    GET /api/docs/ — Swagger UI.
    GET /api/redoc/ — Redoc.
    """
    return Response({"detail": "Use /api/schema/.json, /api/docs/, or /api/redoc/"})