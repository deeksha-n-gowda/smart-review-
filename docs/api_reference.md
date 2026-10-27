# Smart Review REST API Reference

Base URL: `http://localhost:8000/api/v1`

All responses are JSON. All UUIDs are version 4.

## Authentication

Every **data** endpoint (projects, files, source, vulnerabilities,
explanations) requires a logged-in session. Only `/health/`, `/auth/*` and
the schema/docs endpoints are public. Unauthenticated data requests return
`401`; requests for **another user's** resource return `404`, identical to
a non-existent UUID.

```bash
# Register (or POST /auth/login/)
curl -c jar.txt -X POST http://localhost:8000/api/v1/auth/register/ \
  -H "Content-Type: application/json" \
  -d '{"username": "alice", "password": "Str0ngPass!x9"}'

# Unsafe methods need the CSRF cookie echoed in a header
csrf=$(grep -o 'csrftoken.*' jar.txt | awk '{print $NF}')
curl -b jar.txt -X POST http://localhost:8000/api/v1/projects/ \
  -H "Content-Type: application/json" -H "X-CSRFToken: $csrf" \
  -d '{"name": "My Project"}'
```

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| POST | `/auth/register/` | public | Create account + session (throttled 10/min) |
| POST | `/auth/login/` | public | Sign in (throttled 10/min) |
| POST | `/auth/logout/` | session | Sign out |
| GET | `/auth/me/` | session | Current user or 401 |
| GET | `/auth/csrf/` | public | Ensure the CSRF cookie is set |

---

## Health

### GET /health/
```json
{
  "status": "ok",
  "service": "Smart Review — Rule-Based Code Review Service",
  "version": "1.0.0",
  "database": "connected"
}
```
With `?services=1`, the response additionally includes a `"microservices"`
object probing the Java and C# services (opt-in — the default response stays
fast for the Docker healthcheck).

---

## Projects

### GET /projects/
List all projects.
```json
{
  "count": 2,
  "results": [
    {
      "id": "uuid",
      "name": "My Project",
      "description": "...",
      "overall_risk_score": 0.87,
      "created_at": "2025-01-01T00:00:00Z",
      "summary": {
        "total_files": 2,
        "completed_files": 2,
        "total_vulnerabilities": 5,
        "critical_count": 2,
        "high_count": 1
      }
    }
  ]
}
```

### POST /projects/
Create a project.
```json
// Request
{ "name": "My Project", "description": "optional" }
// Response 201
{ "id": "uuid", "name": "My Project", ... }
```

### GET /projects/{uuid}/
Project detail with all files.

### DELETE /projects/{uuid}/
Delete project and all files. Returns 204.

---

## Files

### POST /projects/{uuid}/upload/
Upload a file for analysis. Multipart form-data.

Fields:
- `file` — The source code file (required)
- `language` — Override auto-detection: `python|java|csharp|javascript` (optional)

```json
// Response 201 — full CodeFile with vulnerabilities
{
  "id": "uuid",
  "filename": "auth.py",
  "language": "python",
  "status": "complete",
  "risk_score": 0.91,
  "vulnerabilities": [
    {
      "id": "uuid",
      "title": "SQL Injection",
      "severity": "critical",
      "line_start": 9,
      "code_snippet": "...",
      "cwe_id": "CWE-89"
    }
  ]
}
```

### GET /files/{uuid}/
File detail with all vulnerabilities.

### POST /files/{uuid}/analyze/
Re-trigger analysis. Clears existing findings and re-runs.
```json
{ "status": "complete", "risk_score": 0.91, "vulnerability_count": 4 }
```

### GET /files/{uuid}/source/
Returns decrypted source code. **DEBUG mode only.**
```json
{ "filename": "auth.py", "language": "python", "source": "import sqlite3..." }
```

---

## AI Review (owner-only, throttled 10/min)

Opt-in local-model review. Static analysis never depends on it.

### GET /files/{uuid}/ai-review/
The stored review for this file.
```json
// 200 — after a successful review
{ "status": "complete", "provider": "ollama", "model": "qwen3:8b",
  "findings": [ { "title": "...", "severity": "high", "line_start": 4,
                  "confidence": 0.85, "engine_source": "ai", ... } ],
  "duration_ms": 58000, "source_truncated": false, "error_message": "" }
```
```json
// 404 — no AI review has been run for this file
{ "detail": "No AI review has been run for this file." }
```

### POST /files/{uuid}/ai-review/
Runs a review now. On success returns the stored review plus `merge`
labels correlating it with the static findings:
```json
{ "status": "complete", "finding_count": 3,
  "merge": { "counts": { "static": 4, "ai": 2, "corroborated": 1 },
             "pairs": [ { "static_id": "uuid", "ai_index": 1 } ] } }
```
Failures are reported as failures — never as empty success:

| Status | `error_type` | Meaning |
|---|---|---|
| 400 | `AiDisabled` | `AI_ENABLED=false` on the server |
| 502 | `AiProtocolError` / `AiResponseInvalid` | Model reply was not usable JSON / no valid items |
| 503 | `AiUnavailable` / `AiConfigError` | Provider unreachable or misconfigured |
| 504 | `AiTimeout` | Provider exceeded `AI_TIMEOUT_SECONDS` |

Every failure body carries `"status": "failed"` and a `review` object whose
`error_message` records the reason.

---

## Vulnerabilities

### GET /vulnerabilities/{uuid}/
Full vulnerability detail.
```json
{
  "id": "uuid",
  "title": "SQL Injection",
  "severity": "critical",
  "category": "security",
  "line_start": 9,
  "description": "...",
  "recommendation": "...",
  "code_snippet": "...",
  "fixed_snippet": "...",
  "cwe_id": "CWE-89",
  "owasp_category": "A03:2021 – Injection",
  "confidence_score": 0.97
}
```

### GET /vulnerabilities/{uuid}/explanation/
SHAP-style explanation for a vulnerability (illustrative attribution —
generated from a built-in rule-weight model, not a trained estimator).
```json
{
  "id": "uuid",
  "method": "shap",
  "summary": "The model flagged this because...",
  "top_feature_name": "SQL string concatenation detected",
  "top_feature_importance": 0.38,
  "explanation_data": {
    "method": "shap",
    "base_value": 0.35,
    "prediction": 0.97,
    "features": [
      { "name": "sql_string_concat", "value": 1, "shap_value": 0.38, "display": "SQL string concatenation detected" },
      { "name": "user_input_present", "value": 1, "shap_value": 0.22, "display": "Unvalidated user input in scope" }
    ]
  }
}
```

---

## Java Service (Port 9090)

### POST http://localhost:9090/compile
```json
// Request
{ "source_code": "public class Hello {...}", "check_only": true }
// Response
{ "compile_ok": true, "diagnostics": [], "duration_ms": 120 }
```

---

## C# Daemon (Port 9091)

### POST http://localhost:9091/analyze
```json
// Request
{ "source_code": "using System; class Program {...}", "semantic_analysis": false }
// Response
{ "syntax_ok": true, "findings": [...], "metrics": {...}, "duration_ms": 45 }
```
