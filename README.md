# Smart Review — AI-Powered Code Review Assistant

**Live demo:** **[https://smart-review-django.onrender.com](https://smart-review-django.onrender.com)** · Admin: [`/admin/`](https://smart-review-django.onrender.com/admin/) (see [Deployment](#deployment-render) for credentials)

A full-stack automated code review system. It performs **rule-based static
analysis** across four languages, optionally adds a **second opinion from a
local LLM** (Ollama, runs on your own machine), explains every finding with
deterministic SHAP/LIME-style attributions, encrypts all uploaded source code
with AES-256-GCM, and requires a logged-in account so your code stays private
to you. Fully containerised with Docker.

> **Honesty note:** the analyser that produces every confirmed finding is a
> deterministic rule engine (regex + Python AST) — there is no trained model
> in that pipeline, and explanations are computed from the same rule weights,
> in the SHAP/LIME *format*, not from an interpretability library. The AI
> review is a **separate, opt-in engine** whose output is always labelled as
> a *suggestion* unless the rules independently agree with it. See
> [AI Review](#ai-review-optional-local-model) and [Limitations](#limitations).

---

## What It Does

- Accepts code file uploads via REST API or the web UI (**account required**)
- Runs per-language rule sets to detect vulnerabilities (SQL injection, XSS,
  hardcoded secrets, weak crypto, dangerous API usage, and more)
- Optionally runs an **AI review** with a local model (Ollama + `qwen3:8b`):
  a second opinion shown separately, with "✓ corroborated" only when the
  rules independently found the same issue
- Generates SHAP/LIME-*style* explanations for every finding — not just
  "what" but "why" (deterministic, derived from rule weights)
- Encrypts source code at rest with AES-256-GCM (fresh random nonce per file)
- Enforces **user ownership**: every project, file, source view, and finding
  is scoped to the account that uploaded it
- Delegates Java compilation checks to a Java microservice (javax.tools) and
  merges its diagnostics; same for C# via a .NET 8 Roslyn daemon
- Serves a vanilla-JS frontend with a code editor view and feedback panels

---

## Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11+, Django 4.2, Django REST Framework |
| Analysis | Rule-based static analysis (regex + Python AST) — no ML model |
| AI review (optional) | Local Ollama + `qwen3:8b` — opt-in, loopback-only by default |
| Explanations | Deterministic SHAP/LIME-style attributions from rule weights |
| Auth | Django sessions + CSRF (HttpOnly cookies; no tokens in JS storage) |
| Encryption | PyCryptodome — AES-256-GCM |
| Frontend | Vanilla JS (ES6+), HTML5, CSS3 — no frameworks |
| Java Service | Java 17, com.sun.net.httpserver, javax.tools JavaCompiler |
| C# Daemon | .NET 8, Roslyn SDK, HTTP + Named Pipe modes |
| Database | SQLite (dev) / PostgreSQL (prod) |
| Containers | Docker 24+, Docker Compose v2 |

---

## Project Structure

```
smart-review/
├── backend/                    Django project root
│   ├── manage.py
│   ├── config/                 Settings, URLs, WSGI, strict secret loading
│   │   └── secrets.py          Fail-fast SECRET_KEY / AES_SECRET_KEY validation
│   ├── core/                   Models — Project, CodeFile, Vulnerability, Explanation
│   ├── api/                    REST API — views, serializers, URL routing
│   │   ├── authentication.py   Session auth returning proper 401s
│   │   ├── auth_views.py       Register / login / logout / me / csrf endpoints
│   │   └── enrichment.py       Merges Java/C# service diagnostics into findings
│   ├── ml/                     Analysis pipeline
│   │   ├── analyzer.py         Rule-based analysis engine
│   │   ├── explainer.py        Deterministic SHAP / LIME-style generator
│   │   └── rules/              Per-language rule definitions
│   ├── security/
│   │   └── encryption.py       AES-256-GCM helper
│   ├── tests/                  Pytest suite (300+ tests)
│   ├── conftest.py
│   └── pytest.ini
├── frontend/                   Vanilla JS frontend
│   ├── index.html              Dashboard + upload (auth-gated)
│   ├── review.html             Code editor + findings panel (auth-gated)
│   └── js/api.js               API client (CSRF, session handling)
│       js/auth.js              Login / register gate UI
├── java_service/               Java compiler microservice, port 9090
├── csharp_service/             .NET 8 Roslyn daemon (port 9091)
├── docker/                     Dockerfiles, compose stack, entrypoint
├── docs/                       Architecture & API reference
├── .github/workflows/ci.yml    CI: tests + Django checks on every push
├── requirements.txt
└── .env.example                Template — placeholders only, no real secrets
```

---

## Quick Start (local, no Docker)

### 1. Clone and configure environment

```bash
git clone https://github.com/deeksha-n-gowda/smart-review-.git
cd smart-review-
cp .env.example .env
```

Open `.env` and **generate real values** — the app refuses to boot with
placeholders (by design; there are no fallback keys):

```bash
# Django secret key
python -c "import django; from django.core.management.utils import get_random_secret_key; print(get_random_secret_key())"

# AES-256 key (base64, 32 bytes)
python -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
```

Paste the outputs into `SECRET_KEY` and `AES_SECRET_KEY` in `.env`.

### 2. Install, migrate, run

```bash
cd backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r ../requirements.txt
python manage.py migrate
python manage.py runserver
```

### 3. Create an account and use it

Open <http://localhost:8000> — the dashboard shows a **Sign in** dialog.
Choose **Create account**, register, and you are signed in. Every project you
create from then on is private to your account.

Optionally seed demo data (owned by the `DJANGO_SUPERUSER_USERNAME` account
if set, otherwise by a `demo` account with no usable password — no
hardcoded credentials anywhere):

```bash
python manage.py seed_dev_data
```

---

## Quick Start with Docker

```bash
cp .env.example .env           # fill in real secrets as above
docker-compose -f docker/docker-compose.yml build --no-cache
docker-compose -f docker/docker-compose.yml up
```

| Service | Port | Description |
|---|---|---|
| django | 8000 | Django backend + frontend |
| java | 9090 | Java compilation microservice |
| csharp | 9091 | C# Roslyn analysis daemon |
| db | 5432 | PostgreSQL database |

The entrypoint runs migrations, seeds data (`SEED_DEV_DATA=true`), and
creates the admin user from `DJANGO_SUPERUSER_*` env vars.

---

## Deployment (Render)

The project deploys to [Render](https://render.com) free tier via the
blueprint in [`render.yaml`](render.yaml).

**Live site:** **[https://smart-review-django.onrender.com](https://smart-review-django.onrender.com)**

Push to `main` — Render auto-syncs the blueprint on every push.

### Secrets

Set in **Blueprint → Env** (never committed; `sync: false` in `render.yaml`):

- `AES_SECRET_KEY` — base64 32-byte AES-256-GCM key
- `DJANGO_SUPERUSER_PASSWORD` — admin password for the seeded admin user

`SECRET_KEY` is auto-generated by Render (`generateValue: true`).

**Rotation warning:** if `AES_SECRET_KEY` is ever rotated, existing encrypted
source blobs become undecryptable; re-encrypt or re-upload.

### Free-tier caveats

- Services sleep after ~15 min idle; first request takes 30–50 s to wake
- Cold-start analyses may skip the Java/C# enrichment (3 s timeout) — the
  local rule engine still runs; enrichment failure never fails the analysis
- Free PostgreSQL expires 30 days after creation
- 750 instance-hours/month shared across web services

---

## Running Tests

```bash
cd backend
pytest                     # full suite (370 tests, all mocked where possible)
pytest tests/test_authorization.py -v   # cross-user access control
pytest tests/test_security.py -v        # encryption + secret handling
pytest tests/test_reliability.py -v     # bulk caps, failure reporting
pytest tests/test_auth.py -v            # register/login/logout flows
pytest tests/test_ai_service.py -v      # AI config guard, errors, output validation
pytest tests/test_ai_endpoint.py -v     # AI endpoint auth/isolation/failure honesty
pytest -m genuine_inference -v          # ONE real run against your local model
```

The suite covers: analyzer rules, explainer output, enrichment mapping,
AES-GCM encryption, secret validation, session auth endpoints, **cross-user
access control** (regression for the authorisation fix), bulk-upload guard
rails, failure-path honesty, and the AI engine (schema validation, provider
failures, prompt-injection framing, static/AI correlation). AI unit tests
are **mocked** and labelled as such; `-m genuine_inference` performs one
real inference and is **skipped** (not faked) when Ollama is not running.
CI runs the suite plus `manage.py check` and a migrations-drift check on
every push (`.github/workflows/ci.yml`).

---

## AI Review (optional, local model)

A **separate, opt-in engine** that asks a local LLM for a second opinion on
one file. The rule-based analyser is untouched by it: uploads, analysis and
results all keep working when the AI engine is switched off or unreachable.

**How it works**

- Review page → **AI** tab → **Run AI review** (owner-only, throttled 10/min).
- The backend sends the file to Ollama (`backend/ai/` package), validates the
  model's JSON reply into structured findings, and stores them on the
  `AIReview` model — **never** as `Vulnerability` rows.
- Every finding carries an engine label: `ai` ("AI suggestion · unverified")
  or `corroborated` when a static finding at the same place says the same
  thing. Only corroborated AI input ever touches a static finding's badge.
- Failures are honest: **400** disabled · **502** unusable model output ·
  **503** provider down · **504** timeout — each with `status: "failed"` and
  **no invented findings**. Static results stay visible throughout.

**Setup (one time, ₹0)**

```bash
# Install Ollama (Windows/macOS/Linux installer), then:
ollama pull qwen3:8b      # ~5.2 GB, Apache-2.0 licensed
ollama serve              # normally already running as a service
```

No API keys, no account, no quota — inference runs on this machine. Verified
on Windows with an Intel i9-13900H (CPU only, no GPU): **~7.7 tokens/s**
decode, roughly **20–90 s per file**, ~6–8 GB RAM while inferring. Timings
from `tests/test_ai_real_inference.py` on your hardware will vary.

**Privacy**

- The default endpoint is **loopback**; `ai/config.py` refuses to transmit
  source to any other host unless you explicitly set `AI_ALLOW_REMOTE=true`.
- Source code leaves the process only when you press **Run AI review** —
  never during upload or static analysis.
- The file is wrapped as *untrusted data* in the prompt, so text inside a
  file that looks like an instruction is ignored (prompt-injection guard).
- Model replies are validated before storage; oversized files are truncated
  **and flagged** (`source_truncated`) rather than silently half-reviewed.

**Disable it:** set `AI_ENABLED=False` — the tab reports "disabled" and
everything else keeps working.

---

## API Overview

Base URL: `https://smart-review-django.onrender.com/api/v1` (locally:
`http://localhost:8000/api/v1`)

**All data endpoints require a session.** Log in first:

| Method | Endpoint | Auth | Description |
|---|---|---|---|
| GET | `/health/` | public | Health check (`?services=1` probes Java/C# services) |
| POST | `/auth/register/` | public | Create account (throttled: 10/min) |
| POST | `/auth/login/` | public | Sign in (throttled: 10/min) |
| POST | `/auth/logout/` | session | Sign out |
| GET | `/auth/me/` | session | Current user or 401 |
| GET | `/auth/csrf/` | public | Ensure CSRF cookie is set |
| GET | `/projects/` | session | List **your** projects |
| POST | `/projects/` | session | Create a project (owned by you) |
| GET | `/projects/{id}/` | owner | Project detail |
| DELETE | `/projects/{id}/` | owner | Delete project + files |
| POST | `/projects/{id}/upload/` | owner | Upload file (≤ 1 MB, supported extension) |
| POST | `/projects/{id}/bulk-upload/` | owner | Upload many (≤ 50 files, ≤ 20 MiB → 413) |
| GET | `/files/{id}/` | owner | File detail with vulnerabilities |
| POST | `/files/{id}/analyze/` | owner | Re-run analysis (500 on failure) |
| GET | `/files/{id}/source/` | owner | **Decrypted source** |
| GET | `/files/{id}/ai-review/` | owner | Stored AI review (404 if never run) |
| POST | `/files/{id}/ai-review/` | owner | Run AI review now (throttled: 10/min) |
| GET | `/vulnerabilities/{id}/` | owner | Vulnerability detail |
| GET | `/vulnerabilities/{id}/explanation/` | owner | SHAP/LIME-style explanation |

Requests to another user's UUID return **404**, identical to a non-existent
UUID, so IDs cannot be probed for existence. Unsafe methods from a session
must send the `X-CSRFToken` header matching the `csrftoken` cookie.

Full reference: [`docs/api_reference.md`](docs/api_reference.md).

---

## Security Design

- **Authentication required** — every data endpoint requires a logged-in
  user; only health/auth/schema endpoints are public. Session cookies are
  HttpOnly; no tokens in browser storage. Login/registration are throttled
  (10/min) against credential stuffing.
- **Per-user ownership** — projects carry an `owner` FK; every queryset is
  scoped to `request.user`. Users cannot view, modify, re-analyze,
  download, or delete another user's projects, files, decrypted source,
  vulnerabilities, or explanations. Cross-user access returns 404
  (anti-enumeration).
- **Encryption at rest** — uploaded source is AES-256-GCM encrypted with a
  fresh random 16-byte nonce per file before hitting the database. Tampered
  ciphertext fails GCM tag verification (ValueError, never silent).
- **Fail-fast secrets** — `SECRET_KEY` and `AES_SECRET_KEY` must come from
  the environment, are strictly validated (base64, exactly 32 bytes for
  AES), and any placeholder or previously-committed value is rejected at
  boot with actionable instructions. No fallback keys exist in the codebase.
- **CSRF** — state-changing requests require the `X-CSRFToken` header; the
  frontend fetches the cookie from `/auth/csrf/` at boot. Production marks
  cookies Secure; trusted origins are explicit.
- **Upload guard rails** — 1 MB per file, extension allowlist, 50 files /
  20 MiB per bulk request (413 beyond), UTF-8 validation.
- **UUID primary keys** — all models use UUID PKs to prevent enumeration.
- **Non-root containers** — all Docker images run as `appuser` (UID 1001).
- **Internal networking** — Java/C# services are reachable only inside the
  Docker bridge network.

See [`docs/SECURITY.md`](docs/SECURITY.md) for the threat model and
operational guidance.

---

## Supported Languages

| Language | Extension | Rules Engine | External Service |
|---|---|---|---|
| Python | `.py` | `python_rules.py` + Python AST checks | — |
| Java | `.java` | `java_rules.py` | Java service (port 9090) |
| C# | `.cs` | `csharp_rules.py` | C# daemon (port 9091) |
| JavaScript | `.js`, `.mjs` | `javascript_rules.py` | — |

Commented-out code is excluded from security rules (so a fixed line left
behind as a comment no longer triggers findings); comment-marker rules such
as TODO/FIXME intentionally still scan comments.

---

## Architecture

See [`docs/architecture.md`](docs/architecture.md) for the full diagram.

```
Browser (session cookie + CSRF header)
    │  HTTP :8000
    ▼
Django Backend
    ├── Auth gate (session) → ownership-scoped REST API
    ├── Rule Engine (per language) → Enricher (javac / Roslyn, 3s timeout)
    ├── Deterministic SHAP/LIME-style explainer
    ├── AES-256-GCM encryption at rest
    ├── PostgreSQL / SQLite
    ├── → Java Service  :9090  (javax.tools javac)
    └── → C# Daemon     :9091  (Roslyn SyntaxTree)
```

Analysis runs **synchronously in-request**. This is deliberate: files are
≤ 1 MB, the rule engine finishes in milliseconds-to-seconds, and a
background queue would add operational complexity (broker, workers, job
tracking) without benefit at this scale. Bulk uploads are capped to bound
request duration; adding async processing is straightforward later via
Django-Q/Celery if file sizes or rule counts grow.

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `SECRET_KEY` | **Yes** | Django secret key (no fallback — boot fails if missing/insecure) |
| `AES_SECRET_KEY` | **Yes** | Base64 32-byte AES-256-GCM key (validated) |
| `DEBUG` | No | `True` for development (default `False`) |
| `DATABASE_URL` | No | PostgreSQL URL — omit to use SQLite |
| `ALLOWED_HOSTS` | No | Comma-separated hostnames |
| `CSRF_TRUSTED_ORIGINS` | No | Comma-separated full origins (localhost auto-added in DEBUG) |
| `CORS_ALLOWED_ORIGINS` | No | Comma-separated browser origins (credentials mode) |
| `MAX_CODE_FILE_SIZE_BYTES` | No | Per-file limit (default 1 MiB) |
| `MAX_BULK_FILE_COUNT` | No | Files per bulk request (default 50) |
| `MAX_BULK_TOTAL_BYTES` | No | Total bytes per bulk request (default 20 MiB) |
| `JAVA_SERVICE_HOST/PORT` | No | Java enrichment service (default localhost:9090) |
| `CSHARP_SERVICE_HOST/PORT` | No | C# enrichment daemon (default localhost:9091) |
| `MICROSERVICES_ENABLED` | No | `False` = local-only analysis (default on) |
| `AI_ENABLED` | No | `False` disables the AI review engine entirely (default `True`) |
| `AI_BASE_URL` | No | Ollama endpoint (default `http://127.0.0.1:11434`) |
| `AI_MODEL` | No | Model name (default `qwen3:8b`) |
| `AI_ALLOW_REMOTE` | No | `True` permits sending source to a non-loopback endpoint |
| `AI_TIMEOUT_SECONDS` | No | Per-review timeout (default 110) |
| `AI_MAX_SOURCE_CHARS` | No | Source cap before truncation (default 8000) |
| `SEED_DEV_DATA` | No | `true` auto-seeds on container start |
| `DJANGO_SUPERUSER_*` | No | Admin account created by the entrypoint |

See [`.env.example`](.env.example) for the annotated template.

---

## Limitations

Being explicit about what this system does **not** do:

1. **The analyser is not a trained model.** Confirmed findings come from
   deterministic rules (regex + Python AST). They catch known-bad patterns
   well but cannot reason about business logic, data flow across files, or
   novel vulnerability classes. The optional AI review is a *separate*
   engine (see below), not a replacement for this.
2. **AI review is a suggestion engine, not a verifier.** Model output is
   stored as suggestions, shown apart from rule findings, and labelled
   `corroborated` only when the rules independently agree. Models
   hallucinate, miss real bugs, and disagree with themselves between runs —
   never treat an AI-only item as a confirmed vulnerability.
3. **AI review needs a local model.** On a machine without Ollama (or on
   Render's free tier, whose 512 MB cannot host an 8B model) the AI tab
   reports *unavailable* — by design, with no substitute data.
4. **AI review is CPU-bound and single-file.** Measured ~7.7 tok/s and
   20–90 s per file on an i9-13900H; files over `AI_MAX_SOURCE_CHARS`
   (8 000) are truncated and flagged as partially reviewed.
5. **Explanations are illustrative.** The SHAP/LIME payloads use those
   schemas and are computed from rule weights — they are not outputs of the
   SHAP or LIME libraries applied to a model.
6. **Single-file scope.** Findings are per file; cross-file taint tracking
   (e.g. source-to-sink over multiple modules) is not performed.
7. **False positives/negatives exist.** Regex heuristics misfire on unusual
   formatting and miss obfuscated patterns; treat findings as review aids,
   not proof of vulnerability or of safety.
8. **Synchronous analysis.** Requests block while analysis runs (bounded by
   upload caps). Very large repositories should be split across requests.
9. **No password reset / email verification.** Accounts are username +
   password only; password recovery requires an admin via `/admin/`.
10. **Java/C# enrichment is optional.** When the microservices are down or
    slow (> 3 s), analysis degrades gracefully to local rules only; findings
    from enrichment are visibly marked with service rule IDs.
11. **Encryption is at rest only.** Source is decrypted in application memory
    during analysis; TLS terminates at the platform proxy in production.

---

## License & Capstone Info

**Repository:** https://github.com/deeksha-n-gowda/smart-review-
