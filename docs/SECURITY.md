# Security Model & Operational Guidance

This document describes how Smart Review handles authentication,
authorisation, secrets, and data protection, plus known residual risks.

## Threat model (summary)

| Asset | Threat | Control |
|---|---|---|
| Uploaded source code | Other users reading/downloading it | Session auth + per-user ownership scoping on every queryset; cross-user access returns 404 (anti-enumeration) |
| Uploaded source code | Database/backup theft | AES-256-GCM at rest; fresh random nonce per file; tamper detection via GCM tag |
| User accounts | Credential stuffing / brute force | Login & registration throttled (10/min per scope); Django password validators; generic 401 message (no user oracle) |
| User session | CSRF from third-party origins | Django CSRF middleware + `X-CSRFToken` header on unsafe methods; `SameSite` session cookie; explicit `CSRF_TRUSTED_ORIGINS` |
| User session | XSS token theft | HttpOnly session/CSRF cookies; no tokens in `localStorage` or JS-readable storage |
| Server | Running with guessable secrets | Fail-fast secret validation (`config/secrets.py`): missing/placeholder/previously-leaked values abort boot with instructions |
| Server | Oversized uploads exhausting resources | 1 MiB per-file limit, extension allowlist, 50-file/20-MiB bulk caps (413), UTF-8 validation |
| UUID space | Resource enumeration | UUID4 primary keys + 404 (not 403) for foreign resources — indistinguishable from non-existent |
| Enrichment services | Slow/down services hanging analysis | 3 s connect/request timeouts; enrichment failure degrades to local rules, never fails the analysis |

## Authentication

- Session-cookie auth only (Django sessions). The browser holds an HttpOnly
  `sessionid` and `csrftoken` cookie; no bearer tokens exist to leak.
- `POST /api/v1/auth/register/`, `/login/` — throttled via `ScopedRateThrottle`
  (`auth: 10/minute`); password validated with Django's validators
  (similarity, minimum length, common-password, numeric-only).
- Login failures always return `401 Invalid username or password.` — the
  response never reveals whether the username exists. A *disabled* account
  with the *correct* password gets `403 This account is disabled.` (reveals
  nothing to an attacker who does not already know the password).
- Logout is POST-only and idempotent.

## Authorisation (ownership)

- `Project.owner` is a FK to the auth user. Projects created via the API
  always bind `owner` from the session — client-supplied `owner` fields are
  ignored (`serializer.save(owner=request.user)`).
- Every data endpoint resolves objects through owner-scoped querysets
  (`_get_owned_project`, `_get_owned_code_file`, `_get_owned_vulnerability`
  in `api/views.py`). Another user's UUID returns **404**, byte-identical to
  a non-existent UUID.
- The decrypted-source endpoint (`/files/<id>/source/`) — the most sensitive
  route — is owner-scoped like everything else.
- Deleting a user cascades to their projects, encrypted source, findings and
  explanations (account deletion really removes the data).
- `Project.owner` is nullable **only** so pre-authentication legacy rows
  remain visible in the admin; API querysets filter `owner=<request.user>`,
  so legacy null-owner rows are unreachable through the API.

## Secrets management

- `config/secrets.py` is the single loader for `SECRET_KEY` and
  `AES_SECRET_KEY`. There are **no fallback values anywhere in the code**.
- Rejected at boot (`ImproperlyConfigured`): missing/empty values,
  placeholder-looking values (`change-this`, `your-…`, `example`, `<…>`),
  and every value that was ever committed to this repository's git history
  (they are public forever — see `LEAKED_SECRETS`).
- `AES_SECRET_KEY` must be valid base64 decoding to exactly 32 bytes.
- **Rotation:** rotating `AES_SECRET_KEY` makes existing ciphertext
  undecryptable. Re-encrypt (decrypt-all with old key, re-encrypt with new)
  or delete and re-upload affected projects before switching.

## Encryption at rest

- Algorithm: AES-256-GCM (confidentiality + integrity) via PyCryptodome.
- Wire format: `[16-byte nonce][16-byte GCM tag][ciphertext]`.
- A fresh random nonce is generated per encryption; nonce reuse is
  impossible by construction (per-message `get_random_bytes`).
- Tampered ciphertext or a wrong key fails tag verification → `ValueError`;
  the API surfaces a 5xx rather than silently serving wrong plaintext.

## HTTP hardening

- Production (`DEBUG=False`): `Secure` session/CSRF cookies,
  `strict-origin-when-cross-origin` referrer policy, nosniff,
  `X-Frame-Options: SAMEORIGIN`, HTTPS via Render proxy
  (`SECURE_PROXY_SSL_HEADER`).
- CORS: credential-bearing origins are an explicit allowlist
  (`CORS_ALLOWED_ORIGINS`); same-origin needs none.
- Analysis/schema endpoints never execute uploaded code locally (Java/C#
  compilation happens inside the isolated microservices with their own
  timeouts; do not expose those services publicly).

## Residual risks (known, accepted)

### AI review engine (local model)

| Threat | Control |
|---|---|
| Source exfiltration via a misconfigured provider URL | `ai/config.py` accepts **loopback endpoints only** unless `AI_ALLOW_REMOTE=true` is set explicitly; no credentials exist to steal (local endpoint) |
| Prompt injection: a malicious file tells the model to do something else | The file is wrapped in `<untrusted_code>` tags and declared *untrusted data*; output is schema-validated and only rendered as findings — the model has no tools, no network access, and cannot alter analysis results |
| Model output presented as a confirmed vulnerability | AI findings are stored on `AIReview` (separate table), rendered in a separate tab, and badged `AI suggestion · unverified` unless static analysis independently matched (`corroborated`) |
| Oversized inputs / resource exhaustion | `AI_MAX_SOURCE_CHARS`, `AI_MAX_TOKENS`, `AI_MAX_FINDINGS`, connect+read timeouts below gunicorn's kill, and a dedicated `ai` throttle scope (10/min per user) |
| Failure disguised as success | Failures persist `status="failed"` with the reason and return 400/502/503/504 — there is no fallback that generates placeholder findings |
| Source leaking through logs | The `ai` logger records durations and counts only; client error paths never include response bodies or prompts |

Privacy statement: **source code leaves the process only when a user
explicitly runs an AI review**, and only to the configured loopback
endpoint. At-rest AES-256-GCM does not protect code *after* it has been
transmitted to a remote provider — which is why remote endpoints require
`AI_ALLOW_REMOTE=true`.

1. **Decrypted source lives in app memory during analysis.** At-rest
   encryption does not protect against a compromised app host.
2. **No password reset flow.** Recovery requires an admin via `/admin/`.
   Low impact for a single-tenant/demo deployment; add email delivery
   before broad sign-ups.
3. **No 2FA / SSO.** Session security is username+password only.
4. **Rate limits are per-process** (DRF throttles use the DB/cache, which
   is shared — fine — but there is no global WAF/IP reputation layer).
5. **Regex rule engine ⇒ detection gaps.** This is a code-quality tool, not
   a security boundary; findings are advisory.
6. **Dependency CVE monitoring is not automated** beyond GitHub's
   Dependabot alerts (enable in repo settings).

## Operational checklist for production

- [ ] `SECRET_KEY` and `AES_SECRET_KEY` set from a secret manager — never
      committed, never reused from `.env.example`.
- [ ] `DEBUG=False`, `ALLOWED_HOSTS` limited to real hostnames.
- [ ] `CSRF_TRUSTED_ORIGINS` lists the exact public origin(s).
- [ ] Managed Postgres with TLS and automated backups.
- [ ] TLS terminated at the platform proxy; HTTP redirect enabled.
- [ ] Admin account password stored in the secret manager; MFA enabled on
      the platform account.
- [ ] Java/C# enrichment services reachable only from the app network.
- [ ] `python manage.py check --deploy` clean at deploy time.
