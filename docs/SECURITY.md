# AEGIS SOC — Security model

## Identity & credentials

- **Password hashing**: scrypt via `node:crypto` with per-user random salt (`packages/security`). No plaintext or reversible storage.
- **Sessions**: HMAC-signed JWTs (`HS256`) with issuer, audience, expiry (`AEGIS_JWT_EXPIRES_IN`). Tokens are bound to the signing secret `AEGIS_JWT_SECRET`; verification rejects tampering and expiry.
- **Bootstrap account**: `admin@aegis.local` with role `SUPER_ADMIN`. `assertSafeConfig` refuses to boot `production` while the bootstrap password, JWT secret, or DB password are at insecure defaults.

## RBAC

Roles: `SUPER_ADMIN`, `SOC_MANAGER`, `INCIDENT_RESPONDER`, `ANALYST`, `VIEWER`, `AUDITOR`, `COLLECTOR`. Permissions are defined in `packages/security/src/rbac.ts` as an exhaustive mapping; the RBAC layer is **default-deny** (unknown roles/permissions yield no access), covered by tests.

Every protected route declares the permission it requires via `requirePermission(...)` pre-handlers (see `apps/api/src/context.ts`).

## Response action gating (engine-level)

Authorization is decided in `packages/response-engine`, never in route handlers:

- Each action type has a fixed risk (`riskForAction`): LOW, MEDIUM, HIGH, CRITICAL.
- `authorizationFor(risk)` returns the required level; the UI may only *escalate* within what the caller's role permits, and the engine enforces it.
- HIGH-risk actions → `APPROVED_HIGH` (requires approval).
- CRITICAL actions → `EXPLICIT_CRITICAL` (explicit human authorization; the API returns 403 otherwise).
- Approving a pending approval re-runs the originally blocked action atomically (`apps/api/src/routes/incidents.ts` → `/api/approvals/:id/decide`).
- External connectors (EDR, AD, firewall) are **not configured** by default; such actions are recorded as `PENDING`/`FAILED` with explicit `connector not configured` reasons rather than silently "succeeding".

## Ingest security

- `POST /api/ingest` requires an authenticated session with `ingest.write`/`event.write`.
- `POST /api/ingest/collector` requires the shared `x-aegis-collector-token` header (compare `AEGIS_COLLECTOR_TOKEN`), constant-time compared.
- Raw payloads are preserved for DFIR; nothing is dropped at ingest.

## AI analysis grounding

- Analysis is evidence-grounded: statements are typed `fact | inference | assumption | hypothesis` with per-statement confidence; overall grounding status is `GROUNDED | PARTIAL | UNGROUNDED`.
- `insufficientEvidence` is surfaced, and missing evidence is listed — the analyzer is designed to say "not enough evidence" rather than hallucinate.
- `heuristic` provider runs fully offline; `openai`/`hybrid` call OpenAI-compatible endpoints and degrade safely on failure.

## Audit

Every meaningful action writes an immutable row to `audit_log` (actor, action, target, result, metadata, timestamp): logins (including failures), ingest, detection changes/deploys, incident updates, response actions, approval decisions, AI analyses, entity context views. See `apps/api/src/audit.ts` — pre-auth entries fall back to a system tenant so failed logins are still recorded.

## Transport & headers

- Fastify adds `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`.
- CORS restricted to `API_CORS_ORIGIN` (default the Vite dev origin).
- Terminate TLS at your reverse proxy; set `AEGIS_SESSION_COOKIE_SECURE=true` when cookies are used behind HTTPS.

## Production checklist

1. Set strong `AEGIS_JWT_SECRET` (48+ random bytes hex), `AEGIS_BOOTSTRAP_PASSWORD`, `AEGIS_COLLECTOR_TOKEN`, `DB_PASSWORD`.
2. Change/disable the bootstrap admin or move to OIDC federation (documented, not yet implemented).
3. Use PostgreSQL (`DB_DRIVER=postgres`) and run behind a TLS-terminating reverse proxy.
4. Keep `AEGIS_SIMULATION_ENABLED=false`.
5. Grant least-privilege roles; reserve `SUPER_ADMIN` for emergency only.

## Scope & limits (honest boundaries)

- MFA: API endpoints and RBAC plumbing exist (`/api/auth/mfa/*`); enrollment UI and TOTP delivery are **not implemented**.
- OIDC federated login: **not implemented**.
- Secret storage: env vars / secrets manager at deploy time; no secret scanning in CI yet.
