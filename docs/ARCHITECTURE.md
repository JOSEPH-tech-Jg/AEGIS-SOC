# AEGIS SOC — Architecture

## System overview

```
                       ┌────────────────────────────┐
  telemetry sources    │         apps/collector     │  labeled synthetic scenarios
  (EDR, AD, FW, ...)   └─────────────┬──────────────┘
                                     │ HTTP /api/ingest/collector  (x-aegis-collector-token)
                                     ▼
                       ┌────────────────────────────┐
                       │        apps/api            │  Fastify
                       │  auth · RBAC · ingest      │── WS  ──►  apps/web  (React Command Center)
                       │  detections · incidents    │  bus  ──►  apps/worker
                       │  cases · playbooks · intel │
                       └─────────────┬──────────────┘
                                     │             ┌───────────────────────────┐
                                     ▼             │   packages (pure logic):   │
                       ┌────────────────────────┐  │ events · detection-engine ·│
                       │      packages/db       │  │ risk-engine · ti · graph · │
                       │  SQLite (dev) / PG     │  │ ai-engine · response-engine│
                       └────────────────────────┘  └───────────────────────────┘

  apps/worker pipeline:
  pending events ─► TI enrichment ─► detection engine ─► alerts ─► correlation ─► incidents
                       ─► risk scoring ─► AI analysis (persisted) ─► automated LOW-risk playbooks
```

## Execution model

Three long-running processes (plus the browser):

1. **API** (`apps/api`) — REST endpoints, WebSocket fan-out, auth/RBAC, audit, bootstrap. No detection logic at request time; it persists normalized events and publishes bus messages.
2. **Worker** (`apps/worker`) — polls `pending_events`, enriches with threat intel, runs the `DetectionEngine`, creates alerts with computed risk + *why*, correlates alerts into incidents (attack chains), runs AI analysis, and executes automated playbooks that do not require approval.
3. **Collector** (`apps/collector`) — simulation only. Streams labeled synthetic telemetry; never runs unless `AEGIS_SIMULATION_ENABLED=true`.
4. **Web** (`apps/web`) — Vite dev server proxies `/api` and `/ws` to the API. No business logic in the browser beyond rendering.

The in-process memory bus (`packages/api/src/bus.ts`) is the default. The WebSocket layer (`WebSocketServer({ noServer: true })` in `apps/api`) broadcasts bus topics to authenticated browsers in near real time. Redis/Kafka drivers are documented as production replacements; see `BUS_DRIVER`.

## Data flow, end to end

1. `POST /api/ingest` (bearer token) or `POST /api/ingest/collector` (`x-aegis-collector-token`). Raw payloads are preserved and stored (never dropped) — this is the audit/DFIR source of truth.
2. Events are normalized (`packages/events`): validate, coerce to `UniversalEvent`, dedupe by `eventId`.
3. The worker enriches indicators (IoC matches), evaluates active detections, and for each match:
   - computes `computeRisk()` (`packages/risk-engine`) with per-factor contributions,
   - creates an `Alert` including a `why` object describing the contribution of each factor,
   - correlates alerts into an `Incident`, merging attack chains and appending timeline events,
   - persists an AI `Analysis` (heuristic or OpenAI-compatible provider) with evidence grounding,
   - executes automated playbooks whose policy is LOW risk and approval-free.
4. Analysts interact via the web UI: triage, adjust incident status, request analysis, execute actions (policy-gated), run playbooks, approve/deny approvals. Every action is written to `audit_log`.

## Modules

| Module | Responsibility | Key exports |
| --- | --- | --- |
| `packages/events` | Normalize/validate/dedupe telemetry into `UniversalEvent` | `normalizeEvent`, `validateEvent` |
| `packages/detection-engine` | Match events against rules; ship detections as code | `DetectionEngine`, `validateDetection`, `builtInDetections`, `MITRE_TECHNIQUES` |
| `packages/risk-engine` | Risk score + explanation | `computeRisk`, `riskLevel`, `aggregateRisk` |
| `packages/threat-intelligence` | IoC watchlist, confidence blending, STIX | `blendConfidence`, `classifyIndicators`, `importStixBundle` |
| `packages/graph-engine` | Entity relationship graph | `neighborhoodGraph`, `shortestPath`, `graphFromEvents` |
| `packages/ai-engine` | Evidence-grounded analysis | `analyzeIncident`, `buildAiProvider`, `HeuristicAnalyzer` |
| `packages/response-engine` | Policy-gated response + playbooks | `executeResponseAction`, `PlaybookExecutor`, `riskForAction` |
| `packages/security` | Credentials, tokens, RBAC | `hashPassword`, `signJwt`, `verifyJwt`, `requirePermission` |
| `packages/db` | Persistence layer | `Repo` (all repositories), `openDb`, DDL |

## Key invariants

- **Importable as code, testable in isolation.** Each package has its own `tsconfig.json`; packages compile to `dist` and are imported via workspace `@aegis/*` names under NodeNext ESM. Rebuild packages after edits (`npm run build`).
- **Single source of truth per entity.** The `Repo` class is the only path to persistence; route modules and the worker both use it.
- **Engine-enforced gates.** Authorization is decided in `packages/response-engine` (`executeResponseAction` / `authorizationFor`), not in route handlers, so no endpoint can bypass policy.
- **Config is typed and fail-safe.** `assertSafeConfig` refuses to boot non-development environments with default secrets.
- **Zero native deps.** SQLite via built-in `node:sqlite`; scrypt + HMAC from `node:crypto`. Reliable on Windows/Node 25.

## WebSocket protocol

- Client connects to `/ws` and sends `{ "type": "auth", "token": "<jwt>" }`.
- Server responds `{ topic: "system.hello", ... }` on success.
- Thereafter any bus topic is broadcast, e.g. `alert.created`, `incident.updated`, `ai.analysis`, `response.action`, `case.updated`, `detection.updated`, `playbook.updated`.
- The web client (`apps/web/src/api.ts` → `connectWs`) auto-reconnects with backoff and drives the live "realtime" indicator and toast notifications.

## Bootstrap

On first start (`startApi` → `ensureBootstrap` in `apps/api/src/bootstrap.ts`):

1. Create organization (from `AEGIS_ORG_NAME` / `AEGIS_ORG_SLUG`).
2. Create the bootstrap `SUPER_ADMIN` (from `AEGIS_BOOTSTRAP_EMAIL` / `AEGIS_BOOTSTRAP_PASSWORD`).
3. Deploy 19 built-in detections (as code, with test cases).
4. Deploy 3 baseline playbooks.
5. Seed 5 labeled synthetic watchlist indicators.

Idempotent: re-running `npm run init` is a no-op when state exists.

## Configuration

Typed, environment-driven (`packages/config`). Full reference in `.env.example`. Critical knobs:

| Env | Default | Meaning |
| --- | --- | --- |
| `DB_DRIVER` | `sqlite` | `sqlite` (dev) or `postgres` (prod) |
| `DB_PATH` | `./data/aegis.db` | SQLite file location |
| `BUS_DRIVER` | `memory` | `memory` · `redis` · `kafka` |
| `AI_PROVIDER` | `hybrid` | `heuristic` · `openai` · `hybrid` |
| `AEGIS_COLLECTOR_TOKEN` | dev value | Shared secret for `/api/ingest/collector` |
| `AEGIS_SIMULATION_ENABLED` | `false` | Enable labeled synthetic telemetry |
