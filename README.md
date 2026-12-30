# AEGIS SOC

**A**daptive **E**nterprise **G**uard & **I**ntelligence **S**ystem — an AI-native, defensive Security Operations Center platform.

AEGIS is a full security operations platform implemented as a TypeScript monorepo: **collect → normalize → detect → correlate → score risk → open incidents → AI analyze (evidence-grounded) → human-approved response → full audit trail.** Every conclusion is grounded in evidence, every high-risk action requires human approval, and everything is auditable.

This is a real, runnable product — not a mockup. Simulated telemetry is explicitly labeled and must be enabled.

---

## Feature map

| Layer | Packages / apps | What it does |
| --- | --- | --- |
| Collection | `apps/collector` | Streams telemetry to the ingest API (token-gated, labeled synthetic scenarios) |
| Ingestion | `apps/api` → `/api/ingest` | Batch/stream ingestion, collector token gate, rate limiting, raw payload preserved |
| Normalization | `packages/events` | Validation, normalization into a universal event schema, dedupe |
| Detection | `packages/detection-engine` | Sigma / threshold / correlation / sequence / IOC / behavioral rules, 19 built-in detections, detection-as-code with test cases, MITRE ATT&CK mapping |
| Correlation | `apps/worker` | Correlates alerts into incidents, builds an attack chain, maintains the entity knowledge graph |
| Risk | `packages/risk-engine` | Explains **why** an alert is risky with per-factor contributions |
| Incident mgmt | `apps/api` | Incident state machine, timeline, cases, tasks, notes |
| AI analysis | `packages/ai-engine` | Evidence-grounded analyzer: grounding status, reasoning statements, confidence, missing evidence, recommendations |
| Response | `packages/response-engine` | Policy-gated action execution, playbook executor, approval workflows |
| Threat intel | `packages/threat-intelligence` | Indicator watchlist, STIX 2.1 import, confidence blending |
| Entity graph | `packages/graph-engine` | Neighborhood graph, shortest-path, event-derived incident graph |
| UI | `apps/web` | React Command Center: dashboard, incidents, alerts, events, detections, cases, threat intel, entities & graph, playbooks, audit, health |
| Auth/RBAC | `packages/security`, `apps/api` | Scrypt password hashing, HMAC JWT, role-based access control, audit of every action |
| Data | `packages/db` | Full relational schema on SQLite (dev) or PostgreSQL (prod), repositories for every entity |

## Quick start

Requirements: Node.js **>= 22.5** (uses the built-in `node:sqlite`). Windows, macOS, Linux.

```bash
# 1. Install and build everything
npm install
npm run build

# 2. Initialize the database (org, admin, baseline detections/playbooks/indicators)
npm run init

# 3. (Optional) populate sample data: benign + brute-force simulated telemetry
npm run seed

# 4. Start API + worker + web in watch mode
npm run dev

# Web UI:            http://localhost:5173
# API:               http://localhost:4000  (OpenAPI-lite listing at /api/openapi.json)
# Health:            http://localhost:4000/api/system/health
```

Sign in with the bootstrap account `admin@aegis.local` / `ChangeMe123!` (change it in production).

> Simulation is always opt-in. Set `AEGIS_SIMULATION_ENABLED=true` in `.env` (or `npm run simulate`) to stream labeled synthetic telemetry. All seed indicators and events are tagged `synthetic` / `seed`.

## Common commands

| Command | Purpose |
| --- | --- |
| `npm run init` | Create/verify DB, org, admin, baseline detections/playbooks/indicators |
| `npm run seed` | Init + simulated telemetry burst to populate demo data |
| `npm run dev` | API + worker (+ collector if enabled) + Vite web dev server |
| `npm run start` | Production-style: API + worker as long-running processes |
| `npm run simulate -- --scenario brute-force --duration 30000` | Stream a simulated scenario |
| `npm run test` | Run all workspace tests |
| `npm run typecheck` | Typecheck every workspace |
| `npm run lint` | Typecheck + tests + secret/TODO scan |
| `node scripts/smoke.mjs` | End-to-end acceptance test (14 checks, API+worker+collector in one process) |

## Repository layout

```
apps/
  api/          Fastify REST + WebSocket bus + auth/RBAC + all route modules
  worker/       Async pipeline: pending events → TI enrich → detect → alert → incident → AI → auto playbook
  collector/    Simulated telemetry scenarios (brute-force, compromise, lateral movement, ransomware-like, benign)
  web/          React + Vite Command Center
packages/
  types/        Shared domain types (events, detections, incidents, playbooks, …)
  config/       Environment-driven typed configuration + safe-config assertions
  logging/      Structured, redaction-aware logger
  db/           SQLite (node:sqlite) + PostgreSQL repos and full schema
  events/       Normalization / validation / dedupe
  detection-engine/  Sigma/threshold/correlation/sequence/IOC/behavioral engine + MITRE + 19 rules
  risk-engine/  Risk scoring with per-factor explanation
  threat-intelligence/  IOC watchlist, STIX import, confidence blending
  graph-engine/ Entity knowledge graph operations
  ai-engine/    Evidence-grounded analyzer (heuristic + OpenAI-compatible provider)
  response-engine/     Policy-gated action execution + playbook executor
  security/     Scrypt hashing, HMAC JWT, RBAC
infrastructure/
  docker/       Docker Compose (postgres, redis, minio, services)
  k8s/          Kubernetes manifests
docs/           Architecture, API, security, deployment, detection engine, playbooks, DFIR, testing
scripts/        init, seed, dev, start, simulate, smoke, typecheck, lint
```

## Design principles

- **Defensive only.** Response actions are containment/remediation (isolation, revocation, password reset, block indicators). Nothing destructive.
- **Evidence-grounded AI.** The analyzer emits grounding status, reasoning statements (fact / inference / assumption / hypothesis), confidence per statement, and missing-evidence gaps. Heuristic analysis always works offline.
- **Human approval gates.** The response engine hard-gates action execution by risk (`riskForAction` → authorization). High-risk and critical actions cannot execute without approval; approvals re-run the blocked action atomically.
- **Audit-everything.** Login, ingest, detection changes, actions, approvals, AI analyses, entity lookups — all written to the audit log.
- **Labeled simulation.** Nothing fake is presented as real. Synthetic data carries `synthetic`/`seed` tags and simulation must be enabled explicitly.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [API reference](docs/API.md)
- [Security & RBAC](docs/SECURITY.md)
- [Deployment (Docker/K8s/Postgres)](docs/DEPLOYMENT.md)
- [Detection engine](docs/DETECTION_ENGINE.md)
- [Response playbooks](docs/PLAYBOOKS.md)
- [DFIR workflow](docs/DFIR.md)
- [Testing](docs/TESTING.md)

## Roadmap / not yet implemented

The following are documented targets, **not implemented** in this codebase: Redis/Kafka/S3 connectors (in-process/memory fallbacks are used), OpenID Connect federated login, MFA enrollment UI, notification delivery (SMTP/webhook), and OTEL exporters. Feature boundaries are explicit in the code so nothing masquerades as complete when it is not.

## License

See `LICENSE`.
