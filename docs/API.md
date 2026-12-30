# AEGIS SOC — API reference

Base URL (dev): `http://localhost:4000`. All endpoints except the health/login/collector routes require `Authorization: Bearer <jwt>`.

An OpenAPI-lite route listing is available at `GET /api/openapi.json`.

## Auth

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/auth/login` | `{ email, password, tenantSlug? }` → `{ token, user }` |
| POST | `/api/auth/refresh` | Refresh the session token |
| GET | `/api/auth/me` | Current user + roles/permissions |
| POST | `/api/auth/change-password` | Change own password |
| POST | `/api/auth/mfa/setup` | Begin MFA enrollment |
| POST | `/api/auth/mfa/verify` | Verify MFA challenge |

## Ingest

| Method | Path | Description |
| --- | --- | --- |
| POST | `/api/ingest` | Authenticated batch/stream ingest. Body `{ source, sourceType, events: RawEvent[] }` or a single event |
| POST | `/api/ingest/collector` | Token-gated (`x-aegis-collector-token` header). Body is a single labeled event |

Raw payloads are preserved. Every ingest is audited with accept/reject counts.

## Detections

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/detections` | List (filter `?status=ACTIVE`) |
| GET | `/api/detections/:id` | Get one |
| POST | `/api/detections` | Create (validated) |
| PATCH | `/api/detections/:id` | Update; bumps version, snapshots prior version |
| POST | `/api/detections/:id/deploy` | Activate |
| POST | `/api/detections/:id/rollback` | Roll back to previous version |
| POST | `/api/detections/:id/test` | Run embedded test cases |
| POST | `/api/detections/:id/validate` | Validate without saving |
| GET | `/api/detections/:id/versions` | Version history |
| GET | `/api/mitre/coverage` | ATT&CK matrix + coverage of active rules |

## Incidents & alerts

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/incidents` | List (`?status=`, `?limit=`) |
| GET | `/api/incidents/:id` | Get |
| GET | `/api/incidents/:id/detail` | Bundle: incident, alerts, events, timeline, response actions, approvals, AI analyses, linked cases, active playbooks |
| PATCH | `/api/incidents/:id` | Update fields (title, summary, severity, status, owner, tags) — adds a timeline event |
| POST | `/api/incidents/:id/analyze` | Run AI analysis now |
| GET | `/api/incidents/:id/analysis` | Recent analyses |
| GET/POST | `/api/incidents/:id/timeline` | Read / append timeline entries |
| GET | `/api/incidents/:id/graph` | Event-derived entity graph |
| POST | `/api/incidents/:id/actions` | Execute a response action (policy-gated) |
| GET | `/api/incidents/:id/actions` | Response actions for the incident |
| POST | `/api/incidents/:id/playbooks/:pbId/run` | Run a playbook against the incident |

## Approvals

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/approvals` | Pending approvals |
| POST | `/api/approvals/:id/decide` | `{ decision: APPROVED \| DENIED \| MORE_EVIDENCE, rationale }` — approving executes the blocked action atomically |

## Alerts

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/alerts` | List (`?status=`, `?incidentId=`, `?limit=`) |
| GET | `/api/alerts/:id` | Get |
| PATCH | `/api/alerts/:id` | `{ status, incidentId }` |

## Events

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/events` | Search (`?q=` raw-content contains, `?eventType=`, `?from=`/`?to=`, `?limit=`) |
| GET | `/api/events/:id` | Raw event |

## Cases

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/cases` | List |
| GET | `/api/cases/:id` | Case + notes + tasks |
| POST | `/api/cases` | Create |
| PATCH | `/api/cases/:id` | Update (closing records `closureReason`) |
| POST | `/api/cases/:id/notes` | Add note |
| POST | `/api/cases/:id/tasks` | Add task |
| PATCH | `/api/cases/:id/tasks/:taskId` | `{ status: TODO \| IN_PROGRESS \| DONE }` |

## Threat intelligence

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/indicators` | Watchlist |
| POST | `/api/indicators` | Add indicator |
| GET | `/api/indicators/search` | Search |
| POST | `/api/indicators/stix` | Import STIX 2.1 bundle `{ bundle }` → `{ imported }` |
| GET | `/api/indicators/candidates` | Candidate indicators from observed events |

## Entities & graph

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/entities/search?q=` | Search entities (IP/host/user/hash) |
| GET | `/api/entities/:id/context` | Global investigation context (incidents, alerts, events, indicators) |
| GET | `/api/entities/:id/graph?depth=` | Neighborhood graph (depth ≤ 3) |
| GET | `/api/entities/:id/path/:target` | Shortest path between entities |
| POST | `/api/graph/from-events` | `{ eventIds }` → derived graph |

## Assets & vulnerabilities

| Method | Path | Description |
| --- | --- | --- |
| GET/POST | `/api/assets` | List / create |
| GET/PATCH | `/api/assets/:id` | Get / update |
| GET/POST | `/api/vulnerabilities` | List / create |
| PATCH | `/api/vulnerabilities/:id` | Update |

## Playbooks

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/playbooks` | List |
| GET | `/api/playbooks/:id` | Get |
| POST | `/api/playbooks` | Create (validated step graph) |
| PATCH | `/api/playbooks/:id` | Update (name, description, triggers, steps, status, requiresApproval) |
| GET | `/api/playbooks/:id/executions` | Execution history |

## Observability & system

| Method | Path | Description |
| --- | --- | --- |
| GET | `/api/alerts` | (see above) |
| GET | `/api/audit` | Audit log (`?limit=`) |
| GET | `/api/dashboard/stats` | Command-center aggregates (KPIs, risk bands, MITRE stages) |
| GET | `/api/health` | Liveness (unauthenticated) |
| GET | `/api/system/health` | Component health (db, bus, ai) |
| GET | `/api/system/config` | Effective config (redacted) |
| GET | `/api/meta` | Service metadata + capabilities |
| GET | `/api/openapi.json` | Route listing |

## Conventions

- **Errors**: `{ error: string, reason?: string, issues?: any[] }` with appropriate status codes (400/401/403/404/409/422).
- **RBAC**: routes carry a permission pre-handler; the union of permissions is defined in `packages/security` (`event.write`, `alert.write`, `incident.write`, `detection.create|write|deploy`, `response.execute`, `response.approve`, `playbook.execute|write|read`, `case.read|write`, `entity.read`, `threatintel.read|manage`, `asset.read|write`, `vulnerability.read|write`, `ai.ask`, `audit.read`, `dashboard.read`, `ingest.write`, `simulation.run`).
- **Timestamps** are ISO-8601 strings; ids are opaque UUIDs.
