# AEGIS SOC — Deployment

## Local development (no containers)

Requirements: Node.js **>= 22.5**.

```bash
npm install
npm run build
npm run init          # database + bootstrap state
npm run dev           # api + worker (+ collector if enabled) + web
```

- Web UI: http://localhost:5173 (Vite proxies `/api` and `/ws` → localhost:4000)
- API: http://localhost:4000
- Bootstrap login: `admin@aegis.local` / `ChangeMe123!`

### SQLite vs PostgreSQL

- **Dev** (`DB_DRIVER=sqlite`, `DB_PATH=./data/aegis.db`): zero-dependency, built-in `node:sqlite`.
- **Production** (`DB_DRIVER=postgres`): set `DB_HOST/PORT/NAME/USER/PASSWORD`. The `Repo` layer is driver-agnostic; both DDL sets are shipped in `packages/db/src/schema.ts`. `node:sqlite` is *not* available on all Node versions below 22.5 — use Postgres for long-lived environments.

## Production-style start (no containers)

```bash
npm run build
# .env with production settings (see below)
npm run start         # spawns API + worker as long-running processes
```

For the web UI in production, build once and serve statically:

```bash
npm run build --workspace apps/web   # outputs apps/web/dist
# serve apps/web/dist behind the same origin as the API (Vite build is SPA: route all non-API paths to index.html)
```

## Docker Compose

`infrastructure/docker/` provides a full reference stack. See `docker-compose.yml`:

- `postgres` — persistence
- `redis` — bus / cache
- `api` — Fastify service
- `worker` — pipeline service
- `web` — Nginx serving the built SPA and proxying `/api` + `/ws`
- `collector` — optional, simulation enabled explicitly

```bash
docker compose -f infrastructure/docker/docker-compose.yml up --build -d
```

Set `DB_DRIVER=postgres`, `DB_HOST=postgres`, `BUS_DRIVER=redis`, `REDIS_URL=redis://redis:6379`, and strong secrets in the compose environment.

> Docker is the reference path; it was authored from the Dockerfiles/specs below and has **not been executed** in this workspace (no Docker engine available). Treat `up` as the verification step.

## Kubernetes

`infrastructure/k8s/` contains plain manifests (no operator required):

- `namespace.yaml`
- `postgres.yaml` (StatefulSet + PVC + Service)
- `redis.yaml` (Deployment + Service)
- `api.yaml`, `worker.yaml`, `web.yaml` (Deployments + Services)
- `configmap.yaml`, `secret.yaml` (base64-encoded, replace with your secrets)

```bash
kubectl apply -f infrastructure/k8s/
```

Web is served by Nginx; point an ingress or a LoadBalancer at `web` (port 80), routing `/api` and `/ws` to the API service.

## Environment reference

Full reference in `.env.example`. Non-negotiable in production:

| Env | Production value |
| --- | --- |
| `NODE_ENV` | `production` |
| `AEGIS_JWT_SECRET` | 48+ random bytes hex |
| `AEGIS_BOOTSTRAP_PASSWORD` | strong, unique |
| `AEGIS_COLLECTOR_TOKEN` | strong, unique |
| `DB_DRIVER` | `postgres` |
| `DB_PASSWORD` | strong |
| `AI_PROVIDER` | `hybrid` (or `heuristic` if no external model access) |
| `AI_OPENAI_API_KEY` | only if using OpenAI-compatible endpoint |
| `AEGIS_SIMULATION_ENABLED` | `false` |
| `API_CORS_ORIGIN` | your web origin |

## Scaling notes

- The worker is the detection pipeline; scale it horizontally when events lag (`WORKER_POLL_INTERVAL_MS`, batch claim semantics).
- The API is stateless (state lives in Postgres + the bus); scale behind a load balancer.
- Replace the in-memory bus with Redis/Kafka (`BUS_DRIVER`) so multiple API/worker replicas share events and broadcasts.
- Object storage (`S3_*`) is defined in config for evidence/artifact archival; the archival job itself is **not yet implemented**.

## Observability

- Structured logs (`LOG_JSON=true`) streamed to your aggregator.
- `GET /api/system/health` reports db/bus/ai component health.
- OTEL exporter endpoint is configurable (`OTEL_EXPORTER_OTLP_ENDPOINT`) but exporters are **not yet implemented**.
