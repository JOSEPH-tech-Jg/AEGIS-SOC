# AEGIS SOC — Testing

## Layers

| Command | Covers |
| --- | --- |
| `npm run test:packages` | Unit tests: detection-engine (5), risk-engine (5), security (5) via `node --test` |
| `npm run test` | All workspace test scripts |
| `npm run typecheck` | `tsc --noEmit` for every workspace |
| `node scripts/smoke.mjs` | End-to-end acceptance (14 checks) |
| `npm run lint` | Typecheck + tests + secret/TODO scan |

## Unit tests

- `packages/security/src/index.test.ts` — scrypt roundtrip, JWT sign/verify/tamper/expiry, RBAC default-deny, role-permission completeness.
- `packages/detection-engine/src/engine.test.ts` — all built-in detections validate, embedded test cases pass, threshold dedupe, correlation prerequisites, per-user isolation.
- `packages/risk-engine/src/index.test.ts` — severity/confidence/privilege scoring, level mapping, aggregate worst-case bias, attack progression.

Run: `npm run build` first (tests execute compiled `dist`), then `npm run test:packages`.

## End-to-end smoke test

`scripts/smoke.mjs` boots the **real API + worker + collector in one process** against a temporary SQLite DB and asserts the whole pipeline:

1. API health
2. Login issues a 3-part JWT
3. Bootstrap: ≥5 detections, ≥3 indicators, ≥3 playbooks
4. Collector-token ingest accepted (201)
5. Brute-force scenario streams ~12s
6. Alerts created by the detection engine
7. Incidents correlated
8. Incident detail carries alerts + events
9. AI analysis persisted with evidence grounding + recommendations
10. Audit log populated
11. Unauthenticated access denied (401)

```bash
node scripts/smoke.mjs   # → "14/14 checks passed"
```

## Detection test cases

Built-in and custom detections embed `testCases` (`expected: match|no_match`, `event: {...}`). Execute them:

- Automatically in `npm run test` (engine test suite),
- Ad hoc per detection: `POST /api/detections/:id/test` (also exposed in the UI Detections view).

## Verification checklist after changes

1. `npm run build` — all workspaces compile.
2. `npm run typecheck` — every workspace clean.
3. `npm run test:packages` — unit suites green.
4. `node scripts/smoke.mjs` — 14/14.
5. `npm run lint` — no secrets/TODOs introduced.

## Known environment notes

- Requires Node ≥ 22.5 (`node:sqlite`, `node --test`).
- On this machine npm registry is slow — `fetch-retries`/`maxsockets` tuned in `.npmrc`; retry installs once if a fetch flakes.
