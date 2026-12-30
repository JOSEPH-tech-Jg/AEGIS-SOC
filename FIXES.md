# AEGIS SOC — Full Fix & Troubleshooting Log

This document records, from start to finish, every issue encountered while bringing
**AEGIS SOC** (`my product` monorepo) up and running on this machine, along with the
root causes, the exact changes made, and every command that was executed to diagnose
and verify each fix.

---

## 1. Session metadata

| Item | Value |
| --- | --- |
| Project path | `C:\Users\josep\OneDrive\Desktop\my product` |
| Environment | Windows (PowerShell 5.1), Node.js `v25.8.0` |
| Monorepo type | npm workspaces (`apps/*`, `packages/*`), TypeScript, ESM |
| Package manager | npm (`node_modules/` already present at start) |
| Goal | `npm run dev` → API `:4000`, Worker, Web UI `:5173` |
| Bootstrap login | `admin@aegis.local` / `ChangeMe123!` |

Key startup flow (from `package.json`):

```bash
npm install          # install + create workspace symlinks
npm run build        # compile all packages/apps to dist/
npm run init         # bootstrap org + admin + detections/playbooks/indicators
npm run seed         # optional: init + simulated telemetry burst (demo data)
npm run dev          # API + worker (+ collector if enabled) + Vite watch
npm run start        # production-style: long-running API + worker (+ collector)
```

---

## 2. Environment context (important!)

The project folder was **moved / copied** from a previous location:

```
Old: C:\Users\josep\OneDrive\Desktop\soc product 1
New: C:\Users\josep\OneDrive\Desktop\my product
```

npm workspaces do not store symlinks (junctions) as relative paths — they store
**absolute paths**. After copying the folder, every junction in `node_modules/@aegis`
still pointed at the **old** directory. This single fact caused the first two
breakages below.

---

## 3. Issue-by-issue breakdown (chronological)

### Issue #1 — `ERR_MODULE_NOT_FOUND: Cannot find package '@aegis/db'`

#### Symptom
`npm run dev` launched, but the API and worker crashed immediately:

```
Error [ERR_MODULE_NOT_FOUND]: Cannot find package '@aegis/db' imported from
  C:\Users\josep\OneDrive\Desktop\my product\apps\api\dist\index.js
```

In parallel, `tsc --watch` reported **82 errors** of the form:

```
src/routes/cases.ts(3,27): error TS2307: Cannot find module '@aegis/types' or its corresponding type declarations.
src/routes/detections.ts(2,27): error TS2307: Cannot find module '@aegis/db' ...
  ... plus many cascading TS7006 'implicitly has an any type' errors
```

The UI loaded (Vite returned 200) but the API port `4000` never opened.

#### Root cause
`node_modules/@aegis` contained **junctions** pointing to the old folder:

```
db  Junction {C:\Users\josep\OneDrive\Desktop\soc product 1\packages\db}
...
```

So none of the internal packages (`@aegis/db`, `@aegis/types`, `@aegis/events`, …)
could be resolved at import time. The TypeScript `TS2307` errors and the downstream
`TS7006` errors were all cascades of this one root cause.

#### Diagnosis commands

```powershell
# Check the workspace links and their targets
Get-ChildItem -LiteralPath "node_modules/@aegis" | Select-Object Name, LinkType, Target

# Output confirmed: LinkType = Junction, Target = ...\soc product 1\...
```

#### Fix

Remove the stale junction directory and let npm recreate the links against the
current folder:

```powershell
Remove-Item -LiteralPath "node_modules/@aegis" -Recurse -Force
npm install --no-audit --no-fund
```

Verify the links now resolve inside the new project path:

```powershell
(Get-Item -LiteralPath "node_modules/@aegis/db").Target
# => C:\Users\josep\OneDrive\Desktop\my product\packages\db
```

Rebuild everything:

```bash
npm run build
```

Result: build completed with **0 errors**.

---

### Issue #2 — Worker crashed at boot (unhandled WebSocket `error` event)

#### Symptom
After fixing the links, the dev environment started the API successfully, but the
worker exited with code 1:

```
[start] worker exited (1). Shutting down all processes.

throw er; // Unhandled 'error' event

AggregateError [ECONNREFUSED]:
    ...
Emitted 'error' event on WebSocket instance at:
    at emitErrorAndClose (C:\Users\...\node_modules\ws\lib\websocket.js:1060:13)
```

Because `scripts/start.mjs` shuts down **all** children when any single child exits,
this cascaded: worker crash → API and collector torn down too.

#### Root cause
`createApiWsPublisher()` in `apps/worker/src/index.ts` created a `ws` WebSocket
client that connects to the API's realtime bus (`ws://localhost:4000/ws`) **without
attaching any `error` / `unexpected-response` handlers**.

The API takes a few hundred milliseconds to bind port `4000`. When the worker
connects during that window, the TCP connect fails (`ECONNREFUSED`), the WebSocket
emits an `error` event, and Node's default behavior for an unhandled `'error'` event
is to **crash the process**.

#### Fix

Add `error` and `unexpected-response` handlers so a failed connection only logs a
warning instead of terminating the worker. File: `apps/worker/src/index.ts` (lines 24–30):

```ts
const ws = new WebSocket(`${url}/ws`, { headers: { authorization: `Bearer ${cfg.collectorToken}` } });
ws.on('error', (err) => {
  log.warn(`api ws publisher connection failed: ${err.message}`);
});
ws.on('unexpected-response', () => {
  log.warn('api ws publisher received an unexpected response from the API');
});
```

Rebuild the worker:

```bash
npm run build --workspace apps/worker
```

#### Verification
After the fix, the worker start log shows a warning instead of a crash:

```
[worker] INFO  worker: worker started (poll interval 1000ms)
[worker] WARN  worker: api ws publisher connection failed:
[api]    INFO  api: AEGIS SOC API listening on http://0.0.0.0:4000
```

---

### Issue #3 — Login succeeded but the app kicked you back out (500 on `/api/auth/me`)

#### Symptom
- First browser: `admin@aegis.local` / `ChangeMe123!` → **"invalid credentials"**.
- Second browser (fresh): no error message, but the page did not enter the Command
  Center — the password field simply cleared.

Direct API tests showed the credentials were **correct**:

```powershell
$body = '{"email":"admin@aegis.local","password":"ChangeMe123!"}'
Invoke-RestMethod -Uri "http://localhost:4000/api/auth/login" -Method Post `
  -ContentType "application/json" -Body $body
# => returned a valid JWT token + SUPER_ADMIN user
```

The login POST itself worked (HTTP 200). But the **next** call the UI makes after
login failed:

```
GET /api/auth/me
500 {"error":"require is not defined",
     "stack":"ReferenceError: require is not defined
        at permissionsFor (apps/api/dist/routes/auth.js:102:5) ..."}
```

#### Root cause
`apps/api` is an ESM package (`"type": "module"` in `apps/api/package.json`). In ESM,
the CommonJS `require(...)` global is **not defined**.

`permissionsFor()` in `apps/api/src/routes/auth.ts` still used a "lazy require"
workaround:

```ts
function permissionsFor(role: string) {
  // Lazy require to avoid top-level circular import
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  return require('@aegis/security').permissionsFor(role);
}
```

This was pointless — `@aegis/security` was **already imported at the top of the
file**, so there was no circular import to avoid. A second latent bug used
`require('node:crypto')` inside `verifyTotp()` (silently breaking MFA once enabled).

The UI relies on `/api/auth/me` to load the user profile + permissions after login;
its failure is what turned a successful login into an apparent sign-out loop.

#### Fix

`apps/api/src/routes/auth.ts`:

1. Add `permissionsFor` to the existing static import:
   ```ts
   import { hashPassword, verifyPassword, signJwt, permissionsFor } from '@aegis/security';
   ```
2. Add node:crypto imports at the top:
   ```ts
   import { createHmac, randomBytes } from 'node:crypto';
   ```
3. Replace the lazy `require` wrapper with a typed static call:
   ```ts
   function permFor(role: string) {
     return permissionsFor(role as import('@aegis/types').Role);
   }
   ```
   and update the caller:
   ```ts
   reply.send({ user: safe(user), permissions: permFor(user.role) });
   ```
4. Remove the `require('node:crypto')` inside `verifyTotp`:
   ```ts
   const hmac = createHmac('sha1', key).update(buf).digest();
   ```

Rebuild and confirm no `require(` remains in the compiled output:

```bash
npm run build --workspace apps/api
```

```powershell
Select-String -Path "apps/api/dist/routes/auth.js" -Pattern "require\("
# (no matches — clean)
```

#### Verification
```powershell
$login = Invoke-RestMethod -Uri "http://localhost:5173/api/auth/login" -Method Post `
  -ContentType "application/json" -Body '{"email":"admin@aegis.local","password":"ChangeMe123!"}'
$h = @{ authorization = "Bearer $($login.token)" }
Invoke-RestMethod -Uri "http://localhost:5173/api/auth/me" -Headers $h
# => 200, user=admin@aegis.local, permissions=33
```

---

### Issue #4 — Collector crashed at startup and tore down the whole stack

#### Symptom
With `AEGIS_SIMULATION_ENABLED=true`, `npm run start` launched API, worker, and
collector simultaneously. The collector made its first API login **before** the API
had bound port `4000`:

```
[collector] ERROR collector: collector failed: fetch failed
[start] collector exited (1). Shutting down all processes.
```

The stack then died (API + worker + collector) because `start.mjs` kills everything
when any child exits.

#### Root cause
There was **no readiness gate** in `scripts/start.mjs`: the worker and collector were
spawned immediately after the API, with no wait for the API health endpoint.

#### Fix

`scripts/start.mjs`:

1. Added a `waitForApi(url, timeoutMs)` helper that polls `GET /api/system/health`
   every 500 ms (default 30 s timeout):

   ```js
   const waitForApi = async (url, timeoutMs = 30000) => {
     const deadline = Date.now() + timeoutMs;
     while (Date.now() < deadline) {
       try {
         const res = await fetch(`${url}/api/system/health`);
         if (res.ok) {
           console.log(`[start] API ready at ${url}`);
           return;
         }
       } catch {
         /* API not listening yet */
       }
       await new Promise((r) => setTimeout(r, 500));
     }
     console.warn(`[start] API not ready within ${timeoutMs}ms; starting workers anyway.`);
   };
   ```

2. Reordered startup so the worker and collector launch **only after** the API is
   healthy:

   ```js
   start('api', 'node', ['apps/api/dist/index.js']);

   const apiPort = process.env.API_PORT ?? '4000';
   await waitForApi(`http://127.0.0.1:${apiPort}`);

   start('worker', 'node', ['apps/worker/dist/index.js']);

   if (process.env.AEGIS_SIMULATION_ENABLED === 'true') {
     console.log('[start] simulation enabled — collector streaming continuously');
     start('collector', 'node', ['apps/collector/dist/index.js', '--scenario', 'all']);
   } else {
     console.log('[start] AEGIS_SIMULATION_ENABLED is not true — collector idle.');
     console.log('        Start it later with: npm run simulate -- --scenario all');
   }
   ```

#### Verification
After the fix the start log shows the API becoming ready before the worker/collector
start, and the collector streams continuously:

```
[start] API ready at http://127.0.0.1:4000
[start] worker: node apps/worker/dist/index.js
[start] simulation enabled — collector streaming continuously
[collector] INFO  collector: collector progress: 560 events pushed (5/s)
[worker]    INFO  worker: alert created: ... (risk 67)
```

---

### Issue #5 — Empty dashboard after login (no demo data)

#### Symptom
After successfully logging in, the Command Center dashboard showed all zeros:

```
incidents = 0, alerts = 0, events = 0, entities = 0   (indicators = 5, audit = 11)
```

#### Root cause
A database inspection showed only a single freshly-initialized org with the admin
user and **no telemetry** (0 events, 0 alerts, 0 incidents). The DB had never been
seeded. Additionally, `npm run seed` — and the collector in general — **refuse to run
unless `AEGIS_SIMULATION_ENABLED=true`** (guard in
`apps/collector/src/index.ts:162-165`):

```ts
if (!cfg.simulation.enabled) {
  log.info('AEGIS_SIMULATION_ENABLED is false; collector not running (pass --enable to run).');
  return;
}
```

The app reads config straight from `process.env` and does **not** auto-load a `.env`
file, so the flag must be set in the launching shell.

#### Fix (two steps)

1. Seed demo data with simulation enabled:
   ```powershell
   $env:AEGIS_SIMULATION_ENABLED='true'
   npm run seed
   ```
   Result:
   ```
   Seed complete:
     events    : +39 (39 total)
     alerts    : 21
     incidents : 11
     ai analyses: 11
     entities  : 54
   ```

2. Launch the live stack with simulation enabled so the collector keeps streaming:
   ```powershell
   $env:AEGIS_SIMULATION_ENABLED='true'
   npm run start        # separate terminal / background
   npm run dev --workspace apps/web
   ```

#### Verification
```powershell
$login = Invoke-RestMethod -Uri "http://localhost:5173/api/auth/login" -Method Post `
  -ContentType "application/json" -Body '{"email":"admin@aegis.local","password":"ChangeMe123!"}'
$h = @{ authorization = "Bearer $($login.token)" }
Invoke-RestMethod -Uri "http://localhost:5173/api/dashboard/stats" -Headers $h
# => incidents=12 alerts=23 events=54 entities=68  (and growing live)
```

---

## 4. How the app is currently running

Services currently up (as of the end of this session):

| Service | URL | Notes |
| --- | --- | --- |
| AEGIS API | `http://localhost:4000` | Health: `/api/system/health` |
| Worker | (internal, no port) | Polls pending events, correlates, AI, playbooks |
| Collector | (streams to API) | Scenario `all`, ~5 events/sec, only when `AEGIS_SIMULATION_ENABLED=true` |
| Web UI | `http://localhost:5173` | Vite dev server, proxies `/api` → `:4000` and `/ws` → WS |

Command-line verification used during this session:

```powershell
# Health check
curl.exe -s http://localhost:4000/api/system/health

# Login
Invoke-RestMethod -Uri "http://localhost:4000/api/auth/login" -Method Post `
  -ContentType "application/json" -Body '{"email":"admin@aegis.local","password":"ChangeMe123!"}'

# Ports listening
Get-NetTCPConnection -LocalPort 4000,5173 -State Listen | Select-Object LocalPort, OwningProcess
```

> Note: PowerShell / curl JSON gotcha seen during the session — inside PowerShell a
> single-quoted string is the safe way to send JSON to curl, e.g.
> `-d '{"email":"admin@aegis.local","password":"ChangeMe123!"}'`; escaped double
> quotes (`\"`) sent via a double-quoted PowerShell string produced
> `Body is not valid JSON`.

### Useful commands for later

```bash
npm run dev                                            # watch mode (API+worker+web)
npm run dev -- --no-web                                # watch mode, API+worker only
npm run start                                          # prod-style, long-running
npm run simulate -- --scenario brute-force --duration 30000  # one-off simulated burst
npm run seed                                           # init + demo data burst
npm run test                                           # workspace tests
npm run typecheck                                      # TS check all workspaces
npm run lint                                           # typecheck + tests + secret scan
node scripts/smoke.mjs                                 # end-to-end acceptance (14 checks)
```

To enable the streaming collector in any mode, set the flag in the shell that
launches the process:

```powershell
$env:AEGIS_SIMULATION_ENABLED='true'
```

---

## 5. Summary table

| # | Issue | Root cause | Fix | File(s) changed |
| --- | --- | --- | --- | --- |
| 1 | `ERR_MODULE_NOT_FOUND: '@aegis/db'`; 82 TS errors | npm workspace junctions pointed at old folder (`soc product 1`) after a folder move | Recreated workspace links (`Remove-Item` + `npm install`); rebuilt | `node_modules/@aegis/*` |
| 2 | Worker exited(1) at boot | Unhandled `ws` `error`/`unexpected-response` events when API hadn't bound port 4000 yet | Attached warning handlers to the publisher WebSocket | `apps/worker/src/index.ts` |
| 3 | `500 require is not defined` on `/api/auth/me` (login bounced back) | `require()` used inside ESM `apps/api`; neither `permissionsFor` nor `node:crypto` lazy loads were needed | Replaced with static imports; removed both `require()` calls | `apps/api/src/routes/auth.ts` |
| 4 | Collector crashed at boot; stack torn down | No readiness gate before spawning worker/collector in `start.mjs` | Added `waitForApi()` health poll; worker/collector start only after API is healthy | `scripts/start.mjs` |
| 5 | Empty dashboard / "nothing happened" | DB never seeded; collector + `npm run seed` gated behind `AEGIS_SIMULATION_ENABLED=true` and `.env` is not auto-loaded | Seeded with flag enabled; launched stack with the flag so the collector streams live data | `(run-time only)` |

---

## 6. Final state

Login: **`admin@aegis.local` / `ChangeMe123!`**

/ End of log. /