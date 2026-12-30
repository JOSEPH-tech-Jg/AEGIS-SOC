/**
 * End-to-end smoke test: API + worker + collector in a single process.
 * Verifies: bootstrap -> login -> ingest -> detection -> alert -> incident -> AI -> audit.
 *
 * Usage: node scripts/smoke.mjs
 */
import { rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const DB = join(tmpdir(), `aegis-smoke-${Date.now()}.db`);
process.env.DB_PATH = DB;
process.env.API_PORT = '4111';
process.env.API_HOST = '127.0.0.1';
process.env.AEGIS_SIMULATION_ENABLED = 'true';
process.env.LOG_LEVEL = 'info';
process.env.AI_PROVIDER = 'heuristic';

const apiUrl = 'http://127.0.0.1:4111';

async function main() {
  const { startApi } = await import('../apps/api/dist/index.js');
  const { startWorker } = await import('../apps/worker/dist/index.js');
  const { runCollector } = await import('../apps/collector/dist/index.js');

  const { app, repo, stop } = await startApi();
  const worker = startWorker({ publish: () => undefined });

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  async function login() {
    const res = await fetch(`${apiUrl}/api/auth/login`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'admin@aegis.local', password: 'ChangeMe123!' }),
    });
    const body = await res.json();
    if (!res.ok) throw new Error(`login failed: ${JSON.stringify(body)}`);
    return body.token;
  }

  const results = [];
  const check = (name, cond, detail = '') => {
    results.push({ name, ok: !!cond, detail });
    console.log(`${cond ? 'PASS' : 'FAIL'}  ${name}${detail ? ` (${detail})` : ''}`);
  };

  try {
    // 1. Health
    const health = await (await fetch(`${apiUrl}/api/health`)).json();
    check('api health', health.ok === true);

    // 2. Login
    const token = await login();
    check('login issues JWT', typeof token === 'string' && token.split('.').length === 3);
    const auth = { authorization: `Bearer ${token}` };

    // 3. Bootstrap state
    const dets = await (await fetch(`${apiUrl}/api/detections`, { headers: auth })).json();
    check('baseline detections deployed', dets.detections.length >= 5, `count=${dets.detections.length}`);
    const inds = await (await fetch(`${apiUrl}/api/indicators`, { headers: auth })).json();
    check('seed indicators present', inds.indicators.length >= 3, `count=${inds.indicators.length}`);
    const pbs = await (await fetch(`${apiUrl}/api/playbooks`, { headers: auth })).json();
    check('baseline playbooks present', pbs.playbooks.length >= 3, `count=${pbs.playbooks.length}`);

    // 4. Ingest a single event through the token-gated collector path.
    const cTok = process.env.AEGIS_COLLECTOR_TOKEN ?? 'dev-collector-token-change-me';
    const ingestRes = await fetch(`${apiUrl}/api/ingest/collector`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-aegis-collector-token': cTok },
      body: JSON.stringify({ source: 'test', sourceType: 'smoke', eventType: 'process.execution', severity: 'HIGH', user: { name: 'j.smith', privileged: true }, device_hostname: 'WS-TEST-01', process: { name: 'powershell.exe', command_line: 'powershell -enc abc' }, timestamp: new Date().toISOString() }),
    });
    check('collector-token ingest', ingestRes.status === 201);

    // 5. Run the brute-force scenario for ~12 seconds, then allow windowed evaluation.
    console.log('running collector (brute-force, ~12s)...');
    await runCollector({ apiUrl, scenario: 'brute-force', eventsPerSecond: 4, durationMs: 12000 });
    await sleep(6000);

    // 6. Alerts created?
    let alerts = await (await fetch(`${apiUrl}/api/alerts`, { headers: auth })).json().catch(() => null);
    // Alerts are read via incidents list which references alerts; check via repo directly for reliability.
    const alertCount = repo.query('SELECT COUNT(*) AS c FROM alerts WHERE tenant_id IS NOT NULL')[0]?.c ?? 0;
    check('alerts created by detection engine', alertCount > 0, `count=${alertCount}`);

    // 7. Incidents correlated + AI analysis
    const incs = await (await fetch(`${apiUrl}/api/incidents`, { headers: auth })).json();
    check('incidents correlated', incs.incidents.length > 0, `count=${incs.incidents.length}`);
    const inc = incs.incidents[0];
    if (inc) {
      const detail = await (await fetch(`${apiUrl}/api/incidents/${inc.id}/detail`, { headers: auth })).json();
      check('incident detail has alerts+events', (detail.alerts ?? []).length > 0 && (detail.events ?? []).length > 0);
      const analyses = await (await fetch(`${apiUrl}/api/incidents/${inc.id}/analysis`, { headers: auth })).json();
      check('AI analysis persisted', analyses.analyses.length > 0, `count=${analyses.analyses.length}`);
      if (analyses.analyses[0]) {
        const a = analyses.analyses[0];
        check('AI analysis has evidence grounding', Array.isArray(a.statements) && a.statements.length > 0);
        check('AI analysis has recommendations', Array.isArray(a.recommendations) && a.recommendations.length > 0);
        console.log(`      assessment: ${String(a.assessment).slice(0, 140)}`);
      }
    }

    // 8. Audit log records the pipeline activity.
    const audits = await (await fetch(`${apiUrl}/api/audit`, { headers: auth })).json().catch(() => null);
    const auditCount = repo.query('SELECT COUNT(*) AS c FROM audit_log')[0]?.c ?? 0;
    check('audit log populated', auditCount > 0, `count=${auditCount}`);

    // 9. Access control: a forged/weak role is denied by default.
    const denied = await fetch(`${apiUrl}/api/audit`, { headers: { authorization: 'Bearer fake.token.here' } });
    check('unauthenticated access denied', denied.status === 401, `status=${denied.status}`);
  } finally {
    worker.stop();
    await stop();
    for (const f of [DB, `${DB}-wal`, `${DB}-shm`]) rmSync(f, { force: true });
  }

  const failed = results.filter((r) => !r.ok).length;
  console.log(`\n${results.length - failed}/${results.length} checks passed`);
  process.exit(failed ? 1 : 0);
}

main().catch((err) => {
  console.error(`SMOKE FAILED: ${err.message}`);
  process.exit(1);
});
