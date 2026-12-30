/**
 * Seed the environment with a baseline plus a burst of simulated telemetry
 * (benign scenario) so the Command Center has data to visualize immediately.
 *
 * Usage: node scripts/seed.mjs
 */
import { env } from 'node:process';

console.log('AEGIS seed: bootstrap + simulated telemetry burst');

const { startApi } = await import('../apps/api/dist/index.js');
const { startWorker } = await import('../apps/worker/dist/index.js');
const { runCollector } = await import('../apps/collector/dist/index.js');

const { app, repo, stop } = await startApi();
const worker = startWorker({ publish: () => undefined });

const apiUrl = `http://${env.API_HOST ?? '127.0.0.1'}:${env.API_PORT ?? 4000}`;
const orgs = repo.listOrganizations();
const tid = orgs[0]?.id ?? '';
const beforeEvents = repo.query('SELECT COUNT(*) AS c FROM events WHERE tenant_id = ?', [tid])[0]?.c ?? 0;

console.log('collector: running benign + brute-force scenarios (~20s of simulated telemetry)...');
try {
  await runCollector({ apiUrl, scenario: 'benign', eventsPerSecond: 6, durationMs: 10000 });
  await runCollector({ apiUrl, scenario: 'brute-force', eventsPerSecond: 5, durationMs: 10000 });
} catch (err) {
  console.error(`seed collector error: ${err.message}`);
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
await sleep(4000); // let the worker finish processing the window

const afterEvents = repo.query('SELECT COUNT(*) AS c FROM events WHERE tenant_id = ?', [tid])[0]?.c ?? 0;
const alertCount = repo.query('SELECT COUNT(*) AS c FROM alerts WHERE tenant_id = ?', [tid])[0]?.c ?? 0;
const incidentCount = repo.query('SELECT COUNT(*) AS c FROM incidents WHERE tenant_id = ?', [tid])[0]?.c ?? 0;
const analysisCount = repo.query('SELECT COUNT(*) AS c FROM ai_analyses WHERE tenant_id = ?', [tid])[0]?.c ?? 0;
const entityCount = repo.query('SELECT COUNT(*) AS c FROM entities WHERE tenant_id = ?', [tid])[0]?.c ?? 0;

console.log('Seed complete:');
console.log(`  events    : +${afterEvents - beforeEvents} (${afterEvents} total)`);
console.log(`  alerts    : ${alertCount}`);
console.log(`  incidents : ${incidentCount}`);
console.log(`  ai analyses: ${analysisCount}`);
console.log(`  entities  : ${entityCount}`);
console.log('Sign in at the web UI with admin@aegis.local / ChangeMe123!');

worker.stop();
await stop();
process.exit(0);
