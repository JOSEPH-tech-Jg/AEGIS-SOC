/**
 * Production-style start: API + worker as long-running child processes.
 * When AEGIS_SIMULATION_ENABLED=true the collector also streams telemetry
 * continuously (scenario "all", no duration).
 *
 * Usage: node scripts/start.mjs
 * Tip:   set PORT/WEB for the web dev server, or serve apps/web/dist statically.
 */
import { spawn } from 'node:child_process';
import { existsSync } from 'node:fs';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const join = (...p) => resolve(root, ...p);

const children = [];
const start = (name, cmd, args, opts = {}) => {
  console.log(`[start] ${name}: ${cmd} ${args.join(' ')}`);
  const child = spawn(cmd, args, { cwd: root, stdio: ['ignore', 'pipe', 'pipe'], shell: true, ...opts });
  child.stdout.on('data', (d) => process.stdout.write(`[${name}] ${d}`));
  child.stderr.on('data', (d) => process.stderr.write(`[${name}] ${d}`));
  child.on('exit', (code) => {
    console.log(`[start] ${name} exited (${code}). Shutting down all processes.`);
    stopAll();
  });
  children.push(child);
};

const stopAll = () => {
  for (const c of children) {
    try { c.kill(); } catch { /* ignore */ }
  }
  process.exit(0);
};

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

const requireBuilt = (p) => {
  if (!existsSync(join(p, 'dist', 'index.js'))) {
    console.error(`Missing build at ${p}/dist — run "npm run build" first.`);
    process.exit(1);
  }
};

requireBuilt('apps/api');
requireBuilt('apps/worker');
requireBuilt('apps/collector');

process.on('SIGINT', stopAll);
process.on('SIGTERM', stopAll);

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
