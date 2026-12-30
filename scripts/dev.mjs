/**
 * Development orchestration: API, worker, and web (Vite) in watch mode.
 * The collector only streams when AEGIS_SIMULATION_ENABLED=true.
 *
 * Usage: node scripts/dev.mjs [--no-web] [--with-collector]
 */
import { spawn } from 'node:child_process';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const args = process.argv.slice(2);
const noWeb = args.includes('--no-web');
const withCollector = args.includes('--with-collector') || process.env.AEGIS_SIMULATION_ENABLED === 'true';

const children = [];
const start = (name, cmd, argsList, cwd = root) => {
  console.log(`[dev] ${name}: ${cmd} ${argsList.join(' ')}`);
  const child = spawn(cmd, argsList, { cwd, stdio: 'inherit', shell: true });
  child.on('exit', (code) => {
    console.log(`[dev] ${name} exited (${code}). Shutting down.`);
    for (const c of children) {
      if (c !== child) try { c.kill(); } catch { /* ignore */ }
    }
    process.exit(code ?? 0);
  });
  children.push(child);
};

process.on('SIGINT', () => {
  for (const c of children) try { c.kill(); } catch { /* ignore */ }
  process.exit(0);
});
process.on('SIGTERM', () => {
  for (const c of children) try { c.kill(); } catch { /* ignore */ }
  process.exit(0);
});

start('api', 'npm', ['run', 'dev', '--workspace', 'apps/api'], root);
start('worker', 'npm', ['run', 'dev', '--workspace', 'apps/worker'], root);
if (withCollector) {
  console.log('[dev] simulation enabled — streaming collector in watch mode');
  start('collector', 'npm', ['run', 'dev', '--workspace', 'apps/collector'], root);
}
if (!noWeb) start('web', 'npm', ['run', 'dev', '--workspace', 'apps/web'], root);

console.log('[dev] all processes launched. Web UI: http://localhost:5173');
