/**
 * Cross-platform dev runner for the worker.
 * Runs `tsc --watch` (compile) and `node --watch dist/index.js` (serve)
 * concurrently; stops both when either exits.
 */
import { spawn } from 'node:child_process';
import { dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const children = [];
const shutdown = (code) => {
  for (const c of children) { try { c.kill(); } catch { /* ignore */ } }
  process.exit(code ?? 0);
};
const run = (name, args) => {
  const c = spawn(args[0], args.slice(1), { cwd: here, shell: true, stdio: 'inherit' });
  c.on('exit', (code) => { console.log(`[dev:${name}] exited (${code})`); shutdown(code); });
  children.push(c);
};
process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
process.on('exit', () => { for (const c of children) { try { c.kill(); } catch { /* ignore */ } } });

run('tsc', ['npx', 'tsc', '-p', 'tsconfig.json', '--watch']);
run('node', ['node', '--watch', 'dist/index.js']);