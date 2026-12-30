/**
 * Lint: static sanity checks across the monorepo.
 *  1. All workspaces typecheck.
  2. Package tests pass.
 *  3. Scan for accidental secrets and common "TODO / FIXME" markers.
 *
 * Usage: node scripts/lint.mjs
 */
import { spawnSync } from 'node:child_process';
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const IGNORE = new Set(['node_modules', 'dist', '.git', '.vite', 'coverage']);
const SECRET_HINTS = [
  /AKIA[0-9A-Z]{16}/,
  /sk-[A-Za-z0-9]{20,}/,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
  /(password|secret|token|api[_-]?key)\s*[:=]\s*["'][^"']{12,}["']/i,
];
const TODO_RE = /TODO|FIXME|HACK|XXX/i;

const files = [];
(function walk(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    if (IGNORE.has(e.name)) continue;
    const p = join(dir, e.name);
    if (e.isDirectory()) walk(p);
    else if (/\.(ts|tsx|mjs|js|md|json)$/.test(e.name) && statSync(p).size < 2 * 1024 * 1024) files.push(p);
  }
})(root);

let failed = 0;
console.log('== typecheck ==');
{
  const r = spawnSync('node', ['scripts/typecheck.mjs'], { cwd: root, encoding: 'utf8', stdio: 'inherit', shell: true });
  if (r.status !== 0) failed++;
}

console.log('\n== package tests ==');
{
  const r = spawnSync('npm', ['run', 'test:packages'], { cwd: root, encoding: 'utf8', stdio: 'inherit', shell: true });
  if (r.status !== 0) failed++;
}

console.log('\n== secret scan ==');
let secrets = 0;
for (const f of files) {
  if (f.endsWith('package-lock.json')) continue;
  const text = readFileSync(f, 'utf8');
  for (const re of SECRET_HINTS) {
    if (re.test(text)) {
      secrets++;
      console.log(`  possible secret in ${f.slice(root.length + 1)} (${re})`);
    }
  }
}
if (!secrets) console.log('  no high-entropy secrets detected');

console.log('\n== todo/fixme scan ==');
let todos = 0;
for (const f of files) {
  if (f.endsWith('package-lock.json')) continue;
  const text = readFileSync(f, 'utf8');
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (TODO_RE.test(lines[i])) {
      todos++;
      console.log(`  ${f.slice(root.length + 1)}:${i + 1}  ${lines[i].trim().slice(0, 90)}`);
    }
  }
}
if (!todos) console.log('  no TODO/FIXME markers');

console.log(`\nLint ${failed ? 'FAILED' : 'passed'}`);
process.exit(failed ? 1 : 0);
