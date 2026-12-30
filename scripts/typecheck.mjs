/**
 * Typecheck every workspace (packages and apps) using each workspace's
 * own tsconfig. Web is checked via tsc -b in its build script; this covers
 * all packages and Node apps with strict settings.
 *
 * Usage: node scripts/typecheck.mjs
 */
import { spawnSync } from 'node:child_process';
import { readdirSync, existsSync } from 'node:fs';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const workspaces = ['packages', 'apps'].flatMap((dir) => {
  const full = join(root, dir);
  if (!existsSync(full)) return [];
  return readdirSync(full, { withFileTypes: true })
    .filter((e) => e.isDirectory() && existsSync(join(full, e.name, 'tsconfig.json')))
    .map((e) => join(full, e.name));
});

let failed = 0;
for (const ws of workspaces) {
  const name = ws.slice(root.length + 1).replaceAll('\\', '/');
  const r = spawnSync('npx', ['tsc', '-p', 'tsconfig.json', '--noEmit'], { cwd: ws, encoding: 'utf8', shell: true });
  if (r.status !== 0) {
    failed++;
    console.log(`FAIL  ${name}`);
    console.log((r.stdout || r.stderr).trim());
  } else {
    console.log(`ok    ${name}`);
  }
}

console.log(failed ? `\n${failed} workspace(s) failed typecheck` : '\nAll workspaces typecheck clean');
process.exit(failed ? 1 : 0);
