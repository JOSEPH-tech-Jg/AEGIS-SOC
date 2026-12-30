/**
 * Initialize the AEGIS SOC environment: create database, organization,
 * bootstrap admin, baseline detections, playbooks and watchlist indicators.
 *
 * Usage: node scripts/init.mjs
 */
import { env } from 'node:process';

const cfgEnv = Object.fromEntries(Object.entries(env).filter(([k]) => k.startsWith('AEGIS_') || ['DB_PATH', 'API_PORT', 'API_HOST', 'LOG_LEVEL', 'AI_PROVIDER'].includes(k)));
console.log('AEGIS init: creating database + bootstrap state');
console.log(`  db.path     = ${cfgEnv.DB_PATH ?? '(default)'}`);
console.log(`  org         = ${cfgEnv.AEGIS_ORG_SLUG ?? 'aegis'} (${cfgEnv.AEGIS_ORG_NAME ?? 'AEGIS Operations'})`);
console.log(`  admin       = ${cfgEnv.AEGIS_BOOTSTRAP_EMAIL ?? 'admin@aegis.local'}`);

const { startApi } = await import('../apps/api/dist/index.js');
const { repo, stop } = await startApi();

const orgs = repo.listOrganizations();
const admin = orgs.length ? repo.getUserByEmail(orgs[0].id, env.AEGIS_BOOTSTRAP_EMAIL ?? 'admin@aegis.local') : null;
const dets = repo.listDetections(orgs[0]?.id ?? '', 'ACTIVE');
const pbs = repo.listPlaybooks(orgs[0]?.id ?? '');
const inds = repo.listIndicators(orgs[0]?.id ?? '');

console.log('Init complete:');
console.log(`  organization : ${orgs[0]?.name ?? '—'} (${orgs[0]?.id ?? '—'})`);
console.log(`  admin user   : ${admin?.email ?? '—'} role=${admin?.role ?? '—'}`);
console.log(`  detections   : ${dets.length} active`);
console.log(`  playbooks    : ${pbs.length}`);
console.log(`  indicators   : ${inds.length}`);

await stop();
process.exit(0);
