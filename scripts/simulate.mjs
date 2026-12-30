/**
 * Run simulated telemetry against a running AEGIS API.
 *
 * Usage:
 *   node scripts/simulate.mjs                          # default scenario for 30s
 *   node scripts/simulate.mjs --scenario brute-force   # one scenario
 *   node scripts/simulate.mjs --scenario all --duration 60000
 */
import { env } from 'node:process';

const args = process.argv.slice(2);
const flag = (name, dflt) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : dflt;
};

const scenario = flag('--scenario', env.AEGIS_SIM_SCENARIO ?? 'all');
const durationMs = Number(flag('--duration', String(env.AEGIS_SIM_DURATION_MS ?? 30000)));
const apiUrl = flag('--api', `http://${env.API_HOST ?? '127.0.0.1'}:${env.API_PORT ?? 4000}`);
const eps = Number(flag('--eps', '5'));

const { runCollector } = await import('../apps/collector/dist/index.js');
console.log(`[simulate] scenario=${scenario} duration=${durationMs}ms eps=${eps} api=${apiUrl}`);
await runCollector({ scenario, durationMs, apiUrl, eventsPerSecond: eps });
console.log('[simulate] done');
process.exit(0);
