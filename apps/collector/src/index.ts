import { getConfig } from '@aegis/config';
import { createLogger } from '@aegis/logging';
import type { RawIngestPayload } from '@aegis/types';

const log = createLogger('collector');

/**
 * Simulated telemetry collectors.
 *
 * Safety:
 *  - Only runs when AEGIS_SIMULATION_ENABLED=true (default false).
 *  - All events are synthetic and tagged `simulation` + `synthetic`.
 *  - Nothing destructive is ever emitted; this only feeds the detection pipeline.
 *
 * Transport: authenticates to the API as the bootstrap admin, then POSTs batches
 * of normalized-raw events to /api/ingest (full dedup + knowledge-graph path).
 */

interface Scenario {
  name: string;
  rate: number; // fraction of the configured events-per-second
  tick(ctx: TickContext): RawIngestPayload[] | undefined;
}

interface TickContext {
  now(): string;
  user: string;
  host: string;
  srcIp: string;
  c2Ip: string;
  c2Domain: string;
  step: number;
}

const USERS = ['j.smith', 'a.jones', 'r.patel', 'k.williams', 't.nguyen', 'svc-backup'];
const HOSTS = ['WS-7421', 'WS-8890', 'SRV-DB-01', 'SRV-WEB-02', 'WS-3305', 'DC-01'];
const EXT_IPS = ['45.227.255.205', '91.240.118.72', '185.220.101.4', '103.93.78.156'];
const C2_DOMAIN = 'c2-synth.example-ai.net';
const C2_IP = '45.227.255.205';

const scenarios: Record<string, Scenario> = {
  'brute-force': {
    name: 'Brute Force + Success-After-Failures',
    rate: 0.7,
    tick(ctx) {
      const out: RawIngestPayload[] = [];
      const src = EXT_IPS[ctx.step % EXT_IPS.length];
      const target = USERS[ctx.step % USERS.length];
      // 6 failed logins per tick, then every 5th tick a success.
      for (let i = 0; i < 6; i++) {
        out.push({
          source: 'windows-security', sourceType: 'windows', eventType: 'authentication.login.failed',
          severity: 'LOW', timestamp: ctx.now(), user: { name: target, domain: 'acme.local' },
          src_ip: src, dst_ip: '10.0.0.5', device_hostname: 'DC-01',
          auth_result: 'failure', auth_method: 'password', failure_reason: 'invalid_password',
          tags: ['simulation', 'synthetic'], step: ctx.step,
        });
      }
      if (ctx.step % 5 === 0) {
        out.push({
          source: 'windows-security', sourceType: 'windows', eventType: 'authentication.login.success',
          severity: 'MEDIUM', timestamp: ctx.now(), user: { name: target, domain: 'acme.local' },
          src_ip: src, dst_ip: '10.0.0.5', device_hostname: 'DC-01',
          auth_result: 'success', auth_method: 'password',
          tags: ['simulation', 'synthetic'], step: ctx.step,
        });
      }
      return out;
    },
  },
  compromise: {
    name: 'Multi-stage compromise (phish -> exec -> C2 -> lateral)',
    rate: 0.15,
    tick(ctx) {
      const out: RawIngestPayload[] = [];
      const stage = ctx.step % 10;
      const user = USERS[0];
      switch (stage) {
        case 0: out.push({ source: 'm365', sourceType: 'email', eventType: 'email.delivered', severity: 'INFO', timestamp: ctx.now(), user: { name: user, email: 'j.smith@acme.local' }, email: { sender: 'phish-synth@example.net', subject: 'Invoice overdue', attachment: 'invoice_1023.docm' }, tags: ['simulation', 'synthetic'] }); break;
        case 1: out.push({ source: 'm365', sourceType: 'email', eventType: 'email.attachment_opened', severity: 'MEDIUM', timestamp: ctx.now(), user: { name: user, email: 'j.smith@acme.local' }, process: { name: 'winword.exe', path: 'C:\\Users\\j.smith\\AppData\\Roaming\\Microsoft\\Windows\\INetCache' }, tags: ['simulation', 'synthetic'] }); break;
        case 2: out.push({ source: 'windows-sysmon', sourceType: 'windows', eventType: 'process.executed', severity: 'HIGH', timestamp: ctx.now(), user: { name: user }, device_hostname: 'WS-7421', process: { name: 'powershell.exe', path: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', command_line: 'powershell -enc SQBFAFgAKAA...' }, tags: ['simulation', 'synthetic'] }); break;
        case 3: out.push({ source: 'dns', sourceType: 'network', eventType: 'dns.query', severity: 'MEDIUM', timestamp: ctx.now(), device_hostname: 'WS-7421', user: { name: user }, dns_query: C2_DOMAIN, src_ip: '10.0.0.21', dst_ip: '10.0.0.2', tags: ['simulation', 'synthetic'] }); break;
        case 4: out.push({ source: 'netflow', sourceType: 'network', eventType: 'network.connection', severity: 'HIGH', timestamp: ctx.now(), device_hostname: 'WS-7421', process: { name: 'powershell.exe' }, src_ip: '10.0.0.21', dst_ip: C2_IP, dst_port: 443, protocol: 'HTTPS', tags: ['simulation', 'synthetic'] }); break;
        case 5: out.push({ source: 'windows-sysmon', sourceType: 'windows', eventType: 'process.executed', severity: 'HIGH', timestamp: ctx.now(), user: { name: user }, device_hostname: 'WS-7421', process: { name: 'rundll32.exe', path: 'C:\\Windows\\System32\\rundll32.exe' }, tags: ['simulation', 'synthetic'] }); break;
        case 6: out.push({ source: 'windows-security', sourceType: 'windows', eventType: 'process.executed', severity: 'CRITICAL', timestamp: ctx.now(), user: { name: 'SYSTEM' }, device_hostname: 'WS-7421', process: { name: 'mimikatz.exe', command_line: 'mimikatz.exe sekurlsa::logonpasswords' }, tags: ['simulation', 'synthetic'] }); break;
        default: out.push({ source: 'windows-sysmon', sourceType: 'windows', eventType: 'process.executed', severity: 'MEDIUM', timestamp: ctx.now(), user: { name: user }, device_hostname: 'WS-7421', process: { name: 'net.exe', command_line: 'net user administrator /domain' }, tags: ['simulation', 'synthetic'] }); break;
      }
      return out;
    },
  },
  'lateral-movement': {
    name: 'Lateral movement (admin share + service creation)',
    rate: 0.1,
    tick(ctx) {
      const src = HOSTS[0];
      const dst = HOSTS[2];
      return [
        { source: 'windows-sysmon', sourceType: 'network', eventType: 'network.connection.established', severity: 'HIGH', timestamp: ctx.now(), user: { name: 'svc-backup' }, src_ip: '10.0.0.21', dst_ip: '10.0.0.12', dst_port: 445, protocol: 'SMB', direction: 'inbound', tags: ['simulation', 'synthetic'] },
        { source: 'windows-sysmon', sourceType: 'windows', eventType: 'process.executed', severity: 'MEDIUM', timestamp: ctx.now(), user: { name: 'svc-backup' }, device_hostname: dst, process: { name: 'sc.exe', command_line: 'sc create aegis-svc binPath= C:\\Windows\\Temp\\svc-ticket.dll' }, tags: ['simulation', 'synthetic'] },
      ];
    },
  },
  'ransomware-like': {
    name: 'Ransomware-like file encryption pattern',
    rate: 0.05,
    tick(ctx) {
      const out: RawIngestPayload[] = [];
      for (let i = 0; i < 4; i++) {
        out.push({
          source: 'filebeat-windows', sourceType: 'filesystem', eventType: 'file.modified', severity: 'MEDIUM', timestamp: ctx.now(),
          user: { name: 'j.smith' }, device_hostname: 'WS-8890', process: { name: 'svchost.exe' },
          file: { name: `report_${i}.docx.locked`, path: 'C:\\Users\\j.smith\\Documents', size: 4096, extension: 'locked' },
          tags: ['simulation', 'synthetic', 'ransomware-pattern'],
        });
      }
      return out;
    },
  },
  benign: {
    name: 'Background benign traffic (FP baseline)',
    rate: 0.5,
    tick(ctx) {
      const user = USERS[ctx.step % USERS.length];
      const host = HOSTS[ctx.step % HOSTS.length];
      const kind = ctx.step % 5;
      if (kind === 0) return [{ source: 'windows-security', sourceType: 'windows', eventType: 'authentication.login.success', severity: 'INFO', timestamp: ctx.now(), user: { name: user, domain: 'acme.local' }, device_hostname: host, src_ip: '10.0.0.' + (10 + (ctx.step % 200)), auth_result: 'success', auth_method: 'kerberos', tags: ['simulation', 'synthetic'] }];
      if (kind === 1) return [{ source: 'dns', sourceType: 'network', eventType: 'dns.query', severity: 'INFO', timestamp: ctx.now(), device_hostname: host, dns_query: `web${ctx.step % 20}.acme.local`, src_ip: '10.0.0.' + (10 + (ctx.step % 200)), tags: ['simulation', 'synthetic'] }];
      if (kind === 2) return [{ source: 'process', sourceType: 'windows', eventType: 'process.executed', severity: 'INFO', timestamp: ctx.now(), user: { name: user }, device_hostname: host, process: { name: 'chrome.exe', path: 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe' }, tags: ['simulation', 'synthetic'] }];
      if (kind === 3) return [{ source: 'netflow', sourceType: 'network', eventType: 'network.connection', severity: 'INFO', timestamp: ctx.now(), device_hostname: host, src_ip: '10.0.0.' + (10 + (ctx.step % 200)), dst_ip: '1.1.1.1', dst_port: 443, protocol: 'HTTPS', tags: ['simulation', 'synthetic'] }];
      return undefined;
    },
  },
};

async function login(apiUrl: string, email: string, password: string): Promise<string> {
  const res = await fetch(`${apiUrl}/api/auth/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  if (!res.ok) {
    const body = (await res.json().catch(() => ({}))) as { error?: string };
    throw new Error(`login failed (${res.status}): ${body.error ?? res.statusText}`);
  }
  const body = (await res.json()) as { token: string };
  return body.token;
}

async function pushBatch(apiUrl: string, token: string, events: RawIngestPayload[]): Promise<void> {
  const res = await fetch(`${apiUrl}/api/ingest`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `Bearer ${token}` },
    body: JSON.stringify(events),
  });
  const body = (await res.json().catch(() => ({}))) as { accepted?: number; rejected?: number; error?: string };
  if (body.error) log.warn(`ingest rejected batch: ${body.error}`);
  else log.debug(`ingest accepted=${body.accepted ?? '?'} rejected=${body.rejected ?? '?'}`);
}

export async function runCollector(opts: { scenario?: string; eventsPerSecond?: number; apiUrl?: string; durationMs?: number } = {}): Promise<void> {
  const cfg = getConfig();
  if (!cfg.simulation.enabled) {
    log.info('AEGIS_SIMULATION_ENABLED is false; collector not running (pass --enable to run).');
    return;
  }
  const apiUrl = opts.apiUrl ?? cfg.api.publicUrl;
  const eps = opts.eventsPerSecond ?? cfg.simulation.eventsPerSecond;
  const scenarioName = opts.scenario ?? cfg.simulation.scenario;

  const token = await login(apiUrl, cfg.bootstrap.email, cfg.bootstrap.password);
  log.info(`authenticated to ${apiUrl} as ${cfg.bootstrap.email}`);

  const active = Object.entries(scenarios).filter(([name]) => name === scenarioName || scenarioName === 'all').map(([, s]) => s);
  if (!active.length) {
    log.error(`unknown scenario "${scenarioName}" (known: all, ${Object.keys(scenarios).join(', ')})`);
    return;
  }
  log.info(`collector running scenario(s): ${active.map((s) => s.name).join(', ')} at ~${eps} events/sec`);

  const started = Date.now();
  let step = 0;
  let pushed = 0;
  while (!opts.durationMs || Date.now() - started < opts.durationMs) {
    const ctx: TickContext = {
      now: () => new Date().toISOString(),
      user: USERS[0]!,
      host: 'WS-7421',
      srcIp: EXT_IPS[0]!,
      c2Ip: C2_IP,
      c2Domain: C2_DOMAIN,
      step,
    };
    const batch: RawIngestPayload[] = [];
    for (const s of active) {
      const evs = s.tick(ctx);
      if (evs) batch.push(...evs);
    }
    if (batch.length) {
      await pushBatch(apiUrl, token, batch);
      pushed += batch.length;
    }
    step++;
    // Cap: emit roughly `eps` events/sec (each tick may produce several).
    await sleep(Math.max(200, Math.round((batch.length / Math.max(eps, 1)) * 1000)));
    if (step % 10 === 0) log.info(`collector progress: ${pushed} events pushed (${Math.round(pushed / Math.max(1, (Date.now() - started) / 1000))}/s)`);
  }
  log.info(`collector finished: ${pushed} events pushed over ${Math.round((Date.now() - started) / 1000)}s`);
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1]?.split(/[\\/]/).pop() ?? '');
if (isMain) {
  const args = process.argv.slice(2);
  const flag = (name: string) => {
    const i = args.indexOf(name);
    return i >= 0 ? args[i + 1] : undefined;
  };
  runCollector({
    scenario: flag('--scenario'),
    eventsPerSecond: Number(flag('--eps') ?? NaN) || undefined,
    apiUrl: flag('--api'),
    durationMs: Number(flag('--duration') ?? NaN) || undefined,
  }).catch((err) => {
    log.error(`collector failed: ${err.message}`);
    process.exit(1);
  });
}
