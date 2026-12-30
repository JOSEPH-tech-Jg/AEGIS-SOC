import { createHash } from 'node:crypto';
import type { EventSeverity, RawIngestPayload, UniversalEvent } from '@aegis/types';

export interface NormalizeOptions {
  tenantId: string;
  defaultSource?: string;
  defaultSourceType?: string;
  now?: () => Date;
}

/** Coerce arbitrary timestamp input (ISO string | epoch ms | epoch s) to ISO8601. */
export function toIsoTimestamp(input: unknown, now: Date = new Date()): string {
  if (typeof input === 'number') {
    // epoch ms vs epoch s heuristic
    const ms = input > 1e12 ? input : input * 1000;
    return new Date(ms).toISOString();
  }
  if (typeof input === 'string') {
    const d = new Date(input);
    if (!Number.isNaN(d.getTime())) return d.toISOString();
  }
  return now.toISOString();
}

const SEVERITY_VALUES: EventSeverity[] = ['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'];

export function coerceSeverity(input: unknown, fallback: EventSeverity = 'INFO'): EventSeverity {
  if (typeof input === 'string') {
    const up = input.toUpperCase();
    if ((SEVERITY_VALUES as string[]).includes(up)) return up as EventSeverity;
    const num = Number(input);
    if (Number.isFinite(num)) return severityFromNumber(num);
  }
  if (typeof input === 'number') return severityFromNumber(input);
  return fallback;
}

export function severityFromNumber(n: number): EventSeverity {
  if (n >= 9) return 'CRITICAL';
  if (n >= 7) return 'HIGH';
  if (n >= 4) return 'MEDIUM';
  if (n >= 1) return 'LOW';
  return 'INFO';
}

export function severityWeight(s: EventSeverity): number {
  return { INFO: 0, LOW: 1, MEDIUM: 3, HIGH: 5, CRITICAL: 8 }[s] ?? 0;
}

/**
 * Map a raw payload into the Universal Event Model.
 * Never mutates the raw payload — the original is preserved verbatim in `rawEvent`.
 */
export function normalizeEvent(payload: RawIngestPayload, opts: NormalizeOptions): UniversalEvent {
  const now = opts.now?.() ?? new Date();
  const raw = payload;
  const source = typeof payload.source === 'string' ? payload.source : opts.defaultSource ?? 'unknown';
  const sourceType = typeof payload.sourceType === 'string' ? payload.sourceType : opts.defaultSourceType ?? 'unknown';
  const eventType = typeof payload.eventType === 'string' ? payload.eventType : 'generic.event';
  const severity = coerceSeverity(payload.severity, 'INFO');
  const ts = toIsoTimestamp(payload.timestamp, now);

  const p = payload as Record<string, any>;

  const event: UniversalEvent = {
    id: typeof p.id === 'string' ? p.id : randomId(),
    timestamp: ts,
    tenantId: typeof payload.tenantId === 'string' ? payload.tenantId : opts.tenantId,
    source,
    sourceType,
    eventType,
    severity,
    actor: pickEntity(p, ['actor', 'user.name', 'src_ip'], ['actor', 'user', 'ip']),
    sourceEntity: pickEntity(p, ['src_entity', 'sourceEntity', 'src_ip', 'device_hostname'], ['entity', 'ip', 'host']),
    destinationEntity: pickEntity(p, ['dst_entity', 'destinationEntity', 'dst_ip', 'dns_query'], ['entity', 'ip', 'host']),
    user: pickUser(p),
    process: pickProcess(p),
    network: pickNetwork(p),
    device: pickDevice(p),
    application: pickApplication(p),
    cloud: pickCloud(p),
    authentication: pickAuthentication(p),
    file: pickFile(p),
    indicators: Array.isArray(p.indicators) ? p.indicators : Array.isArray(p.iocs) ? p.iocs : undefined,
    tags: normalizeTags(p.tags),
    rawEvent: raw,
    normalizedEvent: { eventType, severity, source, sourceType, ...p },
    confidence: typeof p.confidence === 'number' ? clamp01(p.confidence) : undefined,
  };

  event.dedupeKey = buildDedupeKey(event);
  return event;
}

export function randomId(): string {
  return createHash('sha1').update(`${Date.now()}:${Math.random()}`).digest('hex').slice(0, 32);
}

function clamp01(n: number): number {
  return Math.min(1, Math.max(0, n));
}

function strOrUndef(v: unknown): string | undefined {
  return typeof v === 'string' && v.length ? v : undefined;
}

function numOrUndef(v: unknown): number | undefined {
  const n = Number(v);
  return Number.isFinite(n) ? n : undefined;
}

function pickEntity(p: Record<string, any>, keyPaths: string[], typeCandidates: string[]): { type: string; value: string; displayName?: string } | undefined {
  for (const kp of keyPaths) {
    const v = getPath(p, kp);
    if (typeof v === 'string' && v.length) {
      return { type: 'IP', value: v, displayName: v };
    }
    if (v && typeof v === 'object') {
      const o = v as Record<string, unknown>;
      const val = strOrUndef(o.value) ?? strOrUndef(o.name) ?? strOrUndef(o.id);
      if (val) return { type: strOrUndef(o.type) ?? guessType(val, typeCandidates), value: val, displayName: strOrUndef(o.displayName) };
    }
  }
  return undefined;
}

function guessType(value: string, candidates: string[]): string {
  if (value.includes(':') || value.includes('.')) return 'IP';
  return candidates[0] ?? 'ENTITY';
}

function pickUser(p: Record<string, any>): UniversalEvent['user'] {
  const u = p.user ?? p.username ?? p.account ?? p.identity;
  if (typeof u === 'string') {
    return { name: u, privileged: Boolean(p.privileged), isServiceAccount: Boolean(p.service_account) };
  }
  if (u && typeof u === 'object') {
    return {
      id: strOrUndef(u.id), name: strOrUndef(u.name) ?? strOrUndef(u.username) ?? strOrUndef(u.account), domain: strOrUndef(u.domain),
      email: strOrUndef(u.email), privileged: Boolean(u.privileged ?? p.privileged), isServiceAccount: Boolean(u.service_account ?? p.service_account),
    };
  }
  if (typeof p.user_name === 'string') return { name: p.user_name };
  return undefined;
}

function pickProcess(p: Record<string, any>): UniversalEvent['process'] {
  const proc = p.process ?? p.proc ?? p.process_info;
  if (proc && typeof proc === 'object') {
    return {
      pid: numOrUndef(proc.pid) ?? numOrUndef(p.pid), parentPid: numOrUndef(proc.parent_pid) ?? numOrUndef(proc.ppid),
      name: strOrUndef(proc.name) ?? strOrUndef(p.process_name), path: strOrUndef(proc.path) ?? strOrUndef(p.process_path),
      commandLine: strOrUndef(proc.command_line) ?? strOrUndef(p.command_line), integrityLevel: strOrUndef(proc.integrity_level),
      user: strOrUndef(proc.user), hash: strOrUndef(proc.hash) ?? strOrUndef(p.file_hash),
    };
  }
  if (strOrUndef(p.process_name)) {
    return { name: p.process_name, path: strOrUndef(p.process_path), pid: numOrUndef(p.process_pid) };
  }
  return undefined;
}

function pickNetwork(p: Record<string, any>): UniversalEvent['network'] {
  if (![p.src_ip, p.dst_ip, p.dns_query, p.url, p.network, p.conn].some((v) => v !== undefined)) return undefined;
  const n = p.network ?? p.conn ?? {};
  return {
    srcIp: strOrUndef(p.src_ip) ?? strOrUndef(n.src_ip),
    srcPort: numOrUndef(p.src_port) ?? numOrUndef(n.src_port),
    dstIp: strOrUndef(p.dst_ip) ?? strOrUndef(n.dst_ip),
    dstPort: numOrUndef(p.dst_port) ?? numOrUndef(n.dst_port),
    protocol: strOrUndef(p.protocol) ?? strOrUndef(n.protocol),
    direction: (strOrUndef(p.direction) ?? strOrUndef(n.direction)) as UniversalEvent['network'] extends { direction?: infer D } ? D : never,
    dnsQuery: strOrUndef(p.dns_query) ?? strOrUndef(n.dns_query),
    dnsAnswer: Array.isArray(p.dns_answer) ? p.dns_answer : Array.isArray(n.dns_answer) ? n.dns_answer : undefined,
    http: p.url || n.http
      ? { method: strOrUndef(p.http_method) ?? strOrUndef(n.http?.method), url: strOrUndef(p.url) ?? strOrUndef(n.http?.url), userAgent: strOrUndef(p.user_agent) ?? strOrUndef(n.http?.user_agent), statusCode: numOrUndef(p.http_status) ?? numOrUndef(n.http?.status_code) }
      : undefined,
    tls: n.tls ?? p.tls,
  };
}

function pickDevice(p: Record<string, any>): UniversalEvent['device'] {
  if (![p.device, p.hostname, p.host, p.device_hostname, p.endpoint, p.machine].some((v) => v !== undefined)) return undefined;
  const d = p.device ?? p.endpoint ?? p.machine ?? {};
  return {
    hostname: strOrUndef(p.hostname) ?? strOrUndef(p.device_hostname) ?? strOrUndef(d.hostname) ?? strOrUndef(d.host),
    os: strOrUndef(p.os) ?? strOrUndef(d.os), osVersion: strOrUndef(p.os_version) ?? strOrUndef(d.os_version),
    architecture: strOrUndef(p.architecture) ?? strOrUndef(d.arch), ip: strOrUndef(p.device_ip) ?? strOrUndef(d.ip),
    mac: strOrUndef(p.mac) ?? strOrUndef(d.mac), serial: strOrUndef(p.serial) ?? strOrUndef(d.serial),
    isVirtual: Boolean(p.is_virtual ?? d.is_virtual), assetId: strOrUndef(p.asset_id) ?? strOrUndef(d.asset_id),
  };
}

function pickApplication(p: Record<string, any>): UniversalEvent['application'] {
  if (![p.app, p.application, p.service, p.component, p.namespace].some((v) => v !== undefined)) return undefined;
  const a = p.app ?? p.application ?? {};
  return {
    name: strOrUndef(p.app_name) ?? strOrUndef(a.name) ?? strOrUndef(a.application), version: strOrUndef(p.app_version) ?? strOrUndef(a.version),
    service: strOrUndef(p.service) ?? strOrUndef(a.service), namespace: strOrUndef(p.namespace) ?? strOrUndef(a.namespace),
    component: strOrUndef(p.component) ?? strOrUndef(a.component),
  };
}

function pickCloud(p: Record<string, any>): UniversalEvent['cloud'] {
  if (![p.cloud, p.aws, p.azure, p.gcp, p.cloud_provider, p.event_name, p.cloud_account].some((v) => v !== undefined)) return undefined;
  const c = p.cloud ?? {};
  return {
    provider: (strOrUndef(p.cloud_provider) ?? strOrUndef(c.provider)) as UniversalEvent['cloud'] extends { provider?: infer P } ? P : never,
    accountId: strOrUndef(p.cloud_account) ?? strOrUndef(c.account_id) ?? strOrUndef(c.accountId),
    region: strOrUndef(p.region) ?? strOrUndef(c.region),
    resourceType: strOrUndef(p.resource_type) ?? strOrUndef(c.resource_type) ?? strOrUndef(c.type),
    resourceId: strOrUndef(p.resource_id) ?? strOrUndef(c.resource_id) ?? strOrUndef(c.id),
    eventName: strOrUndef(p.event_name) ?? strOrUndef(c.event_name),
    principal: strOrUndef(p.principal) ?? strOrUndef(c.principal),
    action: strOrUndef(p.action) ?? strOrUndef(c.action),
  };
}

function pickAuthentication(p: Record<string, any>): UniversalEvent['authentication'] {
  if (![p.auth, p.authentication, p.auth_result, p.mfa].some((v) => v !== undefined)) return undefined;
  const a = p.auth ?? p.authentication ?? {};
  return {
    type: strOrUndef(a.type) ?? strOrUndef(p.auth_type),
    result: (strOrUndef(a.result) ?? strOrUndef(p.auth_result)) as UniversalEvent['authentication'] extends { result?: infer R } ? R : never,
    failureReason: strOrUndef(a.failure_reason) ?? strOrUndef(p.failure_reason),
    method: strOrUndef(a.method) ?? strOrUndef(p.auth_method),
    factor: (strOrUndef(a.factor) ?? strOrUndef(p.mfa_factor)) as UniversalEvent['authentication'] extends { factor?: infer F } ? F : never,
    source: strOrUndef(a.source) ?? strOrUndef(p.auth_source),
  };
}

function pickFile(p: Record<string, any>): UniversalEvent['file'] {
  const f = p.file ?? {};
  if (![p.file, p.file_name, p.file_path, p.file_hash].some((v) => v !== undefined)) return undefined;
  return {
    name: strOrUndef(p.file_name) ?? strOrUndef(f.name), path: strOrUndef(p.file_path) ?? strOrUndef(f.path),
    extension: strOrUndef(p.file_extension) ?? strOrUndef(f.extension), size: numOrUndef(p.file_size) ?? numOrUndef(f.size),
    hashSha256: strOrUndef(p.file_hash_sha256) ?? strOrUndef(f.hash_sha256) ?? strOrUndef(p.file_hash),
    hashMd5: strOrUndef(p.file_hash_md5) ?? strOrUndef(f.hash_md5),
    created: strOrUndef(p.file_created) ?? strOrUndef(f.created), modified: strOrUndef(p.file_modified) ?? strOrUndef(f.modified),
    accessed: strOrUndef(p.file_accessed) ?? strOrUndef(f.accessed), attributes: Array.isArray(p.file_attributes) ? p.file_attributes : undefined,
  };
}

function normalizeTags(t: unknown): string[] | undefined {
  if (Array.isArray(t)) return t.map(String);
  if (typeof t === 'string') return t.split(',').map((s) => s.trim()).filter(Boolean);
  return undefined;
}

export function getPath(obj: Record<string, any>, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split('.')) {
    if (cur && typeof cur === 'object') cur = (cur as Record<string, unknown>)[part];
    else return undefined;
  }
  return cur;
}

/** Deterministic deduplication key from the event's key identity fields. */
export function buildDedupeKey(e: UniversalEvent): string {
  const parts = [
    e.tenantId,
    e.eventType,
    e.user?.name ?? e.network?.srcIp ?? e.process?.name ?? e.device?.hostname ?? '',
    e.network?.dstIp ?? e.network?.dnsQuery ?? '',
    e.network?.dstPort ?? '',
    e.process?.pid ?? e.file?.hashSha256 ?? '',
  ];
  return createHash('sha256').update(parts.join('|')).digest('hex').slice(0, 24);
}
