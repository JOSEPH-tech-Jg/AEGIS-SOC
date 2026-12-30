import type { Db, Row } from './db.js';
import { j, unj } from './db.js';
import type {
  Alert,
  Asset,
  Case,
  CaseNote,
  CaseTask,
  Detection,
  Incident,
  IncidentTimelineEvent,
  Indicator,
  Organization,
  Playbook,
  PlaybookExecution,
  ResponseAction,
  Approval,
  SafeUser,
  User,
  Vulnerability,
  SavedHunt,
  AuditLogEntry,
  SearchSpec,
  SearchCondition,
  UniversalEvent,
  EntityRef,
  AIAnalysis,
  MitreTechnique,
  ThreatActor,
  Campaign,
} from '@aegis/types';

export interface Queryable {
  query<T extends Row = Row>(sql: string, params?: unknown[]): T[];
  get<T extends Row = Row>(sql: string, params?: unknown[]): T | undefined;
  run(sql: string, params?: unknown[]): { changes: number; lastInsertRowid: number | bigint };
  newId(): string;
  tx<T>(fn: () => T): T;
}

/** Builds a WHERE clause from search conditions against a table with a tenant filter. */
export function buildSearchWhere(conditions: SearchCondition[], tableAlias = ''): { where: string; params: unknown[] } {
  const clauses: string[] = [];
  const params: unknown[] = [];
  const colMap: Record<string, string> = {
    severity: 'severity',
    event_type: 'event_type',
    eventType: 'event_type',
    source: 'source',
    source_type: 'source_type',
    sourceType: 'source_type',
    user: 'user_name',
    user_name: 'user_name',
    user_name_contains: 'user_name',
    src_ip: 'src_ip',
    dst_ip: 'dst_ip',
    process_name: 'process_name',
    process_name_contains: 'process_name',
    dns_query: 'dns_query',
    url: 'url',
    device_hostname: 'device_hostname',
    auth_result: 'auth_result',
    risk: 'risk_score',
    risk_score: 'risk_score',
    confidence: 'confidence',
    status: 'status',
    entity_value: 'entity_value',
    entity_value_contains: 'entity_value',
  };

  for (const c of conditions) {
    const col = colMap[c.field];
    if (!col) {
      clauses.push('1=1');
      continue;
    }
    const prefixed = tableAlias ? `${tableAlias}.${col}` : col;
    switch (c.op) {
      case 'eq':
        clauses.push(`${prefixed} = ?`);
        params.push(c.value);
        break;
      case 'neq':
        clauses.push(`${prefixed} != ?`);
        params.push(c.value);
        break;
      case 'gt':
        clauses.push(`${prefixed} > ?`);
        params.push(c.value);
        break;
      case 'gte':
        clauses.push(`${prefixed} >= ?`);
        params.push(c.value);
        break;
      case 'lt':
        clauses.push(`${prefixed} < ?`);
        params.push(c.value);
        break;
      case 'lte':
        clauses.push(`${prefixed} <= ?`);
        params.push(c.value);
        break;
      case 'contains':
        clauses.push(`${prefixed} LIKE ?`);
        params.push(`%${c.value}%`);
        break;
      case 'in': {
        const vals = Array.isArray(c.value) ? c.value : [c.value];
        const marks = vals.map(() => '?').join(',');
        clauses.push(`${prefixed} IN (${marks})`);
        params.push(...vals);
        break;
      }
      case 'exists':
        clauses.push(`${prefixed} IS NOT NULL`);
        break;
    }
  }
  return { where: clauses.length ? clauses.join(' AND ') : '1=1', params };
}

export class Repo implements Queryable {
  constructor(private readonly db: Db) {}

  query<T extends Row = Row>(sql: string, params?: unknown[]): T[] {
    return this.db.query(sql, params as never);
  }
  get<T extends Row = Row>(sql: string, params?: unknown[]): T | undefined {
    return this.db.get(sql, params as never);
  }
  run(sql: string, params?: unknown[]): { changes: number; lastInsertRowid: number | bigint } {
    return this.db.run(sql, params as never);
  }
  newId(): string {
    return this.db.newId();
  }
  tx<T>(fn: () => T): T {
    return this.db.tx(fn);
  }

  // ------------------------------------------------------------------ orgs
  createOrganization(name: string, slug: string): Organization {
    const id = this.newId();
    const now = new Date().toISOString();
    this.run('INSERT INTO organizations (id, name, slug, settings, created_at) VALUES (?, ?, ?, ?, ?)', [id, name, slug, '{}', now]);
    return { id, name, slug, settings: {}, createdAt: now };
  }

  getOrganization(id: string): Organization | undefined {
    const r = this.get<Row>('SELECT * FROM organizations WHERE id = ?', [id]);
    return r ? (rowToOrganization(r) as Organization) : undefined;
  }

  getOrganizationBySlug(slug: string): Organization | undefined {
    const r = this.get<Row>('SELECT * FROM organizations WHERE slug = ?', [slug]);
    return r ? (rowToOrganization(r) as Organization) : undefined;
  }

  listOrganizations(): Organization[] {
    return this.query<Row>('SELECT * FROM organizations ORDER BY created_at').map(rowToOrganization) as unknown as Organization[];
  }

  // ------------------------------------------------------------------ users
  createUser(u: Omit<User, 'id' | 'createdAt'>): SafeUser {
    const id = this.newId();
    const now = new Date().toISOString();
    this.run(
      'INSERT INTO users (id, tenant_id, email, name, password_hash, role, mfa_enabled, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [id, u.tenantId, u.email, u.name, u.passwordHash, u.role, u.mfaEnabled ? 1 : 0, u.status, now],
    );
    return { id, tenantId: u.tenantId, email: u.email, name: u.name, role: u.role, mfaEnabled: u.mfaEnabled, status: u.status, createdAt: now };
  }

  getUserById(id: string): User | undefined {
    const r = this.get<Row>('SELECT * FROM users WHERE id = ?', [id]);
    return r ? (rowToUser(r) as User) : undefined;
  }

  getUserByEmail(tenantId: string, email: string): User | undefined {
    const r = this.get<Row>('SELECT * FROM users WHERE tenant_id = ? AND email = ?', [tenantId, email]);
    return r ? (rowToUser(r) as User) : undefined;
  }

  listUsers(tenantId: string): SafeUser[] {
    return this.query<Row>('SELECT * FROM users WHERE tenant_id = ? ORDER BY created_at', [tenantId]).map((r) => {
      const u = rowToUser(r) as User;
      return { id: u.id, tenantId: u.tenantId, email: u.email, name: u.name, role: u.role, mfaEnabled: u.mfaEnabled, status: u.status, createdAt: u.createdAt, lastLoginAt: u.lastLoginAt };
    });
  }

  updateUser(id: string, fields: Partial<Pick<User, 'role' | 'status' | 'mfaEnabled' | 'name'>>): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    if (fields.role !== undefined) { sets.push('role = ?'); params.push(fields.role); }
    if (fields.status !== undefined) { sets.push('status = ?'); params.push(fields.status); }
    if (fields.mfaEnabled !== undefined) { sets.push('mfa_enabled = ?'); params.push(fields.mfaEnabled ? 1 : 0); }
    if (fields.name !== undefined) { sets.push('name = ?'); params.push(fields.name); }
    if (!sets.length) return;
    params.push(id);
    this.run(`UPDATE users SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  setUserPassword(id: string, hash: string): void {
    this.run('UPDATE users SET password_hash = ? WHERE id = ?', [hash, id]);
  }

  touchLogin(id: string): void {
    this.run('UPDATE users SET last_login_at = ? WHERE id = ?', [new Date().toISOString(), id]);
  }

  saveMfaSecret(userId: string, secret: string): void {
    this.run('INSERT INTO mfa_secrets (id, user_id, secret, enabled_at) VALUES (?, ?, ?, ?)', [this.newId(), userId, secret, new Date().toISOString()]);
  }

  getMfaSecret(userId: string): string | undefined {
    const r = this.get<Row>('SELECT secret FROM mfa_secrets WHERE user_id = ? ORDER BY enabled_at DESC LIMIT 1', [userId]);
    return r ? (r.secret as string) : undefined;
  }

  // ------------------------------------------------------------------ events
  insertEvent(e: UniversalEvent): void {
    this.run(
      `INSERT INTO events (
        id, tenant_id, ts, source, source_type, event_type, severity,
        actor_type, actor_value, src_entity_type, src_entity_value, dst_entity_type, dst_entity_value,
        user_name, user_email, user_privileged, process_name, process_path, process_pid,
        src_ip, dst_ip, dst_port, protocol, dns_query, url,
        device_hostname, device_os, cloud_provider, cloud_account, cloud_resource_id,
        auth_result, file_name, file_hash_sha256, matched_indicators, tags, dedupe_key,
        processed_at, raw_event, normalized_event, enrichment, confidence
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        e.id, e.tenantId, e.timestamp, e.source, e.sourceType, e.eventType, e.severity,
        e.actor?.type, e.actor?.value, e.sourceEntity?.type, e.sourceEntity?.value, e.destinationEntity?.type, e.destinationEntity?.value,
        e.user?.name, e.user?.email, e.user?.privileged ? 1 : 0, e.process?.name, e.process?.path, e.process?.pid ?? null,
        e.network?.srcIp, e.network?.dstIp, e.network?.dstPort ?? null, e.network?.protocol, e.network?.dnsQuery, e.network?.http?.url,
        e.device?.hostname, e.device?.os, e.cloud?.provider, e.cloud?.accountId, e.cloud?.resourceId,
        e.authentication?.result, e.file?.name, e.file?.hashSha256, j(e.indicators), j(e.tags), e.dedupeKey ?? null,
        null, j(e.rawEvent), j(e.normalizedEvent), j(e.enrichment), e.confidence ?? null,
      ],
    );
  }

  eventExistsByDedupeKey(tenantId: string, dedupeKey: string): boolean {
    const r = this.get<Row>('SELECT id FROM events WHERE tenant_id = ? AND dedupe_key = ? LIMIT 1', [tenantId, dedupeKey]);
    return !!r;
  }

  getEvent(id: string): UniversalEvent | undefined {
    const r = this.get<Row>('SELECT * FROM events WHERE id = ?', [id]);
    return r ? (rowToEvent(r) as UniversalEvent) : undefined;
  }

  searchEvents(tenantId: string, spec: SearchSpec): UniversalEvent[] {
    const { where, params } = buildSearchWhere(spec.conditions, 'e');
    const clauses: string[] = ['e.tenant_id = ?'];
    if (where && where !== '1=1') clauses.push(where);
    if (spec.timeRange?.from) { clauses.push('e.ts >= ?'); params.push(spec.timeRange.from); }
    if (spec.timeRange?.to) { clauses.push('e.ts <= ?'); params.push(spec.timeRange.to); }
    const all = clauses.join(' AND ');
    const limit = Math.min(spec.limit ?? 100, 1000);
    const order = spec.order === 'asc' ? 'ASC' : 'DESC';
    const col = spec.orderBy ?? 'ts';
    const rows = this.query<Row>(
      `SELECT e.* FROM events e WHERE ${all} ORDER BY e.${col} ${order} LIMIT ? OFFSET ?`,
      [...params, limit, spec.offset ?? 0],
    );
    return rows.map(rowToEvent) as unknown as UniversalEvent[];
  }

  countEvents(tenantId: string): number {
    const r = this.get<Row>('SELECT COUNT(*) AS c FROM events WHERE tenant_id = ?', [tenantId]);
    return Number(r?.c ?? 0);
  }

  recentEvents(tenantId: string, limit = 50): UniversalEvent[] {
    const rows = this.query<Row>('SELECT * FROM events WHERE tenant_id = ? ORDER BY ts DESC LIMIT ?', [tenantId, limit]);
    return rows.map(rowToEvent) as unknown as UniversalEvent[];
  }

  /** Unprocessed events for the pipeline worker (high-water mark by rowid). */
  pendingEvents(limit = 200): Array<{ rowid: number; event: UniversalEvent }> {
    const rows = this.query<Row>(
      `SELECT rowid, * FROM events WHERE processed_at IS NULL ORDER BY rowid ASC LIMIT ?`,
      [limit],
    );
    return rows.map((r) => ({ rowid: Number(r.rowid), event: rowToEvent(r) as UniversalEvent }));
  }

  markEventProcessed(rowid: number): void {
    this.run('UPDATE events SET processed_at = ? WHERE rowid = ?', [new Date().toISOString(), rowid]);
  }

  updateEventEnrichment(id: string, enrichment: Record<string, unknown>, indicators: string[] | undefined, confidence: number | undefined): void {
    this.run('UPDATE events SET enrichment = ?, matched_indicators = ?, confidence = ? WHERE id = ?', [j(enrichment), j(indicators), confidence ?? null, id]);
  }

  eventsByIds(ids: string[]): UniversalEvent[] {
    if (!ids.length) return [];
    const marks = ids.map(() => '?').join(',');
    const rows = this.query<Row>(`SELECT * FROM events WHERE id IN (${marks})`, ids);
    return rows.map(rowToEvent) as unknown as UniversalEvent[];
  }

  // ------------------------------------------------------------------ detections
  insertDetection(d: Detection): void {
    this.run(
      `INSERT INTO detections (id, tenant_id, name, description, severity, confidence, logic, data_sources, mitre, version, author, status, false_positive_notes, test_cases, tags, created_at, updated_at, deployed_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        d.id, d.tenantId, d.name, d.description, d.severity, d.confidence, j(d.logic), j(d.dataSources), j(d.mitre),
        d.version, d.author, d.status, d.falsePositiveNotes ?? null, j(d.testCases), j(d.tags), d.createdAt, d.updatedAt, d.deployedAt ?? null,
      ],
    );
  }

  updateDetection(id: string, fields: Partial<Pick<Detection, 'logic' | 'status' | 'severity' | 'confidence' | 'name' | 'description' | 'mitre' | 'testCases' | 'version'>> & { updatedAt?: string }): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    if (fields.logic !== undefined) { sets.push('logic = ?'); params.push(j(fields.logic)); }
    if (fields.status !== undefined) { sets.push('status = ?'); params.push(fields.status); }
    if (fields.severity !== undefined) { sets.push('severity = ?'); params.push(fields.severity); }
    if (fields.confidence !== undefined) { sets.push('confidence = ?'); params.push(fields.confidence); }
    if (fields.name !== undefined) { sets.push('name = ?'); params.push(fields.name); }
    if (fields.description !== undefined) { sets.push('description = ?'); params.push(fields.description); }
    if (fields.mitre !== undefined) { sets.push('mitre = ?'); params.push(j(fields.mitre)); }
    if (fields.testCases !== undefined) { sets.push('test_cases = ?'); params.push(j(fields.testCases)); }
    if (fields.version !== undefined) { sets.push('version = ?'); params.push(fields.version); }
    if (fields.updatedAt) { sets.push('updated_at = ?'); params.push(fields.updatedAt); }
    if (!sets.length) return;
    params.push(id);
    this.run(`UPDATE detections SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  setDetectionDeployed(id: string, deployedAt: string): void {
    this.run('UPDATE detections SET deployed_at = ?, status = ? WHERE id = ?', [deployedAt, 'ACTIVE', id]);
  }

  getDetection(id: string): Detection | undefined {
    const r = this.get<Row>('SELECT * FROM detections WHERE id = ?', [id]);
    return r ? (rowToDetection(r) as Detection) : undefined;
  }

  listDetections(tenantId: string, status?: string): Detection[] {
    const rows = status
      ? this.query<Row>('SELECT * FROM detections WHERE tenant_id = ? AND status = ? ORDER BY updated_at DESC', [tenantId, status])
      : this.query<Row>('SELECT * FROM detections WHERE tenant_id = ? ORDER BY updated_at DESC', [tenantId]);
    return rows.map(rowToDetection) as unknown as Detection[];
  }

  activeDetections(tenantId: string): Detection[] {
    return this.listDetections(tenantId, 'ACTIVE');
  }

  insertDetectionVersion(detectionId: string, tenantId: string, version: number, logic: unknown, snapshot: unknown): void {
    this.run('INSERT INTO detection_versions (id, tenant_id, detection_id, version, logic, snapshot, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)', [
      this.newId(), tenantId, detectionId, version, j(logic), j(snapshot), new Date().toISOString(),
    ]);
  }

  // ------------------------------------------------------------------ alerts
  insertAlert(a: Alert): void {
    this.run(
      `INSERT INTO alerts (id, tenant_id, ts, detection_id, detection_name, title, severity, confidence, status, risk_score, why, source_event_ids, entity_value, entity_type, tags, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        a.id, a.tenantId, a.timestamp, a.detectionId, a.detectionName, a.title, a.severity, a.confidence,
        a.status, a.riskScore, j(a.why), j(a.sourceEventIds), a.entityValue ?? null, a.entityType ?? null, j(a.tags), a.createdAt,
      ],
    );
  }

  getAlert(id: string): Alert | undefined {
    const r = this.get<Row>('SELECT * FROM alerts WHERE id = ?', [id]);
    return r ? (rowToAlert(r) as Alert) : undefined;
  }

  updateAlertStatus(id: string, status: Alert['status'], incidentId?: string): void {
    if (incidentId) this.run('UPDATE alerts SET status = ?, incident_id = ? WHERE id = ?', [status, incidentId, id]);
    else this.run('UPDATE alerts SET status = ? WHERE id = ?', [status, id]);
  }

  listAlerts(tenantId: string, opts: { status?: string; limit?: number; incidentId?: string } = {}): Alert[] {
    const clauses = ['tenant_id = ?'];
    const params: unknown[] = [tenantId];
    if (opts.status) { clauses.push('status = ?'); params.push(opts.status); }
    if (opts.incidentId) { clauses.push('incident_id = ?'); params.push(opts.incidentId); }
    const rows = this.query<Row>(`SELECT * FROM alerts WHERE ${clauses.join(' AND ')} ORDER BY ts DESC LIMIT ?`, [
      ...params, opts.limit ?? 200,
    ]);
    return rows.map(rowToAlert) as unknown as Alert[];
  }

  alertsByIds(ids: string[]): Alert[] {
    if (!ids.length) return [];
    const marks = ids.map(() => '?').join(',');
    const rows = this.query<Row>(`SELECT * FROM alerts WHERE id IN (${marks})`, ids);
    return rows.map(rowToAlert) as unknown as Alert[];
  }

  // ------------------------------------------------------------------ incidents
  insertIncident(i: Incident): void {
    this.run(
      `INSERT INTO incidents (id, tenant_id, title, summary, severity, risk_level, risk_score, confidence, status, attack_chain, narrative, mitre_techniques, entity_value, entity_type, detection_ids, source_event_ids, created_at, updated_at, started_at, closed_at, owner_id, tags)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [
        i.id, i.tenantId, i.title, i.summary, i.severity, i.riskLevel, i.riskScore, i.confidence, i.status,
        j(i.attackChain), j(i.narrative), j(i.mitreTechniques), i.entityValue ?? null, i.entityType ?? null,
        j(i.detectionIds), j(i.sourceEventIds), i.createdAt, i.updatedAt, i.startedAt ?? null, i.closedAt ?? null, i.ownerId ?? null, j(i.tags),
      ],
    );
  }

  getIncident(id: string): Incident | undefined {
    const r = this.get<Row>('SELECT * FROM incidents WHERE id = ?', [id]);
    return r ? (rowToIncident(r) as Incident) : undefined;
  }

  listIncidents(tenantId: string, opts: { status?: string; limit?: number } = {}): Incident[] {
    const clauses = ['tenant_id = ?'];
    const params: unknown[] = [tenantId];
    if (opts.status) { clauses.push('status = ?'); params.push(opts.status); }
    const rows = this.query<Row>(`SELECT * FROM incidents WHERE ${clauses.join(' AND ')} ORDER BY updated_at DESC LIMIT ?`, [
      ...params, opts.limit ?? 200,
    ]);
    return rows.map(rowToIncident) as unknown as Incident[];
  }

  updateIncident(id: string, fields: Partial<Pick<Incident, 'title' | 'summary' | 'severity' | 'status' | 'riskScore' | 'riskLevel' | 'confidence' | 'attackChain' | 'narrative' | 'mitreTechniques' | 'ownerId' | 'tags' | 'detectionIds' | 'sourceEventIds'>> & { updatedAt?: string; closedAt?: string }): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    const map: Record<string, string> = {
      title: 'title', summary: 'summary', severity: 'severity', status: 'status', riskScore: 'risk_score',
      riskLevel: 'risk_level', confidence: 'confidence', attackChain: 'attack_chain', narrative: 'narrative',
      mitreTechniques: 'mitre_techniques', ownerId: 'owner_id', tags: 'tags', detectionIds: 'detection_ids', sourceEventIds: 'source_event_ids',
      updatedAt: 'updated_at', closedAt: 'closed_at',
    };
    for (const [key, col] of Object.entries(map)) {
      const v = (fields as Record<string, unknown>)[key];
      if (v === undefined) continue;
      sets.push(`${col} = ?`);
      params.push(typeof v === 'object' && v !== null ? j(v) : v);
    }
    if (!sets.length) return;
    params.push(id);
    this.run(`UPDATE incidents SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  linkAlertToIncident(incidentId: string, alertId: string): void {
    this.run('INSERT OR IGNORE INTO incident_alerts (incident_id, alert_id) VALUES (?, ?)', [incidentId, alertId]);
    this.run('UPDATE alerts SET incident_id = ? WHERE id = ?', [incidentId, alertId]);
  }

  linkEventToIncident(incidentId: string, eventId: string): void {
    this.run('INSERT OR IGNORE INTO incident_events (incident_id, event_id) VALUES (?, ?)', [incidentId, eventId]);
  }

  incidentAlerts(incidentId: string): Alert[] {
    const rows = this.query<Row>(
      `SELECT a.* FROM alerts a JOIN incident_alerts ia ON ia.alert_id = a.id WHERE ia.incident_id = ? ORDER BY a.ts`,
      [incidentId],
    );
    return rows.map(rowToAlert) as unknown as Alert[];
  }

  incidentEvents(incidentId: string): UniversalEvent[] {
    const rows = this.query<Row>(
      `SELECT e.* FROM events e JOIN incident_events ie ON ie.event_id = e.id WHERE ie.incident_id = ? ORDER BY e.ts`,
      [incidentId],
    );
    return rows.map(rowToEvent) as unknown as UniversalEvent[];
  }

  addTimelineEvent(e: IncidentTimelineEvent): void {
    this.run(
      'INSERT INTO incident_timeline (id, incident_id, ts, kind, title, detail, entity_type, entity_value, source_event_id, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [e.id, e.incidentId, e.timestamp, e.kind, e.title, e.detail ?? null, e.entityType ?? null, e.entityValue ?? null, e.sourceEventId ?? null, j(e.metadata)],
    );
  }

  listTimeline(incidentId: string): IncidentTimelineEvent[] {
    const rows = this.query<Row>('SELECT * FROM incident_timeline WHERE incident_id = ? ORDER BY ts', [incidentId]);
    return rows.map((r) => ({
      id: r.id as string, incidentId: r.incident_id as string, timestamp: r.ts as string, kind: r.kind as string,
      title: r.title as string, detail: (r.detail as string) ?? undefined, entityType: (r.entity_type as string) ?? undefined,
      entityValue: (r.entity_value as string) ?? undefined, sourceEventId: (r.source_event_id as string) ?? undefined,
      metadata: unj<Record<string, unknown>>(r.metadata, {}),
    })) as unknown as IncidentTimelineEvent[];
  }

  // ------------------------------------------------------------------ entities / graph
  upsertEntity(tenantId: string, type: string, value: string, displayName?: string, riskDelta?: number): { id: string; created: boolean } {
    const existing = this.get<Row>('SELECT id, risk_score FROM entities WHERE tenant_id = ? AND type = ? AND value = ?', [tenantId, type, value]);
    const now = new Date().toISOString();
    if (existing) {
      const newRisk = Math.min(100, Math.max(0, (Number(existing.risk_score) ?? 0) + (riskDelta ?? 0)));
      this.run('UPDATE entities SET last_seen = ?, risk_score = ? WHERE id = ?', [now, newRisk, existing.id]);
      return { id: existing.id as string, created: false };
    }
    const id = this.newId();
    this.run('INSERT INTO entities (id, tenant_id, type, value, display_name, risk_score, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', [
      id, tenantId, type, value, displayName ?? null, Math.min(100, riskDelta ?? 0), now, now,
    ]);
    return { id, created: true };
  }

  upsertRelation(tenantId: string, fromId: string, toId: string, relation: string): void {
    const now = new Date().toISOString();
    const existing = this.get<Row>('SELECT id, count FROM entity_relations WHERE from_entity_id = ? AND to_entity_id = ? AND relation = ?', [fromId, toId, relation]);
    if (existing) {
      this.run('UPDATE entity_relations SET last_seen = ?, count = count + 1 WHERE id = ?', [now, existing.id]);
    } else {
      this.run('INSERT INTO entity_relations (id, tenant_id, from_entity_id, to_entity_id, relation, first_seen, last_seen, count) VALUES (?, ?, ?, ?, ?, ?, ?, 1)', [
        this.newId(), tenantId, fromId, toId, relation, now, now,
      ]);
    }
  }

  findEntity(tenantId: string, type: string, value: string): { id: string } | undefined {
    return this.get<{ id: string }>('SELECT id FROM entities WHERE tenant_id = ? AND type = ? AND value = ?', [tenantId, type, value]);
  }

  entityById(id: string) {
    const r = this.get<Row>('SELECT * FROM entities WHERE id = ?', [id]);
    return r
      ? {
          id: r.id as string, tenantId: r.tenant_id as string, type: r.type as string, value: r.value as string,
          displayName: (r.display_name as string) ?? undefined, riskScore: Number(r.risk_score ?? 0),
          firstSeen: r.first_seen as string, lastSeen: r.last_seen as string, metadata: unj(r.metadata, {}),
        }
      : undefined;
  }

  entityRelations(entityId: string, depth = 2): Array<{ id: string; fromId: string; toId: string; relation: string; count: number; firstSeen: string; lastSeen: string }> {
    if (depth <= 0) return [];
    const direct = this.query<Row>(
      `SELECT * FROM entity_relations WHERE from_entity_id = ? OR to_entity_id = ? ORDER BY last_seen DESC LIMIT 500`,
      [entityId, entityId],
    );
    const out = direct.map((r) => ({
      id: r.id as string, fromId: r.from_entity_id as string, toId: r.to_entity_id as string, relation: r.relation as string,
      count: Number(r.count), firstSeen: r.first_seen as string, lastSeen: r.last_seen as string,
    }));
    return out;
  }

  neighborEntities(entityId: string): string[] {
    const rows = this.query<Row>(`SELECT from_entity_id AS a, to_entity_id AS b FROM entity_relations WHERE from_entity_id = ? OR to_entity_id = ?`, [entityId, entityId]);
    const ids = new Set<string>();
    for (const r of rows) {
      ids.add(r.a as string);
      ids.add(r.b as string);
    }
    ids.delete(entityId);
    return [...ids];
  }

  // ------------------------------------------------------------------ indicators
  insertIndicator(i: Omit<Indicator, 'id'> & { id?: string }): Indicator {
    const id = i.id ?? this.newId();
    this.run(
      `INSERT INTO indicators (id, tenant_id, type, value, confidence, source, first_seen, last_seen, expiration, classification, ttp, threat_actor, malware_family, "references", relationships, description, tags)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(tenant_id, type, value) DO UPDATE SET confidence = excluded.confidence, last_seen = excluded.last_seen, classification = excluded.classification`,
      [
        id, i.tenantId, i.type, i.value, i.confidence, i.source, i.firstSeen, i.lastSeen, i.expiration ?? null,
        i.classification, i.ttp ?? null, i.threatActor ?? null, i.malwareFamily ?? null, j(i.references), j(i.relationships),
        i.description ?? null, j(i.tags),
      ],
    );
    return { ...i, id } as Indicator;
  }

  listIndicators(tenantId: string, type?: string): Indicator[] {
    const rows = type
      ? this.query<Row>('SELECT * FROM indicators WHERE tenant_id = ? AND type = ? ORDER BY last_seen DESC LIMIT 500', [tenantId, type])
      : this.query<Row>('SELECT * FROM indicators WHERE tenant_id = ? ORDER BY last_seen DESC LIMIT 500', [tenantId]);
    return rows.map(rowToIndicator) as unknown as Indicator[];
  }

  getIndicator(tenantId: string, type: string, value: string): Indicator | undefined {
    const r = this.get<Row>('SELECT * FROM indicators WHERE tenant_id = ? AND type = ? AND value = ?', [tenantId, type, value]);
    return r ? (rowToIndicator(r) as Indicator) : undefined;
  }

  /** Returns non-expired indicators matching a value, sorted by confidence. */
  matchIndicatorValue(tenantId: string, value: string): Indicator[] {
    const rows = this.query<Row>(
      `SELECT * FROM indicators WHERE tenant_id = ? AND value = ? AND (expiration IS NULL OR expiration > ?) AND classification IN ('malicious','suspicious') ORDER BY confidence DESC LIMIT 20`,
      [tenantId, value, new Date().toISOString()],
    );
    return rows.map(rowToIndicator) as unknown as Indicator[];
  }

  // ------------------------------------------------------------------ playbooks
  insertPlaybook(p: Playbook): void {
    this.run(
      'INSERT INTO playbooks (id, tenant_id, name, description, triggers, steps, version, status, author, created_at, updated_at, requires_approval) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [p.id, p.tenantId, p.name, p.description ?? null, j(p.triggers), j(p.steps), p.version, p.status, p.author, p.createdAt, p.updatedAt, p.requiresApproval ? 1 : 0],
    );
  }

  getPlaybook(id: string): Playbook | undefined {
    const r = this.get<Row>('SELECT * FROM playbooks WHERE id = ?', [id]);
    return r ? (rowToPlaybook(r) as Playbook) : undefined;
  }

  listPlaybooks(tenantId: string): Playbook[] {
    return this.query<Row>('SELECT * FROM playbooks WHERE tenant_id = ? ORDER BY updated_at DESC', [tenantId]).map(rowToPlaybook) as unknown as Playbook[];
  }

  updatePlaybookFields(id: string, fields: Record<string, unknown>): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    const colMap: Record<string, string> = {
      name: 'name',
      description: 'description',
      triggers: 'triggers',
      steps: 'steps',
      status: 'status',
      requiresApproval: 'requires_approval',
      version: 'version',
    };
    for (const [key, value] of Object.entries(fields)) {
      const col = colMap[key];
      if (!col) continue;
      sets.push(`${col} = ?`);
      params.push(typeof value === 'object' ? j(value) : value);
    }
    if (!sets.length) return;
    sets.push('updated_at = ?');
    params.push(new Date().toISOString(), id);
    this.run(`UPDATE playbooks SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  insertPlaybookExecution(e: PlaybookExecution): void {
    this.run(
      'INSERT INTO playbook_executions (id, tenant_id, playbook_id, incident_id, alert_id, status, started_at, finished_at, current_step, log) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [e.id, e.tenantId, e.playbookId, e.incidentId ?? null, e.alertId ?? null, e.status, e.startedAt, e.finishedAt ?? null, e.currentStep ?? null, j(e.log)],
    );
  }

  updatePlaybookExecution(id: string, fields: Partial<Pick<PlaybookExecution, 'status' | 'currentStep' | 'finishedAt' | 'log'>>): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    if (fields.status) { sets.push('status = ?'); params.push(fields.status); }
    if (fields.currentStep !== undefined) { sets.push('current_step = ?'); params.push(fields.currentStep); }
    if (fields.finishedAt !== undefined) { sets.push('finished_at = ?'); params.push(fields.finishedAt); }
    if (fields.log !== undefined) { sets.push('log = ?'); params.push(j(fields.log)); }
    if (!sets.length) return;
    params.push(id);
    this.run(`UPDATE playbook_executions SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  getPlaybookExecution(id: string): PlaybookExecution | undefined {
    const r = this.get<Row>('SELECT * FROM playbook_executions WHERE id = ?', [id]);
    return r ? (rowToPlaybookExecution(r) as PlaybookExecution) : undefined;
  }

  listPlaybookExecutions(tenantId: string): PlaybookExecution[] {
    return this.query<Row>('SELECT * FROM playbook_executions WHERE tenant_id = ? ORDER BY started_at DESC LIMIT 100', [tenantId]).map(rowToPlaybookExecution) as unknown as PlaybookExecution[];
  }

  // ------------------------------------------------------------------ response actions
  insertResponseAction(a: ResponseAction): void {
    this.run(
      'INSERT INTO response_actions (id, tenant_id, incident_id, action, actor, ts, target_type, target_value, reason, authorization, status, result, rollback, approval_id, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [a.id, a.tenantId, a.incidentId, a.action, a.actor, a.timestamp, a.targetType ?? null, a.targetValue ?? null, a.reason ?? null, a.authorization, a.status, a.result ?? null, j(a.rollback), a.approvalId ?? null, j(a.metadata)],
    );
  }

  updateResponseAction(id: string, fields: Partial<Pick<ResponseAction, 'status' | 'result'>>): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    if (fields.status) { sets.push('status = ?'); params.push(fields.status); }
    if (fields.result !== undefined) { sets.push('result = ?'); params.push(fields.result); }
    if (!sets.length) return;
    params.push(id);
    this.run(`UPDATE response_actions SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  listResponseActions(tenantId: string, incidentId?: string): ResponseAction[] {
    const clauses = ['tenant_id = ?'];
    const params: unknown[] = [tenantId];
    if (incidentId) { clauses.push('incident_id = ?'); params.push(incidentId); }
    return this.query<Row>(`SELECT * FROM response_actions WHERE ${clauses.join(' AND ')} ORDER BY ts DESC LIMIT 200`, params).map(rowToResponseAction) as unknown as ResponseAction[];
  }

  // ------------------------------------------------------------------ approvals
  insertApproval(a: Approval): void {
    this.run(
      'INSERT INTO approvals (id, tenant_id, incident_id, action_id, requested_by, requested_at, risk, reason, decision, decided_by, decided_at, rationale, expires_at, status) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [a.id, a.tenantId, a.incidentId ?? null, a.actionId ?? null, a.requestedBy, a.requestedAt, a.risk, a.reason, a.decision ?? null, a.decidedBy ?? null, a.decidedAt ?? null, a.rationale ?? null, a.expiresAt ?? null, a.status],
    );
  }

  getApproval(id: string): Approval | undefined {
    const r = this.get<Row>('SELECT * FROM approvals WHERE id = ?', [id]);
    return r ? (rowToApproval(r) as Approval) : undefined;
  }

  decideApproval(id: string, decision: 'APPROVED' | 'DENIED' | 'MORE_EVIDENCE', decidedBy: string, rationale?: string): void {
    this.run('UPDATE approvals SET decision = ?, status = ?, decided_by = ?, decided_at = ?, rationale = ? WHERE id = ?', [
      decision, decision, decidedBy, new Date().toISOString(), rationale ?? null, id,
    ]);
  }

  listPendingApprovals(tenantId: string): Approval[] {
    return this.query<Row>('SELECT * FROM approvals WHERE tenant_id = ? AND status = ? ORDER BY requested_at', [tenantId, 'PENDING']).map(rowToApproval) as unknown as Approval[];
  }

  // ------------------------------------------------------------------ audit
  insertAudit(a: Omit<AuditLogEntry, 'id'> & { id?: string }): AuditLogEntry {
    const id = a.id ?? this.newId();
    this.run(
      'INSERT INTO audit_log (id, tenant_id, actor, action, target_type, target_id, target, reason, result, ip, metadata, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [id, a.tenantId, a.actor, a.action, a.targetType ?? null, a.targetId ?? null, a.target ?? null, a.reason ?? null, a.result, a.ip ?? null, j(a.metadata), a.createdAt],
    );
    return { ...a, id, createdAt: a.createdAt };
  }

  listAudit(tenantId: string, limit = 200): AuditLogEntry[] {
    return this.query<Row>('SELECT * FROM audit_log WHERE tenant_id = ? ORDER BY created_at DESC LIMIT ?', [tenantId, limit]).map((r) => ({
      id: r.id as string, tenantId: r.tenant_id as string, actor: r.actor as string, action: r.action as string,
      targetType: (r.target_type as string) ?? undefined, targetId: (r.target_id as string) ?? undefined,
      target: (r.target as string) ?? undefined, reason: (r.reason as string) ?? undefined, result: r.result as AuditLogEntry['result'],
      ip: (r.ip as string) ?? undefined, metadata: unj<Record<string, unknown>>(r.metadata, {}), createdAt: r.created_at as string,
    }));
  }

  // ------------------------------------------------------------------ cases
  insertCase(c: Case): void {
    this.run(
      'INSERT INTO cases (id, tenant_id, incident_id, title, description, severity, status, owner_id, assignees, created_at, updated_at, closed_at, root_cause, impact, lessons_learned, closure_reason, tags) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [c.id, c.tenantId, c.incidentId ?? null, c.title, c.description ?? null, c.severity, c.status, c.ownerId ?? null, j(c.assignees), c.createdAt, c.updatedAt, c.closedAt ?? null, c.rootCause ?? null, c.impact ?? null, c.lessonsLearned ?? null, c.closureReason ?? null, j(c.tags)],
    );
  }

  getCase(id: string): Case | undefined {
    const r = this.get<Row>('SELECT * FROM cases WHERE id = ?', [id]);
    return r ? (rowToCase(r) as Case) : undefined;
  }

  listCases(tenantId: string): Case[] {
    return this.query<Row>('SELECT * FROM cases WHERE tenant_id = ? ORDER BY updated_at DESC LIMIT 200', [tenantId]).map(rowToCase) as unknown as Case[];
  }

  updateCase(id: string, fields: Partial<Pick<Case, 'title' | 'description' | 'severity' | 'status' | 'ownerId' | 'assignees' | 'rootCause' | 'impact' | 'lessonsLearned' | 'closureReason' | 'tags'>>): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    const map: Record<string, keyof typeof fields> = {
      title: 'title', description: 'description', severity: 'severity', status: 'status', owner_id: 'ownerId',
      assignees: 'assignees', root_cause: 'rootCause', impact: 'impact', lessons_learned: 'lessonsLearned',
      closure_reason: 'closureReason', tags: 'tags',
    };
    for (const [col, key] of Object.entries(map)) {
      const v = fields[key];
      if (v === undefined) continue;
      sets.push(`${col} = ?`);
      params.push(typeof v === 'object' ? j(v) : v);
    }
    if (!sets.length) return;
    sets.push('updated_at = ?');
    params.push(new Date().toISOString(), id);
    this.run(`UPDATE cases SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  insertCaseNote(note: Omit<CaseNote, 'id' | 'createdAt'>): CaseNote {
    const id = this.newId();
    this.run('INSERT INTO case_notes (id, case_id, author_id, content, created_at) VALUES (?, ?, ?, ?, ?)', [id, note.caseId, note.authorId, note.content, new Date().toISOString()]);
    return { ...note, id, createdAt: new Date().toISOString() };
  }

  listCaseNotes(caseId: string): CaseNote[] {
    return this.query<Row>('SELECT * FROM case_notes WHERE case_id = ? ORDER BY created_at', [caseId]).map((r) => ({
      id: r.id as string, caseId: r.case_id as string, authorId: r.author_id as string, content: r.content as string, createdAt: r.created_at as string,
    }));
  }

  insertCaseTask(t: Omit<CaseTask, 'id' | 'createdAt' | 'status'>): CaseTask {
    const id = this.newId();
    this.run('INSERT INTO case_tasks (id, case_id, title, status, assignee_id, due_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)', [id, t.caseId, t.title, 'TODO', t.assigneeId ?? null, t.dueAt ?? null, new Date().toISOString()]);
    return { ...t, id, status: 'TODO', createdAt: new Date().toISOString() };
  }

  listCaseTasks(caseId: string): CaseTask[] {
    return this.query<Row>('SELECT * FROM case_tasks WHERE case_id = ? ORDER BY created_at', [caseId]).map((r) => ({
      id: r.id as string, caseId: r.case_id as string, title: r.title as string, status: r.status as CaseTask['status'],
      assigneeId: (r.assignee_id as string) ?? undefined, dueAt: (r.due_at as string) ?? undefined, createdAt: r.created_at as string,
    }));
  }

  // ------------------------------------------------------------------ vulnerabilities
  insertVulnerability(v: Omit<Vulnerability, 'id'> & { id?: string }): Vulnerability {
    const id = v.id ?? this.newId();
    this.run(
      'INSERT INTO vulnerabilities (id, tenant_id, cve, title, description, cvss, exploitability, exposure, asset_criticality, patch_status, mitigation, affected_assets, first_seen, last_seen, priority, cwes, "references") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [id, v.tenantId, v.cve, v.title, v.description ?? null, v.cvss, v.exploitability, v.exposure, v.assetCriticality, v.patchStatus, v.mitigation ?? null, j(v.affectedAssets), v.firstSeen, v.lastSeen, v.priority, j(v.cwes), j(v.references)],
    );
    return { ...v, id } as Vulnerability;
  }

  listVulnerabilities(tenantId: string): Vulnerability[] {
    return this.query<Row>('SELECT * FROM vulnerabilities WHERE tenant_id = ? ORDER BY priority DESC, cvss DESC', [tenantId]).map((r) => ({
      id: r.id as string, tenantId: r.tenant_id as string, cve: r.cve as string, title: r.title as string,
      description: (r.description as string) ?? undefined, cvss: Number(r.cvss), exploitability: r.exploitability as Vulnerability['exploitability'],
      exposure: r.exposure as Vulnerability['exposure'], assetCriticality: r.asset_criticality as Vulnerability['assetCriticality'],
      patchStatus: r.patch_status as Vulnerability['patchStatus'], mitigation: (r.mitigation as string) ?? undefined,
      affectedAssets: unj<string[]>(r.affected_assets, []), firstSeen: r.first_seen as string, lastSeen: r.last_seen as string,
      priority: r.priority as Vulnerability['priority'], cwes: unj<string[]>(r.cwes, []), references: unj<string[]>(r.references, []),
    }));
  }

  updateVulnerability(id: string, fields: Partial<Pick<Vulnerability, 'patchStatus' | 'mitigation' | 'exploitability' | 'priority' | 'exposure'>>): void {
    const sets: string[] = [];
    const params: unknown[] = [];
    const map: Record<string, keyof typeof fields> = { patch_status: 'patchStatus', mitigation: 'mitigation', exploitability: 'exploitability', priority: 'priority', exposure: 'exposure' };
    for (const [col, key] of Object.entries(map)) {
      const v = fields[key];
      if (v !== undefined) { sets.push(`${col} = ?`); params.push(v); }
    }
    if (!sets.length) return;
    sets.push('last_seen = ?');
    params.push(new Date().toISOString(), id);
    this.run(`UPDATE vulnerabilities SET ${sets.join(', ')} WHERE id = ?`, params);
  }

  // ------------------------------------------------------------------ hunts
  insertHunt(h: Omit<SavedHunt, 'id' | 'createdAt' | 'updatedAt'> & { id?: string }): SavedHunt {
    const id = h.id ?? this.newId();
    const now = new Date().toISOString();
    this.run('INSERT INTO hunts (id, tenant_id, name, description, query, created_by, status, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)', [
      id, h.tenantId, h.name, h.description ?? null, j(h.query), h.createdBy, h.status, now, now,
    ]);
    return { ...h, id, createdAt: now, updatedAt: now };
  }

  listHunts(tenantId: string): SavedHunt[] {
    return this.query<Row>('SELECT * FROM hunts WHERE tenant_id = ? ORDER BY updated_at DESC', [tenantId]).map((r) => ({
      id: r.id as string, tenantId: r.tenant_id as string, name: r.name as string, description: (r.description as string) ?? undefined,
      query: unj<Record<string, unknown>>(r.query, {}), createdBy: r.created_by as string, status: r.status as SavedHunt['status'],
      createdAt: r.created_at as string, updatedAt: r.updated_at as string,
    }));
  }

  // ------------------------------------------------------------------ posture
  savePostureSnapshot(tenantId: string, posture: unknown): void {
    this.run('INSERT INTO posture_snapshots (id, tenant_id, ts, posture) VALUES (?, ?, ?, ?)', [this.newId(), tenantId, new Date().toISOString(), j(posture)]);
  }

  listPostureSnapshots(tenantId: string): Array<{ id: string; ts: string; posture: unknown }> {
    return this.query<Row>('SELECT * FROM posture_snapshots WHERE tenant_id = ? ORDER BY ts', [tenantId]).map((r) => ({
      id: r.id as string, ts: r.ts as string, posture: unj(r.posture, {}),
    }));
  }

  // ------------------------------------------------------------------ system health
  setSystemHealth(component: string, status: string, detail?: string): void {
    this.run(
      'INSERT INTO system_health (id, component, status, detail, checked_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(component) DO UPDATE SET status = excluded.status, detail = excluded.detail, checked_at = excluded.checked_at',
      [component, component, status, detail ?? null, new Date().toISOString()],
    );
  }

  getSystemHealth(): Array<{ component: string; status: string; detail?: string; checkedAt: string }> {
    return this.query<Row>('SELECT * FROM system_health ORDER BY component').map((r) => ({
      component: r.component as string, status: r.status as string, detail: (r.detail as string) ?? undefined, checkedAt: r.checked_at as string,
    }));
  }

  // ------------------------------------------------------------------ saved queries
  saveQuery(userId: string, tenantId: string, name: string, query: unknown): void {
    this.run('INSERT INTO saved_queries (id, tenant_id, user_id, name, query, created_at) VALUES (?, ?, ?, ?, ?, ?)', [
      this.newId(), tenantId, userId, name, j(query), new Date().toISOString(),
    ]);
  }

  listSavedQueries(userId: string): Array<{ id: string; name: string; query: unknown; createdAt: string }> {
    return this.query<Row>('SELECT * FROM saved_queries WHERE user_id = ? ORDER BY created_at DESC', [userId]).map((r) => ({
      id: r.id as string, name: r.name as string, query: unj(r.query, {}), createdAt: r.created_at as string,
    }));
  }
}

// ---------------------------------------------------------------------------
// Row mappers
// ---------------------------------------------------------------------------

export function rowToOrganization(r: Row) {
  return { id: r.id as string, name: r.name as string, slug: r.slug as string, settings: unj<Record<string, unknown>>(r.settings, {}), createdAt: r.created_at as string };
}

export function rowToUser(r: Row): User {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, email: r.email as string, name: r.name as string,
    passwordHash: r.password_hash as string, role: r.role as User['role'], mfaEnabled: Boolean(r.mfa_enabled),
    status: r.status as User['status'], createdAt: r.created_at as string, lastLoginAt: (r.last_login_at as string) ?? undefined,
  };
}

export function rowToEvent(r: Row): UniversalEvent {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, timestamp: r.ts as string, source: r.source as string,
    sourceType: r.source_type as string, eventType: r.event_type as string, severity: r.severity as UniversalEvent['severity'],
    actor: r.actor_value ? { type: r.actor_type as string, value: r.actor_value as string } : undefined,
    sourceEntity: r.src_entity_value ? { type: r.src_entity_type as string, value: r.src_entity_value as string } : undefined,
    destinationEntity: r.dst_entity_value ? { type: r.dst_entity_type as string, value: r.dst_entity_value as string } : undefined,
    user: r.user_name ? { name: r.user_name as string, email: (r.user_email as string) ?? undefined, privileged: Boolean(r.user_privileged) } : undefined,
    process: r.process_name ? { name: r.process_name as string, path: (r.process_path as string) ?? undefined, pid: (r.process_pid as number) ?? undefined } : undefined,
    network: {
      srcIp: (r.src_ip as string) ?? undefined, dstIp: (r.dst_ip as string) ?? undefined, dstPort: (r.dst_port as number) ?? undefined,
      protocol: (r.protocol as string) ?? undefined, dnsQuery: (r.dns_query as string) ?? undefined, http: r.url ? { url: r.url as string } : undefined,
    },
    device: r.device_hostname ? { hostname: r.device_hostname as string, os: (r.device_os as string) ?? undefined } : undefined,
    cloud: r.cloud_provider ? { provider: r.cloud_provider as UniversalEvent['cloud'] extends never ? never : any, accountId: (r.cloud_account as string) ?? undefined, resourceId: (r.cloud_resource_id as string) ?? undefined } : undefined,
    authentication: r.auth_result ? { result: r.auth_result as UniversalEvent['authentication'] extends never ? never : any } : undefined,
    file: r.file_name ? { name: r.file_name as string, hashSha256: (r.file_hash_sha256 as string) ?? undefined } : undefined,
    indicators: unj<string[]>(r.matched_indicators, []), tags: unj<string[]>(r.tags, []), dedupeKey: (r.dedupe_key as string) ?? undefined,
    rawEvent: unj<Record<string, unknown>>(r.raw_event, {}), normalizedEvent: unj<Record<string, unknown>>(r.normalized_event, {}),
    enrichment: unj<Record<string, unknown>>(r.enrichment, {}), confidence: (r.confidence as number) ?? undefined,
  };
}

export function rowToDetection(r: Row): Detection {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, name: r.name as string, description: (r.description as string) ?? '',
    severity: r.severity as Detection['severity'], confidence: Number(r.confidence), logic: unj<Detection['logic']>(r.logic, { type: 'sigma', sigma: { selections: [], condition: 'any' } }),
    dataSources: unj<string[]>(r.data_sources, []), mitre: unj<MitreTechnique[]>(r.mitre, []), version: Number(r.version),
    author: r.author as string, status: r.status as Detection['status'], falsePositiveNotes: (r.false_positive_notes as string) ?? undefined,
    testCases: unj<Detection['testCases']>(r.test_cases, undefined), tags: unj<string[]>(r.tags, []),
    createdAt: r.created_at as string, updatedAt: r.updated_at as string, deployedAt: (r.deployed_at as string) ?? undefined,
  };
}

export function rowToAlert(r: Row): Alert {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, timestamp: r.ts as string, detectionId: (r.detection_id as string) ?? '',
    detectionName: r.detection_name as string, title: r.title as string, severity: r.severity as Alert['severity'],
    confidence: Number(r.confidence), status: r.status as Alert['status'], riskScore: Number(r.risk_score),
    why: unj(r.why, { factors: [], contributions: [], riskBefore: 0, riskAfter: 0 }), sourceEventIds: unj<string[]>(r.source_event_ids, []),
    entityValue: (r.entity_value as string) ?? undefined, entityType: (r.entity_type as string) ?? undefined,
    tags: unj<string[]>(r.tags, []), createdAt: r.created_at as string,
  };
}

export function rowToIncident(r: Row): Incident {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, title: r.title as string, summary: (r.summary as string) ?? '',
    severity: r.severity as Incident['severity'], riskLevel: r.risk_level as Incident['riskLevel'], riskScore: Number(r.risk_score),
    confidence: Number(r.confidence), status: r.status as Incident['status'], attackChain: unj(r.attack_chain, []),
    narrative: unj(r.narrative, null), mitreTechniques: unj(r.mitre_techniques, []), entityValue: (r.entity_value as string) ?? undefined,
    entityType: (r.entity_type as string) ?? undefined, detectionIds: unj<string[]>(r.detection_ids, []),
    sourceEventIds: unj<string[]>(r.source_event_ids, []), createdAt: r.created_at as string, updatedAt: r.updated_at as string,
    startedAt: (r.started_at as string) ?? undefined, closedAt: (r.closed_at as string) ?? undefined,
    ownerId: (r.owner_id as string) ?? undefined, tags: unj<string[]>(r.tags, []),
  };
}

export function rowToIndicator(r: Row): Indicator {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, type: r.type as Indicator['type'], value: r.value as string,
    confidence: Number(r.confidence), source: r.source as string, firstSeen: r.first_seen as string, lastSeen: r.last_seen as string,
    expiration: (r.expiration as string) ?? undefined, classification: r.classification as Indicator['classification'],
    ttp: (r.ttp as string) ?? undefined, threatActor: (r.threat_actor as string) ?? undefined, malwareFamily: (r.malware_family as string) ?? undefined,
    references: unj<string[]>(r.references, []), relationships: unj(r.relationships, undefined), description: (r.description as string) ?? undefined,
    tags: unj<string[]>(r.tags, []),
  };
}

export function rowToPlaybook(r: Row): Playbook {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, name: r.name as string, description: (r.description as string) ?? undefined,
    triggers: unj(r.triggers, []), steps: unj(r.steps, []), version: Number(r.version), status: r.status as Playbook['status'],
    author: r.author as string, createdAt: r.created_at as string, updatedAt: r.updated_at as string, requiresApproval: Boolean(r.requires_approval),
  };
}

export function rowToPlaybookExecution(r: Row): PlaybookExecution {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, playbookId: (r.playbook_id as string) ?? '', incidentId: (r.incident_id as string) ?? undefined,
    alertId: (r.alert_id as string) ?? undefined, status: r.status as PlaybookExecution['status'], startedAt: r.started_at as string,
    finishedAt: (r.finished_at as string) ?? undefined, currentStep: (r.current_step as string) ?? undefined, log: unj(r.log, []),
  };
}

export function rowToResponseAction(r: Row): ResponseAction {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, incidentId: r.incident_id as string, action: r.action as ResponseAction['action'],
    actor: r.actor as string, timestamp: r.ts as string, targetType: (r.target_type as string) ?? undefined, targetValue: (r.target_value as string) ?? undefined,
    reason: (r.reason as string) ?? undefined, authorization: r.authorization as ResponseAction['authorization'], status: r.status as ResponseAction['status'],
    result: (r.result as string) ?? undefined, rollback: unj(r.rollback, undefined), approvalId: (r.approval_id as string) ?? undefined,
    metadata: unj<Record<string, unknown>>(r.metadata, {}),
  };
}

export function rowToApproval(r: Row): Approval {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, incidentId: (r.incident_id as string) ?? undefined, actionId: (r.action_id as string) ?? undefined,
    requestedBy: r.requested_by as string, requestedAt: r.requested_at as string, risk: r.risk as Approval['risk'], reason: r.reason as string,
    decision: (r.decision as Approval['decision']) ?? undefined, decidedBy: (r.decided_by as string) ?? undefined,
    decidedAt: (r.decided_at as string) ?? undefined, rationale: (r.rationale as string) ?? undefined, expiresAt: (r.expires_at as string) ?? undefined,
    status: r.status as Approval['status'],
  };
}

export function rowToCase(r: Row): Case {
  return {
    id: r.id as string, tenantId: r.tenant_id as string, incidentId: (r.incident_id as string) ?? undefined, title: r.title as string,
    description: (r.description as string) ?? undefined, severity: r.severity as string, status: r.status as Case['status'],
    ownerId: (r.owner_id as string) ?? undefined, assignees: unj<string[]>(r.assignees, []), createdAt: r.created_at as string,
    updatedAt: r.updated_at as string, closedAt: (r.closed_at as string) ?? undefined, rootCause: (r.root_cause as string) ?? undefined,
    impact: (r.impact as string) ?? undefined, lessonsLearned: (r.lessons_learned as string) ?? undefined,
    closureReason: (r.closure_reason as string) ?? undefined, tags: unj<string[]>(r.tags, []),
  };
}

export { rowToEntity as _rowToEntity };
function rowToEntity(r: Row): EntityRef & { id: string; riskScore: number } {
  return { id: r.id as string, type: r.type as string, value: r.value as string, riskScore: Number(r.risk_score ?? 0) };
}
