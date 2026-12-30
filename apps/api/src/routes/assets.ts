import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { Asset, Vulnerability } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';

export interface AssetDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerAssets(app: FastifyInstance, deps: AssetDeps) {
  const { repo, audit } = deps;

  app.get('/api/assets', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('asset.read')(req, reply, done); } }, async (req, reply) => {
    const rows = repo.query<Record<string, unknown>>('SELECT * FROM assets WHERE tenant_id = ? ORDER BY risk_score DESC LIMIT 500', [req.auth!.tid]);
    reply.send({ assets: rows.map(rowToAsset) });
  });

  app.get('/api/assets/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('asset.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const r = repo.get<Record<string, unknown>>('SELECT * FROM assets WHERE id = ?', [id]);
    if (!r || r.tenant_id !== req.auth!.tid) {
      reply.status(404).send({ error: 'asset not found' });
      return;
    }
    reply.send({ asset: rowToAsset(r) });
  });

  app.post('/api/assets', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('asset.write')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as Partial<Asset>;
    if (!body.name || !body.type) {
      reply.status(400).send({ error: 'name and type required' });
      return;
    }
    const now = new Date().toISOString();
    const id = repo.newId();
    repo.run(
      `INSERT INTO assets (id, tenant_id, name, type, criticality, owner, department, location, os, software, exposure, ip, hostname, cloud_provider, cloud_resource_id, risk_score, tags, first_seen, last_seen, metadata) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      [id, req.auth!.tid, body.name, body.type, body.criticality ?? 'UNKNOWN', body.owner ?? null, body.department ?? null, body.location ?? null, body.os ?? null, JSON.stringify(body.software ?? []), body.exposure ?? 'UNKNOWN', body.ip ?? null, body.hostname ?? null, body.cloudProvider ?? null, body.cloudResourceId ?? null, body.riskScore ?? 0, JSON.stringify(body.tags ?? []), now, now, JSON.stringify(body.metadata ?? {})],
    );
    audit(req, 'asset.create', { targetType: 'asset', targetId: id, target: body.name, reason: 'asset registered' });
    bus.publish('asset.updated', { assetId: id, tenantId: req.auth!.tid });
    reply.status(201).send({ asset: repo.get<Record<string, unknown>>('SELECT * FROM assets WHERE id = ?', [id]) });
  });

  app.patch('/api/assets/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('asset.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.get<Record<string, unknown>>('SELECT * FROM assets WHERE id = ?', [id]);
    if (!existing || existing.tenant_id !== req.auth!.tid) {
      reply.status(404).send({ error: 'asset not found' });
      return;
    }
    const body = req.body as Partial<Asset>;
    const sets: string[] = [];
    const params: unknown[] = [];
    const map: Record<string, string> = { criticality: 'criticality', owner: 'owner', department: 'department', location: 'location', os: 'os', exposure: 'exposure', ip: 'ip', riskScore: 'risk_score' };
    for (const [key, col] of Object.entries(map)) {
      const v = (body as Record<string, unknown>)[key];
      if (v !== undefined) {
        sets.push(`${col} = ?`);
        params.push(v);
      }
    }
    if (body.software !== undefined) { sets.push('software = ?'); params.push(JSON.stringify(body.software)); }
    if (body.tags !== undefined) { sets.push('tags = ?'); params.push(JSON.stringify(body.tags)); }
    if (sets.length) {
      sets.push('last_seen = ?');
      params.push(new Date().toISOString(), id);
      repo.run(`UPDATE assets SET ${sets.join(', ')} WHERE id = ?`, params);
    }
    audit(req, 'asset.update', { targetType: 'asset', targetId: id, target: existing.name as string, reason: 'asset updated' });
    reply.send({ asset: repo.get<Record<string, unknown>>('SELECT * FROM assets WHERE id = ?', [id]) });
  });

  // ------------------------------------------------------------- vulnerabilities
  app.get('/api/vulnerabilities', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('vulnerability.read')(req, reply, done); } }, async (req, reply) => {
    reply.send({ vulnerabilities: repo.listVulnerabilities(req.auth!.tid) });
  });

  app.post('/api/vulnerabilities', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('vulnerability.write')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as Partial<Vulnerability>;
    if (!body.cve || body.cvss === undefined) {
      reply.status(400).send({ error: 'cve and cvss required' });
      return;
    }
    const v = repo.insertVulnerability({
      tenantId: req.auth!.tid,
      cve: body.cve,
      title: body.title ?? body.cve,
      description: body.description,
      cvss: body.cvss,
      exploitability: body.exploitability ?? 'NONE',
      exposure: body.exposure ?? 'NONE',
      assetCriticality: body.assetCriticality ?? 'UNKNOWN',
      patchStatus: body.patchStatus ?? 'NOT_PATCHED',
      mitigation: body.mitigation,
      affectedAssets: body.affectedAssets ?? [],
      firstSeen: new Date().toISOString(),
      lastSeen: new Date().toISOString(),
      priority: body.priority ?? priorityFromScore(body.cvss, body.exploitability ?? 'NONE', body.assetCriticality ?? 'UNKNOWN'),
      cwes: body.cwes,
      references: body.references,
    });
    audit(req, 'vulnerability.create', { targetType: 'vulnerability', targetId: v.id, target: v.cve, reason: 'vulnerability registered' });
    reply.status(201).send({ vulnerability: v });
  });

  app.patch('/api/vulnerabilities/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('vulnerability.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.listVulnerabilities(req.auth!.tid).find((v) => v.id === id);
    if (!existing) {
      reply.status(404).send({ error: 'vulnerability not found' });
      return;
    }
    const body = req.body as Partial<Vulnerability>;
    repo.updateVulnerability(id, body);
    audit(req, 'vulnerability.update', { targetType: 'vulnerability', targetId: id, target: existing.cve, reason: 'vulnerability status updated' });
    reply.send({ vulnerability: repo.listVulnerabilities(req.auth!.tid).find((v) => v.id === id) });
  });
}

function rowToAsset(r: Record<string, unknown>): Asset {
  return {
    id: r.id as string,
    tenantId: r.tenant_id as string,
    name: r.name as string,
    type: r.type as Asset['type'],
    criticality: r.criticality as Asset['criticality'],
    owner: (r.owner as string) ?? undefined,
    department: (r.department as string) ?? undefined,
    location: (r.location as string) ?? undefined,
    os: (r.os as string) ?? undefined,
    software: safeParse(r.software, []),
    exposure: (r.exposure as Asset['exposure']) ?? 'UNKNOWN',
    ip: (r.ip as string) ?? undefined,
    hostname: (r.hostname as string) ?? undefined,
    cloudProvider: (r.cloud_provider as string) ?? undefined,
    cloudResourceId: (r.cloud_resource_id as string) ?? undefined,
    riskScore: Number(r.risk_score ?? 0),
    tags: safeParse(r.tags, []),
    firstSeen: r.first_seen as string,
    lastSeen: r.last_seen as string,
    metadata: safeParse(r.metadata, {}),
  };
}

function safeParse<T>(v: unknown, d: T): T {
  if (v === null || v === undefined) return d;
  if (typeof v === 'string') {
    try {
      return JSON.parse(v) as T;
    } catch {
      return d;
    }
  }
  return v as T;
}

function priorityFromScore(cvss: number, exploitability: string, criticality: string): Vulnerability['priority'] {
  let s = cvss;
  if (exploitability === 'WEAPONIZED') s += 2;
  else if (exploitability === 'ACTIVE') s += 1.5;
  else if (exploitability === 'POC') s += 0.5;
  if (criticality === 'CRITICAL' || criticality === 'HIGH') s += 1;
  if (s >= 9) return 'CRITICAL';
  if (s >= 7) return 'HIGH';
  if (s >= 4) return 'MEDIUM';
  return 'LOW';
}
