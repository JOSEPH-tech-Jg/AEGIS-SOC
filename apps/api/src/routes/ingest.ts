import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import type { Repo } from '@aegis/db';
import { normalizeEvent, baseValidator, sanitizePayload, coerceSeverity } from '@aegis/events';
import type { RawIngestPayload } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';
import { getConfig } from '@aegis/config';

export interface IngestDeps {
  repo: Repo;
  audit: AuditFn;
}

/** Batch ingest endpoint (CEF/LEEF/JSON/OpenTelemetry style arrays). */
export function registerIngest(app: FastifyInstance, deps: IngestDeps) {
  const { repo, audit } = deps;

  app.post(
    '/api/ingest',
    { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('ingest.write')(req, reply, done); } },
    async (req, reply) => {
      const body = req.body as unknown;
      const payloads = Array.isArray(body) ? body : [body];
      const results = [];
      let accepted = 0;
      let rejected = 0;
      const tenantId = req.auth!.tid;

      for (const item of payloads) {
        if (!item || typeof item !== 'object') {
          rejected++;
          results.push({ ok: false, error: 'invalid payload: not an object' });
          continue;
        }
        const safe = sanitizePayload(item as RawIngestPayload);
        const validation = baseValidator(safe);
        if (!validation.ok) {
          rejected++;
          results.push({ ok: false, error: validation.errors.join('; ') });
          continue;
        }
        try {
          const event = normalizeEvent(safe, { tenantId, defaultSource: 'http-ingest', defaultSourceType: 'unknown' });
          // Deduplication: never silently discard, but never double-count identical events.
          if (event.dedupeKey && repo.eventExistsByDedupeKey(tenantId, event.dedupeKey)) {
            results.push({ ok: true, deduplicated: true, id: event.id, reason: 'identical event already ingested' });
            continue;
          }
          repo.insertEvent(event);
          upsertGraph(repo, tenantId, event);
          accepted++;
          results.push({ ok: true, id: event.id, eventType: event.eventType });
        } catch (e) {
          rejected++;
          results.push({ ok: false, error: (e as Error).message });
        }
      }

      audit(req, 'ingest.events', { targetType: 'event', reason: `ingest batch of ${payloads.length}`, result: rejected ? 'FAILED' : 'SUCCESS', metadata: { accepted, rejected, size: payloads.length } });

      if (accepted > 0) {
        bus.publish('events.ingested', { tenantId, count: accepted, ts: new Date().toISOString() });
      }
      reply.status(rejected ? 207 : 201).send({ accepted, rejected, results });
    },
  );

  app.post(
    '/api/ingest/single',
    { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('ingest.write')(req, reply, done); } },
    async (req, reply) => {
      const safe = sanitizePayload(req.body as RawIngestPayload);
      const validation = baseValidator(safe);
      if (!validation.ok) {
        reply.status(400).send({ ok: false, errors: validation.errors, warnings: validation.warnings });
        return;
      }
      const event = normalizeEvent(safe, { tenantId: req.auth!.tid, defaultSource: 'http-ingest', defaultSourceType: 'unknown' });
      if (event.dedupeKey && repo.eventExistsByDedupeKey(req.auth!.tid, event.dedupeKey)) {
        reply.send({ ok: true, deduplicated: true, id: event.id });
        return;
      }
      repo.insertEvent(event);
      upsertGraph(repo, req.auth!.tid, event);
      audit(req, 'ingest.event', { targetType: 'event', targetId: event.id, result: 'SUCCESS' });
      bus.publish('events.ingested', { tenantId: req.auth!.tid, count: 1, ts: new Date().toISOString() });
      reply.status(201).send({ ok: true, id: event.id });
    },
  );

  // Unauthenticated but token-gated collector endpoint (RFC-style collectors).
  app.post('/api/ingest/collector', async (req, reply) => {
    const token = String(req.headers['x-aegis-collector-token'] ?? '');
    const cfg = getConfig();
    const expected = cfg.collectorToken as string | undefined;
    if (!expected || token !== expected) {
      audit(req, 'ingest.collector', { result: 'DENIED', reason: 'invalid collector token' });
      reply.status(401).send({ error: 'invalid collector token' });
      return;
    }
    const safe = sanitizePayload(req.body as RawIngestPayload);
    const event = normalizeEvent(safe, { tenantId: cfg.orgSlug === 'acme' ? firstOrgId(repo) : cfg.orgSlug, defaultSource: 'collector', defaultSourceType: 'unknown' });
    repo.insertEvent(event);
    bus.publish('events.ingested', { tenantId: event.tenantId, count: 1 });
    reply.status(201).send({ ok: true, id: event.id });
  });
}

function firstOrgId(repo: Repo): string {
  const orgs = repo.listOrganizations();
  return orgs[0]?.id ?? '';
}

/** Maintain the security knowledge graph from normalized events. */
export function upsertGraph(repo: Repo, tenantId: string, e: import('@aegis/types').UniversalEvent): void {
  const nodes: Array<{ type: string; value: string; displayName?: string }> = [];
  if (e.user?.name) nodes.push({ type: 'USER', value: e.user.name, displayName: e.user.email ?? e.user.name });
  if (e.device?.hostname) nodes.push({ type: 'DEVICE', value: e.device.hostname, displayName: e.device.hostname });
  if (e.process?.name) nodes.push({ type: 'PROCESS', value: e.process.name });
  if (e.network?.srcIp) nodes.push({ type: 'IP', value: e.network.srcIp });
  if (e.network?.dstIp) nodes.push({ type: 'IP', value: e.network.dstIp });
  if (e.network?.dnsQuery) nodes.push({ type: 'DOMAIN', value: e.network.dnsQuery });
  if (e.file?.name) nodes.push({ type: 'FILE', value: e.file.name });
  if (e.cloud?.resourceId) nodes.push({ type: 'CLOUD_RESOURCE', value: e.cloud.resourceId });

  const ids: Array<{ type: string; id: string }> = [];
  const riskDelta = e.severity === 'CRITICAL' ? 15 : e.severity === 'HIGH' ? 10 : e.severity === 'MEDIUM' ? 5 : e.severity === 'LOW' ? 2 : 0;
  for (const n of nodes) {
    const res = repo.upsertEntity(tenantId, n.type, n.value, n.displayName, riskDelta);
    ids.push({ type: n.type, id: res.id });
  }
  const byType = (t: string) => ids.find((x) => x.type === t)?.id;

  const user = byType('USER');
  const device = byType('DEVICE');
  const proc = byType('PROCESS');
  const srcIp = byType('IP');
  const dstIp = ids.filter((x) => x.type === 'IP')[1]?.id;
  const domain = byType('DOMAIN');
  const file = byType('FILE');

  if (user && device) repo.upsertRelation(tenantId, user, device, 'AUTHENTICATED');
  if (user && srcIp) repo.upsertRelation(tenantId, user, srcIp, 'LOGGED_IN_FROM');
  if (device && proc) repo.upsertRelation(tenantId, device, proc, 'EXECUTED');
  if (proc && file) repo.upsertRelation(tenantId, proc, file, 'CREATED');
  if (proc && dstIp) repo.upsertRelation(tenantId, proc, dstIp, 'CONNECTED_TO');
  if (proc && domain) repo.upsertRelation(tenantId, proc, domain, 'RESOLVED');
  if (device && domain) repo.upsertRelation(tenantId, device, domain, 'RESOLVED');
  if (srcIp && dstIp) repo.upsertRelation(tenantId, srcIp, dstIp, 'CONNECTED_TO');
  if (user && dstIp) repo.upsertRelation(tenantId, user, dstIp, 'CONNECTED_TO');
}
