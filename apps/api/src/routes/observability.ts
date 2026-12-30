import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { AuditFn } from '../audit.js';
import { authenticate, requirePermission } from '../context.js';
import { bus } from '../bus.js';

export interface ObservabilityDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerObservability(app: FastifyInstance, deps: ObservabilityDeps) {
  const { repo, audit } = deps;

  // ---------------------------------------------------------------- alerts
  app.get('/api/alerts', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('alert.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { status?: string; limit?: string; incidentId?: string };
    reply.send({ alerts: repo.listAlerts(req.auth!.tid, { status: q.status, limit: q.limit ? Number(q.limit) : 200, incidentId: q.incidentId }) });
  });

  app.get('/api/alerts/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('alert.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const a = repo.getAlert(id);
    if (!a || a.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'alert not found' });
      return;
    }
    reply.send({ alert: a });
  });

  app.patch('/api/alerts/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('alert.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { status, incidentId } = (req.body ?? {}) as { status?: string; incidentId?: string };
    const a = repo.getAlert(id);
    if (!a || a.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'alert not found' });
      return;
    }
    if (status) repo.updateAlertStatus(id, status as never, incidentId);
    audit(req, 'alert.update', { targetType: 'alert', targetId: id, target: a.title, reason: `status -> ${status ?? 'unchanged'}` });
    bus.publish('alert.updated', { alertId: id, tenantId: req.auth!.tid });
    reply.send({ alert: repo.getAlert(id) });
  });

  // ---------------------------------------------------------------- events
  app.get('/api/events', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('event.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { q?: string; eventType?: string; limit?: string; from?: string; to?: string };
    const conditions = [];
    if (q.q) conditions.push({ field: 'raw_event', op: 'contains' as const, value: q.q });
    if (q.eventType) conditions.push({ field: 'event_type', op: 'eq' as const, value: q.eventType });
    const events = repo.searchEvents(req.auth!.tid, {
      conditions,
      timeRange: { from: q.from, to: q.to },
      limit: q.limit ? Number(q.limit) : 100,
      order: 'desc',
    });
    reply.send({ events, total: events.length });
  });

  app.get('/api/events/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('event.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const e = repo.getEvent(id);
    if (!e || e.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'event not found' });
      return;
    }
    reply.send({ event: e });
  });

  // ---------------------------------------------------------------- audit
  app.get('/api/audit', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('audit.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { limit?: string };
    reply.send({ audit: repo.listAudit(req.auth!.tid, q.limit ? Number(q.limit) : 200) });
  });

  // ---------------------------------------------------------------- dashboard
  app.get('/api/dashboard/stats', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('dashboard.read')(req, reply, done); } }, async (req, reply) => {
    const tid = req.auth!.tid;
    const count = (sql: string, params: unknown[] = []) => Number(repo.get<Record<string, unknown>>(sql, params)?.c ?? 0);
    const openIncidents = repo.listIncidents(tid, { limit: 200 }).filter((i) => i.status !== 'CLOSED');
    const alerts = repo.listAlerts(tid, { limit: 200 });
    const openAlerts = alerts.filter((a) => a.status === 'NEW' || a.status === 'TRIAGING' || a.status === 'INVESTIGATING');
    const riskBands = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFORMATIONAL: 0 };
    for (const i of openIncidents) {
      const k = i.riskLevel in riskBands ? i.riskLevel : 'INFORMATIONAL';
      riskBands[k as keyof typeof riskBands]++;
    }
    const severityCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const a of openAlerts) {
      const k = a.severity in severityCounts ? a.severity : 'INFO';
      severityCounts[k as keyof typeof severityCounts]++;
    }
    const mitreStages: Record<string, number> = {};
    for (const i of openIncidents) {
      for (const n of i.attackChain ?? []) {
        mitreStages[n.stage] = (mitreStages[n.stage] ?? 0) + n.evidenceCount;
      }
    }
    reply.send({
      asOf: new Date().toISOString(),
      incidents: { total: openIncidents.length, byRisk: riskBands },
      alerts: { open: openAlerts.length, total: alerts.length, bySeverity: severityCounts },
      events: { total: count('SELECT COUNT(*) AS c FROM events WHERE tenant_id = ?', [tid]), pending: count('SELECT COUNT(*) AS c FROM events WHERE tenant_id = ? AND processed_at IS NULL', [tid]) },
      entities: { total: count('SELECT COUNT(*) AS c FROM entities WHERE tenant_id = ?', [tid]) },
      indicators: { total: count('SELECT COUNT(*) AS c FROM indicators WHERE tenant_id = ?', [tid]) },
      audit: { total: count('SELECT COUNT(*) AS c FROM audit_log WHERE tenant_id = ?', [tid]) },
      mitreStages,
    });
  });
}
