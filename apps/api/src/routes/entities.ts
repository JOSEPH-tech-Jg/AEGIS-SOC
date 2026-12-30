import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { AuditFn } from '../audit.js';
import { authenticate, requirePermission } from '../context.js';
import { neighborhoodGraph, shortestPath, graphFromEvents } from '@aegis/graph-engine';

export interface EntityDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerEntities(app: FastifyInstance, deps: EntityDeps) {
  const { repo, audit } = deps;

  app.get('/api/entities/search', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('entity.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { q?: string; type?: string };
    if (!q.q) {
      reply.status(400).send({ error: 'q required' });
      return;
    }
    const rows = repo.query<Record<string, unknown>>(
      `SELECT * FROM entities WHERE tenant_id = ? AND (value LIKE ? OR display_name LIKE ?) ${q.type ? 'AND type = ?' : ''} ORDER BY risk_score DESC LIMIT 50`,
      q.type ? [req.auth!.tid, `%${q.q}%`, `%${q.q}%`, q.type] : [req.auth!.tid, `%${q.q}%`, `%${q.q}%`],
    );
    reply.send({ entities: rows.map((r) => ({ id: r.id, type: r.type, value: r.value, displayName: r.display_name, riskScore: Number(r.risk_score ?? 0), firstSeen: r.first_seen, lastSeen: r.last_seen })) });
  });

  app.get('/api/entities/:id/graph', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('entity.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const ent = repo.entityById(id);
    if (!ent || ent.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'entity not found' });
      return;
    }
    const depth = Number((req.query as { depth?: string }).depth ?? 2);
    reply.send({ entity: ent, graph: neighborhoodGraph(repo, id, Math.min(depth, 3)) });
  });

  app.get('/api/entities/:id/context', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('entity.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const ent = repo.entityById(id);
    if (!ent || ent.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'entity not found' });
      return;
    }
    // Global investigation context: related incidents, alerts, events, indicators.
    const incidents = repo.listIncidents(req.auth!.tid).filter((i) => i.entityValue === ent.value || i.entityType === ent.type || (i.entityValue ?? '').toLowerCase() === ent.value.toLowerCase());
    const events = repo.searchEvents(req.auth!.tid, {
      conditions: [
        { field: 'entity_value_contains', op: 'contains', value: ent.value },
      ],
      limit: 100,
    });
    const indicators = repo.matchIndicatorValue(req.auth!.tid, ent.value);
    const alerts = repo.listAlerts(req.auth!.tid, { limit: 50 }).filter((a) => a.entityValue === ent.value);
    audit(req, 'entity.context', { targetType: 'entity', targetId: id, target: `${ent.type}:${ent.value}`, reason: 'global investigation context viewed' });
    reply.send({ entity: ent, incidents, alerts, events, indicators });
  });

  app.get('/api/entities/:id/path/:target', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('entity.read')(req, reply, done); } }, async (req, reply) => {
    const { id, target } = req.params as { id: string; target: string };
    const path = shortestPath(repo, id, target, 5);
    if (!path) {
      reply.send({ path: null, message: 'no path found within depth 5' });
      return;
    }
    const nodes = path.nodes.map((n) => repo.entityById(n)).filter(Boolean);
    const edges = path.edges.map((e) => repo.query<Record<string, unknown>>('SELECT * FROM entity_relations WHERE id = ?', [e])[0]).filter(Boolean);
    reply.send({ path: { nodes, edges } });
  });

  app.post('/api/graph/from-events', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('entity.read')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as { eventIds?: string[] };
    const events = repo.eventsByIds(body.eventIds ?? []);
    reply.send({ graph: graphFromEvents(events) });
  });
}
