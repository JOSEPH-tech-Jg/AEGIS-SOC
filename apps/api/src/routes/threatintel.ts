import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { Indicator } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';
import { candidateIndicatorTypes, fromStix } from '@aegis/threat-intelligence';

export interface ThreatIntelDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerThreatIntel(app: FastifyInstance, deps: ThreatIntelDeps) {
  const { repo, audit } = deps;

  app.get('/api/indicators', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('threatintel.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { type?: string };
    reply.send({ indicators: repo.listIndicators(req.auth!.tid, q.type) });
  });

  app.post('/api/indicators', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('threatintel.manage')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as Partial<Indicator>;
    if (!body.type || !body.value) {
      reply.status(400).send({ error: 'type and value required' });
      return;
    }
    const now = new Date().toISOString();
    const ind = repo.insertIndicator({
      tenantId: req.auth!.tid,
      type: body.type,
      value: body.value,
      confidence: body.confidence ?? 0.5,
      source: body.source ?? 'manual',
      firstSeen: body.firstSeen ?? now,
      lastSeen: body.lastSeen ?? now,
      expiration: body.expiration,
      classification: body.classification ?? 'unknown',
      ttp: body.ttp,
      threatActor: body.threatActor,
      malwareFamily: body.malwareFamily,
      references: body.references,
      relationships: body.relationships,
      description: body.description,
      tags: body.tags,
    });
    audit(req, 'indicator.create', { targetType: 'indicator', targetId: ind.id, target: `${body.type}:${body.value}`, reason: 'indicator added to intelligence base' });
    bus.publish('threatintel.updated', { tenantId: req.auth!.tid, indicatorId: ind.id });
    reply.status(201).send({ indicator: ind });
  });

  app.get('/api/indicators/search', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('threatintel.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { value?: string };
    if (!q.value) {
      reply.status(400).send({ error: 'value required' });
      return;
    }
    const matches = repo.matchIndicatorValue(req.auth!.tid, q.value);
    reply.send({ matches, bestConfidence: matches[0]?.confidence ?? 0 });
  });

  // STIX bundle ingestion
  app.post('/api/indicators/stix', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('threatintel.manage')(req, reply, done); } }, async (req, reply) => {
    const bundle = req.body as { objects?: Array<Record<string, unknown>>; source?: string };
    const objects = bundle.objects ?? [req.body as Record<string, unknown>];
    let ingested = 0;
    for (const obj of objects) {
      const ind = fromStix(obj, req.auth!.tid, bundle.source ?? 'stix-import');
      if (ind) {
        repo.insertIndicator(ind);
        ingested++;
      }
    }
    audit(req, 'threatintel.stix_import', { reason: `imported ${ingested} indicators from STIX bundle` });
    bus.publish('threatintel.updated', { tenantId: req.auth!.tid, count: ingested });
    reply.status(201).send({ ingested });
  });

  app.get('/api/indicators/candidates', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('threatintel.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { value?: string };
    if (!q.value) {
      reply.status(400).send({ error: 'value required' });
      return;
    }
    reply.send({ types: candidateIndicatorTypes(q.value) });
  });
}
