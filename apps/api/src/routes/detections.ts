import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { Detection, EventSeverity, MitreTechnique } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';
import { validateDetection, DetectionEngine, normalizeTestCaseEvent } from '@aegis/detection-engine';

export interface DetectionDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerDetections(app: FastifyInstance, deps: DetectionDeps) {
  const { repo, audit } = deps;

  app.get('/api/detections', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.create')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { status?: string };
    reply.send({ detections: repo.listDetections(req.auth!.tid, q.status) });
  });

  app.get('/api/detections/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.create')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const d = repo.getDetection(id);
    if (!d || d.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'detection not found' });
      return;
    }
    reply.send({ detection: d });
  });

  app.post('/api/detections', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.create')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as Omit<Detection, 'id' | 'tenantId' | 'version' | 'createdAt' | 'updatedAt' | 'author' | 'status'> & { status?: Detection['status'] };
    const now = new Date().toISOString();
    const d: Detection = {
      id: repo.newId(),
      tenantId: req.auth!.tid,
      name: body.name,
      description: body.description,
      severity: body.severity,
      confidence: body.confidence,
      logic: body.logic,
      dataSources: body.dataSources ?? [],
      mitre: body.mitre ?? [],
      version: 1,
      author: req.auth!.email,
      status: body.status ?? 'DRAFT',
      falsePositiveNotes: body.falsePositiveNotes,
      testCases: body.testCases,
      tags: body.tags,
      createdAt: now,
      updatedAt: now,
    };
    const issues = validateDetection(d);
    if (issues.some((i) => i.severity === 'error')) {
      reply.status(422).send({ error: 'detection validation failed', issues });
      return;
    }
    repo.insertDetection(d);
    repo.insertDetectionVersion(d.id, d.tenantId, 1, d.logic, d);
    audit(req, 'detection.create', { targetType: 'detection', targetId: d.id, target: d.name, reason: 'new detection created' });
    bus.publish('detection.updated', { detectionId: d.id, tenantId: req.auth!.tid });
    reply.status(201).send({ detection: d, issues });
  });

  app.patch('/api/detections/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getDetection(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'detection not found' });
      return;
    }
    const body = req.body as Partial<Pick<Detection, 'name' | 'description' | 'severity' | 'confidence' | 'logic' | 'mitre' | 'testCases' | 'falsePositiveNotes' | 'tags'>>;
    const nextVersion = existing.version + 1;
    repo.updateDetection(id, { ...body, version: nextVersion, updatedAt: new Date().toISOString() });
    repo.insertDetectionVersion(id, req.auth!.tid, nextVersion, body.logic ?? existing.logic, repo.getDetection(id));
    audit(req, 'detection.update', { targetType: 'detection', targetId: id, target: existing.name, reason: `bumped to version ${nextVersion}`, metadata: { version: nextVersion } });
    bus.publish('detection.updated', { detectionId: id, tenantId: req.auth!.tid });
    reply.send({ detection: repo.getDetection(id) });
  });

  app.post('/api/detections/:id/deploy', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.deploy')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getDetection(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'detection not found' });
      return;
    }
    const issues = validateDetection(existing);
    if (issues.some((i) => i.severity === 'error')) {
      reply.status(422).send({ error: 'detection validation failed', issues });
      return;
    }
    repo.setDetectionDeployed(id, new Date().toISOString());
    audit(req, 'detection.deploy', { targetType: 'detection', targetId: id, target: existing.name, reason: `deployed version ${existing.version}` });
    bus.publish('detection.deployed', { detectionId: id, tenantId: req.auth!.tid });
    reply.send({ detection: repo.getDetection(id) });
  });

  app.post('/api/detections/:id/rollback', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.deploy')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getDetection(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'detection not found' });
      return;
    }
    const versions = repo.query<Record<string, unknown>>('SELECT * FROM detection_versions WHERE detection_id = ? ORDER BY version DESC', [id]);
    const prev = versions[1];
    if (!prev) {
      reply.status(400).send({ error: 'no previous version to roll back to' });
      return;
    }
    const prevLogic = JSON.parse(String(prev.logic));
    repo.updateDetection(id, { logic: prevLogic, version: Number(prev.version), status: 'ACTIVE', updatedAt: new Date().toISOString() });
    audit(req, 'detection.rollback', { targetType: 'detection', targetId: id, target: existing.name, reason: `rolled back to version ${prev.version}` });
    bus.publish('detection.updated', { detectionId: id, tenantId: req.auth!.tid });
    reply.send({ detection: repo.getDetection(id) });
  });

  app.post('/api/detections/:id/test', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getDetection(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'detection not found' });
      return;
    }
    const body = (req.body ?? {}) as { events?: Array<Record<string, unknown>> };
    const engine = new DetectionEngine();
    engine.register(existing);
    const results = (body.events ?? []).map((raw, i) => {
      const ev = normalizeTestCaseEvent({ ...raw } as never, req.auth!.tid);
      const r = engine.processEvent(ev);
      return { index: i, matched: r[0]?.matched ?? false, reasons: r[0]?.reasons ?? [] };
    });
    audit(req, 'detection.test', { targetType: 'detection', targetId: id, target: existing.name, reason: `tested ${results.length} simulated events` });
    reply.send({ results, matchedCount: results.filter((r) => r.matched).length });
  });

  app.post('/api/detections/:id/validate', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getDetection(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'detection not found' });
      return;
    }
    const issues = validateDetection(existing);
    reply.send({ issues, valid: !issues.some((i) => i.severity === 'error') });
  });

  app.get('/api/detections/:id/versions', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const versions = repo.query<Record<string, unknown>>('SELECT id, version, created_at, logic FROM detection_versions WHERE detection_id = ? ORDER BY version DESC', [id]);
    reply.send({ versions: versions.map((v) => ({ id: v.id, version: Number(v.version), createdAt: v.created_at, logic: JSON.parse(String(v.logic)) })) });
  });

  // MITRE coverage matrix
  app.get('/api/mitre/coverage', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('detection.create')(req, reply, done); } }, async (req, reply) => {
    const detections = repo.listDetections(req.auth!.tid, 'ACTIVE');
    const { ATTACK_STAGES, MITRE_TECHNIQUES } = await import('@aegis/detection-engine');
    const covered = new Set<string>();
    for (const d of detections) for (const t of d.mitre) covered.add(t.id.toUpperCase());
    const matrix = MITRE_TECHNIQUES.map((t) => ({
      ...t,
      status: covered.has(t.id.toUpperCase()) ? 'covered' : 'uncovered',
      detectionCount: detections.filter((d) => d.mitre.some((m) => m.id.toUpperCase() === t.id.toUpperCase())).length,
    }));
    reply.send({ matrix, totalTechniques: MITRE_TECHNIQUES.length, coveredTechniques: covered.size });
  });
}
