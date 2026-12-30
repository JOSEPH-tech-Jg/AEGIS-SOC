import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { Case } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';

export interface CaseDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerCases(app: FastifyInstance, deps: CaseDeps) {
  const { repo, audit } = deps;

  app.get('/api/cases', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.read')(req, reply, done); } }, async (req, reply) => {
    reply.send({ cases: repo.listCases(req.auth!.tid) });
  });

  app.get('/api/cases/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const c = repo.getCase(id);
    if (!c || c.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'case not found' });
      return;
    }
    reply.send({ case: c, notes: repo.listCaseNotes(id), tasks: repo.listCaseTasks(id) });
  });

  app.post('/api/cases', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.write')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as Partial<Case>;
    if (!body.title) {
      reply.status(400).send({ error: 'title required' });
      return;
    }
    const now = new Date().toISOString();
    const c: Case = {
      id: repo.newId(),
      tenantId: req.auth!.tid,
      incidentId: body.incidentId,
      title: body.title,
      description: body.description,
      severity: body.severity ?? 'MEDIUM',
      status: 'OPEN',
      ownerId: body.ownerId ?? req.auth!.sub,
      assignees: body.assignees ?? [],
      createdAt: now,
      updatedAt: now,
      tags: body.tags,
    };
    repo.insertCase(c);
    audit(req, 'case.create', { targetType: 'case', targetId: c.id, target: c.title, reason: 'case created' });
    bus.publish('case.updated', { caseId: c.id, tenantId: req.auth!.tid });
    reply.status(201).send({ case: c });
  });

  app.patch('/api/cases/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getCase(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'case not found' });
      return;
    }
    const body = req.body as Partial<Pick<Case, 'title' | 'description' | 'severity' | 'status' | 'ownerId' | 'assignees' | 'rootCause' | 'impact' | 'lessonsLearned' | 'closureReason' | 'tags'>>;
    if (body.status === 'CLOSED') {
      repo.updateCase(id, { ...body, closureReason: body.closureReason ?? 'closed', status: 'CLOSED' });
    } else {
      repo.updateCase(id, body);
    }
    audit(req, 'case.update', { targetType: 'case', targetId: id, target: existing.title, metadata: body as Record<string, unknown> });
    bus.publish('case.updated', { caseId: id, tenantId: req.auth!.tid });
    reply.send({ case: repo.getCase(id) });
  });

  app.post('/api/cases/:id/notes', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getCase(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'case not found' });
      return;
    }
    const { content } = (req.body ?? {}) as { content?: string };
    if (!content) {
      reply.status(400).send({ error: 'content required' });
      return;
    }
    const note = repo.insertCaseNote({ caseId: id, authorId: req.auth!.sub, content });
    audit(req, 'case.note', { targetType: 'case', targetId: id, reason: 'case note added' });
    reply.status(201).send({ note });
  });

  app.post('/api/cases/:id/tasks', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { title, assigneeId, dueAt } = (req.body ?? {}) as { title?: string; assigneeId?: string; dueAt?: string };
    if (!title) {
      reply.status(400).send({ error: 'title required' });
      return;
    }
    const task = repo.insertCaseTask({ caseId: id, title, assigneeId, dueAt });
    reply.status(201).send({ task });
  });

  app.patch('/api/cases/:id/tasks/:taskId', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('case.write')(req, reply, done); } }, async (req, reply) => {
    const { id, taskId } = req.params as { id: string; taskId: string };
    const { status } = (req.body ?? {}) as { status?: string };
    if (!['TODO', 'IN_PROGRESS', 'DONE'].includes(status ?? '')) {
      reply.status(400).send({ error: 'invalid status' });
      return;
    }
    repo.run('UPDATE case_tasks SET status = ? WHERE id = ? AND case_id = ?', [status, taskId, id]);
    audit(req, 'case.task_update', { targetType: 'case', targetId: id, reason: `task ${taskId} → ${status}` });
    reply.send({ ok: true });
  });
}
