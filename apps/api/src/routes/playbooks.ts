import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { Playbook } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';
import { validatePlaybook } from './playbook-validate.js';

export interface PlaybookDeps {
  repo: Repo;
  audit: AuditFn;
}

export function registerPlaybooks(app: FastifyInstance, deps: PlaybookDeps) {
  const { repo, audit } = deps;

  app.get('/api/playbooks', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('playbook.read')(req, reply, done); } }, async (req, reply) => {
    reply.send({ playbooks: repo.listPlaybooks(req.auth!.tid) });
  });

  app.get('/api/playbooks/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('playbook.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const p = repo.getPlaybook(id);
    if (!p || p.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'playbook not found' });
      return;
    }
    reply.send({ playbook: p });
  });

  app.post('/api/playbooks', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('playbook.write')(req, reply, done); } }, async (req, reply) => {
    const body = req.body as Omit<Playbook, 'id' | 'tenantId' | 'version' | 'createdAt' | 'updatedAt' | 'author'>;
    if (!body.name || !Array.isArray(body.steps)) {
      reply.status(400).send({ error: 'name and steps required' });
      return;
    }
    const issues = validatePlaybook(body.steps);
    if (issues.length) {
      reply.status(422).send({ error: 'playbook validation failed', issues });
      return;
    }
    const now = new Date().toISOString();
    const p: Playbook = {
      id: repo.newId(),
      tenantId: req.auth!.tid,
      name: body.name,
      description: body.description,
      triggers: body.triggers ?? ['manual'],
      steps: body.steps,
      version: 1,
      status: body.status ?? 'DRAFT',
      author: req.auth!.email,
      createdAt: now,
      updatedAt: now,
      requiresApproval: body.requiresApproval ?? true,
    };
    repo.insertPlaybook(p);
    audit(req, 'playbook.create', { targetType: 'playbook', targetId: p.id, target: p.name, reason: 'playbook created' });
    bus.publish('playbook.updated', { playbookId: p.id, tenantId: req.auth!.tid });
    reply.status(201).send({ playbook: p, issues });
  });

  app.patch('/api/playbooks/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('playbook.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const existing = repo.getPlaybook(id);
    if (!existing || existing.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'playbook not found' });
      return;
    }
    const body = req.body as Partial<Pick<Playbook, 'name' | 'description' | 'triggers' | 'steps' | 'status' | 'requiresApproval'>>;
    if (body.steps) {
      const issues = validatePlaybook(body.steps);
      if (issues.length) {
        reply.status(422).send({ error: 'playbook validation failed', issues });
        return;
      }
    }
    const fields: Record<string, unknown> = { ...body };
    if (body.name !== undefined) fields.name = body.name;
    if (body.description !== undefined) fields.description = body.description;
    if (body.triggers !== undefined) fields.triggers = body.triggers;
    if (body.steps !== undefined) fields.steps = body.steps;
    if (body.status !== undefined) fields.status = body.status;
    if (body.requiresApproval !== undefined) fields.requiresApproval = body.requiresApproval;
    repo.updatePlaybookFields(id, fields);
    audit(req, 'playbook.update', { targetType: 'playbook', targetId: id, target: existing.name, reason: 'playbook updated' });
    bus.publish('playbook.updated', { playbookId: id, tenantId: req.auth!.tid });
    reply.send({ playbook: repo.getPlaybook(id) });
  });

  app.get('/api/playbooks/:id/executions', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('playbook.read')(req, reply, done); } }, async (req, reply) => {
    const executions = repo.listPlaybookExecutions(req.auth!.tid).filter((e) => e.playbookId === (req.params as { id: string }).id);
    reply.send({ executions });
  });
}
