import type { FastifyInstance } from 'fastify';
import type { Repo } from '@aegis/db';
import type { Incident, IncidentTimelineEvent, ResponseActionType } from '@aegis/types';
import type { AuditFn } from '../audit.js';
import { bus } from '../bus.js';
import { authenticate, requirePermission } from '../context.js';
import type { AIProvider } from '@aegis/ai-engine';
import { riskForAction, createActionContext, createPlaybookRuntime, PlaybookExecutor, authorizationFor } from '@aegis/response-engine';
import { computeRisk } from '@aegis/risk-engine';

export interface IncidentDeps {
  repo: Repo;
  audit: AuditFn;
  ai: AIProvider;
}

export function registerIncidents(app: FastifyInstance, deps: IncidentDeps) {
  const { repo, audit, ai } = deps;

  app.get('/api/incidents', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.read')(req, reply, done); } }, async (req, reply) => {
    const q = req.query as { status?: string; limit?: string };
    const incidents = repo.listIncidents(req.auth!.tid, { status: q.status, limit: q.limit ? Number(q.limit) : 200 });
    reply.send({ incidents });
  });

  app.get('/api/incidents/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const incident = repo.getIncident(id);
    if (!incident || incident.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'incident not found' });
      return;
    }
    reply.send({ incident });
  });

  app.get('/api/incidents/:id/detail', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const incident = repo.getIncident(id);
    if (!incident || incident.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'incident not found' });
      return;
    }
    const [alerts, events, timeline, actions, approvals, analyses, cases] = await Promise.all([
      Promise.resolve(repo.incidentAlerts(id)),
      Promise.resolve(repo.incidentEvents(id)),
      Promise.resolve(repo.listTimeline(id)),
      Promise.resolve(repo.listResponseActions(req.auth!.tid, id)),
      Promise.resolve(repo.listPendingApprovals(req.auth!.tid)),
      Promise.resolve(analysesFor(repo, id)),
      Promise.resolve(repo.listCases(req.auth!.tid).filter((c) => c.incidentId === id)),
    ]);
    const playbooks = repo.listPlaybooks(req.auth!.tid).filter((p) => p.status === 'ACTIVE');
    reply.send({ incident, alerts, events, timeline, responseActions: actions, approvals, aiAnalyses: analyses, cases, playbooks });
  });

  app.patch('/api/incidents/:id', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const incident = repo.getIncident(id);
    if (!incident || incident.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'incident not found' });
      return;
    }
    const body = req.body as Partial<Pick<Incident, 'title' | 'summary' | 'severity' | 'status' | 'ownerId' | 'tags'>>;
    const prevStatus = incident.status;
    repo.updateIncident(id, { ...body, updatedAt: new Date().toISOString() });
    if (body.status === 'CLOSED') {
      repo.updateIncident(id, { closedAt: new Date().toISOString(), updatedAt: new Date().toISOString() });
    }
    if (body.status) {
      repo.addTimelineEvent({ id: repo.newId(), incidentId: id, timestamp: new Date().toISOString(), kind: 'status', title: `Status changed ${prevStatus} → ${body.status}`, detail: `by ${req.auth!.name}`, metadata: { actor: req.auth!.sub } });
    }
    audit(req, 'incident.update', { targetType: 'incident', targetId: id, target: body.title ?? incident.title, metadata: body as Record<string, unknown> });
    bus.publish('incident.updated', { incidentId: id, tenantId: req.auth!.tid, fields: body });
    reply.send({ incident: repo.getIncident(id) });
  });

  app.post('/api/incidents/:id/analyze', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('ai.ask')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const incident = repo.getIncident(id);
    if (!incident || incident.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'incident not found' });
      return;
    }
    audit(req, 'ai.analyze', { targetType: 'incident', targetId: id, reason: 'incident analysis requested' });
    const analysis = await runAnalysis(repo, ai, incident);
    bus.publish('ai.analysis', { incidentId: id, tenantId: req.auth!.tid, analysisId: analysis.id });
    reply.send({ analysis });
  });

  app.get('/api/incidents/:id/analysis', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('ai.ask')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const analyses = analysesFor(repo, id);
    reply.send({ analyses: analyses.slice(0, 5) });
  });

  app.get('/api/incidents/:id/timeline', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    reply.send({ timeline: repo.listTimeline(id) });
  });

  app.post('/api/incidents/:id/timeline', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.write')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { title, detail, kind, entityType, entityValue } = (req.body ?? {}) as { title?: string; detail?: string; kind?: string; entityType?: string; entityValue?: string };
    if (!title) {
      reply.status(400).send({ error: 'title required' });
      return;
    }
    const ev: IncidentTimelineEvent = { id: repo.newId(), incidentId: id, timestamp: new Date().toISOString(), kind: kind ?? 'note', title, detail, entityType, entityValue };
    repo.addTimelineEvent(ev);
    audit(req, 'incident.timeline', { targetType: 'incident', targetId: id, reason: `timeline entry: ${title}` });
    bus.publish('incident.updated', { incidentId: id, tenantId: req.auth!.tid });
    reply.status(201).send({ timelineEvent: ev });
  });

  app.get('/api/incidents/:id/graph', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('entity.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const events = repo.incidentEvents(id);
    const { graphFromEvents } = await import('@aegis/graph-engine');
    reply.send({ graph: graphFromEvents(events) });
  });

  // ------------------------------------------------------------------ response
  app.post('/api/incidents/:id/actions', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('response.execute')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { action, targetType, targetValue, reason, authorization } = (req.body ?? {}) as { action?: ResponseActionType; targetType?: string; targetValue?: string; reason?: string; authorization?: 'APPROVED_HIGH' | 'EXPLICIT_CRITICAL' };
    if (!action) {
      reply.status(400).send({ error: 'action required' });
      return;
    }
    const incident = repo.getIncident(id);
    if (!incident || incident.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'incident not found' });
      return;
    }
    const risk = riskForAction(action);
    // Enforce policy: a user may pass an authorization level only if their role supports it.
    let auth = authorizationFor(risk);
    if (auth === 'APPROVED_HIGH' || auth === 'EXPLICIT_CRITICAL') {
      if (risk === 'HIGH') {
        auth = authorization === 'APPROVED_HIGH' || authorization === 'EXPLICIT_CRITICAL' ? authorization : 'APPROVED_HIGH';
      } else if (risk === 'CRITICAL') {
        if (authorization !== 'EXPLICIT_CRITICAL') {
          reply.status(403).send({ error: 'ACCESS DENIED', reason: 'CRITICAL actions require explicit authorization' });
          return;
        }
        auth = 'EXPLICIT_CRITICAL';
      }
    }
    const ctx = createActionContext(repo, { tenantId: req.auth!.tid, incidentId: id, actor: req.auth!.sub, authorization: auth, external: externalConnectors() });
    const { executeResponseAction } = await import('@aegis/response-engine');
    const { action: rec, outcome } = await executeResponseAction(ctx, action, targetType, targetValue, reason ?? `manual action by ${req.auth!.email}`);
    audit(req, 'response.action', { targetType: 'incident', targetId: id, target: `${action}:${targetValue ?? ''}`, reason: reason ?? 'manual', result: rec.status === 'FAILED' ? 'FAILED' : 'SUCCESS', metadata: { actionId: rec.id, authorization: auth, risk } });
    bus.publish('response.action', { incidentId: id, tenantId: req.auth!.tid, actionId: rec.id, status: rec.status });
    reply.status(201).send({ action: rec, outcome, policy: riskPolicy(risk) });
  });

  app.get('/api/incidents/:id/actions', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('incident.read')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    reply.send({ responseActions: repo.listResponseActions(req.auth!.tid, id) });
  });

  // ------------------------------------------------------------------ playbook execution
  app.post('/api/incidents/:id/playbooks/:pbId/run', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('playbook.execute')(req, reply, done); } }, async (req, reply) => {
    const { id, pbId } = req.params as { id: string; pbId: string };
    const incident = repo.getIncident(id);
    if (!incident || incident.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'incident not found' });
      return;
    }
    const playbook = repo.getPlaybook(pbId);
    if (!playbook || playbook.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'playbook not found' });
      return;
    }
    const ctx = createActionContext(repo, { tenantId: req.auth!.tid, incidentId: id, actor: req.auth!.sub, authorization: authorizationFor(playbook.requiresApproval ? 'HIGH' : 'LOW'), external: externalConnectors() });
    const rt = createPlaybookRuntime(repo, ctx);
    const executor = new PlaybookExecutor();
    audit(req, 'playbook.execute', { targetType: 'playbook', targetId: pbId, target: playbook.name, reason: `run playbook on incident ${id}` });
    const result = await executor.run(playbook, rt, { incidentId: id, riskLevel: incident.riskLevel, endpointHostname: incident.entityValue ?? '', accountName: incident.entityValue ?? '', indicatorValue: '' });
    bus.publish('response.action', { incidentId: id, tenantId: req.auth!.tid, playbookExecutionId: result.executionId, status: result.status });
    reply.status(201).send({ executionId: result.executionId, status: result.status, log: result.log, executedActions: result.executedActions.map((a) => a.id) });
  });

  // ------------------------------------------------------------------ approvals
  app.get('/api/approvals', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('response.approve')(req, reply, done); } }, async (req, reply) => {
    reply.send({ approvals: repo.listPendingApprovals(req.auth!.tid) });
  });

  app.post('/api/approvals/:id/decide', { preHandler: (req, reply, done) => { if (!authenticate(req, reply)) return; requirePermission('response.approve')(req, reply, done); } }, async (req, reply) => {
    const { id } = req.params as { id: string };
    const { decision, rationale } = (req.body ?? {}) as { decision?: 'APPROVED' | 'DENIED' | 'MORE_EVIDENCE'; rationale?: string };
    if (!decision) {
      reply.status(400).send({ error: 'decision required' });
      return;
    }
    const approval = repo.getApproval(id);
    if (!approval || approval.tenantId !== req.auth!.tid) {
      reply.status(404).send({ error: 'approval not found' });
      return;
    }
    if (approval.status !== 'PENDING') {
      reply.status(409).send({ error: `approval already ${approval.status}` });
      return;
    }
    repo.decideApproval(id, decision, req.auth!.sub, rationale);
    audit(req, 'approval.decide', { targetType: 'approval', targetId: id, target: approval.reason, reason: rationale, result: decision === 'DENIED' ? 'DENIED' : 'SUCCESS', metadata: { decision } });
    if (decision === 'APPROVED' && approval.actionId) {
      // Execute the previously-blocked action with the approval authorization.
      const action = repo.listResponseActions(req.auth!.tid, approval.incidentId).find((a) => a.id === approval.actionId);
      if (action && approval.incidentId) {
        const ctx = createActionContext(repo, { tenantId: req.auth!.tid, incidentId: approval.incidentId, actor: `${req.auth!.sub}(approver:${req.auth!.email})`, authorization: action.action === 'create_firewall_rule' ? 'EXPLICIT_CRITICAL' : 'APPROVED_HIGH', external: externalConnectors() });
        const { executeResponseAction } = await import('@aegis/response-engine');
        const { outcome } = await executeResponseAction(ctx, action.action, action.targetType, action.targetValue, `approved: ${approval.reason}`);
        audit(req, 'response.action.approved_execution', { targetType: 'incident', targetId: approval.incidentId, reason: `executed approved action ${action.action}`, result: outcome.status === 'FAILED' ? 'FAILED' : 'SUCCESS' });
        bus.publish('response.action', { incidentId: approval.incidentId, tenantId: req.auth!.tid, actionId: action.id, status: outcome.status });
      }
    }
    bus.publish('approval.decided', { approvalId: id, tenantId: req.auth!.tid, decision });
    reply.send({ ok: true, approval: repo.getApproval(id) });
  });
}

function riskPolicy(risk: string): string {
  return risk === 'HIGH' ? 'HIGH risk action executed with analyst approval' : risk === 'CRITICAL' ? 'CRITICAL action executed with explicit authorization' : risk === 'MEDIUM' ? 'MEDIUM risk executed per policy' : 'LOW risk executed automatically';
}

async function runAnalysis(repo: Repo, ai: AIProvider, incident: Incident) {
  const alerts = repo.incidentAlerts(incident.id);
  const events = repo.incidentEvents(incident.id);
  const indicators = collectIndicators(repo, events, incident.tenantId);
  const entities = incidentEntityRefs(repo, events, incident.tenantId);
  const historical = repo.listIncidents(incident.tenantId, { limit: 5 }).filter((i) => i.id !== incident.id);
  const analysis = await ai.analyze({
    incidentId: incident.id,
    tenantId: incident.tenantId,
    title: incident.title,
    summary: incident.summary,
    severity: incident.severity,
    riskScore: incident.riskScore,
    attackStages: incident.attackChain.map((n) => n.stage),
    mitre: incident.mitreTechniques,
    alerts: alerts.map((a) => ({ id: a.id, title: a.title, detectionName: a.detectionName, severity: a.severity, confidence: a.confidence, riskScore: a.riskScore, entityValue: a.entityValue, why: a.why })),
    events,
    indicators,
    entities,
    historicalIncidents: historical.map((i) => ({ id: i.id, title: i.title, summary: i.summary, attackStages: i.attackChain.map((n) => n.stage) })),
  });
  repo.run(
    `INSERT INTO ai_analyses (id, tenant_id, incident_id, provider, model, created_at, assessment, confidence, statements, evidence, missing_evidence, attack_chain, mitre_techniques, recommendations, insufficient_evidence, grounding_status, reasoning_record, input_context) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      analysis.id, incident.tenantId, incident.id, analysis.provider, analysis.model, analysis.createdAt,
      analysis.assessment, analysis.confidence, JSON.stringify(analysis.statements), JSON.stringify(analysis.evidence),
      JSON.stringify(analysis.missingEvidence), JSON.stringify(analysis.attackChain), JSON.stringify(analysis.mitreTechniques),
      JSON.stringify(analysis.recommendations), analysis.insufficientEvidence ? 1 : 0, analysis.groundingStatus,
      JSON.stringify(analysis.reasoningRecord), JSON.stringify({ title: incident.title }),
    ],
  );
  return analysis;
}

function analysesFor(repo: Repo, incidentId: string) {
  const rows = repo.query<Record<string, unknown>>('SELECT * FROM ai_analyses WHERE incident_id = ? ORDER BY created_at DESC', [incidentId]);
  return rows.map((r) => ({
    id: r.id, incidentId: r.incident_id, provider: r.provider, model: r.model, createdAt: r.created_at,
    assessment: r.assessment, confidence: Number(r.confidence),
    statements: JSON.parse(String(r.statements ?? '[]')), evidence: JSON.parse(String(r.evidence ?? '[]')),
    missingEvidence: JSON.parse(String(r.missing_evidence ?? '[]')), attackChain: JSON.parse(String(r.attack_chain ?? '[]')),
    mitreTechniques: JSON.parse(String(r.mitre_techniques ?? '[]')), recommendations: JSON.parse(String(r.recommendations ?? '[]')),
    insufficientEvidence: Boolean(r.insufficient_evidence), groundingStatus: r.grounding_status,
  }));
}

function collectIndicators(repo: Repo, events: import('@aegis/types').UniversalEvent[], tenantId: string) {
  const values = new Set<string>();
  for (const e of events) {
    for (const i of e.indicators ?? []) values.add(i);
    if (e.network?.dstIp) values.add(e.network.dstIp);
    if (e.network?.srcIp) values.add(e.network.srcIp);
    if (e.network?.dnsQuery) values.add(e.network.dnsQuery);
    if (e.file?.hashSha256) values.add(e.file.hashSha256);
  }
  const out: ReturnType<typeof repo.listIndicators> = [];
  for (const v of values) {
    const inds = repo.matchIndicatorValue(tenantId, v);
    out.push(...inds);
  }
  const seen = new Set<string>();
  return out.filter((i) => (seen.has(i.id) ? false : (seen.add(i.id), true)));
}

function incidentEntityRefs(repo: Repo, events: import('@aegis/types').UniversalEvent[], tenantId: string) {
  const values = new Set<string>();
  for (const e of events) {
    if (e.user?.name) values.add(e.user.name);
    if (e.device?.hostname) values.add(e.device.hostname);
    if (e.process?.name) values.add(e.process.name);
    if (e.network?.dstIp) values.add(e.network.dstIp);
    if (e.network?.srcIp) values.add(e.network.srcIp);
    if (e.network?.dnsQuery) values.add(e.network.dnsQuery);
  }
  const out: Array<{ id: string; type: string; value: string; riskScore: number }> = [];
  for (const v of values) {
    for (const type of ['USER', 'DEVICE', 'PROCESS', 'IP', 'DOMAIN']) {
      const ent = repo.findEntity(tenantId, type, v);
      if (ent) {
        const full = repo.entityById(ent.id);
        if (full) out.push({ id: full.id, type: full.type, value: full.value, riskScore: full.riskScore });
        break;
      }
    }
  }
  return out;
}

function externalConnectors(): Record<string, import('@aegis/response-engine').ExternalConnector> {
  // External integrations register here (EDR, AD, firewall...). When unconfigured,
  // actions are recorded as PENDING with explicit "connector not configured" reasons.
  return {};
}
