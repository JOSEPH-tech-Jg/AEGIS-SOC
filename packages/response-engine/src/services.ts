import type { Repo } from '@aegis/db';
import type { ResponseActionType } from '@aegis/types';
import { ACTION_RISK, type ActionDb, type ApprovalOps, type ExternalConnector, type ActionContext } from './actions.js';
import { PlaybookExecutor, type PlaybookRuntime } from './playbook.js';

/**
 * Production adapters that wire the response engine to the AEGIS data fabric.
 * Used by both the API (manual/approved actions) and the worker (automation).
 */

export function createActionDb(repo: Repo): ActionDb {
  return {
    saveAction(a) {
      repo.insertResponseAction({
        ...(a as { id?: string }),
        id: a.id ?? repo.newId(),
        tenantId: a.tenantId,
        incidentId: a.incidentId,
        action: a.action,
        actor: a.actor,
        timestamp: a.timestamp,
        targetType: a.targetType,
        targetValue: a.targetValue,
        reason: a.reason,
        authorization: a.authorization,
        status: a.status,
        result: a.result,
        rollback: a.rollback,
        approvalId: a.approvalId,
        metadata: a.metadata,
      });
    },
    updateAction(id, fields) {
      repo.updateResponseAction(id, fields);
    },
    addTimeline(incidentId, title, detail, kind = 'response', metadata) {
      repo.addTimelineEvent({ id: repo.newId(), incidentId, timestamp: new Date().toISOString(), kind, title, detail, metadata });
    },
    addIndicator(tenantId, type, value, confidence, source, classification) {
      repo.insertIndicator({ id: repo.newId(), tenantId, type: type as Parameters<Repo['insertIndicator']>[0]['type'], value, confidence, source, firstSeen: new Date().toISOString(), lastSeen: new Date().toISOString(), classification: classification as Parameters<Repo['insertIndicator']>[0]['classification'] });
    },
    updateIncident(id, fields) {
      const mapped = { ...fields } as Parameters<Repo['updateIncident']>[1];
      repo.updateIncident(id, mapped);
    },
    createCase(tenantId, incidentId, title, severity) {
      const id = repo.newId();
      repo.insertCase({ id, tenantId, incidentId, title, severity, status: 'OPEN', assignees: [], createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() });
      return id;
    },
    addNotification(tenantId, kind, title, body, channel) {
      repo.run('INSERT INTO notifications (id, tenant_id, kind, title, body, channel, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)', [repo.newId(), tenantId, kind, title, body, channel, 'QUEUED', new Date().toISOString()]);
    },
    requestApproval(a) {
      const id = repo.newId();
      repo.insertApproval({ id, tenantId: a.tenantId, incidentId: a.incidentId, actionId: a.actionId, requestedBy: a.requestedBy, requestedAt: new Date().toISOString(), risk: a.risk, reason: a.reason, expiresAt: a.expiresAt, status: 'PENDING' });
      return id;
    },
  };
}

export function createApprovalOps(policy?: Partial<ApprovalOps>): ApprovalOps {
  return { ...ACTION_RISK, ...policy };
}

export function createActionContext(repo: Repo, opts: { tenantId: string; incidentId: string; actor: string; authorization: ActionContext['authorization']; external?: Record<string, ExternalConnector>; approvalPolicy?: Partial<ApprovalOps> }): ActionContext {
  return {
    tenantId: opts.tenantId,
    incidentId: opts.incidentId,
    actor: opts.actor,
    authorization: opts.authorization,
    db: createActionDb(repo),
    external: opts.external,
    approvals: createApprovalOps(opts.approvalPolicy),
  };
}

export function createPlaybookRuntime(repo: Repo, ctx: ActionContext): PlaybookRuntime {
  return {
    ctx,
    saveExecution(e) {
      repo.insertPlaybookExecution({ ...(e as { id?: string }), id: e.id ?? repo.newId(), tenantId: e.tenantId, playbookId: e.playbookId, incidentId: e.incidentId, alertId: e.alertId, status: e.status, startedAt: e.startedAt, finishedAt: e.finishedAt, currentStep: e.currentStep, log: e.log });
    },
    updateExecution(id, fields) {
      repo.updatePlaybookExecution(id, fields);
    },
    getExecution(id) {
      return repo.getPlaybookExecution(id);
    },
    async sleep(ms) {
      await new Promise((r) => setTimeout(r, ms));
    },
  };
}

export { PlaybookExecutor };

/** Human-readable authorization policy mapping for the API/UI. */
export function riskForAction(action: ResponseActionType): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' {
  return ACTION_RISK.riskFor(action);
}
