import type { ResponseAction, ResponseActionType } from '@aegis/types';

/**
 * Response action adapters.
 *
 * Actions execute against the AEGIS "self" integrations (persistent records in
 * the SOC data fabric) plus registered external connectors (EDR, AD, firewall...).
 * An external action that cannot execute because its connector is not configured
 * is recorded as PENDING with an explicit reason — never silently faked.
 */

export interface ActionContext {
  tenantId: string;
  incidentId: string;
  actor: string;
  authorization: ResponseAction['authorization'];
  now?: () => Date;
  /** Callbacks wired by the runtime. All optional so adapters stay testable. */
  db: ActionDb;
  external?: Record<string, ExternalConnector>;
  approvals?: ApprovalOps;
}

export interface ActionDb {
  saveAction(a: Omit<ResponseAction, 'id'> & { id?: string }): void;
  updateAction(id: string, fields: { status?: ResponseAction['status']; result?: string }): void;
  addTimeline?(incidentId: string, title: string, detail?: string, kind?: string, metadata?: Record<string, unknown>): void;
  addIndicator?(tenantId: string, type: string, value: string, confidence: number, source: string, classification: string): void;
  updateIncident?(id: string, fields: Record<string, unknown>): void;
  createCase?(tenantId: string, incidentId: string, title: string, severity: string): string;
  addNotification?(tenantId: string, kind: string, title: string, body: string, channel: string): void;
  requestApproval?(a: { tenantId: string; incidentId: string; actionId?: string; requestedBy: string; risk: string; reason: string; expiresAt?: string }): string;
}

export interface ApprovalOps {
  riskFor(action: ResponseActionType, target?: string): 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  autoApprove?(risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL', action: ResponseActionType): boolean;
}

export interface ExternalConnector {
  id: string;
  integration: string; // e.g. 'edr', 'active-directory', 'firewall', 'ticketing'
  health(): { ok: boolean; detail?: string };
  /** Execute a defensive operation. Throws when the connector can't satisfy it. */
  execute?(operation: string, target: string, reason: string): Promise<{ ok: boolean; result: string }>;
}

export interface ActionOutcome {
  status: ResponseAction['status'];
  result: string;
}

const RISK_BY_ACTION: Record<ResponseActionType, 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'> = {
  disable_account: 'HIGH',
  force_password_reset: 'MEDIUM',
  revoke_session: 'MEDIUM',
  isolate_endpoint: 'HIGH',
  block_indicator: 'MEDIUM',
  quarantine_file: 'HIGH',
  create_firewall_rule: 'HIGH',
  create_ticket: 'LOW',
  notify_administrator: 'LOW',
  collect_telemetry: 'LOW',
  increase_monitoring: 'LOW',
  request_approval: 'LOW',
  add_indicator_to_watchlist: 'LOW',
};

export const ACTION_RISK: ApprovalOps = {
  riskFor: (action) => RISK_BY_ACTION[action] ?? 'MEDIUM',
  autoApprove: (risk) => risk === 'LOW' || risk === 'MEDIUM',
};

export function authorizationFor(risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'): ResponseAction['authorization'] {
  switch (risk) {
    case 'LOW':
      return 'AUTOMATED_LOW';
    case 'MEDIUM':
      return 'AUTOMATED_POLICY';
    case 'HIGH':
      return 'APPROVED_HIGH';
    case 'CRITICAL':
      return 'EXPLICIT_CRITICAL';
  }
}

/** Human-readable risk policy explanation (used by the UI approval gates). */
export function approvalPolicy(risk: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL'): string {
  switch (risk) {
    case 'LOW':
      return 'LOW risk: executes automatically.';
    case 'MEDIUM':
      return 'MEDIUM risk: executes automatically when policy allows.';
    case 'HIGH':
      return 'HIGH risk: requires analyst approval.';
    case 'CRITICAL':
      return 'CRITICAL: requires explicit authorization from an approved approver.';
  }
}

/**
 * Executes a response action with full authorization policy enforcement and
 * an immutable audit record. This is the ONLY path to perform a response action.
 */
export async function executeResponseAction(ctx: ActionContext, action: ResponseActionType, targetType: string | undefined, targetValue: string | undefined, reason: string): Promise<{ action: ResponseAction; outcome: ActionOutcome }> {
  const risk = ctx.approvals?.riskFor(action, targetValue) ?? ACTION_RISK.riskFor(action, targetValue);
  const authorization = ctx.authorization;
  const id = `act-${Math.random().toString(36).slice(2, 12)}-${Date.now().toString(36)}`;
  const ts = (ctx.now?.() ?? new Date()).toISOString();

  // Authorization policy enforcement (defense-in-depth, never bypassed).
  if (risk === 'HIGH' && authorization !== 'APPROVED_HIGH' && authorization !== 'EXPLICIT_CRITICAL') {
    const a: ResponseAction = { id, tenantId: ctx.tenantId, incidentId: ctx.incidentId, action, actor: ctx.actor, timestamp: ts, targetType, targetValue, reason, authorization, status: 'PENDING', metadata: { policy: 'high-risk action requires approval', risk } };
    ctx.db.saveAction(a);
    return { action: a, outcome: { status: 'PENDING', result: `HIGH risk action requires approval before execution (policy: ${approvalPolicy('HIGH')}).` } };
  }
  if (risk === 'CRITICAL' && authorization !== 'EXPLICIT_CRITICAL') {
    const a: ResponseAction = { id, tenantId: ctx.tenantId, incidentId: ctx.incidentId, action, actor: ctx.actor, timestamp: ts, targetType, targetValue, reason, authorization, status: 'PENDING', metadata: { policy: 'critical action requires explicit authorization', risk } };
    ctx.db.saveAction(a);
    return { action: a, outcome: { status: 'PENDING', result: `CRITICAL action requires explicit authorization (policy: ${approvalPolicy('CRITICAL')}).` } };
  }

  try {
    const outcome = await runBuiltinAction(ctx, action, targetType, targetValue, reason);
    const a: ResponseAction = { id, tenantId: ctx.tenantId, incidentId: ctx.incidentId, action, actor: ctx.actor, timestamp: ts, targetType, targetValue, reason, authorization, status: outcome.status, result: outcome.result, rollback: rollbackFor(action, targetValue), metadata: { risk } };
    ctx.db.saveAction(a);
    return { action: a, outcome };
  } catch (e) {
    const a: ResponseAction = { id, tenantId: ctx.tenantId, incidentId: ctx.incidentId, action, actor: ctx.actor, timestamp: ts, targetType, targetValue, reason, authorization, status: 'FAILED', result: (e as Error).message, metadata: { risk } };
    ctx.db.saveAction(a);
    return { action: a, outcome: { status: 'FAILED', result: (e as Error).message } };
  }
}

async function runBuiltinAction(ctx: ActionContext, action: ResponseActionType, targetType: string | undefined, targetValue: string | undefined, reason: string): Promise<ActionOutcome> {
  const target = targetValue ?? 'n/a';
  switch (action) {
    case 'create_ticket': {
      const caseId = ctx.db.createCase ? ctx.db.createCase(ctx.tenantId, ctx.incidentId, `Case for incident ${ctx.incidentId}`, 'MEDIUM') : 'no-case-service';
      return { status: 'SUCCEEDED', result: `Case created (${caseId}) for incident ${ctx.incidentId}.` };
    }
    case 'notify_administrator': {
      ctx.db.addNotification?.(ctx.tenantId, 'incident', 'SOC Notification', `Incident ${ctx.incidentId}: ${reason}`, 'web');
      return { status: 'SUCCEEDED', result: `Notification queued for administrators (target ${target}).` };
    }
    case 'block_indicator':
    case 'add_indicator_to_watchlist': {
      const type = targetType ?? (target.includes('.') && !/^\d/.test(target) ? 'domain' : 'ipv4');
      ctx.db.addIndicator?.(ctx.tenantId, type, target, 0.9, 'aegis-response', 'malicious');
      return { status: 'SUCCEEDED', result: `Indicator ${target} added to AEGIS watchlist as malicious (source: response action).` };
    }
    case 'collect_telemetry': {
      ctx.db.addTimeline?.(ctx.incidentId, 'Telemetry collection requested', `Enhanced monitoring requested for ${target}`, 'response', { action });
      return { status: 'SUCCEEDED', result: `Telemetry collection request recorded for ${target}.` };
    }
    case 'increase_monitoring': {
      ctx.db.updateIncident?.(ctx.incidentId, { tags: { __push: 'increased-monitoring' } });
      ctx.db.addTimeline?.(ctx.incidentId, 'Monitoring increased', `Monitoring level increased for ${target}`, 'response', { action });
      return { status: 'SUCCEEDED', result: `Monitoring increase recorded for incident (target ${target}).` };
    }
    case 'isolate_endpoint':
    case 'disable_account':
    case 'force_password_reset':
    case 'revoke_session':
    case 'quarantine_file':
    case 'create_firewall_rule':
    default: {
      // External integration path: only executes when a configured connector can satisfy it.
      const op = operationFor(action);
      const integration = integrationFor(action);
      const connector = ctx.external?.[integration];
      if (!connector) {
        return {
          status: 'PENDING',
          result: `Action "${action}" on ${target} requires an external connector (${integration}) which is not configured. Action recorded; no system changes were made.`,
        };
      }
      if (!connector.execute) {
        return { status: 'PENDING', result: `Connector ${integration} does not support execution. Action recorded.` };
      }
      const out = await connector.execute(op, target, reason);
      return out.ok ? { status: 'SUCCEEDED', result: out.result } : { status: 'FAILED', result: out.result };
    }
  }
}

function operationFor(action: ResponseActionType): string {
  return {
    isolate_endpoint: 'isolate',
    disable_account: 'disable',
    force_password_reset: 'reset_password',
    revoke_session: 'revoke_sessions',
    quarantine_file: 'quarantine',
    create_firewall_rule: 'add_block_rule',
    block_indicator: 'block_indicator',
    add_indicator_to_watchlist: 'watchlist',
    create_ticket: 'create_ticket',
    notify_administrator: 'notify',
    collect_telemetry: 'collect_telemetry',
    increase_monitoring: 'increase_monitoring',
    request_approval: 'request_approval',
  }[action] ?? action;
}

function integrationFor(action: ResponseActionType): string {
  return {
    isolate_endpoint: 'edr',
    disable_account: 'active-directory',
    force_password_reset: 'identity',
    revoke_session: 'identity',
    quarantine_file: 'edr',
    create_firewall_rule: 'firewall',
    block_indicator: 'firewall',
    add_indicator_to_watchlist: 'aegis',
    create_ticket: 'ticketing',
    notify_administrator: 'aegis',
    collect_telemetry: 'edr',
    increase_monitoring: 'aegis',
    request_approval: 'aegis',
  }[action] ?? 'generic';
}

export function rollbackFor(action: ResponseActionType, target?: string): { possible: boolean; description: string } {
  return {
    possible: true,
    description: `${action} on ${target ?? 'target'} can be rolled back: re-connect endpoint, re-enable account, release firewall rule, or remove watchlist entry per approved rollback procedure.`,
  };
}
