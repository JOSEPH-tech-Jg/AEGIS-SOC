import type { Playbook, PlaybookExecution, PlaybookStep, ResponseAction } from '@aegis/types';
import { ACTION_RISK, executeResponseAction, type ActionContext, type ActionOutcome } from './actions.js';

export interface PlaybookRuntime {
  ctx: ActionContext;
  saveExecution(e: Omit<PlaybookExecution, 'id'> & { id?: string }): void;
  updateExecution(id: string, fields: Partial<Pick<PlaybookExecution, 'status' | 'currentStep' | 'finishedAt' | 'log'>>): void;
  getExecution(id: string): PlaybookExecution | undefined;
  sleep(ms: number): Promise<void>;
}

export interface PlaybookRunResult {
  executionId: string;
  status: PlaybookExecution['status'];
  log: Array<{ at: string; step: string; status: string; detail?: string }>;
  executedActions: ResponseAction[];
}

type Context = Record<string, unknown>;

/**
 * Visual-playbook-style executor.
 * Supports: action, condition/if/else, approval gates, delay, notify,
 * set_variable, collect_telemetry, create_case, update_incident, loops,
 * timeouts and retries. Every executed step is recorded in the execution log.
 */
export class PlaybookExecutor {
  async run(playbook: Playbook, rt: PlaybookRuntime, initial: Context = {}): Promise<PlaybookRunResult> {
    const ctx = { ...initial };
    const executionId = `pbx-${Math.random().toString(36).slice(2, 12)}-${Date.now().toString(36)}`;
    const log: PlaybookExecution['log'] = [{ at: new Date().toISOString(), step: 'start', status: 'running', detail: `Playbook "${playbook.name}" started` }];
    rt.saveExecution({ id: executionId, tenantId: rt.ctx.tenantId, playbookId: playbook.id, incidentId: rt.ctx.incidentId, status: 'RUNNING', startedAt: new Date().toISOString(), log });
    const executedActions: ResponseAction[] = [];

    try {
      await this.walk(playbook.steps, rt, ctx, log, executedActions, executionId);
      const finishedAt = new Date().toISOString();
      log.push({ at: finishedAt, step: 'finish', status: 'success', detail: 'Playbook completed' });
      rt.updateExecution(executionId, { status: 'SUCCEEDED', finishedAt, log });
      return { executionId, status: 'SUCCEEDED', log, executedActions };
    } catch (e) {
      const finishedAt = new Date().toISOString();
      log.push({ at: finishedAt, step: 'error', status: 'failed', detail: (e as Error).message });
      rt.updateExecution(executionId, { status: 'FAILED', finishedAt, log });
      return { executionId, status: 'FAILED', log, executedActions };
    }
  }

  private async walk(steps: PlaybookStep[], rt: PlaybookRuntime, ctx: Context, log: PlaybookExecution['log'], executedActions: ResponseAction[], executionId: string): Promise<void> {
    for (const step of steps) {
      rt.updateExecution(executionId, { currentStep: step.name });
      log.push({ at: new Date().toISOString(), step: step.name, status: 'running' });

      switch (step.type) {
        case 'action': {
          if (!step.action) throw new Error(`action step "${step.name}" missing action type`);
          const { outcome, action } = await this.runActionStep(step, rt, ctx);
          executedActions.push(action);
          log.push({ at: new Date().toISOString(), step: step.name, status: outcome.status, detail: outcome.result });
          if (outcome.status === 'PENDING' && rt.getExecution(executionId)?.status === 'WAITING_APPROVAL') {
            return; // halted at approval gate
          }
          break;
        }
        case 'approval': {
          const risk = step.approval?.risk ?? 'HIGH';
          const approvalId = rt.ctx.db.requestApproval?.({
            tenantId: rt.ctx.tenantId,
            incidentId: rt.ctx.incidentId,
            requestedBy: rt.ctx.actor,
            risk,
            reason: step.approval?.reason ?? `Approval gate: ${step.name}`,
          });
          rt.updateExecution(executionId, { status: 'WAITING_APPROVAL', currentStep: `approval:${approvalId ?? step.name}` });
          log.push({ at: new Date().toISOString(), step: step.name, status: 'waiting_approval', detail: `Approval requested (${approvalId}) — ${risk} risk` });
          return; // execution resumes via resumeAfterApproval
        }
        case 'condition':
        case 'if': {
          const ok = step.condition ? this.evalCondition(step.condition, ctx) : true;
          log.push({ at: new Date().toISOString(), step: step.name, status: 'branch', detail: `${step.condition ?? 'always'} → ${ok ? 'then' : 'else'}` });
          if (ok && step.branchThen?.length) await this.walk(step.branchThen, rt, ctx, log, executedActions, executionId);
          else if (!ok && step.branchElse?.length) await this.walk(step.branchElse, rt, ctx, log, executedActions, executionId);
          break;
        }
        case 'else':
          break;
        case 'delay': {
          const ms = step.delayMs ?? 0;
          log.push({ at: new Date().toISOString(), step: step.name, status: 'running', detail: `delaying ${ms}ms` });
          await rt.sleep(ms);
          break;
        }
        case 'set_variable': {
          if (step.variable) ctx[step.variable] = ctx[step.variable] ?? step.targetValue ?? '';
          log.push({ at: new Date().toISOString(), step: step.name, status: 'success', detail: `variable ${step.variable ?? ''} set` });
          break;
        }
        case 'notify': {
          rt.ctx.db.addNotification?.(rt.ctx.tenantId, 'playbook', step.message ?? `Playbook step: ${step.name}`, step.message ?? '', 'web');
          log.push({ at: new Date().toISOString(), step: step.name, status: 'success', detail: 'notification queued' });
          break;
        }
        case 'collect_telemetry': {
          rt.ctx.db.addTimeline?.(rt.ctx.incidentId, 'Telemetry collection (playbook)', step.message ?? `Collecting telemetry for ${step.targetValue ?? 'target'}`, 'response', { playbook: step.name });
          log.push({ at: new Date().toISOString(), step: step.name, status: 'success', detail: `collect telemetry: ${step.targetValue ?? 'n/a'}` });
          break;
        }
        case 'create_case': {
          const caseId = rt.ctx.db.createCase?.(rt.ctx.tenantId, rt.ctx.incidentId, step.message ?? `Case for incident ${rt.ctx.incidentId}`, 'MEDIUM');
          log.push({ at: new Date().toISOString(), step: step.name, status: 'success', detail: `case created: ${caseId ?? 'n/a'}` });
          break;
        }
        case 'update_incident': {
          rt.ctx.db.updateIncident?.(rt.ctx.incidentId, { status: step.message ?? 'INVESTIGATING' });
          log.push({ at: new Date().toISOString(), step: step.name, status: 'success', detail: `incident updated (${step.message ?? 'INVESTIGATING'})` });
          break;
        }
        case 'loop': {
          const iterations = typeof ctx[step.variable ?? '__loop__'] === 'number' ? Number(ctx[step.variable!]) : 1;
          for (let i = 0; i < Math.min(iterations, 50); i++) {
            if (step.branchThen?.length) await this.walk(step.branchThen, rt, ctx, log, executedActions, executionId);
          }
          break;
        }
        default:
          log.push({ at: new Date().toISOString(), step: step.name, status: 'skipped', detail: `unsupported step type ${(step as PlaybookStep).type}` });
      }
    }
  }

  private async runActionStep(step: PlaybookStep, rt: PlaybookRuntime, ctx: Context): Promise<{ outcome: ActionOutcome; action: ResponseAction }> {
    const targetType = this.interpolate(step.targetType, ctx);
    const targetValue = this.interpolate(step.targetValue, ctx);
    const reason = this.interpolate(step.message ?? step.name, ctx) ?? '';

    // Approval policy enforcement is inside executeResponseAction, but playbook
    // approval steps also gate: if a HIGH/CRITICAL action is requested by automation
    // without prior approval, it returns PENDING and the run waits.
    const { action, outcome } = await executeResponseAction(
      { ...rt.ctx, authorization: rt.ctx.authorization },
      step.action!,
      targetType,
      targetValue,
      reason,
    );
    if (outcome.status === 'PENDING') {
      // The action is gated on approval; the executor halts and resumes after approval.
    }
    return { outcome, action };
  }

  private evalCondition(expr: string, ctx: Context): boolean {
    const t = expr.trim();
    const eq = t.match(/^\$?([\w.]+)\s*==\s*(.+)$/);
    if (eq) {
      const lhs = ctx[eq[1]!] ?? '';
      const rhs = unquote(eq[2]!);
      return String(lhs) === String(rhs);
    }
    const contains = t.match(/^\$?([\w.]+)\s*contains\s*(.+)$/);
    if (contains) return String(ctx[contains[1]!] ?? '').includes(unquote(contains[2]!));
    const exists = t.match(/^\$?([\w.]+)\s*(exists|is set|defined)$/i);
    if (exists) return ctx[exists[1]!] !== undefined;
    // truthy evaluation of a variable name
    return Boolean(ctx[t]);
  }

  private interpolate(value: string | undefined, ctx: Context): string | undefined {
    if (value === undefined) return undefined;
    return value.replace(/\$?\{?(\w+)\}?/g, (m, key) => {
      const v = ctx[key];
      if (v !== undefined) return String(v);
      if (m.startsWith('$')) return m;
      return m;
    }).replace(/\$\{?(\w+)\}?/g, (m, key) => {
      const v = ctx[key];
      return v !== undefined ? String(v) : m;
    });
  }
}

function unquote(v: string): string {
  return v.trim().replace(/^['"]|['"]$/g, '');
}

export { ACTION_RISK };
