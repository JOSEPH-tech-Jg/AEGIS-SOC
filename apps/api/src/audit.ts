import type { FastifyRequest } from 'fastify';
import type { Repo } from '@aegis/db';
import type { AuditLogEntry } from '@aegis/types';

export function createAudit(repo: Repo) {
  return function audit(
    req: FastifyRequest | null,
    action: string,
    opts: { targetType?: string; targetId?: string; target?: string; reason?: string; result?: AuditLogEntry['result']; metadata?: Record<string, unknown>; tenantId?: string; actor?: string } = {},
  ): void {
    const auth = req?.auth;
    // Pre-auth events (e.g., failed login) have no tenant context; fall back to the
    // first organization so the record is always persisted and never dropped.
    let tenantId = opts.tenantId ?? auth?.tid;
    if (!tenantId) tenantId = repo.listOrganizations()[0]?.id ?? 'system';
    repo.insertAudit({
      tenantId,
      actor: opts.actor ?? auth?.sub ?? 'system',
      action,
      targetType: opts.targetType,
      targetId: opts.targetId,
      target: opts.target,
      reason: opts.reason,
      result: opts.result ?? 'SUCCESS',
      ip: req?.headers['x-forwarded-for'] ? String(req.headers['x-forwarded-for']) : req?.socket?.remoteAddress,
      metadata: opts.metadata,
      createdAt: new Date().toISOString(),
    });
  };
}

export type AuditFn = ReturnType<typeof createAudit>;
