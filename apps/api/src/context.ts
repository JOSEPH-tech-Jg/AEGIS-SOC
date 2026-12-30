import type { FastifyReply, FastifyRequest } from 'fastify';
import type { Permission, Role } from '@aegis/types';
import { verifyJwt, hasPermission } from '@aegis/security';
import { getConfig } from '@aegis/config';

export interface AuthContext {
  sub: string;
  tid: string;
  email: string;
  name: string;
  role: Role;
}

declare module 'fastify' {
  interface FastifyRequest {
    auth?: AuthContext;
  }
}

export function extractBearer(req: FastifyRequest): string | null {
  const h = req.headers.authorization;
  if (h && h.startsWith('Bearer ')) return h.slice(7);
  const cookie = req.headers.cookie;
  if (cookie) {
    const m = cookie.split(';').map((s) => s.trim()).find((s) => s.startsWith('aegis_token='));
    if (m) return m.slice('aegis_token='.length);
  }
  return null;
}

/** Authentication + tenant-context hook. Returns false when the request must be rejected. */
export function authenticate(req: FastifyRequest, reply: FastifyReply): boolean {
  const token = extractBearer(req);
  if (!token) {
    reply.status(401).send({ error: 'authentication required' });
    return false;
  }
  const cfg = getConfig();
  const result = verifyJwt(token, cfg.jwt.secret, cfg.jwt.issuer);
  if (!result.ok || !result.payload) {
    reply.status(401).send({ error: result.error ?? 'invalid token', expired: result.expired });
    return false;
  }
  const p = result.payload;
  req.auth = {
    sub: p.sub,
    tid: p.tid,
    email: p.email,
    name: p.name,
    role: p.role as Role,
  };
  return true;
}

export function requirePermission(permission: Permission) {
  return (req: FastifyRequest, reply: FastifyReply, done: () => void) => {
    if (!req.auth) {
      reply.status(401).send({ error: 'authentication required' });
      return;
    }
    if (!hasPermission(req.auth.role, permission)) {
      reply.status(403).send({
        error: 'ACCESS DENIED',
        reason: `role ${req.auth.role} lacks permission ${permission} (zero-trust default-deny)`,
      });
      return;
    }
    done();
  };
}
