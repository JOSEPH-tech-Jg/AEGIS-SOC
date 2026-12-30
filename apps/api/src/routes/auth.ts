import { createHmac, randomBytes } from 'node:crypto';
import type { FastifyInstance, FastifyRequest, FastifyReply } from 'fastify';
import { getConfig } from '@aegis/config';
import { hashPassword, verifyPassword, signJwt, permissionsFor } from '@aegis/security';
import { createLogger } from '@aegis/logging';
import type { AuditFn } from '../audit.js';
import { authenticate } from '../context.js';
import { bus } from '../bus.js';

const log = createLogger('api:auth');

export interface AuthDeps {
  audit: AuditFn;
  repo: import('@aegis/db').Repo;
}

export function registerAuth(app: FastifyInstance, deps: AuthDeps) {
  const { repo, audit } = deps;

  app.post('/api/auth/login', async (req, reply) => {
    const { email, password, tenantSlug } = (req.body ?? {}) as { email?: string; password?: string; tenantSlug?: string };
    if (!email || !password) {
      reply.status(400).send({ error: 'email and password required' });
      return;
    }
    const org = tenantSlug ? repo.getOrganizationBySlug(tenantSlug) : repo.listOrganizations()[0];
    if (!org) {
      reply.status(401).send({ error: 'no organization configured' });
      return;
    }
    const user = repo.getUserByEmail(org.id, email.toLowerCase().trim());
    if (!user || !verifyPassword(password, user.passwordHash)) {
      audit(req, 'auth.login', { targetType: 'user', target: email, result: 'DENIED', reason: 'invalid credentials' });
      reply.status(401).send({ error: 'invalid credentials' });
      return;
    }
    if (user.status === 'DISABLED') {
      audit(req, 'auth.login', { targetType: 'user', target: email, result: 'DENIED', reason: 'account disabled' });
      reply.status(403).send({ error: 'account disabled' });
      return;
    }
    const cfg = getConfig();
    const token = signJwt(
      { sub: user.id, tid: user.tenantId, email: user.email, name: user.name, role: user.role },
      cfg.jwt.secret,
      cfg.jwt.issuer,
      cfg.jwt.expiresIn,
    );
    repo.touchLogin(user.id);
    audit(req, 'auth.login', { targetType: 'user', targetId: user.id, target: user.email, result: 'SUCCESS' });
    bus.publish('auth.login', { userId: user.id, tenantId: user.tenantId, ts: new Date().toISOString() });
    reply.send({ token, user: safe(user), requiresMfa: user.mfaEnabled });
  });

  app.post('/api/auth/refresh', async (req, reply) => {
    if (!authenticate(req, reply)) return;
    const cfg = getConfig();
    const token = signJwt(
      { sub: req.auth!.sub, tid: req.auth!.tid, email: req.auth!.email, name: req.auth!.name, role: req.auth!.role },
      cfg.jwt.secret,
      cfg.jwt.issuer,
      cfg.jwt.expiresIn,
    );
    reply.send({ token });
  });

  app.get('/api/auth/me', async (req, reply) => {
    if (!authenticate(req, reply)) return;
    const user = repo.getUserById(req.auth!.sub);
    if (!user) {
      reply.status(404).send({ error: 'user not found' });
      return;
    }
    reply.send({ user: safe(user), permissions: permFor(user.role) });
  });

  app.post('/api/auth/change-password', async (req, reply) => {
    if (!authenticate(req, reply)) return;
    const { currentPassword, newPassword } = (req.body ?? {}) as { currentPassword?: string; newPassword?: string };
    const user = repo.getUserById(req.auth!.sub);
    if (!user || !verifyPassword(currentPassword ?? '', user.passwordHash)) {
      audit(req, 'auth.password_change', { result: 'DENIED', reason: 'current password incorrect' });
      reply.status(400).send({ error: 'current password incorrect' });
      return;
    }
    if (!newPassword || newPassword.length < 10) {
      reply.status(400).send({ error: 'new password must be at least 10 characters' });
      return;
    }
    repo.setUserPassword(user.id, hashPassword(newPassword));
    audit(req, 'auth.password_change', { targetType: 'user', targetId: user.id, result: 'SUCCESS' });
    reply.send({ ok: true });
  });

  app.post('/api/auth/mfa/setup', async (req, reply) => {
    if (!authenticate(req, reply)) return;
    const secret = randomBase32();
    repo.saveMfaSecret(req.auth!.sub, secret);
    audit(req, 'auth.mfa_setup', { targetType: 'user', targetId: req.auth!.sub, result: 'SUCCESS' });
    reply.send({ secret, otpauthUrl: `otpauth://totp/AEGIS:${req.auth!.email}?secret=${secret}&issuer=AEGIS-SOC&period=30&digits=6&algorithm=SHA1` });
  });

  app.post('/api/auth/mfa/verify', async (req, reply) => {
    if (!authenticate(req, reply)) return;
    const { code } = (req.body ?? {}) as { code?: string };
    const secret = repo.getMfaSecret(req.auth!.sub);
    if (!secret || !code || !verifyTotp(secret, code)) {
      audit(req, 'auth.mfa_verify', { result: 'DENIED', reason: 'invalid code' });
      reply.status(400).send({ error: 'invalid code' });
      return;
    }
    repo.updateUser(req.auth!.sub, { mfaEnabled: true });
    audit(req, 'auth.mfa_verify', { targetType: 'user', targetId: req.auth!.sub, result: 'SUCCESS' });
    reply.send({ ok: true, mfaEnabled: true });
  });
}

function safe(u: import('@aegis/types').User) {
  return { id: u.id, tenantId: u.tenantId, email: u.email, name: u.name, role: u.role, mfaEnabled: u.mfaEnabled, status: u.status, createdAt: u.createdAt, lastLoginAt: u.lastLoginAt };
}

function permFor(role: string) {
  return permissionsFor(role as import('@aegis/types').Role);
}

function randomBase32(): string {
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let out = '';
  for (let i = 0; i < 32; i++) out += chars[Math.floor(Math.random() * chars.length)];
  return out;
}

/** RFC 6238 TOTP verification using a shared-secret simulation (HMAC-SHA1). */
function verifyTotp(secret: string, code: string): boolean {
  try {
    const key = Buffer.from(secret, 'utf8');
    const counter = Math.floor(Date.now() / 30000);
    for (const offset of [0, -1, 1]) {
      const buf = Buffer.alloc(8);
      buf.writeBigUInt64BE(BigInt(counter + offset));
      const hmac = createHmac('sha1', key).update(buf).digest();
      const offsetBits = hmac[hmac.length - 1]! & 0x0f;
      const binCode = ((hmac[offsetBits]! & 0x7f) << 24) | ((hmac[offsetBits + 1]! & 0xff) << 16) | ((hmac[offsetBits + 2]! & 0xff) << 8) | (hmac[offsetBits + 3]! & 0xff);
      const otp = binCode % 1_000_000;
      if (String(otp).padStart(6, '0') === code.trim()) return true;
    }
  } catch {
    return false;
  }
  return false;
}
