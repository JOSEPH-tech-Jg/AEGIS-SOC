import { createHmac, timingSafeEqual } from 'node:crypto';

export interface JwtPayload {
  sub: string; // user id
  tid: string; // tenant id
  email: string;
  name: string;
  role: string;
  [key: string]: unknown;
}

export interface JwtVerifyResult {
  ok: boolean;
  payload?: JwtPayload;
  error?: string;
  expired?: boolean;
}

function b64url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function encodeSegment(obj: unknown): string {
  return b64url(JSON.stringify(obj));
}

/** Minimal HMAC-SHA256 JWT implementation (RFC 7519) with zero native deps. */
export function signJwt(payload: JwtPayload, secret: string, issuer: string, expiresIn: string, now: Date = new Date()): string {
  const exp = parseExpires(expiresIn, now);
  const header = { alg: 'HS256', typ: 'JWT' };
  const body = { ...payload, iss: issuer, iat: Math.floor(now.getTime() / 1000), exp };
  const signingInput = `${encodeSegment(header)}.${encodeSegment(body)}`;
  const sig = createHmac('sha256', secret).update(signingInput).digest('base64url');
  return `${signingInput}.${sig}`;
}

export function verifyJwt(token: string, secret: string, issuer: string, now: Date = new Date()): JwtVerifyResult {
  const parts = token.split('.');
  if (parts.length !== 3) return { ok: false, error: 'malformed token' };
  const [h, b, sig] = parts as [string, string, string];
  const expected = createHmac('sha256', secret).update(`${h}.${b}`).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !timingSafeEqual(sigBuf, expBuf)) {
    return { ok: false, error: 'invalid signature' };
  }
  let body: Record<string, unknown>;
  try {
    body = JSON.parse(Buffer.from(b, 'base64url').toString('utf8')) as Record<string, unknown>;
  } catch {
    return { ok: false, error: 'invalid payload' };
  }
  const nowSec = Math.floor(now.getTime() / 1000);
  if (typeof body.exp === 'number' && body.exp < nowSec) {
    return { ok: false, error: 'token expired', expired: true };
  }
  if (body.iss && body.iss !== issuer) return { ok: false, error: 'invalid issuer' };
  const sub = typeof body.sub === 'string' ? body.sub : '';
  if (!sub) return { ok: false, error: 'missing subject' };
  return {
    ok: true,
    payload: {
      sub,
      tid: String(body.tid ?? ''),
      email: String(body.email ?? ''),
      name: String(body.name ?? ''),
      role: String(body.role ?? ''),
      ...body,
    } as JwtPayload,
  };
}

function parseExpires(input: string, now: Date): number {
  const m = input.match(/^(\d+)([smhd])$/);
  if (!m) return Math.floor(now.getTime() / 1000) + 8 * 3600;
  const n = Number(m[1]);
  const mult = { s: 1, m: 60, h: 3600, d: 86400 }[m[2]!] ?? 3600;
  return Math.floor(now.getTime() / 1000) + n * mult;
}

/** One-time challenge nonce for MFA enrollment. */
export function randomNonce(bytes = 24): string {
  return randomBytesAsHex(bytes);
}

import { randomBytes } from 'node:crypto';
function randomBytesAsHex(n: number): string {
  return randomBytes(n).toString('hex');
}
