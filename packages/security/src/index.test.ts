import { test } from 'node:test';
import assert from 'node:assert/strict';
import { hashPassword, verifyPassword } from './password.js';
import { signJwt, verifyJwt } from './jwt.js';
import { hasPermission, authorize, ROLE_PERMISSIONS } from './rbac.js';

test('password hash and verify roundtrip', () => {
  const h = hashPassword('S3cure!Password');
  assert.notEqual(h, 'S3cure!Password');
  assert.equal(verifyPassword('S3cure!Password', h), true);
  assert.equal(verifyPassword('wrong', h), false);
});

test('JWT sign/verify roundtrip with tamper detection', () => {
  const secret = 'test-secret-1234567890';
  const token = signJwt({ sub: 'u1', tid: 'org1', email: 'a@b.c', name: 'A', role: 'VIEWER' }, secret, 'aegis', '1h');
  const ok = verifyJwt(token, secret, 'aegis');
  assert.equal(ok.ok, true);
  assert.equal(ok.payload?.sub, 'u1');
  const tampered = token.slice(0, -1) + (token.endsWith('a') ? 'b' : 'a');
  assert.equal(verifyJwt(tampered, secret, 'aegis').ok, false);
  assert.equal(verifyJwt(token, 'wrong-secret', 'aegis').ok, false);
});

test('JWT expiry detection', () => {
  const secret = 'test-secret-xyz';
  const twoHoursAgo = new Date(Date.now() - 2 * 3600 * 1000);
  const token = signJwt({ sub: 'u1', tid: 'org1', email: '', name: '', role: 'VIEWER' }, secret, 'aegis', '1h', twoHoursAgo);
  const res = verifyJwt(token, secret, 'aegis', new Date());
  assert.equal(res.ok, false);
  assert.equal(res.expired, true);
});

test('RBAC default-deny', () => {
  assert.equal(hasPermission('VIEWER', 'response.execute'), false);
  assert.equal(hasPermission('INCIDENT_RESPONDER', 'response.execute'), true);
  assert.equal(hasPermission('SUPER_ADMIN', 'admin.manage'), true);
  assert.equal(hasPermission('AUDITOR', 'response.approve'), false);
  const d = authorize('VIEWER', 'response.approve');
  assert.equal(d.allowed, false);
  assert.match(d.reason, /denied/);
});

test('every role has a defined permission set', () => {
  for (const role of Object.keys(ROLE_PERMISSIONS)) {
    assert.ok(Array.isArray(ROLE_PERMISSIONS[role as keyof typeof ROLE_PERMISSIONS]));
  }
});
