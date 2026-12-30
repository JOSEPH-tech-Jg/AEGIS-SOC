import { test } from 'node:test';
import assert from 'node:assert/strict';
import { DetectionEngine } from './engine.js';
import { validateDetection } from './detection-as-code.js';
import { builtInDetections } from './rules.js';
import type { Detection, UniversalEvent } from '@aegis/types';

const TENANT = 'test-org';

function event(partial: Partial<UniversalEvent>): UniversalEvent {
  return {
    id: Math.random().toString(36).slice(2),
    timestamp: new Date().toISOString(),
    tenantId: TENANT,
    source: 'test',
    sourceType: 'simulator',
    eventType: 'generic.event',
    severity: 'INFO',
    rawEvent: {},
    normalizedEvent: {},
    ...partial,
  };
}

test('all built-in detections pass validation', () => {
  const dets = builtInDetections(TENANT);
  assert.ok(dets.length >= 10, 'expected at least 10 built-in rules');
  for (const d of dets) {
    const issues = validateDetection(d);
    const errors = issues.filter((i) => i.severity === 'error');
    assert.deepEqual(errors, [], `detection ${d.name} had errors: ${JSON.stringify(errors)}`);
  }
});

test('built-in test cases pass', () => {
  const dets = builtInDetections(TENANT);
  for (const d of dets) {
    for (const tc of d.testCases ?? []) {
      const engine = new DetectionEngine();
      engine.register(d);
      const result = engine.processEvent({ ...event(tc.event), rawEvent: tc.event.rawEvent ?? {}, normalizedEvent: tc.event.normalizedEvent ?? {} });
      const matched = result.find((r) => r.detection.id === d.id)?.matched ?? false;
      assert.equal(matched, tc.expectMatch, `${d.name} / ${tc.name}: expected ${tc.expectMatch} got ${matched}`);
    }
  }
});

test('threshold rule fires after N events and dedupes by user', () => {
  const d: Detection = {
    id: 'det-threshold',
    tenantId: TENANT,
    name: 'Failures',
    description: 'test',
    severity: 'MEDIUM',
    confidence: 0.8,
    logic: {
      type: 'threshold',
      sigma: { selections: [{ fields: { 'authentication.result': 'failure' } }], condition: 'any' },
      threshold: { field: 'user', value: 3, windowMinutes: 5 },
    },
    dataSources: ['identity'],
    mitre: [],
    version: 1,
    author: 'test',
    status: 'ACTIVE',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
  };
  const engine = new DetectionEngine();
  engine.register(d);
  const base = { eventType: 'authentication.login.failed', authentication: { result: 'failure' as const }, user: { name: 'alice' } };
  engine.processEvent(event(base));
  engine.processEvent(event(base));
  engine.processEvent(event(base));
  const fires = engine.evaluateWindows();
  assert.equal(fires.length, 1);
  assert.equal(fires[0]!.reason.includes('Threshold'), true);
});

test('correlation rule fires when two prerequisite rules match', () => {
  const a: Detection = {
    id: 'det-a', tenantId: TENANT, name: 'Rule A', description: '', severity: 'LOW', confidence: 0.5,
    logic: { type: 'sigma', sigma: { selections: [{ fields: { 'eventType': 'x.a' } }], condition: 'any' } },
    dataSources: [], mitre: [], version: 1, author: 't', status: 'ACTIVE', createdAt: '', updatedAt: '',
  };
  const b: Detection = {
    id: 'det-b', tenantId: TENANT, name: 'Rule B', description: '', severity: 'LOW', confidence: 0.5,
    logic: { type: 'sigma', sigma: { selections: [{ fields: { 'eventType': 'x.b' } }], condition: 'any' } },
    dataSources: [], mitre: [], version: 1, author: 't', status: 'ACTIVE', createdAt: '', updatedAt: '',
  };
  const c: Detection = {
    id: 'det-c', tenantId: TENANT, name: 'Correlation', description: '', severity: 'HIGH', confidence: 0.8,
    logic: { type: 'correlation', correlation: { ruleRefs: ['det-a', 'det-b'], windowMinutes: 10, minHits: 2 } },
    dataSources: [], mitre: [], version: 1, author: 't', status: 'ACTIVE', createdAt: '', updatedAt: '',
  };
  const engine = new DetectionEngine();
  engine.registerMany([a, b, c]);
  engine.processEvent(event({ eventType: 'x.a' }));
  engine.processEvent(event({ eventType: 'x.b' }));
  const fires = engine.evaluateWindows();
  assert.equal(fires.length, 1);
  assert.equal(fires[0]!.detection.id, 'det-c');
});

test('unrelated users do not trigger each other thresholds', () => {
  const d: Detection = {
    id: 'det-th2', tenantId: TENANT, name: 'F', description: '', severity: 'MEDIUM', confidence: 0.8,
    logic: { type: 'threshold', sigma: { selections: [{ fields: { 'authentication.result': 'failure' } }], condition: 'any' }, threshold: { field: 'user', value: 3, windowMinutes: 5 } },
    dataSources: [], mitre: [], version: 1, author: 't', status: 'ACTIVE', createdAt: '', updatedAt: '',
  };
  const engine = new DetectionEngine();
  engine.register(d);
  const mk = (u: string) => event({ eventType: 'authentication.login.failed', authentication: { result: 'failure' as const }, user: { name: u } });
  engine.processEvent(mk('alice'));
  engine.processEvent(mk('bob'));
  engine.processEvent(mk('alice'));
  engine.processEvent(mk('alice'));
  const fires = engine.evaluateWindows();
  assert.equal(fires.length, 1);
  assert.equal(fires[0]!.eventIds.length, 3);
});
