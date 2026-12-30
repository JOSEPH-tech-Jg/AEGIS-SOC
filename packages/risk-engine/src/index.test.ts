import { test } from 'node:test';
import assert from 'node:assert/strict';
import { computeRisk, riskLevel, aggregateRisk, attackProgression } from './index.js';

test('critical severity with high confidence and privileged account scores very high', () => {
  const r = computeRisk({ severity: 'CRITICAL', confidence: 0.95, assetCriticality: 'CRITICAL', privileged: true, threatIntelConfidence: 0.9, behavioralAnomaly: 0.8, attackStages: ['INITIAL_ACCESS', 'EXECUTION', 'LATERAL_MOVEMENT'] });
  assert.ok(r.score >= 80, `expected high score, got ${r.score}`);
  assert.equal(r.level, 'CRITICAL');
});

test('informational events score low', () => {
  const r = computeRisk({ severity: 'INFO', confidence: 0.3, assetCriticality: 'LOW', privileged: false });
  assert.ok(r.score <= 35, `expected low score, got ${r.score}`);
  assert.ok(r.level === 'LOW' || r.level === 'INFORMATIONAL', `expected LOW/INFORMATIONAL, got ${r.level}`);
});

test('risk levels map correctly', () => {
  assert.equal(riskLevel(95), 'CRITICAL');
  assert.equal(riskLevel(75), 'HIGH');
  assert.equal(riskLevel(50), 'MEDIUM');
  assert.equal(riskLevel(25), 'LOW');
  assert.equal(riskLevel(5), 'INFORMATIONAL');
});

test('aggregate risk biases toward worst case', () => {
  const low = computeRisk({ severity: 'LOW', confidence: 0.3 });
  const high = computeRisk({ severity: 'CRITICAL', confidence: 0.9, privileged: true, attackStages: ['IMPACT'] });
  const agg = aggregateRisk([low, high]);
  assert.ok(agg.score > low.score, 'aggregate should be higher than the low contributor');
  assert.ok(agg.score <= high.score || agg.score - high.score < 10);
});

test('attack progression increases with later stages', () => {
  const early = attackProgression(['INITIAL_ACCESS']);
  const late = attackProgression(['INITIAL_ACCESS', 'EXECUTION', 'LATERAL_MOVEMENT', 'EXFILTRATION']);
  assert.ok(late > early, 'deeper progression should score higher');
});
