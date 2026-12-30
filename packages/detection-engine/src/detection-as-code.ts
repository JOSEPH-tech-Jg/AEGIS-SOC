import type { Detection, DetectionTestCase, UniversalEvent } from '@aegis/types';
import { DetectionEngine } from './engine.js';

/**
 * Detection-as-code: validation pipeline + unit tests for detection rules.
 */

export interface ValidationIssue {
  severity: 'error' | 'warning';
  message: string;
  field?: string;
}

export function validateDetection(d: Detection): ValidationIssue[] {
  const issues: ValidationIssue[] = [];
  if (!d.id) issues.push({ severity: 'error', message: 'detection id required' });
  if (!d.name || d.name.trim().length < 2) issues.push({ severity: 'error', message: 'name must be at least 2 characters', field: 'name' });
  if (!d.logic || !d.logic.type) issues.push({ severity: 'error', message: 'logic.type required', field: 'logic' });
  if (d.confidence < 0 || d.confidence > 1) issues.push({ severity: 'error', message: 'confidence must be in 0..1', field: 'confidence' });

  const t = d.logic.type;
  if (t === 'sigma' && !d.logic.sigma?.selections?.length) {
    issues.push({ severity: 'error', message: 'sigma logic requires at least one selection' });
  }
  if (t === 'threshold') {
    const th = d.logic.threshold;
    if (!th || th.value < 1) issues.push({ severity: 'error', message: 'threshold requires value >= 1' });
    if (!th || th.windowMinutes < 1) issues.push({ severity: 'error', message: 'threshold requires windowMinutes >= 1' });
  }
  if (t === 'correlation') {
    const c = d.logic.correlation;
    if (!c || !c.ruleRefs?.length) issues.push({ severity: 'error', message: 'correlation requires ruleRefs' });
    if (!c || c.minHits < 2) issues.push({ severity: 'error', message: 'correlation requires minHits >= 2' });
  }
  if (t === 'sequence') {
    const s = d.logic.sequence;
    if (!s || !s.steps?.length) issues.push({ severity: 'error', message: 'sequence requires steps' });
  }
  if (!d.mitre?.length) issues.push({ severity: 'warning', message: 'no MITRE ATT&CK mapping provided' });
  if (!d.dataSources?.length) issues.push({ severity: 'warning', message: 'no data sources declared' });
  if (d.testCases?.length) {
    const engine = new DetectionEngine();
    for (const tc of d.testCases) {
      const issuesFrom = runTestCase(engine, d, tc);
      if (issuesFrom.length) issues.push(...issuesFrom);
    }
  }
  return issues;
}

export function runTestCase(engine: DetectionEngine, d: Detection, tc: DetectionTestCase): ValidationIssue[] {
  const event = normalizeTestCaseEvent(tc.event, d.tenantId);
  engine.register(d);
  const result = engine.processEvent(event);
  const match = result.find((r) => r.detection.id === d.id);
  const actual = !!match?.matched;
  if (actual !== tc.expectMatch) {
    return [
      {
        severity: 'error',
        message: `test case "${tc.name}" failed: expected ${tc.expectMatch ? 'match' : 'no match'} but rule ${actual ? 'matched' : 'did not match'}`,
      },
    ];
  }
  return [];
}

export function normalizeTestCaseEvent(partial: Partial<UniversalEvent>, tenantId: string): UniversalEvent {
  const base: UniversalEvent = {
    id: `test-${Math.random().toString(36).slice(2)}`,
    timestamp: new Date().toISOString(),
    tenantId,
    source: 'test',
    sourceType: 'simulator',
    eventType: 'generic.event',
    severity: 'INFO',
    rawEvent: {},
    normalizedEvent: {},
  };
  return { ...base, ...partial, rawEvent: partial.rawEvent ?? {}, normalizedEvent: partial.normalizedEvent ?? {} } as UniversalEvent;
}

export function validateAndTest(d: Detection): { issues: ValidationIssue[]; passed: number; failed: number } {
  const issues = validateDetection(d);
  const testCases = d.testCases ?? [];
  const passed = testCases.length - issues.filter((i) => i.message.includes('test case')).length;
  return { issues, passed: Math.max(0, passed), failed: issues.filter((i) => i.message.includes('test case')).length };
}
