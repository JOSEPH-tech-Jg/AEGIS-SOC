import type { RawIngestPayload } from '@aegis/types';

export interface ValidationResult {
  ok: boolean;
  errors: string[];
  warnings: string[];
}

export type Validator = (payload: RawIngestPayload) => ValidationResult;

const VALID_SOURCE_TYPES = [
  'endpoint', 'network', 'identity', 'cloud', 'container', 'application', 'security_product', 'simulator', 'unknown',
];

/** Base validation shared by every ingestion path. */
export function baseValidator(payload: RawIngestPayload): ValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];
  const p = payload as Record<string, unknown>;

  if (!payload.source) {
    errors.push('missing required field: source');
  }
  if (typeof payload.source === 'string' && payload.source.length > 200) {
    errors.push('source exceeds 200 characters');
  }
  if (payload.sourceType && !VALID_SOURCE_TYPES.includes(String(payload.sourceType))) {
    warnings.push(`unknown sourceType "${payload.sourceType}" — coerced to "unknown"`);
  }
  if (payload.eventType !== undefined && typeof payload.eventType !== 'string') {
    errors.push('eventType must be a string');
  }
  if (payload.eventType && String(payload.eventType).length > 300) {
    errors.push('eventType exceeds 300 characters');
  }
  if (payload.severity !== undefined && !['INFO', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'].includes(String(payload.severity).toUpperCase())) {
    warnings.push(`severity "${payload.severity}" not in known set — will be coerced`);
  }
  // Never accept destructive payloads through the wire format.
  if (p.action && String(p.action).toLowerCase().includes('destroy')) {
    errors.push('action field rejects destructive operations by policy');
  }
  if (typeof p.raw !== 'object' && p.raw !== undefined) {
    errors.push('raw must be an object when provided');
  }
  if (JSON.stringify(payload).length > 2_000_000) {
    errors.push('payload exceeds 2MB limit');
  }
  return { ok: errors.length === 0, errors, warnings };
}

/** Guards against prototype pollution / dangerous keys in nested payloads. */
export function sanitizePayload(payload: RawIngestPayload): RawIngestPayload {
  const seen = new WeakSet<object>();
  const clone = (v: unknown): unknown => {
    if (v === null || typeof v !== 'object') return v;
    if (seen.has(v)) return undefined;
    seen.add(v);
    if (Array.isArray(v)) return v.map(clone);
    const out: Record<string, unknown> = {};
    for (const [k, val] of Object.entries(v as Record<string, unknown>)) {
      if (k === '__proto__' || k === 'constructor' || k === 'prototype') continue;
      out[k] = clone(val);
    }
    return out;
  };
  return clone(payload) as RawIngestPayload;
}

export const validators: Validator[] = [baseValidator];
