import type { UniversalEvent } from '@aegis/types';
import { getPath } from '@aegis/events';

export type FieldSource = 'normalized' | 'raw';

/**
 * Access a field from an event using a dot-path key that can reference
 * normalized fields, raw payload keys (raw.foo.bar), or enrichment.
 */
export function eventField(e: UniversalEvent, key: string): unknown {
  if (key === 'event.type' || key === 'eventType') return e.eventType;
  if (key === 'event.source' || key === 'source') return e.source;
  if (key === 'event.severity' || key === 'severity') return e.severity;
  if (key === 'event.category' || key === 'sourceType' || key === 'event.source_type') return e.sourceType;
  if (key === 'timestamp' || key === 'event.time' || key === '@timestamp') return e.timestamp;

  if (key.startsWith('raw.')) {
    return getPath(e.rawEvent, key.slice(4));
  }
  if (key.startsWith('enrichment.')) {
    return getPath(e.enrichment ?? {}, key.slice(11));
  }
  if (key.startsWith('user.')) return e.user ? getPath(e.user as unknown as Record<string, unknown>, key.slice(5)) : undefined;
  if (key.startsWith('process.')) return e.process ? getPath(e.process as unknown as Record<string, unknown>, key.slice(8)) : undefined;
  if (key.startsWith('network.')) return e.network ? getPath(e.network as unknown as Record<string, unknown>, key.slice(8)) : undefined;
  if (key.startsWith('device.')) return e.device ? getPath(e.device as unknown as Record<string, unknown>, key.slice(7)) : undefined;
  if (key.startsWith('cloud.')) return e.cloud ? getPath(e.cloud as unknown as Record<string, unknown>, key.slice(6)) : undefined;
  if (key.startsWith('authentication.')) return e.authentication ? getPath(e.authentication as unknown as Record<string, unknown>, key.slice(15)) : undefined;
  if (key.startsWith('application.')) return e.application ? getPath(e.application as unknown as Record<string, unknown>, key.slice(12)) : undefined;
  if (key.startsWith('file.')) return e.file ? getPath(e.file as unknown as Record<string, unknown>, key.slice(5)) : undefined;
  if (key.startsWith('actor.')) return e.actor ? getPath(e.actor as unknown as Record<string, unknown>, key.slice(6)) : undefined;
  if (key.startsWith('source.')) return e.sourceEntity ? getPath(e.sourceEntity as unknown as Record<string, unknown>, key.slice(7)) : undefined;
  if (key.startsWith('destination.')) return e.destinationEntity ? getPath(e.destinationEntity as unknown as Record<string, unknown>, key.slice(12)) : undefined;

  // Fall back to normalized payload keys
  return getPath(e.normalizedEvent, key);
}

const norm = (v: unknown): string | unknown => (typeof v === 'string' ? v.toLowerCase() : v);
const normArr = (v: unknown): unknown[] => (Array.isArray(v) ? v : [v]);

/** Field equality with case-insensitive string comparison and list semantics. */
export function fieldMatches(fieldValue: unknown, expected: string | string[]): boolean {
  if (fieldValue === undefined || fieldValue === null) return false;
  const exp = Array.isArray(expected) ? expected : [expected];
  const haystack = normArr(fieldValue);
  for (const h of haystack) {
    for (const x of exp) {
      if (h === x) return true;
      if (typeof h === 'string' && typeof x === 'string' && norm(h) === norm(x)) return true;
      if (typeof h === 'number' && Number(x) === h) return true;
      if (typeof h === 'boolean' && (x === 'true' || x === 'false') && String(h) === String(x).toLowerCase()) return true;
    }
  }
  return false;
}

/**
 * Evaluate a Sigma-like selection group.
 * Multiple field conditions inside one selection are ANDed (Sigma "selection" semantics).
 */
export function matchesSelection(event: UniversalEvent, selection: { fields?: Record<string, string[] | string>; eventType?: string[]; sourceType?: string[]; filter?: string }): boolean {
  if (selection.eventType && selection.eventType.length) {
    if (!selection.eventType.some((t) => event.eventType === t || event.eventType.startsWith(t))) return false;
  }
  if (selection.sourceType && selection.sourceType.length) {
    if (!selection.sourceType.includes(event.sourceType)) return false;
  }
  if (selection.fields) {
    for (const [key, values] of Object.entries(selection.fields)) {
      const fieldValue = eventField(event, key);
      if (!fieldMatches(fieldValue, values)) return false;
    }
  }
  if (selection.filter) {
    try {
      if (!evalFilter(selection.filter, event)) return false;
    } catch {
      return false;
    }
  }
  return true;
}

/**
 * Evaluate a small, safe filter expression language.
 * Supported: and, or, not, in, ==, !=, contains, starts_with, ends_with, exists, regex.
 */
export function evalFilter(expr: string, event: UniversalEvent): boolean {
  // Split top-level and/or
  const trimmed = expr.trim();
  const orParts = splitTopLevel(trimmed, ' or ');
  if (orParts.length > 1) return orParts.some((p) => evalFilter(p, event));
  const andParts = splitTopLevel(trimmed, ' and ');
  if (andParts.length > 1) return andParts.every((p) => evalFilter(p, event));

  if (trimmed.startsWith('not ')) return !evalFilter(trimmed.slice(4), event);

  const m = trimmed.match(/^([\w.@-]+)\s+(in|not in)\s+\[(.*)\]$/i);
  if (m) {
    const key = m[1]!;
    const vals = m[3]!.split(',').map((s) => s.trim().replace(/^['"]|['"]$/g, ''));
    const hit = fieldMatches(eventField(event, key), vals);
    return m[2]!.toLowerCase() === 'not in' ? !hit : hit;
  }

  const ops: Array<{ re: RegExp; fn: (fv: unknown, rv: string) => boolean }> = [
    { re: /^([\w.@-]+)\s+contains\s+['"](.*)['"]$/i, fn: (fv, rv) => String(fv ?? '').toLowerCase().includes(rv.toLowerCase()) },
    { re: /^([\w.@-]+)\s+starts_with\s+['"](.*)['"]$/i, fn: (fv, rv) => String(fv ?? '').toLowerCase().startsWith(rv.toLowerCase()) },
    { re: /^([\w.@-]+)\s+ends_with\s+['"](.*)['"]$/i, fn: (fv, rv) => String(fv ?? '').toLowerCase().endsWith(rv.toLowerCase()) },
    { re: /^([\w.@-]+)\s+==\s+(.+)$/i, fn: (fv, rv) => fieldMatches(fv, [unquote(rv)]) },
    { re: /^([\w.@-]+)\s+!=\s+(.+)$/i, fn: (fv, rv) => !fieldMatches(fv, [unquote(rv)]) },
    { re: /^([\w.@-]+)\s+regex\s+['"](.*)['"]$/i, fn: (fv, rv) => new RegExp(rv, 'i').test(String(fv ?? '')) },
    { re: /^([\w.@-]+)\s+exists$/i, fn: (fv) => fv !== undefined && fv !== null },
    { re: /^([\w.@-]+)\s+not exists$/i, fn: (fv) => fv === undefined || fv === null },
  ];
  for (const o of ops) {
    const mm = trimmed.match(o.re);
    if (mm) return o.fn(eventField(event, mm[1]!), mm[2] ?? '');
  }
  throw new Error(`unsupported filter expression: ${expr}`);
}

function splitTopLevel(s: string, sep: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let cur = '';
  let i = 0;
  while (i < s.length) {
    if (s[i] === '(') depth++;
    if (s[i] === ')') depth--;
    if (depth === 0 && s.startsWith(sep, i)) {
      parts.push(cur);
      cur = '';
      i += sep.length;
      continue;
    }
    cur += s[i];
    i++;
  }
  parts.push(cur);
  return parts;
}

function unquote(v: string): string {
  return v.trim().replace(/^['"]|['"]$/g, '');
}
