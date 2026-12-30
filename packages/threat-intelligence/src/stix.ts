import type { Indicator, IndicatorClassification, IndicatorType } from '@aegis/types';
import { candidateIndicatorTypes, classifyIndicators } from './confidence.js';

/** Ingest a STIX-like indicator object into the AEGIS indicator model. */
export function fromStix(stix: Record<string, unknown>, tenantId: string, source: string): Omit<Indicator, 'id'> | null {
  const type = String(stix.type ?? '');
  if (!type.startsWith('indicator')) return null;
  const pattern = typeof stix.pattern === 'string' ? stix.pattern : '';
  const indicator = typeof stix.indicator === 'string' ? stix.indicator : stix.name;
  const value = indicator ?? pattern;
  if (typeof value !== 'string' || !value.length) return null;

  const [valueClean, indType] = extractPatternValue(pattern, value);
  const now = new Date().toISOString();
  const validUntil = stix.valid_until ? new Date(stix.valid_until as string).toISOString() : undefined;
  const labels = Array.isArray(stix.labels) ? (stix.labels as string[]).map(String) : [];
  const classification: IndicatorClassification = labels.some((l) => /malicious|malware|bad|cnc|c2/i.test(l))
    ? 'malicious'
    : labels.some((l) => /suspicious|suspect/i.test(l))
      ? 'suspicious'
      : 'unknown';

  return {
    tenantId,
    type: indType,
    value: valueClean,
    confidence: typeof stix.confidence === 'number' ? stix.confidence / 100 : 0.5,
    source,
    firstSeen: now,
    lastSeen: now,
    expiration: validUntil,
    classification,
    description: typeof stix.description === 'string' ? stix.description : undefined,
    references: Array.isArray(stix.external_references)
      ? (stix.external_references as Array<{ url?: string }>).map((r) => r.url ?? '').filter(Boolean)
      : undefined,
    relationships: Array.isArray(stix.labels) ? undefined : undefined,
    tags: labels.length ? labels : undefined,
  };
}

function extractPatternValue(pattern: string, fallback: string): [string, IndicatorType] {
  if (!pattern) {
    const types = candidateIndicatorTypes(fallback);
    return [fallback, types[0] ?? 'host'];
  }
  const m = pattern.match(/\[(\w+)(?::\w+)?\s*=\s*'([^']+)'\]/);
  if (m) {
    const key = m[1]!;
    const val = m[2]!;
    const typeMap: Record<string, IndicatorType> = {
      'ipv4-addr': 'ipv4', 'ipv6-addr': 'ipv6', 'domain-name': 'domain', url: 'url',
      'file:hashes.sha256': 'file:hash:sha256', 'file:hashes.md5': 'file:hash:md5', 'file:hashes.sha1': 'file:hash:sha1',
      'email-addr': 'email', 'user-account': 'user-name', 'x509-certificate': 'certificate', 'hostname': 'host',
    };
    return [val, typeMap[key] ?? 'host'];
  }
  return [fallback, candidateIndicatorTypes(fallback)[0] ?? 'host'];
}

/** Enrich an event value against a list of stored indicators. */
export function enrichValue(indicators: Indicator[], value: string, tenantId: string) {
  const types = candidateIndicatorTypes(value);
  const matches = indicators.filter((i) => types.includes(i.type) && i.value.toLowerCase() === value.toLowerCase());
  return classifyIndicators(matches);
}

/** Feed health status object used by the system-health page. */
export function feedHealth(feedName: string, ok: boolean, detail?: string): { component: string; status: 'HEALTHY' | 'DOWN' | 'DEGRADED'; detail?: string } {
  return { component: `threat-intel:${feedName}`, status: ok ? 'HEALTHY' : 'DOWN', detail };
}
