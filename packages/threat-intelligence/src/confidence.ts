import type { Indicator, IndicatorClassification, IndicatorType } from '@aegis/types';

export interface TiResult {
  match: boolean;
  indicators: Indicator[];
  bestConfidence: number; // 0..1
  maxConfidence: number;
  classification: IndicatorClassification;
}

/**
 * Confidence blending for a single value across multiple sources.
 * Never treat any single feed as truth: reputation = weighted blend.
 */
export function blendConfidence(entries: Array<{ confidence: number; source: string }>): { blended: number; top: number; sources: number } {
  if (!entries.length) return { blended: 0, top: 0, sources: 0 };
  let weighted = 0;
  let weightSum = 0;
  for (const e of entries) {
    // Fewer sources for a given confidence → blend lower to reflect corroboration need.
    const sourceWeight = 1;
    weighted += e.confidence * sourceWeight;
    weightSum += sourceWeight;
  }
  const blended = weighted / weightSum;
  // Corroboration adjustment: multiple independent sources raise confidence.
  const corroboration = 1 + Math.min(0.15, (entries.length - 1) * 0.05);
  return {
    blended: Math.min(1, blended * corroboration),
    top: Math.max(...entries.map((e) => e.confidence)),
    sources: entries.length,
  };
}

export function classifyIndicators(indicators: Indicator[]): TiResult {
  if (!indicators.length) return { match: false, indicators: [], bestConfidence: 0, maxConfidence: 0, classification: 'unknown' };
  const malicious = indicators.filter((i) => i.classification === 'malicious');
  const suspicious = indicators.filter((i) => i.classification === 'suspicious');
  const target = malicious.length ? malicious : suspicious;
  const blend = blendConfidence(target.map((i) => ({ confidence: i.confidence, source: i.source })));
  const classification: IndicatorClassification = malicious.length ? 'malicious' : suspicious.length ? 'suspicious' : 'unknown';
  return {
    match: target.length > 0,
    indicators: target,
    bestConfidence: blend.blended,
    maxConfidence: blend.top,
    classification,
  };
}

/** A value may match several indicator types (an IP that is also in a URL, etc.). */
export function candidateIndicatorTypes(value: string): IndicatorType[] {
  const types: IndicatorType[] = [];
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) types.push('ipv4');
  else if (/^[0-9a-f:]+$/i.test(value) && value.includes(':')) types.push('ipv6');
  if (/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/i.test(value) && !value.includes('/')) types.push('domain');
  if (/^https?:\/\//i.test(value)) types.push('url');
  if (/^[a-f0-9]{64}$/i.test(value)) types.push('file:hash:sha256');
  if (/^[a-f0-9]{32}$/i.test(value)) types.push('file:hash:md5');
  if (/^[a-f0-9]{40}$/i.test(value)) types.push('file:hash:sha1');
  if (/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(value)) types.push('email');
  if (types.length === 0) types.push('host');
  return types;
}
