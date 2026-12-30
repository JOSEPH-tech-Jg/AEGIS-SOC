import type { AssetCriticality, AttackStage, EventSeverity, RiskLevel } from '@aegis/types';
import { ATTACK_STAGES, stageIndex } from '@aegis/detection-engine';

/**
 * Dynamic risk model — never a bare severity.
 *
 *   base = severityWeight
 *   contributions:
 *     + confidence (0..1) × multiplier
 *     + asset criticality
 *     + account privilege
 *     + threat intelligence confidence
 *     + behavioral anomaly marker
 *     + attack progression (deeper into the kill chain = higher)
 *     + exposure
 *   normalized to 0..100 via a saturating transform.
 */

export const SEVERITY_WEIGHT: Record<EventSeverity, number> = { INFO: 1, LOW: 2, MEDIUM: 4, HIGH: 7, CRITICAL: 10 };
export const CRITICALITY_WEIGHT: Record<AssetCriticality, number> = { UNKNOWN: 0.4, LOW: 0.5, MEDIUM: 0.75, HIGH: 0.95, CRITICAL: 1.15 };
export const ATTACK_STAGE_WEIGHT: Record<AttackStage, number> = {
  RECONNAISSANCE: 0.35,
  INITIAL_ACCESS: 0.55,
  EXECUTION: 0.7,
  PERSISTENCE: 0.85,
  PRIVILEGE_ESCALATION: 0.95,
  DEFENSE_EVASION: 0.9,
  CREDENTIAL_ACCESS: 0.95,
  DISCOVERY: 0.8,
  LATERAL_MOVEMENT: 1.1,
  COLLECTION: 1.0,
  COMMAND_AND_CONTROL: 1.1,
  EXFILTRATION: 1.3,
  IMPACT: 1.5,
};

export interface RiskInput {
  severity: EventSeverity;
  confidence: number; // 0..1
  assetCriticality?: AssetCriticality;
  privileged?: boolean;
  threatIntelConfidence?: number; // 0..1
  behavioralAnomaly?: number; // 0..1
  attackStages?: AttackStage[];
  exposure?: 'NONE' | 'INTERNAL' | 'INTERNET_FACING' | 'UNKNOWN';
  dataSensitivity?: 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH';
  businessImpact?: 'NONE' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
}

export interface RiskContribution {
  factor: string;
  value: number;
  contribution: number;
}

export interface RiskResult {
  score: number; // 0..100
  level: RiskLevel;
  contributions: RiskContribution[];
  confidence: number;
}

export function riskLevel(score: number): RiskLevel {
  if (score >= 90) return 'CRITICAL';
  if (score >= 70) return 'HIGH';
  if (score >= 40) return 'MEDIUM';
  if (score >= 20) return 'LOW';
  return 'INFORMATIONAL';
}

/** Progressive stage depth: how far along the kill chain the activity has advanced. */
export function attackProgression(activeStages: AttackStage[]): number {
  if (!activeStages.length) return 0;
  const idxs = activeStages.map((s) => stageIndex(s)).filter((i) => i >= 0);
  const maxIdx = Math.max(...idxs);
  return Math.max(...idxs.map((i) => ATTACK_STAGE_WEIGHT[ATTACK_STAGES[i]!] ?? 0.4), 0) * (0.7 + 0.3 * (maxIdx / ATTACK_STAGES.length));
}

export function computeRisk(input: RiskInput): RiskResult {
  const contributions: RiskContribution[] = [];

  const base = SEVERITY_WEIGHT[input.severity] ?? 1;
  contributions.push({ factor: `Severity (${input.severity})`, value: base, contribution: base * 6 });

  const conf = Math.min(1, Math.max(0, input.confidence ?? 0.5));
  const confContrib = 6 + conf * 14;
  contributions.push({ factor: `Detection confidence (${Math.round(conf * 100)}%)`, value: conf, contribution: confContrib });

  const crit = input.assetCriticality ?? 'UNKNOWN';
  const critFactor = CRITICALITY_WEIGHT[crit];
  const critContrib = 4 + critFactor * 16;
  contributions.push({ factor: `Asset criticality (${crit})`, value: critFactor, contribution: critContrib });

  const privFactor = input.privileged ? 1.3 : 1;
  const privContrib = input.privileged ? 15 : 2;
  contributions.push({ factor: input.privileged ? 'Privileged account' : 'Standard account', value: privFactor, contribution: privContrib });

  let tiContrib = 0;
  if (input.threatIntelConfidence) {
    tiContrib = 4 + input.threatIntelConfidence * 12;
    contributions.push({ factor: `Threat intelligence (${Math.round(input.threatIntelConfidence * 100)}%)`, value: input.threatIntelConfidence, contribution: tiContrib });
  }

  let anomalyContrib = 0;
  if (input.behavioralAnomaly) {
    anomalyContrib = input.behavioralAnomaly * 12;
    contributions.push({ factor: `Behavioral anomaly (${Math.round(input.behavioralAnomaly * 100)}%)`, value: input.behavioralAnomaly, contribution: anomalyContrib });
  }

  let progressionContrib = 0;
  if (input.attackStages?.length) {
    progressionContrib = attackProgression(input.attackStages) * 18;
    contributions.push({ factor: `Attack progression (${input.attackStages.join(' → ')})`, value: attackProgression(input.attackStages), contribution: progressionContrib });
  }

  let exposureContrib = 0;
  if (input.exposure) {
    const e = { NONE: 0, INTERNAL: 5, INTERNET_FACING: 10, UNKNOWN: 3 }[input.exposure] ?? 0;
    exposureContrib = e;
    contributions.push({ factor: `Exposure (${input.exposure})`, value: e, contribution: e });
  }

  let impactContrib = 0;
  if (input.businessImpact) {
    impactContrib = { NONE: 0, LOW: 3, MEDIUM: 6, HIGH: 10, CRITICAL: 14 }[input.businessImpact] ?? 0;
    contributions.push({ factor: `Business impact (${input.businessImpact})`, value: impactContrib, contribution: impactContrib });
  }

  let dataContrib = 0;
  if (input.dataSensitivity) {
    dataContrib = { NONE: 0, LOW: 2, MEDIUM: 5, HIGH: 9 }[input.dataSensitivity] ?? 0;
    contributions.push({ factor: `Data sensitivity (${input.dataSensitivity})`, value: dataContrib, contribution: dataContrib });
  }

  // Raw additive score on a nominal 100 scale, then bounded.
  const raw = base * 6 + confContrib + critContrib + privContrib + tiContrib + anomalyContrib + progressionContrib + exposureContrib + impactContrib + dataContrib;
  const score = Math.round(Math.max(0, Math.min(100, raw)));
  const confidence = Math.round(Math.min(95, (input.confidence ?? 0.5) * 85 + (input.threatIntelConfidence ?? 0) * 10));

  return { score, level: riskLevel(score), contributions, confidence };
}

/** Explainable risk delta: "Risk increased from 34 → 87". */
export function riskDelta(prev: number, next: number): { before: number; after: number; delta: number } {
  return { before: prev, after: next, delta: next - prev };
}

/** Merge multiple risk results into an incident-level score (max-biased). */
export function aggregateRisk(results: RiskResult[]): RiskResult {
  if (!results.length) return { score: 0, level: 'INFORMATIONAL', contributions: [], confidence: 0 };
  const top = Math.max(...results.map((r) => r.score));
  const mean = results.reduce((s, r) => s + r.score, 0) / results.length;
  const confidence = Math.round(results.reduce((s, r) => s + r.confidence, 0) / results.length);
  const score = Math.round(top * 0.8 + mean * 0.2);
  const seen = new Set<string>();
  const contributions = results.flatMap((r) => r.contributions).filter((c) => {
    if (seen.has(c.factor)) return false;
    seen.add(c.factor);
    return true;
  });
  return { score, level: riskLevel(score), contributions, confidence };
}
