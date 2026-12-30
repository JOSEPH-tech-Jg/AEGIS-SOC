import type { AIAnalysis, AIEvidenceRef, AIRecommendation, AttackStage, MitreTechnique, UniversalEvent } from '@aegis/types';

/**
 * The AI SOC Analyst ("AEGIS INTELLIGENCE") evidence-grounded context.
 * This is a read-only snapshot of the security data fabric passed to the AI.
 */
export interface AIContext {
  incidentId: string;
  tenantId: string;
  title: string;
  summary?: string;
  severity: string;
  riskScore: number;
  attackStages: AttackStage[];
  mitre: MitreTechnique[];
  alerts: Array<{
    id: string;
    title: string;
    detectionName: string;
    severity: string;
    confidence: number;
    riskScore: number;
    entityValue?: string;
    why?: { factors: string[] };
  }>;
  events: UniversalEvent[];
  indicators: Array<{ id: string; type: string; value: string; confidence: number; classification: string; source: string }>;
  entities: Array<{ id: string; type: string; value: string; riskScore: number }>;
  historicalIncidents?: Array<{ id: string; title: string; summary: string; attackStages: AttackStage[] }>;
  caseNotes?: Array<{ content: string; createdAt: string }>;
  availablePlaybooks?: Array<{ id: string; name: string; triggers: string[] }>;
}

export interface AIProvider {
  readonly id: string;
  readonly model: string;
  readonly available: boolean;
  analyze(ctx: AIContext): Promise<AIAnalysis>;
  health(): { ok: boolean; detail?: string };
}

/** A provider that can run in a degraded/hard-offline mode (no external calls). */
export interface DegradableProvider {
  readonly alwaysAvailable: boolean;
}
