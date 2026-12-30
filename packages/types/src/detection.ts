import type { AlertStatus, AttackStage, DetectionStatus, EventSeverity, IncidentStatus, ISO8601, RiskLevel, UUID } from './common.js';
import type { UniversalEvent } from './event.js';

// ---------------------------------------------------------------------------
// DETECTIONS
// ---------------------------------------------------------------------------

export type DetectionLogicType =
  | 'sigma'        // Sigma-like YAML rules
  | 'threshold'    // N occurrences in window
  | 'correlation'  // M rules in window
  | 'sequence'     // ordered steps
  | 'behavioral'   // baseline deviation
  | 'ioc'          // indicator match
  | 'anomaly';     // statistical deviation

export interface SigmaSelection {
  fields?: Record<string, string[] | string>; // field -> values
  eventType?: string[];
  sourceType?: string[];
  filter?: string; // raw filter expression (e.g. "process.name in ['a','b']")
}

export interface DetectionLogic {
  type: DetectionLogicType;
  /** Sigma-like: any/all selection groups, each group is an OR of AND-conditions. */
  sigma?: { selections: SigmaSelection[]; condition: 'any' | 'all' };
  threshold?: { field: string; value: number; windowMinutes: number };
  correlation?: { ruleRefs: string[]; windowMinutes: number; minHits: number };
  sequence?: { steps: Array<{ ruleRef: string; withinMinutes: number }>; windowMinutes: number };
  behavioral?: { baselineField: string; deviationFactor: number; windowMinutes: number };
  ioc?: { indicatorTypes: string[] };
}

export interface MitreTechnique {
  id: string; // TA0001 / T1053
  name: string;
  stage: AttackStage;
}

export interface DetectionTestCase {
  name: string;
  /** A normalized event used to test the rule. */
  event: Partial<UniversalEvent>;
  expectMatch: boolean;
}

export interface Detection {
  id: UUID;
  tenantId: UUID;
  name: string;
  description: string;
  severity: EventSeverity;
  confidence: number; // 0..1
  logic: DetectionLogic;
  dataSources: string[];
  mitre: MitreTechnique[];
  version: number;
  author: string;
  status: DetectionStatus;
  falsePositiveNotes?: string;
  testCases?: DetectionTestCase[];
  tags?: string[];
  createdAt: ISO8601;
  updatedAt: ISO8601;
  deployedAt?: ISO8601;
}

// ---------------------------------------------------------------------------
// ALERTS
// ---------------------------------------------------------------------------

export interface AlertWhy {
  factors: string[];
  contributions: Array<{ factor: string; delta: number }>;
  riskBefore: number;
  riskAfter: number;
}

export interface Alert {
  id: UUID;
  tenantId: UUID;
  timestamp: ISO8601;
  detectionId: UUID;
  detectionName: string;
  title: string;
  severity: EventSeverity;
  confidence: number;
  status: AlertStatus;
  riskScore: number;
  why: AlertWhy;
  sourceEventIds: UUID[];
  entityValue?: string;
  entityType?: string;
  tags?: string[];
  createdAt: ISO8601;
}

// ---------------------------------------------------------------------------
// INCIDENTS
// ---------------------------------------------------------------------------

export interface AttackChainNode {
  stage: AttackStage;
  detected: boolean;
  confidence: number;
  techniques: MitreTechnique[];
  evidenceCount: number;
  firstSeen?: ISO8601;
  lastSeen?: ISO8601;
}

export interface IncidentNarrative {
  id: UUID;
  summary: string;
  sections: Array<{ title: string; facts: string[]; assumptions: string[] }>;
  currentState: string;
}

export interface Incident {
  id: UUID;
  tenantId: UUID;
  title: string;
  summary: string;
  severity: EventSeverity;
  riskLevel: RiskLevel;
  riskScore: number; // 0..100
  confidence: number; // 0..100
  status: IncidentStatus;
  attackChain: AttackChainNode[];
  narrative: IncidentNarrative | null;
  mitreTechniques: MitreTechnique[];
  entityValue?: string;
  entityType?: string;
  detectionIds: UUID[];
  sourceEventIds: UUID[];
  createdAt: ISO8601;
  updatedAt: ISO8601;
  startedAt?: ISO8601;
  closedAt?: ISO8601;
  ownerId?: UUID;
  tags?: string[];
}

export interface IncidentTimelineEvent {
  id: UUID;
  incidentId: UUID;
  timestamp: ISO8601;
  kind: string; // auth, process, network, alert, response, note...
  title: string;
  detail?: string;
  entityType?: string;
  entityValue?: string;
  sourceEventId?: UUID;
  metadata?: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// AI ANALYSIS
// ---------------------------------------------------------------------------

export type AIStatementKind = 'FACT' | 'INFERENCE' | 'HYPOTHESIS' | 'RECOMMENDATION';

export interface AIEvidenceRef {
  id: string;
  kind: string; // event | alert | detection | indicator | entity | timeline
  summary: string;
  confidence?: number;
  source: string;
}

export interface AIAnalysis {
  id: UUID;
  tenantId: UUID;
  incidentId: UUID;
  provider: string;
  model: string;
  createdAt: ISO8601;
  assessment: string;
  confidence: number; // 0..100
  statements: Array<{
    kind: AIStatementKind;
    text: string;
    confidence: number;
    evidenceIds: string[];
  }>;
  evidence: AIEvidenceRef[];
  missingEvidence: string[];
  attackChain: AttackStage[];
  mitreTechniques: MitreTechnique[];
  recommendations: AIRecommendation[];
  insufficientEvidence: boolean;
  groundingStatus: 'GROUNDED' | 'PARTIAL' | 'INSUFFICIENT';
  reasoningRecord: unknown; // structured trace of the reasoning process
}

export interface AIRecommendation {
  id: string;
  priority: number;
  action: string;
  reason: string;
  expectedBenefit: string;
  risk: string;
  requiredAuthorization: string; // LOW | MEDIUM | HIGH | CRITICAL
  rollbackPossibility: string;
  confidence?: number; // 0..1
  suggestedActionType?: string; // maps to playbook action type
  targetType?: string;
  targetValue?: string;
}
