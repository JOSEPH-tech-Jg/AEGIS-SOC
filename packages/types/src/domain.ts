import type { ActionStatus, AssetCriticality, AssetType, CaseStatus, DetectionStatus, IndicatorClassification, IndicatorType, ISO8601, Role, UUID } from './common.js';

export type { ISO8601, IndicatorType, IndicatorClassification, ActionStatus, DetectionStatus };

// ---------------------------------------------------------------------------
// ORGANIZATIONS / USERS / RBAC
// ---------------------------------------------------------------------------

export interface Organization {
  id: UUID;
  name: string;
  slug: string;
  createdAt: ISO8601;
  settings: Record<string, unknown>;
}

export interface User {
  id: UUID;
  tenantId: UUID;
  email: string;
  name: string;
  passwordHash: string;
  role: Role;
  mfaEnabled: boolean;
  status: 'ACTIVE' | 'DISABLED' | 'PENDING';
  createdAt: ISO8601;
  lastLoginAt?: ISO8601;
}

export interface SafeUser {
  id: UUID;
  tenantId: UUID;
  email: string;
  name: string;
  role: Role;
  mfaEnabled: boolean;
  status: 'ACTIVE' | 'DISABLED' | 'PENDING';
  createdAt: ISO8601;
  lastLoginAt?: ISO8601;
}

export type Permission =
  | 'dashboard.read'
  | 'incident.read'
  | 'incident.write'
  | 'alert.read'
  | 'alert.write'
  | 'event.read'
  | 'event.write'
  | 'entity.read'
  | 'response.execute'
  | 'response.approve'
  | 'case.read'
  | 'case.write'
  | 'detection.create'
  | 'detection.write'
  | 'detection.deploy'
  | 'threatintel.read'
  | 'threatintel.manage'
  | 'asset.read'
  | 'asset.write'
  | 'vulnerability.read'
  | 'vulnerability.write'
  | 'playbook.read'
  | 'playbook.write'
  | 'playbook.execute'
  | 'hunt.read'
  | 'hunt.write'
  | 'report.generate'
  | 'audit.read'
  | 'admin.manage'
  | 'ai.ask'
  | 'ingest.write'
  | 'simulation.run'
  | 'forensics.read';

// ---------------------------------------------------------------------------
// ASSETS
// ---------------------------------------------------------------------------

export interface Asset {
  id: UUID;
  tenantId: UUID;
  name: string;
  type: AssetType;
  criticality: AssetCriticality;
  owner?: string;
  department?: string;
  location?: string;
  os?: string;
  software?: string[];
  exposure?: 'INTERNET_FACING' | 'INTERNAL' | 'NONE' | 'UNKNOWN';
  ip?: string;
  hostname?: string;
  cloudProvider?: string;
  cloudResourceId?: string;
  vulnerabilities?: string[]; // CVE ids
  recentIncidents?: number;
  riskScore?: number; // 0..100
  tags?: string[];
  firstSeen: ISO8601;
  lastSeen: ISO8601;
  metadata?: Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// THREAT INTELLIGENCE
// ---------------------------------------------------------------------------

export interface Indicator {
  id: UUID;
  tenantId: UUID;
  type: IndicatorType;
  value: string;
  confidence: number; // 0..1
  source: string;
  firstSeen: ISO8601;
  lastSeen: ISO8601;
  expiration?: ISO8601;
  classification: IndicatorClassification;
  ttp?: string; // MITRE technique id
  threatActor?: string;
  malwareFamily?: string;
  references?: string[];
  relationships?: Array<{ type: string; value: string }>;
  description?: string;
  tags?: string[];
}

export interface ThreatActor {
  id: UUID;
  tenantId: UUID;
  name: string;
  aliases: string[];
  motivations: string[];
  sophistication: string;
  active: boolean;
  attributedTechniques: string[];
  relatedMalware: string[];
  firstSeen: ISO8601;
  lastSeen: ISO8601;
  notes?: string;
}

export interface Campaign {
  id: UUID;
  tenantId: UUID;
  name: string;
  threatActorId?: UUID;
  status: 'ACTIVE' | 'OBSERVED' | 'ARCHIVED';
  description?: string;
  indicators: string[];
  techniques: string[];
  startedAt: ISO8601;
  lastSeen: ISO8601;
}

// ---------------------------------------------------------------------------
// CASES
// ---------------------------------------------------------------------------

export interface Case {
  id: UUID;
  tenantId: UUID;
  incidentId?: UUID;
  title: string;
  description?: string;
  severity: string;
  status: CaseStatus;
  ownerId?: UUID;
  assignees: UUID[];
  createdAt: ISO8601;
  updatedAt: ISO8601;
  closedAt?: ISO8601;
  rootCause?: string;
  impact?: string;
  lessonsLearned?: string;
  closureReason?: string;
  tags?: string[];
}

export interface CaseNote {
  id: UUID;
  caseId: UUID;
  authorId: UUID;
  content: string;
  createdAt: ISO8601;
}

export interface CaseTask {
  id: UUID;
  caseId: UUID;
  title: string;
  status: 'TODO' | 'IN_PROGRESS' | 'DONE';
  assigneeId?: UUID;
  dueAt?: ISO8601;
  createdAt: ISO8601;
}

// ---------------------------------------------------------------------------
// PLAYBOOKS / RESPONSE
// ---------------------------------------------------------------------------

export type PlaybookStepType =
  | 'action'          // execute a response action
  | 'condition'       // branch
  | 'if' | 'else'
  | 'approval'        // human approval gate
  | 'delay'
  | 'loop'
  | 'notify'
  | 'set_variable'
  | 'collect_telemetry'
  | 'create_case'
  | 'update_incident';

export type ResponseActionType =
  | 'disable_account'
  | 'force_password_reset'
  | 'revoke_session'
  | 'isolate_endpoint'
  | 'block_indicator'
  | 'quarantine_file'
  | 'create_firewall_rule'
  | 'create_ticket'
  | 'notify_administrator'
  | 'collect_telemetry'
  | 'increase_monitoring'
  | 'request_approval'
  | 'add_indicator_to_watchlist';

export interface PlaybookStep {
  id: string;
  type: PlaybookStepType;
  name: string;
  action?: ResponseActionType;
  targetType?: string;
  targetValue?: string;
  condition?: string; // expression over context variables
  branchThen?: PlaybookStep[];
  branchElse?: PlaybookStep[];
  approval?: { reason: string; risk: string; requiredRoles: string[] };
  delayMs?: number;
  timeoutMs?: number;
  retries?: number;
  message?: string;
  variable?: string;
}

export interface Playbook {
  id: UUID;
  tenantId: UUID;
  name: string;
  description?: string;
  triggers: Array<'alert' | 'incident' | 'manual' | 'schedule'>;
  steps: PlaybookStep[];
  version: number;
  status: 'DRAFT' | 'ACTIVE' | 'RETIRED';
  author: string;
  createdAt: ISO8601;
  updatedAt: ISO8601;
  requiresApproval: boolean;
}

export interface PlaybookExecution {
  id: UUID;
  tenantId: UUID;
  playbookId: UUID;
  incidentId?: UUID;
  alertId?: UUID;
  status: 'PENDING' | 'RUNNING' | 'WAITING_APPROVAL' | 'SUCCEEDED' | 'FAILED' | 'CANCELLED';
  startedAt: ISO8601;
  finishedAt?: ISO8601;
  currentStep?: string;
  log: Array<{ at: ISO8601; step: string; status: string; detail?: string }>;
}

export interface ResponseAction {
  id: UUID;
  tenantId: UUID;
  incidentId: UUID;
  action: ResponseActionType;
  actor: string; // user id or 'AEGIS-AUTOMATION'
  timestamp: ISO8601;
  targetType?: string;
  targetValue?: string;
  reason: string;
  authorization: 'AUTOMATED_LOW' | 'AUTOMATED_POLICY' | 'APPROVED_HIGH' | 'EXPLICIT_CRITICAL';
  status: ActionStatus;
  result?: string;
  rollback?: { possible: boolean; description: string };
  approvalId?: UUID;
  metadata?: Record<string, unknown>;
}

export interface Approval {
  id: UUID;
  tenantId: UUID;
  incidentId?: UUID;
  actionId?: UUID;
  requestedBy: string;
  requestedAt: ISO8601;
  risk: string; // LOW | MEDIUM | HIGH | CRITICAL
  reason: string;
  decision?: 'APPROVED' | 'DENIED' | 'MORE_EVIDENCE';
  decidedBy?: string;
  decidedAt?: ISO8601;
  rationale?: string;
  expiresAt?: ISO8601;
  status: 'PENDING' | 'APPROVED' | 'DENIED' | 'MORE_EVIDENCE' | 'EXPIRED';
}

// ---------------------------------------------------------------------------
// AUDIT
// ---------------------------------------------------------------------------

export interface AuditLogEntry {
  id: UUID;
  tenantId: UUID;
  actor: string;
  action: string;
  targetType?: string;
  targetId?: string;
  target?: string;
  reason?: string;
  result: 'SUCCESS' | 'DENIED' | 'FAILED';
  ip?: string;
  metadata?: Record<string, unknown>;
  createdAt: ISO8601;
}

// ---------------------------------------------------------------------------
// VULNERABILITIES
// ---------------------------------------------------------------------------

export interface Vulnerability {
  id: UUID;
  tenantId: UUID;
  cve: string;
  title: string;
  description?: string;
  cvss: number; // 0..10
  exploitability: 'NONE' | 'POC' | 'ACTIVE' | 'WEAPONIZED';
  exposure: 'NONE' | 'INTERNAL' | 'INTERNET_FACING';
  assetCriticality: AssetCriticality;
  patchStatus: 'PATCHED' | 'SCHEDULED' | 'NOT_PATCHED' | 'UNKNOWN';
  mitigation?: string;
  affectedAssets: string[]; // asset ids
  firstSeen: ISO8601;
  lastSeen: ISO8601;
  priority: 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
  cwes?: string[];
  references?: string[];
}

// ---------------------------------------------------------------------------
// HUNTS / SEARCH
// ---------------------------------------------------------------------------

export interface SavedHunt {
  id: UUID;
  tenantId: UUID;
  name: string;
  description?: string;
  query: Record<string, unknown>;
  createdBy: UUID;
  status: 'DRAFT' | 'ACTIVE' | 'ARCHIVED';
  createdAt: ISO8601;
  updatedAt: ISO8601;
}

export interface SearchCondition {
  field: string;
  op: 'eq' | 'neq' | 'gt' | 'gte' | 'lt' | 'lte' | 'in' | 'contains' | 'exists';
  value?: unknown;
}

export interface SearchSpec {
  conditions: SearchCondition[];
  timeRange?: { from?: ISO8601; to?: ISO8601 };
  limit?: number;
  offset?: number;
  orderBy?: string;
  order?: 'asc' | 'desc';
}
