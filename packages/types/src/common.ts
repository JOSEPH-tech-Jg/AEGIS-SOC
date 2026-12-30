export const AEGIS_VERSION = '1.0.0';

export type UUID = string;
export type ISO8601 = string;

export type RiskLevel = 'INFORMATIONAL' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';
export type EventSeverity = 'INFO' | 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL';

export type IncidentStatus =
  | 'NEW'
  | 'TRIAGING'
  | 'INVESTIGATING'
  | 'CONTAINMENT'
  | 'ERADICATION'
  | 'RECOVERY'
  | 'MONITORING'
  | 'CLOSED';

export type AlertStatus = 'NEW' | 'TRIAGING' | 'INVESTIGATING' | 'RESOLVED' | 'SUPPRESSED' | 'FALSE_POSITIVE';

export type CaseStatus = 'OPEN' | 'IN_PROGRESS' | 'WAITING' | 'CLOSED' | 'REOPENED';

export type DetectionStatus = 'DRAFT' | 'TESTING' | 'STAGING' | 'ACTIVE' | 'RETIRED' | 'DISABLED';

export type Role =
  | 'SUPER_ADMIN'
  | 'SOC_MANAGER'
  | 'SECURITY_ANALYST'
  | 'THREAT_HUNTER'
  | 'INCIDENT_RESPONDER'
  | 'DETECTION_ENGINEER'
  | 'AUDITOR'
  | 'VIEWER';

export type EntityType =
  | 'USER'
  | 'DEVICE'
  | 'PROCESS'
  | 'IP'
  | 'DOMAIN'
  | 'URL'
  | 'FILE'
  | 'APPLICATION'
  | 'CLOUD_RESOURCE'
  | 'ACCOUNT'
  | 'CERTIFICATE'
  | 'CONTAINER'
  | 'POD'
  | 'SERVICE'
  | 'INCIDENT'
  | 'INDICATOR'
  | 'ASSET'
  | 'EMAIL';

export type RelationType =
  | 'CONNECTED_TO'
  | 'LOGGED_IN_FROM'
  | 'EXECUTED'
  | 'RESOLVED'
  | 'ACCESSED'
  | 'AUTHENTICATED'
  | 'CREATED'
  | 'DOWNLOADED'
  | 'COMMUNICATED_WITH'
  | 'MEMBER_OF'
  | 'DEPLOYED_TO'
  | 'RELATED_TO'
  | 'PARENT_OF'
  | 'ASSOCIATED_WITH';

export type IndicatorType =
  | 'ipv4'
  | 'ipv6'
  | 'domain'
  | 'url'
  | 'file:hash:sha256'
  | 'file:hash:md5'
  | 'file:hash:sha1'
  | 'email'
  | 'user-name'
  | 'certificate'
  | 'host'
  | 'ttp'
  | 'threat-actor'
  | 'malware-family';

export type IndicatorClassification = 'malicious' | 'suspicious' | 'benign' | 'unknown';

export type AttackStage =
  | 'RECONNAISSANCE'
  | 'INITIAL_ACCESS'
  | 'EXECUTION'
  | 'PERSISTENCE'
  | 'PRIVILEGE_ESCALATION'
  | 'DEFENSE_EVASION'
  | 'CREDENTIAL_ACCESS'
  | 'DISCOVERY'
  | 'LATERAL_MOVEMENT'
  | 'COLLECTION'
  | 'COMMAND_AND_CONTROL'
  | 'EXFILTRATION'
  | 'IMPACT';

export type ActionStatus = 'PENDING' | 'APPROVED' | 'DENIED' | 'RUNNING' | 'SUCCEEDED' | 'FAILED' | 'ROLLED_BACK' | 'CANCELLED';

export type ApprovalStatus = 'PENDING' | 'APPROVED' | 'DENIED' | 'MORE_EVIDENCE' | 'EXPIRED';

export type AssetCriticality = 'LOW' | 'MEDIUM' | 'HIGH' | 'CRITICAL' | 'UNKNOWN';

export type AssetType = 'server' | 'laptop' | 'desktop' | 'phone' | 'vm' | 'container' | 'cloud_resource' | 'application' | 'database' | 'domain' | 'account' | 'network_device';

export type TenantIsolation = { tenantId: UUID };
