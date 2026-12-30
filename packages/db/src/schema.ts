/**
 * AEGIS SOC relational schema.
 * Implemented as SQLite DDL for local development and as a documented
 * PostgreSQL migration (see src/postgres.ts) for production.
 */

export const SCHEMA_VERSION = 1;

export const DDL_SQLITE = `
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (
  version INTEGER NOT NULL,
  applied_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS organizations (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  settings TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TEXT NOT NULL,
  last_login_at TEXT,
  UNIQUE(tenant_id, email)
);

CREATE TABLE IF NOT EXISTS mfa_secrets (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  secret TEXT NOT NULL,
  enabled_at TEXT
);

CREATE TABLE IF NOT EXISTS assets (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  type TEXT NOT NULL,
  criticality TEXT NOT NULL DEFAULT 'UNKNOWN',
  owner TEXT,
  department TEXT,
  location TEXT,
  os TEXT,
  software TEXT,
  exposure TEXT NOT NULL DEFAULT 'UNKNOWN',
  ip TEXT,
  hostname TEXT,
  cloud_provider TEXT,
  cloud_resource_id TEXT,
  risk_score REAL DEFAULT 0,
  tags TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  metadata TEXT
);
CREATE INDEX IF NOT EXISTS idx_assets_tenant ON assets(tenant_id);
CREATE INDEX IF NOT EXISTS idx_assets_ip ON assets(ip);
CREATE INDEX IF NOT EXISTS idx_assets_hostname ON assets(hostname);

CREATE TABLE IF NOT EXISTS events (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  ts TEXT NOT NULL,
  source TEXT NOT NULL,
  source_type TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'INFO',
  actor_type TEXT,
  actor_value TEXT,
  src_entity_type TEXT,
  src_entity_value TEXT,
  dst_entity_type TEXT,
  dst_entity_value TEXT,
  user_name TEXT,
  user_email TEXT,
  user_privileged INTEGER,
  process_name TEXT,
  process_path TEXT,
  process_pid INTEGER,
  src_ip TEXT,
  dst_ip TEXT,
  dst_port INTEGER,
  protocol TEXT,
  dns_query TEXT,
  url TEXT,
  device_hostname TEXT,
  device_os TEXT,
  cloud_provider TEXT,
  cloud_account TEXT,
  cloud_resource_id TEXT,
  auth_result TEXT,
  file_name TEXT,
  file_hash_sha256 TEXT,
  matched_indicators TEXT,
  tags TEXT,
  dedupe_key TEXT,
  processed_at TEXT,
  raw_event TEXT NOT NULL,
  normalized_event TEXT NOT NULL,
  enrichment TEXT,
  confidence REAL
);
CREATE INDEX IF NOT EXISTS idx_events_tenant_ts ON events(tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(tenant_id, event_type, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_actor ON events(actor_type, actor_value, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user_name, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_srcip ON events(src_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_dstip ON events(dst_ip, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_dns ON events(dns_query, ts DESC);
CREATE INDEX IF NOT EXISTS idx_events_dedupe ON events(dedupe_key);

CREATE TABLE IF NOT EXISTS detections (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  description TEXT,
  severity TEXT NOT NULL,
  confidence REAL NOT NULL,
  logic TEXT NOT NULL,
  data_sources TEXT,
  mitre TEXT,
  version INTEGER NOT NULL DEFAULT 1,
  author TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'DRAFT',
  false_positive_notes TEXT,
  test_cases TEXT,
  tags TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  deployed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_detections_status ON detections(status);
CREATE INDEX IF NOT EXISTS idx_detections_tenant ON detections(tenant_id);

CREATE TABLE IF NOT EXISTS detection_versions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL,
  detection_id TEXT NOT NULL REFERENCES detections(id) ON DELETE CASCADE,
  version INTEGER NOT NULL,
  logic TEXT NOT NULL,
  snapshot TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(detection_id, version)
);

CREATE TABLE IF NOT EXISTS alerts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  ts TEXT NOT NULL,
  detection_id TEXT,
  detection_name TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  confidence REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'NEW',
  risk_score REAL DEFAULT 0,
  why TEXT,
  source_event_ids TEXT,
  entity_value TEXT,
  entity_type TEXT,
  tags TEXT,
  created_at TEXT NOT NULL,
  incident_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_alerts_tenant_ts ON alerts(tenant_id, ts DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status);
CREATE INDEX IF NOT EXISTS idx_alerts_incident ON alerts(incident_id);

CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  title TEXT NOT NULL,
  summary TEXT,
  severity TEXT NOT NULL,
  risk_level TEXT NOT NULL DEFAULT 'LOW',
  risk_score REAL DEFAULT 0,
  confidence REAL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'NEW',
  attack_chain TEXT,
  narrative TEXT,
  mitre_techniques TEXT,
  entity_value TEXT,
  entity_type TEXT,
  detection_ids TEXT,
  source_event_ids TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  started_at TEXT,
  closed_at TEXT,
  owner_id TEXT,
  tags TEXT
);
CREATE INDEX IF NOT EXISTS idx_incidents_tenant ON incidents(tenant_id);
CREATE INDEX IF NOT EXISTS idx_incidents_status ON incidents(status);
CREATE INDEX IF NOT EXISTS idx_incidents_risk ON incidents(risk_score DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);

CREATE TABLE IF NOT EXISTS incident_alerts (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  alert_id TEXT NOT NULL REFERENCES alerts(id) ON DELETE CASCADE,
  PRIMARY KEY (incident_id, alert_id)
);

CREATE TABLE IF NOT EXISTS incident_events (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  PRIMARY KEY (incident_id, event_id)
);

CREATE TABLE IF NOT EXISTS incident_timeline (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  ts TEXT NOT NULL,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  detail TEXT,
  entity_type TEXT,
  entity_value TEXT,
  source_event_id TEXT,
  metadata TEXT
);
CREATE INDEX IF NOT EXISTS idx_timeline_incident ON incident_timeline(incident_id, ts);

CREATE TABLE IF NOT EXISTS entities (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  display_name TEXT,
  risk_score REAL DEFAULT 0,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  metadata TEXT,
  UNIQUE(tenant_id, type, value)
);
CREATE INDEX IF NOT EXISTS idx_entities_tenant_type ON entities(tenant_id, type, value);

CREATE TABLE IF NOT EXISTS entity_relations (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  from_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  to_entity_id TEXT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
  relation TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  count INTEGER DEFAULT 1,
  UNIQUE(from_entity_id, to_entity_id, relation)
);
CREATE INDEX IF NOT EXISTS idx_entity_relations_from ON entity_relations(from_entity_id);
CREATE INDEX IF NOT EXISTS idx_entity_relations_to ON entity_relations(to_entity_id);

CREATE TABLE IF NOT EXISTS indicators (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  type TEXT NOT NULL,
  value TEXT NOT NULL,
  confidence REAL NOT NULL,
  source TEXT NOT NULL,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  expiration TEXT,
  classification TEXT NOT NULL DEFAULT 'unknown',
  ttp TEXT,
  threat_actor TEXT,
  malware_family TEXT,
  "references" TEXT,
  relationships TEXT,
  description TEXT,
  tags TEXT,
  UNIQUE(tenant_id, type, value)
);
CREATE INDEX IF NOT EXISTS idx_indicators_tenant_type ON indicators(tenant_id, type, value);

CREATE TABLE IF NOT EXISTS threat_actors (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  aliases TEXT,
  motivations TEXT,
  sophistication TEXT,
  active INTEGER DEFAULT 1,
  attributed_techniques TEXT,
  related_malware TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  notes TEXT
);

CREATE TABLE IF NOT EXISTS campaigns (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  threat_actor_id TEXT,
  status TEXT NOT NULL DEFAULT 'OBSERVED',
  description TEXT,
  indicators TEXT,
  techniques TEXT,
  started_at TEXT NOT NULL,
  last_seen TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  incident_id TEXT,
  title TEXT NOT NULL,
  description TEXT,
  severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'OPEN',
  owner_id TEXT,
  assignees TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  closed_at TEXT,
  root_cause TEXT,
  impact TEXT,
  lessons_learned TEXT,
  closure_reason TEXT,
  tags TEXT
);
CREATE INDEX IF NOT EXISTS idx_cases_tenant ON cases(tenant_id);

CREATE TABLE IF NOT EXISTS case_notes (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  author_id TEXT,
  content TEXT NOT NULL,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS case_tasks (
  id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE,
  title TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'TODO',
  assignee_id TEXT,
  due_at TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS playbooks (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  description TEXT,
  triggers TEXT,
  steps TEXT NOT NULL,
  version INTEGER DEFAULT 1,
  status TEXT NOT NULL DEFAULT 'DRAFT',
  author TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  requires_approval INTEGER DEFAULT 1
);

CREATE TABLE IF NOT EXISTS playbook_executions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  playbook_id TEXT,
  incident_id TEXT,
  alert_id TEXT,
  status TEXT NOT NULL DEFAULT 'PENDING',
  started_at TEXT NOT NULL,
  finished_at TEXT,
  current_step TEXT,
  log TEXT
);

CREATE TABLE IF NOT EXISTS response_actions (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  incident_id TEXT NOT NULL,
  action TEXT NOT NULL,
  actor TEXT NOT NULL,
  ts TEXT NOT NULL,
  target_type TEXT,
  target_value TEXT,
  reason TEXT,
  authorization TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'PENDING',
  result TEXT,
  rollback TEXT,
  approval_id TEXT,
  metadata TEXT
);
CREATE INDEX IF NOT EXISTS idx_actions_incident ON response_actions(incident_id, ts);

CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  incident_id TEXT,
  action_id TEXT,
  requested_by TEXT NOT NULL,
  requested_at TEXT NOT NULL,
  risk TEXT NOT NULL,
  reason TEXT NOT NULL,
  decision TEXT,
  decided_by TEXT,
  decided_at TEXT,
  rationale TEXT,
  expires_at TEXT,
  status TEXT NOT NULL DEFAULT 'PENDING'
);
CREATE INDEX IF NOT EXISTS idx_approvals_status ON approvals(status);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target_type TEXT,
  target_id TEXT,
  target TEXT,
  reason TEXT,
  result TEXT NOT NULL,
  ip TEXT,
  metadata TEXT,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_tenant_ts ON audit_log(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_actor ON audit_log(actor, created_at DESC);

CREATE TABLE IF NOT EXISTS ai_analyses (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  incident_id TEXT NOT NULL,
  provider TEXT NOT NULL,
  model TEXT NOT NULL,
  created_at TEXT NOT NULL,
  assessment TEXT NOT NULL,
  confidence REAL,
  statements TEXT,
  evidence TEXT,
  missing_evidence TEXT,
  attack_chain TEXT,
  mitre_techniques TEXT,
  recommendations TEXT,
  insufficient_evidence INTEGER DEFAULT 0,
  grounding_status TEXT NOT NULL,
  reasoning_record TEXT,
  input_context TEXT
);
CREATE INDEX IF NOT EXISTS idx_ai_incident ON ai_analyses(incident_id, created_at);

CREATE TABLE IF NOT EXISTS vulnerabilities (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  cve TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT,
  cvss REAL NOT NULL,
  exploitability TEXT NOT NULL DEFAULT 'NONE',
  exposure TEXT NOT NULL DEFAULT 'NONE',
  asset_criticality TEXT NOT NULL DEFAULT 'UNKNOWN',
  patch_status TEXT NOT NULL DEFAULT 'UNKNOWN',
  mitigation TEXT,
  affected_assets TEXT,
  first_seen TEXT NOT NULL,
  last_seen TEXT NOT NULL,
  priority TEXT NOT NULL,
  cwes TEXT,
  "references" TEXT,
  UNIQUE(tenant_id, cve, affected_assets)
);

CREATE TABLE IF NOT EXISTS hunts (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  name TEXT NOT NULL,
  description TEXT,
  query TEXT,
  created_by TEXT,
  status TEXT NOT NULL DEFAULT 'DRAFT',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posture_snapshots (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  ts TEXT NOT NULL,
  posture TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_posture_tenant ON posture_snapshots(tenant_id, ts);

CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  body TEXT,
  channel TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'QUEUED',
  created_at TEXT NOT NULL,
  sent_at TEXT
);

CREATE TABLE IF NOT EXISTS system_health (
  id TEXT PRIMARY KEY,
  component TEXT NOT NULL,
  status TEXT NOT NULL,
  detail TEXT,
  checked_at TEXT NOT NULL,
  UNIQUE(component)
);

CREATE TABLE IF NOT EXISTS saved_queries (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES organizations(id),
  user_id TEXT NOT NULL,
  name TEXT NOT NULL,
  query TEXT NOT NULL,
  created_at TEXT NOT NULL
);
`;

/** PostgreSQL equivalent, with partitioning-ready design for events. */
export const DDL_POSTGRES = `
-- AEGIS SOC production schema (PostgreSQL).
-- Apply with: psql $DATABASE_URL -f packages/db/src/postgres.sql
-- Events table is designed for native partition-by-range on (tenant_id, ts).

CREATE TABLE organizations (
  id UUID PRIMARY KEY,
  name TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  settings JSONB NOT NULL DEFAULT '{}',
  created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE users (
  id UUID PRIMARY KEY,
  tenant_id UUID NOT NULL REFERENCES organizations(id),
  email TEXT NOT NULL,
  name TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL,
  mfa_enabled BOOLEAN NOT NULL DEFAULT FALSE,
  status TEXT NOT NULL DEFAULT 'ACTIVE',
  created_at TIMESTAMPTZ NOT NULL,
  last_login_at TIMESTAMPTZ,
  UNIQUE(tenant_id, email)
);

CREATE TABLE events (
  id UUID NOT NULL,
  tenant_id UUID NOT NULL REFERENCES organizations(id),
  ts TIMESTAMPTZ NOT NULL,
  source TEXT NOT NULL,
  source_type TEXT NOT NULL,
  event_type TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'INFO',
  actor_type TEXT, actor_value TEXT,
  src_entity_type TEXT, src_entity_value TEXT,
  dst_entity_type TEXT, dst_entity_value TEXT,
  user_name TEXT, user_email TEXT, user_privileged BOOLEAN,
  process_name TEXT, process_path TEXT, process_pid BIGINT,
  src_ip INET, dst_ip INET, dst_port INTEGER, protocol TEXT,
  dns_query TEXT, url TEXT,
  device_hostname TEXT, device_os TEXT,
  cloud_provider TEXT, cloud_account TEXT, cloud_resource_id TEXT,
  auth_result TEXT, file_name TEXT, file_hash_sha256 TEXT,
  matched_indicators JSONB, tags JSONB, dedupe_key TEXT,
  raw_event JSONB NOT NULL, normalized_event JSONB NOT NULL,
  enrichment JSONB, confidence REAL,
  PRIMARY KEY (tenant_id, id, ts)
) PARTITION BY RANGE (ts);

CREATE INDEX idx_events_tenant_ts ON events (tenant_id, ts DESC);
CREATE INDEX idx_events_type ON events (tenant_id, event_type, ts DESC);
CREATE INDEX idx_events_actor ON events (actor_type, actor_value, ts DESC);
CREATE INDEX idx_events_srcip ON events (src_ip, ts DESC);
CREATE INDEX idx_events_dstip ON events (dst_ip, ts DESC);

-- Monthly partitions (created by maintenance job):
-- CREATE TABLE events_y2026m01 PARTITION OF events FOR VALUES FROM ('2026-01-01') TO ('2026-02-01');

-- Remaining tables mirror packages/db/src/schema.ts DDL (SQLite variant).
-- See docs/DATABASE.md for the full normalized model and partitioning policy.
`;

// Intentionally minimal here; the complete normalized relational model for
// PostgreSQL mirrors the SQLite DDL above and is documented in DATABASE.md.
