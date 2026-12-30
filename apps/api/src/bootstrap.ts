import type { Repo } from '@aegis/db';
import { getConfig } from '@aegis/config';
import { hashPassword } from '@aegis/security';
import { builtInDetections } from '@aegis/detection-engine';
import type { Playbook, Indicator } from '@aegis/types';
import { createLogger } from '@aegis/logging';

const log = createLogger('bootstrap');

/**
 * First-run bootstrap:
 *  1. Create organization (if none).
 *  2. Create bootstrap administrator (if none).
 *  3. Deploy built-in detections.
 *  4. Create baseline playbooks and watchlist indicators.
 */
export function ensureBootstrap(repo: Repo): { orgId: string; created: boolean } {
  const cfg = getConfig();
  let org = repo.getOrganizationBySlug(cfg.orgSlug);
  if (!org) {
    org = repo.createOrganization(cfg.orgName, cfg.orgSlug);
    log.info(`organization created: ${cfg.orgName} (${org.id})`);
  }

  const existingAdmin = repo.getUserByEmail(org.id, cfg.bootstrap.email);
  if (!existingAdmin) {
    repo.createUser({
      tenantId: org.id,
      email: cfg.bootstrap.email,
      name: 'AEGIS Administrator',
      passwordHash: hashPassword(cfg.bootstrap.password),
      role: 'SUPER_ADMIN',
      mfaEnabled: false,
      status: 'ACTIVE',
    });
    log.info(`bootstrap admin created: ${cfg.bootstrap.email}`);
  }

  deployBaseline(repo, org.id);
  return { orgId: org.id, created: true };
}

export function deployBaseline(repo: Repo, tenantId: string): void {
  // Built-in detections
  const existing = repo.listDetections(tenantId, 'ACTIVE');
  if (existing.length === 0) {
    for (const d of builtInDetections(tenantId)) {
      repo.insertDetection(d);
      repo.insertDetectionVersion(d.id, tenantId, 1, d.logic, d);
    }
    log.info(`deployed ${builtInDetections(tenantId).length} built-in detections`);
  }

  // Baseline playbooks
  const playbooks = repo.listPlaybooks(tenantId);
  if (playbooks.length === 0) {
    for (const p of baselinePlaybooks(tenantId)) repo.insertPlaybook(p);
    log.info('deployed baseline playbooks');
  }

  // Watchlist indicators (synthetic, clearly labeled)
  const ioc = repo.getIndicator(tenantId, 'ipv4', '185.220.101.4');
  if (!ioc) {
    seedIndicators(repo, tenantId);
  }
}

function seedIndicators(repo: Repo, tenantId: string): void {
  const now = new Date().toISOString();
  const items: Array<Omit<Indicator, 'id'>> = [
    { tenantId, type: 'ipv4', value: '185.220.101.4', confidence: 0.9, source: 'seed:abuse-ch', firstSeen: now, lastSeen: now, classification: 'malicious', ttp: 'T1071', tags: ['synthetic', 'seed'], description: 'Synthetic seed indicator — labeled sample for demo purposes only' },
    { tenantId, type: 'domain', value: 'c2-synth.example-ai.net', confidence: 0.85, source: 'seed:demo-feed', firstSeen: now, lastSeen: now, classification: 'malicious', ttp: 'T1071', tags: ['synthetic', 'seed'], description: 'Synthetic seed indicator — labeled sample for demo purposes only' },
    { tenantId, type: 'domain', value: 'evil-synth.example', confidence: 0.88, source: 'seed:demo-feed', firstSeen: now, lastSeen: now, classification: 'malicious', ttp: 'T1071', tags: ['synthetic', 'seed'], description: 'Synthetic seed indicator — labeled sample for demo purposes only' },
    { tenantId, type: 'file:hash:sha256', value: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', confidence: 0.9, source: 'seed:demo-feed', firstSeen: now, lastSeen: now, classification: 'malicious', ttp: 'T1059', tags: ['synthetic', 'seed'], description: 'Synthetic seed indicator — labeled sample for demo purposes only' },
    { tenantId, type: 'email', value: 'phish-synth@example.net', confidence: 0.7, source: 'seed:demo-feed', firstSeen: now, lastSeen: now, classification: 'suspicious', tags: ['synthetic', 'seed'], description: 'Synthetic seed indicator — labeled sample for demo purposes only' },
  ];
  for (const i of items) repo.insertIndicator(i);
}

export function baselinePlaybooks(tenantId: string): Playbook[] {
  const now = new Date().toISOString();
  return [
    {
      id: `pbx-${tenantId.slice(0, 8)}-contain`,
      tenantId,
      name: 'Contain Compromised Endpoint',
      description: 'Isolate a compromised endpoint, collect telemetry, create a case, and notify the SOC — with a HIGH-risk approval gate before isolation.',
      triggers: ['incident', 'manual'],
      version: 1,
      status: 'ACTIVE',
      author: 'AEGIS Core Team',
      createdAt: now,
      updatedAt: now,
      requiresApproval: true,
      steps: [
        { id: 's1', type: 'action', name: 'Enrich affected entity', action: 'collect_telemetry', targetType: 'incident', targetValue: '${incidentId}' },
        { id: 's2', type: 'condition', name: 'Check risk level', condition: 'riskLevel == HIGH', branchThen: [
          { id: 's2a', type: 'approval', name: 'Approval gate: isolate endpoint', approval: { reason: 'Isolating the affected endpoint from the network', risk: 'HIGH', requiredRoles: ['INCIDENT_RESPONDER', 'SOC_MANAGER', 'SUPER_ADMIN'] } },
          { id: 's2b', type: 'action', name: 'Isolate endpoint', action: 'isolate_endpoint', targetType: 'endpoint', targetValue: '${endpointHostname}' },
        ], branchElse: [
          { id: 's2c', type: 'action', name: 'Collect telemetry', action: 'collect_telemetry', targetType: 'endpoint', targetValue: '${endpointHostname}' },
        ] },
        { id: 's3', type: 'action', name: 'Create case', action: 'create_ticket', message: 'Containment case for incident ${incidentId}' },
        { id: 's4', type: 'notify', name: 'Notify SOC', message: 'Containment playbook completed for incident ${incidentId}' },
      ],
    },
    {
      id: `pbx-${tenantId.slice(0, 8)}-credential`,
      tenantId,
      name: 'Credential Compromise Response',
      description: 'Respond to account compromise: revoke sessions, force password reset, audit privileged access, block related indicators.',
      triggers: ['incident', 'manual'],
      version: 1,
      status: 'ACTIVE',
      author: 'AEGIS Core Team',
      createdAt: now,
      updatedAt: now,
      requiresApproval: true,
      steps: [
        { id: 'c1', type: 'approval', name: 'Approval gate: revoke sessions', approval: { reason: 'Revoking sessions and forcing password reset for a compromised account', risk: 'HIGH', requiredRoles: ['INCIDENT_RESPONDER', 'SOC_MANAGER', 'SUPER_ADMIN'] } },
        { id: 'c2', type: 'action', name: 'Revoke sessions', action: 'revoke_session', targetType: 'account', targetValue: '${accountName}' },
        { id: 'c3', type: 'action', name: 'Force password reset', action: 'force_password_reset', targetType: 'account', targetValue: '${accountName}' },
        { id: 'c4', type: 'action', name: 'Block related indicator', action: 'add_indicator_to_watchlist', targetType: 'domain', targetValue: '${indicatorValue}' },
        { id: 'c5', type: 'notify', name: 'Notify identity team', message: 'Credential compromise response for ${accountName}' },
      ],
    },
    {
      id: `pbx-${tenantId.slice(0, 8)}-triage`,
      tenantId,
      name: 'Automated Incident Triage',
      description: 'LOW-risk triage automation: collect telemetry, create a case, and notify the SOC — no approval needed.',
      triggers: ['incident', 'alert'],
      version: 1,
      status: 'ACTIVE',
      author: 'AEGIS Core Team',
      createdAt: now,
      updatedAt: now,
      requiresApproval: false,
      steps: [
        { id: 't1', type: 'action', name: 'Collect telemetry', action: 'collect_telemetry', targetType: 'incident', targetValue: '${incidentId}' },
        { id: 't2', type: 'action', name: 'Create case', action: 'create_ticket', message: 'Triage case for incident ${incidentId}' },
        { id: 't3', type: 'notify', name: 'Notify SOC', message: 'New incident ${incidentId} requires triage' },
      ],
    },
  ];
}
