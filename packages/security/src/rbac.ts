import type { Permission, Role } from '@aegis/types';

const ALL: Permission[] = [
  'dashboard.read', 'incident.read', 'incident.write', 'alert.read', 'alert.write', 'event.read', 'event.write', 'entity.read',
  'response.execute', 'response.approve', 'case.read', 'case.write', 'detection.create', 'detection.write',
  'detection.deploy', 'threatintel.read', 'threatintel.manage', 'asset.read', 'asset.write', 'vulnerability.read',
  'vulnerability.write', 'playbook.read', 'playbook.write', 'playbook.execute', 'hunt.read', 'hunt.write',
  'report.generate', 'audit.read', 'admin.manage', 'ai.ask', 'forensics.read', 'ingest.write', 'simulation.run',
];

export const ROLE_PERMISSIONS: Record<Role, Permission[]> = {
  SUPER_ADMIN: ALL,
  SOC_MANAGER: [
    'dashboard.read', 'incident.read', 'incident.write', 'alert.read', 'alert.write', 'event.read', 'event.write', 'entity.read',
    'response.execute', 'response.approve', 'case.read', 'case.write', 'detection.create',
    'detection.write', 'detection.deploy', 'threatintel.read', 'threatintel.manage', 'asset.read', 'vulnerability.read',
    'playbook.read', 'playbook.write', 'playbook.execute', 'hunt.read', 'hunt.write', 'report.generate', 'audit.read', 'ai.ask', 'forensics.read',
  ],
  SECURITY_ANALYST: [
    'dashboard.read', 'incident.read', 'incident.write', 'alert.read', 'alert.write', 'event.read', 'entity.read',
    'response.execute', 'case.read', 'case.write', 'threatintel.read', 'asset.read', 'vulnerability.read',
    'playbook.read', 'playbook.execute', 'hunt.read', 'hunt.write', 'report.generate', 'ai.ask', 'forensics.read',
  ],
  THREAT_HUNTER: [
    'dashboard.read', 'incident.read', 'alert.read', 'event.read', 'entity.read', 'threatintel.read',
    'hunt.read', 'hunt.write', 'report.generate', 'ai.ask', 'forensics.read',
  ],
  INCIDENT_RESPONDER: [
    'dashboard.read', 'incident.read', 'incident.write', 'alert.read', 'event.read', 'entity.read',
    'response.execute', 'response.approve', 'case.read', 'case.write', 'playbook.read', 'playbook.execute',
    'report.generate', 'ai.ask', 'forensics.read',
  ],
  DETECTION_ENGINEER: [
    'dashboard.read', 'incident.read', 'alert.read', 'event.read', 'entity.read', 'detection.create',
    'detection.write', 'detection.deploy', 'playbook.read', 'report.generate', 'ai.ask',
  ],
  AUDITOR: ['dashboard.read', 'incident.read', 'alert.read', 'event.read', 'entity.read', 'audit.read', 'report.generate', 'threatintel.read', 'asset.read'],
  VIEWER: ['dashboard.read', 'incident.read', 'alert.read', 'event.read', 'entity.read', 'threatintel.read', 'asset.read', 'hunt.read'],
};

export function permissionsFor(role: Role): Permission[] {
  return ROLE_PERMISSIONS[role] ?? [];
}

export function hasPermission(role: Role, permission: Permission): boolean {
  return permissionsFor(role).includes(permission);
}

/** High-risk actions always require approval-capable roles. */
export function canApprove(role: Role): boolean {
  return hasPermission(role, 'response.approve');
}

export const ROLE_NAMES: Record<Role, string> = {
  SUPER_ADMIN: 'Super Administrator',
  SOC_MANAGER: 'SOC Manager',
  SECURITY_ANALYST: 'Security Analyst',
  THREAT_HUNTER: 'Threat Hunter',
  INCIDENT_RESPONDER: 'Incident Responder',
  DETECTION_ENGINEER: 'Detection Engineer',
  AUDITOR: 'Auditor',
  VIEWER: 'Viewer',
};

/** Access control decision with a human-readable reason (for audit + DENIED responses). */
export function authorize(role: Role, permission: Permission): { allowed: boolean; reason: string } {
  const allowed = hasPermission(role, permission);
  return {
    allowed,
    reason: allowed
      ? `granted: role ${role} has permission ${permission}`
      : `denied: role ${role} lacks permission ${permission} (zero-trust default-deny)`,
  };
}
