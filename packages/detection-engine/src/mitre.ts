import type { AttackStage, MitreTechnique } from '@aegis/types';

/** ATT&CK tactic ordering — the lifecycle AEGIS reasons over. */
export const ATTACK_STAGES: AttackStage[] = [
  'RECONNAISSANCE',
  'INITIAL_ACCESS',
  'EXECUTION',
  'PERSISTENCE',
  'PRIVILEGE_ESCALATION',
  'DEFENSE_EVASION',
  'CREDENTIAL_ACCESS',
  'DISCOVERY',
  'LATERAL_MOVEMENT',
  'COLLECTION',
  'COMMAND_AND_CONTROL',
  'EXFILTRATION',
  'IMPACT',
];

export function stageIndex(stage: AttackStage): number {
  return ATTACK_STAGES.indexOf(stage);
}

export function stageFromTechniqueId(id: string): AttackStage | undefined {
  const upper = id.toUpperCase();
  if (upper.startsWith('TA')) {
    return {
      TA0043: 'RECONNAISSANCE',
      TA0001: 'INITIAL_ACCESS',
      TA0002: 'EXECUTION',
      TA0003: 'PERSISTENCE',
      TA0004: 'PRIVILEGE_ESCALATION',
      TA0005: 'DEFENSE_EVASION',
      TA0006: 'CREDENTIAL_ACCESS',
      TA0007: 'DISCOVERY',
      TA0008: 'LATERAL_MOVEMENT',
      TA0009: 'COLLECTION',
      TA0011: 'COMMAND_AND_CONTROL',
      TA0010: 'EXFILTRATION',
      TA0040: 'IMPACT',
    }[upper] as AttackStage | undefined;
  }
  return undefined;
}

/** A curated subset of ATT&CK techniques used by built-in detections. */
export const MITRE_TECHNIQUES: MitreTechnique[] = [
  { id: 'T1078', name: 'Valid Accounts', stage: 'INITIAL_ACCESS' },
  { id: 'T1110', name: 'Brute Force', stage: 'INITIAL_ACCESS' },
  { id: 'T1078.001', name: 'Default Accounts', stage: 'INITIAL_ACCESS' },
  { id: 'T1190', name: 'Exploit Public-Facing Application', stage: 'INITIAL_ACCESS' },
  { id: 'T1566', name: 'Phishing', stage: 'INITIAL_ACCESS' },
  { id: 'T1059', name: 'Command and Scripting Interpreter', stage: 'EXECUTION' },
  { id: 'T1204', name: 'User Execution', stage: 'EXECUTION' },
  { id: 'T1053', name: 'Scheduled Task/Job', stage: 'PERSISTENCE' },
  { id: 'T1547', name: 'Boot or Logon Autostart Execution', stage: 'PERSISTENCE' },
  { id: 'T1136', name: 'Create Account', stage: 'PERSISTENCE' },
  { id: 'T1548', name: 'Abuse Elevation Control Mechanism', stage: 'PRIVILEGE_ESCALATION' },
  { id: 'T1068', name: 'Exploitation for Privilege Escalation', stage: 'PRIVILEGE_ESCALATION' },
  { id: 'T1543', name: 'Create or Modify System Process', stage: 'PERSISTENCE' },
  { id: 'T1562', name: 'Impair Defenses', stage: 'DEFENSE_EVASION' },
  { id: 'T1070', name: 'Indicator Removal on Host', stage: 'DEFENSE_EVASION' },
  { id: 'T1620', name: 'Reflective Code Loading', stage: 'DEFENSE_EVASION' },
  { id: 'T1555', name: 'Credentials from Password Stores', stage: 'CREDENTIAL_ACCESS' },
  { id: 'T1621', name: 'Multi-Factor Authentication Request Generation', stage: 'CREDENTIAL_ACCESS' },
  { id: 'T1558', name: 'Steal or Forge Kerberos Tickets', stage: 'CREDENTIAL_ACCESS' },
  { id: 'T1087', name: 'Account Discovery', stage: 'DISCOVERY' },
  { id: 'T1018', name: 'Remote System Discovery', stage: 'DISCOVERY' },
  { id: 'T1083', name: 'File and Directory Discovery', stage: 'DISCOVERY' },
  { id: 'T1021', name: 'Remote Services', stage: 'LATERAL_MOVEMENT' },
  { id: 'T1090', name: 'Proxy', stage: 'LATERAL_MOVEMENT' },
  { id: 'T1572', name: 'Protocol Tunneling', stage: 'LATERAL_MOVEMENT' },
  { id: 'T1005', name: 'Data from Local System', stage: 'COLLECTION' },
  { id: 'T1003', name: 'OS Credential Dumping', stage: 'CREDENTIAL_ACCESS' },
  { id: 'T1071', name: 'Application Layer Protocol', stage: 'COMMAND_AND_CONTROL' },
  { id: 'T1105', name: 'Ingress Tool Transfer', stage: 'COMMAND_AND_CONTROL' },
  { id: 'T1041', name: 'Exfiltration Over C2 Channel', stage: 'EXFILTRATION' },
  { id: 'T1567', name: 'Exfiltration Over Web Service', stage: 'EXFILTRATION' },
  { id: 'T1486', name: 'Data Encrypted for Impact', stage: 'IMPACT' },
  { id: 'T1490', name: 'Inhibit System Recovery', stage: 'IMPACT' },
  { id: 'T1036', name: 'Masquerading', stage: 'DEFENSE_EVASION' },
];

export function techniqueById(id: string): MitreTechnique | undefined {
  const normalized = id.toUpperCase();
  return MITRE_TECHNIQUES.find((t) => t.id.toUpperCase() === normalized);
}

export function techniquesByStage(stage: AttackStage): MitreTechnique[] {
  return MITRE_TECHNIQUES.filter((t) => t.stage === stage);
}
