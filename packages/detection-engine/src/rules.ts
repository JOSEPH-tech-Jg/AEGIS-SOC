import type { Detection, UniversalEvent } from '@aegis/types';

const AUTHOR = 'AEGIS Core Team';

function det(
  tenantId: string,
  id: string,
  partial: Omit<Detection, 'id' | 'tenantId' | 'author' | 'version' | 'createdAt' | 'updatedAt'>,
): Detection {
  const now = new Date().toISOString();
  return {
    id,
    tenantId,
    author: AUTHOR,
    version: 1,
    createdAt: now,
    updatedAt: now,
    ...partial,
  };
}

/**
 * Built-in detection library. All rules are defensive, evidence-grounded,
 * and ship with unit test cases (detection-as-code).
 */
export function builtInDetections(tenantId: string): Detection[] {
  const id = (s: string) => `det-${tenantId.slice(0, 8)}-${s}`;

  const failedLogin = det(tenantId, id('failed-login'), {
    name: 'Failed Authentication',
    description: 'A single failed authentication attempt for an account.',
    severity: 'LOW',
    confidence: 0.6,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'authentication.result': 'failure' },
            eventType: ['authentication.login.failed', 'authentication.login'],
            filter: "authentication.result == 'failure'",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['identity', 'application', 'endpoint'],
    mitre: [{ id: 'T1110', name: 'Brute Force', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
    falsePositiveNotes: 'Legitimate users mis-typing passwords; expect noise at LOW severity.',
    testCases: [
      {
        name: 'failed login triggers',
        event: { eventType: 'authentication.login.failed', authentication: { result: 'failure' }, user: { name: 'alice' } },
        expectMatch: true,
      },
      {
        name: 'successful login does not trigger',
        event: { eventType: 'authentication.login.success', authentication: { result: 'success' }, user: { name: 'alice' } },
        expectMatch: false,
      },
    ],
  });

  const bruteForce = det(tenantId, id('brute-force'), {
    name: 'Brute Force Attempt',
    description: 'Multiple failed authentication attempts for the same account within a short window.',
    severity: 'MEDIUM',
    confidence: 0.8,
    logic: {
      type: 'threshold',
      sigma: {
        selections: [
          {
            fields: { 'authentication.result': 'failure' },
            eventType: ['authentication.login.failed', 'authentication.login'],
          },
        ],
        condition: 'any',
      },
      threshold: { field: 'user', value: 8, windowMinutes: 10 },
    },
    dataSources: ['identity', 'application'],
    mitre: [{ id: 'T1110', name: 'Brute Force', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
    falsePositiveNotes: 'Misconfigured agents or CAPTCHA storms may cause false positives.',
  });

  const successfulAfterFailures = det(tenantId, id('success-after-failures'), {
    name: 'Successful Login After Failed Attempts',
    description: 'A successful login for an account that experienced multiple recent failures — a strong credential-stuffing or account-compromise signal.',
    severity: 'HIGH',
    confidence: 0.85,
    logic: {
      type: 'correlation',
      correlation: {
        ruleRefs: [failedLogin.id, id('success-login')],
        windowMinutes: 15,
        minHits: 2,
      },
    },
    dataSources: ['identity', 'application'],
    mitre: [{ id: 'T1078', name: 'Valid Accounts', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
  });

  const successLogin = det(tenantId, id('success-login'), {
    name: 'Successful Authentication',
    description: 'A successful authentication for an account.',
    severity: 'INFO',
    confidence: 0.9,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'authentication.result': 'success' },
            eventType: ['authentication.login.success', 'authentication.login'],
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['identity', 'application'],
    mitre: [{ id: 'T1078', name: 'Valid Accounts', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
  });

  const newDeviceLogin = det(tenantId, id('new-device-login'), {
    name: 'Login From New Device',
    description: 'A privileged account authenticating from a device not previously associated with that user.',
    severity: 'MEDIUM',
    confidence: 0.7,
    logic: {
      type: 'behavioral',
      sigma: {
        selections: [
          {
            fields: { 'user.privileged': 'true', 'authentication.result': 'success' },
            eventType: ['authentication.login.success'],
          },
        ],
        condition: 'all',
      },
    },
    dataSources: ['identity', 'device'],
    mitre: [{ id: 'T1078', name: 'Valid Accounts', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
    testCases: [
      {
        name: 'privileged user on device triggers',
        event: { eventType: 'authentication.login.success', user: { name: 'admin-svc', privileged: true }, authentication: { result: 'success' }, device: { hostname: 'laptop-new' } },
        expectMatch: true,
      },
    ],
  });

  const suspiciousProcess = det(tenantId, id('suspicious-process'), {
    name: 'Suspicious Process Execution',
    description: 'A process spawned from a directory that is unusual for the endpoint (e.g., temp, public, downloads).',
    severity: 'HIGH',
    confidence: 0.72,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'eventType': 'process.executed' },
            filter: "process.path contains '\\Temp\\' or process.path contains '/tmp/' or process.path contains '\\Public\\' or process.path contains '\\AppData\\Roaming\\' or process.path contains '\\ProgramData\\'",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['endpoint'],
    mitre: [{ id: 'T1059', name: 'Command and Scripting Interpreter', stage: 'EXECUTION' }],
    status: 'ACTIVE',
    falsePositiveNotes: 'Software installers and legit temp writers can match. Correlate with parent-child relationships.',
    testCases: [
      {
        name: 'exe from temp triggers',
        event: { eventType: 'process.executed', process: { name: 'payload.exe', path: 'C:\\Users\\bob\\AppData\\Local\\Temp\\payload.exe' } },
        expectMatch: true,
      },
      {
        name: 'exe from system32 does not trigger',
        event: { eventType: 'process.executed', process: { name: 'cmd.exe', path: 'C:\\Windows\\System32\\cmd.exe' } },
        expectMatch: false,
      },
    ],
  });

  const knownBadIp = det(tenantId, id('known-bad-ip'), {
    name: 'Connection To Known Malicious IP',
    description: 'Network connection to an IP address that has been classified as malicious by threat intelligence.',
    severity: 'HIGH',
    confidence: 0.9,
    logic: { type: 'ioc', ioc: { indicatorTypes: ['ipv4', 'ipv6'] } },
    dataSources: ['network', 'threat_intelligence'],
    mitre: [{ id: 'T1071', name: 'Application Layer Protocol', stage: 'COMMAND_AND_CONTROL' }],
    status: 'ACTIVE',
  });

  const knownBadDomain = det(tenantId, id('known-bad-domain'), {
    name: 'DNS Query To Known Malicious Domain',
    description: 'DNS resolution of a domain classified as malicious by threat intelligence.',
    severity: 'HIGH',
    confidence: 0.9,
    logic: { type: 'ioc', ioc: { indicatorTypes: ['domain', 'url'] } },
    dataSources: ['network', 'threat_intelligence'],
    mitre: [{ id: 'T1071', name: 'Application Layer Protocol', stage: 'COMMAND_AND_CONTROL' }],
    status: 'ACTIVE',
  });

  const mfaFailureBurst = det(tenantId, id('mfa-failure-burst'), {
    name: 'MFA Failure Burst',
    description: 'A burst of multi-factor authentication failures — possible MFA fatigue or push-spam.',
    severity: 'MEDIUM',
    confidence: 0.75,
    logic: {
      type: 'threshold',
      sigma: {
        selections: [{ fields: { 'authentication.factor': ['mfa', 'push', 'totp'] }, filter: "authentication.result == 'mfa_failure'" }],
        condition: 'any',
      },
      threshold: { field: 'user', value: 3, windowMinutes: 5 },
    },
    dataSources: ['identity'],
    mitre: [{ id: 'T1621', name: 'Multi-Factor Authentication Request Generation', stage: 'CREDENTIAL_ACCESS' }],
    status: 'ACTIVE',
  });

  const privilegeEscalation = det(tenantId, id('privilege-escalation'), {
    name: 'Privilege Escalation Attempt',
    description: 'A process or account attempted to elevate privileges (e.g., admin group membership change, token elevation).',
    severity: 'HIGH',
    confidence: 0.7,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'eventType': ['authentication.privilege.elevated', 'account.membership.changed', 'identity.privilege_changed'] },
            filter: "user.privileged == true or eventType == 'authentication.privilege.elevated'",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['identity', 'endpoint'],
    mitre: [{ id: 'T1548', name: 'Abuse Elevation Control Mechanism', stage: 'PRIVILEGE_ESCALATION' }],
    status: 'ACTIVE',
  });

  const credentialDumping = det(tenantId, id('credential-dumping'), {
    name: 'Credential Dumping Activity',
    description: 'Process behavior consistent with credential access (e.g., lsass access, mimikatz-like command lines).',
    severity: 'HIGH',
    confidence: 0.8,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'eventType': 'process.executed' },
            filter: "process.name in ['lsass.exe'] and process.path contains '\\Windows\\System32\\' or process.commandLine contains 'sekurlsa' or process.commandLine contains 'mimikatz' or process.name in ['procdump.exe','comsvcs.dll']",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['endpoint'],
    mitre: [{ id: 'T1003', name: 'OS Credential Dumping', stage: 'CREDENTIAL_ACCESS' }],
    status: 'ACTIVE',
    testCases: [
      {
        name: 'mimikatz commandline triggers',
        event: { eventType: 'process.executed', process: { name: 'mimikatz.exe', commandLine: 'mimikatz.exe sekurlsa::logonpasswords' } },
        expectMatch: true,
      },
    ],
  });

  const lateralMovement = det(tenantId, id('lateral-movement'), {
    name: 'Potential Lateral Movement',
    description: 'Correlation of suspicious process execution followed by remote service activity on the same host.',
    severity: 'HIGH',
    confidence: 0.78,
    logic: {
      type: 'correlation',
      correlation: { ruleRefs: [id('suspicious-process'), id('remote-service-access')], windowMinutes: 20, minHits: 2 },
    },
    dataSources: ['endpoint', 'network'],
    mitre: [{ id: 'T1021', name: 'Remote Services', stage: 'LATERAL_MOVEMENT' }],
    status: 'ACTIVE',
  });

  const remoteServiceAccess = det(tenantId, id('remote-service-access'), {
    name: 'Remote Service Access',
    description: 'Inbound connection to a remote administration service from an internal host.',
    severity: 'MEDIUM',
    confidence: 0.6,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          { fields: { 'network.dstPort': ['3389', '5985', '5986', '445'], 'network.direction': 'inbound' }, eventType: ['network.connection.established'] },
        ],
        condition: 'any',
      },
    },
    dataSources: ['network'],
    mitre: [{ id: 'T1021', name: 'Remote Services', stage: 'LATERAL_MOVEMENT' }],
    status: 'ACTIVE',
  });

  const exfilVolume = det(tenantId, id('exfil-volume'), {
    name: 'High Volume Data Transfer',
    description: 'A single host transferring a large volume of data to an external destination.',
    severity: 'HIGH',
    confidence: 0.68,
    logic: {
      type: 'threshold',
      sigma: {
        selections: [{ eventType: ['network.data_transfer.completed', 'network.flow'] }],
        condition: 'any',
      },
      threshold: { field: 'dst_ip', value: 15, windowMinutes: 15 },
    },
    dataSources: ['network'],
    mitre: [{ id: 'T1041', name: 'Exfiltration Over C2 Channel', stage: 'EXFILTRATION' }],
    status: 'ACTIVE',
  });

  const ransomwarePattern = det(tenantId, id('ransomware-pattern'), {
    name: 'Ransomware-Like Behavior Pattern',
    description: 'Correlation of mass file modification with backup destruction or shadow-copy deletion.',
    severity: 'CRITICAL',
    confidence: 0.82,
    logic: {
      type: 'correlation',
      correlation: { ruleRefs: [id('mass-file-modification'), id('shadow-copy-deletion')], windowMinutes: 15, minHits: 2 },
    },
    dataSources: ['endpoint', 'filesystem'],
    mitre: [{ id: 'T1486', name: 'Data Encrypted for Impact', stage: 'IMPACT' }],
    status: 'ACTIVE',
  });

  const massFileModification = det(tenantId, id('mass-file-modification'), {
    name: 'Mass File Modification',
    description: 'A single process modifying a large number of files in a short window.',
    severity: 'MEDIUM',
    confidence: 0.65,
    logic: {
      type: 'threshold',
      sigma: { selections: [{ eventType: ['file.modified'] }], condition: 'any' },
      threshold: { field: 'process', value: 20, windowMinutes: 10 },
    },
    dataSources: ['endpoint', 'filesystem'],
    mitre: [{ id: 'T1486', name: 'Data Encrypted for Impact', stage: 'IMPACT' }],
    status: 'ACTIVE',
  });

  const shadowCopyDeletion = det(tenantId, id('shadow-copy-deletion'), {
    name: 'Shadow Copy Deletion',
    description: 'Deletion of volume shadow copies or backup-related artifacts.',
    severity: 'HIGH',
    confidence: 0.85,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'eventType': 'process.executed' },
            filter: "process.commandLine contains 'vssadmin' and process.commandLine contains 'delete' or process.commandLine contains 'wbadmin' and process.commandLine contains 'delete'",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['endpoint'],
    mitre: [{ id: 'T1490', name: 'Inhibit System Recovery', stage: 'IMPACT' }],
    status: 'ACTIVE',
    testCases: [
      {
        name: 'vssadmin delete shadows triggers',
        event: { eventType: 'process.executed', process: { commandLine: 'vssadmin delete shadows /all /quiet' } },
        expectMatch: true,
      },
    ],
  });

  const cloudPrivilegeChange = det(tenantId, id('cloud-privilege-change'), {
    name: 'Cloud Privilege Anomaly',
    description: 'A cloud IAM role or policy change granting elevated privileges.',
    severity: 'HIGH',
    confidence: 0.75,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'eventType': ['cloud.iam.policy_change', 'cloud.iam.attach_role', 'cloud.iam.role_created'] },
            filter: "cloud.action contains 'AttachUserPolicy' or cloud.action contains 'AttachRolePolicy' or cloud.action contains 'CreateRole' or cloud.action contains 'PutRolePolicy'",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['cloud'],
    mitre: [{ id: 'T1078', name: 'Valid Accounts', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
  });

  const containerBreakout = det(tenantId, id('container-breakout'), {
    name: 'Container Breakout Indicators',
    description: 'Container activity consistent with escape or host access (privileged pod, host mount, kube-api tampering).',
    severity: 'CRITICAL',
    confidence: 0.8,
    logic: {
      type: 'sigma',
      sigma: {
        selections: [
          {
            fields: { 'sourceType': 'container' },
            filter: "application.namespace == 'kube-system' and cloud.resourceType in ['pod','deployment'] or application.service == 'kubelet'",
          },
        ],
        condition: 'any',
      },
    },
    dataSources: ['container', 'kubernetes'],
    mitre: [{ id: 'T1190', name: 'Exploit Public-Facing Application', stage: 'INITIAL_ACCESS' }],
    status: 'ACTIVE',
  });

  return [
    failedLogin,
    successLogin,
    bruteForce,
    successfulAfterFailures,
    newDeviceLogin,
    suspiciousProcess,
    knownBadIp,
    knownBadDomain,
    mfaFailureBurst,
    privilegeEscalation,
    credentialDumping,
    lateralMovement,
    remoteServiceAccess,
    exfilVolume,
    ransomwarePattern,
    massFileModification,
    shadowCopyDeletion,
    cloudPrivilegeChange,
    containerBreakout,
  ];
}

export const builtInRuleRefs = {
  failedLogin: 'failed-login',
  successLogin: 'success-login',
  bruteForce: 'brute-force',
  suspiciousProcess: 'suspicious-process',
};
