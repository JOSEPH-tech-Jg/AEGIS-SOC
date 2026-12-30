import type { EventSeverity, UUID } from './common.js';

/**
 * Universal Event Model — the canonical AEGIS security telemetry schema.
 *
 * Every source of telemetry (endpoint, network, identity, cloud, container,
 * application, security product) is normalized into this shape. The raw
 * evidence is ALWAYS preserved alongside the normalized form — never destroyed.
 */
export interface UniversalEvent {
  id: UUID;
  timestamp: ISO8601;
  tenantId: UUID;
  source: string; // connector/collector name, e.g. "edr:windows-defender"
  sourceType: string; // endpoint | network | identity | cloud | container | application | security_product | simulator
  eventType: string; // e.g. authentication.login.failed
  severity: EventSeverity;

  actor?: EntityRef;
  sourceEntity?: EntityRef;
  destinationEntity?: EntityRef;
  user?: UserRef;
  process?: ProcessRef;
  network?: NetworkRef;
  device?: DeviceRef;
  application?: ApplicationRef;
  cloud?: CloudRef;
  authentication?: AuthenticationRef;
  file?: FileRef;
  indicators?: string[]; // matched indicator values
  tags?: string[];

  /** Original evidence received from the source, never mutated. */
  rawEvent: Record<string, unknown>;
  /** Normalized view produced by the pipeline. */
  normalizedEvent: Record<string, unknown>;
  /** Enrichment results (threat intel, geoip, asset lookup...). */
  enrichment?: Record<string, unknown>;
  confidence?: number; // 0..1
  dedupeKey?: string;
}

export type ISO8601 = string;

export interface EntityRef {
  type: string; // USER, DEVICE, PROCESS, IP, DOMAIN, ...
  value: string;
  id?: string;
  displayName?: string;
}

export interface UserRef {
  id?: string;
  name?: string;
  domain?: string;
  email?: string;
  privileged?: boolean;
  isServiceAccount?: boolean;
}

export interface ProcessRef {
  pid?: number;
  parentPid?: number;
  name?: string;
  path?: string;
  commandLine?: string;
  integrityLevel?: string;
  user?: string;
  hash?: string;
}

export interface NetworkRef {
  srcIp?: string;
  srcPort?: number;
  dstIp?: string;
  dstPort?: number;
  protocol?: string;
  direction?: 'inbound' | 'outbound' | 'lateral' | 'internal' | 'unknown';
  dnsQuery?: string;
  dnsAnswer?: string[];
  http?: { method?: string; url?: string; userAgent?: string; statusCode?: number };
  tls?: { sni?: string; ja3?: string; jarm?: string; certificate?: string };
}

export interface DeviceRef {
  hostname?: string;
  os?: string;
  osVersion?: string;
  architecture?: string;
  ip?: string;
  mac?: string;
  serial?: string;
  isVirtual?: boolean;
  assetId?: string;
}

export interface ApplicationRef {
  name?: string;
  version?: string;
  service?: string;
  namespace?: string;
  component?: string;
}

export interface CloudRef {
  provider?: 'aws' | 'azure' | 'gcp' | 'other';
  accountId?: string;
  region?: string;
  resourceType?: string;
  resourceId?: string;
  eventName?: string;
  principal?: string;
  action?: string;
}

export interface AuthenticationRef {
  type?: string; // password, mfa, sso, certificate, api_key, biometric...
  result?: 'success' | 'failure' | 'mfa_failure' | 'mfa_success' | 'lockout' | 'denied';
  failureReason?: string;
  method?: string;
  factor?: 'password' | 'totp' | 'push' | 'sms' | 'webauthn' | 'none';
  source?: string; // the authenticator service
}

export interface FileRef {
  name?: string;
  path?: string;
  extension?: string;
  size?: number;
  hashSha256?: string;
  hashMd5?: string;
  created?: ISO8601;
  modified?: ISO8601;
  accessed?: ISO8601;
  attributes?: string[];
}

/** A normalized, validated, pipeline-ready event (pre-persistence). */
export type NormalizedEvent = UniversalEvent;

/** Events in the ingestion queue before normalization. */
export type RawIngestPayload = {
  tenantId?: UUID;
  source: string;
  sourceType: string;
  eventType?: string;
  timestamp?: ISO8601 | number;
  severity?: EventSeverity;
  [key: string]: unknown;
};
