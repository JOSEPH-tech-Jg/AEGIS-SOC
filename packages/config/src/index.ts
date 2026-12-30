export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

export interface AegisConfig {
  nodeEnv: 'development' | 'test' | 'production' | 'staging';
  logLevel: LogLevel;
  logJson: boolean;

  orgName: string;
  orgSlug: string;

  api: { host: string; port: number; publicUrl: string; corsOrigin: string };
  web: { host: string; port: number };

  db: {
    driver: 'sqlite' | 'postgres';
    path: string;
    host: string;
    port: number;
    name: string;
    user: string;
    password: string;
  };

  redisUrl?: string;
  busDriver: 'memory' | 'redis' | 'kafka';

  s3?: { endpoint: string; bucket: string; accessKey: string; secretKey: string };

  jwt: { secret: string; issuer: string; expiresIn: string; cookieSecure: boolean };

  bootstrap: { email: string; password: string };
  collectorToken: string;

  ai: {
    provider: 'heuristic' | 'openai' | 'hybrid';
    model: string;
    openaiApiKey?: string;
    openaiBaseUrl: string;
    maxEvidencePerCall: number;
    enableAudit: boolean;
  };

  detection: { evaluationIntervalMs: number; maxEventsPerRule: number };

  worker: {
    pollIntervalMs: number;
    correlationWindowMinutes: number;
    riskIntervalMs: number;
  };

  simulation: { enabled: boolean; eventsPerSecond: number; scenario: string };

  otel?: string;

  notifications: { smtpHost?: string; smtpPort?: number; smtpUser?: string; smtpPass?: string; webhookUrl?: string };
}

const str = (v: string | undefined, d: string): string => (v === undefined || v === '' ? d : v);
const num = (v: string | undefined, d: number): number => {
  const n = Number(v);
  return Number.isFinite(n) ? n : d;
};
const bool = (v: string | undefined, d: boolean): boolean =>
  v === undefined ? d : ['1', 'true', 'yes', 'on'].includes(v.toLowerCase());
const oneOf = <T extends string>(v: string | undefined, d: T, allowed: readonly T[]): T => {
  if (v && (allowed as readonly string[]).includes(v)) return v as T;
  return d;
};

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AegisConfig {
  return {
    nodeEnv: oneOf(env.NODE_ENV, 'development', ['development', 'test', 'production', 'staging']),
    logLevel: oneOf(env.LOG_LEVEL, 'info', ['debug', 'info', 'warn', 'error']),
    logJson: bool(env.LOG_JSON, false),

    orgName: str(env.AEGIS_ORG_NAME, 'Acme Corporation'),
    orgSlug: str(env.AEGIS_ORG_SLUG, 'acme'),

    api: {
      host: str(env.API_HOST, '0.0.0.0'),
      port: num(env.API_PORT, 4000),
      publicUrl: str(env.API_PUBLIC_URL, 'http://localhost:4000'),
      corsOrigin: str(env.API_CORS_ORIGIN, 'http://localhost:5173'),
    },
    web: { host: str(env.WEB_HOST, '0.0.0.0'), port: num(env.WEB_PORT, 5173) },

    db: {
      driver: oneOf(env.DB_DRIVER, 'sqlite', ['sqlite', 'postgres']),
      path: str(env.DB_PATH, './data/aegis.db'),
      host: str(env.DB_HOST, 'localhost'),
      port: num(env.DB_PORT, 5432),
      name: str(env.DB_NAME, 'aegis'),
      user: str(env.DB_USER, 'aegis'),
      password: str(env.DB_PASSWORD, 'change-me'),
    },

    redisUrl: str(env.REDIS_URL, ''),
    busDriver: oneOf(env.BUS_DRIVER, 'memory', ['memory', 'redis', 'kafka']),

    s3: env.S3_ENDPOINT
      ? { endpoint: env.S3_ENDPOINT, bucket: str(env.S3_BUCKET, 'aegis-archive'), accessKey: str(env.S3_ACCESS_KEY, ''), secretKey: str(env.S3_SECRET_KEY, '') }
      : undefined,

    jwt: {
      secret: str(env.AEGIS_JWT_SECRET, 'insecure-dev-secret-change-me'),
      issuer: str(env.AEGIS_JWT_ISSUER, 'aegis-soc'),
      expiresIn: str(env.AEGIS_JWT_EXPIRES_IN, '8h'),
      cookieSecure: bool(env.AEGIS_SESSION_COOKIE_SECURE, false),
    },

    bootstrap: { email: str(env.AEGIS_BOOTSTRAP_EMAIL, 'admin@aegis.local'), password: str(env.AEGIS_BOOTSTRAP_PASSWORD, 'ChangeMe123!') },
    collectorToken: str(env.AEGIS_COLLECTOR_TOKEN, 'dev-collector-token-change-me'),

    ai: {
      provider: oneOf(env.AI_PROVIDER, 'hybrid', ['heuristic', 'openai', 'hybrid']),
      model: str(env.AI_MODEL, 'gpt-4o-mini'),
      openaiApiKey: env.AI_OPENAI_API_KEY || undefined,
      openaiBaseUrl: str(env.AI_OPENAI_BASE_URL, 'https://api.openai.com/v1'),
      maxEvidencePerCall: num(env.AI_MAX_EVIDENCE_PER_CALL, 40),
      enableAudit: bool(env.AI_ENABLE_AUDIT, true),
    },

    detection: {
      evaluationIntervalMs: num(env.DETECTION_EVALUATION_INTERVAL_MS, 2000),
      maxEventsPerRule: num(env.DETECTION_MAX_EVENTS_PER_RULE, 10000),
    },

    worker: {
      pollIntervalMs: num(env.WORKER_POLL_INTERVAL_MS, 1000),
      correlationWindowMinutes: num(env.WORKER_CORRELATION_WINDOW_MINUTES, 60),
      riskIntervalMs: num(env.WORKER_RISK_INTERVAL_MS, 1500),
    },

    simulation: {
      enabled: bool(env.AEGIS_SIMULATION_ENABLED, false),
      eventsPerSecond: num(env.AEGIS_SIMULATION_EVENTS_PER_SECOND, 5),
      scenario: str(env.AEGIS_SIMULATION_SCENARIO, 'brute-force'),
    },

    otel: str(env.OTEL_EXPORTER_OTLP_ENDPOINT, '') || undefined,

    notifications: {
      smtpHost: env.SMTP_HOST || undefined,
      smtpPort: num(env.SMTP_PORT, 587),
      smtpUser: env.SMTP_USER || undefined,
      smtpPass: env.SMTP_PASS || undefined,
      webhookUrl: env.NOTIFY_WEBHOOK_URL || undefined,
    },
  };
}

export let activeConfig: AegisConfig = loadConfig();

export function setConfig(cfg: AegisConfig): void {
  activeConfig = cfg;
}

export function getConfig(): AegisConfig {
  return activeConfig;
}

/** Validates that required secrets are not left at insecure defaults in non-dev environments. */
export function assertSafeConfig(cfg: AegisConfig = activeConfig): void {
  if (cfg.nodeEnv !== 'development' && cfg.jwt.secret === 'insecure-dev-secret-change-me') {
    throw new Error('AEGIS_JWT_SECRET must be set to a strong random secret in non-development environments.');
  }
  if (cfg.db.driver === 'postgres' && (cfg.db.password === '' || cfg.db.password === 'change-me') && cfg.nodeEnv === 'production') {
    throw new Error('DB_PASSWORD must be set to a strong password in production.');
  }
  if (cfg.bootstrap.password === 'ChangeMe123!' && cfg.nodeEnv === 'production') {
    throw new Error('AEGIS_BOOTSTRAP_PASSWORD must be changed in production.');
  }
}
