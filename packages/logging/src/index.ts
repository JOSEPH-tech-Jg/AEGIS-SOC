import { getConfig } from '@aegis/config';

export type LogLevel = 'debug' | 'info' | 'warn' | 'error';

const LEVEL_ORDER: Record<LogLevel, number> = { debug: 0, info: 1, warn: 2, error: 3 };

interface LoggerOpts {
  name: string;
  level?: LogLevel;
  json?: boolean;
}

/**
 * Structured, redaction-aware logger.
 * `redact` fields are masked before output so secrets never reach logs.
 */
export class Logger {
  private readonly name: string;
  private readonly level: LogLevel;
  private readonly json: boolean;
  private static redactKeys = new Set(['password', 'passwordHash', 'secret', 'token', 'authorization', 'apiKey', 'api_key', 'jwt', 'cookie']);

  constructor(opts: LoggerOpts | string) {
    const o = typeof opts === 'string' ? { name: opts } : opts;
    const cfg = getConfig();
    this.name = o.name;
    this.level = o.level ?? cfg.logLevel;
    this.json = o.json ?? cfg.logJson;
  }

  static redact(o: unknown, depth = 0): unknown {
    if (depth > 4) return '[deep]';
    if (Array.isArray(o)) return o.map((x) => Logger.redact(x, depth + 1));
    if (o && typeof o === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
        if (Logger.redactKeys.has(k.toLowerCase())) out[k] = '***REDACTED***';
        else out[k] = Logger.redact(v, depth + 1);
      }
      return out;
    }
    return o;
  }

  private emit(level: LogLevel, msg: string, fields?: Record<string, unknown>): void {
    if (LEVEL_ORDER[level] < LEVEL_ORDER[this.level]) return;
    const safe = fields ? (Logger.redact(fields) as Record<string, unknown>) : {};
    const entry = { ts: new Date().toISOString(), level, logger: this.name, msg, ...safe };
    if (this.json) {
      process.stdout.write(JSON.stringify(entry) + '\n');
    } else {
      const prefix = `[${entry.ts}] ${level.toUpperCase().padEnd(5)} ${this.name}:`;
      const extra = Object.keys(safe).length ? ` ${JSON.stringify(safe)}` : '';
      process.stdout.write(`${prefix} ${msg}${extra}\n`);
    }
  }

  debug(msg: string, fields?: Record<string, unknown>): void {
    this.emit('debug', msg, fields);
  }
  info(msg: string, fields?: Record<string, unknown>): void {
    this.emit('info', msg, fields);
  }
  warn(msg: string, fields?: Record<string, unknown>): void {
    this.emit('warn', msg, fields);
  }
  error(msg: string, fields?: Record<string, unknown>): void {
    this.emit('error', msg, fields);
  }

  child(name: string): Logger {
    return new Logger({ name: `${this.name}.${name}`, level: this.level, json: this.json });
  }
}

export function createLogger(name: string): Logger {
  return new Logger(name);
}
