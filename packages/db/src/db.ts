import { DatabaseSync } from 'node:sqlite';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { randomUUID } from 'node:crypto';
import { getConfig } from '@aegis/config';
import { createLogger } from '@aegis/logging';
import type { UUID } from '@aegis/types';
import { DDL_SQLITE, SCHEMA_VERSION } from './schema.js';

const log = createLogger('db');

export type Row = Record<string, unknown>;
export type SqlParams = unknown[] | Record<string, unknown>;

/** Serialize a JS value for a TEXT/JSON column. */
export function j(v: unknown): string | null {
  if (v === undefined || v === null) return null;
  return JSON.stringify(v);
}

/** Deserialize a JSON TEXT column. */
export function unj<T>(v: unknown, fallback: T): T {
  if (v === null || v === undefined) return fallback;
  if (typeof v === 'string') {
    try {
      return JSON.parse(v) as T;
    } catch {
      return v as unknown as T;
    }
  }
  return v as T;
}

export interface Db {
  readonly driver: 'sqlite' | 'postgres';
  readonly raw: DatabaseSync | null;
  query<T extends Row = Row>(sql: string, params?: SqlParams): T[];
  get<T extends Row = Row>(sql: string, params?: SqlParams): T | undefined;
  run(sql: string, params?: SqlParams): { changes: number; lastInsertRowid: number | bigint };
  exec(sql: string): void;
  tx<T>(fn: () => T): T;
  close(): void;
  newId(): UUID;
  health(): { ok: boolean; detail?: string };
}

class SqliteDb implements Db {
  readonly driver = 'sqlite' as const;
  raw: DatabaseSync;

  constructor(path: string) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    this.raw = new DatabaseSync(path);
    this.raw.exec('PRAGMA journal_mode = WAL;');
    this.raw.exec('PRAGMA synchronous = NORMAL;');
    this.raw.exec('PRAGMA foreign_keys = ON;');
    this.migrate();
  }

  private migrate(): void {
    this.raw!.exec(DDL_SQLITE);
    const row = this.raw!.prepare('SELECT version FROM schema_version ORDER BY version DESC LIMIT 1').get() as
      | { version: number }
      | undefined;
    const current = row?.version ?? 0;
    if (current < SCHEMA_VERSION) {
      this.raw!.prepare('INSERT INTO schema_version(version, applied_at) VALUES (?, ?)').run(SCHEMA_VERSION, new Date().toISOString());
      log.info(`schema migrated to version ${SCHEMA_VERSION}`);
    }
  }

  query<T extends Row = Row>(sql: string, params?: SqlParams): T[] {
    const stmt = this.raw!.prepare(sql);
    return stmt.all(...(this.normParams(params) as never[])) as T[];
  }

  get<T extends Row = Row>(sql: string, params?: SqlParams): T | undefined {
    const stmt = this.raw!.prepare(sql);
    return stmt.get(...(this.normParams(params) as never[])) as T | undefined;
  }

  run(sql: string, params?: SqlParams): { changes: number; lastInsertRowid: number | bigint } {
    const stmt = this.raw!.prepare(sql);
    const r = stmt.run(...(this.normParams(params) as never[]));
    return { changes: Number(r.changes), lastInsertRowid: Number(r.lastInsertRowid) };
  }

  exec(sql: string): void {
    this.raw!.exec(sql);
  }

  tx<T>(fn: () => T): T {
    this.raw!.exec('BEGIN IMMEDIATE');
    try {
      const r = fn();
      this.raw!.exec('COMMIT');
      return r;
    } catch (e) {
      this.raw!.exec('ROLLBACK');
      throw e;
    }
  }

  close(): void {
    this.raw!.close();
  }

  newId(): UUID {
    return randomUUID();
  }

  health(): { ok: boolean; detail?: string } {
    try {
      this.raw!.prepare('SELECT 1').get();
      return { ok: true };
    } catch (e) {
      return { ok: false, detail: (e as Error).message };
    }
  }

  private normParams(params?: SqlParams): never[] {
    if (!params) return [];
    const arr = Array.isArray(params) ? params : Object.values(params);
    // node:sqlite rejects `undefined` bindings; coerce to NULL so optional
    // fields never break an insert/update.
    return arr.map((v) => (v === undefined ? null : v)) as never[];
  }
}

class PostgresDb implements Db {
  readonly driver = 'postgres' as const;
  raw: DatabaseSync | null = null;

  constructor() {
    throw new Error(
      'PostgreSQL driver not bundled in this build. Run via infrastructure/docker (aegis-db) and set DB_DRIVER=postgres. See docs/DATABASE.md.',
    );
  }

  query<T extends Row = Row>(): T[] {
    throw new Error('not available');
  }
  get<T extends Row = Row>(): T | undefined {
    throw new Error('not available');
  }
  run(): { changes: number; lastInsertRowid: number | bigint } {
    throw new Error('not available');
  }
  exec(): void {
    throw new Error('not available');
  }
  tx<T>(fn: () => T): T {
    return fn();
  }
  close(): void {}
  newId(): UUID {
    return randomUUID();
  }
  health(): { ok: boolean } {
    return { ok: false };
  }
}

let _instance: Db | undefined;

export function openDb(path?: string): Db {
  if (_instance) return _instance;
  const cfg = getConfig();
  if (cfg.db.driver === 'postgres') {
    _instance = new PostgresDb();
  } else {
    _instance = new SqliteDb(path ?? cfg.db.path);
  }
  return _instance;
}

export function getDb(): Db {
  if (!_instance) return openDb();
  return _instance;
}

export function closeDb(): void {
  _instance?.close();
  _instance = undefined;
}

/** Convenience: normalize a row of camelCase keys into the expected snake_case columns. */
export function camelToSnake(k: string): string {
  return k.replace(/[A-Z]/g, (m) => `_${m.toLowerCase()}`);
}
