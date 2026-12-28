import fs from 'node:fs';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { DbClient, RunResult } from './types';

function normalizeParams(params?: unknown[]): (string | number | bigint | Uint8Array | null)[] {
  if (!params) return [];
  return params.map((p) => {
    if (p === undefined || p === null) return null;
    if (typeof p === 'boolean') return p ? 1 : 0;
    if (p instanceof Date) return p.toISOString();
    if (
      typeof p === 'string' ||
      typeof p === 'number' ||
      typeof p === 'bigint' ||
      p instanceof Uint8Array
    ) {
      return p;
    }
    return JSON.stringify(p);
  });
}

export class SqliteDbClient implements DbClient {
  public readonly driver = 'sqlite (postgres-compatible schema)';
  private readonly db: DatabaseSync;
  private queryCount = 0;

  constructor(sqlitePath: string) {
    if (sqlitePath !== ':memory:') {
      const resolved = path.resolve(sqlitePath);
      fs.mkdirSync(path.dirname(resolved), { recursive: true });
      this.db = new DatabaseSync(resolved);
    } else {
      this.db = new DatabaseSync(':memory:');
    }
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
  }

  getQueryCount(): number {
    return this.queryCount;
  }

  resetQueryCount(): void {
    this.queryCount = 0;
  }

  exec(sql: string): void {
    this.db.exec(sql);
  }

  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): T | undefined {
    this.queryCount += 1;
    const stmt = this.db.prepare(sql);
    const row = stmt.get(...normalizeParams(params));
    return row as T | undefined;
  }

  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): T[] {
    this.queryCount += 1;
    const stmt = this.db.prepare(sql);
    const rows = stmt.all(...normalizeParams(params));
    return rows as T[];
  }

  run(sql: string, params?: unknown[]): RunResult {
    this.queryCount += 1;
    const stmt = this.db.prepare(sql);
    const result = stmt.run(...normalizeParams(params));
    return {
      changes: Number(result.changes ?? 0),
      lastInsertRowid: Number(result.lastInsertRowid ?? 0),
    };
  }

  transaction<T>(fn: () => T): T {
    this.db.exec('BEGIN');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback error
      }
      throw err;
    }
  }

  close(): void {
    this.db.close();
  }
}
