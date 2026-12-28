import { SqliteDbClient } from '../../db/sqlite';
import { RunResult } from '../../db/types';
import { AsyncDbClient, AsyncQueryExecutor, HealthPingResult } from './types';

export class SqliteAsyncAdapter implements AsyncDbClient {
  public readonly dialect = 'sqlite' as const;
  public readonly driver: string;

  constructor(private readonly syncDb: SqliteDbClient) {
    this.driver = syncDb.driver;
  }

  getRawClient(): SqliteDbClient {
    return this.syncDb;
  }

  getQueryCount(): number {
    return this.syncDb.getQueryCount();
  }

  resetQueryCount(): void {
    this.syncDb.resetQueryCount();
  }

  async exec(sql: string): Promise<void> {
    this.syncDb.exec(sql);
  }

  async get<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | undefined> {
    return this.syncDb.get<T>(sql, params);
  }

  async all<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]> {
    return this.syncDb.all<T>(sql, params);
  }

  async run(sql: string, params?: unknown[]): Promise<RunResult> {
    return this.syncDb.run(sql, params);
  }

  async transaction<T>(fn: (tx: AsyncQueryExecutor) => Promise<T>): Promise<T> {
    this.syncDb.exec('BEGIN');
    const txExecutor: AsyncQueryExecutor = {
      dialect: 'sqlite',
      get: async <R = Record<string, unknown>>(sql: string, params?: unknown[]) =>
        this.syncDb.get<R>(sql, params),
      all: async <R = Record<string, unknown>>(sql: string, params?: unknown[]) =>
        this.syncDb.all<R>(sql, params),
      run: async (sql: string, params?: unknown[]) => this.syncDb.run(sql, params),
    };
    try {
      const result = await fn(txExecutor);
      this.syncDb.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.syncDb.exec('ROLLBACK');
      } catch {
        // ignore rollback failure
      }
      throw err;
    }
  }

  async ping(): Promise<HealthPingResult> {
    const start = Date.now();
    try {
      this.syncDb.get('SELECT 1 AS ok');
      return { ok: true, latencyMs: Math.max(0, Date.now() - start), detail: this.driver };
    } catch (err) {
      return {
        ok: false,
        latencyMs: Math.max(0, Date.now() - start),
        detail: err instanceof Error ? err.message : String(err),
      };
    }
  }

  async close(): Promise<void> {
    this.syncDb.close();
  }
}
