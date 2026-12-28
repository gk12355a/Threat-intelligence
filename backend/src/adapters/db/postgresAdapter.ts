import fs from 'node:fs';
import path from 'node:path';
import { Pool, PoolConfig } from 'pg';
import { RunResult } from '../../db/types';
import {
  appendReturningId,
  shouldAppendReturningId,
  translateSqlToPostgres,
} from './sqlTranslator';
import { AsyncDbClient, AsyncQueryExecutor, HealthPingResult } from './types';

export interface PostgresQueryResult {
  rows: Record<string, any>[];
  rowCount: number | null;
}

export interface PostgresClientLike {
  query(text: string, values?: unknown[]): Promise<PostgresQueryResult>;
  release(): void;
}

export interface PostgresPoolLike {
  query(text: string, values?: unknown[]): Promise<PostgresQueryResult>;
  connect(): Promise<PostgresClientLike>;
  end(): Promise<void>;
}

export interface PostgresAdapterOptions {
  connectionString?: string;
  host?: string;
  port?: number;
  database?: string;
  user?: string;
  password?: string;
  ssl?: boolean;
  max?: number;
  pool?: PostgresPoolLike;
  migrationsDir?: string;
}

function normalizePgParams(params?: unknown[]): unknown[] {
  if (!params) return [];
  return params.map((p) => {
    if (p === undefined) return null;
    if (p instanceof Date) return p.toISOString();
    return p;
  });
}

function resolveMigrationPath(filename: string, customDir?: string): string {
  const candidates = [
    customDir ? path.resolve(customDir, filename) : '',
    path.resolve(process.cwd(), '../db/postgres', filename),
    path.resolve(process.cwd(), 'db/postgres', filename),
    path.resolve(__dirname, '../../../../db/postgres', filename),
  ].filter(Boolean);

  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }
  throw new Error(
    `Không tìm thấy file migration PostgreSQL "${filename}". Đã kiểm tra: ${candidates.join(', ')}`
  );
}

export class PostgresDbAdapter implements AsyncDbClient {
  public readonly driver = 'postgres (pg)';
  public readonly dialect = 'postgres' as const;
  private readonly pool: PostgresPoolLike;
  private readonly migrationsDir?: string;
  private queryCount = 0;

  constructor(options: PostgresAdapterOptions) {
    this.migrationsDir = options.migrationsDir;
    if (options.pool) {
      this.pool = options.pool;
      return;
    }

    const poolConfig: PoolConfig = options.connectionString
      ? {
          connectionString: options.connectionString,
          max: options.max ?? 10,
          idleTimeoutMillis: 30_000,
          connectionTimeoutMillis: 10_000,
        }
      : {
          host: options.host,
          port: options.port ?? 5432,
          database: options.database,
          user: options.user,
          password: options.password,
          max: options.max ?? 10,
          idleTimeoutMillis: 30_000,
          connectionTimeoutMillis: 10_000,
        };

    if (options.ssl) {
      poolConfig.ssl = { rejectUnauthorized: false };
    }

    this.pool = new Pool(poolConfig) as unknown as PostgresPoolLike;
  }

  getQueryCount(): number {
    return this.queryCount;
  }

  resetQueryCount(): void {
    this.queryCount = 0;
  }

  private async execOn(
    target: Pick<PostgresPoolLike, 'query'>,
    sql: string
  ): Promise<void> {
    await target.query(sql);
  }

  private async getOn<T>(
    target: Pick<PostgresPoolLike, 'query'>,
    sql: string,
    params?: unknown[]
  ): Promise<T | undefined> {
    this.queryCount += 1;
    const pgSql = translateSqlToPostgres(sql);
    const res = await target.query(pgSql, normalizePgParams(params));
    return res.rows[0] as T | undefined;
  }

  private async allOn<T>(
    target: Pick<PostgresPoolLike, 'query'>,
    sql: string,
    params?: unknown[]
  ): Promise<T[]> {
    this.queryCount += 1;
    const pgSql = translateSqlToPostgres(sql);
    const res = await target.query(pgSql, normalizePgParams(params));
    return res.rows as T[];
  }

  private async runOn(
    target: Pick<PostgresPoolLike, 'query'>,
    sql: string,
    params?: unknown[]
  ): Promise<RunResult> {
    this.queryCount += 1;
    let pgSql = translateSqlToPostgres(sql);
    const wantsReturningId = shouldAppendReturningId(pgSql);
    if (wantsReturningId) {
      pgSql = appendReturningId(pgSql);
    }
    const res = await target.query(pgSql, normalizePgParams(params));
    const insertedId =
      wantsReturningId && res.rows[0]?.id !== undefined && res.rows[0]?.id !== null
        ? Number(res.rows[0].id)
        : 0;
    return {
      changes: Number(res.rowCount ?? 0),
      lastInsertRowid: Number.isFinite(insertedId) ? insertedId : 0,
    };
  }

  async exec(sql: string): Promise<void> {
    await this.execOn(this.pool, sql);
  }

  async get<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | undefined> {
    return this.getOn<T>(this.pool, sql, params);
  }

  async all<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]> {
    return this.allOn<T>(this.pool, sql, params);
  }

  async run(sql: string, params?: unknown[]): Promise<RunResult> {
    return this.runOn(this.pool, sql, params);
  }

  async transaction<T>(fn: (tx: AsyncQueryExecutor) => Promise<T>): Promise<T> {
    const client = await this.pool.connect();
    const txExecutor: AsyncQueryExecutor = {
      dialect: 'postgres',
      get: <R = Record<string, unknown>>(sql: string, params?: unknown[]) =>
        this.getOn<R>(client, sql, params),
      all: <R = Record<string, unknown>>(sql: string, params?: unknown[]) =>
        this.allOn<R>(client, sql, params),
      run: (sql: string, params?: unknown[]) => this.runOn(client, sql, params),
    };

    try {
      await client.query('BEGIN');
      const result = await fn(txExecutor);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // ignore rollback errors to preserve original failure
      }
      throw err;
    } finally {
      client.release();
    }
  }

  async runMigrations(): Promise<void> {
    const files = ['V1__init.sql', 'V3__indexes_perf.sql', 'V2__seed_lab.sql'];
    for (const file of files) {
      const fullPath = resolveMigrationPath(file, this.migrationsDir);
      const sql = fs.readFileSync(fullPath, 'utf8');
      await this.exec(sql);
    }
  }

  async ping(): Promise<HealthPingResult> {
    const start = Date.now();
    try {
      await this.pool.query('SELECT 1 AS ok');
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
    await this.pool.end();
  }
}
