import { RunResult } from '../../db/types';

export type DbDialect = 'sqlite' | 'postgres';

export interface HealthPingResult {
  ok: boolean;
  latencyMs: number;
  detail?: string;
}

export interface AsyncQueryExecutor {
  readonly dialect: DbDialect;
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | undefined>;
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  run(sql: string, params?: unknown[]): Promise<RunResult>;
}

export interface AsyncTransactionRunner {
  transaction<T>(fn: (tx: AsyncQueryExecutor) => Promise<T>): Promise<T>;
}

export interface AsyncHealthCheckable {
  ping(): Promise<HealthPingResult>;
}

export interface AsyncSchemaExecutor {
  exec(sql: string): Promise<void>;
}

export interface AsyncQueryObservable {
  getQueryCount(): number;
  resetQueryCount(): void;
}

export interface AsyncDbClient
  extends AsyncQueryExecutor,
    AsyncTransactionRunner,
    AsyncHealthCheckable,
    AsyncSchemaExecutor,
    AsyncQueryObservable {
  readonly driver: string;
  readonly dialect: DbDialect;
  runMigrations?(): Promise<void>;
  close(): Promise<void>;
}

export function toBool(value: unknown): boolean {
  return value === true || value === 1 || value === '1' || value === 't' || value === 'true';
}

export function toIsoString(value: unknown, fallback = ''): string {
  if (value instanceof Date) return value.toISOString();
  if (typeof value === 'string') return value;
  if (value === null || value === undefined) return fallback;
  return String(value);
}

export function toIsoStringOrNull(value: unknown): string | null {
  if (value === null || value === undefined) return null;
  if (value instanceof Date) return value.toISOString();
  return String(value);
}

export function toNumberOrNull(value: unknown): number | null {
  if (value === null || value === undefined || value === '') return null;
  const n = Number(value);
  return Number.isFinite(n) ? n : null;
}

export function safeParseJson<T>(raw: unknown, fallback: T): T {
  if (raw === null || raw === undefined) return fallback;
  if (typeof raw === 'object') return raw as T;
  if (typeof raw !== 'string') return fallback;
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}
