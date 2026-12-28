export interface RunResult {
  changes: number;
  lastInsertRowid: number;
}

export interface QueryExecutor {
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): T | undefined;
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): T[];
  run(sql: string, params?: unknown[]): RunResult;
}

export interface TransactionRunner {
  transaction<T>(fn: () => T): T;
}

export interface SchemaExecutor {
  exec(sql: string): void;
}

export interface QueryObservable {
  getQueryCount(): number;
  resetQueryCount(): void;
}

export interface DbClient
  extends QueryExecutor,
    TransactionRunner,
    SchemaExecutor,
    QueryObservable {
  readonly driver: string;
  close(): void;
}
