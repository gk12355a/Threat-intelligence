export interface RunResult {
  changes: number;
  lastInsertRowid: number;
}

export interface DbClient {
  readonly driver: string;
  exec(sql: string): void;
  get<T = Record<string, unknown>>(sql: string, params?: unknown[]): T | undefined;
  all<T = Record<string, unknown>>(sql: string, params?: unknown[]): T[];
  run(sql: string, params?: unknown[]): RunResult;
  transaction<T>(fn: () => T): T;
  close(): void;
}
