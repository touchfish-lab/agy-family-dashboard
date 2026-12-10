export interface SqlStatement {
  sql: string;
  params?: unknown[];
}

/**
 * Unified async SQL adapter implemented by both Cloudflare D1 and Node.js `node:sqlite`.
 */
export interface SqlDriver {
  query<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T[]>;
  queryOne<T = Record<string, unknown>>(sql: string, params?: unknown[]): Promise<T | null>;
  execute(sql: string, params?: unknown[]): Promise<{ changes: number }>;
  batch(statements: SqlStatement[]): Promise<void>;
  exec(sql: string): Promise<void>;
}
