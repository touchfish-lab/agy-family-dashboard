import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync, type SQLInputValue, type StatementSync } from 'node:sqlite';
import type { SqlDriver, SqlStatement } from '@agyfd/server-core';

// `DatabaseSync.prepare` recompiles the SQL on every call; /sync issues hundreds of identical
// upserts. Cache compiled statements in a bounded LRU keyed by normalized SQL text.
const MAX_CACHED_STATEMENTS = 128;

export class NodeSqliteDriver implements SqlDriver {
  private readonly db: DatabaseSync;
  private readonly statementCache = new Map<string, StatementSync>();

  private prepare(sql: string): StatementSync {
    const key = sql.trim();
    const cached = this.statementCache.get(key);
    if (cached) {
      this.statementCache.delete(key);
      this.statementCache.set(key, cached);
      return cached;
    }
    const stmt = this.db.prepare(sql);
    this.statementCache.set(key, stmt);
    if (this.statementCache.size > MAX_CACHED_STATEMENTS) {
      const oldest = this.statementCache.keys().next().value;
      if (oldest !== undefined) this.statementCache.delete(oldest);
    }
    return stmt;
  }

  constructor(dbPath: string) {
    if (dbPath !== ':memory:') {
      mkdirSync(dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL; PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
  }

  async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
    const stmt = this.prepare(sql);
    return stmt.all(...(params as SQLInputValue[])) as T[];
  }

  async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    const stmt = this.prepare(sql);
    const row = stmt.get(...(params as SQLInputValue[])) as T | undefined;
    return row ?? null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    const stmt = this.prepare(sql);
    const res = stmt.run(...(params as SQLInputValue[]));
    return { changes: Number(res.changes ?? 0) };
  }

  async batch(statements: SqlStatement[]): Promise<void> {
    if (statements.length === 0) return;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const s of statements) {
        const stmt = this.prepare(s.sql);
        stmt.run(...((s.params ?? []) as SQLInputValue[]));
      }
      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  close(): void {
    this.statementCache.clear();
    this.db.close();
  }
}
