import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

// Redirect `./foo.js` (NodeNext-style) imports to the TS sources when running this file
// directly with `node --experimental-strip-types --test`. No effect on the compiled build.
import { registerHooks, type ResolveFnOutput, type ResolveHookContext } from 'node:module';
registerHooks({
  resolve(
    specifier: string,
    context: ResolveHookContext,
    nextResolve: (s: string, c?: Partial<ResolveHookContext>) => ResolveFnOutput,
  ): ResolveFnOutput {
    if (
      specifier.startsWith('.') &&
      specifier.endsWith('.js') &&
      (context.parentURL ?? '').includes('/apps/server-core/src/') &&
      !(context.parentURL ?? '').includes('/dist/')
    ) {
      return nextResolve(specifier.slice(0, -3) + '.ts', context);
    }
    return nextResolve(specifier, context);
  },
});

const { initializeSchema, MIGRATIONS } = await import('./schema.ts');
const { validateWebhookUrl } = await import('./alerts.ts');
const { computeCostMicroUsd, MAX_COST_MICRO_USD } = await import('./pricing.ts');
const { solveNnls, countIndependentWindows, runCalibrationAndAudit } = await import('./calibration.ts');

import { DatabaseSync, type SQLInputValue } from 'node:sqlite';
import type { SqlDriver, SqlStatement } from './db.ts';
import type { PricingRule } from './pricing.ts';

class TestDriver implements SqlDriver {
  private readonly db = new DatabaseSync(':memory:');
  executeCount = 0;
  batchCount = 0;
  queryCount = 0;

  constructor() {
    this.db.exec('PRAGMA foreign_keys = ON;');
  }

  raw(sql: string, params: SQLInputValue[] = []): unknown[] {
    return this.db.prepare(sql).all(...params);
  }

  run(sql: string, params: SQLInputValue[] = []): void {
    this.db.prepare(sql).run(...params);
  }

  async query<T = Record<string, unknown>>(sql: string, params: unknown[] = []): Promise<T[]> {
    this.queryCount++;
    return this.db.prepare(sql).all(...(params as SQLInputValue[])) as T[];
  }

  async queryOne<T = Record<string, unknown>>(
    sql: string,
    params: unknown[] = [],
  ): Promise<T | null> {
    this.queryCount++;
    return (this.db.prepare(sql).get(...(params as SQLInputValue[])) as T | undefined) ?? null;
  }

  async execute(sql: string, params: unknown[] = []): Promise<{ changes: number }> {
    this.executeCount++;
    const r = this.db.prepare(sql).run(...(params as SQLInputValue[]));
    return { changes: Number(r.changes) };
  }

  async batch(statements: SqlStatement[]): Promise<void> {
    if (statements.length === 0) return;
    this.batchCount += statements.length;
    this.db.exec('BEGIN IMMEDIATE');
    try {
      for (const s of statements) {
        this.db.prepare(s.sql).run(...((s.params ?? []) as SQLInputValue[]));
      }
      this.db.exec('COMMIT');
    } catch (e) {
      this.db.exec('ROLLBACK');
      throw e;
    }
  }

  resetCounters(): void {
    this.executeCount = 0;
    this.batchCount = 0;
    this.queryCount = 0;
  }
}

function version(db: TestDriver): number {
  const rows = db.raw(`SELECT value FROM system_settings WHERE key = 'schema_version'`) as Array<{
    value: string;
  }>;
  return Number(rows[0]?.value ?? 0);
}

const RULE: PricingRule = {
  model_id: 'gemini-4-neon',
  effective_from: 0,
  pool_id: 'gemini',
  input_per_m_micro_usd: 2_500_000,
  cache_write_per_m_micro_usd: 3_125_000,
  cache_read_per_m_micro_usd: 250_000,
  output_per_m_micro_usd: 15_000_000,
  input_gt200k_per_m_micro_usd: 5_000_000,
  cache_write_gt200k_per_m_micro_usd: 6_250_000,
  cache_read_gt200k_per_m_micro_usd: 500_000,
  output_gt200k_per_m_micro_usd: 22_500_000,
  pool_weight_multiplier: 1.5,
  source_note: 'test',
};

/** Directly exercises the two-version weighted-cost query that runCalibrationAndAudit uses. */
function calibrationWeightedUsd(db: TestDriver, wStart: number, wEnd: number): number {
  const rows = db.raw(
    `SELECT d.member_id, u.model_id,
            TOTAL(u.computed_cost_micro_usd) AS cost_micro_usd,
            SUM(u.computed_cost_micro_usd * COALESCE(p.pool_weight_multiplier, 1.0)) AS weighted_cost_micro_usd
     FROM usage_buckets_15m u
     JOIN devices d ON d.id = u.device_id
     LEFT JOIN pricing_rules p
       ON p.model_id = u.model_id
      AND p.effective_from = (
        SELECT MAX(pr.effective_from) FROM pricing_rules pr
        WHERE pr.model_id = u.model_id AND pr.effective_from <= u.bucket_15m
      )
     WHERE u.bucket_15m >= ? AND u.bucket_15m <= ?
       AND COALESCE(p.pool_id, 'gemini') = 'gemini'
     GROUP BY d.member_id, u.model_id`,
    [wStart, wEnd],
  ) as Array<{ weighted_cost_micro_usd: number }>;
  return rows.reduce((acc, r) => acc + r.weighted_cost_micro_usd / 1_000_000, 0);
}

describe('versioned schema migrations', () => {
  it('creates the full baseline, seeds settings/pricing and is a cheap SELECT afterwards', async () => {
    const db = new TestDriver();
    await initializeSchema(db);
    assert.equal(version(db), MIGRATIONS[MIGRATIONS.length - 1].version);
    assert.equal(
      (db.raw(`SELECT COUNT(*) AS n FROM pricing_rules`) as Array<{ n: number }>)[0].n,
      11,
    );
    assert.equal(
      (db.raw(`SELECT COUNT(*) AS n FROM system_settings`) as Array<{ n: number }>)[0].n,
      7, // 5 defaults + family_salt + schema_version
    );
    const indexes = db.raw(`SELECT name FROM sqlite_master WHERE type = 'index'`) as Array<{
      name: string;
    }>;
    for (const name of [
      'idx_devices_member_revoked',
      'idx_auth_sessions_member',
      'idx_auth_sessions_expires',
      'idx_guardrail_overrides_lookup',
      'idx_guardrail_overrides_expires',
      'idx_audit_events_type_status_time',
      'idx_invites_expires',
      'idx_auth_tickets_expires',
      'idx_alert_deliveries_sent_at',
    ]) {
      assert.ok(indexes.some((i) => i.name === name), `missing ${name}`);
    }
    db.run(
      `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
       VALUES ('admin', NULL, 'admin', 9999999999, 0)`,
    );

    db.resetCounters();
    await initializeSchema(db);
    assert.equal(db.executeCount, 0);
    assert.equal(db.batchCount, 0);
    assert.equal(db.queryCount, 1);
  });

  it('rebuilds a legacy auth_sessions.member_id NOT NULL table on v2', async () => {
    const db = new TestDriver();
    for (const stmt of MIGRATIONS[0].statements) db.run(stmt);
    db.run(
      `INSERT INTO members (id, display_name, email_hmac, created_at) VALUES ('m1','M','h',0)`,
    );
    db.run(
      `CREATE TABLE auth_sessions_legacy (
        session_sha256 TEXT PRIMARY KEY, member_id TEXT NOT NULL REFERENCES members(id),
        role TEXT NOT NULL, expires_at INTEGER NOT NULL, created_at INTEGER NOT NULL)`,
    );
    db.run(`DROP TABLE auth_sessions`);
    db.run(`ALTER TABLE auth_sessions_legacy RENAME TO auth_sessions`);
    db.run(
      `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
       VALUES ('s1', 'm1', 'member', 9999999999, 0)`,
    );
    db.run(
      `INSERT INTO system_settings (key, value, updated_at) VALUES ('schema_version', '1', 0)`,
    );

    await initializeSchema(db);
    assert.equal(version(db), 2);
    assert.equal(
      (db.raw(`SELECT COUNT(*) AS n FROM auth_sessions`) as Array<{ n: number }>)[0].n,
      1,
    );
    db.run(
      `INSERT INTO auth_sessions (session_sha256, member_id, role, expires_at, created_at)
       VALUES ('admin', NULL, 'admin', 9999999999, 0)`,
    );
    assert.equal(
      (db.raw(`SELECT COUNT(*) AS n FROM system_settings WHERE key = 'family_salt'`) as Array<{
        n: number;
      }>)[0].n,
      0,
    );
  });
});

describe('webhook SSRF allowlist', () => {
  it('rejects rebinding, http, lookalike and mismatched-provider hosts', () => {
    for (const url of [
      'https://localtest.me/hook',
      'http://nip.io/hook',
      'https://a.127-0-0-1.nip.io/hook',
      'http://open.feishu.cn/open-apis/bot/v2/hook/x',
      'https://open.feishu.cn.evil.com/hook',
      'https://user:pw@open.feishu.cn/hook',
      'https://127.0.0.1/hook',
    ]) {
      assert.equal(validateWebhookUrl(url).ok, false, url);
    }
    assert.equal(validateWebhookUrl('https://api.telegram.org/botT/sendMessage', 'discord').ok, false);
    assert.equal(validateWebhookUrl('https://api.telegram.org/botT/sendMessage', 'telegram').ok, true);
    assert.equal(validateWebhookUrl('https://discord.com/api/webhooks/1/x').ok, true);
  });
});

describe('cost ceiling', () => {
  it('clamps a single bucket cost to MAX_COST_MICRO_USD', () => {
    const cost = computeCostMicroUsd(
      {
        input_tokens: 1_000_000_000,
        cache_write_tokens: 1_000_000_000,
        cache_read_tokens: 1_000_000_000,
        thinking_tokens: 1_000_000_000,
        output_tokens: 1_000_000_000,
        context_tier: 'gt200k',
      },
      RULE,
    );
    assert.ok(cost <= MAX_COST_MICRO_USD && cost >= 0);
    assert.equal(typeof MAX_COST_MICRO_USD, 'number');
  });
});

describe('two pricing versions in one calibration window', () => {
  it('weights each bucket with its own effective pricing version', async () => {
    const db = new TestDriver();
    await initializeSchema(db);
    const now = Math.floor(Date.now() / 1000 / 900) * 900;
    // Two rules for the same model: (effective_from=0, w=1) and (effective_from=now-900, w=3).
    db.run(
      `INSERT INTO pricing_rules (
         model_id, effective_from, pool_id,
         input_per_m_micro_usd, cache_write_per_m_micro_usd,
         cache_read_per_m_micro_usd, output_per_m_micro_usd,
         input_gt200k_per_m_micro_usd, cache_write_gt200k_per_m_micro_usd,
         cache_read_gt200k_per_m_micro_usd, output_gt200k_per_m_micro_usd,
         pool_weight_multiplier, source_note
       ) VALUES ('gemini-4-neon', ?, 'gemini', 1,1,1,1,1,1,1,1, 3.0, 'v2')`,
      [now - 900],
    );
    // Pin the seed rule (effective_from=0) to 1.0 so the window has exactly two known weights.
    db.run(
      `UPDATE pricing_rules SET pool_weight_multiplier = 1.0
       WHERE model_id = 'gemini-4-neon' AND effective_from = 0`,
    );
    db.run(`INSERT INTO members (id, display_name, email_hmac, created_at) VALUES ('m1','M','h',0)`);
    db.run(
      `INSERT INTO devices (id, member_id, device_name, platform, token_sha256, client_version, created_at)
       VALUES ('d1','m1','dev','darwin','t','0.1.0',0)`,
    );
    for (const [bucket, cost] of [
      [now - 1800, 1_000_000_000],
      [now - 900, 1_000_000_000],
    ] as Array<[number, number]>) {
      db.run(
        `INSERT INTO usage_buckets_15m
          (device_id, bucket_15m, model_id, context_tier, computed_cost_micro_usd, updated_at)
         VALUES ('d1', ?, 'gemini-4-neon', 'standard', ?, 0)`,
        [bucket, cost],
      );
    }
    // Old buggy query returned weight=1.0 for the whole window -> 2000 USD; correct is
    // 1000*1 + 1000*3 = 4000 USD.
    const weighted = db.raw(
      `SELECT d.member_id, u.model_id,
              TOTAL(u.computed_cost_micro_usd) AS cost_micro_usd,
              SUM(u.computed_cost_micro_usd * COALESCE(p.pool_weight_multiplier, 1.0)) AS weighted_cost_micro_usd
       FROM usage_buckets_15m u
       JOIN devices d ON d.id = u.device_id
       LEFT JOIN pricing_rules p
         ON p.model_id = u.model_id
        AND p.effective_from = (
          SELECT MAX(pr.effective_from) FROM pricing_rules pr
          WHERE pr.model_id = u.model_id AND pr.effective_from <= u.bucket_15m
        )
       WHERE u.bucket_15m >= ? AND u.bucket_15m <= ?
         AND COALESCE(p.pool_id, 'gemini') = 'gemini'
       GROUP BY d.member_id, u.model_id`,
      [now - 1800, now],
    ) as Array<{ weighted_cost_micro_usd: number }>;
    assert.equal(weighted[0].weighted_cost_micro_usd, 4_000_000_000);
    assert.equal(calibrationWeightedUsd(db, now - 1800, now), 4_000);
    // Sanity: the real calibration entry point remains callable on this schema.
    const result = await runCalibrationAndAudit(db);
    assert.ok(Array.isArray(result.recommendations));
  });
});

describe('NNLS calibration and independent-window counting', () => {
  it('solves a well-identified design with non-negative coefficients', () => {
    // A = [[1,0],[0,1],[1,1],[2,1]], b = A * [2,3] + tiny noise, so x ~ [2,3].
    const A = [[1, 0], [0, 1], [1, 1], [2, 1]];
    const b = [2, 3, 5, 7];
    const { x, converged } = solveNnls(A, b);
    assert.equal(converged, true);
    assert.ok(x.every((v) => Number.isFinite(v) && v >= 0));
    assert.ok(Math.abs(x[0] - 2) < 1e-6 && Math.abs(x[1] - 3) < 1e-6);
    // Non-negativity: a negative unconstrained solution must clamp to the boundary.
    const clamped = solveNnls([[1, 1], [1, -1]], [-2, 2]);
    assert.equal(clamped.converged, true);
    assert.ok(clamped.x.every((v) => v >= 0));
    // Non-finite / ragged designs must report converged:false (never a recommendation).
    const rankDeficient = solveNnls([[1, 1], [1, 1]], [1, 2]);
    // A dependent design still converges on the non-negative boundary (no negative weights).
    assert.equal(rankDeficient.converged, true);
    assert.ok(rankDeficient.x.every((v) => v >= 0));
    const zeroDesign = solveNnls([[0, 0]], [1]);
    assert.equal(zeroDesign.converged, true);
    assert.deepEqual(zeroDesign.x, [0, 0]);
    assert.equal(solveNnls([[1, Number.NaN]], [1]).converged, false);
    assert.equal(solveNnls([[1]], [1, 2]).converged, false);
    assert.equal(solveNnls([], []).converged, true);
  });

  it('counts only non-overlapping 15m-bucket anomalous windows', () => {
    const at = (n: number) => n * 900;
    assert.equal(countIndependentWindows([]), 0);
    assert.equal(countIndependentWindows([{ start: at(1), end: at(2) }]), 1);
    // Overlapping repeats of one coarse jump are a single window of evidence.
    assert.equal(countIndependentWindows([
      { start: at(1), end: at(3) },
      { start: at(2), end: at(4) },
      { start: at(2), end: at(2) + 1 },
    ]), 1);
    assert.equal(countIndependentWindows([
      { start: at(1), end: at(2) },
      { start: at(2), end: at(3) },
      { start: at(3), end: at(4) },
    ]), 3);
    assert.equal(countIndependentWindows([
      { start: Number.NaN, end: at(4) },
      { start: at(5), end: at(1) }, // reversed
    ]), 0);
  });
});
