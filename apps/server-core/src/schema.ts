import type { SqlDriver, SqlStatement } from './db.js';
import { randomTokenHex } from './crypto.js';
import { deriveGt200kRates } from './pricing.js';

export const SCHEMA_STATEMENTS: string[] = [
  `CREATE TABLE IF NOT EXISTS system_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS members (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    email_hmac TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL DEFAULT 'member',
    fair_share_pct REAL NOT NULL DEFAULT 16.67,
    hard_cap_pct REAL NOT NULL DEFAULT 30.0,
    max_devices INTEGER NOT NULL DEFAULT 6,
    status TEXT NOT NULL DEFAULT 'active',
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS devices (
    id TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES members(id),
    device_name TEXT NOT NULL,
    platform TEXT NOT NULL,
    token_sha256 TEXT NOT NULL UNIQUE,
    client_version TEXT NOT NULL,
    account_mode TEXT NOT NULL DEFAULT 'family',
    account_confidence TEXT NOT NULL DEFAULT 'unknown',
    hooks_active INTEGER NOT NULL DEFAULT 0,
    quota_anchor_enabled INTEGER NOT NULL DEFAULT 1,
    parse_error_count INTEGER NOT NULL DEFAULT 0,
    zero_token_turns INTEGER NOT NULL DEFAULT 0,
    pending_command TEXT,
    last_heartbeat_at INTEGER,
    last_sync_at INTEGER,
    revoked_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS invites (
    code_sha256 TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES members(id),
    created_by TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_tickets (
    ticket_sha256 TEXT PRIMARY KEY,
    member_id TEXT NOT NULL REFERENCES members(id),
    role TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at INTEGER,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS auth_sessions (
    session_sha256 TEXT PRIMARY KEY,
    member_id TEXT REFERENCES members(id),
    role TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS device_heartbeats (
    device_id TEXT NOT NULL REFERENCES devices(id),
    bucket_15m INTEGER NOT NULL,
    member_id TEXT NOT NULL REFERENCES members(id),
    PRIMARY KEY (device_id, bucket_15m)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_heartbeats_bucket ON device_heartbeats(bucket_15m)`,
  `CREATE TABLE IF NOT EXISTS calibration_recommendations (
    model_id TEXT PRIMARY KEY,
    pool_id TEXT NOT NULL,
    current_multiplier REAL NOT NULL,
    suggested_multiplier REAL NOT NULL,
    sample_count INTEGER NOT NULL,
    estimated_pool_usd INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS usage_buckets_15m (
    device_id TEXT NOT NULL REFERENCES devices(id),
    bucket_15m INTEGER NOT NULL,
    model_id TEXT NOT NULL,
    context_tier TEXT NOT NULL DEFAULT 'standard',
    turn_count INTEGER NOT NULL DEFAULT 0,
    input_tokens INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens INTEGER NOT NULL DEFAULT 0,
    thinking_tokens INTEGER NOT NULL DEFAULT 0,
    output_tokens INTEGER NOT NULL DEFAULT 0,
    computed_cost_micro_usd INTEGER NOT NULL DEFAULT 0,
    pricing_status TEXT NOT NULL DEFAULT 'priced',
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, bucket_15m, model_id, context_tier)
  )`,
  `CREATE INDEX IF NOT EXISTS idx_usage_15m_time ON usage_buckets_15m(bucket_15m)`,
  `CREATE INDEX IF NOT EXISTS idx_usage_15m_pricing ON usage_buckets_15m(pricing_status, model_id)`,
  `CREATE TABLE IF NOT EXISTS session_odometers (
    device_id TEXT NOT NULL REFERENCES devices(id),
    session_hmac TEXT NOT NULL,
    max_step_count INTEGER NOT NULL,
    max_total_tokens INTEGER NOT NULL,
    active_on_disk INTEGER NOT NULL DEFAULT 1,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (device_id, session_hmac)
  )`,
  `CREATE TABLE IF NOT EXISTS quota_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at INTEGER NOT NULL,
    source_device_id TEXT NOT NULL REFERENCES devices(id),
    pool_id TEXT NOT NULL,
    remaining_fraction REAL NOT NULL,
    reset_at INTEGER,
    is_disabled INTEGER NOT NULL DEFAULT 0,
    is_outlier INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'unknown'
  )`,
  `CREATE INDEX IF NOT EXISTS idx_quota_pool_time ON quota_snapshots(pool_id, captured_at)`,
  `CREATE TABLE IF NOT EXISTS pricing_rules (
    model_id TEXT NOT NULL,
    effective_from INTEGER NOT NULL,
    pool_id TEXT NOT NULL,
    input_per_m_micro_usd INTEGER NOT NULL,
    cache_write_per_m_micro_usd INTEGER NOT NULL,
    cache_read_per_m_micro_usd INTEGER NOT NULL,
    output_per_m_micro_usd INTEGER NOT NULL,
    input_gt200k_per_m_micro_usd INTEGER NOT NULL,
    cache_write_gt200k_per_m_micro_usd INTEGER NOT NULL,
    cache_read_gt200k_per_m_micro_usd INTEGER NOT NULL,
    output_gt200k_per_m_micro_usd INTEGER NOT NULL,
    pool_weight_multiplier REAL NOT NULL DEFAULT 1.0,
    source_note TEXT,
    PRIMARY KEY (model_id, effective_from)
  )`,
  `CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL,
    member_id TEXT,
    device_id TEXT,
    pool_id TEXT,
    window_start INTEGER,
    window_end INTEGER,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at INTEGER NOT NULL
  )`,
  `CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_events(created_at DESC)`,
  `CREATE TABLE IF NOT EXISTS guardrail_overrides (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id TEXT NOT NULL REFERENCES members(id),
    override_type TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_by TEXT NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS alert_configs (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    name TEXT NOT NULL,
    webhook_url TEXT NOT NULL,
    secret TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    notify_low_quota INTEGER NOT NULL DEFAULT 1,
    notify_ghost_drop INTEGER NOT NULL DEFAULT 1,
    notify_daily_report INTEGER NOT NULL DEFAULT 1,
    low_quota_threshold_pct REAL NOT NULL DEFAULT 20.0,
    created_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS alert_deliveries (
    dedup_key TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    sent_at INTEGER NOT NULL
  )`,
];

const AUTH_SESSION_REBUILD_STATEMENTS: string[] = [
  // `CREATE TABLE IF NOT EXISTS` cannot repair old DBs whose auth_sessions.member_id was
  // NOT NULL (admin sessions insert NULL). SQLite cannot ALTER a column's nullability, so
  // copy into a correctly-shaped table and swap. Preserves every existing session.
  `CREATE TABLE IF NOT EXISTS auth_sessions_migrated (
    session_sha256 TEXT PRIMARY KEY,
    member_id TEXT REFERENCES members(id),
    role TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  )`,
  `INSERT OR IGNORE INTO auth_sessions_migrated
     (session_sha256, member_id, role, expires_at, created_at)
   SELECT session_sha256, member_id, role, expires_at, created_at FROM auth_sessions`,
  `DROP TABLE auth_sessions`,
  `ALTER TABLE auth_sessions_migrated RENAME TO auth_sessions`,
];

// Composite indexes for the hot lookups that previously scanned full tables (EXPLAIN verified):
// /join device count, both auth_sessions DELETEs, the per-sync guardrail waiver, cron
// cleanup of tickets/invites/deliveries, and ghost_drop/audit event lookups.
const INDEX_STATEMENTS: string[] = [
  `CREATE INDEX IF NOT EXISTS idx_devices_member_revoked ON devices(member_id, revoked_at)`,
  `CREATE INDEX IF NOT EXISTS idx_auth_sessions_member ON auth_sessions(member_id)`,
  `CREATE INDEX IF NOT EXISTS idx_auth_sessions_expires ON auth_sessions(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_guardrail_overrides_lookup
     ON guardrail_overrides(member_id, override_type, expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_guardrail_overrides_expires ON guardrail_overrides(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_audit_events_type_status_time
     ON audit_events(event_type, status, created_at)`,
  `CREATE INDEX IF NOT EXISTS idx_invites_expires ON invites(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_auth_tickets_expires ON auth_tickets(expires_at)`,
  `CREATE INDEX IF NOT EXISTS idx_alert_deliveries_sent_at ON alert_deliveries(sent_at)`,
];

export const MIGRATIONS: Array<{ version: number; statements: string[] }> = [
  // v1: full baseline DDL, system settings and pricing seeds (previously replayed on every cron).
  { version: 1, statements: SCHEMA_STATEMENTS },
  // v2: repair legacy auth_sessions and add the missing composite indexes.
  { version: 2, statements: [...AUTH_SESSION_REBUILD_STATEMENTS, ...INDEX_STATEMENTS] },
];

export interface DefaultPricingSeed {
  model_id: string;
  pool_id: 'gemini' | 'claude';
  input: number;
  cache_write: number;
  cache_read: number;
  output: number;
  input_gt200k: number;
  cache_write_gt200k: number;
  cache_read_gt200k: number;
  output_gt200k: number;
  pool_weight_multiplier: number;
  source_note: string;
}

// Micro-USD per 1M tokens (e.g., $2.00 / 1M = 2_000_000 micro-USD).
// The >=200k rates are derived by the same formula the admin pricing API uses.
function seed(
  model_id: string,
  pool_id: 'gemini' | 'claude',
  input: number, cache_write: number, cache_read: number, output: number,
  pool_weight_multiplier: number, source_note: string,
): DefaultPricingSeed {
  const gt = deriveGt200kRates(input, cache_write, cache_read, output);
  return {
    model_id, pool_id, input, cache_write, cache_read, output,
    ...gt, pool_weight_multiplier, source_note,
  };
}

export const DEFAULT_PRICING_SEEDS: DefaultPricingSeed[] = [
  seed('gemini-4-neon', 'gemini', 2_500_000, 3_125_000, 250_000, 15_000_000, 1.5, 'Default Gemini 4 Neon estimate (calibratable)'),
  seed('gemini-4-argon', 'gemini', 3_000_000, 3_750_000, 300_000, 18_000_000, 3.0, 'Default Gemini 4 Argon (3x calibrated pool weight)'),
  seed('gemini-4-carbon', 'gemini', 1_250_000, 1_562_500, 125_000, 10_000_000, 1.0, 'Default Gemini 4 Carbon estimate'),
  seed('gemini-4-hydrogen', 'gemini', 350_000, 437_500, 35_000, 2_500_000, 1.0, 'Default Gemini 4 Hydrogen estimate'),
  seed('gemini-3-1-pro-high', 'gemini', 2_000_000, 2_500_000, 200_000, 12_000_000, 1.0, 'Gemini 3.1 Pro High public API rate'),
  seed('gemini-3-1-pro-low', 'gemini', 1_250_000, 1_562_500, 125_000, 10_000_000, 1.0, 'Gemini 3.1 Pro Low public API rate'),
  seed('gemini-3-flash', 'gemini', 300_000, 375_000, 30_000, 2_500_000, 1.0, 'Gemini 3 Flash public API rate'),
  seed('claude-sonnet-4-6', 'claude', 3_000_000, 3_750_000, 300_000, 15_000_000, 1.0, 'Claude Sonnet 4.6 API rate'),
  seed('claude-opus-4-6-thinking', 'claude', 5_000_000, 6_250_000, 500_000, 25_000_000, 1.2, 'Claude Opus 4.6 Thinking API rate'),
  seed('claude-sonnet-5-5', 'claude', 3_000_000, 3_750_000, 300_000, 15_000_000, 1.0, 'Claude Sonnet 5.5 API rate'),
  seed('claude-opus-5-5', 'claude', 5_000_000, 6_250_000, 500_000, 25_000_000, 1.25, 'Claude Opus 5.5 API rate'),
];

/** Returns the statements that seed settings and pricing rules for migration v1. */
function baselineSeedStatements(now: number, existingSalt: boolean): SqlStatement[] {
  const defaults: Array<[string, string]> = [
    ...(existingSalt ? [] : ([['family_salt', randomTokenHex(16)]] as Array<[string, string]>)),
    ['min_client_version', '0.1.0'],
    ['guardrail_mode', 'enforce'], // 'enforce' | 'observe_only'
    ['unknown_account_policy', 'family'], // 'family' | 'exempt'
    ['poll_interval_minutes', '10'],
    ['quota_retention_days', '90'],
  ];

  return [
    ...defaults.map(([k, v]) => ({
      sql: `INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)`,
      params: [k, v, now],
    })),
    ...DEFAULT_PRICING_SEEDS.map((s) => ({
      sql: `INSERT OR IGNORE INTO pricing_rules (
        model_id, effective_from, pool_id,
        input_per_m_micro_usd, cache_write_per_m_micro_usd,
        cache_read_per_m_micro_usd, output_per_m_micro_usd,
        input_gt200k_per_m_micro_usd, cache_write_gt200k_per_m_micro_usd,
        cache_read_gt200k_per_m_micro_usd, output_gt200k_per_m_micro_usd,
        pool_weight_multiplier, source_note
      ) VALUES (?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      params: [
        s.model_id,
        s.pool_id,
        s.input,
        s.cache_write,
        s.cache_read,
        s.output,
        s.input_gt200k,
        s.cache_write_gt200k,
        s.cache_read_gt200k,
        s.output_gt200k,
        s.pool_weight_multiplier,
        s.source_note,
      ],
    })),
  ];
}

const SCHEMA_VERSION_KEY = 'schema_version';
const LATEST_SCHEMA_VERSION = MIGRATIONS[MIGRATIONS.length - 1].version;

/**
 * Reads `system_settings.schema_version` and applies only the outstanding ordered migrations.
 * Once current, subsequent calls cost a single indexed SELECT — safe to keep behind the
 * `ensureSchema` middleware on every /api/* request.
 */
export async function initializeSchema(db: SqlDriver): Promise<void> {
  let version = 0;
  try {
    const row = await db.queryOne<{ value: string }>(
      `SELECT value FROM system_settings WHERE key = ?`,
      [SCHEMA_VERSION_KEY],
    );
    version = Math.max(0, Math.floor(Number(row?.value ?? 0)) || 0);
  } catch {
    // Empty database or legacy DB without system_settings yet: run the baseline.
    version = 0;
  }

  const now = Math.floor(Date.now() / 1000);
  for (const migration of MIGRATIONS) {
    if (migration.version <= version) continue;
    for (const stmt of migration.statements) {
      await db.execute(stmt);
    }
    let seed: SqlStatement[] = [];
    if (migration.version === 1) {
      let existingSalt = false;
      try {
        existingSalt = Boolean(
          await db.queryOne<{ value: string }>(
            `SELECT value FROM system_settings WHERE key = 'family_salt'`,
          ),
        );
      } catch {
        existingSalt = false;
      }
      seed = baselineSeedStatements(now, existingSalt);
    }
    // The version marker is committed together with the migration's final statement so a
    // partial batch never leaves the DB claiming a version it hasn't fully applied.
    seed.push({
      sql: `INSERT INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`,
      params: [SCHEMA_VERSION_KEY, String(migration.version), now],
    });
    await db.batch(seed);
    version = migration.version;
  }
  if (version < LATEST_SCHEMA_VERSION) {
    // Defensive: only reachable if a migration above was skipped unexpectedly.
    throw new Error(`schema version ${version} is older than ${LATEST_SCHEMA_VERSION}`);
  }
}
