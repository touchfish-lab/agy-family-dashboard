import type { SqlDriver } from './db.js';
import { randomTokenHex } from './crypto.js';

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

// Micro-USD per 1M tokens (e.g., $2.00 / 1M = 2_000_000 micro-USD)
export const DEFAULT_PRICING_SEEDS: DefaultPricingSeed[] = [
  {
    model_id: 'gemini-4-neon',
    pool_id: 'gemini',
    input: 2_500_000,
    cache_write: 3_125_000,
    cache_read: 250_000,
    output: 15_000_000,
    input_gt200k: 5_000_000,
    cache_write_gt200k: 6_250_000,
    cache_read_gt200k: 500_000,
    output_gt200k: 22_500_000,
    pool_weight_multiplier: 1.5,
    source_note: 'Default Gemini 4 Neon estimate (calibratable)',
  },
  {
    model_id: 'gemini-4-argon',
    pool_id: 'gemini',
    input: 3_000_000,
    cache_write: 3_750_000,
    cache_read: 300_000,
    output: 18_000_000,
    input_gt200k: 6_000_000,
    cache_write_gt200k: 7_500_000,
    cache_read_gt200k: 600_000,
    output_gt200k: 27_000_000,
    pool_weight_multiplier: 3.0,
    source_note: 'Default Gemini 4 Argon (3x calibrated pool weight)',
  },
  {
    model_id: 'gemini-4-carbon',
    pool_id: 'gemini',
    input: 1_250_000,
    cache_write: 1_562_500,
    cache_read: 125_000,
    output: 10_000_000,
    input_gt200k: 2_500_000,
    cache_write_gt200k: 3_125_000,
    cache_read_gt200k: 250_000,
    output_gt200k: 15_000_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Default Gemini 4 Carbon estimate',
  },
  {
    model_id: 'gemini-4-hydrogen',
    pool_id: 'gemini',
    input: 350_000,
    cache_write: 437_500,
    cache_read: 35_000,
    output: 2_500_000,
    input_gt200k: 700_000,
    cache_write_gt200k: 875_000,
    cache_read_gt200k: 70_000,
    output_gt200k: 3_750_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Default Gemini 4 Hydrogen estimate',
  },
  {
    model_id: 'gemini-3-1-pro-high',
    pool_id: 'gemini',
    input: 2_000_000,
    cache_write: 2_500_000,
    cache_read: 200_000,
    output: 12_000_000,
    input_gt200k: 4_000_000,
    cache_write_gt200k: 5_000_000,
    cache_read_gt200k: 400_000,
    output_gt200k: 18_000_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Gemini 3.1 Pro High public API rate',
  },
  {
    model_id: 'gemini-3-1-pro-low',
    pool_id: 'gemini',
    input: 1_250_000,
    cache_write: 1_562_500,
    cache_read: 125_000,
    output: 10_000_000,
    input_gt200k: 2_500_000,
    cache_write_gt200k: 3_125_000,
    cache_read_gt200k: 250_000,
    output_gt200k: 15_000_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Gemini 3.1 Pro Low public API rate',
  },
  {
    model_id: 'gemini-3-flash',
    pool_id: 'gemini',
    input: 300_000,
    cache_write: 375_000,
    cache_read: 30_000,
    output: 2_500_000,
    input_gt200k: 600_000,
    cache_write_gt200k: 750_000,
    cache_read_gt200k: 60_000,
    output_gt200k: 3_750_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Gemini 3 Flash public API rate',
  },
  {
    model_id: 'claude-sonnet-4-6',
    pool_id: 'claude',
    input: 3_000_000,
    cache_write: 3_750_000,
    cache_read: 300_000,
    output: 15_000_000,
    input_gt200k: 6_000_000,
    cache_write_gt200k: 7_500_000,
    cache_read_gt200k: 600_000,
    output_gt200k: 22_500_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Claude Sonnet 4.6 API rate',
  },
  {
    model_id: 'claude-opus-4-6-thinking',
    pool_id: 'claude',
    input: 5_000_000,
    cache_write: 6_250_000,
    cache_read: 500_000,
    output: 25_000_000,
    input_gt200k: 10_000_000,
    cache_write_gt200k: 12_500_000,
    cache_read_gt200k: 1_000_000,
    output_gt200k: 37_500_000,
    pool_weight_multiplier: 1.2,
    source_note: 'Claude Opus 4.6 Thinking API rate',
  },
  {
    model_id: 'claude-sonnet-5-5',
    pool_id: 'claude',
    input: 3_000_000,
    cache_write: 3_750_000,
    cache_read: 300_000,
    output: 15_000_000,
    input_gt200k: 6_000_000,
    cache_write_gt200k: 7_500_000,
    cache_read_gt200k: 600_000,
    output_gt200k: 22_500_000,
    pool_weight_multiplier: 1.0,
    source_note: 'Claude Sonnet 5.5 API rate',
  },
  {
    model_id: 'claude-opus-5-5',
    pool_id: 'claude',
    input: 5_000_000,
    cache_write: 6_250_000,
    cache_read: 500_000,
    output: 25_000_000,
    input_gt200k: 10_000_000,
    cache_write_gt200k: 12_500_000,
    cache_read_gt200k: 1_000_000,
    output_gt200k: 37_500_000,
    pool_weight_multiplier: 1.25,
    source_note: 'Claude Opus 5.5 API rate',
  },
];

export async function initializeSchema(db: SqlDriver): Promise<void> {
  for (const stmt of SCHEMA_STATEMENTS) {
    await db.execute(stmt);
  }

  const now = Math.floor(Date.now() / 1000);
  const existingSalt = await db.queryOne<{ value: string }>(
    `SELECT value FROM system_settings WHERE key = 'family_salt'`,
  );
  const defaults: Array<[string, string]> = [
    ...(existingSalt ? [] : ([['family_salt', randomTokenHex(16)]] as Array<[string, string]>)),
    ['min_client_version', '0.1.0'],
    ['guardrail_mode', 'enforce'], // 'enforce' | 'observe_only'
    ['unknown_account_policy', 'family'], // 'family' | 'exempt'
    ['poll_interval_minutes', '10'],
    ['quota_retention_days', '90'],
  ];

  const seedStatements = [
    ...defaults.map(([k, v]) => ({
      sql: `INSERT OR IGNORE INTO system_settings (key, value, updated_at) VALUES (?, ?, ?)`,
      params: [k, v, now],
    })),
    ...DEFAULT_PRICING_SEEDS.map((seed) => ({
      sql: `INSERT OR IGNORE INTO pricing_rules (
        model_id, effective_from, pool_id,
        input_per_m_micro_usd, cache_write_per_m_micro_usd,
        cache_read_per_m_micro_usd, output_per_m_micro_usd,
        input_gt200k_per_m_micro_usd, cache_write_gt200k_per_m_micro_usd,
        cache_read_gt200k_per_m_micro_usd, output_gt200k_per_m_micro_usd,
        pool_weight_multiplier, source_note
      ) VALUES (?, 0, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      params: [
        seed.model_id,
        seed.pool_id,
        seed.input,
        seed.cache_write,
        seed.cache_read,
        seed.output,
        seed.input_gt200k,
        seed.cache_write_gt200k,
        seed.cache_read_gt200k,
        seed.output_gt200k,
        seed.pool_weight_multiplier,
        seed.source_note,
      ],
    })),
  ];
  await db.batch(seedStatements);
}
