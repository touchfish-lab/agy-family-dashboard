use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use rand::Rng;
use rusqlite::{Connection, OptionalExtension, Row, params};

use crate::privacy::compute_session_hmac;
use crate::scanner::{DbScanResult, FileFingerprint};
use crate::types::{
    AccountConfidence, AccountMode, CachedGuardrail, ContextTier, SessionOdometer, SyncPayload,
    UsageBucket15m,
};

pub struct LocalLedger {
    conn: Connection,
}

/// Upper bound for any token count stored in SQLite and sent to the server. Keeps `TOTAL()`/`SUM()`
/// aggregates (and `as i64` casts) far away from i64 overflow.
const MAX_TOKEN_COUNT: u64 = 1_000_000_000;

/// Offline queue retention policy. Queued rows only carry transient quota snapshots (dirty
/// buckets stay in `dirty_buckets` until acknowledged), so dropping a stale row loses no
/// billable usage while preventing indefinite retries / unbounded disk growth.
/// 48 attempts at the 30m backoff ceiling spans ~24h; the ledger's hard wall-clock expiry is
/// deliberately longer than the CLI's 24h `queue_drop_reason` (which uses the payload's own
/// `sent_at`) so the CLI's stricter, content-aware policy always wins first. 7d covers clock
/// jumps and outages without ever keeping a payload forever.
pub const MAX_QUEUE_ATTEMPTS: u32 = 48;
pub const MAX_QUEUE_AGE_SEC: i64 = 7 * 86_400;
pub const MAX_QUEUE_ROWS: usize = 50;

/// Reads a numeric SQLite aggregate as a clamped u64. `TOTAL()` returns REAL (never overflows),
/// while `COUNT()` returns INTEGER; accept both so no row is silently zeroed or dropped.
fn read_count(row: &Row<'_>, idx: usize) -> rusqlite::Result<u64> {
    let raw = row.get_ref(idx)?;
    let v = match raw {
        rusqlite::types::ValueRef::Integer(i) => i as f64,
        rusqlite::types::ValueRef::Real(f) => f,
        _ => 0.0,
    };
    Ok(if v.is_finite() && v > 0.0 {
        v.min(MAX_TOKEN_COUNT as f64) as u64
    } else {
        0
    })
}

/// Collects a `query_map` iterator, propagating SQLite evaluation and row-decoding errors instead
/// of silently dropping corrupted/overflowing rows with `flatten()`.
fn collect_rows<T>(
    rows: rusqlite::MappedRows<'_, impl FnMut(&Row<'_>) -> rusqlite::Result<T>>,
) -> Result<Vec<T>> {
    let mut out = Vec::new();
    for row in rows {
        out.push(row.context("failed to read a local ledger row")?);
    }
    Ok(out)
}

impl LocalLedger {
    /// Test-only helpers for the ack contract regression tests in agyfd-cli.
    pub fn insert_dirty_for_tests(&self, bucket_15m: i64, model_id: &str) {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO dirty_buckets (bucket_15m, model_id, context_tier, marked_at) VALUES (?1, ?2, 'standard', 0)",
                params![bucket_15m, model_id],
            )
            .unwrap();
    }

    pub fn dirty_models_for_tests(&self) -> Vec<String> {
        let mut stmt = self
            .conn
            .prepare("SELECT model_id FROM dirty_buckets ORDER BY bucket_15m")
            .unwrap();
        collect_rows(stmt.query_map([], |r| r.get(0)).unwrap()).unwrap()
    }

    pub fn open(db_path: &Path) -> Result<Self> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }
        let conn = Connection::open(db_path)?;
        // The ledger holds the device HMAC secret, auth config and sync queue; never leave it
        // world-readable (Rust's Connection::open uses the process umask, often 0644).
        crate::privacy::config_private_file(db_path);
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "busy_timeout", 5000)?;
        let ledger = Self { conn };
        ledger.init_schema()?;
        Ok(ledger)
    }

    fn init_schema(&self) -> Result<()> {
        self.conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS kv_state (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS file_fingerprints (
                path_hash TEXT PRIMARY KEY,
                inode INTEGER,
                db_size INTEGER NOT NULL,
                db_mtime_ns INTEGER NOT NULL,
                wal_size INTEGER NOT NULL,
                wal_mtime_ns INTEGER NOT NULL,
                cascade_id TEXT NOT NULL,
                updated_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS observed_turns (
                dedup_key TEXT PRIMARY KEY,
                bucket_15m INTEGER NOT NULL,
                model_id TEXT NOT NULL,
                context_tier TEXT NOT NULL,
                input_tokens INTEGER NOT NULL,
                cache_write_tokens INTEGER NOT NULL,
                cache_read_tokens INTEGER NOT NULL,
                thinking_tokens INTEGER NOT NULL,
                output_tokens INTEGER NOT NULL,
                account_mode TEXT NOT NULL,
                account_confidence TEXT NOT NULL,
                observed_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_turns_bucket
                ON observed_turns(bucket_15m, model_id, context_tier);

            CREATE TABLE IF NOT EXISTS dirty_buckets (
                bucket_15m INTEGER NOT NULL,
                model_id TEXT NOT NULL,
                context_tier TEXT NOT NULL,
                marked_at INTEGER NOT NULL,
                PRIMARY KEY (bucket_15m, model_id, context_tier)
            );

            CREATE TABLE IF NOT EXISTS session_odometers (
                session_hmac TEXT PRIMARY KEY,
                max_step_count INTEGER NOT NULL,
                max_total_tokens INTEGER NOT NULL,
                active_on_disk INTEGER NOT NULL DEFAULT 1,
                last_seen_at INTEGER NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sync_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payload_json TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_retry_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            "#,
        )?;
        Ok(())
    }

    pub fn get_kv(&self, key: &str) -> Result<Option<String>> {
        Ok(self
            .conn
            .query_row("SELECT value FROM kv_state WHERE key = ?1", [key], |r| {
                r.get(0)
            })
            .optional()?)
    }

    pub fn set_kv(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO kv_state (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Returns or creates the persistent per-device secret used for anonymous session HMACs.
    pub fn ensure_device_hmac_secret(&self) -> Result<String> {
        if let Some(secret) = self.get_kv("device_hmac_secret")? {
            return Ok(secret);
        }
        let mut bytes = [0u8; 32];
        rand::rng().fill(&mut bytes);
        let secret = hex::encode(bytes);
        // Atomic first-writer-wins: two concurrent processes (Stop hook / scheduler) must not
        // compute different secrets and silently fork the anonymous session odometer namespace.
        self.conn.execute(
            "INSERT OR IGNORE INTO kv_state (key, value) VALUES ('device_hmac_secret', ?1)",
            params![secret],
        )?;
        self.get_kv("device_hmac_secret")?
            .ok_or_else(|| anyhow::anyhow!("failed to persist device_hmac_secret"))
    }

    pub fn get_join_baseline_at(&self) -> Result<Option<i64>> {
        Ok(self
            .get_kv("join_baseline_at")?
            .and_then(|v| v.parse::<i64>().ok()))
    }

    pub fn set_join_baseline_at(&self, ts: i64) -> Result<()> {
        self.set_kv("join_baseline_at", &ts.to_string())
    }

    pub fn get_cached_guardrail(&self) -> Result<CachedGuardrail> {
        match self.get_kv("cached_guardrail")? {
            Some(raw) => Ok(serde_json::from_str(&raw).unwrap_or_default()),
            None => Ok(CachedGuardrail::default()),
        }
    }

    pub fn set_cached_guardrail(&self, g: &CachedGuardrail) -> Result<()> {
        self.set_kv("cached_guardrail", &serde_json::to_string(g)?)
    }

    pub fn get_dynamic_model_map(&self) -> Result<HashMap<String, String>> {
        match self.get_kv("dynamic_model_map")? {
            Some(raw) => Ok(serde_json::from_str(&raw).unwrap_or_default()),
            None => Ok(HashMap::new()),
        }
    }

    pub fn set_dynamic_model_map(&self, map: &HashMap<String, String>) -> Result<()> {
        self.set_kv("dynamic_model_map", &serde_json::to_string(map)?)
    }

    /// Returns `Some(cascade_id)` if the file fingerprint matches the last scan, or `None` if modified/new.
    pub fn get_unchanged_cascade_id(&self, fp: &FileFingerprint) -> Result<Option<String>> {
        let row = self
            .conn
            .query_row(
                "SELECT inode, db_size, db_mtime_ns, wal_size, wal_mtime_ns, cascade_id FROM file_fingerprints WHERE path_hash = ?1",
                [&fp.path_hash],
                |r| {
                    Ok((
                        r.get::<_, Option<i64>>(0)?.map(|v| v as u64),
                        r.get::<_, i64>(1)? as u64,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)? as u64,
                        r.get::<_, i64>(4)?,
                        r.get::<_, String>(5)?,
                    ))
                },
            )
            .optional()?;

        match row {
            Some((inode, db_size, db_mtime_ns, wal_size, wal_mtime_ns, cascade_id))
                if inode == fp.inode
                    && db_size == fp.db_size
                    && db_mtime_ns == fp.db_mtime_ns
                    && wal_size == fp.wal_size
                    && wal_mtime_ns == fp.wal_mtime_ns =>
            {
                Ok(Some(cascade_id))
            }
            _ => Ok(None),
        }
    }

    pub fn is_file_unchanged(&self, fp: &FileFingerprint) -> Result<bool> {
        Ok(self.get_unchanged_cascade_id(fp)?.is_some())
    }

    /// Clears cached file fingerprints so the next sync performs a full rescan (used by `force_rescan`).
    pub fn clear_file_fingerprints(&self) -> Result<()> {
        self.conn.execute("DELETE FROM file_fingerprints", [])?;
        Ok(())
    }

    /// Ingests newly scanned DB results into the persistent ledger.
    /// Deleting a source `.db` never removes already-observed turns from `observed_turns`.
    pub fn ingest_scan_result(
        &mut self,
        result: &DbScanResult,
        account_mode: AccountMode,
        account_confidence: AccountConfidence,
        now_sec: i64,
    ) -> Result<usize> {
        let secret = self.ensure_device_hmac_secret()?;
        let session_hmac = compute_session_hmac(&secret, &result.cascade_id);

        let tx = self.conn.transaction()?;
        let mut new_turns = 0usize;

        for turn in &result.turns {
            let bucket_15m = turn.bucket_15m();
            let inserted = tx.execute(
                r#"
                INSERT OR IGNORE INTO observed_turns (
                    dedup_key, bucket_15m, model_id, context_tier,
                    input_tokens, cache_write_tokens, cache_read_tokens,
                    thinking_tokens, output_tokens, account_mode,
                    account_confidence, observed_at
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)
                "#,
                params![
                    turn.dedup_key,
                    bucket_15m,
                    turn.model_id,
                    turn.context_tier.as_str(),
                    turn.input_tokens.min(MAX_TOKEN_COUNT) as i64,
                    turn.cache_write_tokens.min(MAX_TOKEN_COUNT) as i64,
                    turn.cache_read_tokens.min(MAX_TOKEN_COUNT) as i64,
                    turn.thinking_tokens.min(MAX_TOKEN_COUNT) as i64,
                    turn.output_tokens.min(MAX_TOKEN_COUNT) as i64,
                    account_mode.as_str(),
                    account_confidence.as_str(),
                    now_sec,
                ],
            )?;

            if inserted > 0 {
                new_turns += 1;
                if account_mode == AccountMode::Family {
                    tx.execute(
                        r#"
                        INSERT INTO dirty_buckets (bucket_15m, model_id, context_tier, marked_at)
                        VALUES (?1, ?2, ?3, ?4)
                        ON CONFLICT(bucket_15m, model_id, context_tier)
                        DO UPDATE SET marked_at = excluded.marked_at
                        "#,
                        params![
                            bucket_15m,
                            turn.model_id,
                            turn.context_tier.as_str(),
                            now_sec
                        ],
                    )?;
                }
            }
        }

        // Update monotonic session odometer
        tx.execute(
            r#"
            INSERT INTO session_odometers (session_hmac, max_step_count, max_total_tokens, active_on_disk, last_seen_at)
            VALUES (?1, ?2, ?3, 1, ?4)
            ON CONFLICT(session_hmac) DO UPDATE SET
                max_step_count = MAX(session_odometers.max_step_count, excluded.max_step_count),
                max_total_tokens = MAX(session_odometers.max_total_tokens, excluded.max_total_tokens),
                active_on_disk = 1,
                last_seen_at = excluded.last_seen_at
            "#,
            params![
                session_hmac,
                result.step_count.min(MAX_TOKEN_COUNT) as i64,
                result.total_tokens.min(MAX_TOKEN_COUNT) as i64,
                now_sec,
            ],
        )?;

        // Save file fingerprint
        tx.execute(
            r#"
            INSERT INTO file_fingerprints (path_hash, inode, db_size, db_mtime_ns, wal_size, wal_mtime_ns, cascade_id, updated_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
            ON CONFLICT(path_hash) DO UPDATE SET
                inode = excluded.inode,
                db_size = excluded.db_size,
                db_mtime_ns = excluded.db_mtime_ns,
                wal_size = excluded.wal_size,
                wal_mtime_ns = excluded.wal_mtime_ns,
                cascade_id = excluded.cascade_id,
                updated_at = excluded.updated_at
            "#,
            params![
                result.fingerprint.path_hash,
                result.fingerprint.inode.map(|v| v as i64),
                result.fingerprint.db_size as i64,
                result.fingerprint.db_mtime_ns,
                result.fingerprint.wal_size as i64,
                result.fingerprint.wal_mtime_ns,
                result.cascade_id,
                now_sec,
            ],
        )?;

        tx.commit()?;
        Ok(new_turns)
    }

    /// Marks session odometers that are no longer present on disk (`active_on_disk = 0`)
    /// so the server can detect bulk `session.wipe` events.
    pub fn reconcile_active_sessions(
        &mut self,
        active_cascade_ids: &BTreeSet<String>,
    ) -> Result<()> {
        let secret = self.ensure_device_hmac_secret()?;
        let active_hmacs: BTreeSet<String> = active_cascade_ids
            .iter()
            .map(|cid| compute_session_hmac(&secret, cid))
            .collect();

        let existing: Vec<String> = {
            let mut stmt = self
                .conn
                .prepare("SELECT session_hmac FROM session_odometers WHERE active_on_disk = 1")?;
            let rows = stmt.query_map([], |r| r.get(0))?;
            collect_rows(rows)?
        };

        let tx = self.conn.transaction()?;
        for h in existing {
            if !active_hmacs.contains(&h) {
                tx.execute(
                    "UPDATE session_odometers SET active_on_disk = 0 WHERE session_hmac = ?1",
                    [h],
                )?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Computes exact cumulative totals for all currently dirty 15m buckets from `observed_turns`.
    pub fn load_dirty_buckets(&self) -> Result<Vec<UsageBucket15m>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT
                d.bucket_15m,
                d.model_id,
                d.context_tier,
                COUNT(t.dedup_key) AS turn_count,
                COALESCE(TOTAL(t.input_tokens), 0),
                COALESCE(TOTAL(t.cache_write_tokens), 0),
                COALESCE(TOTAL(t.cache_read_tokens), 0),
                COALESCE(TOTAL(t.thinking_tokens), 0),
                COALESCE(TOTAL(t.output_tokens), 0)
            FROM dirty_buckets d
            JOIN observed_turns t
              ON t.bucket_15m = d.bucket_15m
             AND t.model_id = d.model_id
             AND t.context_tier = d.context_tier
             AND t.account_mode = 'family'
            GROUP BY d.bucket_15m, d.model_id, d.context_tier
            ORDER BY d.bucket_15m ASC
            "#,
        )?;

        let rows = stmt.query_map([], |r| {
            let tier_str: String = r.get(2)?;
            Ok(UsageBucket15m {
                bucket_15m: r.get(0)?,
                model_id: r.get(1)?,
                context_tier: ContextTier::from_str_lossy(&tier_str),
                turn_count: read_count(r, 3)?,
                input_tokens: read_count(r, 4)?,
                cache_write_tokens: read_count(r, 5)?,
                cache_read_tokens: read_count(r, 6)?,
                thinking_tokens: read_count(r, 7)?,
                output_tokens: read_count(r, 8)?,
            })
        })?;

        collect_rows(rows)
    }

    /// Clears acknowledged dirty buckets after server confirmation.
    pub fn clear_dirty_buckets(&mut self, buckets: &[UsageBucket15m]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for b in buckets {
            tx.execute(
                "DELETE FROM dirty_buckets WHERE bucket_15m = ?1 AND model_id = ?2 AND context_tier = ?3",
                params![b.bucket_15m, b.model_id, b.context_tier.as_str()],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Loads recent session odometers (last 24h or disappeared sessions) for server wipe detection.
    pub fn load_recent_odometers(&self, since_sec: i64) -> Result<Vec<SessionOdometer>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT session_hmac, max_step_count, max_total_tokens, active_on_disk, last_seen_at
            FROM session_odometers
            WHERE last_seen_at >= ?1
            ORDER BY last_seen_at DESC
            LIMIT 200
            "#,
        )?;
        let rows = stmt.query_map([since_sec], |r| {
            Ok(SessionOdometer {
                session_hmac: r.get(0)?,
                max_step_count: read_count(r, 1)?,
                max_total_tokens: read_count(r, 2)?,
                active_on_disk: r.get::<_, i64>(3)? != 0,
                last_seen_at: r.get(4)?,
            })
        })?;
        collect_rows(rows)
    }

    /// Number of queued offline payloads pending transmission (for `agyfd status` fidelity).
    pub fn queued_payload_count(&self) -> Result<u64> {
        self.prune_expired_queue_rows(0)?;
        Ok(self
            .conn
            .query_row("SELECT COUNT(*) FROM sync_queue", [], |r| {
                r.get::<_, i64>(0)
            })? as u64)
    }

    pub fn enqueue_payload(&self, payload: &SyncPayload, now_sec: i64) -> Result<i64> {
        let json = serde_json::to_string(payload)?;
        self.prune_expired_queue_rows(now_sec)?;
        self.conn.execute(
            "INSERT INTO sync_queue (payload_json, attempts, next_retry_at, created_at) VALUES (?1, 0, ?2, ?2)",
            params![json, now_sec],
        )?;
        let id = self.conn.last_insert_rowid();
        // Bound offline queue size to prevent unbounded growth during extended outages
        self.conn.execute(
            "DELETE FROM sync_queue WHERE id NOT IN (SELECT id FROM sync_queue ORDER BY id DESC LIMIT ?1)",
            params![MAX_QUEUE_ROWS as i64],
        )?;
        Ok(id)
    }

    /// Deletes queued rows that exceeded the max attempt count or the wall-clock TTL.
    /// `now_sec == 0` skips the clock-based expiry (used by status/accounting queries).
    fn prune_expired_queue_rows(&self, now_sec: i64) -> Result<u64> {
        let deleted = self.conn.execute(
            "DELETE FROM sync_queue WHERE attempts >= ?1 OR (?2 > 0 AND created_at < ?3)",
            params![
                MAX_QUEUE_ATTEMPTS as i64,
                now_sec,
                now_sec.saturating_sub(MAX_QUEUE_AGE_SEC)
            ],
        )?;
        Ok(deleted as u64)
    }

    /// Returns the 20 oldest-due queued payloads, after dropping entries that have exceeded
    /// `MAX_QUEUE_ATTEMPTS` or `MAX_QUEUE_AGE_SEC` so one permanently rejected (or stale) payload
    /// cannot stall the drain loop. Expired/stale rows are counted so the CLI can surface them.
    pub fn due_queued_payloads(&self, now_sec: i64) -> Result<Vec<(i64, String, u32)>> {
        let expired = self.prune_expired_queue_rows(now_sec)?;
        self.record_queue_discards(expired)?;
        let mut stmt = self.conn.prepare(
            "SELECT id, payload_json, attempts FROM sync_queue WHERE next_retry_at <= ?1 ORDER BY id ASC LIMIT 20",
        )?;
        let rows = stmt.query_map([now_sec], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u32))
        })?;
        collect_rows(rows)
    }

    pub fn delete_queued_payload(&self, id: i64) -> Result<()> {
        self.conn
            .execute("DELETE FROM sync_queue WHERE id = ?1", [id])?;
        Ok(())
    }

    /// Cumulative count of queue rows discarded by the max-attempt/expiry policy. Counts only,
    /// never payload contents, so a status/audit surface can report the policy without leaking data.
    fn record_queue_discards(&self, added: u64) -> Result<()> {
        if added == 0 {
            return Ok(());
        }
        let current = self
            .get_kv("queue_discarded_count")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        self.set_kv(
            "queue_discarded_count",
            &current.saturating_add(added).to_string(),
        )
    }

    /// Cumulative count of queue rows discarded by the max-attempt/expiry policy.
    pub fn queue_discarded_count(&self) -> Result<u64> {
        Ok(self
            .get_kv("queue_discarded_count")?
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0))
    }

    /// Exponential backoff: 30s -> 60s -> 300s -> 1800s.
    pub fn mark_queued_retry(&self, id: i64, attempts: u32, now_sec: i64) -> Result<()> {
        let next_attempts = attempts.saturating_add(1);
        let delay = match next_attempts {
            1 => 30,
            2 => 60,
            3 => 300,
            _ => 1800,
        };
        self.conn.execute(
            "UPDATE sync_queue SET attempts = ?1, next_retry_at = ?2 WHERE id = ?3",
            params![next_attempts as i64, now_sec + delay, id],
        )?;
        Ok(())
    }

    /// Records the exact JSON body string that was put on the wire, so `agyfd audit` never reports
    /// a payload that was never transmitted (or a different serialization than the actual request).
    pub fn record_last_audit_body(&self, body: &str) -> Result<()> {
        self.set_kv("last_audit_payload", body)
    }

    pub fn get_last_audit_payload(&self) -> Result<Option<String>> {
        self.get_kv("last_audit_payload")
    }

    pub fn local_window_summary(&self, since_sec: i64) -> Result<Vec<(String, u64, u64)>> {
        let mut stmt = self.conn.prepare(
            r#"
            SELECT model_id,
                   COUNT(*) AS turns,
                   COALESCE(TOTAL(input_tokens), 0) + COALESCE(TOTAL(cache_write_tokens), 0)
                     + COALESCE(TOTAL(cache_read_tokens), 0) + COALESCE(TOTAL(thinking_tokens), 0)
                     + COALESCE(TOTAL(output_tokens), 0) AS total
            FROM observed_turns
            WHERE bucket_15m >= ?1 AND account_mode = 'family'
            GROUP BY model_id
            ORDER BY total DESC
            "#,
        )?;
        let rows = stmt.query_map([since_sec], |r| {
            Ok((r.get::<_, String>(0)?, read_count(r, 1)?, read_count(r, 2)?))
        })?;
        collect_rows(rows)
    }
}
