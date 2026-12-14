use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};
use tempfile::TempDir;

use crate::privacy::sha256_hex;
use crate::protobuf::{decode_gen_metadata, decode_step_metadata_timestamp, resolve_model_id};
use crate::types::{ContextTier, ParsedTurn, ParserHealth};

pub const SUBDIRS: &[&str] = &[
    "antigravity/conversations",
    "antigravity-cli/conversations",
    "antigravity-ide/conversations",
    "antigravity-acp/conversations",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileFingerprint {
    pub path_hash: String,
    pub inode: Option<u64>,
    pub db_size: u64,
    pub db_mtime_ns: i64,
    pub wal_size: u64,
    pub wal_mtime_ns: i64,
}

#[derive(Debug, Clone)]
pub struct DbScanResult {
    pub cascade_id: String,
    pub fingerprint: FileFingerprint,
    pub turns: Vec<ParsedTurn>,
    pub step_count: u64,
    pub total_tokens: u64,
    pub parse_errors: u64,
    pub zero_token_turns: u64,
    pub unknown_models: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub results: Vec<DbScanResult>,
    pub active_cascade_ids: BTreeSet<String>,
    pub health: ParserHealth,
}

/// Outcome of discovering candidate `.db` files, including directory-level read failures.
#[derive(Debug, Default)]
pub struct DiscoveryOutcome {
    pub paths: Vec<PathBuf>,
    /// `read_dir` / entry errors. Missing directories are excluded: not every client variant is
    /// installed, so "no such directory" is normal and must not be reported as parser drift.
    pub errors: Vec<(PathBuf, std::io::Error)>,
}

/// Discovers candidate Antigravity conversation `.db` files under `root` and `extra_roots`,
/// reporting `read_dir` failures instead of silently swallowing them.
pub fn discover_conversation_dbs_outcome(root: &Path, extra_roots: &[PathBuf]) -> DiscoveryOutcome {
    let mut dirs_to_scan: Vec<PathBuf> = SUBDIRS.iter().map(|sub| root.join(sub)).collect();
    for extra in extra_roots {
        if extra.ends_with("conversations") {
            dirs_to_scan.push(extra.clone());
        } else {
            for sub in SUBDIRS {
                dirs_to_scan.push(extra.join(sub));
            }
            dirs_to_scan.push(extra.clone());
        }
    }

    let mut seen = BTreeSet::new();
    let mut outcome = DiscoveryOutcome::default();

    for dir in dirs_to_scan {
        let entries = match fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                outcome.errors.push((dir, e));
                continue;
            }
        };
        for entry in entries {
            let entry = match entry {
                Ok(entry) => entry,
                Err(e) => {
                    outcome.errors.push((dir.clone(), e));
                    continue;
                }
            };
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(file_name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if !file_name.ends_with(".db") {
                continue;
            }
            if file_name == "conversation_summaries.db"
                || file_name == "state.vscdb"
                || file_name.contains("backup")
            {
                continue;
            }
            let canonical = fs::canonicalize(&path).unwrap_or(path);
            if seen.insert(canonical.clone()) {
                outcome.paths.push(canonical);
            }
        }
    }

    outcome
}

/// Backwards-compatible path list; use [`discover_conversation_dbs_outcome`] when errors matter.
pub fn discover_conversation_dbs(root: &Path, extra_roots: &[PathBuf]) -> Vec<PathBuf> {
    discover_conversation_dbs_outcome(root, extra_roots).paths
}

/// Computes a cross-platform incremental fingerprint for a `.db` file and its optional `-wal` sidecar.
pub fn compute_fingerprint(db_path: &Path) -> Result<FileFingerprint> {
    let meta = fs::metadata(db_path)
        .with_context(|| format!("failed to stat db {}", db_path.display()))?;
    let db_size = meta.len();
    // A clock error (mtime before UNIX_EPOCH or unsupported platform time) must not silently
    // degrade to 0: that would make the fingerprint look unchanged after a real write.
    let db_mtime_ns = mtime_ns(&meta)?;
    let inode = platform_inode(&meta);

    let wal_path = sidecar_path(db_path, "-wal");
    let (wal_size, wal_mtime_ns) = match fs::metadata(&wal_path) {
        Ok(wm) => (wm.len(), mtime_ns(&wm)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (0, 0),
        // An existing but unreadable `-wal` must never be reported as "no WAL".
        Err(e) => {
            return Err(e).with_context(|| format!("failed to stat wal {}", wal_path.display()));
        }
    };

    Ok(FileFingerprint {
        path_hash: sha256_hex(&db_path.to_string_lossy()),
        inode,
        db_size,
        db_mtime_ns,
        wal_size,
        wal_mtime_ns,
    })
}

/// Nanoseconds since UNIX_EPOCH, saturating at i64::MAX. Returns an error when the platform
/// cannot report a modification time or the clock is before the epoch, so a fingerprint is
/// never silently computed with `mtime_ns = 0`.
fn mtime_ns(meta: &fs::Metadata) -> Result<i64> {
    let modified = meta
        .modified()
        .context("filesystem did not report a modification time")?;
    let duration = modified
        .duration_since(UNIX_EPOCH)
        .context("modification time is before UNIX_EPOCH")?;
    Ok(i64::try_from(duration.as_nanos()).unwrap_or(i64::MAX))
}

#[cfg(unix)]
fn platform_inode(meta: &fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.ino())
}

#[cfg(not(unix))]
fn platform_inode(_meta: &fs::Metadata) -> Option<u64> {
    None
}

fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

/// Opens a SQLite conversation DB safely in read-only mode, handling WAL files without `-shm`
/// by copying `.db` + `.db-wal` into a `0700` temp directory (never falling back to `immutable=1`
/// when a non-empty `-wal` exists).
struct SafeReadConn {
    conn: Connection,
    _temp_guard: Option<TempDir>,
}

fn open_db_safely(db_path: &Path) -> Result<Option<SafeReadConn>> {
    let wal_path = sidecar_path(db_path, "-wal");
    let shm_path = sidecar_path(db_path, "-shm");
    let wal_non_empty = fs::metadata(&wal_path)
        .map(|m| m.len() > 0)
        .unwrap_or(false);

    // Try direct SQLITE_OPEN_READONLY first.
    let direct_flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    match Connection::open_with_flags(db_path, direct_flags) {
        Ok(conn) => {
            // Probe sqlite_master to confirm readable without WAL/-shm errors.
            match conn.query_row("SELECT COUNT(*) FROM sqlite_master", [], |r| {
                r.get::<_, i64>(0)
            }) {
                Ok(_) => {
                    return Ok(Some(SafeReadConn {
                        conn,
                        _temp_guard: None,
                    }));
                }
                Err(rusqlite::Error::SqliteFailure(err, _))
                    if err.code == rusqlite::ErrorCode::DatabaseBusy
                        || err.code == rusqlite::ErrorCode::DatabaseLocked =>
                {
                    return Ok(None);
                }
                Err(_) => {
                    // Fall through to safe fallback strategies below.
                }
            }
        }
        Err(rusqlite::Error::SqliteFailure(err, _))
            if err.code == rusqlite::ErrorCode::DatabaseBusy
                || err.code == rusqlite::ErrorCode::DatabaseLocked =>
        {
            return Ok(None);
        }
        Err(_) => {}
    }

    if wal_non_empty {
        // CRITICAL: Never use `immutable=1` when `-wal` is non-empty! Copy DB + WAL to private tempdir.
        let pre = compute_fingerprint(db_path)?;
        let td = create_private_tempdir()?;
        let dst_db = td.path().join("snapshot.db");
        let dst_wal = td.path().join("snapshot.db-wal");
        let dst_shm = td.path().join("snapshot.db-shm");

        fs::copy(db_path, &dst_db)?;
        fs::copy(&wal_path, &dst_wal)?;
        if shm_path.exists() {
            let _ = fs::copy(&shm_path, &dst_shm);
        }

        let post = compute_fingerprint(db_path)?;
        if pre.db_size != post.db_size
            || pre.db_mtime_ns != post.db_mtime_ns
            || pre.wal_size != post.wal_size
            || pre.wal_mtime_ns != post.wal_mtime_ns
        {
            // Torn snapshot during active write: skip cleanly and retry on next scan.
            return Ok(None);
        }

        // Open copied snapshot RW so SQLite can rebuild -shm and read WAL frames cleanly.
        let conn = Connection::open_with_flags(
            &dst_db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        return Ok(Some(SafeReadConn {
            conn,
            _temp_guard: Some(td),
        }));
    }

    // Confirmed no non-empty `-wal`: safe to open with `immutable=1`.
    let encoded_path = encode_sqlite_uri_path(db_path);
    let uri = format!("file:{encoded_path}?mode=ro&immutable=1");
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    Ok(Some(SafeReadConn {
        conn,
        _temp_guard: None,
    }))
}

fn encode_sqlite_uri_path(path: &Path) -> String {
    let mut raw = path.to_string_lossy().replace('\\', "/");
    // Windows canonical paths look like \\?\C:\... ; `file:` URIs require a leading slash
    // and no UNC/verbatim prefix, otherwise SQLite cannot open the immutable snapshot.
    if let Some(rest) = raw.strip_prefix("//?/") {
        raw = rest.to_string();
    }
    let mut out = String::with_capacity(raw.len() + 1);
    if !raw.starts_with('/') {
        out.push('/');
    }
    for ch in raw.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '?' => out.push_str("%3f"),
            '#' => out.push_str("%23"),
            c => out.push(c),
        }
    }
    out
}

fn create_private_tempdir() -> Result<TempDir> {
    let td = tempfile::Builder::new().prefix("agyfd-wal-").tempdir()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700));
    }
    Ok(td)
}

/// Scans a single conversation `.db` file and extracts all parsed generation turns.
pub fn scan_single_db(
    db_path: &Path,
    dynamic_model_map: &HashMap<String, String>,
    baseline_ts_sec: Option<i64>,
) -> Result<Option<DbScanResult>> {
    let fingerprint = compute_fingerprint(db_path)?;
    let Some(safe) = open_db_safely(db_path)? else {
        return Ok(None);
    };
    let conn = &safe.conn;

    // Verify `gen_metadata` table exists.
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='gen_metadata')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    if !has_table {
        return Ok(None);
    }

    // Load step timestamps map if `steps` table exists.
    let mut step_timestamps: HashMap<i64, i64> = HashMap::new();
    let mut step_count: u64 = 0;
    let has_steps: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='steps')",
            [],
            |r| r.get(0),
        )
        .unwrap_or(false);
    let mut parse_errors: u64 = 0;
    let mut zero_token_turns: u64 = 0;
    let mut unknown_models = BTreeSet::new();
    let mut total_tokens: u64 = 0;
    let fallback_cascade_id = db_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string();

    // Every nested decode step is counted: the previous `rows.flatten()` silently dropped
    // SQLite evaluation errors, so drift never reached `ParserHealth.parse_error_count`.
    match (has_steps, conn.prepare("SELECT idx, metadata FROM steps")) {
        (true, Ok(mut stmt)) => match stmt.query_map([], |row| {
            let idx: i64 = row.get(0)?;
            let meta: Option<Vec<u8>> = row.get(1)?;
            Ok((idx, meta))
        }) {
            Ok(rows) => {
                for row in rows {
                    let Ok((idx, meta)) = row else {
                        parse_errors += 1;
                        continue;
                    };
                    step_count += 1;
                    if let Some(meta) = meta {
                        match decode_step_metadata_timestamp(&meta) {
                            Ok(Some(ts)) => {
                                step_timestamps.insert(idx, ts);
                            }
                            // Well-formed but timestamp-less step metadata is normal.
                            Ok(None) => {}
                            // Protocol drift in steps.metadata must be reported.
                            Err(_) => parse_errors += 1,
                        }
                    }
                }
            }
            Err(_) => parse_errors += 1,
        },
        (true, Err(_)) => parse_errors += 1,
        (false, _) => {}
    }

    let mut stmt = conn.prepare("SELECT idx, data FROM gen_metadata ORDER BY idx ASC")?;
    let rows = stmt.query_map([], |row| {
        let idx: i64 = row.get(0)?;
        let data: Vec<u8> = row.get(1)?;
        Ok((idx, data))
    })?;

    let mut decoded_rows = Vec::new();
    let mut detected_cascade_id = fallback_cascade_id.clone();
    for row in rows {
        let Ok((idx, data)) = row else {
            parse_errors += 1;
            continue;
        };
        match decode_gen_metadata(&data) {
            Ok(d) => {
                // Optional nested drift is reported but does not throw away the row's tokens.
                parse_errors += d.optional_drift_count;
                if let Some(ref cid) = d.cascade_id {
                    detected_cascade_id = cid.clone();
                }
                decoded_rows.push((idx, d));
            }
            Err(_) => {
                parse_errors += 1;
            }
        }
    }

    let mut turns = Vec::new();
    for (idx, decoded) in decoded_rows {
        if !decoded.has_usage_stats {
            continue;
        }

        let (model_id, raw_model_id, is_known_model) =
            resolve_model_id(&decoded, dynamic_model_map);
        if !is_known_model {
            unknown_models.insert(raw_model_id.clone());
        }

        // Timestamp recovery chain (SPEC §3.2):
        // 1. Embedded ChatModel timestamp
        // 2. Step timestamp from `last_step_index`
        // 3. Step timestamp from `gen_metadata.field 2` step_indices
        // 4. Exact step timestamp at `idx`, then nearest step timestamp <= `idx`
        // A miss is reported as a parse error and the row is skipped: falling back to the
        // newest step timestamp (or file mtime) would attribute a historical event to the
        // current 15m bucket and corrupt calibration.
        let timestamp_sec = decoded
            .timestamp_sec
            .or_else(|| {
                decoded
                    .last_step_index
                    .and_then(|sidx| step_timestamps.get(&sidx).copied())
            })
            .or_else(|| {
                decoded
                    .step_indices
                    .iter()
                    .find_map(|sidx| step_timestamps.get(sidx).copied())
            })
            .or_else(|| step_timestamps.get(&idx).copied())
            .or_else(|| {
                step_timestamps
                    .iter()
                    .filter(|&(&sidx, _)| sidx <= idx)
                    .max_by_key(|&(&sidx, _)| sidx)
                    .map(|(_, &ts)| ts)
            });

        let Some(ts) = timestamp_sec else {
            // Report the recovery miss rather than silently using the newest step time or mtime.
            parse_errors += 1;
            continue;
        };

        let turn_cascade_id_raw = decoded
            .cascade_id
            .as_deref()
            .unwrap_or(&fallback_cascade_id);
        // Keep the dedup namespace stable: cascade metadata can appear later in a DB, and
        // using the LAST decoded row's cascade_id retroactively re-keys earlier turns.
        let turn_cascade_id = crate::privacy::sanitize_outbound_id(turn_cascade_id_raw, 128);
        let response_key_raw = decoded
            .response_id
            .clone()
            .or_else(|| decoded.generation_uuid.clone())
            .unwrap_or_else(|| format!("idx-{idx}"));
        let response_key = crate::privacy::sanitize_outbound_id(&response_key_raw, 128);
        // Include the per-DB path hash so two devices/databases with identical idx fallbacks
        // cannot collide on `<cascade>:idx-N`.
        let db_namespace = &fingerprint.path_hash[..16.min(fingerprint.path_hash.len())];
        let dedup_key = format!("{db_namespace}:{turn_cascade_id}:{response_key}");
        if turn_cascade_id.is_empty() || response_key.is_empty() {
            parse_errors += 1;
            continue;
        }

        let turn_total = decoded
            .input_tokens
            .saturating_add(decoded.cache_write_tokens)
            .saturating_add(decoded.cache_read_tokens)
            .saturating_add(decoded.thinking_tokens)
            .saturating_add(decoded.output_tokens);

        total_tokens = total_tokens.saturating_add(turn_total);
        if turn_total == 0 {
            zero_token_turns += 1;
        }

        if let Some(baseline) = baseline_ts_sec
            && ts < baseline
        {
            continue;
        }

        let context_tier = ContextTier::from_total_context(
            decoded.input_tokens,
            decoded.cache_write_tokens,
            decoded.cache_read_tokens,
        );

        turns.push(ParsedTurn {
            dedup_key,
            cascade_id: turn_cascade_id.to_string(),
            timestamp_sec: ts,
            model_id,
            raw_model_id,
            is_known_model,
            context_tier,
            input_tokens: decoded.input_tokens,
            cache_write_tokens: decoded.cache_write_tokens,
            cache_read_tokens: decoded.cache_read_tokens,
            thinking_tokens: decoded.thinking_tokens,
            output_tokens: decoded.output_tokens,
        });
    }

    Ok(Some(DbScanResult {
        cascade_id: detected_cascade_id,
        fingerprint,
        turns,
        step_count,
        total_tokens,
        parse_errors,
        zero_token_turns,
        unknown_models: unknown_models.into_iter().collect(),
    }))
}
