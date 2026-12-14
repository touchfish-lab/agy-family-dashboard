pub mod ledger;
pub mod privacy;
pub mod protobuf;
pub mod scanner;
pub mod types;

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::fs;

    use rusqlite::Connection;
    use tempfile::TempDir;

    use crate::ledger::{LocalLedger, MAX_QUEUE_AGE_SEC, MAX_QUEUE_ATTEMPTS};
    use crate::privacy::{assert_no_canary_leak, compute_email_hmac};
    use crate::protobuf::{
        ProtoError, decode_gen_metadata, decode_packed_varints, decode_wire_fields,
        wire_encode::{write_bytes_field, write_varint, write_varint_field},
    };
    use crate::scanner::{discover_conversation_dbs_outcome, scan_single_db};
    use crate::types::{
        AccountConfidence, AccountMode, ContextTier, ParserHealth, QuotaSnapshot, SessionOdometer,
        SyncPayload, UsageBucket15m, sanitize_outbound_payload,
    };

    /// Builds a synthetic Antigravity `gen_metadata.data` protobuf matching real 2.37.0 / 1.5.27 wire format,
    /// deliberately embedding sensitive canary secrets in sibling fields that must NEVER be extracted.
    #[allow(clippy::too_many_arguments)]
    fn build_synthetic_gen_metadata(
        cascade_id: &str,
        response_id: &str,
        explicit_model: Option<&str>,
        model_enum: &str,
        input_tokens: u64,
        cache_write: u64,
        cache_read: u64,
        thinking: u64,
        output: u64,
        step_idx: u64,
        canary_prompt: &str,
    ) -> Vec<u8> {
        let mut usage = Vec::new();
        write_varint_field(&mut usage, 1, 1532);
        write_varint_field(&mut usage, 2, input_tokens);
        write_varint_field(&mut usage, 3, thinking + output);
        if cache_write > 0 {
            write_varint_field(&mut usage, 4, cache_write);
        }
        if cache_read > 0 {
            write_varint_field(&mut usage, 5, cache_read);
        }
        write_varint_field(&mut usage, 9, thinking);
        write_varint_field(&mut usage, 10, output);
        write_bytes_field(&mut usage, 11, response_id.as_bytes());

        let mut chat_model = Vec::new();
        write_varint_field(&mut chat_model, 3, 1532);
        write_bytes_field(&mut chat_model, 4, &usage);
        // Embed sensitive prompt & OAuth canary in field 17 (must be ignored by decoder)
        write_bytes_field(&mut chat_model, 17, canary_prompt.as_bytes());
        if let Some(m) = explicit_model {
            write_bytes_field(&mut chat_model, 19, m.as_bytes());
        }

        for (k, v) in [
            ("model_enum", model_enum),
            ("cascade_id", cascade_id),
            ("last_step_index", &step_idx.to_string()),
        ] {
            let mut kv = Vec::new();
            write_bytes_field(&mut kv, 1, k.as_bytes());
            write_bytes_field(&mut kv, 2, v.as_bytes());
            write_bytes_field(&mut chat_model, 20, &kv);
        }

        let mut packed_steps = Vec::new();
        write_varint(&mut packed_steps, step_idx);

        let mut outer = Vec::new();
        write_bytes_field(&mut outer, 1, &chat_model);
        write_bytes_field(&mut outer, 2, &packed_steps);
        write_bytes_field(&mut outer, 4, b"gen-uuid-0001");
        // Embed sensitive workspace path canary in field 8
        write_bytes_field(&mut outer, 8, b"/home/secret-user/private-repo/secret.rs");
        outer
    }

    fn build_step_metadata(unix_sec: u64, canary_secret: &str) -> Vec<u8> {
        let mut ts = Vec::new();
        write_varint_field(&mut ts, 1, unix_sec);
        write_varint_field(&mut ts, 2, 123_456);

        let mut meta = Vec::new();
        write_bytes_field(&mut meta, 1, &ts);
        write_bytes_field(&mut meta, 20, canary_secret.as_bytes());
        meta
    }

    fn create_sample_db(
        dir: &TempDir,
        name: &str,
        rows: &[(i64, Vec<u8>, u64)],
        wal_mode: bool,
    ) -> std::path::PathBuf {
        let path = dir.path().join(name);
        let conn = Connection::open(&path).unwrap();
        if wal_mode {
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
        }
        conn.execute_batch(
            r#"
            CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
            CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB, size INTEGER NOT NULL DEFAULT 0);
            "#,
        )
        .unwrap();

        for (idx, data, ts) in rows {
            let sm = build_step_metadata(*ts, "CANARY_OAUTH_ya29.a0AfH6SMB_SECRET_TOKEN");
            conn.execute(
                "INSERT INTO steps (idx, metadata) VALUES (?1, ?2)",
                (idx, sm),
            )
            .unwrap();
            conn.execute(
                "INSERT INTO gen_metadata (idx, data, size) VALUES (?1, ?2, 0)",
                (idx, data),
            )
            .unwrap();
        }
        path
    }

    #[test]
    fn test_protobuf_decoding_and_long_context_tier() {
        let td = TempDir::new().unwrap();
        let ts = 1_796_912_341u64;
        // Total context = 5_000 + 10_000 + 195_000 = 210_000 >= 200_000 -> Gt200k!
        let row0 = build_synthetic_gen_metadata(
            "cascade-abc",
            "resp-1",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            5_000,
            10_000,
            195_000,
            12_000,
            4_000,
            0,
            "CANARY_PROMPT_TOP_SECRET_SQL_INJECTION",
        );
        // Standard context: 12_000 total < 200_000
        let row1 = build_synthetic_gen_metadata(
            "cascade-abc",
            "resp-2",
            None,
            "MODEL_PLACEHOLDER_M35",
            12_000,
            0,
            0,
            300,
            700,
            1,
            "CANARY_CODE_fn_secret_auth()",
        );

        let db_path = create_sample_db(
            &td,
            "cascade-abc.db",
            &[(0, row0, ts), (1, row1, ts + 60)],
            true,
        );
        let res = scan_single_db(&db_path, &HashMap::new(), None)
            .unwrap()
            .expect("scan result");

        assert_eq!(res.turns.len(), 2);
        assert_eq!(res.turns[0].model_id, "gemini-4-neon");
        assert_eq!(res.turns[0].context_tier, ContextTier::Gt200k);
        assert_eq!(res.turns[0].thinking_tokens, 12_000);
        assert_eq!(res.turns[0].output_tokens, 4_000);

        assert_eq!(res.turns[1].model_id, "claude-sonnet-4-6");
        assert_eq!(res.turns[1].context_tier, ContextTier::Standard);
        assert_eq!(res.turns[1].output_tokens, 700);
    }

    #[test]
    fn test_ledger_prevents_same_window_delete_and_tearing() {
        let td = TempDir::new().unwrap();
        let ledger_path = td.path().join("ledger.db");
        let mut ledger = LocalLedger::open(&ledger_path).unwrap();

        let ts = 1_796_912_400u64; // aligned inside a 15m bucket
        // Session A: 100k input, 1k output
        let row_a = build_synthetic_gen_metadata(
            "cascade-a",
            "resp-a",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            100_000,
            0,
            0,
            0,
            1_000,
            0,
            "prompt-a",
        );
        let db_a = create_sample_db(&td, "cascade-a.db", &[(0, row_a, ts)], false);
        let scan_a = scan_single_db(&db_a, &HashMap::new(), None)
            .unwrap()
            .unwrap();
        ledger
            .ingest_scan_result(
                &scan_a,
                AccountMode::Family,
                AccountConfidence::Verified,
                ts as i64,
            )
            .unwrap();

        // User deletes Session A from disk, then runs Session B in the exact same 15m bucket!
        fs::remove_file(&db_a).unwrap();

        let row_b = build_synthetic_gen_metadata(
            "cascade-b",
            "resp-b",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            10_000,
            0,
            0,
            0,
            50_000,
            0,
            "prompt-b",
        );
        let db_b = create_sample_db(&td, "cascade-b.db", &[(0, row_b, ts + 120)], false);
        let scan_b = scan_single_db(&db_b, &HashMap::new(), None)
            .unwrap()
            .unwrap();
        ledger
            .ingest_scan_result(
                &scan_b,
                AccountMode::Family,
                AccountConfidence::Verified,
                (ts + 120) as i64,
            )
            .unwrap();

        let mut active = BTreeSet::new();
        active.insert("cascade-b".to_string());
        ledger.reconcile_active_sessions(&active).unwrap();

        // Both Session A and Session B MUST be accurately summed (110k input, 51k output, 2 turns)!
        let dirty = ledger.load_dirty_buckets().unwrap();
        assert_eq!(dirty.len(), 1);
        assert_eq!(dirty[0].turn_count, 2);
        assert_eq!(dirty[0].input_tokens, 110_000);
        assert_eq!(dirty[0].output_tokens, 51_000);

        // And Session A should be marked inactive_on_disk for session.wipe auditing.
        let odometers = ledger.load_recent_odometers(0).unwrap();
        assert_eq!(odometers.len(), 2);
        assert!(odometers.iter().any(|o| !o.active_on_disk));
    }

    #[test]
    fn test_canary_privacy_firewall_blocks_any_secret_leak() {
        let td = TempDir::new().unwrap();
        let ledger_path = td.path().join("ledger.db");
        let mut ledger = LocalLedger::open(&ledger_path).unwrap();

        let canary_prompt = "CANARY_PROMPT_9981_SECRET_ALGORITHM";
        let canary_oauth = "ya29.a0AfH6SMB_SECRET_TOKEN";
        let canary_path = "/home/secret-user/private-repo/secret.rs";
        let canary_email = "alice.secret@example.com";
        let canary_cascade = "cascade-raw-uuid-7777";

        let row = build_synthetic_gen_metadata(
            canary_cascade,
            "resp-canary-1",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            15_000,
            2_000,
            30_000,
            1_000,
            2_500,
            0,
            canary_prompt,
        );
        let db = create_sample_db(&td, "canary.db", &[(0, row, 1_796_912_400)], false);
        let scan = scan_single_db(&db, &HashMap::new(), None).unwrap().unwrap();
        ledger
            .ingest_scan_result(
                &scan,
                AccountMode::Family,
                AccountConfidence::Verified,
                1_796_912_500,
            )
            .unwrap();

        let _email_hash = compute_email_hmac("family-salt-123", canary_email);

        let mut payload = SyncPayload {
            client_version: "0.1.0".to_string(),
            platform: "linux".to_string(),
            sent_at: 1_796_912_500,
            account_mode: AccountMode::Family,
            account_confidence: AccountConfidence::Verified,
            hooks_active: true,
            buckets: ledger.load_dirty_buckets().unwrap(),
            session_odometers: ledger.load_recent_odometers(0).unwrap(),
            quota_snapshots: vec![QuotaSnapshot {
                pool_id: "gemini_weekly".to_string(),
                remaining_fraction: 0.75,
                reset_at: Some(1_797_100_000),
                is_disabled: false,
                captured_at: 1_796_912_500,
                source: "agy_cli".to_string(),
            }],
            parser_health: ParserHealth {
                scanned_dbs: 1,
                parse_error_count: 0,
                zero_token_turns: 0,
                unknown_models: vec![],
            },
        };

        // Poison EVERY outbound string channel with local secrets, exactly as a new/protobuf-drifted
        // schema or a probe-derived field would. The production firewall must remove them all.
        let poison = |s: &str| format!("{s} {canary_email}");
        payload.client_version = poison(&payload.client_version);
        payload.platform = poison(&payload.platform);
        payload.buckets.push(UsageBucket15m {
            bucket_15m: 1_796_912_400,
            model_id: poison(canary_path),
            context_tier: ContextTier::Standard,
            turn_count: 1,
            input_tokens: 1,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 0,
            output_tokens: 0,
        });
        // A bucket whose id has no allowlisted characters must be dropped entirely.
        payload.buckets.push(UsageBucket15m {
            bucket_15m: 1_796_912_400,
            model_id: "é/秘密".to_string(),
            context_tier: ContextTier::Standard,
            turn_count: 1,
            input_tokens: 1,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 0,
            output_tokens: 0,
        });
        payload.session_odometers.push(SessionOdometer {
            session_hmac: poison("cascade_raw_uuid"),
            max_step_count: 1,
            max_total_tokens: 1,
            active_on_disk: true,
            last_seen_at: 1_796_912_500,
        });
        payload.session_odometers.push(SessionOdometer {
            session_hmac: "é/秘密".to_string(),
            max_step_count: 1,
            max_total_tokens: 1,
            active_on_disk: true,
            last_seen_at: 1_796_912_500,
        });
        payload.quota_snapshots.push(QuotaSnapshot {
            pool_id: poison(canary_path),
            remaining_fraction: 0.5,
            reset_at: None,
            is_disabled: false,
            captured_at: 1_796_912_500,
            source: poison(canary_email),
        });
        payload.quota_snapshots.push(QuotaSnapshot {
            pool_id: "é/秘密".to_string(),
            remaining_fraction: 0.5,
            reset_at: None,
            is_disabled: false,
            captured_at: 1_796_912_500,
            source: "agy_cli".to_string(),
        });
        payload.parser_health.unknown_models = vec![
            poison("CANARY_OAUTH_TOKEN"),
            poison("cascade_raw_uuid"),
            "é/秘密".to_string(),
        ];

        // This is the same production firewall called by `run_sync` right before transmission.
        sanitize_outbound_payload(&mut payload);

        let serialized = serde_json::to_string_pretty(&payload).unwrap();
        assert_no_canary_leak(
            &serialized,
            &[
                canary_prompt,
                canary_oauth,
                canary_path,
                canary_email,
                canary_cascade,
                "resp-canary-1",
                "秘密",
            ],
        )
        .expect("canary leak detected");

        // Assert every string channel, not just absence of the canary substrings.
        assert!(!payload.client_version.contains(' ') && !payload.client_version.contains('@'));
        assert!(!payload.platform.contains(' ') && !payload.platform.contains('@'));
        assert_eq!(payload.buckets.len(), 2); // the empty-id bucket was dropped
        for b in &payload.buckets {
            assert!(
                b.model_id
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
            );
        }
        assert_eq!(payload.session_odometers.len(), 2); // the empty-hmac odometer was dropped
        for o in &payload.session_odometers {
            assert!(!o.session_hmac.contains(' ') && !o.session_hmac.is_empty());
        }
        assert_eq!(payload.quota_snapshots.len(), 2); // empty pool_id snapshot was dropped
        for q in &payload.quota_snapshots {
            assert!(!q.pool_id.is_empty() && !q.pool_id.contains(' '));
            assert!(!q.source.contains('@'));
        }
        assert_eq!(payload.parser_health.unknown_models.len(), 2); // blank entry dropped
        for m in &payload.parser_health.unknown_models {
            assert!(!m.is_empty() && !m.contains(' '));
        }
    }

    #[test]
    fn test_wire_field_packed_varint_and_depth_limits() {
        // Field count bound: 4097 tiny varint fields must fail, 4096 must succeed.
        let mut too_many = Vec::new();
        for _ in 0..4097 {
            write_varint_field(&mut too_many, 99, 1);
        }
        assert!(matches!(
            decode_wire_fields(&too_many),
            Err(ProtoError::TooManyFields)
        ));
        let mut at_limit = Vec::new();
        for _ in 0..4096 {
            write_varint_field(&mut at_limit, 99, 1);
        }
        assert_eq!(decode_wire_fields(&at_limit).unwrap().len(), 4096);

        // Packed varint count bound (each varint is a single byte).
        let mut too_many_packed = vec![1u8; 4097];
        assert!(matches!(
            decode_packed_varints(&too_many_packed),
            Err(ProtoError::TooManyPackedVarints)
        ));
        too_many_packed.pop();
        assert_eq!(decode_packed_varints(&too_many_packed).unwrap().len(), 4096);

        // Single varint byte-count bound (11 continuation bytes).
        let mut overlong = vec![0x80u8; 11];
        overlong.push(0);
        assert_eq!(
            decode_packed_varints(&overlong).unwrap_err().to_string(),
            "varint overflow"
        );

        // Nested decode depth: gen_metadata -> chat_model -> usage/timing/kv is 3 levels;
        // a corrupt nested timing message is counted as drift (not swallowed, not fatal).
        let mut timing = Vec::new();
        write_bytes_field(&mut timing, 4, &[0x80]); // truncated varint -> UnexpectedEof
        let mut chat_model = Vec::new();
        write_bytes_field(&mut chat_model, 9, &timing);
        let mut outer = Vec::new();
        write_bytes_field(&mut outer, 1, &chat_model);
        assert_eq!(decode_gen_metadata(&outer).unwrap().optional_drift_count, 1);

        // Malformed packed step indices are protocol drift, not an empty list.
        let mut bad_steps = Vec::new();
        write_bytes_field(&mut bad_steps, 2, &[0x80]);
        assert!(matches!(
            decode_gen_metadata(&bad_steps),
            Err(ProtoError::UnexpectedEof)
        ));
    }

    #[test]
    fn test_gen_metadata_drift_is_reported_as_parse_error() {
        let td = TempDir::new().unwrap();
        // Truncated nested usage_stats: previous decoder silently ignored the error.
        let mut chat = Vec::new();
        write_bytes_field(&mut chat, 4, &[0x80]);
        let mut bad_top = Vec::new();
        write_bytes_field(&mut bad_top, 1, &chat);
        let db = create_sample_db(&td, "drift.db", &[(0, bad_top, 1_796_912_400)], false);
        let res = scan_single_db(&db, &HashMap::new(), None).unwrap().unwrap();
        assert_eq!(res.parse_errors, 1);
        assert!(res.turns.is_empty());

        // Optional nested drift (timing + kv) must be counted without losing the billable
        // tokens from a sibling usage_stats blob (graceful-degradation fix).
        let base = build_synthetic_gen_metadata(
            "cascade-sibling",
            "resp-sibling",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            700,
            0,
            0,
            0,
            30,
            0,
            "CANARY_PROMPT_TOP_SECRET",
        );
        let top = decode_wire_fields(&base).unwrap();
        let chat_bytes = top
            .iter()
            .find(|f| f.number == 1)
            .and_then(|f| match f.value {
                crate::protobuf::WireValue::Bytes(b) => Some(b.to_vec()),
                _ => None,
            })
            .unwrap();
        let mut amended = chat_bytes;
        write_bytes_field(&mut amended, 9, &[0x80]); // corrupt timing blob
        write_bytes_field(&mut amended, 20, &[0x80]); // corrupt kv blob
        let mut row = Vec::new();
        write_bytes_field(&mut row, 1, &amended);
        // Keep the original packed step index / generation UUID fields verbatim.
        for f in top.iter().filter(|f| f.number != 1) {
            match f.value {
                crate::protobuf::WireValue::Bytes(b) => write_bytes_field(&mut row, f.number, b),
                crate::protobuf::WireValue::Varint(v) => write_varint_field(&mut row, f.number, v),
                _ => {}
            }
        }
        let db = create_sample_db(&td, "sibling.db", &[(0, row, 1_796_912_400)], false);
        let res = scan_single_db(&db, &HashMap::new(), None).unwrap().unwrap();
        assert_eq!(res.parse_errors, 2);
        assert_eq!(
            res.turns.len(),
            1,
            "billable tokens must survive sibling drift"
        );
        assert_eq!(res.turns[0].input_tokens, 700);

        // A well-formed row whose only step metadata is timestamp-less must be a reported
        // miss: the recovery chain has nothing to fall back to (no newest-step-time hack).
        let row = build_synthetic_gen_metadata(
            "cascade-no-ts",
            "resp-no-ts",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            1_000,
            0,
            0,
            0,
            100,
            0,
            "prompt-canary",
        );
        conn_insert_step_only(&td, "no-ts.db", &row);
        let res = scan_single_db(&td.path().join("no-ts.db"), &HashMap::new(), None)
            .unwrap()
            .unwrap();
        assert!(
            res.turns.is_empty(),
            "a timestamp-less step is not a valid fallback"
        );
        assert_eq!(res.parse_errors, 1);
    }

    /// Builds a DB whose step metadata is only a canary-bearing, timestamp-less blob, so the
    /// recovery chain has nothing to fall back to (the newest-step-time fallback is gone).
    fn conn_insert_step_only(td: &TempDir, name: &str, data: &[u8]) {
        let path = td.path().join(name);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        let mut step_meta = Vec::new();
        write_bytes_field(&mut step_meta, 20, b"CANARY_OAUTH_SECRET");
        conn.execute(
            "INSERT INTO steps (idx, metadata) VALUES (0, ?1)",
            [step_meta],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO gen_metadata (idx, data) VALUES (0, ?1)",
            [data],
        )
        .unwrap();
    }

    #[test]
    fn test_timestamp_recovery_reports_miss_instead_of_newest_step() {
        let td = TempDir::new().unwrap();
        let row = build_synthetic_gen_metadata(
            "cascade-miss",
            "resp-miss",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            1_000,
            0,
            0,
            0,
            100,
            0,
            "prompt-canary",
        );
        let path = td.path().join("miss.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
             CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
        )
        .unwrap();
        // A much later step (idx=500) with a valid timestamp. gen_metadata.idx=0 has
        // last_step_index=0 and packed step_indices=[0], so no chain entry matches idx 500.
        let later = build_step_metadata(1_796_913_600, "CANARY_OAUTH_SECRET");
        conn.execute(
            "INSERT INTO steps (idx, metadata) VALUES (500, ?1)",
            [later],
        )
        .unwrap();
        conn.execute("INSERT INTO gen_metadata (idx, data) VALUES (0, ?1)", [row])
            .unwrap();
        drop(conn);
        let res = scan_single_db(&path, &HashMap::new(), None)
            .unwrap()
            .unwrap();
        assert!(
            res.turns.is_empty(),
            "must not use the newest step timestamp"
        );
        assert_eq!(res.parse_errors, 1);
        assert_eq!(res.step_count, 1);
    }

    #[test]
    fn test_immutable_branch_scans_db_without_wal() {
        let td = TempDir::new().unwrap();
        let row = build_synthetic_gen_metadata(
            "cascade-immutable",
            "resp-immutable",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            7_000,
            0,
            0,
            100,
            300,
            0,
            "CANARY_PROMPT_SECRET",
        );
        // `wal_mode=false` leaves no nonempty -wal; open_db_safely must take immutable=1.
        let db = create_sample_db(&td, "immutable.db", &[(0, row, 1_796_912_400)], false);
        assert!(
            !format!("{}-wal", db.display())
                .parse::<std::path::PathBuf>()
                .unwrap()
                .exists()
        );
        let res = scan_single_db(&db, &HashMap::new(), None).unwrap().unwrap();
        assert_eq!(res.turns.len(), 1);
        assert_eq!(res.turns[0].input_tokens, 7_000);
        assert_eq!(res.parse_errors, 0);
        assert_eq!(res.fingerprint.wal_size, 0);
        assert!(res.fingerprint.db_mtime_ns > 0);
    }

    #[test]
    fn test_wal_copy_fallback_reads_uncommitted_frames() {
        let td = TempDir::new().unwrap();
        let db = td.path().join("wal-copy.db");
        let row = build_synthetic_gen_metadata(
            "cascade-wal",
            "resp-wal",
            Some("gemini-4-neon"),
            "MODEL_PLACEHOLDER_M532",
            9_000,
            0,
            0,
            100,
            400,
            0,
            "CANARY_PROMPT_SECRET",
        );
        let step_meta = build_step_metadata(1_796_912_400, "CANARY_OAUTH_SECRET");
        {
            let conn = Connection::open(&db).unwrap();
            conn.pragma_update(None, "journal_mode", "WAL").unwrap();
            conn.execute_batch(
                "CREATE TABLE steps (idx INTEGER PRIMARY KEY, metadata BLOB);
                 CREATE TABLE gen_metadata (idx INTEGER PRIMARY KEY, data BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO steps (idx, metadata) VALUES (0, ?1)",
                [step_meta.clone()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO gen_metadata (idx, data) VALUES (0, ?1)",
                [row.clone()],
            )
            .unwrap();
            // Keep the connection (and -shm) open so a plain read-only open cannot rely on
            // the live -shm; the WAL-copy fallback must still see these frames.
            let res = scan_single_db(&db, &HashMap::new(), None).unwrap().unwrap();
            assert_eq!(res.turns.len(), 1);
            assert_eq!(res.turns[0].input_tokens, 9_000);
            assert_eq!(res.parse_errors, 0);
            assert!(fs::metadata(format!("{}-wal", db.display())).unwrap().len() > 0);
        }
    }

    #[test]
    fn test_discovery_reports_unreadable_dirs() {
        let td = TempDir::new().unwrap();
        let root = td.path().join("root");
        let dir = root.join("antigravity/conversations");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("cascade.db"), b"not-a-db").unwrap();
        let good = discover_conversation_dbs_outcome(&root, &[]);
        assert_eq!(good.paths.len(), 1);
        assert!(
            good.errors.is_empty(),
            "missing dirs are normal, not errors"
        );
        // A regular file where a conversations directory is expected is a genuine read_dir error.
        let file_root = td.path().join("file-root");
        fs::create_dir_all(file_root.join("antigravity")).unwrap();
        fs::write(file_root.join("antigravity/conversations"), b"x").unwrap();
        let bad = discover_conversation_dbs_outcome(&file_root, &[]);
        assert!(!bad.errors.is_empty());
        assert_eq!(bad.errors[0].1.kind(), std::io::ErrorKind::NotADirectory);
    }

    #[test]
    fn test_queue_expiry_and_max_attempt_policy() {
        let td = TempDir::new().unwrap();
        let ledger = LocalLedger::open(&td.path().join("ledger.db")).unwrap();
        let payload = SyncPayload {
            client_version: "0.1.0".to_string(),
            platform: "linux".to_string(),
            sent_at: 100,
            account_mode: AccountMode::Family,
            account_confidence: AccountConfidence::Verified,
            hooks_active: true,
            buckets: vec![],
            session_odometers: vec![],
            quota_snapshots: vec![],
            parser_health: ParserHealth::default(),
        };
        let now = 1_796_912_400;
        ledger.enqueue_payload(&payload, now).unwrap();
        assert_eq!(ledger.queued_payload_count().unwrap(), 1);
        // Wall-clock expiry: 7d + 1s later the row is discarded, not retried forever.
        let due = ledger
            .due_queued_payloads(now + MAX_QUEUE_AGE_SEC + 1)
            .unwrap();
        assert!(due.is_empty());
        assert_eq!(ledger.queued_payload_count().unwrap(), 0);
        assert_eq!(ledger.queue_discarded_count().unwrap(), 1);

        // Max-attempt cap is independent of the wall clock.
        let id = ledger.enqueue_payload(&payload, now).unwrap();
        ledger
            .mark_queued_retry(id, MAX_QUEUE_ATTEMPTS - 1, now)
            .unwrap();
        assert!(ledger.due_queued_payloads(now).unwrap().is_empty());
        assert_eq!(ledger.queue_discarded_count().unwrap(), 2);
    }
}
