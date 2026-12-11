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

    use crate::ledger::LocalLedger;
    use crate::privacy::{assert_no_canary_leak, compute_email_hmac};
    use crate::protobuf::wire_encode::{write_bytes_field, write_varint, write_varint_field};
    use crate::scanner::scan_single_db;
    use crate::types::{
        AccountConfidence, AccountMode, ContextTier, ParserHealth, QuotaSnapshot, SyncPayload,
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
            conn.execute("INSERT INTO steps (idx, metadata) VALUES (?1, ?2)", (idx, sm))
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

        let db_path = create_sample_db(&td, "cascade-abc.db", &[(0, row0, ts), (1, row1, ts + 60)], true);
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
        let scan_a = scan_single_db(&db_a, &HashMap::new(), None).unwrap().unwrap();
        ledger
            .ingest_scan_result(&scan_a, AccountMode::Family, AccountConfidence::Verified, ts as i64)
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
        let scan_b = scan_single_db(&db_b, &HashMap::new(), None).unwrap().unwrap();
        ledger
            .ingest_scan_result(&scan_b, AccountMode::Family, AccountConfidence::Verified, (ts + 120) as i64)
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
            .ingest_scan_result(&scan, AccountMode::Family, AccountConfidence::Verified, 1_796_912_500)
            .unwrap();

        let _email_hash = compute_email_hmac("family-salt-123", canary_email);

        let payload = SyncPayload {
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
            ],
        )
        .expect("canary leak detected");
    }
}
