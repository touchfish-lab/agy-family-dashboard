use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::time::Duration;

use agyfd_core::ledger::LocalLedger;
use agyfd_core::scanner::{compute_fingerprint, discover_conversation_dbs, scan_single_db};
use agyfd_core::types::{CachedGuardrail, ParserHealth, SyncPayload};
use anyhow::{bail, Context, Result};
use chrono::Utc;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{current_platform, ClientConfig};
use crate::hooks::are_hooks_installed;
use crate::probe::{probe_quota_and_account, resolve_account_state};

pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Device tokens and invite codes must never travel over plaintext HTTP. Local development over
/// loopback is allowed explicitly so `?demo=1` / local self-hosting stays usable.
pub fn require_https(url: &str) -> Result<()> {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        bail!("invalid server URL");
    };
    if parsed.scheme() == "https" {
        return Ok(());
    }
    if parsed.scheme() == "http"
        && matches!(parsed.host_str(), Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1"))
    {
        return Ok(());
    }
    bail!("refusing to send device credentials over plaintext HTTP (use https://)");
}

/// Strict outbound identifier allowlist. Mirrors the server-side `safeIdentifier` and guarantees
/// that strings decoded from local protobuf/JSON cannot leak prompts, paths or emails in JSON.
pub fn safe_outbound_id(v: &str, max_len: usize) -> String {
    v.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
        .take(max_len)
        .collect()
}

#[derive(Debug, Deserialize)]
pub struct JoinResponse {
    pub device_id: String,
    pub device_token: String,
    pub member_name: String,
    pub family_salt: String,
    pub family_email_hmacs: Vec<String>,
    pub quota_anchor_enabled: bool,
    pub unknown_account_policy: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct SyncResponse {
    #[serde(default)]
    #[allow(dead_code)]
    pub accepted_buckets: usize,
    /// Exact (bucket_15m, model_id, context_tier) keys the server persisted. The client must
    /// clear ONLY these from its dirty queue (never infer from `accepted_buckets` or HTTP 200).
    #[serde(default)]
    pub acknowledged_buckets: Option<Vec<AcknowledgedBucket>>,
    pub guardrail: Option<CachedGuardrail>,
    pub family_salt: Option<String>,
    pub family_email_hmacs: Option<Vec<String>>,
    pub unknown_account_policy: Option<String>,
    pub pending_command: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AcknowledgedBucket {
    pub bucket_15m: i64,
    pub model_id: String,
    pub context_tier: String,
}

#[derive(Debug, Serialize)]
struct JoinRequest<'a> {
    invite_code: &'a str,
    device_name: &'a str,
    platform: &'a str,
    client_version: &'a str,
}

/// Parses either `agyfd://join?server=https://...&code=XXXX` or explicit server + code.
pub fn parse_join_uri(raw: &str) -> Result<(String, String)> {
    if let Some(query) = raw.strip_prefix("agyfd://join?") {
        let mut server = None;
        let mut code = None;
        for part in query.split('&') {
            if let Some((k, v)) = part.split_once('=') {
                let decoded = url_decode_simple(v);
                match k {
                    "server" => server = Some(decoded),
                    "code" => code = Some(decoded),
                    _ => {}
                }
            }
        }
        let s = server.context("missing `server` parameter in join URI")?;
        let c = code.context("missing `code` parameter in join URI")?;
        return Ok((s.trim_end_matches('/').to_string(), c));
    }
    bail!("invalid join URI (expected agyfd://join?server=...&code=...)");
}

fn url_decode_simple(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(val) = u8::from_str_radix(hex_str, 16)
        {
            out.push(val as char);
            i += 3;
            continue;
        } else if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
            continue;
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Exchanges a short-lived one-time invite code for a persistent device token.
pub fn execute_join(
    server_url: &str,
    invite_code: &str,
    device_name: &str,
    backfill_hours: u64,
) -> Result<ClientConfig> {
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        // Never replay the persistent device token / one-time invite code to a redirect target.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let url = format!("{}/api/v1/join", server_url.trim_end_matches('/'));
    require_https(&url)?;
    let resp = client
        .post(&url)
        .json(&JoinRequest {
            invite_code,
            device_name,
            platform: current_platform(),
            client_version: CLIENT_VERSION,
        })
        .send()
        .context("failed to reach agy-family-dashboard server")?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().unwrap_or_default();
        bail!("join rejected ({status}): {body}");
    }

    let jr: JoinResponse = resp.json()?;
    let cfg = ClientConfig {
        server_url: server_url.trim_end_matches('/').to_string(),
        device_id: jr.device_id,
        device_name: device_name.to_string(),
        device_token: jr.device_token,
        member_name: jr.member_name,
        family_salt: jr.family_salt,
        family_email_hmacs: jr.family_email_hmacs,
        quota_anchor_enabled: jr.quota_anchor_enabled,
        unknown_account_policy: jr
            .unknown_account_policy
            .unwrap_or_else(|| "family".to_string()),
        extra_roots: vec![],
    };
    cfg.save()?;

    // Initialize baseline watermark so months of pre-family personal history are NOT uploaded.
    let ledger = LocalLedger::open(&ClientConfig::ledger_path()?)?;
    let now = Utc::now().timestamp();
    let baseline = now - (backfill_hours as i64) * 3600;
    ledger.set_join_baseline_at(baseline)?;
    let _ = ledger.ensure_device_hmac_secret()?;

    Ok(cfg)
}

/// Executes a single-instance locked incremental scan + quota probe + HTTPS sync.
pub fn run_sync(dry_run: bool, skip_quota: bool) -> Result<SyncPayload> {
    // Acquire non-blocking single-instance lock so Stop Hook & 10m scheduler never collide.
    let lock_file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(ClientConfig::lock_path()?)?;
    if lock_file.try_lock_exclusive().is_err() {
        bail!("another agyfd sync is already running");
    }

    let mut cfg = ClientConfig::load()?;
    let mut ledger = LocalLedger::open(&ClientConfig::ledger_path()?)?;
    let now_sec = Utc::now().timestamp();
    let baseline = ledger.get_join_baseline_at()?;

    // 1. Quota & account probe
    let probe = if skip_quota {
        crate::probe::ProbeOutcome::default()
    } else {
        probe_quota_and_account(&cfg.family_salt, now_sec)
    };

    if !probe.dynamic_models.is_empty() {
        let mut map = ledger.get_dynamic_model_map()?;
        map.extend(probe.dynamic_models.clone());
        ledger.set_dynamic_model_map(&map)?;
    }

    let (account_mode, account_confidence) = resolve_account_state(
        &ledger,
        &cfg.family_email_hmacs,
        &cfg.unknown_account_policy,
        probe.account_email_hmac.as_deref(),
        now_sec,
    );

    // 2. Discover & incrementally scan local conversation DBs
    let root = ClientConfig::gemini_root()?;
    let dbs = discover_conversation_dbs(&root, &cfg.extra_roots);
    let dynamic_map = ledger.get_dynamic_model_map()?;

    let mut active_cascades = BTreeSet::new();
    let mut skipped_busy = false;
    let mut health = ParserHealth::default();
    let mut unknown_models = BTreeSet::new();

    for db_path in &dbs {
        let Ok(fp) = compute_fingerprint(db_path) else {
            skipped_busy = true;
            continue;
        };
        if let Some(cached_cid) = ledger.get_unchanged_cascade_id(&fp)? {
            active_cascades.insert(cached_cid);
            continue;
        }
        health.scanned_dbs += 1;
        match scan_single_db(db_path, &dynamic_map, baseline) {
            Ok(Some(res)) => {
                active_cascades.insert(res.cascade_id.clone());
                health.parse_error_count += res.parse_errors;
                health.zero_token_turns += res.zero_token_turns;
                for um in &res.unknown_models {
                    unknown_models.insert(um.clone());
                }
                ledger.ingest_scan_result(&res, account_mode, account_confidence, now_sec)?;
            }
            Ok(None) => {
                // DB may be temporarily locked (SQLITE_BUSY) or non-conversation DB; avoid false session.wipe
                skipped_busy = true;
            }
            Err(_) => {
                skipped_busy = true;
                health.parse_error_count += 1;
            }
        }
    }
    health.unknown_models = unknown_models.into_iter().collect();

    if !skipped_busy {
        ledger.reconcile_active_sessions(&active_cascades)?;
    }

    let dirty_buckets = ledger.load_dirty_buckets()?;
    let odometers = ledger.load_recent_odometers(now_sec - 86_400)?;

    let mut payload = SyncPayload {
        client_version: CLIENT_VERSION.to_string(),
        platform: current_platform().to_string(),
        sent_at: now_sec,
        account_mode,
        account_confidence,
        hooks_active: are_hooks_installed(),
        buckets: dirty_buckets.clone(),
        session_odometers: odometers,
        quota_snapshots: probe.quotas,
        parser_health: health,
    };
    // Enforce the strict outbound allowlist on every string channel right before transmission.
    agyfd_core::types::sanitize_outbound_payload(&mut payload);

    if dry_run {
        return Ok(payload);
    }

    ledger.record_last_audit_payload(&payload)?;

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        // A 30x must never replay the Bearer token + whole payload to another host.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // Drain any previously queued offline transient payloads (e.g. quota snapshots) first.
    let mut queue_blocked = false;
    for (qid, queued_json, attempts) in ledger.due_queued_payloads(now_sec)? {
        match send_raw_sync(&client, &cfg, &queued_json) {
            Ok(sr) => {
                ledger.delete_queued_payload(qid)?;
                apply_sync_response(&mut cfg, &ledger, sr)?;
            }
            Err(SyncError::UpgradeRequired(msg)) => {
                bail!("HTTP 426 Upgrade Required: {msg}");
            }
            Err(SyncError::Permanent(msg)) => {
                // Drop permanently rejected queued payload (e.g. revoked token / 400) so it does not loop forever
                ledger.delete_queued_payload(qid)?;
                bail!("sync permanently rejected by server: {msg}");
            }
            Err(SyncError::Transient) => {
                ledger.mark_queued_retry(qid, attempts, now_sec)?;
                queue_blocked = true;
                break;
            }
        }
    }

    // Dirty buckets stay in `dirty_buckets` until confirmed, so only enqueue transient quota snapshots
    // (never duplicate `dirty_buckets` into `sync_queue`).
    let enqueue_transient_if_needed = |ledger: &LocalLedger, payload: &SyncPayload| -> Result<()> {
        if !payload.quota_snapshots.is_empty() {
            let mut transient = payload.clone();
            transient.buckets.clear();
            ledger.enqueue_payload(&transient, now_sec)?;
        }
        Ok(())
    };

    if queue_blocked {
        enqueue_transient_if_needed(&ledger, &payload)?;
        let _ = lock_file.unlock();
        return Ok(payload);
    }

    let body = serde_json::to_string(&payload)?;
    match send_raw_sync(&client, &cfg, &body) {
        Ok(sr) => {
            // Only clear buckets the server explicitly confirmed. Older servers (without
            // acknowledged_buckets) can only safely clear when the whole batch was accepted.
            let ack = sr.acknowledged_buckets.clone();
            if let Some(keys) = ack {
                let acked: std::collections::BTreeSet<(i64, &str, &str)> = keys
                    .iter()
                    .map(|k| (k.bucket_15m, k.model_id.as_str(), k.context_tier.as_str()))
                    .collect();
                let confirmed: Vec<_> = dirty_buckets
                    .iter()
                    .filter(|b| acked.contains(&(b.bucket_15m, b.model_id.as_str(), b.context_tier.as_str())))
                    .cloned()
                    .collect();
                ledger.clear_dirty_buckets(&confirmed)?;
            } else if sr.accepted_buckets == dirty_buckets.len() {
                ledger.clear_dirty_buckets(&dirty_buckets)?;
            }
            apply_sync_response(&mut cfg, &ledger, sr)?;
        }
        Err(SyncError::UpgradeRequired(msg)) => {
            bail!("HTTP 426 Upgrade Required: {msg}");
        }
        Err(SyncError::Permanent(msg)) => {
            bail!("sync permanently rejected by server: {msg}");
        }
        Err(SyncError::Transient) => {
            enqueue_transient_if_needed(&ledger, &payload)?;
        }
    }

    let _ = lock_file.unlock();
    Ok(payload)
}

enum SyncError {
    UpgradeRequired(String),
    Permanent(String),
    Transient,
}

fn send_raw_sync(
    client: &reqwest::blocking::Client,
    cfg: &ClientConfig,
    json_body: &str,
) -> std::result::Result<SyncResponse, SyncError> {
    let url = format!("{}/api/v1/sync", cfg.server_url);
    if require_https(&url).is_err() {
        return Err(SyncError::Permanent(format!(
            "refusing to send device credentials over plaintext HTTP: {url}"
        )));
    }
    let resp = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", cfg.device_token))
        .header("Content-Type", "application/json")
        .header("X-Agyfd-Client-Version", CLIENT_VERSION)
        .body(json_body.to_string())
        .send()
        .map_err(|_| SyncError::Transient)?;

    let status = resp.status();
    if status.as_u16() == 426 {
        let msg = resp.text().unwrap_or_else(|_| "client version outdated".to_string());
        return Err(SyncError::UpgradeRequired(msg));
    }
    if status.is_client_error() && status.as_u16() != 408 && status.as_u16() != 429 {
        let msg = resp.text().unwrap_or_else(|_| status.to_string());
        return Err(SyncError::Permanent(format!("HTTP {}: {msg}", status.as_u16())));
    }
    if !status.is_success() {
        return Err(SyncError::Transient);
    }
    resp.json::<SyncResponse>()
        .map_err(|_| SyncError::Transient)
}

fn apply_sync_response(
    cfg: &mut ClientConfig,
    ledger: &LocalLedger,
    sr: SyncResponse,
) -> Result<()> {
    let mut cfg_changed = false;
    if let Some(salt) = sr.family_salt
        && salt != cfg.family_salt
    {
        cfg.family_salt = salt;
        cfg_changed = true;
    }
    if let Some(hmacs) = sr.family_email_hmacs
        && hmacs != cfg.family_email_hmacs
    {
        cfg.family_email_hmacs = hmacs;
        cfg_changed = true;
    }
    if let Some(pol) = sr.unknown_account_policy
        && pol != cfg.unknown_account_policy
    {
        cfg.unknown_account_policy = pol;
        cfg_changed = true;
    }
    if cfg_changed {
        cfg.save()?;
    }
    if let Some(mut g) = sr.guardrail {
        // Preserve local burst confirmation if still valid
        if let Ok(prev) = ledger.get_cached_guardrail() {
            g.burst_confirmed_until = prev.burst_confirmed_until;
        }
        ledger.set_cached_guardrail(&g)?;
    }
    if let Some(cmd) = sr.pending_command.as_deref()
        && cmd == "force_rescan"
    {
        let _ = ledger.clear_file_fingerprints();
    }
    Ok(())
}

/// Requests a 5-minute single-use signed login ticket URL from the server.
pub fn request_open_url() -> Result<String> {
    let cfg = ClientConfig::load()?;
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()?;
    let url = format!("{}/api/v1/auth/open-ticket", cfg.server_url);
    require_https(&url)?;
    let resp = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", cfg.device_token))
        .json(&json!({}))
        .send()?;
    if !resp.status().is_success() {
        bail!("failed to create open ticket: {}", resp.status());
    }
    let v: serde_json::Value = resp.json()?;
    v.get("url")
        .and_then(|s| s.as_str())
        .map(str::to_string)
        .context("server response missing url")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_join_uri() {
        let (server, code) = parse_join_uri(
            "agyfd://join?server=https%3A%2F%2Ffam.example.com%2F&code=abc123",
        )
        .unwrap();
        assert_eq!(server, "https://fam.example.com");
        assert_eq!(code, "abc123");
        assert!(parse_join_uri("https://example.com").is_err());
    }
}
