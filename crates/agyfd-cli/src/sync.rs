use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::time::Duration;

use agyfd_core::ledger::{LocalLedger, MAX_QUEUE_ATTEMPTS};
use agyfd_core::scanner::{compute_fingerprint, discover_conversation_dbs_outcome, scan_single_db};
use agyfd_core::types::{CachedGuardrail, ParserHealth, SyncPayload, UsageBucket15m};
use anyhow::{Context, Result, bail};
use chrono::Utc;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::config::{ClientConfig, current_platform};
use crate::hooks::{are_hooks_installed, refresh_window_summary};
use crate::probe::{probe_quota_and_account, resolve_account_state};

pub const CLIENT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Client-side offline queue drop policy, aligned with the ledger's `MAX_QUEUE_ATTEMPTS`
/// (48 retries) but stricter on age: quota snapshots older than 24h are stale, so retrying
/// them is pointless even if the ledger still holds them for up to 7 days.
const MAX_QUEUE_AGE_SECONDS: i64 = 24 * 3600;

/// Device tokens and invite codes must never travel over plaintext HTTP. Local development over
/// loopback is allowed explicitly so local self-hosting stays usable.
pub fn require_https(url: &str) -> Result<()> {
    let Ok(parsed) = reqwest::Url::parse(url) else {
        bail!("invalid server URL");
    };
    if parsed.scheme() == "https" {
        return Ok(());
    }
    if parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("localhost") | Some("127.0.0.1") | Some("[::1]") | Some("::1")
        )
    {
        return Ok(());
    }
    bail!("refusing to send device credentials over plaintext HTTP (use https://)");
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
    let discovery = discover_conversation_dbs_outcome(&root, &cfg.extra_roots);
    let dbs = discovery.paths;
    let dynamic_map = ledger.get_dynamic_model_map()?;

    let mut active_cascades = BTreeSet::new();
    let mut skipped_busy = false;
    let mut health = ParserHealth {
        // Discovery `read_dir`/entry errors are parser drift too; never discard them silently.
        parse_error_count: discovery.errors.len() as u64,
        ..ParserHealth::default()
    };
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

    // `/afd` slash commands must render in <30ms from a single `kv_state` key. Do the one
    // GROUP BY here (sync already holds the single-instance lock), never in PreInvocation.
    // A cache refresh failure must not prevent a sync.
    if let Err(e) = refresh_window_summary(&ledger, now_sec) {
        eprintln!("Warning: could not refresh /afd window cache: {e}");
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

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(20))
        // A 30x must never replay the Bearer token + whole payload to another host.
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    // `/afd confirm-burst` is local-only in PreInvocation; forward it here (best effort,
    // 20s client timeout already applies) so the server's override row is still created.
    if ledger
        .get_cached_guardrail()
        .map(|g| g.burst_confirmed_until.is_some_and(|u| u > now_sec))
        .unwrap_or(false)
    {
        send_burst_confirmation(&client, &cfg);
    }

    // Drain any previously queued offline transient payloads (e.g. quota snapshots). A single
    // failing queue entry must never stop the fresh payload from being sent (head-of-line
    // blocking): on a transient failure we back off that entry and continue with our own request.
    // Cap by both attempts and number of payloads so a slow/rejecting server cannot keep a
    // huge backlog alive for unbounded time.
    for (qid, queued_json, attempts) in ledger.due_queued_payloads(now_sec)?.into_iter().take(20) {
        // Client-side drop policy: never retry a hopeless/stale entry. `sent_at` is the
        // payload's own creation time (see SyncPayload), so no ledger-side change is needed.
        let sent_at = serde_json::from_str::<serde_json::Value>(&queued_json)
            .ok()
            .and_then(|v| v.get("sent_at").and_then(|s| s.as_i64()))
            .unwrap_or(0);
        if let Some(reason) = queue_drop_reason(attempts, sent_at, now_sec) {
            let _ = ledger.delete_queued_payload(qid);
            eprintln!("Warning: dropped queued sync payload ({reason})");
            continue;
        }
        match send_raw_sync(&client, &cfg, &queued_json) {
            Ok(sr) => {
                ledger.delete_queued_payload(qid)?;
                // `agyfd audit` shows the exact body last put on the wire (queued path included).
                ledger.record_last_audit_body(&queued_json)?;
                apply_sync_response(&mut cfg, &ledger, sr)?;
            }
            Err(SyncError::UpgradeRequired(msg)) => {
                bail!("HTTP 426 Upgrade Required: {msg}");
            }
            Err(SyncError::Permanent(msg) | SyncError::Protocol(msg)) => {
                // Drop permanently rejected/protocol-incompatible queued payloads so they
                // cannot loop forever. dirty_buckets are untouched (ack semantics intact).
                ledger.delete_queued_payload(qid)?;
                bail!("sync rejected by server: {msg}");
            }
            Err(SyncError::Transient) => {
                ledger.mark_queued_retry(qid, attempts, now_sec)?;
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

    let body = serde_json::to_string(&payload)?;
    match send_raw_sync(&client, &cfg, &body) {
        Ok(sr) => {
            // Only clear buckets the server explicitly confirmed. Older servers (without
            // acknowledged_buckets) can only safely clear when the whole batch was accepted.
            let confirmed = confirmed_buckets(&dirty_buckets, &sr);
            ledger.clear_dirty_buckets(&confirmed)?;
            ledger.record_last_audit_body(&body)?;
            apply_sync_response(&mut cfg, &ledger, sr)?;
        }
        Err(SyncError::UpgradeRequired(msg)) => {
            bail!("HTTP 426 Upgrade Required: {msg}");
        }
        Err(SyncError::Permanent(msg) | SyncError::Protocol(msg)) => {
            bail!("sync rejected by server: {msg}");
        }
        Err(SyncError::Transient) => {
            enqueue_transient_if_needed(&ledger, &payload)?;
        }
    }

    let _ = fs2::FileExt::unlock(&lock_file);
    Ok(payload)
}

/// Returns `Some(reason)` when a queued offline payload must be dropped instead of retried:
/// exceeded retry budget (mirrors the ledger's MAX_QUEUE_ATTEMPTS) or too old for its quota
/// snapshots to still be meaningful. Uses `sent_at` from the queued payload itself, so the
/// policy works with the existing `due_queued_payloads` API and complements the ledger's
/// own MAX_QUEUE_ATTEMPTS / MAX_QUEUE_AGE_SEC cleanup (no ledger change required).
pub(crate) fn queue_drop_reason(attempts: u32, sent_at: i64, now_sec: i64) -> Option<&'static str> {
    if i64::from(attempts) >= i64::from(MAX_QUEUE_ATTEMPTS) {
        return Some("max attempts exceeded");
    }
    // Drop unknown timestamps too: an unparseable queue entry cannot be aged correctly.
    if sent_at <= 0 || now_sec.saturating_sub(sent_at) > MAX_QUEUE_AGE_SECONDS {
        return Some("expired");
    }
    None
}

/// Forwards a locally-recorded Tier 2 burst confirmation to the server outside the hook path.
/// Called by `run_sync`; failures are non-fatal (the local 1h override already applies).
pub(crate) fn send_burst_confirmation(client: &reqwest::blocking::Client, cfg: &ClientConfig) {
    let url = format!("{}/api/v1/member/burst-confirm", cfg.server_url);
    if require_https(&url).is_err() {
        return;
    }
    let _ = client
        .post(&url)
        .header("Authorization", format!("Bearer {}", cfg.device_token))
        .json(&json!({}))
        .send();
}

/// Pure acknowledgement decision: from the buckets we sent, return ONLY those the server
/// confirmed. `Some(acknowledged_buckets)` is authoritative even when truncated/rejected;
/// legacy servers without that field may only clear when the whole batch was accepted.
fn confirmed_buckets(sent: &[UsageBucket15m], sr: &SyncResponse) -> Vec<UsageBucket15m> {
    match sr.acknowledged_buckets.as_deref() {
        Some(keys) => {
            let acked: BTreeSet<(i64, &str, &str)> = keys
                .iter()
                .map(|k| (k.bucket_15m, k.model_id.as_str(), k.context_tier.as_str()))
                .collect();
            sent.iter()
                .filter(|b| {
                    acked.contains(&(b.bucket_15m, b.model_id.as_str(), b.context_tier.as_str()))
                })
                .cloned()
                .collect()
        }
        None if sr.accepted_buckets == sent.len() => sent.to_vec(),
        None => Vec::new(),
    }
}

#[derive(Debug)]
enum SyncError {
    UpgradeRequired(String),
    Permanent(String),
    /// Protocol-level disagreement (e.g. HTTP 200 with a non-JSON body). Retrying the same
    /// bytes will never succeed; classify as permanent so queued payloads don't loop forever.
    Protocol(String),
    Transient,
}

/// A successful HTTP status with a body that does not even parse as the sync protocol's
/// response shape is a protocol error, not a transient outage.
fn classify_success_body(text: &str) -> std::result::Result<SyncResponse, SyncError> {
    let value: serde_json::Value = serde_json::from_str(text)
        .map_err(|_| SyncError::Protocol("HTTP 200 with non-JSON body".to_string()))?;
    if !value.is_object() {
        return Err(SyncError::Protocol(
            "HTTP 200 with non-object JSON body".to_string(),
        ));
    }
    let mut has_protocol_field = false;
    for key in [
        "accepted_buckets",
        "acknowledged_buckets",
        "guardrail",
        "family_salt",
        "family_email_hmacs",
        "unknown_account_policy",
        "pending_command",
    ] {
        if value.get(key).is_some() {
            has_protocol_field = true;
            break;
        }
    }
    if !has_protocol_field {
        return Err(SyncError::Protocol(
            "HTTP 200 with unrecognized response shape".to_string(),
        ));
    }
    serde_json::from_value(value)
        .map_err(|e| SyncError::Protocol(format!("HTTP 200 with incompatible sync response: {e}")))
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
        let msg = resp
            .text()
            .unwrap_or_else(|_| "client version outdated".to_string());
        return Err(SyncError::UpgradeRequired(msg));
    }
    if status.is_client_error() && status.as_u16() != 408 && status.as_u16() != 429 {
        let msg = resp.text().unwrap_or_else(|_| status.to_string());
        return Err(SyncError::Permanent(format!(
            "HTTP {}: {msg}",
            status.as_u16()
        )));
    }
    if !status.is_success() {
        return Err(SyncError::Transient);
    }
    let body = resp
        .text()
        .map_err(|_| SyncError::Protocol("failed to read sync response body".to_string()))?;
    classify_success_body(&body)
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

/// Validates that a server-supplied redirect URL belongs to the configured server origin.
/// A compromised or misconfigured server must not be able to send the one-time ticket (and the
/// device's browser) to an arbitrary host.
fn url_matches_server(url: &str, server_url: &str) -> bool {
    let (Ok(candidate), Ok(configured)) =
        (reqwest::Url::parse(url), reqwest::Url::parse(server_url))
    else {
        return false;
    };
    if candidate.origin() != configured.origin() {
        return false;
    }
    // HTTPS only, except for explicitly allowed local loopback development origins.
    require_https(url).is_ok()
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
    let ticket_url = v
        .get("url")
        .and_then(|s| s.as_str())
        .context("server response missing url")?;
    if !url_matches_server(ticket_url, &cfg.server_url) {
        bail!("server returned a login URL outside the configured origin");
    }
    Ok(ticket_url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use agyfd_core::types::ContextTier;

    #[test]
    fn test_url_matches_server_rejects_foreign_origins() {
        assert!(url_matches_server(
            "https://fam.example.com/api/v1/auth/redeem?ticket=abc",
            "https://fam.example.com"
        ));
        assert!(url_matches_server(
            "http://127.0.0.1:8787/api/v1/auth/redeem?ticket=abc",
            "http://127.0.0.1:8787"
        ));
        // Attacker-controlled origin, credential exfiltration via the ticket query.
        assert!(!url_matches_server(
            "https://evil.example.com/api/v1/auth/redeem?ticket=abc",
            "https://fam.example.com"
        ));
        // Plaintext downgrade on a non-loopback origin.
        assert!(!url_matches_server(
            "http://fam.example.com/api/v1/auth/redeem?ticket=abc",
            "https://fam.example.com"
        ));
        assert!(!url_matches_server("not a url", "https://fam.example.com"));
    }

    fn bucket(ts: i64, model: &str) -> UsageBucket15m {
        UsageBucket15m {
            bucket_15m: ts,
            model_id: model.to_string(),
            context_tier: ContextTier::Standard,
            turn_count: 1,
            input_tokens: 10,
            cache_write_tokens: 0,
            cache_read_tokens: 0,
            thinking_tokens: 0,
            output_tokens: 5,
        }
    }

    fn response(ack: Option<Vec<AcknowledgedBucket>>, accepted: usize) -> SyncResponse {
        SyncResponse {
            accepted_buckets: accepted,
            acknowledged_buckets: ack,
            guardrail: None,
            family_salt: None,
            family_email_hmacs: None,
            unknown_account_policy: None,
            pending_command: None,
        }
    }

    fn ack(ts: i64, model: &str, tier: &str) -> AcknowledgedBucket {
        AcknowledgedBucket {
            bucket_15m: ts,
            model_id: model.to_string(),
            context_tier: tier.to_string(),
        }
    }

    #[test]
    fn test_queue_drop_policy() {
        let now = 1_800_000_000;
        assert_eq!(queue_drop_reason(0, now - 60, now), None);
        assert_eq!(
            queue_drop_reason(MAX_QUEUE_ATTEMPTS - 1, now - 60, now),
            None
        );
        assert_eq!(
            queue_drop_reason(MAX_QUEUE_ATTEMPTS, now - 60, now),
            Some("max attempts exceeded")
        );
        assert_eq!(
            queue_drop_reason(1, now - MAX_QUEUE_AGE_SECONDS - 1, now),
            Some("expired")
        );
        // Unknown/clock-skewed creation timestamps are dropped rather than looping forever.
        assert_eq!(queue_drop_reason(1, 0, now), Some("expired"));
        assert_eq!(queue_drop_reason(1, now + 3600, now), None);
    }

    #[test]
    fn test_classify_success_body_rejects_protocol_errors() {
        let ok = r#"{"accepted_buckets": 2, "acknowledged_buckets": []}"#;
        assert!(classify_success_body(ok).is_ok());
        for bad in [
            "<html>login</html>",
            "",
            "[]",
            r#"{"unrelated": true}"#,
            r#"{"accepted_buckets": "not-a-number"}"#,
        ] {
            assert!(
                matches!(classify_success_body(bad), Err(SyncError::Protocol(_))),
                "{bad} must be a protocol error, not transient"
            );
        }
        // Legacy servers that only send the scalar still parse (ack semantics preserved).
        let legacy = classify_success_body(r#"{"accepted_buckets": 2}"#).unwrap();
        assert_eq!(legacy.accepted_buckets, 2);
        assert!(legacy.acknowledged_buckets.is_none());
        let acked = classify_success_body(
            r#"{"acknowledged_buckets": [{"bucket_15m": 900, "model_id": "gemini", "context_tier": "standard"}]}"#,
        )
        .unwrap();
        assert_eq!(acked.acknowledged_buckets.unwrap().len(), 1);
    }

    #[test]
    fn test_parse_join_uri() {
        let (server, code) =
            parse_join_uri("agyfd://join?server=https%3A%2F%2Ffam.example.com%2F&code=abc123")
                .unwrap();
        assert_eq!(server, "https://fam.example.com");
        assert_eq!(code, "abc123");
        assert!(parse_join_uri("https://example.com").is_err());
    }

    #[test]
    fn test_confirmed_buckets_truncation() {
        let sent = vec![
            bucket(900, "gemini-4-neon"),
            bucket(1800, "claude-sonnet-4-6"),
        ];
        // Server truncated the 500-bucket batch: only the first key is acknowledged.
        let sr = response(Some(vec![ack(900, "gemini-4-neon", "standard")]), 1);
        let confirmed = confirmed_buckets(&sent, &sr);
        assert_eq!(confirmed.len(), 1);
        assert_eq!(confirmed[0].model_id, "gemini-4-neon");
        // An unknown/forged key must not clear anything.
        assert!(
            confirmed_buckets(
                &sent,
                &response(Some(vec![ack(900, "forged", "standard")]), 1)
            )
            .is_empty()
        );
        // Empty ACK list clears nothing, even when the legacy scalar claims success.
        assert!(confirmed_buckets(&sent, &response(Some(vec![]), 2)).is_empty());
    }

    #[test]
    fn test_confirmed_buckets_legacy_scalar() {
        let sent = vec![
            bucket(900, "gemini-4-neon"),
            bucket(1800, "claude-sonnet-4-6"),
        ];
        // Legacy response with no acknowledged_buckets: only full-batch acceptance is safe.
        assert_eq!(confirmed_buckets(&sent, &response(None, 2)).len(), 2);
        assert!(confirmed_buckets(&sent, &response(None, 1)).is_empty());
        assert!(confirmed_buckets(&[], &response(Some(vec![]), 0)).is_empty());
    }

    #[test]
    fn test_clear_dirty_buckets_only_removes_confirmed_keys() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut ledger = LocalLedger::open(&dir.path().join("ledger.db")).unwrap();
        let sent = vec![
            bucket(900, "gemini-4-neon"),
            bucket(1800, "claude-sonnet-4-6"),
        ];
        for b in &sent {
            ledger.insert_dirty_for_tests(b.bucket_15m, &b.model_id);
        }
        let sr = response(Some(vec![ack(900, "gemini-4-neon", "standard")]), 1);
        ledger
            .clear_dirty_buckets(&confirmed_buckets(&sent, &sr))
            .unwrap();
        assert_eq!(ledger.queued_payload_count().unwrap(), 0);
        let remaining = ledger.dirty_models_for_tests();
        assert_eq!(remaining, vec!["claude-sonnet-4-6"]);
    }
}
