use std::collections::HashMap;
use std::fs;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agyfd_core::ledger::LocalLedger;
use agyfd_core::privacy::compute_email_hmac;
use agyfd_core::types::{AccountConfidence, AccountMode, QuotaSnapshot};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tempfile::TempDir;

const ACCOUNT_TTL_SECONDS: i64 = 1800; // 30 minutes inheritance window

#[derive(Debug, Clone, Default)]
pub struct ProbeOutcome {
    pub quotas: Vec<QuotaSnapshot>,
    pub account_email_hmac: Option<String>,
    pub dynamic_models: HashMap<String, String>,
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LastKnownAccount {
    mode: AccountMode,
    updated_at: i64,
}

/// Resolves current account mode & confidence using live probe + 30-min TTL inheritance + policy.
pub fn resolve_account_state(
    ledger: &LocalLedger,
    family_email_hmacs: &[String],
    unknown_policy: &str,
    probed_email_hmac: Option<&str>,
    now_sec: i64,
) -> (AccountMode, AccountConfidence) {
    if let Some(hmac) = probed_email_hmac {
        let mode = if family_email_hmacs.is_empty()
            || family_email_hmacs.iter().any(|h| h.eq_ignore_ascii_case(hmac))
        {
            AccountMode::Family
        } else {
            AccountMode::ExternalExempt
        };
        let state = LastKnownAccount {
            mode,
            updated_at: now_sec,
        };
        if let Ok(json) = serde_json::to_string(&state) {
            let _ = ledger.set_kv("last_known_account", &json);
        }
        return (mode, AccountConfidence::Verified);
    }

    if let Ok(Some(raw)) = ledger.get_kv("last_known_account")
        && let Ok(last) = serde_json::from_str::<LastKnownAccount>(&raw)
        && now_sec - last.updated_at <= ACCOUNT_TTL_SECONDS
    {
        return (last.mode, AccountConfidence::Inherited);
    }

    let fallback = if unknown_policy == "exempt" {
        AccountMode::ExternalExempt
    } else {
        AccountMode::Family
    };
    (fallback, AccountConfidence::Unknown)
}

/// Runs dual-mode probe:
/// 1. Local Desktop App `language_server` Connect-RPC (`RetrieveUserQuotaSummary` + `GetUserStatus`)
/// 2. Fallback to sandboxed `agy -p /usage --output-format json` (`AGY_CLI_DISABLE_AUTO_UPDATE=true`)
pub fn probe_quota_and_account(family_salt: &str, now_sec: i64) -> ProbeOutcome {
    let mut outcome = ProbeOutcome::default();

    if let Some(ls_res) = probe_language_server(family_salt, now_sec) {
        outcome.account_email_hmac = ls_res.account_email_hmac;
        outcome.dynamic_models = ls_res.dynamic_models;
        if !ls_res.quotas.is_empty() {
            outcome.quotas = ls_res.quotas;
            return outcome;
        }
        outcome.notes.extend(ls_res.notes);
    }

    // Fallback to sandboxed `agy` CLI
    match probe_agy_cli(now_sec) {
        Ok(quotas) if !quotas.is_empty() => {
            outcome.quotas = quotas;
        }
        Ok(_) => {
            outcome
                .notes
                .push("agy cli returned no quota buckets".to_string());
        }
        Err(e) => {
            outcome
                .notes
                .push(format!("agy cli probe skipped/failed: {e}"));
        }
    }

    outcome
}

fn probe_language_server(family_salt: &str, now_sec: i64) -> Option<ProbeOutcome> {
    let (pid, csrf) = find_language_server_and_csrf()?;
    let ports = find_listening_loopback_ports(pid);
    if ports.is_empty() {
        return None;
    }

    // Loopback-only client accepting Antigravity's local self-signed TLS certificate.
    let client = reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(4))
        .no_proxy()
        .build()
        .ok()?;

    let mut verified_port = None;
    for port in ports {
        let url = format!(
            "https://127.0.0.1:{port}/exa.language_server_pb.LanguageServerService/GetUnleashData"
        );
        let resp = client
            .post(&url)
            .header("Content-Type", "application/json")
            .header("Connect-Protocol-Version", "1")
            .header("X-Codeium-Csrf-Token", &csrf)
            .body("{}")
            .send();
        if let Ok(r) = resp
            && r.status().is_success()
        {
            verified_port = Some(port);
            break;
        }
    }

    let port = verified_port?;
    let mut out = ProbeOutcome::default();

    // 1. RetrieveUserQuotaSummary
    let quota_url = format!(
        "https://127.0.0.1:{port}/exa.language_server_pb.LanguageServerService/RetrieveUserQuotaSummary"
    );
    if let Ok(resp) = client
        .post(&quota_url)
        .header("Content-Type", "application/json")
        .header("Connect-Protocol-Version", "1")
        .header("X-Codeium-Csrf-Token", &csrf)
        .body("{}")
        .send()
        && resp.status().is_success()
        && let Ok(json) = resp.json::<Value>()
    {
        out.quotas = parse_quota_groups_value(&json, now_sec, "language_server");
    }

    // 2. GetUserStatus -> immediately hash email and drop plaintext
    let status_url = format!(
        "https://127.0.0.1:{port}/exa.language_server_pb.LanguageServerService/GetUserStatus"
    );
    if let Ok(resp) = client
        .post(&status_url)
        .header("Content-Type", "application/json")
        .header("Connect-Protocol-Version", "1")
        .header("X-Codeium-Csrf-Token", &csrf)
        .body("{}")
        .send()
        && resp.status().is_success()
        && let Ok(json) = resp.json::<Value>()
        && let Some(email) = extract_email_from_status(&json)
        && !family_salt.is_empty()
    {
        out.account_email_hmac = Some(compute_email_hmac(family_salt, &email));
    }

    Some(out)
}

fn extract_email_from_status(v: &Value) -> Option<String> {
    v.pointer("/userStatus/email")
        .or_else(|| v.pointer("/email"))
        .or_else(|| v.pointer("/user/email"))
        .and_then(|e| e.as_str())
        .map(|s| s.trim().to_string())
        .filter(|s| s.contains('@'))
}

#[cfg(target_os = "linux")]
fn find_language_server_and_csrf() -> Option<(u32, String)> {
    use std::os::unix::fs::MetadataExt;
    let current_uid = fs::metadata("/proc/self").ok().map(|m| m.uid());
    let entries = fs::read_dir("/proc").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Ok(pid) = name.to_string_lossy().parse::<u32>() else {
            continue;
        };
        // Only inspect language_server processes owned by the current user (prevents cross-user probe on shared SSH hosts)
        if let Some(uid) = current_uid {
            let Ok(meta) = fs::metadata(entry.path()) else {
                continue;
            };
            if meta.uid() != uid {
                continue;
            }
        }
        let cmdline_path = entry.path().join("cmdline");
        let Ok(raw_cmd) = fs::read(&cmdline_path) else {
            continue;
        };
        let args: Vec<String> = raw_cmd
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).to_string())
            .collect();
        if args.is_empty() {
            continue;
        }
        let is_ls = args[0].contains("language_server");
        let is_antigravity_app = args
            .windows(2)
            .any(|w| w[0] == "--app_data_dir" && w[1] == "antigravity")
            || args.iter().any(|a| a == "--app_data_dir=antigravity");
        if !is_ls || !is_antigravity_app {
            continue;
        }

        // Source 1: cmdline flags
        for w in args.windows(2) {
            if w[0] == "--csrf_token" || w[0] == "--extension_server_csrf_token" {
                return Some((pid, w[1].clone()));
            }
        }
        for a in &args {
            if let Some(tok) = a
                .strip_prefix("--csrf_token=")
                .or_else(|| a.strip_prefix("--extension_server_csrf_token="))
            {
                return Some((pid, tok.to_string()));
            }
        }

        // Source 2: /proc/<pid>/environ ANTIGRAVITY_SERVER_CSRF_TOKEN (Desktop App 2.34+/2.37+)
        if let Ok(env_raw) = fs::read(entry.path().join("environ")) {
            for kv in env_raw.split(|&b| b == 0) {
                if let Some(val) = kv.strip_prefix(b"ANTIGRAVITY_SERVER_CSRF_TOKEN=")
                    && let Ok(tok) = std::str::from_utf8(val)
                    && !tok.is_empty()
                {
                    return Some((pid, tok.to_string()));
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn find_language_server_and_csrf() -> Option<(u32, String)> {
    // Use `ps -axo pid,args` to locate the hub language_server process.
    let output = Command::new("ps")
        .args(["-axo", "pid,args"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.contains("language_server") || !line.contains("--app_data_dir antigravity") {
            continue;
        }
        let mut parts = line.trim().split_whitespace();
        let pid: u32 = parts.next()?.parse().ok()?;
        let args: Vec<&str> = parts.collect();
        for w in args.windows(2) {
            if w[0] == "--csrf_token" || w[0] == "--extension_server_csrf_token" {
                return Some((pid, w[1].to_string()));
            }
        }
        // Fallback: try reading process environment via `ps eww -p <pid>`
        // Note: On hardened-runtime macOS builds without debug entitlements, the kernel
        // may strip env vars; in that case this returns None and we fall back to `agy` CLI.
        if let Ok(env_out) = Command::new("ps").args(["eww", "-p", &pid.to_string()]).output() {
            let env_str = String::from_utf8_lossy(&env_out.stdout);
            for token in env_str.split_whitespace() {
                if let Some(val) = token.strip_prefix("ANTIGRAVITY_SERVER_CSRF_TOKEN=") {
                    if !val.is_empty() {
                        return Some((pid, val.to_string()));
                    }
                }
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn find_language_server_and_csrf() -> Option<(u32, String)> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Process -Filter \"Name LIKE '%language_server%'\" | Select-Object ProcessId,CommandLine | ConvertTo-Json -Compress",
        ])
        .output()
        .ok()?;
    let val: Value = serde_json::from_slice(&output.stdout).ok()?;
    let items: Vec<&Value> = match &val {
        Value::Array(arr) => arr.iter().collect(),
        Value::Object(_) => vec![&val],
        _ => vec![],
    };
    for item in items {
        let pid = item.get("ProcessId")?.as_u64()? as u32;
        let cmd = item.get("CommandLine")?.as_str()?;
        if !cmd.contains("--app_data_dir") || !cmd.contains("antigravity") {
            continue;
        }
        let parts: Vec<&str> = cmd.split_whitespace().collect();
        for w in parts.windows(2) {
            if w[0] == "--csrf_token" || w[0] == "--extension_server_csrf_token" {
                return Some((pid, w[1].trim_matches('"').to_string()));
            }
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn find_listening_loopback_ports(pid: u32) -> Vec<u16> {
    let mut inodes = std::collections::HashSet::new();
    if let Ok(fds) = fs::read_dir(format!("/proc/{pid}/fd")) {
        for fd in fds.flatten() {
            if let Ok(target) = fs::read_link(fd.path()) {
                let s = target.to_string_lossy();
                if let Some(rest) = s.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                    inodes.insert(rest.to_string());
                }
            }
        }
    }
    if inodes.is_empty() {
        return vec![];
    }

    let mut ports = Vec::new();
    for tcp_file in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(content) = fs::read_to_string(tcp_file) else {
            continue;
        };
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            // State 0A = TCP_LISTEN
            if cols[3] != "0A" || !inodes.contains(cols[9]) {
                continue;
            }
            if let Some((ip_hex, port_hex)) = cols[1].split_once(':') {
                // Only accept loopback (127.0.0.1 / ::1) or wildcard (0.0.0.0 / ::) listening sockets
                let is_loopback_or_any = matches!(
                    ip_hex,
                    "0100007F"
                        | "00000000"
                        | "00000000000000000000000001000000"
                        | "00000000000000000000000000000000"
                );
                if is_loopback_or_any
                    && let Ok(port) = u16::from_str_radix(port_hex, 16)
                    && !ports.contains(&port)
                {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

#[cfg(target_os = "macos")]
fn find_listening_loopback_ports(pid: u32) -> Vec<u16> {
    let Ok(out) = Command::new("lsof")
        .args(["-Pan", "-p", &pid.to_string(), "-iTCP", "-sTCP:LISTEN"])
        .output()
    else {
        return vec![];
    };
    let mut ports = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
        if let Some(idx) = line.rfind(':') {
            let rest = &line[idx + 1..];
            let port_str = rest.split_whitespace().next().unwrap_or("");
            if let Ok(port) = port_str.parse::<u16>() {
                if !ports.contains(&port) {
                    ports.push(port);
                }
            }
        }
    }
    ports
}

#[cfg(target_os = "windows")]
fn find_listening_loopback_ports(pid: u32) -> Vec<u16> {
    let Ok(out) = Command::new("netstat").args(["-ano", "-p", "TCP"]).output() else {
        return vec![];
    };
    let pid_str = pid.to_string();
    let mut ports = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[3] == "LISTENING" && cols[4] == pid_str {
            if let Some((_, port_s)) = cols[1].rsplit_once(':') {
                if let Ok(port) = port_s.parse::<u16>() {
                    if !ports.contains(&port) {
                        ports.push(port);
                    }
                }
            }
        }
    }
    ports
}

/// Runs `agy -p /usage --output-format json` inside a hardened temporary sandbox:
/// - `AGY_CLI_DISABLE_AUTO_UPDATE=true` (lowercase required)
/// - Unix: fake `open` / `xdg-open` scripts prepended to PATH + `BROWSER` + own process group (`process_group(0)`)
/// - Drains stdout/stderr on worker threads to prevent OS pipe buffer deadlocks
/// - Timeout enforcement (45s) and clean process-group teardown
fn probe_agy_cli(now_sec: i64) -> anyhow::Result<Vec<QuotaSnapshot>> {
    #[cfg(target_os = "windows")]
    {
        // Pre-check local Gemini/Antigravity state on Windows so `agy` won't launch an OAuth browser popup
        if let Ok(root) = crate::config::ClientConfig::gemini_root()
            && !root.exists()
        {
            anyhow::bail!("no local Antigravity config found; skipping agy cli probe");
        }
    }

    let td = TempDir::new()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(td.path(), fs::Permissions::from_mode(0o700));
    }

    let mut cmd = Command::new("agy");
    cmd.args(["-p", "/usage", "--output-format", "json"])
        .current_dir(td.path())
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::process::CommandExt;
        let bin_dir = td.path().join("nobrowser");
        fs::create_dir_all(&bin_dir)?;
        for stub in ["open", "xdg-open"] {
            let p = bin_dir.join(stub);
            fs::write(&p, "#!/bin/sh\nexit 1\n")?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700))?;
        }
        let orig_path = std::env::var("PATH").unwrap_or_default();
        let new_path = format!("{}:{orig_path}", bin_dir.display());
        cmd.env("PATH", new_path);
        cmd.env("BROWSER", bin_dir.join("xdg-open"));
        cmd.process_group(0);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = cmd.spawn()?;
    let pid = child.id();

    // Continuously drain stdout/stderr on background threads to avoid OS pipe buffer deadlocks.
    let stdout_handle = child.stdout.take().map(|mut pipe| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_handle = child.stderr.take().map(|mut pipe| {
        std::thread::spawn(move || {
            use std::io::Read;
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });

    let start = Instant::now();
    let timeout = Duration::from_secs(45);

    loop {
        match child.try_wait()? {
            Some(status) => {
                let stdout = stdout_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let _ = stderr_handle.and_then(|h| h.join().ok());
                if !status.success() {
                    anyhow::bail!("agy exited with status {status}");
                }
                let json: Value = serde_json::from_slice(&stdout)?;
                return Ok(parse_agy_usage_json(&json, now_sec));
            }
            None => {
                if start.elapsed() >= timeout {
                    #[cfg(unix)]
                    {
                        // Terminate entire process group (-pgid) so helper sub-processes cannot orphan
                        let _ = Command::new("kill")
                            .args(["-9", &format!("-{pid}")])
                            .stdout(Stdio::null())
                            .stderr(Stdio::null())
                            .status();
                    }
                    let _ = pid;
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.map(|h| h.join());
                    let _ = stderr_handle.map(|h| h.join());
                    anyhow::bail!("agy -p /usage timed out after 45s");
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }
}

pub fn parse_agy_usage_json(json: &Value, now_sec: i64) -> Vec<QuotaSnapshot> {
    if let Some(data) = json.pointer("/command/data") {
        let parsed = parse_quota_groups_value(data, now_sec, "agy_cli");
        if !parsed.is_empty() {
            return parsed;
        }
    }
    parse_quota_groups_value(json, now_sec, "agy_cli")
}

fn parse_quota_groups_value(v: &Value, now_sec: i64, source: &str) -> Vec<QuotaSnapshot> {
    let mut snapshots = Vec::new();
    let Some(groups) = v.get("groups").and_then(|g| g.as_array()) else {
        return snapshots;
    };

    for group in groups {
        let gname = group
            .get("name")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let gdesc = group
            .get("description")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        let family = if gname.contains("claude") || gdesc.contains("claude") || gname.contains("gpt")
        {
            "claude"
        } else if gname.contains("gemini") || gdesc.contains("gemini") {
            "gemini"
        } else {
            let slug: String = gname
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
                .collect();
            if slug.is_empty() {
                continue;
            }
            // Handle custom/independent pools (e.g. argon)
            if let Some(buckets) = group.get("buckets").and_then(|b| b.as_array()) {
                for b in buckets {
                    if let Some(snap) = parse_single_bucket(&slug, b, now_sec, source) {
                        snapshots.push(snap);
                    }
                }
            }
            continue;
        };

        if let Some(buckets) = group.get("buckets").and_then(|b| b.as_array()) {
            for b in buckets {
                if let Some(snap) = parse_single_bucket(family, b, now_sec, source) {
                    snapshots.push(snap);
                }
            }
        }
    }

    snapshots
}

fn parse_single_bucket(
    family: &str,
    b: &Value,
    now_sec: i64,
    source: &str,
) -> Option<QuotaSnapshot> {
    let window = b
        .get("window")
        .and_then(|w| w.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let win_slug = match window.as_str() {
        "weekly" | "7d" => "weekly",
        "5h" | "five_hour" => "5h",
        other if !other.is_empty() => other,
        _ => return None,
    };

    let remaining_fraction = b
        .get("remaining_fraction")
        .or_else(|| b.get("remainingFraction"))
        .and_then(|f| f.as_f64())?;

    let is_disabled = b
        .get("disabled")
        .and_then(|d| d.as_bool())
        .unwrap_or(false);

    let reset_at = b
        .get("reset_time")
        .or_else(|| b.get("resetTime"))
        .and_then(|s| s.as_str())
        .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
        .map(|dt| dt.with_timezone(&Utc).timestamp());

    Some(QuotaSnapshot {
        pool_id: format!("{family}_{win_slug}"),
        remaining_fraction: remaining_fraction.clamp(0.0, 1.0),
        reset_at,
        is_disabled,
        captured_at: now_sec,
        source: source.to_string(),
    })
}

/// Scans local Antigravity logs (read-only) to print a local reminder if SSH hosts were used.
/// Never sends hostnames anywhere.
pub fn detect_ssh_host_hints(gemini_root: &std::path::Path) -> Vec<String> {
    let mut hosts = std::collections::BTreeSet::new();
    let log_dirs = [
        gemini_root.join("antigravity/log"),
        gemini_root.join("antigravity-cli/log"),
    ];
    for dir in log_dirs {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten().take(10) {
            let Ok(content) = fs::read_to_string(entry.path()) else {
                continue;
            };
            for line in content.lines() {
                if let Some(idx) = line.find("[ssh ") {
                    let rest = &line[idx + 5..];
                    if let Some(end) = rest.find(']') {
                        let host = rest[..end].trim();
                        if !host.is_empty() && host.len() <= 64 {
                            hosts.insert(host.to_string());
                        }
                    }
                }
            }
        }
    }
    hosts.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_parse_agy_usage_json_handles_disabled_5h_bucket() {
        let sample = json!({
            "command": {
                "data": {
                    "groups": [
                        {
                            "name": "Claude / GPT",
                            "buckets": [
                                {
                                    "window": "5h",
                                    "remaining_fraction": 1.0,
                                    "disabled": true,
                                    "reset_time": "2026-12-12T10:00:00Z"
                                },
                                {
                                    "window": "weekly",
                                    "remaining_fraction": 0.0,
                                    "disabled": false,
                                    "reset_time": "2026-12-15T00:00:00Z"
                                }
                            ]
                        },
                        {
                            "name": "Gemini",
                            "buckets": [
                                {
                                    "window": "weekly",
                                    "remaining_fraction": 0.68,
                                    "disabled": false
                                }
                            ]
                        }
                    ]
                }
            }
        });
        let snaps = parse_agy_usage_json(&sample, 1_800_000_000);
        assert_eq!(snaps.len(), 3);
        let c5 = snaps.iter().find(|s| s.pool_id == "claude_5h").unwrap();
        assert!(c5.is_disabled);
        assert_eq!(c5.remaining_fraction, 1.0);
        assert!(c5.reset_at.is_some());

        let gw = snaps.iter().find(|s| s.pool_id == "gemini_weekly").unwrap();
        assert!(!gw.is_disabled);
        assert!((gw.remaining_fraction - 0.68).abs() < 1e-6);
    }
}
