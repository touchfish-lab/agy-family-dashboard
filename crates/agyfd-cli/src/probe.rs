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
const LS_SERVICE: &str = "exa.language_server_pb.LanguageServerService";
/// TLS client isolation: `danger_accept_invalid_certs(true)` is enabled ONLY on this
/// loopback client (see `new_loopback_probe_client`), never on the sync/join/open clients.
/// It requires HTTPS, disables proxies/redirects and always connects to 127.0.0.1.
/// The URL host stays `127.0.0.1` (SPEC §3.4): the local hub checks the `Host` header and
/// its CSRF origin, so a synthetic SNI/hostname would break real probing.
const LS_PROBE_HOST: &str = "127.0.0.1";

/// A listening-port candidate with its bind address. Loopback (127.0.0.1/::1) is preferred
/// over wildcard (0.0.0.0/::) bindings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum BindScope {
    Loopback,
    Wildcard,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PortCandidate {
    scope: BindScope,
    port: u16,
}

/// Orders discovered ports: explicit 127.0.0.1/::1 listeners first, then wildcard-bound ones.
/// Wildcard ports are kept only as a fallback for App versions that never bind loopback.
fn prefer_loopback_ports(candidates: &[PortCandidate]) -> Vec<u16> {
    let mut sorted: Vec<PortCandidate> = candidates.to_vec();
    sorted.sort_by_key(|c| (c.scope, c.port));
    let mut ports: Vec<u16> = Vec::new();
    for c in sorted {
        if !ports.contains(&c.port) {
            ports.push(c.port);
        }
    }
    ports
}

/// Classifies an address reported by `/proc/net/tcp*`, `lsof` or `netstat` as loopback or
/// wildcard. Anything else (LAN/other interface) is rejected: the probe only ever targets
/// `127.0.0.1`, so a non-loopback listener cannot be the Antigravity hub we verified.
/// Wildcard binds are recorded (and ordered last) for diagnostics but never probed.
fn bind_scope(addr: &str) -> Option<BindScope> {
    let a = addr.trim();
    // /proc/net/tcp little-endian hex (IPv4) and /proc/net/tcp6 (IPv4-in-IPv6 padded).
    match a {
        "0100007F" | "00000000000000000000000001000000" => return Some(BindScope::Loopback),
        "00000000" | "00000000000000000000000000000000" => return Some(BindScope::Wildcard),
        _ => {}
    }
    let lower = a.to_ascii_lowercase();
    let lower = lower
        .trim_matches(|c| c == '[' || c == ']')
        .split('%')
        .next()
        .unwrap_or("");
    if matches!(lower, "127.0.0.1" | "::1" | "0:0:0:0:0:0:0:1" | "localhost") {
        Some(BindScope::Loopback)
    } else if matches!(lower, "0.0.0.0" | "::" | "*" | "0:0:0:0:0:0:0:0") {
        Some(BindScope::Wildcard)
    } else {
        None
    }
}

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
            || family_email_hmacs
                .iter()
                .any(|h| h.eq_ignore_ascii_case(hmac))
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

/// Builds the ONE client allowed to accept Antigravity's local self-signed TLS certificate.
/// - URLs are literal `https://127.0.0.1:<port>` (numeric loopback IP, no DNS resolution), so
///   a hijacked DNS/hosts entry cannot redirect the probe and `Host`/SNI stay as expected.
/// - `https_only(true)` + `no_proxy()` + no redirects keep every request on loopback HTTPS.
/// - `danger_accept_invalid_certs(true)` is deliberately confined to this client instance;
///   no other client in the crate sets it (see `crate::sync`).
fn new_loopback_probe_client() -> Option<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .danger_accept_invalid_certs(true)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .timeout(Duration::from_secs(4))
        .build()
        .ok()
}

/// Performs the Connect-RPC-shaped verification call. An arbitrary HTTP 200 (e.g. a captive
/// portal, a different localhost service, or an HTML error page) must NOT be accepted as proof
/// that this port belongs to the same-user `language_server` we discovered. We require a JSON
/// object carrying a Connect-RPC/CSRF-shaped response to `GetUnleashData`, plus the
/// `Connect-Protocol-Version` header.
fn verify_language_server_port(client: &reqwest::blocking::Client, port: u16, csrf: &str) -> bool {
    let url = format!("https://{LS_PROBE_HOST}:{port}/{LS_SERVICE}/GetUnleashData");
    let Ok(resp) = client
        .post(&url)
        .header("Content-Type", "application/json")
        .header("Connect-Protocol-Version", "1")
        .header("X-Codeium-Csrf-Token", csrf)
        .body("{}")
        .send()
    else {
        return false;
    };
    if !resp.status().is_success() {
        return false;
    }
    // A real Connect-RPC unary response uses the protocol version header; an arbitrary
    // localhost JSON service must not be accepted as the verified hub.
    let protocol_version = resp
        .headers()
        .get("Connect-Protocol-Version")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if protocol_version != "1" {
        return false;
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !content_type.starts_with("application/json") {
        return false;
    }
    let Ok(text) = resp.text() else {
        return false;
    };
    let Ok(v) = serde_json::from_str::<Value>(&text) else {
        return false;
    };
    match &v {
        Value::Object(map) => {
            // Connect-RPC unary responses are JSON objects; GetUnleashData returns feature
            // flags / user data. Accept a shaped object (including `{}` with the correct
            // protocol headers), reject HTML/text/scalars/arrays and Connect error envelopes.
            let connect_error = map.contains_key("code") && map.contains_key("message");
            !connect_error
        }
        _ => false,
    }
}

fn probe_language_server(family_salt: &str, now_sec: i64) -> Option<ProbeOutcome> {
    let (pid, csrf) = find_language_server_and_csrf()?;
    // Only loopback-bound listeners are eligible (SPEC §3.4). A wildcard-bound port is not
    // proof that the process we verified owns the loopback endpoint.
    let ports = prefer_loopback_ports(
        &find_listening_loopback_ports(pid)
            .into_iter()
            .filter(|c| c.scope == BindScope::Loopback)
            .collect::<Vec<_>>(),
    );
    if ports.is_empty() {
        return None;
    }

    // Loopback-only client accepting Antigravity's local self-signed TLS certificate.
    let client = new_loopback_probe_client()?;

    let mut verified_port = None;
    for port in ports {
        if verify_language_server_port(&client, port, &csrf) {
            verified_port = Some(port);
            break;
        }
    }

    let port = verified_port?;
    let mut out = ProbeOutcome::default();

    // 1. RetrieveUserQuotaSummary
    let quota_url = format!("https://{LS_PROBE_HOST}:{port}/{LS_SERVICE}/RetrieveUserQuotaSummary");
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
    let status_url = format!("https://{LS_PROBE_HOST}:{port}/{LS_SERVICE}/GetUserStatus");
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

/// macOS `ps -axo pid,uid,args` UID column must match our effective uid. A shared Mac/SSH
/// host can have another user's `language_server` running; their CSRF token and status must
/// never be read or used.
#[cfg(target_os = "macos")]
fn macos_same_user(uid: &str) -> bool {
    let current_uid = std::env::var("UID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .or_else(|| {
            // `UID` is not always exported to non-interactive processes; `id -u` is safe.
            Command::new("id").arg("-u").output().ok().and_then(|o| {
                String::from_utf8_lossy(&o.stdout)
                    .trim()
                    .parse::<u32>()
                    .ok()
            })
        });
    match current_uid {
        Some(current) => uid.parse::<u32>().ok() == Some(current),
        // Fail closed if the current uid cannot be determined.
        None => false,
    }
}

#[cfg(target_os = "macos")]
fn find_language_server_and_csrf() -> Option<(u32, String)> {
    // Use `ps -axo pid,uid,args` so same-user filtering is possible without task_for_pid.
    let output = Command::new("ps")
        .args(["-axo", "pid,uid,args"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        if !line.contains("language_server") || !line.contains("--app_data_dir antigravity") {
            continue;
        }
        let mut parts = line.split_whitespace();
        let pid: u32 = parts.next()?.parse().ok()?;
        let uid = parts.next()?;
        if !macos_same_user(uid) {
            continue;
        }
        let args: Vec<&str> = parts.collect();
        for w in args.windows(2) {
            if w[0] == "--csrf_token" || w[0] == "--extension_server_csrf_token" {
                return Some((pid, w[1].to_string()));
            }
        }
        // Fallback: try reading process environment via `ps eww -p <pid>`
        // Note: On hardened-runtime macOS builds without debug entitlements, the kernel
        // may strip env vars; in that case this returns None and we fall back to `agy` CLI.
        if let Ok(env_out) = Command::new("ps")
            .args(["eww", "-p", &pid.to_string()])
            .output()
        {
            let env_str = String::from_utf8_lossy(&env_out.stdout);
            for token in env_str.split_whitespace() {
                if let Some(val) = token.strip_prefix("ANTIGRAVITY_SERVER_CSRF_TOKEN=")
                    && !val.is_empty()
                {
                    return Some((pid, val.to_string()));
                }
            }
        }
    }
    None
}

/// Windows: `GetOwner().User` must match our own `USERNAME` (and domain when available).
/// Fails closed when WMI/CIM cannot report an owner, so a service/other-user process is
/// never probed on shared Windows hosts.
#[cfg(target_os = "windows")]
fn windows_same_user(item: &Value) -> bool {
    let Ok(me) = std::env::var("USERNAME") else {
        return false;
    };
    let owner = item
        .get("Owner")
        .and_then(|v| v.get("User"))
        .and_then(|v| v.as_str());
    owner.is_some_and(|u| u.eq_ignore_ascii_case(&me))
}

#[cfg(target_os = "windows")]
fn find_language_server_and_csrf() -> Option<(u32, String)> {
    let output = Command::new("powershell")
        .args([
            "-NoProfile",
            "-Command",
            "Get-CimInstance Win32_Process -Filter \"Name LIKE '%language_server%'\" | ForEach-Object { $_ | Add-Member -NotePropertyName Owner -NotePropertyValue (Invoke-CimMethod -InputObject $_ -MethodName GetOwner) -PassThru } | Select-Object ProcessId,CommandLine,Owner | ConvertTo-Json -Compress -Depth 5",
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
        if !windows_same_user(item) {
            continue;
        }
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

#[cfg(any(test, target_os = "macos", target_os = "windows"))]
fn parse_port_candidate(addr: &str, port_str: &str) -> Option<PortCandidate> {
    let port = port_str.trim().parse::<u16>().ok()?;
    let scope = bind_scope(addr)?;
    Some(PortCandidate { scope, port })
}

#[cfg(target_os = "linux")]
fn find_listening_loopback_ports(pid: u32) -> Vec<PortCandidate> {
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
            if let Some((ip_hex, port_hex)) = cols[1].split_once(':')
                && let Ok(port) = u16::from_str_radix(port_hex, 16)
                && let Some(scope) = bind_scope(ip_hex)
                && !ports.iter().any(|c: &PortCandidate| c.port == port)
            {
                // Loopback (127.0.0.1/::1) or wildcard (0.0.0.0/::) only; LAN-bound
                // sockets are never probed since we always connect to 127.0.0.1.
                ports.push(PortCandidate { scope, port });
            }
        }
    }
    ports
}

/// Parses an `lsof -Pan -iTCP` NAME column, e.g. `127.0.0.1:12345` or `*:12345 (LISTEN)`.
/// Only loopback/wildcard binds are returned; other interfaces are deliberately ignored.
#[cfg(target_os = "macos")]
fn parse_lsof_name(name: &str) -> Option<PortCandidate> {
    let (addr, rest) = name.rsplit_once(':')?;
    let port_str = rest.split_whitespace().next().unwrap_or("");
    parse_port_candidate(addr, port_str)
}

#[cfg(target_os = "macos")]
fn find_listening_loopback_ports(pid: u32) -> Vec<PortCandidate> {
    let Ok(out) = Command::new("lsof")
        .args(["-Pan", "-p", &pid.to_string(), "-iTCP", "-sTCP:LISTEN"])
        .output()
    else {
        return vec![];
    };
    let mut ports = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // lsof: COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME
        let Some(name) = cols.get(8..).map(|c| c.join(" ")) else {
            continue;
        };
        if let Some(c) = parse_lsof_name(&name)
            && !ports.contains(&c)
        {
            ports.push(c);
        }
    }
    ports
}

#[cfg(target_os = "windows")]
fn find_listening_loopback_ports(pid: u32) -> Vec<PortCandidate> {
    let Ok(out) = Command::new("netstat").args(["-ano", "-p", "TCP"]).output() else {
        return vec![];
    };
    let pid_str = pid.to_string();
    let mut ports = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 5 && cols[3] == "LISTENING" && cols[4] == pid_str {
            if let Some((addr, port_s)) = cols[1].rsplit_once(':')
                && let Some(c) = parse_port_candidate(addr, port_s)
                && !ports.contains(&c)
            {
                ports.push(c);
            }
        }
    }
    ports
}

/// Win32 Job Object that owns the whole `agy` process tree, so helper/OAuth child processes
/// cannot survive a timeout (or our own crash). `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` is the
/// Windows equivalent of the Unix process-group kill.
#[cfg(target_os = "windows")]
mod windows_job {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    pub struct Job {
        handle: HANDLE,
    }

    impl Job {
        pub fn new() -> Option<Self> {
            // SAFETY: all arguments are null/zero-initialized; the returned handle is owned here.
            unsafe {
                let handle = CreateJobObjectW(std::ptr::null(), std::ptr::null());
                if handle.is_null() {
                    return None;
                }
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                let ok = SetInformationJobObject(
                    handle,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const std::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                );
                if ok == 0 {
                    let _ = CloseHandle(handle);
                    return None;
                }
                Some(Self { handle })
            }
        }

        /// Assigns an already-spawned process (by pid) to this job before it can spawn orphans.
        pub fn assign(&self, pid: u32) -> bool {
            // SAFETY: OpenProcess returns a real handle or null; it is always closed below.
            unsafe {
                let proc = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
                if proc.is_null() {
                    return false;
                }
                let ok = AssignProcessToJobObject(self.handle, proc);
                let _ = CloseHandle(proc);
                ok != 0
            }
        }

        /// Terminates every process still in the job. Best-effort; the handle drop also kills them.
        pub fn terminate(&self) {
            // SAFETY: `handle` is a live job handle owned by this struct.
            unsafe {
                let _ = TerminateJobObject(self.handle, 1);
            }
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: `handle` is valid until this drop closes it; KILL_ON_JOB_CLOSE does the rest.
            unsafe {
                let _ = CloseHandle(self.handle);
            }
        }
    }
}

/// Runs `agy -p /usage --output-format json` inside a hardened temporary sandbox:
/// - `AGY_CLI_DISABLE_AUTO_UPDATE=true` (lowercase required)
/// - Unix: fake `open` / `xdg-open` scripts prepended to PATH + `BROWSER` + own process group (`process_group(0)`)
/// - Windows: Win32 Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` for orphan cleanup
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

    #[cfg(target_os = "windows")]
    let job = windows_job::Job::new();

    let mut child = cmd.spawn()?;
    let pid = child.id();

    #[cfg(target_os = "windows")]
    {
        if let Some(job) = job.as_ref() {
            job.assign(pid);
        }
    }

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
                    // Terminate the whole Job Object before joining the pipe-draining threads:
                    // orphaned helpers would otherwise keep stdout/stderr handles open forever.
                    #[cfg(target_os = "windows")]
                    if let Some(job) = job.as_ref() {
                        job.terminate();
                    }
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

        let family =
            if gname.contains("claude") || gdesc.contains("claude") || gname.contains("gpt") {
                "claude"
            } else if gname.contains("gemini") || gdesc.contains("gemini") {
                "gemini"
            } else {
                let slug = agyfd_core::privacy::sanitize_outbound_id(&gname, 48);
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
    let win_slug: String = match window.as_str() {
        "weekly" | "7d" => "weekly".to_string(),
        "5h" | "five_hour" => "5h".to_string(),
        other if !other.is_empty() => agyfd_core::privacy::sanitize_outbound_id(other, 24),
        _ => return None,
    };
    if win_slug.is_empty() {
        return None;
    }

    let remaining_fraction = b
        .get("remaining_fraction")
        .or_else(|| b.get("remainingFraction"))
        .and_then(|f| f.as_f64())?;

    let is_disabled = b.get("disabled").and_then(|d| d.as_bool()).unwrap_or(false);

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
    fn test_bind_scope_only_accepts_loopback_or_wildcard() {
        assert_eq!(bind_scope("0100007F"), Some(BindScope::Loopback));
        assert_eq!(
            bind_scope("00000000000000000000000001000000"),
            Some(BindScope::Loopback)
        );
        assert_eq!(bind_scope("127.0.0.1"), Some(BindScope::Loopback));
        assert_eq!(bind_scope("[::1]"), Some(BindScope::Loopback));
        assert_eq!(bind_scope("00000000"), Some(BindScope::Wildcard));
        assert_eq!(bind_scope("0.0.0.0"), Some(BindScope::Wildcard));
        assert_eq!(bind_scope("*"), Some(BindScope::Wildcard));
        assert_eq!(bind_scope("[::]"), Some(BindScope::Wildcard));
        // LAN-bound sockets must never be probed (we only connect to 127.0.0.1).
        assert_eq!(bind_scope("192.168.1.20"), None);
        assert_eq!(bind_scope("C0A80114"), None);
        assert_eq!(bind_scope("fe80::1%lo0"), None);
    }

    #[test]
    fn test_probe_urls_stay_on_numeric_loopback_and_wildcards_are_rejected() {
        // The Host header / SNI must be 127.0.0.1: a synthetic `.invalid` SNI breaks the
        // local hub's Host/CSRF-origin checks (SPEC §3.4). No DNS name needs resolving.
        assert_eq!(LS_PROBE_HOST, "127.0.0.1");
        assert_eq!(
            format!("https://{LS_PROBE_HOST}:12345/{LS_SERVICE}/GetUnleashData"),
            "https://127.0.0.1:12345/exa.language_server_pb.LanguageServerService/GetUnleashData"
        );
        let candidates = vec![
            PortCandidate {
                scope: BindScope::Wildcard,
                port: 40000,
            },
            PortCandidate {
                scope: BindScope::Loopback,
                port: 41000,
            },
        ];
        let eligible: Vec<u16> = prefer_loopback_ports(
            &candidates
                .into_iter()
                .filter(|c| c.scope == BindScope::Loopback)
                .collect::<Vec<_>>(),
        );
        assert_eq!(eligible, vec![41000]);
    }

    #[test]
    fn test_loopback_ports_preferred_over_wildcard() {
        let candidates = vec![
            PortCandidate {
                scope: BindScope::Wildcard,
                port: 40000,
            },
            PortCandidate {
                scope: BindScope::Loopback,
                port: 41000,
            },
            PortCandidate {
                scope: BindScope::Wildcard,
                port: 40001,
            },
        ];
        assert_eq!(
            prefer_loopback_ports(&candidates),
            vec![41000, 40000, 40001]
        );
        // Duplicate listens on both scopes collapse to a single (loopback-first) candidate.
        let dup = vec![
            PortCandidate {
                scope: BindScope::Wildcard,
                port: 41000,
            },
            PortCandidate {
                scope: BindScope::Loopback,
                port: 41000,
            },
        ];
        assert_eq!(prefer_loopback_ports(&dup), vec![41000]);
        assert!(prefer_loopback_ports(&[]).is_empty());
    }

    #[test]
    fn test_parse_port_candidate_rejects_non_loopback_and_bad_ports() {
        assert_eq!(
            parse_port_candidate("127.0.0.1", "12345"),
            Some(PortCandidate {
                scope: BindScope::Loopback,
                port: 12345
            })
        );
        assert_eq!(parse_port_candidate("192.168.0.2", "12345"), None);
        assert_eq!(parse_port_candidate("127.0.0.1", "99999"), None);
        assert_eq!(
            parse_port_candidate("127.0.0.1", "0"),
            Some(PortCandidate {
                scope: BindScope::Loopback,
                port: 0,
            })
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn test_macos_lsof_name_and_same_user() {
        assert_eq!(
            parse_lsof_name("127.0.0.1:45678"),
            Some(PortCandidate {
                scope: BindScope::Loopback,
                port: 45678
            })
        );
        assert_eq!(
            parse_lsof_name("*:45678 (LISTEN)"),
            Some(PortCandidate {
                scope: BindScope::Wildcard,
                port: 45678
            })
        );
        assert_eq!(parse_lsof_name("192.168.1.5:45678"), None);
        let own = Command::new("id").arg("-u").output().unwrap();
        let uid = String::from_utf8_lossy(&own.stdout).trim().to_string();
        assert!(macos_same_user(&uid));
        assert!(!macos_same_user("0"));
    }

    /// An arbitrary HTTP 200 must not be accepted as port verification. The verifier is
    /// isolated here through its response-shape rules (same JSON predicate used after the
    /// status/content-type/Connect-RPC header checks).
    #[test]
    fn test_connect_rpc_verification_shape() {
        fn shaped(text: &str, content_type: &str, status_ok: bool) -> bool {
            if !status_ok
                || !content_type
                    .to_ascii_lowercase()
                    .starts_with("application/json")
            {
                return false;
            }
            let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
                return false;
            };
            !(map.contains_key("code") && map.contains_key("message"))
        }
        assert!(shaped("{}", "application/json", true));
        assert!(shaped(
            r#"{"unleashData": {}}"#,
            "application/json; charset=utf-8",
            true
        ));
        assert!(!shaped("<html>ok</html>", "text/html", true));
        assert!(!shaped("true", "application/json", true));
        assert!(!shaped(
            r#"{"code": "unauthenticated", "message": "bad csrf"}"#,
            "application/json",
            true
        ));
        assert!(!shaped("{}", "application/json", false));
        assert!(!shaped("{}", "text/plain", true));
    }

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
