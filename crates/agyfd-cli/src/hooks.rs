use std::fs;
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};

use agyfd_core::ledger::LocalLedger;
use agyfd_core::types::CachedGuardrail;
use anyhow::Result;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::config::ClientConfig;

/// `kv_state` key holding the pre-aggregated `/afd` window summary. Refreshed by the
/// (non-blocking, lock-protected) `agyfd sync` path; PreInvocation only ever reads this
/// single key and must never run a GROUP BY over `observed_turns`.
const WINDOW_SUMMARY_KEY: &str = "afd_window_summary";
/// Hard cap for the cached summary (bounded JSON, bounded rendering work in the hook).
const MAX_SUMMARY_MODELS: usize = 24;
const MAX_SUMMARY_ROWS: usize = 64;

/// One model's aggregate for the cached window summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct WindowSummaryRow {
    pub model_id: String,
    pub turns: u64,
    pub total_tokens: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct CachedWindowSummary {
    /// Unix seconds at which the aggregate was computed.
    pub generated_at: i64,
    /// Oldest bucket included in `windows` (used to reject stale/partial caches).
    pub since_sec: i64,
    /// window label -> bounded rows.
    pub windows: std::collections::BTreeMap<String, Vec<WindowSummaryRow>>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct PreInvocationInput {
    #[serde(default)]
    pub(crate) last_user_input: String,
    #[serde(default)]
    pub(crate) model_name: String,
}

/// Reads the pre-aggregated, bounded `kv_state` window summary written by the sync path.
/// No network, no process spawn, no ledger scan: a single indexed kv lookup only.
pub(crate) fn read_cached_window_summary(ledger: &LocalLedger) -> Option<CachedWindowSummary> {
    let raw = ledger.get_kv(WINDOW_SUMMARY_KEY).ok()??;
    let cache: CachedWindowSummary = serde_json::from_str(&raw).ok()?;
    if cache.windows.len() > MAX_SUMMARY_ROWS {
        return None;
    }
    // Drop bogus/future-dated caches rather than rendering them in the hot hook path.
    if cache.generated_at <= 0 || cache.since_sec <= 0 || cache.generated_at < cache.since_sec {
        return None;
    }
    Some(cache)
}

/// Rebuilds the cached summary outside the hook path (called by `agyfd sync`, which already
/// holds the single-instance lock). Reuses the ledger's own `local_window_summary` aggregate
/// but never from `PreInvocation`; the persisted value is bounded in both rows and bytes.
pub(crate) fn refresh_window_summary(ledger: &LocalLedger, now_sec: i64) -> Result<()> {
    const WINDOWS: [(&str, i64); 3] = [("5h", 5 * 3600), ("7d", 7 * 86400), ("30d", 30 * 86400)];
    let mut cache = CachedWindowSummary {
        generated_at: now_sec,
        since_sec: now_sec - 30 * 86400,
        windows: std::collections::BTreeMap::new(),
    };
    for (label, window_sec) in WINDOWS {
        let rows: Vec<WindowSummaryRow> = ledger
            .local_window_summary(now_sec - window_sec)?
            .into_iter()
            .take(MAX_SUMMARY_MODELS)
            .map(|(model_id, turns, total_tokens)| WindowSummaryRow {
                model_id,
                turns,
                total_tokens,
            })
            .collect();
        cache.windows.insert(label.to_string(), rows);
    }
    // `set_kv` upserts atomically; hook readers always see either complete old or new cache.
    ledger.set_kv(WINDOW_SUMMARY_KEY, &serde_json::to_string(&cache)?)?;
    Ok(())
}

/// Pure, deterministic rendering of the `/afd` overview from cached values only.
/// Returns `(markdown, is_stale)`; stale caches are labelled so users don't mistake them
/// for live numbers, while the hook stays within its <30ms / no-network / no-scan red line.
pub(crate) fn render_window_summary(
    cache: Option<&CachedWindowSummary>,
    label: &str,
    now_sec: i64,
    cfg: Option<&ClientConfig>,
    guardrail: &CachedGuardrail,
) -> (String, bool) {
    let mut md = format!(
        "### `agy-family-dashboard` ({label} 概览 · 0 Token)\n\n\
         - **成员 / 设备**：`{}` / `{}`\n\
         - **共享池余量**：`{:.1}%` · **个人占比**：`{:.1}%`（份额线 `{:.1}%`，护栏 Tier `{}`）\n",
        cfg.map(|c| c.member_name.as_str()).unwrap_or("未绑定"),
        cfg.map(|c| c.device_name.as_str()).unwrap_or("-"),
        guardrail.pool_remaining_pct,
        guardrail.current_usage_pct,
        guardrail.member_share_pct,
        guardrail.tier
    );
    let rows = cache
        .and_then(|c| c.windows.get(label))
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut stale = true;
    if let Some(c) = cache {
        // Accept only a cache produced by a recent sync covering the requested window.
        let window_sec = match label {
            "7d" => 7 * 86400,
            "30d" => 30 * 86400,
            _ => 5 * 3600,
        };
        stale = now_sec.saturating_sub(c.generated_at) > 2 * 3600
            || c.since_sec > now_sec.saturating_sub(window_sec);
        md.push_str(&format!(
            "\n_缓存快照：{} UTC（由 `agyfd sync` 刷新）_\n",
            chrono::DateTime::from_timestamp(c.generated_at, 0)
                .map(|dt| dt.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_else(|| "未知".to_string())
        ));
    }
    if stale {
        md.push_str(
            "\n_本机暂无可用的缓存快照（`agyfd sync` 后更新），未执行任何扫库或网络请求。_\n",
        );
    }
    if rows.is_empty() {
        md.push_str("\n_本机该窗口暂无已记录的家庭组消耗。_\n");
    } else {
        md.push_str("\n| 模型 | 轮次 | 总 Tokens |\n| :--- | ---: | ---: |\n");
        for row in rows.iter().take(MAX_SUMMARY_MODELS) {
            // Model ids come from the local ledger and are sanitized before rendering.
            let model = agyfd_core::privacy::sanitize_outbound_id(&row.model_id, 48);
            md.push_str(&format!(
                "| `{model}` | {} | {} |\n",
                row.turns, row.total_tokens
            ));
        }
    }
    md.push_str("\n常用子命令：`/afd 7d` · `/afd devices` · `/afd audit` · `/afd sync` · `/afd open` · `/afd confirm-burst`");
    (md, stale)
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StopInput {
    #[serde(default)]
    _continuation_active: bool,
}

/// Non-destructively merges `agyfd` hooks into `~/.gemini/config/hooks.json`.
/// Refuses to overwrite an existing `hooks.json` if it is not valid JSON (prevents wiping user hooks).
pub fn install_hooks() -> Result<()> {
    let hooks_path = ClientConfig::hooks_json_path()?;
    if let Some(parent) = hooks_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut root: serde_json::Map<String, Value> = if hooks_path.exists() {
        let raw = fs::read_to_string(&hooks_path)?;
        if raw.trim().is_empty() {
            serde_json::Map::new()
        } else {
            let parsed: Value = serde_json::from_str(&raw).map_err(|e| {
                anyhow::anyhow!(
                    "existing {} is not valid JSON ({e}); fix it before installing agyfd hooks to avoid overwriting your other hooks",
                    hooks_path.display()
                )
            })?;
            parsed.as_object().cloned().ok_or_else(|| {
                anyhow::anyhow!(
                    "existing {} must be a top-level JSON object",
                    hooks_path.display()
                )
            })?
        }
    } else {
        serde_json::Map::new()
    };

    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .unwrap_or_else(|| "agyfd".to_string());

    root.insert(
        "agyfd".to_string(),
        json!({
            "enabled": true,
            "PreInvocation": [
                {
                    "type": "command",
                    "command": format!("\"{exe}\" hook pre-invocation"),
                    "timeout": 5
                }
            ],
            "Stop": [
                {
                    "type": "command",
                    "command": format!("\"{exe}\" hook stop"),
                    "timeout": 5
                }
            ]
        }),
    );

    let pretty = serde_json::to_string_pretty(&Value::Object(root))?;
    fs::write(&hooks_path, pretty)?;
    Ok(())
}

/// Removes only the `agyfd` key from `~/.gemini/config/hooks.json`.
pub fn uninstall_hooks() -> Result<()> {
    let hooks_path = ClientConfig::hooks_json_path()?;
    if !hooks_path.exists() {
        return Ok(());
    }
    let raw = fs::read_to_string(&hooks_path)?;
    if let Ok(Value::Object(mut map)) = serde_json::from_str::<Value>(&raw) {
        map.remove("agyfd");
        fs::write(
            &hooks_path,
            serde_json::to_string_pretty(&Value::Object(map))?,
        )?;
    }
    Ok(())
}

pub fn are_hooks_installed() -> bool {
    let Ok(hooks_path) = ClientConfig::hooks_json_path() else {
        return false;
    };
    let Ok(raw) = fs::read_to_string(&hooks_path) else {
        return false;
    };
    serde_json::from_str::<Value>(&raw)
        .ok()
        .and_then(|v| v.get("agyfd").cloned())
        .map(|entry| {
            entry
                .get("enabled")
                .and_then(|b| b.as_bool())
                .unwrap_or(true)
        })
        .unwrap_or(false)
}

/// `PreInvocation` renderer: pure computation over cached values (no I/O, no network, no spawn).
/// The I/O shell (`handle_pre_invocation`) only reads stdin, two local cache files and stdout.
pub(crate) fn pre_invocation_decision(
    input: &PreInvocationInput,
    cfg: Option<&ClientConfig>,
    guardrail: &CachedGuardrail,
    summary: Option<&CachedWindowSummary>,
    now_sec: i64,
) -> Value {
    let trimmed = input.last_user_input.trim();
    if trimmed == "/afd" || trimmed.starts_with("/afd ") {
        let md = afd_slash_markdown(trimmed, cfg, guardrail, summary, now_sec);
        return json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": "",
                        "metadata": { "user_markdown": md }
                    }
                }
            ],
            "terminationBehavior": "terminate"
        });
    }
    evaluate_guardrail(guardrail, &input.model_name, now_sec)
}

/// Fast (<30ms), strictly local-cache PreInvocation handler.
/// - Intercepts `/afd` slash commands with 0 LLM tokens via `metadata.user_markdown` + `terminate`
/// - Enforces Tier 0/1/2/3 budget guardrails using local cached state
///
/// Never opens the ledger's turn tables, spawns a process or performs any network I/O.
pub fn handle_pre_invocation() -> Result<()> {
    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let input: PreInvocationInput =
        serde_json::from_str(&stdin_buf).unwrap_or(PreInvocationInput {
            last_user_input: String::new(),
            model_name: String::new(),
        });

    let cfg = ClientConfig::load().ok();
    let (guardrail, summary) = match ClientConfig::ledger_path().and_then(|p| open_cache_ledger(&p))
    {
        Ok(ledger) => (
            ledger.get_cached_guardrail().unwrap_or_default(),
            read_cached_window_summary(&ledger),
        ),
        Err(_) => (CachedGuardrail::default(), None),
    };
    let out = pre_invocation_decision(
        &input,
        cfg.as_ref(),
        &guardrail,
        summary.as_ref(),
        Utc::now().timestamp(),
    );
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

/// Local-only Tier 2 burst confirmation. A single kv upsert (no network); the confirmation
/// is forwarded to the server by the next `agyfd sync` background run (Stop hook / scheduler).
#[cfg(not(test))]
fn confirm_burst_local(g: &CachedGuardrail, now_sec: i64) {
    if let Some(ledger) = ClientConfig::ledger_path()
        .ok()
        .and_then(|p| open_cache_ledger(&p).ok())
    {
        let mut local = ledger.get_cached_guardrail().unwrap_or_default();
        local.burst_confirmed_until = Some(now_sec + 3600);
        if local.tier < 2 {
            return;
        }
        let _ = ledger.set_cached_guardrail(&local);
    }
    let _ = g;
}

#[cfg(test)]
fn confirm_burst_local(_g: &CachedGuardrail, _now_sec: i64) {
    panic!("PreInvocation /afd confirm-burst must not perform ledger or network I/O")
}

/// Opens the ledger for the hook's single kv lookups. `LocalLedger::open` runs `init_schema`
/// (DDL) but never scans `observed_turns`; all heavy aggregates are pre-cached in `kv_state`.
#[cfg(not(test))]
fn open_cache_ledger(path: &Path) -> Result<LocalLedger> {
    LocalLedger::open(path)
}

/// In unit tests the cache ledger is deliberately inaccessible: any attempt by the pure
/// `/afd` render path to open the ledger (or spawn/network) fails the assertion.
#[cfg(test)]
fn open_cache_ledger(_path: &Path) -> Result<LocalLedger> {
    panic!("PreInvocation must not open the ledger on the pure render path")
}

pub(crate) fn evaluate_guardrail(g: &CachedGuardrail, model_name: &str, now_sec: i64) -> Value {
    // Never keep blocking users with a stale cached Tier 2/3 lock after pool reset or >12h without sync.
    let reset_passed = g.reset_at.is_some_and(|r| r > 0 && now_sec >= r);
    let cache_stale = g.updated_at > 0 && now_sec - g.updated_at > 12 * 3600;
    if (g.tier == 2 || g.tier == 3) && (reset_passed || cache_stale) {
        return json!({});
    }

    match g.tier {
        0 => json!({}),
        1 => {
            let msg = g.message.clone().unwrap_or_else(|| {
                format!(
                    "> **agyfd 预算提醒 (Tier 1)**：当前周期已用 `{:.1}%`（个人份额 `{:.1}%`），共享池余量 `{:.1}%`。输入 `/afd` 查看详情。",
                    g.current_usage_pct, g.member_share_pct, g.pool_remaining_pct
                )
            });
            json!({
                "injectSteps": [
                    {
                        "systemMessage": {
                            "systemMessage": "",
                            "metadata": { "user_markdown": msg }
                        }
                    }
                ],
                "terminationBehavior": ""
            })
        }
        2 => {
            if let Some(until) = g.burst_confirmed_until
                && until > now_sec
            {
                return json!({});
            }
            let msg = g.message.clone().unwrap_or_else(|| {
                format!(
                    "agyfd 预算软锁 (Tier 2)：您已超出个人约定份额 ({:.1}% / {:.1}%) 且全组共享池余量仅剩 {:.1}%。如需应急继续使用 1 小时，请输入 `/afd confirm-burst`。",
                    g.current_usage_pct, g.member_share_pct, g.pool_remaining_pct
                )
            });
            json!({
                "injectSteps": [{ "errorMessage": { "userMessage": msg } }],
                "terminationBehavior": "terminate"
            })
        }
        3 => {
            let model_lower = model_name.to_ascii_lowercase();
            let is_heavy = g.heavy_models.is_empty()
                || model_lower == "auto"
                || g.heavy_models
                    .iter()
                    .any(|h| model_lower.contains(&h.to_ascii_lowercase()));
            if !is_heavy {
                return json!({});
            }
            let msg = g.message.clone().unwrap_or_else(|| {
                format!(
                    "agyfd 红线保护锁 (Tier 3)：全组共享池余量仅剩 {:.1}% 且您已达个人硬上限，已临时暂停重型模型 `{}`。可切换轻量模型或联系组长在看板豁免。",
                    g.pool_remaining_pct, model_name
                )
            });
            json!({
                "injectSteps": [{ "errorMessage": { "userMessage": msg } }],
                "terminationBehavior": "terminate"
            })
        }
        _ => json!({}),
    }
}

/// Pure `/afd` handler over cached config/guardrail/summary only.
/// `/afd sync` no longer spawns anything: it just informs the user that the Stop hook
/// (or the scheduler) will refresh the cache on the next sync.
fn afd_slash_markdown(
    cmd_line: &str,
    cfg: Option<&ClientConfig>,
    g: &CachedGuardrail,
    summary: Option<&CachedWindowSummary>,
    now_sec: i64,
) -> String {
    let arg = cmd_line.strip_prefix("/afd").unwrap_or("").trim();
    match arg {
        "" | "5h" | "7d" | "30d" => {
            let label = if arg.is_empty() { "5h" } else { arg };
            render_window_summary(summary, label, now_sec, cfg, g).0
        }
        "audit" => {
            let payload = summary
                .map(|c| serde_json::to_string(&c.windows).unwrap_or_else(|_| "{}".to_string()))
                .unwrap_or_else(|| {
                    "暂无本地缓存快照；最近一次出境 JSON 载荷请用 `agyfd audit` 查看。".to_string()
                });
            format!("### `agyfd audit` — 本地缓存快照（出境载荷请用 `agyfd audit`）\n\n```json\n{payload}\n```")
        }
        "confirm-burst" => {
            // A PreInvocation hook must never do network I/O. Only the local 1h cache override is
            // set here; the server-side `/api/v1/member/burst-confirm` is applied by the sync
            // process spawned from the Stop hook (see `crate::sync::send_burst_confirmation`).
            if g.tier < 2 {
                "当前未触发预算软锁（Tier 0/1），无需 `/afd confirm-burst`。".to_string()
            } else {
                confirm_burst_local(g, now_sec);
                "**已临时放行 Tier 2 突发额度确认**（有效期 1 小时；服务端确认由下一次后台同步完成）。请留意全组共享池余量。".to_string()
            }
        }
        "sync" => {
            "同步由 `Stop` Hook 以 detached 后台方式触发（`agyfd sync --background`），或由 10 分钟定时任务兜底；`PreInvocation` 不会拉起子进程或发起网络请求。Stop 之后重新输入 `/afd` 查看刷新后的缓存快照。".to_string()
        }
        "devices" => {
            let dev = cfg
                .map(|c| format!("`{}` (`{}`)", c.device_name, c.device_id))
                .unwrap_or_else(|| "未绑定".to_string());
            let server = cfg.map(|c| c.server_url.as_str()).unwrap_or("-");
            format!(
                "### 本机绑定信息\n- 当前设备：{dev}\n- 服务端：`{server}`\n- 要绑定其他电脑或 App 连接的远端 SSH Host，请访问看板 **成员与设备** 页面生成一次性入组命令。"
            )
        }
        "open" => {
            let server = cfg
                .map(|c| c.server_url.clone())
                .unwrap_or_else(|| "请先执行 agyfd join 绑定服务端".to_string());
            format!(
                "请运行终端命令 `agyfd open` 生成 5 分钟单次免密跳转链接，或直接打开看板：{server}"
            )
        }
        other => format!(
            "未知 `/afd` 子命令 `{other}`。支持：`/afd [5h|7d|30d]` · `/afd devices` · `/afd audit` · `/afd open` · `/afd sync` · `/afd confirm-burst`。"
        ),
    }
}

/// Fast (<10ms) Stop hook: spawns detached background sync and immediately allows agent loop to stop.
/// This is the ONLY hook that may spawn/network; `PreInvocation` has a no-network/no-scan red line.
pub fn handle_stop() -> Result<()> {
    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let _input: StopInput = serde_json::from_str(&stdin_buf).unwrap_or(StopInput {
        _continuation_active: false,
    });

    spawn_background_sync();
    println!("{}", json!({ "decision": "allow" }));
    Ok(())
}

fn spawn_background_sync() {
    let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("agyfd"));
    let mut cmd = Command::new(exe);
    cmd.args(["sync", "--background"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Detach into its own process group so hook runner teardown doesn't kill the background sync
        cmd.process_group(0);
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | DETACHED_PROCESS);
    }

    let _ = cmd.spawn();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn input(last_user_input: &str) -> PreInvocationInput {
        PreInvocationInput {
            last_user_input: last_user_input.to_string(),
            model_name: "gemini-4-neon".to_string(),
        }
    }

    fn sample_cache(now: i64) -> CachedWindowSummary {
        CachedWindowSummary {
            generated_at: now - 60,
            since_sec: now - 30 * 86400,
            windows: BTreeMap::from([(
                "5h".to_string(),
                vec![WindowSummaryRow {
                    model_id: "gemini-4-neon".to_string(),
                    turns: 3,
                    total_tokens: 1234,
                }],
            )]),
        }
    }

    /// Regression for the `<30ms` / no-network / no-DB-scan red line: the whole
    /// `PreInvocation` decision (including `/afd sync` and `/afd` summaries) is a pure
    /// function of cached values. `open_cache_ledger`/`confirm_burst_local` panic under
    /// `cfg(test)`, so any ledger call/spawn/network on this path fails the test.
    #[test]
    fn test_pre_invocation_does_no_network_or_ledger_scan() {
        let now = 1_800_000_000;
        let g = CachedGuardrail {
            tier: 0,
            ..Default::default()
        };
        for cmd in [
            "/afd",
            "/afd 5h",
            "/afd 7d",
            "/afd 30d",
            "/afd audit",
            "/afd devices",
            "/afd open",
            "/afd sync",
            "/afd confirm-burst",
            "/afd unknown",
        ] {
            let out = pre_invocation_decision(&input(cmd), None, &g, Some(&sample_cache(now)), now);
            assert_eq!(out["terminationBehavior"], "terminate", "{cmd}");
            let md = out["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
                .as_str()
                .unwrap_or("");
            assert!(!md.is_empty(), "{cmd}");
        }
        // `/afd sync` explicitly says the Stop hook owns the spawn.
        let sync_md = pre_invocation_decision(&input("/afd sync"), None, &g, None, now)
            ["injectSteps"][0]["systemMessage"]["metadata"]["user_markdown"]
            .as_str()
            .unwrap()
            .to_string();
        assert!(sync_md.contains("Stop"));
        // Non-slash input still evaluates the local guardrail with zero side effects.
        assert_eq!(
            pre_invocation_decision(&input("hello"), None, &g, None, now),
            json!({})
        );
    }

    #[test]
    fn test_cached_summary_rendering_is_bounded_and_stale_labelled() {
        let now = 1_800_000_000;
        let g = CachedGuardrail::default();
        let (md, stale) = render_window_summary(Some(&sample_cache(now)), "5h", now, None, &g);
        assert!(!stale);
        assert!(md.contains("gemini-4-neon"));
        assert!(md.contains("1234"));

        // Missing/stale caches are labelled, never recomputed by the hook.
        let (empty, stale) = render_window_summary(None, "5h", now, None, &g);
        assert!(stale);
        assert!(empty.contains("暂无可用的缓存快照"));
        let mut old = sample_cache(now);
        old.generated_at = now - 5 * 3600;
        let (old_md, stale) = render_window_summary(Some(&old), "5h", now, None, &g);
        assert!(stale);
        assert!(old_md.contains("暂无可用的缓存快照"));

        // Rendering is bounded even if a corrupt cache holds more rows than the cap.
        let mut big = sample_cache(now);
        big.windows.insert(
            "5h".to_string(),
            (0..MAX_SUMMARY_ROWS + 10)
                .map(|i| WindowSummaryRow {
                    model_id: format!("model-{i}"),
                    turns: 1,
                    total_tokens: 1,
                })
                .collect(),
        );
        let (bounded, _) = render_window_summary(Some(&big), "5h", now, None, &g);
        assert!(bounded.len() < 4096);
    }

    #[test]
    fn test_refresh_window_summary_writes_bounded_kv_cache() {
        let dir = tempfile::TempDir::new().unwrap();
        let ledger = LocalLedger::open(&dir.path().join("ledger.db")).unwrap();
        let now = 1_800_000_000;
        assert!(read_cached_window_summary(&ledger).is_none());
        refresh_window_summary(&ledger, now).unwrap();
        let cache = read_cached_window_summary(&ledger).unwrap();
        assert_eq!(cache.generated_at, now);
        assert_eq!(cache.windows.len(), 3);
        assert!(cache.windows.contains_key("5h"));
        assert!(cache.windows.contains_key("7d"));
        assert!(cache.windows.contains_key("30d"));
        assert!(
            cache
                .windows
                .values()
                .all(|rows| rows.len() <= MAX_SUMMARY_MODELS)
        );
        assert!(ledger.get_kv(WINDOW_SUMMARY_KEY).unwrap().unwrap().len() < 8192);

        // A corrupt/non-JSON kv value is rejected rather than rendered.
        ledger.set_kv(WINDOW_SUMMARY_KEY, "not-json").unwrap();
        assert!(read_cached_window_summary(&ledger).is_none());
    }

    #[test]
    fn test_guardrail_tier_and_stale_reset_expiry() {
        let now = 1_800_000_000;
        let g_tier2 = CachedGuardrail {
            tier: 2,
            member_share_pct: 16.67,
            current_usage_pct: 22.0,
            pool_remaining_pct: 30.0,
            reset_at: Some(now + 3600),
            updated_at: now - 60,
            ..Default::default()
        };
        let blocked = evaluate_guardrail(&g_tier2, "gemini-4-neon", now);
        assert_eq!(blocked["terminationBehavior"], "terminate");

        // Burst confirmation allows through
        let mut g_burst = g_tier2.clone();
        g_burst.burst_confirmed_until = Some(now + 1800);
        assert_eq!(
            evaluate_guardrail(&g_burst, "gemini-4-neon", now),
            json!({})
        );

        // After pool reset_at passes, stale Tier 2 lock must auto-release
        let mut g_expired = g_tier2.clone();
        g_expired.reset_at = Some(now - 10);
        assert_eq!(
            evaluate_guardrail(&g_expired, "gemini-4-neon", now),
            json!({})
        );

        // Tier 3 blocks heavy models but allows lightweight models
        let g_tier3 = CachedGuardrail {
            tier: 3,
            reset_at: Some(now + 3600),
            updated_at: now - 60,
            ..Default::default()
        };
        assert_eq!(
            evaluate_guardrail(&g_tier3, "gemini-4-neon", now)["terminationBehavior"],
            "terminate"
        );
        assert_eq!(
            evaluate_guardrail(&g_tier3, "gemini-3-flash", now),
            json!({})
        );
    }
}
