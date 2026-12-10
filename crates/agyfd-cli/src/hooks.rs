use std::fs;
use std::io::{self, Read};
use std::process::{Command, Stdio};

use agyfd_core::ledger::LocalLedger;
use agyfd_core::types::CachedGuardrail;
use anyhow::Result;
use chrono::Utc;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::config::ClientConfig;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PreInvocationInput {
    #[serde(default)]
    last_user_input: String,
    #[serde(default)]
    model_name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct StopInput {
    #[serde(default)]
    _continuation_active: bool,
}

/// Non-destructively merges `agyfd` hooks into `~/.gemini/config/hooks.json`.
pub fn install_hooks() -> Result<()> {
    let hooks_path = ClientConfig::hooks_json_path()?;
    if let Some(parent) = hooks_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut root: serde_json::Map<String, Value> = if hooks_path.exists() {
        let raw = fs::read_to_string(&hooks_path).unwrap_or_else(|_| "{}".to_string());
        serde_json::from_str::<Value>(&raw)
            .ok()
            .and_then(|v| v.as_object().cloned())
            .unwrap_or_default()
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
        fs::write(&hooks_path, serde_json::to_string_pretty(&Value::Object(map))?)?;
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
        .map(|entry| entry.get("enabled").and_then(|b| b.as_bool()).unwrap_or(true))
        .unwrap_or(false)
}

/// Fast (<30ms), strictly local-cache PreInvocation handler.
/// - Intercepts `/afd` slash commands with 0 LLM tokens via `metadata.user_markdown` + `terminate`
/// - Enforces Tier 0/1/2/3 budget guardrails using local cached state
pub fn handle_pre_invocation() -> Result<()> {
    let mut stdin_buf = String::new();
    let _ = io::stdin().read_to_string(&mut stdin_buf);
    let input: PreInvocationInput = serde_json::from_str(&stdin_buf).unwrap_or(PreInvocationInput {
        last_user_input: String::new(),
        model_name: String::new(),
    });

    let trimmed = input.last_user_input.trim();
    if trimmed == "/afd" || trimmed.starts_with("/afd ") {
        let md = handle_afd_slash_command(trimmed)?;
        let out = json!({
            "injectSteps": [
                {
                    "systemMessage": {
                        "systemMessage": "",
                        "metadata": {
                            "user_markdown": md
                        }
                    }
                }
            ],
            "terminationBehavior": "terminate"
        });
        println!("{}", serde_json::to_string(&out)?);
        return Ok(());
    }

    // Budget guardrail enforcement (local cache only, never blocks on network)
    let Ok(ledger_path) = ClientConfig::ledger_path() else {
        println!("{{}}");
        return Ok(());
    };
    let Ok(ledger) = LocalLedger::open(&ledger_path) else {
        println!("{{}}");
        return Ok(());
    };
    let guardrail = ledger.get_cached_guardrail().unwrap_or_default();
    let now_sec = Utc::now().timestamp();

    let out = evaluate_guardrail(&guardrail, &input.model_name, now_sec);
    println!("{}", serde_json::to_string(&out)?);
    Ok(())
}

fn evaluate_guardrail(g: &CachedGuardrail, model_name: &str, now_sec: i64) -> Value {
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
            if let Some(until) = g.burst_confirmed_until {
                if until > now_sec {
                    return json!({});
                }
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

fn handle_afd_slash_command(cmd_line: &str) -> Result<String> {
    let arg = cmd_line.strip_prefix("/afd").unwrap_or("").trim();
    let ledger = LocalLedger::open(&ClientConfig::ledger_path()?)?;
    let cfg = ClientConfig::load().ok();
    let now = Utc::now().timestamp();

    match arg {
        "" | "5h" | "7d" | "30d" => {
            let window_sec = match arg {
                "7d" => 7 * 86400,
                "30d" => 30 * 86400,
                _ => 5 * 3600,
            };
            let label = if arg.is_empty() { "5h" } else { arg };
            let rows = ledger.local_window_summary(now - window_sec)?;
            let g = ledger.get_cached_guardrail().unwrap_or_default();
            let mut md = format!(
                "### `agy-family-dashboard` ({label} 概览 · 0 Token)\n\n\
                 - **成员 / 设备**：`{}` / `{}`\n\
                 - **共享池余量**：`{:.1}%` · **个人占比**：`{:.1}%`（份额线 `{:.1}%`，护栏 Tier `{}`）\n",
                cfg.as_ref().map(|c| c.member_name.as_str()).unwrap_or("未绑定"),
                cfg.as_ref().map(|c| c.device_name.as_str()).unwrap_or("-"),
                g.pool_remaining_pct,
                g.current_usage_pct,
                g.member_share_pct,
                g.tier
            );
            if rows.is_empty() {
                md.push_str("\n_本机该窗口暂无已记录的家庭组消耗。_\n");
            } else {
                md.push_str("\n| 模型 | 轮次 | 总 Tokens |\n| :--- | ---: | ---: |\n");
                for (model, turns, total) in rows {
                    md.push_str(&format!("| `{model}` | {turns} | {total} |\n"));
                }
            }
            md.push_str("\n常用子命令：`/afd 7d` · `/afd devices` · `/afd audit` · `/afd sync` · `/afd open` · `/afd confirm-burst`");
            Ok(md)
        }
        "audit" => {
            let payload = ledger
                .get_last_audit_payload()?
                .unwrap_or_else(|| "暂无历史同步载荷（请先执行 `/afd sync`）。".to_string());
            Ok(format!(
                "### `agyfd audit` — 最近一次出境 JSON 载荷\n\n```json\n{payload}\n```"
            ))
        }
        "confirm-burst" => {
            let mut g = ledger.get_cached_guardrail().unwrap_or_default();
            g.burst_confirmed_until = Some(now + 3600);
            ledger.set_cached_guardrail(&g)?;
            Ok("**已临时放行 Tier 2 突发额度确认**（有效期 1 小时）。请留意全组共享池余量。".to_string())
        }
        "sync" => {
            spawn_background_sync();
            Ok("已触发后台异步同步 (`agyfd sync --background`)，数秒后可刷新看板查看最新账单。".to_string())
        }
        "devices" => {
            let dev = cfg
                .as_ref()
                .map(|c| format!("`{}` (`{}`)", c.device_name, c.device_id))
                .unwrap_or_else(|| "未绑定".to_string());
            let server = cfg
                .as_ref()
                .map(|c| c.server_url.as_str())
                .unwrap_or("-");
            Ok(format!(
                "### 本机绑定信息\n- 当前设备：{dev}\n- 服务端：`{server}`\n- 要绑定其他电脑或 App 连接的远端 SSH Host，请访问看板 **成员与设备** 页面生成一次性入组命令。"
            ))
        }
        "open" => {
            let server = cfg
                .as_ref()
                .map(|c| c.server_url.clone())
                .unwrap_or_else(|| "请先执行 agyfd join 绑定服务端".to_string());
            Ok(format!(
                "请运行终端命令 `agyfd open` 生成 5 分钟单次免密跳转链接，或直接打开看板：{server}"
            ))
        }
        other => Ok(format!(
            "未知 `/afd` 子命令 `{other}`。支持：`/afd [5h|7d|30d]` · `/afd devices` · `/afd audit` · `/afd open` · `/afd sync` · `/afd confirm-burst`。"
        )),
    }
}

/// Fast (<10ms) Stop hook: spawns detached background sync and immediately allows agent loop to stop.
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
    let _ = Command::new(exe)
        .args(["sync", "--background"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}
