mod config;
mod hooks;
mod probe;
mod scheduler;
mod sync;

use std::fs;
use std::process::Command;
use std::time::Duration;

use agyfd_core::ledger::LocalLedger;
use anyhow::{Result, bail};
use clap::{Parser, Subcommand};
use serde_json::json;

use crate::config::ClientConfig;
use crate::hooks::{
    are_hooks_installed, handle_pre_invocation, handle_stop, install_hooks, uninstall_hooks,
};
use crate::probe::detect_ssh_host_hints;
#[cfg(target_os = "linux")]
use crate::scheduler::remove_crontab_backups;
use crate::scheduler::{install_scheduler, uninstall_scheduler};
use crate::sync::{
    CLIENT_VERSION, execute_join, parse_join_uri, request_open_url, require_https, run_sync,
};

#[derive(Parser)]
#[command(
    name = "agyfd",
    version = CLIENT_VERSION,
    about = "Zero-runtime Win/Mac/Linux & SSH usage collector for Antigravity family groups"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Bind this device (desktop or SSH Host) using a short-lived one-time invite URI
    Join {
        /// Invite URI (agyfd://join?server=https://...&code=XXXX)
        uri: String,
        /// Friendly device name (defaults to hostname)
        #[arg(long)]
        name: Option<String>,
        /// Optional hours of local history to backfill on first join (default: 0, only post-join usage)
        #[arg(long, default_value_t = 0)]
        backfill_hours: u64,
        /// Skip injecting ~/.gemini/config/hooks.json
        #[arg(long)]
        no_hooks: bool,
        /// Skip registering the 10-minute background scheduler
        #[arg(long)]
        no_scheduler: bool,
    },
    /// Scan local Antigravity DBs, probe official quota pools, and sync dirty 15m buckets
    Sync {
        /// Run silently in background mode
        #[arg(long)]
        background: bool,
        /// Print outbound JSON payload without sending or mutating dirty queue
        #[arg(long)]
        dry_run: bool,
        /// Skip quota probing (scan local DBs only)
        #[arg(long)]
        skip_quota: bool,
    },
    /// Display local device binding, hooks, scheduler, and SSH Host reminders
    Status,
    /// Print the exact JSON payload last transmitted to the server (privacy self-audit)
    Audit,
    /// Generate a 5-minute single-use login URL and open the dashboard in your browser
    Open {
        /// Only print the URL without launching a browser
        #[arg(long)]
        print_only: bool,
    },
    /// Internal lifecycle hook entrypoints invoked by ~/.gemini/config/hooks.json
    Hook {
        #[command(subcommand)]
        event: HookEvent,
    },
    /// Manage ~/.gemini/config/hooks.json integration
    Hooks {
        #[command(subcommand)]
        action: ToggleAction,
    },
    /// Manage 10-minute OS scheduler integration
    Scheduler {
        #[command(subcommand)]
        action: ToggleAction,
    },
    /// Remove hooks, scheduler, and local agyfd state cleanly
    Uninstall,
    /// Admin helper commands (requires --server and --admin-key / AGYFD_ADMIN_KEY)
    Admin {
        #[command(subcommand)]
        action: AdminAction,
    },
}

#[derive(Subcommand)]
enum HookEvent {
    PreInvocation,
    Stop,
}

#[derive(Subcommand)]
enum ToggleAction {
    Install,
    Uninstall,
}

#[derive(Subcommand)]
enum AdminAction {
    /// Create a family member and emit a 15-minute one-time join URI
    Invite {
        name: String,
        #[arg(long)]
        email: String,
        #[arg(long, default_value_t = 16.67)]
        share: f64,
        #[arg(long, env = "AGYFD_SERVER_URL")]
        server: String,
        #[arg(long, env = "AGYFD_ADMIN_KEY")]
        admin_key: String,
    },
}

fn default_hostname() -> String {
    std::env::var("HOSTNAME")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .ok()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            Command::new("hostname")
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "dev-machine".to_string())
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Join {
            uri,
            name,
            backfill_hours,
            no_hooks,
            no_scheduler,
        } => {
            let (server, code) = parse_join_uri(&uri)?;
            let dev_name = name.unwrap_or_else(default_hostname);
            let cfg = execute_join(&server, &code, &dev_name, backfill_hours)?;
            println!(
                "Joined agy-family-dashboard as member '{}' / device '{}' ({})",
                cfg.member_name, cfg.device_name, cfg.device_id
            );
            if !no_hooks {
                match install_hooks() {
                    Ok(()) => println!("Installed ~/.gemini/config/hooks.json (agyfd namespace)"),
                    Err(e) => eprintln!("Warning: could not install hooks.json: {e}"),
                }
            }
            if !no_scheduler {
                match install_scheduler() {
                    Ok(desc) => println!("Installed background scheduler: {desc}"),
                    Err(e) => eprintln!("Warning: could not install scheduler: {e}"),
                }
            }
            if let Ok(root) = ClientConfig::gemini_root() {
                let ssh_hosts = detect_ssh_host_hints(&root);
                if !ssh_hosts.is_empty() {
                    println!(
                        "Reminder: detected Antigravity SSH Host usage ({}). Run `agyfd join` on those Linux hosts too so remote sessions are counted.",
                        ssh_hosts.join(", ")
                    );
                }
            }
        }
        Commands::Sync {
            background,
            dry_run,
            skip_quota,
        } => match run_sync(dry_run, skip_quota) {
            Ok(payload) => {
                if dry_run {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else if !background {
                    println!(
                        "Synced {} 15m bucket(s), {} quota snapshot(s) [mode={:?}, confidence={:?}]",
                        payload.buckets.len(),
                        payload.quota_snapshots.len(),
                        payload.account_mode,
                        payload.account_confidence
                    );
                }
            }
            Err(e) => {
                if !background {
                    return Err(e);
                }
            }
        },
        Commands::Status => {
            let cfg = ClientConfig::load()?;
            let ledger = LocalLedger::open(&ClientConfig::ledger_path()?)?;
            let dirty = ledger.load_dirty_buckets()?.len();
            let g = ledger.get_cached_guardrail().unwrap_or_default();
            println!("Member:      {}", cfg.member_name);
            println!("Device:      {} ({})", cfg.device_name, cfg.device_id);
            println!("Server:      {}", cfg.server_url);
            println!("Version:     {}", CLIENT_VERSION);
            println!(
                "Hooks:       {}",
                if are_hooks_installed() {
                    "active"
                } else {
                    "inactive"
                }
            );
            println!("Dirty 15m:   {} bucket(s) pending", dirty);
            println!(
                "Sync queue:  {} queued payload(s), {} discarded by expiry/retry policy",
                ledger.queued_payload_count()?,
                ledger.queue_discarded_count()?,
            );
            println!(
                "Guardrail:   Tier {} (usage {:.1}% / share {:.1}%, pool {:.1}%)",
                g.tier, g.current_usage_pct, g.member_share_pct, g.pool_remaining_pct
            );
            if let Ok(root) = ClientConfig::gemini_root() {
                let ssh_hosts = detect_ssh_host_hints(&root);
                if !ssh_hosts.is_empty() {
                    println!(
                        "SSH Hosts:   {} (remember to bind remote hosts)",
                        ssh_hosts.join(", ")
                    );
                }
            }
        }
        Commands::Audit => {
            let ledger = LocalLedger::open(&ClientConfig::ledger_path()?)?;
            match ledger.get_last_audit_payload()? {
                Some(json) => println!("{json}"),
                None => println!(
                    "No payload has been transmitted yet. Run `agyfd sync --dry-run` to preview."
                ),
            }
        }
        Commands::Open { print_only } => {
            let url = request_open_url()?;
            println!("{url}");
            if !print_only {
                #[cfg(target_os = "macos")]
                let _ = Command::new("open").arg(&url).spawn();
                #[cfg(target_os = "linux")]
                let _ = Command::new("xdg-open").arg(&url).spawn();
                #[cfg(target_os = "windows")]
                let _ = Command::new("cmd").args(["/C", "start", "", &url]).spawn();
            }
        }
        Commands::Hook { event } => match event {
            HookEvent::PreInvocation => handle_pre_invocation()?,
            HookEvent::Stop => handle_stop()?,
        },
        Commands::Hooks { action } => match action {
            ToggleAction::Install => {
                install_hooks()?;
                println!("Installed agyfd hooks.");
            }
            ToggleAction::Uninstall => {
                uninstall_hooks()?;
                println!("Removed agyfd hooks.");
            }
        },
        Commands::Scheduler { action } => match action {
            ToggleAction::Install => {
                let desc = install_scheduler()?;
                println!("Installed scheduler: {desc}");
            }
            ToggleAction::Uninstall => {
                uninstall_scheduler()?;
                println!("Removed scheduler.");
            }
        },
        Commands::Uninstall => {
            let _ = uninstall_hooks();
            let _ = uninstall_scheduler();
            // Crontab backups may contain user commands/secrets; never leave them behind.
            #[cfg(target_os = "linux")]
            remove_crontab_backups();
            // AGYFD_STATE_DIR is user-overridable and may point at a directory containing other
            // data. Remove only the files agyfd itself created, never the whole directory tree.
            if let Ok(dir) = ClientConfig::state_dir() {
                for name in [
                    "config.json",
                    "ledger.db",
                    "ledger.db-wal",
                    "ledger.db-shm",
                    "sync.lock",
                ] {
                    let _ = fs::remove_file(dir.join(name));
                }
            }
            println!("Uninstalled agyfd hooks, scheduler, and local state.");
        }
        Commands::Admin { action } => match action {
            AdminAction::Invite {
                name,
                email,
                share,
                server,
                admin_key,
            } => {
                let url = format!("{}/api/v1/admin/invites", server.trim_end_matches('/'));
                // Admin key + member email must never be replayed to a redirect target or sent
                // over plaintext HTTP. Loopback HTTP stays allowed for local self-hosting.
                require_https(&url)?;
                let client = reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(15))
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?;
                let resp = client
                    .post(&url)
                    .header("X-Admin-Key", admin_key)
                    .json(&json!({
                        "display_name": name,
                        "email": email,
                        "fair_share_pct": share
                    }))
                    .send()?;
                if !resp.status().is_success() {
                    bail!(
                        "invite failed ({}): {}",
                        resp.status(),
                        resp.text().unwrap_or_default()
                    );
                }
                let v: serde_json::Value = resp.json()?;
                println!("{}", serde_json::to_string_pretty(&v)?);
            }
        },
    }

    Ok(())
}
