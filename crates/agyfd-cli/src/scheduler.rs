use std::fs;
use std::process::Command;

use anyhow::Result;

/// Installs a 10-minute background scheduler tailored to the host OS:
/// - Linux (including SSH Hosts): systemd --user timer, fallback to marked user crontab
/// - macOS: ~/Library/LaunchAgents/lab.touchfish.agyfd.plist
/// - Windows: Task Scheduler current-user task
pub fn install_scheduler() -> Result<String> {
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.to_str().map(str::to_string))
        .unwrap_or_else(|| "agyfd".to_string());

    #[cfg(target_os = "linux")]
    {
        if install_linux_systemd(&exe).is_ok() {
            return Ok("systemd --user timer (agyfd.timer, every 10m)".to_string());
        }
        install_linux_crontab(&exe)?;
        Ok("user crontab (every 10m)".to_string())
    }

    #[cfg(target_os = "macos")]
    {
        install_macos_launchd(&exe)?;
        Ok("LaunchAgent (lab.touchfish.agyfd.plist, every 10m)".to_string())
    }

    #[cfg(target_os = "windows")]
    {
        install_windows_task(&exe)?;
        Ok("Windows Task Scheduler (agyfd-sync, every 10m)".to_string())
    }
}

pub fn uninstall_scheduler() -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("systemctl")
            .args(["--user", "disable", "--now", "agyfd.timer"])
            .status();
        if let Some(home) = dirs::home_dir() {
            let dir = home.join(".config/systemd/user");
            let _ = fs::remove_file(dir.join("agyfd.timer"));
            let _ = fs::remove_file(dir.join("agyfd.service"));
        }
        let _ = remove_linux_crontab();
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            let plist = home.join("Library/LaunchAgents/lab.touchfish.agyfd.plist");
            let _ = Command::new("launchctl")
                .args(["unload", "-w", &plist.to_string_lossy()])
                .status();
            let _ = fs::remove_file(plist);
        }
    }

    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("schtasks")
            .args(["/Delete", "/TN", "agyfd-sync", "/F"])
            .status();
    }

    Ok(())
}

#[cfg(target_os = "linux")]
/// Quotes a path for systemd ExecStart (which does NOT use shell quoting) without allowing
/// newlines to inject additional unit directives.
fn systemd_quote_exec(exe: &str) -> String {
    let safe: String = exe
        .chars()
        .filter(|c| !c.is_control() && *c != '"' && *c != '\\' && *c != '\'')
        .collect();
    format!("\"{safe}\" sync")
}

#[cfg(target_os = "linux")]
fn install_linux_systemd(exe: &str) -> Result<()> {
    let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("missing home dir"))?;
    let unit_dir = home.join(".config/systemd/user");
    fs::create_dir_all(&unit_dir)?;

    let service = format!(
        "[Unit]\nDescription=agy-family-dashboard periodic sync\n\n[Service]\nType=oneshot\nExecStart={}\nNice=10\nIOSchedulingClass=idle\n",
        systemd_quote_exec(exe)
    );
    let timer = "[Unit]\nDescription=Run agyfd sync every 10 minutes\n\n[Timer]\nOnBootSec=2m\nOnUnitActiveSec=10m\nRandomizedDelaySec=45\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n";

    fs::write(unit_dir.join("agyfd.service"), service)?;
    fs::write(unit_dir.join("agyfd.timer"), timer)?;

    let status = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .status()?;
    if !status.success() {
        anyhow::bail!("systemctl --user unavailable");
    }
    let enable = Command::new("systemctl")
        .args(["--user", "enable", "--now", "agyfd.timer"])
        .status()?;
    if !enable.success() {
        anyhow::bail!("failed to enable agyfd.timer");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
/// Shell single-quotes an arbitrary executable path so it can never inject extra crontab tokens.
fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[cfg(target_os = "linux")]
fn install_linux_crontab(exe: &str) -> Result<()> {
    let existing = Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.contains("# agyfd-managed"))
        .map(str::to_string)
        .collect();
    if lines.len()
        != existing
            .lines()
            .filter(|l| !l.is_empty() && !l.contains("# agyfd-managed"))
            .count()
    {
        anyhow::bail!("refusing to rewrite a crontab containing managed-looking entries");
    }
    // `%` is a newline marker in crontab commands; escape it in the executable path.
    lines.push(format!(
        "*/10 * * * * {} sync >/dev/null 2>&1 # agyfd-managed",
        sh_quote(exe).replace('%', "\\%")
    ));

    let content = format!("{}\n", lines.join("\n"));
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(content.as_bytes())?;
    }
    let st = child.wait()?;
    if !st.success() {
        anyhow::bail!("crontab install failed");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_linux_crontab() -> Result<()> {
    let existing = Command::new("crontab")
        .arg("-l")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    let lines: Vec<&str> = existing
        .lines()
        .filter(|l| !l.contains("# agyfd-managed"))
        .collect();
    let content = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        use std::io::Write;
        stdin.write_all(content.as_bytes())?;
    }
    let _ = child.wait();
    Ok(())
}

#[cfg(target_os = "macos")]
fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "macos")]
fn install_macos_launchd(exe: &str) -> Result<()> {
    let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("missing home dir"))?;
    let dir = home.join("Library/LaunchAgents");
    fs::create_dir_all(&dir)?;
    let plist = dir.join("lab.touchfish.agyfd.plist");
    let escaped_exe = xml_escape(exe);
    let body = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>lab.touchfish.agyfd</string>
  <key>ProgramArguments</key>
  <array>
    <string>{escaped_exe}</string>
    <string>sync</string>
  </array>
  <key>StartInterval</key><integer>600</integer>
  <key>LowPriorityIO</key><true/>
  <key>RunAtLoad</key><true/>
</dict>
</plist>
"#
    );
    fs::write(&plist, body)?;
    let _ = Command::new("launchctl")
        .args(["unload", "-w", &plist.to_string_lossy()])
        .status();
    let _ = Command::new("launchctl")
        .args(["load", "-w", &plist.to_string_lossy()])
        .status();
    Ok(())
}

#[cfg(target_os = "windows")]
fn install_windows_task(exe: &str) -> Result<()> {
    let st = Command::new("schtasks")
        .args([
            "/Create",
            "/TN",
            "agyfd-sync",
            "/TR",
            &format!("\"{exe}\" sync"),
            "/SC",
            "MINUTE",
            "/MO",
            "10",
            "/F",
        ])
        .status()?;
    if !st.success() {
        anyhow::bail!("schtasks failed");
    }
    Ok(())
}
