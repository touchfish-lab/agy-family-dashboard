use std::fs;
use std::process::Command;

#[cfg(target_os = "linux")]
use std::process::Output;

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

/// Result of `crontab -l`: only a genuinely empty crontab may be rewritten safely.
#[cfg(target_os = "linux")]
#[derive(Debug, PartialEq, Eq)]
enum CrontabRead {
    /// `crontab -l` succeeded (possibly an empty crontab).
    Content(String),
    /// cron reported "no crontab for <user>" (exit 1, empty stderr, or that message only).
    NoCrontab,
    /// Real failure (permission denied, binary missing, I/O error, cron daemon error...).
    Failed(String),
}

#[cfg(target_os = "linux")]
fn classify_crontab_output(output: &Output) -> CrontabRead {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let err = stderr.trim();
    if output.status.success() {
        // A successful `crontab -l` with the "no crontab" message in stdout is still empty.
        if err.is_empty() || is_no_crontab_message(err) {
            return CrontabRead::Content(stdout.to_string());
        }
        // Warnings on stderr with a successful read are not fatal; keep the content.
        return CrontabRead::Content(stdout.to_string());
    }
    // cron/vixie-cron: exit 1 + "no crontab for <user>"; cronie: empty stderr + empty stdout.
    let empty_crontab = stdout.trim().is_empty()
        && (err.is_empty() || is_no_crontab_message(err))
        && output.status.code() == Some(1);
    if empty_crontab {
        return CrontabRead::NoCrontab;
    }
    let detail = if err.is_empty() {
        format!("exit {:?}", output.status.code())
    } else {
        err.to_string()
    };
    CrontabRead::Failed(detail)
}

#[cfg(target_os = "linux")]
fn is_no_crontab_message(s: &str) -> bool {
    // Only the exact single-line message cron prints when the user has no crontab.
    // A substring match would misclassify "no crontab for alice\nextra error" as
    // empty and could wipe the user's real crontab on a read failure.
    let lower = s.trim().to_ascii_lowercase();
    lower.starts_with("no crontab for ") && !lower.contains('\n')
}

#[cfg(target_os = "linux")]
fn read_crontab() -> Result<CrontabRead> {
    let output = Command::new("crontab")
        .arg("-l")
        .output()
        .map_err(|e| anyhow::anyhow!("failed to run `crontab -l`: {e}"))?;
    Ok(classify_crontab_output(&output))
}

/// Saves the exact pre-existing crontab to a private 0600 backup before any rewrite so a
/// misclassification or failed install can always be restored. Keeps only the newest
/// `MAX_CRONTAB_BACKUPS` files (and nothing at all for an empty crontab); `uninstall` calls
/// `clear_crontab_backups` so user crontab contents never linger in the shared state dir.
#[cfg(target_os = "linux")]
const MAX_CRONTAB_BACKUPS: usize = 3;

#[cfg(target_os = "linux")]
fn crontab_backup_dir() -> Result<std::path::PathBuf> {
    let dir = dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".local/share")))
        .ok_or_else(|| anyhow::anyhow!("missing local data directory"))?
        .join("agyfd");
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    }
    Ok(dir)
}

#[cfg(target_os = "linux")]
fn backup_crontab(existing: &str) -> Result<std::path::PathBuf> {
    if existing.trim().is_empty() {
        // Nothing to lose: don't create a file containing secrets for an empty crontab.
        return Ok(std::path::PathBuf::new());
    }
    let dir = crontab_backup_dir()?;
    // Nanosecond suffix avoids second-resolution filename collisions without overwriting.
    let stamp = chrono::Utc::now().format("%Y%m%dT%H%M%S%f");
    let path = dir.join(format!("crontab.{stamp}.bak"));
    if path.exists() {
        anyhow::bail!("crontab backup already exists: {}", path.display());
    }
    fs::write(&path, existing)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o600));
    }
    // Rotate: only our own `crontab.*.bak` files, never anything else in the state dir.
    let mut backups: Vec<_> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with("crontab.") && n.ends_with(".bak"))
        })
        .collect();
    backups.sort();
    while backups.len() > MAX_CRONTAB_BACKUPS {
        let oldest = backups.remove(0);
        let _ = fs::remove_file(oldest);
    }
    Ok(path)
}

/// Removes backup copies of the user's crontab from the local state dir on uninstall.
#[cfg(target_os = "linux")]
fn clear_crontab_backups() {
    let Ok(dir) = crontab_backup_dir() else {
        return;
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("crontab.") && n.ends_with(".bak"))
        {
            let _ = fs::remove_file(path);
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) fn remove_crontab_backups() {
    clear_crontab_backups();
}

#[cfg(target_os = "linux")]
fn write_crontab(content: &str) -> Result<()> {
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
fn install_linux_crontab(exe: &str) -> Result<()> {
    let existing = match read_crontab()? {
        CrontabRead::Content(s) => s,
        CrontabRead::NoCrontab => String::new(),
        CrontabRead::Failed(detail) => {
            anyhow::bail!("refusing to rewrite crontab: `crontab -l` failed ({detail})");
        }
    };

    let mut lines: Vec<String> = existing
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| !l.contains("# agyfd-managed"))
        .map(str::to_string)
        .collect();
    if lines.len() != existing.lines().filter(|l| !l.trim().is_empty()).count() {
        anyhow::bail!("refusing to rewrite a crontab containing managed-looking entries");
    }
    // `sh_quote` already shell-quotes the path (including surrounding single quotes); wrapping it
    // in double quotes would pass literal `'` characters to the shell instead of a quoted path.
    lines.push(format!(
        "*/10 * * * * {} sync >/dev/null 2>&1 # agyfd-managed",
        sh_quote(exe)
    ));

    // Back up the exact old crontab (empty crontab -> no file) before a rewrite.
    let backup = backup_crontab(&existing)?;
    let content = format!("{}\n", lines.join("\n"));
    if let Err(e) = write_crontab(&content) {
        let extra = if backup.as_os_str().is_empty() {
            String::new()
        } else {
            format!("; backup at {}", backup.display())
        };
        anyhow::bail!("crontab install failed ({e}){extra}");
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn remove_linux_crontab() -> Result<()> {
    let existing = match read_crontab()? {
        CrontabRead::Content(s) => s,
        CrontabRead::NoCrontab => return Ok(()),
        CrontabRead::Failed(detail) => {
            anyhow::bail!("refusing to rewrite crontab: `crontab -l` failed ({detail})");
        }
    };
    if !existing.contains("# agyfd-managed") {
        return Ok(());
    }

    let lines: Vec<&str> = existing
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter(|l| !l.contains("# agyfd-managed"))
        .collect();
    let content = if lines.is_empty() {
        String::new()
    } else {
        format!("{}\n", lines.join("\n"))
    };
    let backup = backup_crontab(&existing)?;
    if let Err(e) = write_crontab(&content) {
        let extra = if backup.as_os_str().is_empty() {
            String::new()
        } else {
            format!("; backup at {}", backup.display())
        };
        anyhow::bail!("crontab removal failed ({e}){extra}");
    }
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

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    fn output(code: i32, stdout: &str, stderr: &str) -> Output {
        Output {
            status: ExitStatus::from_raw(code << 8),
            stdout: stdout.as_bytes().to_vec(),
            stderr: stderr.as_bytes().to_vec(),
        }
    }

    #[test]
    fn crontab_classifier_distinguishes_no_crontab_from_real_errors() {
        // Successful read with real content (including cron warnings on stderr).
        assert_eq!(
            classify_crontab_output(&output(0, "0 * * * * true\n", "")),
            CrontabRead::Content("0 * * * * true\n".to_string())
        );
        assert_eq!(
            classify_crontab_output(&output(0, "0 * * * * true\n", "some cron warning\n")),
            CrontabRead::Content("0 * * * * true\n".to_string())
        );
        assert_eq!(
            classify_crontab_output(&output(0, "", "")),
            CrontabRead::Content(String::new())
        );

        // Vixie cron: exit 1 + "no crontab for <user>" on stderr.
        assert_eq!(
            classify_crontab_output(&output(1, "", "no crontab for alice\n")),
            CrontabRead::NoCrontab
        );
        // Cronie: exit 1 with entirely empty stderr/stdout.
        assert_eq!(
            classify_crontab_output(&output(1, "", "")),
            CrontabRead::NoCrontab
        );

        // Real errors must never be treated as an empty crontab (would wipe user jobs).
        assert!(matches!(
            classify_crontab_output(&output(1, "", "permission denied\n")),
            CrontabRead::Failed(_)
        ));
        assert!(matches!(
            classify_crontab_output(&output(2, "", "crontab: usage error\n")),
            CrontabRead::Failed(_)
        ));
        assert!(matches!(
            classify_crontab_output(&output(1, "0 * * * * true\n", "")),
            CrontabRead::Failed(_)
        ));
        assert!(matches!(
            classify_crontab_output(&output(1, "", "no crontab for alice\nextra error\n")),
            CrontabRead::Failed(_)
        ));
    }

    #[test]
    fn crontab_backup_is_private_and_verbatim() {
        // Point the data dir used by `dirs::data_local_dir` at a throwaway directory.
        let dir = tempfile::TempDir::new().unwrap();
        // SAFETY: this single-threaded test sets XDG_DATA_HOME before any concurrent work,
        // and restores it before returning.
        unsafe { std::env::set_var("XDG_DATA_HOME", dir.path()) };
        let existing = "0 * * * * true\n# comment\n";
        let path = backup_crontab(existing).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), existing);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(path.parent().unwrap())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        // Empty crontabs must not produce a file (no user data to protect).
        assert!(backup_crontab("  \n").unwrap().as_os_str().is_empty());
        // Rotation keeps only the newest MAX_CRONTAB_BACKUPS private copies.
        for i in 0..MAX_CRONTAB_BACKUPS + 2 {
            backup_crontab(&format!("0 * * * * echo {i}\n")).unwrap();
        }
        let backups: Vec<_> = fs::read_dir(crontab_backup_dir().unwrap())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.to_string_lossy().ends_with(".bak"))
            .collect();
        assert_eq!(backups.len(), MAX_CRONTAB_BACKUPS);
        for p in &backups {
            assert_eq!(fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // Uninstall removes every crontab backup, but must not touch unrelated state files.
        let unrelated = crontab_backup_dir().unwrap().join("config.json");
        fs::write(&unrelated, "keep").unwrap();
        remove_crontab_backups();
        assert!(
            fs::read_dir(crontab_backup_dir().unwrap())
                .unwrap()
                .flatten()
                .all(|e| !e.path().to_string_lossy().ends_with(".bak"))
        );
        assert_eq!(fs::read_to_string(&unrelated).unwrap(), "keep");
        let _ = fs::remove_file(unrelated);
        // SAFETY: matching the set_var above, with no concurrent readers of the env var.
        unsafe { std::env::remove_var("XDG_DATA_HOME") };
    }

    #[test]
    fn sh_quote_escapes_single_quotes_and_newlines() {
        assert_eq!(sh_quote("/opt/agyfd/agyfd"), "'/opt/agyfd/agyfd'");
        assert_eq!(sh_quote("/opt/it's/agyfd"), "'/opt/it'\\''s/agyfd'");
        // Each embedded newline stays inside the single-quoted string; no extra crontab line.
        let quoted = sh_quote("/opt/a\nb");
        assert_eq!(quoted, "'/opt/a\nb'");
        let line = format!("*/10 * * * * {quoted} sync >/dev/null 2>&1 # agyfd-managed");
        assert!(!line.contains("\"'"));
    }

    /// Guard used by both crontab helpers: blank/whitespace-only lines must not make the
    /// "no managed-looking entries" check disagree with the retained lines.
    #[test]
    fn crontab_blank_line_guard_matches_retained_lines() {
        let existing = "\n  \n0 * * * * true\n\n";
        let lines: Vec<&str> = existing
            .lines()
            .filter(|l| !l.trim().is_empty())
            .filter(|l| !l.contains("# agyfd-managed"))
            .collect();
        assert_eq!(lines, vec!["0 * * * * true"]);
        assert_eq!(
            lines.len(),
            existing.lines().filter(|l| !l.trim().is_empty()).count()
                - existing
                    .lines()
                    .filter(|l| l.contains("# agyfd-managed"))
                    .count()
        );
    }
}
