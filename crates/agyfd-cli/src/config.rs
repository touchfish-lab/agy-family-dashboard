use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub server_url: String,
    pub device_id: String,
    pub device_name: String,
    pub device_token: String,
    pub member_name: String,
    pub family_salt: String,
    pub family_email_hmacs: Vec<String>,
    pub quota_anchor_enabled: bool,
    pub unknown_account_policy: String, // "family" | "exempt"
    pub extra_roots: Vec<PathBuf>,
}

impl ClientConfig {
    pub fn state_dir() -> Result<PathBuf> {
        if let Ok(custom) = std::env::var("AGYFD_STATE_DIR") {
            let p = PathBuf::from(custom);
            ensure_private_dir(&p)?;
            return Ok(p);
        }
        let base = dirs::data_local_dir()
            .or_else(|| dirs::home_dir().map(|h| h.join(".local/share")))
            .context("could not determine local data directory")?;
        let dir = base.join("agyfd");
        ensure_private_dir(&dir)?;
        Ok(dir)
    }

    pub fn config_path() -> Result<PathBuf> {
        Ok(Self::state_dir()?.join("config.json"))
    }

    pub fn ledger_path() -> Result<PathBuf> {
        Ok(Self::state_dir()?.join("ledger.db"))
    }

    pub fn lock_path() -> Result<PathBuf> {
        Ok(Self::state_dir()?.join("sync.lock"))
    }

    pub fn gemini_root() -> Result<PathBuf> {
        if let Ok(custom) = std::env::var("GEMINI_CLI_HOME") {
            return Ok(PathBuf::from(custom));
        }
        let home = dirs::home_dir().context("could not determine home directory")?;
        Ok(home.join(".gemini"))
    }

    pub fn hooks_json_path() -> Result<PathBuf> {
        Ok(Self::gemini_root()?.join("config").join("hooks.json"))
    }

    pub fn load() -> Result<Self> {
        let path = Self::config_path()?;
        let raw = fs::read_to_string(&path)
            .with_context(|| format!("not joined yet (missing {})", path.display()))?;
        let cfg: Self = serde_json::from_str(&raw)?;
        Ok(cfg)
    }

    pub fn save(&self) -> Result<()> {
        let path = Self::config_path()?;
        if let Some(parent) = path.parent() {
            ensure_private_dir(parent)?;
        }
        let tmp = path.with_extension("json.tmp");
        let serialized = serde_json::to_string_pretty(self)?;
        fs::write(&tmp, serialized)?;
        set_private_file_perms(&tmp);
        fs::rename(&tmp, &path)?;
        set_private_file_perms(&path);
        Ok(())
    }
}

pub fn ensure_private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

pub fn set_private_file_perms(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn current_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos"
    } else if cfg!(target_os = "windows") {
        "windows"
    } else {
        "linux"
    }
}
