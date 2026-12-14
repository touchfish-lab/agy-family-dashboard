use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

/// Computes salted family email hash: HMAC-SHA256(family_salt, lowercase(trim(email))).
pub fn compute_email_hmac(family_salt: &str, email: &str) -> String {
    let normalized = email.trim().to_ascii_lowercase();
    let mut mac =
        HmacSha256::new_from_slice(family_salt.as_bytes()).expect("HMAC accepts any key length");
    mac.update(normalized.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// Computes device-specific anonymous session odometer ID: HMAC-SHA256(device_secret, cascade_id).
pub fn compute_session_hmac(device_secret: &str, cascade_id: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(device_secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(cascade_id.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}

/// SHA-256 hex digest helper for device tokens and file path hashes.
pub fn sha256_hex(input: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input.as_bytes());
    hex::encode(hasher.finalize())
}

/// Restricts a local state file to owner-only on Unix (0600). No-op on Windows.
pub fn config_private_file(path: &std::path::Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Strict outbound identifier allowlist for any String that leaves the device in JSON.
/// Blocks prompts, code, workspace paths, raw emails and control characters. This is the ONE
/// implementation shared by the production payload firewall and by CLI probe/parsing code.
pub fn sanitize_outbound_id(v: &str, max_len: usize) -> String {
    v.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
        .take(max_len)
        .collect()
}

/// Verifies that none of the forbidden canary substrings appear in a serialized JSON string.
pub fn assert_no_canary_leak(serialized: &str, canaries: &[&str]) -> Result<(), String> {
    for &needle in canaries {
        if serialized.contains(needle) {
            return Err(format!(
                "privacy canary leaked into outbound payload: {needle}"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::sanitize_outbound_id;

    #[test]
    fn sanitize_outbound_id_only_allows_safe_identifier_chars() {
        assert_eq!(sanitize_outbound_id("gemini_weekly", 64), "gemini_weekly");
        assert_eq!(
            sanitize_outbound_id("claude-opus-4-6:gt200k", 64),
            "claude-opus-4-6:gt200k"
        );
        assert_eq!(sanitize_outbound_id("v0.1.0_x86_64", 64), "v0.1.0_x86_64");
        // Paths, emails, prompts, whitespace and control characters never survive.
        assert_eq!(
            sanitize_outbound_id("/home/alice/private-repo/secret.rs", 128),
            "homealiceprivate-reposecret.rs"
        );
        assert_eq!(
            sanitize_outbound_id("alice.secret@example.com", 128),
            "alice.secretexample.com"
        );
        assert_eq!(
            sanitize_outbound_id("CANARY_PROMPT with spaces\nand\tcontrol\0", 128),
            "CANARY_PROMPTwithspacesandcontrol"
        );
        assert_eq!(sanitize_outbound_id("İ@é", 128), "");
        assert_eq!(sanitize_outbound_id("abcdef", 3), "abc");
    }
}
