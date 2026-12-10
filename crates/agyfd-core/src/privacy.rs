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

/// Verifies that none of the forbidden canary substrings appear in a serialized JSON string.
pub fn assert_no_canary_leak(serialized: &str, canaries: &[&str]) -> Result<(), String> {
    for &needle in canaries {
        if serialized.contains(needle) {
            return Err(format!("privacy canary leaked into outbound payload: {needle}"));
        }
    }
    Ok(())
}
