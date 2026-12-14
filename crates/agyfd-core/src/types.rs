use serde::{Deserialize, Serialize};

pub const BUCKET_SECONDS: i64 = 900; // 15-minute buckets for accurate 5h alignment & calibration
pub const LONG_CONTEXT_THRESHOLD: u64 = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContextTier {
    Standard,
    Gt200k,
}

impl ContextTier {
    pub fn from_total_context(input: u64, cache_write: u64, cache_read: u64) -> Self {
        let total = input.saturating_add(cache_write).saturating_add(cache_read);
        if total >= LONG_CONTEXT_THRESHOLD {
            Self::Gt200k
        } else {
            Self::Standard
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Gt200k => "gt200k",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "gt200k" => Self::Gt200k,
            _ => Self::Standard,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountMode {
    Family,
    ExternalExempt,
}

impl AccountMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Family => "family",
            Self::ExternalExempt => "external_exempt",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "external_exempt" => Self::ExternalExempt,
            _ => Self::Family,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountConfidence {
    Verified,
    Inherited,
    Unknown,
}

impl AccountConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Inherited => "inherited",
            Self::Unknown => "unknown",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s {
            "verified" => Self::Verified,
            "inherited" => Self::Inherited,
            _ => Self::Unknown,
        }
    }
}

/// Strictly allowlisted 15-minute usage bucket sent to the server.
/// Never contains prompts, code, workspace paths, raw emails, or raw session IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageBucket15m {
    pub bucket_15m: i64,
    pub model_id: String,
    pub context_tier: ContextTier,
    pub turn_count: u64,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub thinking_tokens: u64,
    pub output_tokens: u64,
}

/// Anonymous session odometer using device-keyed HMAC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionOdometer {
    pub session_hmac: String,
    pub max_step_count: u64,
    pub max_total_tokens: u64,
    pub active_on_disk: bool,
    pub last_seen_at: i64,
}

/// Official quota pool snapshot.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct QuotaSnapshot {
    pub pool_id: String,
    pub remaining_fraction: f64,
    pub reset_at: Option<i64>,
    pub is_disabled: bool,
    pub captured_at: i64,
    pub source: String,
}

/// Telemetry for parser schema drift detection (counts only, zero raw payloads).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParserHealth {
    pub scanned_dbs: u64,
    pub parse_error_count: u64,
    pub zero_token_turns: u64,
    pub unknown_models: Vec<String>,
}

/// Strictly allowlisted outbound payload sent over HTTPS.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SyncPayload {
    pub client_version: String,
    pub platform: String,
    pub sent_at: i64,
    pub account_mode: AccountMode,
    pub account_confidence: AccountConfidence,
    pub hooks_active: bool,
    pub buckets: Vec<UsageBucket15m>,
    pub session_odometers: Vec<SessionOdometer>,
    pub quota_snapshots: Vec<QuotaSnapshot>,
    pub parser_health: ParserHealth,
}

/// Internal parsed turn record (never serialized outbound directly).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTurn {
    pub dedup_key: String,
    pub cascade_id: String,
    pub timestamp_sec: i64,
    pub model_id: String,
    pub raw_model_id: String,
    pub is_known_model: bool,
    pub context_tier: ContextTier,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub thinking_tokens: u64,
    pub output_tokens: u64,
}

impl ParsedTurn {
    pub fn bucket_15m(&self) -> i64 {
        align_bucket_15m(self.timestamp_sec)
    }

    pub fn total_tokens(&self) -> u64 {
        self.input_tokens
            .saturating_add(self.cache_write_tokens)
            .saturating_add(self.cache_read_tokens)
            .saturating_add(self.thinking_tokens)
            .saturating_add(self.output_tokens)
    }
}

/// Applies the strict outbound allowlist to every string channel in `SyncPayload`.
/// Called immediately before serialization so no local protobuf/JSON-decoded text can escape.
pub fn sanitize_outbound_payload(payload: &mut SyncPayload) {
    for b in &mut payload.buckets {
        b.model_id = crate::privacy::sanitize_outbound_id(&b.model_id, 128);
    }
    payload.buckets.retain(|b| !b.model_id.is_empty());
    for o in &mut payload.session_odometers {
        o.session_hmac = crate::privacy::sanitize_outbound_id(&o.session_hmac, 128);
    }
    payload
        .session_odometers
        .retain(|o| !o.session_hmac.is_empty());
    for q in &mut payload.quota_snapshots {
        q.pool_id = crate::privacy::sanitize_outbound_id(&q.pool_id, 64);
        q.source = crate::privacy::sanitize_outbound_id(&q.source, 32);
    }
    payload.quota_snapshots.retain(|q| !q.pool_id.is_empty());
    for m in &mut payload.parser_health.unknown_models {
        *m = crate::privacy::sanitize_outbound_id(m, 128);
    }
    payload
        .parser_health
        .unknown_models
        .retain(|m| !m.is_empty());
    payload.parser_health.unknown_models.truncate(50);
    payload.platform = crate::privacy::sanitize_outbound_id(&payload.platform, 32);
    payload.client_version = crate::privacy::sanitize_outbound_id(&payload.client_version, 64);
}

/// Guardrail state cached locally from server sync responses.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CachedGuardrail {
    pub tier: u8,
    pub member_share_pct: f64,
    pub current_usage_pct: f64,
    pub pool_remaining_pct: f64,
    pub reset_at: Option<i64>,
    pub message: Option<String>,
    pub heavy_models: Vec<String>,
    pub burst_confirmed_until: Option<i64>,
    pub updated_at: i64,
}

impl Default for CachedGuardrail {
    fn default() -> Self {
        Self {
            tier: 0,
            member_share_pct: 16.67,
            current_usage_pct: 0.0,
            pool_remaining_pct: 100.0,
            reset_at: None,
            message: None,
            heavy_models: vec![
                "claude-opus-4-6-thinking".to_string(),
                "claude-opus-5-5".to_string(),
                "gemini-4-neon".to_string(),
                "gemini-4-argon".to_string(),
                "gemini-3-1-pro-high".to_string(),
            ],
            burst_confirmed_until: None,
            updated_at: 0,
        }
    }
}

pub fn align_bucket_15m(ts_sec: i64) -> i64 {
    ts_sec.div_euclid(BUCKET_SECONDS) * BUCKET_SECONDS
}
