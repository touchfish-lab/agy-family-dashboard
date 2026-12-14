use std::collections::HashMap;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProtoError {
    #[error("unexpected eof while decoding protobuf")]
    UnexpectedEof,
    #[error("invalid wire type {0}")]
    InvalidWireType(u8),
    #[error("varint overflow")]
    VarintOverflow,
    #[error("invalid field number 0")]
    InvalidFieldNumber,
    #[error("protobuf field count exceeds {MAX_WIRE_FIELDS}")]
    TooManyFields,
    #[error("packed varint count exceeds {MAX_PACKED_VARINTS}")]
    TooManyPackedVarints,
    #[error("protobuf nested decode depth exceeds {MAX_DECODE_DEPTH}")]
    DecodeDepthExceeded,
}

#[derive(Debug, Clone)]
pub enum WireValue<'a> {
    Varint(u64),
    Fixed64(u64),
    Bytes(&'a [u8]),
    Fixed32(u32),
}

#[derive(Debug, Clone)]
pub struct WireField<'a> {
    pub number: u32,
    pub value: WireValue<'a>,
}

pub fn read_varint(buf: &[u8], pos: &mut usize) -> Result<u64, ProtoError> {
    // Cap a single varint at 10 bytes (ceil(64/7)); read_varint already rejects shifts >= 64,
    // but an early byte-count guard also bounds work on a malformed continuation-only blob.
    const MAX_VARINT_BYTES: usize = 10;
    let mut bytes_read = 0usize;
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= buf.len() {
            return Err(ProtoError::UnexpectedEof);
        }
        bytes_read += 1;
        if bytes_read > MAX_VARINT_BYTES {
            return Err(ProtoError::VarintOverflow);
        }
        let byte = buf[*pos];
        *pos += 1;
        if shift >= 64 || (shift == 63 && (byte & 0xfe) != 0) {
            return Err(ProtoError::VarintOverflow);
        }
        result |= ((byte & 0x7f) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Ok(result);
        }
        shift += 7;
    }
}

const MAX_WIRE_FIELDS: usize = 4096;
/// A packed `field 2` step-index array normally holds a handful of varints; cap it so a corrupt
/// or adversarial blob cannot allocate an unbounded Vec or monopolise the scanner.
const MAX_PACKED_VARINTS: usize = 4096;
/// Nested `gen_metadata -> chat_model -> usage/timing/kv` decoding must never recurse without
/// bound (proto length-delimited fields can nest arbitrarily deep).
const MAX_DECODE_DEPTH: usize = 4;
const MAX_TOKEN_VARINT: u64 = 1_000_000_000; // <= MAX_TOKEN_COUNT; safe for SQLite TOTAL/SUM

pub fn decode_wire_fields(buf: &[u8]) -> Result<Vec<WireField<'_>>, ProtoError> {
    decode_wire_fields_at(buf, 0)
}

/// `depth` counts already-entered nested sub-messages (top level = 0). Nested wire-format
/// errors are protocol drift and must propagate to `parse_errors` instead of being swallowed.
fn decode_wire_fields_at(buf: &[u8], depth: usize) -> Result<Vec<WireField<'_>>, ProtoError> {
    if depth > MAX_DECODE_DEPTH {
        return Err(ProtoError::DecodeDepthExceeded);
    }
    let mut pos = 0;
    let mut fields = Vec::new();
    while pos < buf.len() {
        let tag = read_varint(buf, &mut pos)?;
        let field_num_raw = tag >> 3;
        // Protobuf field numbers are limited to 2^29-1; a u32 cast would silently wrap.
        if field_num_raw == 0 || field_num_raw > 0x1fff_ffff {
            return Err(ProtoError::InvalidFieldNumber);
        }
        let field_num = field_num_raw as u32;
        let wire_type = (tag & 0x07) as u8;
        if fields.len() >= MAX_WIRE_FIELDS {
            return Err(ProtoError::TooManyFields);
        }
        let value = match wire_type {
            0 => WireValue::Varint(read_varint(buf, &mut pos)?),
            1 => {
                if pos + 8 > buf.len() {
                    return Err(ProtoError::UnexpectedEof);
                }
                let v = u64::from_le_bytes(buf[pos..pos + 8].try_into().unwrap());
                pos += 8;
                WireValue::Fixed64(v)
            }
            2 => {
                let len = read_varint(buf, &mut pos)? as usize;
                if pos.saturating_add(len) > buf.len() {
                    return Err(ProtoError::UnexpectedEof);
                }
                let slice = &buf[pos..pos + len];
                pos += len;
                WireValue::Bytes(slice)
            }
            5 => {
                if pos + 4 > buf.len() {
                    return Err(ProtoError::UnexpectedEof);
                }
                let v = u32::from_le_bytes(buf[pos..pos + 4].try_into().unwrap());
                pos += 4;
                WireValue::Fixed32(v)
            }
            other => return Err(ProtoError::InvalidWireType(other)),
        };
        fields.push(WireField {
            number: field_num,
            value,
        });
    }
    Ok(fields)
}

pub fn decode_packed_varints(buf: &[u8]) -> Result<Vec<u64>, ProtoError> {
    let mut pos = 0;
    let mut out = Vec::new();
    while pos < buf.len() {
        if out.len() >= MAX_PACKED_VARINTS {
            return Err(ProtoError::TooManyPackedVarints);
        }
        out.push(read_varint(buf, &mut pos)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct DecodedGenMetadata {
    pub generation_uuid: Option<String>,
    pub step_indices: Vec<i64>,
    pub last_step_index: Option<i64>,
    pub cascade_id: Option<String>,
    pub explicit_model: Option<String>,
    pub model_enum_str: Option<String>,
    pub model_enum_id: Option<u64>,
    pub response_id: Option<String>,
    pub timestamp_sec: Option<i64>,
    pub input_tokens: u64,
    pub cache_write_tokens: u64,
    pub cache_read_tokens: u64,
    pub thinking_tokens: u64,
    pub output_tokens: u64,
    pub has_usage_stats: bool,
    /// Count of optional (non-billable) nested sub-messages with wire-format drift. Kept
    /// separate from the token stats so one corrupt `kv`/`timing` sibling can never drop a
    /// generation's billable usage; the scanner adds this to `parse_errors`.
    pub optional_drift_count: u64,
}

/// Decodes a `gen_metadata.data` protobuf blob from Antigravity SQLite databases.
/// Strictly extracts only numeric token counts, model identifiers, step indices, and timestamps.
/// Never reads or retains prompt/response text fields.
pub fn decode_gen_metadata(buf: &[u8]) -> Result<DecodedGenMetadata, ProtoError> {
    let top_fields = decode_wire_fields_at(buf, 0)?;
    let mut out = DecodedGenMetadata::default();

    for f in top_fields {
        match (f.number, f.value) {
            (1, WireValue::Bytes(chat_model_bytes)) => {
                decode_chat_model(chat_model_bytes, 1, &mut out)?;
            }
            (2, WireValue::Bytes(packed)) => {
                // A malformed packed `step_indices` blob is protocol drift, not an empty list.
                let vals = decode_packed_varints(packed)?;
                out.step_indices.extend(vals.into_iter().map(|v| v as i64));
            }
            (2, WireValue::Varint(v)) => {
                out.step_indices.push(v as i64);
            }
            (4, WireValue::Bytes(b)) => {
                if let Ok(s) = std::str::from_utf8(b)
                    && !s.is_empty()
                    && s.len() <= 64
                {
                    out.generation_uuid = Some(s.to_string());
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

fn decode_chat_model(
    buf: &[u8],
    depth: usize,
    out: &mut DecodedGenMetadata,
) -> Result<(), ProtoError> {
    let fields = decode_wire_fields_at(buf, depth)?;
    for f in fields {
        match (f.number, f.value) {
            (3, WireValue::Varint(enum_id)) => {
                out.model_enum_id = Some(enum_id);
            }
            (4, WireValue::Bytes(usage_bytes)) => {
                decode_usage_stats(usage_bytes, depth + 1, out)?;
            }
            (9, WireValue::Bytes(timing_bytes)) => {
                // Optional embedded timestamp: field 4 (varint seconds or sub-message field 1).
                // A corrupt optional timing blob is counted as drift, not fatal: the token
                // counts in a sibling `usage_stats` field are still billable.
                match decode_wire_fields_at(timing_bytes, depth + 1) {
                    Ok(tf) => {
                        for t in tf {
                            match (t.number, t.value) {
                                (4, WireValue::Varint(sec)) if is_plausible_unix_sec(sec) => {
                                    out.timestamp_sec = Some(sec as i64);
                                }
                                (4, WireValue::Bytes(sub)) => {
                                    match decode_timestamp_seconds(sub, depth + 2) {
                                        Ok(Some(sec)) => out.timestamp_sec = Some(sec),
                                        Ok(None) => {}
                                        Err(_) => out.optional_drift_count += 1,
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    Err(_) => out.optional_drift_count += 1,
                }
            }
            (19, WireValue::Bytes(model_bytes)) => {
                if let Ok(s) = std::str::from_utf8(model_bytes) {
                    let trimmed = s.trim();
                    let safe = crate::privacy::sanitize_outbound_id(trimmed, 128);
                    if !safe.is_empty() {
                        out.explicit_model = Some(safe);
                    }
                }
            }
            (20, WireValue::Bytes(kv_bytes)) => {
                // A corrupt optional kv entry is counted as drift but must not abort the row.
                match decode_kv_entry(kv_bytes, depth + 1) {
                    Ok(Some((k, v))) => match k.as_str() {
                        "model_enum" => out.model_enum_str = Some(v),
                        "last_step_index" => {
                            if let Ok(idx) = v.parse::<i64>() {
                                out.last_step_index = Some(idx);
                            }
                        }
                        "cascade_id" if v.len() <= 64 => {
                            out.cascade_id = Some(v);
                        }
                        _ => {}
                    },
                    Ok(None) => {}
                    Err(_) => out.optional_drift_count += 1,
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn decode_usage_stats(
    buf: &[u8],
    depth: usize,
    out: &mut DecodedGenMetadata,
) -> Result<(), ProtoError> {
    let fields = decode_wire_fields_at(buf, depth)?;
    out.has_usage_stats = true;

    let mut total_output_fallback: u64 = 0;
    let mut has_thinking = false;
    let mut has_response_output = false;
    let mut fallback_response_id: Option<String> = None;

    for f in fields {
        match (f.number, f.value) {
            (1, WireValue::Varint(enum_id)) => {
                if out.model_enum_id.is_none() {
                    out.model_enum_id = Some(enum_id);
                }
            }
            (1, WireValue::Bytes(b)) => {
                if out.explicit_model.is_none() {
                    let safe = std::str::from_utf8(b)
                        .map(|s| crate::privacy::sanitize_outbound_id(s, 128))
                        .unwrap_or_default();
                    if !safe.is_empty() {
                        out.explicit_model = Some(safe);
                    }
                }
            }
            (2, WireValue::Varint(v)) => out.input_tokens = v.min(MAX_TOKEN_VARINT),
            (3, WireValue::Varint(v)) => total_output_fallback = v.min(MAX_TOKEN_VARINT),
            (4, WireValue::Varint(v)) => out.cache_write_tokens = v.min(MAX_TOKEN_VARINT),
            (5, WireValue::Varint(v)) => out.cache_read_tokens = v.min(MAX_TOKEN_VARINT),
            (7, WireValue::Bytes(b)) => {
                if let Ok(s) = std::str::from_utf8(b)
                    && !s.is_empty()
                    && s.len() <= 128
                {
                    fallback_response_id = Some(s.to_string());
                }
            }
            (9, WireValue::Varint(v)) => {
                out.thinking_tokens = v.min(MAX_TOKEN_VARINT);
                has_thinking = true;
            }
            (10, WireValue::Varint(v)) => {
                out.output_tokens = v.min(MAX_TOKEN_VARINT);
                has_response_output = true;
            }
            (11, WireValue::Bytes(b)) => {
                if let Ok(s) = std::str::from_utf8(b)
                    && !s.is_empty()
                    && s.len() <= 128
                {
                    out.response_id = Some(s.to_string());
                }
            }
            _ => {}
        }
    }

    if !has_thinking && !has_response_output && total_output_fallback > 0 {
        out.output_tokens = total_output_fallback;
    } else if has_thinking && !has_response_output && total_output_fallback > out.thinking_tokens {
        out.output_tokens = total_output_fallback - out.thinking_tokens;
    }

    if out.response_id.is_none() {
        out.response_id = fallback_response_id;
    }

    Ok(())
}

/// Returns `Ok(None)` for a well-formed but unknown kv entry; `Err` for wire-format drift.
fn decode_kv_entry(buf: &[u8], depth: usize) -> Result<Option<(String, String)>, ProtoError> {
    let fields = decode_wire_fields_at(buf, depth)?;
    let mut key = None;
    let mut val = None;
    for f in fields {
        match (f.number, f.value) {
            (1, WireValue::Bytes(b)) => key = std::str::from_utf8(b).ok().map(str::to_string),
            (2, WireValue::Bytes(b)) => val = std::str::from_utf8(b).ok().map(str::to_string),
            _ => {}
        }
    }
    Ok(match (key, val) {
        (Some(k), Some(v)) => Some((k, v)),
        // Missing/invalid UTF-8 key or value is a legitimately unknown entry, not corruption.
        _ => None,
    })
}

/// Decodes `steps.metadata` field 1 (`google.protobuf.Timestamp`) to Unix seconds.
/// Wire-format errors from protocol drift are reported through [`ProtoError`] so `scan_single_db`
/// can count them instead of silently treating the row as timestamp-less.
pub fn decode_step_metadata_timestamp(buf: &[u8]) -> Result<Option<i64>, ProtoError> {
    let fields = decode_wire_fields_at(buf, 0)?;
    for f in fields {
        if f.number == 1
            && let WireValue::Bytes(ts_bytes) = f.value
            && let Some(sec) = decode_timestamp_seconds(ts_bytes, 1)?
        {
            return Ok(Some(sec));
        }
    }
    Ok(None)
}

fn decode_timestamp_seconds(buf: &[u8], depth: usize) -> Result<Option<i64>, ProtoError> {
    let fields = decode_wire_fields_at(buf, depth)?;
    for f in fields {
        if f.number == 1
            && let WireValue::Varint(sec) = f.value
            && is_plausible_unix_sec(sec)
        {
            return Ok(Some(sec as i64));
        }
    }
    Ok(None)
}

fn is_plausible_unix_sec(sec: u64) -> bool {
    // Between 2020-01-01 and 2100-01-01
    (1_577_836_800..=4_102_444_800).contains(&sec)
}

/// Normalizes Antigravity model identifiers & placeholders into canonical model IDs.
/// Returns `(canonical_model_id, raw_model_id, is_known_model)`.
pub fn resolve_model_id(
    decoded: &DecodedGenMetadata,
    dynamic_map: &HashMap<String, String>,
) -> (String, String, bool) {
    // 1. Explicit model string from ChatModel.field 19 (e.g., "gemini-4-neon")
    if let Some(ref explicit) = decoded.explicit_model {
        let lower = explicit.trim().to_ascii_lowercase();
        if !lower.starts_with("model_placeholder_") {
            let canonical = normalize_known_alias(&lower).unwrap_or(lower);
            let known = is_known_canonical(&canonical);
            return (canonical, explicit.clone(), known);
        }
        if let Some(mapped) = lookup_placeholder(explicit, dynamic_map) {
            return (mapped, explicit.clone(), true);
        }
        return (explicit.clone(), explicit.clone(), false);
    }

    // 2. model_enum string from ChatModel.field 20 (e.g., "MODEL_PLACEHOLDER_M532")
    if let Some(ref enum_str) = decoded.model_enum_str {
        if let Some(mapped) = lookup_placeholder(enum_str, dynamic_map) {
            return (mapped, enum_str.clone(), true);
        }
        return (enum_str.clone(), enum_str.clone(), false);
    }

    // 3. Numeric model_enum_id fallback
    if let Some(id) = decoded.model_enum_id {
        let key = if id >= 1000 {
            format!("MODEL_PLACEHOLDER_M{}", id - 1000)
        } else {
            format!("MODEL_PLACEHOLDER_M{id}")
        };
        if let Some(mapped) = lookup_placeholder(&key, dynamic_map) {
            return (mapped, key, true);
        }
        return (key.clone(), key, false);
    }

    ("unknown".to_string(), "unknown".to_string(), false)
}

fn lookup_placeholder(raw: &str, dynamic_map: &HashMap<String, String>) -> Option<String> {
    if let Some(v) = dynamic_map.get(raw) {
        return Some(v.to_ascii_lowercase());
    }
    let upper = raw.to_ascii_uppercase();
    let mapped = match upper.as_str() {
        "MODEL_PLACEHOLDER_M16" | "MODEL_PLACEHOLDER_M37" => "gemini-3-1-pro-high",
        "MODEL_PLACEHOLDER_M18" | "MODEL_PLACEHOLDER_M36" => "gemini-3-1-pro-low",
        "MODEL_PLACEHOLDER_M19" | "MODEL_PLACEHOLDER_M47" => "gemini-3-flash",
        "MODEL_PLACEHOLDER_M26" => "claude-opus-4-6-thinking",
        "MODEL_PLACEHOLDER_M35" => "claude-sonnet-4-6",
        "MODEL_PLACEHOLDER_M525" => "gemini-4-hydrogen",
        "MODEL_PLACEHOLDER_M530" => "gemini-4-carbon",
        "MODEL_PLACEHOLDER_M532" => "gemini-4-neon",
        "MODEL_PLACEHOLDER_M535" => "gemini-4-argon",
        "MODEL_PLACEHOLDER_M540" => "claude-sonnet-5-5",
        "MODEL_PLACEHOLDER_M545" => "claude-opus-5-5",
        _ => return None,
    };
    Some(mapped.to_string())
}

fn normalize_known_alias(lower: &str) -> Option<String> {
    let normalized = match lower {
        "gemini-4-neon" | "gemini-4-neon-high" => "gemini-4-neon",
        "gemini-4-carbon" => "gemini-4-carbon",
        "gemini-4-hydrogen" => "gemini-4-hydrogen",
        "gemini-4-argon" => "gemini-4-argon",
        "gemini-3.1-pro-high" | "gemini-3-1-pro-high" => "gemini-3-1-pro-high",
        "gemini-3.1-pro-low" | "gemini-3-1-pro-low" => "gemini-3-1-pro-low",
        "gemini-3-flash" | "gemini-3.0-flash" => "gemini-3-flash",
        "claude-sonnet-4.6" | "claude-sonnet-4-6" => "claude-sonnet-4-6",
        "claude-opus-4.6-thinking" | "claude-opus-4-6-thinking" => "claude-opus-4-6-thinking",
        "claude-sonnet-5.5" | "claude-sonnet-5-5" => "claude-sonnet-5-5",
        "claude-opus-5.5" | "claude-opus-5-5" => "claude-opus-5-5",
        _ => return None,
    };
    Some(normalized.to_string())
}

fn is_known_canonical(canonical: &str) -> bool {
    matches!(
        canonical,
        "gemini-4-neon"
            | "gemini-4-carbon"
            | "gemini-4-hydrogen"
            | "gemini-4-argon"
            | "gemini-3-1-pro-high"
            | "gemini-3-1-pro-low"
            | "gemini-3-flash"
            | "claude-sonnet-4-6"
            | "claude-opus-4-6-thinking"
            | "claude-sonnet-5-5"
            | "claude-opus-5-5"
    )
}

/// Test helper utilities for encoding synthetic Protobuf wire payloads.
pub mod wire_encode {
    pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
    }

    pub fn write_tag(out: &mut Vec<u8>, field_num: u32, wire_type: u8) {
        write_varint(out, ((field_num as u64) << 3) | (wire_type as u64));
    }

    pub fn write_varint_field(out: &mut Vec<u8>, field_num: u32, val: u64) {
        write_tag(out, field_num, 0);
        write_varint(out, val);
    }

    pub fn write_bytes_field(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
        write_tag(out, field_num, 2);
        write_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }
}
