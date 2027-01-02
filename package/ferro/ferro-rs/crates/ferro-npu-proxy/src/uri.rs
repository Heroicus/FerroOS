// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `ferro-npu://<base64url-json>` one-click node URI codec (zero external crates).

use ferro_common::json::JsonValue;

use crate::config::{validate_config, CarrierMode, NpuProxyConfig};

pub const URI_PREFIX: &str = "ferro-npu://";
const MAX_URI_LEN: usize = 4096;

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encode bytes as unpadded RFC 4648 URL-safe Base64.
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL[((n >> 18) & 63) as usize] as char);
        out.push(B64URL[((n >> 12) & 63) as usize] as char);
        out.push(B64URL[((n >> 6) & 63) as usize] as char);
        out.push(B64URL[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64URL[((n >> 18) & 63) as usize] as char);
        out.push(B64URL[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64URL[((n >> 18) & 63) as usize] as char);
        out.push(B64URL[((n >> 12) & 63) as usize] as char);
        out.push(B64URL[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' | b'+' => Some(62),
        b'_' | b'/' => Some(63),
        _ => None,
    }
}

/// Decode standard or URL-safe Base64 (with or without `=` padding).
pub fn base64_decode_flex(raw: &str) -> Result<Vec<u8>, String> {
    let cleaned: Vec<u8> = raw
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let trimmed = match cleaned.iter().position(|&b| b == b'=') {
        Some(pad_pos) => {
            if cleaned[pad_pos..].iter().any(|&b| b != b'=') {
                return Err("malformed base64 padding".to_string());
            }
            &cleaned[..pad_pos]
        }
        None => &cleaned[..],
    };
    if trimmed.len() % 4 == 1 {
        return Err("invalid base64 length".to_string());
    }
    let mut out = Vec::with_capacity((trimmed.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= trimmed.len() {
        let a = b64_val(trimmed[i]).ok_or("invalid base64 char")? as u32;
        let b = b64_val(trimmed[i + 1]).ok_or("invalid base64 char")? as u32;
        let c = b64_val(trimmed[i + 2]).ok_or("invalid base64 char")? as u32;
        let d = b64_val(trimmed[i + 3]).ok_or("invalid base64 char")? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = trimmed.len() - i;
    if rem == 2 {
        let a = b64_val(trimmed[i]).ok_or("invalid base64 char")? as u32;
        let b = b64_val(trimmed[i + 1]).ok_or("invalid base64 char")? as u32;
        let n = (a << 18) | (b << 12);
        out.push(((n >> 16) & 0xff) as u8);
    } else if rem == 3 {
        let a = b64_val(trimmed[i]).ok_or("invalid base64 char")? as u32;
        let b = b64_val(trimmed[i + 1]).ok_or("invalid base64 char")? as u32;
        let c = b64_val(trimmed[i + 2]).ok_or("invalid base64 char")? as u32;
        let n = (a << 18) | (b << 12) | (c << 6);
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
    }
    Ok(out)
}

/// Encode `NpuProxyConfig` into a shareable `ferro-npu://<base64url-json>` import URI.
pub fn encode_import_uri(cfg: &NpuProxyConfig) -> Result<String, String> {
    validate_config(cfg)?;
    let mut fields = vec![
        ("v".to_string(), JsonValue::Uint(1)),
        (
            "carrier".to_string(),
            JsonValue::Str(cfg.carrier.as_str().to_string()),
        ),
        ("udp_port".to_string(), JsonValue::Uint(cfg.udp_port as u64)),
        (
            "ctrl_port".to_string(),
            JsonValue::Uint(cfg.ctrl_port as u64),
        ),
        (
            "tunnel_id".to_string(),
            JsonValue::Uint(cfg.tunnel_id as u64),
        ),
        (
            "tunnel_v4".to_string(),
            JsonValue::Str(cfg.tunnel_v4.clone()),
        ),
        ("vps_dns".to_string(), JsonValue::Str(cfg.vps_dns.clone())),
        ("mtu".to_string(), JsonValue::Uint(cfg.mtu as u64)),
        ("mss".to_string(), JsonValue::Uint(cfg.mss as u64)),
    ];
    if !cfg.name.is_empty() {
        fields.push(("name".to_string(), JsonValue::Str(cfg.name.clone())));
    }
    if let Some(ref v4) = cfg.server_v4 {
        fields.push(("server_v4".to_string(), JsonValue::Str(v4.clone())));
    }
    if let Some(ref v6) = cfg.server_v6 {
        fields.push(("server_v6".to_string(), JsonValue::Str(v6.clone())));
    }
    if !cfg.psk.is_empty() {
        fields.push(("psk".to_string(), JsonValue::Str(cfg.psk.clone())));
    }
    let json = JsonValue::Object(fields).to_json_string();
    Ok(format!("{URI_PREFIX}{}", base64url_encode(json.as_bytes())))
}

/// Decode a `ferro-npu://<base64url-json>` URI and merge node fields into `base`, validating strictly.
pub fn apply_import_uri(base: &NpuProxyConfig, raw_uri: &str) -> Result<NpuProxyConfig, String> {
    let trimmed = raw_uri.trim();
    if trimmed.len() > MAX_URI_LEN {
        return Err("import URI exceeds 4096 bytes".to_string());
    }
    let payload_b64 = trimmed
        .strip_prefix(URI_PREFIX)
        .ok_or_else(|| format!("URI must start with '{URI_PREFIX}'"))?
        .split('#')
        .next()
        .unwrap_or("")
        .trim();
    if payload_b64.is_empty() {
        return Err("empty ferro-npu:// URI payload".to_string());
    }
    let bytes = base64_decode_flex(payload_b64)?;
    let json_str =
        String::from_utf8(bytes).map_err(|_| "ferro-npu:// payload is not valid UTF-8")?;
    let val = JsonValue::parse(&json_str)
        .map_err(|e| format!("ferro-npu:// JSON parse failed: {e}"))?;
    if val.as_obj().is_none() {
        return Err("ferro-npu:// JSON root must be an object".to_string());
    }
    if let Some(ver) = val.get_u64("v") {
        if ver != 1 {
            return Err(format!("unsupported ferro-npu:// schema version {ver}"));
        }
    }

    let mut next = base.clone();
    if let Some(c) = val.get_str("carrier") {
        next.carrier = CarrierMode::parse(c)
            .ok_or_else(|| format!("unsupported carrier '{c}' in URI"))?;
    }
    if let Some(name) = val.get_str("name") {
        next.name = name.trim().to_string();
    }
    if let Some(v4) = val.get_str("server_v4") {
        let s = v4.trim();
        next.server_v4 = if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        };
    }
    if let Some(v6) = val.get_str("server_v6") {
        let s = v6.trim();
        next.server_v6 = if s.is_empty() {
            None
        } else {
            Some(s.to_string())
        };
    }
    if let Some(p) = val.get_u64("udp_port") {
        if !(1..=65535).contains(&p) {
            return Err("udp_port out of range".to_string());
        }
        next.udp_port = p as u16;
        next.local_udp_port = p as u16;
    }
    if let Some(p) = val.get_u64("local_udp_port") {
        if !(1..=65535).contains(&p) {
            return Err("local_udp_port out of range".to_string());
        }
        next.local_udp_port = p as u16;
    }
    if let Some(p) = val.get_u64("ctrl_port") {
        if !(1..=65535).contains(&p) {
            return Err("ctrl_port out of range".to_string());
        }
        next.ctrl_port = p as u16;
    }
    if let Some(psk) = val.get_str("psk") {
        next.psk = psk.trim().to_string();
    }
    if let Some(tid) = val.get_u64("tunnel_id") {
        next.tunnel_id = tid as u32;
    }
    if let Some(t4) = val.get_str("tunnel_v4") {
        if !t4.trim().is_empty() {
            next.tunnel_v4 = t4.trim().to_string();
        }
    }
    if let Some(dns) = val.get_str("vps_dns") {
        if !dns.trim().is_empty() {
            next.vps_dns = dns.trim().to_string();
        }
    }
    let (def_mtu, def_mss) = next.carrier.default_mtu_mss();
    next.mtu = val
        .get_u64("mtu")
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(def_mtu);
    next.mss = val
        .get_u64("mss")
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(def_mss);

    validate_config(&next)?;
    Ok(next)
}
