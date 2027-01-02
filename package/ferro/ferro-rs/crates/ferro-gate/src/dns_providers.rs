// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust DNS-01 TXT & SRV record drivers reusing `/etc/config/ddns` credentials.
//!
//! Security & portability invariants:
//! - Zero external crates.io dependencies (`std` + `ferro-common` + `zte-sys` only).
//! - Zero secrets in `/proc/<pid>/cmdline` or argv: all `/usr/bin/curl` calls pass URLs,
//!   headers, and request bodies strictly via `--config -` over stdin.
//! - Zero shell-interpreter spawns (`Command::new("/usr/bin/curl")` directly).

use std::fmt;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::json::JsonValue;
use ferro_common::sha256::{hex_encode, sha256_bytes, Sha256};
use ferro_common::tx::{realtime_sec, resolve_sysroot_path};
use ferro_common::uci::UciPackage;

pub const DDNS_UCI_PATH: &str = "/etc/config/ddns";
const CURL_BIN: &str = "/usr/bin/curl";
const ALIDNS_ENDPOINT: &str = "https://alidns.aliyuncs.com/";
const CLOUDFLARE_API_BASE: &str = "https://api.cloudflare.com/client/v4";
const DNSPOD_V2_BASE: &str = "https://dnsapi.cn";
const DNSPOD_V3_HOST: &str = "dnspod.tencentcloudapi.com";
const DNSPOD_V3_ENDPOINT: &str = "https://dnspod.tencentcloudapi.com/";
const DNSPOD_V3_SERVICE: &str = "dnspod";
const DNSPOD_V3_VERSION: &str = "2021-03-23";

static NONCE_COUNTER: AtomicU64 = AtomicU64::new(1);

// ============================================================================
// Public types: DDNS credential reuse & DNS credentials
// ============================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DdnsReuseCandidate {
    pub section: String,
    pub provider: String,
    pub domain: String,
    pub has_credentials: bool,
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct DnsCreds {
    pub provider: String,
    pub api_id: String,
    pub api_secret: String,
    pub zone: String,
}

impl fmt::Debug for DnsCreds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DnsCreds")
            .field("provider", &self.provider)
            .field("api_id", &self.api_id)
            .field(
                "api_secret",
                if self.api_secret.is_empty() {
                    &""
                } else {
                    &"***REDACTED***"
                },
            )
            .field("zone", &self.zone)
            .finish()
    }
}

/// Normalize OpenWrt `/etc/config/ddns` `service_name` (or FerroGate provider alias)
/// to one of `"alidns"`, `"cloudflare"`, `"dnspod"`, or `"dnspod_v3"`.
pub fn normalize_ddns_provider(service_name: &str) -> Option<&'static str> {
    let norm = service_name.trim().to_ascii_lowercase();
    match norm.as_str() {
        "alidns" | "alidns.com" | "aliyun" | "aliyun.com" => Some("alidns"),
        "cloudflare" | "cloudflare.com" | "cloudflare.com-v4" => Some("cloudflare"),
        "dnspod" | "dnspod.cn" => Some("dnspod"),
        "dnspod_v3" | "dnspod.cn-v3" | "tencentcloud" | "tencentcloud.com" => Some("dnspod_v3"),
        _ => None,
    }
}

fn clean_ddns_domain(domain: &str, lookup_host: &str) -> String {
    let lh = lookup_host.trim().trim_end_matches('.');
    if !lh.is_empty() {
        return lh.to_ascii_lowercase();
    }
    let dom = domain.trim().trim_end_matches('.');
    if let Some((sub, zone)) = dom.split_once('@') {
        let sub = sub.trim().trim_end_matches('.');
        let zone = zone.trim().trim_start_matches('.');
        if sub.is_empty() {
            return zone.to_ascii_lowercase();
        }
        return format!("{sub}.{zone}").to_ascii_lowercase();
    }
    dom.to_ascii_lowercase()
}

fn infer_ddns_zone(domain: &str, param_opt: &str, explicit_zone: &str) -> String {
    let ez = explicit_zone.trim().trim_end_matches('.');
    if !ez.is_empty() {
        return ez.to_ascii_lowercase();
    }
    if let Some((_, zone)) = domain.trim().split_once('@') {
        let z = zone.trim().trim_matches('.');
        if !z.is_empty() {
            return z.to_ascii_lowercase();
        }
    }
    let po = param_opt.trim();
    if let Some(rest) = po.strip_prefix("zone=") {
        let z = rest.split(['&', ' ', ';']).next().unwrap_or("").trim().trim_matches('.');
        if !z.is_empty() {
            return z.to_ascii_lowercase();
        }
    }
    String::new()
}

fn ddns_section_has_creds(provider: &str, username: &str, password: &str) -> bool {
    if password.trim().is_empty() {
        return false;
    }
    match provider {
        // Cloudflare API Tokens only require password (username is optional or "Bearer")
        "cloudflare" => true,
        _ => !username.trim().is_empty(),
    }
}

/// Discover all reusable `config service '<name>'` sections in `<sysroot>/etc/config/ddns`.
/// Credentials are strictly redacted to `has_credentials: bool`.
pub fn list_reusable_ddns_sections(sysroot: Option<&Path>) -> Vec<DdnsReuseCandidate> {
    let path = resolve_sysroot_path(sysroot, DDNS_UCI_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let pkg = UciPackage::parse(&raw);
    let mut out = Vec::new();

    for sec in pkg.sections() {
        if sec.stype() != "service" {
            continue;
        }
        let Some(name) = sec.name().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        let service_name = sec.get("service_name").unwrap_or("");
        let Some(provider) = normalize_ddns_provider(service_name) else {
            continue;
        };
        let domain_raw = sec.get("domain").unwrap_or("");
        let lookup_host = sec.get("lookup_host").unwrap_or("");
        let username = sec.get("username").unwrap_or("");
        let password = sec.get("password").unwrap_or("");

        out.push(DdnsReuseCandidate {
            section: name.to_string(),
            provider: provider.to_string(),
            domain: clean_ddns_domain(domain_raw, lookup_host),
            has_credentials: ddns_section_has_creds(provider, username, password),
        });
    }
    out
}

/// Resolve DNS API credentials: uses explicit `api_id`/`api_secret` when provided,
/// otherwise resolves from `<sysroot>/etc/config/ddns` section `ddns_section`.
pub fn resolve_credentials(
    provider: &str,
    ddns_section: &str,
    api_id: &str,
    api_secret: &str,
    zone: &str,
    sysroot: Option<&Path>,
) -> Result<DnsCreds, String> {
    let explicit_provider = if provider.trim().is_empty() {
        None
    } else {
        Some(
            normalize_ddns_provider(provider)
                .ok_or_else(|| format!("unsupported DNS provider '{provider}'"))?,
        )
    };

    let mut resolved_id = api_id.trim().to_string();
    let mut resolved_secret = api_secret.trim().to_string();
    let mut resolved_zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
    let mut resolved_provider = explicit_provider.map(str::to_string);

    let has_explicit = if resolved_provider.as_deref() == Some("cloudflare") {
        !resolved_secret.is_empty()
    } else {
        !resolved_id.is_empty() && !resolved_secret.is_empty()
    };

    if !has_explicit && !ddns_section.trim().is_empty() {
        let ddns_path = resolve_sysroot_path(sysroot, DDNS_UCI_PATH);
        let raw = fs::read_to_string(&ddns_path).map_err(|e| {
            format!(
                "failed to read {} for ddns_section '{}': {e}",
                ddns_path.display(),
                ddns_section.trim()
            )
        })?;
        let pkg = UciPackage::parse(&raw);
        let sec = pkg
            .section_by_name(ddns_section.trim())
            .filter(|s| s.stype() == "service")
            .ok_or_else(|| {
                format!(
                    "DDNS service section '{}' not found in {}",
                    ddns_section.trim(),
                    ddns_path.display()
                )
            })?;

        let service_name = sec.get("service_name").unwrap_or("");
        let ddns_prov = normalize_ddns_provider(service_name).ok_or_else(|| {
            format!(
                "DDNS section '{}' uses unsupported service_name '{}'",
                ddns_section.trim(),
                service_name
            )
        })?;

        if let Some(ref exp) = resolved_provider {
            if exp != ddns_prov {
                return Err(format!(
                    "provider mismatch: requested '{exp}' but DDNS section '{}' is '{ddns_prov}'",
                    ddns_section.trim()
                ));
            }
        } else {
            resolved_provider = Some(ddns_prov.to_string());
        }

        let username = sec.get("username").unwrap_or("").trim();
        let password = sec.get("password").unwrap_or("").trim();
        let domain_raw = sec.get("domain").unwrap_or("");
        let param_opt = sec.get("param_opt").unwrap_or("");
        let sec_zone = sec.get("zone").unwrap_or("");

        if resolved_id.is_empty() {
            resolved_id = username.to_string();
        }
        if resolved_secret.is_empty() {
            resolved_secret = password.to_string();
        }
        if resolved_zone.is_empty() {
            resolved_zone = infer_ddns_zone(domain_raw, param_opt, sec_zone);
        }
    }

    let final_provider = resolved_provider
        .ok_or_else(|| "missing DNS provider and no ddns_section configured".to_string())?;

    if !ddns_section_has_creds(&final_provider, &resolved_id, &resolved_secret) {
        return Err(format!(
            "missing credentials for DNS provider '{final_provider}'"
        ));
    }

    Ok(DnsCreds {
        provider: final_provider,
        api_id: resolved_id,
        api_secret: resolved_secret,
        zone: resolved_zone,
    })
}

// ============================================================================
// Pure-Rust Crypto & Encoding (SHA-1, HMAC-SHA1, HMAC-SHA256, Base64, RFC 3986)
// ============================================================================

/// Pure-Rust FIPS 180-4 SHA-1 (for AliDNS POP RPC v1.0 HMAC-SHA1 signing).
pub fn sha1(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xEFCD_AB89;
    let mut h2: u32 = 0x98BA_DCFE;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xC3D2_E1F0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 80];
    for chunk in msg.chunks_exact(64) {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let mut a = h0;
        let mut b = h1;
        let mut c = h2;
        let mut d = h3;
        let mut e = h4;

        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA1.
pub fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1(key);
        block_key[..20].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner_in = Vec::with_capacity(64 + data.len());
    inner_in.extend_from_slice(&ipad);
    inner_in.extend_from_slice(data);
    let inner_hash = sha1(&inner_in);

    let mut outer_in = [0u8; 64 + 20];
    outer_in[..64].copy_from_slice(&opad);
    outer_in[64..].copy_from_slice(&inner_hash);
    sha1(&outer_in)
}

/// Pure-Rust RFC 2104 HMAC-SHA256 built directly on `ferro_common::sha256::Sha256`.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block_key = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256_bytes(key);
        block_key[..32].copy_from_slice(&hashed);
    } else {
        block_key[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= block_key[i];
        opad[i] ^= block_key[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

/// RFC 4648 standard Base64 encoder (with `=` padding).
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    encode_b64_table(data, TABLE, true)
}

/// RFC 4648 Base64URL encoder (without `=` padding, for JWS/JWK/ACME).
pub fn base64url_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    encode_b64_table(data, TABLE, false)
}

fn encode_b64_table(data: &[u8], table: &[u8; 64], pad: bool) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut i = 0;
    while i + 3 <= data.len() {
        let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i + 2] as u32);
        out.push(table[((n >> 18) & 0x3f) as usize] as char);
        out.push(table[((n >> 12) & 0x3f) as usize] as char);
        out.push(table[((n >> 6) & 0x3f) as usize] as char);
        out.push(table[(n & 0x3f) as usize] as char);
        i += 3;
    }
    match data.len() - i {
        1 => {
            let n = (data[i] as u32) << 16;
            out.push(table[((n >> 18) & 0x3f) as usize] as char);
            out.push(table[((n >> 12) & 0x3f) as usize] as char);
            if pad {
                out.push('=');
                out.push('=');
            }
        }
        2 => {
            let n = ((data[i] as u32) << 16) | ((data[i + 1] as u32) << 8);
            out.push(table[((n >> 18) & 0x3f) as usize] as char);
            out.push(table[((n >> 12) & 0x3f) as usize] as char);
            out.push(table[((n >> 6) & 0x3f) as usize] as char);
            if pad {
                out.push('=');
            }
        }
        _ => {}
    }
    out
}

/// RFC 3986 percent-encoding (`A-Za-z0-9-_.~` unreserved, uppercase `%XX` hex).
pub fn percent_encode_rfc3986(s: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Encode form key/value pairs using RFC 3986 percent encoding.
pub fn form_urlencode(pairs: &[(&str, &str)]) -> String {
    let mut out = String::new();
    for (idx, (k, v)) in pairs.iter().enumerate() {
        if idx > 0 {
            out.push('&');
        }
        out.push_str(&percent_encode_rfc3986(k));
        out.push('=');
        out.push_str(&percent_encode_rfc3986(v));
    }
    out
}

/// Convert Unix epoch seconds to UTC `(year, month, day, hour, min, sec)`
/// using Howard Hinnant's civil-from-days algorithm (zero external crates).
pub fn unix_to_utc_ymd_hms(epoch: u64) -> (i32, u32, u32, u32, u32, u32) {
    let days = (epoch / 86_400) as i64;
    let rem = (epoch % 86_400) as u32;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = (y + if m <= 2 { 1 } else { 0 }) as i32;
    (year, m as u32, d as u32, hour, min, sec)
}

/// Convert UTC `(year, month, day, hour, min, sec)` to Unix epoch seconds
/// using Howard Hinnant's days-from-civil algorithm.
pub fn utc_ymd_hms_to_unix(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    min: u32,
    sec: u32,
) -> Option<u64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || min > 59
        || sec > 60
        || year < 1970
    {
        return None;
    }
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe as i64 - 719_468;
    if days < 0 {
        return None;
    }
    let total = (days as u64)
        .checked_mul(86_400)?
        .checked_add(hour as u64 * 3600 + min as u64 * 60 + sec as u64)?;
    Some(total)
}

// ============================================================================
// Secure Zero-Argv-Secret HTTP Transport (`curl --config -` over stdin)
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    pub method: String,
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .rev()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub trait HttpTransport {
    fn send(&self, req: &HttpRequest) -> Result<HttpResponse, String>;
}

#[derive(Debug, Clone)]
pub struct CurlTransport {
    pub timeout_secs: u32,
}

impl Default for CurlTransport {
    fn default() -> Self {
        Self { timeout_secs: 25 }
    }
}

impl CurlTransport {
    pub fn new(timeout_secs: u32) -> Self {
        Self {
            timeout_secs: timeout_secs.clamp(5, 120),
        }
    }
}

fn curl_config_escape(s: &str) -> Result<String, String> {
    if s.as_bytes().contains(&0) {
        return Err("NUL byte not permitted in HTTP request".to_string());
    }
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    Ok(out)
}

/// Build a `/usr/bin/curl --config -` stdin payload keeping ALL URLs, headers, and bodies
/// completely out of `/proc/<pid>/cmdline`.
pub fn build_curl_stdin_config(req: &HttpRequest, timeout_secs: u32) -> Result<String, String> {
    let url = req.url.trim();
    if !(url.starts_with("https://") || url.starts_with("http://")) {
        return Err("HTTP transport only accepts http:// or https:// URLs".to_string());
    }
    if url.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err("invalid control character in URL".to_string());
    }
    let method = req.method.trim().to_ascii_uppercase();
    if !matches!(
        method.as_str(),
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH"
    ) {
        return Err(format!("unsupported HTTP method '{method}'"));
    }

    let mut cfg = String::with_capacity(512);
    cfg.push_str("connect-timeout = \"10\"\n");
    cfg.push_str(&format!("max-time = \"{}\"\n", timeout_secs.clamp(5, 120)));
    cfg.push_str("globoff\n");
    cfg.push_str("include\n");
    cfg.push_str(&format!("url = \"{}\"\n", curl_config_escape(url)?));
    if method == "HEAD" {
        cfg.push_str("head\n");
    } else {
        cfg.push_str(&format!("request = \"{method}\"\n"));
    }

    for (k, v) in &req.headers {
        if k.bytes().any(|b| b < 0x20 || b == 0x7f || b == b':')
            || v.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
        {
            return Err(format!("invalid HTTP header '{k}'"));
        }
        let line = format!("{k}: {v}");
        cfg.push_str(&format!("header = \"{}\"\n", curl_config_escape(&line)?));
    }

    if let Some(ref body) = req.body {
        cfg.push_str("header = \"Expect:\"\n");
        cfg.push_str(&format!("data-raw = \"{}\"\n", curl_config_escape(body)?));
    }

    Ok(cfg)
}

/// Parse stdout of `curl --include` (handles multiple header blocks such as `100 Continue`).
pub fn parse_curl_http_response(raw: &[u8]) -> Result<HttpResponse, String> {
    let mut pos = 0usize;
    loop {
        if pos >= raw.len() {
            return Err("empty HTTP response from curl".to_string());
        }
        let rest = &raw[pos..];
        let (hdr_len, sep_len) = if let Some(idx) = find_subslice(rest, b"\r\n\r\n") {
            (idx, 4)
        } else if let Some(idx) = find_subslice(rest, b"\n\n") {
            (idx, 2)
        } else {
            return Err("malformed HTTP response: missing header terminator".to_string());
        };

        let hdr_text = std::str::from_utf8(&rest[..hdr_len])
            .map_err(|_| "non-UTF8 HTTP response headers".to_string())?;
        let mut lines = hdr_text.lines();
        let status_line = lines
            .next()
            .ok_or_else(|| "missing HTTP status line".to_string())?
            .trim_end_matches('\r');
        let mut parts = status_line.split_ascii_whitespace();
        let proto = parts.next().unwrap_or("");
        if !proto.starts_with("HTTP/") {
            return Err(format!("unexpected HTTP status line '{status_line}'"));
        }
        let status: u16 = parts
            .next()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("invalid HTTP status code in '{status_line}'"))?;

        let mut headers = Vec::new();
        for line in lines {
            let trimmed = line.trim_end_matches('\r');
            if let Some((k, v)) = trimmed.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        let body_start = pos + hdr_len + sep_len;
        // Skip interim 1xx responses (e.g., 100 Continue) when another HTTP header block follows
        if (100..200).contains(&status) && raw[body_start..].starts_with(b"HTTP/") {
            pos = body_start;
            continue;
        }

        let body = String::from_utf8_lossy(&raw[body_start..]).into_owned();
        return Ok(HttpResponse {
            status,
            headers,
            body,
        });
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

struct ChildReaper(Option<Child>);

impl ChildReaper {
    fn take_inner(&mut self) -> Option<Child> {
        self.0.take()
    }
}

impl Drop for ChildReaper {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn run_child_with_stdin(
    bin: &str,
    args: &[&str],
    stdin_bytes: &[u8],
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>), String> {
    let child = Command::new(bin)
        .args(args)
        .env_remove("LD_PRELOAD")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("failed to spawn {bin}: {e}"))?;

    let mut guard = ChildReaper(Some(child));
    if let Some(ref mut ch) = guard.0 {
        if let Some(mut stdin) = ch.stdin.take() {
            let write_res = stdin.write_all(stdin_bytes);
            drop(stdin);
            if let Err(e) = write_res {
                return Err(format!("failed writing {bin} stdin config: {e}"));
            }
        }
    }

    let (stdout_pipe, stderr_pipe) = {
        let ch = guard.0.as_mut().expect("child present");
        (ch.stdout.take(), ch.stderr.take())
    };

    let (out_res, err_res) = std::thread::scope(|s| {
        let h_out = stdout_pipe.map(|mut p| {
            s.spawn(move || {
                let mut buf = Vec::new();
                p.read_to_end(&mut buf).map(|_| buf)
            })
        });
        let h_err = stderr_pipe.map(|mut p| {
            s.spawn(move || {
                let mut buf = Vec::new();
                p.read_to_end(&mut buf).map(|_| buf)
            })
        });
        let r_out = match h_out {
            Some(h) => h.join().unwrap_or_else(|_| {
                Err(io::Error::new(io::ErrorKind::Other, "stdout reader panicked"))
            }),
            None => Ok(Vec::new()),
        };
        let r_err = match h_err {
            Some(h) => h.join().unwrap_or_else(|_| {
                Err(io::Error::new(io::ErrorKind::Other, "stderr reader panicked"))
            }),
            None => Ok(Vec::new()),
        };
        (r_out, r_err)
    });

    let out_buf = out_res.map_err(|e| format!("{bin} stdout read failed: {e}"))?;
    let err_buf = err_res.map_err(|e| format!("{bin} stderr read failed: {e}"))?;
    let mut ch = guard.take_inner().expect("child present");
    let status = ch
        .wait()
        .map_err(|e| format!("{bin} execution failed: {e}"))?;
    Ok((status, out_buf, err_buf))
}

impl HttpTransport for CurlTransport {
    fn send(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
        let stdin_cfg = build_curl_stdin_config(req, self.timeout_secs)?;
        let (status, stdout, stderr) = run_child_with_stdin(
            CURL_BIN,
            &["--silent", "--show-error", "--globoff", "--config", "-"],
            stdin_cfg.as_bytes(),
        )?;
        if !status.success() {
            let err = String::from_utf8_lossy(&stderr).trim().to_string();
            return Err(format!(
                "curl failed (exit {}): {}",
                status.code().unwrap_or(-1),
                if err.is_empty() { "network error" } else { &err }
            ));
        }

        parse_curl_http_response(&stdout)
    }
}

// ============================================================================
// Domain / Zone Splitting
// ============================================================================

const TWO_LEVEL_PUBLIC_SUFFIXES: &[&str] = &[
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn", "co.uk", "org.uk", "ac.uk",
    "co.jp", "ne.jp", "or.jp", "com.hk", "com.tw", "org.tw", "com.au", "net.au", "com.sg",
    "co.kr", "com.br", "co.nz",
];

/// Split an FQDN (e.g. `_acme-challenge.sub.example.com`) into `(zone, rr)`.
pub fn split_fqdn_zone(fqdn: &str, configured_zone: &str) -> Result<(String, String), String> {
    let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    if clean_fqdn.is_empty() || !clean_fqdn.contains('.') {
        return Err(format!("invalid FQDN '{fqdn}'"));
    }

    let cfg_zone = configured_zone
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !cfg_zone.is_empty() {
        if clean_fqdn == cfg_zone {
            return Ok((cfg_zone, "@".to_string()));
        }
        let suffix = format!(".{cfg_zone}");
        if let Some(rr) = clean_fqdn.strip_suffix(&suffix) {
            if !rr.is_empty() {
                return Ok((cfg_zone, rr.to_string()));
            }
        }
        return Err(format!(
            "FQDN '{clean_fqdn}' does not belong to configured zone '{cfg_zone}'"
        ));
    }

    let labels: Vec<&str> = clean_fqdn.split('.').collect();
    let zone_labels = if labels.len() >= 3 {
        let last2 = format!("{}.{}", labels[labels.len() - 2], labels[labels.len() - 1]);
        if TWO_LEVEL_PUBLIC_SUFFIXES.contains(&last2.as_str()) {
            3
        } else {
            2
        }
    } else {
        2
    };

    if labels.len() == zone_labels {
        return Ok((clean_fqdn, "@".to_string()));
    }
    let split_at = labels.len() - zone_labels;
    let rr = labels[..split_at].join(".");
    let zone = labels[split_at..].join(".");
    Ok((zone, rr))
}

fn is_acme_challenge_fqdn(fqdn: &str) -> bool {
    fqdn.trim()
        .to_ascii_lowercase()
        .starts_with("_acme-challenge.")
}

fn next_nonce_string() -> String {
    let seq = NONCE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let now = realtime_sec();
    let pid = std::process::id();
    format!("fg-{now}-{pid}-{seq}")
}

// ============================================================================
// Pure-Rust Signing Helpers (AliDNS RPC v1.0 & Tencent Cloud TC3-HMAC-SHA256)
// ============================================================================

/// Sign an AliDNS POP RPC v1.0 parameter list using HMAC-SHA1.
/// Returns `(base64_signature, canonical_encoded_query_with_signature)`.
pub fn sign_alidns_rpc(
    method: &str,
    params: &[(&str, &str)],
    access_key_secret: &str,
) -> (String, String) {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (percent_encode_rfc3986(k), percent_encode_rfc3986(v)))
        .collect();
    encoded.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let canonical_query = encoded
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let string_to_sign = format!(
        "{}&%2F&{}",
        method.to_ascii_uppercase(),
        percent_encode_rfc3986(&canonical_query)
    );
    let signing_key = format!("{access_key_secret}&");
    let sig = base64_encode(&hmac_sha1(signing_key.as_bytes(), string_to_sign.as_bytes()));
    let full = format!("{canonical_query}&Signature={}", percent_encode_rfc3986(&sig));
    (sig, full)
}

/// Sign a Tencent Cloud API 3.0 request using TC3-HMAC-SHA256.
/// Returns `(signature_hex, authorization_header_value)`.
pub fn sign_tc3_request(
    secret_id: &str,
    secret_key: &str,
    service: &str,
    host: &str,
    action: &str,
    payload: &str,
    timestamp: u64,
) -> (String, String) {
    let (y, m, d, _, _, _) = unix_to_utc_ymd_hms(timestamp);
    let date = format!("{y:04}-{m:02}-{d:02}");
    let action_lower = action.to_ascii_lowercase();

    let canonical_headers = format!(
        "content-type:application/json; charset=utf-8\nhost:{host}\nx-tc-action:{action_lower}\n"
    );
    let signed_headers = "content-type;host;x-tc-action";
    let hashed_payload = hex_encode(&sha256_bytes(payload.as_bytes()));

    let canonical_request = format!(
        "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"
    );
    let hashed_canonical = hex_encode(&sha256_bytes(canonical_request.as_bytes()));
    let credential_scope = format!("{date}/{service}/tc3_request");
    let string_to_sign = format!(
        "TC3-HMAC-SHA256\n{timestamp}\n{credential_scope}\n{hashed_canonical}"
    );

    let secret_date = hmac_sha256(format!("TC3{secret_key}").as_bytes(), date.as_bytes());
    let secret_service = hmac_sha256(&secret_date, service.as_bytes());
    let secret_signing = hmac_sha256(&secret_service, b"tc3_request");
    let signature = hex_encode(&hmac_sha256(&secret_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "TC3-HMAC-SHA256 Credential={secret_id}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    (signature, authorization)
}

// ============================================================================
// Public DNS Record Operations
// ============================================================================

pub fn upsert_txt_record(creds: &DnsCreds, fqdn: &str, value: &str) -> Result<(), String> {
    upsert_txt_record_with(creds, fqdn, value, &CurlTransport::default())
}

pub fn delete_txt_record(creds: &DnsCreds, fqdn: &str, value: &str) -> Result<(), String> {
    delete_txt_record_with(creds, fqdn, value, &CurlTransport::default())
}

pub fn upsert_srv_record(
    creds: &DnsCreds,
    fqdn: &str,
    target: &str,
    port: u16,
) -> Result<(), String> {
    upsert_srv_record_with(creds, fqdn, target, port, &CurlTransport::default())
}

pub fn test_credentials(creds: &DnsCreds) -> Result<(), String> {
    test_credentials_with(creds, &CurlTransport::default())
}

pub fn upsert_txt_record_with(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let prov = normalize_ddns_provider(&creds.provider)
        .ok_or_else(|| format!("unsupported DNS provider '{}'", creds.provider))?;
    match prov {
        "alidns" => alidns_upsert_txt(creds, fqdn, value, transport),
        "cloudflare" => cloudflare_upsert_txt(creds, fqdn, value, transport),
        "dnspod" => dnspod_v2_upsert_txt(creds, fqdn, value, transport),
        "dnspod_v3" => dnspod_v3_upsert_txt(creds, fqdn, value, transport),
        _ => Err(format!("unsupported DNS provider '{prov}'")),
    }
}

pub fn delete_txt_record_with(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let prov = normalize_ddns_provider(&creds.provider)
        .ok_or_else(|| format!("unsupported DNS provider '{}'", creds.provider))?;
    match prov {
        "alidns" => alidns_delete_txt(creds, fqdn, value, transport),
        "cloudflare" => cloudflare_delete_txt(creds, fqdn, value, transport),
        "dnspod" => dnspod_v2_delete_txt(creds, fqdn, value, transport),
        "dnspod_v3" => dnspod_v3_delete_txt(creds, fqdn, value, transport),
        _ => Err(format!("unsupported DNS provider '{prov}'")),
    }
}

pub fn upsert_srv_record_with(
    creds: &DnsCreds,
    fqdn: &str,
    target: &str,
    port: u16,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    if port == 0 {
        return Err("SRV port must be 1..=65535".to_string());
    }
    let clean_target = target.trim().trim_end_matches('.');
    if clean_target.is_empty() {
        return Err("SRV target must not be empty".to_string());
    }
    let prov = normalize_ddns_provider(&creds.provider)
        .ok_or_else(|| format!("unsupported DNS provider '{}'", creds.provider))?;
    match prov {
        "alidns" => alidns_upsert_srv(creds, fqdn, clean_target, port, transport),
        "cloudflare" => cloudflare_upsert_srv(creds, fqdn, clean_target, port, transport),
        "dnspod" => dnspod_v2_upsert_srv(creds, fqdn, clean_target, port, transport),
        "dnspod_v3" => dnspod_v3_upsert_srv(creds, fqdn, clean_target, port, transport),
        _ => Err(format!("unsupported DNS provider '{prov}'")),
    }
}

pub fn test_credentials_with(
    creds: &DnsCreds,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let prov = normalize_ddns_provider(&creds.provider)
        .ok_or_else(|| format!("unsupported DNS provider '{}'", creds.provider))?;
    match prov {
        "alidns" => alidns_test(creds, transport),
        "cloudflare" => cloudflare_test(creds, transport),
        "dnspod" => dnspod_v2_test(creds, transport),
        "dnspod_v3" => dnspod_v3_test(creds, transport),
        _ => Err(format!("unsupported DNS provider '{prov}'")),
    }
}

// ============================================================================
// Driver 1: AliDNS (`https://alidns.aliyuncs.com/`, RPC v1.0 HMAC-SHA1)
// ============================================================================

fn alidns_rpc_call(
    creds: &DnsCreds,
    action: &str,
    extra: &[(&str, &str)],
    transport: &dyn HttpTransport,
) -> Result<JsonValue, String> {
    let now = realtime_sec();
    let (y, m, d, hh, mm, ss) = unix_to_utc_ymd_hms(now);
    let ts = format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z");
    let nonce = next_nonce_string();

    let mut params: Vec<(&str, &str)> = Vec::with_capacity(8 + extra.len());
    params.push(("Format", "JSON"));
    params.push(("Version", "2015-01-09"));
    params.push(("AccessKeyId", &creds.api_id));
    params.push(("SignatureMethod", "HMAC-SHA1"));
    params.push(("Timestamp", &ts));
    params.push(("SignatureVersion", "1.0"));
    params.push(("SignatureNonce", &nonce));
    params.push(("Action", action));
    params.extend_from_slice(extra);

    let (_sig, body) = sign_alidns_rpc("POST", &params, &creds.api_secret);
    let req = HttpRequest {
        method: "POST".to_string(),
        url: ALIDNS_ENDPOINT.to_string(),
        headers: vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )],
        body: Some(body),
    };

    let resp = transport.send(&req)?;
    let parsed = JsonValue::parse(&resp.body)
        .map_err(|e| format!("AliDNS {action} invalid JSON (HTTP {}): {e}", resp.status))?;

    if let Some(code) = parsed.get_str("Code") {
        let msg = parsed.get_str("Message").unwrap_or("unknown error");
        return Err(format!("AliDNS {action} error [{code}]: {msg}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("AliDNS {action} HTTP {}", resp.status));
    }
    Ok(parsed)
}

#[derive(Debug, Clone)]
struct DnsRecordRow {
    id: String,
    value: String,
}

fn alidns_list_records(
    creds: &DnsCreds,
    zone: &str,
    rr: &str,
    rtype: &str,
    transport: &dyn HttpTransport,
) -> Result<Vec<DnsRecordRow>, String> {
    let json = alidns_rpc_call(
        creds,
        "DescribeDomainRecords",
        &[
            ("DomainName", zone),
            ("RRKeyWord", rr),
            ("TypeKeyWord", rtype),
            ("PageSize", "100"),
        ],
        transport,
    )?;

    let mut out = Vec::new();
    if let Some(recs) = json
        .get("DomainRecords")
        .and_then(|v| v.get_array("Record"))
    {
        for rec in recs {
            let rec_rr = rec.get_str("RR").unwrap_or("");
            let rec_type = rec.get_str("Type").unwrap_or("");
            if rec_rr.eq_ignore_ascii_case(rr) && rec_type.eq_ignore_ascii_case(rtype) {
                let id = json_id_as_string(rec.get("RecordId")).unwrap_or_default();
                let value = rec.get_str("Value").unwrap_or("").to_string();
                if !id.is_empty() {
                    out.push(DnsRecordRow { id, value });
                }
            }
        }
    }
    Ok(out)
}

fn alidns_upsert_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let existing = alidns_list_records(creds, &zone, &rr, "TXT", transport)?;
    if existing.iter().any(|r| r.value == value) {
        return Ok(());
    }
    if !is_acme_challenge_fqdn(fqdn) {
        if let Some(first) = existing.first() {
            alidns_rpc_call(
                creds,
                "UpdateDomainRecord",
                &[
                    ("RecordId", &first.id),
                    ("RR", &rr),
                    ("Type", "TXT"),
                    ("Value", value),
                    ("TTL", "600"),
                ],
                transport,
            )?;
            return Ok(());
        }
    }
    alidns_rpc_call(
        creds,
        "AddDomainRecord",
        &[
            ("DomainName", &zone),
            ("RR", &rr),
            ("Type", "TXT"),
            ("Value", value),
            ("TTL", "600"),
        ],
        transport,
    )?;
    Ok(())
}

fn alidns_delete_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let existing = alidns_list_records(creds, &zone, &rr, "TXT", transport)?;
    for rec in existing {
        if rec.value == value {
            alidns_rpc_call(
                creds,
                "DeleteDomainRecord",
                &[("RecordId", &rec.id)],
                transport,
            )?;
        }
    }
    Ok(())
}

fn alidns_upsert_srv(
    creds: &DnsCreds,
    fqdn: &str,
    target: &str,
    port: u16,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let srv_val = format!("0 5 {port} {target}");
    let existing = alidns_list_records(creds, &zone, &rr, "SRV", transport)?;
    if let Some(first) = existing.first() {
        if first.value == srv_val {
            return Ok(());
        }
        alidns_rpc_call(
            creds,
            "UpdateDomainRecord",
            &[
                ("RecordId", &first.id),
                ("RR", &rr),
                ("Type", "SRV"),
                ("Value", &srv_val),
                ("TTL", "600"),
            ],
            transport,
        )?;
    } else {
        alidns_rpc_call(
            creds,
            "AddDomainRecord",
            &[
                ("DomainName", &zone),
                ("RR", &rr),
                ("Type", "SRV"),
                ("Value", &srv_val),
                ("TTL", "600"),
            ],
            transport,
        )?;
    }
    Ok(())
}

fn alidns_test(creds: &DnsCreds, transport: &dyn HttpTransport) -> Result<(), String> {
    if !creds.zone.is_empty() {
        alidns_rpc_call(
            creds,
            "DescribeDomainRecords",
            &[("DomainName", &creds.zone), ("PageSize", "1")],
            transport,
        )?;
    } else {
        alidns_rpc_call(creds, "DescribeDomains", &[("PageSize", "1")], transport)?;
    }
    Ok(())
}

// ============================================================================
// Driver 2: Cloudflare (`https://api.cloudflare.com/client/v4`)
// ============================================================================

fn cloudflare_headers(creds: &DnsCreds) -> Vec<(String, String)> {
    let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
    if creds.api_id.is_empty() || creds.api_id.eq_ignore_ascii_case("bearer") {
        headers.push((
            "Authorization".to_string(),
            format!("Bearer {}", creds.api_secret),
        ));
    } else {
        headers.push(("X-Auth-Email".to_string(), creds.api_id.clone()));
        headers.push(("X-Auth-Key".to_string(), creds.api_secret.clone()));
    }
    headers
}

fn cloudflare_request(
    creds: &DnsCreds,
    method: &str,
    path: &str,
    body: Option<JsonValue>,
    transport: &dyn HttpTransport,
) -> Result<JsonValue, String> {
    let req = HttpRequest {
        method: method.to_string(),
        url: format!("{CLOUDFLARE_API_BASE}{path}"),
        headers: cloudflare_headers(creds),
        body: body.map(|v| v.to_json_string()),
    };
    let resp = transport.send(&req)?;
    let parsed = JsonValue::parse(&resp.body)
        .map_err(|e| format!("Cloudflare {method} {path} invalid JSON (HTTP {}): {e}", resp.status))?;

    let ok = parsed.get_bool("success").unwrap_or(false);
    if !ok || !(200..300).contains(&resp.status) {
        let err_msg = parsed
            .get_array("errors")
            .and_then(|arr| arr.first())
            .and_then(|e| e.get_str("message"))
            .unwrap_or("request failed");
        return Err(format!(
            "Cloudflare {method} {path} failed (HTTP {}): {err_msg}",
            resp.status
        ));
    }
    Ok(parsed)
}

fn cloudflare_find_zone_id(
    creds: &DnsCreds,
    fqdn: &str,
    transport: &dyn HttpTransport,
) -> Result<String, String> {
    let (zone_guess, _) = split_fqdn_zone(fqdn, &creds.zone)?;
    let mut candidates = vec![zone_guess.clone()];
    if creds.zone.is_empty() {
        let clean = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
        let labels: Vec<&str> = clean.split('.').collect();
        for start in 0..labels.len().saturating_sub(1) {
            let cand = labels[start..].join(".");
            if !candidates.contains(&cand) {
                candidates.push(cand);
            }
        }
    }

    for zone_name in candidates {
        let path = format!("/zones?name={}", percent_encode_rfc3986(&zone_name));
        let json = cloudflare_request(creds, "GET", &path, None, transport)?;
        if let Some(id) = json
            .get_array("result")
            .and_then(|arr| arr.first())
            .and_then(|z| z.get_str("id"))
        {
            return Ok(id.to_string());
        }
    }
    Err(format!(
        "Cloudflare zone not found for '{fqdn}' (checked '{zone_guess}')"
    ))
}

fn cloudflare_list_records(
    creds: &DnsCreds,
    zone_id: &str,
    fqdn: &str,
    rtype: &str,
    transport: &dyn HttpTransport,
) -> Result<Vec<DnsRecordRow>, String> {
    let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let path = format!(
        "/zones/{zone_id}/dns_records?type={}&name={}",
        percent_encode_rfc3986(rtype),
        percent_encode_rfc3986(&clean_fqdn)
    );
    let json = cloudflare_request(creds, "GET", &path, None, transport)?;
    let mut out = Vec::new();
    if let Some(arr) = json.get_array("result") {
        for rec in arr {
            let id = rec.get_str("id").unwrap_or("").to_string();
            let name = rec.get_str("name").unwrap_or("").to_string();
            let rt = rec.get_str("type").unwrap_or("");
            let content = rec.get_str("content").unwrap_or("").to_string();
            if !id.is_empty()
                && name.eq_ignore_ascii_case(&clean_fqdn)
                && rt.eq_ignore_ascii_case(rtype)
            {
                out.push(DnsRecordRow { id, value: content });
            }
        }
    }
    Ok(out)
}

fn cloudflare_txt_matches(stored: &str, expected: &str) -> bool {
    stored == expected || stored.trim_matches('"') == expected
}

fn cloudflare_upsert_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let zone_id = cloudflare_find_zone_id(creds, &clean_fqdn, transport)?;
    let existing = cloudflare_list_records(creds, &zone_id, &clean_fqdn, "TXT", transport)?;
    if existing.iter().any(|r| cloudflare_txt_matches(&r.value, value)) {
        return Ok(());
    }
    let payload = JsonValue::Object(vec![
        ("type".to_string(), JsonValue::Str("TXT".to_string())),
        ("name".to_string(), JsonValue::Str(clean_fqdn.clone())),
        ("content".to_string(), JsonValue::Str(value.to_string())),
        ("ttl".to_string(), JsonValue::Uint(120)),
    ]);

    if !is_acme_challenge_fqdn(&clean_fqdn) {
        if let Some(first) = existing.first() {
            let path = format!("/zones/{zone_id}/dns_records/{}", first.id);
            cloudflare_request(creds, "PUT", &path, Some(payload), transport)?;
            return Ok(());
        }
    }
    let path = format!("/zones/{zone_id}/dns_records");
    cloudflare_request(creds, "POST", &path, Some(payload), transport)?;
    Ok(())
}

fn cloudflare_delete_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let zone_id = cloudflare_find_zone_id(creds, &clean_fqdn, transport)?;
    let existing = cloudflare_list_records(creds, &zone_id, &clean_fqdn, "TXT", transport)?;
    for rec in existing {
        if cloudflare_txt_matches(&rec.value, value) {
            let path = format!("/zones/{zone_id}/dns_records/{}", rec.id);
            cloudflare_request(creds, "DELETE", &path, None, transport)?;
        }
    }
    Ok(())
}

fn cloudflare_upsert_srv(
    creds: &DnsCreds,
    fqdn: &str,
    target: &str,
    port: u16,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let clean_fqdn = fqdn.trim().trim_end_matches('.').to_ascii_lowercase();
    let zone_id = cloudflare_find_zone_id(creds, &clean_fqdn, transport)?;
    let existing = cloudflare_list_records(creds, &zone_id, &clean_fqdn, "SRV", transport)?;
    let payload = JsonValue::Object(vec![
        ("type".to_string(), JsonValue::Str("SRV".to_string())),
        ("name".to_string(), JsonValue::Str(clean_fqdn.clone())),
        ("ttl".to_string(), JsonValue::Uint(120)),
        (
            "data".to_string(),
            JsonValue::Object(vec![
                ("priority".to_string(), JsonValue::Uint(0)),
                ("weight".to_string(), JsonValue::Uint(5)),
                ("port".to_string(), JsonValue::Uint(port as u64)),
                ("target".to_string(), JsonValue::Str(target.to_string())),
            ]),
        ),
    ]);

    if let Some(first) = existing.first() {
        let path = format!("/zones/{zone_id}/dns_records/{}", first.id);
        cloudflare_request(creds, "PUT", &path, Some(payload), transport)?;
    } else {
        let path = format!("/zones/{zone_id}/dns_records");
        cloudflare_request(creds, "POST", &path, Some(payload), transport)?;
    }
    Ok(())
}

fn cloudflare_test(creds: &DnsCreds, transport: &dyn HttpTransport) -> Result<(), String> {
    if !creds.zone.is_empty() {
        let path = format!("/zones?name={}", percent_encode_rfc3986(&creds.zone));
        let json = cloudflare_request(creds, "GET", &path, None, transport)?;
        if json
            .get_array("result")
            .map(|a| a.is_empty())
            .unwrap_or(true)
        {
            return Err(format!("Cloudflare zone '{}' not accessible", creds.zone));
        }
        return Ok(());
    }
    if creds.api_id.is_empty() || creds.api_id.eq_ignore_ascii_case("bearer") {
        cloudflare_request(creds, "GET", "/user/tokens/verify", None, transport)?;
    } else {
        cloudflare_request(creds, "GET", "/zones?per_page=1", None, transport)?;
    }
    Ok(())
}

// ============================================================================
// Driver 3: DNSPod v2 (`https://dnsapi.cn/`)
// ============================================================================

fn dnspod_v2_call(
    creds: &DnsCreds,
    endpoint: &str,
    extra: &[(&str, &str)],
    allow_empty_code10: bool,
    transport: &dyn HttpTransport,
) -> Result<JsonValue, String> {
    let login_token = format!("{},{}", creds.api_id, creds.api_secret);
    let mut pairs: Vec<(&str, &str)> = Vec::with_capacity(2 + extra.len());
    pairs.push(("login_token", &login_token));
    pairs.push(("format", "json"));
    pairs.extend_from_slice(extra);

    let req = HttpRequest {
        method: "POST".to_string(),
        url: format!("{DNSPOD_V2_BASE}/{endpoint}"),
        headers: vec![(
            "Content-Type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        )],
        body: Some(form_urlencode(&pairs)),
    };
    let resp = transport.send(&req)?;
    let parsed = JsonValue::parse(&resp.body)
        .map_err(|e| format!("DNSPod {endpoint} invalid JSON (HTTP {}): {e}", resp.status))?;

    let code = parsed
        .get("status")
        .and_then(|s| s.get_str("code"))
        .unwrap_or("");
    if code == "1" || (allow_empty_code10 && code == "10") {
        return Ok(parsed);
    }
    let msg = parsed
        .get("status")
        .and_then(|s| s.get_str("message"))
        .unwrap_or("unknown error");
    Err(format!("DNSPod {endpoint} error [code={code}]: {msg}"))
}

fn dnspod_v2_list_records(
    creds: &DnsCreds,
    zone: &str,
    rr: &str,
    rtype: &str,
    transport: &dyn HttpTransport,
) -> Result<Vec<DnsRecordRow>, String> {
    let json = dnspod_v2_call(
        creds,
        "Record.List",
        &[("domain", zone), ("sub_domain", rr), ("record_type", rtype)],
        true,
        transport,
    )?;

    let mut out = Vec::new();
    if let Some(recs) = json.get_array("records") {
        for rec in recs {
            let name = rec.get_str("name").unwrap_or("");
            let rt = rec.get_str("type").unwrap_or("");
            if name.eq_ignore_ascii_case(rr) && rt.eq_ignore_ascii_case(rtype) {
                let id = json_id_as_string(rec.get("id")).unwrap_or_default();
                let value = rec.get_str("value").unwrap_or("").to_string();
                if !id.is_empty() {
                    out.push(DnsRecordRow { id, value });
                }
            }
        }
    }
    Ok(out)
}

fn dnspod_v2_upsert_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let existing = dnspod_v2_list_records(creds, &zone, &rr, "TXT", transport)?;
    if existing.iter().any(|r| r.value == value) {
        return Ok(());
    }
    if !is_acme_challenge_fqdn(fqdn) {
        if let Some(first) = existing.first() {
            dnspod_v2_call(
                creds,
                "Record.Modify",
                &[
                    ("domain", &zone),
                    ("record_id", &first.id),
                    ("sub_domain", &rr),
                    ("record_type", "TXT"),
                    ("record_line_id", "0"),
                    ("value", value),
                    ("ttl", "600"),
                ],
                false,
                transport,
            )?;
            return Ok(());
        }
    }
    dnspod_v2_call(
        creds,
        "Record.Create",
        &[
            ("domain", &zone),
            ("sub_domain", &rr),
            ("record_type", "TXT"),
            ("record_line_id", "0"),
            ("value", value),
            ("ttl", "600"),
        ],
        false,
        transport,
    )?;
    Ok(())
}

fn dnspod_v2_delete_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let existing = dnspod_v2_list_records(creds, &zone, &rr, "TXT", transport)?;
    for rec in existing {
        if rec.value == value {
            dnspod_v2_call(
                creds,
                "Record.Remove",
                &[("domain", &zone), ("record_id", &rec.id)],
                false,
                transport,
            )?;
        }
    }
    Ok(())
}

fn dnspod_v2_upsert_srv(
    creds: &DnsCreds,
    fqdn: &str,
    target: &str,
    port: u16,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let srv_val = format!("0 5 {port} {target}.");
    let existing = dnspod_v2_list_records(creds, &zone, &rr, "SRV", transport)?;
    if let Some(first) = existing.first() {
        if first.value == srv_val {
            return Ok(());
        }
        dnspod_v2_call(
            creds,
            "Record.Modify",
            &[
                ("domain", &zone),
                ("record_id", &first.id),
                ("sub_domain", &rr),
                ("record_type", "SRV"),
                ("record_line_id", "0"),
                ("value", &srv_val),
                ("ttl", "600"),
            ],
            false,
            transport,
        )?;
    } else {
        dnspod_v2_call(
            creds,
            "Record.Create",
            &[
                ("domain", &zone),
                ("sub_domain", &rr),
                ("record_type", "SRV"),
                ("record_line_id", "0"),
                ("value", &srv_val),
                ("ttl", "600"),
            ],
            false,
            transport,
        )?;
    }
    Ok(())
}

fn dnspod_v2_test(creds: &DnsCreds, transport: &dyn HttpTransport) -> Result<(), String> {
    dnspod_v2_call(creds, "User.Detail", &[], false, transport)?;
    Ok(())
}

// ============================================================================
// Driver 4: DNSPod v3 / Tencent Cloud (`https://dnspod.tencentcloudapi.com/`)
// ============================================================================

fn dnspod_v3_call(
    creds: &DnsCreds,
    action: &str,
    payload_val: JsonValue,
    allow_no_data: bool,
    transport: &dyn HttpTransport,
) -> Result<JsonValue, String> {
    let payload = payload_val.to_json_string();
    let ts = realtime_sec();
    let (_sig, auth) = sign_tc3_request(
        &creds.api_id,
        &creds.api_secret,
        DNSPOD_V3_SERVICE,
        DNSPOD_V3_HOST,
        action,
        &payload,
        ts,
    );

    let req = HttpRequest {
        method: "POST".to_string(),
        url: DNSPOD_V3_ENDPOINT.to_string(),
        headers: vec![
            ("Authorization".to_string(), auth),
            (
                "Content-Type".to_string(),
                "application/json; charset=utf-8".to_string(),
            ),
            ("Host".to_string(), DNSPOD_V3_HOST.to_string()),
            ("X-TC-Action".to_string(), action.to_string()),
            ("X-TC-Version".to_string(), DNSPOD_V3_VERSION.to_string()),
            ("X-TC-Timestamp".to_string(), ts.to_string()),
        ],
        body: Some(payload),
    };

    let resp = transport.send(&req)?;
    let parsed = JsonValue::parse(&resp.body)
        .map_err(|e| format!("DNSPod-v3 {action} invalid JSON (HTTP {}): {e}", resp.status))?;

    let inner = parsed
        .get("Response")
        .ok_or_else(|| format!("DNSPod-v3 {action} missing Response object"))?;
    if let Some(err) = inner.get("Error") {
        let code = err.get_str("Code").unwrap_or("UnknownError");
        if allow_no_data && code == "ResourceNotFound.NoDataOfRecord" {
            return Ok(parsed);
        }
        let msg = err.get_str("Message").unwrap_or("unknown error");
        return Err(format!("DNSPod-v3 {action} error [{code}]: {msg}"));
    }
    if !(200..300).contains(&resp.status) {
        return Err(format!("DNSPod-v3 {action} HTTP {}", resp.status));
    }
    Ok(parsed)
}

fn dnspod_v3_list_records(
    creds: &DnsCreds,
    zone: &str,
    rr: &str,
    rtype: &str,
    transport: &dyn HttpTransport,
) -> Result<Vec<DnsRecordRow>, String> {
    let payload = JsonValue::Object(vec![
        ("Domain".to_string(), JsonValue::Str(zone.to_string())),
        ("Subdomain".to_string(), JsonValue::Str(rr.to_string())),
        ("RecordType".to_string(), JsonValue::Str(rtype.to_string())),
        ("Limit".to_string(), JsonValue::Uint(100)),
    ]);
    let json = dnspod_v3_call(creds, "DescribeRecordList", payload, true, transport)?;
    let mut out = Vec::new();
    if let Some(recs) = json
        .get("Response")
        .and_then(|r| r.get_array("RecordList"))
    {
        for rec in recs {
            let name = rec.get_str("Name").unwrap_or("");
            let rt = rec.get_str("Type").unwrap_or("");
            if name.eq_ignore_ascii_case(rr) && rt.eq_ignore_ascii_case(rtype) {
                let id = json_id_as_string(rec.get("RecordId")).unwrap_or_default();
                let value = rec.get_str("Value").unwrap_or("").to_string();
                if !id.is_empty() {
                    out.push(DnsRecordRow { id, value });
                }
            }
        }
    }
    Ok(out)
}

fn dnspod_v3_upsert_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let existing = dnspod_v3_list_records(creds, &zone, &rr, "TXT", transport)?;
    if existing.iter().any(|r| r.value == value) {
        return Ok(());
    }
    if !is_acme_challenge_fqdn(fqdn) {
        if let Some(first) = existing.first() {
            let rec_id = first
                .id
                .parse::<u64>()
                .map_err(|_| format!("invalid DNSPod-v3 RecordId '{}'", first.id))?;
            let payload = JsonValue::Object(vec![
                ("Domain".to_string(), JsonValue::Str(zone)),
                ("RecordId".to_string(), JsonValue::Uint(rec_id)),
                ("SubDomain".to_string(), JsonValue::Str(rr)),
                ("RecordType".to_string(), JsonValue::Str("TXT".to_string())),
                ("RecordLine".to_string(), JsonValue::Str("默认".to_string())),
                ("Value".to_string(), JsonValue::Str(value.to_string())),
                ("TTL".to_string(), JsonValue::Uint(600)),
            ]);
            dnspod_v3_call(creds, "ModifyRecord", payload, false, transport)?;
            return Ok(());
        }
    }
    let payload = JsonValue::Object(vec![
        ("Domain".to_string(), JsonValue::Str(zone)),
        ("SubDomain".to_string(), JsonValue::Str(rr)),
        ("RecordType".to_string(), JsonValue::Str("TXT".to_string())),
        ("RecordLine".to_string(), JsonValue::Str("默认".to_string())),
        ("Value".to_string(), JsonValue::Str(value.to_string())),
        ("TTL".to_string(), JsonValue::Uint(600)),
    ]);
    dnspod_v3_call(creds, "CreateRecord", payload, false, transport)?;
    Ok(())
}

fn dnspod_v3_delete_txt(
    creds: &DnsCreds,
    fqdn: &str,
    value: &str,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let existing = dnspod_v3_list_records(creds, &zone, &rr, "TXT", transport)?;
    for rec in existing {
        if rec.value == value {
            let rec_id = rec
                .id
                .parse::<u64>()
                .map_err(|_| format!("invalid DNSPod-v3 RecordId '{}'", rec.id))?;
            let payload = JsonValue::Object(vec![
                ("Domain".to_string(), JsonValue::Str(zone.clone())),
                ("RecordId".to_string(), JsonValue::Uint(rec_id)),
            ]);
            dnspod_v3_call(creds, "DeleteRecord", payload, false, transport)?;
        }
    }
    Ok(())
}

fn dnspod_v3_upsert_srv(
    creds: &DnsCreds,
    fqdn: &str,
    target: &str,
    port: u16,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    let (zone, rr) = split_fqdn_zone(fqdn, &creds.zone)?;
    let srv_val = format!("0 5 {port} {target}.");
    let existing = dnspod_v3_list_records(creds, &zone, &rr, "SRV", transport)?;
    if let Some(first) = existing.first() {
        if first.value == srv_val {
            return Ok(());
        }
        let rec_id = first
            .id
            .parse::<u64>()
            .map_err(|_| format!("invalid DNSPod-v3 RecordId '{}'", first.id))?;
        let payload = JsonValue::Object(vec![
            ("Domain".to_string(), JsonValue::Str(zone)),
            ("RecordId".to_string(), JsonValue::Uint(rec_id)),
            ("SubDomain".to_string(), JsonValue::Str(rr)),
            ("RecordType".to_string(), JsonValue::Str("SRV".to_string())),
            ("RecordLine".to_string(), JsonValue::Str("默认".to_string())),
            ("Value".to_string(), JsonValue::Str(srv_val)),
            ("TTL".to_string(), JsonValue::Uint(600)),
        ]);
        dnspod_v3_call(creds, "ModifyRecord", payload, false, transport)?;
    } else {
        let payload = JsonValue::Object(vec![
            ("Domain".to_string(), JsonValue::Str(zone)),
            ("SubDomain".to_string(), JsonValue::Str(rr)),
            ("RecordType".to_string(), JsonValue::Str("SRV".to_string())),
            ("RecordLine".to_string(), JsonValue::Str("默认".to_string())),
            ("Value".to_string(), JsonValue::Str(srv_val)),
            ("TTL".to_string(), JsonValue::Uint(600)),
        ]);
        dnspod_v3_call(creds, "CreateRecord", payload, false, transport)?;
    }
    Ok(())
}

fn dnspod_v3_test(creds: &DnsCreds, transport: &dyn HttpTransport) -> Result<(), String> {
    if !creds.zone.is_empty() {
        let payload = JsonValue::Object(vec![(
            "Domain".to_string(),
            JsonValue::Str(creds.zone.clone()),
        )]);
        dnspod_v3_call(creds, "DescribeDomain", payload, false, transport)?;
    } else {
        let payload = JsonValue::Object(vec![("Limit".to_string(), JsonValue::Uint(1))]);
        dnspod_v3_call(creds, "DescribeDomainList", payload, false, transport)?;
    }
    Ok(())
}

fn json_id_as_string(v: Option<&JsonValue>) -> Option<String> {
    match v? {
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Uint(n) => Some(n.to_string()),
        JsonValue::Int(n) => Some(n.to_string()),
        _ => None,
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_test_sysroot(tag: &str) -> std::path::PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-gate-dns-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    struct MockTransport {
        requests: RefCell<Vec<HttpRequest>>,
        responses: RefCell<VecDeque<Result<HttpResponse, String>>>,
    }

    impl MockTransport {
        fn new(resps: Vec<HttpResponse>) -> Self {
            Self {
                requests: RefCell::new(Vec::new()),
                responses: RefCell::new(resps.into_iter().map(Ok).collect()),
            }
        }

        fn json_ok(body: &str) -> HttpResponse {
            HttpResponse {
                status: 200,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: body.to_string(),
            }
        }
    }

    impl HttpTransport for MockTransport {
        fn send(&self, req: &HttpRequest) -> Result<HttpResponse, String> {
            self.requests.borrow_mut().push(req.clone());
            self.responses
                .borrow_mut()
                .pop_front()
                .unwrap_or_else(|| Err("unexpected extra HTTP request in mock".to_string()))
        }
    }

    #[test]
    fn ddns_uci_parsing_redaction_and_resolve_all_four_providers() {
        let root = make_test_sysroot("ddns");
        let ddns_cfg = r#"
config ddns 'global'
	option ddns_dateformat '%F %R'

config service 'ali_home'
	option enabled '1'
	option service_name 'alidns.com'
	option domain 'home@example.com'
	option lookup_host 'home.example.com'
	option username 'LTAI_TEST_ID'
	option password 'ALI_SECRET_VALUE'

config service 'cf_v4'
	option enabled '1'
	option service_name 'cloudflare.com-v4'
	option domain 'nas@corp.example.org'
	option username 'Bearer'
	option password 'cf_tok_secret_123'

config service 'dp_v2'
	option service_name 'dnspod.cn'
	option lookup_host 'gw.demo.cn'
	option username '123456'
	option password 'dp2_token_xyz'

config service 'dp_v3'
	option service_name 'dnspod.cn-v3'
	option domain 'vpn.test.com.cn'
	option username 'AKID_TEST'
	option password 'TENCENT_SECRET'

config service 'dp_incomplete'
	option service_name 'tencentcloud'
	option domain 'empty.test.cn'
	option username 'AKID_ONLY'

config service 'unsupported_noip'
	option service_name 'no-ip.com'
	option domain 'skip.ddns.net'
	option username 'u'
	option password 'p'
"#;
        fs::write(root.join("etc/config/ddns"), ddns_cfg).unwrap();

        let list = list_reusable_ddns_sections(Some(&root));
        assert_eq!(list.len(), 5);
        assert_eq!(list[0].section, "ali_home");
        assert_eq!(list[0].provider, "alidns");
        assert_eq!(list[0].domain, "home.example.com");
        assert!(list[0].has_credentials);

        assert_eq!(list[1].section, "cf_v4");
        assert_eq!(list[1].provider, "cloudflare");
        assert_eq!(list[1].domain, "nas.corp.example.org");
        assert!(list[1].has_credentials);

        assert_eq!(list[2].section, "dp_v2");
        assert_eq!(list[2].provider, "dnspod");
        assert_eq!(list[2].domain, "gw.demo.cn");
        assert!(list[2].has_credentials);

        assert_eq!(list[3].section, "dp_v3");
        assert_eq!(list[3].provider, "dnspod_v3");
        assert_eq!(list[3].domain, "vpn.test.com.cn");
        assert!(list[3].has_credentials);

        assert_eq!(list[4].section, "dp_incomplete");
        assert_eq!(list[4].provider, "dnspod_v3");
        assert!(!list[4].has_credentials);

        // Resolve by DDNS section reuse
        let ali = resolve_credentials("alidns", "ali_home", "", "", "", Some(&root)).unwrap();
        assert_eq!(ali.provider, "alidns");
        assert_eq!(ali.api_id, "LTAI_TEST_ID");
        assert_eq!(ali.api_secret, "ALI_SECRET_VALUE");
        assert_eq!(ali.zone, "example.com");
        // Verify Debug formatting redacts api_secret
        assert!(!format!("{ali:?}").contains("ALI_SECRET_VALUE"));

        let cf = resolve_credentials("", "cf_v4", "", "", "", Some(&root)).unwrap();
        assert_eq!(cf.provider, "cloudflare");
        assert_eq!(cf.api_id, "Bearer");
        assert_eq!(cf.api_secret, "cf_tok_secret_123");
        assert_eq!(cf.zone, "corp.example.org");

        // Explicit creds override DDNS section
        let explicit = resolve_credentials(
            "dnspod",
            "dp_v2",
            "99999",
            "override_secret",
            "custom.cn",
            Some(&root),
        )
        .unwrap();
        assert_eq!(explicit.api_id, "99999");
        assert_eq!(explicit.api_secret, "override_secret");
        assert_eq!(explicit.zone, "custom.cn");

        // Provider mismatch rejected
        assert!(resolve_credentials("cloudflare", "ali_home", "", "", "", Some(&root)).is_err());
        // Incomplete DDNS credentials rejected
        assert!(resolve_credentials("dnspod_v3", "dp_incomplete", "", "", "", Some(&root)).is_err());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn crypto_vectors_sha1_hmac_sha1_hmac_sha256_and_rfc3986() {
        // FIPS 180-4 SHA-1 vectors
        assert_eq!(
            hex_encode(&sha1(b"")),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        assert_eq!(
            hex_encode(&sha1(b"abc")),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            hex_encode(&sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );

        // RFC 2202 HMAC-SHA1 vectors (including >64-byte key)
        assert_eq!(
            hex_encode(&hmac_sha1(&[0x0b; 20], b"Hi There")),
            "b617318655057264e28bc0b6fb378c8ef146be00"
        );
        assert_eq!(
            hex_encode(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
        );
        assert_eq!(
            hex_encode(&hmac_sha1(
                &[0xaa; 80],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112"
        );

        // RFC 4231 HMAC-SHA256 vectors (including >64-byte key)
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // RFC 3986 percent encoding & Base64/Base64URL
        assert_eq!(
            percent_encode_rfc3986("a-b_c.d~e f/g+h=i*"),
            "a-b_c.d~e%20f%2Fg%2Bh%3Di%2A"
        );
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64url_encode(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn alidns_hmac_sha1_and_dnspod_v3_tc3_signature_vectors() {
        // Official Aliyun POP API RPC v1.0 documentation signature vector
        let ali_params = [
            ("Format", "XML"),
            ("AccessKeyId", "testid"),
            ("Action", "DescribeRegions"),
            ("SignatureMethod", "HMAC-SHA1"),
            ("Timestamp", "2016-02-23T12:46:24Z"),
            ("SignatureVersion", "1.0"),
            ("SignatureNonce", "3ee8c1b8-83d3-44af-a94f-4e0ad82fd6cf"),
            ("Version", "2014-05-26"),
        ];
        let (ali_sig, full_q) = sign_alidns_rpc("GET", &ali_params, "testsecret");
        assert_eq!(ali_sig, "OLeaidS1JvxuMvnyHOwuJ+uX5qY=");
        assert!(full_q.ends_with("&Signature=OLeaidS1JvxuMvnyHOwuJ%2BuX5qY%3D"));

        // Tencent Cloud DNSPod v3 TC3-HMAC-SHA256 vector (non-AKID test fixture)
        let payload = r#"{"Domain":"example.com","Subdomain":"_acme-challenge","RecordType":"TXT","Limit":100}"#;
        let test_tc3_id = "TEST_TC3_ID_EXAMPLE_VECTOR_000000000";
        let (tc3_sig, tc3_auth) = sign_tc3_request(
            test_tc3_id,
            "Gu5t9xGARNpq86cd98joQYCN3EXAMPLE",
            "dnspod",
            "dnspod.tencentcloudapi.com",
            "DescribeRecordList",
            payload,
            1_700_000_000,
        );
        assert_eq!(
            tc3_sig,
            "64afb5979e124349a6fb3c34f8842f1796123c8c06d9b67465494ec446cb6d10"
        );
        assert_eq!(
            tc3_auth,
            format!(
                "TC3-HMAC-SHA256 Credential={test_tc3_id}/2023-11-14/dnspod/tc3_request, SignedHeaders=content-type;host;x-tc-action, Signature=64afb5979e124349a6fb3c34f8842f1796123c8c06d9b67465494ec446cb6d10"
            )
        );
    }

    #[test]
    fn curl_stdin_config_and_http_response_parser_keep_secrets_in_stdin() {
        let req = HttpRequest {
            method: "POST".to_string(),
            url: "https://api.cloudflare.com/client/v4/zones".to_string(),
            headers: vec![
                ("Authorization".to_string(), "Bearer super\"secret\\tok".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body: Some(r#"{"name":"_acme-challenge.example.com"}"#.to_string()),
        };
        let cfg = build_curl_stdin_config(&req, 20).unwrap();
        assert!(cfg.contains("url = \"https://api.cloudflare.com/client/v4/zones\""));
        assert!(cfg.contains("header = \"Authorization: Bearer super\\\"secret\\\\tok\""));
        assert!(cfg.contains("data-raw = \"{\\\"name\\\":\\\"_acme-challenge.example.com\\\"}\""));
        assert!(cfg.contains("include\n"));

        // Verify 100 Continue + final 201 Created response parsing
        let raw = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 201\r\nReplay-Nonce: nonce-xyz\r\nLocation: https://acme/order/1\r\n\r\n{\"status\":\"pending\"}";
        let resp = parse_curl_http_response(raw).unwrap();
        assert_eq!(resp.status, 201);
        assert_eq!(resp.header("replay-nonce"), Some("nonce-xyz"));
        assert_eq!(resp.header("Location"), Some("https://acme/order/1"));
        assert_eq!(resp.body, r#"{"status":"pending"}"#);
    }

    #[test]
    fn mock_alidns_txt_srv_delete_and_test_flow() {
        let creds = DnsCreds {
            provider: "alidns".to_string(),
            api_id: "AK_ALI".to_string(),
            api_secret: "SEC_ALI".to_string(),
            zone: String::new(),
        };
        let mock = MockTransport::new(vec![
            // 1. upsert TXT: DescribeDomainRecords (empty) -> AddDomainRecord
            MockTransport::json_ok(r#"{"DomainRecords":{"Record":[]}}"#),
            MockTransport::json_ok(r#"{"RecordId":"1001"}"#),
            // 2. delete TXT: DescribeDomainRecords (found) -> DeleteDomainRecord
            MockTransport::json_ok(
                r#"{"DomainRecords":{"Record":[{"RecordId":"1001","RR":"_acme-challenge.app","Type":"TXT","Value":"tok123"}]}}"#,
            ),
            MockTransport::json_ok(r#"{"RecordId":"1001"}"#),
            // 3. upsert SRV: DescribeDomainRecords (existing) -> UpdateDomainRecord
            MockTransport::json_ok(
                r#"{"DomainRecords":{"Record":[{"RecordId":"2002","RR":"_tcp.gate","Type":"SRV","Value":"0 5 1111 1.1.1.1"}]}}"#,
            ),
            MockTransport::json_ok(r#"{"RecordId":"2002"}"#),
            // 4. test_credentials: DescribeDomains
            MockTransport::json_ok(r#"{"TotalCount":1,"Domains":{"Domain":[]}}"#),
        ]);

        upsert_txt_record_with(&creds, "_acme-challenge.app.example.com", "tok123", &mock).unwrap();
        delete_txt_record_with(&creds, "_acme-challenge.app.example.com", "tok123", &mock).unwrap();
        upsert_srv_record_with(&creds, "_tcp.gate.example.com", "2.2.2.2", 45678, &mock).unwrap();
        test_credentials_with(&creds, &mock).unwrap();

        let reqs = mock.requests.borrow();
        assert_eq!(reqs.len(), 7);
        assert!(reqs[1].body.as_deref().unwrap().contains("Action=AddDomainRecord"));
        assert!(reqs[1].body.as_deref().unwrap().contains("Signature="));
        assert!(reqs[3].body.as_deref().unwrap().contains("Action=DeleteDomainRecord"));
        assert!(reqs[5].body.as_deref().unwrap().contains("Action=UpdateDomainRecord"));
        assert!(reqs[5].body.as_deref().unwrap().contains("45678"));
    }

    #[test]
    fn mock_cloudflare_dnspod_v2_and_dnspod_v3_flows() {
        // Cloudflare Bearer flow
        let cf_creds = DnsCreds {
            provider: "cloudflare".to_string(),
            api_id: "Bearer".to_string(),
            api_secret: "cf-token-xyz".to_string(),
            zone: "example.com".to_string(),
        };
        let cf_mock = MockTransport::new(vec![
            MockTransport::json_ok(r#"{"success":true,"result":[{"id":"zone123"}]}"#),
            MockTransport::json_ok(r#"{"success":true,"result":[]}"#),
            MockTransport::json_ok(r#"{"success":true,"result":{"id":"rec1"}}"#),
            // Delete
            MockTransport::json_ok(r#"{"success":true,"result":[{"id":"zone123"}]}"#),
            MockTransport::json_ok(
                r#"{"success":true,"result":[{"id":"rec1","name":"_acme-challenge.example.com","type":"TXT","content":"\"val1\""}]}"#,
            ),
            MockTransport::json_ok(r#"{"success":true,"result":{"id":"rec1"}}"#),
            // SRV
            MockTransport::json_ok(r#"{"success":true,"result":[{"id":"zone123"}]}"#),
            MockTransport::json_ok(r#"{"success":true,"result":[]}"#),
            MockTransport::json_ok(r#"{"success":true,"result":{"id":"srv1"}}"#),
        ]);
        upsert_txt_record_with(&cf_creds, "_acme-challenge.example.com", "val1", &cf_mock).unwrap();
        delete_txt_record_with(&cf_creds, "_acme-challenge.example.com", "val1", &cf_mock).unwrap();
        upsert_srv_record_with(&cf_creds, "_https._tcp.example.com", "1.2.3.4", 18443, &cf_mock)
            .unwrap();
        assert_eq!(cf_mock.requests.borrow()[0].headers[1].1, "Bearer cf-token-xyz");
        assert_eq!(cf_mock.requests.borrow()[5].method, "DELETE");
        assert!(cf_mock.requests.borrow()[8]
            .body
            .as_deref()
            .unwrap()
            .contains(r#""port":18443"#));

        // DNSPod v2 flow (including code=10 empty list handling)
        let dp2_creds = DnsCreds {
            provider: "dnspod".to_string(),
            api_id: "1001".to_string(),
            api_secret: "tok2".to_string(),
            zone: "demo.cn".to_string(),
        };
        let dp2_mock = MockTransport::new(vec![
            MockTransport::json_ok(r#"{"status":{"code":"10","message":"No records"}}"#),
            MockTransport::json_ok(r#"{"status":{"code":"1","message":"OK"},"record":{"id":"55"}}"#),
            MockTransport::json_ok(
                r#"{"status":{"code":"1"},"records":[{"id":"55","name":"_acme-challenge","type":"TXT","value":"abc"}]}"#,
            ),
            MockTransport::json_ok(r#"{"status":{"code":"1"}}"#),
        ]);
        upsert_txt_record_with(&dp2_creds, "_acme-challenge.demo.cn", "abc", &dp2_mock).unwrap();
        delete_txt_record_with(&dp2_creds, "_acme-challenge.demo.cn", "abc", &dp2_mock).unwrap();
        assert!(dp2_mock.requests.borrow()[0]
            .body
            .as_deref()
            .unwrap()
            .contains("login_token=1001%2Ctok2"));

        // DNSPod v3 flow (TC3 headers + ResourceNotFound.NoDataOfRecord)
        let dp3_creds = DnsCreds {
            provider: "dnspod_v3".to_string(),
            api_id: "AKID_3".to_string(),
            api_secret: "KEY_3".to_string(),
            zone: "demo.com.cn".to_string(),
        };
        let dp3_mock = MockTransport::new(vec![
            MockTransport::json_ok(
                r#"{"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord","Message":"empty"}}}"#,
            ),
            MockTransport::json_ok(r#"{"Response":{"RecordId":777}}"#),
            MockTransport::json_ok(
                r#"{"Response":{"RecordList":[{"RecordId":777,"Name":"_acme-challenge","Type":"TXT","Value":"v3tok"}]}}"#,
            ),
            MockTransport::json_ok(r#"{"Response":{"RequestId":"r1"}}"#),
        ]);
        upsert_txt_record_with(&dp3_creds, "_acme-challenge.demo.com.cn", "v3tok", &dp3_mock)
            .unwrap();
        delete_txt_record_with(&dp3_creds, "_acme-challenge.demo.com.cn", "v3tok", &dp3_mock)
            .unwrap();
        assert!(dp3_mock.requests.borrow()[0]
            .headers
            .iter()
            .any(|(k, v)| k == "Authorization" && v.starts_with("TC3-HMAC-SHA256 ")));
        assert!(dp3_mock.requests.borrow()[3]
            .body
            .as_deref()
            .unwrap()
            .contains(r#""RecordId":777"#));
    }

    #[test]
    fn utc_date_roundtrip_and_two_level_zone_splitting() {
        assert_eq!(unix_to_utc_ymd_hms(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(unix_to_utc_ymd_hms(951_782_400), (2000, 2, 29, 0, 0, 0));
        assert_eq!(
            utc_ymd_hms_to_unix(2027, 3, 31, 5, 34, 44).map(unix_to_utc_ymd_hms),
            Some((2027, 3, 31, 5, 34, 44))
        );

        assert_eq!(
            split_fqdn_zone("_acme-challenge.nas.example.com.cn", "").unwrap(),
            ("example.com.cn".to_string(), "_acme-challenge.nas".to_string())
        );
        assert_eq!(
            split_fqdn_zone("_acme-challenge.example.com", "").unwrap(),
            ("example.com".to_string(), "_acme-challenge".to_string())
        );
        assert_eq!(
            split_fqdn_zone("example.com", "example.com").unwrap(),
            ("example.com".to_string(), "@".to_string())
        );
    }

    #[test]
    fn cloudflare_email_key_auth_and_provider_error_handling() {
        let cf_legacy = DnsCreds {
            provider: "cloudflare".to_string(),
            api_id: "admin@example.com".to_string(),
            api_secret: "global_api_key_xyz".to_string(),
            zone: String::new(),
        };
        let mock = MockTransport::new(vec![
            MockTransport::json_ok(r#"{"success":true,"result":[{"id":"z1"}]}"#),
        ]);
        test_credentials_with(&cf_legacy, &mock).unwrap();
        let req = &mock.requests.borrow()[0];
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "X-Auth-Email" && v == "admin@example.com"));
        assert!(req
            .headers
            .iter()
            .any(|(k, v)| k == "X-Auth-Key" && v == "global_api_key_xyz"));

        // AliDNS API error surfaced clearly
        let ali = DnsCreds {
            provider: "alidns".to_string(),
            api_id: "bad".to_string(),
            api_secret: "bad".to_string(),
            zone: String::new(),
        };
        let err_mock = MockTransport::new(vec![HttpResponse {
            status: 400,
            headers: vec![],
            body: r#"{"Code":"SignatureDoesNotMatch","Message":"bad sig"}"#.to_string(),
        }]);
        let err = test_credentials_with(&ali, &err_mock).unwrap_err();
        assert!(err.contains("SignatureDoesNotMatch"));

        // DNSPod v2 & v3 SRV + test_credentials
        let dp2 = DnsCreds {
            provider: "dnspod".to_string(),
            api_id: "123".to_string(),
            api_secret: "tok".to_string(),
            zone: "demo.cn".to_string(),
        };
        let dp2_mock = MockTransport::new(vec![
            MockTransport::json_ok(r#"{"status":{"code":"10"}}"#),
            MockTransport::json_ok(r#"{"status":{"code":"1"},"record":{"id":"9"}}"#),
            MockTransport::json_ok(r#"{"status":{"code":"1"},"info":{"user":{"email":"a@b"}}}"#),
        ]);
        upsert_srv_record_with(&dp2, "_tcp.nat.demo.cn", "1.2.3.4", 12345, &dp2_mock).unwrap();
        test_credentials_with(&dp2, &dp2_mock).unwrap();
        assert!(dp2_mock.requests.borrow()[1]
            .body
            .as_deref()
            .unwrap()
            .contains("12345"));

        let dp3 = DnsCreds {
            provider: "dnspod_v3".to_string(),
            api_id: "AK3".to_string(),
            api_secret: "SK3".to_string(),
            zone: "demo.cn".to_string(),
        };
        let dp3_mock = MockTransport::new(vec![
            MockTransport::json_ok(
                r#"{"Response":{"Error":{"Code":"ResourceNotFound.NoDataOfRecord","Message":"none"}}}"#,
            ),
            MockTransport::json_ok(r#"{"Response":{"RecordId":42}}"#),
            MockTransport::json_ok(r#"{"Response":{"DomainInfo":{"Domain":"demo.cn"}}}"#),
        ]);
        upsert_srv_record_with(&dp3, "_tcp.nat.demo.cn", "1.2.3.4", 54321, &dp3_mock).unwrap();
        test_credentials_with(&dp3, &dp3_mock).unwrap();
        assert!(dp3_mock.requests.borrow()[1]
            .body
            .as_deref()
            .unwrap()
            .contains("54321"));
    }

    #[test]
    fn curl_transport_loopback_passes_headers_and_body_via_stdin_config() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nReplay-Nonce: test-nonce-42\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}";
            let _ = stream.write_all(resp.as_bytes());
            req_text
        });

        let req = HttpRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/acme/test?x=1"),
            headers: vec![
                ("Authorization".to_string(), "Bearer stdin_only_secret".to_string()),
                ("Content-Type".to_string(), "application/json".to_string()),
            ],
            body: Some(r#"{"hello":"world@1"}"#.to_string()),
        };
        let resp = CurlTransport::new(5).send(&req).unwrap();
        let received = handle.join().unwrap();

        assert_eq!(resp.status, 200);
        assert_eq!(resp.header("Replay-Nonce"), Some("test-nonce-42"));
        assert_eq!(resp.body, r#"{"ok":true}"#);
        assert!(received.contains("POST /acme/test?x=1 "));
        assert!(received.contains("Authorization: Bearer stdin_only_secret"));
        assert!(received.contains(r#"{"hello":"world@1"}"#));
    }

    #[test]
    fn curl_transport_globoff_preserves_braces_in_url_without_globbing() {
        use std::io::Read;
        use std::net::TcpListener;
        use std::thread;

        let req_check = HttpRequest {
            method: "GET".to_string(),
            url: "https://hook.example.com/notify?meta={raw}".to_string(),
            headers: vec![],
            body: None,
        };
        let cfg = build_curl_stdin_config(&req_check, 10).unwrap();
        assert!(cfg.contains("globoff\n"));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
            let mut buf = [0u8; 2048];
            let n = stream.read(&mut buf).unwrap();
            let req_text = String::from_utf8_lossy(&buf[..n]).into_owned();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            let _ = stream.write_all(resp.as_bytes());
            req_text
        });

        let req = HttpRequest {
            method: "POST".to_string(),
            url: format!("http://{addr}/hook?k={{literal}}&a=[1]"),
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: Some("{}".to_string()),
        };
        let resp = CurlTransport::new(5).send(&req).unwrap();
        let received = handle.join().unwrap();
        assert_eq!(resp.status, 200);
        assert!(received.contains("POST /hook?k={literal}&a=[1] "));
    }

    #[test]
    fn run_child_with_stdin_reaps_child_on_broken_pipe_error() {
        // Child exits immediately before consuming 256 KB stdin -> triggers EPIPE on write_all;
        // ChildReaper must still reap child synchronously so no zombie leaks!
        let big_payload = vec![b'x'; 256 * 1024];
        let res = run_child_with_stdin("/bin/sh", &["-c", "exit 0"], &big_payload);
        assert!(res.is_err(), "expected broken pipe write error");
    }
}
