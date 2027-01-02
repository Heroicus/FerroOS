// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 8: Behavior Control (`GET/POST /api/clients/behavior-filter`).
//!
//! Real OpenWrt `dnsmasq` + `nftables` + `uci` enforcement with zero shell interpolation:
//! 1. **URL / Domain Filter (`url_filter`)**:
//!    - Strict RFC 1035/1123 domain sanitization (strips `http(s)://`, optional `:port`,
//!      leading `*.`, and URL path; rejects control chars, shell/config metacharacters,
//!      bare IPv4/IPv6 literals, invalid labels, and >128 domains).
//!    - Blacklist mode emits `address=/<domain>/0.0.0.0` + `address=/<domain>/::`.
//!    - Whitelist mode emits safe local/NTP/OTA exemptions + `server=/<domain>/#`
//!      allowlist rules + catch-all `address=/#/0.0.0.0` & `address=/#/::`.
//!    - Written atomically to both `/etc/dnsmasq.d/90-ferro-url-filter.conf` (boot
//!      persistence) and `/tmp/dnsmasq.d/90-ferro-url-filter.conf` (runtime) and applied
//!      via `dnsmasq` reload/restart.
//! 2. **MAC Access Control (`mac_filter`)**:
//!    - Normalized uppercase `AA:BB:CC:DD:EE:FF` unicast MACs (max 128).
//!    - Enforced strictly in `table inet ferro_behavior_filter` -> `chain forward`
//!      (`priority filter - 5`, before `fw4` flowtable admission), scoped to
//!      `iifname "br-lan"`. NEVER hooks `input` or `output` so router management
//!      (WebUI/SSH/DHCP/DNS) can NEVER be locked out.
//! 3. **IP 5-Tuple Filter (`tuple_rules`)**:
//!    - Up to 64 rules (`src_ip`, `dst_ip`, `proto`, `dst_port`, `action`), rendered
//!      into `table inet ferro_behavior_filter` -> `chain forward`.
//!    - Pre-checked with `nft -c -f` before atomic commit to
//!      `/usr/share/nftables.d/ruleset-post/96-ferro-behavior-filter.nft` (top-level
//!      `fw4` `ruleset-post` include, avoiding `/etc/nftables.d/*.nft` which `fw4`
//!      includes INSIDE `table inet fw4 { ... }` and would reject a nested `table`!).
//! 4. **Max Online Client Limit (`client_limit`)**:
//!    - `1..=254` clients; cleanly updates `/etc/config/dhcp` `lan.limit` via lossless
//!      `UciDoc` clamped to `1..=(254 - start).max(1)`, preserving and restoring the
//!      previous `lan.limit` when disabled, then reloads `dnsmasq`.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::Mutex;

use ferro_common::net::parse_mac_colon as parse_mac_str;
use ferro_sys::json::JsonWriter;

use crate::crypto::random_hex_token;
use crate::domains_net::{build_read_receipt, build_write_receipt, write_board_header};
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::json::{
    extract_json_bool_flex, extract_json_i64_flex, extract_json_string_array,
    extract_json_value_raw, find_json_array_body, find_json_object_raw, split_json_array_objects,
};
use crate::infra::sys::{has_control_chars, write_file_atomic};
use crate::infra::uci::{is_uci_truthy, UciDoc, UciDocSection};
use crate::live_hw::run_cmd_capture_timeout;
use crate::mwan_isp::{ensure_dnsmasq_conf_dir, restart_dnsmasq_live};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const BEHAVIOR_UCI_REL_PATH: &str = "/etc/config/ferro_behavior_filter";
pub const DHCP_UCI_REL_PATH: &str = "/etc/config/dhcp";
pub const NETWORK_UCI_REL_PATH: &str = "/etc/config/network";
pub const OTA_UCI_REL_PATH: &str = "/etc/config/zte_ota";
/// Canonical persistent dnsmasq drop-in path (always mounted by `dnsmasq.init` inside
/// `procd-ujail`, matching `ikuai_ctrl.rs` and `mwan_isp.rs` without double-loading).
pub const URL_DNSMASQ_ETC_REL_PATH: &str = "/etc/dnsmasq.d/90-ferro-url-filter.conf";
/// Legacy `/tmp/dnsmasq.d/` path cleaned up automatically so `dnsmasq.init` never loads
/// duplicate rules from both `/etc/dnsmasq.d` and `/tmp/dnsmasq.d`.
pub const LEGACY_URL_DNSMASQ_TMP_REL_PATH: &str = "/tmp/dnsmasq.d/90-ferro-url-filter.conf";
/// Standalone `table inet ferro_behavior_filter` MUST live in `fw4`'s `ruleset-post`
/// directory (included at top-level AFTER `table inet fw4 { ... }`), NEVER in
/// `/etc/nftables.d/*.nft` (which OpenWrt `fw4` includes INSIDE `table inet fw4 { ... }`,
/// causing `nft` to fail `fw4 reload` with `Error: syntax error, unexpected table`).
pub const BEHAVIOR_NFT_REL_PATH: &str =
    "/usr/share/nftables.d/ruleset-post/96-ferro-behavior-filter.nft";
const LEGACY_FW4_INNER_NFT_REL_PATH: &str = "/etc/nftables.d/96-ferro-behavior-filter.nft";

pub const MAX_URL_DOMAINS: usize = 128;
pub const MAX_MAC_ENTRIES: usize = 128;
pub const MAX_TUPLE_RULES: usize = 64;
pub const MAX_CLIENT_LIMIT: u32 = 254;
const DEFAULT_DHCP_START: u32 = 100;
const DEFAULT_DHCP_LIMIT: u32 = 150;

/// Local management suffixes always exempted from URL whitelist sinkhole (resolved locally).
const WHITELIST_LOCAL_EXEMPTIONS: &[&str] = &["lan", "local", "localhost"];

/// Upstream NTP & FerroOS signed OTA domains (`zte-ota/src/config.rs`) always exempted in
/// URL whitelist mode so clock sync and firmware OTA keep functioning under strict allowlists.
const WHITELIST_UPSTREAM_EXEMPTIONS: &[&str] = &[
    "ntp.aliyun.com",
    "ntp.tencent.com",
    "cn.pool.ntp.org",
    "pool.ntp.org",
    "time.cloudflare.com",
    "time.apple.com",
    "ota.heroicus.cn",
    "heroicus.github.io",
    "raw.githubusercontent.com",
    "cdn.jsdelivr.net",
    "gh-proxy.com",
    "v6.gh-proxy.com",
    "hk.gh-proxy.com",
    "downloads.openwrt.org",
];

static BEHAVIOR_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UrlFilterConfig {
    pub enabled: bool,
    pub mode: String, // "blacklist" | "whitelist"
    pub domains: Vec<String>,
}

impl Default for UrlFilterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "blacklist".to_string(),
            domains: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MacFilterConfig {
    pub enabled: bool,
    pub mode: String, // "blacklist" | "whitelist"
    pub macs: Vec<String>,
}

impl Default for MacFilterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: "blacklist".to_string(),
            macs: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TupleRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub src_ip: String,   // "" or canonical IPv4/IPv6/CIDR
    pub dst_ip: String,   // "" or canonical IPv4/IPv6/CIDR
    pub proto: String,    // "any" | "tcp" | "udp" | "icmp"
    pub dst_port: String, // "" or "80" or "8000-8080"
    pub action: String,   // "drop" | "accept"
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientLimitConfig {
    pub enabled: bool,
    pub max_clients: u32,
    pub orig_dhcp_limit: Option<u32>,
}

impl Default for ClientLimitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_clients: DEFAULT_DHCP_LIMIT,
            orig_dhcp_limit: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BehaviorFilterConfig {
    pub url_filter: UrlFilterConfig,
    pub mac_filter: MacFilterConfig,
    pub tuple_rules: Vec<TupleRule>,
    pub client_limit: ClientLimitConfig,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IpFamily {
    V4,
    V6,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedIpCidr {
    family: IpFamily,
    canonical: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ParsedPort {
    Single(u16),
    Range(u16, u16),
}

impl ParsedPort {
    fn to_nft(self) -> String {
        match self {
            Self::Single(p) => p.to_string(),
            Self::Range(lo, hi) => format!("{lo}-{hi}"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DhcpLanPool {
    start: u32,
    limit: u32,
}

// ============================================================================
// Strict Sanitization & Validation (Zero Shell / Config / nftables Injection)
// ============================================================================

/// Strictly sanitize and validate a domain or URL entry into a canonical lowercase
/// RFC 1035/1123 domain name suitable for dnsmasq `address=` / `server=` directives.
///
/// Accepts:
/// - `example.com`, `Sub.Example.COM.`, `*.ads.example.com`
/// - `http://example.com/path?x=1`, `https://www.example.com:8443/foo/bar`
///
/// Rejects:
/// - Control chars, newlines, NUL, whitespace, shell/dnsmasq metacharacters
///   (`;`, `|`, `` ` ``, `$`, `'`, `"`, `\`, `<`, `>`, `{`, `}`, `@`, `#` in host)
/// - Unsupported schemes (e.g. `ftp://`, `javascript://`, `file://`)
/// - Bare IPv4 / IPv6 literals, path traversal (`..`), empty/overlong labels,
///   leading/trailing hyphens, numeric-only TLDs, or single-label hostnames.
pub fn sanitize_domain(raw: &str) -> Result<String, String> {
    if has_control_chars(raw) {
        return Err("域名包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("域名不能为空".to_string());
    }
    if trimmed.len() > 512 {
        return Err("URL 或域名过长".to_string());
    }
    // Reject shell/config/newline injection metacharacters anywhere in the raw input.
    if trimmed.bytes().any(|b| {
        b.is_ascii_whitespace()
            || matches!(
                b,
                b';' | b'|'
                    | b'`'
                    | b'$'
                    | b'\''
                    | b'"'
                    | b'\\'
                    | b'<'
                    | b'>'
                    | b'{'
                    | b'}'
                    | b'@'
                    | b'['
                    | b']'
            )
    }) {
        return Err(format!("域名包含非法字符: {trimmed}"));
    }
    if trimmed.contains("..") {
        return Err(format!("域名包含非法连续点号: {trimmed}"));
    }

    // Strip optional http:// or https:// scheme (reject any other scheme).
    let after_scheme = if let Some(idx) = trimmed.find("://") {
        let scheme = &trimmed[..idx];
        if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
            return Err(format!("仅支持 http/https 或纯域名: {trimmed}"));
        }
        &trimmed[idx + 3..]
    } else {
        trimmed
    };

    // Strip path / query / fragment cleanly.
    let authority = after_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    if authority.is_empty() {
        return Err(format!("无效域名: {trimmed}"));
    }

    // Strip optional :port (must be valid numeric TCP/UDP port 1..=65535).
    let host_raw = if let Some((h, port_s)) = authority.split_once(':') {
        if port_s.is_empty() || !port_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("URL 端口无效: {trimmed}"));
        }
        let port = port_s
            .parse::<u16>()
            .map_err(|_| format!("URL 端口超出范围: {trimmed}"))?;
        if port == 0 {
            return Err(format!("URL 端口不能为 0: {trimmed}"));
        }
        h
    } else {
        authority
    };

    // Strip optional leading wildcard `*.` and trailing root dot `.`.
    let host_unwild = host_raw.strip_prefix("*.").unwrap_or(host_raw);
    let host = host_unwild.strip_suffix('.').unwrap_or(host_unwild);

    let lower = host.to_ascii_lowercase();
    if lower.len() < 3 || lower.len() > 253 {
        return Err(format!("域名长度无效（需 3-253 字符）: {trimmed}"));
    }
    if lower.starts_with('.') || lower.ends_with('.') || !lower.contains('.') || lower.contains("..")
    {
        return Err(format!("无效域名格式: {trimmed}"));
    }
    // Reject bare IPv4/IPv6 addresses.
    if lower.parse::<IpAddr>().is_ok() {
        return Err(format!("域名过滤不接受纯 IP 地址: {trimmed}"));
    }

    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(format!("域名至少需要二级标签: {trimmed}"));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return Err(format!("域名标签长度无效: {trimmed}"));
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return Err(format!("域名标签首尾不能为连字符: {trimmed}"));
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
        {
            return Err(format!("域名仅允许字母、数字、连字符和点号: {trimmed}"));
        }
    }
    // TLD must be >= 2 chars and contain at least one ASCII letter (rejects numeric TLDs like 1.2.3.4).
    let tld = labels[labels.len() - 1];
    if tld.len() < 2 || !tld.bytes().any(|b| b.is_ascii_lowercase()) {
        return Err(format!("无效顶级域名: {trimmed}"));
    }

    Ok(lower)
}

/// Normalize and strictly validate a unicast Ethernet MAC address to uppercase `AA:BB:CC:DD:EE:FF`.
/// Accepts consistent `:` or `-` separators (rejects mixed separators, all-zero, broadcast,
/// and multicast MACs).
pub fn normalize_mac(raw: &str) -> Result<String, String> {
    if has_control_chars(raw) {
        return Err("MAC 地址包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    let canonical_colon = if trimmed.len() == 17
        && trimmed
            .as_bytes()
            .iter()
            .enumerate()
            .all(|(i, &b)| if i % 3 == 2 { b == b'-' } else { b.is_ascii_hexdigit() })
    {
        trimmed.replace('-', ":")
    } else {
        trimmed.to_string()
    };
    let Some(bytes) = parse_mac_str(&canonical_colon) else {
        return Err(format!("无效 MAC 地址: {trimmed}"));
    };
    if bytes == [0u8; 6] || bytes == [0xff; 6] {
        return Err(format!("不允许全零或广播 MAC: {trimmed}"));
    }
    if (bytes[0] & 0x01) != 0 {
        return Err(format!("不允许组播 MAC 地址: {trimmed}"));
    }
    Ok(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

fn validate_filter_mode(raw: &str, field: &str) -> Result<String, String> {
    let m = raw.trim().to_ascii_lowercase();
    match m.as_str() {
        "blacklist" | "whitelist" => Ok(m),
        _ => Err(format!("{field} 模式仅支持 blacklist 或 whitelist")),
    }
}

fn parse_ip_or_cidr(raw: &str, field: &str) -> Result<Option<ParsedIpCidr>, String> {
    if has_control_chars(raw) {
        return Err(format!("{field} 包含非法控制字符"));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some((ip_s, pfx_s)) = trimmed.split_once('/') {
        if pfx_s.is_empty() || !pfx_s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{field} CIDR 前缀无效: {trimmed}"));
        }
        let pfx = pfx_s
            .parse::<u8>()
            .map_err(|_| format!("{field} CIDR 前缀无效: {trimmed}"))?;
        if let Ok(v4) = ip_s.parse::<Ipv4Addr>() {
            if pfx > 32 {
                return Err(format!("{field} IPv4 前缀须在 0-32 之间: {trimmed}"));
            }
            return Ok(Some(ParsedIpCidr {
                family: IpFamily::V4,
                canonical: format!("{v4}/{pfx}"),
            }));
        }
        if let Ok(v6) = ip_s.parse::<Ipv6Addr>() {
            if pfx > 128 {
                return Err(format!("{field} IPv6 前缀须在 0-128 之间: {trimmed}"));
            }
            return Ok(Some(ParsedIpCidr {
                family: IpFamily::V6,
                canonical: format!("{v6}/{pfx}"),
            }));
        }
        return Err(format!("{field} IP/CIDR 格式无效: {trimmed}"));
    }

    if let Ok(v4) = trimmed.parse::<Ipv4Addr>() {
        Ok(Some(ParsedIpCidr {
            family: IpFamily::V4,
            canonical: v4.to_string(),
        }))
    } else if let Ok(v6) = trimmed.parse::<Ipv6Addr>() {
        Ok(Some(ParsedIpCidr {
            family: IpFamily::V6,
            canonical: v6.to_string(),
        }))
    } else {
        Err(format!("{field} IP 地址无效: {trimmed}"))
    }
}

fn parse_dst_port(raw: &str) -> Result<Option<ParsedPort>, String> {
    if has_control_chars(raw) {
        return Err("目的端口包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if let Some((lo_s, hi_s)) = trimmed.split_once('-') {
        if lo_s.is_empty()
            || hi_s.is_empty()
            || !lo_s.bytes().all(|b| b.is_ascii_digit())
            || !hi_s.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(format!("端口范围格式无效: {trimmed}"));
        }
        let lo = lo_s
            .parse::<u16>()
            .map_err(|_| format!("起始端口超出 1-65535: {trimmed}"))?;
        let hi = hi_s
            .parse::<u16>()
            .map_err(|_| format!("结束端口超出 1-65535: {trimmed}"))?;
        if lo == 0 || hi == 0 || lo >= hi {
            return Err(format!("端口范围须满足 1 <= 起始 < 结束 <= 65535: {trimmed}"));
        }
        Ok(Some(ParsedPort::Range(lo, hi)))
    } else {
        if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("端口格式无效（仅支持单端口或 start-end）: {trimmed}"));
        }
        let p = trimmed
            .parse::<u16>()
            .map_err(|_| format!("端口超出 1-65535: {trimmed}"))?;
        if p == 0 {
            return Err("端口不能为 0".to_string());
        }
        Ok(Some(ParsedPort::Single(p)))
    }
}

fn is_valid_rule_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn uci_section_name_for_rule(id: &str, idx: usize) -> String {
    let mut s: String = id
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b == b'_' {
                b as char
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || !s.as_bytes()[0].is_ascii_alphabetic() {
        s = format!("rule_{idx}_{s}");
    }
    s.truncate(48);
    s
}

fn sanitize_rule_name(raw: &str) -> Result<String, String> {
    if has_control_chars(raw) {
        return Err("规则名称包含非法控制字符".to_string());
    }
    let trimmed = raw.trim();
    if trimmed.len() > 64 {
        return Err("规则名称不能超过 64 字节".to_string());
    }
    Ok(trimmed.to_string())
}

fn validate_tuple_rule(
    raw_id: Option<String>,
    raw_name: String,
    enabled: bool,
    raw_src: String,
    raw_dst: String,
    raw_proto: String,
    raw_port: String,
    raw_action: String,
) -> Result<TupleRule, String> {
    let id = match raw_id {
        Some(s) if !s.trim().is_empty() => {
            let t = s.trim().to_string();
            if !is_valid_rule_id(&t) {
                return Err(format!("无效规则 ID: {t}"));
            }
            t
        }
        _ => format!("tr_{}", &random_hex_token()[..8]),
    };
    let name = sanitize_rule_name(&raw_name)?;
    let src = parse_ip_or_cidr(&raw_src, "源 IP")?;
    let dst = parse_ip_or_cidr(&raw_dst, "目的 IP")?;
    if let (Some(ref s), Some(ref d)) = (&src, &dst) {
        if s.family != d.family {
            return Err("源 IP 与目的 IP 地址族不一致（不能混用 IPv4 与 IPv6）".to_string());
        }
    }
    let proto = raw_proto.trim().to_ascii_lowercase();
    let proto = if proto.is_empty() {
        "any".to_string()
    } else if matches!(proto.as_str(), "any" | "tcp" | "udp" | "icmp") {
        proto
    } else {
        return Err(format!("协议仅支持 any/tcp/udp/icmp: {raw_proto}"));
    };
    let port = parse_dst_port(&raw_port)?;
    if port.is_some() && proto == "icmp" {
        return Err("ICMP 协议不支持指定目的端口".to_string());
    }
    let action = raw_action.trim().to_ascii_lowercase();
    if !matches!(action.as_str(), "drop" | "accept") {
        return Err(format!("规则动作仅支持 drop 或 accept: {raw_action}"));
    }
    if src.is_none() && dst.is_none() && proto == "any" && port.is_none() {
        return Err("至少需指定源 IP、目的 IP、协议或目的端口之一".to_string());
    }

    Ok(TupleRule {
        id,
        name,
        enabled,
        src_ip: src.map(|x| x.canonical).unwrap_or_default(),
        dst_ip: dst.map(|x| x.canonical).unwrap_or_default(),
        proto,
        dst_port: port.map(|p| p.to_nft()).unwrap_or_default(),
        action,
    })
}

/// Compute safe clamped DHCP `lan.limit` respecting `start` and `<= 254 - start`.
/// Returns `(effective_limit, max_available, was_clamped)`.
pub fn compute_dhcp_lan_limit(start: u32, max_clients: u32) -> (u32, u32, bool) {
    let max_available = MAX_CLIENT_LIMIT.saturating_sub(start).max(1);
    let effective = max_clients.clamp(1, max_available);
    (effective, max_available, effective != max_clients)
}

// ============================================================================
// UCI Persistence (`/etc/config/ferro_behavior_filter` & `/etc/config/dhcp`)
// ============================================================================

pub fn load_config(sysroot: Option<&Path>) -> BehaviorFilterConfig {
    let path = resolve_in_sysroot(sysroot, BEHAVIOR_UCI_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BehaviorFilterConfig::default();
    };
    let doc = UciDoc::parse(&raw);
    let mut cfg = BehaviorFilterConfig::default();

    if let Some(sec) = doc
        .find_named("url_filter", "url_filter")
        .or_else(|| doc.first_by_type("url_filter"))
    {
        cfg.url_filter.enabled = is_uci_truthy(sec.get_option("enabled"));
        if let Some(m) = sec.get_option("mode") {
            if let Ok(valid) = validate_filter_mode(m, "url_filter") {
                cfg.url_filter.mode = valid;
            }
        }
        let mut seen = BTreeSet::new();
        for raw_d in sec.get_list("domain") {
            if cfg.url_filter.domains.len() >= MAX_URL_DOMAINS {
                break;
            }
            if let Ok(d) = sanitize_domain(&raw_d) {
                if seen.insert(d.clone()) {
                    cfg.url_filter.domains.push(d);
                }
            }
        }
    }

    if let Some(sec) = doc
        .find_named("mac_filter", "mac_filter")
        .or_else(|| doc.first_by_type("mac_filter"))
    {
        cfg.mac_filter.enabled = is_uci_truthy(sec.get_option("enabled"));
        if let Some(m) = sec.get_option("mode") {
            if let Ok(valid) = validate_filter_mode(m, "mac_filter") {
                cfg.mac_filter.mode = valid;
            }
        }
        let mut seen = BTreeSet::new();
        for raw_m in sec.get_list("mac") {
            if cfg.mac_filter.macs.len() >= MAX_MAC_ENTRIES {
                break;
            }
            if let Ok(mac) = normalize_mac(&raw_m) {
                if seen.insert(mac.clone()) {
                    cfg.mac_filter.macs.push(mac);
                }
            }
        }
    }

    if let Some(sec) = doc
        .find_named("client_limit", "client_limit")
        .or_else(|| doc.first_by_type("client_limit"))
    {
        cfg.client_limit.enabled = is_uci_truthy(sec.get_option("enabled"));
        if let Some(n) = sec.get_option("max_clients").and_then(|s| s.parse::<u32>().ok()) {
            if (1..=MAX_CLIENT_LIMIT).contains(&n) {
                cfg.client_limit.max_clients = n;
            }
        }
        cfg.client_limit.orig_dhcp_limit = sec
            .get_option("orig_dhcp_limit")
            .and_then(|s| s.parse::<u32>().ok())
            .filter(|&n| (1..=MAX_CLIENT_LIMIT).contains(&n));
    }

    let mut seen_ids = BTreeSet::new();
    for sec in &doc.sections {
        if sec.stype != "tuple_rule" || cfg.tuple_rules.len() >= MAX_TUPLE_RULES {
            continue;
        }
        let id = sec
            .get_option("id")
            .map(str::to_string)
            .or_else(|| sec.name.clone());
        let name = sec.get_option("name").unwrap_or("").to_string();
        let enabled = is_uci_truthy(sec.get_option("enabled"));
        let src_ip = sec.get_option("src_ip").unwrap_or("").to_string();
        let dst_ip = sec.get_option("dst_ip").unwrap_or("").to_string();
        let proto = sec.get_option("proto").unwrap_or("any").to_string();
        let dst_port = sec.get_option("dst_port").unwrap_or("").to_string();
        let action = sec.get_option("action").unwrap_or("drop").to_string();
        if let Ok(rule) =
            validate_tuple_rule(id, name, enabled, src_ip, dst_ip, proto, dst_port, action)
        {
            if seen_ids.insert(rule.id.clone()) {
                cfg.tuple_rules.push(rule);
            }
        }
    }

    cfg
}

pub fn save_config(sysroot: Option<&Path>, cfg: &BehaviorFilterConfig) -> Result<(), String> {
    let mut doc = UciDoc::default();

    let mut url_sec = UciDocSection::new_named("url_filter", "url_filter");
    url_sec.set_option("enabled", if cfg.url_filter.enabled { "1" } else { "0" });
    url_sec.set_option("mode", &cfg.url_filter.mode);
    url_sec.set_list("domain", &cfg.url_filter.domains);
    doc.sections.push(url_sec);

    let mut mac_sec = UciDocSection::new_named("mac_filter", "mac_filter");
    mac_sec.set_option("enabled", if cfg.mac_filter.enabled { "1" } else { "0" });
    mac_sec.set_option("mode", &cfg.mac_filter.mode);
    mac_sec.set_list("mac", &cfg.mac_filter.macs);
    doc.sections.push(mac_sec);

    let mut cl_sec = UciDocSection::new_named("client_limit", "client_limit");
    cl_sec.set_option("enabled", if cfg.client_limit.enabled { "1" } else { "0" });
    cl_sec.set_option("max_clients", &cfg.client_limit.max_clients.to_string());
    if let Some(orig) = cfg.client_limit.orig_dhcp_limit {
        cl_sec.set_option("orig_dhcp_limit", &orig.to_string());
    }
    doc.sections.push(cl_sec);

    for (idx, r) in cfg.tuple_rules.iter().enumerate() {
        let sname = uci_section_name_for_rule(&r.id, idx);
        let mut sec = UciDocSection::new_named("tuple_rule", &sname);
        sec.set_option("id", &r.id);
        sec.set_option("name", &r.name);
        sec.set_option("enabled", if r.enabled { "1" } else { "0" });
        sec.set_option("src_ip", &r.src_ip);
        sec.set_option("dst_ip", &r.dst_ip);
        sec.set_option("proto", &r.proto);
        sec.set_option("dst_port", &r.dst_port);
        sec.set_option("action", &r.action);
        doc.sections.push(sec);
    }

    let path = resolve_in_sysroot(sysroot, BEHAVIOR_UCI_REL_PATH);
    write_file_atomic(&path, &doc.render())
        .map_err(|e| format!("写入 {BEHAVIOR_UCI_REL_PATH} 失败: {e}"))
}

fn read_dhcp_lan_pool(sysroot: Option<&Path>) -> DhcpLanPool {
    let path = resolve_in_sysroot(sysroot, DHCP_UCI_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return DhcpLanPool {
            start: DEFAULT_DHCP_START,
            limit: DEFAULT_DHCP_LIMIT,
        };
    };
    let doc = UciDoc::parse(&raw);
    let lan = doc.sections.iter().find(|s| {
        s.stype == "dhcp"
            && (s.name.as_deref() == Some("lan") || s.get_option("interface") == Some("lan"))
    });
    let start = lan
        .and_then(|s| s.get_option("start"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_DHCP_START);
    let limit = lan
        .and_then(|s| s.get_option("limit"))
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_DHCP_LIMIT);
    DhcpLanPool { start, limit }
}

fn read_dhcp_local_domain(sysroot: Option<&Path>) -> Option<String> {
    let path = resolve_in_sysroot(sysroot, DHCP_UCI_REL_PATH);
    let raw = fs::read_to_string(&path).ok()?;
    let doc = UciDoc::parse(&raw);
    let sec = doc.first_by_type("dnsmasq")?;
    let dom = sec.get_option("domain")?.trim().to_ascii_lowercase();
    let dom = dom.strip_suffix('.').unwrap_or(&dom);
    if dom.is_empty()
        || dom.len() > 63
        || !dom
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
        || dom.starts_with('.')
        || dom.ends_with('.')
        || dom.contains("..")
    {
        return None;
    }
    Some(dom.to_string())
}

/// Atomically update `lan.limit` in `<sysroot>/etc/config/dhcp` using lossless `UciDoc`.
/// Returns `Ok(true)` if the file content actually changed.
fn update_dhcp_lan_limit(sysroot: Option<&Path>, new_limit: u32) -> Result<bool, String> {
    let path = resolve_in_sysroot(sysroot, DHCP_UCI_REL_PATH);
    let prev_raw = fs::read_to_string(&path).unwrap_or_default();
    let mut doc = UciDoc::parse(&prev_raw);
    let sec_idx = doc.sections.iter().position(|s| {
        s.stype == "dhcp"
            && (s.name.as_deref() == Some("lan") || s.get_option("interface") == Some("lan"))
    });
    let sec = if let Some(idx) = sec_idx {
        &mut doc.sections[idx]
    } else {
        let mut new_sec = UciDocSection::new_named("dhcp", "lan");
        new_sec.set_option("interface", "lan");
        new_sec.set_option("start", &DEFAULT_DHCP_START.to_string());
        doc.sections.push(new_sec);
        doc.sections.last_mut().unwrap()
    };
    let start = sec
        .get_option("start")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(DEFAULT_DHCP_START);
    let (clamped, _, _) = compute_dhcp_lan_limit(start, new_limit);
    sec.set_option("limit", &clamped.to_string());
    let next_raw = doc.render();
    if next_raw == prev_raw {
        return Ok(false);
    }
    write_file_atomic(&path, &next_raw)
        .map_err(|e| format!("更新 {DHCP_UCI_REL_PATH} lan.limit 失败: {e}"))?;
    Ok(true)
}

// ============================================================================
// Pure Deterministic Artifact Renderers (dnsmasq + nftables)
// ============================================================================

/// Extract custom OTA domains configured in `<sysroot>/etc/config/zte_ota`
/// (`manifest_url`, `mirror_prefix`, `custom_manifest_url`) so custom OTA endpoints
/// remain reachable under strict URL whitelist mode.
fn read_ota_config_domains(sysroot: Option<&Path>) -> Vec<String> {
    let path = resolve_in_sysroot(sysroot, OTA_UCI_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let doc = UciDoc::parse(&raw);
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for sec in &doc.sections {
        if sec.stype != "ota" {
            continue;
        }
        for key in ["manifest_url", "mirror_prefix", "custom_manifest_url"] {
            if let Some(v) = sec.get_option(key) {
                if let Ok(dom) = sanitize_domain(v) {
                    if seen.insert(dom.clone()) {
                        out.push(dom);
                    }
                }
            }
            for v in sec.get_list(key) {
                if let Ok(dom) = sanitize_domain(&v) {
                    if seen.insert(dom.clone()) {
                        out.push(dom);
                    }
                }
            }
        }
    }
    out
}

fn is_valid_nft_ifname(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// Resolve overlap-free nftables `iifname` patterns covering the active LAN L3 device
/// from `<sysroot>/etc/config/network` (`interface 'lan'`), `br-lan`, and VLAN sub-interfaces
/// (`br-lan.*` / custom `<br-*>.*`) so Port VLAN (`vlan_filtering=1`, `br-lan.<vid>`) and
/// custom bridge names can never bypass MAC filtering.
pub fn resolve_lan_iif_patterns(sysroot: Option<&Path>) -> Vec<String> {
    let mut patterns: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut push_pat = |p: String| {
        if seen.insert(p.clone()) {
            patterns.push(p);
        }
    };

    let net_path = resolve_in_sysroot(sysroot, NETWORK_UCI_REL_PATH);
    if let Ok(raw) = fs::read_to_string(&net_path) {
        let doc = UciDoc::parse(&raw);
        if let Some(lan) = doc.find_named("interface", "lan") {
            let mut devs: Vec<String> = Vec::new();
            if let Some(d) = lan.get_option("device") {
                devs.push(d.trim().to_string());
            }
            for d in lan.get_list("device") {
                devs.push(d.trim().to_string());
            }
            if devs.is_empty() {
                if let Some(d) = lan.get_option("ifname") {
                    for tok in d.split_ascii_whitespace() {
                        devs.push(tok.trim().to_string());
                    }
                }
            }
            for dev in devs {
                if !is_valid_nft_ifname(&dev) {
                    continue;
                }
                if dev == "br-lan" || dev.starts_with("br-lan.") {
                    // Covered by canonical `"br-lan"` + `"br-lan.*"` below without interval overlap.
                    continue;
                }
                if dev.starts_with("br-") {
                    let base = dev.split('.').next().unwrap_or(&dev);
                    if is_valid_nft_ifname(base) {
                        push_pat(base.to_string());
                        push_pat(format!("{base}.*"));
                    }
                } else {
                    push_pat(dev);
                }
            }
        }
    }

    push_pat("br-lan".to_string());
    push_pat("br-lan.*".to_string());
    patterns
}

fn format_lan_iif_expr(sysroot: Option<&Path>) -> String {
    let pats = resolve_lan_iif_patterns(sysroot);
    let quoted: Vec<String> = pats.into_iter().map(|p| format!("\"{p}\"")).collect();
    format!("iifname {{ {} }}", quoted.join(", "))
}

/// Collect all built-in router management, local LAN, NTP, and OTA whitelist exemptions
/// (including dynamic custom OTA domains from `/etc/config/zte_ota`).
pub fn whitelist_exempt_domains(sysroot: Option<&Path>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for &d in WHITELIST_LOCAL_EXEMPTIONS {
        if seen.insert(d.to_string()) {
            out.push(d.to_string());
        }
    }
    if let Some(custom) = read_dhcp_local_domain(sysroot) {
        if seen.insert(custom.clone()) {
            out.push(custom);
        }
    }
    for &d in WHITELIST_UPSTREAM_EXEMPTIONS {
        if seen.insert(d.to_string()) {
            out.push(d.to_string());
        }
    }
    for d in read_ota_config_domains(sysroot) {
        if seen.insert(d.clone()) {
            out.push(d);
        }
    }
    out
}

/// Deterministically render dnsmasq drop-in configuration for `url_filter`.
/// Returns `None` when disabled or when blacklist mode has zero domains.
pub fn render_url_filter_dnsmasq(
    cfg: &UrlFilterConfig,
    sysroot: Option<&Path>,
) -> Option<String> {
    if !cfg.enabled {
        return None;
    }
    if cfg.mode == "blacklist" {
        if cfg.domains.is_empty() {
            return None;
        }
        let mut out = String::with_capacity(128 + cfg.domains.len() * 64);
        out.push_str("# Managed by FerroOS behavior_filter — DO NOT EDIT\n");
        out.push_str(&format!(
            "# url_filter mode=blacklist domains={}\n",
            cfg.domains.len()
        ));
        for d in &cfg.domains {
            out.push_str(&format!("address=/{d}/0.0.0.0\n"));
            out.push_str(&format!("address=/{d}/::\n"));
        }
        return Some(out);
    }

    // Whitelist mode: exempt router management/local LAN + NTP/OTA + user allowlist,
    // then sinkhole everything else via `address=/#/0.0.0.0` + `address=/#/::`.
    let mut out = String::with_capacity(512 + cfg.domains.len() * 40);
    out.push_str("# Managed by FerroOS behavior_filter — DO NOT EDIT\n");
    out.push_str(&format!(
        "# url_filter mode=whitelist allowed={}\n",
        cfg.domains.len()
    ));
    out.push_str("# Local router management exemptions (resolved locally)\n");
    let mut emitted_local = BTreeSet::new();
    for &d in WHITELIST_LOCAL_EXEMPTIONS {
        if emitted_local.insert(d.to_string()) {
            out.push_str(&format!("server=/{d}/\n"));
        }
    }
    if let Some(custom) = read_dhcp_local_domain(sysroot) {
        if emitted_local.insert(custom.clone()) {
            out.push_str(&format!("server=/{custom}/\n"));
        }
    }
    out.push_str("# Safe NTP & FerroOS OTA upstream exemptions\n");
    let mut emitted_upstream = BTreeSet::new();
    for &d in WHITELIST_UPSTREAM_EXEMPTIONS {
        if emitted_upstream.insert(d.to_string()) {
            out.push_str(&format!("server=/{d}/#\n"));
        }
    }
    for d in read_ota_config_domains(sysroot) {
        if !emitted_local.contains(&d) && emitted_upstream.insert(d.clone()) {
            out.push_str(&format!("server=/{d}/#\n"));
        }
    }
    if !cfg.domains.is_empty() {
        out.push_str("# User whitelist domains\n");
        for d in &cfg.domains {
            if !emitted_local.contains(d) && emitted_upstream.insert(d.clone()) {
                out.push_str(&format!("server=/{d}/#\n"));
            }
        }
    }
    out.push_str("# Default sinkhole for all non-whitelisted domains\n");
    out.push_str("address=/#/0.0.0.0\n");
    out.push_str("address=/#/::\n");
    Some(out)
}

fn render_tuple_rule_nft(rule: &TupleRule) -> Option<String> {
    if !rule.enabled {
        return None;
    }
    let src = parse_ip_or_cidr(&rule.src_ip, "src_ip").ok()?;
    let dst = parse_ip_or_cidr(&rule.dst_ip, "dst_ip").ok()?;
    let port = parse_dst_port(&rule.dst_port).ok()?;

    let family = src.as_ref().or(dst.as_ref()).map(|x| x.family);
    let mut parts: Vec<String> = Vec::with_capacity(8);

    if let Some(s) = src {
        match s.family {
            IpFamily::V4 => parts.push(format!("ip saddr {}", s.canonical)),
            IpFamily::V6 => parts.push(format!("ip6 saddr {}", s.canonical)),
        }
    }
    if let Some(d) = dst {
        match d.family {
            IpFamily::V4 => parts.push(format!("ip daddr {}", d.canonical)),
            IpFamily::V6 => parts.push(format!("ip6 daddr {}", d.canonical)),
        }
    }

    match (rule.proto.as_str(), port) {
        ("tcp", Some(p)) => parts.push(format!("tcp dport {}", p.to_nft())),
        ("tcp", None) => parts.push("meta l4proto tcp".to_string()),
        ("udp", Some(p)) => parts.push(format!("udp dport {}", p.to_nft())),
        ("udp", None) => parts.push("meta l4proto udp".to_string()),
        ("icmp", _) => match family {
            Some(IpFamily::V4) => parts.push("meta l4proto icmp".to_string()),
            Some(IpFamily::V6) => parts.push("meta l4proto ipv6-icmp".to_string()),
            None => parts.push("meta l4proto { icmp, ipv6-icmp }".to_string()),
        },
        ("any", Some(p)) => {
            parts.push(format!("meta l4proto {{ tcp, udp }} th dport {}", p.to_nft()));
        }
        ("any", None) => {}
        _ => return None,
    }

    if parts.is_empty() {
        return None;
    }

    let verdict = if rule.action == "accept" {
        "accept"
    } else {
        "drop"
    };
    let safe_id = if is_valid_rule_id(&rule.id) {
        rule.id.as_str()
    } else {
        "rule"
    };
    parts.push(format!("counter {verdict} comment \"ferro-tuple:{safe_id}\""));
    Some(parts.join(" "))
}

/// Deterministically render standalone `table inet ferro_behavior_filter` nftables ruleset.
///
/// Safety & idempotency invariants:
/// - Begins with `table inet ferro_behavior_filter` + `flush table inet ferro_behavior_filter`
///   and uses anonymous inline sets so repeated `fw4 reload` / `nft -f` never duplicates rules,
///   never leaves stale set elements, and never hits `-EEXIST`.
/// - Anti-lockout: ONLY defines `chain forward { type filter hook forward priority filter - 5; policy accept; }`.
///   NEVER defines `hook input` or `hook output`, so router WebUI/SSH/DHCP/DNS management
///   remains reachable regardless of MAC blacklist/whitelist or 5-tuple filter configuration.
/// - Dynamic LAN interface match (`br-lan`, `br-lan.*`, plus UCI `network.lan.device`) prevents
///   Port VLAN (`br-lan.<vid>`) or custom bridge names from bypassing MAC filtering.
///
/// Returns `None` when no active MAC or 5-tuple rules need enforcement.
pub fn render_behavior_nft(
    cfg: &BehaviorFilterConfig,
    sysroot: Option<&Path>,
) -> Option<String> {
    let mut forward_rules: Vec<String> = Vec::new();
    let lan_iif = format_lan_iif_expr(sysroot);

    if cfg.mac_filter.enabled {
        let lower_macs: Vec<String> = cfg
            .mac_filter
            .macs
            .iter()
            .map(|m| m.to_ascii_lowercase())
            .collect();
        if cfg.mac_filter.mode == "blacklist" {
            if !lower_macs.is_empty() {
                forward_rules.push(format!(
                    "{lan_iif} ether saddr {{ {} }} counter drop comment \"ferro-mac-blacklist\"",
                    lower_macs.join(", ")
                ));
            }
        } else if cfg.mac_filter.mode == "whitelist" {
            if lower_macs.is_empty() {
                forward_rules.push(format!(
                    "{lan_iif} counter drop comment \"ferro-mac-whitelist-empty\""
                ));
            } else {
                forward_rules.push(format!(
                    "{lan_iif} ether saddr != {{ {} }} counter drop comment \"ferro-mac-whitelist\"",
                    lower_macs.join(", ")
                ));
            }
        }
    }

    for rule in &cfg.tuple_rules {
        if let Some(nft_line) = render_tuple_rule_nft(rule) {
            forward_rules.push(nft_line);
        }
    }

    if forward_rules.is_empty() {
        return None;
    }

    let mut out = String::with_capacity(512 + forward_rules.len() * 96);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("# Managed by FerroOS behavior_filter — DO NOT EDIT\n");
    out.push_str("# Anti-lockout: forward-only hook (never filters router input/output management).\n");
    out.push_str("table inet ferro_behavior_filter\n");
    out.push_str("flush table inet ferro_behavior_filter\n\n");
    out.push_str("table inet ferro_behavior_filter {\n");
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority filter - 5; policy accept;\n");
    for rule in &forward_rules {
        out.push_str("        ");
        out.push_str(rule);
        out.push('\n');
    }
    out.push_str("    }\n");
    out.push_str("}\n");
    Some(out)
}

fn has_blocking_rules(cfg: &BehaviorFilterConfig) -> bool {
    let mac_blocks = cfg.mac_filter.enabled
        && (cfg.mac_filter.mode == "whitelist" || !cfg.mac_filter.macs.is_empty());
    mac_blocks
        || cfg
            .tuple_rules
            .iter()
            .any(|r| r.enabled && r.action == "drop")
}

// ============================================================================
// Runtime Apply & Boot Restore (Zero Shell Injection)
// ============================================================================

fn check_nft_table_active(sysroot: Option<&Path>) -> bool {
    if sysroot.is_some() {
        return false;
    }
    matches!(
        run_cmd_capture_timeout(
            "nft",
            &["list", "table", "inet", "ferro_behavior_filter"],
            2000
        ),
        Ok((0, ref out, _)) if out.contains("table inet ferro_behavior_filter")
    )
}

fn flush_npu_offload_best_effort() {
    let flush_path = Path::new("/sys/kernel/debug/zx279133-np/flush_wanid");
    if flush_path.exists() {
        let _ = fs::write(flush_path, "all\n");
    }
}

/// Evict both NPU hardware offload entries AND kernel `fw4` `flowtable inet fw4 ft`
/// fast-path flows so newly added MAC blacklist / 5-tuple drop rules immediately cut
/// existing long-lived connections instead of letting them bypass `inet forward -5`.
fn evict_offloaded_flows_for_block() {
    flush_npu_offload_best_effort();
    let fw4_bin = if Path::new("/sbin/fw4").exists() {
        Some("/sbin/fw4")
    } else if Path::new("/usr/sbin/fw4").exists() {
        Some("/usr/sbin/fw4")
    } else {
        None
    };
    if let Some(bin) = fw4_bin {
        // `fw4 reload` rebuilds `flowtable inet fw4 ft` (calling `nf_flow_table_cleanup()`)
        // and re-includes `ruleset-post/96-ferro-behavior-filter.nft` idempotently via `flush table`.
        let _ = run_cmd_capture_timeout(bin, &["reload"], 5000);
        flush_npu_offload_best_effort();
    }
}

/// Apply nftables ruleset: pre-validates with `nft -c -f` on live hardware before atomic
/// commit to `/usr/share/nftables.d/ruleset-post/96-ferro-behavior-filter.nft` and `nft -f`.
/// Also cleans up any legacy `/etc/nftables.d/96-ferro-behavior-filter.nft` that could
/// break OpenWrt `fw4 reload`.
fn apply_nft_locked(sysroot: Option<&Path>, cfg: &BehaviorFilterConfig) -> Result<bool, String> {
    let nft_path = resolve_in_sysroot(sysroot, BEHAVIOR_NFT_REL_PATH);
    let legacy_path = resolve_in_sysroot(sysroot, LEGACY_FW4_INNER_NFT_REL_PATH);
    if legacy_path.exists() {
        let _ = fs::remove_file(&legacy_path);
    }

    let rendered = render_behavior_nft(cfg, sysroot);
    match rendered {
        Some(script) => {
            if sysroot.is_none() {
                // Pre-check syntax & semantics with `nft -c -f` BEFORE committing persistent file!
                let tmp_path = std::env::temp_dir().join(format!(
                    ".ferro-behavior-filter-{}-{}.nft",
                    std::process::id(),
                    &random_hex_token()[..8]
                ));
                write_file_atomic(&tmp_path, &script)?;
                let tmp_str = tmp_path.to_string_lossy().into_owned();
                let check_res = run_cmd_capture_timeout("nft", &["-c", "-f", &tmp_str], 4000);
                let _ = fs::remove_file(&tmp_path);
                match check_res {
                    Ok((0, _, _)) => {}
                    Ok((code, _, stderr)) => {
                        let detail = stderr.trim();
                        return Err(if detail.is_empty() {
                            format!("nft -c -f 语法校验失败 (exit {code})")
                        } else {
                            format!("nft -c -f 语法校验失败: {detail}")
                        });
                    }
                    Err(e) => return Err(format!("执行 nft -c -f 失败: {e}")),
                }
            }

            let prev = fs::read_to_string(&nft_path).ok();
            let changed = prev.as_deref() != Some(script.as_str());
            if changed {
                write_file_atomic(&nft_path, &script)
                    .map_err(|e| format!("写入 {BEHAVIOR_NFT_REL_PATH} 失败: {e}"))?;
            }

            if sysroot.is_none() {
                let path_str = nft_path.to_string_lossy().into_owned();
                let apply_res = run_cmd_capture_timeout("nft", &["-f", &path_str], 4000);
                let err_msg = match apply_res {
                    Ok((0, _, _)) => None,
                    Ok((code, _, stderr)) => {
                        let detail = stderr.trim();
                        Some(if detail.is_empty() {
                            format!("nft -f 应用失败 (exit {code})")
                        } else {
                            format!("nft -f 应用失败: {detail}")
                        })
                    }
                    Err(e) => Some(format!("执行 nft -f 失败: {e}")),
                };
                if let Some(msg) = err_msg {
                    // Roll back persistent nft snippet so future fw4 reload never hits a failed script.
                    if changed {
                        match prev.as_deref() {
                            Some(old) => {
                                let _ = write_file_atomic(&nft_path, old);
                            }
                            None => {
                                let _ = fs::remove_file(&nft_path);
                            }
                        }
                    }
                    return Err(msg);
                }
                if has_blocking_rules(cfg) {
                    evict_offloaded_flows_for_block();
                }
                return Ok(true);
            }
            Ok(true)
        }
        None => {
            if nft_path.exists() {
                let _ = fs::remove_file(&nft_path);
            }
            if sysroot.is_none() && check_nft_table_active(None) {
                let _ = run_cmd_capture_timeout(
                    "nft",
                    &["delete", "table", "inet", "ferro_behavior_filter"],
                    3000,
                );
            }
            Ok(false)
        }
    }
}

/// Apply URL filter dnsmasq drop-in strictly to `/etc/dnsmasq.d/90-ferro-url-filter.conf`
/// (always mounted by `dnsmasq.init` and persistent across reboot), and clean up any legacy
/// `/tmp/dnsmasq.d/90-ferro-url-filter.conf` so dnsmasq never loads duplicate rules twice.
/// Returns `Ok(need_dnsmasq_restart)`.
fn apply_url_dnsmasq_locked(
    sysroot: Option<&Path>,
    cfg: &UrlFilterConfig,
) -> Result<bool, String> {
    let etc_path = resolve_in_sysroot(sysroot, URL_DNSMASQ_ETC_REL_PATH);
    let legacy_tmp_path = resolve_in_sysroot(sysroot, LEGACY_URL_DNSMASQ_TMP_REL_PATH);
    let rendered = render_url_filter_dnsmasq(cfg, sysroot);

    let mut changed = false;
    if legacy_tmp_path.exists() {
        let _ = fs::remove_file(&legacy_tmp_path);
        changed = true;
    }

    match rendered {
        Some(conf) => {
            if ensure_dnsmasq_conf_dir(sysroot)? {
                changed = true;
            }
            if fs::read_to_string(&etc_path).ok().as_deref() != Some(conf.as_str()) {
                write_file_atomic(&etc_path, &conf)?;
                changed = true;
            }
        }
        None => {
            if etc_path.exists() {
                let _ = fs::remove_file(&etc_path);
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// One-shot boot restore: re-apply persisted URL filter, MAC/5-tuple nftables,
/// and DHCP client limit on live hardware when enabled (and clean up stale files if disabled).
pub fn restore_on_boot(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    let _g = BEHAVIOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(None);
    let mut dns_changed = false;
    let url_files_exist = Path::new(URL_DNSMASQ_ETC_REL_PATH).exists()
        || Path::new(LEGACY_URL_DNSMASQ_TMP_REL_PATH).exists();
    if cfg.url_filter.enabled || url_files_exist {
        if let Ok(c) = apply_url_dnsmasq_locked(None, &cfg.url_filter) {
            dns_changed |= c;
        }
    }
    let has_nft = cfg.mac_filter.enabled || cfg.tuple_rules.iter().any(|r| r.enabled);
    if has_nft
        || Path::new(BEHAVIOR_NFT_REL_PATH).exists()
        || Path::new(LEGACY_FW4_INNER_NFT_REL_PATH).exists()
    {
        let _ = apply_nft_locked(None, &cfg);
    }
    if cfg.client_limit.enabled {
        if let Ok(c) = update_dhcp_lan_limit(None, cfg.client_limit.max_clients) {
            dns_changed |= c;
        }
    }
    if dns_changed {
        restart_dnsmasq_live();
    }
}

// ============================================================================
// JSON Payload Parsing & Serialization
// ============================================================================

fn parse_url_filter_patch(
    obj: &str,
    prev: &UrlFilterConfig,
) -> Result<UrlFilterConfig, String> {
    let enabled = if extract_json_value_raw(obj, "enabled").is_some() {
        extract_json_bool_flex(obj, "enabled")
            .ok_or_else(|| "url_filter.enabled 须为布尔值".to_string())?
    } else {
        prev.enabled
    };
    let mode = if let Some(m) = extract_json_string(obj, "mode") {
        validate_filter_mode(&m, "url_filter")?
    } else if extract_json_value_raw(obj, "mode").is_some() {
        return Err("url_filter.mode 须为字符串".to_string());
    } else {
        prev.mode.clone()
    };
    let domains = if let Some(raw_val) = extract_json_value_raw(obj, "domains") {
        let raw_list = if raw_val == "null" {
            Vec::new()
        } else {
            extract_json_string_array(obj, "domains")
                .ok_or_else(|| "url_filter.domains 须为字符串数组".to_string())?
        };
        let mut out = Vec::with_capacity(raw_list.len().min(MAX_URL_DOMAINS));
        let mut seen = BTreeSet::new();
        for item in raw_list {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let clean = sanitize_domain(trimmed)?;
            if seen.insert(clean.clone()) {
                if out.len() >= MAX_URL_DOMAINS {
                    return Err(format!("域名过滤列表最多支持 {MAX_URL_DOMAINS} 条"));
                }
                out.push(clean);
            }
        }
        out
    } else {
        prev.domains.clone()
    };
    Ok(UrlFilterConfig {
        enabled,
        mode,
        domains,
    })
}

fn parse_mac_filter_patch(
    obj: &str,
    prev: &MacFilterConfig,
) -> Result<MacFilterConfig, String> {
    let enabled = if extract_json_value_raw(obj, "enabled").is_some() {
        extract_json_bool_flex(obj, "enabled")
            .ok_or_else(|| "mac_filter.enabled 须为布尔值".to_string())?
    } else {
        prev.enabled
    };
    let mode = if let Some(m) = extract_json_string(obj, "mode") {
        validate_filter_mode(&m, "mac_filter")?
    } else if extract_json_value_raw(obj, "mode").is_some() {
        return Err("mac_filter.mode 须为字符串".to_string());
    } else {
        prev.mode.clone()
    };
    let macs = if let Some(raw_val) = extract_json_value_raw(obj, "macs") {
        let raw_list = if raw_val == "null" {
            Vec::new()
        } else {
            extract_json_string_array(obj, "macs")
                .ok_or_else(|| "mac_filter.macs 须为 MAC 字符串数组".to_string())?
        };
        let mut out = Vec::with_capacity(raw_list.len().min(MAX_MAC_ENTRIES));
        let mut seen = BTreeSet::new();
        for item in raw_list {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let norm = normalize_mac(trimmed)?;
            if seen.insert(norm.clone()) {
                if out.len() >= MAX_MAC_ENTRIES {
                    return Err(format!("MAC 列表最多支持 {MAX_MAC_ENTRIES} 条"));
                }
                out.push(norm);
            }
        }
        out
    } else {
        prev.macs.clone()
    };
    Ok(MacFilterConfig {
        enabled,
        mode,
        macs,
    })
}

fn parse_tuple_rules_array(body: &str) -> Result<Vec<TupleRule>, String> {
    let Some(arr_body) = find_json_array_body(body, "tuple_rules") else {
        return Err("tuple_rules 须为规则对象数组".to_string());
    };
    let objs = split_json_array_objects(arr_body);
    if !arr_body.trim().is_empty() && objs.is_empty() {
        return Err("tuple_rules 数组元素须为规则 JSON 对象".to_string());
    }
    if objs.len() > MAX_TUPLE_RULES {
        return Err(format!("IP 五元组规则最多支持 {MAX_TUPLE_RULES} 条"));
    }
    let mut rules = Vec::with_capacity(objs.len());
    let mut seen_ids = BTreeSet::new();
    for obj in objs {
        let id = extract_json_string(obj, "id");
        let name = extract_json_string(obj, "name").unwrap_or_default();
        let enabled = extract_json_bool_flex(obj, "enabled").unwrap_or(true);
        let src_ip = extract_json_string(obj, "src_ip").unwrap_or_default();
        let dst_ip = extract_json_string(obj, "dst_ip").unwrap_or_default();
        let proto = extract_json_string(obj, "proto").unwrap_or_else(|| "any".to_string());
        let dst_port = extract_json_string(obj, "dst_port")
            .or_else(|| {
                extract_json_i64_flex(obj, "dst_port").map(|v| v.to_string())
            })
            .unwrap_or_default();
        let action = extract_json_string(obj, "action").unwrap_or_else(|| "drop".to_string());
        let rule = validate_tuple_rule(id, name, enabled, src_ip, dst_ip, proto, dst_port, action)?;
        if !seen_ids.insert(rule.id.clone()) {
            return Err(format!("重复的规则 ID: {}", rule.id));
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn parse_client_limit_patch(
    obj: &str,
    prev: &ClientLimitConfig,
) -> Result<ClientLimitConfig, String> {
    let enabled = if extract_json_value_raw(obj, "enabled").is_some() {
        extract_json_bool_flex(obj, "enabled")
            .ok_or_else(|| "client_limit.enabled 须为布尔值".to_string())?
    } else {
        prev.enabled
    };
    let max_clients = if extract_json_value_raw(obj, "max_clients").is_some() {
        let n = extract_json_i64_flex(obj, "max_clients")
            .ok_or_else(|| "client_limit.max_clients 须为整数（1-254）".to_string())?;
        if !(1..=MAX_CLIENT_LIMIT as i64).contains(&n) {
            return Err(format!(
                "最大接入终端数须在 1-{MAX_CLIENT_LIMIT} 之间（收到 {n}）"
            ));
        }
        n as u32
    } else {
        prev.max_clients
    };
    Ok(ClientLimitConfig {
        enabled,
        max_clients,
        orig_dhcp_limit: prev.orig_dhcp_limit,
    })
}

fn render_response_json(
    cfg: &BehaviorFilterConfig,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    nft_active: bool,
    applied: Option<bool>,
    message: Option<&str>,
    is_write: bool,
) -> String {
    let pool = read_dhcp_lan_pool(sysroot);
    let (effective_limit, max_available, clamped) =
        compute_dhcp_lan_limit(pool.start, cfg.client_limit.max_clients);
    let exempts = whitelist_exempt_domains(sysroot);
    let dnsmasq_active = resolve_in_sysroot(sysroot, URL_DNSMASQ_ETC_REL_PATH).exists();

    let receipt = if is_write {
        build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            message.unwrap_or("behavior filter policy saved & applied"),
        )
    } else {
        let has_src = resolve_in_sysroot(sysroot, BEHAVIOR_UCI_REL_PATH).exists()
            || resolve_in_sysroot(sysroot, DHCP_UCI_REL_PATH).exists();
        build_read_receipt(
            board,
            has_src,
            HwProgrammed::NotApplicable,
            "URL/MAC/5-tuple behavior filter & DHCP client limit status",
        )
    };

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    write_board_header(&mut w, board);
    if let Some(ap) = applied {
        w.kv_bool("applied", ap);
    }
    if let Some(msg) = message {
        w.kv_str("message", msg);
    }

    w.key_obj("url_filter");
    w.kv_bool("enabled", cfg.url_filter.enabled);
    w.kv_str("mode", &cfg.url_filter.mode);
    w.kv_u64("max_domains", MAX_URL_DOMAINS as u64);
    w.key_arr("domains");
    for d in &cfg.url_filter.domains {
        w.val_str(d);
    }
    w.end_arr();
    w.key_arr("exempt_domains");
    for d in &exempts {
        w.val_str(d);
    }
    w.end_arr();
    w.end_obj();

    w.key_obj("mac_filter");
    w.kv_bool("enabled", cfg.mac_filter.enabled);
    w.kv_str("mode", &cfg.mac_filter.mode);
    w.kv_u64("max_macs", MAX_MAC_ENTRIES as u64);
    w.key_arr("macs");
    for m in &cfg.mac_filter.macs {
        w.val_str(m);
    }
    w.end_arr();
    w.end_obj();

    w.key_arr("tuple_rules");
    for r in &cfg.tuple_rules {
        w.begin_obj();
        w.kv_str("id", &r.id);
        w.kv_str("name", &r.name);
        w.kv_bool("enabled", r.enabled);
        w.kv_str("src_ip", &r.src_ip);
        w.kv_str("dst_ip", &r.dst_ip);
        w.kv_str("proto", &r.proto);
        w.kv_str("dst_port", &r.dst_port);
        w.kv_str("action", &r.action);
        w.end_obj();
    }
    w.end_arr();
    w.kv_u64("max_tuple_rules", MAX_TUPLE_RULES as u64);

    w.key_obj("client_limit");
    w.kv_bool("enabled", cfg.client_limit.enabled);
    w.kv_u64("max_clients", cfg.client_limit.max_clients as u64);
    w.kv_u64("effective_limit", effective_limit as u64);
    w.kv_u64("dhcp_start", pool.start as u64);
    w.kv_u64("dhcp_limit", pool.limit as u64);
    w.kv_u64("max_available", max_available as u64);
    w.kv_bool("clamped", clamped);
    w.end_obj();

    w.key_obj("runtime");
    w.kv_bool("nft_active", nft_active);
    w.kv_str("nft_path", BEHAVIOR_NFT_REL_PATH);
    w.kv_bool("dnsmasq_active", dnsmasq_active);
    w.kv_str("dnsmasq_path", URL_DNSMASQ_ETC_REL_PATH);
    w.kv_str("dnsmasq_etc_path", URL_DNSMASQ_ETC_REL_PATH);
    w.kv_bool("anti_lockout_forward_only", true);
    w.end_obj();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    w.into_string()
}

// ============================================================================
// HTTP Handlers (`GET/POST /api/clients/behavior-filter`)
// ============================================================================

/// `GET /api/clients/behavior-filter`
pub fn handle_behavior_filter_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _g = BEHAVIOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = load_config(sysroot);
    let nft_active = if sysroot.is_none() {
        check_nft_table_active(None)
    } else {
        resolve_in_sysroot(sysroot, BEHAVIOR_NFT_REL_PATH).exists()
    };
    let json = render_response_json(&cfg, sysroot, board, nft_active, None, None, false);
    HttpResponse::json(200, json)
}

/// `POST /api/clients/behavior-filter`
pub fn handle_behavior_filter_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let has_url = extract_json_value_raw(&body, "url_filter").is_some();
    let has_mac = extract_json_value_raw(&body, "mac_filter").is_some();
    let has_tuple = extract_json_value_raw(&body, "tuple_rules").is_some();
    let has_limit = extract_json_value_raw(&body, "client_limit").is_some();
    if !has_url && !has_mac && !has_tuple && !has_limit {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "请求体须包含 url_filter、mac_filter、tuple_rules 或 client_limit 至少一项",
            req_id,
        );
    }

    let _g = BEHAVIOR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev = load_config(sysroot);
    let mut next = prev.clone();

    if has_url {
        let Some(obj) = find_json_object_raw(&body, "url_filter") else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "url_filter 须为 JSON 对象",
                req_id,
            );
        };
        match parse_url_filter_patch(obj, &prev.url_filter) {
            Ok(v) => next.url_filter = v,
            Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
        }
    }

    if has_mac {
        let Some(obj) = find_json_object_raw(&body, "mac_filter") else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "mac_filter 须为 JSON 对象",
                req_id,
            );
        };
        match parse_mac_filter_patch(obj, &prev.mac_filter) {
            Ok(v) => next.mac_filter = v,
            Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
        }
    }

    if has_tuple {
        match parse_tuple_rules_array(&body) {
            Ok(v) => next.tuple_rules = v,
            Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
        }
    }

    if has_limit {
        let Some(obj) = find_json_object_raw(&body, "client_limit") else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "client_limit 须为 JSON 对象",
                req_id,
            );
        };
        match parse_client_limit_patch(obj, &prev.client_limit) {
            Ok(v) => next.client_limit = v,
            Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
        }
    }

    // 1. Validate & apply nftables FIRST (only when MAC/5-tuple changed) so syntax/kernel
    //    failure never persists broken state and URL/limit-only saves never reset nft counters.
    let nft_active = if has_mac || has_tuple {
        match apply_nft_locked(sysroot, &next) {
            Ok(active) => active,
            Err(e) => return HttpResponse::error_json(500, "APPLY_ERROR", &e, req_id),
        }
    } else if sysroot.is_none() {
        check_nft_table_active(None)
    } else {
        resolve_in_sysroot(sysroot, BEHAVIOR_NFT_REL_PATH).exists()
    };

    // 2. Apply URL filter dnsmasq drop-in (only when url_filter changed).
    let mut need_dnsmasq_restart = if has_url {
        match apply_url_dnsmasq_locked(sysroot, &next.url_filter) {
            Ok(changed) => changed,
            Err(e) => return HttpResponse::error_json(500, "APPLY_ERROR", &e, req_id),
        }
    } else {
        false
    };

    // 3. Apply DHCP `lan.limit` cleanly (respecting existing `start` and `<= 254 - start`).
    if has_limit {
        let cur_pool = read_dhcp_lan_pool(sysroot);
        if next.client_limit.enabled {
            if !prev.client_limit.enabled && next.client_limit.orig_dhcp_limit.is_none() {
                next.client_limit.orig_dhcp_limit = Some(cur_pool.limit);
            }
            match update_dhcp_lan_limit(sysroot, next.client_limit.max_clients) {
                Ok(changed) => need_dnsmasq_restart |= changed,
                Err(e) => return HttpResponse::error_json(500, "APPLY_ERROR", &e, req_id),
            }
        } else if prev.client_limit.enabled {
            let restore_raw = next
                .client_limit
                .orig_dhcp_limit
                .take()
                .unwrap_or(DEFAULT_DHCP_LIMIT);
            // Clamp restored `orig_dhcp_limit` against current `dhcp.lan.start` so raising
            // `start` while `client_limit` was enabled can never write `start + limit > 254`.
            let (restore_limit, _, _) = compute_dhcp_lan_limit(cur_pool.start, restore_raw);
            match update_dhcp_lan_limit(sysroot, restore_limit) {
                Ok(changed) => need_dnsmasq_restart |= changed,
                Err(e) => return HttpResponse::error_json(500, "APPLY_ERROR", &e, req_id),
            }
        }
    }

    // 4. Atomically persist UCI config `/etc/config/ferro_behavior_filter`.
    if let Err(e) = save_config(sysroot, &next) {
        return HttpResponse::error_json(500, "PERSIST_ERROR", &e, req_id);
    }

    // 5. Reload/restart dnsmasq once on live hardware when URL filter or DHCP pool changed.
    if sysroot.is_none() && need_dnsmasq_restart {
        restart_dnsmasq_live();
    }

    let applied = sysroot.is_none();
    let msg = "行为控制策略已保存并生效";
    let json = render_response_json(&next, sysroot, board, nft_active, Some(applied), Some(msg), true);
    HttpResponse::json(200, json)
}

// ============================================================================
// Thorough Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_sysroot(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!(
            "fa4_beh_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("etc/config")).unwrap();
        fs::write(
            d.join("etc/config/dhcp"),
            "# preserved header comment\n\
             config dnsmasq\n\
             \toption domain 'lan'\n\
             \n\
             config dhcp 'lan'\n\
             \toption interface 'lan'\n\
             \toption start '100'\n\
             \toption limit '150'\n\
             \toption leasetime '12h'\n\
             \n\
             config dhcp 'wan'\n\
             \toption interface 'wan'\n\
             \toption ignore '1'\n",
        )
        .unwrap();
        d
    }

    fn post_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/clients/behavior-filter".to_string(),
            path: "/api/clients/behavior-filter".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_str(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    #[test]
    fn domain_sanitization_strips_urls_and_rejects_injection() {
        assert_eq!(sanitize_domain("Example.COM").unwrap(), "example.com");
        assert_eq!(
            sanitize_domain("https://WWW.Example.Com:8443/path/to/page?a=1#sec").unwrap(),
            "www.example.com"
        );
        assert_eq!(
            sanitize_domain("http://sub.domain.org/foo").unwrap(),
            "sub.domain.org"
        );
        assert_eq!(
            sanitize_domain("*.ads.tracker.net.").unwrap(),
            "ads.tracker.net"
        );

        // Injection & malformed inputs MUST be strictly rejected
        for bad in [
            "",
            "   ",
            "localhost",
            "example.com\naddress=/google.com/1.2.3.4",
            "example.com\r\nserver=/evil/8.8.8.8",
            "example.com; rm -rf /",
            "$(id).example.com",
            "`whoami`.example.com",
            "example.com|cat /etc/shadow",
            "ftp://files.example.com",
            "javascript://alert(1).com",
            "user:pass@example.com",
            "192.168.1.1",
            "1.2.3.4",
            "[::1]",
            "-bad.example.com",
            "bad-.example.com",
            "bad_underscore.example.com",
            "a..b.com",
            "example.123",
            "example.com:0",
            "example.com:99999",
            "example.com:abc",
            "foo.a",
        ] {
            assert!(
                sanitize_domain(bad).is_err(),
                "expected injection/malformed domain to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn mac_normalization_rejects_invalid_zero_broadcast_and_multicast() {
        assert_eq!(
            normalize_mac("aa-bb-cc-dd-ee-ff").unwrap(),
            "AA:BB:CC:DD:EE:FF"
        );
        assert_eq!(
            normalize_mac(" 02:1a:2b:3c:4d:5e ").unwrap(),
            "02:1A:2B:3C:4D:5E"
        );
        for bad in [
            "",
            "00:00:00:00:00:00",
            "FF:FF:FF:FF:FF:FF",
            "01:00:5E:00:00:01", // multicast bit set
            "33:33:00:00:00:01", // IPv6 multicast
            "AA:BB:CC:DD:EE",
            "AA-BB:CC-DD:EE-FF", // mixed separators rejected
            "GG:BB:CC:DD:EE:FF",
            "AA:BB:CC:DD:EE:FF; drop",
        ] {
            assert!(
                normalize_mac(bad).is_err(),
                "expected invalid MAC to be rejected: {bad:?}"
            );
        }
    }

    #[test]
    fn partial_post_preserves_untouched_sections_and_whitelist_custom_domain() {
        let dir = temp_sysroot("partial_wl");
        fs::write(
            dir.join("etc/config/dhcp"),
            "config dnsmasq\n\toption domain 'home.arpa'\n\n\
             config dhcp 'lan'\n\toption interface 'lan'\n\toption start '100'\n\toption limit '150'\n",
        )
        .unwrap();
        let board = BoardCapabilities::detect(Some(&dir));

        // 1. Save MAC filter only
        let r1 = handle_behavior_filter_post(
            &post_req(r#"{"mac_filter":{"enabled":true,"mode":"whitelist","macs":["02:11:22:33:44:55"]}}"#),
            Some(&dir),
            &board,
            "p1",
        );
        assert_eq!(r1.status, 200, "{}", resp_str(&r1));

        // 2. Save URL whitelist only -> must NOT erase MAC filter or mutate /etc/config/dhcp!
        let r2 = handle_behavior_filter_post(
            &post_req(r#"{"url_filter":{"enabled":true,"mode":"whitelist","domains":["https://docs.rs/path"]}}"#),
            Some(&dir),
            &board,
            "p2",
        );
        assert_eq!(r2.status, 200, "{}", resp_str(&r2));
        let body = resp_str(&r2);
        assert!(body.contains("\"02:11:22:33:44:55\""));
        assert!(body.contains("\"docs.rs\""));

        let dns_conf =
            fs::read_to_string(dir.join("etc/dnsmasq.d/90-ferro-url-filter.conf")).unwrap();
        assert!(dns_conf.contains("server=/home.arpa/\n"));
        assert!(dns_conf.contains("server=/docs.rs/#\n"));
        assert!(dns_conf.contains("address=/#/0.0.0.0\n"));

        // Verify DHCP lan.limit untouched since client_limit was not enabled
        let dhcp = fs::read_to_string(dir.join("etc/config/dhcp")).unwrap();
        assert!(dhcp.contains("option limit '150'"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn url_filter_renders_blacklist_and_whitelist_with_safe_exemptions() {
        let dir = temp_sysroot("url_dns");

        // Blacklist mode
        let bl = UrlFilterConfig {
            enabled: true,
            mode: "blacklist".to_string(),
            domains: vec!["ads.example.com".to_string(), "track.example.org".to_string()],
        };
        let bl_conf = render_url_filter_dnsmasq(&bl, Some(&dir)).unwrap();
        assert!(bl_conf.contains("address=/ads.example.com/0.0.0.0\n"));
        assert!(bl_conf.contains("address=/ads.example.com/::\n"));
        assert!(bl_conf.contains("address=/track.example.org/0.0.0.0\n"));
        assert!(bl_conf.contains("address=/track.example.org/::\n"));
        assert!(!bl_conf.contains("address=/#/"));

        // Whitelist mode includes router management + NTP + real zte-ota domains + custom zte_ota URL + sinkhole
        fs::write(
            dir.join("etc/config/zte_ota"),
            "config ota 'main'\n\
             \toption manifest_url 'https://heroicus.github.io/ZWRT-G100S-17N3/ota/latest.json'\n\
             \toption custom_manifest_url 'https://ota-private.corp.example:8443/ota/latest.json'\n",
        )
        .unwrap();
        let wl = UrlFilterConfig {
            enabled: true,
            mode: "whitelist".to_string(),
            domains: vec!["github.com".to_string(), "rust-lang.org".to_string()],
        };
        let wl_conf = render_url_filter_dnsmasq(&wl, Some(&dir)).unwrap();
        assert!(wl_conf.contains("server=/lan/\n"));
        assert!(wl_conf.contains("server=/localhost/\n"));
        assert!(wl_conf.contains("server=/ntp.aliyun.com/#\n"));
        assert!(wl_conf.contains("server=/ota.heroicus.cn/#\n"));
        assert!(wl_conf.contains("server=/heroicus.github.io/#\n"));
        assert!(wl_conf.contains("server=/raw.githubusercontent.com/#\n"));
        assert!(wl_conf.contains("server=/cdn.jsdelivr.net/#\n"));
        assert!(wl_conf.contains("server=/gh-proxy.com/#\n"));
        assert!(wl_conf.contains("server=/ota-private.corp.example/#\n"));
        assert!(wl_conf.contains("server=/downloads.openwrt.org/#\n"));
        assert!(wl_conf.contains("server=/github.com/#\n"));
        assert!(wl_conf.contains("server=/rust-lang.org/#\n"));
        assert!(wl_conf.contains("address=/#/0.0.0.0\n"));
        assert!(wl_conf.contains("address=/#/::\n"));

        // Disabled yields None
        let off = UrlFilterConfig {
            enabled: false,
            ..wl
        };
        assert!(render_url_filter_dnsmasq(&off, Some(&dir)).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nft_renders_mac_and_5tuple_and_never_hooks_input_anti_lockout() {
        let dir = temp_sysroot("nft_vlan");

        // 1. MAC blacklist + mixed IPv4/IPv6 5-tuple rules (default br-lan + VLAN br-lan.*)
        let cfg_bl = BehaviorFilterConfig {
            mac_filter: MacFilterConfig {
                enabled: true,
                mode: "blacklist".to_string(),
                macs: vec!["AA:BB:CC:DD:EE:FF".to_string()],
            },
            tuple_rules: vec![
                TupleRule {
                    id: "allow_admin_ssh".to_string(),
                    name: "Allow Admin".to_string(),
                    enabled: true,
                    src_ip: "192.168.10.2".to_string(),
                    dst_ip: "10.0.0.1".to_string(),
                    proto: "tcp".to_string(),
                    dst_port: "22".to_string(),
                    action: "accept".to_string(),
                },
                TupleRule {
                    id: "drop_telnet".to_string(),
                    name: "Drop Telnet".to_string(),
                    enabled: true,
                    src_ip: "192.168.10.0/24".to_string(),
                    dst_ip: String::new(),
                    proto: "any".to_string(),
                    dst_port: "23-25".to_string(),
                    action: "drop".to_string(),
                },
                TupleRule {
                    id: "drop_v6_icmp".to_string(),
                    name: "Drop ICMPv6".to_string(),
                    enabled: true,
                    src_ip: "2001:db8::/64".to_string(),
                    dst_ip: String::new(),
                    proto: "icmp".to_string(),
                    dst_port: String::new(),
                    action: "drop".to_string(),
                },
                TupleRule {
                    id: "disabled_rule".to_string(),
                    name: "Disabled".to_string(),
                    enabled: false,
                    src_ip: "192.168.10.99".to_string(),
                    dst_ip: String::new(),
                    proto: "tcp".to_string(),
                    dst_port: "80".to_string(),
                    action: "drop".to_string(),
                },
            ],
            ..BehaviorFilterConfig::default()
        };
        let nft = render_behavior_nft(&cfg_bl, Some(&dir)).unwrap();
        // P0-1: idempotent flush table header prevents duplicate rules on `fw4 reload`
        assert!(nft.contains("table inet ferro_behavior_filter\nflush table inet ferro_behavior_filter\n"));
        assert!(nft.contains("table inet ferro_behavior_filter {"));
        assert!(nft.contains("type filter hook forward priority filter - 5; policy accept;"));
        // ANTI-LOCKOUT INVARIANT: NEVER hook input or output!
        assert!(!nft.contains("hook input"));
        assert!(!nft.contains("hook output"));
        // P1-3: covers both `br-lan` and Port VLAN `br-lan.*` via anonymous sets
        assert!(nft.contains("iifname { \"br-lan\", \"br-lan.*\" } ether saddr { aa:bb:cc:dd:ee:ff } counter drop"));
        assert!(nft.contains(
            "ip saddr 192.168.10.2 ip daddr 10.0.0.1 tcp dport 22 counter accept comment \"ferro-tuple:allow_admin_ssh\""
        ));
        assert!(nft.contains(
            "ip saddr 192.168.10.0/24 meta l4proto { tcp, udp } th dport 23-25 counter drop comment \"ferro-tuple:drop_telnet\""
        ));
        assert!(nft.contains(
            "ip6 saddr 2001:db8::/64 meta l4proto ipv6-icmp counter drop comment \"ferro-tuple:drop_v6_icmp\""
        ));
        assert!(!nft.contains("disabled_rule"));

        // 2. Port VLAN (`br-lan.10`) stays overlap-free (`{ "br-lan", "br-lan.*" }`), and
        //    custom bridge (`br-office.20`) adds `"br-office", "br-office.*"` cleanly.
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-lan.10'\n",
        )
        .unwrap();
        assert_eq!(resolve_lan_iif_patterns(Some(&dir)), vec!["br-lan", "br-lan.*"]);

        fs::write(
            dir.join("etc/config/network"),
            "config interface 'lan'\n\toption device 'br-office.20'\n",
        )
        .unwrap();
        let cfg_wl = BehaviorFilterConfig {
            mac_filter: MacFilterConfig {
                enabled: true,
                mode: "whitelist".to_string(),
                macs: vec!["02:11:22:33:44:55".to_string()],
            },
            ..BehaviorFilterConfig::default()
        };
        let nft_wl = render_behavior_nft(&cfg_wl, Some(&dir)).unwrap();
        assert!(nft_wl.contains(
            "iifname { \"br-office\", \"br-office.*\", \"br-lan\", \"br-lan.*\" } ether saddr != { 02:11:22:33:44:55 } counter drop"
        ));
        assert!(!nft_wl.contains("hook input"));

        // 3. Empty MAC whitelist drops LAN forward only (never router input management)
        let cfg_wl_empty = BehaviorFilterConfig {
            mac_filter: MacFilterConfig {
                enabled: true,
                mode: "whitelist".to_string(),
                macs: Vec::new(),
            },
            ..BehaviorFilterConfig::default()
        };
        let nft_wl_empty = render_behavior_nft(&cfg_wl_empty, Some(&dir)).unwrap();
        assert!(nft_wl_empty.contains(
            "iifname { \"br-office\", \"br-office.*\", \"br-lan\", \"br-lan.*\" } counter drop comment \"ferro-mac-whitelist-empty\""
        ));
        assert!(!nft_wl_empty.contains("hook input"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dhcp_lan_limit_clamping_respects_start_and_restores_on_disable() {
        assert_eq!(compute_dhcp_lan_limit(100, 32), (32, 154, false));
        assert_eq!(compute_dhcp_lan_limit(100, 200), (154, 154, true));
        assert_eq!(compute_dhcp_lan_limit(200, 100), (54, 54, true));
        assert_eq!(compute_dhcp_lan_limit(254, 10), (1, 1, true));

        let dir = temp_sysroot("dhcp_clamp");
        let board = BoardCapabilities::detect(Some(&dir));

        // Enable client_limit with 200 (start=100 -> clamped to 154)
        let r1 = handle_behavior_filter_post(
            &post_req(r#"{"client_limit":{"enabled":true,"max_clients":200}}"#),
            Some(&dir),
            &board,
            "req-1",
        );
        assert_eq!(r1.status, 200, "{}", resp_str(&r1));
        let b1 = resp_str(&r1);
        assert!(b1.contains("\"effective_limit\":154"));
        assert!(b1.contains("\"dhcp_start\":100"));
        assert!(b1.contains("\"dhcp_limit\":154"));
        assert!(b1.contains("\"clamped\":true"));

        // Verify /etc/config/dhcp updated lan.limit to 154 while preserving comments & wan section
        let dhcp_after = fs::read_to_string(dir.join("etc/config/dhcp")).unwrap();
        assert!(dhcp_after.contains("# preserved header comment"));
        assert!(dhcp_after.contains("option limit '154'"));
        assert!(dhcp_after.contains("config dhcp 'wan'"));

        // Disable client_limit -> restores original lan.limit '150' cleanly
        let r2 = handle_behavior_filter_post(
            &post_req(r#"{"client_limit":{"enabled":false,"max_clients":200}}"#),
            Some(&dir),
            &board,
            "req-2",
        );
        assert_eq!(r2.status, 200, "{}", resp_str(&r2));
        let dhcp_restored = fs::read_to_string(dir.join("etc/config/dhcp")).unwrap();
        assert!(dhcp_restored.contains("option limit '150'"));

        // P2: If admin raises dhcp.lan.start to 200 while client_limit is enabled, disabling
        // client_limit MUST clamp restored orig_dhcp_limit (150) to 254 - 200 = 54!
        let r3 = handle_behavior_filter_post(
            &post_req(r#"{"client_limit":{"enabled":true,"max_clients":32}}"#),
            Some(&dir),
            &board,
            "req-3",
        );
        assert_eq!(r3.status, 200, "{}", resp_str(&r3));
        fs::write(
            dir.join("etc/config/dhcp"),
            "config dhcp 'lan'\n\toption interface 'lan'\n\toption start '200'\n\toption limit '32'\n",
        )
        .unwrap();
        let r4 = handle_behavior_filter_post(
            &post_req(r#"{"client_limit":{"enabled":false,"max_clients":32}}"#),
            Some(&dir),
            &board,
            "req-4",
        );
        assert_eq!(r4.status, 200, "{}", resp_str(&r4));
        let dhcp_clamped_restore = fs::read_to_string(dir.join("etc/config/dhcp")).unwrap();
        assert!(dhcp_clamped_restore.contains("option limit '54'"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_handlers_roundtrip_persistence_files_and_validation_guards() {
        let dir = temp_sysroot("http_e2e");
        let board = BoardCapabilities::detect(Some(&dir));

        // 1. Validation rejections
        assert_eq!(
            handle_behavior_filter_post(&post_req("{}"), Some(&dir), &board, "e1").status,
            400
        );
        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"url_filter":{"enabled":true,"mode":"blacklist","domains":["bad.com;id"]}}"#),
                Some(&dir),
                &board,
                "e2"
            )
            .status,
            400
        );
        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"mac_filter":{"enabled":true,"mode":"blacklist","macs":["00:00:00:00:00:00"]}}"#),
                Some(&dir),
                &board,
                "e3"
            )
            .status,
            400
        );
        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"tuple_rules":[{"src_ip":"192.168.10.1","dst_ip":"2001:db8::1","proto":"tcp","action":"drop"}]}"#),
                Some(&dir),
                &board,
                "e4"
            )
            .status,
            400
        );
        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"tuple_rules":[{"src_ip":"192.168.10.1","proto":"icmp","dst_port":"80","action":"drop"}]}"#),
                Some(&dir),
                &board,
                "e5"
            )
            .status,
            400
        );
        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"client_limit":{"enabled":true,"max_clients":255}}"#),
                Some(&dir),
                &board,
                "e6"
            )
            .status,
            400
        );
        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"client_limit":{"enabled":true,"max_clients":0}}"#),
                Some(&dir),
                &board,
                "e7"
            )
            .status,
            400
        );

        assert_eq!(
            handle_behavior_filter_post(
                &post_req(r#"{"tuple_rules":[123,"bad"]}"#),
                Some(&dir),
                &board,
                "e8"
            )
            .status,
            400
        );

        // Seed legacy /tmp/dnsmasq.d copy to verify P1-2 cleans it up (zero double-load)
        fs::create_dir_all(dir.join("tmp/dnsmasq.d")).unwrap();
        fs::write(dir.join("tmp/dnsmasq.d/90-ferro-url-filter.conf"), "stale\n").unwrap();

        // 2. Full valid POST writes UCI + single /etc/dnsmasq.d drop-in + ruleset-post nft + DHCP
        let payload = r#"{
            "url_filter": {
                "enabled": true,
                "mode": "blacklist",
                "domains": ["https://Ads.Example.COM/banner?x=1", "tracker.example.org"]
            },
            "mac_filter": {
                "enabled": true,
                "mode": "blacklist",
                "macs": ["02-aa-bb-cc-dd-ee"]
            },
            "tuple_rules": [
                {
                    "id": "r1",
                    "name": "Block DNS",
                    "enabled": true,
                    "src_ip": "192.168.10.50",
                    "dst_ip": "8.8.8.8",
                    "proto": "udp",
                    "dst_port": "53",
                    "action": "drop"
                }
            ],
            "client_limit": {
                "enabled": true,
                "max_clients": 48
            }
        }"#;
        let post = handle_behavior_filter_post(&post_req(payload), Some(&dir), &board, "ok-1");
        assert_eq!(post.status, 200, "{}", resp_str(&post));

        assert!(dir.join("etc/config/ferro_behavior_filter").exists());
        assert!(!dir.join("tmp/dnsmasq.d/90-ferro-url-filter.conf").exists());
        assert!(dir.join("etc/dnsmasq.d/90-ferro-url-filter.conf").exists());
        assert!(dir
            .join("usr/share/nftables.d/ruleset-post/96-ferro-behavior-filter.nft")
            .exists());
        // Must NEVER pollute /etc/nftables.d/ with a nested `table` declaration
        assert!(!dir
            .join("etc/nftables.d/96-ferro-behavior-filter.nft")
            .exists());

        let dns_etc = fs::read_to_string(dir.join("etc/dnsmasq.d/90-ferro-url-filter.conf")).unwrap();
        assert!(dns_etc.contains("address=/ads.example.com/0.0.0.0\n"));

        // 3. GET reflects persisted state cleanly
        let get = handle_behavior_filter_get(Some(&dir), &board);
        assert_eq!(get.status, 200);
        let gb = resp_str(&get);
        assert!(gb.contains("\"ads.example.com\""));
        assert!(gb.contains("\"02:AA:BB:CC:DD:EE\""));
        assert!(gb.contains("\"id\":\"r1\""));
        assert!(gb.contains("\"max_clients\":48"));
        assert!(gb.contains("\"dhcp_limit\":48"));
        assert!(gb.contains("\"anti_lockout_forward_only\":true"));
        assert!(gb.contains("\"nft_active\":true"));

        // 4. Disable everything -> cleans up dnsmasq & nft artifacts cleanly
        let clear = handle_behavior_filter_post(
            &post_req(
                r#"{"url_filter":{"enabled":false},"mac_filter":{"enabled":false},"tuple_rules":[],"client_limit":{"enabled":false,"max_clients":48}}"#,
            ),
            Some(&dir),
            &board,
            "ok-2",
        );
        assert_eq!(clear.status, 200, "{}", resp_str(&clear));
        assert!(!dir.join("tmp/dnsmasq.d/90-ferro-url-filter.conf").exists());
        assert!(!dir.join("etc/dnsmasq.d/90-ferro-url-filter.conf").exists());
        assert!(!dir
            .join("usr/share/nftables.d/ruleset-post/96-ferro-behavior-filter.nft")
            .exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn enforces_max_bounds_for_domains_macs_and_tuple_rules() {
        let dir = temp_sysroot("bounds");
        let board = BoardCapabilities::detect(Some(&dir));

        let domains_129: Vec<String> = (0..129).map(|i| format!("\"d{i}.example.com\"")).collect();
        let body_dom = format!(
            "{{\"url_filter\":{{\"enabled\":true,\"mode\":\"blacklist\",\"domains\":[{}]}}}}",
            domains_129.join(",")
        );
        assert_eq!(
            handle_behavior_filter_post(&post_req(&body_dom), Some(&dir), &board, "b1").status,
            400
        );

        let macs_129: Vec<String> = (0..129)
            .map(|i| format!("\"02:00:00:00:{:02X}:{:02X}\"", (i >> 8) & 0xff, i & 0xff))
            .collect();
        let body_mac = format!(
            "{{\"mac_filter\":{{\"enabled\":true,\"mode\":\"blacklist\",\"macs\":[{}]}}}}",
            macs_129.join(",")
        );
        assert_eq!(
            handle_behavior_filter_post(&post_req(&body_mac), Some(&dir), &board, "b2").status,
            400
        );

        let rules_65: Vec<String> = (0..65)
            .map(|i| {
                format!(
                    "{{\"id\":\"r{i}\",\"src_ip\":\"192.168.10.{}\",\"proto\":\"tcp\",\"dst_port\":\"{}\",\"action\":\"drop\"}}",
                    (i % 200) + 1,
                    1000 + i
                )
            })
            .collect();
        let body_rules = format!("{{\"tuple_rules\":[{}]}}", rules_65.join(","));
        assert_eq!(
            handle_behavior_filter_post(&post_req(&body_rules), Some(&dir), &board, "b3").status,
            400
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
