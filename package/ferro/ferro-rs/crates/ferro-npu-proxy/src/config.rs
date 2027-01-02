// SPDX-License-Identifier: GPL-2.0-only
//! Configuration model, strict validation, and atomic `0600` UCI persistence
//! for `/etc/config/npu_proxy`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use ferro_common::locks::acquire_under;
use ferro_common::locks::FERRO_NPU_PROXY_LOCK;
use ferro_common::uci::UciPackage;
use ferro_fw::metadata::{
    META_MASK_PROXY_BYPASS, META_PROXY_NPU_VPS, META_PROXY_TUN_BYPASS,
};

pub const CONFIG_PATH: &str = "/etc/config/npu_proxy";
pub const DEFAULT_DEV_NAME: &str = "npu0";
pub const DEFAULT_TUNNEL_V4: &str = "10.251.0.2/30";
pub const DEFAULT_VPS_DNS: &str = "10.251.0.1";
pub const DEFAULT_CN_DNS: [&str; 1] = ["223.5.5.5"];
pub const DEFAULT_UDP_PORT: u16 = 51820;
pub const DEFAULT_CTRL_PORT: u16 = 51821;
pub const DEFAULT_ROUTE_TABLE: u32 = 43;
pub const DEFAULT_FWMARK: u32 = META_PROXY_NPU_VPS; // 0x0000_0300
pub const DEFAULT_MTU_FOU: u16 = 1400;
pub const DEFAULT_MSS_FOU: u16 = 1360;
pub const DEFAULT_MTU_IP6TNL: u16 = 1420;
pub const DEFAULT_MSS_IP6TNL: u16 = 1380;
pub const DEFAULT_MTU_SEC_UDP_V4: u16 = 1432;
pub const DEFAULT_MSS_SEC_UDP_V4: u16 = 1372;
pub const DEFAULT_MTU_SEC_UDP_V6: u16 = 1412;
pub const DEFAULT_MSS_SEC_UDP_V6: u16 = 1352;
pub const DEFAULT_CLASH_API_URL: &str = "http://127.0.0.1:9090";
pub const DEFAULT_CLASH_CONFIG_PATH: &str = "/etc/mihomo/config.yaml";
pub const DEFAULT_CLASH_VPS_GROUP: &str = "NPU-VPS";
pub const DEFAULT_MIHOMO_DNS_PORT: u16 = 1053;

/// Wire carrier beneath `dev npu0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CarrierMode {
    /// Outer IPv4 + UDP (28B, `encap fou encap-nocsum`), NAT/CGNAT-friendly via PPU Patch `773`.
    Fou,
    /// Outer IPv4 + UDP + 4B GUE header (32B, `encap gue encap-nocsum`), NAT/CGNAT-friendly via PPU Patch `773`.
    Gue,
    /// Fixed 40B outer IPv6 (`ip -6 tunnel mode ipip6 encaplimit none`), 100% HW offloaded TODAY via `319`+`340`+`380`.
    Ip6Tnl,
    /// Phase-2 `IDM <-> BTTL SEC` encrypted + obfuscated arbitrary-port UDP-GCM fastpath.
    SecUdp,
}

impl CarrierMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fou => "fou",
            Self::Gue => "gue",
            Self::Ip6Tnl => "ip6tnl",
            Self::SecUdp => "sec-udp",
        }
    }

    pub fn wire_code(self) -> u8 {
        match self {
            Self::Fou => 1,
            Self::Gue => 2,
            Self::Ip6Tnl => 3,
            Self::SecUdp => 4,
        }
    }

    pub fn from_wire_code(code: u8) -> Option<Self> {
        match code {
            1 => Some(Self::Fou),
            2 => Some(Self::Gue),
            3 => Some(Self::Ip6Tnl),
            4 => Some(Self::SecUdp),
            _ => None,
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "fou" | "udp" | "udp-fou" => Some(Self::Fou),
            "gue" | "udp-gue" => Some(Self::Gue),
            "ip6tnl" | "4in6" | "ipip6" => Some(Self::Ip6Tnl),
            "sec-udp" | "secudp" | "sec_udp" => Some(Self::SecUdp),
            _ => None,
        }
    }

    pub fn default_mtu_mss(self) -> (u16, u16) {
        self.default_mtu_mss_for_outer(false)
    }

    pub fn default_mtu_mss_for_outer(self, ipv6_outer: bool) -> (u16, u16) {
        match self {
            Self::Fou | Self::Gue => (DEFAULT_MTU_FOU, DEFAULT_MSS_FOU),
            Self::Ip6Tnl => (DEFAULT_MTU_IP6TNL, DEFAULT_MSS_IP6TNL),
            Self::SecUdp if ipv6_outer => (DEFAULT_MTU_SEC_UDP_V6, DEFAULT_MSS_SEC_UDP_V6),
            Self::SecUdp => (DEFAULT_MTU_SEC_UDP_V4, DEFAULT_MSS_SEC_UDP_V4),
        }
    }
}

/// Returns `true` when a `SecUdp` configuration targets an IPv6 outer endpoint
/// (`server_v6` configured and `server_v4` absent).
pub fn sec_udp_uses_ipv6_outer(cfg: &NpuProxyConfig) -> bool {
    let has_v4 = cfg
        .server_v4
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    let has_v6 = cfg
        .server_v6
        .as_deref()
        .map(str::trim)
        .is_some_and(|s| !s.is_empty());
    !has_v4 && has_v6
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NpuProxyConfig {
    pub enabled: bool,
    pub name: String,
    pub carrier: CarrierMode,
    pub server_v4: Option<String>,
    pub server_v6: Option<String>,
    pub udp_port: u16,
    pub local_udp_port: u16,
    pub ctrl_port: u16,
    pub psk: String,
    pub tunnel_id: u32,
    pub tunnel_v4: String,
    pub dev_name: String,
    pub fwmark: u32,
    pub route_table: u32,
    pub mtu: u16,
    pub mss: u16,
    pub route_mode: String,
    pub clash_split_brain: bool,
    pub clash_api_url: String,
    pub clash_config_path: String,
    pub clash_vps_group: String,
    pub mihomo_dns_port: u16,
    pub cn_dns: Vec<String>,
    pub vps_dns: String,
    pub force_overseas_ipv4: bool,
    pub block_dot: bool,
    pub fallback_mode: String,
    pub wan_iface: String,
    pub extra_vps_domains: Vec<String>,
    pub extra_airport_domains: Vec<String>,
}

impl Default for NpuProxyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            name: String::new(),
            carrier: CarrierMode::Fou,
            server_v4: None,
            server_v6: None,
            udp_port: DEFAULT_UDP_PORT,
            local_udp_port: DEFAULT_UDP_PORT,
            ctrl_port: DEFAULT_CTRL_PORT,
            psk: String::new(),
            tunnel_id: 1,
            tunnel_v4: DEFAULT_TUNNEL_V4.to_string(),
            dev_name: DEFAULT_DEV_NAME.to_string(),
            fwmark: DEFAULT_FWMARK,
            route_table: DEFAULT_ROUTE_TABLE,
            mtu: DEFAULT_MTU_FOU,
            mss: DEFAULT_MSS_FOU,
            route_mode: "split".to_string(),
            clash_split_brain: true,
            clash_api_url: DEFAULT_CLASH_API_URL.to_string(),
            clash_config_path: DEFAULT_CLASH_CONFIG_PATH.to_string(),
            clash_vps_group: DEFAULT_CLASH_VPS_GROUP.to_string(),
            mihomo_dns_port: DEFAULT_MIHOMO_DNS_PORT,
            cn_dns: DEFAULT_CN_DNS.iter().map(|s| (*s).to_string()).collect(),
            vps_dns: DEFAULT_VPS_DNS.to_string(),
            force_overseas_ipv4: true,
            block_dot: true,
            fallback_mode: "failopen".to_string(),
            wan_iface: String::new(),
            extra_vps_domains: Vec::new(),
            extra_airport_domains: Vec::new(),
        }
    }
}

pub fn is_valid_netdev_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// Strictly whitelist FerroOS NPU tunnel interface names (`^npu[0-9]{1,2}$`) so
/// `ip link del <dev_name>` can never touch `br-lan`/`pon`/`eth*`/`xfrm*`/`wg*`/`tun*`.
pub fn is_valid_npu_dev_name(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix("npu") else {
        return false;
    };
    (1..=2).contains(&suffix.len()) && suffix.bytes().all(|b| b.is_ascii_digit())
}

pub fn is_valid_rfc1035_domain(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || !d.contains('.') || d.starts_with('.') || d.ends_with('.') {
        return false;
    }
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let b = label.as_bytes();
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return false;
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return false;
        }
    }
    true
}

pub fn parse_cidr_v4(raw: &str) -> Result<(Ipv4Addr, u8), String> {
    let (ip_s, plen_s) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("invalid IPv4 CIDR '{raw}'"))?;
    let ip = ip_s
        .parse::<Ipv4Addr>()
        .map_err(|_| format!("invalid IPv4 address '{ip_s}'"))?;
    let plen = plen_s
        .parse::<u8>()
        .ok()
        .filter(|&p| (1..=32).contains(&p))
        .ok_or_else(|| format!("invalid IPv4 prefix length '{plen_s}'"))?;
    Ok((ip, plen))
}

pub fn parse_cidr_v6(raw: &str) -> Result<(Ipv6Addr, u8), String> {
    let (ip_s, plen_s) = raw
        .trim()
        .split_once('/')
        .ok_or_else(|| format!("invalid IPv6 CIDR '{raw}'"))?;
    let ip = ip_s
        .parse::<Ipv6Addr>()
        .map_err(|_| format!("invalid IPv6 address '{ip_s}'"))?;
    let plen = plen_s
        .parse::<u8>()
        .ok()
        .filter(|&p| (1..=128).contains(&p))
        .ok_or_else(|| format!("invalid IPv6 prefix length '{plen_s}'"))?;
    Ok((ip, plen))
}

/// Derive the VPS peer IPv4 from a `/30` tunnel CIDR (e.g. `10.251.0.2/30` -> `10.251.0.1`).
pub fn tunnel_peer_v4(cfg: &NpuProxyConfig) -> Option<Ipv4Addr> {
    let (addr, plen) = parse_cidr_v4(&cfg.tunnel_v4).ok()?;
    if plen != 30 {
        return None;
    }
    let bits = u32::from(addr);
    match bits & 3 {
        2 => Some(Ipv4Addr::from((bits & !3) | 1)),
        1 => Some(Ipv4Addr::from((bits & !3) | 2)),
        _ => None,
    }
}

fn parse_bool_uci(val: Option<&str>, default: bool) -> bool {
    match val.map(|s| s.trim().to_ascii_lowercase()).as_deref() {
        Some("1" | "true" | "yes" | "on") => true,
        Some("0" | "false" | "no" | "off") => false,
        _ => default,
    }
}

fn parse_u32_hex_or_dec(raw: &str) -> Option<u32> {
    let t = raw.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn has_unsafe_chars(s: &str) -> bool {
    s.bytes()
        .any(|b| b < 0x20 || b == 0x7f || matches!(b, b'"' | b'\'' | b'\\' | b'`' | b'$' | b';'))
}

/// Strict configuration validator (fail-closed before any UCI/nft/ip/dnsmasq mutation).
pub fn validate_config(cfg: &NpuProxyConfig) -> Result<(), String> {
    if !is_valid_npu_dev_name(&cfg.dev_name) {
        return Err(format!(
            "invalid dev_name '{}': must match ^npu[0-9]{{1,2}}$ (e.g. npu0)",
            cfg.dev_name
        ));
    }
    if let Some(ref v4) = cfg.server_v4 {
        let s = v4.trim();
        if !s.is_empty() && s.parse::<Ipv4Addr>().is_err() {
            return Err(format!("invalid server_v4 '{s}'"));
        }
    }
    if let Some(ref v6) = cfg.server_v6 {
        let s = v6.trim();
        if !s.is_empty() && s.parse::<Ipv6Addr>().is_err() {
            return Err(format!("invalid server_v6 '{s}'"));
        }
    }
    if cfg.udp_port == 0 {
        return Err("udp_port must be 1..=65535".to_string());
    }
    if cfg.local_udp_port == 0 {
        return Err("local_udp_port must be 1..=65535".to_string());
    }
    if cfg.ctrl_port == 0 {
        return Err("ctrl_port must be 1..=65535".to_string());
    }
    if cfg.psk.len() > 256 || has_unsafe_chars(&cfg.psk) {
        return Err("psk contains disallowed characters or exceeds 256 bytes".to_string());
    }
    if cfg.name.len() > 64 || has_unsafe_chars(&cfg.name) {
        return Err("name contains disallowed characters or exceeds 64 bytes".to_string());
    }
    parse_cidr_v4(&cfg.tunnel_v4)?;
    // Enforce FerroOS P0-04 / P0-06 fwmark ownership: must sit strictly inside META_MASK_PROXY_BYPASS
    // and never equal 0x0100 (TUN-XDP bypass excluded from @ft) or 0x0200 (direct bypass) or 0.
    if (cfg.fwmark & !META_MASK_PROXY_BYPASS) != 0
        || cfg.fwmark == 0
        || cfg.fwmark == META_PROXY_TUN_BYPASS
        || cfg.fwmark == ferro_fw::metadata::META_PROXY_DIRECT
    {
        return Err(format!(
            "fwmark 0x{:08x} must lie within ProxyBypass plane 0x{:08x} and not equal 0x0000/0x0100/0x0200",
            cfg.fwmark, META_MASK_PROXY_BYPASS
        ));
    }
    if !(1..=250).contains(&cfg.route_table) {
        return Err(format!("route_table {} out of range (1..=250)", cfg.route_table));
    }
    if !(1280..=1500).contains(&cfg.mtu) {
        return Err(format!("mtu {} out of range (1280..=1500)", cfg.mtu));
    }
    if !(536..=1460).contains(&cfg.mss) || cfg.mss + 40 > cfg.mtu {
        return Err(format!("mss {} invalid for mtu {}", cfg.mss, cfg.mtu));
    }
    if !matches!(cfg.route_mode.as_str(), "split" | "global") {
        return Err(format!(
            "route_mode '{}' must be 'split' or 'global'",
            cfg.route_mode
        ));
    }
    if !matches!(cfg.fallback_mode.as_str(), "failopen" | "mihomo") {
        return Err(format!(
            "fallback_mode '{}' must be 'failopen' or 'mihomo'",
            cfg.fallback_mode
        ));
    }
    if cfg.cn_dns.is_empty() || cfg.cn_dns.len() > 8 {
        return Err("cn_dns must contain 1..=8 valid IP addresses".to_string());
    }
    for ns in &cfg.cn_dns {
        let trimmed = ns.trim();
        if trimmed != ns || has_unsafe_chars(ns) {
            return Err(format!("invalid cn_dns entry '{ns}'"));
        }
        match trimmed.parse::<IpAddr>() {
            Ok(ip) if !ip.is_unspecified() => {}
            _ => return Err(format!("invalid cn_dns entry '{ns}'")),
        }
    }
    match cfg.vps_dns.trim().parse::<IpAddr>() {
        Ok(IpAddr::V4(ip4)) if !ip4.is_unspecified() => {}
        Ok(IpAddr::V4(_)) => {
            return Err(format!(
                "invalid vps_dns '{}': must not be unspecified",
                cfg.vps_dns
            ));
        }
        Ok(IpAddr::V6(_)) => {
            return Err(format!(
                "invalid vps_dns '{}': IPv6 vps_dns is not supported until IPv6 inner routing is supported (must be IPv4)",
                cfg.vps_dns
            ));
        }
        Err(_) => {
            return Err(format!("invalid vps_dns '{}'", cfg.vps_dns));
        }
    }
    if cfg.mihomo_dns_port == 0 {
        return Err("mihomo_dns_port must be 1..=65535".to_string());
    }
    if !cfg.wan_iface.is_empty() && !is_valid_netdev_name(&cfg.wan_iface) {
        return Err(format!("invalid wan_iface '{}'", cfg.wan_iface));
    }
    if has_unsafe_chars(&cfg.clash_vps_group) || cfg.clash_vps_group.is_empty() {
        return Err("invalid clash_vps_group".to_string());
    }
    for d in cfg
        .extra_vps_domains
        .iter()
        .chain(cfg.extra_airport_domains.iter())
    {
        if !is_valid_rfc1035_domain(&d.to_ascii_lowercase()) {
            return Err(format!("invalid custom domain '{d}'"));
        }
    }
    Ok(())
}

/// Validate that the configured carrier actually has its required endpoint IP set before `up`.
pub fn validate_for_bringup(cfg: &NpuProxyConfig) -> Result<(), String> {
    validate_config(cfg)?;
    match cfg.carrier {
        CarrierMode::Fou | CarrierMode::Gue => {
            if cfg
                .server_v4
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err("UDP FOU/GUE 模式需要配置 VPS 公网 IPv4 地址 (server_v4)".to_string());
            }
        }
        CarrierMode::Ip6Tnl => {
            if cfg
                .server_v6
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .is_none()
            {
                return Err("IPv6 4in6 模式需要配置 VPS 公网 IPv6 地址 (server_v6)".to_string());
            }
        }
        CarrierMode::SecUdp => {
            let has_v4 = cfg
                .server_v4
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            let has_v6 = cfg
                .server_v6
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty());
            if !has_v4 && !has_v6 {
                return Err(
                    "SecUDP 加密隧道模式需要配置 VPS 公网 IPv4 (server_v4) 或 IPv6 (server_v6)"
                        .to_string(),
                );
            }
            if cfg.psk.trim().is_empty() {
                return Err(
                    "SecUDP 加密隧道模式必须配置非空预共享密钥 (psk)".to_string(),
                );
            }
        }
    }
    Ok(())
}

/// Load `/etc/config/npu_proxy` (falling back cleanly to defaults if absent).
pub fn load_config(root: &Path) -> Result<NpuProxyConfig, String> {
    let pkg = UciPackage::load_or_empty(root, "npu_proxy")
        .map_err(|e| format!("failed loading /etc/config/npu_proxy: {e}"))?;
    let mut cfg = NpuProxyConfig::default();

    let spec = if pkg.section_by_name("main").is_some() {
        Some("main".to_string())
    } else {
        pkg.sections_of_type("npu_proxy").first().map(|sec| {
            sec.name()
                .map(str::to_string)
                .unwrap_or_else(|| "@npu_proxy[0]".to_string())
        })
    };
    let Some(s) = spec else {
        return Ok(cfg);
    };

    cfg.enabled = parse_bool_uci(pkg.get(&s, "enabled"), false);
    if let Some(n) = pkg.get(&s, "name") {
        cfg.name = n.trim().to_string();
    }
    if let Some(c) = pkg.get(&s, "carrier").and_then(CarrierMode::parse) {
        cfg.carrier = c;
    }
    cfg.server_v4 = pkg
        .get(&s, "server_v4")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    cfg.server_v6 = pkg
        .get(&s, "server_v6")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string);
    if let Some(p) = pkg.get(&s, "udp_port").and_then(|v| v.parse::<u16>().ok()) {
        cfg.udp_port = p;
    }
    if let Some(p) = pkg
        .get(&s, "local_udp_port")
        .and_then(|v| v.parse::<u16>().ok())
    {
        cfg.local_udp_port = p;
    } else {
        cfg.local_udp_port = cfg.udp_port;
    }
    if let Some(p) = pkg.get(&s, "ctrl_port").and_then(|v| v.parse::<u16>().ok()) {
        cfg.ctrl_port = p;
    }
    if let Some(psk) = pkg.get(&s, "psk") {
        cfg.psk = psk.trim().to_string();
    }
    if let Some(tid) = pkg.get(&s, "tunnel_id").and_then(|v| v.parse::<u32>().ok()) {
        cfg.tunnel_id = tid;
    }
    if let Some(t4) = pkg.get(&s, "tunnel_v4").filter(|v| !v.trim().is_empty()) {
        cfg.tunnel_v4 = t4.trim().to_string();
    }
    if let Some(dev) = pkg.get(&s, "dev_name").filter(|v| !v.trim().is_empty()) {
        cfg.dev_name = dev.trim().to_string();
    }
    if let Some(m) = pkg.get(&s, "fwmark").and_then(parse_u32_hex_or_dec) {
        cfg.fwmark = m;
    }
    if let Some(rt) = pkg
        .get(&s, "route_table")
        .and_then(|v| v.parse::<u32>().ok())
    {
        cfg.route_table = rt;
    }
    let (def_mtu, def_mss) = cfg
        .carrier
        .default_mtu_mss_for_outer(sec_udp_uses_ipv6_outer(&cfg));
    cfg.mtu = pkg
        .get(&s, "mtu")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(def_mtu);
    cfg.mss = pkg
        .get(&s, "mss")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(def_mss);
    if let Some(rm) = pkg.get(&s, "route_mode").filter(|v| !v.trim().is_empty()) {
        cfg.route_mode = rm.trim().to_ascii_lowercase();
    }
    cfg.clash_split_brain = parse_bool_uci(pkg.get(&s, "clash_split_brain"), true);
    if let Some(url) = pkg.get(&s, "clash_api_url").filter(|v| !v.trim().is_empty()) {
        cfg.clash_api_url = url.trim().to_string();
    }
    if let Some(p) = pkg
        .get(&s, "clash_config_path")
        .filter(|v| !v.trim().is_empty())
    {
        cfg.clash_config_path = p.trim().to_string();
    }
    if let Some(g) = pkg
        .get(&s, "clash_vps_group")
        .filter(|v| !v.trim().is_empty())
    {
        cfg.clash_vps_group = g.trim().to_string();
    }
    if let Some(p) = pkg
        .get(&s, "mihomo_dns_port")
        .and_then(|v| v.parse::<u16>().ok())
    {
        cfg.mihomo_dns_port = p;
    }
    let list_cn_dns = pkg.get_list(&s, "cn_dns");
    if !list_cn_dns.is_empty() {
        cfg.cn_dns = list_cn_dns
            .into_iter()
            .flat_map(|item| item.split(|ch: char| matches!(ch, ' ' | '\t' | ',')))
            .filter(|tok| !tok.is_empty())
            .map(str::to_string)
            .collect();
    } else if let Some(c) = pkg.get(&s, "cn_dns").filter(|v| !v.trim().is_empty()) {
        cfg.cn_dns = c
            .trim()
            .split(|ch: char| matches!(ch, ' ' | '\t' | ','))
            .filter(|tok| !tok.is_empty())
            .map(str::to_string)
            .collect();
    }
    if cfg.cn_dns.is_empty() {
        cfg.cn_dns = DEFAULT_CN_DNS.iter().map(|s| (*s).to_string()).collect();
    }
    if let Some(v) = pkg.get(&s, "vps_dns").filter(|v| !v.trim().is_empty()) {
        cfg.vps_dns = v.trim().to_string();
    }
    cfg.force_overseas_ipv4 = parse_bool_uci(pkg.get(&s, "force_overseas_ipv4"), true);
    cfg.block_dot = parse_bool_uci(pkg.get(&s, "block_dot"), true);
    if let Some(fb) = pkg
        .get(&s, "fallback_mode")
        .filter(|v| !v.trim().is_empty())
    {
        cfg.fallback_mode = fb.trim().to_ascii_lowercase();
    }
    if let Some(w) = pkg.get(&s, "wan_iface") {
        cfg.wan_iface = w.trim().to_string();
    }
    cfg.extra_vps_domains = pkg
        .get_list(&s, "extra_vps_domain")
        .into_iter()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .collect();
    cfg.extra_airport_domains = pkg
        .get_list(&s, "extra_airport_domain")
        .into_iter()
        .map(|v| v.trim().to_ascii_lowercase())
        .filter(|v| !v.is_empty())
        .collect();

    Ok(cfg)
}

/// Render `/etc/config/npu_proxy` UCI text (caller can feed into atomic save or `TxBundle`).
pub fn render_uci_config(root: &Path, cfg: &NpuProxyConfig) -> Result<String, String> {
    validate_config(cfg)?;
    let mut pkg = UciPackage::load_or_empty(root, "npu_proxy")
        .map_err(|e| format!("failed loading /etc/config/npu_proxy: {e}"))?;
    let spec = if pkg.section_by_name("main").is_some() {
        "main".to_string()
    } else if let Some(first) = pkg.sections_of_type("npu_proxy").first() {
        first
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| "@npu_proxy[0]".to_string())
    } else {
        pkg.ensure_named_section("npu_proxy", "main");
        "main".to_string()
    };

    pkg.set(&spec, "enabled", if cfg.enabled { "1" } else { "0" });
    if cfg.name.is_empty() {
        pkg.delete_option(&spec, "name");
    } else {
        pkg.set(&spec, "name", &cfg.name);
    }
    pkg.set(&spec, "carrier", cfg.carrier.as_str());
    match cfg
        .server_v4
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v4) => {
            pkg.set(&spec, "server_v4", v4);
        }
        None => {
            pkg.delete_option(&spec, "server_v4");
        }
    }
    match cfg
        .server_v6
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(v6) => {
            pkg.set(&spec, "server_v6", v6);
        }
        None => {
            pkg.delete_option(&spec, "server_v6");
        }
    }
    pkg.set(&spec, "udp_port", &cfg.udp_port.to_string());
    pkg.set(&spec, "local_udp_port", &cfg.local_udp_port.to_string());
    pkg.set(&spec, "ctrl_port", &cfg.ctrl_port.to_string());
    if cfg.psk.is_empty() {
        pkg.delete_option(&spec, "psk");
    } else {
        pkg.set(&spec, "psk", &cfg.psk);
    }
    pkg.set(&spec, "tunnel_id", &cfg.tunnel_id.to_string());
    pkg.set(&spec, "tunnel_v4", &cfg.tunnel_v4);
    pkg.set(&spec, "dev_name", &cfg.dev_name);
    pkg.set(&spec, "fwmark", &format!("0x{:04x}", cfg.fwmark));
    pkg.set(&spec, "route_table", &cfg.route_table.to_string());
    pkg.set(&spec, "mtu", &cfg.mtu.to_string());
    pkg.set(&spec, "mss", &cfg.mss.to_string());
    pkg.set(&spec, "route_mode", &cfg.route_mode);
    pkg.set(
        &spec,
        "clash_split_brain",
        if cfg.clash_split_brain { "1" } else { "0" },
    );
    pkg.set(&spec, "clash_api_url", &cfg.clash_api_url);
    pkg.set(&spec, "clash_config_path", &cfg.clash_config_path);
    pkg.set(&spec, "clash_vps_group", &cfg.clash_vps_group);
    pkg.set(&spec, "mihomo_dns_port", &cfg.mihomo_dns_port.to_string());
    pkg.set(&spec, "cn_dns", &cfg.cn_dns.join(" "));
    pkg.set(&spec, "vps_dns", &cfg.vps_dns);
    pkg.set(
        &spec,
        "force_overseas_ipv4",
        if cfg.force_overseas_ipv4 { "1" } else { "0" },
    );
    pkg.set(&spec, "block_dot", if cfg.block_dot { "1" } else { "0" });
    pkg.set(&spec, "fallback_mode", &cfg.fallback_mode);
    if cfg.wan_iface.is_empty() {
        pkg.delete_option(&spec, "wan_iface");
    } else {
        pkg.set(&spec, "wan_iface", &cfg.wan_iface);
    }
    if cfg.extra_vps_domains.is_empty() {
        pkg.delete_option(&spec, "extra_vps_domain");
    } else {
        let refs: Vec<&str> = cfg.extra_vps_domains.iter().map(String::as_str).collect();
        pkg.set_list(&spec, "extra_vps_domain", &refs);
    }
    if cfg.extra_airport_domains.is_empty() {
        pkg.delete_option(&spec, "extra_airport_domain");
    } else {
        let refs: Vec<&str> = cfg
            .extra_airport_domains
            .iter()
            .map(String::as_str)
            .collect();
        pkg.set_list(&spec, "extra_airport_domain", &refs);
    }
    Ok(pkg.render())
}

/// Atomically persist `/etc/config/npu_proxy` (`0600`) assuming caller holds `FERRO_NPU_PROXY_LOCK`.
pub fn save_config_locked(root: &Path, cfg: &NpuProxyConfig) -> Result<(), String> {
    let rendered = render_uci_config(root, cfg)?;
    let path = crate::sys::resolve_root(root, "/etc/config/npu_proxy");
    ferro_common::atomic_io::write_atomic_str(&path, &rendered, 0o600)
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
}

/// Save `/etc/config/npu_proxy` acquiring `FERRO_NPU_PROXY_LOCK`.
pub fn save_config(root: &Path, cfg: &NpuProxyConfig) -> Result<(), String> {
    let _lock = acquire_under(root, FERRO_NPU_PROXY_LOCK)
        .map_err(|e| format!("failed acquiring npu-proxy lock: {e}"))?;
    save_config_locked(root, cfg)
}

pub fn set_uci_enabled_locked(root: &Path, enabled: bool) -> Result<(), String> {
    let mut cfg = load_config(root)?;
    cfg.enabled = enabled;
    save_config_locked(root, &cfg)
}
