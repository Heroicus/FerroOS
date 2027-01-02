// SPDX-License-Identifier: GPL-2.0-only
//! Lossless UCI schema, parser, serializer, and strict validators for `/etc/config/ferro_gate`.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use ferro_common::atomic_io::write_atomic;
use ferro_common::tx::resolve_sysroot_path;
use ferro_common::uci::{UciPackage, UciSection};
use ferro_sys::json::JsonWriter;

pub const FERRO_GATE_UCI_PATH: &str = "/etc/config/ferro_gate";
pub const DEFAULT_METRICS_SOCK: &str = "/run/ferro/gate.sock";
pub const DEFAULT_CERTS_DIR: &str = "/etc/ferro-gate/certs";
pub const DEFAULT_STUN_SERVER: &str = "stun.miwifi.com:3478";
pub const MAX_LISTENERS: usize = 16;
pub const MAX_SITES: usize = 64;
pub const MAX_ACME_CERTS: usize = 32;
pub const MAX_STUN_RULES: usize = 16;
pub const MAX_ALLOWLIST_ITEMS: usize = 64;
pub const MAX_PROTECTED_PORTS: usize = 32;
pub const MAX_CONNS_CEILING: u32 = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerProto {
    Http,
    Https,
    Mux,
}

impl ListenerProto {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "https" => Self::Https,
            "mux" => Self::Mux,
            _ => Self::Http,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Http => "http",
            Self::Https => "https",
            Self::Mux => "mux",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DefaultAction {
    Drop444,
    RedirectHttps,
    Fixed200,
}

impl DefaultAction {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "redirect_https" => Self::RedirectHttps,
            "fixed_200" => Self::Fixed200,
            _ => Self::Drop444,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Drop444 => "drop_444",
            Self::RedirectHttps => "redirect_https",
            Self::Fixed200 => "fixed_200",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteMode {
    Proxy,
    TlsPassthrough,
    Redirect,
    Static,
    Fixed,
}

impl SiteMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "tls_passthrough" | "passthrough" => Self::TlsPassthrough,
            "redirect" => Self::Redirect,
            "static" => Self::Static,
            "fixed" => Self::Fixed,
            _ => Self::Proxy,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Proxy => "proxy",
            Self::TlsPassthrough => "tls_passthrough",
            Self::Redirect => "redirect",
            Self::Static => "static",
            Self::Fixed => "fixed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcmeCa {
    LetsEncrypt,
    LetsEncryptStaging,
    ZeroSsl,
}

impl AcmeCa {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "letsencrypt_staging" | "staging" => Self::LetsEncryptStaging,
            "zerossl" => Self::ZeroSsl,
            _ => Self::LetsEncrypt,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::LetsEncrypt => "letsencrypt",
            Self::LetsEncryptStaging => "letsencrypt_staging",
            Self::ZeroSsl => "zerossl",
        }
    }

    pub fn directory_url(&self) -> &'static str {
        match self {
            Self::LetsEncrypt => "https://acme-v02.api.letsencrypt.org/directory",
            Self::LetsEncryptStaging => "https://acme-staging-v02.api.letsencrypt.org/directory",
            Self::ZeroSsl => "https://acme.zerossl.com/v2/DV90",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StunProto {
    Tcp,
    Udp,
}

impl StunProto {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "udp" => Self::Udp,
            _ => Self::Tcp,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateGlobal {
    pub enabled: bool,
    pub max_conns: u32,
    pub metrics_sock: String,
    pub certs_dir: String,
    pub acme_auto_renew: bool,
}

impl Default for GateGlobal {
    fn default() -> Self {
        Self {
            enabled: false,
            max_conns: 256,
            metrics_sock: DEFAULT_METRICS_SOCK.to_string(),
            certs_dir: DEFAULT_CERTS_DIR.to_string(),
            acme_auto_renew: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub listen_addr: String,
    pub port: u16,
    pub protocol: ListenerProto,
    pub default_action: DefaultAction,
    pub mux_ssh_target: String,
    pub mux_fallback_target: String,
    pub tls_cert_id: String,
    pub waf_enabled: bool,
    pub waf_rps: u32,
    pub waf_burst: u32,
    pub waf_block_ua: Vec<String>,
    pub waf_escalate_ips: bool,
}

impl Default for ListenerConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            listen_addr: "::".to_string(),
            port: 8443,
            protocol: ListenerProto::Mux,
            default_action: DefaultAction::Drop444,
            mux_ssh_target: String::new(),
            mux_fallback_target: String::new(),
            tls_cert_id: String::new(),
            waf_enabled: true,
            waf_rps: 30,
            waf_burst: 60,
            waf_block_ua: Vec::new(),
            waf_escalate_ips: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub listener_id: String,
    pub domains: Vec<String>,
    pub path_prefix: String,
    pub mode: SiteMode,
    pub upstreams: Vec<String>,
    pub backup_upstreams: Vec<String>,
    pub static_root: String,
    pub redirect_url: String,
    pub fixed_status: u16,
    pub fixed_body: String,
    pub tls_cert_id: String,
    pub health_path: String,
    pub strip_prefix: bool,
    pub preserve_host: bool,
    pub group: String,
}

impl Default for SiteConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            listener_id: String::new(),
            domains: Vec::new(),
            path_prefix: "/".to_string(),
            mode: SiteMode::Proxy,
            upstreams: Vec::new(),
            backup_upstreams: Vec::new(),
            static_root: String::new(),
            redirect_url: String::new(),
            fixed_status: 200,
            fixed_body: "OK".to_string(),
            tls_cert_id: String::new(),
            health_path: String::new(),
            strip_prefix: false,
            preserve_host: true,
            group: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub domains: Vec<String>,
    pub ca: AcmeCa,
    pub email: String,
    pub dns_provider: String,
    pub ddns_section: String,
    pub api_id: String,
    pub api_secret: String,
    pub zone: String,
    pub apply_to_uhttpd: bool,
    pub renew_before_days: u32,
    pub last_issued_at: u64,
    pub expires_at: u64,
    pub last_error: String,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            domains: Vec::new(),
            ca: AcmeCa::LetsEncrypt,
            email: String::new(),
            dns_provider: "alidns".to_string(),
            ddns_section: String::new(),
            api_id: String::new(),
            api_secret: String::new(),
            zone: String::new(),
            apply_to_uhttpd: false,
            renew_before_days: 30,
            last_issued_at: 0,
            expires_at: 0,
            last_error: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StunConfig {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub protocol: StunProto,
    pub listen_port: u16,
    pub target_addr: String,
    pub target_port: u16,
    pub stun_server: String,
    pub keepalive_sec: u32,
    pub sync_fw4: bool,
    pub sync_dns_provider: String,
    pub sync_ddns_section: String,
    pub sync_dns_domain: String,
    pub sync_dns_record_type: String,
    pub sync_webhook_url: String,
    pub mapped_ip: String,
    pub mapped_port: u16,
    pub last_probe_at: u64,
    pub last_error: String,
}

impl Default for StunConfig {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            protocol: StunProto::Tcp,
            listen_port: 18443,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8443,
            stun_server: DEFAULT_STUN_SERVER.to_string(),
            keepalive_sec: 25,
            sync_fw4: true,
            sync_dns_provider: String::new(),
            sync_ddns_section: String::new(),
            sync_dns_domain: String::new(),
            sync_dns_record_type: "TXT".to_string(),
            sync_webhook_url: String::new(),
            mapped_ip: String::new(),
            mapped_port: 0,
            last_probe_at: 0,
            last_error: String::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecConfig {
    pub ips_enabled: bool,
    pub ban_ttl_sec: u32,
    pub ssh_bruteforce_limit: u32,
    pub web_bruteforce_limit: u32,
    pub port_scan_limit: u32,
    pub protected_ports: Vec<u16>,
    pub allowlist: Vec<String>,
    pub knock_enabled: bool,
    pub knock_sequence: Vec<u16>,
    pub knock_stage_ttl_sec: u32,
    pub knock_open_ttl_sec: u32,
    pub knock_target_ports: Vec<u16>,
}

impl Default for SecConfig {
    fn default() -> Self {
        Self {
            ips_enabled: false,
            ban_ttl_sec: 3600,
            ssh_bruteforce_limit: 6,
            web_bruteforce_limit: 40,
            port_scan_limit: 15,
            protected_ports: vec![22, 80, 443],
            allowlist: Vec::new(),
            knock_enabled: false,
            knock_sequence: vec![21345, 34567, 45678],
            knock_stage_ttl_sec: 15,
            knock_open_ttl_sec: 600,
            knock_target_ports: vec![22],
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GateConfig {
    pub global: GateGlobal,
    pub listeners: Vec<ListenerConfig>,
    pub sites: Vec<SiteConfig>,
    pub acme: Vec<AcmeConfig>,
    pub stuns: Vec<StunConfig>,
    pub sec: SecConfig,
}

impl GateConfig {
    /// Strict zero-bloat invariant: returns `true` ONLY when `global.enabled` is true
    /// AND at least one proxy listener or STUN hole-punch rule is enabled.
    /// Native nftables IPS/Knock and one-shot cron ACME require ZERO resident daemon.
    pub fn needs_daemon(&self) -> bool {
        if !self.global.enabled {
            return false;
        }
        self.listeners.iter().any(|l| l.enabled) || self.stuns.iter().any(|s| s.enabled)
    }

    /// Returns `true` if any kernel-native `nftables` IPS or Port Knocking rule is active.
    pub fn needs_nft_sec(&self) -> bool {
        self.sec.ips_enabled || self.sec.knock_enabled
    }

    /// Load from `<sysroot>/etc/config/ferro_gate` (missing file -> clean default-OFF config).
    pub fn load(sysroot: Option<&Path>) -> Result<Self, String> {
        let path = resolve_sysroot_path(sysroot, FERRO_GATE_UCI_PATH);
        if !path.is_file() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(&path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::parse_uci(&raw)
    }

    /// Atomically write to `<sysroot>/etc/config/ferro_gate` (0600 because ACME secrets may exist).
    pub fn save(&self, sysroot: Option<&Path>) -> Result<PathBuf, String> {
        self.validate()?;
        let path = resolve_sysroot_path(sysroot, FERRO_GATE_UCI_PATH);
        let text = self.render_uci();
        write_atomic(&path, text.as_bytes(), 0o600)
            .map_err(|e| format!("failed to save {}: {e}", path.display()))?;
        Ok(path)
    }

    pub fn parse_uci(raw: &str) -> Result<Self, String> {
        let pkg = UciPackage::parse(raw);
        let mut cfg = Self::default();

        let mut seen_global = false;
        let mut seen_canonical_sec = false;
        for sec in pkg.sections() {
            match sec.stype() {
                "global" => {
                    if seen_global {
                        return Err("duplicate 'global' section in /etc/config/ferro_gate".to_string());
                    }
                    seen_global = true;
                    cfg.global.enabled = opt_bool(sec, "enabled", false);
                    cfg.global.max_conns = opt_u32(sec, "max_conns", 256).clamp(16, MAX_CONNS_CEILING);
                    if let Some(s) = opt_str(sec, "metrics_sock") {
                        cfg.global.metrics_sock = s;
                    }
                    if let Some(s) = opt_str(sec, "certs_dir") {
                        cfg.global.certs_dir = s;
                    }
                    cfg.global.acme_auto_renew = opt_bool(sec, "acme_auto_renew", true);
                }
                "listener" => {
                    let id = sec.name.clone().unwrap_or_default();
                    if id.is_empty() {
                        continue;
                    }
                    let mut l = ListenerConfig::default();
                    l.id = id;
                    l.name = opt_str(sec, "name").unwrap_or_else(|| l.id.clone());
                    l.enabled = opt_bool(sec, "enabled", true);
                    l.listen_addr = opt_str(sec, "listen_addr").unwrap_or_else(|| "::".to_string());
                    l.port = opt_u16(sec, "port", 8443);
                    l.protocol = ListenerProto::parse(sec.get("protocol").unwrap_or("mux"));
                    l.default_action =
                        DefaultAction::parse(sec.get("default_action").unwrap_or("drop_444"));
                    l.mux_ssh_target = opt_str(sec, "mux_ssh_target").unwrap_or_default();
                    l.mux_fallback_target = opt_str(sec, "mux_fallback_target").unwrap_or_default();
                    l.tls_cert_id = opt_str(sec, "tls_cert_id").unwrap_or_default();
                    l.waf_enabled = opt_bool(sec, "waf_enabled", true);
                    l.waf_rps = opt_u32(sec, "waf_rps", 30);
                    l.waf_burst = opt_u32(sec, "waf_burst", 60);
                    l.waf_block_ua = opt_list(sec, "waf_block_ua");
                    l.waf_escalate_ips = opt_bool(sec, "waf_escalate_ips", false);
                    cfg.listeners.push(l);
                }
                "site" => {
                    let id = sec.name.clone().unwrap_or_default();
                    if id.is_empty() {
                        continue;
                    }
                    let mut s = SiteConfig::default();
                    s.id = id;
                    s.name = opt_str(sec, "name").unwrap_or_else(|| s.id.clone());
                    s.enabled = opt_bool(sec, "enabled", true);
                    s.listener_id = opt_str(sec, "listener_id").unwrap_or_default();
                    s.domains = opt_list(sec, "domain");
                    s.path_prefix = opt_str(sec, "path_prefix").unwrap_or_else(|| "/".to_string());
                    s.mode = SiteMode::parse(sec.get("mode").unwrap_or("proxy"));
                    s.upstreams = opt_list(sec, "upstream");
                    s.backup_upstreams = opt_list(sec, "backup_upstream");
                    s.static_root = opt_str(sec, "static_root").unwrap_or_default();
                    s.redirect_url = opt_str(sec, "redirect_url").unwrap_or_default();
                    s.fixed_status = opt_u16(sec, "fixed_status", 200);
                    s.fixed_body = opt_str(sec, "fixed_body").unwrap_or_else(|| "OK".to_string());
                    s.tls_cert_id = opt_str(sec, "tls_cert_id").unwrap_or_default();
                    s.health_path = opt_str(sec, "health_path").unwrap_or_default();
                    s.strip_prefix = opt_bool(sec, "strip_prefix", false);
                    s.preserve_host = opt_bool(sec, "preserve_host", true);
                    s.group = opt_str(sec, "group").unwrap_or_default();
                    cfg.sites.push(s);
                }
                "acme" => {
                    let id = sec.name.clone().unwrap_or_default();
                    if id.is_empty() {
                        continue;
                    }
                    let mut a = AcmeConfig::default();
                    a.id = id;
                    a.name = opt_str(sec, "name").unwrap_or_else(|| a.id.clone());
                    a.enabled = opt_bool(sec, "enabled", true);
                    a.domains = opt_list(sec, "domain");
                    a.ca = AcmeCa::parse(sec.get("ca").unwrap_or("letsencrypt"));
                    a.email = opt_str(sec, "email").unwrap_or_default();
                    a.dns_provider =
                        opt_str(sec, "dns_provider").unwrap_or_else(|| "alidns".to_string());
                    a.ddns_section = opt_str(sec, "ddns_section").unwrap_or_default();
                    a.api_id = opt_str(sec, "api_id").unwrap_or_default();
                    a.api_secret = opt_str(sec, "api_secret").unwrap_or_default();
                    a.zone = opt_str(sec, "zone").unwrap_or_default();
                    a.apply_to_uhttpd = opt_bool(sec, "apply_to_uhttpd", false);
                    a.renew_before_days = opt_u32(sec, "renew_before_days", 30).clamp(1, 60);
                    a.last_issued_at = opt_u64(sec, "last_issued_at", 0);
                    a.expires_at = opt_u64(sec, "expires_at", 0);
                    a.last_error = opt_str(sec, "last_error").unwrap_or_default();
                    cfg.acme.push(a);
                }
                "stun" => {
                    let id = sec.name.clone().unwrap_or_default();
                    if id.is_empty() {
                        continue;
                    }
                    let mut st = StunConfig::default();
                    st.id = id;
                    st.name = opt_str(sec, "name").unwrap_or_else(|| st.id.clone());
                    st.enabled = opt_bool(sec, "enabled", true);
                    st.protocol = StunProto::parse(sec.get("protocol").unwrap_or("tcp"));
                    st.listen_port = opt_u16(sec, "listen_port", 18443);
                    st.target_addr =
                        opt_str(sec, "target_addr").unwrap_or_else(|| "127.0.0.1".to_string());
                    st.target_port = opt_u16(sec, "target_port", 8443);
                    st.stun_server = opt_str(sec, "stun_server")
                        .unwrap_or_else(|| DEFAULT_STUN_SERVER.to_string());
                    st.keepalive_sec = opt_u32(sec, "keepalive_sec", 25).clamp(5, 300);
                    st.sync_fw4 = opt_bool(sec, "sync_fw4", true);
                    st.sync_dns_provider = opt_str(sec, "sync_dns_provider").unwrap_or_default();
                    st.sync_ddns_section = opt_str(sec, "sync_ddns_section").unwrap_or_default();
                    st.sync_dns_domain = opt_str(sec, "sync_dns_domain").unwrap_or_default();
                    st.sync_dns_record_type =
                        opt_str(sec, "sync_dns_record_type").unwrap_or_else(|| "TXT".to_string());
                    st.sync_webhook_url = opt_str(sec, "sync_webhook_url").unwrap_or_default();
                    st.mapped_ip = opt_str(sec, "mapped_ip").unwrap_or_default();
                    st.mapped_port = opt_u16(sec, "mapped_port", 0);
                    st.last_probe_at = opt_u64(sec, "last_probe_at", 0);
                    st.last_error = opt_str(sec, "last_error").unwrap_or_default();
                    cfg.stuns.push(st);
                }
                "sec" => {
                    let is_canonical = sec.name.as_deref() == Some("sec");
                    if seen_canonical_sec && !is_canonical {
                        continue;
                    }
                    if is_canonical {
                        seen_canonical_sec = true;
                    }
                    cfg.sec.ips_enabled = opt_bool(sec, "ips_enabled", false);
                    cfg.sec.ban_ttl_sec = opt_u32(sec, "ban_ttl_sec", 3600).clamp(60, 86_400 * 7);
                    cfg.sec.ssh_bruteforce_limit = opt_u32(sec, "ssh_bruteforce_limit", 6).min(1000);
                    cfg.sec.web_bruteforce_limit = opt_u32(sec, "web_bruteforce_limit", 40).min(10000);
                    cfg.sec.port_scan_limit = opt_u32(sec, "port_scan_limit", 15).min(5000);
                    let pports = opt_ports(sec, "protected_port");
                    if !pports.is_empty() {
                        cfg.sec.protected_ports = pports;
                    }
                    cfg.sec.allowlist = opt_list(sec, "allowlist");
                    cfg.sec.knock_enabled = opt_bool(sec, "knock_enabled", false);
                    let kseq = opt_ports(sec, "knock_port");
                    if !kseq.is_empty() {
                        cfg.sec.knock_sequence = kseq;
                    }
                    cfg.sec.knock_stage_ttl_sec =
                        opt_u32(sec, "knock_stage_ttl_sec", 15).clamp(3, 120);
                    cfg.sec.knock_open_ttl_sec =
                        opt_u32(sec, "knock_open_ttl_sec", 600).clamp(30, 86_400);
                    let ktgt = opt_ports(sec, "knock_target_port");
                    if !ktgt.is_empty() {
                        cfg.sec.knock_target_ports = ktgt;
                    }
                }
                _ => {}
            }
        }
        Ok(cfg)
    }

    pub fn render_uci(&self) -> String {
        let mut out = String::with_capacity(2048);
        out.push_str("# FerroOS FerroGate configuration (managed atomically)\n\n");

        out.push_str("config global 'main'\n");
        push_opt(&mut out, "enabled", if self.global.enabled { "1" } else { "0" });
        push_opt(&mut out, "max_conns", &self.global.max_conns.to_string());
        push_opt(&mut out, "metrics_sock", &self.global.metrics_sock);
        push_opt(&mut out, "certs_dir", &self.global.certs_dir);
        push_opt(
            &mut out,
            "acme_auto_renew",
            if self.global.acme_auto_renew { "1" } else { "0" },
        );
        out.push('\n');

        out.push_str("config sec 'sec'\n");
        push_opt(&mut out, "ips_enabled", if self.sec.ips_enabled { "1" } else { "0" });
        push_opt(&mut out, "ban_ttl_sec", &self.sec.ban_ttl_sec.to_string());
        push_opt(
            &mut out,
            "ssh_bruteforce_limit",
            &self.sec.ssh_bruteforce_limit.to_string(),
        );
        push_opt(
            &mut out,
            "web_bruteforce_limit",
            &self.sec.web_bruteforce_limit.to_string(),
        );
        push_opt(
            &mut out,
            "port_scan_limit",
            &self.sec.port_scan_limit.to_string(),
        );
        for p in &self.sec.protected_ports {
            push_list(&mut out, "protected_port", &p.to_string());
        }
        for a in &self.sec.allowlist {
            push_list(&mut out, "allowlist", a);
        }
        push_opt(
            &mut out,
            "knock_enabled",
            if self.sec.knock_enabled { "1" } else { "0" },
        );
        for p in &self.sec.knock_sequence {
            push_list(&mut out, "knock_port", &p.to_string());
        }
        push_opt(
            &mut out,
            "knock_stage_ttl_sec",
            &self.sec.knock_stage_ttl_sec.to_string(),
        );
        push_opt(
            &mut out,
            "knock_open_ttl_sec",
            &self.sec.knock_open_ttl_sec.to_string(),
        );
        for p in &self.sec.knock_target_ports {
            push_list(&mut out, "knock_target_port", &p.to_string());
        }
        out.push('\n');

        for l in &self.listeners {
            out.push_str(&format!("config listener '{}'\n", uci_esc(&l.id)));
            push_opt(&mut out, "name", &l.name);
            push_opt(&mut out, "enabled", if l.enabled { "1" } else { "0" });
            push_opt(&mut out, "listen_addr", &l.listen_addr);
            push_opt(&mut out, "port", &l.port.to_string());
            push_opt(&mut out, "protocol", l.protocol.as_str());
            push_opt(&mut out, "default_action", l.default_action.as_str());
            if !l.mux_ssh_target.is_empty() {
                push_opt(&mut out, "mux_ssh_target", &l.mux_ssh_target);
            }
            if !l.mux_fallback_target.is_empty() {
                push_opt(&mut out, "mux_fallback_target", &l.mux_fallback_target);
            }
            if !l.tls_cert_id.is_empty() {
                push_opt(&mut out, "tls_cert_id", &l.tls_cert_id);
            }
            push_opt(&mut out, "waf_enabled", if l.waf_enabled { "1" } else { "0" });
            push_opt(&mut out, "waf_rps", &l.waf_rps.to_string());
            push_opt(&mut out, "waf_burst", &l.waf_burst.to_string());
            for ua in &l.waf_block_ua {
                push_list(&mut out, "waf_block_ua", ua);
            }
            push_opt(
                &mut out,
                "waf_escalate_ips",
                if l.waf_escalate_ips { "1" } else { "0" },
            );
            out.push('\n');
        }

        for s in &self.sites {
            out.push_str(&format!("config site '{}'\n", uci_esc(&s.id)));
            push_opt(&mut out, "name", &s.name);
            push_opt(&mut out, "enabled", if s.enabled { "1" } else { "0" });
            push_opt(&mut out, "listener_id", &s.listener_id);
            for d in &s.domains {
                push_list(&mut out, "domain", d);
            }
            push_opt(&mut out, "path_prefix", &s.path_prefix);
            push_opt(&mut out, "mode", s.mode.as_str());
            for u in &s.upstreams {
                push_list(&mut out, "upstream", u);
            }
            for u in &s.backup_upstreams {
                push_list(&mut out, "backup_upstream", u);
            }
            if !s.static_root.is_empty() {
                push_opt(&mut out, "static_root", &s.static_root);
            }
            if !s.redirect_url.is_empty() {
                push_opt(&mut out, "redirect_url", &s.redirect_url);
            }
            push_opt(&mut out, "fixed_status", &s.fixed_status.to_string());
            if !s.fixed_body.is_empty() {
                push_opt(&mut out, "fixed_body", &s.fixed_body);
            }
            if !s.tls_cert_id.is_empty() {
                push_opt(&mut out, "tls_cert_id", &s.tls_cert_id);
            }
            if !s.health_path.is_empty() {
                push_opt(&mut out, "health_path", &s.health_path);
            }
            push_opt(&mut out, "strip_prefix", if s.strip_prefix { "1" } else { "0" });
            push_opt(
                &mut out,
                "preserve_host",
                if s.preserve_host { "1" } else { "0" },
            );
            if !s.group.is_empty() {
                push_opt(&mut out, "group", &s.group);
            }
            out.push('\n');
        }

        for a in &self.acme {
            out.push_str(&format!("config acme '{}'\n", uci_esc(&a.id)));
            push_opt(&mut out, "name", &a.name);
            push_opt(&mut out, "enabled", if a.enabled { "1" } else { "0" });
            for d in &a.domains {
                push_list(&mut out, "domain", d);
            }
            push_opt(&mut out, "ca", a.ca.as_str());
            if !a.email.is_empty() {
                push_opt(&mut out, "email", &a.email);
            }
            push_opt(&mut out, "dns_provider", &a.dns_provider);
            if !a.ddns_section.is_empty() {
                push_opt(&mut out, "ddns_section", &a.ddns_section);
            }
            if !a.api_id.is_empty() {
                push_opt(&mut out, "api_id", &a.api_id);
            }
            if !a.api_secret.is_empty() {
                push_opt(&mut out, "api_secret", &a.api_secret);
            }
            if !a.zone.is_empty() {
                push_opt(&mut out, "zone", &a.zone);
            }
            push_opt(
                &mut out,
                "apply_to_uhttpd",
                if a.apply_to_uhttpd { "1" } else { "0" },
            );
            push_opt(
                &mut out,
                "renew_before_days",
                &a.renew_before_days.to_string(),
            );
            if a.last_issued_at > 0 {
                push_opt(&mut out, "last_issued_at", &a.last_issued_at.to_string());
            }
            if a.expires_at > 0 {
                push_opt(&mut out, "expires_at", &a.expires_at.to_string());
            }
            if !a.last_error.is_empty() {
                push_opt(&mut out, "last_error", &a.last_error);
            }
            out.push('\n');
        }

        for st in &self.stuns {
            out.push_str(&format!("config stun '{}'\n", uci_esc(&st.id)));
            push_opt(&mut out, "name", &st.name);
            push_opt(&mut out, "enabled", if st.enabled { "1" } else { "0" });
            push_opt(&mut out, "protocol", st.protocol.as_str());
            push_opt(&mut out, "listen_port", &st.listen_port.to_string());
            push_opt(&mut out, "target_addr", &st.target_addr);
            push_opt(&mut out, "target_port", &st.target_port.to_string());
            push_opt(&mut out, "stun_server", &st.stun_server);
            push_opt(&mut out, "keepalive_sec", &st.keepalive_sec.to_string());
            push_opt(&mut out, "sync_fw4", if st.sync_fw4 { "1" } else { "0" });
            if !st.sync_dns_provider.is_empty() {
                push_opt(&mut out, "sync_dns_provider", &st.sync_dns_provider);
            }
            if !st.sync_ddns_section.is_empty() {
                push_opt(&mut out, "sync_ddns_section", &st.sync_ddns_section);
            }
            if !st.sync_dns_domain.is_empty() {
                push_opt(&mut out, "sync_dns_domain", &st.sync_dns_domain);
            }
            push_opt(&mut out, "sync_dns_record_type", &st.sync_dns_record_type);
            if !st.sync_webhook_url.is_empty() {
                push_opt(&mut out, "sync_webhook_url", &st.sync_webhook_url);
            }
            if !st.mapped_ip.is_empty() {
                push_opt(&mut out, "mapped_ip", &st.mapped_ip);
            }
            if st.mapped_port > 0 {
                push_opt(&mut out, "mapped_port", &st.mapped_port.to_string());
            }
            if st.last_probe_at > 0 {
                push_opt(&mut out, "last_probe_at", &st.last_probe_at.to_string());
            }
            if !st.last_error.is_empty() {
                push_opt(&mut out, "last_error", &st.last_error);
            }
            out.push('\n');
        }

        out
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.global.max_conns < 16 || self.global.max_conns > MAX_CONNS_CEILING {
            return Err(format!(
                "global.max_conns must be 16..={MAX_CONNS_CEILING}"
            ));
        }
        if self.listeners.len() > MAX_LISTENERS {
            return Err(format!("too many listeners (max {MAX_LISTENERS})"));
        }
        if self.sites.len() > MAX_SITES {
            return Err(format!("too many sites (max {MAX_SITES})"));
        }
        if self.acme.len() > MAX_ACME_CERTS {
            return Err(format!("too many acme certs (max {MAX_ACME_CERTS})"));
        }
        if self.stuns.len() > MAX_STUN_RULES {
            return Err(format!("too many stun rules (max {MAX_STUN_RULES})"));
        }

        let mut all_section_ids = BTreeSet::from(["main".to_string(), "sec".to_string()]);
        let mut lid_set = BTreeSet::new();
        let mut used_ports = BTreeSet::new();
        for l in &self.listeners {
            validate_uci_id(&l.id, "listener.id")?;
            if !all_section_ids.insert(l.id.clone()) {
                return Err(format!(
                    "listener id '{}' conflicts with reserved ('main'/'sec') or existing section id",
                    l.id
                ));
            }
            lid_set.insert(l.id.clone());
            if l.port == 0 {
                return Err(format!("listener '{}' port must be 1..=65535", l.id));
            }
            if l.enabled && !used_ports.insert((l.listen_addr.clone(), l.port)) {
                return Err(format!(
                    "duplicate active listener bind {}:{}",
                    l.listen_addr, l.port
                ));
            }
            if !is_valid_bind_addr(&l.listen_addr) {
                return Err(format!(
                    "listener '{}' invalid listen_addr '{}'",
                    l.id, l.listen_addr
                ));
            }
            if !l.mux_ssh_target.is_empty() && !is_valid_host_port(&l.mux_ssh_target) {
                return Err(format!(
                    "listener '{}' invalid mux_ssh_target '{}'",
                    l.id, l.mux_ssh_target
                ));
            }
            if !l.mux_fallback_target.is_empty() && !is_valid_host_port(&l.mux_fallback_target) {
                return Err(format!(
                    "listener '{}' invalid mux_fallback_target '{}'",
                    l.id, l.mux_fallback_target
                ));
            }
        }

        for s in &self.sites {
            validate_uci_id(&s.id, "site.id")?;
            if !all_section_ids.insert(s.id.clone()) {
                return Err(format!(
                    "site id '{}' conflicts with reserved ('main'/'sec') or existing section id",
                    s.id
                ));
            }
            if s.listener_id.trim().is_empty() {
                return Err(format!("site '{}' requires non-empty listener_id", s.id));
            }
            if !lid_set.contains(&s.listener_id) {
                return Err(format!(
                    "site '{}' references unknown listener '{}'",
                    s.id, s.listener_id
                ));
            }
            for d in &s.domains {
                if !is_valid_domain_pattern(d) {
                    return Err(format!("site '{}' invalid domain '{}'", s.id, d));
                }
            }
            if !s.path_prefix.starts_with('/') || s.path_prefix.contains("..") {
                return Err(format!(
                    "site '{}' invalid path_prefix '{}'",
                    s.id, s.path_prefix
                ));
            }
            match s.mode {
                SiteMode::Proxy => {
                    if s.enabled && s.upstreams.is_empty() {
                        return Err(format!("site '{}' requires at least one upstream", s.id));
                    }
                    for u in s.upstreams.iter().chain(s.backup_upstreams.iter()) {
                        if !is_valid_upstream_url(u) {
                            return Err(format!("site '{}' invalid upstream '{}'", s.id, u));
                        }
                    }
                }
                SiteMode::TlsPassthrough => {
                    if s.enabled && s.upstreams.is_empty() {
                        return Err(format!(
                            "tls_passthrough site '{}' requires host:port upstream",
                            s.id
                        ));
                    }
                    for u in s.upstreams.iter().chain(s.backup_upstreams.iter()) {
                        let hp = u
                            .strip_prefix("tcp://")
                            .or_else(|| u.strip_prefix("tls://"))
                            .unwrap_or(u);
                        if !is_valid_host_port(hp) {
                            return Err(format!(
                                "tls_passthrough site '{}' invalid upstream '{}'",
                                s.id, u
                            ));
                        }
                    }
                }
                SiteMode::Static => {
                    if s.enabled
                        && (s.static_root.is_empty()
                            || !s.static_root.starts_with('/')
                            || s.static_root.contains(".."))
                    {
                        return Err(format!(
                            "static site '{}' requires safe absolute static_root",
                            s.id
                        ));
                    }
                }
                SiteMode::Redirect => {
                    if s.enabled
                        && !(s.redirect_url.starts_with("http://")
                            || s.redirect_url.starts_with("https://")
                            || s.redirect_url.starts_with('/'))
                    {
                        return Err(format!(
                            "redirect site '{}' requires http(s):// or / target",
                            s.id
                        ));
                    }
                }
                SiteMode::Fixed => {
                    if s.fixed_status < 100 || s.fixed_status > 599 {
                        return Err(format!(
                            "fixed site '{}' invalid status {}",
                            s.id, s.fixed_status
                        ));
                    }
                }
            }
        }

        for a in &self.acme {
            validate_uci_id(&a.id, "acme.id")?;
            if !all_section_ids.insert(a.id.clone()) {
                return Err(format!(
                    "acme id '{}' conflicts with reserved ('main'/'sec') or existing section id",
                    a.id
                ));
            }
            if a.enabled && a.domains.is_empty() {
                return Err(format!("acme '{}' requires at least one domain", a.id));
            }
            for d in &a.domains {
                if !is_valid_domain_pattern(d) {
                    return Err(format!("acme '{}' invalid domain '{}'", a.id, d));
                }
            }
            if !matches!(
                a.dns_provider.as_str(),
                "alidns" | "cloudflare" | "dnspod" | "dnspod_v3"
            ) {
                return Err(format!(
                    "acme '{}' unsupported dns_provider '{}'",
                    a.id, a.dns_provider
                ));
            }
        }

        for st in &self.stuns {
            validate_uci_id(&st.id, "stun.id")?;
            if !all_section_ids.insert(st.id.clone()) {
                return Err(format!(
                    "stun id '{}' conflicts with reserved ('main'/'sec') or existing section id",
                    st.id
                ));
            }
            if st.listen_port == 0 || st.target_port == 0 {
                return Err(format!("stun '{}' ports must be 1..=65535", st.id));
            }
            if !is_valid_ip_or_host(&st.target_addr) {
                return Err(format!(
                    "stun '{}' invalid target_addr '{}'",
                    st.id, st.target_addr
                ));
            }
            if !is_valid_host_port(&st.stun_server) {
                return Err(format!(
                    "stun '{}' invalid stun_server '{}'",
                    st.id, st.stun_server
                ));
            }
        }

        if self.sec.allowlist.len() > MAX_ALLOWLIST_ITEMS {
            return Err(format!("sec.allowlist max {MAX_ALLOWLIST_ITEMS} items"));
        }
        for cidr in &self.sec.allowlist {
            if !is_valid_ip_or_cidr(cidr) {
                return Err(format!("sec.allowlist invalid entry '{cidr}'"));
            }
        }
        if self.sec.protected_ports.len() > MAX_PROTECTED_PORTS {
            return Err(format!(
                "sec.protected_ports max {MAX_PROTECTED_PORTS} ports"
            ));
        }
        if self.sec.knock_enabled {
            if !(2..=3).contains(&self.sec.knock_sequence.len()) {
                return Err("sec.knock_sequence must contain 2 or 3 ports".to_string());
            }
            if self.sec.knock_sequence.iter().any(|&p| p == 0) {
                return Err("sec.knock_sequence ports must be 1..=65535".to_string());
            }
            let uniq: BTreeSet<u16> = self.sec.knock_sequence.iter().copied().collect();
            if uniq.len() != self.sec.knock_sequence.len() {
                return Err("sec.knock_sequence ports must be distinct".to_string());
            }
            if self.sec.knock_target_ports.is_empty()
                || self.sec.knock_target_ports.iter().any(|&p| p == 0)
            {
                return Err(
                    "sec.knock_target_ports must contain at least one valid port".to_string(),
                );
            }
        }

        Ok(())
    }

    /// Generate a package-wide unique valid UCI section ID reserving `"main"` and `"sec"` and
    /// avoiding collisions with all existing `listener`, `site`, `acme`, and `stun` IDs.
    pub fn generate_unique_section_id(&self, prefix: &str) -> String {
        let mut used: BTreeSet<String> = BTreeSet::from(["main".to_string(), "sec".to_string()]);
        for l in &self.listeners {
            used.insert(l.id.clone());
        }
        for s in &self.sites {
            used.insert(s.id.clone());
        }
        for a in &self.acme {
            used.insert(a.id.clone());
        }
        for st in &self.stuns {
            used.insert(st.id.clone());
        }

        let clean: String = prefix
            .trim()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let base = if clean.is_empty() {
            "item".to_string()
        } else {
            clean.chars().take(40).collect()
        };
        if !used.contains(&base) {
            return base;
        }
        let mut n = 1usize;
        loop {
            let suffix = format!("_{n}");
            let max_prefix = 48usize.saturating_sub(suffix.len());
            let stem: String = base.chars().take(max_prefix).collect();
            let cand = format!("{stem}{suffix}");
            if !used.contains(&cand) {
                return cand;
            }
            n += 1;
        }
    }

    /// Write sanitized JSON representation (secrets redacted to booleans).
    pub fn write_sanitized_json(&self, w: &mut JsonWriter) {
        w.begin_obj();
        w.key_obj("global");
        w.kv_bool("enabled", self.global.enabled);
        w.kv_u64("max_conns", self.global.max_conns as u64);
        w.kv_str("metrics_sock", &self.global.metrics_sock);
        w.kv_str("certs_dir", &self.global.certs_dir);
        w.kv_bool("acme_auto_renew", self.global.acme_auto_renew);
        w.kv_bool("needs_daemon", self.needs_daemon());
        w.kv_bool("needs_nft_sec", self.needs_nft_sec());
        w.end_obj();

        w.key_arr("listeners");
        for l in &self.listeners {
            w.begin_obj();
            w.kv_str("id", &l.id);
            w.kv_str("name", &l.name);
            w.kv_bool("enabled", l.enabled);
            w.kv_str("listen_addr", &l.listen_addr);
            w.kv_u64("port", l.port as u64);
            w.kv_str("protocol", l.protocol.as_str());
            w.kv_str("default_action", l.default_action.as_str());
            w.kv_str("mux_ssh_target", &l.mux_ssh_target);
            w.kv_str("mux_fallback_target", &l.mux_fallback_target);
            w.kv_str("tls_cert_id", &l.tls_cert_id);
            w.kv_bool("waf_enabled", l.waf_enabled);
            w.kv_u64("waf_rps", l.waf_rps as u64);
            w.kv_u64("waf_burst", l.waf_burst as u64);
            write_str_arr(w, "waf_block_ua", &l.waf_block_ua);
            w.kv_bool("waf_escalate_ips", l.waf_escalate_ips);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("sites");
        for s in &self.sites {
            w.begin_obj();
            w.kv_str("id", &s.id);
            w.kv_str("name", &s.name);
            w.kv_bool("enabled", s.enabled);
            w.kv_str("listener_id", &s.listener_id);
            write_str_arr(w, "domains", &s.domains);
            w.kv_str("path_prefix", &s.path_prefix);
            w.kv_str("mode", s.mode.as_str());
            write_str_arr(w, "upstreams", &s.upstreams);
            write_str_arr(w, "backup_upstreams", &s.backup_upstreams);
            w.kv_str("static_root", &s.static_root);
            w.kv_str("redirect_url", &s.redirect_url);
            w.kv_u64("fixed_status", s.fixed_status as u64);
            w.kv_str("fixed_body", &s.fixed_body);
            w.kv_str("tls_cert_id", &s.tls_cert_id);
            w.kv_str("health_path", &s.health_path);
            w.kv_bool("strip_prefix", s.strip_prefix);
            w.kv_bool("preserve_host", s.preserve_host);
            w.kv_str("group", &s.group);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("acme");
        for a in &self.acme {
            w.begin_obj();
            w.kv_str("id", &a.id);
            w.kv_str("name", &a.name);
            w.kv_bool("enabled", a.enabled);
            write_str_arr(w, "domains", &a.domains);
            w.kv_str("ca", a.ca.as_str());
            w.kv_str("email", &a.email);
            w.kv_str("dns_provider", &a.dns_provider);
            w.kv_str("ddns_section", &a.ddns_section);
            w.kv_bool("has_api_id", !a.api_id.is_empty());
            w.kv_bool("has_api_secret", !a.api_secret.is_empty());
            w.kv_str("zone", &a.zone);
            w.kv_bool("apply_to_uhttpd", a.apply_to_uhttpd);
            w.kv_u64("renew_before_days", a.renew_before_days as u64);
            w.kv_u64("last_issued_at", a.last_issued_at);
            w.kv_u64("expires_at", a.expires_at);
            w.kv_str("last_error", &a.last_error);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("stuns");
        for st in &self.stuns {
            w.begin_obj();
            w.kv_str("id", &st.id);
            w.kv_str("name", &st.name);
            w.kv_bool("enabled", st.enabled);
            w.kv_str("protocol", st.protocol.as_str());
            w.kv_u64("listen_port", st.listen_port as u64);
            w.kv_str("target_addr", &st.target_addr);
            w.kv_u64("target_port", st.target_port as u64);
            w.kv_str("stun_server", &st.stun_server);
            w.kv_u64("keepalive_sec", st.keepalive_sec as u64);
            w.kv_bool("sync_fw4", st.sync_fw4);
            w.kv_str("sync_dns_provider", &st.sync_dns_provider);
            w.kv_str("sync_ddns_section", &st.sync_ddns_section);
            w.kv_str("sync_dns_domain", &st.sync_dns_domain);
            w.kv_str("sync_dns_record_type", &st.sync_dns_record_type);
            w.kv_bool("has_webhook", !st.sync_webhook_url.is_empty());
            w.kv_str("mapped_ip", &st.mapped_ip);
            w.kv_u64("mapped_port", st.mapped_port as u64);
            w.kv_u64("last_probe_at", st.last_probe_at);
            w.kv_str("last_error", &st.last_error);
            w.end_obj();
        }
        w.end_arr();

        w.key_obj("sec");
        w.kv_bool("ips_enabled", self.sec.ips_enabled);
        w.kv_u64("ban_ttl_sec", self.sec.ban_ttl_sec as u64);
        w.kv_u64("ssh_bruteforce_limit", self.sec.ssh_bruteforce_limit as u64);
        w.kv_u64("web_bruteforce_limit", self.sec.web_bruteforce_limit as u64);
        w.kv_u64("port_scan_limit", self.sec.port_scan_limit as u64);
        write_u16_arr(w, "protected_ports", &self.sec.protected_ports);
        write_str_arr(w, "allowlist", &self.sec.allowlist);
        w.kv_bool("knock_enabled", self.sec.knock_enabled);
        write_u16_arr(w, "knock_sequence", &self.sec.knock_sequence);
        w.kv_u64("knock_stage_ttl_sec", self.sec.knock_stage_ttl_sec as u64);
        w.kv_u64("knock_open_ttl_sec", self.sec.knock_open_ttl_sec as u64);
        write_u16_arr(w, "knock_target_ports", &self.sec.knock_target_ports);
        w.end_obj();

        w.end_obj();
    }
}

fn write_str_arr(w: &mut JsonWriter, key: &str, items: &[String]) {
    w.key_arr(key);
    for it in items {
        w.val_str(it);
    }
    w.end_arr();
}

fn write_u16_arr(w: &mut JsonWriter, key: &str, items: &[u16]) {
    w.key_arr(key);
    for &p in items {
        w.val_u64(p as u64);
    }
    w.end_arr();
}

pub fn validate_uci_id(id: &str, field: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 48 {
        return Err(format!("{field} must be 1..=48 characters"));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!(
            "{field} '{}' may only contain [a-zA-Z0-9_-]",
            id
        ));
    }
    Ok(())
}

pub fn is_valid_bind_addr(addr: &str) -> bool {
    let a = addr.trim();
    a == "::" || a == "0.0.0.0" || a.parse::<IpAddr>().is_ok()
}

pub fn is_valid_ip_or_host(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 253 {
        return false;
    }
    if t.parse::<IpAddr>().is_ok() {
        return true;
    }
    t.split('.').all(|lbl| {
        !lbl.is_empty()
            && lbl.len() <= 63
            && !lbl.starts_with('-')
            && !lbl.ends_with('-')
            && lbl
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

pub fn is_valid_host_port(s: &str) -> bool {
    let t = s.trim();
    if let Some(rest) = t.strip_prefix('[') {
        let Some((ip, port_s)) = rest.split_once("]:") else {
            return false;
        };
        return ip.parse::<Ipv6Addr>().is_ok()
            && port_s.parse::<u16>().map(|p| p > 0).unwrap_or(false);
    }
    let Some((host, port_s)) = t.rsplit_once(':') else {
        return false;
    };
    is_valid_ip_or_host(host) && port_s.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

pub fn is_valid_domain_pattern(s: &str) -> bool {
    let t = s.trim().to_ascii_lowercase();
    if t == "*" {
        return true;
    }
    let body = t.strip_prefix("*.").unwrap_or(&t);
    is_valid_ip_or_host(body)
}

pub fn is_valid_upstream_url(u: &str) -> bool {
    let t = u.trim();
    let Some(rest) = t.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return false;
    }
    if is_valid_host_port(authority) {
        return true;
    }
    let bare = authority
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(authority);
    is_valid_ip_or_host(bare)
}

pub fn is_valid_ip_or_cidr(s: &str) -> bool {
    let t = s.trim();
    if let Some((ip_s, pfx_s)) = t.split_once('/') {
        let Ok(pfx) = pfx_s.parse::<u8>() else {
            return false;
        };
        if ip_s.parse::<Ipv4Addr>().is_ok() {
            return pfx <= 32;
        }
        if ip_s.parse::<Ipv6Addr>().is_ok() {
            return pfx <= 128;
        }
        return false;
    }
    t.parse::<IpAddr>().is_ok()
}

fn opt_str(sec: &UciSection, key: &str) -> Option<String> {
    sec.get(key)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn opt_bool(sec: &UciSection, key: &str, def: bool) -> bool {
    match sec.get(key) {
        Some(v) => matches!(
            v.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        ),
        None => def,
    }
}

fn opt_u16(sec: &UciSection, key: &str, def: u16) -> u16 {
    sec.get(key)
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(def)
}

fn opt_u32(sec: &UciSection, key: &str, def: u32) -> u32 {
    sec.get(key)
        .and_then(|v| v.trim().parse::<u32>().ok())
        .unwrap_or(def)
}

fn opt_u64(sec: &UciSection, key: &str, def: u64) -> u64 {
    sec.get(key)
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(def)
}

fn opt_list(sec: &UciSection, key: &str) -> Vec<String> {
    sec.get_list(key)
        .into_iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn opt_ports(sec: &UciSection, key: &str) -> Vec<u16> {
    sec.get_list(key)
        .into_iter()
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .collect()
}

fn uci_esc(s: &str) -> String {
    s.replace('\'', "'\\''").replace(['\r', '\n'], " ")
}

fn push_opt(out: &mut String, k: &str, v: &str) {
    out.push_str(&format!("\toption {k} '{}'\n", uci_esc(v)));
}

fn push_list(out: &mut String, k: &str, v: &str) {
    out.push_str(&format!("\tlist {k} '{}'\n", uci_esc(v)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_zero_bloat_disabled() {
        let cfg = GateConfig::default();
        assert!(!cfg.global.enabled);
        assert!(!cfg.needs_daemon());
        assert!(!cfg.needs_nft_sec());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn uci_roundtrip_preserves_all_domains() {
        let mut cfg = GateConfig::default();
        cfg.global.enabled = true;
        cfg.listeners.push(ListenerConfig {
            id: "https_main".to_string(),
            name: "公网 HTTPS 入口".to_string(),
            enabled: true,
            listen_addr: "::".to_string(),
            port: 8443,
            protocol: ListenerProto::Mux,
            default_action: DefaultAction::Drop444,
            mux_ssh_target: "127.0.0.1:22".to_string(),
            ..ListenerConfig::default()
        });
        cfg.sites.push(SiteConfig {
            id: "nas".to_string(),
            name: "NAS 管理".to_string(),
            enabled: true,
            listener_id: "https_main".to_string(),
            domains: vec!["nas.example.com".to_string()],
            upstreams: vec!["http://192.168.10.50:5000".to_string()],
            ..SiteConfig::default()
        });
        cfg.sec.ips_enabled = true;
        cfg.sec.knock_enabled = true;
        cfg.sec.allowlist = vec!["192.168.10.0/24".to_string()];

        assert!(cfg.validate().is_ok());
        assert!(cfg.needs_daemon());
        assert!(cfg.needs_nft_sec());
        let rendered = cfg.render_uci();
        let parsed = GateConfig::parse_uci(&rendered).unwrap();
        assert_eq!(parsed, cfg);
        assert!(rendered.contains("config global 'main'\n"));
        assert!(rendered.contains("config sec 'sec'\n"));
        assert!(!rendered.contains("config sec 'main'\n"));
    }

    #[test]
    fn uci_parser_loads_both_legacy_sec_main_and_canonical_sec_sec() {
        let legacy = "\
config global 'main'
\toption enabled '1'
\toption max_conns '128'

config sec 'main'
\toption ips_enabled '1'
\toption ban_ttl_sec '1800'
\tlist protected_port '22'
\tlist protected_port '443'
";
        let canonical = legacy.replace("config sec 'main'", "config sec 'sec'");
        let parsed_legacy = GateConfig::parse_uci(legacy).expect("legacy sec 'main' must parse");
        let parsed_canonical =
            GateConfig::parse_uci(&canonical).expect("canonical sec 'sec' must parse");
        assert_eq!(parsed_legacy, parsed_canonical);
        assert!(parsed_legacy.global.enabled);
        assert_eq!(parsed_legacy.global.max_conns, 128);
        assert!(parsed_legacy.sec.ips_enabled);
        assert_eq!(parsed_legacy.sec.ban_ttl_sec, 1800);
        assert_eq!(parsed_legacy.sec.protected_ports, vec![22, 443]);

        // Re-rendering always emits unique canonical section names
        let rendered = parsed_legacy.render_uci();
        assert!(rendered.contains("config global 'main'\n"));
        assert!(rendered.contains("config sec 'sec'\n"));
        assert!(!rendered.contains("config sec 'main'\n"));
    }

    #[test]
    fn validator_rejects_bad_knock_and_duplicate_ports() {
        let mut cfg = GateConfig::default();
        cfg.sec.knock_enabled = true;
        cfg.sec.knock_sequence = vec![12345, 12345];
        assert!(cfg.validate().is_err());

        let mut cfg2 = GateConfig::default();
        cfg2.listeners.push(ListenerConfig {
            id: "a".to_string(),
            port: 8443,
            ..ListenerConfig::default()
        });
        cfg2.listeners.push(ListenerConfig {
            id: "b".to_string(),
            port: 8443,
            ..ListenerConfig::default()
        });
        assert!(cfg2.validate().is_err());
    }

    #[test]
    fn validate_enforces_package_uniqueness_reserves_main_sec_empty_listener_and_dup_global() {
        // 1. Reserve "main" and "sec" across listener/site/acme/stun
        for reserved in ["main", "sec"] {
            let mut c = GateConfig::default();
            c.listeners.push(ListenerConfig {
                id: reserved.to_string(),
                port: 8443,
                ..ListenerConfig::default()
            });
            assert!(c.validate().is_err(), "listener id '{reserved}' must fail");
        }

        let mut c_base = GateConfig::default();
        c_base.listeners.push(ListenerConfig {
            id: "l_web".to_string(),
            port: 8443,
            ..ListenerConfig::default()
        });

        // 2. Empty listener_id on site rejected
        let mut c_empty_lid = c_base.clone();
        c_empty_lid.sites.push(SiteConfig {
            id: "s1".to_string(),
            listener_id: String::new(),
            mode: SiteMode::Fixed,
            ..SiteConfig::default()
        });
        assert!(c_empty_lid.validate().is_err());

        // 3. Cross-type UCI section id collision rejected (listener vs site, site vs acme, etc.)
        let mut c_cross = c_base.clone();
        c_cross.sites.push(SiteConfig {
            id: "l_web".to_string(),
            listener_id: "l_web".to_string(),
            mode: SiteMode::Fixed,
            ..SiteConfig::default()
        });
        assert!(c_cross.validate().is_err());

        let mut c_acme_cross = c_base.clone();
        c_acme_cross.sites.push(SiteConfig {
            id: "shared_name".to_string(),
            listener_id: "l_web".to_string(),
            mode: SiteMode::Fixed,
            ..SiteConfig::default()
        });
        c_acme_cross.acme.push(AcmeConfig {
            id: "shared_name".to_string(),
            enabled: false,
            ..AcmeConfig::default()
        });
        assert!(c_acme_cross.validate().is_err());

        // 4. Unique section ID generator skips reserved and existing package IDs
        assert_eq!(c_base.generate_unique_section_id("main"), "main_1");
        assert_eq!(c_base.generate_unique_section_id("sec"), "sec_1");
        assert_eq!(c_base.generate_unique_section_id("l_web"), "l_web_1");

        // 5. Duplicate global section rejected in parse_uci
        let dup_global = "\
config global 'main'
\toption enabled '1'

config global 'other'
\toption enabled '0'
";
        assert!(GateConfig::parse_uci(dup_global).is_err());
    }
}
