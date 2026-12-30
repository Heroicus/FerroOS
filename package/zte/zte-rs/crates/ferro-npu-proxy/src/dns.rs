// SPDX-License-Identifier: GPL-2.0-only
//! Commit-last `dnsmasq-full` Split-Brain DNS & `nftset` management for `ferro-npu-proxy`.
//!
//! - Captures pre-existing `/etc/config/dhcp` `@dnsmasq[0]` keys into atomic `0600`
//!   `/etc/npu-proxy/dns.pre.json` before mutating DNS.
//! - Generates `/etc/npu-proxy/dnsmasq.d/20-npu-split-brain.conf` wiring:
//!   * Clash NPU-VPS domains -> `server=/<d>/<vps_dns>` + `nftset=/<d>/4#inet#ferro_npu_proxy#vps_dyn_v4`
//!   * Clash Airport domains -> `server=/<d>/127.0.0.1#<mihomo_dns_port>` (Fake-IP coexistence!)
//!   * Clash DIRECT + CN domains -> `server=/<d>/<cn_dns>`
//! - Supports seamless fail-open detach (keeps drop-ins on disk for instant recovery)
//!   and anti-lockout `noresolv` cleanup on teardown.

use std::fs;
use std::path::Path;

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;

use crate::clash::SplitBrainPlan;
use crate::config::{is_valid_rfc1035_domain, NpuProxyConfig};
use crate::sys::{resolve_root, CmdRunner};

pub const DNS_PRE_JSON: &str = "/etc/npu-proxy/dns.pre.json";
pub const DNSMASQ_CONFDIR: &str = "/etc/npu-proxy/dnsmasq.d";
pub const SPLIT_BRAIN_CONF: &str = "/etc/npu-proxy/dnsmasq.d/20-npu-split-brain.conf";
pub const CN_DOMAINS_SRC: &str = "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf";
pub const COMPACT_CN_LIST: &str = "/usr/share/ferro-ipsec-gw/cn-domains-compact.list";
pub const CN_DOMAINS_OUT: &str = "/etc/npu-proxy/dnsmasq.d/10-cn-domains.conf";

const DNSMASQ_RESTART_TIMEOUT_MS: u64 = 10_000;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsPreState {
    pub noresolv: Option<String>,
    pub servers: Vec<String>,
    pub confdir: Option<String>,
    pub dns_redirect: Option<String>,
    pub applied_vps_dns: Vec<String>,
}

impl DnsPreState {
    pub fn to_json(&self) -> JsonValue {
        let opt = |v: &Option<String>| match v {
            Some(s) => JsonValue::Str(s.clone()),
            None => JsonValue::Null,
        };
        JsonValue::Object(vec![
            ("noresolv".to_string(), opt(&self.noresolv)),
            (
                "servers".to_string(),
                JsonValue::Array(self.servers.iter().map(|s| JsonValue::Str(s.clone())).collect()),
            ),
            ("confdir".to_string(), opt(&self.confdir)),
            ("dns_redirect".to_string(), opt(&self.dns_redirect)),
            (
                "applied_vps_dns".to_string(),
                JsonValue::Array(
                    self.applied_vps_dns
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
        ])
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        if val.as_obj().is_none() {
            return Err("dns.pre.json root must be object".to_string());
        }
        let get_vec = |k: &str| {
            val.get_array(k)
                .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
                .unwrap_or_default()
        };
        Ok(Self {
            noresolv: val.get_str("noresolv").map(str::to_string),
            servers: get_vec("servers"),
            confdir: val.get_str("confdir").map(str::to_string),
            dns_redirect: val.get_str("dns_redirect").map(str::to_string),
            applied_vps_dns: get_vec("applied_vps_dns"),
        })
    }
}

pub fn load_dns_pre_state(root: &Path) -> Option<DnsPreState> {
    let raw = fs::read_to_string(resolve_root(root, DNS_PRE_JSON)).ok()?;
    let val = JsonValue::parse(&raw).ok()?;
    DnsPreState::from_json(&val).ok()
}

pub fn save_dns_pre_state(root: &Path, st: &DnsPreState) -> Result<(), String> {
    let path = resolve_root(root, DNS_PRE_JSON);
    atomic_io::write_atomic_str(&path, &(st.to_json().to_json_pretty() + "\n"), 0o600)
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
}

fn read_dnsmasq_servers(pkg: &UciPackage, spec: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(scalar) = pkg.get(spec, "server") {
        for tok in scalar.split_whitespace() {
            if !out.iter().any(|s| s == tok) {
                out.push(tok.to_string());
            }
        }
    }
    for item in pkg.get_list(spec, "server") {
        if !out.iter().any(|s| s == item) {
            out.push(item.to_string());
        }
    }
    out
}

/// Render `20-npu-split-brain.conf` for `dnsmasq-full` (strictly validated domains only).
pub fn render_split_brain_dnsmasq_conf(cfg: &NpuProxyConfig, plan: &SplitBrainPlan) -> String {
    let mut out = String::with_capacity(2048);
    out.push_str("# Managed by FerroOS ferro-npu-proxy (Clash Split-Brain + dnsmasq-full nftset)\n");
    out.push_str(&format!(
        "# carrier={} route_mode={} vps_dns={} cn_dns={}\n",
        cfg.carrier.as_str(),
        cfg.route_mode,
        cfg.vps_dns,
        cfg.cn_dns
    ));

    // 1. NPU-VPS domains: resolve via clean VPS DNS + populate kernel @vps_dyn_v4 nftset!
    for dom in &plan.vps_domains {
        if is_valid_rfc1035_domain(dom) {
            out.push_str(&format!("server=/{dom}/{}\n", cfg.vps_dns));
            out.push_str(&format!(
                "nftset=/{dom}/4#inet#ferro_npu_proxy#vps_dyn_v4\n"
            ));
        }
    }

    // 2. Airport-pinned Clash domains: forward to Mihomo DNS ONLY when Mihomo DNS is actively
    //    listening (avoids SERVFAIL blackhole when stale /etc/mihomo/config.yaml exists on disk).
    if cfg.clash_split_brain && plan.mihomo_dns_ready {
        let port = if plan.effective_mihomo_dns_port > 0 {
            plan.effective_mihomo_dns_port
        } else {
            cfg.mihomo_dns_port
        };
        for dom in &plan.airport_domains {
            if is_valid_rfc1035_domain(dom) {
                out.push_str(&format!("server=/{dom}/127.0.0.1#{port}\n"));
            }
        }
    }

    // 3. Explicit Clash DIRECT domains -> domestic CN DNS
    for dom in &plan.direct_domains {
        if is_valid_rfc1035_domain(dom) {
            out.push_str(&format!("server=/{dom}/{}\n", cfg.cn_dns));
        }
    }

    out
}

/// Sync `/etc/npu-proxy/dnsmasq.d/10-cn-domains.conf` (split mode only) from existing CN lists.
fn sync_cn_domains_dropin(root: &Path, cfg: &NpuProxyConfig) -> Result<(), String> {
    let dst = resolve_root(root, CN_DOMAINS_OUT);
    if cfg.route_mode == "global" {
        let _ = fs::remove_file(&dst);
        return Ok(());
    }
    let mut out = format!("# CN domains -> {}\nserver=/cn/{}\n", cfg.cn_dns, cfg.cn_dns);
    let src_existing = resolve_root(root, CN_DOMAINS_SRC);
    let src_compact = resolve_root(root, COMPACT_CN_LIST);
    if let Ok(raw) = fs::read_to_string(&src_existing) {
        for line in raw.lines() {
            let t = line.trim();
            if let Some(rest) = t.strip_prefix("server=/") {
                if let Some((dom, _)) = rest.split_once('/') {
                    let low = dom.trim().to_ascii_lowercase();
                    if is_valid_rfc1035_domain(&low) {
                        out.push_str(&format!("server=/{low}/{}\n", cfg.cn_dns));
                    }
                }
            }
        }
    } else if let Ok(raw) = fs::read_to_string(&src_compact) {
        for line in raw.lines() {
            let low = line.trim().to_ascii_lowercase();
            if !low.is_empty() && !low.starts_with('#') && is_valid_rfc1035_domain(&low) {
                out.push_str(&format!("server=/{low}/{}\n", cfg.cn_dns));
            }
        }
    }
    let _ = fs::create_dir_all(resolve_root(root, DNSMASQ_CONFDIR));
    atomic_io::write_atomic_str(&dst, &out, 0o644)
        .map_err(|e| format!("failed writing {}: {e}", dst.display()))
}

/// Write `20-npu-split-brain.conf` and `10-cn-domains.conf` and reload `dnsmasq` if live.
pub fn write_split_brain_dns_files(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
) -> Result<(), String> {
    let _ = fs::create_dir_all(resolve_root(root, DNSMASQ_CONFDIR));
    sync_cn_domains_dropin(root, cfg)?;
    let conf = render_split_brain_dnsmasq_conf(cfg, plan);
    let path = resolve_root(root, SPLIT_BRAIN_CONF);
    atomic_io::write_atomic_str(&path, &conf, 0o644)
        .map_err(|e| format!("failed writing {}: {e}", path.display()))
}

/// Commit-last DNS setup: snapshots `/etc/config/dhcp`, writes Split-Brain `dnsmasq.d`,
/// points default upstream to `cfg.vps_dns` (over `npu0`), and restarts `dnsmasq`.
pub fn apply_dhcp_dns_state(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    write_split_brain_dns_files(root, cfg, plan)?;

    let mut pkg = UciPackage::load_or_empty(root, "dhcp")
        .map_err(|e| format!("failed loading /etc/config/dhcp: {e}"))?;
    if pkg.resolve_section("@dnsmasq[0]").is_none() {
        pkg.add_unnamed_section("dnsmasq");
    }
    let spec = "@dnsmasq[0]";

    let mut pre = match load_dns_pre_state(root) {
        Some(existing) => existing,
        None => DnsPreState {
            noresolv: pkg.get(spec, "noresolv").map(str::to_string),
            servers: read_dnsmasq_servers(&pkg, spec),
            confdir: pkg.get(spec, "confdir").map(str::to_string),
            dns_redirect: pkg.get(spec, "dns_redirect").map(str::to_string),
            applied_vps_dns: Vec::new(),
        },
    };
    if !pre.applied_vps_dns.iter().any(|s| s == &cfg.vps_dns) {
        pre.applied_vps_dns.push(cfg.vps_dns.clone());
    }
    save_dns_pre_state(root, &pre)?;

    pkg.set(spec, "noresolv", "1");
    pkg.set_list(spec, "server", &[cfg.vps_dns.as_str()]);
    pkg.set(spec, "confdir", DNSMASQ_CONFDIR);
    pkg.set(spec, "dns_redirect", "1");

    pkg.save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/dhcp: {e}"))?;
    let _ = runner.run(
        "/etc/init.d/dnsmasq",
        &["restart"],
        DNSMASQ_RESTART_TIMEOUT_MS,
    );
    Ok(())
}

/// Seamless fail-open DNS detach (preserves `dns.pre.json` & drop-ins for auto-recovery).
pub fn apply_failopen_dns_state(
    root: &Path,
    cfg: &NpuProxyConfig,
    runner: &dyn CmdRunner,
) -> Result<bool, String> {
    let dhcp_path = resolve_root(root, "/etc/config/dhcp");
    if !dhcp_path.exists() {
        return Ok(false);
    }
    let mut pkg = UciPackage::load(root, "dhcp")
        .map_err(|e| format!("failed loading /etc/config/dhcp: {e}"))?;
    let spec = "@dnsmasq[0]";
    if pkg.resolve_section(spec).is_none() {
        return Ok(false);
    }
    if pkg.get(spec, "confdir") == Some(DNSMASQ_CONFDIR) {
        pkg.delete_option(spec, "confdir");
    }
    pkg.set(spec, "noresolv", "0");
    pkg.set_list(spec, "server", &[cfg.cn_dns.as_str()]);
    let dirty = pkg
        .save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/dhcp for fail-open: {e}"))?;
    if dirty {
        let _ = runner.run(
            "/etc/init.d/dnsmasq",
            &["restart"],
            DNSMASQ_RESTART_TIMEOUT_MS,
        );
    }
    Ok(dirty)
}

fn has_global_upstream(servers: &[String]) -> bool {
    servers.iter().any(|s| {
        let t = s.trim();
        !t.is_empty() && !t.starts_with('/')
    })
}

/// Surgically restore `/etc/config/dhcp` from `dns.pre.json` with anti-lockout `noresolv` guard.
pub fn restore_dhcp_dns_state(
    root: &Path,
    cfg: &NpuProxyConfig,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let dhcp_path = resolve_root(root, "/etc/config/dhcp");
    let pre = load_dns_pre_state(root);
    if !dhcp_path.exists() {
        let _ = fs::remove_file(resolve_root(root, DNS_PRE_JSON));
        return Ok(());
    }
    let mut pkg = UciPackage::load(root, "dhcp")
        .map_err(|e| format!("failed loading /etc/config/dhcp: {e}"))?;
    let spec = "@dnsmasq[0]";
    if pkg.resolve_section(spec).is_none() {
        let _ = fs::remove_file(resolve_root(root, DNS_PRE_JSON));
        return Ok(());
    }
    if pkg.get(spec, "confdir") == Some(DNSMASQ_CONFDIR) {
        pkg.delete_option(spec, "confdir");
    }

    let mut remove_list = vec![cfg.vps_dns.clone()];
    if let Some(ref st) = pre {
        for ns in &st.applied_vps_dns {
            if !remove_list.iter().any(|x| x == ns) {
                remove_list.push(ns.clone());
            }
        }
    }

    let mut kept: Vec<String> = read_dnsmasq_servers(&pkg, spec)
        .into_iter()
        .filter(|s| !remove_list.iter().any(|r| r == s))
        .collect();

    if let Some(ref st) = pre {
        for prev in &st.servers {
            if !kept.iter().any(|s| s == prev) {
                kept.push(prev.clone());
            }
        }
        if kept.is_empty() {
            pkg.delete_option(spec, "server");
        } else {
            let refs: Vec<&str> = kept.iter().map(String::as_str).collect();
            pkg.set_list(spec, "server", &refs);
        }
        if let Some(ref c) = st.confdir {
            if c != DNSMASQ_CONFDIR {
                pkg.set(spec, "confdir", c);
            }
        }
        match st.noresolv.as_deref().filter(|s| !s.is_empty()) {
            Some(v) => {
                pkg.set(spec, "noresolv", v);
            }
            None => {
                pkg.delete_option(spec, "noresolv");
            }
        }
        match st.dns_redirect.as_deref().filter(|s| !s.is_empty()) {
            Some(v) => {
                pkg.set(spec, "dns_redirect", v);
            }
            None => {
                pkg.delete_option(spec, "dns_redirect");
            }
        }
    } else {
        if kept.is_empty() {
            pkg.delete_option(spec, "server");
        } else {
            let refs: Vec<&str> = kept.iter().map(String::as_str).collect();
            pkg.set_list(spec, "server", &refs);
        }
        if !has_global_upstream(&kept) {
            pkg.delete_option(spec, "noresolv");
        }
    }

    let dirty = pkg
        .save_if_dirty()
        .map_err(|e| format!("failed saving /etc/config/dhcp: {e}"))?;
    let _ = fs::remove_file(resolve_root(root, DNS_PRE_JSON));
    if dirty {
        let _ = runner.run(
            "/etc/init.d/dnsmasq",
            &["restart"],
            DNSMASQ_RESTART_TIMEOUT_MS,
        );
    }
    Ok(())
}
