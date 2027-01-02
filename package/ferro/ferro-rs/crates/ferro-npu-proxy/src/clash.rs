// SPDX-License-Identifier: GPL-2.0-only
//! Clash / Mihomo Split-Brain Rule Compiler & Live Policy-Group Resolver.
//!
//! Reads the user's Clash YAML (`rules:` section) + optional live Mihomo `/proxies`
//! JSON selector state (with transitive group resolution up to depth 8) and partitions
//! rules into three strictly disjoint steering planes:
//! - **NPU-VPS (`0x0300`)**: domains -> `dnsmasq-full` `nftset` + VPS clean DNS (`10.251.0.1`),
//!   IP-CIDRs -> `@vps_static_v4` (0%-CPU NPU ZCAM forwarding via `dev npu0`).
//! - **Direct (`0x0200`)**: domains -> `cn_dns`, IP-CIDRs -> `@direct_v4` (0%-CPU NPU direct WAN).
//! - **Airport / Mihomo (`198.18.0.0/15` Fake-IP)**: domains -> Mihomo DNS (`127.0.0.1:1053`),
//!   IP-CIDRs -> `@airport_v4` (clean coexistence with non-VPS Clash nodes!).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use ferro_common::json::JsonValue;

use crate::config::{is_valid_rfc1035_domain, parse_cidr_v4, NpuProxyConfig};
use crate::sys::resolve_root;

pub const MAX_SYNC_DOMAINS: usize = 8192;
pub const MAX_SYNC_CIDRS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleTarget {
    NpuVps,
    Direct,
    Airport,
    Reject,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SplitBrainPlan {
    pub vps_domains: Vec<String>,
    pub airport_domains: Vec<String>,
    pub direct_domains: Vec<String>,
    pub vps_cidrs_v4: Vec<String>,
    pub airport_cidrs_v4: Vec<String>,
    pub direct_cidrs_v4: Vec<String>,
    pub default_match: Option<RuleTarget>,
    pub total_rules_parsed: usize,
    pub mihomo_api_synced: bool,
    pub mihomo_dns_ready: bool,
    pub effective_mihomo_dns_port: u16,
}

/// Extract Mihomo DNS listen port from Clash YAML `dns:\n  listen: <host>:<port>`.
pub fn parse_mihomo_dns_port(yaml_text: &str) -> Option<u16> {
    let mut in_dns = false;
    let mut dns_indent = 0usize;
    for raw_line in yaml_text.lines() {
        let no_comment = raw_line.split('#').next().unwrap_or(raw_line);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = no_comment.len() - no_comment.trim_start().len();
        if !in_dns {
            if indent == 0 && (trimmed == "dns:" || trimmed.starts_with("dns:")) {
                in_dns = true;
                dns_indent = 0;
            }
            continue;
        }
        if indent <= dns_indent {
            break;
        }
        if let Some(rest) = trimmed.strip_prefix("listen:") {
            let val = unquote_yaml_item(rest);
            if let Some((_, port_s)) = val.rsplit_once(':') {
                if let Ok(port) = port_s.trim().parse::<u16>() {
                    if port > 0 {
                        return Some(port);
                    }
                }
            }
        }
    }
    None
}

fn proc_net_udp_has_port(path: &Path, port: u16) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    let hex_port = format!(":{port:04X}");
    for line in raw.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let _sl = fields.next();
        if let Some(local_addr) = fields.next() {
            if local_addr.to_ascii_uppercase().ends_with(&hex_port) {
                return true;
            }
        }
    }
    false
}

/// Check whether Mihomo DNS is actively listening on `port` (zero-fork `/proc/net/udp*` check
/// with safe fallback for host tests without `/proc/net/udp`).
pub fn detect_mihomo_dns_ready(root: &Path, port: u16, mihomo_api_synced: bool) -> bool {
    if port == 0 {
        return false;
    }
    let udp4 = resolve_root(root, "/proc/net/udp");
    let udp6 = resolve_root(root, "/proc/net/udp6");
    if udp4.exists() || udp6.exists() {
        return proc_net_udp_has_port(&udp4, port) || proc_net_udp_has_port(&udp6, port);
    }
    mihomo_api_synced || resolve_root(root, "/var/run/ferro-tproxy-owner").exists()
}

/// Parse Mihomo `GET /proxies` JSON response into `group_name -> current_now_selection`.
pub fn parse_mihomo_proxies_json(raw_json: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(root) = JsonValue::parse(raw_json) else {
        return map;
    };
    let Some(proxies) = root.get("proxies").and_then(|v| v.as_obj()) else {
        return map;
    };
    for (name, obj) in proxies {
        if let Some(now) = obj.get_str("now") {
            let trimmed = now.trim();
            if !trimmed.is_empty() {
                map.insert(name.clone(), trimmed.to_string());
            }
        }
    }
    map
}

/// Best-effort fetch `GET /proxies` from local Mihomo REST API (`http://127.0.0.1:9090`).
/// Only connects to loopback addresses (`127.0.0.1` / `[::1]`) to eliminate SSRF.
pub fn fetch_mihomo_proxies_local(api_url: &str, timeout_ms: u64) -> Option<BTreeMap<String, String>> {
    let rest = api_url.trim().strip_prefix("http://")?;
    let host_port = rest.split('/').next()?;
    let addr: SocketAddr = host_port.parse().ok()?;
    if !addr.ip().is_loopback() {
        return None;
    }
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(timeout_ms.max(200)))
        .ok()?;
    let _ = stream.set_read_timeout(Some(Duration::from_millis(timeout_ms.max(200))));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(timeout_ms.max(200))));
    let req = format!(
        "GET /proxies HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes()).ok()?;
    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 4096];
    while buf.len() < 512 * 1024 {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let (_, body) = text.split_once("\r\n\r\n")?;
    let map = parse_mihomo_proxies_json(body.trim());
    (!map.is_empty()).then_some(map)
}

/// Resolve a Clash rule target name (e.g. `"AI"`, `"Proxy"`, `"DIRECT"`, `"NPU-VPS"`)
/// transitively through Mihomo's live group selector map.
pub fn classify_target(
    raw_target: &str,
    vps_group: &str,
    selectors: &BTreeMap<String, String>,
) -> RuleTarget {
    let mut cur = raw_target.trim();
    for _ in 0..8 {
        if cur.eq_ignore_ascii_case("DIRECT") {
            return RuleTarget::Direct;
        }
        if cur.eq_ignore_ascii_case("REJECT") || cur.eq_ignore_ascii_case("REJECT-DROP") {
            return RuleTarget::Reject;
        }
        if cur.eq_ignore_ascii_case(vps_group)
            || cur.eq_ignore_ascii_case("NPU-VPS")
            || cur.eq_ignore_ascii_case("FERRO-NPU")
        {
            return RuleTarget::NpuVps;
        }
        if let Some(next) = selectors.get(cur) {
            if next == cur {
                break;
            }
            cur = next.as_str();
        } else {
            break;
        }
    }
    if cur.eq_ignore_ascii_case(vps_group) {
        RuleTarget::NpuVps
    } else if cur.eq_ignore_ascii_case("DIRECT") {
        RuleTarget::Direct
    } else {
        RuleTarget::Airport
    }
}

fn unquote_yaml_item(raw: &str) -> &str {
    let t = raw.trim();
    t.strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
        .or_else(|| t.strip_prefix('"').and_then(|s| s.strip_suffix('"')))
        .unwrap_or(t)
        .trim()
}

/// Compile a Clash/Mihomo YAML text + optional selector map + user custom domain overrides
/// into a deterministic [`SplitBrainPlan`].
pub fn compile_clash_rules(
    yaml_text: &str,
    cfg: &NpuProxyConfig,
    selectors: &BTreeMap<String, String>,
    mihomo_api_synced: bool,
) -> SplitBrainPlan {
    let mut vps_doms = BTreeSet::new();
    let mut airport_doms = BTreeSet::new();
    let mut direct_doms = BTreeSet::new();
    let mut vps_cidrs = BTreeSet::new();
    let mut airport_cidrs = BTreeSet::new();
    let mut direct_cidrs = BTreeSet::new();
    let mut default_match = None;
    let mut parsed = 0usize;

    // 1. User explicit overrides always win first.
    for d in &cfg.extra_vps_domains {
        let low = d.trim().to_ascii_lowercase();
        if is_valid_rfc1035_domain(&low) {
            vps_doms.insert(low);
        }
    }
    for d in &cfg.extra_airport_domains {
        let low = d.trim().to_ascii_lowercase();
        if is_valid_rfc1035_domain(&low) && !vps_doms.contains(&low) {
            airport_doms.insert(low);
        }
    }

    // 2. Scan top-level `rules:` sequence in Clash YAML.
    let mut in_rules = false;
    let mut rules_indent = 0usize;
    for raw_line in yaml_text.lines() {
        let no_comment = raw_line.split('#').next().unwrap_or(raw_line);
        let trimmed = no_comment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = no_comment.len() - no_comment.trim_start().len();
        if !in_rules {
            if indent == 0 && (trimmed == "rules:" || trimmed.starts_with("rules:")) {
                in_rules = true;
                rules_indent = 0;
            }
            continue;
        }
        // Exit `rules:` block upon next top-level key.
        if indent <= rules_indent && !trimmed.starts_with('-') {
            break;
        }
        let Some(after_dash) = trimmed.strip_prefix('-') else {
            continue;
        };
        let rule_str = unquote_yaml_item(after_dash);
        let parts: Vec<&str> = rule_str.split(',').map(str::trim).collect();
        if parts.len() < 2 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        parsed += 1;

        match kind.as_str() {
            "DOMAIN" | "DOMAIN-SUFFIX" => {
                if parts.len() < 3 {
                    continue;
                }
                let dom = parts[1].to_ascii_lowercase();
                if !is_valid_rfc1035_domain(&dom) {
                    continue;
                }
                let target = classify_target(parts[2], &cfg.clash_vps_group, selectors);
                if vps_doms.contains(&dom)
                    || airport_doms.contains(&dom)
                    || direct_doms.contains(&dom)
                {
                    continue;
                }
                match target {
                    RuleTarget::NpuVps if vps_doms.len() < MAX_SYNC_DOMAINS => {
                        vps_doms.insert(dom);
                    }
                    RuleTarget::Airport if airport_doms.len() < MAX_SYNC_DOMAINS => {
                        airport_doms.insert(dom);
                    }
                    RuleTarget::Direct if direct_doms.len() < MAX_SYNC_DOMAINS => {
                        direct_doms.insert(dom);
                    }
                    _ => {}
                }
            }
            "IP-CIDR" => {
                if parts.len() < 3 {
                    continue;
                }
                if parse_cidr_v4(parts[1]).is_err() {
                    continue;
                }
                let cidr = parts[1].to_string();
                let target = classify_target(parts[2], &cfg.clash_vps_group, selectors);
                if vps_cidrs.contains(&cidr)
                    || airport_cidrs.contains(&cidr)
                    || direct_cidrs.contains(&cidr)
                {
                    continue;
                }
                match target {
                    RuleTarget::NpuVps if vps_cidrs.len() < MAX_SYNC_CIDRS => {
                        vps_cidrs.insert(cidr);
                    }
                    RuleTarget::Airport if airport_cidrs.len() < MAX_SYNC_CIDRS => {
                        airport_cidrs.insert(cidr);
                    }
                    RuleTarget::Direct if direct_cidrs.len() < MAX_SYNC_CIDRS => {
                        direct_cidrs.insert(cidr);
                    }
                    _ => {}
                }
            }
            "MATCH" => {
                default_match = Some(classify_target(parts[1], &cfg.clash_vps_group, selectors));
            }
            _ => {}
        }
    }

    let effective_port = parse_mihomo_dns_port(yaml_text)
        .filter(|_| cfg.mihomo_dns_port == crate::config::DEFAULT_MIHOMO_DNS_PORT)
        .unwrap_or(cfg.mihomo_dns_port);

    SplitBrainPlan {
        vps_domains: vps_doms.into_iter().collect(),
        airport_domains: airport_doms.into_iter().collect(),
        direct_domains: direct_doms.into_iter().collect(),
        vps_cidrs_v4: vps_cidrs.into_iter().collect(),
        airport_cidrs_v4: airport_cidrs.into_iter().collect(),
        direct_cidrs_v4: direct_cidrs.into_iter().collect(),
        default_match,
        total_rules_parsed: parsed,
        mihomo_api_synced,
        mihomo_dns_ready: mihomo_api_synced,
        effective_mihomo_dns_port: effective_port,
    }
}

/// Build the live [`SplitBrainPlan`] from disk Clash YAML + optional live Mihomo API selectors.
pub fn build_split_brain_plan(root: &Path, cfg: &NpuProxyConfig, live_api: bool) -> SplitBrainPlan {
    if !cfg.clash_split_brain {
        let mut plan = SplitBrainPlan::default();
        for d in &cfg.extra_vps_domains {
            let low = d.trim().to_ascii_lowercase();
            if is_valid_rfc1035_domain(&low) {
                plan.vps_domains.push(low);
            }
        }
        return plan;
    }

    let yaml_path = resolve_root(root, &cfg.clash_config_path);
    let yaml_text = fs::read_to_string(&yaml_path).unwrap_or_default();
    let (selectors, api_synced) = if live_api {
        match fetch_mihomo_proxies_local(&cfg.clash_api_url, 1_500) {
            Some(m) => (m, true),
            None => (BTreeMap::new(), false),
        }
    } else {
        (BTreeMap::new(), false)
    };
    let mut plan = compile_clash_rules(&yaml_text, cfg, &selectors, api_synced);
    plan.mihomo_dns_ready =
        detect_mihomo_dns_ready(root, plan.effective_mihomo_dns_port, api_synced);
    plan
}
