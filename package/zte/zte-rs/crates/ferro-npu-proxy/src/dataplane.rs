// SPDX-License-Identifier: GPL-2.0-only
//! NPU hardware tunnel dataplane (`dev npu0`):
//! - Carrier setup for `fou` (UDP-over-IPv4 28B), `gue` (UDP-over-IPv4 32B), and
//!   `ip6tnl` (`mode ipip6 encaplimit none`, 40B fixed outer IPv6, 100% HW offloaded TODAY).
//! - Policy routing (`pref 500` VPS outer bypass, `pref 950 fwmark 0x0300/0xff00 lookup 43`).
//! - Dynamic `table inet ferro_npu_proxy` (priority `mangle - 1` so it coexists cleanly
//!   with `table inet ferro_tproxy` at `mangle`, ZERO 409 mutual exclusion!).
//! - OpenWrt `fw4` `wan` zone wiring (`list device 'npu0'`) so `007-fw4-tunnel-netdevs`
//!   admits `npu0` into `flowtable ft` (`flags offload`) for 0%-CPU NPU ZCAM forwarding.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;
use zwrt_fw::metadata::{META_MASK_PROXY_BYPASS, META_PROXY_DIRECT};

use crate::clash::{RuleTarget, SplitBrainPlan};
use crate::config::{is_valid_netdev_name, parse_cidr_v4, parse_cidr_v6, CarrierMode, NpuProxyConfig};
use crate::sys::{resolve_root, CmdRunner};

pub const STATE_DIR: &str = "/etc/npu-proxy";
pub const ROUTES_STATE_FILE: &str = "/etc/npu-proxy/routes.state.json";
pub const TUNNEL_STATE_FILE: &str = "/etc/npu-proxy/tunnel.state.json";
pub const GEOIP_V4_SRC: &str = "/etc/ipsec-gw/geoip_cn.nft";
pub const GEOIP_V6_SRC: &str = "/etc/ipsec-gw/geoip6_cn.nft";

const CMD_TIMEOUT_MS: u64 = 5_000;
const FW_RELOAD_TIMEOUT_MS: u64 = 15_000;
static NFT_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub struct TempFileGuard {
    path: PathBuf,
}

impl TempFileGuard {
    pub fn create(dir: &Path, prefix: &str, content: &str, mode: u32) -> Result<Self, String> {
        fs::create_dir_all(dir)
            .map_err(|e| format!("failed creating temp dir {}: {e}", dir.display()))?;
        let seq = NFT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = dir.join(format!(".{prefix}.{}.{seq}.tmp", std::process::id()));
        atomic_io::write_atomic_str(&path, content, mode)
            .map_err(|e| format!("failed staging temp file {}: {e}", path.display()))?;
        Ok(Self { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WanInfo {
    pub v4_dev: Option<String>,
    pub v6_dev: Option<String>,
    pub local_v4: Option<Ipv4Addr>,
    pub local_v6: Option<Ipv6Addr>,
}

pub fn parse_default_route_dev(text: &str, skip_dev: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if !line.starts_with("default") {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        let mut dev: Option<&str> = None;
        let mut metric: u32 = 0;
        let mut i = 0;
        while i + 1 < toks.len() {
            if toks[i] == "dev" {
                dev = Some(toks[i + 1]);
                i += 2;
                continue;
            }
            if toks[i] == "metric" {
                metric = toks[i + 1].parse::<u32>().unwrap_or(u32::MAX);
                i += 2;
                continue;
            }
            i += 1;
        }
        let Some(d) = dev else { continue };
        if d == "lo" || d == "br-lan" || d == "xfrm0" || d == skip_dev || !is_valid_netdev_name(d) {
            continue;
        }
        match &best {
            Some((bm, _)) if metric >= *bm => {}
            _ => best = Some((metric, d.to_string())),
        }
    }
    best.map(|(_, d)| d)
}

fn parse_first_ipv4_addr(text: &str) -> Option<Ipv4Addr> {
    for line in text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "inet" {
                let ip_s = w[1].split('/').next().unwrap_or("");
                if let Ok(ip) = ip_s.parse::<Ipv4Addr>() {
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

fn is_global_unicast_v6(ip: Ipv6Addr) -> bool {
    let s0 = ip.segments()[0];
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && (s0 & 0xffc0) != 0xfe80
        && (s0 & 0xfe00) != 0xfc00
}

fn parse_first_global_v6_addr(text: &str) -> Option<Ipv6Addr> {
    for line in text.lines() {
        if line.contains("deprecated") || line.contains("tentative") || line.contains("dadfailed") {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        for w in toks.windows(2) {
            if w[0] == "inet6" {
                let ip_s = w[1].split('/').next().unwrap_or("");
                if let Ok(ip) = ip_s.parse::<Ipv6Addr>() {
                    if is_global_unicast_v6(ip) {
                        return Some(ip);
                    }
                }
            }
        }
    }
    None
}

/// Discover active WAN IPv4/IPv6 devices and their global/egress local addresses.
pub fn discover_wan_info(cfg: &NpuProxyConfig, runner: &dyn CmdRunner) -> WanInfo {
    let v4_route = runner
        .run("ip", &["-4", "route", "show", "default"], 3_000)
        .ok()
        .filter(|o| o.code == 0)
        .and_then(|o| parse_default_route_dev(&o.stdout, &cfg.dev_name));
    let v6_route = runner
        .run("ip", &["-6", "route", "show", "default"], 3_000)
        .ok()
        .filter(|o| o.code == 0)
        .and_then(|o| parse_default_route_dev(&o.stdout, &cfg.dev_name));

    let v4_dev = if !cfg.wan_iface.is_empty() && is_valid_netdev_name(&cfg.wan_iface) {
        Some(cfg.wan_iface.clone())
    } else {
        v4_route
    };
    let v6_dev = v6_route.or_else(|| v4_dev.clone());

    let local_v4 = v4_dev.as_deref().and_then(|dev| {
        runner
            .run("ip", &["-4", "-o", "addr", "show", "dev", dev, "scope", "global"], 3_000)
            .ok()
            .filter(|o| o.code == 0)
            .and_then(|o| parse_first_ipv4_addr(&o.stdout))
    });
    let local_v6 = v6_dev.as_deref().and_then(|dev| {
        runner
            .run("ip", &["-6", "-o", "addr", "show", "dev", dev, "scope", "global"], 3_000)
            .ok()
            .filter(|o| o.code == 0)
            .and_then(|o| parse_first_global_v6_addr(&o.stdout))
    });

    WanInfo {
        v4_dev,
        v6_dev,
        local_v4,
        local_v6,
    }
}

#[derive(Debug, Clone, Default)]
struct TunnelState {
    dev_name: String,
    carrier: String,
    fou_port: Option<u16>,
}

impl TunnelState {
    fn load(root: &Path) -> Option<Self> {
        let raw = fs::read_to_string(resolve_root(root, TUNNEL_STATE_FILE)).ok()?;
        let val = JsonValue::parse(&raw).ok()?;
        Some(Self {
            dev_name: val.get_str("dev_name").unwrap_or("npu0").to_string(),
            carrier: val.get_str("carrier").unwrap_or("").to_string(),
            fou_port: val
                .get_u64("fou_port")
                .and_then(|p| u16::try_from(p).ok())
                .filter(|&p| p > 0),
        })
    }

    fn save(&self, root: &Path) -> Result<(), String> {
        let mut pairs = vec![
            ("dev_name".to_string(), JsonValue::Str(self.dev_name.clone())),
            ("carrier".to_string(), JsonValue::Str(self.carrier.clone())),
        ];
        if let Some(port) = self.fou_port {
            pairs.push(("fou_port".to_string(), JsonValue::Uint(port as u64)));
        }
        let path = resolve_root(root, TUNNEL_STATE_FILE);
        atomic_io::write_atomic_str(
            &path,
            &(JsonValue::Object(pairs).to_json_string() + "\n"),
            0o600,
        )
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
    }
}

fn cleanup_fou_port(runner: &dyn CmdRunner, port: u16) {
    if port > 0 {
        let ps = port.to_string();
        let _ = runner.run("ip", &["fou", "del", "port", &ps], CMD_TIMEOUT_MS);
    }
}

/// Temporarily unbind the kernel FOU/GUE receive socket on `cfg.local_udp_port` so
/// userspace heartbeat probing can bind `local_udp_port` directly for CGNAT port discovery.
pub fn unbind_fou_port(cfg: &NpuProxyConfig, runner: &dyn CmdRunner) {
    if matches!(cfg.carrier, CarrierMode::Fou | CarrierMode::Gue) {
        cleanup_fou_port(runner, cfg.local_udp_port);
    }
}

/// Rebind the kernel FOU/GUE receive socket on `cfg.local_udp_port` (idempotent).
pub fn bind_fou_port(cfg: &NpuProxyConfig, runner: &dyn CmdRunner) -> Result<(), String> {
    if !matches!(cfg.carrier, CarrierMode::Fou | CarrierMode::Gue) {
        return Ok(());
    }
    let lport_s = cfg.local_udp_port.to_string();
    cleanup_fou_port(runner, cfg.local_udp_port);
    let fou_args: Vec<&str> = match cfg.carrier {
        CarrierMode::Fou => vec!["fou", "add", "port", &lport_s, "ipproto", "4"],
        CarrierMode::Gue => vec!["fou", "add", "port", &lport_s, "gue"],
        CarrierMode::Ip6Tnl => unreachable!(),
    };
    let res = runner.run("ip", &fou_args, CMD_TIMEOUT_MS)?;
    if res.code != 0 {
        return Err(format!(
            "failed registering FOU/GUE port {lport_s}: {}",
            res.stderr.trim()
        ));
    }
    Ok(())
}

/// Inspect existing `cfg.dev_name` link metadata (`ip -d link show dev <dev>`):
/// returns `(carrier_matches, existing_local_v4, existing_local_v6)`.
pub fn inspect_tunnel_dev(
    cfg: &NpuProxyConfig,
    runner: &dyn CmdRunner,
) -> (bool, Option<Ipv4Addr>, Option<Ipv6Addr>) {
    let Ok(out) = runner.run("ip", &["-d", "link", "show", "dev", &cfg.dev_name], 3_000) else {
        return (false, None, None);
    };
    if out.code != 0 {
        return (false, None, None);
    }
    let text = out.stdout;
    let carrier_ok = match cfg.carrier {
        CarrierMode::Ip6Tnl => text.contains("ip6tnl") || text.contains("ipip6"),
        CarrierMode::Fou => text.contains("ipip ") && text.contains("encap fou"),
        CarrierMode::Gue => text.contains("ipip ") && text.contains("encap gue"),
    };
    let mut local_v4 = None;
    let mut local_v6 = None;
    let toks: Vec<&str> = text.split_ascii_whitespace().collect();
    for w in toks.windows(2) {
        if w[0] == "local" {
            if let Ok(ip4) = w[1].parse::<Ipv4Addr>() {
                local_v4 = Some(ip4);
            } else if let Ok(ip6) = w[1].parse::<Ipv6Addr>() {
                local_v6 = Some(ip6);
            }
        }
    }
    (carrier_ok, local_v4, local_v6)
}

/// Create or recreate the hardware-offloadable kernel tunnel device (`npu0`).
/// Always cleans any previously tracked FOU/GUE port before `ip fou add` so `fou <-> gue`
/// switches never hit `EEXIST`.
pub fn setup_tunnel_dev(
    root: &Path,
    cfg: &NpuProxyConfig,
    wan: &WanInfo,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let dev = &cfg.dev_name;
    let mtu_s = cfg.mtu.to_string();

    // Clean any stale interface and previously tracked FOU socket (handles fou <-> gue & -> ip6tnl).
    let _ = runner.run("ip", &["link", "del", dev], CMD_TIMEOUT_MS);
    if let Some(prev) = TunnelState::load(root) {
        if let Some(old_port) = prev.fou_port {
            cleanup_fou_port(runner, old_port);
        }
    }

    let mut active_fou_port = None;
    match cfg.carrier {
        CarrierMode::Ip6Tnl => {
            let remote_v6 = cfg
                .server_v6
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("ip6tnl carrier requires server_v6")?;
            let local_v6 = wan
                .local_v6
                .map(|ip| ip.to_string())
                .ok_or("no live global IPv6 address on WAN for ip6tnl carrier")?;

            // Fixed 40B outer IPv6 header: `encaplimit none` (IP6_TNL_F_IGN_ENCAP_LIMIT),
            // NO `tclass inherit` / `flowlabel inherit` — exact Patch 285/319/380 NPU 4in6 contract!
            let add = runner.run(
                "ip",
                &[
                    "-6",
                    "tunnel",
                    "add",
                    dev,
                    "mode",
                    "ipip6",
                    "remote",
                    remote_v6,
                    "local",
                    &local_v6,
                    "encaplimit",
                    "none",
                    "ttl",
                    "64",
                ],
                CMD_TIMEOUT_MS,
            )?;
            if add.code != 0 {
                return Err(format!(
                    "failed creating ip6tnl {dev}: {}",
                    add.stderr.trim()
                ));
            }
        }
        CarrierMode::Fou | CarrierMode::Gue => {
            let remote_v4 = cfg
                .server_v4
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("FOU/GUE carrier requires server_v4")?;
            let local_v4 = wan
                .local_v4
                .map(|ip| ip.to_string())
                .ok_or("no live IPv4 address on WAN for FOU/GUE carrier")?;
            let lport_s = cfg.local_udp_port.to_string();
            let rport_s = cfg.udp_port.to_string();

            // Always remove any existing FOU/GUE listener on `local_udp_port` first so
            // switching `fou <-> gue` never fails silently with EEXIST!
            cleanup_fou_port(runner, cfg.local_udp_port);
            let fou_args: Vec<&str> = match cfg.carrier {
                CarrierMode::Fou => vec!["fou", "add", "port", &lport_s, "ipproto", "4"],
                CarrierMode::Gue => vec!["fou", "add", "port", &lport_s, "gue"],
                CarrierMode::Ip6Tnl => unreachable!(),
            };
            let fou_res = runner.run("ip", &fou_args, CMD_TIMEOUT_MS)?;
            if fou_res.code != 0 {
                return Err(format!(
                    "failed registering FOU/GUE port {lport_s}: {}",
                    fou_res.stderr.trim()
                ));
            }
            active_fou_port = Some(cfg.local_udp_port);

            let encap_kind = if cfg.carrier == CarrierMode::Gue {
                "gue"
            } else {
                "fou"
            };
            // Outer IPv4 + UDP (`encap-nocsum` -> RFC 6935/6936 UDP csum=0 matching PPU Patch 773!).
            let add = runner.run(
                "ip",
                &[
                    "link",
                    "add",
                    dev,
                    "type",
                    "ipip",
                    "local",
                    &local_v4,
                    "remote",
                    remote_v4,
                    "ttl",
                    "64",
                    "encap",
                    encap_kind,
                    "encap-sport",
                    &lport_s,
                    "encap-dport",
                    &rport_s,
                    "encap-nocsum",
                ],
                CMD_TIMEOUT_MS,
            )?;
            if add.code != 0 {
                cleanup_fou_port(runner, cfg.local_udp_port);
                return Err(format!(
                    "failed creating {encap_kind} tunnel {dev}: {}",
                    add.stderr.trim()
                ));
            }
        }
    }

    let up = runner.run("ip", &["link", "set", dev, "mtu", &mtu_s, "up"], CMD_TIMEOUT_MS)?;
    if up.code != 0 {
        return Err(format!("failed bringing up {dev}: {}", up.stderr.trim()));
    }

    let _ = runner.run(
        "ip",
        &["-4", "addr", "flush", "dev", dev, "scope", "global"],
        CMD_TIMEOUT_MS,
    );
    let addr = runner.run(
        "ip",
        &["addr", "replace", &cfg.tunnel_v4, "dev", dev],
        CMD_TIMEOUT_MS,
    )?;
    if addr.code != 0 {
        return Err(format!(
            "failed assigning tunnel_v4 {} on {dev}: {}",
            cfg.tunnel_v4,
            addr.stderr.trim()
        ));
    }

    let _ = TunnelState {
        dev_name: cfg.dev_name.clone(),
        carrier: cfg.carrier.as_str().to_string(),
        fou_port: active_fou_port,
    }
    .save(root);
    Ok(())
}

/// Update `npu0` local endpoint IN-PLACE when carrier matches so `NETDEV_UNREGISTER` never
/// fires and `fw4` `flowtable ft` NEVER drops hardware offload membership!
/// Returns `Ok(true)` if the netdev had to be recreated (in which case `fw4` is reloaded),
/// or `Ok(false)` when updated in-place.
pub fn update_tunnel_local_inplace(
    root: &Path,
    cfg: &NpuProxyConfig,
    wan: &WanInfo,
    runner: &dyn CmdRunner,
) -> Result<bool, String> {
    let (carrier_ok, existing_v4, existing_v6) = inspect_tunnel_dev(cfg, runner);
    if carrier_ok {
        let dev = &cfg.dev_name;
        match cfg.carrier {
            CarrierMode::Ip6Tnl => {
                if let (Some(remote_v6), Some(local_v6)) = (
                    cfg.server_v6.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    wan.local_v6,
                ) {
                    if existing_v6 == Some(local_v6) {
                        return Ok(false);
                    }
                    let lv6_s = local_v6.to_string();
                    let chg = runner.run(
                        "ip",
                        &[
                            "-6",
                            "tunnel",
                            "change",
                            dev,
                            "mode",
                            "ipip6",
                            "remote",
                            remote_v6,
                            "local",
                            &lv6_s,
                            "encaplimit",
                            "none",
                            "ttl",
                            "64",
                        ],
                        CMD_TIMEOUT_MS,
                    )?;
                    if chg.code == 0 {
                        let _ = runner.run("ip", &["link", "set", dev, "up"], CMD_TIMEOUT_MS);
                        return Ok(false);
                    }
                }
            }
            CarrierMode::Fou | CarrierMode::Gue => {
                if let (Some(remote_v4), Some(local_v4)) = (
                    cfg.server_v4.as_deref().map(str::trim).filter(|s| !s.is_empty()),
                    wan.local_v4,
                ) {
                    if existing_v4 == Some(local_v4) {
                        return Ok(false);
                    }
                    let lv4_s = local_v4.to_string();
                    let lport_s = cfg.local_udp_port.to_string();
                    let rport_s = cfg.udp_port.to_string();
                    let encap_kind = if cfg.carrier == CarrierMode::Gue {
                        "gue"
                    } else {
                        "fou"
                    };
                    let chg = runner.run(
                        "ip",
                        &[
                            "link",
                            "set",
                            "dev",
                            dev,
                            "type",
                            "ipip",
                            "local",
                            &lv4_s,
                            "remote",
                            remote_v4,
                            "ttl",
                            "64",
                            "encap",
                            encap_kind,
                            "encap-sport",
                            &lport_s,
                            "encap-dport",
                            &rport_s,
                            "encap-nocsum",
                        ],
                        CMD_TIMEOUT_MS,
                    )?;
                    if chg.code == 0 {
                        let _ = runner.run("ip", &["link", "set", dev, "up"], CMD_TIMEOUT_MS);
                        return Ok(false);
                    }
                }
            }
        }
    }

    // Netdev absent, carrier mismatched, or in-place change unsupported -> recreate & rebind @ft.
    setup_tunnel_dev(root, cfg, wan, runner)?;
    let _ = apply_fw_zone(root, cfg, runner, true);
    Ok(true)
}

/// Tear down the tunnel netdev and clean up any active or previously tracked FOU/GUE port.
pub fn teardown_tunnel_dev(root: &Path, cfg: &NpuProxyConfig, runner: &dyn CmdRunner) {
    let _ = runner.run("ip", &["link", "del", &cfg.dev_name], CMD_TIMEOUT_MS);
    if let Some(prev) = TunnelState::load(root) {
        if prev.dev_name != cfg.dev_name && !prev.dev_name.is_empty() {
            let _ = runner.run("ip", &["link", "del", &prev.dev_name], CMD_TIMEOUT_MS);
        }
        if let Some(old_port) = prev.fou_port {
            cleanup_fou_port(runner, old_port);
        }
    }
    if matches!(cfg.carrier, CarrierMode::Fou | CarrierMode::Gue) {
        cleanup_fou_port(runner, cfg.local_udp_port);
    }
    let _ = fs::remove_file(resolve_root(root, TUNNEL_STATE_FILE));
}

#[derive(Debug, Clone, Default)]
struct RouteState {
    table: u32,
    fwmark: u32,
    dev_name: String,
    remote_v4: Option<String>,
    remote_v6: Option<String>,
    vps_dns_route: Option<String>,
}

impl RouteState {
    fn load(root: &Path) -> Option<Self> {
        let raw = fs::read_to_string(resolve_root(root, ROUTES_STATE_FILE)).ok()?;
        let val = JsonValue::parse(&raw).ok()?;
        Some(Self {
            table: val.get_u64("table")? as u32,
            fwmark: val.get_u64("fwmark")? as u32,
            dev_name: val.get_str("dev_name")?.to_string(),
            remote_v4: val.get_str("remote_v4").map(str::to_string),
            remote_v6: val.get_str("remote_v6").map(str::to_string),
            vps_dns_route: val.get_str("vps_dns_route").map(str::to_string),
        })
    }

    fn save(&self, root: &Path) -> Result<(), String> {
        let mut pairs = vec![
            ("table".to_string(), JsonValue::Uint(self.table as u64)),
            ("fwmark".to_string(), JsonValue::Uint(self.fwmark as u64)),
            ("dev_name".to_string(), JsonValue::Str(self.dev_name.clone())),
        ];
        if let Some(ref r4) = self.remote_v4 {
            pairs.push(("remote_v4".to_string(), JsonValue::Str(r4.clone())));
        }
        if let Some(ref r6) = self.remote_v6 {
            pairs.push(("remote_v6".to_string(), JsonValue::Str(r6.clone())));
        }
        if let Some(ref dns_r) = self.vps_dns_route {
            pairs.push(("vps_dns_route".to_string(), JsonValue::Str(dns_r.clone())));
        }
        let path = resolve_root(root, ROUTES_STATE_FILE);
        atomic_io::write_atomic_str(
            &path,
            &(JsonValue::Object(pairs).to_json_string() + "\n"),
            0o600,
        )
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
    }
}

/// Determine whether `cfg.vps_dns` sits outside `cfg.tunnel_v4` (e.g. `1.1.1.1`) and needs
/// a scoped `ip rule pref 940 to <vps_dns>/32 lookup <table_s>` so router-local `dnsmasq`
/// OUTPUT queries traverse `npu0` instead of leaking over domestic WAN.
pub fn vps_dns_external_cidr(cfg: &NpuProxyConfig) -> Option<String> {
    let dns_ip: Ipv4Addr = cfg.vps_dns.trim().parse().ok()?;
    if dns_ip.is_loopback() || dns_ip.is_unspecified() {
        return None;
    }
    if let Some(srv4) = cfg
        .server_v4
        .as_deref()
        .and_then(|s| s.trim().parse::<Ipv4Addr>().ok())
    {
        if dns_ip == srv4 {
            return None;
        }
    }
    if let Ok((tun_ip, plen)) = parse_cidr_v4(&cfg.tunnel_v4) {
        let mask = if plen == 0 { 0u32 } else { !0u32 << (32 - plen) };
        if (u32::from(dns_ip) & mask) == (u32::from(tun_ip) & mask) {
            return None;
        }
    }
    Some(format!("{dns_ip}/32"))
}

fn delete_scoped_rules(st: &RouteState, runner: &dyn CmdRunner) {
    let table_s = st.table.to_string();
    let mark_spec = format!("0x{:04x}/0x{:04x}", st.fwmark, META_MASK_PROXY_BYPASS);
    if st.fwmark != 0 && st.table != 0 {
        let _ = runner.run(
            "ip",
            &[
                "rule", "del", "pref", "950", "fwmark", &mark_spec, "lookup", &table_s,
            ],
            CMD_TIMEOUT_MS,
        );
    }
    if let Some(ref dns_cidr) = st.vps_dns_route {
        if st.table != 0 {
            let _ = runner.run(
                "ip",
                &[
                    "rule", "del", "pref", "940", "to", dns_cidr, "lookup", &table_s,
                ],
                CMD_TIMEOUT_MS,
            );
        }
    }
    if let Some(ref r4) = st.remote_v4 {
        let cidr = format!("{r4}/32");
        let _ = runner.run(
            "ip",
            &["rule", "del", "pref", "500", "to", &cidr, "lookup", "main"],
            CMD_TIMEOUT_MS,
        );
    }
    if let Some(ref r6) = st.remote_v6 {
        let cidr = format!("{r6}/128");
        let _ = runner.run(
            "ip",
            &[
                "-6", "rule", "del", "pref", "500", "to", &cidr, "lookup", "main",
            ],
            CMD_TIMEOUT_MS,
        );
    }
    if st.table != 0 {
        let _ = runner.run("ip", &["route", "flush", "table", &table_s], CMD_TIMEOUT_MS);
    }
}

pub fn clear_routes(root: &Path, cfg: &NpuProxyConfig, runner: &dyn CmdRunner) {
    if let Some(prev) = RouteState::load(root) {
        delete_scoped_rules(&prev, runner);
    }
    let cur = RouteState {
        table: cfg.route_table,
        fwmark: cfg.fwmark,
        dev_name: cfg.dev_name.clone(),
        remote_v4: cfg.server_v4.clone(),
        remote_v6: cfg.server_v6.clone(),
        vps_dns_route: vps_dns_external_cidr(cfg),
    };
    delete_scoped_rules(&cur, runner);
    let _ = fs::remove_file(resolve_root(root, ROUTES_STATE_FILE));
}

pub fn setup_routes(
    root: &Path,
    cfg: &NpuProxyConfig,
    runner: &dyn CmdRunner,
    install_hijack_rule: bool,
) -> Result<(), String> {
    if let Some(prev) = RouteState::load(root) {
        delete_scoped_rules(&prev, runner);
    }
    let table_s = cfg.route_table.to_string();
    let mark_spec = format!("0x{:04x}/0x{:04x}", cfg.fwmark, META_MASK_PROXY_BYPASS);

    let r4 = runner.run(
        "ip",
        &["route", "replace", "default", "dev", &cfg.dev_name, "table", &table_s],
        CMD_TIMEOUT_MS,
    )?;
    if r4.code != 0 {
        return Err(format!(
            "failed adding default route via {} in table {table_s}: {}",
            cfg.dev_name,
            r4.stderr.trim()
        ));
    }

    let mut st = RouteState {
        table: cfg.route_table,
        fwmark: cfg.fwmark,
        dev_name: cfg.dev_name.clone(),
        remote_v4: None,
        remote_v6: None,
        vps_dns_route: None,
    };

    if let Some(ref r4) = cfg.server_v4.as_deref().filter(|s| !s.trim().is_empty()) {
        let cidr = format!("{}/32", r4.trim());
        let _ = runner.run(
            "ip",
            &["rule", "del", "pref", "500", "to", &cidr, "lookup", "main"],
            CMD_TIMEOUT_MS,
        );
        let add = runner.run(
            "ip",
            &["rule", "add", "pref", "500", "to", &cidr, "lookup", "main"],
            CMD_TIMEOUT_MS,
        )?;
        if add.code != 0 {
            let _ = st.save(root);
            return Err(format!("failed adding v4 VPS bypass rule: {}", add.stderr.trim()));
        }
        st.remote_v4 = Some(r4.trim().to_string());
    }
    if let Some(ref r6) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
        let cidr = format!("{}/128", r6.trim());
        let _ = runner.run(
            "ip",
            &[
                "-6", "rule", "del", "pref", "500", "to", &cidr, "lookup", "main",
            ],
            CMD_TIMEOUT_MS,
        );
        let add = runner.run(
            "ip",
            &[
                "-6", "rule", "add", "pref", "500", "to", &cidr, "lookup", "main",
            ],
            CMD_TIMEOUT_MS,
        )?;
        if add.code != 0 {
            let _ = st.save(root);
            return Err(format!("failed adding v6 VPS bypass rule: {}", add.stderr.trim()));
        }
        st.remote_v6 = Some(r6.trim().to_string());
    }

    if install_hijack_rule {
        if let Some(dns_cidr) = vps_dns_external_cidr(cfg) {
            let _ = runner.run(
                "ip",
                &[
                    "rule", "del", "pref", "940", "to", &dns_cidr, "lookup", &table_s,
                ],
                CMD_TIMEOUT_MS,
            );
            let d4 = runner.run(
                "ip",
                &[
                    "rule", "add", "pref", "940", "to", &dns_cidr, "lookup", &table_s,
                ],
                CMD_TIMEOUT_MS,
            )?;
            if d4.code != 0 {
                let _ = st.save(root);
                return Err(format!(
                    "failed adding vps_dns route rule {dns_cidr} -> table {table_s}: {}",
                    d4.stderr.trim()
                ));
            }
            st.vps_dns_route = Some(dns_cidr);
        }
        let _ = runner.run(
            "ip",
            &[
                "rule", "del", "pref", "950", "fwmark", &mark_spec, "lookup", &table_s,
            ],
            CMD_TIMEOUT_MS,
        );
        let m4 = runner.run(
            "ip",
            &[
                "rule", "add", "pref", "950", "fwmark", &mark_spec, "lookup", &table_s,
            ],
            CMD_TIMEOUT_MS,
        )?;
        if m4.code != 0 {
            let _ = st.save(root);
            return Err(format!(
                "failed adding fwmark rule {mark_spec} -> table {table_s}: {}",
                m4.stderr.trim()
            ));
        }
    }

    st.save(root)?;
    Ok(())
}

/// Fail-open: withdraw `pref 950 fwmark 0x0300/0xff00 -> table 43` AND any external `vps_dns/32` rule.
pub fn withdraw_policy_rule(cfg: &NpuProxyConfig, runner: &dyn CmdRunner) {
    let table_s = cfg.route_table.to_string();
    let mark_spec = format!("0x{:04x}/0x{:04x}", cfg.fwmark, META_MASK_PROXY_BYPASS);
    let _ = runner.run(
        "ip",
        &[
            "rule", "del", "pref", "950", "fwmark", &mark_spec, "lookup", &table_s,
        ],
        CMD_TIMEOUT_MS,
    );
    if let Some(dns_cidr) = vps_dns_external_cidr(cfg) {
        let _ = runner.run(
            "ip",
            &[
                "rule", "del", "pref", "940", "to", &dns_cidr, "lookup", &table_s,
            ],
            CMD_TIMEOUT_MS,
        );
    }
}

/// Auto-recovery: restore `pref 950 fwmark 0x0300/0xff00 -> table 43` AND any external `vps_dns/32` rule.
pub fn restore_policy_rule(cfg: &NpuProxyConfig, runner: &dyn CmdRunner) -> Result<(), String> {
    withdraw_policy_rule(cfg, runner);
    let table_s = cfg.route_table.to_string();
    let mark_spec = format!("0x{:04x}/0x{:04x}", cfg.fwmark, META_MASK_PROXY_BYPASS);
    if let Some(dns_cidr) = vps_dns_external_cidr(cfg) {
        let dr = runner.run(
            "ip",
            &[
                "rule", "add", "pref", "940", "to", &dns_cidr, "lookup", &table_s,
            ],
            CMD_TIMEOUT_MS,
        )?;
        if dr.code != 0 {
            return Err(format!(
                "failed restoring vps_dns rule {dns_cidr}: {}",
                dr.stderr.trim()
            ));
        }
    }
    let r = runner.run(
        "ip",
        &[
            "rule", "add", "pref", "950", "fwmark", &mark_spec, "lookup", &table_s,
        ],
        CMD_TIMEOUT_MS,
    )?;
    if r.code != 0 {
        return Err(format!(
            "failed restoring fwmark rule {mark_spec}: {}",
            r.stderr.trim()
        ));
    }
    Ok(())
}

/// Extract valid IPv4 CIDRs from an nft set file (e.g. `/etc/ipsec-gw/geoip_cn.nft`).
pub fn extract_v4_cidrs_from_nft(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cleaned = line.split('#').next().unwrap_or(line);
        for tok in cleaned.split(|c: char| matches!(c, ',' | '{' | '}' | ';' | '=' | ' ' | '\t')) {
            let t = tok.trim();
            if t.contains('/') && parse_cidr_v4(t).is_ok() {
                out.push(t.to_string());
            }
        }
    }
    out
}

/// Extract valid IPv6 CIDRs from an nft set file (e.g. `/etc/ipsec-gw/geoip6_cn.nft`).
pub fn extract_v6_cidrs_from_nft(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cleaned = line.split('#').next().unwrap_or(line);
        for tok in cleaned.split(|c: char| matches!(c, ',' | '{' | '}' | ';' | '=' | ' ' | '\t')) {
            let t = tok.trim();
            if t.contains('/') && t.contains(':') && parse_cidr_v6(t).is_ok() {
                out.push(t.to_string());
            }
        }
    }
    out
}

fn render_set_elements(elems: &[String]) -> String {
    if elems.is_empty() {
        return String::new();
    }
    format!(
        "        elements = {{\n            {}\n        }}\n",
        elems.join(",\n            ")
    )
}

fn render_chains_body(cfg: &NpuProxyConfig, plan: &SplitBrainPlan, out: &mut String) {
    let is_global = cfg.route_mode == "global";
    let mark_vps = format!("0x{:08x}", cfg.fwmark);
    let mark_direct = format!("0x{:08x}", META_PROXY_DIRECT);
    let clear_mask = format!("0x{:08x}", !META_MASK_PROXY_BYPASS);

    // Allow outer carrier packets on WAN input (paired with managed UCI fw4 input_wan rule).
    out.push_str("    chain input {\n");
    out.push_str("        type filter hook input priority filter; policy accept;\n");
    match cfg.carrier {
        CarrierMode::Fou | CarrierMode::Gue => {
            if let Some(ref r4) = cfg.server_v4.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!(
                    "        ip saddr {} udp dport {} counter accept comment \"ferro-npu-fou-rx\"\n",
                    r4.trim(),
                    cfg.local_udp_port
                ));
            }
        }
        CarrierMode::Ip6Tnl => {
            if let Some(ref r6) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
                out.push_str(&format!(
                    "        ip6 saddr {} meta l4proto 4 counter accept comment \"ferro-npu-ip6tnl-rx\"\n",
                    r6.trim()
                ));
            }
        }
    }
    out.push_str("    }\n\n");

    // Priority -151 (mangle - 1) so NPU-VPS / Direct marks settle cleanly BEFORE ferro_tproxy (-150)!
    out.push_str("    chain prerouting {\n");
    out.push_str("        type filter hook prerouting priority -151; policy accept;\n");
    out.push_str("        iifname != \"br-lan\" return\n");
    out.push_str("        meta mark & 0x000000ff == 0x000000ff return\n");
    out.push_str("        ip daddr @reserved_v4 return\n");
    out.push_str("        ip6 daddr @reserved_v6 return\n");
    if let Some(ref r4) = cfg.server_v4.as_deref().filter(|s| !s.trim().is_empty()) {
        out.push_str(&format!("        ip daddr {} return\n", r4.trim()));
    }
    if let Some(ref r6) = cfg.server_v6.as_deref().filter(|s| !s.trim().is_empty()) {
        out.push_str(&format!("        ip6 daddr {} return\n", r6.trim()));
    }
    if cfg.clash_split_brain {
        // Fake-IP & Airport-pinned CIDRs fall through untouched to Mihomo (ferro_tproxy / TUN)!
        out.push_str("        ip daddr 198.18.0.0/15 return comment \"ferro-npu:airport-fakeip4\"\n");
        out.push_str("        ip6 daddr fc00::/18 return comment \"ferro-npu:airport-fakeip6\"\n");
        out.push_str("        ip daddr @airport_v4 return comment \"ferro-npu:airport-cidr\"\n");
    }
    // 1. Dynamic DNS nftset + Clash VPS static CIDRs -> NPU HW Tunnel (0x0300)
    out.push_str(&format!(
        "        ip daddr @vps_dyn_v4 meta mark set meta mark & {clear_mask} | {mark_vps} counter accept comment \"ferro-npu:vps-dyn\"\n"
    ));
    out.push_str(&format!(
        "        ip daddr @vps_static_v4 meta mark set meta mark & {clear_mask} | {mark_vps} counter accept comment \"ferro-npu:vps-static\"\n"
    ));
    // 2. Clash DIRECT CIDRs & CN GeoIP -> Direct WAN NPU HW offload (0x0200)
    out.push_str(&format!(
        "        ip daddr @direct_v4 meta mark set meta mark & {clear_mask} | {mark_direct} counter accept comment \"ferro-npu:direct-cidr\"\n"
    ));
    if !is_global {
        out.push_str(&format!(
            "        ip daddr @china_ip meta mark set meta mark & {clear_mask} | {mark_direct} counter accept comment \"ferro-npu:cn-direct\"\n"
        ));
        out.push_str("        ip6 daddr @china_ip6 return\n");
    }
    if cfg.force_overseas_ipv4 {
        out.push_str("        meta nfproto ipv6 return\n");
    }
    // 3. Remaining overseas IPv4: honor Clash `MATCH,<target>` in split-brain mode!
    if is_global || !cfg.clash_split_brain {
        out.push_str(&format!(
            "        meta nfproto ipv4 meta mark set meta mark & {clear_mask} | {mark_vps} counter accept comment \"ferro-npu:vps-default\"\n"
        ));
    } else {
        match plan.default_match {
            Some(RuleTarget::Airport) => {
                out.push_str(
                    "        meta nfproto ipv4 return comment \"ferro-npu:match-airport\"\n",
                );
            }
            Some(RuleTarget::Direct) => {
                out.push_str(&format!(
                    "        meta nfproto ipv4 meta mark set meta mark & {clear_mask} | {mark_direct} counter accept comment \"ferro-npu:match-direct\"\n"
                ));
            }
            Some(RuleTarget::Reject) => {
                out.push_str(
                    "        meta nfproto ipv4 return comment \"ferro-npu:match-reject\"\n",
                );
            }
            Some(RuleTarget::NpuVps) | None => {
                out.push_str(&format!(
                    "        meta nfproto ipv4 meta mark set meta mark & {clear_mask} | {mark_vps} counter accept comment \"ferro-npu:vps-default\"\n"
                ));
            }
        }
    }
    out.push_str("    }\n\n");

    // Forward chain: TCP MSS clamp for tunnel + optional DoT block / overseas IPv4 enforcement.
    out.push_str("    chain forward {\n");
    out.push_str("        type filter hook forward priority filter; policy accept;\n");
    out.push_str(&format!(
        "        iifname \"br-lan\" oifname \"{}\" tcp flags syn tcp option maxseg size set {}\n",
        cfg.dev_name, cfg.mss
    ));
    out.push_str(&format!(
        "        iifname \"{}\" oifname \"br-lan\" tcp flags syn tcp option maxseg size set {}\n",
        cfg.dev_name, cfg.mss
    ));
    out.push_str("        iifname != \"br-lan\" return\n");
    out.push_str("        ip daddr @reserved_v4 return\n");
    out.push_str("        ip6 daddr @reserved_v6 return\n");
    if !is_global {
        out.push_str("        ip daddr @china_ip return\n");
        out.push_str("        ip6 daddr @china_ip6 return\n");
    }
    if cfg.block_dot {
        out.push_str("        meta l4proto { tcp, udp } th dport 853 counter reject with icmpx type admin-prohibited\n");
    }
    if cfg.force_overseas_ipv4 {
        out.push_str("        meta nfproto ipv6 meta l4proto tcp reject with tcp reset comment \"ferro-npu:force-ipv4-tcp\"\n");
        out.push_str("        meta nfproto ipv6 reject with icmpx type admin-prohibited comment \"ferro-npu:force-ipv4\"\n");
    }
    out.push_str("    }\n\n");

    out.push_str("    chain postrouting {\n");
    out.push_str("        type nat hook postrouting priority srcnat; policy accept;\n");
    out.push_str(&format!("        oifname \"{}\" masquerade\n", cfg.dev_name));
    out.push_str("    }\n");
}

fn load_cn_geoip(root: &Path, is_global: bool) -> (Vec<String>, Vec<String>) {
    if is_global {
        return (Vec::new(), Vec::new());
    }
    let cn4 = fs::read_to_string(resolve_root(root, GEOIP_V4_SRC))
        .map(|t| extract_v4_cidrs_from_nft(&t))
        .unwrap_or_default();
    let cn6 = fs::read_to_string(resolve_root(root, GEOIP_V6_SRC))
        .map(|t| extract_v6_cidrs_from_nft(&t))
        .unwrap_or_default();
    (cn4, cn6)
}

/// Render full `table inet ferro_npu_proxy` (used for initial bringup).
/// - Strictly uses masked RMW on `meta mark` `[15:8]` (`0x0000_0300` NPU-VPS / `0x0000_0200` Direct).
/// - NEVER touches `ct mark` (exclusively owned by Patch 317 SQM `0x5300_xxxx`).
/// - Leaves `198.18.0.0/15`, `fc00::/18`, and `@airport_v4` untouched for Mihomo TPROXY coexistence!
pub fn render_nft_ruleset(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
) -> String {
    let is_global = cfg.route_mode == "global";
    let (cn4, cn6) = load_cn_geoip(root, is_global);

    let mut out = String::with_capacity(4096);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("# Managed by FerroOS ferro-npu-proxy (Split-Brain Clash + NPU Zero-CPU HW Tunnel)\n");
    out.push_str("table inet ferro_npu_proxy\n");
    out.push_str("delete table inet ferro_npu_proxy\n\n");
    out.push_str("table inet ferro_npu_proxy {\n");

    out.push_str(
        "    set reserved_v4 {\n\
        type ipv4_addr\n\
        flags interval\n\
        elements = {\n\
            0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8,\n\
            169.254.0.0/16, 172.16.0.0/12, 192.0.2.0/24, 192.168.0.0/16,\n\
            224.0.0.0/4, 240.0.0.0/4\n\
        }\n\
    }\n",
    );
    out.push_str(
        "    set reserved_v6 {\n\
        type ipv6_addr\n\
        flags interval\n\
        elements = { ::/128, ::1/128, fc00::/7, fe80::/10, ff00::/8 }\n\
    }\n",
    );
    // Dynamic set populated live by dnsmasq-full `nftset=/<domain>/4#inet#ferro_npu_proxy#vps_dyn_v4`
    out.push_str(
        "    set vps_dyn_v4 {\n\
        type ipv4_addr\n\
        flags timeout\n\
        timeout 10m\n\
    }\n",
    );
    out.push_str(&format!(
        "    set vps_static_v4 {{\n\
        type ipv4_addr\n\
        flags interval\n\
        auto-merge\n\
{}\
    }}\n",
        render_set_elements(&plan.vps_cidrs_v4)
    ));
    out.push_str(&format!(
        "    set airport_v4 {{\n\
        type ipv4_addr\n\
        flags interval\n\
        auto-merge\n\
{}\
    }}\n",
        render_set_elements(&plan.airport_cidrs_v4)
    ));
    out.push_str(&format!(
        "    set direct_v4 {{\n\
        type ipv4_addr\n\
        flags interval\n\
        auto-merge\n\
{}\
    }}\n",
        render_set_elements(&plan.direct_cidrs_v4)
    ));
    out.push_str(&format!(
        "    set china_ip {{\n\
        type ipv4_addr\n\
        flags interval\n\
        auto-merge\n\
{}\
    }}\n",
        render_set_elements(&cn4)
    ));
    out.push_str(&format!(
        "    set china_ip6 {{\n\
        type ipv6_addr\n\
        flags interval\n\
        auto-merge\n\
{}\
    }}\n\n",
        render_set_elements(&cn6)
    ));

    render_chains_body(cfg, plan, &mut out);
    out.push_str("}\n");
    out
}

/// Render an incremental nftables batch that updates static sets and chains IN-PLACE
/// WITHOUT deleting `table inet ferro_npu_proxy` or flushing `set vps_dyn_v4`!
pub fn render_nft_incremental_update(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
) -> String {
    let is_global = cfg.route_mode == "global";
    let (cn4, cn6) = load_cn_geoip(root, is_global);

    let mut out = String::with_capacity(4096);
    out.push_str("#!/usr/sbin/nft -f\n");
    out.push_str("# Incremental hot-sync by FerroOS ferro-npu-proxy (preserves @vps_dyn_v4!)\n");
    for set_name in ["vps_static_v4", "airport_v4", "direct_v4", "china_ip", "china_ip6"] {
        out.push_str(&format!("flush set inet ferro_npu_proxy {set_name}\n"));
    }
    let push_add = |out: &mut String, set_name: &str, elems: &[String]| {
        if !elems.is_empty() {
            out.push_str(&format!(
                "add element inet ferro_npu_proxy {set_name} {{ {} }}\n",
                elems.join(", ")
            ));
        }
    };
    push_add(&mut out, "vps_static_v4", &plan.vps_cidrs_v4);
    push_add(&mut out, "airport_v4", &plan.airport_cidrs_v4);
    push_add(&mut out, "direct_v4", &plan.direct_cidrs_v4);
    push_add(&mut out, "china_ip", &cn4);
    push_add(&mut out, "china_ip6", &cn6);

    for chain_name in ["input", "prerouting", "forward", "postrouting"] {
        out.push_str(&format!("flush chain inet ferro_npu_proxy {chain_name}\n"));
    }
    out.push_str("\ntable inet ferro_npu_proxy {\n");
    render_chains_body(cfg, plan, &mut out);
    out.push_str("}\n");
    out
}

/// Dry-run validate with `nft -c -f` and atomically load full `table inet ferro_npu_proxy`.
pub fn apply_nft_rules(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let rendered = render_nft_ruleset(root, cfg, plan);
    apply_nft_script(root, &rendered, "npu-proxy.nft", runner)
}

/// Hot-update `table inet ferro_npu_proxy` preserving dynamic DNS entries in `@vps_dyn_v4`
/// whenever the table already exists; falls back to full load if absent.
pub fn apply_nft_rules_preserving_dyn(
    root: &Path,
    cfg: &NpuProxyConfig,
    plan: &SplitBrainPlan,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let exists = runner
        .run("nft", &["list", "table", "inet", "ferro_npu_proxy"], 3_000)
        .ok()
        .is_some_and(|o| o.code == 0);
    if exists {
        let inc = render_nft_incremental_update(root, cfg, plan);
        if apply_nft_script(root, &inc, "npu-proxy-sync.nft", runner).is_ok() {
            return Ok(());
        }
    }
    apply_nft_rules(root, cfg, plan, runner)
}

fn apply_nft_script(
    root: &Path,
    rendered: &str,
    prefix: &str,
    runner: &dyn CmdRunner,
) -> Result<(), String> {
    let stage_dir = resolve_root(root, STATE_DIR);
    let tmp = TempFileGuard::create(&stage_dir, prefix, rendered, 0o600)?;
    let tmp_s = tmp.path().to_string_lossy().into_owned();

    let chk = runner.run("nft", &["-c", "-f", &tmp_s], CMD_TIMEOUT_MS)?;
    if chk.code != 0 {
        return Err(format!(
            "nft -c -f validation failed: {}",
            chk.stderr.trim()
        ));
    }
    let apply = runner.run("nft", &["-f", &tmp_s], CMD_TIMEOUT_MS)?;
    if apply.code != 0 {
        return Err(format!("nft -f apply failed: {}", apply.stderr.trim()));
    }
    Ok(())
}

pub fn remove_nft_rules(runner: &dyn CmdRunner) {
    let _ = runner.run(
        "nft",
        &["delete", "table", "inet", "ferro_npu_proxy"],
        CMD_TIMEOUT_MS,
    );
}

fn find_wan_zone_spec(pkg: &UciPackage) -> Option<String> {
    for (idx, sec) in pkg.sections_of_type("zone").iter().enumerate() {
        if sec.get("name") == Some("wan") {
            return Some(
                sec.name()
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("@zone[{idx}]")),
            );
        }
    }
    pkg.section_by_index("zone", 1)
        .map(|sec| sec.name().map(str::to_string).unwrap_or_else(|| "@zone[1]".to_string()))
}

const FW_RULE_SECTION: &str = "npu_proxy_in";

/// Wire `npu0` into OpenWrt `fw4` `wan` zone (`007-fw4-tunnel-netdevs` -> `flowtable ft`)
/// AND install the managed `input_wan` `ACCEPT` rule for FOU/GUE UDP or `ip6tnl` proto 4.
/// Pass `force_reload = true` whenever `npu0` was freshly created so `fw4` binds the new ifindex.
pub fn apply_fw_zone(
    root: &Path,
    cfg: &NpuProxyConfig,
    runner: &dyn CmdRunner,
    force_reload: bool,
) -> Result<bool, String> {
    let fw_path = resolve_root(root, "/etc/config/firewall");
    if !fw_path.exists() {
        return Ok(false);
    }
    let mut pkg = UciPackage::load(root, "firewall")
        .map_err(|e| format!("failed loading /etc/config/firewall: {e}"))?;
    let Some(zspec) = find_wan_zone_spec(&pkg) else {
        return Ok(false);
    };
    let mut changed = pkg.add_list_unique(&zspec, "device", &cfg.dev_name);
    changed |= pkg.ensure_named_section("rule", FW_RULE_SECTION);
    changed |= pkg.set(FW_RULE_SECTION, "src", "wan");
    changed |= pkg.set(FW_RULE_SECTION, "target", "ACCEPT");
    match cfg.carrier {
        CarrierMode::Fou | CarrierMode::Gue => {
            changed |= pkg.set(FW_RULE_SECTION, "name", "Allow-NPU-Proxy-UDP-Input");
            changed |= pkg.set(FW_RULE_SECTION, "family", "ipv4");
            changed |= pkg.set(FW_RULE_SECTION, "proto", "udp");
            changed |= pkg.set(
                FW_RULE_SECTION,
                "dest_port",
                &cfg.local_udp_port.to_string(),
            );
            if let Some(srv4) = cfg.server_v4.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                changed |= pkg.set(FW_RULE_SECTION, "src_ip", srv4);
            } else {
                changed |= pkg.delete_option(FW_RULE_SECTION, "src_ip");
            }
        }
        CarrierMode::Ip6Tnl => {
            changed |= pkg.set(FW_RULE_SECTION, "name", "Allow-NPU-Proxy-IP6TNL-Input");
            changed |= pkg.set(FW_RULE_SECTION, "family", "ipv6");
            changed |= pkg.set(FW_RULE_SECTION, "proto", "4");
            changed |= pkg.delete_option(FW_RULE_SECTION, "dest_port");
            if let Some(srv6) = cfg.server_v6.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                changed |= pkg.set(FW_RULE_SECTION, "src_ip", srv6);
            } else {
                changed |= pkg.delete_option(FW_RULE_SECTION, "src_ip");
            }
        }
    }
    if changed {
        pkg.save_if_dirty()
            .map_err(|e| format!("failed saving /etc/config/firewall: {e}"))?;
    }
    if changed || force_reload {
        let _ = runner.run("/etc/init.d/firewall", &["reload"], FW_RELOAD_TIMEOUT_MS);
    }
    Ok(changed)
}

/// Remove `npu0` from OpenWrt `fw4` `wan` zone AND delete the managed `npu_proxy_in` input rule.
pub fn remove_fw_zone(
    root: &Path,
    dev_name: &str,
    runner: &dyn CmdRunner,
) -> Result<bool, String> {
    let fw_path = resolve_root(root, "/etc/config/firewall");
    if !fw_path.exists() {
        return Ok(false);
    }
    let mut pkg = UciPackage::load(root, "firewall")
        .map_err(|e| format!("failed loading /etc/config/firewall: {e}"))?;
    let mut changed = pkg.delete_section(FW_RULE_SECTION);
    if let Some(zspec) = find_wan_zone_spec(&pkg) {
        let mut devs: Vec<String> = Vec::new();
        if let Some(scalar) = pkg.get(&zspec, "device") {
            for tok in scalar.split_whitespace() {
                if !devs.iter().any(|d| d == tok) {
                    devs.push(tok.to_string());
                }
            }
        }
        for item in pkg.get_list(&zspec, "device") {
            if !devs.iter().any(|d| d == item) {
                devs.push(item.to_string());
            }
        }
        if devs.iter().any(|d| d == dev_name) {
            let remaining: Vec<String> = devs.into_iter().filter(|d| d != dev_name).collect();
            if remaining.is_empty() {
                changed |= pkg.delete_option(&zspec, "device");
            } else {
                let refs: Vec<&str> = remaining.iter().map(String::as_str).collect();
                changed |= pkg.set_list(&zspec, "device", &refs);
            }
        }
    }
    if changed {
        pkg.save_if_dirty()
            .map_err(|e| format!("failed saving /etc/config/firewall: {e}"))?;
        let _ = runner.run("/etc/init.d/firewall", &["reload"], FW_RELOAD_TIMEOUT_MS);
    }
    Ok(changed)
}
