// SPDX-License-Identifier: GPL-2.0-only
//! Network, SFP Combo, NPU status/offload, WAN selection/throughput ring,
//! pure-Rust RTNETLINK neighbor/addressing, and latency radar collectors.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use zte_sys::libc_ffi::{
    cstr_from_buf, fcntl, monotonic_ms, monotonic_ns, open, poll, pollfd, read, realtime_sec,
    recvfrom, sendto, socket, socklen_t, OwnedFd, AF_INET, EINTR, F_GETFL, F_SETFL, IPPROTO_ICMP,
    IPPROTO_ICMPV6, O_CLOEXEC, O_NONBLOCK, O_RDONLY, POLLERR, POLLHUP, POLLIN, SOCK_DGRAM,
    SOCK_RAW,
};
use zte_sys::uapi_shm::{zte_pon_shm, ZTE_PON_SHM_MAX_PORTS};
#[cfg(any(target_os = "linux", test))]
use zwrt_netd::netlink::{
    format_mac as format_mac_bytes, AddrInfo, IpAddrKind, LinkInfo, NeighborInfo, RouteInfo,
    NUD_DELAY, NUD_FAILED, NUD_INCOMPLETE, NUD_NOARP, NUD_PERMANENT, NUD_PROBE, NUD_REACHABLE,
    NUD_STALE, RT_TABLE_MAIN,
};

use super::cache::{
    cached_string, extract_u64_field, invalidate_live_caches_for_pkg, is_valid_json_obj,
    read_line_trimmed, TtlCache, CACHE_NPU_STATUS, TTL_NPU_STATUS_MS,
};

const SFP_COMBO_SYSFS_PATHS: &[&str] = &[
    "/sys/devices/platform/soc/14f05000.spi/spi_master/spi1/spi1.0/sfp_combo",
    "/sys/bus/spi/devices/spi1.0/sfp_combo",
    "/sys/bus/spi/devices/spi0.0/sfp_combo",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SfpComboState {
    pub supported: bool,
    pub mode: String,
    pub active: String,
    pub sfp_active: bool,
    pub present: bool,
    pub link: bool,
    pub speed_mbps: u64,
    pub sysfs_path: Option<PathBuf>,
}

pub fn is_valid_sfp_combo_mode(mode: &str) -> bool {
    matches!(
        mode,
        "auto"
            | "eth"
            | "sfp"
            | "sfp1g"
            | "hsgmii"
            | "hsgmii_an"
            | "sgmii1g"
            | "sgmii1g_an"
            | "1000x_an"
            | "2500x_an"
            | "usxgmii"
            | "usxgmii_noan"
    )
}

pub fn parse_sfp_combo_text(text: &str, sysfs_path: Option<PathBuf>) -> SfpComboState {
    let mut mode = "none".to_string();
    let mut active = "eth".to_string();
    let mut present = false;
    let mut link = false;
    let mut speed_mbps = 0u64;
    for tok in text.split_ascii_whitespace() {
        if let Some(v) = tok.strip_prefix("mode=") {
            mode = v.to_string();
        } else if let Some(v) = tok.strip_prefix("active=") {
            active = v.to_string();
        } else if let Some(v) = tok.strip_prefix("present=") {
            present = v == "1";
        } else if let Some(v) = tok.strip_prefix("link=") {
            link = v == "1";
        } else if let Some(v) = tok.strip_prefix("speed=") {
            speed_mbps = v.parse::<u64>().unwrap_or(0);
        }
    }
    let supported = mode != "none" && !mode.is_empty();
    let sfp_active = supported && active == "sfp";
    SfpComboState {
        supported,
        mode,
        active,
        sfp_active,
        present: supported && present,
        link: supported && link,
        speed_mbps: if supported { speed_mbps } else { 0 },
        sysfs_path,
    }
}

pub fn read_sfp_combo_state(sysroot: Option<&Path>) -> Option<SfpComboState> {
    for rel in SFP_COMBO_SYSFS_PATHS {
        let p = match sysroot {
            Some(root) => root.join(rel.trim_start_matches('/')),
            None => PathBuf::from(rel),
        };
        if let Ok(sbuf) = fs::read_to_string(&p) {
            return Some(parse_sfp_combo_text(&sbuf, Some(p)));
        }
    }
    None
}

pub fn write_sfp_combo_mode(sysroot: Option<&Path>, mode: &str) -> Result<SfpComboState, String> {
    if !is_valid_sfp_combo_mode(mode) {
        return Err(format!("unsupported sfp_combo mode '{mode}'"));
    }
    let st = read_sfp_combo_state(sysroot)
        .ok_or_else(|| "sfp_combo sysfs attribute not present on this device".to_string())?;
    if !st.supported {
        return Err("SFP combo mux is not enabled on this board (mode=none)".to_string());
    }
    let path = st
        .sysfs_path
        .as_ref()
        .ok_or_else(|| "sfp_combo sysfs path unavailable".to_string())?;
    fs::write(path, format!("{mode}\n"))
        .map_err(|e| format!("failed to write '{}' to {}: {e}", mode, path.display()))?;
    invalidate_live_caches_for_pkg("network");
    Ok(read_sfp_combo_state(sysroot).unwrap_or(SfpComboState {
        mode: mode.to_string(),
        ..st
    }))
}

pub(super) fn netdev_is_up_in(sysroot: Option<&Path>, ifname: &str, require_running: bool) -> bool {
    let base = format!("/sys/class/net/{ifname}");
    let read_rel = |leaf: &str| -> Option<String> {
        let rel = format!("{base}/{leaf}");
        match sysroot {
            Some(root) => fs::read_to_string(crate::snapshot::resolve_in_sysroot(Some(root), &rel))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty()),
            None => read_line_trimmed(&rel),
        }
    };
    if let Some(op) = read_rel("operstate") {
        if op == "up" {
            return true;
        }
        if matches!(op.as_str(), "down" | "lowerlayerdown" | "notpresent") {
            return false;
        }
    }
    if let Some(car) = read_rel("carrier") {
        if car.parse::<i32>().unwrap_or(-1) == 1 {
            return true;
        }
    }
    if let Some(fl_s) = read_rel("flags") {
        let fl = u64::from_str_radix(fl_s.trim_start_matches("0x"), 16).unwrap_or(0);
        let mask = if require_running { 0x41 } else { 0x01 };
        return (fl & mask) == mask;
    }
    false
}

pub(super) fn netdev_is_up(ifname: &str, require_running: bool) -> bool {
    netdev_is_up_in(None, ifname, require_running)
}

fn read_autorate_rtt() -> Option<f64> {
    use std::os::unix::fs::MetadataExt;
    let p = "/var/run/sqm-npu-autorate.state";
    let meta = fs::metadata(p).ok()?;
    let now_wall = realtime_sec();
    let mtime = meta.mtime().max(0) as u64;
    if now_wall > mtime.saturating_add(30) || mtime > now_wall.saturating_add(5) {
        return None;
    }
    let text = fs::read_to_string(p).ok()?;
    let mut running = true;
    let mut rtt = None;
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if k == "running" {
                running = v != "0";
            } else if k == "rtt_ms" {
                if let Ok(ms) = v.parse::<f64>() {
                    if ms > 0.0 && ms < 60_000.0 {
                        rtt = Some(((ms * 10.0 + 0.5) as u64) as f64 / 10.0);
                    }
                }
            }
        }
    }
    if running {
        rtt
    } else {
        None
    }
}

#[derive(Clone, Debug, Default)]
struct WanCand {
    name: String,
    rx_bytes: u64,
    tx_bytes: u64,
    route_metric: u32,
    dial_idx: u32,
    kind: u8,
    legacy_rank: u8,
    up: bool,
    has_default: bool,
}

fn wan_cand_better(a: &WanCand, b: &WanCand) -> bool {
    if a.kind == 0 && b.kind == 0 {
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.legacy_rank != b.legacy_rank {
            return a.legacy_rank > b.legacy_rank;
        }
        return a.name < b.name;
    }
    if a.kind != 0 && b.kind != 0 {
        if a.up != b.up {
            return a.up;
        }
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.kind != b.kind {
            return a.kind > b.kind;
        }
        if a.dial_idx != b.dial_idx {
            return a.dial_idx < b.dial_idx;
        }
    } else {
        if a.up != b.up {
            return a.up;
        }
        if a.has_default != b.has_default {
            return a.has_default;
        }
        if a.has_default && a.route_metric != b.route_metric {
            return a.route_metric < b.route_metric;
        }
        if a.kind != b.kind {
            return a.kind > b.kind;
        }
    }
    a.name < b.name
}

/// Monotonic multi-peer delta accumulator: absorbs newly added peers or counter
/// resets with zero delta so rate/history rings never emit false multi-Gbps spikes
/// or wipe rolling history when secondary WAN lines join or leave.
#[derive(Default)]
struct PeerDeltaAccumulator {
    prev: Vec<(String, u64, u64)>,
    cum_rx: u64,
    cum_tx: u64,
}

impl PeerDeltaAccumulator {
    fn reset(&mut self, peers: &[(&str, u64, u64)]) {
        self.prev.clear();
        for &(name, rx, tx) in peers {
            self.prev.push((name.to_string(), rx, tx));
        }
        self.cum_rx = 0;
        self.cum_tx = 0;
    }

    fn shares_any_peer(&self, peers: &[(&str, u64, u64)]) -> bool {
        peers
            .iter()
            .any(|(name, _, _)| self.prev.iter().any(|(p, _, _)| p == name))
    }

    fn step(&mut self, peers: &[(&str, u64, u64)]) -> (u64, u64) {
        let mut dr = 0u64;
        let mut dt = 0u64;
        for &(name, rx, tx) in peers {
            if let Some(&(_, pr, pt)) = self.prev.iter().find(|(n, _, _)| n == name) {
                if rx >= pr && tx >= pt {
                    dr = dr.saturating_add(rx - pr);
                    dt = dt.saturating_add(tx - pt);
                }
            }
        }
        let unchanged = self.prev.len() == peers.len()
            && self
                .prev
                .iter()
                .zip(peers.iter())
                .all(|((pn, _, _), &(cn, _, _))| pn == cn);
        if unchanged {
            for (slot, &(_, rx, tx)) in self.prev.iter_mut().zip(peers.iter()) {
                slot.1 = rx;
                slot.2 = tx;
            }
        } else {
            self.prev.clear();
            for &(name, rx, tx) in peers {
                self.prev.push((name.to_string(), rx, tx));
            }
        }
        self.cum_rx = self.cum_rx.saturating_add(dr);
        self.cum_tx = self.cum_tx.saturating_add(dt);
        (self.cum_rx, self.cum_tx)
    }
}

#[derive(Default)]
struct HomeWanRateState {
    ifname: String,
    acc: PeerDeltaAccumulator,
    hist: VecDeque<(u64, u64, u64)>, // (ts_ms, rx_bytes, tx_bytes)
    w_rx: VecDeque<u64>,
    w_tx: VecDeque<u64>,
    w_last_ms: u64,
    rx_bps: u64,
    tx_bps: u64,
}

impl HomeWanRateState {
    fn reset(&mut self, ifname: &str, rx: u64, tx: u64, now_ms: u64, seed_rx: u64, seed_tx: u64) {
        self.ifname = ifname.to_string();
        self.hist.clear();
        self.hist.push_back((now_ms, rx, tx));
        self.w_rx.clear();
        self.w_tx.clear();
        self.w_last_ms = 0;
        self.rx_bps = seed_rx;
        self.tx_bps = seed_tx;
    }

    fn sample_peers(
        &mut self,
        ifname: &str,
        peers: &[(&str, u64, u64)],
        now_ms: u64,
        seed_rx: u64,
        seed_tx: u64,
    ) -> (u64, u64) {
        const WIN_MS: u64 = 6_000;
        const MIN_DT_MS: u64 = 1_000;
        const MED_STEP_MS: u64 = 1_500;
        const STALE_MS: u64 = 30_000;
        const PRUNE_MS: u64 = 20_000;

        if self.hist.is_empty() || (self.ifname != ifname && !self.acc.shares_any_peer(peers)) {
            self.acc.reset(peers);
            self.reset(ifname, 0, 0, now_ms, seed_rx, seed_tx);
            return (self.rx_bps, self.tx_bps);
        }
        let last_ts = self.hist.back().unwrap().0;
        if now_ms < last_ts || now_ms.saturating_sub(last_ts) > STALE_MS {
            self.acc.reset(peers);
            self.reset(ifname, 0, 0, now_ms, 0, 0);
            return (0, 0);
        }
        if now_ms.saturating_sub(last_ts) < MIN_DT_MS {
            return (self.rx_bps, self.tx_bps);
        }
        self.ifname = ifname.to_string();
        let (rx, tx) = self.acc.step(peers);
        if self.hist.len() >= 16 {
            self.hist.pop_front();
        }
        self.hist.push_back((now_ms, rx, tx));
        while self.hist.len() > 2
            && now_ms.saturating_sub(self.hist[1].0) >= WIN_MS
            && now_ms.saturating_sub(self.hist[0].0) > PRUNE_MS
        {
            self.hist.pop_front();
        }

        let to_bps = |bytes: u64, dt_ms: u64| -> u64 {
            if dt_ms == 0 || bytes == 0 {
                0
            } else {
                ((bytes as u128 * 8000 + (dt_ms / 2) as u128) / dt_ms as u128) as u64
            }
        };
        let target = now_ms.saturating_sub(WIN_MS);
        let (full_win, w_rx, w_tx) = if self.hist[0].0 >= target {
            let dt = now_ms.saturating_sub(self.hist[0].0);
            (
                false,
                to_bps(rx.saturating_sub(self.hist[0].1), dt),
                to_bps(tx.saturating_sub(self.hist[0].2), dt),
            )
        } else {
            let mut wr = 0u64;
            let mut wt = 0u64;
            for j in (1..self.hist.len()).rev() {
                let s0 = self.hist[j - 1];
                let s1 = self.hist[j];
                if s0.0 <= target {
                    let span = s1.0.saturating_sub(s0.0).max(1);
                    let off = target.saturating_sub(s0.0);
                    let interp = |v0: u64, v1: u64| -> u64 {
                        if v1 <= v0 || off == 0 {
                            v0
                        } else if off >= span {
                            v1
                        } else {
                            v0 + (((v1 - v0) as u128 * off as u128 + (span / 2) as u128)
                                / span as u128) as u64
                        }
                    };
                    let rx_a = interp(s0.1, s1.1);
                    let tx_a = interp(s0.2, s1.2);
                    wr = to_bps(rx.saturating_sub(rx_a), WIN_MS);
                    wt = to_bps(tx.saturating_sub(tx_a), WIN_MS);
                    break;
                }
            }
            (true, wr, wt)
        };

        if self.w_rx.is_empty() || now_ms.saturating_sub(self.w_last_ms) >= MED_STEP_MS {
            if self.w_rx.len() >= 3 {
                self.w_rx.pop_front();
                self.w_tx.pop_front();
            }
            self.w_rx.push_back(w_rx);
            self.w_tx.push_back(w_tx);
            self.w_last_ms = now_ms;
        } else {
            if let Some(last) = self.w_rx.back_mut() {
                *last = w_rx;
            }
            if let Some(last) = self.w_tx.back_mut() {
                *last = w_tx;
            }
        }
        let med = |q: &VecDeque<u64>, cur: u64| -> u64 {
            if full_win && cur == 0 {
                return 0;
            }
            match q.len() {
                0 => 0,
                1 => q[0],
                2 => q[0] / 2 + q[1] / 2,
                _ => {
                    let mut v = [q[0], q[1], q[2]];
                    v.sort_unstable();
                    v[1]
                }
            }
        };
        self.rx_bps = med(&self.w_rx, w_rx);
        self.tx_bps = med(&self.w_tx, w_tx);
        (self.rx_bps, self.tx_bps)
    }
}

fn is_excluded_non_wan_dev(name: &str) -> bool {
    name.is_empty()
        || name == "lo"
        || name == "br-lan"
        || name.starts_with("br-")
        || name.starts_with("xfrm")
        || name.starts_with("wg")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("docker")
        || name.starts_with("veth")
        || name.starts_with("fttr")
        || name.starts_with("zte-mld")
        || name.starts_with("wlan")
        || name.starts_with("phy")
        || name.starts_with("ra")
        || name.starts_with("apcli")
}

/// Dynamically detect whether `dev` (typically `eth0` on ZX279133/DSA routers) is an internal
/// DSA/companion switch conduit master rather than a standalone physical Ethernet NIC.
/// Checks `/sys/class/net/*/lower_<dev>`, `/proc/device-tree/.../zte,companion-lan`, and UCI
/// `zx201_conduit` so x86_64 soft-routers using `eth0` as WAN/LAN are never misclassified.
fn is_dsa_conduit_netdev(sysroot: Option<&Path>, dev: &str, network_uci: &str) -> bool {
    if dev != "eth0" {
        return false;
    }
    if network_uci.contains("zx201_conduit") {
        return true;
    }
    let dt_comp = crate::snapshot::resolve_in_sysroot(
        sysroot,
        "/proc/device-tree/soc/ethernet@19000000/zte,companion-lan",
    );
    if dt_comp.exists() {
        return true;
    }
    let net_root = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/net");
    let lower_tag = format!("lower_{dev}");
    if let Ok(rd) = fs::read_dir(&net_root) {
        for ent in rd.flatten() {
            if ent.path().join(&lower_tag).exists() {
                return true;
            }
        }
    }
    false
}

fn unquote_uci_tok(tok: &str) -> &str {
    let t = tok.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UciWanBindings {
    pub wan_devs: Vec<String>,
    pub non_pppoe_wan_devs: Vec<String>,
    pub pppoe_bindings: Vec<(String, String)>,
}

/// Parse configured WAN devices and PPPoE lower-device bindings from `/etc/config/network`
/// across `config interface 'wan'` (and numbered/suffixed WAN sections such as `wan6`, `wan1`).
pub(crate) fn parse_uci_wan_bindings(network_uci: &str) -> UciWanBindings {
    let mut out = UciWanBindings::default();
    let mut cur_name = String::new();
    let mut cur_proto = String::new();
    let mut in_wan = false;
    let mut sec_disabled = false;
    let mut sec_devs: Vec<String> = Vec::new();

    let flush = |in_wan: bool,
                 sec_disabled: bool,
                 cur_name: &str,
                 cur_proto: &str,
                 sec_devs: &mut Vec<String>,
                 out: &mut UciWanBindings| {
        if in_wan && !sec_disabled {
            let is_pppoe = cur_proto.eq_ignore_ascii_case("pppoe");
            let is_v6_or_none = cur_proto.eq_ignore_ascii_case("none")
                || cur_proto.eq_ignore_ascii_case("dhcpv6")
                || cur_name == "wan6"
                || cur_name.ends_with("_6")
                || (cur_name.ends_with('6') && cur_proto.eq_ignore_ascii_case("dhcpv6"));
            let ppp_if = format!("pppoe-{cur_name}");
            for d in sec_devs.drain(..) {
                if !out.wan_devs.iter().any(|e| e == &d) {
                    out.wan_devs.push(d.clone());
                }
                if is_pppoe {
                    if !out
                        .pppoe_bindings
                        .iter()
                        .any(|(p, ld)| p == &ppp_if && ld == &d)
                    {
                        out.pppoe_bindings.push((ppp_if.clone(), d));
                    }
                } else if !is_v6_or_none && !out.non_pppoe_wan_devs.iter().any(|e| e == &d) {
                    out.non_pppoe_wan_devs.push(d);
                }
            }
        } else {
            sec_devs.clear();
        }
    };

    for raw_line in network_uci.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(kw) = parts.next() else {
            continue;
        };
        if kw == "config" {
            flush(
                in_wan,
                sec_disabled,
                &cur_name,
                &cur_proto,
                &mut sec_devs,
                &mut out,
            );
            in_wan = false;
            sec_disabled = false;
            cur_name.clear();
            cur_proto.clear();
            let stype = parts.next().map(unquote_uci_tok).unwrap_or("");
            let sname = parts.next().map(unquote_uci_tok).unwrap_or("");
            if stype == "interface"
                && sname.starts_with("wan")
                && sname != "wan_bridge"
                && sname != "wan6"
                && !sname.ends_with("_6")
            {
                in_wan = true;
                cur_name = sname.to_string();
            }
            continue;
        }
        if !in_wan || (kw != "option" && kw != "list") {
            continue;
        }
        let Some(key_raw) = parts.next() else {
            continue;
        };
        let key = unquote_uci_tok(key_raw);
        let rest_start = line
            .find(key_raw)
            .map(|p| p + key_raw.len())
            .unwrap_or(line.len());
        let val_raw = line[rest_start..].trim();
        let val = unquote_uci_tok(val_raw);
        if key == "disabled" && matches!(val, "1" | "true" | "yes" | "on") {
            sec_disabled = true;
        } else if key == "proto" {
            cur_proto = val.to_string();
        } else if key == "device" || key == "ifname" {
            for tok in val.split_ascii_whitespace() {
                let dev = unquote_uci_tok(tok);
                if !dev.is_empty()
                    && !dev.starts_with('@')
                    && !is_excluded_non_wan_dev(dev)
                    && !(dev == "eth0" && network_uci.contains("zx201_conduit"))
                {
                    sec_devs.push(dev.to_string());
                }
            }
        }
    }
    flush(
        in_wan,
        sec_disabled,
        &cur_name,
        &cur_proto,
        &mut sec_devs,
        &mut out,
    );
    out
}

#[cfg(test)]
fn parse_uci_wan_devices(network_uci: &str) -> Vec<String> {
    parse_uci_wan_bindings(network_uci).wan_devs
}

/// Scan `/proc/net/route` and return `(iface -> best_metric)` for all active IPv4 default routes.
fn parse_default_route_devs(rt_text: &str) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for line in rt_text.lines().skip(1) {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 8 {
            continue;
        }
        let dest = u64::from_str_radix(toks[1], 16).unwrap_or(1);
        let flags = u64::from_str_radix(toks[3], 16).unwrap_or(0);
        let metric = toks[6].parse::<u32>().unwrap_or(u32::MAX);
        let mask = u64::from_str_radix(toks[7], 16).unwrap_or(1);
        if dest != 0 || mask != 0 || (flags & 0x1) == 0 {
            continue;
        }
        let dev = toks[0];
        if dev.is_empty() {
            continue;
        }
        out.entry(dev.to_string())
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    out
}

/// Scan `/proc/net/ipv6_route` for active IPv6 default routes (`::/0`, excluding `lo` and `RTF_REJECT`).
fn parse_default_route_devs_v6(rt6_text: &str) -> BTreeMap<String, u32> {
    let mut out: BTreeMap<String, u32> = BTreeMap::new();
    for line in rt6_text.lines() {
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        if toks.len() < 10 {
            continue;
        }
        if toks[0] != "00000000000000000000000000000000" || toks[1] != "00" {
            continue;
        }
        let flags = u64::from_str_radix(toks[8], 16).unwrap_or(0);
        if (flags & 0x1) == 0 || (flags & 0x200) != 0 {
            continue;
        }
        let dev = toks[9];
        if dev.is_empty() || dev == "lo" {
            continue;
        }
        let metric = u32::from_str_radix(toks[5], 16).unwrap_or(u32::MAX);
        out.entry(dev.to_string())
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    out
}

pub(super) fn is_optical_bridge_active(network_uci: &str, br_wan_bridge_up: bool) -> bool {
    if br_wan_bridge_up {
        return true;
    }
    let mut in_wb = false;
    let mut found = false;
    let mut disabled = false;
    for raw_line in network_uci.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_ascii_whitespace();
        let Some(kw) = parts.next() else { continue };
        if kw == "config" {
            if in_wb && !disabled {
                return true;
            }
            let stype = parts.next().map(unquote_uci_tok).unwrap_or("");
            let sname = parts.next().map(unquote_uci_tok).unwrap_or("");
            in_wb = stype == "interface" && sname == "wan_bridge";
            if in_wb {
                found = true;
                disabled = false;
            }
            continue;
        }
        if !in_wb || kw != "option" {
            continue;
        }
        let key = parts.next().map(unquote_uci_tok).unwrap_or("");
        let val = parts.next().map(unquote_uci_tok).unwrap_or("");
        if (key == "disabled" && matches!(val, "1" | "true" | "yes" | "on"))
            || (key == "auto" && val == "0")
        {
            disabled = true;
        }
    }
    found && in_wb && !disabled
}

/// Identify a real physical / configured non-PON WAN interface (e.g. 2.5G `lan1`, `lan1.100`,
/// `wan`, `usb0`, `eth0`, `eth1`) while excluding DSA conduit masters and non-WAN bridges/tunnels.
fn is_physical_wan_in(
    sysroot: Option<&Path>,
    name: &str,
    uci_wan_devs: &[String],
    default_routes: &BTreeMap<String, u32>,
    network_uci: &str,
) -> bool {
    if is_excluded_non_wan_dev(name)
        || is_dsa_conduit_netdev(sysroot, name, network_uci)
        || name == "pon"
        || name.starts_with("pon.")
        || name == "pon0"
        || name.starts_with("pon0.")
        || name == "pppoe-wan"
        || name.starts_with("pppoe-mdial")
        || name.starts_with("mdial")
    {
        return false;
    }
    uci_wan_devs.iter().any(|d| d == name) || default_routes.contains_key(name)
}

#[cfg(test)]
fn is_physical_wan(
    name: &str,
    uci_wan_devs: &[String],
    default_routes: &BTreeMap<String, u32>,
) -> bool {
    is_physical_wan_in(None, name, uci_wan_devs, default_routes, "")
}

fn select_home_wan_cands_with_bindings(
    sysroot: Option<&Path>,
    dev_text: &str,
    route_text: &str,
    route6_text: &str,
    network_uci: &str,
    bindings: &UciWanBindings,
    is_up_fn: impl Fn(&str) -> bool,
) -> Vec<WanCand> {
    let mut default_routes = parse_default_route_devs(route_text);
    for (dev, metric) in parse_default_route_devs_v6(route6_text) {
        default_routes
            .entry(dev)
            .and_modify(|m| {
                if metric < *m {
                    *m = metric;
                }
            })
            .or_insert(metric);
    }
    let mut cands: Vec<WanCand> = Vec::new();

    for line in dev_text.lines() {
        let Some((left, right)) = line.split_once(':') else {
            continue;
        };
        let name = left.trim();
        if name.is_empty() || cands.len() >= 24 {
            continue;
        }
        let phys_wan =
            is_physical_wan_in(sysroot, name, &bindings.wan_devs, &default_routes, network_uci);
        let (kind, dial_idx) = if name == "pppoe-wan" {
            (1u8, 0u32)
        } else if let Some(d) = name.strip_prefix("pppoe-wan") {
            match d.parse::<u32>() {
                Ok(idx) => (1u8, idx),
                Err(_) => (1u8, u32::MAX),
            }
        } else if let Some(d) = name.strip_prefix("pppoe-mdial") {
            match d.parse::<u32>() {
                Ok(idx) => (3u8, idx),
                Err(_) => continue,
            }
        } else if let Some(d) = name.strip_prefix("mdial") {
            match d.parse::<u32>() {
                Ok(idx) => (2u8, idx),
                Err(_) => continue,
            }
        } else if phys_wan
            || name.starts_with("pon.")
            || name.starts_with("pon0.")
            || name == "pon"
            || name == "pon0"
            || name == "eth0"
        {
            (0u8, 0u32)
        } else {
            continue;
        };

        let nums: Vec<u64> = right
            .split_ascii_whitespace()
            .filter_map(|t| t.parse::<u64>().ok())
            .collect();
        if nums.len() < 9 {
            continue;
        }
        let up = is_up_fn(name);
        let (has_default, route_metric) = match default_routes.get(name) {
            Some(&m) => (true, m),
            None => (false, u32::MAX),
        };
        let legacy_rank = if kind == 0 {
            if phys_wan {
                if up { 8 } else { 5 }
            } else if name.starts_with("pon.") || name.starts_with("pon0.") {
                if up { 7 } else { 2 }
            } else if name == "pon" || name == "pon0" {
                if up { 6 } else { 1 }
            } else if up {
                4
            } else {
                0
            }
        } else {
            0
        };
        cands.push(WanCand {
            name: name.to_string(),
            rx_bytes: nums[0],
            tx_bytes: nums[8],
            route_metric,
            dial_idx,
            kind,
            legacy_rank,
            up,
            has_default,
        });
    }

    cands
}

#[cfg(test)]
fn select_home_wan_cand_in(
    sysroot: Option<&Path>,
    dev_text: &str,
    route_text: &str,
    route6_text: &str,
    network_uci: &str,
    is_up_fn: impl Fn(&str) -> bool,
) -> Option<WanCand> {
    let bindings = parse_uci_wan_bindings(network_uci);
    let cands = select_home_wan_cands_with_bindings(
        sysroot,
        dev_text,
        route_text,
        route6_text,
        network_uci,
        &bindings,
        is_up_fn,
    );
    let mut best: Option<WanCand> = None;
    for c in cands {
        if best.as_ref().map_or(true, |b| wan_cand_better(&c, b)) {
            best = Some(c);
        }
    }
    best
}

struct HomeWanSelection {
    primary: WanCand,
    peers: Vec<(String, u64, u64)>,
}

/// Select the primary home WAN and aggregate active routed WAN peers across both homogeneous
/// multi-dial (`pppoe-wan` + `pppoe-wan2`) and heterogeneous multi-WAN (`pppoe-wan` + `lan2` DHCP,
/// including policy-routed secondary WANs outside the `main` table) without double-counting
/// underlying PPPoE bearer devices or parent VLAN interfaces.
fn select_home_wan_aggregate_detail_in(
    sysroot: Option<&Path>,
    dev_text: &str,
    route_text: &str,
    route6_text: &str,
    network_uci: &str,
    is_up_fn: impl Fn(&str) -> bool,
) -> Option<HomeWanSelection> {
    let bindings = parse_uci_wan_bindings(network_uci);
    let cands = select_home_wan_cands_with_bindings(
        sysroot,
        dev_text,
        route_text,
        route6_text,
        network_uci,
        &bindings,
        is_up_fn,
    );
    let mut best: Option<WanCand> = None;
    for c in &cands {
        if best.as_ref().map_or(true, |b| wan_cand_better(c, b)) {
            best = Some(c.clone());
        }
    }
    let mut primary = best?;
    if !primary.up {
        let p = (primary.name.clone(), primary.rx_bytes, primary.tx_bytes);
        return Some(HomeWanSelection {
            primary,
            peers: vec![p],
        });
    }

    let active_pppoe_names: Vec<&str> = cands
        .iter()
        .filter(|c| c.up && c.kind != 0)
        .map(|c| c.name.as_str())
        .collect();
    let mut covered_lower: Vec<String> = Vec::new();
    for pname in &active_pppoe_names {
        for (b_ppp, lower) in &bindings.pppoe_bindings {
            if b_ppp == pname {
                covered_lower.push(lower.clone());
                if let Some((base, _)) = lower.split_once('.') {
                    covered_lower.push(base.to_string());
                }
            }
        }
    }

    let raw_peers: Vec<&WanCand> = cands
        .iter()
        .filter(|c| {
            if !c.up {
                return false;
            }
            if c.name == primary.name {
                return true;
            }
            if c.kind != 0 {
                return true;
            }
            if covered_lower.iter().any(|l| l == &c.name) {
                return false;
            }
            let is_explicit_non_pppoe =
                bindings.non_pppoe_wan_devs.iter().any(|d| d == &c.name);
            let is_pon_bearer = c.name == "pon"
                || c.name.starts_with("pon.")
                || c.name == "pon0"
                || c.name.starts_with("pon0.");
            if !active_pppoe_names.is_empty() && is_pon_bearer && !is_explicit_non_pppoe {
                return false;
            }
            c.has_default || is_explicit_non_pppoe
        })
        .collect();

    let mut peers: Vec<(String, u64, u64)> = Vec::new();
    let mut total_rx: u64 = 0;
    let mut total_tx: u64 = 0;
    for c in &raw_peers {
        let has_vlan_child = raw_peers.iter().any(|o| {
            o.name.len() > c.name.len() + 1
                && o.name.starts_with(&c.name)
                && o.name.as_bytes()[c.name.len()] == b'.'
        });
        if has_vlan_child {
            continue;
        }
        total_rx = total_rx.saturating_add(c.rx_bytes);
        total_tx = total_tx.saturating_add(c.tx_bytes);
        peers.push((c.name.clone(), c.rx_bytes, c.tx_bytes));
    }

    if peers.len() > 1 {
        primary.rx_bytes = total_rx;
        primary.tx_bytes = total_tx;
    } else if peers.is_empty() {
        peers.push((primary.name.clone(), primary.rx_bytes, primary.tx_bytes));
    }

    Some(HomeWanSelection { primary, peers })
}

#[cfg(test)]
fn select_home_wan_aggregate_in(
    sysroot: Option<&Path>,
    dev_text: &str,
    route_text: &str,
    route6_text: &str,
    network_uci: &str,
    is_up_fn: impl Fn(&str) -> bool,
) -> Option<WanCand> {
    select_home_wan_aggregate_detail_in(
        sysroot,
        dev_text,
        route_text,
        route6_text,
        network_uci,
        is_up_fn,
    )
    .map(|sel| sel.primary)
}

#[cfg(test)]
fn select_home_wan_cand(
    dev_text: &str,
    route_text: &str,
    route6_text: &str,
    network_uci: &str,
    is_up_fn: impl Fn(&str) -> bool,
) -> Option<WanCand> {
    select_home_wan_cand_in(None, dev_text, route_text, route6_text, network_uci, is_up_fn)
}

pub(super) fn read_home_wan(snap: Option<&zte_pon_shm>, now_ms: u64) -> (String, bool, bool, u64, u64, u64, u64, Option<f64>) {
    let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let rt6_text = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let network_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();

    let Some(sel) = select_home_wan_aggregate_detail_in(
        None,
        &dev_text,
        &rt_text,
        &rt6_text,
        &network_uci,
        |n| netdev_is_up(n, true),
    ) else {
        return (String::new(), false, false, 0, 0, 0, 0, read_autorate_rtt());
    };
    let b = sel.primary;
    let peer_refs: Vec<(&str, u64, u64)> = sel
        .peers
        .iter()
        .map(|(n, rx, tx)| (n.as_str(), *rx, *tx))
        .collect();
    let (seed_rx, seed_tx) = snap
        .map(|s| {
            let count = (s.port_count as usize).min(ZTE_PON_SHM_MAX_PORTS).max(1);
            let mut sr = 0u64;
            let mut st = 0u64;
            for p in &s.ports[..count] {
                if p.present != 0 {
                    let pname = cstr_from_buf(&p.name);
                    if peer_refs.iter().any(|&(n, _, _)| n == pname) {
                        sr = sr.saturating_add(p.rx_bps);
                        st = st.saturating_add(p.tx_bps);
                    }
                }
            }
            (sr, st)
        })
        .unwrap_or((0, 0));

    static RATE: OnceLock<Mutex<HomeWanRateState>> = OnceLock::new();
    let (rx_bps, tx_bps) = RATE
        .get_or_init(|| Mutex::new(HomeWanRateState::default()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .sample_peers(&b.name, &peer_refs, now_ms, seed_rx, seed_tx);

    (
        b.name,
        b.up,
        b.has_default,
        b.rx_bytes,
        b.tx_bytes,
        rx_bps,
        tx_bps,
        read_autorate_rtt(),
    )
}

/// Zero-fork in-process `zte-npu-status` JSON (WOE bands/channels/ap_state/hw_free, NPU offload/zcam/10G).
pub fn fetch_npu_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_NPU_STATUS, TTL_NPU_STATUS_MS, || {
        let s = zte_sqm_helpers::npu_status::status_json();
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Extract `(ready, zcam_used, zcam_capacity)` from live `zte-npu-status` JSON.
pub fn fetch_npu_offload_summary(sysroot: Option<&Path>) -> Option<(Option<bool>, Option<u32>, u32)> {
    let raw = fetch_npu_status_json(sysroot)?;
    let offload_idx = raw.find("\"offload\"")?;
    let slice = &raw[offload_idx..];
    let ready = if slice.contains("\"ready\":true") {
        Some(true)
    } else if slice.contains("\"ready\":false") {
        Some(false)
    } else {
        None
    };
    let zcam_used = extract_u64_field(slice, "zcam_used").map(|v| v as u32);
    let zcam_cap = extract_u64_field(slice, "zcam_capacity")
        .filter(|&v| v > 0)
        .map(|v| v as u32)
        .unwrap_or(5120);
    Some((ready, zcam_used, zcam_cap))
}

// ============================================================================
// Pure-Rust RTNETLINK Neighbor & Interface Addressing Collectors (Zero `ip` Fork)
// ============================================================================

/// Live ARP/NDP neighbor entry collected directly from RTNETLINK (`RTM_GETNEIGH`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveNeighbor {
    pub ip: String,
    pub device: String,
    pub mac: String,
    pub state: String,
    pub family: &'static str,
}

#[cfg(any(target_os = "linux", test))]
fn nud_state_str(state: u16) -> &'static str {
    if (state & NUD_PERMANENT) != 0 {
        "PERMANENT"
    } else if (state & NUD_REACHABLE) != 0 {
        "REACHABLE"
    } else if (state & NUD_STALE) != 0 {
        "STALE"
    } else if (state & NUD_DELAY) != 0 {
        "DELAY"
    } else if (state & NUD_PROBE) != 0 {
        "PROBE"
    } else if (state & NUD_INCOMPLETE) != 0 {
        "INCOMPLETE"
    } else if (state & NUD_NOARP) != 0 {
        "NOARP"
    } else if (state & NUD_FAILED) != 0 {
        "FAILED"
    } else {
        "NONE"
    }
}

#[cfg(any(target_os = "linux", test))]
fn neighbors_from_rtnetlink(links: &[LinkInfo], neighs: &[NeighborInfo]) -> Vec<LiveNeighbor> {
    let mut ifmap: BTreeMap<i32, &str> = BTreeMap::new();
    for l in links {
        ifmap.insert(l.ifindex, l.name.as_str());
    }
    let mut rows = Vec::new();
    for n in neighs {
        if (n.state & NUD_FAILED) != 0 {
            continue;
        }
        let (Some(ref dst), Some(mac)) = (&n.dst, n.lladdr) else {
            continue;
        };
        if mac == [0; 6] {
            continue;
        }
        let ip = dst.to_string_repr();
        let family = match dst {
            IpAddrKind::V6(_) => "ipv6",
            IpAddrKind::V4(_) => "ipv4",
        };
        let device = ifmap.get(&n.ifindex).copied().unwrap_or("").to_string();
        rows.push(LiveNeighbor {
            ip,
            device,
            mac: format_mac_bytes(&mac),
            state: nud_state_str(n.state).to_string(),
            family,
        });
    }
    rows
}

static NEIGHBORS_CACHE: OnceLock<Mutex<TtlCache<Vec<LiveNeighbor>>>> = OnceLock::new();

pub fn fetch_ip_neighbors(sysroot: Option<&Path>) -> Vec<LiveNeighbor> {
    if sysroot.is_some() {
        return Vec::new();
    }
    let mtx = NEIGHBORS_CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 3000 {
                return val.clone();
            }
        }
    }
    let rows = {
        #[cfg(target_os = "linux")]
        {
            match zwrt_netd::netlink::RtNetlinkSocket::open() {
                Ok(mut sock) => {
                    let links = sock.dump_links().unwrap_or_default();
                    let neighs = sock
                        .dump_neighbors(zwrt_netd::netlink::AF_UNSPEC)
                        .unwrap_or_default();
                    neighbors_from_rtnetlink(&links, &neighs)
                }
                Err(_) => Vec::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Vec::new()
        }
    };
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(rows.clone());
    rows
}

/// Live interface addressing & gateway map keyed by kernel netdev name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LiveIfaceAddr {
    pub ipv4: String,
    pub ipv6: String,
    pub gateway: String,
}

#[cfg(any(target_os = "linux", test))]
fn iface_addrs_from_rtnetlink(
    links: &[LinkInfo],
    addrs: &[AddrInfo],
    routes: &[RouteInfo],
) -> BTreeMap<String, LiveIfaceAddr> {
    let mut ifmap: BTreeMap<u32, String> = BTreeMap::new();
    for l in links {
        if l.ifindex > 0 {
            let clean = l.name.split('@').next().unwrap_or(&l.name).to_string();
            ifmap.insert(l.ifindex as u32, clean);
        }
    }

    let mut map: BTreeMap<String, LiveIfaceAddr> = BTreeMap::new();
    for a in addrs {
        let Some(dev) = ifmap
            .get(&a.ifindex)
            .cloned()
            .or_else(|| a.label.clone())
        else {
            continue;
        };
        let entry = map.entry(dev).or_default();
        match &a.addr {
            IpAddrKind::V4(v4) if entry.ipv4.is_empty() => {
                entry.ipv4 = format!("{v4}/{}", a.prefix_len);
            }
            IpAddrKind::V6(v6) if entry.ipv6.is_empty() => {
                let s = v6.to_string();
                if !s.starts_with("fe80:") {
                    entry.ipv6 = format!("{s}/{}", a.prefix_len);
                }
            }
            _ => {}
        }
    }

    // Populate default IPv4 gateway per oif from main routing table (lowest priority/metric wins).
    let mut best_prio: BTreeMap<String, u32> = BTreeMap::new();
    for r in routes {
        if r.dst_len != 0 || (r.table != RT_TABLE_MAIN && r.table != 0) {
            continue;
        }
        let (Some(oif), Some(ref gw)) = (r.oif, &r.gateway) else {
            continue;
        };
        let Some(dev) = ifmap.get(&oif) else {
            continue;
        };
        let prio = r.priority.unwrap_or(0);
        if best_prio.get(dev).map_or(true, |&cur| prio < cur) {
            best_prio.insert(dev.clone(), prio);
            map.entry(dev.clone()).or_default().gateway = gw.to_string_repr();
        }
    }

    map
}

#[cfg(target_os = "linux")]
fn ioctl_get_peer_ipv4(ifname: &str) -> Option<String> {
    use std::os::raw::{c_ulong, c_void};
    use zte_sys::libc_ffi::{close, copy_str_to_buf, ioctl, socket, AF_INET, SOCK_CLOEXEC, SOCK_DGRAM};

    const SIOCGIFDSTADDR: c_ulong = 0x8917;
    #[allow(dead_code)]
    #[repr(C)]
    struct IfReqPeer {
        ifr_name: [u8; 16],
        sa_family: u16,
        sa_data: [u8; 14],
        _pad: [u8; 8],
    }
    let fd = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let mut req = IfReqPeer {
        ifr_name: [0; 16],
        sa_family: 0,
        sa_data: [0; 14],
        _pad: [0; 8],
    };
    copy_str_to_buf(&mut req.ifr_name, ifname);
    let rc = unsafe { ioctl(fd, SIOCGIFDSTADDR, &mut req as *mut _ as *mut c_void) };
    unsafe { close(fd) };
    if rc < 0 || req.sa_family != AF_INET as u16 {
        return None;
    }
    let ip = std::net::Ipv4Addr::new(req.sa_data[2], req.sa_data[3], req.sa_data[4], req.sa_data[5]);
    if ip.is_unspecified() {
        None
    } else {
        Some(ip.to_string())
    }
}

static IFACE_ADDRS_CACHE: OnceLock<Mutex<TtlCache<BTreeMap<String, LiveIfaceAddr>>>> =
    OnceLock::new();

pub fn fetch_live_iface_addrs(sysroot: Option<&Path>) -> BTreeMap<String, LiveIfaceAddr> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    let mtx = IFACE_ADDRS_CACHE.get_or_init(|| Mutex::new(TtlCache::new()));
    let now = monotonic_ms();
    {
        let g = mtx.lock().unwrap();
        if let Some(ref val) = g.value {
            if now.saturating_sub(g.fetched_ms) < 2000 {
                return val.clone();
            }
        }
    }
    let map = {
        #[cfg(target_os = "linux")]
        {
            match zwrt_netd::netlink::RtNetlinkSocket::open() {
                Ok(mut sock) => {
                    let links = sock.dump_links().unwrap_or_default();
                    let addrs = sock
                        .dump_addrs(zwrt_netd::netlink::AF_UNSPEC)
                        .unwrap_or_default();
                    let routes = sock
                        .dump_routes(zte_sys::libc_ffi::AF_INET as u8)
                        .unwrap_or_default();
                    let mut m = iface_addrs_from_rtnetlink(&links, &addrs, &routes);
                    for l in &links {
                        if (l.flags & zwrt_netd::netlink::IFF_POINTOPOINT) != 0 {
                            let dev = l.name.split('@').next().unwrap_or(&l.name);
                            if let Some(entry) = m.get_mut(dev) {
                                if entry.gateway.is_empty() {
                                    if let Some(peer) = ioctl_get_peer_ipv4(dev) {
                                        entry.gateway = peer;
                                    }
                                }
                            }
                        }
                    }
                    m
                }
                Err(_) => BTreeMap::new(),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            BTreeMap::new()
        }
    };
    let mut g = mtx.lock().unwrap();
    g.fetched_ms = monotonic_ms();
    g.value = Some(map.clone());
    map
}

const WAN_SELECT_CACHE_TTL_MS: u64 = 10_000;
const MAX_WAN_RING_PEERS: usize = 8;

/// Pure sysfs 1 Hz WAN throughput ring buffer (90 seconds, zero forks, zero NAND writes).
struct WanHistoryRing {
    last_dev: String,
    cached_peers: [([u8; 24], usize); MAX_WAN_RING_PEERS],
    cached_peer_count: usize,
    acc: PeerDeltaAccumulator,
    selected_ms: u64,
    last_ms: u64,
    last_rx: u64,
    last_tx: u64,
    samples: VecDeque<(u64, u64, u64)>, // (ts_sec, rx_bps, tx_bps)
}

/// Read up to 31 bytes from `/sys/class/net/<dev>/<leaf>` using pure stack buffers
/// (0 `String` / `PathBuf` heap allocations during intermediate 1 Hz ticks).
fn read_sysfs_net_stack<'a>(
    dev: &str,
    leaf: &[u8],
    val_buf: &'a mut [u8; 32],
) -> Option<&'a [u8]> {
    let db = dev.as_bytes();
    if db.is_empty()
        || db.len() > 24
        || db.iter().any(|&b| b == 0 || b == b'/')
        || 16 + db.len() + 1 + leaf.len() + 1 > 96
    {
        return None;
    }
    let mut path_buf = [0u8; 96];
    let prefix = b"/sys/class/net/";
    let mut p = 0usize;
    path_buf[p..p + prefix.len()].copy_from_slice(prefix);
    p += prefix.len();
    path_buf[p..p + db.len()].copy_from_slice(db);
    p += db.len();
    path_buf[p] = b'/';
    p += 1;
    path_buf[p..p + leaf.len()].copy_from_slice(leaf);
    p += leaf.len();
    path_buf[p] = 0;

    let fd = unsafe { open(path_buf.as_ptr() as *const c_char, O_RDONLY | O_CLOEXEC, 0) };
    if fd < 0 {
        return None;
    }
    let guard = OwnedFd(fd);
    let n = unsafe { read(guard.raw(), val_buf.as_mut_ptr() as *mut c_void, val_buf.len()) };
    if n <= 0 {
        return None;
    }
    let mut slice = &val_buf[..n as usize];
    while let Some((&last, rest)) = slice.split_last() {
        if last.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    while let Some((&first, rest)) = slice.split_first() {
        if first.is_ascii_whitespace() {
            slice = rest;
        } else {
            break;
        }
    }
    (!slice.is_empty()).then_some(slice)
}

fn parse_u64_ascii_bytes(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

fn parse_hex_u64_ascii_bytes(bytes: &[u8]) -> Option<u64> {
    let hex = bytes
        .strip_prefix(b"0x")
        .or_else(|| bytes.strip_prefix(b"0X"))
        .unwrap_or(bytes);
    if hex.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for &b in hex {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'f' => (b - b'a' + 10) as u64,
            b'A'..=b'F' => (b - b'A' + 10) as u64,
            _ => return None,
        };
        acc = acc.checked_shl(4)? | d;
    }
    Some(acc)
}

fn netdev_is_up_stack(dev: &str) -> bool {
    let mut buf = [0u8; 32];
    if let Some(op) = read_sysfs_net_stack(dev, b"operstate", &mut buf) {
        if op == b"up" {
            return true;
        }
        if matches!(op, b"down" | b"lowerlayerdown" | b"notpresent") {
            return false;
        }
    }
    if let Some(car) = read_sysfs_net_stack(dev, b"carrier", &mut buf) {
        if car == b"1" {
            return true;
        }
    }
    if let Some(fl_b) = read_sysfs_net_stack(dev, b"flags", &mut buf) {
        if let Some(fl) = parse_hex_u64_ascii_bytes(fl_b) {
            return (fl & 0x41) == 0x41;
        }
    }
    false
}

fn read_netdev_bytes(dev: &str) -> Option<(u64, u64)> {
    let mut buf = [0u8; 32];
    let rx = parse_u64_ascii_bytes(read_sysfs_net_stack(dev, b"statistics/rx_bytes", &mut buf)?)?;
    let tx = parse_u64_ascii_bytes(read_sysfs_net_stack(dev, b"statistics/tx_bytes", &mut buf)?)?;
    Some((rx, tx))
}

fn wan_ring() -> &'static Mutex<WanHistoryRing> {
    static RING: OnceLock<Mutex<WanHistoryRing>> = OnceLock::new();
    RING.get_or_init(|| {
        Mutex::new(WanHistoryRing {
            last_dev: String::new(),
            cached_peers: [([0u8; 24], 0); MAX_WAN_RING_PEERS],
            cached_peer_count: 0,
            acc: PeerDeltaAccumulator::default(),
            selected_ms: 0,
            last_ms: 0,
            last_rx: 0,
            last_tx: 0,
            samples: VecDeque::with_capacity(96),
        })
    })
}

pub(super) fn invalidate_wan_selection_cache() {
    if let Ok(mut g) = wan_ring().lock() {
        g.selected_ms = 0;
        g.cached_peer_count = 0;
    }
}

fn cache_ring_peers(g: &mut WanHistoryRing, peers: &[(&str, u64, u64)]) {
    if peers.is_empty() || peers.len() > MAX_WAN_RING_PEERS {
        g.cached_peer_count = 0;
        return;
    }
    let mut n = 0usize;
    for &(name, _, _) in peers {
        let b = name.as_bytes();
        if b.is_empty() || b.len() > 24 {
            g.cached_peer_count = 0;
            return;
        }
        g.cached_peers[n].0 = [0u8; 24];
        g.cached_peers[n].0[..b.len()].copy_from_slice(b);
        g.cached_peers[n].1 = b.len();
        n += 1;
    }
    g.cached_peer_count = n;
}

fn record_wan_ring_samples(
    g: &mut WanHistoryRing,
    primary: &str,
    peers: &[(&str, u64, u64)],
    now_ms: u64,
    ts: u64,
) {
    if g.last_ms == 0 {
        g.acc.reset(peers);
        g.last_dev.clear();
        g.last_dev.push_str(primary);
        g.last_ms = now_ms;
        g.last_rx = 0;
        g.last_tx = 0;
        return;
    }
    let dt_ms = now_ms.saturating_sub(g.last_ms);
    if dt_ms > 5000 {
        // Long sampling gap: discard stale history and re-anchor cleanly.
        g.samples.clear();
        g.acc.reset(peers);
        g.last_dev.clear();
        g.last_dev.push_str(primary);
        g.last_ms = now_ms;
        g.last_rx = 0;
        g.last_tx = 0;
        return;
    }
    if dt_ms < 250 {
        return;
    }
    let (cum_rx, cum_tx) = g.acc.step(peers);
    let rx_bps = cum_rx.saturating_sub(g.last_rx).saturating_mul(8000) / dt_ms;
    let tx_bps = cum_tx.saturating_sub(g.last_tx).saturating_mul(8000) / dt_ms;
    if g.samples.len() >= 90 {
        g.samples.pop_front();
    }
    g.samples.push_back((ts, rx_bps, tx_bps));
    g.last_dev.clear();
    g.last_dev.push_str(primary);
    g.last_ms = now_ms;
    g.last_rx = cum_rx;
    g.last_tx = cum_tx;
}

fn read_netdev_bytes_in(sysroot: Option<&Path>, dev: &str) -> Option<(u64, u64)> {
    match sysroot {
        None => read_netdev_bytes(dev),
        Some(root) => {
            let rx_s = fs::read_to_string(crate::snapshot::resolve_in_sysroot(
                Some(root),
                &format!("/sys/class/net/{dev}/statistics/rx_bytes"),
            ))
            .ok()?;
            let tx_s = fs::read_to_string(crate::snapshot::resolve_in_sysroot(
                Some(root),
                &format!("/sys/class/net/{dev}/statistics/tx_bytes"),
            ))
            .ok()?;
            let rx = rx_s.trim().parse::<u64>().ok()?;
            let tx = tx_s.trim().parse::<u64>().ok()?;
            Some((rx, tx))
        }
    }
}

fn netdev_is_up_fast_in(sysroot: Option<&Path>, dev: &str) -> bool {
    match sysroot {
        None => netdev_is_up_stack(dev),
        Some(_) => netdev_is_up_in(sysroot, dev, true),
    }
}

fn sample_wan_throughput_tick_in(
    ring: &Mutex<WanHistoryRing>,
    sysroot: Option<&Path>,
    now_ms: u64,
    ts: u64,
) {
    let mut primary_buf = [0u8; 24];
    let mut primary_len = 0usize;
    let mut peers_buf = [([0u8; 24], 0usize); MAX_WAN_RING_PEERS];
    let mut peer_count = 0usize;
    let mut cache_fresh = false;
    {
        let g = ring.lock().unwrap_or_else(|e| e.into_inner());
        if g.selected_ms != 0 && now_ms.saturating_sub(g.selected_ms) < WAN_SELECT_CACHE_TTL_MS {
            cache_fresh = true;
            let pb = g.last_dev.as_bytes();
            if !pb.is_empty() && pb.len() <= primary_buf.len() {
                primary_buf[..pb.len()].copy_from_slice(pb);
                primary_len = pb.len();
            }
            if g.cached_peer_count > 0 && g.cached_peer_count <= MAX_WAN_RING_PEERS {
                peer_count = g.cached_peer_count;
                peers_buf[..peer_count].copy_from_slice(&g.cached_peers[..peer_count]);
            }
        }
    }

    if cache_fresh {
        if primary_len == 0 && peer_count == 0 {
            return;
        }
        if primary_len > 0 && peer_count > 0 {
            if let Ok(primary_name) = std::str::from_utf8(&primary_buf[..primary_len]) {
                let mut stack_vals: [(&str, u64, u64); MAX_WAN_RING_PEERS] =
                    [("", 0, 0); MAX_WAN_RING_PEERS];
                let mut all_ok = true;
                for i in 0..peer_count {
                    let len = peers_buf[i].1;
                    let Ok(pname) = std::str::from_utf8(&peers_buf[i].0[..len]) else {
                        all_ok = false;
                        break;
                    };
                    if !netdev_is_up_fast_in(sysroot, pname) {
                        all_ok = false;
                        break;
                    }
                    let Some((rx, tx)) = read_netdev_bytes_in(sysroot, pname) else {
                        all_ok = false;
                        break;
                    };
                    stack_vals[i] = (pname, rx, tx);
                }
                if all_ok {
                    let mut g = ring.lock().unwrap_or_else(|e| e.into_inner());
                    record_wan_ring_samples(
                        &mut g,
                        primary_name,
                        &stack_vals[..peer_count],
                        now_ms,
                        ts,
                    );
                    return;
                }
            }
        }
    }

    let read_proc = |rel: &str| -> String {
        match sysroot {
            Some(root) => {
                fs::read_to_string(crate::snapshot::resolve_in_sysroot(Some(root), rel))
                    .unwrap_or_default()
            }
            None => fs::read_to_string(rel).unwrap_or_default(),
        }
    };
    let dev_text = read_proc("/proc/net/dev");
    let rt_text = read_proc("/proc/net/route");
    let rt6_text = read_proc("/proc/net/ipv6_route");
    let net_uci = read_proc("/etc/config/network");
    let selected: Option<HomeWanSelection> = if let Some(sel) =
        select_home_wan_aggregate_detail_in(sysroot, &dev_text, &rt_text, &rt6_text, &net_uci, |n| {
            netdev_is_up_in(sysroot, n, true)
        })
    {
        Some(sel)
    } else if netdev_is_up_in(sysroot, "pppoe-wan", true) {
        read_netdev_bytes_in(sysroot, "pppoe-wan").map(|(r, t)| HomeWanSelection {
            primary: WanCand {
                name: "pppoe-wan".to_string(),
                rx_bytes: r,
                tx_bytes: t,
                up: true,
                ..Default::default()
            },
            peers: vec![("pppoe-wan".to_string(), r, t)],
        })
    } else if netdev_is_up_in(sysroot, "pon", true) {
        read_netdev_bytes_in(sysroot, "pon").map(|(r, t)| HomeWanSelection {
            primary: WanCand {
                name: "pon".to_string(),
                rx_bytes: r,
                tx_bytes: t,
                up: true,
                ..Default::default()
            },
            peers: vec![("pon".to_string(), r, t)],
        })
    } else {
        None
    };

    let sample_ms = if sysroot.is_some() { now_ms } else { monotonic_ms() };
    let sample_ts = if sysroot.is_some() { ts } else { realtime_sec() };
    let mut g = ring.lock().unwrap_or_else(|e| e.into_inner());
    g.selected_ms = sample_ms.max(1);
    if let Some(sel) = selected.filter(|s| s.primary.up) {
        let peer_refs: Vec<(&str, u64, u64)> = sel
            .peers
            .iter()
            .map(|(n, rx, tx)| (n.as_str(), *rx, *tx))
            .collect();
        cache_ring_peers(&mut g, &peer_refs);
        record_wan_ring_samples(&mut g, &sel.primary.name, &peer_refs, sample_ms, sample_ts);
    } else {
        g.last_dev.clear();
        g.cached_peer_count = 0;
    }
}

/// Sample one 1 Hz WAN throughput point directly from all active WAN peers.
/// Caches the selected primary WAN name + peer list for 10 seconds (`WAN_SELECT_CACHE_TTL_MS`)
/// so the intermediate 9 ticks read `/sys/class/net/<peer>/statistics/{rx,tx}_bytes` via
/// pure stack buffers with ZERO `/etc/config/network` flash reads and ZERO heap allocations.
pub fn sample_wan_throughput_tick(sysroot: Option<&Path>) {
    if sysroot.is_some() {
        return;
    }
    sample_wan_throughput_tick_in(wan_ring(), None, monotonic_ms(), realtime_sec());
}

/// Private selection hint for the recorder. Never exported as an interface name.
pub(crate) fn blackbox_primary_wan() -> Option<String> {
    let g = wan_ring().lock().ok()?;
    if g.last_dev.is_empty() || monotonic_ms().saturating_sub(g.last_ms) > 2000 {
        return None;
    }
    Some(g.last_dev.clone())
}

/// Return the latest 1 Hz WAN throughput sample in kbps (O(1) in-memory read, zero I/O).
pub fn latest_wan_rate_kbps() -> Option<(u32, u32)> {
    let g = wan_ring().lock().ok()?;
    if g.last_dev.is_empty() || monotonic_ms().saturating_sub(g.last_ms) > 2000 { return None; }
    let &(_, rx_bps, tx_bps) = g.samples.back()?;
    let rx_kbps = (rx_bps / 1000).min(u32::MAX as u64) as u32;
    let tx_kbps = (tx_bps / 1000).min(u32::MAX as u64) as u32;
    Some((rx_kbps, tx_kbps))
}

/// Export the rolling 90s WAN throughput history as a compact JSON array.
pub fn export_wan_history_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    let g = wan_ring().lock().unwrap();
    if g.samples.is_empty() {
        return None;
    }
    let mut s = String::with_capacity(g.samples.len() * 44 + 8);
    s.push('[');
    for (idx, (ts, rx, tx)) in g.samples.iter().enumerate() {
        if idx > 0 {
            s.push(',');
        }
        s.push_str(&format!("{{\"ts\":{ts},\"rx_bps\":{rx},\"tx_bps\":{tx}}}"));
    }
    s.push(']');
    Some(s)
}

static LATENCY_RADAR_CACHE: OnceLock<Mutex<TtlCache<String>>> = OnceLock::new();

pub(super) fn clear_network_caches() {
    if let Some(mtx) = NEIGHBORS_CACHE.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
    if let Some(mtx) = IFACE_ADDRS_CACHE.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
    if let Some(mtx) = LATENCY_RADAR_CACHE.get() {
        let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
        g.fetched_ms = 0;
        g.value = None;
    }
}

// ============================================================================
// Single-Thread Non-Blocking Native ICMP/ICMPv6 `poll()` Multi-Target Prober
// ============================================================================

const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_ECHO_REPLY: u8 = 0;
const ICMPV6_ECHO_REQUEST: u8 = 128;
const ICMPV6_ECHO_REPLY: u8 = 129;
const ICMP_PACKET_LEN: usize = 64;
const AF_INET6_OS: c_int = if cfg!(target_os = "macos") { 30 } else { 10 };
const F_SETFD_CMD: c_int = 2;
const FD_CLOEXEC_FLAG: c_int = 1;

#[repr(C)]
#[derive(Clone, Copy)]
struct OsSockAddrIn {
    #[cfg(target_os = "macos")]
    sin_len: u8,
    #[cfg(target_os = "macos")]
    sin_family: u8,
    #[cfg(not(target_os = "macos"))]
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

impl OsSockAddrIn {
    fn new(ip: Ipv4Addr, port: u16) -> Self {
        Self {
            #[cfg(target_os = "macos")]
            sin_len: std::mem::size_of::<Self>() as u8,
            sin_family: AF_INET as _,
            sin_port: port.to_be(),
            sin_addr: u32::from_ne_bytes(ip.octets()),
            sin_zero: [0; 8],
        }
    }

    fn ip(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.sin_addr.to_ne_bytes())
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct OsSockAddrIn6 {
    #[cfg(target_os = "macos")]
    sin6_len: u8,
    #[cfg(target_os = "macos")]
    sin6_family: u8,
    #[cfg(not(target_os = "macos"))]
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

impl OsSockAddrIn6 {
    fn new(ip: Ipv6Addr, port: u16) -> Self {
        Self {
            #[cfg(target_os = "macos")]
            sin6_len: std::mem::size_of::<Self>() as u8,
            sin6_family: AF_INET6_OS as _,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: ip.octets(),
            sin6_scope_id: 0,
        }
    }

    fn ip(&self) -> Ipv6Addr {
        Ipv6Addr::from(self.sin6_addr)
    }
}

/// Standard RFC 1071 16-bit ones' complement checksum.
fn icmp_rfc1071_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u16::from_be_bytes([rem, 0]) as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_icmp_echo_packet(
    icmp_type: u8,
    ident: u16,
    seq: u16,
    magic: u64,
    slot: u32,
) -> [u8; ICMP_PACKET_LEN] {
    let mut pkt = [0u8; ICMP_PACKET_LEN];
    pkt[0] = icmp_type;
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&ident.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    pkt[8..16].copy_from_slice(&magic.to_be_bytes());
    pkt[16..20].copy_from_slice(&slot.to_be_bytes());
    for (idx, b) in pkt[20..].iter_mut().enumerate() {
        *b = (0x20u8).wrapping_add(idx as u8);
    }
    let csum = icmp_rfc1071_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

fn match_icmp_echo_reply(
    pkt: &[u8],
    is_v6: bool,
    is_raw_v4: bool,
    expected_id: u16,
    magic: u64,
    target_count: usize,
) -> Option<usize> {
    if pkt.is_empty() {
        return None;
    }
    let icmp = if !is_v6 {
        // Bare ICMP Echo Reply starts with type 0 (version nibble 0); IPv4-encapsulated
        // reply starts with IPv4 version nibble 4 (0x45..0x4f).
        if (pkt[0] >> 4) == 4 {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return None;
            }
            &pkt[ihl..]
        } else {
            pkt
        }
    } else {
        pkt
    };
    if icmp.len() < 20 {
        return None;
    }
    let want_type = if is_v6 {
        ICMPV6_ECHO_REPLY
    } else {
        ICMP_ECHO_REPLY
    };
    if icmp[0] != want_type || icmp[1] != 0 {
        return None;
    }
    if !is_v6 && is_raw_v4 {
        let got_id = u16::from_be_bytes([icmp[4], icmp[5]]);
        if got_id != expected_id {
            return None;
        }
    }
    let got_seq = u16::from_be_bytes([icmp[6], icmp[7]]);
    let got_magic = u64::from_be_bytes(icmp[8..16].try_into().ok()?);
    let slot = u32::from_be_bytes(icmp[16..20].try_into().ok()?) as usize;
    if got_magic != magic || slot >= target_count || got_seq != (slot as u16).wrapping_add(1) {
        return None;
    }
    Some(slot)
}

fn open_nonblocking_icmp_socket(domain: c_int, proto: c_int) -> Option<(OwnedFd, bool)> {
    let mut is_raw = false;
    let mut fd = unsafe { socket(domain, SOCK_DGRAM, proto) };
    if fd < 0 {
        fd = unsafe { socket(domain, SOCK_RAW, proto) };
        if fd < 0 {
            return None;
        }
        is_raw = true;
    }
    unsafe {
        let _ = fcntl(fd, F_SETFD_CMD, FD_CLOEXEC_FLAG);
        let fl = fcntl(fd, F_GETFL);
        if fl >= 0 {
            let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
    }
    Some((OwnedFd(fd), is_raw))
}

/// Concurrently probe all ICMPv4/ICMPv6 targets in a single `poll()` loop on the current
/// thread (0 helper threads, 0 `fork+exec`, 64-byte Echo frames, graceful fallback on EACCES/EPERM).
fn probe_icmp_targets_once(
    specs: &[(&'static str, String)],
    timeout_ms: u64,
) -> Vec<(&'static str, String, Option<f64>)> {
    let n = specs.len();
    let mut results: Vec<(&'static str, String, Option<f64>)> = specs
        .iter()
        .map(|(label, host)| (*label, host.clone(), None))
        .collect();
    if n == 0 {
        return results;
    }

    let parsed_ips: Vec<Option<IpAddr>> = specs.iter().map(|(_, h)| h.parse::<IpAddr>().ok()).collect();
    let need_v4 = parsed_ips.iter().any(|ip| matches!(ip, Some(IpAddr::V4(_))));
    let need_v6 = parsed_ips.iter().any(|ip| matches!(ip, Some(IpAddr::V6(_))));

    let v4_sock = if need_v4 {
        open_nonblocking_icmp_socket(AF_INET, IPPROTO_ICMP)
    } else {
        None
    };
    let v6_sock = if need_v6 {
        open_nonblocking_icmp_socket(AF_INET6_OS, IPPROTO_ICMPV6)
    } else {
        None
    };
    if v4_sock.is_none() && v6_sock.is_none() {
        return results;
    }

    let seed_ns = monotonic_ns();
    let ident = ((std::process::id() as u16) ^ (seed_ns as u16)).max(1);
    let magic = seed_ns ^ 0x4645_5252_4f5f_3630;
    let mut send_ns = vec![0u64; n];
    let mut waiting = vec![false; n];
    let mut pending = 0usize;

    for (slot, ip_opt) in parsed_ips.iter().enumerate() {
        let seq = (slot as u16).wrapping_add(1);
        match ip_opt {
            Some(IpAddr::V4(v4)) => {
                let Some((ref fd, _)) = v4_sock else {
                    continue;
                };
                let pkt = build_icmp_echo_packet(ICMP_ECHO_REQUEST, ident, seq, magic, slot as u32);
                let dst = OsSockAddrIn::new(*v4, 0);
                let t0 = monotonic_ns();
                let rc = unsafe {
                    sendto(
                        fd.raw(),
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &dst as *const OsSockAddrIn as *const c_void,
                        std::mem::size_of::<OsSockAddrIn>() as socklen_t,
                    )
                };
                if rc == pkt.len() as isize {
                    send_ns[slot] = t0;
                    waiting[slot] = true;
                    pending += 1;
                }
            }
            Some(IpAddr::V6(v6)) => {
                let Some((ref fd, _)) = v6_sock else {
                    continue;
                };
                let pkt =
                    build_icmp_echo_packet(ICMPV6_ECHO_REQUEST, ident, seq, magic, slot as u32);
                let dst = OsSockAddrIn6::new(*v6, 0);
                let t0 = monotonic_ns();
                let rc = unsafe {
                    sendto(
                        fd.raw(),
                        pkt.as_ptr() as *const c_void,
                        pkt.len(),
                        0,
                        &dst as *const OsSockAddrIn6 as *const c_void,
                        std::mem::size_of::<OsSockAddrIn6>() as socklen_t,
                    )
                };
                if rc == pkt.len() as isize {
                    send_ns[slot] = t0;
                    waiting[slot] = true;
                    pending += 1;
                }
            }
            None => {}
        }
    }

    if pending == 0 {
        return results;
    }

    let deadline = monotonic_ms().saturating_add(timeout_ms.max(50));
    let mut rx_buf = [0u8; 256];

    while pending > 0 {
        let now = monotonic_ms();
        if now >= deadline {
            break;
        }
        let mut pfds = [pollfd::default(); 2];
        let mut is_v6_fd = [false; 2];
        let mut nfds = 0usize;

        if let Some((ref fd, _)) = v4_sock {
            pfds[nfds] = pollfd {
                fd: fd.raw(),
                events: POLLIN,
                revents: 0,
            };
            is_v6_fd[nfds] = false;
            nfds += 1;
        }
        if let Some((ref fd, _)) = v6_sock {
            pfds[nfds] = pollfd {
                fd: fd.raw(),
                events: POLLIN,
                revents: 0,
            };
            is_v6_fd[nfds] = true;
            nfds += 1;
        }

        let rem_ms = deadline.saturating_sub(now).min(i32::MAX as u64) as c_int;
        let rc = unsafe { poll(pfds.as_mut_ptr(), nfds as c_ulong, rem_ms) };
        if rc < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        for i in 0..nfds {
            if (pfds[i].revents & (POLLIN | POLLERR | POLLHUP)) == 0 {
                continue;
            }
            if !is_v6_fd[i] {
                let Some((ref fd, is_raw_v4)) = v4_sock else {
                    continue;
                };
                loop {
                    let mut src = OsSockAddrIn::new(Ipv4Addr::UNSPECIFIED, 0);
                    let mut addrlen = std::mem::size_of::<OsSockAddrIn>() as socklen_t;
                    let got = unsafe {
                        recvfrom(
                            fd.raw(),
                            rx_buf.as_mut_ptr() as *mut c_void,
                            rx_buf.len(),
                            0,
                            &mut src as *mut OsSockAddrIn as *mut c_void,
                            &mut addrlen,
                        )
                    };
                    if got <= 0 {
                        break;
                    }
                    let t_recv = monotonic_ns();
                    if let Some(slot) = match_icmp_echo_reply(
                        &rx_buf[..got as usize],
                        false,
                        is_raw_v4,
                        ident,
                        magic,
                        n,
                    ) {
                        if waiting[slot] && parsed_ips[slot] == Some(IpAddr::V4(src.ip())) {
                            let rtt_ms = (t_recv.saturating_sub(send_ns[slot]) as f64) / 1_000_000.0;
                            results[slot].2 = Some(rtt_ms);
                            waiting[slot] = false;
                            pending = pending.saturating_sub(1);
                        }
                    }
                }
            } else {
                let Some((ref fd, _)) = v6_sock else {
                    continue;
                };
                loop {
                    let mut src = OsSockAddrIn6::new(Ipv6Addr::UNSPECIFIED, 0);
                    let mut addrlen = std::mem::size_of::<OsSockAddrIn6>() as socklen_t;
                    let got = unsafe {
                        recvfrom(
                            fd.raw(),
                            rx_buf.as_mut_ptr() as *mut c_void,
                            rx_buf.len(),
                            0,
                            &mut src as *mut OsSockAddrIn6 as *mut c_void,
                            &mut addrlen,
                        )
                    };
                    if got <= 0 {
                        break;
                    }
                    let t_recv = monotonic_ns();
                    if let Some(slot) = match_icmp_echo_reply(
                        &rx_buf[..got as usize],
                        true,
                        false,
                        ident,
                        magic,
                        n,
                    ) {
                        if waiting[slot] && parsed_ips[slot] == Some(IpAddr::V6(src.ip())) {
                            let rtt_ms = (t_recv.saturating_sub(send_ns[slot]) as f64) / 1_000_000.0;
                            results[slot].2 = Some(rtt_ms);
                            waiting[slot] = false;
                            pending = pending.saturating_sub(1);
                        }
                    }
                }
            }
        }
    }

    results
}

/// Concurrent single-thread non-blocking ICMP 4-target latency radar (cached 12s, zero forks, zero threads).
pub fn fetch_latency_radar_json(sysroot: Option<&Path>) -> String {
    if sysroot.is_some() {
        return "{\"targets\":[]}".to_string();
    }
    cached_string(&LATENCY_RADAR_CACHE, 12_000, || {
        let addrs = fetch_live_iface_addrs(None);
        let dev_text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
        let rt_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
        let rt6_text = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
        let net_uci = fs::read_to_string("/etc/config/network").unwrap_or_default();
        let primary_wan = select_home_wan_aggregate_detail_in(
            None,
            &dev_text,
            &rt_text,
            &rt6_text,
            &net_uci,
            |n| netdev_is_up(n, true),
        )
        .map(|s| s.primary.name);
        let wan_gw = primary_wan
            .as_deref()
            .and_then(|ifn| addrs.get(ifn))
            .map(|a| a.gateway.clone())
            .filter(|g| !g.is_empty())
            .or_else(|| {
                addrs
                    .get("pppoe-wan")
                    .map(|a| a.gateway.clone())
                    .filter(|g| !g.is_empty())
            })
            .or_else(|| {
                addrs
                    .iter()
                    .find(|(k, a)| {
                        !a.gateway.is_empty()
                            && *k != "br-lan"
                            && *k != "lo"
                            && !k.starts_with("wg")
                            && !k.starts_with("xfrm")
                    })
                    .map(|(_, a)| a.gateway.clone())
            })
            .or_else(|| {
                // Fallback: decode default route gateway directly from `/proc/net/route`
                for line in rt_text.lines().skip(1) {
                    let cols: Vec<&str> = line.split_ascii_whitespace().collect();
                    if cols.len() >= 3 && cols[1] == "00000000" && cols[2] != "00000000" {
                        if let Ok(v) = u32::from_str_radix(cols[2], 16) {
                            let ip = std::net::Ipv4Addr::new(
                                (v & 0xff) as u8,
                                ((v >> 8) & 0xff) as u8,
                                ((v >> 16) & 0xff) as u8,
                                ((v >> 24) & 0xff) as u8,
                            );
                            if !ip.is_unspecified() {
                                return Some(ip.to_string());
                            }
                        }
                    }
                }
                None
            });
        let has_xfrm = Path::new("/sys/class/net/xfrm0").exists();
        let mut specs: Vec<(&'static str, String)> = Vec::with_capacity(4);
        if let Some(gw) = wan_gw {
            specs.push(("宽带网关", gw));
        }
        specs.push(("阿里 DNS", "223.5.5.5".to_string()));
        specs.push(("腾讯 DNS", "119.29.29.29".to_string()));
        if has_xfrm {
            specs.push(("IPsec 隧道", "10.250.0.1".to_string()));
        } else {
            specs.push(("Cloudflare", "1.1.1.1".to_string()));
        }

        let probed = probe_icmp_targets_once(&specs, 1000);
        let mut out = String::from("{\"targets\":[");
        for (i, (label, ip, rtt)) in probed.into_iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            match rtt {
                Some(ms) => out.push_str(&format!(
                    "{{\"label\":\"{label}\",\"host\":\"{ip}\",\"ok\":true,\"rtt_ms\":{ms:.2}}}"
                )),
                None => out.push_str(&format!(
                    "{{\"label\":\"{label}\",\"host\":\"{ip}\",\"ok\":false,\"rtt_ms\":null}}"
                )),
            }
        }
        out.push_str("]}");
        Some(out)
    })
    .unwrap_or_else(|| "{\"targets\":[]}".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn rtnetlink_neighbors_and_iface_addrs_join_zero_fork() {
        let links = vec![
            LinkInfo {
                ifindex: 4,
                name: "br-lan".into(),
                mtu: 1500,
                flags: 0x1043,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 6,
                kind: Some("bridge".into()),
            },
            LinkInfo {
                ifindex: 14,
                name: "pppoe-wan@pon".into(),
                mtu: 1492,
                flags: 0x10d1,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 6,
                kind: None,
            },
        ];
        let neighs = vec![
            NeighborInfo {
                ifindex: 4,
                family: 2,
                state: NUD_REACHABLE,
                dst: Some(IpAddrKind::V4(Ipv4Addr::new(192, 168, 10, 50))),
                lladdr: Some([0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33]),
                vlan: None,
                master: None,
            },
            NeighborInfo {
                ifindex: 4,
                family: 2,
                state: NUD_FAILED,
                dst: Some(IpAddrKind::V4(Ipv4Addr::new(192, 168, 10, 99))),
                lladdr: Some([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]),
                vlan: None,
                master: None,
            },
        ];
        let rows = neighbors_from_rtnetlink(&links, &neighs);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].ip, "192.168.10.50");
        assert_eq!(rows[0].device, "br-lan");
        assert_eq!(rows[0].mac, "aa:bb:cc:11:22:33");
        assert_eq!(rows[0].state, "REACHABLE");
        assert_eq!(rows[0].family, "ipv4");

        let addrs = vec![
            AddrInfo {
                ifindex: 14,
                family: 2,
                prefix_len: 32,
                addr: IpAddrKind::V4(Ipv4Addr::new(100, 110, 136, 108)),
                label: None,
            },
            AddrInfo {
                ifindex: 14,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6("fe80::1".parse::<Ipv6Addr>().unwrap()),
                label: None,
            },
            AddrInfo {
                ifindex: 14,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6("240e:3b0::1".parse::<Ipv6Addr>().unwrap()),
                label: None,
            },
        ];
        let routes = vec![RouteInfo {
            family: 2,
            table: RT_TABLE_MAIN,
            dst_len: 0,
            protocol: 3,
            dst: None,
            gateway: Some(IpAddrKind::V4(Ipv4Addr::new(100, 110, 0, 1))),
            oif: Some(14),
            priority: Some(10),
        }];
        let map = iface_addrs_from_rtnetlink(&links, &addrs, &routes);
        let wan = map.get("pppoe-wan").expect("pppoe-wan addr");
        assert_eq!(wan.ipv4, "100.110.136.108/32");
        assert_eq!(wan.ipv6, "240e:3b0::1/64");
        assert_eq!(wan.gateway, "100.110.0.1");
    }


    #[test]
    fn physical_wan_lan1_beats_eth0_while_pppoe_and_mdial_remain_highest_priority() {
        let uci_lan1 = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'

config interface 'wan'
\toption device 'lan1'
\toption proto 'dhcp'

config interface 'wan6'
\toption device '@wan'
\toption proto 'dhcpv6'
";
        assert_eq!(parse_uci_wan_devices(uci_lan1), vec!["lan1".to_string()]);

        // Case 1: Built-in PON disabled, 2.5G `lan1` DHCP WAN online with default route, `eth0` conduit also up
        let dev_lan1 = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 50000 500 0 0 0 0 0 0 40000 400 0 0 0 0 0 0
  lan1: 987654 1200 0 0 0 0 0 0 654321 900 0 0 0 0 0 0
br-lan: 12345 100 0 0 0 0 0 0 12345 100 0 0 0 0 0 0
";
        let rt_lan1 = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
lan1\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        let c1 = select_home_wan_cand(dev_lan1, rt_lan1, "", uci_lan1, |n| {
            matches!(n, "eth0" | "lan1" | "br-lan")
        })
        .expect("select lan1");
        assert_eq!(c1.name, "lan1");
        assert!(c1.up);
        assert!(c1.has_default);
        assert_eq!(c1.rx_bytes, 987654);
        assert_eq!(c1.tx_bytes, 654321);

        // Case 2: `lan1` configured as WAN, cable unplugged (`lan1` down) -> must select `lan1` (down), NOT fake `eth0` (up)
        let c2 = select_home_wan_cand(dev_lan1, "", "", uci_lan1, |n| matches!(n, "eth0" | "br-lan"))
            .expect("select down lan1 over eth0");
        assert_eq!(c2.name, "lan1");
        assert!(!c2.up);
        assert!(!c2.has_default);

        // Case 3: PON PPPoE dial router (`pppoe-wan` + `pon` + `eth0` + `lan1`) -> `pppoe-wan` remains top priority!
        let dev_pon_pppoe = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
  eth0: 50000 500 0 0 0 0 0 0 40000 400 0 0 0 0 0 0
   pon: 80000 800 0 0 0 0 0 0 70000 700 0 0 0 0 0 0
  lan1: 10000 100 0 0 0 0 0 0 10000 100 0 0 0 0 0 0
pppoe-wan: 777777 700 0 0 0 0 0 0 333333 300 0 0 0 0 0 0
";
        let rt_pppoe = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t01006464\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
        let c3 = select_home_wan_cand(dev_pon_pppoe, rt_pppoe, "", uci_lan1, |_| true)
            .expect("select pppoe-wan");
        assert_eq!(c3.name, "pppoe-wan");
        assert!(c3.up);
        assert!(c3.has_default);

        // Case 4: `xfrm0` / `br-lan` default routes are never misclassified as physical WAN
        let rt_tunnel = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
xfrm0\t00000000\t00000000\t0001\t0\t0\t10\t00000000\t0\t0\t0
br-lan\t00000000\t010AA8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0
";
        let default_map = parse_default_route_devs(rt_tunnel);
        assert!(!is_physical_wan("xfrm0", &[], &default_map));
        assert!(!is_physical_wan("br-lan", &[], &default_map));
        assert!(!is_physical_wan("eth0", &[], &default_map));

        // Case 5: IPv6-only default route marks WAN online with default_route=true
        let rt6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 pppoe-wan\n";
        let c5 = select_home_wan_cand(dev_pon_pppoe, "", rt6, "", |n| n == "pppoe-wan").expect("ipv6 wan");
        assert_eq!(c5.name, "pppoe-wan");
        assert!(c5.up);
        assert!(c5.has_default);

        // Case 6: Primary `pppoe-wan` down does NOT discard active secondary `usb0` or `pppoe-wan2`
        let dev_dual = "\
pppoe-wan: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
pppoe-wan2: 500 5 0 0 0 0 0 0 500 5 0 0 0 0 0 0
usb0: 900 9 0 0 0 0 0 0 900 9 0 0 0 0 0 0
";
        let rt_usb = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\nusb0\t00000000\t0101A8C0\t0003\t0\t0\t20\t00000000\t0\t0\t0\n";
        let c6 = select_home_wan_cand(dev_dual, rt_usb, "", "", |n| n == "usb0").expect("usb failover");
        assert_eq!(c6.name, "usb0");
        assert!(c6.has_default);

        // Case 7: Lower-metric physical primary WAN `usb0` beats higher-metric `pppoe-wan2`
        let rt_metric = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
                         usb0\t00000000\t0101A8C0\t0003\t0\t0\t10\t00000000\t0\t0\t0\n\
                         pppoe-wan2\t00000000\t01006464\t0003\t0\t0\t20\t00000000\t0\t0\t0\n";
        let c7 = select_home_wan_cand(dev_dual, rt_metric, "", "", |n| matches!(n, "usb0" | "pppoe-wan2"))
            .expect("lower metric usb0");
        assert_eq!(c7.name, "usb0");
        assert_eq!(c7.route_metric, 10);

        assert!(is_optical_bridge_active("config interface 'wan_bridge'\n\toption proto 'none'\n\toption auto '1'\n", false));
        assert!(!is_optical_bridge_active("config interface 'wan_bridge'\n\toption disabled '1'\n", false));
        assert!(is_optical_bridge_active("", true));

        // Case 8: Realtek Taurus PON netdev (`pon0` / `pon0.41`) is recognized as optical WAN
        let dev_taurus = "\
eth0: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
pon0: 200 2 0 0 0 0 0 0 200 2 0 0 0 0 0 0
pon0.41: 9000 90 0 0 0 0 0 0 8000 80 0 0 0 0 0 0
";
        let rt_taurus = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\npon0.41\t00000000\t01006464\t0003\t0\t0\t0\t00000000\t0\t0\t0\n";
        let c8 = select_home_wan_cand(dev_taurus, rt_taurus, "", "", |n| matches!(n, "pon0" | "pon0.41"))
            .expect("taurus pon0.41 WAN");
        assert_eq!(c8.name, "pon0.41");
        assert!(c8.has_default);
    }

    #[test]
    fn x86_64_eth0_wan_is_selected_while_dsa_lower_eth0_conduit_remains_excluded() {
        let dir = std::env::temp_dir().join(format!("ferro_net_x86_eth0_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/net/eth0")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth1")).unwrap();

        let uci_x86 = "\
config interface 'lan'
\toption device 'eth1'
\toption proto 'static'

config interface 'wan'
\toption device 'eth0'
\toption proto 'dhcp'
";
        assert_eq!(parse_uci_wan_devices(uci_x86), vec!["eth0".to_string()]);
        let dev_x86 = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 555000 500 0 0 0 0 0 0 333000 300 0 0 0 0 0 0
  eth1: 111000 100 0 0 0 0 0 0 222000 200 0 0 0 0 0 0
";
        let rt_eth0 = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
        let cand = select_home_wan_cand_in(Some(&dir), dev_x86, rt_eth0, "", uci_x86, |n| {
            matches!(n, "eth0" | "eth1")
        })
        .expect("x86_64 eth0 WAN must be selected");
        assert_eq!(cand.name, "eth0");
        assert!(cand.up);
        assert!(cand.has_default);
        assert_eq!(cand.rx_bytes, 555000);

        // Once `/sys/class/net/lan1/lower_eth0` marks eth0 as a DSA master conduit, it is excluded!
        fs::create_dir_all(dir.join("sys/class/net/lan1/lower_eth0")).unwrap();
        let default_map = parse_default_route_devs(rt_eth0);
        assert!(!is_physical_wan_in(
            Some(&dir),
            "eth0",
            &["eth0".to_string()],
            &default_map,
            uci_x86
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gl_mt3600be_eth0_wan_is_selected_while_bt8_dsa_lower_eth0_conduit_is_excluded() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_net_filogic_eth0_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/net/eth0")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth1")).unwrap();

        let uci_mt3600 = "\
config interface 'lan'
\toption device 'eth1'
\toption proto 'static'

config interface 'wan'
\toption device 'eth0'
\toption proto 'dhcp'
";
        assert_eq!(parse_uci_wan_devices(uci_mt3600), vec!["eth0".to_string()]);
        let dev_mt3600 = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0
  eth0: 888000 800 0 0 0 0 0 0 444000 400 0 0 0 0 0 0
  eth1: 111000 100 0 0 0 0 0 0 222000 200 0 0 0 0 0 0
";
        let rt_eth0 = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0101A8C0\t0003\t0\t0\t0\t00000000\t0\t0\t0
";
        let cand = select_home_wan_cand_in(Some(&dir), dev_mt3600, rt_eth0, "", uci_mt3600, |n| {
            matches!(n, "eth0" | "eth1")
        })
        .expect("GL-MT3600BE eth0 2.5G WAN must be selected");
        assert_eq!(cand.name, "eth0");
        assert!(cand.up);
        assert!(cand.has_default);
        assert_eq!(cand.rx_bytes, 888000);

        fs::create_dir_all(dir.join("sys/class/net/lan1/lower_eth0")).unwrap();
        let default_map = parse_default_route_devs(rt_eth0);
        assert!(!is_physical_wan_in(
            Some(&dir),
            "eth0",
            &["eth0".to_string()],
            &default_map,
            uci_mt3600
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_icmp_checksum_echo_matching_and_graceful_loopback_probe() {
        let magic = 0x1122_3344_5566_7788u64;
        let req = build_icmp_echo_packet(ICMP_ECHO_REQUEST, 0x1234, 3, magic, 2);
        assert_eq!(req.len(), 64);
        // RFC 1071 invariant: checksum computed over packet including its checksum field == 0
        assert_eq!(icmp_rfc1071_checksum(&req), 0);

        // Bare SOCK_DGRAM Echo Reply (type 0)
        let mut bare_rep = req;
        bare_rep[0] = ICMP_ECHO_REPLY;
        bare_rep[2] = 0;
        bare_rep[3] = 0;
        let cs = icmp_rfc1071_checksum(&bare_rep);
        bare_rep[2..4].copy_slice_or_assign(cs);
        assert_eq!(
            match_icmp_echo_reply(&bare_rep, false, false, 0x9999, magic, 4),
            Some(2)
        );

        // IPv4-prefixed SOCK_RAW Echo Reply (0x45 20B IPv4 header + 64B ICMP)
        let mut raw_rep = Vec::with_capacity(84);
        raw_rep.push(0x45);
        raw_rep.resize(20, 0);
        raw_rep.extend_from_slice(&bare_rep);
        assert_eq!(
            match_icmp_echo_reply(&raw_rep, false, true, 0x1234, magic, 4),
            Some(2)
        );
        assert_eq!(
            match_icmp_echo_reply(&raw_rep, false, true, 0x9999, magic, 4),
            None
        );

        // Live probe against loopback + invalid host never panics (gracefully degrades if EPERM).
        let specs = [
            ("loop4", "127.0.0.1".to_string()),
            ("loop6", "::1".to_string()),
            ("bad", "not-an-ip".to_string()),
        ];
        let out = probe_icmp_targets_once(&specs, 120);
        assert_eq!(out.len(), 3);
        assert!(out[2].2.is_none());
    }

    #[test]
    fn multiwan_home_aggregate_sums_active_pppoe_peers_without_double_counting_phys() {
        let dev = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
   pon: 900000 900 0 0 0 0 0 0 400000 400 0 0 0 0 0 0
  lan2: 600000 600 0 0 0 0 0 0 300000 300 0 0 0 0 0 0
  lan3: 500000 500 0 0 0 0 0 0 200000 200 0 0 0 0 0 0
pppoe-wan: 800000 800 0 0 0 0 0 0 350000 350 0 0 0 0 0 0
pppoe-wan2: 550000 550 0 0 0 0 0 0 250000 250 0 0 0 0 0 0
pppoe-wan3: 450000 450 0 0 0 0 0 0 150000 150 0 0 0 0 0 0
";
        let rt = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t01006464\t0003\t0\t0\t10\t00000000\t0\t0\t0
pppoe-wan2\t00000000\t01006464\t0003\t0\t0\t20\t00000000\t0\t0\t0
pppoe-wan3\t00000000\t01006464\t0003\t0\t0\t30\t00000000\t0\t0\t0
";
        let agg = select_home_wan_aggregate_in(None, dev, rt, "", "", |n| {
            matches!(n, "pon" | "lan2" | "lan3" | "pppoe-wan" | "pppoe-wan2")
        })
        .expect("aggregate active pppoe peers");
        assert_eq!(agg.name, "pppoe-wan");
        assert_eq!(agg.rx_bytes, 800_000 + 550_000);
        assert_eq!(agg.tx_bytes, 350_000 + 250_000);

        let agg3 = select_home_wan_aggregate_in(None, dev, rt, "", "", |_| true)
            .expect("aggregate 3 pppoe peers");
        assert_eq!(agg3.rx_bytes, 800_000 + 550_000 + 450_000);
        assert_eq!(agg3.tx_bytes, 350_000 + 250_000 + 150_000);
    }

    #[test]
    fn multiwan_aggregate_covers_hybrid_pppoe_dhcp_policy_routes_and_excludes_bearers() {
        let uci = "\
config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'

config interface 'wan2'
\toption device 'lan2'
\toption proto 'dhcp'
";
        let dev = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
   pon: 999999 900 0 0 0 0 0 0 888888 400 0 0 0 0 0 0
pon.41: 950000 850 0 0 0 0 0 0 850000 380 0 0 0 0 0 0
  lan2: 600000 600 0 0 0 0 0 0 300000 300 0 0 0 0 0 0
pppoe-wan: 800000 800 0 0 0 0 0 0 350000 350 0 0 0 0 0 0
pppoe-wan3: 450000 450 0 0 0 0 0 0 150000 150 0 0 0 0 0 0
";
        // Only pppoe-wan is in main routing table; lan2 & pppoe-wan3 live in mwan_isp tables 202/203
        let rt = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t01006464\t0003\t0\t0\t10\t00000000\t0\t0\t0
";
        let sel = select_home_wan_aggregate_detail_in(None, dev, rt, "", uci, |n| {
            matches!(n, "pon" | "pon.41" | "lan2" | "pppoe-wan" | "pppoe-wan3")
        })
        .expect("hybrid multi-wan");
        assert_eq!(sel.primary.name, "pppoe-wan");
        assert_eq!(sel.peers.len(), 3);
        assert_eq!(sel.primary.rx_bytes, 800_000 + 600_000 + 450_000);
        assert_eq!(sel.primary.tx_bytes, 350_000 + 300_000 + 150_000);
    }

    #[test]
    fn multiwan_rate_state_and_history_ring_never_spike_or_wipe_on_peer_churn() {
        let mut ring = WanHistoryRing {
            last_dev: String::new(),
            cached_peers: [([0u8; 24], 0); MAX_WAN_RING_PEERS],
            cached_peer_count: 0,
            acc: PeerDeltaAccumulator::default(),
            selected_ms: 0,
            last_ms: 0,
            last_rx: 0,
            last_tx: 0,
            samples: VecDeque::with_capacity(96),
        };
        let mut rate = HomeWanRateState::default();

        // t=1s..3s: single WAN (pppoe-wan) advancing 125 KB/s (1 Mbps)
        record_wan_ring_samples(&mut ring, "pppoe-wan", &[("pppoe-wan", 1_000_000, 500_000)], 1000, 100);
        record_wan_ring_samples(&mut ring, "pppoe-wan", &[("pppoe-wan", 1_125_000, 562_500)], 2000, 101);
        cache_ring_peers(&mut ring, &[("pppoe-wan", 1_125_000, 562_500), ("lan2", 50_000_000_000, 10_000_000_000)]);
        assert_eq!(ring.cached_peer_count, 2);

        // t=3s: secondary WAN `lan2` joins with 50 GB pre-existing lifetime counter!
        // Must NOT spike to 400 Gbps and must NOT wipe existing ring samples.
        record_wan_ring_samples(
            &mut ring,
            "pppoe-wan",
            &[("pppoe-wan", 1_250_000, 625_000), ("lan2", 50_000_000_000, 10_000_000_000)],
            3000,
            102,
        );
        assert_eq!(ring.samples.len(), 2);
        assert_eq!(ring.samples.back().unwrap().1, 1_000_000); // 1 Mbps (pppoe-wan only on join tick)

        // t=4s: both peers advance 125 KB/s -> 2 Mbps combined
        record_wan_ring_samples(
            &mut ring,
            "pppoe-wan",
            &[("pppoe-wan", 1_375_000, 687_500), ("lan2", 50_000_125_000, 10_000_062_500)],
            4000,
            103,
        );
        assert_eq!(ring.samples.len(), 3);
        assert_eq!(ring.samples.back().unwrap().1, 2_000_000);

        // t=5s: lan2 drops -> must NOT clear 90s history samples
        record_wan_ring_samples(&mut ring, "pppoe-wan", &[("pppoe-wan", 1_500_000, 750_000)], 5000, 104);
        assert_eq!(ring.samples.len(), 4);
        assert_eq!(ring.samples.back().unwrap().1, 1_000_000);

        // HomeWanRateState also absorbs 50 GB newcomer without multi-Gbps spike
        assert_eq!(
            rate.sample_peers("pppoe-wan", &[("pppoe-wan", 1_000_000, 500_000)], 1000, 0, 0),
            (0, 0)
        );
        let (r1, _) = rate.sample_peers("pppoe-wan", &[("pppoe-wan", 1_125_000, 562_500)], 2000, 0, 0);
        assert_eq!(r1, 1_000_000);
        let (r2, _) = rate.sample_peers(
            "pppoe-wan",
            &[("pppoe-wan", 1_250_000, 625_000), ("lan2", 50_000_000_000, 10_000_000_000)],
            3000,
            0,
            0,
        );
        assert_eq!(r2, 1_000_000);
        let (r3, _) = rate.sample_peers(
            "pppoe-wan",
            &[("pppoe-wan", 1_375_000, 687_500), ("lan2", 50_000_125_000, 10_000_062_500)],
            4000,
            0,
            0,
        );
        assert!(r3 <= 2_000_000 && r3 >= 1_000_000, "unexpected rate after join: {r3}");
    }

    #[test]
    fn fast_path_10s_cache_sums_all_multiwan_peers_and_falls_back_on_peer_drop() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_wan_fastpath_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        for (ifn, op, rx, tx) in [
            ("pppoe-wan", "up", 1_000_000u64, 200_000u64),
            ("pppoe-wan2", "up", 2_000_000u64, 400_000u64),
        ] {
            fs::create_dir_all(dir.join(format!("sys/class/net/{ifn}/statistics"))).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/operstate")), format!("{op}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/statistics/rx_bytes")), format!("{rx}\n")).unwrap();
            fs::write(dir.join(format!("sys/class/net/{ifn}/statistics/tx_bytes")), format!("{tx}\n")).unwrap();
        }
        fs::write(
            dir.join("proc/net/dev"),
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
             pppoe-wan: 1000000 100 0 0 0 0 0 0 200000 20 0 0 0 0 0 0\n\
             pppoe-wan2: 2000000 200 0 0 0 0 0 0 400000 40 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(
            dir.join("proc/net/route"),
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
             pppoe-wan\t00000000\t01006464\t0003\t0\t0\t10\t00000000\t0\t0\t0\n",
        )
        .unwrap();

        let ring = Mutex::new(WanHistoryRing {
            last_dev: String::new(),
            cached_peers: [([0u8; 24], 0); MAX_WAN_RING_PEERS],
            cached_peer_count: 0,
            acc: PeerDeltaAccumulator::default(),
            selected_ms: 0,
            last_ms: 0,
            last_rx: 0,
            last_tx: 0,
            samples: VecDeque::with_capacity(96),
        });

        // Tick 1 (t=1000ms): slow path selects both pppoe-wan + pppoe-wan2 and caches both peers
        sample_wan_throughput_tick_in(&ring, Some(&dir), 1000, 10);
        assert_eq!(ring.lock().unwrap().cached_peer_count, 2);

        // Tick 2 (t=2000ms, within 10s TTL): remove /proc/net/dev to prove fast-path reads BOTH sysfs peers!
        fs::write(dir.join("proc/net/dev"), "").unwrap();
        fs::write(dir.join("sys/class/net/pppoe-wan/statistics/rx_bytes"), "1125000\n").unwrap();
        fs::write(dir.join("sys/class/net/pppoe-wan2/statistics/rx_bytes"), "2125000\n").unwrap();
        sample_wan_throughput_tick_in(&ring, Some(&dir), 2000, 11);
        {
            let g = ring.lock().unwrap();
            assert_eq!(g.samples.len(), 1);
            // 125 KB/s + 125 KB/s = 250 KB/s = 2_000_000 bps (NEVER drops to single-peer or wipes ring!)
            assert_eq!(g.samples.back().unwrap().1, 2_000_000);
        }

        // Tick 3 (t=3000ms): pppoe-wan2 drops -> fast-path breaks cleanly, slow-path re-selects pppoe-wan only
        fs::write(
            dir.join("proc/net/dev"),
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
             pppoe-wan: 1250000 125 0 0 0 0 0 0 200000 20 0 0 0 0 0 0\n\
             pppoe-wan2: 2125000 212 0 0 0 0 0 0 400000 40 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(dir.join("sys/class/net/pppoe-wan2/operstate"), "down\n").unwrap();
        sample_wan_throughput_tick_in(&ring, Some(&dir), 3000, 12);
        {
            let g = ring.lock().unwrap();
            assert_eq!(g.cached_peer_count, 1);
            assert_eq!(g.samples.len(), 2);
            assert_eq!(g.samples.back().unwrap().1, 1_000_000);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1_exact_pppoe_prefix_wanb_binding_and_all_down_zero_io_cache() {
        // 1. P1-1 & P1-3: `pppoe-wan` active + offline `wan2` (`pppoe` on `lan2.100`) + `wanb` (`dhcp` on `lan2`)
        //    must NOT falsely suppress `lan2` via `"pppoe-wan2".starts_with("pppoe-wan")`!
        let uci = "\
config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'

config interface 'wan2'
\toption device 'lan2.100'
\toption proto 'pppoe'

config interface 'wanb'
\toption device 'lan2'
\toption proto 'dhcp'

config interface 'wan6'
\toption device 'pon.41'
\toption proto 'dhcpv6'
";
        let bindings = parse_uci_wan_bindings(uci);
        assert!(bindings.non_pppoe_wan_devs.contains(&"lan2".to_string()));
        assert!(!bindings.non_pppoe_wan_devs.contains(&"pon.41".to_string()));

        let dev = "\
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
   pon: 999999 900 0 0 0 0 0 0 888888 400 0 0 0 0 0 0
pon.41: 950000 850 0 0 0 0 0 0 850000 380 0 0 0 0 0 0
  lan2: 600000 600 0 0 0 0 0 0 300000 300 0 0 0 0 0 0
pppoe-wan: 800000 800 0 0 0 0 0 0 350000 350 0 0 0 0 0 0
";
        let rt = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t01006464\t0003\t0\t0\t10\t00000000\t0\t0\t0
";
        let sel = select_home_wan_aggregate_detail_in(None, dev, rt, "", uci, |n| {
            matches!(n, "pon" | "pon.41" | "lan2" | "pppoe-wan")
        })
        .expect("pppoe-wan + wanb(lan2) must both be aggregated");
        assert_eq!(sel.primary.name, "pppoe-wan");
        assert_eq!(sel.peers.len(), 2);
        assert_eq!(sel.primary.rx_bytes, 800_000 + 600_000);
        assert_eq!(sel.primary.tx_bytes, 350_000 + 300_000);

        // 2. P1-2: When ALL WANs are down, slow path caches empty selection (no down peer cached),
        //    so intermediate ticks within 10s TTL return O(1) without touching /proc or /etc/config/network.
        let dir = std::env::temp_dir().join(format!(
            "ferro_wan_all_down_{}_{}",
            std::process::id(),
            monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("proc/net")).unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/pon/statistics")).unwrap();
        fs::write(dir.join("sys/class/net/pon/operstate"), "down\n").unwrap();
        fs::write(dir.join("sys/class/net/pon/statistics/rx_bytes"), "100\n").unwrap();
        fs::write(dir.join("sys/class/net/pon/statistics/tx_bytes"), "100\n").unwrap();
        fs::write(
            dir.join("proc/net/dev"),
            " face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n\
               pon: 100 1 0 0 0 0 0 0 100 1 0 0 0 0 0 0\n",
        )
        .unwrap();
        fs::write(dir.join("etc/config/network"), uci).unwrap();

        let ring = Mutex::new(WanHistoryRing {
            last_dev: String::new(),
            cached_peers: [([0u8; 24], 0); MAX_WAN_RING_PEERS],
            cached_peer_count: 0,
            acc: PeerDeltaAccumulator::default(),
            selected_ms: 0,
            last_ms: 0,
            last_rx: 0,
            last_tx: 0,
            samples: VecDeque::with_capacity(96),
        });

        sample_wan_throughput_tick_in(&ring, Some(&dir), 1000, 10);
        {
            let g = ring.lock().unwrap();
            assert_eq!(g.selected_ms, 1000);
            assert!(g.last_dev.is_empty());
            assert_eq!(g.cached_peer_count, 0);
            assert!(g.samples.is_empty());
        }

        // Bring `pon` up in proc/sysfs while still within 10s TTL: fast-path O(1) short-circuits
        // without re-reading /etc/config/network until the 10s TTL expires.
        fs::write(dir.join("sys/class/net/pon/operstate"), "up\n").unwrap();
        fs::write(dir.join("sys/class/net/pon/statistics/rx_bytes"), "50000\n").unwrap();
        sample_wan_throughput_tick_in(&ring, Some(&dir), 2000, 11);
        {
            let g = ring.lock().unwrap();
            assert!(g.last_dev.is_empty(), "must skip slow-path I/O within 10s TTL");
            assert_eq!(g.cached_peer_count, 0);
        }

        // After 10s TTL expires (t=11001ms), slow path runs and picks up recovered interface!
        sample_wan_throughput_tick_in(&ring, Some(&dir), 11001, 20);
        {
            let g = ring.lock().unwrap();
            assert_eq!(g.last_dev, "pon");
            assert_eq!(g.cached_peer_count, 1);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    trait CopyTwoBytes {
        fn copy_slice_or_assign(&mut self, val: u16);
    }
    impl CopyTwoBytes for [u8] {
        fn copy_slice_or_assign(&mut self, val: u16) {
            self.copy_from_slice(&val.to_be_bytes());
        }
    }

}
