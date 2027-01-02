// SPDX-License-Identifier: GPL-2.0-only
//! Cold-boot Wi-Fi readiness gate (`ferro-ops wifi-boot-gate`).
//!
//! Coordinates with `netifd` (`/lib/netifd/wireless.uc`) and
//! `/etc/hotplug.d/ieee80211/11-wifi-up-oneshot` so Wi-Fi beacons stay silent
//! during early cold boot until BOTH system init (`S95done` -> `S99ferro-wifi-gate`)
//! and WAN connectivity (IPv4/IPv6 default route) are ready, while guaranteeing
//! 100% fail-safe release on timeout or when no routed WAN is configured.
//!
//! Strict one-shot semantics: once `/var/run/ferro-wifi-boot-ready` is written,
//! all subsequent `wifi reload`, Web UI save/apply, and hotplug events pass
//! through with zero delay and zero interception.

use std::fs;
use std::io;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use ferro_common::atomic_io;
use ferro_common::locks::{self, FERRO_WIFI_BOOT_GATE_LOCK};
use ferro_common::uci::UciPackage;
use ferro_sys::json::JsonWriter;

use crate::resolve_root;

pub const READY_FILE: &str = "/var/run/ferro-wifi-boot-ready";
pub const BOOT_DONE_FILE: &str = "/var/run/ferro-boot-done";
pub const FAILSAFE_FILE: &str = "/tmp/.failsafe";
pub const FERROOS_UCI: &str = "/etc/config/ferroos";
pub const NETWORK_UCI: &str = "/etc/config/network";
pub const WIRELESS_UCI: &str = "/etc/config/wireless";

pub const DEFAULT_ENABLED: bool = true;
pub const DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const MIN_TIMEOUT_SECS: u64 = 5;
pub const MAX_TIMEOUT_SECS: u64 = 180;
pub const DEFAULT_UPTIME_MARGIN_SECS: u64 = 45;
pub const MIN_MAX_BOOT_SECS: u64 = 15;
pub const MAX_MAX_BOOT_SECS: u64 = 240;
pub const DEFAULT_POLL_MS: u64 = 1_000;

/// Parsed configuration from `/etc/config/ferroos` (`config wifi_boot_gate`).
/// Missing file or missing section defaults to enabled (keep-config upgrade safe).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateConfig {
    pub enabled: bool,
    pub timeout_secs: u64,
    pub max_boot_secs: u64,
}

impl Default for GateConfig {
    fn default() -> Self {
        let timeout_secs = DEFAULT_TIMEOUT_SECS;
        Self {
            enabled: DEFAULT_ENABLED,
            timeout_secs,
            max_boot_secs: (timeout_secs + DEFAULT_UPTIME_MARGIN_SECS)
                .clamp(45, MAX_MAX_BOOT_SECS),
        }
    }
}

/// Runtime system/ubus abstraction for deterministic offline unit testing.
pub trait GateOps {
    fn sleep(&self, dur: Duration);
    fn now_mono_ms(&self) -> u64;
    /// Returns `Some(true)` if `ubus call network.wireless status` succeeded with `{}` (empty),
    /// `Some(false)` if one or more devices are registered, or `None` if ubus is unavailable.
    fn wireless_status_empty(&self) -> Option<bool>;
    fn trigger_wireless_retry(&self) -> bool;
    fn trigger_network_reload(&self) -> bool;
    fn log_notice(&self, msg: &str);
}

#[derive(Debug)]
pub struct RealGateOps {
    start: Instant,
}

impl Default for RealGateOps {
    fn default() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl GateOps for RealGateOps {
    fn sleep(&self, dur: Duration) {
        thread::sleep(dur);
    }

    fn now_mono_ms(&self) -> u64 {
        self.start.elapsed().as_millis().min(u64::MAX as u128) as u64
    }

    fn wireless_status_empty(&self) -> Option<bool> {
        let out = Command::new("ubus")
            .args(["-t", "3", "call", "network.wireless", "status"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let compact: String = String::from_utf8_lossy(&out.stdout)
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        Some(compact.is_empty() || compact == "{}")
    }

    fn trigger_wireless_retry(&self) -> bool {
        Command::new("ubus")
            .args(["-t", "5", "call", "network.wireless", "retry"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn trigger_network_reload(&self) -> bool {
        Command::new("ubus")
            .args(["-t", "5", "call", "network", "reload"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn log_notice(&self, msg: &str) {
        let _ = Command::new("logger")
            .args(["-t", "ferro-wifi-gate", "-p", "daemon.notice", msg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn parse_uci_bool(val: Option<&str>, default: bool) -> bool {
    let Some(raw) = val else {
        return default;
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => default,
    }
}

pub fn parse_gate_config(ferroos_uci: &str) -> GateConfig {
    let pkg = UciPackage::parse(ferroos_uci);
    let sec = pkg
        .section_by_name("wifi_boot_gate")
        .or_else(|| pkg.sections_of_type("wifi_boot_gate").into_iter().next());

    let Some(sec) = sec else {
        return GateConfig::default();
    };

    let enabled = parse_uci_bool(sec.get("enabled"), DEFAULT_ENABLED);
    let timeout_secs = sec
        .get("timeout")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.clamp(MIN_TIMEOUT_SECS, MAX_TIMEOUT_SECS))
        .unwrap_or(DEFAULT_TIMEOUT_SECS);
    let max_boot_secs = sec
        .get("max_boot_sec")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.clamp(MIN_MAX_BOOT_SECS, MAX_MAX_BOOT_SECS))
        .unwrap_or_else(|| {
            (timeout_secs + DEFAULT_UPTIME_MARGIN_SECS).clamp(45, MAX_MAX_BOOT_SECS)
        });

    GateConfig {
        enabled,
        timeout_secs,
        max_boot_secs,
    }
}

pub fn load_gate_config(root: &Path) -> GateConfig {
    let path = resolve_root(root, FERROOS_UCI);
    match fs::read_to_string(&path) {
        Ok(raw) => parse_gate_config(&raw),
        Err(_) => GateConfig::default(),
    }
}

/// Parse Linux `/proc/uptime` integer seconds (first whitespace-separated token).
pub fn parse_uptime_secs(raw: &str) -> Option<u64> {
    let tok = raw.split_whitespace().next()?;
    let int_part = tok.split('.').next()?;
    int_part.parse::<u64>().ok()
}

pub fn read_uptime_secs(root: &Path) -> Option<u64> {
    let raw = fs::read_to_string(resolve_root(root, "/proc/uptime")).ok()?;
    parse_uptime_secs(&raw)
}

/// Parse Linux `/proc/net/route` for an active (`RTF_UP`, non-`RTF_REJECT`) IPv4 default route
/// on a non-loopback, non-XFRM interface (handles PPPoE point-to-point routes with 0 gateway too).
pub fn has_ipv4_default_route(proc_net_route: &str) -> bool {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT: u32 = 0x0200;
    for line in proc_net_route.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        let dest = cols[1];
        let flags = u32::from_str_radix(cols[3], 16).unwrap_or(0);
        let mask = cols[7];
        if iface != "lo"
            && !iface.starts_with("xfrm")
            && dest == "00000000"
            && mask == "00000000"
            && (flags & RTF_UP) != 0
            && (flags & RTF_REJECT) == 0
        {
            return true;
        }
    }
    false
}

/// Parse Linux `/proc/net/ipv6_route` for an active (`RTF_UP`, non-`RTF_REJECT`) IPv6 default
/// route (both standard `::/0` and OpenWrt source-specific `default from <prefix>` routes)
/// on a non-loopback, non-XFRM interface.
pub fn has_ipv6_default_route(proc_net_ipv6_route: &str) -> bool {
    const RTF_UP: u32 = 0x0001;
    const RTF_REJECT_V4: u32 = 0x0200;
    const RTF_REJECT_V6: u32 = 0x0020_0000;
    for line in proc_net_ipv6_route.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let prefix_len = cols[1];
        let flags = u32::from_str_radix(cols[8], 16).unwrap_or(0);
        let dev = cols[9];
        if dev != "lo"
            && !dev.starts_with("xfrm")
            && dest == "00000000000000000000000000000000"
            && prefix_len == "00"
            && (flags & RTF_UP) != 0
            && (flags & RTF_REJECT_V6) == 0
            && (flags & RTF_REJECT_V4) == 0
        {
            return true;
        }
    }
    false
}

pub fn has_default_route(root: &Path) -> bool {
    if let Ok(v4) = fs::read_to_string(resolve_root(root, "/proc/net/route")) {
        if has_ipv4_default_route(&v4) {
            return true;
        }
    }
    if let Ok(v6) = fs::read_to_string(resolve_root(root, "/proc/net/ipv6_route")) {
        if has_ipv6_default_route(&v6) {
            return true;
        }
    }
    false
}

/// Return true if `/etc/config/network` defines at least one enabled routed uplink interface
/// expected to install a default route (PPPoE/DHCP/DHCPv6/DS-Lite/static-with-gateway WAN,
/// or DHCP/gateway side-router LAN). Returns false in pure bridge mode and fresh factory installs.
pub fn has_routed_wan_config(network_uci: &str) -> bool {
    let pkg = UciPackage::parse(network_uci);
    for sec in pkg.sections_of_type("interface") {
        if parse_uci_bool(sec.get("disabled"), false) {
            continue;
        }
        if !parse_uci_bool(sec.get("auto"), true) {
            continue;
        }
        if !parse_uci_bool(sec.get("defaultroute"), true) {
            continue;
        }

        let name = sec.name().unwrap_or("").trim().to_ascii_lowercase();
        let proto = sec.get("proto").unwrap_or("").trim().to_ascii_lowercase();
        if proto.is_empty() || proto == "none" || proto == "unmanaged" {
            continue;
        }

        let has_gw = sec.get("gateway").is_some_and(|v| !v.trim().is_empty())
            || sec.get("ip6gw").is_some_and(|v| !v.trim().is_empty());

        if name == "loopback" {
            continue;
        }
        if name == "lan" {
            if matches!(proto.as_str(), "dhcp" | "dhcpv6") || (proto == "static" && has_gw) {
                return true;
            }
            continue;
        }
        if matches!(
            name.as_str(),
            "lan6" | "guest" | "iot" | "zx201_conduit" | "wan_bridge" | "docker" | "docker0"
        ) || name.starts_with("lan_")
            || name.starts_with("zte_iptv")
            || name.starts_with("iptv")
            || name.starts_with("fttr")
            || name.starts_with("miniolt")
        {
            continue;
        }

        if matches!(
            proto.as_str(),
            "pppoe"
                | "dhcp"
                | "dhcpv6"
                | "dslite"
                | "map"
                | "464xlat"
                | "6in4"
                | "6rd"
                | "6to4"
                | "ppp"
                | "pptp"
                | "l2tp"
                | "qmi"
                | "mbim"
                | "ncm"
                | "modemmanager"
                | "3g"
                | "wwan"
        ) || (proto == "static" && has_gw)
        {
            return true;
        }
    }
    false
}

pub fn has_routed_wan(root: &Path) -> bool {
    let path = resolve_root(root, NETWORK_UCI);
    match fs::read_to_string(&path) {
        Ok(raw) => has_routed_wan_config(&raw),
        Err(_) => false,
    }
}

pub fn has_wireless_configured(root: &Path) -> bool {
    let path = resolve_root(root, WIRELESS_UCI);
    if let Ok(raw) = fs::read_to_string(&path) {
        if !UciPackage::parse(&raw)
            .sections_of_type("wifi-device")
            .is_empty()
        {
            return true;
        }
    }
    false
}

pub fn has_wireless_hardware_or_config(root: &Path) -> bool {
    if has_wireless_configured(root) {
        return true;
    }
    let ieee = resolve_root(root, "/sys/class/ieee80211");
    fs::read_dir(&ieee)
        .ok()
        .and_then(|mut it| it.next())
        .is_some()
}

pub fn is_ram_rescue(root: &Path) -> bool {
    if resolve_root(root, "/proc/device-tree/chosen/linux,initrd-start").exists() {
        return true;
    }
    let Ok(mounts) = fs::read_to_string(resolve_root(root, "/proc/mounts")) else {
        return false;
    };
    mounts.lines().any(|line| {
        let mut cols = line.split_whitespace();
        let dev = cols.next();
        let mp = cols.next();
        let fstype = cols.next();
        mp == Some("/")
            && ((dev == Some("rootfs") && fstype == Some("rootfs"))
                || (dev == Some("tmpfs") && fstype == Some("tmpfs")))
    })
}

/// Pure read-only hold check used by `11-wifi-up-oneshot` and `status`.
/// Never holds if already ready, disabled, in failsafe mode, unreadable uptime, or past ceiling.
pub fn is_holding(root: &Path) -> bool {
    if resolve_root(root, READY_FILE).exists() {
        return false;
    }
    if resolve_root(root, FAILSAFE_FILE).exists() {
        return false;
    }
    let cfg = load_gate_config(root);
    if !cfg.enabled {
        return false;
    }
    let Some(up) = read_uptime_secs(root) else {
        return false;
    };
    up < cfg.max_boot_secs
}

fn read_ready_reason(root: &Path) -> String {
    let Ok(raw) = fs::read_to_string(resolve_root(root, READY_FILE)) else {
        return String::new();
    };
    for line in raw.lines() {
        if let Some(rest) = line.strip_prefix("reason=") {
            return rest.trim().to_string();
        }
    }
    String::new()
}

fn sanitize_reason(reason: &str) -> String {
    let cleaned: String = reason
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
        .take(48)
        .collect();
    if cleaned.is_empty() {
        "manual".to_string()
    } else {
        cleaned
    }
}

/// Atomically mark `/var/run/ferro-wifi-boot-ready` and trigger wireless bring-up once.
/// Returns `Ok(true)` when this call performed the transition, `Ok(false)` if already ready.
pub fn release_once(root: &Path, reason: &str, ops: &dyn GateOps) -> io::Result<bool> {
    let ready_path = resolve_root(root, READY_FILE);
    if ready_path.exists() {
        return Ok(false);
    }

    let _lock = locks::acquire_under(root, FERRO_WIFI_BOOT_GATE_LOCK)?;
    if ready_path.exists() {
        return Ok(false);
    }

    let clean_reason = sanitize_reason(reason);
    let up = read_uptime_secs(root).unwrap_or(0);
    let body = format!("reason={clean_reason}\nuptime={up}\n");
    atomic_io::write_atomic_str(&ready_path, &body, 0o644)?;

    ops.log_notice(&format!(
        "released Wi-Fi boot gate (reason={clean_reason}, uptime={up}s)"
    ));

    if has_wireless_configured(root) {
        let need_reload = ops.wireless_status_empty() == Some(true);
        if need_reload {
            let _ = ops.trigger_network_reload();
        } else if !ops.trigger_wireless_retry() {
            ops.sleep(Duration::from_millis(250));
            if !ops.trigger_wireless_retry() {
                let _ = ops.trigger_network_reload();
            }
        }
    }

    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchOutcome {
    AlreadyReady,
    RamRescue,
    Released(&'static str),
}

pub fn run_watch(
    root: &Path,
    ops: &dyn GateOps,
    poll_ms: u64,
    timeout_override_ms: Option<u64>,
) -> io::Result<WatchOutcome> {
    if is_ram_rescue(root) {
        return Ok(WatchOutcome::RamRescue);
    }

    let ready_path = resolve_root(root, READY_FILE);
    if ready_path.exists() {
        return Ok(WatchOutcome::AlreadyReady);
    }

    let boot_done_path = resolve_root(root, BOOT_DONE_FILE);
    let up0 = read_uptime_secs(root).unwrap_or(0);
    let _ = atomic_io::write_atomic_str(&boot_done_path, &format!("uptime={up0}\n"), 0o644);

    let cfg = load_gate_config(root);
    if !cfg.enabled {
        let _ = release_once(root, "disabled", ops)?;
        return Ok(WatchOutcome::Released("disabled"));
    }
    if resolve_root(root, FAILSAFE_FILE).exists() {
        let _ = release_once(root, "failsafe", ops)?;
        return Ok(WatchOutcome::Released("failsafe"));
    }
    if !has_wireless_hardware_or_config(root) {
        let _ = release_once(root, "no_wireless", ops)?;
        return Ok(WatchOutcome::Released("no_wireless"));
    }

    let wait_budget_ms = timeout_override_ms.unwrap_or(cfg.timeout_secs.saturating_mul(1_000));
    let start_ms = ops.now_mono_ms();
    let step = Duration::from_millis(poll_ms.clamp(10, 5_000));

    loop {
        if ready_path.exists() {
            return Ok(WatchOutcome::AlreadyReady);
        }
        if has_default_route(root) {
            let _ = release_once(root, "wan_ready", ops)?;
            return Ok(WatchOutcome::Released("wan_ready"));
        }
        if !has_routed_wan(root) {
            let _ = release_once(root, "no_routed_wan", ops)?;
            return Ok(WatchOutcome::Released("no_routed_wan"));
        }
        let elapsed_ms = ops.now_mono_ms().saturating_sub(start_ms);
        if elapsed_ms >= wait_budget_ms {
            let _ = release_once(root, "timeout", ops)?;
            return Ok(WatchOutcome::Released("timeout"));
        }
        if read_uptime_secs(root).is_some_and(|u| u >= cfg.max_boot_secs) {
            let _ = release_once(root, "max_boot_timeout", ops)?;
            return Ok(WatchOutcome::Released("max_boot_timeout"));
        }
        ops.sleep(step);
    }
}

/// Fast-path probe invoked by `/etc/hotplug.d/iface/97-ferro-wifi-gate`.
/// Releases only after `BOOT_DONE_FILE` exists AND default route is present (or disabled/failsafe).
pub fn run_probe(root: &Path, reason: &str, ops: &dyn GateOps) -> io::Result<bool> {
    if resolve_root(root, READY_FILE).exists() {
        return Ok(false);
    }
    if !resolve_root(root, BOOT_DONE_FILE).exists() {
        return Ok(false);
    }
    let cfg = load_gate_config(root);
    if !cfg.enabled {
        return release_once(root, "disabled", ops);
    }
    if resolve_root(root, FAILSAFE_FILE).exists() {
        return release_once(root, "failsafe", ops);
    }
    if has_default_route(root) {
        return release_once(root, reason, ops);
    }
    Ok(false)
}

pub fn render_status_json(root: &Path) -> String {
    let cfg = load_gate_config(root);
    let ready = resolve_root(root, READY_FILE).exists();
    let boot_done = resolve_root(root, BOOT_DONE_FILE).exists();
    let holding = is_holding(root);
    let uptime = read_uptime_secs(root).unwrap_or(0);
    let default_route = has_default_route(root);
    let routed_wan = has_routed_wan(root);
    let reason = read_ready_reason(root);

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("enabled", cfg.enabled);
    w.kv_bool("ready", ready);
    w.kv_bool("boot_done", boot_done);
    w.kv_bool("holding", holding);
    w.kv_u64("timeout", cfg.timeout_secs);
    w.kv_u64("max_boot_sec", cfg.max_boot_secs);
    w.kv_u64("uptime_sec", uptime);
    w.kv_bool("has_default_route", default_route);
    w.kv_bool("has_routed_wan", routed_wan);
    w.kv_str("reason", &reason);
    w.end_obj();
    w.into_string()
}

fn usage() -> &'static str {
    "Usage: ferro-ops wifi-boot-gate <watch|probe|release|is-holding|status> [options]\n\
\n\
Options:\n\
  --root <dir>          Alternate sysroot for offline testing\n\
  --reason <tag>        Release reason label (for probe/release)\n\
  --poll-ms <ms>        Watch poll interval in milliseconds (default: 1000)\n\
  --timeout-ms <ms>     Override wait timeout in ms (only with non-root --root)\n"
}

pub fn run_cli(args: &[String]) -> i32 {
    let Some(subcmd) = args.first().map(String::as_str) else {
        eprint!("{}", usage());
        return 2;
    };
    if matches!(subcmd, "-h" | "--help" | "help") {
        print!("{}", usage());
        return 0;
    }

    let mut root = std::path::PathBuf::from("/");
    let mut reason = String::from("wan_ready");
    let mut poll_ms = DEFAULT_POLL_MS;
    let mut timeout_override_ms: Option<u64> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("wifi-boot-gate: --root requires a path");
                    return 2;
                };
                root = std::path::PathBuf::from(v);
            }
            "--reason" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    eprintln!("wifi-boot-gate: --reason requires a value");
                    return 2;
                };
                reason = v.clone();
            }
            "--poll-ms" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("wifi-boot-gate: --poll-ms requires an integer");
                    return 2;
                };
                poll_ms = v;
            }
            "--timeout-ms" => {
                i += 1;
                let Some(v) = args.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                    eprintln!("wifi-boot-gate: --timeout-ms requires an integer");
                    return 2;
                };
                timeout_override_ms = Some(v);
            }
            other => {
                eprintln!("wifi-boot-gate: unknown option '{other}'\n{}", usage());
                return 2;
            }
        }
        i += 1;
    }

    // Never allow --timeout-ms override on live `/` root.
    if root == Path::new("/") {
        timeout_override_ms = None;
    }

    let ops = RealGateOps::default();
    match subcmd {
        "watch" => match run_watch(&root, &ops, poll_ms, timeout_override_ms) {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("wifi-boot-gate watch failed: {e}");
                1
            }
        },
        "probe" => match run_probe(&root, &reason, &ops) {
            Ok(_) => 0,
            Err(e) => {
                eprintln!("wifi-boot-gate probe failed: {e}");
                1
            }
        },
        "release" => {
            let tag = if reason == "wan_ready" {
                "manual"
            } else {
                reason.as_str()
            };
            match release_once(&root, tag, &ops) {
                Ok(_) => 0,
                Err(e) => {
                    eprintln!("wifi-boot-gate release failed: {e}");
                    1
                }
            }
        }
        "is-holding" => {
            if is_holding(&root) {
                0
            } else {
                1
            }
        }
        "status" => {
            println!("{}", render_status_json(&root));
            0
        }
        other => {
            eprintln!("wifi-boot-gate: unknown subcommand '{other}'\n{}", usage());
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-wifi-gate-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        for sub in ["etc/config", "proc/net", "var/run", "var/lock", "tmp"] {
            fs::create_dir_all(dir.join(sub)).unwrap();
        }
        dir
    }

    fn write_rel(root: &Path, rel: &str, body: &str) {
        let p = resolve_root(root, rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }

    const SAMPLE_WIRELESS: &str = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
";

    const PPPOE_NETWORK: &str = "\
config interface 'loopback'
\toption proto 'static'

config interface 'lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption proto 'pppoe'
\toption device 'pon'
";

    const BRIDGE_NETWORK: &str = "\
config interface 'loopback'
\toption proto 'static'

config interface 'lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption proto 'pppoe'
\toption disabled '1'
\toption auto '0'

config interface 'wan_bridge'
\toption proto 'none'
";

    const V4_ROUTE_UP: &str = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
pppoe-wan\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0
br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

    const V4_ROUTE_NONE: &str = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
br-lan\t000AA8C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";

    const V6_ROUTE_UP: &str = "\
00000000000000000000000000000000 00 240e0000000000000000000000000000 3c fe800000000000000000000000000001 00000200 00000001 00000000 00050003 pppoe-wan
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
";

    const V6_ROUTE_REJECT_AND_XFRM_ONLY: &str = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 xfrm0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
";

    struct FakeOps {
        now_ms: Cell<u64>,
        ticks: Cell<u64>,
        status_empty: Option<bool>,
        retry_ok: bool,
        retries: Cell<u32>,
        reloads: Cell<u32>,
        logs: RefCell<Vec<String>>,
        on_tick: Option<Box<dyn Fn(u64)>>,
    }

    impl FakeOps {
        fn new() -> Self {
            Self {
                now_ms: Cell::new(0),
                ticks: Cell::new(0),
                status_empty: Some(false),
                retry_ok: true,
                retries: Cell::new(0),
                reloads: Cell::new(0),
                logs: RefCell::new(Vec::new()),
                on_tick: None,
            }
        }
    }

    impl GateOps for FakeOps {
        fn sleep(&self, dur: Duration) {
            let next_ms = self.now_ms.get().saturating_add(dur.as_millis() as u64);
            self.now_ms.set(next_ms);
            let t = self.ticks.get() + 1;
            self.ticks.set(t);
            if let Some(ref cb) = self.on_tick {
                cb(t);
            }
        }

        fn now_mono_ms(&self) -> u64 {
            self.now_ms.get()
        }

        fn wireless_status_empty(&self) -> Option<bool> {
            self.status_empty
        }

        fn trigger_wireless_retry(&self) -> bool {
            self.retries.set(self.retries.get() + 1);
            self.retry_ok
        }

        fn trigger_network_reload(&self) -> bool {
            self.reloads.set(self.reloads.get() + 1);
            true
        }

        fn log_notice(&self, msg: &str) {
            self.logs.borrow_mut().push(msg.to_string());
        }
    }

    #[test]
    fn keep_config_missing_section_defaults_to_enabled() {
        let legacy = "config migration 'migration'\n\toption schema_version '14'\n";
        let cfg = parse_gate_config(legacy);
        assert!(cfg.enabled);
        assert_eq!(cfg.timeout_secs, 30);
        assert_eq!(cfg.max_boot_secs, 75);

        let disabled = "\
config wifi_boot_gate 'wifi_boot_gate'
\toption enabled '0'
\toption timeout '15'
";
        let cfg_off = parse_gate_config(disabled);
        assert!(!cfg_off.enabled);
        assert_eq!(cfg_off.timeout_secs, 15);
        assert_eq!(cfg_off.max_boot_secs, 60);

        // Out-of-bounds values are safely clamped so typos can never brick Wi-Fi.
        let extreme = "\
config wifi_boot_gate 'wifi_boot_gate'
\toption enabled '1'
\toption timeout '99999'
\toption max_boot_sec '99999'
";
        let cfg_clamped = parse_gate_config(extreme);
        assert_eq!(cfg_clamped.timeout_secs, MAX_TIMEOUT_SECS);
        assert_eq!(cfg_clamped.max_boot_secs, MAX_MAX_BOOT_SECS);
    }

    #[test]
    fn route_and_routed_wan_detection_handles_all_topologies() {
        assert!(has_ipv4_default_route(V4_ROUTE_UP));
        assert!(!has_ipv4_default_route(V4_ROUTE_NONE));
        assert!(!has_ipv4_default_route(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
             xfrm0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n\
             eth0\t00000000\t00000000\t0201\t0\t0\t0\t00000000\n"
        ));

        assert!(has_ipv6_default_route(V6_ROUTE_UP));
        assert!(!has_ipv6_default_route(V6_ROUTE_REJECT_AND_XFRM_ONLY));

        assert!(has_routed_wan_config(PPPOE_NETWORK));
        assert!(!has_routed_wan_config(BRIDGE_NETWORK));
        assert!(has_routed_wan_config(
            "config interface 'lan'\n\toption proto 'static'\n\toption gateway '192.168.1.1'\n"
        ));
        assert!(has_routed_wan_config(
            "config interface 'lan'\n\toption proto 'dhcp'\n"
        ));
        assert!(!has_routed_wan_config(
            "config interface 'lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\
             config interface 'zte_iptv'\n\toption proto 'dhcp'\n\
             config interface 'wan2'\n\toption proto 'dhcp'\n\toption defaultroute '0'\n"
        ));
    }

    #[test]
    fn watch_releases_early_when_wan_default_route_appears() {
        let root = temp_root("wan-early");
        write_rel(&root, WIRELESS_UCI, SAMPLE_WIRELESS);
        write_rel(&root, NETWORK_UCI, PPPOE_NETWORK);
        write_rel(&root, "/proc/uptime", "35.42 60.00\n");
        write_rel(&root, "/proc/net/route", V4_ROUTE_NONE);

        let root_clone = root.clone();
        let mut ops = FakeOps::new();
        ops.on_tick = Some(Box::new(move |tick| {
            if tick == 3 {
                write_rel(&root_clone, "/proc/uptime", "38.42 66.00\n");
                write_rel(&root_clone, "/proc/net/route", V4_ROUTE_UP);
            }
        }));

        assert!(is_holding(&root));
        let out = run_watch(&root, &ops, 1_000, None).unwrap();
        assert_eq!(out, WatchOutcome::Released("wan_ready"));
        assert_eq!(ops.ticks.get(), 3);
        assert_eq!(ops.retries.get(), 1);
        assert_eq!(ops.reloads.get(), 0);
        assert!(!is_holding(&root));
        assert!(resolve_root(&root, READY_FILE).exists());
        assert_eq!(read_ready_reason(&root), "wan_ready");

        // Second watch or probe is strictly a zero-action no-op.
        assert_eq!(
            run_watch(&root, &ops, 1_000, None).unwrap(),
            WatchOutcome::AlreadyReady
        );
        assert!(!run_probe(&root, "iface_wan", &ops).unwrap());
        assert_eq!(ops.retries.get(), 1);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn watch_releases_on_offline_timeout_failsafe() {
        let root = temp_root("offline-timeout");
        write_rel(&root, WIRELESS_UCI, SAMPLE_WIRELESS);
        write_rel(&root, NETWORK_UCI, PPPOE_NETWORK);
        write_rel(
            &root,
            FERROOS_UCI,
            "config wifi_boot_gate 'wifi_boot_gate'\n\toption enabled '1'\n\toption timeout '5'\n",
        );
        write_rel(&root, "/proc/uptime", "30.00 50.00\n");
        write_rel(&root, "/proc/net/route", V4_ROUTE_NONE);

        let ops = FakeOps::new();
        let out = run_watch(&root, &ops, 1_000, None).unwrap();
        assert_eq!(out, WatchOutcome::Released("timeout"));
        assert_eq!(ops.ticks.get(), 5);
        assert_eq!(ops.retries.get(), 1);
        assert!(!is_holding(&root));
        assert_eq!(read_ready_reason(&root), "timeout");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn watch_releases_immediately_in_bridge_or_factory_mode_without_routed_wan() {
        let root = temp_root("bridge-no-wan");
        write_rel(&root, WIRELESS_UCI, SAMPLE_WIRELESS);
        write_rel(&root, NETWORK_UCI, BRIDGE_NETWORK);
        write_rel(&root, "/proc/uptime", "32.00 55.00\n");
        write_rel(&root, "/proc/net/route", V4_ROUTE_NONE);

        let ops = FakeOps::new();
        let out = run_watch(&root, &ops, 1_000, None).unwrap();
        assert_eq!(out, WatchOutcome::Released("no_routed_wan"));
        assert_eq!(ops.ticks.get(), 0);
        assert_eq!(ops.retries.get(), 1);
        assert!(!is_holding(&root));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_waits_for_boot_done_then_releases_on_wan_up() {
        let root = temp_root("probe-order");
        write_rel(&root, WIRELESS_UCI, SAMPLE_WIRELESS);
        write_rel(&root, NETWORK_UCI, PPPOE_NETWORK);
        write_rel(&root, "/proc/uptime", "25.00 40.00\n");
        write_rel(&root, "/proc/net/route", V4_ROUTE_UP);

        let ops = FakeOps::new();
        // WAN up before S99 boot-done MUST NOT release prematurely.
        assert!(!run_probe(&root, "iface_wan", &ops).unwrap());
        assert!(is_holding(&root));
        assert_eq!(ops.retries.get(), 0);

        // Once boot-done marker exists, hotplug probe releases immediately.
        write_rel(&root, BOOT_DONE_FILE, "uptime=35\n");
        assert!(run_probe(&root, "iface_wan", &ops).unwrap());
        assert!(!is_holding(&root));
        assert_eq!(ops.retries.get(), 1);
        assert_eq!(read_ready_reason(&root), "iface_wan");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn empty_netifd_wireless_status_escalates_to_network_reload() {
        let root = temp_root("empty-status");
        write_rel(&root, WIRELESS_UCI, SAMPLE_WIRELESS);
        write_rel(&root, "/proc/uptime", "40.00 70.00\n");

        let mut ops = FakeOps::new();
        ops.status_empty = Some(true);
        assert!(release_once(&root, "wan_ready", &ops).unwrap());
        assert_eq!(ops.reloads.get(), 1);
        assert_eq!(ops.retries.get(), 0);
        let _ = fs::remove_dir_all(&root);
    }
}
