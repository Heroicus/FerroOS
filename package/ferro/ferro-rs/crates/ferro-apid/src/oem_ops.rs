// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 5 control-plane operations for `ferro-apid`:
//! - `GET/POST /api/traffic/iface-limits`: Per-SSID & per-LAN-port rate limiting
//!   persisted in `/etc/config/ferro_iface_limits` and enforced via safe `tc`
//!   (egress root `handle 7f00:` `tbf` + ingress `clsact` `pref 49150` `matchall police`).
//! - `GET/POST /api/system/scheduled-reboot`: Single managed `# ferro-scheduled-reboot`
//!   entry in `/etc/crontabs/root`, strictly preserving all other user cron lines.
//! - `GET/POST /api/system/web-port`: Class A 90s auto-rollback web management port
//!   update backed by `/etc/config/uhttpd` + `init.d/ferro-apid` + deferred handoff.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use ferro_common::tx::ReloadHook;
use ferro_common::uci::{validate_uci_strict, UciPackage};
use ferro_sys::json::JsonWriter;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, parse_uci_file, write_board_header, UciSection,
};
use crate::domains_ops::shared::extract_redirect_host;
use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::json::{
    extract_json_bool_flex, extract_json_value_raw, find_json_array_body,
    split_json_array_objects,
};
use crate::infra::sys::{
    has_control_chars, is_live_openwrt_sysroot, read_sys_str, spawn_detached_shell_cmd,
};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, TxBundle, TxCommitResult, TxError, TxFileChange,
};
use crate::infra::tx_schema::validate_system_access_bundle;
use crate::infra::uci::{format_uci_value, UciDoc, UciDocSection};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const IFACE_LIMITS_CFG_PATH: &str = "/etc/config/ferro_iface_limits";
pub const IFACE_LIMITS_PKG: &str = "ferro_iface_limits";
pub const MAX_IFACE_LIMIT_MBPS: u64 = 2500;
pub const TC_EGRESS_HANDLE: &str = "7f00:";
pub const TC_INGRESS_PREF: &str = "49150";
pub const TC_INGRESS_HANDLE: &str = "0x7f01";
pub(crate) static CRON_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
pub const SCHEDULED_REBOOT_TAG: &str = "# ferro-scheduled-reboot";
pub const WEB_PORT_TX_TIMEOUT_SECS: u64 = 90;

/// Reserved non-web system service ports that must never be bound by HTTP/HTTPS Web UI.
const RESERVED_NON_WEB_PORTS: &[u16] = &[
    22,    // SSH / Dropbear
    53,    // DNS / dnsmasq
    67,    // DHCP server
    68,    // DHCP client
    123,   // NTP
    139,   // NetBIOS / SMB
    445,   // SMB / ksmbd
    500,   // IKE / IPsec
    514,   // Syslog
    1900,  // UPnP SSDP
    3033,  // DDNSTO local daemon
    4500,  // IPsec NAT-T
    5353,  // mDNS
    7681,  // ttyd web terminal
    51820, // WireGuard default
];

// ============================================================================
// 1. Per-SSID & Per-LAN-Port Rate Limiting (`/api/traffic/iface-limits`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfaceLimitEntry {
    pub kind: String,
    pub ifname: String,
    pub label: String,
    pub enabled: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DiscoveredIface {
    kind: String,
    ifname: String,
    label: String,
    band: String,
    ssid: String,
    operstate: String,
    speed_mbps: Option<u64>,
    present: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcCommandSpec {
    pub args: Vec<String>,
    pub ignore_err: bool,
}

/// Validate a Linux network device name accepted for per-SSID / per-LAN-port rate limiting.
pub fn is_valid_limit_ifname(name: &str) -> bool {
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if name.starts_with('-') || name.starts_with('.') || name.contains("..") {
        return false;
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    is_ssid_ifname(name) || is_lan_port_ifname(name)
}

fn is_ssid_ifname(name: &str) -> bool {
    name.starts_with("phy")
        || name.starts_with("wlan")
        || name.starts_with("zte-mld")
        || name.starts_with("mld")
        || name.starts_with("rai")
        || name.starts_with("rax")
        || name.starts_with("ra0")
        || name.starts_with("ra1")
        || name.starts_with("apcli")
}

fn is_lan_port_ifname(name: &str) -> bool {
    if name.contains('.') {
        return false;
    }
    if let Some(rest) = name.strip_prefix("lan") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    if let Some(rest) = name.strip_prefix("eth") {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

/// Derive a deterministic, strictly valid UCI section identifier from `ifname`.
pub fn uci_section_id_for_ifname(ifname: &str) -> String {
    let mut id = String::with_capacity(ifname.len() + 3);
    for ch in ifname.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            id.push(ch);
        } else {
            id.push('_');
        }
    }
    if id.is_empty() || id.as_bytes()[0].is_ascii_digit() {
        id.insert_str(0, "if_");
    }
    id.truncate(48);
    id
}

/// Safe `tbf` / `police` burst size in KiB across 1..=2500 Mbps and Linux HZ=100..1000.
pub fn calc_tc_burst_kib(mbps: u64) -> u64 {
    mbps.saturating_mul(2).clamp(32, 8192)
}

/// Check whether `tc qdisc show dev <ifname>` output contains our managed `7f00:` root qdisc.
pub fn tc_output_has_managed_egress(stdout: &str) -> bool {
    for line in stdout.lines() {
        let trimmed = line.trim();
        let has_handle = trimmed
            .split_ascii_whitespace()
            .any(|tok| tok == TC_EGRESS_HANDLE);
        let is_root = trimmed
            .split_ascii_whitespace()
            .any(|tok| tok == "root");
        if has_handle && is_root {
            return true;
        }
    }
    false
}

/// Plan deterministic, non-destructive `tc` commands for one interface entry.
///
/// Direction semantics on router LAN/AP interfaces (`lan*`, `phy*-ap*`, `zte-mld0`):
/// - `down_mbps` (client download) = interface **egress** (`root handle 7f00: tbf ...`).
/// - `up_mbps` (client upload) = interface **ingress** (`clsact` + `ingress pref 49150 matchall police ... drop`).
///
/// When disabled or 0 Mbps, removes ONLY our own `7f00:` root qdisc (if `has_our_egress_qdisc`)
/// and ONLY our own `ingress pref 49150` filter — never disturbing foreign qdiscs or filters.
pub fn plan_tc_commands(entry: &IfaceLimitEntry, has_our_egress_qdisc: bool) -> Vec<TcCommandSpec> {
    let mut cmds = Vec::new();
    let ifn = entry.ifname.as_str();

    // 1. Egress (client download limit)
    if entry.enabled && entry.down_mbps > 0 {
        let burst = calc_tc_burst_kib(entry.down_mbps);
        cmds.push(TcCommandSpec {
            args: vec![
                "qdisc".into(),
                "replace".into(),
                "dev".into(),
                ifn.into(),
                "root".into(),
                "handle".into(),
                TC_EGRESS_HANDLE.into(),
                "tbf".into(),
                "rate".into(),
                format!("{}mbit", entry.down_mbps),
                "burst".into(),
                format!("{burst}k"),
                "latency".into(),
                "50ms".into(),
            ],
            ignore_err: false,
        });
    } else if has_our_egress_qdisc {
        cmds.push(TcCommandSpec {
            args: vec![
                "qdisc".into(),
                "del".into(),
                "dev".into(),
                ifn.into(),
                "root".into(),
                "handle".into(),
                TC_EGRESS_HANDLE.into(),
            ],
            ignore_err: true,
        });
    }

    // 2. Ingress (client upload limit)
    if entry.enabled && entry.up_mbps > 0 {
        let burst = calc_tc_burst_kib(entry.up_mbps);
        cmds.push(TcCommandSpec {
            args: vec!["qdisc".into(), "add".into(), "dev".into(), ifn.into(), "clsact".into()],
            ignore_err: true,
        });
        cmds.push(TcCommandSpec {
            args: vec![
                "filter".into(),
                "del".into(),
                "dev".into(),
                ifn.into(),
                "ingress".into(),
                "pref".into(),
                TC_INGRESS_PREF.into(),
            ],
            ignore_err: true,
        });
        cmds.push(TcCommandSpec {
            args: vec![
                "filter".into(),
                "replace".into(),
                "dev".into(),
                ifn.into(),
                "ingress".into(),
                "pref".into(),
                TC_INGRESS_PREF.into(),
                "handle".into(),
                TC_INGRESS_HANDLE.into(),
                "protocol".into(),
                "all".into(),
                "matchall".into(),
                "action".into(),
                "police".into(),
                "rate".into(),
                format!("{}mbit", entry.up_mbps),
                "burst".into(),
                format!("{burst}k"),
                "drop".into(),
            ],
            ignore_err: false,
        });
    } else {
        cmds.push(TcCommandSpec {
            args: vec![
                "filter".into(),
                "del".into(),
                "dev".into(),
                ifn.into(),
                "ingress".into(),
                "pref".into(),
                TC_INGRESS_PREF.into(),
            ],
            ignore_err: true,
        });
    }

    cmds
}

fn tc_bin() -> &'static str {
    if Path::new("/sbin/tc").exists() {
        "/sbin/tc"
    } else if Path::new("/usr/sbin/tc").exists() {
        "/usr/sbin/tc"
    } else {
        "tc"
    }
}

fn apply_tc_entry_live(entry: &IfaceLimitEntry) -> Result<(), String> {
    if !is_valid_limit_ifname(&entry.ifname) {
        return Err(format!("invalid interface name '{}'", entry.ifname));
    }
    if !Path::new("/sys/class/net").join(&entry.ifname).exists() {
        // Interface is currently absent (e.g. Wi-Fi restarting); hotplug 95-ferro-iface-limits
        // will enforce persisted UCI rules as soon as the interface appears.
        return Ok(());
    }
    let tc = tc_bin();
    let has_egress = crate::live_hw::run_cmd_capture_timeout(
        tc,
        &["qdisc", "show", "dev", &entry.ifname],
        3_000,
    )
    .map(|(code, out, _)| code == 0 && tc_output_has_managed_egress(&out))
    .unwrap_or(false);

    for cmd in plan_tc_commands(entry, has_egress) {
        let arg_refs: Vec<&str> = cmd.args.iter().map(String::as_str).collect();
        match crate::live_hw::run_cmd_capture_timeout(tc, &arg_refs, 4_000) {
            Ok((0, _, _)) => {}
            Ok((_, _, _)) if cmd.ignore_err => {}
            Ok((code, _, stderr)) => {
                let err = stderr.trim();
                return Err(if err.is_empty() {
                    format!("tc {} exited {code}", cmd.args.join(" "))
                } else {
                    format!("tc {}: {err}", cmd.args.join(" "))
                });
            }
            Err(_) if cmd.ignore_err => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn parse_hostapd_ssid2(raw: &str) -> Option<String> {
    let v = raw.trim();
    if v.is_empty() {
        return None;
    }
    if v.len() >= 2 && v.starts_with('"') && v.ends_with('"') {
        let inner = &v[1..v.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(ch);
            }
        }
        return Some(out);
    }
    if v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit()) {
        let mut bytes = Vec::with_capacity(v.len() / 2);
        for pair in v.as_bytes().chunks_exact(2) {
            let s = std::str::from_utf8(pair).ok()?;
            bytes.push(u8::from_str_radix(s, 16).ok()?);
        }
        return String::from_utf8(bytes).ok();
    }
    None
}

fn discover_hostapd_ssids(sysroot: Option<&Path>) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for dir in ["/var/run", "/tmp/run", "/run"] {
        let p = resolve_in_sysroot(sysroot, dir);
        let Ok(rd) = fs::read_dir(&p) else {
            continue;
        };
        for ent in rd.flatten() {
            let fname = ent.file_name().to_string_lossy().to_string();
            if !fname.starts_with("hostapd") || !fname.ends_with(".conf") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(ent.path()) else {
                continue;
            };
            let mut cur_ifn: Option<String> = None;
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some(v) = t.strip_prefix("interface=").or_else(|| t.strip_prefix("bss=")) {
                    let name = v.trim();
                    cur_ifn = is_valid_limit_ifname(name).then(|| name.to_string());
                } else if let Some(v) = t.strip_prefix("ssid2=") {
                    if let (Some(ref ifn), Some(decoded)) = (&cur_ifn, parse_hostapd_ssid2(v)) {
                        map.entry(ifn.clone()).or_insert(decoded);
                    }
                } else if let Some(v) = t.strip_prefix("ssid=") {
                    if let Some(ref ifn) = cur_ifn {
                        map.entry(ifn.clone()).or_insert_with(|| v.to_string());
                    }
                }
            }
        }
    }
    map
}

fn radio_band_meta(radio_name: &str, band: Option<&str>, fallback_idx: usize) -> (usize, &'static str) {
    if let Some(b) = band {
        match b.to_ascii_lowercase().as_str() {
            "2g" | "2.4g" => return (0, "2.4G"),
            "5g" => return (1, "5G"),
            "6g" => return (2, "6G"),
            _ => {}
        }
    }
    if let Some(rest) = radio_name.strip_prefix("radio") {
        if let Ok(n) = rest.parse::<usize>() {
            return match n {
                0 => (0, "2.4G"),
                1 => (1, "5G"),
                2 => (2, "6G"),
                _ => (n, ""),
            };
        }
    }
    match fallback_idx {
        0 => (0, "2.4G"),
        1 => (1, "5G"),
        2 => (2, "6G"),
        _ => (fallback_idx, ""),
    }
}

fn infer_band_from_ifname(ifname: &str) -> &'static str {
    if ifname.starts_with("zte-mld") || ifname.starts_with("mld") {
        "MLO"
    } else if ifname.starts_with("phy0.0-") || ifname.starts_with("phy0-ap") {
        "2.4G"
    } else if ifname.starts_with("phy0.1-") || ifname.starts_with("phy1-ap") {
        "5G"
    } else if ifname.starts_with("phy0.2-") || ifname.starts_with("phy2-ap") {
        "6G"
    } else {
        ""
    }
}

fn read_netdev_state(sysroot: Option<&Path>, ifname: &str) -> (bool, String, Option<u64>) {
    let dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{ifname}"));
    if !dir.exists() {
        return (false, "absent".to_string(), None);
    }
    let oper = read_sys_str(&dir.join("operstate")).unwrap_or_else(|| "unknown".to_string());
    let speed = read_sys_str(&dir.join("speed"))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v > 0 && v < 65_535)
        .map(|v| v as u64);
    (true, oper, speed)
}

fn format_lan_port_label(ifname: &str) -> String {
    if let Some(num) = ifname.strip_prefix("lan") {
        format!("LAN {num}")
    } else if let Some(num) = ifname.strip_prefix("eth") {
        format!("ETH {num}")
    } else {
        ifname.to_uppercase()
    }
}

struct LanPortContext {
    net_doc: crate::wan_mode::UciDocument,
    mgmt_br: String,
    has_any_lan_port: bool,
    eth0_in_mgmt_br: bool,
}

impl LanPortContext {
    fn load(sysroot: Option<&Path>) -> Self {
        let net_path = resolve_in_sysroot(sysroot, "/etc/config/network");
        let raw = fs::read_to_string(&net_path).unwrap_or_default();
        let net_doc = crate::wan_mode::UciDocument::parse(&raw);
        let (mgmt_br, _) = crate::domains_net::resolve_mgmt_bridge_info(&net_doc);

        let mut has_any_lan_port = false;
        let mut eth0_in_mgmt_br = false;
        let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
        if let Ok(rd) = fs::read_dir(&net_root) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if let Some(rest) = name.strip_prefix("lan") {
                    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                        has_any_lan_port = true;
                        break;
                    }
                }
            }
        }
        for sec in &net_doc.sections {
            let is_mgmt = (sec.stype == "device"
                && sec.get_option("name") == Some(mgmt_br.as_str()))
                || (sec.stype == "bridge-vlan"
                    && sec.get_option("device") == Some(mgmt_br.as_str()));
            if is_mgmt {
                for p in sec.get_list("ports") {
                    let base = p.split(':').next().unwrap_or("").trim();
                    if base == "eth0" {
                        eth0_in_mgmt_br = true;
                    }
                    if let Some(rest) = base.strip_prefix("lan") {
                        if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                            has_any_lan_port = true;
                        }
                    }
                }
            }
        }
        Self {
            net_doc,
            mgmt_br,
            has_any_lan_port,
            eth0_in_mgmt_br,
        }
    }

    fn is_allowed_lan_port(&self, sysroot: Option<&Path>, port: &str, check_sysfs: bool) -> bool {
        if !is_lan_port_ifname(port) {
            return false;
        }
        if resolve_in_sysroot(sysroot, &format!("/sys/devices/virtual/net/{port}")).exists() {
            return false;
        }
        let sys_net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{port}"));
        if sys_net_dir.exists()
            && (sys_net_dir.join("wireless").exists() || sys_net_dir.join("bridge").exists())
        {
            return false;
        }
        if port == "eth0" {
            if sys_net_dir.join("dsa").exists()
                || self.net_doc.sections.iter().any(|s| {
                    let is_zx = s.name.as_deref().is_some_and(|n| n.contains("zx201"))
                        || s.get_option("name").is_some_and(|n| n.contains("zx201"))
                        || s.get_option("ifname").is_some_and(|n| n.contains("zx201"));
                    is_zx && s.get_option("device") == Some("eth0")
                })
                || (self.has_any_lan_port && !self.eth0_in_mgmt_br)
            {
                return false;
            }
        }
        crate::domains_net::is_wired_lan_port(
            &self.net_doc,
            sysroot,
            &self.mgmt_br,
            port,
            check_sysfs,
        )
    }
}

fn natural_port_sort_key(name: &str) -> (u8, String, u64) {
    if let Some(rest) = name.strip_prefix("lan") {
        if let Ok(n) = rest.parse::<u64>() {
            return (0, "lan".to_string(), n);
        }
    }
    if let Some(rest) = name.strip_prefix("eth") {
        if let Ok(n) = rest.parse::<u64>() {
            return (1, "eth".to_string(), n);
        }
    }
    (2, name.to_string(), 0)
}

/// Discover live & configured wireless AP interfaces (`phy0.0-ap*`, `phy0.1-ap*`, `zte-mld0`, etc.)
/// with their SSID labels from `/etc/config/wireless` + `hostapd-*.conf`, AND physical LAN ports
/// (`lan1`..`lan5` / `eth*`) from `/sys/class/net/` + `/etc/config/network`.
fn discover_limit_ifaces(sysroot: Option<&Path>, board: &BoardCapabilities) -> Vec<DiscoveredIface> {
    let mut out: Vec<DiscoveredIface> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");

    // 1. Wireless AP interfaces from /etc/config/wireless + hostapd-*.conf
    if board.has_wifi {
        let wireless = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
        let radios: Vec<&UciSection> = wireless.iter().filter(|s| s.stype == "wifi-device").collect();
        let ifaces: Vec<&UciSection> = wireless.iter().filter(|s| s.stype == "wifi-iface").collect();
        let runtime_ssids = discover_hostapd_ssids(sysroot);
        let mut per_radio_ord: BTreeMap<String, usize> = BTreeMap::new();

        for (idx, iface) in ifaces.iter().enumerate() {
            if iface.opt("mode").unwrap_or("ap") != "ap" {
                continue;
            }
            let disabled = iface.opt_bool("disabled", false);
            let is_mlo = iface.name == "zte_wifi7_mlo"
                || iface.opt_bool("mlo", false)
                || iface.opt("mld").is_some_and(|s| !s.is_empty())
                || iface.lists.get("device").is_some_and(|l| l.len() > 1);
            let primary_radio = iface
                .opt("device")
                .or_else(|| iface.lists.get("device").and_then(|l| l.first().map(String::as_str)))
                .unwrap_or("radio0");
            let radio_pos = radios
                .iter()
                .position(|r| r.name == primary_radio)
                .unwrap_or(idx);
            let radio_band = radios.get(radio_pos).and_then(|r| r.opt("band"));
            let (band_idx, band_label) = if is_mlo {
                (0, "MLO")
            } else {
                radio_band_meta(primary_radio, radio_band, radio_pos)
            };
            let ap_ord = if !disabled && !is_mlo {
                let e = per_radio_ord.entry(primary_radio.to_string()).or_insert(0);
                let cur = *e;
                *e += 1;
                cur
            } else {
                0
            };

            let uci_ssid = iface.opt("ssid").unwrap_or("").trim().to_string();
            let resolved_ifname = if is_mlo {
                iface
                    .opt("ifname")
                    .or_else(|| iface.opt("mld"))
                    .filter(|s| !s.is_empty())
                    .unwrap_or("zte-mld0")
                    .to_string()
            } else if let Some(explicit) = iface.opt("ifname").filter(|s| !s.is_empty()) {
                explicit.to_string()
            } else {
                // Match runtime hostapd SSID first on same radio/band
                let pfx_single = format!("phy0.{band_idx}-ap");
                let pfx_multi = format!("phy{radio_pos}-ap");
                let pfx_band = format!("phy{band_idx}-ap");
                let from_hostapd = if !uci_ssid.is_empty() {
                    runtime_ssids.iter().find_map(|(ifn, live_ssid)| {
                        if !seen.contains(ifn)
                            && live_ssid == &uci_ssid
                            && (ifn.starts_with(&pfx_single)
                                || ifn.starts_with(&pfx_multi)
                                || ifn.starts_with(&pfx_band))
                        {
                            Some(ifn.clone())
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                if let Some(hit) = from_hostapd {
                    hit
                } else {
                    let cands = [
                        format!("phy0.{band_idx}-ap{ap_ord}"),
                        format!("phy{radio_pos}-ap{ap_ord}"),
                        format!("phy{band_idx}-ap{ap_ord}"),
                    ];
                    cands
                        .iter()
                        .find(|c| !seen.contains(c.as_str()) && net_root.join(c).exists())
                        .cloned()
                        .unwrap_or_else(|| format!("phy0.{band_idx}-ap{ap_ord}"))
                }
            };

            if !is_valid_limit_ifname(&resolved_ifname) || !seen.insert(resolved_ifname.clone()) {
                continue;
            }
            let (present, operstate, speed_mbps) = read_netdev_state(sysroot, &resolved_ifname);
            if disabled && !present {
                continue;
            }
            let ssid = if !uci_ssid.is_empty() {
                uci_ssid
            } else {
                runtime_ssids
                    .get(&resolved_ifname)
                    .cloned()
                    .unwrap_or_default()
            };
            let label = if !ssid.is_empty() {
                ssid.clone()
            } else {
                resolved_ifname.clone()
            };
            out.push(DiscoveredIface {
                kind: "ssid".to_string(),
                ifname: resolved_ifname,
                label,
                band: band_label.to_string(),
                ssid,
                operstate,
                speed_mbps,
                present,
            });
        }

        // Also include any live wireless AP netdev in /sys/class/net not covered by UCI
        if let Ok(rd) = fs::read_dir(&net_root) {
            let mut live_wifi: Vec<String> = Vec::new();
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                let is_ap = name.contains("-ap")
                    || name.starts_with("zte-mld")
                    || name.starts_with("wlan");
                if is_ap && is_valid_limit_ifname(&name) && !seen.contains(&name) {
                    live_wifi.push(name);
                }
            }
            live_wifi.sort();
            for ifn in live_wifi {
                seen.insert(ifn.clone());
                let (present, operstate, speed_mbps) = read_netdev_state(sysroot, &ifn);
                let ssid = runtime_ssids.get(&ifn).cloned().unwrap_or_default();
                let label = if !ssid.is_empty() {
                    ssid.clone()
                } else {
                    ifn.clone()
                };
                out.push(DiscoveredIface {
                    kind: "ssid".to_string(),
                    ifname: ifn.clone(),
                    label,
                    band: infer_band_from_ifname(&ifn).to_string(),
                    ssid,
                    operstate,
                    speed_mbps,
                    present,
                });
            }
        }
    }

    // 2. Physical wired LAN ports only (strictly excludes eth0 conduit/DSA, active WAN,
    //    IPTV _pulled_ports / br-iptv, foreign bridges such as br-wan-bridge, and virtual netdevs)
    let lan_ctx = LanPortContext::load(sysroot);
    let mut lan_names: BTreeSet<String> = BTreeSet::new();

    if let Ok(rd) = fs::read_dir(&net_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if lan_ctx.is_allowed_lan_port(sysroot, &name, true) {
                lan_names.insert(name);
            }
        }
    }
    // Include configured management-bridge ports even if not yet up in /sys/class/net
    for sec in &lan_ctx.net_doc.sections {
        let is_mgmt = (sec.stype == "device"
            && sec.get_option("name") == Some(lan_ctx.mgmt_br.as_str()))
            || (sec.stype == "bridge-vlan"
                && sec.get_option("device") == Some(lan_ctx.mgmt_br.as_str()));
        if is_mgmt {
            for port in sec.get_list("ports") {
                let base = port.split(':').next().unwrap_or(port.as_str()).trim();
                if lan_ctx.is_allowed_lan_port(sysroot, base, false) {
                    lan_names.insert(base.to_string());
                }
            }
        }
    }

    let mut lan_sorted: Vec<String> = lan_names.into_iter().collect();
    lan_sorted.sort_by_key(|n| natural_port_sort_key(n));
    for ifn in lan_sorted {
        if !seen.insert(ifn.clone()) {
            continue;
        }
        let (present, operstate, speed_mbps) = read_netdev_state(sysroot, &ifn);
        out.push(DiscoveredIface {
            kind: "lan_port".to_string(),
            label: format_lan_port_label(&ifn),
            ifname: ifn,
            band: String::new(),
            ssid: String::new(),
            operstate,
            speed_mbps,
            present,
        });
    }

    out
}

/// Read persisted per-interface rate limits from `/etc/config/ferro_iface_limits`.
pub fn load_iface_limits_uci(sysroot: Option<&Path>) -> Vec<IfaceLimitEntry> {
    let path = resolve_in_sysroot(sysroot, IFACE_LIMITS_CFG_PATH);
    let secs = parse_uci_file(&path);
    let mut out = Vec::new();
    for sec in secs {
        if sec.stype != "iface_limit" {
            continue;
        }
        let ifname = sec.opt("ifname").unwrap_or("").trim().to_string();
        if !is_valid_limit_ifname(&ifname) {
            continue;
        }
        let kind = match sec.opt("kind").unwrap_or("") {
            "ssid" => "ssid".to_string(),
            "lan_port" => "lan_port".to_string(),
            _ if is_ssid_ifname(&ifname) => "ssid".to_string(),
            _ => "lan_port".to_string(),
        };
        let label = sec
            .opt("label")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| {
                if kind == "lan_port" {
                    format_lan_port_label(&ifname)
                } else {
                    ifname.clone()
                }
            });
        let enabled = sec.opt_bool("enabled", false);
        let up_mbps = sec
            .opt("up_mbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .min(MAX_IFACE_LIMIT_MBPS);
        let down_mbps = sec
            .opt("down_mbps")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            .min(MAX_IFACE_LIMIT_MBPS);
        out.push(IfaceLimitEntry {
            kind,
            ifname,
            label,
            enabled,
            up_mbps,
            down_mbps,
        });
    }
    out
}

/// Render `/etc/config/ferro_iface_limits` cleanly in canonical OpenWrt UCI syntax.
pub fn render_iface_limits_uci(entries: &[IfaceLimitEntry]) -> String {
    let mut out = String::from(
        "# Managed by ferro-apid (/api/traffic/iface-limits)\nconfig globals 'main'\n\toption enabled '1'\n",
    );
    for e in entries {
        let sec_id = uci_section_id_for_ifname(&e.ifname);
        out.push_str(&format!("\nconfig iface_limit {}\n", format_uci_value(&sec_id)));
        out.push_str(&format!("\toption kind {}\n", format_uci_value(&e.kind)));
        out.push_str(&format!("\toption ifname {}\n", format_uci_value(&e.ifname)));
        out.push_str(&format!("\toption label {}\n", format_uci_value(&e.label)));
        out.push_str(&format!(
            "\toption enabled '{}'\n",
            if e.enabled { "1" } else { "0" }
        ));
        out.push_str(&format!("\toption up_mbps '{}'\n", e.up_mbps));
        out.push_str(&format!("\toption down_mbps '{}'\n", e.down_mbps));
    }
    out
}

fn validate_iface_limit_entry(
    entry: &IfaceLimitEntry,
    sysroot: Option<&Path>,
    lan_ctx: &LanPortContext,
) -> Result<(), TxError> {
    if entry.kind != "ssid" && entry.kind != "lan_port" {
        return Err(TxError::validation(format!(
            "限速类型 kind 仅支持 'ssid' 或 'lan_port'（收到 '{}'）",
            entry.kind
        )));
    }
    if !is_valid_limit_ifname(&entry.ifname) {
        return Err(TxError::validation(format!(
            "非法或受保护的接口名称 '{}'",
            entry.ifname
        )));
    }
    if entry.kind == "ssid" && !is_ssid_ifname(&entry.ifname) {
        return Err(TxError::validation(format!(
            "SSID 限速接口 '{}' 不是有效的无线 AP 接口",
            entry.ifname
        )));
    }
    if entry.kind == "lan_port" && !lan_ctx.is_allowed_lan_port(sysroot, &entry.ifname, false) {
        return Err(TxError::validation(format!(
            "网口限速接口 '{}' 为受保护/非物理 LAN 网口（禁止对 eth0 内联通道、WAN、IPTV、异桥或虚拟网口限速）",
            entry.ifname
        )));
    }
    if entry.label.len() > 64 || has_control_chars(&entry.label) {
        return Err(TxError::validation("接口标签过长或包含非法控制字符"));
    }
    if entry.up_mbps > MAX_IFACE_LIMIT_MBPS || entry.down_mbps > MAX_IFACE_LIMIT_MBPS {
        return Err(TxError::validation(format!(
            "接口 '{}' 限速值超出范围（允许 0..={} Mbps）",
            entry.ifname, MAX_IFACE_LIMIT_MBPS
        )));
    }
    Ok(())
}

fn validate_iface_limits_bundle(
    files: &[TxFileChange],
    sysroot: Option<&Path>,
    lan_ctx: &LanPortContext,
) -> Result<(), TxError> {
    let Some(cfg) = files
        .iter()
        .find(|f| f.path.to_string_lossy().ends_with(IFACE_LIMITS_CFG_PATH))
    else {
        return Err(TxError::validation("缺少 ferro_iface_limits 配置变更"));
    };
    let raw = cfg
        .content
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| TxError::validation("ferro_iface_limits 内容非有效 UTF-8"))?;
    validate_uci_strict(raw)
        .map_err(|e| TxError::validation(format!("ferro_iface_limits UCI 语法错误: {e}")))?;
    let pkg = UciPackage::parse(raw);
    for sec in pkg.sections_of_type("iface_limit") {
        let entry = IfaceLimitEntry {
            kind: sec.get("kind").unwrap_or("").to_string(),
            ifname: sec.get("ifname").unwrap_or("").to_string(),
            label: sec.get("label").unwrap_or("").to_string(),
            enabled: matches!(sec.get("enabled"), Some("1" | "true" | "yes" | "on")),
            up_mbps: sec
                .get("up_mbps")
                .ok_or_else(|| TxError::validation("iface_limit 缺少 up_mbps"))?
                .parse::<u64>()
                .map_err(|_| TxError::validation("iface_limit up_mbps 非有效整数"))?,
            down_mbps: sec
                .get("down_mbps")
                .ok_or_else(|| TxError::validation("iface_limit 缺少 down_mbps"))?
                .parse::<u64>()
                .map_err(|_| TxError::validation("iface_limit down_mbps 非有效整数"))?,
        };
        validate_iface_limit_entry(&entry, sysroot, lan_ctx)?;
    }
    Ok(())
}

/// Extract an optional non-negative integer JSON field strictly:
/// - `Ok(None)` when the key is absent or explicitly `null`
/// - `Ok(Some(v))` when present as a valid non-negative integer (or quoted integer string)
/// - `Err(TxError::validation)` when present as negative, float, boolean, or garbage text
fn extract_opt_u64_strict(json: &str, key: &str, label: &str) -> Result<Option<u64>, TxError> {
    let Some(raw) = extract_json_value_raw(json, key) else {
        return Ok(None);
    };
    if raw == "null" {
        return Ok(None);
    }
    let unquoted = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw)
        .trim();
    if unquoted.is_empty() || !unquoted.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TxError::validation(format!("{label} 必须为非负整数")));
    }
    unquoted
        .parse::<u64>()
        .map(Some)
        .map_err(|_| TxError::validation(format!("{label} 数值超出范围")))
}

fn parse_single_iface_limit_obj(
    obj: &str,
    sysroot: Option<&Path>,
    lan_ctx: &LanPortContext,
) -> Result<IfaceLimitEntry, TxError> {
    let ifname = extract_json_string(obj, "ifname")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| TxError::validation("缺少接口名称 ifname"))?;
    let kind = extract_json_string(obj, "kind")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if is_ssid_ifname(&ifname) {
                "ssid".to_string()
            } else {
                "lan_port".to_string()
            }
        });
    let label = extract_json_string(obj, "label")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if kind == "lan_port" {
                format_lan_port_label(&ifname)
            } else {
                ifname.clone()
            }
        });
    let enabled = extract_json_bool_flex(obj, "enabled").unwrap_or(false);
    let up_mbps = extract_opt_u64_strict(obj, "up_mbps", "up_mbps")?.unwrap_or(0);
    let down_mbps = extract_opt_u64_strict(obj, "down_mbps", "down_mbps")?.unwrap_or(0);

    let entry = IfaceLimitEntry {
        kind,
        ifname,
        label,
        enabled,
        up_mbps,
        down_mbps,
    };
    validate_iface_limit_entry(&entry, sysroot, lan_ctx)?;
    Ok(entry)
}

/// One-shot boot restore for enabled per-SSID & per-LAN-port `tc` limits (zero-op when unused).
pub fn restore_iface_limits_on_boot(sysroot: Option<&Path>) {
    if !is_live_openwrt_sysroot(sysroot) {
        return;
    }
    let lan_ctx = LanPortContext::load(sysroot);
    let entries = load_iface_limits_uci(sysroot);
    for entry in &entries {
        if entry.enabled && (entry.up_mbps > 0 || entry.down_mbps > 0) {
            if entry.kind == "lan_port"
                && !lan_ctx.is_allowed_lan_port(sysroot, &entry.ifname, true)
            {
                continue;
            }
            let _ = apply_tc_entry_live(entry);
        }
    }
}

fn limit_status(
    sysroot: Option<&Path>,
    ifname: &str,
    present: bool,
    enabled: bool,
    up: u64,
    down: u64,
) -> &'static str {
    if !enabled || (up == 0 && down == 0) {
        return "disabled";
    }
    if !present {
        return "deferred";
    }
    if is_live_openwrt_sysroot(sysroot) {
        let show = |args: &[&str]| crate::live_hw::run_cmd_capture_timeout(tc_bin(), args, 1500);
        if down > 0 && !matches!(show(&["qdisc", "show", "dev", ifname]),
            Ok((0, out, _)) if tc_output_has_managed_egress(&out)) {
            return "failed";
        }
        if up > 0 && !matches!(show(&["filter", "show", "dev", ifname, "ingress", "pref", TC_INGRESS_PREF]),
            Ok((0, out, _)) if out.contains("police")) {
            return "failed";
        }
    }
    "applied"
}

fn write_limit_counts(w: &mut JsonWriter, statuses: &[&str]) {
    let count = |status| statuses.iter().filter(|&&s| s == status).count() as u64;
    let applied = count("applied");
    let deferred = count("deferred");
    let failed = count("failed");
    w.kv_u64("configured_count", applied + deferred + failed);
    w.kv_u64("active_count", applied);
    w.kv_u64("applied_count", applied);
    w.kv_u64("deferred_count", deferred);
    w.kv_u64("failed_count", failed);
}

pub fn handle_traffic_iface_limits_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let discovered = discover_limit_ifaces(sysroot, board);
    let lan_ctx = LanPortContext::load(sysroot);
    let saved = load_iface_limits_uci(sysroot);
    let saved_map: BTreeMap<&str, &IfaceLimitEntry> =
        saved.iter().map(|e| (e.ifname.as_str(), e)).collect();

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut rows: Vec<(DiscoveredIface, bool, u64, u64)> = Vec::new();
    for d in discovered {
        seen.insert(d.ifname.clone());
        let (en, up, dn, label) = if let Some(s) = saved_map.get(d.ifname.as_str()) {
            let lbl = if !d.ssid.is_empty() {
                d.ssid.clone()
            } else if !s.label.is_empty() {
                s.label.clone()
            } else {
                d.label.clone()
            };
            (s.enabled, s.up_mbps, s.down_mbps, lbl)
        } else {
            (false, 0, 0, d.label.clone())
        };
        rows.push((
            DiscoveredIface { label, ..d },
            en,
            up,
            dn,
        ));
    }
    // Preserve persisted entries whose interface is temporarily absent (skipping ports that became WAN/IPTV/conduit/virtual)
    for s in &saved {
        if s.kind == "lan_port" && !lan_ctx.is_allowed_lan_port(sysroot, &s.ifname, false) {
            continue;
        }
        if seen.insert(s.ifname.clone()) {
            rows.push((
                DiscoveredIface {
                    kind: s.kind.clone(),
                    ifname: s.ifname.clone(),
                    label: s.label.clone(),
                    band: if s.kind == "ssid" {
                        infer_band_from_ifname(&s.ifname).to_string()
                    } else {
                        String::new()
                    },
                    ssid: if s.kind == "ssid" {
                        s.label.clone()
                    } else {
                        String::new()
                    },
                    operstate: "absent".to_string(),
                    speed_mbps: None,
                    present: false,
                },
                s.enabled,
                s.up_mbps,
                s.down_mbps,
            ));
        }
    }

    let statuses: Vec<_> = rows.iter().map(|(d, en, up, dn)| {
        limit_status(sysroot, &d.ifname, d.present, *en, *up, *dn)
    }).collect();
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "per-SSID and per-LAN-port rate limits discovered from wireless/netdev + /etc/config/ferro_iface_limits",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("max_mbps", MAX_IFACE_LIMIT_MBPS);
    write_limit_counts(&mut w, &statuses);
    w.key_arr("items");
    for ((d, enabled, up_mbps, down_mbps), status) in rows.iter().zip(statuses) {
        w.begin_obj();
        w.kv_str("kind", &d.kind);
        w.kv_str("ifname", &d.ifname);
        w.kv_str("label", &d.label);
        w.kv_str("band", &d.band);
        w.kv_str("ssid", &d.ssid);
        w.kv_str("operstate", &d.operstate);
        match d.speed_mbps {
            Some(sp) => w.kv_u64("speed_mbps", sp),
            None => w.kv_null("speed_mbps"),
        }
        w.kv_bool("present", d.present);
        w.kv_bool("enabled", *enabled);
        w.kv_u64("up_mbps", *up_mbps);
        w.kv_u64("down_mbps", *down_mbps);
        w.kv_str("status", status);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_traffic_iface_limits_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let prev_entries = load_iface_limits_uci(sysroot);
    let lan_ctx = LanPortContext::load(sysroot);

    let next_entries: Vec<IfaceLimitEntry> = if action == "delete" {
        let Some(target) = extract_json_string(body, "ifname")
            .map(|s| s.trim().to_string())
            .filter(|s| is_valid_limit_ifname(s))
        else {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "删除限速规则时缺少有效的 ifname",
                request_id,
            );
        };
        prev_entries
            .iter()
            .filter(|e| e.ifname != target)
            .cloned()
            .collect()
    } else if let Some(arr_body) = find_json_array_body(body, "items") {
        let mut parsed = Vec::new();
        let mut seen = BTreeSet::new();
        for obj in split_json_array_objects(arr_body) {
            let entry = match parse_single_iface_limit_obj(obj, sysroot, &lan_ctx) {
                Ok(e) => e,
                Err(err) => return err.to_http_response(request_id),
            };
            if !seen.insert(entry.ifname.clone()) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    &format!("接口 '{}' 在请求中重复出现", entry.ifname),
                    request_id,
                );
            }
            parsed.push(entry);
        }
        parsed
    } else if extract_json_string(body, "ifname").is_some() {
        let entry = match parse_single_iface_limit_obj(body, sysroot, &lan_ctx) {
            Ok(e) => e,
            Err(err) => return err.to_http_response(request_id),
        };
        let mut merged = prev_entries.clone();
        if let Some(slot) = merged.iter_mut().find(|e| e.ifname == entry.ifname) {
            *slot = entry;
        } else {
            merged.push(entry);
        }
        merged
    } else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "请提供 items 数组或单个接口限速对象 (ifname/kind/enabled/up_mbps/down_mbps)",
            request_id,
        );
    };

    // Determine removed interfaces so live tc handles get cleaned up too
    let next_names: BTreeSet<&str> = next_entries.iter().map(|e| e.ifname.as_str()).collect();
    let removed_entries: Vec<IfaceLimitEntry> = prev_entries
        .iter()
        .filter(|e| !next_names.contains(e.ifname.as_str()))
        .map(|e| IfaceLimitEntry {
            enabled: false,
            up_mbps: 0,
            down_mbps: 0,
            ..e.clone()
        })
        .collect();

    let rendered = render_iface_limits_uci(&next_entries);
    let live = is_live_openwrt_sysroot(sysroot);
    let bundle = TxBundle::new("traffic_iface_limits").with_file(TxFileChange::uci(
        IFACE_LIMITS_PKG,
        IFACE_LIMITS_CFG_PATH,
        rendered,
        0o644,
    ));

    let mut failed_iface = None;
    if let Err(err) = apply_sync_bundle(
        sysroot,
        &bundle,
        |files| validate_iface_limits_bundle(files, sysroot, &lan_ctx),
        || {
            if !live {
                return Ok(());
            }
            for removed in &removed_entries {
                let _ = apply_tc_entry_live(removed);
            }
            for (idx, entry) in next_entries.iter().enumerate() {
                if let Err(e) = apply_tc_entry_live(entry) {
                    failed_iface = Some(entry.ifname.as_str());
                    // Best-effort restore previous live tc state so kernel matches rolled-back UCI
                    for touched in &next_entries[..=idx] {
                        if !prev_entries.iter().any(|p| p.ifname == touched.ifname) {
                            let clear_entry = IfaceLimitEntry {
                                enabled: false,
                                up_mbps: 0,
                                down_mbps: 0,
                                ..touched.clone()
                            };
                            let _ = apply_tc_entry_live(&clear_entry);
                        }
                    }
                    for prev in &prev_entries {
                        let _ = apply_tc_entry_live(prev);
                    }
                    return Err(e);
                }
            }
            Ok(())
        },
    ) {
        if let Some(name) = failed_iface {
            let mut details = JsonWriter::with_capacity(128);
            details.begin_obj();
            details.kv_str("ifname", name);
            details.kv_str("status", "failed");
            details.kv_u64("failed_count", 1);
            details.kv_bool("saved", false);
            details.end_obj();
            return HttpResponse::error_json_with_details(
                err.status, err.code, &err.message, request_id, &details.into_string(),
            );
        }
        return err.to_http_response(request_id);
    }

    let net = resolve_in_sysroot(sysroot, "/sys/class/net");
    let statuses: Vec<_> = next_entries.iter().map(|e| {
        limit_status(sysroot, &e.ifname, net.join(&e.ifname).exists(), e.enabled, e.up_mbps, e.down_mbps)
    }).collect();
    let applied = live && !statuses.iter().any(|s| matches!(*s, "deferred" | "failed"));
    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("saved {} interface limit entries", next_entries.len()),
    );
    receipt.runtime_applied = applied;
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", applied);
    w.kv_u64("count", next_entries.len() as u64);
    write_limit_counts(&mut w, &statuses);
    w.key_arr("items");
    for (entry, status) in next_entries.iter().zip(statuses) {
        w.begin_obj();
        w.kv_str("ifname", &entry.ifname);
        w.kv_str("status", status);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// 2. One-Click Scheduled Reboot (`/api/system/scheduled-reboot`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScheduledRebootConfig {
    pub enabled: bool,
    pub cycle: String,
    pub weekday: u8,
    pub hour: u8,
    pub minute: u8,
    pub cron_line: String,
    pub other_jobs_count: usize,
}

impl Default for ScheduledRebootConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            cycle: "daily".to_string(),
            weekday: 0,
            hour: 4,
            minute: 0,
            cron_line: String::new(),
            other_jobs_count: 0,
        }
    }
}

fn is_managed_reboot_marker_only(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    trimmed == "# FerroOS 定时重启"
        || lower == "# ferro-scheduled-reboot"
        || lower == "# ferro-auto-reboot"
}

fn is_reboot_job(line: &str) -> bool {
    let cmd: Vec<_> = line.split('#').next().unwrap_or("").split_ascii_whitespace().skip(5).collect();
    matches!(cmd.as_slice(),
        ["reboot" | "/sbin/reboot"] | ["reboot" | "/sbin/reboot", "-f"]
        | ["sleep", "70", "&&", "touch", "/etc/banner", "&&", "/sbin/reboot"]
    )
}

fn has_managed_reboot_tag(line: &str) -> bool {
    line.split_once('#').is_some_and(|(_, tag)| {
        tag.trim().eq_ignore_ascii_case("ferro-scheduled-reboot")
            || tag.trim().eq_ignore_ascii_case("ferro-auto-reboot")
    })
}

/// Format the canonical managed scheduled-reboot cron line.
/// Uses `sleep 70 && touch /etc/banner && /sbin/reboot` so RTC-less OpenWrt routers
/// advance `/etc/banner` mtime past the trigger minute before rebooting, preventing
/// infinite reboot loops when offline without NTP (`sysfixtime`).
pub fn format_scheduled_reboot_cron_line(
    cycle: &str,
    weekday: u8,
    hour: u8,
    minute: u8,
) -> String {
    let dow = if cycle == "weekly" {
        weekday.to_string()
    } else {
        "*".to_string()
    };
    format!(
        "{minute} {hour} * * {dow} sleep 70 && touch /etc/banner && /sbin/reboot {SCHEDULED_REBOOT_TAG}"
    )
}

/// Parse the managed `# ferro-scheduled-reboot` (or legacy `# ferro-auto-reboot`) entry
/// from `/etc/crontabs/root` without affecting any other user cron jobs.
pub fn parse_scheduled_reboot_from_crontab(raw: &str) -> ScheduledRebootConfig {
    let mut cfg = ScheduledRebootConfig::default();
    let mut prev_header_managed = false;

    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            prev_header_managed = false;
            continue;
        }
        if is_managed_reboot_marker_only(trimmed) {
            prev_header_managed = true;
            continue;
        }
        if trimmed.starts_with('#') {
            prev_header_managed = false;
            continue;
        }

        let managed = (prev_header_managed || has_managed_reboot_tag(trimmed)) && is_reboot_job(trimmed);
        prev_header_managed = false;

        if managed {
            let core = trimmed.split('#').next().unwrap_or(trimmed).trim();
            let toks: Vec<&str> = core.split_ascii_whitespace().collect();
            if toks.len() >= 6 {
                if let (Ok(min), Ok(hr)) = (toks[0].parse::<u8>(), toks[1].parse::<u8>()) {
                    if min <= 59 && hr <= 23 {
                        let (cycle, weekday) = if toks[4] == "*" {
                            ("daily".to_string(), 0u8)
                        } else if let Ok(d) = toks[4].parse::<u8>() {
                            let norm = if d == 7 { 0 } else { d };
                            if norm <= 6 {
                                ("weekly".to_string(), norm)
                            } else {
                                ("daily".to_string(), 0)
                            }
                        } else {
                            ("daily".to_string(), 0)
                        };
                        cfg.enabled = true;
                        cfg.cycle = cycle;
                        cfg.weekday = weekday;
                        cfg.hour = hr;
                        cfg.minute = min;
                        cfg.cron_line = trimmed.to_string();
                    }
                }
            }
            continue;
        }

        cfg.other_jobs_count += 1;
    }

    cfg
}

/// Rewrite `/etc/crontabs/root` replacing ONLY the managed scheduled-reboot entry while
/// strictly preserving every other user cron line, comment, and formatting verbatim.
pub fn rewrite_crontab_scheduled_reboot(
    existing: &str,
    enabled: bool,
    cycle: &str,
    weekday: u8,
    hour: u8,
    minute: u8,
) -> (String, String, usize) {
    let mut out = strip_managed_reboot_cron_lines(existing);
    let other_jobs_count = out.lines().filter(|l| {
        let t = l.trim();
        !t.is_empty() && !t.starts_with('#')
    }).count();
    let cron_line = if enabled {
        let line = format_scheduled_reboot_cron_line(cycle, weekday, hour, minute);
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&line);
        out.push('\n');
        line
    } else {
        String::new()
    };
    (out, cron_line, other_jobs_count)
}

pub(crate) fn strip_managed_reboot_cron_lines(existing: &str) -> String {
    let mut out = String::new();
    let mut lines = existing.split_inclusive('\n').peekable();
    while let Some(line) = lines.next() {
        if is_managed_reboot_marker_only(line.trim()) && lines.peek().is_some_and(|s| is_reboot_job(s)) {
            lines.next();
        } else if !(has_managed_reboot_tag(line) && is_reboot_job(line)) {
            out.push_str(line);
        }
    }
    out
}

pub(crate) fn read_crontab_file(path: &Path) -> Result<(String, bool), String> {
    match fs::read_to_string(path) {
        Ok(s) => Ok((s, true)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok((String::new(), false)),
        Err(e) => Err(format!("读取 {} 失败: {e}", path.display())),
    }
}

/// Caller holds CRON_LOCK from the initial read through verification and reload.
pub(crate) fn commit_cron_files(
    sysroot: Option<&Path>,
    content: Option<&str>,
    config: Option<TxFileChange>,
) -> Result<bool, TxError> {
    let mut bundle = TxBundle::new("cron");
    if let Some(change) = config {
        bundle.files.push(change);
    }
    if let Some(text) = content {
        bundle.files.push(TxFileChange::file("/etc/crontabs/root", text.as_bytes(), 0o600));
    }
    let reload = content.is_some() && is_live_openwrt_sysroot(sysroot);
    apply_cron_bundle(sysroot, &bundle, reload.then_some("/etc/init.d/cron"))?;
    Ok(reload)
}

fn apply_cron_bundle(
    sysroot: Option<&Path>,
    bundle: &TxBundle,
    reload_bin: Option<&str>,
) -> Result<(), TxError> {
    apply_sync_bundle(sysroot, bundle, |_| Ok(()), || {
        for file in &bundle.files {
            let path = resolve_in_sysroot(sysroot, &file.path.to_string_lossy());
            let actual = fs::read(&path).map_err(|e| format!("回读 {} 失败: {e}", path.display()))?;
            if Some(actual.as_slice()) != file.content.as_deref() {
                return Err(format!("{} 写入后回读不一致", path.display()));
            }
        }
        if let Some(bin) = reload_bin {
            let (code, _, err) = crate::live_hw::run_cmd_capture_timeout(bin, &["reload"], 5_000)
                .map_err(|e| format!("cron reload: {e}"))?;
            if code != 0 {
                return Err(format!("cron reload exited {code}: {}", err.trim()));
            }
        }
        Ok(())
    })
}

pub fn handle_system_scheduled_reboot_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");
    let (raw, exists) = match read_crontab_file(&cron_path) {
        Ok(pair) => pair,
        Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, "sched-reboot-get"),
    };
    let cfg = parse_scheduled_reboot_from_crontab(&raw);
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "managed scheduled reboot entry parsed from /etc/crontabs/root",
    );

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("enabled", cfg.enabled);
    w.kv_str("cycle", &cfg.cycle);
    w.kv_u64("weekday", cfg.weekday as u64);
    w.kv_u64("hour", cfg.hour as u64);
    w.kv_u64("minute", cfg.minute as u64);
    w.kv_str("cron_line", &cfg.cron_line);
    w.kv_u64("other_jobs_count", cfg.other_jobs_count as u64);
    w.kv_bool("crontab_exists", exists);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_scheduled_reboot_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let enabled_opt = extract_json_bool_flex(body, "enabled");
    let raw_cycle = extract_json_string(body, "cycle")
        .or_else(|| extract_json_string(body, "mode"))
        .map(|s| s.trim().to_ascii_lowercase());

    let enabled = match (enabled_opt, raw_cycle.as_deref()) {
        (Some(b), _) => b,
        (None, Some("off" | "disabled" | "none")) => false,
        (None, Some("daily" | "weekly")) => true,
        (None, _) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "缺少 enabled 开关参数",
                request_id,
            );
        }
    };

    let cycle = match raw_cycle.as_deref() {
        None | Some("" | "off" | "disabled" | "none") => "daily".to_string(),
        Some("daily") => "daily".to_string(),
        Some("weekly") => "weekly".to_string(),
        Some(other) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("cycle 仅支持 'daily' 或 'weekly'（收到 '{other}'）"),
                request_id,
            );
        }
    };

    let weekday_u64 = match extract_opt_u64_strict(body, "weekday", "weekday")
        .and_then(|v| match v {
            Some(n) => Ok(Some(n)),
            None => extract_opt_u64_strict(body, "dow", "dow"),
        }) {
        Ok(v) => v.unwrap_or(0),
        Err(err) => return err.to_http_response(request_id),
    };
    if weekday_u64 > 6 {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "weekday 必须在 0..=6 范围内（0=周日 .. 6=周六）",
            request_id,
        );
    }
    let hour_u64 = match extract_opt_u64_strict(body, "hour", "hour") {
        Ok(v) => v.unwrap_or(4),
        Err(err) => return err.to_http_response(request_id),
    };
    let minute_u64 = match extract_opt_u64_strict(body, "minute", "minute") {
        Ok(v) => v.unwrap_or(0),
        Err(err) => return err.to_http_response(request_id),
    };
    if hour_u64 > 23 || minute_u64 > 59 {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "时间参数无效（hour 需在 0..=23，minute 需在 0..=59）",
            request_id,
        );
    }

    let cron_path = resolve_in_sysroot(sysroot, "/etc/crontabs/root");
    let _guard = CRON_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (existing, _) = match read_crontab_file(&cron_path) {
        Ok(pair) => pair,
        Err(e) => return HttpResponse::error_json(500, "IO_ERROR", &e, request_id),
    };

    let (next_content, cron_line, other_jobs_count) = rewrite_crontab_scheduled_reboot(
        &existing,
        enabled,
        &cycle,
        weekday_u64 as u8,
        hour_u64 as u8,
        minute_u64 as u8,
    );

    let live = match commit_cron_files(sysroot, Some(&next_content), None) {
        Ok(reloaded) => reloaded,
        Err(e) => return e.to_http_response(request_id),
    };

    let mut receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        if enabled {
            format!("scheduled reboot enabled ({cycle} {:02}:{:02}); preserved {other_jobs_count} other cron jobs", hour_u64, minute_u64)
        } else {
            format!("scheduled reboot disabled; preserved {other_jobs_count} other cron jobs")
        },
    );

    receipt.runtime_applied = live;
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", live);
    w.kv_bool("cron_reloaded", live);
    w.kv_bool("readback_verified", true);
    w.kv_bool("enabled", enabled);
    w.kv_str("cycle", &cycle);
    w.kv_u64("weekday", weekday_u64);
    w.kv_u64("hour", hour_u64);
    w.kv_u64("minute", minute_u64);
    w.kv_str("cron_line", &cron_line);
    w.kv_u64("other_jobs_count", other_jobs_count as u64);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// 3. Web Management Port Change (`/api/system/web-port`, Class A 90s Auto-Rollback)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebPortState {
    pub http_port: u16,
    pub https_port: u16,
    pub redirect_https: bool,
    pub listener_mode: String,
    pub active_port: u16,
}

fn parse_listen_port(entry: &str) -> Option<u16> {
    let trimmed = entry.trim().trim_matches('\'').trim_matches('"');
    let port_str = trimmed.rsplit_once(':')?.1;
    let port = port_str.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn rewrite_listen_entries_port(existing: &[String], port: u16) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in existing {
        let trimmed = raw.trim();
        if let Some((addr, _old_port)) = trimmed.rsplit_once(':') {
            if !addr.is_empty() {
                let updated = format!("{addr}:{port}");
                if seen.insert(updated.clone()) {
                    out.push(updated);
                }
            }
        }
    }
    if out.is_empty() {
        out.push(format!("0.0.0.0:{port}"));
        out.push(format!("[::]:{port}"));
    }
    out
}

/// Read live web listener port state from `/etc/config/uhttpd` (matching `init.d/ferro-apid` + `uhttpd`).
pub fn read_web_port_state(sysroot: Option<&Path>) -> WebPortState {
    let secs = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/uhttpd"));
    let main_sec = secs
        .iter()
        .find(|s| s.stype == "uhttpd" && s.name == "main")
        .or_else(|| secs.iter().find(|s| s.stype == "uhttpd"));

    let redirect_https = main_sec
        .map(|s| s.opt_bool("redirect_https", false))
        .unwrap_or(false);

    let extract_port = |sec: &UciSection, key: &str, default: u16| -> u16 {
        if let Some(list) = sec.lists.get(key) {
            for item in list {
                if let Some(p) = parse_listen_port(item) {
                    return p;
                }
            }
        }
        if let Some(val) = sec.opt(key) {
            for tok in val.split_ascii_whitespace() {
                if let Some(p) = parse_listen_port(tok) {
                    return p;
                }
            }
        }
        default
    };

    let http_port = main_sec
        .map(|s| extract_port(s, "listen_http", 80))
        .unwrap_or(80);
    let https_port = main_sec
        .map(|s| extract_port(s, "listen_https", 443))
        .unwrap_or(443);

    let (listener_mode, active_port) = if redirect_https {
        ("uhttpd_https".to_string(), https_port)
    } else {
        ("ferro_apid_http".to_string(), http_port)
    };

    WebPortState {
        http_port,
        https_port,
        redirect_https,
        listener_mode,
        active_port,
    }
}

/// Collect active ports configured by other local router services (`dropbear`, WireGuard, `ttyd`, `socat`).
fn collect_local_service_ports(sysroot: Option<&Path>) -> BTreeMap<u16, String> {
    let mut map = BTreeMap::new();

    // Dropbear SSH port
    for sec in parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/dropbear")) {
        if sec.stype == "dropbear" {
            if let Some(p) = sec.opt("Port").and_then(|v| v.parse::<u16>().ok()) {
                if p > 0 {
                    map.insert(p, "SSH (Dropbear)".to_string());
                }
            }
        }
    }

    // WireGuard listen ports
    for sec in parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network")) {
        if sec.stype == "interface" && sec.opt("proto") == Some("wireguard") {
            if let Some(p) = sec.opt("listen_port").and_then(|v| v.parse::<u16>().ok()) {
                if p > 0 {
                    map.insert(p, format!("WireGuard ({})", sec.name));
                }
            }
        }
    }

    // Enabled socat port-forwarding listeners
    for sec in parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/socat")) {
        if sec.stype == "rule" && sec.opt_bool("enabled", true) {
            if let Some(p) = sec.opt("listen_port").and_then(|v| v.parse::<u16>().ok()) {
                if p > 0 {
                    map.insert(p, format!("端口转发 ({})", sec.name));
                }
            }
        }
    }

    // ttyd port (when enabled)
    for sec in parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ttyd")) {
        if sec.stype == "ttyd" && sec.opt_bool("enable", sec.opt_bool("enabled", true)) {
            if let Some(p) = sec.opt("port").and_then(|v| v.parse::<u16>().ok()) {
                if p > 0 {
                    map.insert(p, "网页终端 (ttyd)".to_string());
                }
            }
        }
    }

    map
}

/// Validate `(http_port, https_port)` against allowed ranges, reserved ports,
/// live service collisions, and HTTP/HTTPS distinctness.
pub fn validate_web_ports(
    http_port: u16,
    https_port: u16,
    sysroot: Option<&Path>,
) -> Result<(), TxError> {
    if http_port != 80 && http_port < 1024 {
        return Err(TxError::validation(format!(
            "HTTP 管理端口 {http_port} 无效：仅允许 80 或 1024..=65535（禁止使用 22/53/443 等系统保留端口）"
        )));
    }
    if https_port != 443 && https_port < 1024 {
        return Err(TxError::validation(format!(
            "HTTPS 管理端口 {https_port} 无效：仅允许 443 或 1024..=65535（禁止使用 22/53/80 等系统保留端口）"
        )));
    }
    if http_port == https_port {
        return Err(TxError::validation(format!(
            "HTTP 端口与 HTTPS 端口冲突（不能同时使用 {http_port}）"
        )));
    }
    if RESERVED_NON_WEB_PORTS.contains(&http_port) {
        return Err(TxError::validation(format!(
            "HTTP 端口 {http_port} 与系统内置服务端口冲突，请改用其他端口"
        )));
    }
    if RESERVED_NON_WEB_PORTS.contains(&https_port) {
        return Err(TxError::validation(format!(
            "HTTPS 端口 {https_port} 与系统内置服务端口冲突，请改用其他端口"
        )));
    }

    let svc_ports = collect_local_service_ports(sysroot);
    if let Some(owner) = svc_ports.get(&http_port) {
        return Err(TxError::validation(format!(
            "HTTP 端口 {http_port} 已被 {owner} 占用"
        )));
    }
    if let Some(owner) = svc_ports.get(&https_port) {
        return Err(TxError::validation(format!(
            "HTTPS 端口 {https_port} 已被 {owner} 占用"
        )));
    }

    Ok(())
}

/// Format the post-change management `redirect_url` for the active protocol & port.
pub fn build_web_port_redirect_url(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    redirect_https: bool,
    http_port: u16,
    https_port: u16,
) -> String {
    let host = extract_redirect_host(req, sysroot);
    let use_https = redirect_https || req.is_forwarded_https();
    if use_https {
        if https_port == 443 {
            format!("https://{host}/")
        } else {
            format!("https://{host}:{https_port}/")
        }
    } else if http_port == 80 {
        format!("http://{host}/")
    } else {
        format!("http://{host}:{http_port}/")
    }
}

fn validate_web_port_tx_bundle(files: &[TxFileChange], sysroot: Option<&Path>) -> Result<(), TxError> {
    validate_system_access_bundle(files, sysroot)?;
    let Some(uh_change) = files
        .iter()
        .find(|f| f.path.to_string_lossy().ends_with("/etc/config/uhttpd"))
    else {
        return Err(TxError::validation("缺少 /etc/config/uhttpd 配置变更"));
    };
    let raw = uh_change
        .content
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| TxError::validation("/etc/config/uhttpd 内容非有效 UTF-8"))?;
    let pkg = UciPackage::parse(raw);
    let sec = pkg
        .section_by_name("main")
        .or_else(|| pkg.sections_of_type("uhttpd").into_iter().next())
        .ok_or_else(|| TxError::validation("/etc/config/uhttpd 缺少 main 配置节"))?;

    let http_port = sec
        .get_list("listen_http")
        .into_iter()
        .find_map(parse_listen_port)
        .or_else(|| sec.get("listen_http").and_then(parse_listen_port))
        .ok_or_else(|| TxError::validation("/etc/config/uhttpd 缺少有效的 listen_http 端口"))?;
    let https_port = sec
        .get_list("listen_https")
        .into_iter()
        .find_map(parse_listen_port)
        .or_else(|| sec.get("listen_https").and_then(parse_listen_port))
        .unwrap_or(443);

    validate_web_ports(http_port, https_port, sysroot)
}

pub fn handle_system_web_port_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let st = read_web_port_state(sysroot);
    let receipt = build_read_receipt(
        board,
        true,
        HwProgrammed::NotApplicable,
        "web management listener ports inspected from /etc/config/uhttpd (ferro-apid + uhttpd)",
    );

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_u64("http_port", st.http_port as u64);
    w.kv_u64("https_port", st.https_port as u64);
    w.kv_bool("redirect_https", st.redirect_https);
    w.kv_bool("https_active", st.redirect_https);
    w.kv_str("listener_mode", &st.listener_mode);
    w.kv_u64("active_port", st.active_port as u64);
    w.kv_u64("default_http_port", 80);
    w.kv_u64("default_https_port", 443);
    w.kv_u64("rollback_timeout_s", WEB_PORT_TX_TIMEOUT_SECS);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_system_web_port_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let cur = read_web_port_state(sysroot);

    let http_u64 = match extract_opt_u64_strict(body, "http_port", "http_port") {
        Ok(v) => v,
        Err(err) => return err.to_http_response(request_id),
    };
    let https_u64 = match extract_opt_u64_strict(body, "https_port", "https_port") {
        Ok(v) => v,
        Err(err) => return err.to_http_response(request_id),
    };
    if http_u64.is_none() && https_u64.is_none() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "请提供 http_port 或 https_port 端口号",
            request_id,
        );
    }

    let http_port = match http_u64 {
        Some(v) if v >= 1 && v <= 65535 => v as u16,
        Some(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "HTTP 管理端口超出 1..=65535 合法范围",
                request_id,
            );
        }
        None => cur.http_port,
    };

    let https_port = match https_u64 {
        Some(v) if v >= 1 && v <= 65535 => v as u16,
        Some(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "HTTPS 管理端口超出 1..=65535 合法范围",
                request_id,
            );
        }
        None => cur.https_port,
    };

    if let Err(err) = validate_web_ports(http_port, https_port, sysroot) {
        return err.to_http_response(request_id);
    }

    let changed = http_port != cur.http_port || https_port != cur.https_port;
    let redirect_url =
        build_web_port_redirect_url(req, sysroot, cur.redirect_https, http_port, https_port);

    if !changed {
        let receipt = build_write_receipt(
            board,
            HwProgrammed::NotApplicable,
            "web management port unchanged",
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("saved", true);
        w.kv_bool("changed", false);
        w.kv_bool("reloading_http_plane", false);
        w.kv_u64("http_port", http_port as u64);
        w.kv_u64("https_port", https_port as u64);
        w.kv_bool("redirect_https", cur.redirect_https);
        w.kv_str("listener_mode", &cur.listener_mode);
        w.kv_str("redirect_url", &redirect_url);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let uh_path = resolve_in_sysroot(sysroot, "/etc/config/uhttpd");
    let uh_raw = fs::read_to_string(&uh_path).unwrap_or_default();
    let mut uh_doc = UciDoc::parse(&uh_raw);
    let uh_idx = uh_doc
        .sections
        .iter()
        .position(|s| s.stype == "uhttpd" && s.name.as_deref() == Some("main"))
        .or_else(|| uh_doc.sections.iter().position(|s| s.stype == "uhttpd"))
        .unwrap_or_else(|| {
            let mut s = UciDocSection::new_named("uhttpd", "main");
            s.set_option("home", "/www");
            s.set_option("redirect_https", if cur.redirect_https { "1" } else { "0" });
            uh_doc.sections.push(s);
            uh_doc.sections.len() - 1
        });

    let existing_http = uh_doc.sections[uh_idx].get_list("listen_http");
    let existing_https = uh_doc.sections[uh_idx].get_list("listen_https");
    if http_u64.is_some() || http_port != cur.http_port || existing_http.is_empty() {
        let new_http_list = rewrite_listen_entries_port(&existing_http, http_port);
        uh_doc.sections[uh_idx].set_list("listen_http", &new_http_list);
    }
    if https_u64.is_some() || !existing_https.is_empty() {
        let new_https_list = rewrite_listen_entries_port(&existing_https, https_port);
        uh_doc.sections[uh_idx].set_list("listen_https", &new_https_list);
    }

    let bundle = TxBundle::new("system_access")
        .with_file(TxFileChange::uci(
            "uhttpd",
            "/etc/config/uhttpd",
            uh_doc.render(),
            0o644,
        ))
        .with_hook(ReloadHook::UhttpdHttps)
        .with_redirect_url(Some(redirect_url.clone()))
        .with_timeout_secs(Some(WEB_PORT_TX_TIMEOUT_SECS));

    let live = is_live_openwrt_sysroot(sysroot);
    let redirect_https = cur.redirect_https;
    let tx_commit: TxCommitResult = match commit_timed_tx(
        sysroot,
        &bundle,
        |f| validate_web_port_tx_bundle(f, sysroot),
        || {
            if !live {
                return Ok(());
            }
            // Delay 1s in a detached setsid process so HTTP 200 (carrying tx_id + redirect_url)
            // completes cleanly before ferro-apid / uhttpd closes the old listening socket.
            if let Err(err) = ferro_common::tx::spawn_detached_uhttpd_https_handoff(1_000) {
                let cmd = if redirect_https {
                    "sleep 1 && /etc/init.d/ferro-apid reload && (/etc/init.d/uhttpd enable 2>/dev/null || true) && /etc/init.d/uhttpd restart"
                } else {
                    "sleep 1 && (/etc/init.d/uhttpd stop 2>/dev/null || true) && (/etc/init.d/uhttpd disable 2>/dev/null || true) && /etc/init.d/ferro-apid reload"
                };
                if spawn_detached_shell_cmd(cmd).is_err() {
                    return Err(err);
                }
            }
            Ok(())
        },
    ) {
        Ok(tx) => tx,
        Err(err) => return err.to_http_response(request_id),
    };

    let receipt = build_write_receipt(
        board,
        HwProgrammed::NotApplicable,
        format!("web management ports updated (http={http_port}, https={https_port}) with 90s Class A auto-rollback"),
    );

    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("saved", true);
    w.kv_bool("changed", true);
    w.kv_bool("applied_live", live);
    w.kv_bool("reloading_http_plane", live);
    w.kv_u64("http_port", http_port as u64);
    w.kv_u64("https_port", https_port as u64);
    w.kv_bool("redirect_https", cur.redirect_https);
    w.kv_str("listener_mode", &cur.listener_mode);
    tx_commit.to_json_fields(&mut w);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use crate::infra::tx::{rollback_tx, tx_status};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn make_sysroot(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/fa4_oem_ops_{}_{}_{}", std::process::id(), tag, seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/crontabs")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net")).unwrap();
        dir
    }

    fn post_req(path: &str, body: &str, headers: &[(&str, &str)]) -> HttpRequest {
        let mut h = BTreeMap::new();
        for (k, v) in headers {
            h.insert((*k).to_ascii_lowercase(), (*v).to_string());
        }
        HttpRequest {
            method: "POST".to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: h,
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_text(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    fn test_board() -> BoardCapabilities {
        let mut b = BoardCapabilities::detect(None);
        b.has_wifi = true;
        b
    }

    #[test]
    fn iface_limits_discovery_uci_roundtrip_and_validation() {
        let root = make_sysroot("iface_limits");
        let board = test_board();

        fs::write(
            root.join("etc/config/wireless"),
            "\
config wifi-device 'radio0'
\toption band '2g'

config wifi-device 'radio1'
\toption band '5g'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro-2.4G'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro-5G'

config wifi-iface 'zte_wifi7_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption mlo '1'
\toption ssid 'Ferro-MLO'
",
        )
        .unwrap();

        for (dev, state, speed) in [
            ("phy0.0-ap0", "up", None),
            ("phy0.1-ap0", "up", None),
            ("zte-mld0", "up", None),
            ("lan1", "up", Some("2500")),
            ("lan2", "down", Some("-1")),
            ("lan5", "up", Some("1000")),
        ] {
            let p = root.join("sys/class/net").join(dev);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("operstate"), format!("{state}\n")).unwrap();
            if let Some(sp) = speed {
                fs::write(p.join("speed"), format!("{sp}\n")).unwrap();
            }
        }

        // 1. GET discovers wireless AP interfaces + SSID labels + physical LAN ports
        let get_r = handle_traffic_iface_limits_get(Some(&root), &board);
        assert_eq!(get_r.status, 200);
        let get_b = resp_text(&get_r);
        assert!(get_b.contains(r#""ifname":"phy0.0-ap0","label":"Ferro-2.4G""#), "{get_b}");
        assert!(get_b.contains(r#""ifname":"phy0.1-ap0","label":"Ferro-5G""#), "{get_b}");
        assert!(get_b.contains(r#""ifname":"zte-mld0","label":"Ferro-MLO""#), "{get_b}");
        assert!(get_b.contains(r#""ifname":"lan1","label":"LAN 1""#), "{get_b}");
        assert!(get_b.contains(r#""speed_mbps":2500"#), "{get_b}");
        assert!(get_b.contains(r#""ifname":"lan5","label":"LAN 5""#), "{get_b}");

        // 2. Reject invalid bandwidth (> 2500) and invalid/protected interface (br-lan) with 0 disk writes
        let bad_bw = handle_traffic_iface_limits_post(
            &post_req(
                "/api/traffic/iface-limits",
                r#"{"items":[{"kind":"lan_port","ifname":"lan1","label":"LAN 1","enabled":true,"up_mbps":2501,"down_mbps":100}]}"#,
                &[],
            ),
            Some(&root),
            &board,
            "req-bad-bw",
        );
        assert_eq!(bad_bw.status, 400);
        assert!(!root.join("etc/config/ferro_iface_limits").exists());

        let bad_if = handle_traffic_iface_limits_post(
            &post_req(
                "/api/traffic/iface-limits",
                r#"{"items":[{"kind":"lan_port","ifname":"br-lan","label":"Bridge","enabled":true,"up_mbps":100,"down_mbps":100}]}"#,
                &[],
            ),
            Some(&root),
            &board,
            "req-bad-if",
        );
        assert_eq!(bad_if.status, 400);

        // 3. Valid batch POST persists strictly valid UCI without creating /tmp/ferro-net-tx
        let ok_post = handle_traffic_iface_limits_post(
            &post_req(
                "/api/traffic/iface-limits",
                r#"{"items":[
                    {"kind":"ssid","ifname":"phy0.0-ap0","label":"Ferro-2.4G","enabled":true,"up_mbps":50,"down_mbps":120},
                    {"kind":"ssid","ifname":"zte-mld0","label":"Ferro-MLO","enabled":false,"up_mbps":0,"down_mbps":0},
                    {"kind":"lan_port","ifname":"lan1","label":"LAN 1","enabled":true,"up_mbps":500,"down_mbps":1000}
                ]}"#,
                &[],
            ),
            Some(&root),
            &board,
            "req-ok",
        );
        assert_eq!(ok_post.status, 200, "{}", resp_text(&ok_post));
        assert!(resp_text(&ok_post).contains(r#""active_count":2"#));
        assert!(!root.join("tmp/ferro-net-tx").exists(), "Class B must never trigger 90s tx");

        let uci_raw = fs::read_to_string(root.join("etc/config/ferro_iface_limits")).unwrap();
        assert!(validate_uci_strict(&uci_raw).is_ok(), "{uci_raw}");
        assert!(uci_raw.contains("config iface_limit 'phy0_0_ap0'"), "{uci_raw}");
        assert!(uci_raw.contains("option down_mbps '120'"), "{uci_raw}");
        assert!(uci_raw.contains("config iface_limit 'lan1'"), "{uci_raw}");

        // 4. Subsequent GET reflects persisted state
        let get_after = resp_text(&handle_traffic_iface_limits_get(Some(&root), &board));
        assert!(get_after.contains(r#""active_count":2"#), "{get_after}");
        assert!(
            get_after.contains(r#""ifname":"phy0.0-ap0","label":"Ferro-2.4G","band":"2.4G","ssid":"Ferro-2.4G","operstate":"up","speed_mbps":null,"present":true,"enabled":true,"up_mbps":50,"down_mbps":120"#),
            "{get_after}"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn absent_iface_limit_is_deferred_until_device_returns() {
        let root = make_sysroot("deferred");
        let board = test_board();
        let req = post_req("/api/traffic/iface-limits",
            r#"{"kind":"ssid","ifname":"zte-mld0","enabled":true,"down_mbps":80}"#, &[]);
        let post = handle_traffic_iface_limits_post(&req, Some(&root), &board, "t");
        assert_eq!(post.status, 200, "{}", resp_text(&post));
        let get = || resp_text(&handle_traffic_iface_limits_get(Some(&root), &board));
        for body in [resp_text(&post), get()] {
            assert!(body.contains(r#""configured_count":1"#) && body.contains(r#""applied_count":0"#));
            assert!(body.contains(r#""deferred_count":1"#) && body.contains(r#""status":"deferred""#));
        }
        fs::create_dir(root.join("sys/class/net/zte-mld0")).unwrap();
        assert!(get().contains(r#""applied_count":1"#));
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn iface_limits_tc_command_planning_and_selective_cleanup() {
        let both = IfaceLimitEntry {
            kind: "ssid".into(),
            ifname: "phy0.1-ap0".into(),
            label: "Guest-5G".into(),
            enabled: true,
            up_mbps: 100,
            down_mbps: 300,
        };
        let cmds = plan_tc_commands(&both, false);
        assert_eq!(cmds.len(), 4);
        assert_eq!(
            cmds[0].args,
            vec![
                "qdisc", "replace", "dev", "phy0.1-ap0", "root", "handle", "7f00:", "tbf",
                "rate", "300mbit", "burst", "600k", "latency", "50ms"
            ]
        );
        assert_eq!(cmds[1].args, vec!["qdisc", "add", "dev", "phy0.1-ap0", "clsact"]);
        assert!(cmds[1].ignore_err);
        assert_eq!(
            cmds[2].args,
            vec!["filter", "del", "dev", "phy0.1-ap0", "ingress", "pref", "49150"]
        );
        assert_eq!(
            cmds[3].args,
            vec![
                "filter", "replace", "dev", "phy0.1-ap0", "ingress", "pref", "49150", "handle",
                "0x7f01", "protocol", "all", "matchall", "action", "police", "rate", "100mbit",
                "burst", "200k", "drop"
            ]
        );

        // Disabled rule MUST NOT delete a foreign root qdisc (has_our_egress_qdisc=false)
        let disabled = IfaceLimitEntry {
            enabled: false,
            up_mbps: 100,
            down_mbps: 300,
            ..both.clone()
        };
        let cleanup_no_foreign = plan_tc_commands(&disabled, false);
        assert_eq!(cleanup_no_foreign.len(), 1);
        assert_eq!(
            cleanup_no_foreign[0].args,
            vec!["filter", "del", "dev", "phy0.1-ap0", "ingress", "pref", "49150"]
        );

        // Disabled rule DOES delete our own 7f00: root qdisc when present
        let cleanup_ours = plan_tc_commands(&disabled, true);
        assert_eq!(cleanup_ours.len(), 2);
        assert_eq!(
            cleanup_ours[0].args,
            vec!["qdisc", "del", "dev", "phy0.1-ap0", "root", "handle", "7f00:"]
        );
        assert!(tc_output_has_managed_egress(
            "qdisc tbf 7f00: root refcnt 2 rate 300Mbit burst 600Kb lat 50ms\nqdisc clsact ffff: parent ffff:fff1\n"
        ));
        assert!(!tc_output_has_managed_egress(
            "qdisc fq_codel 0: root refcnt 2 limit 10240p\nqdisc clsact ffff: parent ffff:fff1\n"
        ));
    }

    #[test]
    fn scheduled_reboot_cron_tag_isolation_preserves_other_user_jobs() {
        let root = make_sysroot("sched_reboot");
        let board = test_board();
        let cron_file = root.join("etc/crontabs/root");

        let initial_cron = "\
# user custom backup job
30 2 * * * /usr/local/bin/my-backup.sh
*/15 * * * * /usr/bin/ddns-check
";
        fs::write(&cron_file, initial_cron).unwrap();

        // 1. Enable daily reboot at 04:15
        let r_daily = handle_system_scheduled_reboot_post(
            &post_req(
                "/api/system/scheduled-reboot",
                r#"{"enabled":true,"cycle":"daily","weekday":0,"hour":4,"minute":15}"#,
                &[],
            ),
            Some(&root),
            &board,
            "rb-1",
        );
        assert_eq!(r_daily.status, 200, "{}", resp_text(&r_daily));
        let raw1 = fs::read_to_string(&cron_file).unwrap();
        assert!(raw1.contains("# user custom backup job"), "{raw1}");
        assert!(raw1.contains("30 2 * * * /usr/local/bin/my-backup.sh"), "{raw1}");
        assert!(raw1.contains("*/15 * * * * /usr/bin/ddns-check"), "{raw1}");
        assert!(
            raw1.contains("15 4 * * * sleep 70 && touch /etc/banner && /sbin/reboot # ferro-scheduled-reboot"),
            "{raw1}"
        );

        // 2. Switch to weekly (Wednesday = 3) at 03:45 -> replaces ONLY tagged line (no duplicates)
        let r_weekly = handle_system_scheduled_reboot_post(
            &post_req(
                "/api/system/scheduled-reboot",
                r#"{"enabled":true,"cycle":"weekly","weekday":3,"hour":3,"minute":45}"#,
                &[],
            ),
            Some(&root),
            &board,
            "rb-2",
        );
        assert_eq!(r_weekly.status, 200);
        let raw2 = fs::read_to_string(&cron_file).unwrap();
        assert_eq!(raw2.matches("# ferro-scheduled-reboot").count(), 1, "{raw2}");
        assert!(
            raw2.contains("45 3 * * 3 sleep 70 && touch /etc/banner && /sbin/reboot # ferro-scheduled-reboot"),
            "{raw2}"
        );
        assert!(raw2.contains("30 2 * * * /usr/local/bin/my-backup.sh"), "{raw2}");

        // 3. GET parses weekly schedule accurately & reports 2 preserved user jobs
        let g = resp_text(&handle_system_scheduled_reboot_get(Some(&root), &board));
        assert!(g.contains(r#""enabled":true"#), "{g}");
        assert!(g.contains(r#""cycle":"weekly""#), "{g}");
        assert!(g.contains(r#""weekday":3"#), "{g}");
        assert!(g.contains(r#""hour":3"#), "{g}");
        assert!(g.contains(r#""minute":45"#), "{g}");
        assert!(g.contains(r#""other_jobs_count":2"#), "{g}");

        // 4. Disable removes ONLY managed reboot entry, keeping all user lines intact
        let r_off = handle_system_scheduled_reboot_post(
            &post_req(
                "/api/system/scheduled-reboot",
                r#"{"enabled":false,"cycle":"weekly","weekday":3,"hour":3,"minute":45}"#,
                &[],
            ),
            Some(&root),
            &board,
            "rb-3",
        );
        assert_eq!(r_off.status, 200);
        let raw3 = fs::read_to_string(&cron_file).unwrap();
        assert!(!raw3.contains("# ferro-scheduled-reboot"), "{raw3}");
        assert!(raw3.contains("30 2 * * * /usr/local/bin/my-backup.sh"), "{raw3}");
        assert!(raw3.contains("*/15 * * * * /usr/bin/ddns-check"), "{raw3}");

        // 5. Validation rejects out-of-range weekday/hour/minute/cycle
        for bad_json in [
            r#"{"enabled":true,"cycle":"monthly","weekday":0,"hour":4,"minute":0}"#,
            r#"{"enabled":true,"cycle":"weekly","weekday":7,"hour":4,"minute":0}"#,
            r#"{"enabled":true,"cycle":"daily","weekday":0,"hour":24,"minute":0}"#,
            r#"{"enabled":true,"cycle":"daily","weekday":0,"hour":4,"minute":60}"#,
        ] {
            let r = handle_system_scheduled_reboot_post(
                &post_req("/api/system/scheduled-reboot", bad_json, &[]),
                Some(&root),
                &board,
                "rb-bad",
            );
            assert_eq!(r.status, 400, "{bad_json} -> {}", resp_text(&r));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn web_port_validation_class_a_tx_redirect_url_and_rollback() {
        let root = make_sysroot("web_port");
        let board = test_board();
        let uhttpd_orig = "\
config uhttpd 'main'
\tlist listen_http '0.0.0.0:80'
\tlist listen_http '[::]:80'
\tlist listen_https '0.0.0.0:443'
\tlist listen_https '[::]:443'
\toption redirect_https '0'
\toption home '/www'
\toption cert '/etc/uhttpd.crt'
\toption key '/etc/uhttpd.key'
";
        fs::write(root.join("etc/config/uhttpd"), uhttpd_orig).unwrap();
        fs::write(
            root.join("etc/config/dropbear"),
            "config dropbear\n\toption Port '2222'\n",
        )
        .unwrap();

        // 1. GET reports native ferro-apid HTTP mode on port 80
        let g0 = resp_text(&handle_system_web_port_get(Some(&root), &board));
        assert!(g0.contains(r#""http_port":80"#), "{g0}");
        assert!(g0.contains(r#""https_port":443"#), "{g0}");
        assert!(g0.contains(r#""listener_mode":"ferro_apid_http""#), "{g0}");
        assert!(g0.contains(r#""rollback_timeout_s":90"#), "{g0}");

        // 2. Reject reserved, conflicting, out-of-range, and HTTP==HTTPS colliding ports (0 disk writes)
        for bad_body in [
            r#"{"http_port":22}"#,
            r#"{"http_port":53}"#,
            r#"{"http_port":443}"#,
            r#"{"http_port":51820}"#,
            r#"{"http_port":2222}"#,                  // active Dropbear SSH port collision
            r#"{"http_port":8443,"https_port":8443}"#, // HTTP/HTTPS collision
            r#"{"http_port":8080,"https_port":80}"#,
            r#"{"http_port":999}"#,
            r#"{"http_port":70000}"#,
        ] {
            let r = handle_system_web_port_post(
                &post_req("/api/system/web-port", bad_body, &[("host", "192.168.10.1")]),
                Some(&root),
                &board,
                "wp-bad",
            );
            assert_eq!(r.status, 400, "{bad_body} -> {}", resp_text(&r));
        }
        assert_eq!(
            fs::read_to_string(root.join("etc/config/uhttpd")).unwrap(),
            uhttpd_orig
        );
        assert!(!root.join("tmp/ferro-net-tx").exists());

        // 3. Valid port change (80 -> 8080, 443 -> 8443) creates Class A 90s TX with redirect_url
        let ok = handle_system_web_port_post(
            &post_req(
                "/api/system/web-port",
                r#"{"http_port":8080,"https_port":8443}"#,
                &[("host", "192.168.10.1")],
            ),
            Some(&root),
            &board,
            "wp-ok",
        );
        assert_eq!(ok.status, 200, "{}", resp_text(&ok));
        let ok_b = resp_text(&ok);
        assert!(ok_b.contains(r#""confirm_required":true"#), "{ok_b}");
        assert!(ok_b.contains(r#""rollback_timeout_s":90"#), "{ok_b}");
        assert!(
            ok_b.contains(r#""redirect_url":"http://192.168.10.1:8080/""#),
            "{ok_b}"
        );
        assert!(ok_b.contains(r#""tx":{"#), "{ok_b}");

        let uh_after = fs::read_to_string(root.join("etc/config/uhttpd")).unwrap();
        assert!(uh_after.contains("list listen_http '0.0.0.0:8080'"), "{uh_after}");
        assert!(uh_after.contains("list listen_http '[::]:8080'"), "{uh_after}");
        assert!(uh_after.contains("list listen_https '0.0.0.0:8443'"), "{uh_after}");
        assert!(uh_after.contains("list listen_https '[::]:8443'"), "{uh_after}");
        assert!(uh_after.contains("option cert '/etc/uhttpd.crt'"), "{uh_after}");

        // Reject colliding http_port=8443 against persisted https_port=8443
        let collide_existing = handle_system_web_port_post(
            &post_req(
                "/api/system/web-port",
                r#"{"http_port":8443}"#,
                &[("host", "192.168.10.1:8080")],
            ),
            Some(&root),
            &board,
            "wp-collide",
        );
        assert_eq!(collide_existing.status, 400);

        // 4. Class A rollback cleanly restores original /etc/config/uhttpd (ports 80 & 443)
        let st_before = tx_status(Some(&root));
        assert!(st_before.pending);
        assert_eq!(
            st_before.redirect_url.as_deref(),
            Some("http://192.168.10.1:8080/")
        );

        let rb = rollback_tx(Some(&root), Some(&st_before.tx_id), None).expect("rollback web-port tx");
        assert_eq!(rb.phase, "rolled_back");
        assert_eq!(
            fs::read_to_string(root.join("etc/config/uhttpd")).unwrap(),
            uhttpd_orig
        );
        let g_restored = resp_text(&handle_system_web_port_get(Some(&root), &board));
        assert!(g_restored.contains(r#""http_port":80"#), "{g_restored}");
        assert!(g_restored.contains(r#""https_port":443"#), "{g_restored}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn web_port_https_mode_builds_https_redirect_url() {
        let root = make_sysroot("web_port_https");
        let board = test_board();
        fs::write(
            root.join("etc/config/uhttpd"),
            "\
config uhttpd 'main'
\tlist listen_http '0.0.0.0:80'
\tlist listen_https '0.0.0.0:443'
\toption redirect_https '1'
\toption cert '/etc/uhttpd.crt'
\toption key '/etc/uhttpd.key'
",
        )
        .unwrap();
        fs::write(root.join("etc/uhttpd.crt"), "CERT\n").unwrap();
        fs::write(root.join("etc/uhttpd.key"), "KEY\n").unwrap();

        let ok = handle_system_web_port_post(
            &post_req(
                "/api/system/web-port",
                r#"{"http_port":8080,"https_port":8443}"#,
                &[
                    ("host", "192.168.10.1"),
                    ("x-forwarded-proto", "https"),
                ],
            ),
            Some(&root),
            &board,
            "wp-https",
        );
        assert_eq!(ok.status, 200, "{}", resp_text(&ok));
        let ok_b = resp_text(&ok);
        assert!(
            ok_b.contains(r#""redirect_url":"https://192.168.10.1:8443/""#),
            "{ok_b}"
        );
        assert!(ok_b.contains(r#""listener_mode":"uhttpd_https""#), "{ok_b}");

        let st = tx_status(Some(&root));
        let _ = rollback_tx(Some(&root), Some(&st.tx_id), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn iface_limits_single_upsert_delete_and_strict_number_validation() {
        let root = make_sysroot("iface_single");
        let board = test_board();

        // Single-entry upsert creates /etc/config/ferro_iface_limits
        let r1 = handle_traffic_iface_limits_post(
            &post_req(
                "/api/traffic/iface-limits",
                r#"{"kind":"lan_port","ifname":"lan2","label":"LAN 2","enabled":true,"up_mbps":200,"down_mbps":400}"#,
                &[],
            ),
            Some(&root),
            &board,
            "s-1",
        );
        assert_eq!(r1.status, 200, "{}", resp_text(&r1));

        // Second single-entry upsert preserves lan2
        let r2 = handle_traffic_iface_limits_post(
            &post_req(
                "/api/traffic/iface-limits",
                r#"{"kind":"ssid","ifname":"phy0.0-ap0","label":"Guest","enabled":true,"up_mbps":20,"down_mbps":50}"#,
                &[],
            ),
            Some(&root),
            &board,
            "s-2",
        );
        assert_eq!(r2.status, 200);
        let saved = load_iface_limits_uci(Some(&root));
        assert_eq!(saved.len(), 2);

        // Negative / float / garbage up_mbps MUST be rejected with 400 (never silently coerced to 0)
        for bad in [
            r#"{"kind":"lan_port","ifname":"lan2","enabled":true,"up_mbps":-5,"down_mbps":100}"#,
            r#"{"kind":"lan_port","ifname":"lan2","enabled":true,"up_mbps":12.5,"down_mbps":100}"#,
            r#"{"kind":"lan_port","ifname":"lan2","enabled":true,"up_mbps":"fast","down_mbps":100}"#,
            r#"{"kind":"ssid","ifname":"lan1","enabled":true,"up_mbps":10,"down_mbps":10}"#,
        ] {
            let rb = handle_traffic_iface_limits_post(
                &post_req("/api/traffic/iface-limits", bad, &[]),
                Some(&root),
                &board,
                "s-bad",
            );
            assert_eq!(rb.status, 400, "{bad} -> {}", resp_text(&rb));
        }

        // Delete action removes only lan2
        let del = handle_traffic_iface_limits_post(
            &post_req("/api/traffic/iface-limits", r#"{"action":"delete","ifname":"lan2"}"#, &[]),
            Some(&root),
            &board,
            "s-del",
        );
        assert_eq!(del.status, 200);
        let after = load_iface_limits_uci(Some(&root));
        assert_eq!(after.len(), 1);
        assert_eq!(after[0].ifname, "phy0.0-ap0");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn orphan_reboot_markers_preserve_non_reboot_jobs_verbatim() {
        for tail in ["", "\n0 1 * * * /sbin/reboot\n", "15 3 * * * /usr/bin/logger daily-check\n",
            "15 3 * * * logger /sbin/reboot\r\n", "15 3 * * * logger hi # ferro-auto-reboot\n"] {
            let raw = format!("# ferro-scheduled-reboot\n{tail}");
            assert!(!parse_scheduled_reboot_from_crontab(&raw).enabled);
            assert_eq!(rewrite_crontab_scheduled_reboot(&raw, false, "daily", 0, 0, 0).0, raw);
        }
        let raw = "# ferro-scheduled-reboot\n15 3 * * * /sbin/reboot\n# keep\n";
        assert!(parse_scheduled_reboot_from_crontab(raw).enabled);
        assert_eq!(strip_managed_reboot_cron_lines(raw), "# keep\n");
    }

    #[test]
    fn cron_text_version_conflict_preserves_newer_schedule() {
        let root = make_sysroot("cron_conflict");
        let board = test_board();
        let path = root.join("etc/crontabs/root");
        let get = crate::domains_ops::handle_system_cron_get(Some(&root), &board);
        let version = extract_json_string(&resp_text(&get), "version").unwrap();
        let jobs = "# ferro-scheduled-reboot\n15 3 * * * logger /sbin/reboot\n";
        fs::write(&path, jobs).unwrap();
        let post = |body| crate::domains_ops::handle_system_cron_post(
            &post_req("/api/system/cron", body, &[]), Some(&root), &board, "t",
        );
        let stale = format!(r#"{{"content":"","version":"{version}"}}"#);
        assert_eq!(post(&stale).status, 409);
        assert_eq!(post(r#"{"action":"set_reboot","mode":"off"}"#).status, 200);
        assert_eq!(fs::read_to_string(path).unwrap(), jobs);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cron_second_write_failure_restores_first_file() {
        let root = make_sysroot("cron_write_failure");
        let cfg = root.join("etc/config/ferro_power_save");
        fs::write(&cfg, "# original\n").unwrap();
        // A valid filename whose atomic temp sibling exceeds NAME_MAX (also works as root).
        let too_long = format!("/etc/crontabs/{}", "x".repeat(250));
        let bundle = TxBundle::new("cron")
            .with_file(TxFileChange::file("/etc/config/ferro_power_save", "# changed\n", 0o644))
            .with_file(TxFileChange::file(too_long, "# new\n", 0o600));
        let err = apply_cron_bundle(Some(&root), &bundle, None).unwrap_err();
        assert_eq!(err.code, "TX_WRITE_ERROR");
        assert_eq!(fs::read_to_string(cfg).unwrap(), "# original\n");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn cron_reload_failure_rolls_back_both_files() {
        let root = make_sysroot("cron_rollback");
        let path = root.join("etc/crontabs/root");
        fs::write(&path, "# original\n").unwrap();
        let bundle = TxBundle::new("cron")
            .with_file(TxFileChange::uci("ferro_power_save", "/etc/config/ferro_power_save",
                "config power_save 'main'\n", 0o644))
            .with_file(TxFileChange::file("/etc/crontabs/root", "# changed\n", 0o600));
        let err = apply_cron_bundle(Some(&root), &bundle, Some("/usr/bin/false")).unwrap_err();
        assert!(err.message.contains("cron reload"), "{err}");
        assert_eq!(fs::read_to_string(path).unwrap(), "# original\n");
        assert!(!root.join("etc/config/ferro_power_save").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn scheduled_reboot_migrates_legacy_entry_and_rejects_malformed_numbers() {
        let root = make_sysroot("sched_legacy");
        let board = test_board();
        let cron_file = root.join("etc/crontabs/root");
        fs::write(
            &cron_file,
            "\
# FerroOS 定时重启
0 4 * * * sleep 70 && touch /etc/banner && /sbin/reboot
5 1 * * * /usr/bin/keep-me
",
        )
        .unwrap();

        let g0 = resp_text(&handle_system_scheduled_reboot_get(Some(&root), &board));
        assert!(g0.contains(r#""enabled":true"#), "{g0}");
        assert!(g0.contains(r#""other_jobs_count":1"#), "{g0}");

        for bad in [
            r#"{"enabled":true,"cycle":"weekly","weekday":-1,"hour":4,"minute":0}"#,
            r#"{"enabled":true,"cycle":"daily","hour":"abc","minute":0}"#,
            r#"{"enabled":true,"cycle":"daily","hour":4,"minute":-5}"#,
        ] {
            let r = handle_system_scheduled_reboot_post(
                &post_req("/api/system/scheduled-reboot", bad, &[]),
                Some(&root),
                &board,
                "leg-bad",
            );
            assert_eq!(r.status, 400, "{bad}");
        }

        let r_ok = handle_system_scheduled_reboot_post(
            &post_req(
                "/api/system/scheduled-reboot",
                r#"{"enabled":true,"cycle":"daily","hour":5,"minute":30}"#,
                &[],
            ),
            Some(&root),
            &board,
            "leg-ok",
        );
        assert_eq!(r_ok.status, 200);
        let after = fs::read_to_string(&cron_file).unwrap();
        assert!(!after.contains("# FerroOS 定时重启"), "{after}");
        assert_eq!(after.matches("# ferro-scheduled-reboot").count(), 1, "{after}");
        assert!(
            after.contains("30 5 * * * sleep 70 && touch /etc/banner && /sbin/reboot # ferro-scheduled-reboot"),
            "{after}"
        );
        assert!(after.contains("5 1 * * * /usr/bin/keep-me"), "{after}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn iface_limits_excludes_eth0_conduit_wan_iptv_foreign_bridge_and_virtual_eth() {
        let root = make_sysroot("iface_lan_guard");
        let board = test_board();

        fs::write(
            root.join("etc/config/network"),
            "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'lan3'
\toption proto 'pppoe'

config interface 'wan2'
\toption device 'eth1'
\toption proto 'dhcp'

config device
\toption name 'br-iptv'
\toption type 'bridge'
\tlist ports 'lan2'

config device
\toption name 'br-wan-bridge'
\toption type 'bridge'
\tlist ports 'lan4'

config device 'zx201_conduit'
\toption name 'zx201_conduit'
\toption device 'eth0'
",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/zte_iptv"),
            "config iptv 'main'\n\tlist _pulled_ports 'lan5'\n",
        )
        .unwrap();

        for dev in ["lan1", "lan2", "lan3", "lan4", "lan5", "eth0", "eth1", "eth9"] {
            let p = root.join("sys/class/net").join(dev);
            fs::create_dir_all(&p).unwrap();
            fs::write(p.join("operstate"), "up\n").unwrap();
        }
        // Mark eth9 as a virtual Linux netdev
        fs::create_dir_all(root.join("sys/devices/virtual/net/eth9")).unwrap();

        // 1. GET discovers ONLY genuine wired LAN port `lan1`, excluding all protected/non-LAN ports
        let get_b = resp_text(&handle_traffic_iface_limits_get(Some(&root), &board));
        assert!(get_b.contains(r#""ifname":"lan1""#), "{get_b}");
        for blocked in ["lan2", "lan3", "lan4", "lan5", "eth0", "eth1", "eth9"] {
            assert!(
                !get_b.contains(&format!(r#""ifname":"{blocked}""#)),
                "disallowed port '{blocked}' leaked into discovery: {get_b}"
            );
        }

        // 2. POST rejects every disallowed port with 400 VALIDATION_ERROR and 0 disk writes
        for blocked in ["eth0", "eth1", "eth9", "lan2", "lan3", "lan4", "lan5"] {
            let body = format!(
                r#"{{"items":[{{"kind":"lan_port","ifname":"{blocked}","enabled":true,"up_mbps":100,"down_mbps":100}}]}}"#
            );
            let r = handle_traffic_iface_limits_post(
                &post_req("/api/traffic/iface-limits", &body, &[]),
                Some(&root),
                &board,
                "guard-bad",
            );
            assert_eq!(r.status, 400, "port '{blocked}' must be rejected: {}", resp_text(&r));
        }
        assert!(
            !root.join("etc/config/ferro_iface_limits").exists(),
            "rejected POST must write 0 files"
        );

        // 3. POST accepts genuine LAN port `lan1`
        let ok = handle_traffic_iface_limits_post(
            &post_req(
                "/api/traffic/iface-limits",
                r#"{"items":[{"kind":"lan_port","ifname":"lan1","label":"LAN 1","enabled":true,"up_mbps":200,"down_mbps":500}]}"#,
                &[],
            ),
            Some(&root),
            &board,
            "guard-ok",
        );
        assert_eq!(ok.status, 200, "{}", resp_text(&ok));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn web_port_http_only_preserves_absent_listen_https_and_rejects_negative() {
        let root = make_sysroot("web_port_http_only");
        let board = test_board();
        fs::write(
            root.join("etc/config/uhttpd"),
            "config uhttpd 'main'\n\tlist listen_http '0.0.0.0:80'\n\toption redirect_https '0'\n",
        )
        .unwrap();

        let bad = handle_system_web_port_post(
            &post_req("/api/system/web-port", r#"{"http_port":-80}"#, &[]),
            Some(&root),
            &board,
            "wp-neg",
        );
        assert_eq!(bad.status, 400);

        let ok = handle_system_web_port_post(
            &post_req(
                "/api/system/web-port",
                r#"{"http_port":8088}"#,
                &[("host", "192.168.10.1")],
            ),
            Some(&root),
            &board,
            "wp-http-only",
        );
        assert_eq!(ok.status, 200, "{}", resp_text(&ok));
        let rendered = fs::read_to_string(root.join("etc/config/uhttpd")).unwrap();
        assert!(rendered.contains("list listen_http '0.0.0.0:8088'"), "{rendered}");
        assert!(!rendered.contains("listen_https"), "should not fabricate listen_https when absent: {rendered}");

        let st = tx_status(Some(&root));
        let _ = rollback_tx(Some(&root), Some(&st.tx_id), None);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_uds_routes_dispatch_all_oem_ops_endpoints() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        use crate::auth::AuthConfig;
        use crate::server::{ApidConfig, ApidServer};

        let dir = PathBuf::from(format!("/tmp/fa4_oem_e2e_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("etc/config")).unwrap();
        fs::create_dir_all(sys.join("etc/crontabs")).unwrap();
        fs::create_dir_all(sys.join("sys/class/net/lan1")).unwrap();
        fs::write(sys.join("sys/class/net/lan1/operstate"), "up\n").unwrap();
        fs::write(sys.join("sys/class/net/lan1/speed"), "2500\n").unwrap();
        fs::write(
            sys.join("etc/config/uhttpd"),
            "config uhttpd 'main'\n\tlist listen_http '0.0.0.0:80'\n\tlist listen_https '0.0.0.0:443'\n\toption redirect_https '0'\n",
        )
        .unwrap();

        let sock = dir.join("apid.sock");
        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sys.clone()),
            auth: AuthConfig::for_test_only("root", "TestPass#5"),
            blackbox_interval_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        let login_body = r#"{"username":"root","password":"TestPass#5"}"#;
        let login_resp = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login_resp.starts_with("HTTP/1.1 200 OK"), "{login_resp}");
        let cookie = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();
        let csrf = extract_json_string(login_resp.split_once("\r\n\r\n").unwrap().1, "csrf_token").unwrap();

        let do_get = |path: &str| {
            send(&format!(
                "GET {path} HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
            ))
        };
        let do_post = |path: &str, body: &str| {
            send(&format!(
                "POST {path} HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            ))
        };

        // 1. /api/traffic/iface-limits GET + POST
        let il_get = do_get("/api/traffic/iface-limits");
        assert!(il_get.starts_with("HTTP/1.1 200 OK") && il_get.contains(r#""ifname":"lan1""#), "{il_get}");
        let il_post = do_post(
            "/api/traffic/iface-limits",
            r#"{"items":[{"kind":"lan_port","ifname":"lan1","label":"LAN 1","enabled":true,"up_mbps":300,"down_mbps":600}]}"#,
        );
        assert!(il_post.starts_with("HTTP/1.1 200 OK") && il_post.contains(r#""active_count":1"#), "{il_post}");

        // 2. /api/system/scheduled-reboot GET + POST
        let rb_post = do_post(
            "/api/system/scheduled-reboot",
            r#"{"enabled":true,"cycle":"daily","hour":4,"minute":30}"#,
        );
        assert!(rb_post.starts_with("HTTP/1.1 200 OK") && rb_post.contains("# ferro-scheduled-reboot"), "{rb_post}");
        let rb_get = do_get("/api/system/scheduled-reboot");
        assert!(rb_get.starts_with("HTTP/1.1 200 OK") && rb_get.contains(r#""minute":30"#), "{rb_get}");

        // 3. /api/system/web-port GET + POST + rollback
        let wp_get = do_get("/api/system/web-port");
        assert!(wp_get.starts_with("HTTP/1.1 200 OK") && wp_get.contains(r#""http_port":80"#), "{wp_get}");
        let wp_post = do_post(
            "/api/system/web-port",
            r#"{"http_port":8080,"https_port":8443}"#,
        );
        assert!(wp_post.starts_with("HTTP/1.1 200 OK") && wp_post.contains(r#""confirm_required":true"#), "{wp_post}");
        let st = tx_status(Some(&sys));
        assert!(st.pending);
        let _ = rollback_tx(Some(&sys), Some(&st.tx_id), None);

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
