// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 3: Physical LAN/WAN Port Access / Trunk / Hybrid / Passthrough VLAN Matrix.
//!
//! Manages OpenWrt 25.12 DSA `bridge-vlan` sections on the management bridge (`br-lan`)
//! with:
//! - Lossless `/etc/config/network` inspection and atomic rewriting (preserving untouched
//!   interfaces, PPPoE credentials, comments, and other bridges such as `br-wan-bridge`/`br-iptv`).
//! - Strict in-memory validation BEFORE any disk write (VLAN 1..=4094, <=16 VLANs per port,
//!   known bridge/board physical ports, RTL8372N DSA reserved VID guard, mode invariants).
//! - Management lockout guard requiring at least one wired LAN port to remain untagged/PVID
//!   on the LAN management VLAN (default VLAN 1) unless `confirm_risky: true`.
//! - Class A 90s auto-rollback transaction (`commit_timed_tx`, `ReloadHook::Network`) so
//!   misconfigured VLAN matrices can never permanently brick management access.
//! - One-click preset generators (`single_cable_iptv`, `reset_transparent`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::uci::validate_uci_strict;
use ferro_sys::json::JsonWriter;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, is_wired_lan_port, lock_net_op, write_board_header,
};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::sys::is_live_openwrt_sysroot;
use crate::infra::tx::{
    commit_timed_tx, confirm_tx, rollback_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_network_uci;
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::wan_mode::{
    net_tx_status, network_uci_path, read_network_uci_strict, schedule_live_network_reload,
    UciDocument, UciSection,
};

pub const MIN_VLAN_ID: u16 = 1;
pub const MAX_VLAN_ID: u16 = 4094;
pub const MAX_VLANS_PER_PORT: usize = 16;
pub const DEFAULT_MGMT_VLAN: u16 = 1;
pub const DEFAULT_IPTV_VLAN: u16 = 43;
const MAX_CONFIG_FILE_BYTES: usize = 512 * 1024;

/// Per-port VLAN operating mode aligned with OEM `port_net_vlan_t.gch` + OpenWrt 25.12 DSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PortVlanMode {
    Transparent,
    Access,
    Trunk,
    Hybrid,
}

impl PortVlanMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Transparent => "transparent",
            Self::Access => "access",
            Self::Trunk => "trunk",
            Self::Hybrid => "hybrid",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "transparent" | "passthrough" => Some(Self::Transparent),
            "access" => Some(Self::Access),
            "trunk" => Some(Self::Trunk),
            "hybrid" => Some(Self::Hybrid),
            _ => None,
        }
    }
}

/// Read-side representation of one physical switch/Ethernet port in the VLAN matrix.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortVlanEntry {
    pub port: String,
    pub label: String,
    pub speed_label: String,
    pub max_mbps: u32,
    pub carrier: Option<bool>,
    pub operstate: String,
    pub speed_mbps: Option<u64>,
    pub mode: PortVlanMode,
    pub pvid: u16,
    pub tagged_vlans: Vec<u16>,
}

/// Summary of one `config bridge-vlan` section on the management bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeVlanSummary {
    pub vlan: u16,
    pub device: String,
    pub local: bool,
    pub ports: Vec<String>,
}

/// Full parsed matrix returned by `GET /api/wan/port-vlan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortVlanMatrix {
    pub bridge: String,
    pub vlan_filtering: bool,
    pub mgmt_vlan: u16,
    pub lan_device: String,
    pub reserved_vlans: Vec<u16>,
    pub ports: Vec<PortVlanEntry>,
    pub vlans: Vec<BridgeVlanSummary>,
}

/// Write-side per-port configuration submitted to `POST /api/wan/port-vlan`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortVlanConfigInput {
    pub port: String,
    pub mode: PortVlanMode,
    pub pvid: u16,
    pub tagged_vlans: Vec<u16>,
}

/// Full parsed apply request (either explicit matrix or preset-generated).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortVlanApplyRequest {
    pub vlan_filtering: Option<bool>,
    pub mgmt_vlan: Option<u16>,
    pub ports: Vec<PortVlanConfigInput>,
    pub confirm_risky: bool,
}

/// Structured preset options for one-click generators.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PresetOptions {
    pub mgmt_vlan: Option<u16>,
    pub iptv_vlan: Option<u16>,
    pub trunk_port: Option<String>,
    pub iptv_access_port: Option<String>,
}

// ---------------------------------------------------------------------------
// Port & UCI parsing helpers
// ---------------------------------------------------------------------------

fn port_base(tok: &str) -> &str {
    tok.split(':').next().unwrap_or("").trim()
}

fn split_valid_vlan_suffix(name: &str) -> Option<(&str, u16)> {
    let (base, suffix) = name.rsplit_once('.')?;
    if base.is_empty() || suffix.is_empty() || !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let vid = suffix.parse::<u16>().ok()?;
    (MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vid).then_some((base, vid))
}

fn is_truthy(val: Option<&str>) -> bool {
    matches!(val, Some("1" | "true" | "yes" | "on"))
}

fn is_falsy(val: Option<&str>) -> bool {
    matches!(val, Some("0" | "false" | "no" | "off"))
}

fn is_configurable_physical_port(
    name: &str,
    doc: &UciDocument,
    bridge: &str,
    sysroot: Option<&Path>,
    check_sysfs: bool,
) -> bool {
    let base = port_base(name);
    if base.is_empty() || base.len() > 15 || base.contains('.') {
        return false;
    }
    if !base
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return false;
    }
    if matches!(
        base.to_ascii_lowercase().as_str(),
        "all" | "default" | "any"
    ) {
        return false;
    }
    is_wired_lan_port(doc, sysroot, bridge, base, check_sysfs)
}

fn read_sys_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn scan_dt_for_rtl8372n(dir: &Path, depth: usize) -> bool {
    if depth >= 1 {
        if let Ok(bytes) = fs::read(dir.join("compatible")) {
            if bytes
                .windows(b"zte,zx279133-rtl8372n".len())
                .any(|w| w == b"zte,zx279133-rtl8372n")
            {
                return true;
            }
        }
    }
    if depth >= 3 {
        return false;
    }
    fs::read_dir(dir).ok().is_some_and(|rd| {
        rd.flatten()
            .map(|e| e.path())
            .any(|p| p.is_dir() && scan_dt_for_rtl8372n(&p, depth + 1))
    })
}

fn detect_dsa_reserved_vids(sysroot: Option<&Path>) -> Vec<u16> {
    let mdio_dir = resolve_in_sysroot(sysroot, "/sys/bus/mdio_bus/drivers/rtl8372n");
    if let Ok(rd) = fs::read_dir(&mdio_dir) {
        if rd
            .flatten()
            .any(|e| e.file_name().to_str().is_some_and(|n| n.contains(':')) && e.path().exists())
        {
            return vec![59, 60, 61, 62];
        }
    }
    for base in ["/proc/device-tree", "/sys/firmware/devicetree/base"] {
        if scan_dt_for_rtl8372n(&resolve_in_sysroot(sysroot, base), 0) {
            return vec![59, 60, 61, 62];
        }
    }
    Vec::new()
}

fn resolve_mgmt_bridge(doc: &UciDocument) -> (String, u16, bool, String) {
    let raw = doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        .and_then(|s| {
            s.get_option("device")
                .filter(|v| !v.trim().is_empty())
                .or_else(|| s.get_option("ifname").filter(|v| !v.trim().is_empty()))
        })
        .unwrap_or("br-lan");
    let first = raw.split_ascii_whitespace().next().unwrap_or("br-lan");
    match split_valid_vlan_suffix(first) {
        Some((base, vid)) => (base.to_string(), vid, true, first.to_string()),
        None => (first.to_string(), DEFAULT_MGMT_VLAN, false, first.to_string()),
    }
}

fn find_bridge_section<'a>(doc: &'a UciDocument, bridge: &str) -> Option<&'a UciSection> {
    doc.sections
        .iter()
        .find(|s| s.stype == "device" && s.get_option("name") == Some(bridge))
}

fn collect_bridge_raw_ports(doc: &UciDocument, bridge: &str) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(br_sec) = find_bridge_section(doc, bridge) {
        for raw in br_sec.get_list("ports") {
            let base = port_base(&raw);
            if !base.is_empty() && !out.iter().any(|p| p == base) {
                out.push(base.to_string());
            }
        }
    }
    out
}

/// Discover configurable physical ports for `br-lan` from UCI `br-lan` ports,
/// falling back to `BoardCapabilities` (`ports`, `lan_ifnames`, `discovered_nics`)
/// and live `/sys/class/net/<bridge>/brif` when UCI has no port list yet.
/// Reuses `domains_net::is_wired_lan_port` so ports owned by other bridges,
/// IPTV `_pulled_ports`, active Ethernet WAN, virtual netdevs, and UCI
/// `8021q`/`macvlan`/`bridge` devices are consistently excluded.
pub(crate) fn discover_matrix_ports(
    doc: &UciDocument,
    bridge: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> Vec<String> {
    let check_sysfs = sysroot.is_none() || resolve_in_sysroot(sysroot, "/sys/class/net").is_dir();
    let mut ports = Vec::new();
    for p in collect_bridge_raw_ports(doc, bridge) {
        if is_configurable_physical_port(&p, doc, bridge, sysroot, check_sysfs)
            && !ports.iter().any(|x| x == &p)
        {
            ports.push(p);
        }
    }
    if !ports.is_empty() {
        return ports;
    }

    // Fallback 1: board HAL port table (excluding PON/FTTR)
    for bp in &board.ports {
        if matches!(bp.kind, "pon" | "fttr") || matches!(bp.role, "pon" | "fttr") {
            continue;
        }
        if is_configurable_physical_port(&bp.id, doc, bridge, sysroot, check_sysfs)
            && !ports.iter().any(|x| x == &bp.id)
        {
            ports.push(bp.id.clone());
        }
    }
    if !ports.is_empty() {
        return ports;
    }

    // Fallback 2: static board lan_ifnames
    for &lan in board.lan_ifnames {
        if is_configurable_physical_port(lan, doc, bridge, sysroot, check_sysfs)
            && !ports.iter().any(|x| x == lan)
        {
            ports.push(lan.to_string());
        }
    }
    if !ports.is_empty() {
        return ports;
    }

    // Fallback 3: dynamically discovered physical NICs
    for nic in &board.discovered_nics {
        if is_configurable_physical_port(&nic.name, doc, bridge, sysroot, check_sysfs)
            && !ports.iter().any(|x| x == &nic.name)
        {
            ports.push(nic.name.clone());
        }
    }
    if !ports.is_empty() {
        return ports;
    }

    // Fallback 4: live sysfs brif entries
    let brif = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{bridge}/brif"));
    if let Ok(rd) = fs::read_dir(&brif) {
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| is_configurable_physical_port(n, doc, bridge, sysroot, check_sysfs))
            .collect();
        names.sort();
        ports.extend(names);
    }
    ports
}

fn parse_bridge_vlan_token(tok: &str) -> Option<(String, bool, bool, bool)> {
    let trimmed = tok.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (base, flags) = match trimmed.split_once(':') {
        Some((b, f)) => (b.trim(), f.trim()),
        None => (trimmed, ""),
    };
    if base.is_empty() {
        return None;
    }
    let is_tagged = flags.contains('t') || flags.contains('T');
    let is_pvid = flags.contains('*');
    let is_untagged = !is_tagged && (flags.is_empty() || flags.contains('u') || flags.contains('U'));
    Some((base.to_string(), is_untagged, is_tagged, is_pvid))
}

fn enrich_port_meta(
    port: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> (String, String, u32, Option<bool>, String, Option<u64>) {
    let bp = board.ports.iter().find(|p| p.id == port);
    let label = bp
        .map(|p| p.label.clone())
        .unwrap_or_else(|| port.to_ascii_uppercase());
    let mut max_mbps = bp.map(|p| p.max_mbps).unwrap_or(0);
    let mut speed_label = bp
        .map(|p| p.speed_label.to_string())
        .unwrap_or_default();

    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{port}"));
    let carrier = read_sys_trimmed(&net_dir.join("carrier")).map(|v| v == "1");
    let operstate = read_sys_trimmed(&net_dir.join("operstate")).unwrap_or_else(|| "unknown".into());
    let speed_mbps = read_sys_trimmed(&net_dir.join("speed"))
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v as u64);

    if max_mbps == 0 {
        if let Some(sp) = speed_mbps {
            max_mbps = sp.min(u32::MAX as u64) as u32;
        }
    }
    if speed_label.is_empty() {
        speed_label = if max_mbps >= 10_000 {
            "10G".to_string()
        } else if max_mbps >= 2_500 {
            "2.5G".to_string()
        } else if max_mbps >= 1_000 {
            "1G".to_string()
        } else {
            String::new()
        };
    }

    (label, speed_label, max_mbps, carrier, operstate, speed_mbps)
}

/// Inspect `/etc/config/network` and build the complete physical port VLAN matrix.
pub(crate) fn inspect_port_vlan_matrix(
    doc: &UciDocument,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> PortVlanMatrix {
    let (bridge, mgmt_vlan, lan_has_vid, lan_device) = resolve_mgmt_bridge(doc);
    let br_sec = find_bridge_section(doc, &bridge);
    let reserved_vlans = detect_dsa_reserved_vids(sysroot);

    let mut vlans: Vec<BridgeVlanSummary> = Vec::new();
    // Per-port tracking: (pvid_star, untagged_vids, tagged_vids)
    let mut port_state: BTreeMap<String, (Option<u16>, Vec<u16>, BTreeSet<u16>)> = BTreeMap::new();

    for sec in &doc.sections {
        if sec.stype != "bridge-vlan" || sec.get_option("device") != Some(bridge.as_str()) {
            continue;
        }
        let Some(vid) = sec
            .get_option("vlan")
            .and_then(|v| v.trim().parse::<u16>().ok())
            .filter(|v| (MIN_VLAN_ID..=MAX_VLAN_ID).contains(v))
        else {
            continue;
        };
        let local = !is_falsy(sec.get_option("local"));
        let raw_ports = sec.get_list("ports");
        for tok in &raw_ports {
            if let Some((base, is_untagged, is_tagged, is_pvid)) = parse_bridge_vlan_token(tok) {
                let st = port_state
                    .entry(base)
                    .or_insert_with(|| (None, Vec::new(), BTreeSet::new()));
                if is_pvid && st.0.is_none() {
                    st.0 = Some(vid);
                }
                if is_untagged && !st.1.contains(&vid) {
                    st.1.push(vid);
                }
                if is_tagged {
                    st.2.insert(vid);
                }
            }
        }
        vlans.push(BridgeVlanSummary {
            vlan: vid,
            device: bridge.clone(),
            local,
            ports: raw_ports,
        });
    }
    vlans.sort_by_key(|v| v.vlan);

    let explicit_vf = br_sec.and_then(|s| s.get_option("vlan_filtering"));
    let vlan_filtering = if is_truthy(explicit_vf) {
        true
    } else if is_falsy(explicit_vf) {
        false
    } else {
        !vlans.is_empty() && lan_has_vid
    };

    let matrix_ports = discover_matrix_ports(doc, &bridge, sysroot, board);
    let mut entries = Vec::with_capacity(matrix_ports.len());
    for port in matrix_ports {
        let (label, speed_label, max_mbps, carrier, operstate, speed_mbps) =
            enrich_port_meta(&port, sysroot, board);
        let (mode, pvid, tagged_vlans) = if !vlan_filtering {
            (PortVlanMode::Transparent, mgmt_vlan, Vec::new())
        } else if let Some((pvid_star, untagged, tagged)) = port_state.get(&port) {
            let tagged_vec: Vec<u16> = tagged.iter().copied().collect();
            let pvid = pvid_star
                .or_else(|| untagged.first().copied())
                .unwrap_or(mgmt_vlan);
            let mode = match (!untagged.is_empty(), !tagged_vec.is_empty()) {
                (true, true) => PortVlanMode::Hybrid,
                (false, true) => PortVlanMode::Trunk,
                (true, false) => PortVlanMode::Access,
                (false, false) => PortVlanMode::Transparent,
            };
            (mode, pvid, tagged_vec)
        } else {
            (PortVlanMode::Transparent, mgmt_vlan, Vec::new())
        };
        entries.push(PortVlanEntry {
            port,
            label,
            speed_label,
            max_mbps,
            carrier,
            operstate,
            speed_mbps,
            mode,
            pvid,
            tagged_vlans,
        });
    }

    PortVlanMatrix {
        bridge,
        vlan_filtering,
        mgmt_vlan,
        lan_device,
        reserved_vlans,
        ports: entries,
        vlans,
    }
}

// ---------------------------------------------------------------------------
// One-click preset generator helper
// ---------------------------------------------------------------------------

/// Generate a validated preset apply request (`single_cable_iptv` or `reset_transparent`).
pub fn generate_preset_config(
    preset_id: &str,
    available_ports: &[String],
    opts: &PresetOptions,
) -> Result<PortVlanApplyRequest, (u16, &'static str, String)> {
    if available_ports.is_empty() {
        return Err((
            409,
            "NO_AVAILABLE_PORTS",
            "未检测到可用的物理 LAN 网口，无法生成预设".to_string(),
        ));
    }
    match preset_id.trim().to_ascii_lowercase().as_str() {
        "reset_transparent" => {
            let ports = available_ports
                .iter()
                .map(|p| PortVlanConfigInput {
                    port: p.clone(),
                    mode: PortVlanMode::Transparent,
                    pvid: DEFAULT_MGMT_VLAN,
                    tagged_vlans: Vec::new(),
                })
                .collect();
            Ok(PortVlanApplyRequest {
                vlan_filtering: Some(false),
                mgmt_vlan: Some(DEFAULT_MGMT_VLAN),
                ports,
                confirm_risky: false,
            })
        }
        "single_cable_iptv" => {
            let mgmt_vlan = opts.mgmt_vlan.unwrap_or(DEFAULT_MGMT_VLAN);
            let iptv_vlan = opts.iptv_vlan.unwrap_or(DEFAULT_IPTV_VLAN);
            if !(MIN_VLAN_ID..=MAX_VLAN_ID).contains(&mgmt_vlan) {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("管理 VLAN ID 必须在 {MIN_VLAN_ID}..={MAX_VLAN_ID} 范围内"),
                ));
            }
            if !(MIN_VLAN_ID..=MAX_VLAN_ID).contains(&iptv_vlan) {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("IPTV VLAN ID 必须在 {MIN_VLAN_ID}..={MAX_VLAN_ID} 范围内"),
                ));
            }
            if iptv_vlan == mgmt_vlan {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("单线复用预设中 IPTV VLAN ({iptv_vlan}) 不能与管理 VLAN ({mgmt_vlan}) 相同"),
                ));
            }

            let trunk_port = match opts.trunk_port.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
                Some(p) => {
                    if !available_ports.iter().any(|x| x == p) {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!("指定的单线复用端口 '{p}' 不在当前网桥可用端口中"),
                        ));
                    }
                    p.to_string()
                }
                None => available_ports
                    .last()
                    .cloned()
                    .unwrap_or_else(|| "lan1".to_string()),
            };

            let iptv_access = match opts
                .iptv_access_port
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(p) => {
                    if !available_ports.iter().any(|x| x == p) {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!("指定的 IPTV 专用口 '{p}' 不在当前网桥可用端口中"),
                        ));
                    }
                    if p == trunk_port {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!("IPTV 专用口与单线复用口不能同为 '{p}'"),
                        ));
                    }
                    Some(p.to_string())
                }
                None => None,
            };

            let ports = available_ports
                .iter()
                .map(|p| {
                    if p == &trunk_port {
                        PortVlanConfigInput {
                            port: p.clone(),
                            mode: PortVlanMode::Hybrid,
                            pvid: mgmt_vlan,
                            tagged_vlans: vec![iptv_vlan],
                        }
                    } else if iptv_access.as_deref() == Some(p.as_str()) {
                        PortVlanConfigInput {
                            port: p.clone(),
                            mode: PortVlanMode::Access,
                            pvid: iptv_vlan,
                            tagged_vlans: Vec::new(),
                        }
                    } else {
                        PortVlanConfigInput {
                            port: p.clone(),
                            mode: PortVlanMode::Access,
                            pvid: mgmt_vlan,
                            tagged_vlans: Vec::new(),
                        }
                    }
                })
                .collect();

            Ok(PortVlanApplyRequest {
                vlan_filtering: Some(true),
                mgmt_vlan: Some(mgmt_vlan),
                ports,
                confirm_risky: false,
            })
        }
        other => Err((
            400,
            "VALIDATION_ERROR",
            format!("不支持的预设类型 '{other}'（仅支持 single_cable_iptv / reset_transparent）"),
        )),
    }
}

// ---------------------------------------------------------------------------
// Strict in-memory validation & lossless UCI mutation
// ---------------------------------------------------------------------------

fn validate_vid_range(vid: u16, label: &str, reserved: &[u16]) -> Result<(), (u16, &'static str, String)> {
    if !(MIN_VLAN_ID..=MAX_VLAN_ID).contains(&vid) {
        return Err((
            400,
            "VALIDATION_ERROR",
            format!("{label} VLAN ID {vid} 超出合法范围 ({MIN_VLAN_ID}..={MAX_VLAN_ID})"),
        ));
    }
    if reserved.contains(&vid) {
        return Err((
            409,
            "DSA_RESERVED_VID",
            format!("VLAN ID {vid} 为硬件 DSA 保留 VID ({reserved:?})，禁止使用"),
        ));
    }
    Ok(())
}

/// Pure in-memory validation and UCI transformation (ZERO disk writes).
/// Mutates `doc` in-place ONLY after every validation and lockout guard succeeds.
pub(crate) fn apply_port_vlan_to_doc(
    doc: &mut UciDocument,
    req: &PortVlanApplyRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> Result<(bool, u16), (u16, &'static str, String)> {
    let current = inspect_port_vlan_matrix(doc, sysroot, board);
    let bridge = current.bridge.clone();
    let reserved = current.reserved_vlans.clone();

    let br_idx = doc
        .sections
        .iter()
        .position(|s| s.stype == "device" && s.get_option("name") == Some(bridge.as_str()))
        .ok_or_else(|| {
            (
                409,
                "BR_LAN_MISSING",
                format!("管理网桥 '{bridge}' 在 /etc/config/network 中不存在"),
            )
        })?;

    let mgmt_vlan = req.mgmt_vlan.unwrap_or(current.mgmt_vlan);
    validate_vid_range(mgmt_vlan, "管理", &reserved)?;

    // Build set of valid physical ports on this bridge/board
    let raw_br_ports = collect_bridge_raw_ports(doc, &bridge);
    let valid_ports = discover_matrix_ports(doc, &bridge, sysroot, board);
    if valid_ports.is_empty() {
        return Err((
            409,
            "BR_LAN_EMPTY_PORTS",
            format!("管理网桥 '{bridge}' 无可用的物理端口"),
        ));
    }
    let valid_port_set: BTreeSet<String> = valid_ports.iter().cloned().collect();

    // Validate every submitted port entry strictly BEFORE any mutation
    let mut submitted_map: BTreeMap<String, PortVlanConfigInput> = BTreeMap::new();
    for item in &req.ports {
        let pname = item.port.trim();
        if pname.is_empty() || !valid_port_set.contains(pname) {
            return Err((
                400,
                "VALIDATION_ERROR",
                format!(
                    "无效或不属于网桥 '{bridge}' 的物理端口: '{pname}'（可用端口: {}）",
                    valid_ports.join(", ")
                ),
            ));
        }
        if submitted_map.contains_key(pname) {
            return Err((
                400,
                "VALIDATION_ERROR",
                format!("端口 '{pname}' 存在重复配置项"),
            ));
        }
        validate_vid_range(item.pvid, &format!("端口 {pname} PVID"), &reserved)?;

        if item.tagged_vlans.len() > MAX_VLANS_PER_PORT {
            return Err((
                400,
                "VALIDATION_ERROR",
                format!(
                    "端口 '{pname}' Tagged VLAN 数量 ({}) 超出单口上限 ({MAX_VLANS_PER_PORT})",
                    item.tagged_vlans.len()
                ),
            ));
        }
        let mut unique_tagged = BTreeSet::new();
        for &vid in &item.tagged_vlans {
            validate_vid_range(vid, &format!("端口 {pname} Tagged"), &reserved)?;
            unique_tagged.insert(vid);
        }
        let tagged_sorted: Vec<u16> = unique_tagged.into_iter().collect();

        // Mode-specific strict checks
        let will_disable = req.vlan_filtering == Some(false);
        if !will_disable {
            match item.mode {
                PortVlanMode::Transparent => {
                    if !tagged_sorted.is_empty() {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!("端口 '{pname}' 在透传 (transparent) 模式下不允许配置 Tagged VLAN"),
                        ));
                    }
                }
                PortVlanMode::Access => {
                    if !tagged_sorted.is_empty() {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!(
                                "端口 '{pname}' 在 Access 模式下不允许配置 Tagged VLAN，请改用 Hybrid 或 Trunk 模式"
                            ),
                        ));
                    }
                }
                PortVlanMode::Trunk => {
                    if tagged_sorted.is_empty() {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!("端口 '{pname}' 在 Trunk 模式下必须至少指定 1 个 Tagged VLAN"),
                        ));
                    }
                }
                PortVlanMode::Hybrid => {
                    if tagged_sorted.is_empty() {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!("端口 '{pname}' 在 Hybrid 模式下必须至少指定 1 个 Tagged VLAN"),
                        ));
                    }
                    if tagged_sorted.contains(&item.pvid) {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!(
                                "端口 '{pname}' 在 Hybrid 模式下 Tagged VLAN 不能与 PVID ({}) 重复",
                                item.pvid
                            ),
                        ));
                    }
                    if 1 + tagged_sorted.len() > MAX_VLANS_PER_PORT {
                        return Err((
                            400,
                            "VALIDATION_ERROR",
                            format!(
                                "端口 '{pname}' 总 VLAN 数量 ({}) 超出单口上限 ({MAX_VLANS_PER_PORT})",
                                1 + tagged_sorted.len()
                            ),
                        ));
                    }
                }
            }
        }

        submitted_map.insert(
            pname.to_string(),
            PortVlanConfigInput {
                port: pname.to_string(),
                mode: item.mode,
                pvid: item.pvid,
                tagged_vlans: tagged_sorted,
            },
        );
    }

    if req.vlan_filtering == Some(true) && req.ports.is_empty() {
        return Err((
            400,
            "VALIDATION_ERROR",
            "启用 VLAN 过滤时必须提供有效的物理端口 VLAN 矩阵 (ports)".to_string(),
        ));
    }

    // Merge submitted ports with existing bridge ports (preserving unspecified ports safely)
    let cur_by_port: BTreeMap<String, &PortVlanEntry> = current
        .ports
        .iter()
        .map(|p| (p.port.clone(), p))
        .collect();
    let mut merged: Vec<PortVlanConfigInput> = Vec::with_capacity(valid_ports.len());
    for p in &valid_ports {
        if let Some(cfg) = submitted_map.remove(p) {
            merged.push(cfg);
        } else if let Some(existing) = cur_by_port.get(p) {
            merged.push(PortVlanConfigInput {
                port: p.clone(),
                mode: existing.mode,
                pvid: existing.pvid,
                tagged_vlans: existing.tagged_vlans.clone(),
            });
        } else {
            merged.push(PortVlanConfigInput {
                port: p.clone(),
                mode: PortVlanMode::Transparent,
                pvid: mgmt_vlan,
                tagged_vlans: Vec::new(),
            });
        }
    }

    let all_transparent = merged.iter().all(|p| p.mode == PortVlanMode::Transparent);
    let effective_vf = match req.vlan_filtering {
        Some(false) => false,
        Some(true) => true,
        None => !all_transparent,
    };

    // Management lockout guard: NEVER remove all wired LAN ports from untagged/PVID mgmt VLAN
    // unless `confirm_risky: true`.
    if effective_vf {
        let untagged_mgmt_ports = merged
            .iter()
            .filter(|p| match p.mode {
                PortVlanMode::Access | PortVlanMode::Hybrid => p.pvid == mgmt_vlan,
                PortVlanMode::Transparent => true,
                PortVlanMode::Trunk => false,
            })
            .count();
        if untagged_mgmt_ports == 0 && !req.confirm_risky {
            return Err((
                409,
                "MGMT_LOCKOUT_GUARD",
                format!(
                    "防失联拦截：管理 VLAN {mgmt_vlan} 至少须保留一个未标记 (Untagged/PVID) 有线 LAN 口，防止配置后管理失联（如确需强制保存，请勾选风险确认 confirm_risky=true，系统将启用 90 秒自动回滚保护）"
                ),
            ));
        }
    }

    // Preserve any non-configurable passthrough members on br-lan (e.g. fttr0)
    let passthrough_members: Vec<String> = raw_br_ports
        .iter()
        .filter(|p| !valid_port_set.contains(*p))
        .cloned()
        .collect();

    // Mutate UCI document atomically in memory
    let mut candidate = doc.clone();

    // 1. Remove old `bridge-vlan` sections targeting `bridge` (leave other bridges intact!)
    candidate
        .sections
        .retain(|s| !(s.stype == "bridge-vlan" && s.get_option("device") == Some(bridge.as_str())));

    // Recompute br_idx after retain (could have shifted if bridge-vlan preceded device section)
    let new_br_idx = candidate
        .sections
        .iter()
        .position(|s| s.stype == "device" && s.get_option("name") == Some(bridge.as_str()))
        .unwrap_or(br_idx);

    if !effective_vf {
        candidate.sections[new_br_idx].delete_option("vlan_filtering");
        if let Some(lan) = candidate
            .sections
            .iter_mut()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        {
            lan.set_option("device", &bridge);
            lan.delete_option("ifname");
        }
    } else {
        candidate.sections[new_br_idx].set_option("vlan_filtering", "1");

        // Ensure br-lan `list ports` includes all matrix ports + preserved passthrough members
        // (covers both empty br-lan and fttr0-only br-lan where valid_ports came from fallback)
        let missing_from_br = valid_ports
            .iter()
            .any(|p| !raw_br_ports.iter().any(|r| r == p));
        if missing_from_br {
            let mut full_br_ports: Vec<String> = Vec::with_capacity(valid_ports.len() + passthrough_members.len());
            for p in &valid_ports {
                if !full_br_ports.iter().any(|x| x == p) {
                    full_br_ports.push(p.clone());
                }
            }
            for m in &passthrough_members {
                if !full_br_ports.iter().any(|x| x == m) {
                    full_br_ports.push(m.clone());
                }
            }
            candidate.sections[new_br_idx].set_list("ports", &full_br_ports);
        }

        // Build VLAN -> ordered port spec list
        let mut vlan_ports: BTreeMap<u16, Vec<String>> = BTreeMap::new();
        vlan_ports.entry(mgmt_vlan).or_default();

        for p in &merged {
            match p.mode {
                PortVlanMode::Transparent => {
                    vlan_ports
                        .entry(mgmt_vlan)
                        .or_default()
                        .push(format!("{}:u*", p.port));
                }
                PortVlanMode::Access => {
                    vlan_ports
                        .entry(p.pvid)
                        .or_default()
                        .push(format!("{}:u*", p.port));
                }
                PortVlanMode::Trunk => {
                    for &vid in &p.tagged_vlans {
                        vlan_ports
                            .entry(vid)
                            .or_default()
                            .push(format!("{}:t", p.port));
                    }
                }
                PortVlanMode::Hybrid => {
                    vlan_ports
                        .entry(p.pvid)
                        .or_default()
                        .push(format!("{}:u*", p.port));
                    for &vid in &p.tagged_vlans {
                        vlan_ports
                            .entry(vid)
                            .or_default()
                            .push(format!("{}:t", p.port));
                    }
                }
            }
        }
        // Keep non-matrix members (e.g., fttr0) untagged on mgmt_vlan
        for m in &passthrough_members {
            vlan_ports
                .entry(mgmt_vlan)
                .or_default()
                .push(format!("{m}:u*"));
        }

        let mut new_bv_sections: Vec<UciSection> = Vec::with_capacity(vlan_ports.len());
        for (vid, port_specs) in vlan_ports {
            let mut bv = UciSection::new_anon("bridge-vlan");
            bv.set_option("device", &bridge);
            bv.set_option("vlan", &vid.to_string());
            if port_specs.is_empty() {
                bv.set_option("local", "1");
            } else {
                bv.set_list("ports", &port_specs);
            }
            new_bv_sections.push(bv);
        }

        // Insert new bridge-vlan sections right after the `br-lan` device section
        let insert_at = new_br_idx + 1;
        for (offset, sec) in new_bv_sections.into_iter().enumerate() {
            candidate.sections.insert(insert_at + offset, sec);
        }

        if let Some(lan) = candidate
            .sections
            .iter_mut()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        {
            lan.set_option("device", &format!("{bridge}.{mgmt_vlan}"));
            lan.delete_option("ifname");
        }
    }

    *doc = candidate;
    Ok((effective_vf, mgmt_vlan))
}

fn is_valid_ipv4_netmask(mask: &str) -> bool {
    let Ok(ip) = mask.trim().parse::<Ipv4Addr>() else {
        return false;
    };
    let bits = u32::from(ip);
    if bits == 0 || bits == u32::MAX {
        return false;
    }
    let inv = !bits;
    (inv & (inv.wrapping_add(1))) == 0
}

fn is_valid_ip_or_cidr(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() {
        return false;
    }
    if let Some((ip, pfx)) = t.split_once('/') {
        if ip.parse::<Ipv4Addr>().is_ok() {
            pfx.parse::<u8>().is_ok_and(|n| n <= 32)
        } else if ip.parse::<std::net::Ipv6Addr>().is_ok() {
            pfx.parse::<u8>().is_ok_and(|n| n <= 128)
        } else {
            false
        }
    } else {
        t.parse::<IpAddr>().is_ok()
    }
}

fn validate_lan_ipv4_value(raw: &str) -> Result<(), TxError> {
    let t = raw.trim();
    let (ip_str, pfx_opt) = match t.split_once('/') {
        Some((ip, pfx)) => (ip, Some(pfx)),
        None => (t, None),
    };
    let ip: Ipv4Addr = ip_str
        .parse()
        .map_err(|_| TxError::validation(format!("无效的 LAN IPv4 地址 '{raw}'")))?;
    if ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_loopback()
        || ip.is_multicast()
    {
        return Err(TxError::validation(format!(
            "拒绝使用保留/广播/组播地址作为 LAN IP: '{raw}'"
        )));
    }
    if let Some(pfx_s) = pfx_opt {
        let pfx = pfx_s
            .parse::<u8>()
            .map_err(|_| TxError::validation(format!("无效的 LAN 子网掩码前缀 '/{pfx_s}'")))?;
        if !(1..=30).contains(&pfx) {
            return Err(TxError::validation(format!(
                "LAN CIDR 前缀必须在 /1..=/30 范围内: '{raw}'"
            )));
        }
    }
    Ok(())
}

/// Validate staged network UCI when `confirm_risky == true`: retains full schema parity with
/// `tx_schema::validate_network_uci` (size limit, strict UCI syntax, `interface 'lan'` presence,
/// static LAN IPv4/netmask, `route`/`route6` syntax, non-empty management bridge, and matching
/// `bridge-vlan` entry for `mgmt_vlan`), omitting ONLY the wired-port-on-mgmt-vlan restriction
/// explicitly overridden by `confirm_risky: true` (still protected by 90s Class A auto-rollback).
fn validate_network_uci_risky(files: &[TxFileChange]) -> Result<(), TxError> {
    let change = files
        .iter()
        .find(|f| {
            let s = f.path.to_string_lossy();
            s == "/etc/config/network" || s.ends_with("/etc/config/network")
        })
        .ok_or_else(|| TxError::validation("network bundle missing /etc/config/network"))?;
    let bytes = change
        .content
        .as_deref()
        .ok_or_else(|| TxError::validation("/etc/config/network staged content missing"))?;
    if bytes.len() > MAX_CONFIG_FILE_BYTES {
        return Err(TxError::validation(format!(
            "/etc/config/network exceeds maximum size ({} > {MAX_CONFIG_FILE_BYTES} bytes)",
            bytes.len()
        )));
    }
    let raw = std::str::from_utf8(bytes)
        .map_err(|_| TxError::validation("/etc/config/network is not valid UTF-8"))?;
    validate_uci_strict(raw)
        .map_err(|e| TxError::validation(format!("network UCI 语法错误: {e}")))?;
    let doc = UciDocument::parse_strict(raw)
        .map_err(|e| TxError::validation(format!("network UCI 解析失败: {e}")))?;
    let lan = doc
        .sections
        .iter()
        .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
        .ok_or_else(|| TxError::validation("network UCI 缺少管理接口 interface 'lan'"))?;
    if lan
        .get_option("device")
        .or_else(|| lan.get_option("ifname"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Err(TxError::validation("interface 'lan' 缺少管理设备 device"));
    }

    let proto = lan.get_option("proto").unwrap_or("static");
    let ip_list = lan.get_list("ipaddr");
    if proto == "static" {
        if ip_list.is_empty() {
            return Err(TxError::validation("静态 LAN 接口缺少 ipaddr"));
        }
        for ip in &ip_list {
            validate_lan_ipv4_value(ip)?;
        }
        if let Some(mask) = lan.get_option("netmask").filter(|s| !s.trim().is_empty()) {
            if !is_valid_ipv4_netmask(mask) {
                return Err(TxError::validation(format!(
                    "无效的 LAN netmask '{mask}'"
                )));
            }
        }
    }

    let (bridge, mgmt_vlan, lan_has_vid, _) = resolve_mgmt_bridge(&doc);
    let br_sec = find_bridge_section(&doc, &bridge).ok_or_else(|| {
        TxError::conflict("BR_LAN_MISSING", format!("候选配置缺少管理网桥 '{bridge}'"))
    })?;
    if br_sec.get_list("ports").is_empty() {
        return Err(TxError::conflict(
            "BR_LAN_EMPTY_PORTS",
            format!("拒绝将管理网桥 '{bridge}' 端口清空"),
        ));
    }
    if lan_has_vid {
        let mgmt_vid_str = mgmt_vlan.to_string();
        let has_mgmt_bv = doc.sections.iter().any(|s| {
            s.stype == "bridge-vlan"
                && s.get_option("device") == Some(bridge.as_str())
                && s.get_option("vlan") == Some(mgmt_vid_str.as_str())
        });
        if !has_mgmt_bv {
            return Err(TxError::conflict(
                "MGMT_BRIDGE_VLAN_MISSING",
                format!("管理接口使用 VLAN {mgmt_vlan}，但网桥 '{bridge}' 缺失对应 bridge-vlan 表项"),
            ));
        }
    }

    for sec in &doc.sections {
        if sec.stype == "route" || sec.stype == "route6" {
            if let Some(target) = sec.get_option("target") {
                if !is_valid_ip_or_cidr(target) {
                    return Err(TxError::validation(format!(
                        "静态路由 target 无效: '{target}'"
                    )));
                }
            }
            if let Some(gw) = sec.get_option("gateway").filter(|s| !s.trim().is_empty()) {
                if gw.parse::<IpAddr>().is_err() {
                    return Err(TxError::validation(format!(
                        "静态路由 gateway 无效: '{gw}'"
                    )));
                }
            }
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// JSON request parser & response serializers
// ---------------------------------------------------------------------------

fn parse_u16_strict(val: &JsonValue, field: &str) -> Result<u16, String> {
    let n = val
        .as_u64()
        .ok_or_else(|| format!("字段 '{field}' 必须为无符号整数"))?;
    u16::try_from(n).map_err(|_| format!("字段 '{field}' 数值 {n} 超出范围"))
}

fn parse_opt_u16_strict(root: &JsonValue, key: &str) -> Result<Option<u16>, String> {
    match root.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => parse_u16_strict(v, key).map(Some),
    }
}

fn parse_opt_bool_strict(root: &JsonValue, key: &str) -> Result<Option<bool>, String> {
    match root.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| format!("字段 '{key}' 必须为布尔值")),
    }
}

fn parse_port_vlan_post_json(
    body: &str,
    available_ports: &[String],
) -> Result<PortVlanApplyRequest, (u16, &'static str, String)> {
    let bad = |msg: String| (400u16, "VALIDATION_ERROR", msg);
    let root = JsonValue::parse(body).map_err(|e| bad(format!("JSON 解析失败: {e}")))?;
    if root.as_obj().is_none() {
        return Err(bad("请求体必须为 JSON 对象".to_string()));
    }

    let action = root
        .get_str("action")
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let preset = root
        .get_str("preset")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .or_else(|| {
            matches!(action.as_str(), "single_cable_iptv" | "reset_transparent")
                .then_some(action.clone())
        });

    if let Some(preset_id) = preset {
        let opts = PresetOptions {
            mgmt_vlan: parse_opt_u16_strict(&root, "mgmt_vlan").map_err(bad)?,
            iptv_vlan: parse_opt_u16_strict(&root, "iptv_vlan").map_err(bad)?,
            trunk_port: root.get_str("trunk_port").map(|s| s.trim().to_string()),
            iptv_access_port: root
                .get_str("iptv_access_port")
                .map(|s| s.trim().to_string()),
        };
        let mut req = generate_preset_config(&preset_id, available_ports, &opts)?;
        if let Some(cr) = parse_opt_bool_strict(&root, "confirm_risky").map_err(bad)? {
            req.confirm_risky = cr;
        }
        return Ok(req);
    }

    let vlan_filtering = parse_opt_bool_strict(&root, "vlan_filtering").map_err(bad)?;
    let mgmt_vlan = parse_opt_u16_strict(&root, "mgmt_vlan").map_err(bad)?;
    let confirm_risky = parse_opt_bool_strict(&root, "confirm_risky")
        .map_err(bad)?
        .unwrap_or(false);

    let mut ports = Vec::new();
    if let Some(ports_val) = root.get("ports") {
        let arr = ports_val
            .as_array()
            .ok_or_else(|| bad("字段 'ports' 必须为数组".to_string()))?;
        for (idx, item) in arr.iter().enumerate() {
            if item.as_obj().is_none() {
                return Err(bad(format!("ports[{idx}] 必须为对象")));
            }
            let port = item
                .get_str("port")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| bad(format!("ports[{idx}] 缺少有效 port 字段")))?
                .to_string();
            let mode_str = item
                .get_str("mode")
                .ok_or_else(|| bad(format!("端口 '{port}' 缺少 mode 字段")))?;
            let mode = PortVlanMode::parse(mode_str).ok_or_else(|| {
                bad(format!(
                    "端口 '{port}' 模式 '{mode_str}' 无效（仅支持 transparent/access/trunk/hybrid）"
                ))
            })?;
            let pvid = match item.get("pvid") {
                None | Some(JsonValue::Null) => mgmt_vlan.unwrap_or(DEFAULT_MGMT_VLAN),
                Some(v) => parse_u16_strict(v, &format!("ports[{idx}].pvid")).map_err(bad)?,
            };
            let mut tagged_vlans = Vec::new();
            if let Some(tv) = item.get("tagged_vlans") {
                if !tv.is_null() {
                    let tarr = tv.as_array().ok_or_else(|| {
                        bad(format!("端口 '{port}' 的 tagged_vlans 必须为整数数组"))
                    })?;
                    for (j, v) in tarr.iter().enumerate() {
                        let vid = parse_u16_strict(v, &format!("ports[{idx}].tagged_vlans[{j}]"))
                            .map_err(bad)?;
                        tagged_vlans.push(vid);
                    }
                }
            }
            ports.push(PortVlanConfigInput {
                port,
                mode,
                pvid,
                tagged_vlans,
            });
        }
    } else if vlan_filtering != Some(false) {
        return Err(bad("缺少 ports 数组或 preset 参数".to_string()));
    }

    Ok(PortVlanApplyRequest {
        vlan_filtering,
        mgmt_vlan,
        ports,
        confirm_risky,
    })
}

fn write_matrix_fields(w: &mut JsonWriter, matrix: &PortVlanMatrix) {
    w.kv_str("bridge", &matrix.bridge);
    w.kv_bool("vlan_filtering", matrix.vlan_filtering);
    w.kv_u64("mgmt_vlan", matrix.mgmt_vlan as u64);
    w.kv_str("lan_device", &matrix.lan_device);
    w.kv_u64("max_vlans_per_port", MAX_VLANS_PER_PORT as u64);
    w.key_arr("reserved_vlans");
    for &v in &matrix.reserved_vlans {
        w.val_u64(v as u64);
    }
    w.end_arr();

    w.key_arr("ports");
    for p in &matrix.ports {
        w.begin_obj();
        w.kv_str("port", &p.port);
        w.kv_str("label", &p.label);
        w.kv_str("speed_label", &p.speed_label);
        w.kv_u64("max_mbps", p.max_mbps as u64);
        match p.carrier {
            Some(c) => w.kv_bool("carrier", c),
            None => w.kv_null("carrier"),
        }
        w.kv_str("operstate", &p.operstate);
        match p.speed_mbps {
            Some(sp) => w.kv_u64("speed_mbps", sp),
            None => w.kv_null("speed_mbps"),
        }
        w.kv_str("mode", p.mode.as_str());
        w.kv_u64("pvid", p.pvid as u64);
        w.key_arr("tagged_vlans");
        for &vid in &p.tagged_vlans {
            w.val_u64(vid as u64);
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("vlans");
    for v in &matrix.vlans {
        w.begin_obj();
        w.kv_u64("vlan", v.vlan as u64);
        w.kv_str("device", &v.device);
        w.kv_bool("local", v.local);
        w.key_arr("ports");
        for tok in &v.ports {
            w.val_str(tok);
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();

    let default_trunk = matrix
        .ports
        .last()
        .map(|p| p.port.as_str())
        .unwrap_or("lan4");
    w.key_arr("presets");
    w.begin_obj();
    w.kv_str("id", "single_cable_iptv");
    w.kv_str("label", "单线复用 (LAN + IPTV)");
    w.kv_u64("default_iptv_vlan", DEFAULT_IPTV_VLAN as u64);
    w.kv_str("default_trunk_port", default_trunk);
    w.end_obj();
    w.begin_obj();
    w.kv_str("id", "reset_transparent");
    w.kv_str("label", "全部恢复透传 (关闭 VLAN 过滤)");
    w.end_obj();
    w.end_arr();
}

// ---------------------------------------------------------------------------
// HTTP Handlers: GET /api/wan/port-vlan & POST /api/wan/port-vlan
// ---------------------------------------------------------------------------

pub fn handle_port_vlan_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let net_path = network_uci_path(sysroot);
    let net_raw = fs::read_to_string(&net_path).unwrap_or_default();
    let has_source = !net_raw.trim().is_empty();
    let doc = UciDocument::parse(&net_raw);
    let matrix = inspect_port_vlan_matrix(&doc, sysroot, board);

    let receipt = build_read_receipt(
        board,
        has_source,
        HwProgrammed::NotApplicable,
        if matrix.vlan_filtering {
            format!(
                "bridge-vlan matrix active on {} ({} ports, {} VLANs)",
                matrix.bridge,
                matrix.ports.len(),
                matrix.vlans.len()
            )
        } else {
            format!(
                "bridge {} in transparent mode ({} physical ports)",
                matrix.bridge,
                matrix.ports.len()
            )
        },
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    write_matrix_fields(&mut w, &matrix);
    if let Some(st) = net_tx_status(sysroot) {
        w.key_obj("pending_tx");
        w.kv_str("tx_id", &st.tx_id);
        w.kv_u64("deadline_sec", st.deadline_sec);
        w.kv_u64("rollback_timeout_s", st.remaining_sec);
        w.end_obj();
    }
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn handle_tx_lifecycle_action(
    action: &str,
    root: &JsonValue,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let tx_id = root.get_str("tx_id");
    let tx_kind = root.get_str("tx_kind");
    let res = if action == "confirm_tx" {
        confirm_tx(sysroot, tx_id, tx_kind)
    } else {
        rollback_tx(sysroot, tx_id, tx_kind)
    };
    match res {
        Ok(act) => {
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            write_board_header(&mut w, board);
            w.kv_bool("ok", true);
            w.kv_str("action", action);
            w.kv_str("tx_kind", &act.tx_kind);
            w.kv_str("tx_id", &act.tx_id);
            w.kv_str("phase", &act.phase);
            w.kv_str("state", &act.phase);
            w.kv_bool("pending", false);
            w.kv_bool("confirm_required", false);
            w.kv_bool("confirmed", action == "confirm_tx");
            w.kv_bool("rolled_back", action == "rollback_tx");
            if let Some(ref detail) = act.detail {
                w.kv_str("detail", detail);
            }
            w.key_obj("tx");
            w.kv_str("id", &act.tx_id);
            w.kv_str("tx_id", &act.tx_id);
            w.kv_str("kind", &act.tx_kind);
            w.kv_str("tx_kind", &act.tx_kind);
            w.kv_str("phase", &act.phase);
            w.kv_str("state", &act.phase);
            w.kv_bool("pending", false);
            w.kv_bool("confirm_required", false);
            w.kv_bool("confirmed", action == "confirm_tx");
            w.kv_bool("rolled_back", action == "rollback_tx");
            w.end_obj();
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(err) => err.to_http_response(request_id),
    }
}

pub fn handle_port_vlan_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "请求体非有效 UTF-8",
                request_id,
            );
        }
    };

    if let Ok(root) = JsonValue::parse(body) {
        let act = root
            .get_str("action")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if matches!(act.as_str(), "confirm_tx" | "rollback_tx") {
            return handle_tx_lifecycle_action(&act, &root, sysroot, board, request_id);
        }
    }

    let _op_guard = lock_net_op();
    let net_path = network_uci_path(sysroot);
    let (_orig_raw, mut doc) = match read_network_uci_strict(&net_path) {
        Ok(v) => v,
        Err(e) => return HttpResponse::error_json(500, "UCI_READ_ERROR", &e, request_id),
    };

    let (bridge, _, _, _) = resolve_mgmt_bridge(&doc);
    let available_ports = discover_matrix_ports(&doc, &bridge, sysroot, board);
    let apply_req = match parse_port_vlan_post_json(body, &available_ports) {
        Ok(r) => r,
        Err((status, code, msg)) => return HttpResponse::error_json(status, code, &msg, request_id),
    };

    let (effective_vf, mgmt_vlan) =
        match apply_port_vlan_to_doc(&mut doc, &apply_req, sysroot, board) {
            Ok(v) => v,
            Err((status, code, msg)) => {
                return HttpResponse::error_json(status, code, &msg, request_id)
            }
        };

    let rendered = doc.render();
    let new_matrix = inspect_port_vlan_matrix(&doc, sysroot, board);
    let live = is_live_openwrt_sysroot(sysroot);
    let confirm_risky = apply_req.confirm_risky;

    let bundle = TxBundle::new("network_core")
        .with_file(TxFileChange::uci("network", "/etc/config/network", rendered, 0))
        .with_hook(ReloadHook::Network)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    let tx_commit: TxCommitResult = match commit_timed_tx(
        sysroot,
        &bundle,
        |files| {
            if confirm_risky {
                validate_network_uci_risky(files)
            } else {
                validate_network_uci(files, sysroot)
            }
        },
        || {
            if live {
                schedule_live_network_reload(true);
            }
            Ok(())
        },
    ) {
        Ok(res) => res,
        Err(err) => return err.to_http_response(request_id),
    };

    let summary = if effective_vf {
        format!(
            "物理口 VLAN 矩阵已提交 ({}, 管理 VLAN {}, {} 个 VLAN 表项)，请在 {} 秒内确认连通性，超时自动回滚",
            new_matrix.bridge,
            mgmt_vlan,
            new_matrix.vlans.len(),
            tx_commit.deadline_remaining_s
        )
    } else {
        format!(
            "已关闭 {} VLAN 过滤并恢复全部网口透传，请在 {} 秒内确认连通性，超时自动回滚",
            new_matrix.bridge, tx_commit.deadline_remaining_s
        )
    };

    let mut receipt = build_write_receipt(board, HwProgrammed::NotApplicable, &summary);
    receipt.runtime_applied = false;

    let mut w = JsonWriter::with_capacity(2560);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("applied_live", false);
    w.kv_str("message", &summary);
    write_matrix_fields(&mut w, &new_matrix);
    tx_commit.to_json_fields(&mut w);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap as StdBTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    const STOCK_NETWORK_UCI: &str = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config globals 'globals'
\toption ula_prefix 'fd00::/48'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'lan3'
\tlist ports 'lan4'
\tlist ports 'fttr0'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'
\toption ip6assign '60'

config interface 'wan'
\toption device 'pon.41'
\toption proto 'pppoe'
\toption username 'user@isp'
\toption password 'secret!pass#1'
";

    fn temp_sysroot(tag: &str, uci: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "fa4_pvlan_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::write(root.join("etc/config/network"), uci).unwrap();
        for p in ["lan1", "lan2", "lan3", "lan4"] {
            let d = root.join(format!("sys/class/net/{p}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("carrier"), "1\n").unwrap();
            fs::write(d.join("operstate"), "up\n").unwrap();
            fs::write(d.join("speed"), if p == "lan1" { "2500\n" } else { "1000\n" }).unwrap();
        }
        root
    }

    fn make_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wan/port-vlan".to_string(),
            path: "/api/wan/port-vlan".to_string(),
            query: String::new(),
            headers: StdBTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_str(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    #[test]
    fn get_parses_stock_transparent_matrix_and_preserves_board_metadata() {
        let root = temp_sysroot("stock_get", STOCK_NETWORK_UCI);
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_port_vlan_get(Some(&root), &board);
        assert_eq!(resp.status, 200);
        let body = resp_str(&resp);
        let v = JsonValue::parse(&body).expect("valid JSON");
        assert_eq!(v.get_str("bridge"), Some("br-lan"));
        assert_eq!(v.get_bool("vlan_filtering"), Some(false));
        assert_eq!(v.get_u64("mgmt_vlan"), Some(1));
        assert_eq!(v.get_str("lan_device"), Some("br-lan"));

        let ports = v.get_array("ports").expect("ports array");
        assert_eq!(ports.len(), 4, "fttr0 must not leak into editable switch matrix");
        assert_eq!(ports[0].get_str("port"), Some("lan1"));
        assert_eq!(ports[0].get_str("mode"), Some("transparent"));
        assert_eq!(ports[0].get_u64("pvid"), Some(1));
        assert_eq!(ports[0].get_u64("speed_mbps"), Some(2500));
        assert_eq!(ports[0].get_bool("carrier"), Some(true));
        assert!(ports[0].get_array("tagged_vlans").unwrap().is_empty());
        assert!(v.get_array("vlans").unwrap().is_empty());
        assert!(v.get("receipt").is_some());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn roundtrip_access_trunk_hybrid_and_back_to_transparent_preserves_untouched_uci() {
        let root = temp_sysroot("roundtrip", STOCK_NETWORK_UCI);
        let board = BoardCapabilities::g100s_17n3();

        // 1. Apply mixed Access + Trunk + Hybrid matrix
        let post_body = r#"{
            "vlan_filtering": true,
            "mgmt_vlan": 1,
            "ports": [
                { "port": "lan1", "mode": "access", "pvid": 1, "tagged_vlans": [] },
                { "port": "lan2", "mode": "access", "pvid": 20, "tagged_vlans": [] },
                { "port": "lan3", "mode": "trunk", "pvid": 1, "tagged_vlans": [20, 43, 85] },
                { "port": "lan4", "mode": "hybrid", "pvid": 1, "tagged_vlans": [43] }
            ]
        }"#;
        let resp = handle_port_vlan_post(&make_req(post_body), Some(&root), &board, "rt-1");
        assert_eq!(resp.status, 200, "unexpected error: {}", resp_str(&resp));
        let j = JsonValue::parse(&resp_str(&resp)).unwrap();
        assert_eq!(j.get_bool("ok"), Some(true));
        assert_eq!(j.get_bool("vlan_filtering"), Some(true));
        assert_eq!(j.get_str("lan_device"), Some("br-lan.1"));
        assert_eq!(j.get_bool("confirm_required"), Some(true));
        assert!(j.get_str("tx_id").is_some_and(|s| !s.is_empty()));

        // Inspect on-disk UCI strictly
        let disk_uci = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(disk_uci.contains("option vlan_filtering '1'"), "{disk_uci}");
        assert!(disk_uci.contains("option device 'br-lan.1'"), "{disk_uci}");
        assert!(disk_uci.contains("config bridge-vlan"), "{disk_uci}");
        assert!(disk_uci.contains("list ports 'lan1:u*'"), "{disk_uci}");
        assert!(disk_uci.contains("list ports 'lan2:u*'"), "{disk_uci}");
        assert!(disk_uci.contains("list ports 'lan3:t'"), "{disk_uci}");
        assert!(disk_uci.contains("list ports 'lan4:u*'"), "{disk_uci}");
        assert!(disk_uci.contains("list ports 'lan4:t'"), "{disk_uci}");
        assert!(disk_uci.contains("list ports 'fttr0:u*'"), "fttr0 must stay on mgmt vlan: {disk_uci}");
        assert!(disk_uci.contains("option password 'secret!pass#1'"), "PPPoE secret must be untouched");

        // Confirm tx before next step
        let tx_id = j.get_str("tx_id").unwrap().to_string();
        let cf = handle_port_vlan_post(
            &make_req(&format!(r#"{{"action":"confirm_tx","tx_id":"{tx_id}"}}"#)),
            Some(&root),
            &board,
            "rt-cf1",
        );
        assert_eq!(cf.status, 200, "confirm failed: {}", resp_str(&cf));

        // 2. GET roundtrip verifies exact reconstruction of all 4 ports
        let get_resp = handle_port_vlan_get(Some(&root), &board);
        assert_eq!(get_resp.status, 200);
        let gv = JsonValue::parse(&resp_str(&get_resp)).unwrap();
        assert_eq!(gv.get_bool("vlan_filtering"), Some(true));
        assert_eq!(gv.get_str("lan_device"), Some("br-lan.1"));
        let gports = gv.get_array("ports").unwrap();
        assert_eq!(gports[0].get_str("mode"), Some("access"));
        assert_eq!(gports[0].get_u64("pvid"), Some(1));
        assert_eq!(gports[1].get_str("mode"), Some("access"));
        assert_eq!(gports[1].get_u64("pvid"), Some(20));
        assert_eq!(gports[2].get_str("mode"), Some("trunk"));
        let lan3_tags: Vec<u64> = gports[2]
            .get_array("tagged_vlans")
            .unwrap()
            .iter()
            .filter_map(|x| x.as_u64())
            .collect();
        assert_eq!(lan3_tags, vec![20, 43, 85]);
        assert_eq!(gports[3].get_str("mode"), Some("hybrid"));
        assert_eq!(gports[3].get_u64("pvid"), Some(1));
        let lan4_tags: Vec<u64> = gports[3]
            .get_array("tagged_vlans")
            .unwrap()
            .iter()
            .filter_map(|x| x.as_u64())
            .collect();
        assert_eq!(lan4_tags, vec![43]);
        assert_eq!(gv.get_array("vlans").unwrap().len(), 4); // VLAN 1, 20, 43, 85

        // 3. Transition back to transparent via reset_transparent preset
        let reset_resp = handle_port_vlan_post(
            &make_req(r#"{"preset":"reset_transparent"}"#),
            Some(&root),
            &board,
            "rt-reset",
        );
        assert_eq!(reset_resp.status, 200, "reset failed: {}", resp_str(&reset_resp));
        let disk_after = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(!disk_after.contains("vlan_filtering"), "{disk_after}");
        assert!(!disk_after.contains("config bridge-vlan"), "{disk_after}");
        assert!(disk_after.contains("option device 'br-lan'"), "{disk_after}");
        assert!(!disk_after.contains("br-lan.1"), "{disk_after}");

        let tx2 = JsonValue::parse(&resp_str(&reset_resp))
            .unwrap()
            .get_str("tx_id")
            .unwrap()
            .to_string();
        let cf2 = handle_port_vlan_post(
            &make_req(&format!(r#"{{"action":"confirm_tx","tx_id":"{tx2}"}}"#)),
            Some(&root),
            &board,
            "rt-cf2",
        );
        assert_eq!(cf2.status, 200);

        let get_final = handle_port_vlan_get(Some(&root), &board);
        let gf = JsonValue::parse(&resp_str(&get_final)).unwrap();
        assert_eq!(gf.get_bool("vlan_filtering"), Some(false));
        for p in gf.get_array("ports").unwrap() {
            assert_eq!(p.get_str("mode"), Some("transparent"));
            assert!(p.get_array("tagged_vlans").unwrap().is_empty());
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rejects_invalid_vlans_ports_mode_violations_and_overflow_with_zero_disk_writes() {
        let root = temp_sysroot("invalid", STOCK_NETWORK_UCI);
        let board = BoardCapabilities::g100s_17n3();
        let before = fs::read_to_string(root.join("etc/config/network")).unwrap();

        let bad_cases = [
            // VLAN ID 0
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"access","pvid":0}]}"#,
            // VLAN ID 4095
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"access","pvid":1},{"port":"lan2","mode":"access","pvid":4095}]}"#,
            // Unknown port
            r#"{"vlan_filtering":true,"ports":[{"port":"lan99","mode":"access","pvid":1}]}"#,
            // Protected port pon
            r#"{"vlan_filtering":true,"ports":[{"port":"pon","mode":"access","pvid":1}]}"#,
            // Duplicate port
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"access","pvid":1},{"port":"lan1","mode":"access","pvid":2}]}"#,
            // Access with tagged_vlans
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"access","pvid":1,"tagged_vlans":[10]}]}"#,
            // Trunk with empty tagged_vlans
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"access","pvid":1},{"port":"lan2","mode":"trunk","tagged_vlans":[]}]}"#,
            // Hybrid with tagged_vlans containing pvid
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"hybrid","pvid":1,"tagged_vlans":[1,43]}]}"#,
            // >16 VLANs on a single trunk port (17 VLANs)
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"access","pvid":1},{"port":"lan2","mode":"trunk","tagged_vlans":[10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26]}]}"#,
            // Hybrid 1 PVID + 16 tagged = 17 > 16 max per port
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"hybrid","pvid":1,"tagged_vlans":[10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25]}]}"#,
            // Invalid mode string
            r#"{"vlan_filtering":true,"ports":[{"port":"lan1","mode":"bogus","pvid":1}]}"#,
        ];

        for (i, payload) in bad_cases.iter().enumerate() {
            let r = handle_port_vlan_post(&make_req(payload), Some(&root), &board, &format!("bad-{i}"));
            assert_eq!(
                r.status,
                400,
                "case {i} expected 400, got {} body={}",
                r.status,
                resp_str(&r)
            );
            assert!(resp_str(&r).contains("VALIDATION_ERROR"));
        }

        // ZERO disk writes & NO pending tx created!
        let after = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert_eq!(before, after, "failed validations must never modify disk");
        assert!(
            !root.join("tmp/ferro-net-tx/manifest.json").exists(),
            "failed validations must never create a transaction"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn lockout_guard_blocks_removing_all_untagged_mgmt_ports_unless_confirm_risky() {
        let root = temp_sysroot("lockout", STOCK_NETWORK_UCI);
        let board = BoardCapabilities::g100s_17n3();
        let before = fs::read_to_string(root.join("etc/config/network")).unwrap();

        // 1. Move ALL ports to access VLAN 20 (zero ports left on mgmt VLAN 1)
        let lockout_access = r#"{
            "vlan_filtering": true,
            "mgmt_vlan": 1,
            "ports": [
                { "port": "lan1", "mode": "access", "pvid": 20 },
                { "port": "lan2", "mode": "access", "pvid": 20 },
                { "port": "lan3", "mode": "access", "pvid": 20 },
                { "port": "lan4", "mode": "access", "pvid": 20 }
            ]
        }"#;
        let r1 = handle_port_vlan_post(&make_req(lockout_access), Some(&root), &board, "lo-1");
        assert_eq!(r1.status, 409, "expected 409 lockout guard: {}", resp_str(&r1));
        assert!(resp_str(&r1).contains("MGMT_LOCKOUT_GUARD"));

        // 2. Make ALL ports Trunk (even if VLAN 1 is tagged, zero untagged/PVID ports remain!)
        let lockout_trunk = r#"{
            "vlan_filtering": true,
            "mgmt_vlan": 1,
            "ports": [
                { "port": "lan1", "mode": "trunk", "tagged_vlans": [1, 20] },
                { "port": "lan2", "mode": "trunk", "tagged_vlans": [1, 20] },
                { "port": "lan3", "mode": "trunk", "tagged_vlans": [1, 20] },
                { "port": "lan4", "mode": "trunk", "tagged_vlans": [1, 20] }
            ]
        }"#;
        let r2 = handle_port_vlan_post(&make_req(lockout_trunk), Some(&root), &board, "lo-2");
        assert_eq!(r2.status, 409, "trunk-only must trigger lockout guard: {}", resp_str(&r2));
        assert!(resp_str(&r2).contains("MGMT_LOCKOUT_GUARD"));

        // Disk still untouched!
        assert_eq!(fs::read_to_string(root.join("etc/config/network")).unwrap(), before);

        // 3. Explicit confirm_risky: true allows applying under 90s Class A auto-rollback
        let risky_ok = r#"{
            "vlan_filtering": true,
            "mgmt_vlan": 1,
            "confirm_risky": true,
            "ports": [
                { "port": "lan1", "mode": "trunk", "tagged_vlans": [1, 20] },
                { "port": "lan2", "mode": "access", "pvid": 20 },
                { "port": "lan3", "mode": "access", "pvid": 20 },
                { "port": "lan4", "mode": "access", "pvid": 20 }
            ]
        }"#;
        let r3 = handle_port_vlan_post(&make_req(risky_ok), Some(&root), &board, "lo-3");
        assert_eq!(r3.status, 200, "confirm_risky=true must succeed: {}", resp_str(&r3));
        let tx_id = JsonValue::parse(&resp_str(&r3))
            .unwrap()
            .get_str("tx_id")
            .unwrap()
            .to_string();

        // Rollback immediately restores exact original UCI
        let rb = handle_port_vlan_post(
            &make_req(&format!(r#"{{"action":"rollback_tx","tx_id":"{tx_id}"}}"#)),
            Some(&root),
            &board,
            "lo-rb",
        );
        assert_eq!(rb.status, 200, "rollback failed: {}", resp_str(&rb));
        assert_eq!(fs::read_to_string(root.join("etc/config/network")).unwrap(), before);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn single_cable_iptv_preset_and_class_a_tx_rollback_restore_original_network() {
        let root = temp_sysroot("preset_rb", STOCK_NETWORK_UCI);
        let board = BoardCapabilities::g100s_17n3();
        let before = fs::read_to_string(root.join("etc/config/network")).unwrap();

        // Trigger single_cable_iptv preset with custom iptv_vlan=85 and trunk_port=lan3
        let r = handle_port_vlan_post(
            &make_req(r#"{"preset":"single_cable_iptv","iptv_vlan":85,"trunk_port":"lan3"}"#),
            Some(&root),
            &board,
            "pre-1",
        );
        assert_eq!(r.status, 200, "preset failed: {}", resp_str(&r));
        let j = JsonValue::parse(&resp_str(&r)).unwrap();
        assert_eq!(j.get_bool("vlan_filtering"), Some(true));
        let tx_id = j.get_str("tx_id").unwrap().to_string();
        assert!(root.join("tmp/ferro-net-tx/manifest.json").exists());

        let ports = j.get_array("ports").unwrap();
        let lan3 = ports.iter().find(|p| p.get_str("port") == Some("lan3")).unwrap();
        assert_eq!(lan3.get_str("mode"), Some("hybrid"));
        assert_eq!(lan3.get_u64("pvid"), Some(1));
        assert_eq!(
            lan3.get_array("tagged_vlans").unwrap()[0].as_u64(),
            Some(85)
        );
        let lan1 = ports.iter().find(|p| p.get_str("port") == Some("lan1")).unwrap();
        assert_eq!(lan1.get_str("mode"), Some("access"));
        assert_eq!(lan1.get_u64("pvid"), Some(1));

        // Rollback Class A transaction -> restores original transparent network byte-for-byte
        let rb = rollback_tx(Some(&root), Some(&tx_id), Some("net_tx"))
            .expect("rollback_tx must succeed");
        assert_eq!(rb.phase, "rolled_back");
        assert_eq!(
            fs::read_to_string(root.join("etc/config/network")).unwrap(),
            before,
            "Class A rollback must restore exact original /etc/config/network"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn rtl8372n_reserved_dsa_vids_are_rejected_with_409() {
        let root = temp_sysroot("rtl_vid", STOCK_NETWORK_UCI);
        fs::create_dir_all(root.join("sys/bus/mdio_bus/drivers/rtl8372n/mdio-0:1d")).unwrap();
        let board = BoardCapabilities::g100s_17n3();

        let get_r = handle_port_vlan_get(Some(&root), &board);
        let gv = JsonValue::parse(&resp_str(&get_r)).unwrap();
        let reserved: Vec<u64> = gv
            .get_array("reserved_vlans")
            .unwrap()
            .iter()
            .filter_map(|v| v.as_u64())
            .collect();
        assert_eq!(reserved, vec![59, 60, 61, 62]);

        let bad = r#"{
            "vlan_filtering": true,
            "ports": [
                { "port": "lan1", "mode": "access", "pvid": 1 },
                { "port": "lan2", "mode": "access", "pvid": 60 }
            ]
        }"#;
        let post_r = handle_port_vlan_post(&make_req(bad), Some(&root), &board, "rtl-1");
        assert_eq!(post_r.status, 409);
        assert!(resp_str(&post_r).contains("DSA_RESERVED_VID"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn custom_mgmt_vlan_and_other_bridge_vlans_are_preserved_losslessly() {
        let uci = format!(
            "{STOCK_NETWORK_UCI}\n\
config device\n\
\toption name 'br-iptv'\n\
\toption type 'bridge'\n\
\tlist ports 'pon.43'\n\
\toption vlan_filtering '1'\n\n\
config bridge-vlan\n\
\toption device 'br-iptv'\n\
\toption vlan '43'\n\
\tlist ports 'pon.43:t'\n"
        );
        let root = temp_sysroot("custom_mgmt", &uci);
        let board = BoardCapabilities::g100s_17n3();

        // Switch management VLAN to 100 while preserving br-iptv's bridge-vlan
        let body = r#"{
            "vlan_filtering": true,
            "mgmt_vlan": 100,
            "ports": [
                { "port": "lan1", "mode": "access", "pvid": 100 },
                { "port": "lan2", "mode": "hybrid", "pvid": 100, "tagged_vlans": [43] },
                { "port": "lan3", "mode": "access", "pvid": 43 },
                { "port": "lan4", "mode": "trunk", "tagged_vlans": [43, 100] }
            ]
        }"#;
        let r = handle_port_vlan_post(&make_req(body), Some(&root), &board, "cm-1");
        assert_eq!(r.status, 200, "custom mgmt vlan failed: {}", resp_str(&r));
        let j = JsonValue::parse(&resp_str(&r)).unwrap();
        assert_eq!(j.get_u64("mgmt_vlan"), Some(100));
        assert_eq!(j.get_str("lan_device"), Some("br-lan.100"));

        let disk = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(disk.contains("option device 'br-lan.100'"), "{disk}");
        assert!(disk.contains("option device 'br-iptv'"), "br-iptv bridge-vlan must survive: {disk}");
        assert!(disk.contains("list ports 'pon.43:t'"), "br-iptv ports must survive: {disk}");

        // Confirm and re-inspect via GET
        let tx_id = j.get_str("tx_id").unwrap().to_string();
        assert_eq!(
            handle_port_vlan_post(
                &make_req(&format!(r#"{{"action":"confirm_tx","tx_id":"{tx_id}"}}"#)),
                Some(&root),
                &board,
                "cm-cf"
            )
            .status,
            200
        );
        let g = handle_port_vlan_get(Some(&root), &board);
        let gv = JsonValue::parse(&resp_str(&g)).unwrap();
        assert_eq!(gv.get_u64("mgmt_vlan"), Some(100));
        assert_eq!(gv.get_str("lan_device"), Some("br-lan.100"));
        // Only br-lan's bridge-vlans appear in summary (VLAN 43 and VLAN 100)
        assert_eq!(gv.get_array("vlans").unwrap().len(), 2);

        // Lockout guard now checks mgmt_vlan=100 (removing all ports from VLAN 100 -> 409)
        let bad_lockout = r#"{
            "vlan_filtering": true,
            "mgmt_vlan": 100,
            "ports": [
                { "port": "lan1", "mode": "access", "pvid": 1 },
                { "port": "lan2", "mode": "access", "pvid": 1 },
                { "port": "lan3", "mode": "access", "pvid": 43 },
                { "port": "lan4", "mode": "trunk", "tagged_vlans": [43, 100] }
            ]
        }"#;
        let lo = handle_port_vlan_post(&make_req(bad_lockout), Some(&root), &board, "cm-lo");
        assert_eq!(lo.status, 409);
        assert!(resp_str(&lo).contains("MGMT_LOCKOUT_GUARD"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn supports_eth_named_ports_and_mixed_transparent_access_transition() {
        let uci = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'eth0'
\tlist ports 'eth1'
\tlist ports 'eth2'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'
";
        let root = temp_sysroot("eth_ports", uci);
        for p in ["eth0", "eth1", "eth2"] {
            let d = root.join(format!("sys/class/net/{p}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("carrier"), "1\n").unwrap();
            fs::write(d.join("operstate"), "up\n").unwrap();
            fs::write(d.join("speed"), "2500\n").unwrap();
        }
        let board = BoardCapabilities::detect(Some(&root));

        let g = handle_port_vlan_get(Some(&root), &board);
        let gv = JsonValue::parse(&resp_str(&g)).unwrap();
        let ports: Vec<&str> = gv
            .get_array("ports")
            .unwrap()
            .iter()
            .filter_map(|p| p.get_str("port"))
            .collect();
        assert_eq!(ports, vec!["eth0", "eth1", "eth2"]);

        // Leave eth0 transparent (implicitly untagged mgmt VLAN 1), eth1 access VLAN 30, eth2 hybrid
        let post = r#"{
            "ports": [
                { "port": "eth0", "mode": "transparent", "pvid": 1 },
                { "port": "eth1", "mode": "access", "pvid": 30 },
                { "port": "eth2", "mode": "hybrid", "pvid": 1, "tagged_vlans": [30] }
            ]
        }"#;
        let r = handle_port_vlan_post(&make_req(post), Some(&root), &board, "eth-1");
        assert_eq!(r.status, 200, "eth* apply failed: {}", resp_str(&r));
        let disk = fs::read_to_string(root.join("etc/config/network")).unwrap();
        assert!(disk.contains("list ports 'eth0:u*'"), "{disk}");
        assert!(disk.contains("list ports 'eth1:u*'"), "{disk}");
        assert!(disk.contains("list ports 'eth2:t'"), "{disk}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn e2e_uds_server_wires_get_and_post_port_vlan_with_auth_and_csrf() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use crate::{ApidConfig, ApidServer, AuthConfig};

        let root = temp_sysroot("uds_e2e", STOCK_NETWORK_UCI);
        let sock_dir = PathBuf::from(format!("/tmp/fa4_pv_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("apid.sock");

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(root.clone()),
            auth: AuthConfig::for_test_only("root", "VlanPass#25"),
            blackbox_interval_ms: 500,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            resp
        };

        // Unauthenticated GET must be 401
        let unauth = send("GET /api/wan/port-vlan HTTP/1.1\r\nHost: 192.168.10.1\r\n\r\n");
        assert!(unauth.starts_with("HTTP/1.1 401 "), "{unauth}");

        // Login
        let lbody = r#"{"username":"root","password":"VlanPass#25"}"#;
        let lresp = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            lbody.len(),
            lbody
        ));
        assert!(lresp.starts_with("HTTP/1.1 200 OK"), "{lresp}");
        let cookie = lresp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let ljson = JsonValue::parse(lresp.split_once("\r\n\r\n").unwrap().1).unwrap();
        let csrf = ljson.get_str("csrf_token").unwrap().to_string();

        // Authenticated GET /api/wan/port-vlan
        let gresp = send(&format!(
            "GET /api/wan/port-vlan HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(gresp.starts_with("HTTP/1.1 200 OK"), "{gresp}");
        assert!(gresp.contains("\"bridge\":\"br-lan\""));

        // Authenticated POST /api/wan/port-vlan with CSRF -> applies preset
        let pbody = r#"{"preset":"single_cable_iptv","iptv_vlan":43,"trunk_port":"lan4"}"#;
        let presp = send(&format!(
            "POST /api/wan/port-vlan HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            pbody.len(),
            pbody
        ));
        assert!(presp.starts_with("HTTP/1.1 200 OK"), "{presp}");
        assert!(presp.contains("\"vlan_filtering\":true"));
        assert!(presp.contains("\"confirm_required\":true"));

        // Clean up active tx before shutdown
        let pjson = JsonValue::parse(presp.split_once("\r\n\r\n").unwrap().1).unwrap();
        let tx_id = pjson.get_str("tx_id").unwrap();
        let _ = rollback_tx(Some(&root), Some(tx_id), Some("net_tx"));

        handle.stop();
        let _ = fs::remove_dir_all(&sock_dir);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn excludes_other_bridge_iptv_active_wan_virtual_and_uci_non_lan_ports() {
        let uci = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'lan2'
\tlist ports 'lan3'
\tlist ports 'lan4'
\tlist ports 'veth0'
\tlist ports 'mv0'

config device
\toption name 'br-wan-bridge'
\toption type 'bridge'
\tlist ports 'lan2'

config device
\toption name 'mv0'
\toption type 'macvlan'
\toption ifname 'lan1'

config interface 'lan'
\toption device 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'

config interface 'wan2'
\toption device 'lan3'
\toption proto 'dhcp'
";
        let root = temp_sysroot("exclude_non_lan", uci);
        // Mark lan4 as IPTV _pulled_ports and veth0 as virtual netdev
        fs::write(
            root.join("etc/config/zte_iptv"),
            "config zte_iptv 'main'\n\tlist _pulled_ports 'lan4'\n",
        )
        .unwrap();
        fs::create_dir_all(root.join("sys/class/net/veth0")).unwrap();
        fs::create_dir_all(root.join("sys/devices/virtual/net/veth0")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/mv0")).unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let g = handle_port_vlan_get(Some(&root), &board);
        assert_eq!(g.status, 200);
        let gv = JsonValue::parse(&resp_str(&g)).unwrap();
        let ports: Vec<&str> = gv
            .get_array("ports")
            .unwrap()
            .iter()
            .filter_map(|p| p.get_str("port"))
            .collect();
        // ONLY lan1 is a free wired LAN port; lan2 (br-wan-bridge), lan3 (active WAN),
        // lan4 (IPTV _pulled_ports), veth0 (virtual), mv0 (UCI macvlan) are ALL excluded!
        assert_eq!(ports, vec!["lan1"]);

        // Submitting any excluded port must be rejected with 400
        for bad_port in ["lan2", "lan3", "lan4", "veth0", "mv0"] {
            let r = handle_port_vlan_post(
                &make_req(&format!(
                    r#"{{"vlan_filtering":true,"ports":[{{"port":"{bad_port}","mode":"access","pvid":1}}]}}"#
                )),
                Some(&root),
                &board,
                "excl-bad",
            );
            assert_eq!(r.status, 400, "port {bad_port} must be rejected: {}", resp_str(&r));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fttr0_only_br_lan_fallback_populates_br_lan_ports_and_clears_legacy_ifname() {
        let uci = "\
config interface 'loopback'
\toption device 'lo'
\toption proto 'static'
\toption ipaddr '127.0.0.1'
\toption netmask '255.0.0.0'

config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'fttr0'

config interface 'lan'
\toption ifname 'br-lan'
\toption proto 'static'
\toption ipaddr '192.168.10.1'
\toption netmask '255.255.255.0'
";
        let root = temp_sysroot("fttr0_fallback", uci);
        let board = BoardCapabilities::g100s_17n3();

        // Fallback discovers lan1..lan4 from board.ports + /sys/class/net
        let r = handle_port_vlan_post(
            &make_req(r#"{"preset":"single_cable_iptv","iptv_vlan":43,"trunk_port":"lan4"}"#),
            Some(&root),
            &board,
            "fb-1",
        );
        assert_eq!(r.status, 200, "fttr0-only fallback failed: {}", resp_str(&r));
        let disk = fs::read_to_string(root.join("etc/config/network")).unwrap();
        let parsed_doc = UciDocument::parse_strict(&disk).unwrap();
        let br_ports = find_bridge_section(&parsed_doc, "br-lan")
            .unwrap()
            .get_list("ports");
        assert!(br_ports.contains(&"lan1".to_string()), "br-lan must gain fallback ports: {br_ports:?}");
        assert!(br_ports.contains(&"lan4".to_string()), "br-lan must gain fallback ports: {br_ports:?}");
        assert!(br_ports.contains(&"fttr0".to_string()), "fttr0 passthrough must be preserved: {br_ports:?}");
        let lan_sec = parsed_doc
            .sections
            .iter()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
            .unwrap();
        assert_eq!(lan_sec.get_option("device"), Some("br-lan.1"));
        assert_eq!(lan_sec.get_option("ifname"), None, "stale legacy option ifname must be deleted");

        let tx_id = JsonValue::parse(&resp_str(&r))
            .unwrap()
            .get_str("tx_id")
            .unwrap()
            .to_string();
        let _ = confirm_tx(Some(&root), Some(&tx_id), Some("net_tx"));

        // Reset back to transparent also keeps option ifname deleted and sets device='br-lan'
        let r2 = handle_port_vlan_post(
            &make_req(r#"{"preset":"reset_transparent"}"#),
            Some(&root),
            &board,
            "fb-2",
        );
        assert_eq!(r2.status, 200);
        let disk2 = fs::read_to_string(root.join("etc/config/network")).unwrap();
        let parsed_doc2 = UciDocument::parse_strict(&disk2).unwrap();
        let lan_sec2 = parsed_doc2
            .sections
            .iter()
            .find(|s| s.stype == "interface" && s.name.as_deref() == Some("lan"))
            .unwrap();
        assert_eq!(lan_sec2.get_option("device"), Some("br-lan"));
        assert_eq!(lan_sec2.get_option("ifname"), None);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn validate_network_uci_risky_enforces_lan_ip_netmask_routes_and_mgmt_bridge_vlan() {
        let mk_file = |content: &str| {
            vec![TxFileChange::uci("network", "/etc/config/network", content, 0)]
        };

        // Bad LAN IP (0.0.0.0)
        assert!(validate_network_uci_risky(&mk_file(
            "config device\n\toption name 'br-lan'\n\tlist ports 'lan1'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '0.0.0.0'\n"
        )).is_err());

        // Non-contiguous netmask
        assert!(validate_network_uci_risky(&mk_file(
            "config device\n\toption name 'br-lan'\n\tlist ports 'lan1'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.0.255.0'\n"
        )).is_err());

        // Invalid static route target
        assert!(validate_network_uci_risky(&mk_file(
            "config device\n\toption name 'br-lan'\n\tlist ports 'lan1'\nconfig interface 'lan'\n\toption device 'br-lan'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\nconfig route\n\toption target 'not-an-ip'\n"
        )).is_err());

        // Missing bridge-vlan section for br-lan.100
        let missing_bv = validate_network_uci_risky(&mk_file(
            "config device\n\toption name 'br-lan'\n\toption vlan_filtering '1'\n\tlist ports 'lan1'\nconfig interface 'lan'\n\toption device 'br-lan.100'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n"
        ));
        assert!(missing_bv.is_err());
        assert_eq!(missing_bv.unwrap_err().code, "MGMT_BRIDGE_VLAN_MISSING");

        // Valid risky config with local bridge-vlan for br-lan.100 -> passes
        assert!(validate_network_uci_risky(&mk_file(
            "config device\n\toption name 'br-lan'\n\toption vlan_filtering '1'\n\tlist ports 'lan1'\nconfig bridge-vlan\n\toption device 'br-lan'\n\toption vlan '100'\n\toption local '1'\nconfig interface 'lan'\n\toption device 'br-lan.100'\n\toption proto 'static'\n\toption ipaddr '192.168.10.1'\n\toption netmask '255.255.255.0'\n"
        )).is_ok());
    }
}
