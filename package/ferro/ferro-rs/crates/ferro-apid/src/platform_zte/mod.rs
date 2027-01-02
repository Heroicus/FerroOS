#![cfg_attr(not(feature = "platform-zte"), allow(dead_code))]
// SPDX-License-Identifier: GPL-2.0-only
//! Compile-time bridge isolating ZTE ZX27913x / ZX279201 hardware crates behind
//! the `platform-zte` Cargo feature. Core control-plane handlers call into this
//! module using platform-neutral types with zero direct dependency on `zte-*` or `zwrt-*`.

#[cfg(feature = "platform-zte")]
mod imp;
#[cfg(not(feature = "platform-zte"))]
mod stub;

#[cfg(feature = "platform-zte")]
use imp as backend;
#[cfg(not(feature = "platform-zte"))]
use stub as backend;

use std::io;
use std::path::Path;

use ferro_common::rate_slots::HwClientReadback;
use ferro_sys::json::JsonWriter;

use crate::live_hw::LivePonDetail;

// ---------------------------------------------------------------------------
// ITU-T G.988 OMCI standard & vendor ME class IDs (numeric constants, zero ZTE deps)
// ---------------------------------------------------------------------------
pub mod omci_me_class {
    pub const PPTP_ETHERNET_UNI: u16 = 11;
    pub const VLAN_TAGGING_FILTER_DATA: u16 = 84;
    pub const EXT_VLAN_TAGGING_OP_CONFIG_DATA: u16 = 171;
    pub const POWER_OVER_ETHERNET_CONTROL: u16 = 349;
    pub const ZTE_VENDOR_LED_CONTROL: u16 = 65322;
}

// ---------------------------------------------------------------------------
// Platform-neutral USB-WAN D-22 / Patch 749 WAN binding types
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsbWanOffloadKind {
    UnsupportedSmac0InUse,
    UnsupportedPlatformTopology,
    SupportedD22Active,
    SupportedD22Available,
    Unknown,
}

impl UsbWanOffloadKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedSmac0InUse => "unsupported_smac0_in_use",
            Self::UnsupportedPlatformTopology => "unsupported_platform_topology",
            Self::SupportedD22Active => "supported_d22_active",
            Self::SupportedD22Available => "supported_d22_available",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsbWanProbe {
    pub status: UsbWanOffloadKind,
    pub smac0_occupant_label: Option<String>,
    pub reason: String,
    pub raw_json: String,
}

impl UsbWanProbe {
    pub fn to_json(&self) -> String {
        self.raw_json.clone()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedWanBinding {
    pub ifindex: u32,
    pub vlan_id: u16,
    pub pppoe_sid: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WanBindResolveErr {
    AmbiguousSharedBindingNeedsSid {
        logical_wan: String,
        lower_device: String,
        vlan_id: u16,
        peers: Vec<String>,
    },
    Other(String),
}

impl std::fmt::Display for WanBindResolveErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AmbiguousSharedBindingNeedsSid {
                logical_wan,
                lower_device,
                vlan_id,
                ..
            } => write!(
                f,
                "shared WAN binding for {logical_wan} ({lower_device}.{vlan_id}) requires explicit pppoe_sid"
            ),
            Self::Other(msg) => f.write_str(msg),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WanFlushHwProg {
    True,
    False,
    Unknown,
    #[allow(dead_code)]
    NotApplicable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WanFlushOutcome {
    pub logical_wan_id: String,
    pub ifindex: u32,
    pub vlan_id: u16,
    pub pppoe_sid: u16,
    pub new_generation: u64,
    pub wanid_mask: u32,
    pub matched: u32,
    pub flushed: u32,
    pub convergence_str: String,
    pub short_status: &'static str,
    pub is_ok: bool,
    pub hw_prog: WanFlushHwProg,
}

// ---------------------------------------------------------------------------
// Platform-neutral FTTR Capability Matrix & OLT Ownership types
// ---------------------------------------------------------------------------
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FttrSupportTier {
    ExperimentalUni56,
    Unsupported,
}

impl FttrSupportTier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ExperimentalUni56 => "experimental_uni56",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OltControllerStack {
    ZteFttrd,
    ZwrtOlt,
    ZteMiniolt,
}

impl OltControllerStack {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ZteFttrd => "zte-fttrd",
            Self::ZwrtOlt => "zwrt-olt",
            Self::ZteMiniolt => "zte-miniolt",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FttrBoardId {
    G100s17n3,
    G100p17n3_256m,
    G100p17n6,
    G7715v5,
    Unknown(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FttrCapabilityMatrix {
    pub board_id_slug: String,
    pub support_tier: FttrSupportTier,
    pub board_vid: Option<u32>,
    pub companion_chip: Option<&'static str>,
    pub optical_i2c_bus: Option<u8>,
    pub vlan_aware_tx: bool,
    pub user_facing_note: String,
    pub raw_json: String,
}

impl FttrCapabilityMatrix {
    pub fn for_board(id: FttrBoardId) -> Self {
        let slug = match id {
            FttrBoardId::G100s17n3 => "g100s-17n3".to_string(),
            FttrBoardId::G100p17n3_256m => "g100p-17n3-256m".to_string(),
            FttrBoardId::G100p17n6 => "g100p-17n6".to_string(),
            FttrBoardId::G7715v5 => "g7715v5".to_string(),
            FttrBoardId::Unknown(s) => s,
        };
        fttr_matrix_for_board(&slug)
    }

    pub fn is_supported(&self) -> bool {
        self.support_tier != FttrSupportTier::Unsupported
    }

    pub fn to_json(&self) -> String {
        self.raw_json.clone()
    }

    pub fn unsupported(board_slug: impl Into<String>, note: impl Into<String>) -> Self {
        let slug = board_slug.into();
        let note_s = note.into();
        let mut w = JsonWriter::with_capacity(1024);
        w.begin_obj();
        w.kv_str("board_id", &slug);
        w.kv_null("board_vid");
        w.kv_str("support_tier", FttrSupportTier::Unsupported.as_str());
        w.kv_bool("supported", false);
        w.kv_bool("dt_companion_fttr_present", false);
        w.kv_bool("uni56_datapath_supported", false);
        w.kv_bool("vlan_aware_tx", false);
        w.kv_bool("tx_microcode_vid_fixed_zero", false);
        w.kv_null("tx_microcode_pc");
        w.kv_u64("fdb_capacity", 0);
        w.kv_u64("fdb_aging_secs", 0);
        w.kv_null("optical_i2c_bus");
        w.kv_null("companion_chip");
        w.kv_bool("single_olt_owner_required", true);
        w.key_obj("scenarios");
        w.kv_str("untagged_unicast_uni56", "unsupported");
        w.kv_str("vlan_transparent_passthrough", "unsupported");
        w.kv_str("single_vlan_service", "unsupported");
        w.kv_str("multi_vlan_service", "unsupported");
        w.kv_str("same_mac_multi_vlan_gem_isolation", "unsupported");
        w.kv_str("multi_onu_concurrent", "unsupported");
        w.kv_str("downstream_client_isolation", "unsupported");
        w.kv_str("broadcast_multicast_unknown_unicast", "unsupported");
        w.kv_str("fiber_flap_gem_recovery", "unsupported");
        w.end_obj();
        w.kv_str("user_facing_note", &note_s);
        w.end_obj();
        Self {
            board_id_slug: slug,
            support_tier: FttrSupportTier::Unsupported,
            board_vid: None,
            companion_chip: None,
            optical_i2c_bus: None,
            vlan_aware_tx: false,
            user_facing_note: note_s,
            raw_json: w.into_string(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OltOwnershipSnapshot {
    pub active_owner: Option<OltControllerStack>,
    pub enabled_in_uci: Vec<OltControllerStack>,
    pub legacy_locks_present: Vec<OltControllerStack>,
    pub holder_alive: bool,
    pub holder_pid: Option<u32>,
    pub peripheral_device: String,
    pub has_conflict: bool,
    pub optical_safety_decoupled_from_web: bool,
    pub raw_json: String,
}

impl OltOwnershipSnapshot {
    pub fn to_json(&self) -> String {
        self.raw_json.clone()
    }

    pub fn empty() -> Self {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_null("active_owner");
        w.kv_null("holder_pid");
        w.kv_bool("holder_alive", false);
        w.kv_str("peripheral_device", "/dev/peripheral");
        w.key_arr("enabled_in_uci");
        w.end_arr();
        w.key_arr("legacy_locks_present");
        w.end_arr();
        w.kv_bool("has_conflict", false);
        w.kv_bool("optical_safety_decoupled_from_web", true);
        w.end_obj();
        Self {
            active_owner: None,
            enabled_in_uci: Vec::new(),
            legacy_locks_present: Vec::new(),
            holder_alive: false,
            holder_pid: None,
            peripheral_device: "/dev/peripheral".to_string(),
            has_conflict: false,
            optical_safety_decoupled_from_web: true,
            raw_json: w.into_string(),
        }
    }
}

// ---------------------------------------------------------------------------
// FTTR OMCI decoded PoE ME 349 view
// ---------------------------------------------------------------------------
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PoeMe349Decoded {
    pub operational_enabled: bool,
    pub current_power_mw: Option<u32>,
    pub max_power_mw: Option<u32>,
    pub detection_status: String,
    pub power_class: String,
    pub power_class_label: String,
    pub power_priority: u8,
}

// ---------------------------------------------------------------------------
// PON SHM & Factory Cache views (platform-neutral projections)
// ---------------------------------------------------------------------------
#[derive(Clone, Debug, Default)]
pub struct PonShmPort {
    pub name: String,
    pub cap: String,
    pub duplex: String,
    pub present: bool,
    pub up: bool,
    pub speed_mbps: i32,
    pub rx_bps: u64,
    pub tx_bps: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
}

#[derive(Clone, Debug, Default)]
pub struct PonShmSnapshot {
    pub sys_uptime_sec: u64,
    pub sys_cpu_cur_khz: u64,
    pub sys_cpu_max_khz: u64,
    pub sys_cpu_gov: String,
    pub sys_load1: String,
    pub sys_mem_total_kb: u32,
    pub sys_mem_used_kb: u32,
    pub sys_mem_avail_kb: u32,
    pub sys_zram_total_kb: u32,
    pub sys_zram_used_kb: u32,
    pub sys_temp_cpu_x10: i32,
    pub sys_temp_wifi5_x10: i32,
    pub sys_temp_wifi24_x10: i32,
    pub opt_valid_ddm: bool,
    pub opt_temp_x100: i32,
    pub opt_rx_dbm_x100: i32,
    pub opt_tx_dbm_x100: i32,
    pub opt_bias_ua10: i32,
    pub drv_present: bool,
    pub mode_str: String,
    pub onu_state_str: String,
    pub onu_state_num: u8,
    pub olt_vendor_id: String,
    pub fac_vendor_id: String,
    pub onu_id_str: String,
    pub eqd: u32,
    pub service_ready: bool,
    pub loid_auth_status: u8,
    pub pond_auth_status: i16,
    pub npu_flow_offload: bool,
    pub npu_flow_offload_hw: bool,
    pub npu_fullcone: u8,
    pub npu_zcam_used: u32,
    pub zx201_ready_valid: bool,
    pub zx201_ready: bool,
    pub zx201_speed_mbps: Option<u64>,
    pub zx201_lan1_up_valid: bool,
    pub zx201_lan1_index: usize,
    pub ports: Vec<PonShmPort>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PonFactoryCache {
    pub valid: bool,
    pub sn: String,
    pub model: String,
    pub hw_ver: String,
    pub vendor_id: String,
    pub vssn: String,
    pub mac: String,
    pub param_part: String,
}

// ---------------------------------------------------------------------------
// NPU TUN v2 (ZFP4) platform-neutral range & telemetry types
// ---------------------------------------------------------------------------
pub const NPU_TUN_MAX_V4_RANGES: usize = 16384;
pub const NPU_TUN_MAX_V6_RANGES: usize = 16384;
pub const NPU_TUN_PORT_WORDS: usize = 4096;
pub const NPU_TUN_CMD_MAX: usize = 512;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpuIp4Range {
    pub start_host: u32,
    pub end_host: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpuIp6Range {
    pub start_hi: u64,
    pub start_lo: u64,
    pub end_hi: u64,
    pub end_lo: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpuTunV2ApplyResp {
    pub active: bool,
    pub ppu_tun_armed: bool,
    pub ppu_dport_armed: bool,
    pub dl_direct_ready: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NpuTunV2StatsResp {
    pub active: bool,
    pub ppu_tun_armed: bool,
    pub ppu_dport_armed: bool,
    pub dl_direct_ready: bool,
    pub rx_fakeip_hits: u64,
    pub rx_route_hits: u64,
    pub rx_dport_bypasses: u64,
    pub rx_cn_acl_bypasses: u64,
    pub tx_dl_direct_pkts: u64,
}

// ---------------------------------------------------------------------------
// Public bridge entrypoints (delegated to `imp` or `stub`)
// ---------------------------------------------------------------------------

pub fn npu_ctl_dev_present() -> bool {
    backend::npu_ctl_dev_present()
}

pub fn npu_get_clients() -> Option<Vec<HwClientReadback>> {
    backend::npu_get_clients()
}

pub fn wan_collect_phys(sysroot: Option<&Path>) -> Vec<String> {
    backend::wan_collect_phys(sysroot)
}

pub fn probe_usb_wan_offload(sysroot: Option<&Path>) -> UsbWanProbe {
    backend::probe_usb_wan_offload(sysroot)
}

pub fn wan_resolve_binding(
    sysroot: Option<&Path>,
    logical_wan: &str,
    opt_sid: Option<u16>,
) -> Result<ResolvedWanBinding, WanBindResolveErr> {
    backend::wan_resolve_binding(sysroot, logical_wan, opt_sid)
}

pub fn wan_flush_binding(
    logical_wan: &str,
    board_id: &str,
    ifindex: u32,
    vlan_id: u16,
    pppoe_sid: u16,
) -> Result<WanFlushOutcome, String> {
    backend::wan_flush_binding(logical_wan, board_id, ifindex, vlan_id, pppoe_sid)
}

pub fn wan_resolve_and_flush(
    sysroot: Option<&Path>,
    logical_wan: &str,
    board_id: &str,
    opt_sid: Option<u16>,
) -> Result<(ResolvedWanBinding, Result<WanFlushOutcome, String>), WanBindResolveErr> {
    let binding = wan_resolve_binding(sysroot, logical_wan, opt_sid)?;
    let flush = wan_flush_binding(
        logical_wan,
        board_id,
        binding.ifindex,
        binding.vlan_id,
        binding.pppoe_sid,
    );
    Ok((binding, flush))
}

pub fn flush_wan_binding_for_iface(iface: &str) {
    backend::flush_wan_binding_for_iface(iface);
}

pub fn fttr_matrix_for_board(board_slug: &str) -> FttrCapabilityMatrix {
    backend::fttr_matrix_for_board(board_slug)
}

pub fn fttr_probe_matrix(sysroot: Option<&Path>) -> FttrCapabilityMatrix {
    backend::fttr_probe_matrix(sysroot)
}

pub fn olt_inspect_ownership(sysroot: Option<&Path>) -> OltOwnershipSnapshot {
    backend::olt_inspect_ownership(sysroot)
}

pub fn olt_resolve_conflict(
    sysroot: Option<&Path>,
    winner: OltControllerStack,
) -> Result<(OltOwnershipSnapshot, String), String> {
    backend::olt_resolve_conflict(sysroot, winner)
}

pub fn olt_clear_stale_lock(
    sysroot: Option<&Path>,
    stack: OltControllerStack,
) -> Result<bool, String> {
    backend::olt_clear_stale_lock(sysroot, stack)
}

pub fn olt_disable_stack(
    sysroot: Option<&Path>,
    stack: OltControllerStack,
) -> Result<bool, String> {
    backend::olt_disable_stack(sysroot, stack)
}

pub fn fttr_omci_parse_poe_me349(
    me_inst: u16,
    attr_mask: u16,
    bytes: &[u8],
) -> PoeMe349Decoded {
    backend::fttr_omci_parse_poe_me349(me_inst, attr_mask, bytes)
}

pub fn fttr_omci_iptv_ext_vlan_rule_count(
    vlan_id: u16,
    pbit: u8,
    mcast_vlan: Option<u16>,
) -> usize {
    backend::fttr_omci_iptv_ext_vlan_rule_count(vlan_id, pbit, mcast_vlan)
}

pub fn fttr_omci_validate_vlan_tagging_filter(vids: &[u16]) -> Result<(), String> {
    backend::fttr_omci_validate_vlan_tagging_filter(vids)
}

pub fn fetch_fttr_olt_live() -> Option<String> {
    backend::fetch_fttr_olt_live()
}

pub fn pon_shm_snapshot(now_ms: u64, touch_viewer: bool) -> Option<PonShmSnapshot> {
    backend::pon_shm_snapshot(now_ms, touch_viewer)
}

pub fn pon_ddm_and_diag() -> Option<LivePonDetail> {
    backend::pon_ddm_and_diag()
}

pub fn pon_is_n6(compat_path: &Path) -> bool {
    backend::pon_is_n6(compat_path)
}

pub fn pon_sn_valid(sn: &str) -> bool {
    backend::pon_sn_valid(sn)
}

pub fn pon_parse_mode_name(tok: &str) -> Option<&'static str> {
    backend::pon_parse_mode_name(tok)
}

pub fn pon_factory_cache(raw: &str) -> Option<PonFactoryCache> {
    backend::pon_factory_cache(raw)
}

pub fn live_sqm_status_json() -> Option<String> {
    backend::live_sqm_status_json()
}

pub fn live_lowlat_status_json() -> Option<String> {
    backend::live_lowlat_status_json()
}

pub fn live_npu_status_json() -> Option<String> {
    backend::live_npu_status_json()
}

pub fn live_mru_status_json() -> Option<String> {
    backend::live_mru_status_json()
}

pub fn npu_flow_op_get() -> Option<bool> {
    backend::npu_flow_op_get()
}

#[allow(clippy::too_many_arguments)]
pub fn npu_tun_v2_apply_full(
    mode: &str,
    tun_dev: Option<&str>,
    lan_dev: &str,
    fakeip4_net: u32,
    fakeip4_plen: u8,
    fakeip6_hi: u64,
    fakeip6_lo: u64,
    fakeip6_plen: u8,
    route_fwmark: u32,
    bypass_v4: &[NpuIp4Range],
    bypass_v6: &[NpuIp6Range],
    port_bitmap: &[u32; NPU_TUN_PORT_WORDS],
) -> io::Result<NpuTunV2ApplyResp> {
    backend::npu_tun_v2_apply_full(
        mode,
        tun_dev,
        lan_dev,
        fakeip4_net,
        fakeip4_plen,
        fakeip6_hi,
        fakeip6_lo,
        fakeip6_plen,
        route_fwmark,
        bypass_v4,
        bypass_v6,
        port_bitmap,
    )
}

pub fn npu_tun_v2_disable() -> io::Result<()> {
    backend::npu_tun_v2_disable()
}

pub fn npu_tun_v2_get_stats() -> io::Result<NpuTunV2StatsResp> {
    backend::npu_tun_v2_get_stats()
}

#[cfg(test)]
mod schema_parity_tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    use ferro_common::json::JsonValue;

    use crate::backend::{handle_fttr_status, handle_wan_flush, handle_wan_multiwan};
    use crate::http::HttpRequest;
    use crate::snapshot::BoardCapabilities;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferro_apid_pzte_{}_{}_{}",
            tag,
            std::process::id(),
            ferro_common::tx::monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_post(path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    #[test]
    fn usb_wan_d22_probe_emits_exact_10_fields_without_renaming() {
        let dir = temp_test_dir("usb_d22");
        let probe = probe_usb_wan_offload(Some(&dir));
        let json = probe.to_json();
        let val = JsonValue::parse(&json).expect("valid usb_wan_d22 json");
        let obj = val.as_obj().expect("json object");
        assert_eq!(obj.len(), 10, "expected 10 fields, got: {json}");
        for k in [
            "status",
            "usb_wan_d22_supported",
            "board_compatible",
            "smac0_occupant_label",
            "smac0_dt_node",
            "direct_multi_port",
            "dsa_topology",
            "patch435_debugfs_present",
            "forwarding_path",
            "reason",
        ] {
            assert!(val.get(k).is_some(), "missing field '{k}' in {json}");
        }
        assert!(val.get("supported").is_none(), "must never rename to 'supported': {json}");
        assert_eq!(val.get("usb_wan_d22_supported").and_then(JsonValue::as_bool), Some(false));
        #[cfg(not(feature = "platform-zte"))]
        {
            assert_eq!(
                val.get("status").and_then(JsonValue::as_str),
                Some("unsupported_platform_topology")
            );
            assert!(val.get("board_compatible").unwrap().is_null());
            assert!(val.get("smac0_occupant_label").unwrap().is_null());
            assert!(val.get("smac0_dt_node").unwrap().is_null());
            assert_eq!(val.get("direct_multi_port").and_then(JsonValue::as_bool), Some(false));
            assert_eq!(val.get("dsa_topology").and_then(JsonValue::as_bool), Some(false));
            assert_eq!(
                val.get("patch435_debugfs_present").and_then(JsonValue::as_bool),
                Some(false)
            );
            assert_eq!(
                val.get("forwarding_path").and_then(JsonValue::as_str),
                Some("cpu_linux_bridge_or_nat")
            );
            assert_eq!(
                val.get("reason").and_then(JsonValue::as_str),
                Some("zte_platform_not_compiled")
            );
        }
        #[cfg(feature = "platform-zte")]
        assert!(val.get("forwarding_path").and_then(JsonValue::as_str).is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fttr_capability_matrix_unsupported_emits_exact_16_fields_and_9_scenarios() {
        let m = FttrCapabilityMatrix::unsupported("bananapi,bpi-r4", "FTTR disabled");
        let json = m.to_json();
        let val = JsonValue::parse(&json).expect("valid fttr matrix json");
        let obj = val.as_obj().expect("json object");
        assert_eq!(obj.len(), 16, "expected 16 top-level fields, got: {json}");
        for k in [
            "board_id",
            "board_vid",
            "support_tier",
            "supported",
            "dt_companion_fttr_present",
            "uni56_datapath_supported",
            "vlan_aware_tx",
            "tx_microcode_vid_fixed_zero",
            "tx_microcode_pc",
            "fdb_capacity",
            "fdb_aging_secs",
            "optical_i2c_bus",
            "companion_chip",
            "single_olt_owner_required",
            "scenarios",
            "user_facing_note",
        ] {
            assert!(val.get(k).is_some(), "missing field '{k}' in {json}");
        }
        assert_eq!(val.get("supported").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(val.get("dt_companion_fttr_present").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(val.get("uni56_datapath_supported").and_then(JsonValue::as_bool), Some(false));
        assert_eq!(val.get("single_olt_owner_required").and_then(JsonValue::as_bool), Some(true));
        assert!(val.get("board_vid").unwrap().is_null());
        assert!(val.get("tx_microcode_pc").unwrap().is_null());
        assert!(val.get("optical_i2c_bus").unwrap().is_null());
        assert!(val.get("companion_chip").unwrap().is_null());
        assert_eq!(val.get("fdb_capacity").and_then(JsonValue::as_u64), Some(0));
        assert_eq!(val.get("fdb_aging_secs").and_then(JsonValue::as_u64), Some(0));

        let scen = val.get("scenarios").and_then(JsonValue::as_obj).expect("scenarios obj");
        assert_eq!(scen.len(), 9, "expected 9 scenario fields, got: {json}");
        for k in [
            "untagged_unicast_uni56",
            "vlan_transparent_passthrough",
            "single_vlan_service",
            "multi_vlan_service",
            "same_mac_multi_vlan_gem_isolation",
            "multi_onu_concurrent",
            "downstream_client_isolation",
            "broadcast_multicast_unknown_unicast",
            "fiber_flap_gem_recovery",
        ] {
            assert_eq!(
                val.get("scenarios").and_then(|s| s.get(k)).and_then(JsonValue::as_str),
                Some("unsupported"),
                "scenario '{k}' mismatch in {json}"
            );
        }
    }

    #[test]
    fn olt_ownership_snapshot_empty_emits_exact_8_fields() {
        let snap = OltOwnershipSnapshot::empty();
        let json = snap.to_json();
        let val = JsonValue::parse(&json).expect("valid olt ownership json");
        let obj = val.as_obj().expect("json object");
        assert_eq!(obj.len(), 8, "expected 8 fields, got: {json}");
        for k in [
            "active_owner",
            "holder_pid",
            "holder_alive",
            "peripheral_device",
            "enabled_in_uci",
            "legacy_locks_present",
            "has_conflict",
            "optical_safety_decoupled_from_web",
        ] {
            assert!(val.get(k).is_some(), "missing field '{k}' in {json}");
        }
        assert_eq!(
            val.get("peripheral_device").and_then(JsonValue::as_str),
            Some("/dev/peripheral")
        );
        assert_eq!(
            val.get("legacy_locks_present").and_then(JsonValue::as_array).map(|a| a.len()),
            Some(0)
        );
        assert_eq!(
            val.get("optical_safety_decoupled_from_web").and_then(JsonValue::as_bool),
            Some(true)
        );
    }

    #[test]
    fn handle_fttr_status_without_dtb_reports_device_tree_unavailable_and_unsupported() {
        let dir = temp_test_dir("fttr_no_dtb");
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_fttr_status(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        let val = JsonValue::parse(&body).expect("valid fttr status json");
        let cap = val.get("capabilities").expect("capabilities matrix present");
        assert_eq!(
            cap.get("board_id").and_then(JsonValue::as_str),
            Some("device-tree-unavailable"),
            "missing DTB must not fall back to board matrix: {body}"
        );
        assert_eq!(cap.get("supported").and_then(JsonValue::as_bool), Some(false), "{body}");
        assert_eq!(
            cap.get("support_tier").and_then(JsonValue::as_str),
            Some("unsupported"),
            "{body}"
        );
        assert_eq!(
            cap.get("dt_companion_fttr_present").and_then(JsonValue::as_bool),
            Some(false),
            "{body}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_zte_multiwan_discovers_real_physical_wan_ports() {
        let dir = temp_test_dir("non_zte_phys_wan");
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"bananapi,bpi-r4\0mediatek,mt7988a\0",
        )
        .unwrap();
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth1")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/wan")).unwrap();
        fs::write(dir.join("sys/class/net/wan/phys_switch_id"), "aabbccdd\n").unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth0/dsa")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/lan1/brport")).unwrap();
        fs::write(
            dir.join("etc/config/firewall"),
            "config zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wan2'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'eth1.41'\n\
             config interface 'wan2'\n\toption proto 'dhcp'\n\toption device 'wan'\n",
        )
        .unwrap();

        let board = BoardCapabilities::detect(Some(&dir));
        let resp = handle_wan_multiwan(Some(&dir), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        let val = JsonValue::parse(&body).expect("valid multiwan json");
        let ports: Vec<&str> = val
            .get("physical_wan_ports")
            .and_then(JsonValue::as_array)
            .unwrap()
            .iter()
            .filter_map(JsonValue::as_str)
            .collect();
        assert_eq!(ports, vec!["eth1", "wan"], "{body}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_zte_wan_flush_returns_http_200_structured_9_fields_and_receipt() {
        let dir = temp_test_dir("non_zte_flush");
        fs::create_dir_all(dir.join("proc/device-tree")).unwrap();
        fs::write(
            dir.join("proc/device-tree/compatible"),
            b"bananapi,bpi-r4\0mediatek,mt7988a\0",
        )
        .unwrap();

        let non_zte_board = BoardCapabilities::detect(Some(&dir));
        for payload in [
            r#"{}"#,
            r#"{"logical_wan":"wan","ifindex":3,"vlan_id":41,"pppoe_sid":12}"#,
        ] {
            let resp = handle_wan_flush(
                &make_post("/api/wan/flush", payload),
                Some(&dir),
                &non_zte_board,
                "req-flush-non-zte",
            );
            assert_eq!(resp.status, 200, "payload={payload}");
            let body = String::from_utf8(resp.body).unwrap();
            let val = JsonValue::parse(&body).expect("valid flush json");
            for k in [
                "wanid_mask",
                "matched",
                "flushed",
                "convergence",
                "logical_wan",
                "ifindex",
                "vlan_id",
                "pppoe_sid",
                "new_generation",
                "receipt",
            ] {
                assert!(val.get(k).is_some(), "missing '{k}' in {body}");
            }
            assert_eq!(
                val.get("convergence").and_then(JsonValue::as_str),
                Some("not_applicable"),
                "{body}"
            );
            assert_eq!(val.get("matched").and_then(JsonValue::as_u64), Some(0));
            assert_eq!(val.get("flushed").and_then(JsonValue::as_u64), Some(0));
            assert_eq!(val.get("wanid_mask").and_then(JsonValue::as_u64), Some(0));
            assert_eq!(val.get("new_generation").and_then(JsonValue::as_u64), Some(0));
        }

        // Also directly exercise `stub.rs` path on ZX279133 board when `platform-zte` is OFF
        #[cfg(not(feature = "platform-zte"))]
        {
            let zte_board = BoardCapabilities::g100s_17n3();
            for payload in [
                r#"{}"#,
                r#"{"logical_wan":"wan","ifindex":2,"vlan_id":41,"pppoe_sid":100}"#,
            ] {
                let resp = handle_wan_flush(
                    &make_post("/api/wan/flush", payload),
                    Some(&dir),
                    &zte_board,
                    "req-flush-stub",
                );
                assert_eq!(resp.status, 200, "stub payload={payload}");
                let body = String::from_utf8(resp.body).unwrap();
                let val = JsonValue::parse(&body).expect("valid stub flush json");
                for k in [
                    "wanid_mask",
                    "matched",
                    "flushed",
                    "convergence",
                    "logical_wan",
                    "ifindex",
                    "vlan_id",
                    "pppoe_sid",
                    "new_generation",
                    "receipt",
                ] {
                    assert!(val.get(k).is_some(), "missing '{k}' in {body}");
                }
                assert_eq!(
                    val.get("convergence").and_then(JsonValue::as_str),
                    Some("not_applicable"),
                    "{body}"
                );
            }
            // Forbidden pppoe_sid 0xffff still rejected with 400
            let bad = handle_wan_flush(
                &make_post("/api/wan/flush", r#"{"ifindex":2,"vlan_id":41,"pppoe_sid":65535}"#),
                Some(&dir),
                &zte_board,
                "req-flush-bad",
            );
            assert_eq!(bad.status, 400);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn poe_label_omci_rules_and_pon_helpers_match_exact_contract() {
        let dir = temp_test_dir("poe_omci_pon");

        // PoE ME 349 Class 0 label & max_power_mw (15_400 mW)
        let poe = fttr_omci_parse_poe_me349(0x0101, 0, &[]);
        assert_eq!(poe.power_class_label, "Class 0 (≤15.4W)");
        assert_eq!(poe.max_power_mw, Some(15_400));

        // IPTV Ext VLAN rules: base 2, +1 iff valid distinct multicast VLAN
        assert_eq!(fttr_omci_iptv_ext_vlan_rule_count(43, 4, None), 2);
        assert_eq!(fttr_omci_iptv_ext_vlan_rule_count(43, 4, Some(43)), 2);
        assert_eq!(fttr_omci_iptv_ext_vlan_rule_count(43, 4, Some(0)), 2);
        assert_eq!(fttr_omci_iptv_ext_vlan_rule_count(43, 4, Some(4095)), 2);
        assert_eq!(fttr_omci_iptv_ext_vlan_rule_count(43, 4, Some(85)), 3);

        // ME 84 VLAN tagging filter rejects empty list, 0, >4094, >12 entries
        assert!(fttr_omci_validate_vlan_tagging_filter(&[]).is_err());
        assert!(fttr_omci_validate_vlan_tagging_filter(&[0]).is_err());
        assert!(fttr_omci_validate_vlan_tagging_filter(&[4095]).is_err());
        assert!(fttr_omci_validate_vlan_tagging_filter(&[1; 13]).is_err());
        assert!(fttr_omci_validate_vlan_tagging_filter(&[41, 43, 85]).is_ok());

        // PON mode name aliases 100% aligned with ferro-sys::pon::parse_mode
        for (tok, expected) in [
            ("0", "epon"),
            ("epon-1g", "epon"),
            ("1gepon", "epon"),
            ("1", "10gepon_asym"),
            ("10gepon", "10gepon_asym"),
            ("epon-10g", "10gepon_asym"),
            ("xepon", "10gepon_asym"),
            ("4", "10gepon_sym"),
            ("10g-epon", "10gepon_sym"),
            ("6", "gpon"),
            ("2.5g-gpon", "gpon"),
            ("7", "xgpon"),
            ("10gpon", "xgpon"),
            ("8", "xgspon"),
            ("xgs-pon", "xgspon"),
        ] {
            assert_eq!(pon_parse_mode_name(tok), Some(expected), "tok={tok}");
        }
        assert_eq!(pon_parse_mode_name("invalid"), None);

        // pon_is_n6 strictly checks first NUL-separated token == b"zte,g100p-17n6"
        let c_exact = dir.join("compat_exact");
        let c_second = dir.join("compat_second");
        let c_upper = dir.join("compat_upper");
        fs::write(&c_exact, b"zte,g100p-17n6\0zte,zx279133\0").unwrap();
        fs::write(&c_second, b"zte,g100s-17n3\0zte,g100p-17n6\0").unwrap();
        fs::write(&c_upper, b"ZTE,G100P-17N6\0").unwrap();
        assert!(pon_is_n6(&c_exact));
        assert!(!pon_is_n6(&c_second));
        assert!(!pon_is_n6(&c_upper));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn filogic_wifi7_live_available_without_platform_zte() {
        let json = crate::live_hw::fetch_wifi7_status_json(None)
            .expect("wifi7_live must be available in Pure-Core builds without platform-zte");
        let val = JsonValue::parse(&json).expect("valid wifi7_live json");
        assert_eq!(val.get("ok").and_then(JsonValue::as_bool), Some(true), "{json}");
        let mlo = val.get("mlo").expect("mlo object present");
        assert!(mlo.get("supported").is_some(), "{json}");
        assert!(mlo.get("operation_id").is_some(), "{json}");
    }
}
