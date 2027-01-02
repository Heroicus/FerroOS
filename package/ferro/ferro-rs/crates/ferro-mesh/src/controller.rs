// SPDX-License-Identifier: GPL-2.0-only
//! Single-threaded `poll(2)` ZMesh Controller (`zmeshd`) unifying:
//! - Direct UCI loading (`/etc/config/zmesh`, `/etc/config/zte_fttr`, `/etc/zmesh/enrolled`)
//! - Zero always-on daemon gate (`zmesh.global.enabled=0` exits 0 with 0 RAM)
//! - Process comm naming (`set_process_name("zmeshd")`)
//! - L2 `AF_PACKET` cBPF transport + L0 reactive NPU roaming datapath
//! - 8-slot fragment reassembly, 128-slot dedup ring, 8-slot ACK retransmit queue
//! - Local `hostapd` control via `ferro_wifi_ctl::hapd_ctrl` + MLD alias dedup
//! - Q4 integer EWMA roaming arbitrator reusing `ferro_roam::core` + Issue #24 invariants
//! - Static `ProtocolRegistry` dispatch + atomic `ft_runtime.json` persistence

use std::collections::{BTreeMap, VecDeque};
use std::env;
use std::fs;
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;
use ferro_roam::core::{BandKind, RoamPolicy, SteerDecision};
use ferro_wifi_ctl::hapd_ctrl::HapdCtrlClient;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{
    monotonic_ms, poll, pollfd, set_process_name, signal, EINTR, POLLIN, SIGHUP, SIGINT, SIGPIPE,
    SIGTERM, SIG_IGN,
};

use crate::crypto::{sha256, zeroize_slice};
use crate::datapath::RoamDatapath;
use crate::ipc::IpcServer;
use crate::ir::{
    format_mac, is_valid_unicast_mac, is_verified_unicast_bssid, mac_is_zero, parse_mac,
    ActionIr, ActionKind, AkmFlags, BackhaulTier, ClientIr, HostApi, HostBand, HostBss,
    HostFronthaul, IntentIr, IrEvent, MeshError, MeshProtocol, MeshRole, NodeCred, NodeIr,
    RadioCfgIr, RadioIr, RoamReqIr, RxFrame, ZMESH_CLI_SRC_1905_ASSOC, ZMESH_CLI_SRC_1905_METRICS,
    ZMESH_CLI_SRC_LOCAL_HAPD, ZMESH_CLI_SRC_OEM_WIFI, ZMESH_CLI_SRC_OEM_WIRED, ZMESH_ETH_P_1905,
    ZMESH_ETH_P_LLDP, ZMESH_HOST_ACL_ALLOW, ZMESH_HOST_ACL_DENY, ZMESH_HOST_ACL_MAX,
    ZMESH_HOST_ACL_OFF, ZMESH_HOST_BANDS, ZMESH_HOST_BSS_GUEST, ZMESH_HOST_BSS_IOT,
    ZMESH_HOST_BSS_PRIMARY, ZMESH_MAX_BTM_CANDS, ZMESH_MAX_NODES, ZMESH_MAX_RADIOS,
    ZMESH_MAX_VAPS, ZMESH_RSSI_INVALID, ZMESH_RV_STA, ZMESH_STEER_F_HARD, ZMESH_STEER_F_SOFT,
};
use crate::lldp::lldp_parse;
use crate::protocols::easymesh::detect_backhaul_from_tlvs;
use crate::protocols::ProtocolRegistry;
use crate::transport::{L2Transport, TrustedPortGate};
use crate::wire_1905::{
    append_zte_dev_iden_ext, build_11k_nr_body, build_ack, build_ap_cap_query, build_autocfg_renew,
    build_autocfg_resp, build_chan_pref_query, build_client_steer, build_ctrl_topo_resp_tlvs,
    build_discovery, build_link_metric_query, build_topo_query, calc_global_opclass, cmdu_parse,
    ext_parse_caps, extract_1905_neighbors, extract_topo_tlvs, fragment_cmdu, infer_band_from_ruid,
    parse_btm_report, parse_client_assoc_event, parse_ext_sta_link_metrics, parse_sta_link_metrics,
    sanitize_rssi_dbm, tlv_scan, wsc_build_m2_cmdu, wsc_build_m2_multi_cmdu, wsc_build_m2_tlvs,
    wsc_parse_m1_tlv, AckRetransmitQueue, CmduDedupRing, CmduReassembler, ExtCapsMsg, ExtSubType,
    WscSession, BAND_24G, BAND_5G, BH_MODE_AUTO, BH_MODE_WIRED, BH_MODE_WIRELESS, CMDU_1905_ACK,
    CMDU_AP_AUTOCFG_SEARCH, CMDU_AP_AUTOCFG_WSC, CMDU_AP_CAP_REPORT, CMDU_AP_METRICS_RESP,
    CMDU_ASSOC_STA_METRICS_R, CMDU_CHAN_PREF_REPORT, CMDU_CHAN_SEL_RESP, CMDU_CLIENT_STEER_BTM,
    CMDU_HDR_LEN, CMDU_LINK_METRIC_RESP, CMDU_OPER_CHAN_REPORT, CMDU_TOPO_NOTIFICATION,
    CMDU_TOPO_QUERY, CMDU_TOPO_RESPONSE, EXT_CAP_2PC_ROLLBACK, EXT_CAP_BACKHAUL,
    EXT_CAP_CONTROLLER_READY, EXT_CAP_EASYMESH_R2, EXT_CAP_IR_DELTA, EXT_CAP_RADIO_CFG,
    EXT_CAP_ROAM_STEER, EXT_CAP_UDP_FALLBACK, EXT_CAP_WSC_M1M2, EXT_CAP_WSC_PER_BAND, FLAG_RELAY,
    MCAST_1905_MAC, TLV_AP_OPER_BSS, TLV_AP_RADIO_BASIC_CAPS, TLV_AP_RADIO_ID, TLV_ASSOC_CLIENTS,
    TLV_ASSOC_STA_LINK_METRIC, TLV_AUTOCFG_FREQ_BAND, TLV_DEVICE_INFO, TLV_EXT_ASSOC_STA_METRIC,
    TLV_VENDOR_SPECIFIC, TLV_WSC, ZTE_OUI,
};

pub const DEFAULT_SOCK_PATH: &str = "/var/run/zmesh/zmeshd.sock";
pub const DEFAULT_CONF_PATH: &str = "/etc/zmesh/zmesh.json";
pub const DEFAULT_PROFILE_DIR: &str = "/usr/share/zmesh/profiles";
pub const DEFAULT_FT_RUNTIME_PATH: &str = "/var/run/zmesh/ft_runtime.json";
pub const DEFAULT_CLUSTER_STATE_PATH: &str = "/etc/zmesh/roam_cluster_state.json";
pub const DEFAULT_ENROLL_PATH: &str = "/etc/zmesh/enrolled";
pub const DEFAULT_HAPD_DIR: &str = "/var/run/hostapd";
pub const DEFAULT_RUN_DIR: &str = "/var/run/zmesh";

const DBG_FRAMES_MAX: usize = 32;
const DBG_FRAME_CAP: usize = 256;
const STA_CACHE_SLOTS: usize = 256;
const ROAM_TRACE_RING_SZ: usize = 16;
const ROAM_ASSOC_GRACE_MS: u64 = 8_000;
const ROAM_MLO_WINDOW_MS: u64 = 4_500;
const ROAM_ACCEPT_LOCK_MS: u64 = 10_000;
const ROAM_INFLIGHT_WAIT_MS: u64 = 12_000;
const ROAM_HARD_DWELL_MS: u64 = 6_000;
const ROAM_BACKOFF_1_MS: u64 = 45_000;
const ROAM_BACKOFF_2_MS: u64 = 120_000;
const ROAM_BACKOFF_3_MS: u64 = 1_800_000;
const ROAM_BOUNCE_WINDOW_MS: u64 = 60_000;
const ROAM_BOUNCE_LOCK_MS: u64 = 1_200_000;
const HAPD_POLL_INTERVAL_MS: u64 = 2_000;
const HAPD_EMPTY_REPROBE_MS: u64 = 5_000;
const HAPD_PERIODIC_REPROBE_MS: u64 = 10_000;

pub const ZMESH_RENEW_2G: u8 = 0x01;
pub const ZMESH_RENEW_5G: u8 = 0x02;
pub const ZMESH_RENEW_BANDS: u8 = ZMESH_RENEW_2G | ZMESH_RENEW_5G;
pub const ZMESH_RENEW_WAIT_MS: u64 = 10_000;
pub const ZMESH_RENEW_TRIES_EXT: u8 = 10;
pub const ZMESH_RENEW_TRIES_STD: u8 = 3;
pub const ZMESH_RENEW_HEARD_MS: u64 = 65_000;

const STA_CAP_DUAL_BAND: u8 = 1 << 0;
const STA_CAP_BTM: u8 = 1 << 1;
const STA_CAP_RRM: u8 = 1 << 2;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

extern "C" fn on_reload_signal(_sig: c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
}

// ============================================================================
// Issue #24 Invariants: Backhaul Coexistence & Extra-BSS / MLD Alias Dedup
// ============================================================================

/// Issue #24 backhaul coexistence decision for the 5 GHz radio:
/// 1. NEVER stack `mesh0` (802.11s) + `zmesh_bh_ap` (4addr WDS AP) on 5 GHz.
/// 2. Wired backhaul (`wired`, or `auto` with verified wired uplink) suppresses `mesh0`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackhaulCoexPlan {
    pub allow_mesh0: bool,
    pub allow_zmesh_bh_ap: bool,
    pub wsc_bh_mode: u8,
}

impl BackhaulCoexPlan {
    pub fn resolve(
        policy: &str,
        has_wired_uplink: bool,
        has_existing_zmesh_bh_ap_5g: bool,
    ) -> Self {
        match policy.trim().to_ascii_lowercase().as_str() {
            "wired" | "" => Self {
                allow_mesh0: false,
                allow_zmesh_bh_ap: false,
                wsc_bh_mode: BH_MODE_WIRED,
            },
            "auto" => {
                if has_wired_uplink {
                    // Wired backhaul suppresses mesh0
                    Self {
                        allow_mesh0: false,
                        allow_zmesh_bh_ap: false,
                        wsc_bh_mode: BH_MODE_AUTO,
                    }
                } else if has_existing_zmesh_bh_ap_5g {
                    // Issue #24: never stack mesh0 + zmesh_bh_ap on 5G!
                    Self {
                        allow_mesh0: false,
                        allow_zmesh_bh_ap: true,
                        wsc_bh_mode: BH_MODE_WIRED,
                    }
                } else {
                    Self {
                        allow_mesh0: true,
                        allow_zmesh_bh_ap: false,
                        wsc_bh_mode: BH_MODE_AUTO,
                    }
                }
            }
            "wireless" => {
                if has_existing_zmesh_bh_ap_5g {
                    // Issue #24: never stack mesh0 + zmesh_bh_ap on 5G!
                    Self {
                        allow_mesh0: false,
                        allow_zmesh_bh_ap: true,
                        wsc_bh_mode: BH_MODE_WIRED,
                    }
                } else {
                    Self {
                        allow_mesh0: true,
                        allow_zmesh_bh_ap: false,
                        wsc_bh_mode: BH_MODE_WIRELESS,
                    }
                }
            }
            _ => Self {
                allow_mesh0: false,
                allow_zmesh_bh_ap: false,
                wsc_bh_mode: BH_MODE_WIRED,
            },
        }
    }
}

/// Deduplicates guest/IoT `extra_bss` entries per band against primary SSID and each other
/// (Issue #24 `extra_bss` dedup invariant).
pub fn dedup_band_bss(primary: HostBss, extras: &[Option<&HostBss>]) -> HostBand {
    let mut bss = Vec::with_capacity(1 + extras.len());
    bss.push(primary);
    for opt in extras {
        let Some(cand) = opt else {
            continue;
        };
        if cand.ssid.is_empty() {
            continue;
        }
        // Issue #24: never duplicate identical SSID or duplicate extra BSS kind on the same band
        if bss
            .iter()
            .any(|existing| existing.ssid == cand.ssid || existing.kind == cand.kind)
        {
            continue;
        }
        bss.push((*cand).clone());
    }
    HostBand { bss }
}

/// Returns `true` when `v` is an empty or generic protocol-placeholder vendor name
/// that must never overwrite a real vendor string (e.g. `"ZTE"`, `"TP-Link"`, `"ASUS"`).
pub fn is_generic_vendor_name(v: &str) -> bool {
    let t = v.trim();
    t.is_empty()
        || matches!(
            t,
            "WFA EasyMesh"
                | "WFA"
                | "Generic"
                | "Unknown"
                | "EasyMesh"
                | "ZMesh"
                | "ZMesh-Agent"
                | "OpenWrt"
        )
}

/// Specificity tier of a node `model` string (higher tier wins and is never downgraded):
/// - `0`: empty
/// - `1`: generic protocol placeholder (`EasyMesh-R1`, `ZML2-Peer`, `ZMesh-Ext-v1`, `agent:*`)
/// - `2`: vendor-family placeholder (`ZTE-OEM-v2`, `*-Agent`)
/// - `3`: concrete hardware model (`G7615TV2`, `G1612V2`, `AX3000 Pro+`, `G100S-17N3`, etc.)
pub fn model_specificity_tier(m: &str) -> u8 {
    let t = m.trim();
    if t.is_empty() {
        return 0;
    }
    if t.starts_with("EasyMesh-")
        || t == "ZML2-Peer"
        || t == "ZMesh-Ext-v1"
        || t.starts_with("agent:")
    {
        return 1;
    }
    if t.starts_with("ZTE-OEM-") || t.ends_with("-Agent") {
        return 2;
    }
    3
}

/// Merges high-confidence identity fields (`vendor`, `model`, `name`, `serial_number`,
/// `fw_ver`, `hw_ver`, `eth_layout`, `profile_id`) without ever allowing generic protocol
/// placeholders (`WFA EasyMesh` / `EasyMesh-R1` / `ZTE-OEM-v2`) to clobber concrete values.
pub fn merge_node_identity(dst: &mut NodeIr, src: &NodeIr) {
    if !src.name.trim().is_empty() && dst.name.trim().is_empty() {
        dst.name = src.name.trim().to_string();
    }
    if !src.vendor.trim().is_empty()
        && (dst.vendor.trim().is_empty()
            || !is_generic_vendor_name(&src.vendor)
            || is_generic_vendor_name(&dst.vendor))
    {
        dst.vendor = src.vendor.trim().to_string();
    }
    let src_tier = model_specificity_tier(&src.model);
    let dst_tier = model_specificity_tier(&dst.model);
    if src_tier > 0 && (src_tier > dst_tier || (src_tier == dst_tier && dst.model.is_empty())) {
        dst.model = src.model.trim().to_string();
    } else if src_tier == 3 && dst_tier == 3 && !src.model.trim().is_empty() {
        dst.model = src.model.trim().to_string();
    }
    if !src.serial_number.trim().is_empty() {
        dst.serial_number = src.serial_number.trim().to_string();
    }
    if !src.fw_ver.trim().is_empty() {
        dst.fw_ver = src.fw_ver.trim().to_string();
    }
    if !src.hw_ver.trim().is_empty() {
        dst.hw_ver = src.hw_ver.trim().to_string();
    }
    if !src.eth_layout.trim().is_empty() {
        dst.eth_layout = src.eth_layout.trim().to_string();
    }
    if !src.profile_id.trim().is_empty() {
        dst.profile_id = src.profile_id.trim().to_string();
    }
}

/// Incrementally merges per-radio telemetry into `dst.radios` (matching by RUID/BSSID)
/// so partial CMDUs (AP Metrics, Oper Chan Report, AP Cap Report) never wipe sibling bands.
pub fn merge_node_radios(dst: &mut NodeIr, incoming: &[RadioIr], intent: &IntentIr) {
    for sr in incoming.iter().take(ZMESH_MAX_RADIOS) {
        if !sr.present && mac_is_zero(&sr.ruid) && mac_is_zero(&sr.bssid) {
            continue;
        }
        let existing_idx = dst.radios.iter().position(|dr| {
            let ruid_match = !mac_is_zero(&sr.ruid) && (dr.ruid == sr.ruid || dr.bssid == sr.ruid);
            let bssid_match =
                !mac_is_zero(&sr.bssid) && (dr.bssid == sr.bssid || dr.ruid == sr.bssid);
            let zero_match = mac_is_zero(&sr.ruid)
                && mac_is_zero(&sr.bssid)
                && dr.band == sr.band
                && dr.subband == sr.subband;
            ruid_match || bssid_match || zero_match
        });

        let idx = if let Some(i) = existing_idx {
            let dr = &mut dst.radios[i];
            dr.present = true;
            if !mac_is_zero(&sr.ruid) && (mac_is_zero(&dr.ruid) || (dr.ruid_inferred && !sr.ruid_inferred)) {
                dr.ruid = sr.ruid;
                dr.ruid_inferred = sr.ruid_inferred;
            }
            if !mac_is_zero(&sr.bssid)
                && (mac_is_zero(&dr.bssid)
                    || (!dr.bssid_verified && sr.bssid_verified))
            {
                dr.bssid = sr.bssid;
                dr.bssid_verified = sr.bssid_verified;
            }
            if sr.channel > 0 {
                dr.channel = sr.channel;
                dr.band = if sr.band == 2 {
                    2
                } else if sr.channel <= 14 {
                    0
                } else {
                    1
                };
            } else if dr.channel == 0 {
                if let Some(rb) = infer_band_from_ruid(&sr.ruid) {
                    dr.band = rb;
                } else if sr.band > dr.band {
                    dr.band = sr.band;
                }
            }
            if sr.bw_mhz > dr.bw_mhz {
                dr.bw_mhz = sr.bw_mhz;
            }
            if !sr.htmode.is_empty() && (dr.htmode.is_empty() || sr.bw_mhz >= dr.bw_mhz) {
                dr.htmode = sr.htmode.clone();
            }
            if sr.max_nss > dr.max_nss {
                dr.max_nss = sr.max_nss;
            }
            if sr.txpower > 0 {
                dr.txpower = sr.txpower;
            }
            if sr.chan_util_pct > 0 {
                dr.chan_util_pct = sr.chan_util_pct;
            }
            if sr.sta_count > 0 || (sr.valid & ZMESH_RV_STA) != 0 {
                dr.sta_count = sr.sta_count;
            }
            if !sr.ssid.is_empty() {
                dr.ssid = sr.ssid.clone();
            }
            if sr.chans != 0 {
                dr.chans |= sr.chans;
            }
            if sr.modes != 0 {
                dr.modes |= sr.modes;
            }
            dr.valid |= sr.valid;
            if dr.band == 0 && dr.bw_mhz > 40 {
                dr.bw_mhz = 0;
                dr.htmode.clear();
            }
            i
        } else if dst.radios.len() < ZMESH_MAX_RADIOS {
            let mut nr = sr.clone();
            nr.present = true;
            if let Some(rb) = infer_band_from_ruid(&nr.ruid) {
                nr.band = rb;
            } else if nr.band == 0 && nr.channel > 14 {
                nr.band = 1;
            }
            if nr.band == 0 && nr.bw_mhz > 40 {
                nr.bw_mhz = 0;
                nr.htmode.clear();
            }
            dst.radios.push(nr);
            dst.radios.len() - 1
        } else {
            continue;
        };

        // Cross-check band against controller split-band SSIDs when channel is not yet reported
        let dr = &mut dst.radios[idx];
        if dr.channel == 0 && !dr.ssid.is_empty() && intent.split_band {
            if !intent.ssid_5g.is_empty() && dr.ssid == intent.ssid_5g && intent.ssid != intent.ssid_5g {
                dr.band = 1;
            } else if !intent.ssid.is_empty() && dr.ssid == intent.ssid && intent.ssid != intent.ssid_5g {
                dr.band = 0;
            }
        }
    }
}

/// Deduplicates local `hostapd` MLD alias sockets (`zte-mld0` vs `zte-mld0_link0`/`_link1`)
/// sharing the same BSSID, retaining the specific `_linkN` socket so zero thrash occurs.
pub fn dedup_local_hapd_radios(radios: &mut Vec<RadioIr>) {
    let mut keep = vec![true; radios.len()];
    for i in 0..radios.len() {
        if !keep[i] || !radios[i].present || mac_is_zero(&radios[i].bssid) {
            continue;
        }
        for j in (i + 1)..radios.len() {
            if !keep[j] || !radios[j].present || radios[j].bssid != radios[i].bssid {
                continue;
            }
            let i_is_link = radios[i].ifname.contains("_link");
            let j_is_link = radios[j].ifname.contains("_link");
            if j_is_link && !i_is_link {
                keep[i] = false;
                break;
            } else {
                keep[j] = false;
            }
        }
    }
    let mut idx = 0usize;
    radios.retain(|_| {
        let k = keep[idx];
        idx += 1;
        k
    });
}

// ============================================================================
// Configuration & Roaming Engine
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Roam11rMode {
    Off,
    #[default]
    Auto,
    On,
}

impl Roam11rMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "0",
            Self::Auto => "auto",
            Self::On => "1",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "0" | "off" | "false" => Self::Off,
            "1" | "on" | "true" => Self::On,
            _ => Self::Auto,
        }
    }
}

#[derive(Clone, Debug)]
pub struct RoamConfig {
    pub smart_connect: bool,
    pub mlo_enable: bool,
    pub band_steering: bool,
    pub roam_11k: bool,
    pub roam_11v: bool,
    pub roam_11r_mode: Roam11rMode,
    pub mobility_domain: u16,
    pub ft_over_ds: bool,
    pub roam_rssi_2g: i8,
    pub roam_rssi_5g: i8,
    pub roam_hysteresis: i8,
    pub roam_cooldown_sec: u16,
    pub roam_auto_steer: bool,
    pub roam_force: bool,
    pub fast_roam_offload: bool,
    pub policy: RoamPolicy,
}

impl Default for RoamConfig {
    fn default() -> Self {
        Self {
            smart_connect: true,
            mlo_enable: true,
            band_steering: true,
            roam_11k: true,
            roam_11v: true,
            roam_11r_mode: Roam11rMode::Auto,
            mobility_domain: 0x5a4d,
            ft_over_ds: false,
            roam_rssi_2g: -78,
            roam_rssi_5g: -72,
            roam_hysteresis: 8,
            roam_cooldown_sec: 45,
            roam_auto_steer: true,
            roam_force: false,
            fast_roam_offload: true,
            policy: RoamPolicy::default(),
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct FronthaulCfg {
    pub essid_suffix: String,
    pub hidden: bool,
    pub zte_acd: bool,
    pub easymesh_std: bool,
    pub zte_peer_seen: bool,
    pub local_model: String,
    pub guest: Option<HostBss>,
    pub iot: Option<HostBss>,
    pub acl_policy: u8,
}

#[derive(Clone, Debug, Default)]
pub struct BackhaulCfg {
    pub policy: String,
    pub channel: u8,
    pub mesh_id: String,
    pub mesh_key: String,
}

#[derive(Clone, Debug, Default)]
pub struct RoamPin {
    pub mac: [u8; 6],
    pub node_al: [u8; 6],
    pub band: u8, // 0=2.4G, 1=5G, 0xFF=any
}

#[derive(Clone, Debug, Default)]
pub struct StaTrackEntry {
    pub mac: [u8; 6],
    pub owner_al: [u8; 6],
    pub bssid: [u8; 6],
    pub band: u8,
    pub is_wired: bool,
    pub is_mlo_active: bool,
    pub cap_flags: u8,
    pub has_rssi: bool,
    pub rssi_q4: i16,
    pub last_norm_dbm: i8,
    pub consecutive_weak_samples: u8,
    pub tx_mbps: u16,
    pub rx_mbps: u16,
    pub band_bssid_on_owner: [[u8; 6]; 3],
    pub band_seen_ms_on_owner: [u64; 3],
    pub assoc_since_ms: u64,
    pub last_seen_ms: u64,
    pub cooldown_until_ms: u64,
    pub reject_at_ms: u64,
    pub reject_streak: u8,
    pub reject_from_weak: bool,
    pub critical_low_since_ms: u64,
    pub btm_inflight: bool,
    pub btm_was_hard: bool,
    pub btm_from_weak: bool,
    pub btm_sent_ms: u64,
    pub btm_target_bssid: [u8; 6],
    pub move_ms: [u64; 2],
    pub bounce_until_ms: u64,
}

impl StaTrackEntry {
    pub fn smoothed_dbm(&self) -> i8 {
        if !self.has_rssi {
            return ZMESH_RSSI_INVALID;
        }
        let q4 = self.rssi_q4 as i32;
        if q4 < 0 {
            ((q4 - 8) / 16) as i8
        } else {
            ((q4 + 8) / 16) as i8
        }
    }

    pub fn effective_weak_thr(&self, thr_2g: i8, thr_5g: i8) -> i8 {
        let mut thr = if self.band == 0 {
            thr_2g as i32
        } else {
            thr_5g as i32
        };
        // PS doze +3 dB margin when idle low-rate (<= 6 Mbps) above -84 dBm
        if self.tx_mbps > 0
            && self.tx_mbps <= 6
            && self.rx_mbps <= 6
            && self.has_rssi
            && self.smoothed_dbm() > -84
        {
            thr -= 3;
        }
        thr.max(-95) as i8
    }

    pub fn is_weak_ready(&self, thr_2g: i8, thr_5g: i8, now_ms: u64) -> bool {
        if self.is_wired || !self.has_rssi {
            return false;
        }
        if now_ms.saturating_sub(self.assoc_since_ms) < ROAM_ASSOC_GRACE_MS {
            return false;
        }
        let sm = self.smoothed_dbm();
        let thr = self.effective_weak_thr(thr_2g, thr_5g);
        if sm > thr {
            return false;
        }
        self.consecutive_weak_samples >= 2
            || (self.consecutive_weak_samples >= 1 && (sm as i32) <= (thr as i32) - 5)
    }

    pub fn can_band_steer_up(&self, node_proto_id: &str, now_ms: u64) -> bool {
        if self.is_wired || self.is_mlo_active || self.band != 0 {
            return false;
        }
        if (self.cap_flags & STA_CAP_DUAL_BAND) == 0 {
            return false;
        }
        if matches!(node_proto_id, "tplink_tpds" | "aimesh") {
            return false;
        }
        if now_ms.saturating_sub(self.assoc_since_ms) < ROAM_ASSOC_GRACE_MS
            || self.cooldown_until_ms > now_ms
        {
            return false;
        }
        self.has_rssi && self.smoothed_dbm() >= -62
    }
}

#[derive(Clone, Debug, Default)]
pub struct RoamTraceItem {
    pub ts_ms: u64,
    pub action: String,
    pub sta_mac: [u8; 6],
    pub src_al: [u8; 6],
    pub src_bssid: [u8; 6],
    pub dst_al: [u8; 6],
    pub dst_bssid: [u8; 6],
    pub rssi_dbm: i8,
}

#[derive(Clone, Debug)]
pub struct RoamCandBss {
    pub slot: u8, // 0 = controller local, 1..=N = remote node index + 1
    pub owner_al: [u8; 6],
    pub bssid: [u8; 6],
    pub mld_addr: [u8; 6],
    pub ssid: String,
    pub proto_id: String,
    pub band: u8,
    pub channel: u8,
    pub bw_mhz: u16,
    pub op_class: u8,
    pub chan_util_pct: u8,
    pub backhaul: BackhaulTier,
    pub hops: u8,
    pub is_he: bool,
    pub has_11r: bool,
}

#[derive(Clone, Debug)]
pub struct RoamSteerPlan {
    pub src_slot: u8,
    pub dst_slot: u8,
    pub src_owner_al: [u8; 6],
    pub dst_owner_al: [u8; 6],
    pub src_band: u8,
    pub decision: SteerDecision,
    pub req: RoamReqIr,
}

/// Pure-integer Q4 EWMA roaming tracker & multi-factor steering arbitrator.
#[derive(Default)]
pub struct RoamEngine {
    pub stas: Vec<StaTrackEntry>,
    pub pins: Vec<RoamPin>,
    pub cooldown_sec: u16,
    pub adj_weight: BTreeMap<(u8, u8), i8>,
    pub bucket_window_ms: u64,
    pub bucket_global_used: u8,
    pub bucket_slot_used: BTreeMap<u8, u8>,
    pub soft_btm_sent: u64,
    pub hard_btm_sent: u64,
    pub btm_accepted: u64,
    pub btm_rejected: u64,
    pub telemetry_queries_sent: u64,
    pub invalid_rssi_dropped: u64,
    pub recent_events: VecDeque<RoamTraceItem>,
}

impl RoamEngine {
    pub fn find_sta(&self, mac: &[u8; 6]) -> Option<&StaTrackEntry> {
        self.stas.iter().find(|s| &s.mac == mac)
    }

    pub fn find_sta_mut(&mut self, mac: &[u8; 6]) -> Option<&mut StaTrackEntry> {
        self.stas.iter_mut().find(|s| &s.mac == mac)
    }

    pub fn push_trace(
        &mut self,
        now_ms: u64,
        action: &str,
        sta_mac: [u8; 6],
        src_al: [u8; 6],
        src_bssid: [u8; 6],
        dst_al: [u8; 6],
        dst_bssid: [u8; 6],
        rssi_dbm: i8,
    ) {
        if self.recent_events.len() >= ROAM_TRACE_RING_SZ {
            self.recent_events.pop_front();
        }
        self.recent_events.push_back(RoamTraceItem {
            ts_ms: now_ms,
            action: action.to_string(),
            sta_mac,
            src_al,
            src_bssid,
            dst_al,
            dst_bssid,
            rssi_dbm,
        });
    }

    pub fn observe_sta(
        &mut self,
        owner_al: [u8; 6],
        node_rssi_offset_db: i8,
        cli: &ClientIr,
        thr_2g: i8,
        thr_5g: i8,
        now_ms: u64,
    ) {
        if mac_is_zero(&cli.mac) {
            return;
        }
        let idx = if let Some(i) = self.stas.iter().position(|s| s.mac == cli.mac) {
            i
        } else {
            let entry = StaTrackEntry {
                mac: cli.mac,
                last_norm_dbm: ZMESH_RSSI_INVALID,
                assoc_since_ms: now_ms,
                last_seen_ms: now_ms,
                ..Default::default()
            };
            if self.stas.len() < STA_CACHE_SLOTS {
                self.stas.push(entry);
                self.stas.len() - 1
            } else {
                let oldest = self
                    .stas
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.last_seen_ms)
                    .map(|(i, _)| i)
                    .unwrap_or(0);
                self.stas[oldest] = entry;
                oldest
            }
        };

        let is_wired =
            (cli.source_bit & ZMESH_CLI_SRC_OEM_WIRED) != 0 || cli.conn_type == "wired";
        let band = if cli.band.contains('6') {
            2u8
        } else if cli.band.contains('2') {
            0u8
        } else {
            1u8
        };
        let has_band = !cli.band.is_empty();

        let e = &mut self.stas[idx];
        e.last_seen_ms = now_ms;
        e.is_wired = is_wired;
        if is_wired {
            e.owner_al = owner_al;
            e.bssid = [0; 6];
            e.is_mlo_active = false;
            e.consecutive_weak_samples = 0;
            return;
        }

        let phy_lower = cli.phy_mode.to_ascii_lowercase();
        let has_modern_phy = phy_lower.contains("vht")
            || phy_lower.contains("he")
            || phy_lower.contains("eht")
            || phy_lower.contains("11ac")
            || phy_lower.contains("11ax")
            || phy_lower.contains("11be");
        let has_mld = !mac_is_zero(&cli.mld_addr);
        if (has_band && band >= 1) || has_modern_phy || has_mld || cli.btm_capable {
            e.cap_flags |= STA_CAP_DUAL_BAND;
        }
        if cli.btm_capable {
            e.cap_flags |= STA_CAP_BTM;
        }
        if cli.rrm_capable {
            e.cap_flags |= STA_CAP_RRM;
        }

        let owner_changed = !mac_is_zero(&e.owner_al) && e.owner_al != owner_al;
        if owner_changed || mac_is_zero(&e.owner_al) {
            e.owner_al = owner_al;
            e.band_bssid_on_owner = [[0; 6]; 3];
            e.band_seen_ms_on_owner = [0; 3];
            e.is_mlo_active = false;
            e.assoc_since_ms = now_ms;
            e.has_rssi = false;
            e.consecutive_weak_samples = 0;
            e.critical_low_since_ms = 0;
            if e.btm_inflight {
                Self::mark_move_done_entry(e, now_ms, &mut self.btm_accepted);
            }
        }

        if has_band && (band as usize) < 3 && !mac_is_zero(&cli.bssid) {
            e.band_bssid_on_owner[band as usize] = cli.bssid;
            e.band_seen_ms_on_owner[band as usize] = now_ms;
        }
        let active_bands = (0..3)
            .filter(|&b| {
                !mac_is_zero(&e.band_bssid_on_owner[b])
                    && now_ms.saturating_sub(e.band_seen_ms_on_owner[b]) <= ROAM_MLO_WINDOW_MS
            })
            .count();
        e.is_mlo_active = active_bands >= 2;

        if !mac_is_zero(&cli.bssid) {
            let bssid_changed = !mac_is_zero(&e.bssid) && e.bssid != cli.bssid;
            if !e.is_mlo_active || band >= e.band || mac_is_zero(&e.bssid) {
                e.bssid = cli.bssid;
                e.band = band;
            }
            if bssid_changed && !e.is_mlo_active {
                e.assoc_since_ms = now_ms;
                e.has_rssi = false;
                e.consecutive_weak_samples = 0;
                e.critical_low_since_ms = 0;
                if e.btm_inflight {
                    Self::mark_move_done_entry(e, now_ms, &mut self.btm_accepted);
                }
            }
        } else {
            e.band = band;
        }

        if cli.tx_mbps > 0 {
            e.tx_mbps = cli.tx_mbps;
        }
        if cli.rx_mbps > 0 {
            e.rx_mbps = cli.rx_mbps;
        }

        if cli.signal_dbm != 0 {
            let norm = sanitize_rssi_dbm(cli.signal_dbm as i32, node_rssi_offset_db as i32);
            if norm == ZMESH_RSSI_INVALID {
                self.invalid_rssi_dropped += 1;
            } else {
                let sample_q4 = (norm as i32) * 16;
                let eff_thr = e.effective_weak_thr(thr_2g, thr_5g);
                e.last_norm_dbm = norm;
                if !e.has_rssi {
                    e.rssi_q4 = sample_q4 as i16;
                    e.has_rssi = true;
                } else {
                    let prev = e.rssi_q4 as i32;
                    let num = if (norm as i32) <= (eff_thr as i32) - 6 && prev - sample_q4 >= 128 {
                        prev + 7 * sample_q4
                    } else if (norm as i32) <= (eff_thr as i32) && prev - sample_q4 >= 128 {
                        2 * prev + 6 * sample_q4
                    } else {
                        5 * prev + 3 * sample_q4
                    };
                    e.rssi_q4 = (if num < 0 { (num - 4) / 8 } else { (num + 4) / 8 }) as i16;
                }
                if norm <= eff_thr {
                    e.consecutive_weak_samples = e.consecutive_weak_samples.saturating_add(1).min(250);
                } else {
                    e.consecutive_weak_samples = 0;
                }
                let sm = e.smoothed_dbm();
                if e.reject_streak > 0 && e.reject_from_weak && sm >= -62 {
                    e.reject_streak = 0;
                    e.reject_from_weak = false;
                    e.reject_at_ms = 0;
                    if !e.btm_inflight {
                        e.cooldown_until_ms = 0;
                    }
                }
                if (e.reject_streak > 0 && sm <= -82)
                    || sm <= -86
                    || (sm <= -84
                        && (e.tx_mbps > 0 || e.rx_mbps > 0)
                        && e.tx_mbps <= 24
                        && e.rx_mbps <= 24)
                {
                    if e.critical_low_since_ms == 0 {
                        e.critical_low_since_ms = now_ms;
                    }
                } else {
                    e.critical_low_since_ms = 0;
                }
            }
        }
    }

    fn mark_move_done_entry(e: &mut StaTrackEntry, now_ms: u64, btm_accepted: &mut u64) {
        e.btm_inflight = false;
        e.btm_from_weak = false;
        e.reject_streak = 0;
        e.reject_from_weak = false;
        e.reject_at_ms = 0;
        e.cooldown_until_ms = now_ms + ROAM_ACCEPT_LOCK_MS;
        *btm_accepted += 1;
        if e.move_ms[0] != 0 && now_ms.saturating_sub(e.move_ms[0]) <= ROAM_BOUNCE_WINDOW_MS {
            e.bounce_until_ms = now_ms + ROAM_BOUNCE_LOCK_MS;
            e.move_ms = [0, 0];
            return;
        }
        e.move_ms[0] = e.move_ms[1];
        e.move_ms[1] = now_ms;
    }

    pub fn on_btm_report(
        &mut self,
        sta_mac: [u8; 6],
        status_code: u8,
        opt_target: Option<[u8; 6]>,
        now_ms: u64,
    ) {
        let Some(idx) = self.stas.iter().position(|s| s.mac == sta_mac) else {
            return;
        };
        if status_code == 0 {
            let (owner, bss, target, rssi) = {
                let e = &mut self.stas[idx];
                Self::mark_move_done_entry(e, now_ms, &mut self.btm_accepted);
                (
                    e.owner_al,
                    e.bssid,
                    opt_target.unwrap_or(e.btm_target_bssid),
                    e.smoothed_dbm(),
                )
            };
            self.push_trace(now_ms, "btm_accept", sta_mac, owner, bss, owner, target, rssi);
        } else {
            self.apply_reject_backoff(idx, opt_target, now_ms);
        }
    }

    fn apply_reject_backoff(&mut self, idx: usize, opt_target: Option<[u8; 6]>, now_ms: u64) {
        let base_sec = self.cooldown_sec;
        let (mac, owner, bss, target, rssi) = {
            let e = &mut self.stas[idx];
            let was_inflight = e.btm_inflight;
            e.btm_inflight = false;
            e.reject_at_ms = now_ms;
            e.reject_from_weak = if was_inflight {
                e.btm_from_weak
            } else {
                e.has_rssi && e.smoothed_dbm() < -62
            };
            e.btm_from_weak = false;
            e.reject_streak = e.reject_streak.saturating_add(1).min(10);
            let wait_ms = if base_sec == 0 || base_sec == 45 {
                match e.reject_streak {
                    1 => ROAM_BACKOFF_1_MS,
                    2 => ROAM_BACKOFF_2_MS,
                    _ => ROAM_BACKOFF_3_MS,
                }
            } else {
                let b = (base_sec as u64).max(5);
                match e.reject_streak {
                    1 => b * 1000,
                    2 => b * 3000,
                    _ => (b * 15).clamp(b * 3, 600) * 1000,
                }
            };
            e.cooldown_until_ms = now_ms + wait_ms;
            (
                e.mac,
                e.owner_al,
                e.bssid,
                opt_target.unwrap_or(e.btm_target_bssid),
                e.smoothed_dbm(),
            )
        };
        self.btm_rejected += 1;
        self.push_trace(now_ms, "btm_reject", mac, owner, bss, owner, target, rssi);
    }

    pub fn mark_btm_sent(
        &mut self,
        sta_mac: [u8; 6],
        src_al: [u8; 6],
        src_bssid: [u8; 6],
        dst_al: [u8; 6],
        dst_bssid: [u8; 6],
        is_hard: bool,
        now_ms: u64,
    ) {
        let mut rssi = ZMESH_RSSI_INVALID;
        if let Some(e) = self.find_sta_mut(&sta_mac) {
            if e.has_rssi {
                rssi = e.smoothed_dbm();
            }
            e.btm_inflight = true;
            e.btm_was_hard = is_hard;
            e.btm_from_weak = e.has_rssi && rssi < -62;
            e.btm_sent_ms = now_ms;
            e.btm_target_bssid = dst_bssid;
        }
        if is_hard {
            self.hard_btm_sent += 1;
        } else {
            self.soft_btm_sent += 1;
        }
        self.push_trace(
            now_ms,
            if is_hard { "hard_btm" } else { "soft_btm" },
            sta_mac,
            src_al,
            src_bssid,
            dst_al,
            dst_bssid,
            rssi,
        );
    }

    pub fn on_datapath_roam(&mut self, sta_mac: [u8; 6], now_ms: u64) {
        if let Some(idx) = self.stas.iter().position(|s| s.mac == sta_mac && s.btm_inflight) {
            let (owner, bss, target, rssi) = {
                let e = &mut self.stas[idx];
                Self::mark_move_done_entry(e, now_ms, &mut self.btm_accepted);
                (e.owner_al, e.bssid, e.btm_target_bssid, e.smoothed_dbm())
            };
            self.push_trace(now_ms, "btm_accept", sta_mac, owner, bss, owner, target, rssi);
        }
    }

    pub fn score_bss(
        &self,
        sta: &StaTrackEntry,
        src_slot: u8,
        cur_rssi_dbm: i8,
        is_current: bool,
        cand: &RoamCandBss,
        unmeas_cross_dbm: i8,
    ) -> i16 {
        let est_rssi = if is_current {
            cur_rssi_dbm as i32
        } else if cand.slot == src_slot {
            (cur_rssi_dbm as i32) - 6
        } else {
            unmeas_cross_dbm as i32
        };
        let band_bonus = if (sta.cap_flags & STA_CAP_DUAL_BAND) != 0 && cand.band >= 1 {
            if !is_current && cand.slot == src_slot && sta.band == 0 {
                14
            } else {
                6
            }
        } else {
            0
        };
        let util_pen = (cand.chan_util_pct / 5) as i32;
        let bh_pen = if cand.backhaul == BackhaulTier::Wired {
            0
        } else if cand.hops >= 2 {
            10
        } else {
            5
        };
        let adj_bonus = if !is_current && cand.slot != src_slot {
            (*self.adj_weight.get(&(src_slot, cand.slot)).unwrap_or(&0) as i32).clamp(0, 6)
        } else {
            0
        };
        (est_rssi + band_bonus - util_pen - bh_pen + adj_bonus) as i16
    }

    /// Per-500ms multi-factor anti-ping-pong arbitrator returning up to 2 steering plans.
    pub fn arbitrate(
        &mut self,
        cands: &[RoamCandBss],
        cfg: &RoamConfig,
        effective_11r: bool,
        now_ms: u64,
    ) -> Vec<RoamSteerPlan> {
        if cfg.roam_cooldown_sec > 0 {
            self.cooldown_sec = cfg.roam_cooldown_sec;
        }
        // 1. Reap 12s inflight timeouts
        let expired: Vec<usize> = self
            .stas
            .iter()
            .enumerate()
            .filter(|(_, e)| {
                e.btm_inflight && now_ms.saturating_sub(e.btm_sent_ms) >= ROAM_INFLIGHT_WAIT_MS
            })
            .map(|(i, _)| i)
            .collect();
        for idx in expired {
            self.apply_reject_backoff(idx, None, now_ms);
        }

        if (!cfg.roam_auto_steer && self.pins.is_empty()) || cands.len() < 2 {
            return Vec::new();
        }
        // 2. Per-500ms token bucket
        if self.bucket_window_ms == 0 || now_ms.saturating_sub(self.bucket_window_ms) >= 500 {
            self.bucket_window_ms = now_ms;
            self.bucket_global_used = 0;
            self.bucket_slot_used.clear();
        }

        let mut plans = Vec::new();
        let mut order: Vec<usize> = (0..self.stas.len()).collect();
        order.sort_by_key(|&i| self.stas[i].rssi_q4);

        for idx in order {
            if plans.len() >= 2 || self.bucket_global_used >= 2 {
                break;
            }
            let e = &self.stas[idx];
            if e.is_wired
                || e.is_mlo_active
                || !e.has_rssi
                || e.btm_inflight
                || now_ms < e.bounce_until_ms
                || now_ms < e.cooldown_until_ms
                || now_ms.saturating_sub(e.assoc_since_ms) < ROAM_ASSOC_GRACE_MS
            {
                continue;
            }
            // Locate current BSS
            let Some(cur) = cands
                .iter()
                .find(|c| !mac_is_zero(&e.bssid) && c.bssid == e.bssid)
                .or_else(|| {
                    cands
                        .iter()
                        .find(|c| c.owner_al == e.owner_al && c.band == e.band)
                })
            else {
                continue;
            };
            if *self.bucket_slot_used.get(&cur.slot).unwrap_or(&0) >= 1 {
                continue;
            }
            let cur_rssi = e.smoothed_dbm();
            if cur_rssi == ZMESH_RSSI_INVALID {
                continue;
            }
            let eff_hyst = (cfg.roam_hysteresis as i32).max(cfg.policy.min_snr_diff).max(8);
            let unmeas_base = ((e.effective_weak_thr(cfg.roam_rssi_2g, cfg.roam_rssi_5g) as i32)
                + eff_hyst)
                .clamp(-60, -45) as i8;
            let s_cur = self.score_bss(e, cur.slot, cur_rssi, true, cur, unmeas_base);
            let weak = e.is_weak_ready(cfg.roam_rssi_2g, cfg.roam_rssi_5g, now_ms);

            // Evaluate candidate BSSes (respecting MLO & 2.4G-only IoT protection!)
            let mut scored: Vec<(i16, &RoamCandBss)> = Vec::new();
            for c in cands {
                if c.bssid == cur.bssid || c.ssid != cur.ssid || !is_verified_unicast_bssid(&c.bssid)
                {
                    continue;
                }
                if c.slot == cur.slot
                    && !mac_is_zero(&cur.mld_addr)
                    && c.mld_addr == cur.mld_addr
                {
                    // Allow same-MLD link0 (2.4G) -> link1 (5G/6G) band steering ONLY when STA is
                    // currently on 2.4G and NOT already active on the candidate 5G/6G link.
                    // Still prevent futile 5G -> 2.4G or already-dual-link-MLO churn.
                    let already_on_cand_band = (c.band as usize) < 3
                        && !mac_is_zero(&e.band_bssid_on_owner[c.band as usize])
                        && now_ms.saturating_sub(e.band_seen_ms_on_owner[c.band as usize])
                            <= ROAM_MLO_WINDOW_MS;
                    if cur.band != 0
                        || e.band != 0
                        || c.band < 1
                        || e.is_mlo_active
                        || already_on_cand_band
                    {
                        continue;
                    }
                }
                // Preserve MLD primary 5G invariant from ferro_roam::core::RoamPolicy
                let _band_kind = match c.band {
                    0 => BandKind::Band2g,
                    2 => BandKind::Band6g,
                    _ => BandKind::Band5g,
                };
                if c.band >= 1 && (e.cap_flags & STA_CAP_DUAL_BAND) == 0 {
                    continue;
                }
                if c.slot == cur.slot {
                    if !cfg.band_steering
                        || e.band != 0
                        || c.band < 1
                        || c.chan_util_pct >= 65
                        || !e.can_band_steer_up(&cur.proto_id, now_ms)
                    {
                        continue;
                    }
                } else if !weak {
                    continue;
                }
                let sj = self.score_bss(e, cur.slot, cur_rssi, false, c, unmeas_base);
                scored.push((sj, c));
            }
            scored.sort_by(|a, b| b.0.cmp(&a.0));
            let Some(&(best_sc, best)) = scored.first() else {
                continue;
            };
            let is_cross = best.slot != cur.slot;
            if is_cross && (best_sc as i32) - (s_cur as i32) < eff_hyst {
                continue;
            }
            if !is_cross && best_sc < s_cur {
                continue;
            }
            let is_hard = is_cross
                && cur.slot != 0
                && e.reject_streak >= 1
                && cur_rssi <= -82
                && e.critical_low_since_ms != 0
                && now_ms.saturating_sub(e.critical_low_since_ms) >= ROAM_HARD_DWELL_MS;
            let decision = if is_hard {
                SteerDecision::HardBtm {
                    target_bssid: best.bssid,
                    disassoc_timer: 100,
                }
            } else {
                SteerDecision::SoftBtm {
                    target_bssid: best.bssid,
                }
            };
            let mut cand_nr_hex = Vec::new();
            const PREFS: [u8; 3] = [0xff, 0xc8, 0x96];
            for (k, &(_, ck)) in scored.iter().take(ZMESH_MAX_BTM_CANDS).enumerate() {
                if let Some((_, hex)) = build_11k_nr_body(
                    &ck.bssid,
                    ck.band,
                    ck.channel,
                    if ck.bw_mhz > 0 { ck.bw_mhz } else { 80 },
                    ck.is_he,
                    effective_11r && cur.has_11r && ck.has_11r,
                    true,
                    PREFS[k],
                ) {
                    cand_nr_hex.push(hex);
                }
            }
            let req = RoamReqIr {
                sta_mac: e.mac,
                src_bssid: cur.bssid,
                dst_bssid: best.bssid,
                dst_channel: best.channel,
                dst_op_class: best.op_class,
                disassoc_timer: if is_hard { 100 } else { 0 },
                steer_flags: if is_hard {
                    ZMESH_STEER_F_HARD
                } else {
                    ZMESH_STEER_F_SOFT
                },
                wildcard_target: false,
                cand_nr_hex,
                ifname: String::new(),
            };
            self.bucket_global_used += 1;
            *self.bucket_slot_used.entry(cur.slot).or_insert(0) += 1;
            plans.push(RoamSteerPlan {
                src_slot: cur.slot,
                dst_slot: best.slot,
                src_owner_al: cur.owner_al,
                dst_owner_al: best.owner_al,
                src_band: cur.band,
                decision,
                req,
            });
        }
        plans
    }
}

// ============================================================================
// Controller State & HostApi Adapter
// ============================================================================

#[derive(Clone, Debug)]
pub struct DebugFrameEntry {
    pub ts_ms: u64,
    pub src_mac: [u8; 6],
    pub msg_type: u16,
    pub raw_len: usize,
    pub bytes: Vec<u8>,
    pub summary: String,
}

#[derive(Clone, Debug)]
pub struct NodeClientRecord {
    pub info: ClientIr,
    pub last_seen_ms: u64,
}

#[derive(Clone, Debug, Default)]
pub struct NodeExtState {
    pub caps: u32,
    pub policy_hash: u32,
    pub wsc_m2_sent: bool,
    pub renew_bands: u8,
    pub renew_tries: u8,
    pub renew_next_ms: u64,
    pub renew_assumed_all: bool,
    pub renew_all_bss: bool,
    pub renew_bh: bool,
    pub renew_rcfg: bool,
    pub renew_online: bool,
    pub last_l2_src: [u8; 6],
    pub backhaul_inferred: bool,
    pub bss_map: Vec<([u8; 6], usize)>,
    pub if_macs: Vec<[u8; 6]>,
    pub last_topo_query_ms: u64,
    pub last_cap_query_ms: u64,
    pub cap_query_retries: u8,
}

pub struct ControllerState {
    pub root: PathBuf,
    pub sock_path: PathBuf,
    pub conf_path: PathBuf,
    pub profile_dir: PathBuf,
    pub ft_runtime_path: PathBuf,
    pub cluster_state_path: PathBuf,
    pub run_dir: String,
    pub enabled: bool,
    pub role: MeshRole,
    pub bridge: String,
    pub local_ip: String,
    pub default_user: String,
    pub default_pass: String,
    pub udp_port: u16,
    pub conf_gen: u32,
    pub mgmt_only: bool,
    pub fttr_master: bool,
    pub fttr_auto_enroll: bool,

    pub intent: IntentIr,
    pub roam_cfg: RoamConfig,
    pub fh_cfg: FronthaulCfg,
    pub fh: HostFronthaul,
    pub bh: BackhaulCfg,
    pub backhaul_plan: BackhaulCoexPlan,

    pub net: L2Transport,
    pub dp: RoamDatapath,
    pub gate: TrustedPortGate,
    pub reasm: CmduReassembler,
    pub dedup: CmduDedupRing,
    pub ackq: AckRetransmitQueue,
    pub wsc_sess: WscSession,
    pub roam: RoamEngine,
    pub local_radios: Vec<RadioIr>,
    pub local_clients: Vec<ClientIr>,
    pub hapd_clients: Vec<HapdCtrlClient>,
    pub hapd_dir: PathBuf,
    pub last_hapd_poll_ms: u64,
    pub last_hapd_probe_ms: u64,
    pub hapd_sock_count: usize,
    pub hapd_needs_reprobe: bool,
    pub hapd_poll_due: bool,

    pub nodes: Vec<NodeIr>,
    pub node_clients: Vec<Vec<NodeClientRecord>>,
    pub node_ext: Vec<NodeExtState>,
    pub node_creds: BTreeMap<[u8; 6], NodeCred>,
    pub node_rcfg: BTreeMap<[u8; 6], Vec<RadioCfgIr>>,
    pub unbound_macs: Vec<[u8; 6]>,

    // FT-11r state
    pub effective_11r: bool,
    pub has_hetero_11r: bool,
    pub boot_had_hetero: bool,
    pub zte_ft: bool,
    pub ft_block_reason: String,
    pub ft_transitions: u64,
    pub last_reconciled_mdid: u16,
    pub last_ft_sync_ms: u64,
    pub ft_sync_pending: bool,
    pub ft_sync_child: Option<std::process::Child>,
    pub ft_sync_spawns: u64,
    pub ft_sync_cmd: Option<PathBuf>,
    pub ft_sync_pending_file: PathBuf,
    pub ft_sync_fail_streak: u32,
    pub ft_sync_next_ms: u64,
    pub ft_sync_dirty_gen: u64,
    pub ft_sync_inflight_gen: u64,

    // Counters & timers
    pub boot_ms: u64,
    pub pair_until_ms: u64,
    pub mid_seq: u16,
    pub sync_count: u64,
    pub roam_events: u64,
    pub roam_hooks_ran: u64,
    pub last_roam_mac: String,
    pub last_roam_ms: u64,
    pub wsc_handshakes: u64,
    pub rpc_count: u64,
    pub nr_sync_pushes: u64,
    pub profile_sig: u64,
    pub profile_sig_all: u64,
    pub profile_sig_bh: u64,
    pub profile_policy: u32,
    pub last_rx_ev: IrEvent,
    pub dbg_frames: VecDeque<DebugFrameEntry>,
}

impl ControllerState {
    pub fn new(root: PathBuf) -> Self {
        let enroll_path = env::var_os("ZMESH_STATE_DIR")
            .filter(|v| !v.is_empty())
            .map(|d| PathBuf::from(d).join("enrolled"))
            .unwrap_or_else(|| root.join("etc/zmesh/enrolled"));
        let ft_sync_cmd = (root == Path::new("/"))
            .then(|| PathBuf::from("/usr/libexec/zmesh/sync-local-wifi"));
        let ft_sync_pending_file = root.join("var/run/zte-wifi7/zmesh-sync.pending");
        let mut st = Self {
            sock_path: root.join(DEFAULT_SOCK_PATH.trim_start_matches('/')),
            conf_path: root.join(DEFAULT_CONF_PATH.trim_start_matches('/')),
            profile_dir: root.join(DEFAULT_PROFILE_DIR.trim_start_matches('/')),
            ft_runtime_path: root.join(DEFAULT_FT_RUNTIME_PATH.trim_start_matches('/')),
            cluster_state_path: root.join(DEFAULT_CLUSTER_STATE_PATH.trim_start_matches('/')),
            run_dir: DEFAULT_RUN_DIR.to_string(),
            root,
            enabled: false,
            role: MeshRole::Controller,
            bridge: "br-lan".to_string(),
            local_ip: String::new(),
            default_user: "root".to_string(),
            default_pass: String::new(),
            udp_port: 0,
            conf_gen: 1,
            mgmt_only: false,
            fttr_master: false,
            fttr_auto_enroll: true,
            intent: IntentIr::default(),
            roam_cfg: RoamConfig::default(),
            fh_cfg: FronthaulCfg {
                essid_suffix: "-5G".to_string(),
                ..Default::default()
            },
            fh: HostFronthaul::default(),
            bh: BackhaulCfg {
                policy: "wired".to_string(),
                channel: 36,
                mesh_id: "ZMesh-11S-BACKHAUL".to_string(),
                mesh_key: String::new(),
            },
            backhaul_plan: BackhaulCoexPlan::resolve("wired", true, false),
            net: L2Transport::new("br-lan", 0),
            dp: RoamDatapath::new("br-lan", true),
            gate: TrustedPortGate::new(enroll_path),
            reasm: CmduReassembler::new(),
            dedup: CmduDedupRing::new(),
            ackq: AckRetransmitQueue::new(),
            wsc_sess: WscSession::default(),
            roam: RoamEngine::default(),
            local_radios: Vec::new(),
            local_clients: Vec::new(),
            hapd_clients: Vec::new(),
            hapd_dir: PathBuf::from(DEFAULT_HAPD_DIR),
            last_hapd_poll_ms: 0,
            last_hapd_probe_ms: 0,
            hapd_sock_count: 0,
            hapd_needs_reprobe: false,
            hapd_poll_due: false,
            nodes: Vec::new(),
            node_clients: Vec::new(),
            node_ext: Vec::new(),
            node_creds: BTreeMap::new(),
            node_rcfg: BTreeMap::new(),
            unbound_macs: Vec::new(),
            effective_11r: false,
            has_hetero_11r: false,
            boot_had_hetero: false,
            zte_ft: false,
            ft_block_reason: "none".to_string(),
            ft_transitions: 0,
            last_reconciled_mdid: 0x5a4d,
            last_ft_sync_ms: 0,
            ft_sync_pending: false,
            ft_sync_child: None,
            ft_sync_spawns: 0,
            ft_sync_cmd,
            ft_sync_pending_file,
            ft_sync_fail_streak: 0,
            ft_sync_next_ms: 0,
            ft_sync_dirty_gen: 0,
            ft_sync_inflight_gen: 0,
            boot_ms: monotonic_ms(),
            pair_until_ms: 0,
            mid_seq: 1,
            sync_count: 0,
            roam_events: 0,
            roam_hooks_ran: 0,
            last_roam_mac: String::new(),
            last_roam_ms: 0,
            wsc_handshakes: 0,
            rpc_count: 0,
            nr_sync_pushes: 0,
            profile_sig: 0,
            profile_sig_all: 0,
            profile_sig_bh: 0,
            profile_policy: 0,
            last_rx_ev: IrEvent::default(),
            dbg_frames: VecDeque::with_capacity(DBG_FRAMES_MAX),
        };
        st.rebuild_fronthaul();
        st.renew_profile_loaded();
        st
    }

    /// Loads `/etc/config/zmesh` and `/etc/config/zte_fttr` directly via `ferro_common::uci`
    /// (zero shell JSON generator!).
    pub fn load_uci_config(&mut self) -> bool {
        let Ok(zmesh) = UciPackage::load(&self.root, "zmesh") else {
            return false;
        };
        let Some(g) = zmesh.section_by_name("global").or_else(|| {
            zmesh
                .sections()
                .iter()
                .find(|s| matches!(s.stype(), "zmesh" | "zte_mesh" | "global"))
        }) else {
            return false;
        };
        self.conf_gen = self.conf_gen.wrapping_add(1);
        self.enabled = g.get("enabled") == Some("1");
        if let Some(r) = g.get("role") {
            self.role = MeshRole::from_str_lossy(r);
        }
        if let Some(br) = g.get("bridge").filter(|s| !s.is_empty()) {
            self.bridge = br.to_string();
            self.net.bridge = br.to_string();
            self.dp.bridge = br.to_string();
        }
        if let Some(ssid) = g.get("ssid").filter(|s| !s.is_empty()) {
            self.intent.ssid = ssid.to_string();
        }
        if let Some(psk) = g.get("passphrase").or_else(|| g.get("key")) {
            self.intent.passphrase = psk.to_string();
        }
        if let Some(enc) = g.get("encryption") {
            self.intent.akm_mask = AkmFlags::from_encryption_str(enc);
        }
        self.roam_cfg.smart_connect = g.get("smart_connect") != Some("0");
        self.intent.split_band = !self.roam_cfg.smart_connect;
        self.roam_cfg.mlo_enable = g.get("mlo_enable") != Some("0");
        self.roam_cfg.band_steering = g.get("band_steering") != Some("0");
        self.intent.band_steering = self.roam_cfg.band_steering;
        self.roam_cfg.roam_11k = g.get("roam_11k") != Some("0");
        self.intent.roam_11k = self.roam_cfg.roam_11k;
        self.roam_cfg.roam_11v = g.get("roam_11v") != Some("0");
        self.intent.roam_11v = self.roam_cfg.roam_11v;
        if let Some(m) = g.get("roam_11r") {
            self.roam_cfg.roam_11r_mode = Roam11rMode::parse(m);
        }
        if let Some(md) = g.get("mobility_domain") {
            if let Ok(v) = u16::from_str_radix(md.trim(), 16) {
                if v != 0 {
                    self.roam_cfg.mobility_domain = v;
                    self.intent.mdid = v;
                }
            }
        }
        self.roam_cfg.ft_over_ds = g.get("ft_over_ds") == Some("1");
        if let Some(v) = g.get("roam_rssi_2g").and_then(|s| s.parse::<i8>().ok()) {
            self.roam_cfg.roam_rssi_2g = v.clamp(-95, -40);
        }
        if let Some(v) = g
            .get("roam_rssi_5g")
            .or_else(|| g.get("roam_rssi_threshold"))
            .and_then(|s| s.parse::<i8>().ok())
        {
            self.roam_cfg.roam_rssi_5g = v.clamp(-95, -40);
        }
        if let Some(v) = g.get("roam_hysteresis").and_then(|s| s.parse::<i8>().ok()) {
            self.roam_cfg.roam_hysteresis = v.clamp(2, 25);
        }
        if let Some(v) = g.get("roam_cooldown").and_then(|s| s.parse::<u16>().ok()) {
            self.roam_cfg.roam_cooldown_sec = v.clamp(5, 600);
        }
        self.roam_cfg.roam_auto_steer = g.get("roam_auto_steer") != Some("0");
        self.roam_cfg.roam_force = g.get("roam_force") == Some("1");
        self.roam_cfg.fast_roam_offload = g.get("fast_roam_offload") != Some("0");
        self.dp.fast_offload = self.roam_cfg.fast_roam_offload;

        self.intent.ssid_5g = g.get("ssid_5g").unwrap_or("").to_string();
        self.intent.passphrase_5g = g
            .get("passphrase_5g")
            .or_else(|| g.get("key_5g"))
            .unwrap_or("")
            .to_string();
        self.intent.akm_mask_5g = g
            .get("encryption_5g")
            .filter(|s| !s.is_empty())
            .map(AkmFlags::from_encryption_str)
            .unwrap_or_default();
        self.intent.ssid_5gh = g.get("ssid_5gh").unwrap_or("").to_string();
        self.intent.passphrase_5gh = g
            .get("passphrase_5gh")
            .or_else(|| g.get("key_5gh"))
            .unwrap_or("")
            .to_string();
        self.intent.akm_mask_5gh = g
            .get("encryption_5gh")
            .filter(|s| !s.is_empty())
            .map(AkmFlags::from_encryption_str)
            .unwrap_or_default();

        if let Some(u) = g.get("ubus_user").filter(|s| !s.is_empty()) {
            self.default_user = u.to_string();
        }
        if let Some(p) = g.get("ubus_pass") {
            self.default_pass = p.to_string();
        }

        // Fronthaul & ZTE ACD settings
        self.fh_cfg.essid_suffix = g.get("essid_suffix").unwrap_or("-5G").to_string();
        self.fh_cfg.hidden = g.get("hidden") == Some("1");
        self.fh_cfg.zte_acd = g.get("zte_acd") == Some("1");
        self.fh_cfg.easymesh_std = g.get("arch_mode") == Some("easymesh_std");
        self.fh_cfg.local_model = g
            .get("local_model")
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                fs::read_to_string(self.root.join("tmp/sysinfo/model"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default();
        self.fh.wifi5_compat = g.get("wifi5_compat") == Some("1");
        self.fh.beacon_int_ms = g
            .get("beacon_interval")
            .and_then(|s| s.parse::<u16>().ok())
            .filter(|&v| (20..=1000).contains(&v))
            .unwrap_or(100);
        self.fh.max_hop = g
            .get("max_hop")
            .and_then(|s| s.parse::<u8>().ok())
            .map(|v| v.clamp(1, 8))
            .unwrap_or(4);
        self.fh.txpower_pct[0] = g
            .get("txpower_2g")
            .and_then(|s| s.parse::<u8>().ok())
            .map(|v| v.min(100))
            .unwrap_or(0);
        self.fh.txpower_pct[1] = g
            .get("txpower_5g")
            .and_then(|s| s.parse::<u8>().ok())
            .map(|v| v.min(100))
            .unwrap_or(0);

        self.fh_cfg.guest = if g.get("guest_enabled") == Some("1") {
            g.get("guest_ssid")
                .filter(|s| !s.is_empty())
                .map(|ssid| {
                    let key = g
                        .get("guest_key")
                        .or_else(|| g.get("guest_passphrase"))
                        .unwrap_or("");
                    HostBss {
                        ssid: ssid.to_string(),
                        passphrase: key.to_string(),
                        akm_mask: AkmFlags::new(if key.len() >= 8 {
                            AkmFlags::PSK2
                        } else {
                            AkmFlags::OPEN
                        }),
                        kind: ZMESH_HOST_BSS_GUEST,
                        hidden: false,
                        acl_policy: ZMESH_HOST_ACL_OFF,
                    }
                })
        } else {
            None
        };
        self.fh_cfg.iot = if g.get("iot_enabled") == Some("1") {
            g.get("iot_ssid")
                .filter(|s| !s.is_empty())
                .map(|ssid| {
                    let key = g
                        .get("iot_key")
                        .or_else(|| g.get("iot_passphrase"))
                        .unwrap_or("");
                    HostBss {
                        ssid: ssid.to_string(),
                        passphrase: key.to_string(),
                        akm_mask: AkmFlags::new(if key.len() >= 8 {
                            AkmFlags::PSK2
                        } else {
                            AkmFlags::OPEN
                        }),
                        kind: ZMESH_HOST_BSS_IOT,
                        hidden: false,
                        acl_policy: ZMESH_HOST_ACL_OFF,
                    }
                })
        } else {
            None
        };
        self.fh_cfg.acl_policy = match g.get("acl_mode").unwrap_or("disabled") {
            "allow" => ZMESH_HOST_ACL_ALLOW,
            "deny" => ZMESH_HOST_ACL_DENY,
            _ => ZMESH_HOST_ACL_OFF,
        };
        self.fh.acl_macs.clear();
        let mut acl_list: Vec<&str> = g.get_list("acl_mac");
        if acl_list.is_empty() {
            acl_list = g.get_list("acl_macs");
        }
        if acl_list.is_empty() {
            if let Some(s) = g.get("acl_mac").or_else(|| g.get("acl_macs")) {
                acl_list = s.split_whitespace().collect();
            }
        }
        self.fh.acl_cfg_cnt = acl_list.len().min(u16::MAX as usize) as u16;
        for raw in acl_list {
            if let Some(m) = parse_mac(raw) {
                if self.fh.acl_macs.len() < ZMESH_HOST_ACL_MAX {
                    self.fh.acl_macs.push(m);
                }
            }
        }

        // Backhaul policy & Issue #24 coexistence plan
        self.bh.policy = g.get("backhaul_policy").unwrap_or("wired").to_string();
        self.bh.channel = g
            .get("backhaul_channel")
            .and_then(|s| s.parse::<u8>().ok())
            .unwrap_or(36);
        self.bh.mesh_id = g
            .get("mesh_id")
            .filter(|s| !s.is_empty())
            .unwrap_or("ZMesh-11S-BACKHAUL")
            .to_string();
        self.bh.mesh_key = g.get("mesh_key").unwrap_or("").to_string();
        let has_bh_ap_5g = self
            .local_radios
            .iter()
            .any(|r| r.band == 1 && r.ifname.contains("zmesh_bh_ap"));
        self.backhaul_plan = BackhaulCoexPlan::resolve(
            &self.bh.policy,
            self.bh.policy == "wired",
            has_bh_ap_5g,
        );

        // WSC gate + trusted ports + /etc/config/zte_fttr fttr0 auto-enroll
        self.gate.wps_gate = g.get("wps_gate_1905") != Some("0");
        self.fttr_auto_enroll = g.get("fttr_auto_enroll") != Some("0");
        let mut tports: Vec<String> = g
            .get_list("trusted_port")
            .into_iter()
            .map(str::to_string)
            .collect();
        self.fttr_master = UciPackage::load(&self.root, "zte_fttr")
            .ok()
            .and_then(|p| p.section_by_name("global").and_then(|s| s.get("enabled")).map(|v| v == "1"))
            .unwrap_or(false);
        if self.fttr_auto_enroll && self.fttr_master {
            tports.push("fttr0".to_string());
        }
        self.gate.set_trusted_ports(tports);

        // Client pins
        self.roam.pins.clear();
        for sec in zmesh.sections_of_type("client") {
            let Some(mac) = sec.get("mac").and_then(parse_mac) else {
                continue;
            };
            let node_al = sec
                .get("pinned_node")
                .and_then(parse_mac)
                .unwrap_or([0; 6]);
            let band = match sec.get("pinned_band").unwrap_or("") {
                "2g" => 0,
                "5g" => 1,
                _ => 0xff,
            };
            if !mac_is_zero(&node_al) || band != 0xff {
                self.roam.pins.push(RoamPin { mac, node_al, band });
            }
        }

        self.rebuild_fronthaul();
        self.renew_profile_loaded();
        true
    }

    /// Loads legacy JSON runtime config (`--config <path>`) when present.
    pub fn load_json_config(&mut self, path: &Path) -> bool {
        let Ok(raw) = fs::read_to_string(path) else {
            return false;
        };
        let Ok(val) = JsonValue::parse(&raw) else {
            return false;
        };
        self.conf_gen = self.conf_gen.wrapping_add(1);
        if let Some(r) = val.get_str("role") {
            self.role = MeshRole::from_str_lossy(r);
        }
        if let Some(br) = val.get_str("bridge").filter(|s| !s.is_empty()) {
            self.bridge = br.to_string();
            self.net.bridge = br.to_string();
            self.dp.bridge = br.to_string();
        }
        if let Some(ssid) = val.get_str("ssid").filter(|s| !s.is_empty()) {
            self.intent.ssid = ssid.to_string();
        }
        if let Some(psk) = val.get_str("passphrase") {
            self.intent.passphrase = psk.to_string();
        }
        if let Some(enc) = val.get_str("encryption") {
            self.intent.akm_mask = AkmFlags::from_encryption_str(enc);
        }
        if let Some(sc) = val.get_bool("smart_connect") {
            self.roam_cfg.smart_connect = sc;
            self.intent.split_band = !sc;
        }
        if let Some(b) = val.get_bool("band_steering") {
            self.roam_cfg.band_steering = b;
            self.intent.band_steering = b;
        }
        if let Some(b) = val.get_bool("roam_11k") {
            self.roam_cfg.roam_11k = b;
            self.intent.roam_11k = b;
        }
        if let Some(b) = val.get_bool("roam_11v") {
            self.roam_cfg.roam_11v = b;
            self.intent.roam_11v = b;
        }
        if let Some(s) = val.get_str("roam_11r") {
            self.roam_cfg.roam_11r_mode = Roam11rMode::parse(s);
        }
        if let Some(b) = val.get_bool("roam_auto_steer") {
            self.roam_cfg.roam_auto_steer = b;
        }
        if let Some(b) = val.get_bool("fast_roam_offload") {
            self.roam_cfg.fast_roam_offload = b;
            self.dp.fast_offload = b;
        }
        if let Some(b) = val.get_bool("wps_gate_1905") {
            self.gate.wps_gate = b;
        }
        if let Some(b) = val.get_bool("zte_acd") {
            self.fh_cfg.zte_acd = b;
        }
        if let Some(am) = val.get_str("arch_mode") {
            self.fh_cfg.easymesh_std = am == "easymesh_std";
        }
        if let Some(lm) = val.get_str("local_model") {
            self.fh_cfg.local_model = lm.trim().to_string();
        }
        if let Some(arr) = val.get_array("trusted_ports") {
            let ports: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            self.gate.set_trusted_ports(ports);
        }
        self.rebuild_fronthaul();
        self.renew_profile_loaded();
        true
    }

    /// Rebuilds per-band fronthaul table enforcing Issue #24 `extra_bss` deduplication.
    pub fn rebuild_fronthaul(&mut self) {
        let acl_pol = if !self.fh.acl_macs.is_empty() {
            self.fh_cfg.acl_policy
        } else {
            ZMESH_HOST_ACL_OFF
        };
        for b in 0..ZMESH_HOST_BANDS {
            let (ssid, pass, akm) = self.intent.band_cred(b as u8);
            let primary = HostBss {
                ssid: ssid.to_string(),
                passphrase: pass.to_string(),
                akm_mask: akm,
                kind: ZMESH_HOST_BSS_PRIMARY,
                hidden: self.fh_cfg.hidden,
                acl_policy: acl_pol,
            };
            let guest = if b <= 1 { self.fh_cfg.guest.as_ref() } else { None };
            let iot = if b == 0 { self.fh_cfg.iot.as_ref() } else { None };
            self.fh.band[b] = dedup_band_bss(primary, &[guest, iot]);
        }
    }

    pub fn ft_mdid(&self) -> u16 {
        if self.roam_cfg.mobility_domain != 0 {
            self.roam_cfg.mobility_domain
        } else {
            0x5a4d
        }
    }

    pub fn load_cluster_ft_state(&mut self) {
        let Ok(raw) = fs::read_to_string(&self.cluster_state_path) else {
            return;
        };
        let Ok(v) = JsonValue::parse(&raw) else {
            return;
        };
        if let Some(h) = v.get_bool("had_hetero_nodes") {
            self.boot_had_hetero = h;
        }
        if let Some(z) = v.get_bool("zte_ft") {
            self.zte_ft = z;
        }
    }

    /// Reconciles 802.11r FT state and atomically writes `ft_runtime.json` & `roam_cluster_state.json`.
    pub fn reconcile_ft_state(&mut self, now_ms: u64) {
        let has_hetero = self.nodes.iter().any(|n| {
            n.online
                && !matches!(n.proto_id.as_str(), "zmesh_ext" | "zte_oem" | "owrt_ubus")
        });
        let has_zte_ft = self
            .nodes
            .iter()
            .any(|n| n.online && n.proto_id == "zte_oem");
        let in_boot_grace = self.boot_had_hetero && now_ms.saturating_sub(self.boot_ms) < 45_000;
        let has_mlo_local = self
            .local_radios
            .iter()
            .any(|r| r.present && !mac_is_zero(&r.mld_addr));

        if let Some(ref mut child) = self.ft_sync_child {
            match child.try_wait() {
                Ok(Some(status)) => {
                    self.ft_sync_child = None;
                    let deferred_lock = self.ft_sync_pending_file.exists();
                    if status.success() && !deferred_lock {
                        self.ft_sync_fail_streak = 0;
                        self.ft_sync_next_ms = 0;
                        if self.ft_sync_dirty_gen == self.ft_sync_inflight_gen {
                            self.ft_sync_pending = false;
                        }
                    } else {
                        self.ft_sync_pending = true;
                        self.ft_sync_fail_streak = self.ft_sync_fail_streak.saturating_add(1).min(8);
                        let shift = self.ft_sync_fail_streak.saturating_sub(1).min(5);
                        let backoff_ms = (2_000u64 << shift).min(60_000);
                        self.ft_sync_next_ms = now_ms.saturating_add(backoff_ms);
                    }
                }
                Err(_) => {
                    self.ft_sync_child = None;
                    self.ft_sync_pending = true;
                    self.ft_sync_fail_streak = self.ft_sync_fail_streak.saturating_add(1).min(8);
                    let shift = self.ft_sync_fail_streak.saturating_sub(1).min(5);
                    let backoff_ms = (2_000u64 << shift).min(60_000);
                    self.ft_sync_next_ms = now_ms.saturating_add(backoff_ms);
                }
                Ok(None) => {}
            }
        }

        self.has_hetero_11r = has_hetero;
        let prev_11r = self.effective_11r;
        let prev_mdid = self.last_reconciled_mdid;

        let (eff, reason) = match self.roam_cfg.roam_11r_mode {
            Roam11rMode::Off => (false, "disabled"),
            Roam11rMode::On => {
                if has_mlo_local {
                    (false, "mlo_active")
                } else {
                    (true, "none")
                }
            }
            Roam11rMode::Auto => {
                if has_mlo_local {
                    (false, "mlo_active")
                } else if has_hetero {
                    (false, "hetero_nodes")
                } else if in_boot_grace {
                    (false, "boot_grace_hetero")
                } else {
                    (true, "none")
                }
            }
        };

        self.effective_11r = eff;
        self.intent.roam_11r = eff;
        self.zte_ft = eff && has_zte_ft;
        self.ft_block_reason = reason.to_string();
        let cur_mdid = self.ft_mdid();
        self.last_reconciled_mdid = cur_mdid;
        if prev_11r != eff {
            self.ft_transitions += 1;
        }
        if (prev_11r, prev_mdid) != (eff, cur_mdid) {
            self.ft_sync_pending = true;
            self.ft_sync_dirty_gen = self.ft_sync_dirty_gen.wrapping_add(1);
            self.ft_sync_next_ms = 0;
        }
        self.write_ft_json_files();
        if self.ft_sync_pending
            && self.ft_sync_child.is_none()
            && now_ms >= self.ft_sync_next_ms
            && (self.last_ft_sync_ms == 0 || now_ms.saturating_sub(self.last_ft_sync_ms) >= 2_000)
        {
            if let Some(ref cmd_path) = self.ft_sync_cmd {
                match std::process::Command::new(cmd_path).spawn() {
                    Ok(child) => {
                        self.ft_sync_child = Some(child);
                        self.last_ft_sync_ms = now_ms;
                        self.ft_sync_inflight_gen = self.ft_sync_dirty_gen;
                        self.ft_sync_spawns += 1;
                    }
                    Err(_) => {
                        self.last_ft_sync_ms = now_ms;
                        self.ft_sync_fail_streak = self.ft_sync_fail_streak.saturating_add(1).min(8);
                        let shift = self.ft_sync_fail_streak.saturating_sub(1).min(5);
                        let backoff_ms = (2_000u64 << shift).min(60_000);
                        self.ft_sync_next_ms = now_ms.saturating_add(backoff_ms);
                    }
                }
            }
        }
    }

    pub fn write_ft_json_files(&self) {
        let mdid = format!("{:04x}", self.ft_mdid());
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_bool("effective_11r", self.effective_11r);
        w.kv_str("roam_11r_mode", self.roam_cfg.roam_11r_mode.as_str());
        w.kv_str("mdid", &mdid);
        w.kv_bool("zte_ft", self.zte_ft);
        w.kv_bool("has_hetero_nodes", self.has_hetero_11r);
        w.kv_str("ft_block_reason", &self.ft_block_reason);
        w.end_obj();
        let mut rt = w.into_string();
        rt.push('\n');
        if !self.ft_runtime_path.as_os_str().is_empty() {
            let _ = atomic_io::write_atomic(&self.ft_runtime_path, rt.as_bytes(), 0o644);
        }

        let persist_hetero = self.has_hetero_11r || self.ft_block_reason == "boot_grace_hetero";
        let mut cw = JsonWriter::with_capacity(256);
        cw.begin_obj();
        cw.kv_bool("had_hetero_nodes", persist_hetero);
        cw.kv_bool("last_effective_11r", self.effective_11r);
        cw.kv_str("mdid", &mdid);
        cw.kv_bool("zte_ft", self.zte_ft);
        cw.kv_str("ft_block_reason", &self.ft_block_reason);
        cw.end_obj();
        let mut cs = cw.into_string();
        cs.push('\n');
        if !self.cluster_state_path.as_os_str().is_empty() {
            let _ = atomic_io::write_atomic(&self.cluster_state_path, cs.as_bytes(), 0o644);
        }
    }

    pub fn push_dbg_frame(
        &mut self,
        now_ms: u64,
        src_mac: [u8; 6],
        msg_type: u16,
        raw: &[u8],
        summary: &str,
    ) {
        if self.dbg_frames.len() >= DBG_FRAMES_MAX {
            self.dbg_frames.pop_front();
        }
        self.dbg_frames.push_back(DebugFrameEntry {
            ts_ms: now_ms,
            src_mac,
            msg_type,
            raw_len: raw.len(),
            bytes: raw[..raw.len().min(DBG_FRAME_CAP)].to_vec(),
            summary: summary.to_string(),
        });
    }

    pub fn find_node_idx(&self, al_mac: &[u8; 6]) -> Option<usize> {
        self.nodes.iter().position(|n| &n.al_mac == al_mac)
    }

    /// Finds a node index matching `mac` against `al_mac`, `last_l2_src`, `if_macs`,
    /// `bss_map`, or any known `radios[].bssid` / `radios[].ruid`.
    pub fn find_node_idx_by_any_mac(&self, mac: &[u8; 6]) -> Option<usize> {
        if mac_is_zero(mac) {
            return None;
        }
        if let Some(i) = self.find_node_idx(mac) {
            return Some(i);
        }
        for (i, ext) in self.node_ext.iter().enumerate() {
            if &ext.last_l2_src == mac
                || ext.if_macs.iter().any(|m| m == mac)
                || ext.bss_map.iter().any(|(b, _)| b == mac)
            {
                return Some(i);
            }
        }
        self.nodes.iter().position(|n| {
            n.radios
                .iter()
                .any(|r| &r.bssid == mac || &r.ruid == mac)
        })
    }

    pub fn find_node_idx_by_host(&self, host: &str) -> Option<usize> {
        (!host.is_empty())
            .then(|| self.nodes.iter().position(|n| n.mgmt_ip == host))
            .flatten()
    }

    pub fn upsert_node(&mut self, al_mac: [u8; 6], proto_id: &str) -> Option<usize> {
        if !is_valid_unicast_mac(&al_mac) {
            return None;
        }
        if let Some(i) = self.find_node_idx(&al_mac) {
            return Some(i);
        }
        if self.nodes.len() >= ZMESH_MAX_NODES {
            return None;
        }
        let mut nd = NodeIr {
            al_mac,
            proto_id: proto_id.to_string(),
            online: true,
            last_seen_ms: monotonic_ms(),
            ..Default::default()
        };
        if nd.proto_id.is_empty() {
            nd.proto_id = "easymesh".to_string();
        }
        self.nodes.push(nd);
        self.node_clients.push(Vec::new());
        self.node_ext.push(NodeExtState::default());
        Some(self.nodes.len() - 1)
    }

    pub fn remove_node_at(&mut self, idx: usize) {
        if idx < self.nodes.len() {
            self.nodes.remove(idx);
            self.node_clients.remove(idx);
            self.node_ext.remove(idx);
        }
    }

    pub fn is_node_managed(&self, idx: usize) -> bool {
        let Some(nd) = self.nodes.get(idx) else {
            return false;
        };
        let m2 = self.node_ext.get(idx).is_some_and(|e| e.wsc_m2_sent);
        nd.encrypted_ready
            || nd.ssh_managed
            || m2
            || self.gate.is_enrolled_or_alias(&nd.al_mac)
    }

    pub fn ext_caps_msg(&self) -> ExtCapsMsg {
        let mut caps = EXT_CAP_EASYMESH_R2
            | EXT_CAP_WSC_M1M2
            | EXT_CAP_IR_DELTA
            | EXT_CAP_2PC_ROLLBACK
            | EXT_CAP_ROAM_STEER
            | EXT_CAP_WSC_PER_BAND
            | EXT_CAP_RADIO_CFG;
        if self.role.is_controller() {
            caps |= EXT_CAP_CONTROLLER_READY;
        }
        if self.net.udp_active {
            caps |= EXT_CAP_UDP_FALLBACK;
        }
        if self.backhaul_plan.allow_mesh0 {
            caps |= EXT_CAP_BACKHAUL;
        }
        ExtCapsMsg {
            caps_bitmap: caps,
            role: self.role as u8,
            proto_mode: 1,
            backend_id: "ferro-mesh".to_string(),
        }
    }

    pub fn next_mid_val(&mut self) -> u16 {
        let m = self.mid_seq;
        self.mid_seq = self.mid_seq.wrapping_add(1).max(1);
        m
    }

    /// Upstream #510 (`profile_is_set`): refuses to push untouched open `"ZMesh"` defaults.
    pub fn profile_is_set(&self) -> bool {
        !self.intent.passphrase.is_empty() || self.intent.ssid != "ZMesh"
    }

    pub fn cmdu_has_zte_vendor_tlv(tlvs: &crate::wire_1905::TlvIndex<'_>) -> bool {
        tlvs.items.iter().any(|t| {
            t.ty == TLV_VENDOR_SPECIFIC
                && t.val.len() >= 3
                && t.val[..3] == ZTE_OUI
                && !(t.val.len() >= 7 && &t.val[3..7] == b"ZML2")
        })
    }

    pub fn has_known_zte_peer(&self) -> bool {
        self.fh_cfg.zte_peer_seen
            || self.nodes.iter().any(|n| n.online && n.vendor == "ZTE")
    }

    pub fn wsc_peer_is_zte(
        &self,
        src_mac: [u8; 6],
        tlvs: Option<&crate::wire_1905::TlvIndex<'_>>,
    ) -> bool {
        if self.wsc_sess.peer_vendor.to_ascii_uppercase().contains("ZTE") {
            return true;
        }
        if tlvs.is_some_and(Self::cmdu_has_zte_vendor_tlv) {
            return true;
        }
        self.find_node_idx(&src_mac)
            .is_some_and(|idx| self.nodes[idx].vendor == "ZTE")
    }

    pub fn node_known_rf_bands(&self, idx: Option<usize>) -> u8 {
        let Some(nd) = idx.and_then(|i| self.nodes.get(i)) else {
            return 0;
        };
        let mut mask = 0u8;
        for r in &nd.radios {
            if !r.present {
                continue;
            }
            if r.band == 0 {
                mask |= ZMESH_RENEW_2G;
            } else if r.band == 1 {
                mask |= ZMESH_RENEW_5G;
            }
        }
        mask
    }

    pub fn reset_node_renew(&mut self, idx: usize, now_ms: u64) {
        if let Some(ext) = self.node_ext.get_mut(idx) {
            ext.renew_bands = 0;
            ext.renew_tries = 0;
            ext.renew_assumed_all = false;
            ext.renew_all_bss = false;
            ext.renew_bh = false;
            ext.renew_rcfg = false;
            ext.renew_online = true;
            ext.renew_next_ms = now_ms.saturating_add(ZMESH_RENEW_WAIT_MS);
        }
    }

    pub fn renew_note_m2(&mut self, idx: usize, bands: u8, assumed_single: bool, now_ms: u64) {
        let Some(ext) = self.node_ext.get_mut(idx) else {
            return;
        };
        let next = now_ms.saturating_add(ZMESH_RENEW_WAIT_MS);
        ext.wsc_m2_sent = true;
        ext.renew_online = true;
        ext.renew_bands |= bands;
        if ext.renew_bands == ZMESH_RENEW_BANDS {
            ext.renew_assumed_all = false;
        } else if assumed_single {
            ext.renew_assumed_all = true;
        }
        ext.renew_all_bss = bands != ZMESH_RENEW_BANDS && !assumed_single;
        if ext.renew_next_ms < next {
            ext.renew_next_ms = next;
        }
    }

    pub fn renew_profile_loaded(&mut self) {
        fn fnv_step(mut h: u64, bytes: &[u8]) -> u64 {
            for &b in bytes {
                h ^= b as u64;
                h = h.wrapping_mul(0x100000001b3);
            }
            h ^ 0xff
        }
        self.rebuild_fronthaul();
        let mut sig = 0xcbf29ce484222325u64;
        for b in 0..ZMESH_HOST_BANDS {
            if let Some(p) = self.fh.band[b].bss.first() {
                sig = fnv_step(sig, p.ssid.as_bytes());
                sig = fnv_step(sig, p.passphrase.as_bytes());
                sig = fnv_step(sig, &[p.akm_mask.bits()]);
            }
        }
        let sig_all = if !self.fh_cfg.zte_acd {
            sig
        } else {
            let mut h = 0xcbf29ce484222325u64;
            h = fnv_step(h, &[u8::from(self.fh.wifi5_compat), self.fh.max_hop]);
            h = fnv_step(h, &self.fh.beacon_int_ms.to_be_bytes());
            h = fnv_step(h, &self.fh.txpower_pct);
            for hb in &self.fh.band {
                h = fnv_step(h, &[hb.bss.len() as u8]);
                for b in &hb.bss {
                    h = fnv_step(h, b.ssid.as_bytes());
                    h = fnv_step(h, b.passphrase.as_bytes());
                    h = fnv_step(h, &[b.akm_mask.bits(), b.kind, u8::from(b.hidden), b.acl_policy]);
                }
            }
            h
        };
        let mut sig_bh = 0xcbf29ce484222325u64;
        sig_bh = fnv_step(sig_bh, self.bh.policy.as_bytes());
        sig_bh = fnv_step(sig_bh, &[self.bh.channel]);
        sig_bh = fnv_step(sig_bh, self.bh.mesh_id.as_bytes());
        sig_bh = fnv_step(sig_bh, self.bh.mesh_key.as_bytes());
        let pol = ((self.ft_mdid() as u32) << 8)
            | u32::from(self.roam_cfg.roam_11k)
            | (u32::from(self.roam_cfg.roam_11v) << 1);

        let changed = self.profile_sig != 0 && sig != self.profile_sig;
        for ext in &mut self.node_ext {
            if changed
                || (self.profile_sig_all != 0 && sig_all != self.profile_sig_all && ext.renew_all_bss)
                || (self.profile_sig_bh != 0 && sig_bh != self.profile_sig_bh && ext.renew_bh)
                || (self.profile_policy != 0 && pol != self.profile_policy && ext.renew_rcfg)
            {
                let keep_all = !changed && ext.renew_all_bss;
                let keep_m2 = ext.wsc_m2_sent;
                let keep_l2_src = ext.last_l2_src;
                let keep_bh_inf = ext.backhaul_inferred;
                let keep_bss_map = std::mem::take(&mut ext.bss_map);
                let keep_if_macs = std::mem::take(&mut ext.if_macs);
                *ext = NodeExtState {
                    wsc_m2_sent: keep_m2,
                    renew_all_bss: keep_all,
                    last_l2_src: keep_l2_src,
                    backhaul_inferred: keep_bh_inf,
                    bss_map: keep_bss_map,
                    if_macs: keep_if_macs,
                    ..Default::default()
                };
            }
        }
        self.profile_sig = sig;
        self.profile_sig_all = sig_all;
        self.profile_sig_bh = sig_bh;
        self.profile_policy = pol;
    }

    /// Upstream PR #447 (`renew_tick`): unicast Renews for online admitted 1905 agents
    /// that have not received WSC M2 for every band under the active Wi-Fi profile.
    pub fn renew_tick(&mut self, now_ms: u64) {
        const WAIT_MS: [u64; 4] = [ZMESH_RENEW_WAIT_MS, 30_000, 60_000, 300_000];
        if !self.role.is_controller()
            || (!self.net.l2_active && self.net.tx_capture.is_none())
            || !self.profile_is_set()
        {
            return;
        }
        let mut target: Option<([u8; 6], Vec<u8>)> = None;
        let len = self.nodes.len().min(self.node_ext.len());
        for i in 0..len {
            let nd_online = self.nodes[i].online;
            if !nd_online {
                self.node_ext[i].renew_online = false;
                continue;
            }
            if !self.node_ext[i].renew_online {
                self.node_ext[i].renew_online = true;
                let first_due = now_ms.saturating_add(WAIT_MS[0]);
                if self.node_ext[i].renew_next_ms < first_due {
                    self.node_ext[i].renew_next_ms = first_due;
                }
            }
            let max_tries = if self.nodes[i].proto_id == "zmesh_ext" {
                ZMESH_RENEW_TRIES_EXT
            } else {
                ZMESH_RENEW_TRIES_STD
            };
            if self.node_ext[i].renew_assumed_all {
                let known = self.node_known_rf_bands(Some(i));
                if known == ZMESH_RENEW_BANDS && (self.node_ext[i].renew_bands & known) != known {
                    self.node_ext[i].renew_assumed_all = false;
                } else {
                    continue;
                }
            }
            if target.is_some()
                || self.node_ext[i].renew_bands == ZMESH_RENEW_BANDS
                || self.node_ext[i].renew_tries >= max_tries
                || now_ms < self.node_ext[i].renew_next_ms
                || now_ms > self.nodes[i].last_seen_ms.saturating_add(ZMESH_RENEW_HEARD_MS)
            {
                continue;
            }
            let is_wsc_agent = self.nodes[i].role != MeshRole::Controller
                && matches!(
                    self.nodes[i].proto_id.as_str(),
                    "easymesh" | "zte_oem" | "zmesh_ext"
                );
            let node_al = self.nodes[i].al_mac;
            let eligible = is_wsc_agent && !self.is_node_unbound(node_al) && self.peer_admitted(node_al);
            if !eligible {
                self.node_ext[i].renew_next_ms = now_ms.saturating_add(WAIT_MS[0]);
                continue;
            }
            self.node_ext[i].renew_tries = self.node_ext[i].renew_tries.saturating_add(1);
            let idx_wait = (self.node_ext[i].renew_tries as usize).min(3);
            self.node_ext[i].renew_next_ms = now_ms.saturating_add(WAIT_MS[idx_wait]);
            let missing_mask = ZMESH_RENEW_BANDS & !self.node_ext[i].renew_bands;
            let mut bands = Vec::with_capacity(2);
            if (missing_mask & ZMESH_RENEW_2G) != 0 {
                bands.push(BAND_24G);
            }
            if (missing_mask & ZMESH_RENEW_5G) != 0 {
                bands.push(BAND_5G);
            }
            if !bands.is_empty() {
                target = Some((node_al, bands));
            }
        }
        if let Some((al_mac, bands)) = target {
            let _ = self.send_autocfg_renew(al_mac, &bands);
        }
    }

    pub fn send_discovery(&mut self) {
        let mid = self.next_mid_val();
        let ext = self.ext_caps_msg();
        let mut pkt = build_discovery(mid, &self.net.local_mac, &self.net.local_mac, Some(&ext));
        if !self.fh_cfg.easymesh_std && (self.fh_cfg.zte_acd || self.has_known_zte_peer()) {
            let _ = append_zte_dev_iden_ext(&mut pkt, &self.net.local_mac, &self.fh_cfg.local_model, None);
        }
        let _ = self.net.send_l2(MCAST_1905_MAC, ZMESH_ETH_P_1905, &pkt);
    }

    pub fn send_topo_query(&mut self, dst: [u8; 6]) {
        let mid = self.next_mid_val();
        let pkt = build_topo_query(mid);
        let _ = self.net.send_l2(dst, ZMESH_ETH_P_1905, &pkt);
    }

    pub fn send_radio_and_link_queries(&mut self, dst: [u8; 6]) {
        let mid1 = self.next_mid_val();
        let cap_pkt = build_ap_cap_query(mid1);
        let _ = self.net.send_l2(dst, ZMESH_ETH_P_1905, &cap_pkt);

        let mid2 = self.next_mid_val();
        let pref_pkt = build_chan_pref_query(mid2);
        let _ = self.net.send_l2(dst, ZMESH_ETH_P_1905, &pref_pkt);

        let mid3 = self.next_mid_val();
        let lm_pkt = build_link_metric_query(mid3);
        let _ = self.net.send_l2(dst, ZMESH_ETH_P_1905, &lm_pkt);
    }

    /// Resolves `"2.4G"` / `"5G"` / `"6G"` for a client BSSID associated with node `idx`.
    pub fn resolve_band_for_bssid_idx(&self, idx: usize, bssid: &[u8; 6]) -> &'static str {
        let Some(nd) = self.nodes.get(idx) else {
            return "";
        };
        if mac_is_zero(bssid) {
            return "";
        }
        let band_str = |b: u8| match b {
            0 => "2.4G",
            2 => "6G",
            _ => "5G",
        };
        for r in &nd.radios {
            if (!mac_is_zero(&r.bssid) && &r.bssid == bssid)
                || (!mac_is_zero(&r.ruid) && &r.ruid == bssid)
            {
                return band_str(r.band);
            }
        }
        if let Some(ext) = self.node_ext.get(idx) {
            if let Some(&(_, ri)) = ext.bss_map.iter().find(|&&(b, _)| &b == bssid) {
                if let Some(r) = nd.radios.get(ri) {
                    return band_str(r.band);
                }
            }
        }
        // Fallback: match radio SSID suffix or unique LAA/base MAC sibling among radios
        let mut matched: Option<u8> = None;
        for r in &nd.radios {
            let ref_mac = if !mac_is_zero(&r.bssid) {
                r.bssid
            } else {
                r.ruid
            };
            if !mac_is_zero(&ref_mac)
                && (ref_mac[0] & 0xf0) == (bssid[0] & 0xf0)
                && ref_mac[1..5] == bssid[1..5]
                && ref_mac[5] == bssid[5]
            {
                match matched {
                    None => matched = Some(r.band),
                    Some(prev) if prev != r.band => return "",
                    _ => {}
                }
            }
        }
        if let Some(b) = matched {
            return band_str(b);
        }
        ""
    }

    /// Refreshes `band` on all 1905-reported clients of node `idx` once radio/BSS info arrives.
    pub fn refresh_node_client_bands(&mut self, idx: usize) {
        if idx >= self.node_clients.len() || idx >= self.nodes.len() {
            return;
        }
        let updates: Vec<(usize, &'static str)> = self.node_clients[idx]
            .iter()
            .enumerate()
            .filter_map(|(ci, rec)| {
                if (rec.info.source_bit & (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) != 0 {
                    return None;
                }
                let b = self.resolve_band_for_bssid_idx(idx, &rec.info.bssid);
                (!b.is_empty()).then_some((ci, b))
            })
            .collect();
        for (ci, b) in updates {
            self.node_clients[idx][ci].info.band = b.to_string();
        }
    }

    /// Records every interface MAC advertised by node `idx` in `TLV_DEVICE_INFO` / `TLV_AP_OPER_BSS`
    /// so subsequent CMDUs using a non-AL source MAC still map to the same node.
    pub fn record_node_if_macs(&mut self, idx: usize, tlvs: &crate::wire_1905::TlvIndex<'_>) {
        let Some(ext) = self.node_ext.get_mut(idx) else {
            return;
        };
        let mut push_mac = |m: [u8; 6]| {
            if is_valid_unicast_mac(&m) && ext.if_macs.len() < 32 && !ext.if_macs.contains(&m) {
                ext.if_macs.push(m);
            }
        };
        for t in &tlvs.items {
            if t.ty == TLV_DEVICE_INFO && t.val.len() >= 7 {
                let nif = t.val[6] as usize;
                let mut pos = 7usize;
                for _ in 0..nif {
                    if pos + 9 > t.val.len() {
                        break;
                    }
                    let mut imac = [0u8; 6];
                    imac.copy_from_slice(&t.val[pos..pos + 6]);
                    push_mac(imac);
                    let mlen = t.val[pos + 8] as usize;
                    pos += 9;
                    if pos + mlen > t.val.len() {
                        break;
                    }
                    pos += mlen;
                }
            } else if t.ty == TLV_AP_OPER_BSS && !t.val.is_empty() {
                let nrad = t.val[0] as usize;
                let mut pos = 1usize;
                for _ in 0..nrad {
                    if pos + 7 > t.val.len() {
                        break;
                    }
                    let mut ruid = [0u8; 6];
                    ruid.copy_from_slice(&t.val[pos..pos + 6]);
                    push_mac(ruid);
                    let nbss = t.val[pos + 6] as usize;
                    pos += 7;
                    for _ in 0..nbss {
                        if pos + 7 > t.val.len() {
                            break;
                        }
                        let mut bssid = [0u8; 6];
                        bssid.copy_from_slice(&t.val[pos..pos + 6]);
                        push_mac(bssid);
                        let slen = t.val[pos + 6] as usize;
                        pos += 7;
                        if pos + slen > t.val.len() {
                            break;
                        }
                        pos += slen;
                    }
                }
            }
        }
    }

    /// Captures every VAP BSSID -> radio index mapping from `TLV_AP_OPER_BSS (0x83)`.
    pub fn note_node_bss(&mut self, idx: usize, tlvs: &crate::wire_1905::TlvIndex<'_>) {
        if idx >= self.nodes.len() || idx >= self.node_ext.len() {
            return;
        }
        let mut seen = false;
        let mut map: Vec<([u8; 6], usize)> = Vec::new();
        for t in &tlvs.items {
            if t.ty != TLV_AP_OPER_BSS || t.val.is_empty() {
                continue;
            }
            seen = true;
            let nrad = t.val[0] as usize;
            let mut pos = 1usize;
            for _ in 0..nrad {
                if pos + 7 > t.val.len() {
                    break;
                }
                let mut ruid = [0u8; 6];
                ruid.copy_from_slice(&t.val[pos..pos + 6]);
                let nbss = t.val[pos + 6] as usize;
                pos += 7;
                let mapped_radio = self.nodes[idx].radios.iter().position(|r| {
                    (!mac_is_zero(&r.ruid) && r.ruid == ruid)
                        || (!mac_is_zero(&r.bssid) && r.bssid == ruid)
                });
                for _ in 0..nbss {
                    if pos + 7 > t.val.len() {
                        break;
                    }
                    let mut bssid = [0u8; 6];
                    bssid.copy_from_slice(&t.val[pos..pos + 6]);
                    let slen = t.val[pos + 6] as usize;
                    pos += 7;
                    if pos + slen > t.val.len() {
                        break;
                    }
                    if let Some(ri) = mapped_radio {
                        if !mac_is_zero(&bssid)
                            && map.len() < ZMESH_MAX_VAPS
                            && !map.iter().any(|&(b, _)| b == bssid)
                        {
                            map.push((bssid, ri));
                        }
                    }
                    pos += slen;
                }
            }
        }
        if seen && !map.is_empty() {
            self.node_ext[idx].bss_map = map;
        }
    }

    /// Parses `TLV_ASSOC_CLIENTS (0x84)` from `Topology Response` into `node_clients[idx]`
    /// with BSSID->band resolution and updates per-radio STA counts.
    pub fn parse_assoc_clients_tlv(
        &mut self,
        idx: usize,
        tlvs: &crate::wire_1905::TlvIndex<'_>,
        now_ms: u64,
    ) {
        if idx >= self.nodes.len() {
            return;
        }
        let node_al = self.nodes[idx].al_mac;
        let mut saw_assoc = false;
        let mut radio_stas = [0u16; ZMESH_MAX_RADIOS];
        let mut parsed_clients: Vec<ClientIr> = Vec::new();

        for t in &tlvs.items {
            if t.ty != TLV_ASSOC_CLIENTS || t.val.is_empty() {
                continue;
            }
            saw_assoc = true;
            let nbss = t.val[0] as usize;
            let mut pos = 1usize;
            for _ in 0..nbss {
                if pos + 8 > t.val.len() {
                    break;
                }
                let mut bssid = [0u8; 6];
                bssid.copy_from_slice(&t.val[pos..pos + 6]);
                let nsta = u16::from_be_bytes([t.val[pos + 6], t.val[pos + 7]]) as usize;
                pos += 8;

                // Resolve radio index & band for this BSSID
                let ri_opt = self.nodes[idx]
                    .radios
                    .iter()
                    .position(|r| {
                        (!mac_is_zero(&r.bssid) && r.bssid == bssid)
                            || (!mac_is_zero(&r.ruid) && r.ruid == bssid)
                    })
                    .or_else(|| {
                        self.node_ext
                            .get(idx)
                            .and_then(|ext| ext.bss_map.iter().find(|&&(b, _)| b == bssid))
                            .map(|&(_, ri)| ri)
                    });
                if let Some(ri) = ri_opt {
                    if ri < ZMESH_MAX_RADIOS {
                        radio_stas[ri] = radio_stas[ri].saturating_add(nsta.min(u16::MAX as usize) as u16);
                    }
                }
                let bname = self.resolve_band_for_bssid_idx(idx, &bssid);

                for _ in 0..nsta {
                    if pos + 8 > t.val.len() {
                        break;
                    }
                    let mut sta_mac = [0u8; 6];
                    sta_mac.copy_from_slice(&t.val[pos..pos + 6]);
                    let online_sec = u16::from_be_bytes([t.val[pos + 6], t.val[pos + 7]]) as u32;
                    pos += 8;
                    if !is_valid_unicast_mac(&sta_mac) {
                        continue;
                    }
                    parsed_clients.push(ClientIr {
                        mac: sta_mac,
                        bssid,
                        conn_type: "wifi".to_string(),
                        band: bname.to_string(),
                        online_sec,
                        source_bit: ZMESH_CLI_SRC_1905_ASSOC,
                        ..Default::default()
                    });
                }
            }
        }

        if !saw_assoc {
            return;
        }
        for cli in &parsed_clients {
            self.report_client(node_al, cli);
        }
        for (ri, r) in self.nodes[idx]
            .radios
            .iter_mut()
            .take(ZMESH_MAX_RADIOS)
            .enumerate()
        {
            r.sta_count = radio_stas[ri];
            r.valid |= ZMESH_RV_STA;
        }
        // Prune 1905-only clients not reported in this full snapshot (keep those with fresh metrics)
        let keep_cutoff = now_ms.saturating_sub(30_000);
        if let Some(list) = self.node_clients.get_mut(idx) {
            list.retain(|rec| {
                let s = rec.info.source_bit;
                (s & (ZMESH_CLI_SRC_OEM_WIFI | ZMESH_CLI_SRC_OEM_WIRED)) != 0
                    || (s & (ZMESH_CLI_SRC_1905_ASSOC | ZMESH_CLI_SRC_1905_METRICS)) == 0
                    || rec.last_seen_ms >= keep_cutoff
                    || parsed_clients.iter().any(|c| c.mac == rec.info.mac)
            });
        }
        let n_nodes = self.nodes.len();
        for k in 0..n_nodes {
            if k != idx {
                self.reconcile_node_backhaul(k, None);
            }
        }
    }

    /// Reconciles multi-hop parent relationship using IEEE 1905.1 `TLV_1905_NEIGHBOR (0x07)`.
    pub fn reconcile_1905_neighbors(&mut self, idx: usize, tlvs: &crate::wire_1905::TlvIndex<'_>) {
        if idx >= self.nodes.len() || !self.role.is_controller() {
            return;
        }
        let neighbors = extract_1905_neighbors(tlvs);
        if neighbors.is_empty() {
            return;
        }
        let local_al = self.net.local_mac;
        if !mac_is_zero(&local_al) && neighbors.contains(&local_al) {
            self.nodes[idx].parent_mac = local_al;
            self.nodes[idx].hops = 1;
            return;
        }
        // Direct neighbor is not the local controller -> look for an upstream peer node
        for nbr in &neighbors {
            if let Some(pidx) = self.find_node_idx_by_any_mac(nbr) {
                if pidx == idx {
                    continue;
                }
                let p_al = self.nodes[pidx].al_mac;
                let p_hops = self.nodes[pidx].hops.max(1);
                let p_model = self.nodes[pidx].model.to_ascii_uppercase();
                let my_model = self.nodes[idx].model.to_ascii_uppercase();
                let p_proto = self.nodes[pidx].proto_id.clone();
                let my_proto = self.nodes[idx].proto_id.clone();
                self.nodes[idx].parent_mac = p_al;
                self.nodes[idx].hops = p_hops.saturating_add(1);
                // FTTR slave (e.g., G1612*/G2760*) cascaded under a ZTE FTTR master (e.g., G7615*)
                let looks_fttr_cascade = (p_proto == "zte_oem" && my_proto == "zte_oem")
                    && (p_model.contains("G7615")
                        || p_model.contains("G7611")
                        || my_model.contains("G1612")
                        || my_model.contains("G2760"))
                    && self.nodes[idx].backhaul != BackhaulTier::Wifi4Addr;
                if looks_fttr_cascade {
                    self.nodes[idx].backhaul = BackhaulTier::Fttr;
                    self.node_ext[idx].backhaul_inferred = false;
                }
                break;
            }
        }
    }

    fn read_port_speed_mbps(&self, port_if: &str) -> u16 {
        if port_if.is_empty() {
            return 0;
        }
        let path = self
            .root
            .join("sys/class/net")
            .join(port_if)
            .join("speed");
        fs::read_to_string(path)
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .filter(|&v| v > 0 && v <= u16::MAX as i32)
            .map(|v| v as u16)
            .unwrap_or(0)
    }

    /// Reconciles `backhaul`, `backhaul_port`, `parent_mac`, `hops`, and link speed/RSSI for node `idx`
    /// using wire telemetry, local/peer wireless STA tables, and local bridge FDB (`brforward`).
    pub fn reconcile_node_backhaul(&mut self, idx: usize, rx_src_mac: Option<[u8; 6]>) {
        if idx >= self.nodes.len() || idx >= self.node_ext.len() {
            return;
        }
        let nd_al = self.nodes[idx].al_mac;
        let last_l2 = self.node_ext[idx].last_l2_src;
        let if_macs = self.node_ext[idx].if_macs.clone();

        let matches_exact = |cand: &[u8; 6]| -> bool {
            if mac_is_zero(cand) {
                return false;
            }
            cand == &nd_al
                || (!mac_is_zero(&last_l2) && cand == &last_l2)
                || rx_src_mac.is_some_and(|m| !mac_is_zero(&m) && cand == &m)
                || if_macs.iter().any(|m| m == cand)
        };
        let is_laa_sibling = |a: &[u8; 6], b: &[u8; 6]| -> bool {
            if mac_is_zero(a) || mac_is_zero(b) || a == b {
                return false;
            }
            if (a[0] & 0xf0) != (b[0] & 0xf0) || ((a[0] ^ b[0]) & 0x02) == 0 {
                return false;
            }
            if a[1..6] == b[1..6] {
                return true;
            }
            a[1..5] == b[1..5] && a[5].abs_diff(b[5]) <= 16
        };

        // Tier 2A: exact match in local AP or peer wireless client tables
        let mut matched: Option<(ClientIr, [u8; 6], u8)> = None;
        for cl in &self.local_clients {
            if cl.conn_type == "wired" {
                continue;
            }
            if matches_exact(&cl.mac) {
                matched = Some((cl.clone(), self.net.local_mac, 0));
                break;
            }
        }
        if matched.is_none() {
            'outer: for p in 0..self.nodes.len() {
                if p == idx || !self.nodes[p].online {
                    continue;
                }
                let p_al = self.nodes[p].al_mac;
                let p_hops = self.nodes[p].hops.max(1);
                for rec in &self.node_clients[p] {
                    if rec.info.conn_type == "wired" {
                        continue;
                    }
                    if matches_exact(&rec.info.mac) {
                        matched = Some((rec.info.clone(), p_al, p_hops));
                        break 'outer;
                    }
                }
            }
        }

        // Tier 2B: unique LAA / multi-BSSID sibling MAC match
        if matched.is_none() {
            let mut count = 0usize;
            let mut cand_match: Option<(ClientIr, [u8; 6], u8)> = None;
            for cl in &self.local_clients {
                if cl.conn_type == "wired" {
                    continue;
                }
                if is_laa_sibling(&nd_al, &cl.mac)
                    || rx_src_mac.is_some_and(|m| is_laa_sibling(&m, &cl.mac))
                {
                    cand_match = Some((cl.clone(), self.net.local_mac, 0));
                    count += 1;
                }
            }
            for p in 0..self.nodes.len() {
                if p == idx || !self.nodes[p].online {
                    continue;
                }
                let p_al = self.nodes[p].al_mac;
                let p_hops = self.nodes[p].hops.max(1);
                for rec in &self.node_clients[p] {
                    if rec.info.conn_type == "wired" {
                        continue;
                    }
                    if is_laa_sibling(&nd_al, &rec.info.mac)
                        || rx_src_mac.is_some_and(|m| is_laa_sibling(&m, &rec.info.mac))
                    {
                        cand_match = Some((rec.info.clone(), p_al, p_hops));
                        count += 1;
                    }
                }
            }
            if count == 1 {
                matched = cand_match;
            }
        }

        if let Some((cl, parent_al, parent_hops)) = matched {
            let nd = &mut self.nodes[idx];
            if nd.backhaul != BackhaulTier::Wifi4Addr {
                self.node_ext[idx].backhaul_inferred = true;
            }
            nd.backhaul = BackhaulTier::Wifi4Addr;
            nd.backhaul_port.clear();
            if !mac_is_zero(&parent_al) {
                nd.parent_mac = parent_al;
            }
            nd.hops = parent_hops.saturating_add(1);
            if cl.signal_dbm < 0 {
                nd.link_rssi_dbm = cl.signal_dbm;
            }
            if cl.tx_mbps > 0 {
                nd.link_tx_mbps = cl.tx_mbps;
            }
            if cl.rx_mbps > 0 {
                nd.link_rx_mbps = cl.rx_mbps;
            }
            return;
        }

        // Tier 3: bridge FDB port probe when backhaul is unknown or wired port/speed is missing
        let mut fdb_port: Option<String> = None;
        for cand_mac in rx_src_mac
            .into_iter()
            .chain(std::iter::once(last_l2))
            .chain(std::iter::once(nd_al))
            .chain(if_macs.into_iter())
        {
            if mac_is_zero(&cand_mac) {
                continue;
            }
            if let Some((_, pname)) = self.dp.lookup_fdb_port(&cand_mac) {
                if !pname.is_empty() {
                    fdb_port = Some(pname);
                    break;
                }
            }
        }

        if let Some(port) = fdb_port {
            let lo = port.to_ascii_lowercase();
            let is_fttr_port = lo.starts_with("fttr") || lo.starts_with("pon");
            let is_wired_port = lo.starts_with("eth")
                || lo.starts_with("lan")
                || lo.starts_with("wan")
                || lo.starts_with("sfp");
            let is_wifi_port = lo.starts_with("phy")
                || lo.starts_with("wlan")
                || lo.starts_with("ath")
                || lo.starts_with("ra")
                || lo.starts_with("wl")
                || lo.starts_with("mesh")
                || lo.starts_with("apcli")
                || lo.starts_with("zte-mld");
            let speed = if is_wired_port || is_fttr_port {
                self.read_port_speed_mbps(&port)
            } else {
                0
            };

            let nd = &mut self.nodes[idx];
            if is_fttr_port {
                if nd.backhaul == BackhaulTier::Unknown
                    || nd.backhaul == BackhaulTier::Wired
                    || self.node_ext[idx].backhaul_inferred
                {
                    nd.backhaul = BackhaulTier::Fttr;
                    self.node_ext[idx].backhaul_inferred = true;
                }
                nd.backhaul_port = port;
                if nd.hops == 0 {
                    nd.hops = 1;
                }
                if speed > 0 && nd.link_tx_mbps == 0 {
                    nd.link_tx_mbps = speed;
                }
                if speed > 0 && nd.link_rx_mbps == 0 {
                    nd.link_rx_mbps = speed;
                }
            } else if is_wired_port {
                if nd.backhaul == BackhaulTier::Unknown || self.node_ext[idx].backhaul_inferred {
                    nd.backhaul = BackhaulTier::Wired;
                    self.node_ext[idx].backhaul_inferred = true;
                }
                if nd.backhaul_port.is_empty() || self.node_ext[idx].backhaul_inferred {
                    nd.backhaul_port = port;
                }
                if nd.hops == 0 {
                    nd.hops = 1;
                }
                if speed > 0 && nd.link_tx_mbps == 0 {
                    nd.link_tx_mbps = speed;
                }
                if speed > 0 && nd.link_rx_mbps == 0 {
                    nd.link_rx_mbps = speed;
                }
            } else if is_wifi_port {
                if nd.backhaul == BackhaulTier::Unknown || self.node_ext[idx].backhaul_inferred {
                    nd.backhaul = BackhaulTier::Wifi4Addr;
                    self.node_ext[idx].backhaul_inferred = true;
                }
                nd.backhaul_port = port;
                if nd.hops == 0 {
                    nd.hops = 1;
                }
            }
        }
    }

    pub fn send_autocfg_renew(&mut self, dst: [u8; 6], bands: &[u8]) -> bool {
        if self.role == MeshRole::Agent {
            return false;
        }
        let mut ok = false;
        for &b in bands {
            let mid = self.next_mid_val();
            let mut pkt = build_autocfg_renew(mid, &self.net.local_mac, b);
            if (dst[0] & 0x01) == 0 && pkt.len() > 7 {
                pkt[7] &= !FLAG_RELAY;
            }
            if self.net.send_l2(dst, ZMESH_ETH_P_1905, &pkt).is_ok() {
                ok = true;
            }
        }
        ok
    }

    pub fn collect_roam_cand_pool(&self) -> Vec<RoamCandBss> {
        let mut pool = Vec::new();
        for r in &self.local_radios {
            if !r.present || r.disabled || !is_verified_unicast_bssid(&r.bssid) || r.channel == 0 {
                continue;
            }
            let ssid = if !r.ssid.is_empty() {
                r.ssid.clone()
            } else {
                self.intent.band_cred(r.band).0.to_string()
            };
            pool.push(RoamCandBss {
                slot: 0,
                owner_al: self.net.local_mac,
                bssid: r.bssid,
                mld_addr: r.mld_addr,
                ssid,
                proto_id: "local_hapd".to_string(),
                band: r.band,
                channel: r.channel,
                bw_mhz: if r.bw_mhz > 0 { r.bw_mhz } else { 80 },
                op_class: calc_global_opclass(r.band, r.channel, r.bw_mhz),
                chan_util_pct: r.chan_util_pct,
                backhaul: BackhaulTier::Wired,
                hops: 0,
                is_he: true,
                has_11r: self.effective_11r,
            });
        }
        for (ni, nd) in self.nodes.iter().enumerate() {
            if !nd.online {
                continue;
            }
            for r in &nd.radios {
                if !r.present || r.disabled || !is_verified_unicast_bssid(&r.bssid) || r.channel == 0
                {
                    continue;
                }
                let ssid = if !r.ssid.is_empty() {
                    r.ssid.clone()
                } else {
                    self.intent.band_cred(r.band).0.to_string()
                };
                pool.push(RoamCandBss {
                    slot: (ni + 1) as u8,
                    owner_al: nd.al_mac,
                    bssid: r.bssid,
                    mld_addr: r.mld_addr,
                    ssid,
                    proto_id: nd.proto_id.clone(),
                    band: r.band,
                    channel: r.channel,
                    bw_mhz: if r.bw_mhz > 0 { r.bw_mhz } else { 80 },
                    op_class: calc_global_opclass(r.band, r.channel, r.bw_mhz),
                    chan_util_pct: r.chan_util_pct,
                    backhaul: nd.backhaul,
                    hops: nd.hops.max(1),
                    is_he: true,
                    has_11r: self.effective_11r
                        && matches!(nd.proto_id.as_str(), "zmesh_ext" | "zte_oem" | "owrt_ubus"),
                });
            }
        }
        pool
    }

    pub fn locate_sta_owner(&self, sta_mac: &[u8; 6]) -> Option<(u8, [u8; 6], u8)> {
        if let Some(cl) = self.local_clients.iter().find(|c| &c.mac == sta_mac) {
            let b = if cl.band.contains('2') { 0 } else { 1 };
            return Some((0, cl.bssid, b));
        }
        for (ni, list) in self.node_clients.iter().enumerate() {
            if let Some(rec) = list.iter().find(|r| &r.info.mac == sta_mac) {
                let b = if rec.info.band.contains('2') { 0 } else { 1 };
                return Some(((ni + 1) as u8, rec.info.bssid, b));
            }
        }
        if let Some(st) = self.roam.find_sta(sta_mac) {
            if st.owner_al == self.net.local_mac {
                return Some((0, st.bssid, st.band));
            }
            if let Some(ni) = self.find_node_idx(&st.owner_al) {
                return Some(((ni + 1) as u8, st.bssid, st.band));
            }
        }
        None
    }

    pub fn bssid_channel(&self, bssid: &[u8; 6]) -> u8 {
        for r in &self.local_radios {
            if r.present && &r.bssid == bssid && r.channel > 0 {
                return r.channel;
            }
        }
        for nd in &self.nodes {
            for r in &nd.radios {
                if r.present && &r.bssid == bssid && r.channel > 0 {
                    return r.channel;
                }
            }
        }
        0
    }

    pub fn is_valid_steer_target(&self, bssid: &[u8; 6]) -> bool {
        if !is_verified_unicast_bssid(bssid) {
            return false;
        }
        self.local_radios
            .iter()
            .any(|r| r.present && !r.disabled && &r.bssid == bssid)
            || self.nodes.iter().any(|n| {
                n.online
                    && n.radios
                        .iter()
                        .any(|r| r.present && !r.disabled && &r.bssid == bssid)
            })
    }

    pub fn probe_local_hapd(&mut self) {
        let dir = self.hapd_dir.clone();
        self.probe_local_hapd_in(&dir);
    }

    /// Scan `dir` for local `hostapd` control sockets, refresh/reconnect broken sockets on
    /// hostapd reload, parse `STATUS` (supporting `mld_addr[0]` / `mld_addr` / `mld_address`),
    /// and deduplicate MLD alias sockets.
    pub fn probe_local_hapd_in(&mut self, dir: &Path) {
        let Ok(names) = list_hapd_socket_names(dir) else {
            return;
        };
        self.hapd_sock_count = names.len();

        let existing = std::mem::take(&mut self.hapd_clients);
        let mut live_clients: Vec<HapdCtrlClient> = Vec::new();
        let mut fresh_radios: Vec<RadioIr> = Vec::new();

        // 1. Keep & refresh already-connected clients whose socket still exists and responds.
        for mut client in existing {
            let ifname = client.ifname().to_string();
            if !names.iter().any(|n| n == &ifname) {
                continue;
            }
            if let Ok(status) = client.status() {
                if let Some(rad) = parse_hapd_status_radio(&ifname, &status) {
                    fresh_radios.push(rad);
                }
                live_clients.push(client);
            }
        }

        // 2. Connect any new or recovered socket (e.g. after hostapd reload or DFS link bringup).
        for name in &names {
            if live_clients.iter().any(|c| c.ifname() == name) {
                continue;
            }
            let p = dir.join(name);
            if let Ok(mut client) = HapdCtrlClient::connect(&p, Path::new(&self.run_dir)) {
                if let Ok(status) = client.status() {
                    if let Some(rad) = parse_hapd_status_radio(name, &status) {
                        fresh_radios.push(rad);
                    }
                    let _ = client.attach();
                    live_clients.push(client);
                }
            }
        }

        dedup_local_hapd_radios(&mut fresh_radios);
        // Drop deduplicated parent alias sockets whose BSSID is served by a kept `_linkN` socket
        // so we never double-poll or receive duplicate unsolicited events.
        let kept_names: Vec<String> = fresh_radios.iter().map(|r| r.ifname.clone()).collect();
        if !kept_names.is_empty() {
            live_clients.retain(|c| kept_names.iter().any(|n| n == c.ifname()));
        }

        self.hapd_clients = live_clients;
        self.local_radios = fresh_radios;
        self.hapd_needs_reprobe = false;
    }

    /// Drain unsolicited `hostapd` control events (`AP-STA-CONNECTED`, `AP-STA-DISCONNECTED`,
    /// `BSS-TM-RESP`, `DFS-CAC-COMPLETED` / `AP-ENABLED` / `AP-CSA-FINISHED`).
    pub fn drain_local_hapd_events(&mut self, now_ms: u64) {
        let mut errored = false;
        let mut ev_pairs: Vec<(String, Vec<String>)> = Vec::new();
        for client in &mut self.hapd_clients {
            match client.poll_events() {
                Ok(evs) if !evs.is_empty() => {
                    ev_pairs.push((client.ifname().to_string(), evs));
                }
                Ok(_) => {}
                Err(_) => {
                    errored = true;
                }
            }
        }
        if errored {
            self.hapd_needs_reprobe = true;
        }
        for (ifname, evs) in ev_pairs {
            let radio_bssid = self
                .local_radios
                .iter()
                .find(|r| r.ifname == ifname)
                .map(|r| r.bssid);
            for raw in evs {
                self.handle_hapd_event(&raw, radio_bssid, now_ms);
            }
        }
    }

    fn handle_hapd_event(&mut self, raw: &str, radio_bssid: Option<[u8; 6]>, now_ms: u64) {
        let trimmed = raw.trim();
        let body = if trimmed.starts_with('<') {
            trimmed
                .find('>')
                .map(|i| trimmed[i + 1..].trim())
                .unwrap_or(trimmed)
        } else {
            trimmed
        };
        let mut parts = body.split_whitespace();
        let Some(evt) = parts.next() else {
            return;
        };
        match evt {
            "AP-STA-CONNECTED" => {
                self.hapd_poll_due = true;
            }
            "AP-STA-DISCONNECTED" => {
                if let Some(mac) = parts.next().and_then(parse_mac) {
                    if let Some(bssid) = radio_bssid {
                        self.local_clients
                            .retain(|c| !(c.mac == mac && c.bssid == bssid));
                    } else {
                        self.local_clients.retain(|c| c.mac != mac);
                    }
                    self.hapd_poll_due = true;
                }
            }
            "BSS-TM-RESP" => {
                let Some(mac) = parts.next().and_then(parse_mac) else {
                    return;
                };
                let mut status_code = 0u8;
                let mut target_bssid: Option<[u8; 6]> = None;
                for tok in parts {
                    if let Some(v) = tok.strip_prefix("status_code=") {
                        if let Ok(code) = v.parse::<u8>() {
                            status_code = code;
                        }
                    } else if let Some(v) = tok.strip_prefix("target_bssid=") {
                        target_bssid = parse_mac(v);
                    }
                }
                self.roam
                    .on_btm_report(mac, status_code, target_bssid, now_ms);
            }
            "AP-ENABLED"
            | "AP-DISABLED"
            | "DFS-CAC-COMPLETED"
            | "AP-CSA-FINISHED"
            | "INTERFACE-ENABLED"
            | "INTERFACE-DISABLED" => {
                self.hapd_needs_reprobe = true;
            }
            _ => {}
        }
    }

    /// Poll `all_stations()` on every live local `hostapd` socket, updating `local_clients`
    /// and feeding `roam.observe_sta()` with capability-inferred `ClientIr` records.
    pub fn poll_local_hapd_stations(&mut self, now_ms: u64) {
        if self.hapd_clients.is_empty() {
            return;
        }
        let radios_snap = self.local_radios.clone();
        let mut fresh_clients: Vec<ClientIr> = Vec::new();
        let mut polled_ok = 0usize;
        let mut had_err = false;

        for client in &mut self.hapd_clients {
            let Some(radio) = radios_snap
                .iter()
                .find(|r| r.ifname == client.ifname() && r.present && !r.disabled)
            else {
                continue;
            };
            match client.all_stations() {
                Ok(stations) => {
                    polled_ok += 1;
                    for (mac_str, kv) in &stations {
                        if let Some(cli) = parse_hapd_sta_client(radio, mac_str, kv) {
                            self.roam.observe_sta(
                                self.net.local_mac,
                                0,
                                &cli,
                                self.roam_cfg.roam_rssi_2g,
                                self.roam_cfg.roam_rssi_5g,
                                now_ms,
                            );
                            fresh_clients.push(cli);
                        }
                    }
                }
                Err(_) => {
                    had_err = true;
                }
            }
        }

        if had_err {
            self.hapd_needs_reprobe = true;
        }
        if polled_ok > 0 && !had_err {
            // Order higher bands (6G > 5G > 2.4G) first so `locate_sta_owner` prefers 5G/6G
            // for dual-link MLO STAs while preserving per-BSSID rows for 1905 Topology Response.
            fresh_clients.sort_by(|a, b| {
                let rank = |band: &str| if band.contains('6') { 2 } else if band.contains('5') { 1 } else { 0 };
                rank(&b.band).cmp(&rank(&a.band)).then_with(|| a.mac.cmp(&b.mac))
            });
            self.local_clients = fresh_clients;
        } else if !fresh_clients.is_empty() {
            for cli in fresh_clients {
                if let Some(existing) = self
                    .local_clients
                    .iter_mut()
                    .find(|c| c.mac == cli.mac && c.bssid == cli.bssid)
                {
                    *existing = cli;
                } else {
                    self.local_clients.push(cli);
                }
            }
        }
        self.last_hapd_poll_ms = now_ms;
        self.hapd_poll_due = false;
    }

    /// Periodic local `hostapd` maintenance: drain events, re-probe on reload / link-count
    /// changes / empty socket list / DFS disabled radios, and poll local stations.
    pub fn maintain_local_hapd(&mut self, now_ms: u64) {
        self.drain_local_hapd_events(now_ms);

        let periodic_check_due = if self.hapd_clients.is_empty() {
            self.last_hapd_probe_ms == 0
                || now_ms.saturating_sub(self.last_hapd_probe_ms) >= HAPD_EMPTY_REPROBE_MS
        } else {
            now_ms.saturating_sub(self.last_hapd_probe_ms) >= HAPD_PERIODIC_REPROBE_MS
        };
        let mut should_reprobe = self.hapd_needs_reprobe;
        if !should_reprobe && periodic_check_due {
            let dir_count_changed = list_hapd_socket_names(&self.hapd_dir)
                .map(|names| names.len() != self.hapd_sock_count)
                .unwrap_or(false);
            let any_disabled_radio = self.local_radios.iter().any(|r| r.present && r.disabled);
            if self.hapd_clients.is_empty() || dir_count_changed || any_disabled_radio {
                should_reprobe = true;
            } else {
                self.last_hapd_probe_ms = now_ms;
            }
        }

        if should_reprobe {
            self.probe_local_hapd();
            self.last_hapd_probe_ms = now_ms;
        }

        if !self.hapd_clients.is_empty()
            && (self.hapd_poll_due
                || self.last_hapd_poll_ms == 0
                || now_ms.saturating_sub(self.last_hapd_poll_ms) >= HAPD_POLL_INTERVAL_MS)
        {
            self.poll_local_hapd_stations(now_ms);
            if self.hapd_needs_reprobe {
                self.probe_local_hapd();
                self.last_hapd_probe_ms = now_ms;
            }
        }
    }
}

fn list_hapd_socket_names(dir: &Path) -> std::io::Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else {
            continue;
        };
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name == "global" || name.starts_with("ferro-hapd-") {
            continue;
        }
        names.push(name);
    }
    names.sort();
    Ok(names)
}

/// Parse 802.11v BSS Transition (bit 19 = byte 2 bit 3) from hostapd `ext_capab` hex string.
pub fn parse_ext_capab_btm(raw: &str) -> bool {
    let hex: String = raw.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if hex.len() < 6 {
        return false;
    }
    u8::from_str_radix(&hex[4..6], 16)
        .map(|b2| (b2 & 0x08) != 0)
        .unwrap_or(false)
}

fn hapd_cap_present(kv: &BTreeMap<String, String>, key: &str) -> bool {
    let Some(val) = kv.get(key) else {
        return false;
    };
    let t = val.trim().to_ascii_lowercase();
    if t.is_empty() || matches!(t.as_str(), "0" | "0x0" | "0x00" | "false" | "no" | "off") {
        return false;
    }
    let hex_body = t.strip_prefix("0x").unwrap_or(&t);
    if hex_body.chars().all(|c| c == '0' || c == ':' || c == ' ') {
        return false;
    }
    true
}

fn parse_hapd_rate_mbps(raw: &str) -> u16 {
    let Some(first) = raw.split_whitespace().next() else {
        return 0;
    };
    let Ok(val_100kbps) = first.parse::<u32>() else {
        return 0;
    };
    ((val_100kbps + 5) / 10).min(u16::MAX as u32) as u16
}

/// Pure parser for a hostapd `STATUS` key-value map into a [`RadioIr`].
/// Accepts `mld_addr[0]`, `mld_addr`, or `mld_address` to match all hostapd MLD builds.
pub fn parse_hapd_status_radio(
    ifname: &str,
    status: &BTreeMap<String, String>,
) -> Option<RadioIr> {
    let bssid = status
        .get("bssid[0]")
        .or_else(|| status.get("bssid"))
        .and_then(|s| parse_mac(s))
        .unwrap_or([0; 6]);
    if !is_verified_unicast_bssid(&bssid) {
        return None;
    }
    let mld = status
        .get("mld_addr[0]")
        .or_else(|| status.get("mld_addr"))
        .or_else(|| status.get("mld_address"))
        .and_then(|s| parse_mac(s))
        .unwrap_or([0; 6]);
    let ch = status
        .get("channel")
        .and_then(|s| s.parse::<u8>().ok())
        .unwrap_or(0);
    let freq = status
        .get("freq")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    let band = if freq >= 5900 {
        2
    } else if freq >= 5000 || ch >= 36 {
        1
    } else {
        0
    };
    let ssid = status
        .get("ssid[0]")
        .or_else(|| status.get("ssid"))
        .cloned()
        .unwrap_or_default();
    let state = status.get("state").map(|s| s.trim());
    let enabled = state.map(|s| s == "ENABLED").unwrap_or(true);
    let chan_util_pct = status
        .get("chan_util_avg")
        .or_else(|| status.get("chan_util"))
        .and_then(|s| s.parse::<u16>().ok())
        .map(|v| {
            if v > 100 {
                ((v * 100) / 255).min(100) as u8
            } else {
                v as u8
            }
        })
        .unwrap_or(0);
    Some(RadioIr {
        ruid: bssid,
        bssid,
        mld_addr: mld,
        bssid_verified: true,
        band,
        channel: ch,
        bw_mhz: if band == 0 { 20 } else { 80 },
        chan_util_pct,
        present: true,
        up: enabled,
        disabled: !enabled,
        ifname: ifname.to_string(),
        ssid,
        ..Default::default()
    })
}

/// Pure parser for a hostapd `STA-FIRST`/`STA-NEXT` entry into a [`ClientIr`], inferring
/// `mld_addr`, `phy_mode` (`eht`/`he`/`vht`/`ht`), `btm_capable`, and `rrm_capable`.
pub fn parse_hapd_sta_client(
    radio: &RadioIr,
    mac_str: &str,
    kv: &BTreeMap<String, String>,
) -> Option<ClientIr> {
    let mac = parse_mac(mac_str)?;
    if !is_valid_unicast_mac(&mac) {
        return None;
    }
    let flags = kv.get("flags").map(String::as_str).unwrap_or("");
    if !flags.is_empty() {
        if !flags.contains("[ASSOC]") {
            return None;
        }
        if flags.contains("[AUTH]") && !flags.contains("[AUTHORIZED]") {
            return None;
        }
    }

    let mld_addr = kv
        .get("mld_addr")
        .or_else(|| kv.get("mld_address"))
        .and_then(|s| parse_mac(s))
        .unwrap_or([0; 6]);

    let signal_dbm = kv
        .get("signal")
        .and_then(|s| s.parse::<i32>().ok())
        .map(|v| v.clamp(-127, 0) as i8)
        .unwrap_or(0);
    let tx_mbps = kv
        .get("tx_rate_info")
        .map(|s| parse_hapd_rate_mbps(s))
        .unwrap_or(0);
    let rx_mbps = kv
        .get("rx_rate_info")
        .map(|s| parse_hapd_rate_mbps(s))
        .unwrap_or(0);
    let online_sec = kv
        .get("connected_time")
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);

    let btm_capable = kv
        .get("ext_capab")
        .is_some_and(|s| parse_ext_capab_btm(s))
        || flags.contains("[BTM]")
        || hapd_cap_present(kv, "btm");
    let rrm_capable = hapd_cap_present(kv, "rrm_enabled_capa")
        || hapd_cap_present(kv, "rrm_caps")
        || flags.contains("[RRM]");

    let has_eht = flags.contains("[EHT]")
        || hapd_cap_present(kv, "eht_capab")
        || hapd_cap_present(kv, "eht_caps_info")
        || hapd_cap_present(kv, "eht")
        || !mac_is_zero(&mld_addr);
    let has_he = flags.contains("[HE]")
        || hapd_cap_present(kv, "he_capab")
        || hapd_cap_present(kv, "he_caps_info")
        || hapd_cap_present(kv, "he");
    let has_vht = flags.contains("[VHT]")
        || hapd_cap_present(kv, "vht_caps_info")
        || hapd_cap_present(kv, "vht_capab")
        || hapd_cap_present(kv, "vht");
    let has_ht = flags.contains("[HT]")
        || hapd_cap_present(kv, "ht_caps_info")
        || hapd_cap_present(kv, "ht");

    let phy_mode = if has_eht {
        "eht"
    } else if has_he {
        "he"
    } else if has_vht {
        "vht"
    } else if has_ht {
        "ht"
    } else {
        ""
    };

    let band = match radio.band {
        0 => "2.4G",
        2 => "6G",
        _ => "5G",
    };

    Some(ClientIr {
        mac,
        bssid: radio.bssid,
        mld_addr,
        conn_type: "wifi".to_string(),
        band: band.to_string(),
        phy_mode: phy_mode.to_string(),
        signal_dbm,
        tx_mbps,
        rx_mbps,
        online_sec,
        source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
        btm_capable,
        rrm_capable,
        ..Default::default()
    })
}

impl Drop for ControllerState {
    fn drop(&mut self) {
        let mut p = std::mem::take(&mut self.default_pass).into_bytes();
        zeroize_slice(&mut p);
        let mut k = std::mem::take(&mut self.intent.passphrase).into_bytes();
        zeroize_slice(&mut k);
    }
}

impl HostApi for ControllerState {
    fn local_al_mac(&self) -> [u8; 6] {
        self.net.local_mac
    }
    fn intent(&self) -> &IntentIr {
        &self.intent
    }
    fn local_ip(&self) -> &str {
        &self.local_ip
    }
    fn now_ms(&self) -> u64 {
        monotonic_ms()
    }
    fn pairing_open(&self) -> bool {
        self.pair_until_ms > monotonic_ms()
    }
    fn bridge_if(&self) -> &str {
        &self.bridge
    }
    fn is_agent_role(&self) -> bool {
        self.role == MeshRole::Agent
    }
    fn is_controller(&self) -> bool {
        self.role.is_controller()
    }
    fn fronthaul(&self) -> Option<&HostFronthaul> {
        self.fh_cfg.zte_acd.then_some(&self.fh)
    }
    fn run_dir(&self) -> &str {
        &self.run_dir
    }
    fn conf_gen(&self) -> u32 {
        self.conf_gen
    }
    fn mgmt_only(&self) -> bool {
        self.mgmt_only
    }
    fn fttr_master(&self) -> bool {
        self.fttr_master
    }
    fn mesh_enabled(&self) -> bool {
        self.enabled
    }

    fn send_l2(
        &mut self,
        dst_mac: [u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> Result<(), MeshError> {
        self.net.send_l2(dst_mac, ethertype, payload)
    }

    fn send_cmdu_frag(
        &mut self,
        dst_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Result<(), MeshError> {
        let frags = fragment_cmdu(msg_type, mid, flags, tlv_buf);
        for f in frags {
            self.net.send_l2(dst_mac, ZMESH_ETH_P_1905, &f)?;
        }
        Ok(())
    }

    fn find_or_add_node(&mut self, al_mac: [u8; 6], proto_id: &str) -> Option<&mut NodeIr> {
        let idx = self.upsert_node(al_mac, proto_id)?;
        self.nodes.get_mut(idx)
    }

    fn find_node(&self, al_mac: [u8; 6]) -> Option<&NodeIr> {
        self.find_node_idx(&al_mac).and_then(|i| self.nodes.get(i))
    }

    fn find_node_mut(&mut self, al_mac: [u8; 6]) -> Option<&mut NodeIr> {
        self.find_node_idx(&al_mac)
            .and_then(|i| self.nodes.get_mut(i))
    }

    fn report_client(&mut self, node_al: [u8; 6], cli: &ClientIr) {
        let now_ms = monotonic_ms();
        let Some(idx) = self.find_node_idx_by_any_mac(&node_al) else {
            return;
        };
        let node_al = self.nodes[idx].al_mac;
        let rssi_off = self.nodes[idx].rssi_offset_db;
        let mut eff_cli = cli.clone();
        if eff_cli.band.is_empty() && !mac_is_zero(&eff_cli.bssid) {
            let b = self.resolve_band_for_bssid_idx(idx, &eff_cli.bssid);
            if !b.is_empty() {
                eff_cli.band = b.to_string();
            }
        }
        // Remove stale entries of this STA on other nodes (roam detected!)
        let mut prev_owner: Option<[u8; 6]> = None;
        for (ni, list) in self.node_clients.iter_mut().enumerate() {
            if ni != idx && list.iter().any(|r| r.info.mac == eff_cli.mac) {
                prev_owner = Some(self.nodes[ni].al_mac);
                list.retain(|r| r.info.mac != eff_cli.mac);
            }
        }
        let list = &mut self.node_clients[idx];
        if let Some(rec) = list.iter_mut().find(|r| r.info.mac == eff_cli.mac) {
            let same_bssid = !mac_is_zero(&eff_cli.bssid) && rec.info.bssid == eff_cli.bssid;
            let prev_band = rec.info.band.clone();
            let prev_sig = rec.info.signal_dbm;
            let prev_tx = rec.info.tx_mbps;
            let prev_rx = rec.info.rx_mbps;
            let prev_src = rec.info.source_bit;
            rec.info = eff_cli.clone();
            rec.info.source_bit |= prev_src;
            if rec.info.band.is_empty() && same_bssid && !prev_band.is_empty() {
                rec.info.band = prev_band;
            }
            if rec.info.signal_dbm == 0 && prev_sig < 0 {
                rec.info.signal_dbm = prev_sig;
            }
            if rec.info.tx_mbps == 0 && prev_tx > 0 {
                rec.info.tx_mbps = prev_tx;
            }
            if rec.info.rx_mbps == 0 && prev_rx > 0 {
                rec.info.rx_mbps = prev_rx;
            }
            rec.last_seen_ms = now_ms;
        } else {
            list.push(NodeClientRecord {
                info: eff_cli.clone(),
                last_seen_ms: now_ms,
            });
        }
        self.roam.observe_sta(
            node_al,
            rssi_off,
            &eff_cli,
            self.roam_cfg.roam_rssi_2g,
            self.roam_cfg.roam_rssi_5g,
            now_ms,
        );
        if prev_owner.is_some() {
            let old_if = self.dp.get_sta_port(&eff_cli.mac).map(|(i, _)| i).unwrap_or(0);
            let (new_if, new_name) = self
                .dp
                .lookup_fdb_port(&node_al)
                .unwrap_or((0, String::new()));
            let _ = self.dp.exec_roam_flush(
                &mut self.net,
                eff_cli.mac,
                Some(eff_cli.bssid),
                old_if,
                new_if,
                &new_name,
                now_ms,
            );
            self.roam.on_datapath_roam(eff_cli.mac, now_ms);
            self.roam_events += 1;
            self.last_roam_mac = format_mac(&eff_cli.mac);
            self.last_roam_ms = now_ms;
        }
    }

    fn update_client(&mut self, node_al: [u8; 6], cli: &ClientIr) {
        let now_ms = monotonic_ms();
        let Some(idx) = self.find_node_idx_by_any_mac(&node_al) else {
            return;
        };
        let node_al = self.nodes[idx].al_mac;
        let mut eff_cli = cli.clone();
        if eff_cli.band.is_empty() && !mac_is_zero(&eff_cli.bssid) {
            let b = self.resolve_band_for_bssid_idx(idx, &eff_cli.bssid);
            if !b.is_empty() {
                eff_cli.band = b.to_string();
            }
        }
        let on_other = self
            .node_clients
            .iter()
            .enumerate()
            .any(|(ni, l)| ni != idx && l.iter().any(|r| r.info.mac == eff_cli.mac))
            || self.local_clients.iter().any(|c| c.mac == eff_cli.mac);
        let has_here = self.node_clients[idx].iter().any(|r| r.info.mac == eff_cli.mac);
        if !has_here && on_other {
            return;
        }
        if let Some(rec) = self.node_clients[idx]
            .iter_mut()
            .find(|r| r.info.mac == eff_cli.mac)
        {
            if !mac_is_zero(&eff_cli.bssid) {
                rec.info.bssid = eff_cli.bssid;
            }
            if !eff_cli.band.is_empty() {
                rec.info.band = eff_cli.band.clone();
            }
            if eff_cli.signal_dbm != 0 {
                rec.info.signal_dbm = eff_cli.signal_dbm;
            }
            if eff_cli.tx_mbps > 0 {
                rec.info.tx_mbps = eff_cli.tx_mbps;
            }
            if eff_cli.rx_mbps > 0 {
                rec.info.rx_mbps = eff_cli.rx_mbps;
            }
            rec.info.source_bit |= eff_cli.source_bit | ZMESH_CLI_SRC_1905_METRICS;
            rec.last_seen_ms = now_ms;
        } else {
            eff_cli.source_bit |= ZMESH_CLI_SRC_1905_METRICS;
            self.node_clients[idx].push(NodeClientRecord {
                info: eff_cli.clone(),
                last_seen_ms: now_ms,
            });
        }
        let off = self.nodes[idx].rssi_offset_db;
        self.roam.observe_sta(
            node_al,
            off,
            &eff_cli,
            self.roam_cfg.roam_rssi_2g,
            self.roam_cfg.roam_rssi_5g,
            now_ms,
        );
    }

    fn drop_client(&mut self, node_al: [u8; 6], sta_mac: [u8; 6], source_mask: u8) {
        if let Some(idx) = self.find_node_idx(&node_al) {
            self.node_clients[idx].retain(|r| {
                r.info.mac != sta_mac || (source_mask != 0 && (r.info.source_bit & source_mask) == 0)
            });
        }
    }

    fn prune_node_clients(&mut self, node_al: [u8; 6], source_mask: u8, min_seen_ms: u64) {
        if let Some(idx) = self.find_node_idx(&node_al) {
            self.node_clients[idx].retain(|r| {
                (r.info.source_bit & source_mask) == 0 || r.last_seen_ms >= min_seen_ms
            });
        }
    }

    fn next_mid(&mut self) -> u16 {
        self.next_mid_val()
    }

    fn get_node_cred(&self, al_mac: [u8; 6], mgmt_ip: &str) -> Option<NodeCred> {
        if let Some(c) = self.node_creds.get(&al_mac) {
            return Some(c.clone());
        }
        if !mgmt_ip.is_empty() {
            return Some(NodeCred {
                host: mgmt_ip.to_string(),
                port: 80,
                username: self.default_user.clone(),
                password: self.default_pass.clone(),
                has_explicit: false,
            });
        }
        None
    }

    fn is_node_unbound(&self, al_mac: [u8; 6]) -> bool {
        self.unbound_macs.contains(&al_mac)
    }

    fn peer_admitted(&self, src_mac: [u8; 6]) -> bool {
        let pairing_open = self.pairing_open();
        let port = self.dp.lookup_fdb_port(&src_mac).map(|(_, n)| n);
        if self
            .gate
            .is_peer_admitted(&src_mac, port.as_deref(), pairing_open)
        {
            return true;
        }
        // Fallback for EasyMesh/MTK/ZTE agents whose TLV_AL_MAC differs from Ethernet SA (`last_l2_src`)
        if let Some(idx) = self.find_node_idx(&src_mac) {
            let l2_src = self
                .node_ext
                .get(idx)
                .map(|e| e.last_l2_src)
                .unwrap_or([0; 6]);
            if !crate::ir::mac_is_zero(&l2_src) && l2_src != src_mac {
                let l2_port = self.dp.lookup_fdb_port(&l2_src).map(|(_, n)| n);
                if self
                    .gate
                    .is_peer_admitted(&l2_src, l2_port.as_deref(), pairing_open)
                {
                    return true;
                }
            }
        }
        false
    }
}

// ============================================================================
// Controller Facade (Split State + Registry for Clean Borrow Splitting)
// ============================================================================

pub struct MeshController {
    pub state: ControllerState,
    pub registry: ProtocolRegistry,
}

impl MeshController {
    pub fn new(root: PathBuf) -> Self {
        let mut registry = ProtocolRegistry::new();
        registry.register_core_builtins();
        Self {
            state: ControllerState::new(root),
            registry,
        }
    }

    /// Extension hook allowing Worker 2E-B / Wave 3 to register vendor protocols cleanly.
    pub fn register_protocol(&mut self, proto: Box<dyn MeshProtocol>) -> Result<(), MeshError> {
        self.registry.register(proto)
    }

    /// Processes a single incoming L2 frame (`0x893A` 1905.1 or `0x88CC` LLDP).
    pub fn process_rx_frame(
        &mut self,
        src_mac: [u8; 6],
        dst_mac: [u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> Result<(), MeshError> {
        let now_ms = monotonic_ms();
        if ethertype == ZMESH_ETH_P_LLDP {
            let info = lldp_parse(payload)?;
            let al = info.chassis_mac.or(info.port_mac).unwrap_or(src_mac);
            let proto = if info.has_aimesh_oui {
                "aimesh"
            } else {
                "easymesh"
            };
            if let Some(idx) = self.state.upsert_node(al, proto) {
                let nd = &mut self.state.nodes[idx];
                nd.online = true;
                nd.last_seen_ms = now_ms;
                nd.rx_packets += 1;
                if !info.sys_name.is_empty() && nd.name.is_empty() {
                    nd.name = info.sys_name;
                }
                if !info.mgmt_ipv4.is_empty() && nd.mgmt_ip.is_empty() {
                    nd.mgmt_ip = info.mgmt_ipv4;
                }
                if info.has_aimesh_oui {
                    nd.vendor = "ASUS".to_string();
                }
            }
            return Ok(());
        }

        if ethertype != ZMESH_ETH_P_1905 || payload.len() < CMDU_HDR_LEN {
            return Err(MeshError::Unsupported);
        }

        let (hdr, _) = cmdu_parse(payload)?;
        // 128-slot dedup ring
        if self
            .state
            .dedup
            .check_and_insert(src_mac, hdr.msg_type, hdr.mid, hdr.fid, now_ms)
        {
            return Ok(());
        }

        // 8-slot fragment reassembly (MAX_CMDU_LEN = 8192)
        let Some(tlv_body) = self
            .state
            .reasm
            .push(src_mac, &hdr, &payload[CMDU_HDR_LEN..], now_ms)?
        else {
            return Ok(()); // Waiting for remaining fragments
        };

        // Reconstruct a contiguous CMDU buffer for TLV scanning & zero-copy RxFrame
        let mut full_cmdu = Vec::with_capacity(CMDU_HDR_LEN + tlv_body.len());
        full_cmdu.extend_from_slice(&payload[..CMDU_HDR_LEN]);
        full_cmdu.extend_from_slice(&tlv_body);
        let tlvs = tlv_scan(&tlv_body)?;

        // Handle 1905 ACK directly against our 8-slot ACK retransmit queue
        if hdr.msg_type == CMDU_1905_ACK {
            self.state.ackq.on_ack(src_mac, hdr.mid);
            return Ok(());
        }

        // Dispatch stateful CMDU hooks first (e.g., ZTE OEM ACD queries!)
        if self.registry.dispatch_rx_cmdu(
            &mut self.state,
            src_mac,
            hdr.msg_type,
            hdr.mid,
            hdr.flags,
            &tlv_body,
        ) {
            return Ok(());
        }

        // Built-in EasyMesh controller responses: Topology Query, AP-Autoconfig Search, WSC M1
        if self.state.role.is_controller() {
            match hdr.msg_type {
                CMDU_TOPO_QUERY => {
                    let ext = self.state.ext_caps_msg();
                    let resp_tlvs = build_ctrl_topo_resp_tlvs(
                        &self.state.net.local_mac,
                        &self.state.local_radios,
                        &self.state.local_clients,
                        Some(&ext),
                    );
                    let _ = self.state.send_cmdu_frag(
                        src_mac,
                        CMDU_TOPO_RESPONSE,
                        hdr.mid,
                        0,
                        &resp_tlvs,
                    );
                }
                CMDU_AP_AUTOCFG_SEARCH => {
                    let band = tlvs
                        .find(TLV_AUTOCFG_FREQ_BAND)
                        .and_then(|s| s.val.first().copied())
                        .unwrap_or(BAND_5G);
                    let nidx = self.state.find_node_idx(&src_mac);
                    let zte_search = ControllerState::cmdu_has_zte_vendor_tlv(&tlvs)
                        || nidx.is_some_and(|i| self.state.nodes[i].vendor == "ZTE");
                    if zte_search {
                        self.state.fh_cfg.zte_peer_seen = true;
                    }
                    let ext = self.state.ext_caps_msg();
                    let mut rsp = build_autocfg_resp(hdr.mid, band, Some(&ext));
                    if !self.state.fh_cfg.easymesh_std && zte_search {
                        let _ = append_zte_dev_iden_ext(
                            &mut rsp,
                            &self.state.net.local_mac,
                            &self.state.fh_cfg.local_model,
                            None,
                        );
                    }
                    let _ = self.state.net.send_l2(src_mac, ZMESH_ETH_P_1905, &rsp);
                }
                CMDU_AP_AUTOCFG_WSC => {
                    self.handle_rx_wsc_m1(src_mac, hdr.mid, &tlvs);
                }
                CMDU_TOPO_NOTIFICATION => {
                    if let Some(ev) = parse_client_assoc_event(&tlvs, &src_mac) {
                        if ev.joined {
                            let cli = ClientIr {
                                mac: ev.sta_mac,
                                bssid: ev.bssid,
                                conn_type: "wifi".to_string(),
                                source_bit: ZMESH_CLI_SRC_1905_ASSOC,
                                ..Default::default()
                            };
                            self.state.report_client(ev.al_mac, &cli);
                        } else {
                            self.state.drop_client(
                                ev.al_mac,
                                ev.sta_mac,
                                ZMESH_CLI_SRC_1905_ASSOC,
                            );
                        }
                    }
                }
                CMDU_CLIENT_STEER_BTM => {
                    if let Some(rpt) = parse_btm_report(&tlvs) {
                        self.state.roam.on_btm_report(
                            rpt.sta_mac,
                            rpt.status_code,
                            rpt.target_bssid,
                            now_ms,
                        );
                        let ack = build_ack(hdr.mid);
                        let _ = self.state.net.send_l2(src_mac, ZMESH_ETH_P_1905, &ack);
                    }
                }
                CMDU_AP_METRICS_RESP | CMDU_ASSOC_STA_METRICS_R => {
                    if let Some(midx) = self.state.find_node_idx_by_any_mac(&src_mac) {
                        self.state.nodes[midx].last_seen_ms = now_ms;
                        let mut tmp_node = self.state.nodes[midx].clone();
                        extract_topo_tlvs(&tlvs, &mut tmp_node);
                        let intent_snap = self.state.intent.clone();
                        merge_node_radios(&mut self.state.nodes[midx], &tmp_node.radios, &intent_snap);
                        self.state.refresh_node_client_bands(midx);
                    }
                    for t in &tlvs.items {
                        if t.ty == TLV_ASSOC_STA_LINK_METRIC {
                            if let Some(cli) = parse_sta_link_metrics(t.val) {
                                self.state.update_client(src_mac, &cli);
                            }
                        } else if t.ty == TLV_EXT_ASSOC_STA_METRIC {
                            if let Some((sta, bssid, dl, ul)) = parse_ext_sta_link_metrics(t.val) {
                                let cli = ClientIr {
                                    mac: sta,
                                    bssid,
                                    tx_mbps: dl,
                                    rx_mbps: ul,
                                    conn_type: "wifi".to_string(),
                                    source_bit: ZMESH_CLI_SRC_1905_METRICS,
                                    ..Default::default()
                                };
                                self.state.update_client(src_mac, &cli);
                            }
                        }
                    }
                }
                CMDU_AP_CAP_REPORT
                | CMDU_CHAN_PREF_REPORT
                | CMDU_CHAN_SEL_RESP
                | CMDU_OPER_CHAN_REPORT
                | CMDU_LINK_METRIC_RESP => {
                    if hdr.msg_type == CMDU_OPER_CHAN_REPORT {
                        let ack = build_ack(hdr.mid);
                        let _ = self.state.net.send_l2(src_mac, ZMESH_ETH_P_1905, &ack);
                    }
                    if let Some(midx) = self.state.find_node_idx_by_any_mac(&src_mac) {
                        self.state.nodes[midx].last_seen_ms = now_ms;
                        let mut tmp_node = self.state.nodes[midx].clone();
                        extract_topo_tlvs(&tlvs, &mut tmp_node);
                        detect_backhaul_from_tlvs(&tlvs, &self.state.net.local_mac, &mut tmp_node);
                        let intent_snap = self.state.intent.clone();
                        merge_node_identity(&mut self.state.nodes[midx], &tmp_node);
                        merge_node_radios(&mut self.state.nodes[midx], &tmp_node.radios, &intent_snap);
                        if tmp_node.backhaul != BackhaulTier::Unknown
                            && self.state.nodes[midx].link_tier == 0
                        {
                            self.state.nodes[midx].backhaul = tmp_node.backhaul;
                            self.state.node_ext[midx].backhaul_inferred = false;
                        }
                        if tmp_node.link_tx_mbps > 0 {
                            self.state.nodes[midx].link_tx_mbps = tmp_node.link_tx_mbps;
                        }
                        self.state.refresh_node_client_bands(midx);
                        self.state.reconcile_node_backhaul(midx, Some(src_mac));
                    }
                }
                _ => {}
            }
        }

        // Standard score-based Wire -> Canonical IR translation
        let rx = RxFrame {
            ethertype,
            src_mac,
            dst_mac,
            oui: tlvs
                .items
                .iter()
                .find(|t| t.ty == crate::wire_1905::TLV_VENDOR_SPECIFIC && t.val.len() >= 3)
                .map(|t| [t.val[0], t.val[1], t.val[2]]),
            msg_type: hdr.msg_type,
            payload: &full_cmdu,
            tlvs: Some(&tlvs),
        };
        let ev = self.registry.translate_rx(&rx)?;
        self.state.last_rx_ev = ev.clone();
        self.state
            .push_dbg_frame(now_ms, src_mac, hdr.msg_type, &full_cmdu, &ev.summary);

        // Merge decoded NodeIr into node table (respecting unbound blocklist)
        if !self.state.is_node_unbound(ev.node.al_mac) {
            if ControllerState::cmdu_has_zte_vendor_tlv(&tlvs) {
                self.state.fh_cfg.zte_peer_seen = true;
            }
            let target_al = self
                .state
                .find_node_idx_by_any_mac(&ev.node.al_mac)
                .map(|i| self.state.nodes[i].al_mac)
                .unwrap_or(ev.node.al_mac);
            if let Some(idx) = self.state.upsert_node(target_al, &ev.node.proto_id) {
                if is_valid_unicast_mac(&src_mac) {
                    self.state.node_ext[idx].last_l2_src = src_mac;
                }
                let mut decoded_node = ev.node.clone();
                // Always run controller-local backhaul TLV detection with real local_mac
                if decoded_node.backhaul == BackhaulTier::Unknown {
                    detect_backhaul_from_tlvs(&tlvs, &self.state.net.local_mac, &mut decoded_node);
                }
                let intent_snap = self.state.intent.clone();
                {
                    let dst = &mut self.state.nodes[idx];
                    dst.online = true;
                    dst.last_seen_ms = now_ms;
                    dst.rx_packets = dst.rx_packets.saturating_add(1);
                    // Preserve higher-specificity proto_id (don't downgrade zte_oem/zmesh_ext to easymesh)
                    if dst.proto_id.is_empty()
                        || dst.proto_id == "easymesh"
                        || decoded_node.proto_id != "easymesh"
                    {
                        dst.proto_id = decoded_node.proto_id.clone();
                    }
                    merge_node_identity(dst, &decoded_node);
                    if decoded_node.link_tier != 0 {
                        dst.link_tier = decoded_node.link_tier;
                        dst.backhaul = BackhaulTier::from_u8(decoded_node.link_tier.saturating_sub(1));
                        self.state.node_ext[idx].backhaul_inferred = false;
                    } else if decoded_node.backhaul != BackhaulTier::Unknown && dst.link_tier == 0 {
                        dst.backhaul = decoded_node.backhaul;
                        self.state.node_ext[idx].backhaul_inferred = false;
                    }
                    if decoded_node.link_tx_mbps > 0 {
                        dst.link_tx_mbps = decoded_node.link_tx_mbps;
                    }
                    if decoded_node.link_rx_mbps > 0 {
                        dst.link_rx_mbps = decoded_node.link_rx_mbps;
                    }
                    dst.caps_mask |= decoded_node.caps_mask;
                    if !decoded_node.radios.is_empty() {
                        merge_node_radios(dst, &decoded_node.radios, &intent_snap);
                    }
                    if !decoded_node.ports.is_empty() {
                        dst.ports = decoded_node.ports.clone();
                    }
                    if decoded_node.ssh_managed {
                        dst.ssh_managed = true;
                    }
                }
                self.state.record_node_if_macs(idx, &tlvs);
                self.state.note_node_bss(idx, &tlvs);
                self.state.refresh_node_client_bands(idx);
                if hdr.msg_type == CMDU_TOPO_RESPONSE {
                    self.state.reconcile_1905_neighbors(idx, &tlvs);
                    self.state.parse_assoc_clients_tlv(idx, &tlvs, now_ms);
                }
                let is_relayed = (hdr.flags & FLAG_RELAY) != 0;
                self.state
                    .reconcile_node_backhaul(idx, (!is_relayed).then_some(src_mac));
            }
        }
        Ok(())
    }

    fn handle_rx_wsc_m1(
        &mut self,
        src_mac: [u8; 6],
        mid: u16,
        tlvs: &crate::wire_1905::TlvIndex<'_>,
    ) {
        let now_ms = monotonic_ms();
        let Some(wsc_sp) = tlvs.find(TLV_WSC) else {
            return;
        };
        if wsc_parse_m1_tlv(wsc_sp.val, &mut self.state.wsc_sess).is_err() {
            return;
        }
        let enrollee = self.state.wsc_sess.enrollee_mac;
        if self.state.is_node_unbound(src_mac) || self.state.is_node_unbound(enrollee) {
            self.state.wsc_sess.clear();
            return;
        }
        let rx_port = self.state.dp.lookup_fdb_port(&src_mac).map(|(_, n)| n);
        let pairing_open = self.state.pairing_open();
        let Some(_reason) =
            self.state
                .gate
                .admit_peer(src_mac, enrollee, rx_port.as_deref(), pairing_open, true)
        else {
            self.state.wsc_sess.clear();
            return;
        };
        self.state.gate.record_alias(enrollee, src_mac);

        let ext_caps = tlvs
            .find_ext_sub(ExtSubType::Caps)
            .and_then(|(_, p)| ext_parse_caps(p).ok());
        let is_zmesh_agent = ext_caps.is_some();
        let peer_has_per_band = ext_caps
            .as_ref()
            .is_some_and(|c| (c.caps_bitmap & EXT_CAP_WSC_PER_BAND) != 0);
        let peer_has_backhaul = ext_caps
            .as_ref()
            .is_some_and(|c| (c.caps_bitmap & EXT_CAP_BACKHAUL) != 0);
        let peer_has_radio_cfg = ext_caps
            .as_ref()
            .is_some_and(|c| (c.caps_bitmap & EXT_CAP_RADIO_CFG) != 0);

        let is_zte_peer = !is_zmesh_agent && self.state.wsc_peer_is_zte(src_mac, Some(tlvs));
        if is_zte_peer {
            self.state.fh_cfg.zte_peer_seen = true;
        }
        let node_mac = if !crate::ir::mac_is_zero(&enrollee) {
            enrollee
        } else {
            src_mac
        };
        let peer_proto = if is_zmesh_agent {
            "zmesh_ext"
        } else if is_zte_peer {
            "zte_oem"
        } else {
            "easymesh"
        };
        let widx = self.state.upsert_node(node_mac, peer_proto);
        if let Some(wi) = widx {
            if is_valid_unicast_mac(&src_mac) {
                self.state.node_ext[wi].last_l2_src = src_mac;
            }
            let mut m1_node = NodeIr::default();
            if !self.state.wsc_sess.peer_vendor.is_empty() {
                m1_node.vendor = self.state.wsc_sess.peer_vendor.clone();
            } else if is_zte_peer {
                m1_node.vendor = "ZTE".to_string();
            }
            if !self.state.wsc_sess.peer_model.is_empty() {
                m1_node.model = self.state.wsc_sess.peer_model.clone();
            }
            if !self.state.wsc_sess.peer_serial.is_empty() {
                m1_node.serial_number = self.state.wsc_sess.peer_serial.clone();
            }
            if let Some(ref ec) = ext_caps {
                if !ec.backend_id.is_empty() {
                    m1_node.profile_id = ec.backend_id.clone();
                } else {
                    m1_node.profile_id = "zwrt".to_string();
                }
            }
            {
                let nd = &mut self.state.nodes[wi];
                nd.online = true;
                nd.last_seen_ms = now_ms;
                if is_zmesh_agent {
                    nd.proto_id = "zmesh_ext".to_string();
                } else if is_zte_peer && nd.proto_id == "easymesh" {
                    nd.proto_id = "zte_oem".to_string();
                }
                merge_node_identity(nd, &m1_node);
            }
            self.state.reconcile_node_backhaul(wi, Some(src_mac));
        }

        // Upstream #510 (`profile_is_set`): never send untouched open `"ZMesh"` defaults in M2.
        if !self.state.profile_is_set() {
            self.state.wsc_sess.clear();
            return;
        }

        // Multi-AP R1-R4 §7.1 / §17.1.6: WSC M1 carries TLV 0x85 (`AP Radio Basic Capabilities`);
        // prefer 0x85 RUID before 0x82 (`AP Radio Identifier`), falling back to `local_mac`.
        let ruid = tlvs
            .find(TLV_AP_RADIO_BASIC_CAPS)
            .filter(|s| s.val.len() >= 6)
            .or_else(|| tlvs.find(TLV_AP_RADIO_ID).filter(|s| s.val.len() >= 6))
            .map(|s| {
                let mut a = [0u8; 6];
                a.copy_from_slice(&s.val[..6]);
                a
            })
            .unwrap_or(self.state.net.local_mac);

        let sidx = self.state.find_node_idx(&src_mac);
        let rf = self.state.wsc_sess.peer_rf_bands;
        let (bands, assumed_single) = if rf == ZMESH_RENEW_2G || rf == ZMESH_RENEW_5G {
            let known = self.state.node_known_rf_bands(widx)
                | self.state.node_known_rf_bands(sidx);
            (rf, !is_zte_peer && known != ZMESH_RENEW_BANDS)
        } else {
            (ZMESH_RENEW_BANDS, false)
        };

        // Attach ZMesh backhaul & radio-cfg WSC extensions when peer advertises capability
        if self.state.gate.wps_gate && peer_has_backhaul {
            self.state.wsc_sess.bh = crate::wire_1905::WscBackhaulExt {
                present: true,
                mode: self.state.backhaul_plan.wsc_bh_mode,
                channel: self.state.bh.channel,
                mesh_id: self.state.bh.mesh_id.clone(),
                key: self.state.bh.mesh_key.clone(),
            };
        }
        if peer_has_radio_cfg {
            let target_al = widx
                .map(|i| self.state.nodes[i].al_mac)
                .unwrap_or(src_mac);
            let mut pol: u8 = 0x01; // VALID
            if self.state.roam_cfg.roam_11k {
                pol |= 0x02;
            }
            if self.state.roam_cfg.roam_11v {
                pol |= 0x04;
            }
            if self.state.effective_11r {
                pol |= 0x08;
            }
            self.state.wsc_sess.rcfg = crate::wire_1905::WscRadioCfgExt {
                present: true,
                policy: pol,
                mdid: self.state.ft_mdid(),
                radios: self
                    .state
                    .node_rcfg
                    .get(&target_al)
                    .cloned()
                    .unwrap_or_default(),
            };
        }

        // Split-band dual-WSC-TLV eligibility for dual-band M1 peers (`zmesh-agent` 6.2.4 / 7.x):
        // Never collapse 5G credentials into 2.4G when `split_band=true` and 2.4G != 5G!
        let eff_bands = if rf == 0 { 0x03 } else { rf };
        let split_m2 = if self.state.intent.split_band
            && (eff_bands & 0x01) != 0
            && (eff_bands & 0x06) != 0
            && (peer_has_per_band || is_zmesh_agent)
        {
            let (s2, p2, a2) = self.state.intent.band_cred(0);
            let (s5, p5, a5) = self.state.intent.band_cred(1);
            if s2 != s5 || p2 != p5 || a2 != a5 {
                let mut in_2g = self.state.intent.clone();
                in_2g.ssid = s2.to_string();
                in_2g.passphrase = p2.to_string();
                in_2g.akm_mask = a2;
                in_2g.split_band = false;

                let mut in_5g = in_2g.clone();
                in_5g.ssid = s5.to_string();
                in_5g.passphrase = p5.to_string();
                in_5g.akm_mask = a5;
                in_5g.split_band = false;

                Some(([in_2g, in_5g], [0x01u8, eff_bands & 0x06]))
            } else {
                None
            }
        } else {
            None
        };

        // Branch 1: Stock ZTE ACD single-band multi-BSS M2 (ONLY when rf is strictly 2.4G 0x01 or 5G 0x02!)
        // Branch 2: Dual-band per-band split M2 (two WSC TLVs: rf=0x01 with 2.4G cred + rf=0x02 with 5G cred)
        // Branch 3: Standard single-TLV WSC M2 (respects single-band 2.4G/5G/5GH or unified MLO/SmartConnect)
        let (sent_ok, mark_all_bands) =
            if self.state.fh_cfg.zte_acd && is_zte_peer && (rf == 0x01 || rf == 0x02) {
                let band_idx = if rf == 0x02 { 1 } else { 0 };
                let intents: Vec<IntentIr> = self.state.fh.band[band_idx]
                    .bss
                    .iter()
                    .map(|b| IntentIr {
                        ssid: b.ssid.clone(),
                        passphrase: b.passphrase.clone(),
                        akm_mask: b.akm_mask,
                        split_band: false,
                        ..Default::default()
                    })
                    .collect();
                let manuf = self.state.wsc_sess.peer_vendor.clone();
                let ok = if let Ok(m2_tlvs) = wsc_build_m2_tlvs(
                    &mut self.state.wsc_sess,
                    &ruid,
                    &intents,
                    rf,
                    Some(&manuf),
                ) {
                    self.state
                        .send_cmdu_frag(src_mac, CMDU_AP_AUTOCFG_WSC, mid, 0, &m2_tlvs)
                        .is_ok()
                } else {
                    false
                };
                (ok, false)
            } else if let Some((intents, rfs)) = split_m2 {
                let ok = if let Ok(m2_cmdu) = wsc_build_m2_multi_cmdu(
                    &mut self.state.wsc_sess,
                    &ruid,
                    &intents,
                    &rfs,
                    mid,
                    None,
                ) {
                    if m2_cmdu.len() <= 1500 {
                        self.state
                            .net
                            .send_l2(src_mac, ZMESH_ETH_P_1905, &m2_cmdu)
                            .is_ok()
                    } else {
                        self.state
                            .send_cmdu_frag(
                                src_mac,
                                CMDU_AP_AUTOCFG_WSC,
                                mid,
                                0,
                                &m2_cmdu[CMDU_HDR_LEN..],
                            )
                            .is_ok()
                    }
                } else {
                    false
                };
                (ok, true)
            } else {
                // Upstream zmeshd_1905_wsc.c:1217 passes NULL opt_ext so standard WSC M2 omits 02:5A:4D.
                let intent = self.state.intent.clone();
                let ok = if let Ok(m2_cmdu) = wsc_build_m2_cmdu(
                    &mut self.state.wsc_sess,
                    &ruid,
                    &intent,
                    mid,
                    None,
                ) {
                    self.state
                        .net
                        .send_l2(src_mac, ZMESH_ETH_P_1905, &m2_cmdu)
                        .is_ok()
                } else {
                    false
                };
                (ok, false)
            };

        if sent_ok {
            self.state.wsc_handshakes += 1;
            let note_bands = if mark_all_bands {
                ZMESH_RENEW_BANDS
            } else {
                bands
            };
            let note_assumed = if mark_all_bands { false } else { assumed_single };
            if let Some(wi) = widx {
                self.state.nodes[wi].encrypted_ready = true;
                self.state.nodes[wi].need_re_pair = false;
                self.state.nodes[wi].tx_status = "synced".to_string();
                if sidx.is_some() && widx != sidx {
                    self.state
                        .renew_note_m2(wi, ZMESH_RENEW_BANDS, false, now_ms);
                } else {
                    self.state
                        .renew_note_m2(wi, note_bands, note_assumed, now_ms);
                }
            }
            if let Some(si) = sidx {
                self.state.nodes[si].encrypted_ready = true;
                self.state.nodes[si].need_re_pair = false;
                self.state.nodes[si].tx_status = "synced".to_string();
                if widx != Some(si) {
                    self.state
                        .renew_note_m2(si, note_bands, note_assumed, now_ms);
                }
            }
        }
        self.state.wsc_sess.clear();
    }

    pub fn dispatch_unicast_steer(
        &mut self,
        src_slot: u8,
        src_band: u8,
        dst_owner_al: [u8; 6],
        req: &RoamReqIr,
        now_ms: u64,
    ) -> Result<(), MeshError> {
        let is_hard = (req.steer_flags & ZMESH_STEER_F_HARD) != 0;
        if src_slot == 0 {
            // Local hostapd BSS_TM_REQ
            let Some(client) = self.state.hapd_clients.iter_mut().find(|c| {
                self.state
                    .local_radios
                    .iter()
                    .any(|r| r.ifname == c.ifname() && r.bssid == req.src_bssid)
            }) else {
                self.state.hapd_needs_reprobe = true;
                return Err(MeshError::NotReady);
            };
            let mut cmd = format!(
                "BSS_TM_REQ {} pref=1 abridged=1 disassoc_imminent={} disassoc_timer={}",
                format_mac(&req.sta_mac),
                u8::from(is_hard),
                req.disassoc_timer
            );
            for nr in &req.cand_nr_hex {
                if let Some(formatted) =
                    ferro_wifi_ctl::hapd_ctrl::format_btm_neighbor_from_nr_hex(nr)
                {
                    cmd.push_str(" neighbor=");
                    cmd.push_str(&formatted);
                }
            }
            match client.request(&cmd) {
                Ok(resp) if resp.trim_start().starts_with("OK") => {}
                Ok(resp) => {
                    return Err(MeshError::Msg(format!(
                        "hostapd BSS_TM_REQ rejected: {}",
                        resp.trim()
                    )));
                }
                Err(_) => {
                    self.state.hapd_needs_reprobe = true;
                    return Err(MeshError::Io);
                }
            }
            self.state.roam.mark_btm_sent(
                req.sta_mac,
                self.state.net.local_mac,
                req.src_bssid,
                dst_owner_al,
                req.dst_bssid,
                is_hard,
                now_ms,
            );
            return Ok(());
        }

        let nidx = (src_slot - 1) as usize;
        if nidx >= self.state.nodes.len() {
            return Err(MeshError::NoEnt);
        }
        let target_al = self.state.nodes[nidx].al_mac;
        let act = ActionIr {
            kind: ActionKind::Steer,
            band: src_band,
            channel: req.dst_channel,
            sta_mac: req.sta_mac,
            src_bssid: req.src_bssid,
            target_bssid: req.dst_bssid,
            disassoc_timer: req.disassoc_timer,
            steer_flags: req.steer_flags,
            cand_nr_hex: req.cand_nr_hex.clone(),
            ..Default::default()
        };
        let mut target_clone = self.state.nodes[nidx].clone();
        let res = self
            .registry
            .exec_action(&mut self.state, &mut target_clone, &act);
        if res.is_ok() {
            self.state.nodes[nidx] = target_clone;
        } else {
            // Fall back to protocol `lower_roam` or standard 1905 Client Steer Req
            let tx = self
                .registry
                .lower_roam(&self.state.nodes[nidx], req)
                .unwrap_or_else(|_| {
                    let mid = self.state.next_mid_val();
                    crate::ir::TxFrame {
                        ethertype: ZMESH_ETH_P_1905,
                        dst_mac: target_al,
                        payload: build_client_steer(mid, req),
                    }
                });
            self.state
                .net
                .send_l2(tx.dst_mac, tx.ethertype, &tx.payload)?;
        }
        self.state.roam.mark_btm_sent(
            req.sta_mac,
            target_al,
            req.src_bssid,
            dst_owner_al,
            req.dst_bssid,
            is_hard,
            now_ms,
        );
        Ok(())
    }

    /// Periodic 500 ms tick: ACK retransmit, protocol ticks, roaming arbitrage, FT reconciliation.
    pub fn on_tick(&mut self, now_ms: u64) {
        // 1. Retransmit pending 1905 ACKs
        let due = self.state.ackq.poll_due(now_ms);
        for (dst, frame) in due {
            let _ = self.state.net.send_l2(dst, ZMESH_ETH_P_1905, &frame);
        }

        // 2. Protocol ticks & local hostapd station/event polling
        let mut nodes_tmp = std::mem::take(&mut self.state.nodes);
        self.registry.dispatch_tick(&mut self.state, &mut nodes_tmp);
        self.state.nodes = nodes_tmp;
        self.state.maintain_local_hapd(now_ms);
        self.state.renew_tick(now_ms);

        // 3. Roaming arbitrage
        let cands = self.state.collect_roam_cand_pool();
        let plans = self.state.roam.arbitrate(
            &cands,
            &self.state.roam_cfg,
            self.state.effective_11r,
            now_ms,
        );
        for p in plans {
            let _ = self.dispatch_unicast_steer(
                p.src_slot,
                p.src_band,
                p.dst_owner_al,
                &p.req,
                now_ms,
            );
        }

        // 4. Reconcile backhaul + periodically query Topology / AP Cap / Chan Pref / Link Metric
        //    for online 1905/ZTE/ZMesh-Ext nodes missing radios, backhaul, or hardware model
        let n_nodes = self.state.nodes.len();
        for i in 0..n_nodes {
            if self.state.nodes[i].online {
                self.state.reconcile_node_backhaul(i, None);
            }
        }
        if self.state.role.is_controller()
            && (self.state.net.l2_active || self.state.net.tx_capture.is_some())
        {
            for i in 0..n_nodes {
                if !self.state.nodes[i].online {
                    continue;
                }
                if !matches!(
                    self.state.nodes[i].proto_id.as_str(),
                    "easymesh" | "zte_oem" | "zmesh_ext"
                ) {
                    continue;
                }
                let nd = &self.state.nodes[i];
                let need_topo = nd.radios.is_empty()
                    || nd.backhaul == BackhaulTier::Unknown
                    || model_specificity_tier(&nd.model) < 3;
                let need_radio_q = nd.radios.is_empty()
                    || nd.radios
                        .iter()
                        .any(|r| r.channel == 0 || r.bw_mhz == 0 || r.txpower == 0);
                let target_al = nd.al_mac;
                if need_topo
                    && (self.state.node_ext[i].last_topo_query_ms == 0
                        || now_ms.saturating_sub(self.state.node_ext[i].last_topo_query_ms)
                            >= 30_000)
                {
                    self.state.node_ext[i].last_topo_query_ms = now_ms.max(1);
                    self.state.send_topo_query(target_al);
                }
                if need_radio_q
                    && self.state.node_ext[i].cap_query_retries < 5
                    && (self.state.node_ext[i].last_cap_query_ms == 0
                        || now_ms.saturating_sub(self.state.node_ext[i].last_cap_query_ms)
                            >= 60_000)
                {
                    self.state.node_ext[i].last_cap_query_ms = now_ms.max(1);
                    self.state.node_ext[i].cap_query_retries =
                        self.state.node_ext[i].cap_query_retries.saturating_add(1);
                    self.state.send_radio_and_link_queries(target_al);
                }
            }
        }

        // 5. Mark stale nodes offline (> 90s silence)
        for nd in &mut self.state.nodes {
            if nd.online && now_ms.saturating_sub(nd.last_seen_ms) > 90_000 {
                nd.online = false;
            }
        }
        self.state.reconcile_ft_state(now_ms);
    }

    /// Handles `SIGHUP` reload: reloads UCI/JSON config, enrolled MAC table, bridge slave list,
    /// datapath bridge port mapping, and resets per-node Renew tracking if the Wi-Fi profile changed.
    pub fn handle_sighup_reload(&mut self, now_ms: u64) {
        let _ = self.state.load_uci_config();
        let cp = self.state.conf_path.clone();
        let _ = self.state.load_json_config(&cp);
        self.state.gate.load_enrolled();
        self.state.net.refresh_slaves();
        self.state.dp.sync_bridge_ports(&self.state.net);
        self.state.renew_profile_loaded();
        self.state.hapd_needs_reprobe = true;
        self.state.reconcile_ft_state(now_ms);
    }

    /// Derives a synthetic locally-administered AL-MAC from an L3 host string when unspecified.
    pub fn synthetic_l3_mac(host: &str) -> [u8; 6] {
        let dig = sha256(host.as_bytes());
        [0x02, 0x5a, 0x4f, dig[0], dig[1], dig[2]]
    }
}

// ============================================================================
// Daemon Entrypoint (`zmeshd`)
// ============================================================================

const USAGE: &str = "\
Usage: zmeshd [options]
  --sock <path>         Unix JSON-RPC socket (default /var/run/zmesh/zmeshd.sock)
  --config <path>       Optional JSON runtime config override
  --root <dir>          Sysroot prefix for /etc/config/zmesh (default /)
  --profile-dir <dir>   JSON device profiles dir (default /usr/share/zmesh/profiles)
  --bridge <ifname>     LAN bridge interface (default br-lan)
  --role <role>         controller | agent | auto
  --ssid <ssid>         Cluster Wi-Fi SSID (default ZMesh)
  --psk <passphrase>    Cluster Wi-Fi WPA2/WPA3 passphrase
  --encryption <mode>   sae-mixed | psk2 | sae | none (default sae-mixed)
  --ubus-user <user>    Default OpenWrt/QWRT ubus username (default root)
  --ubus-pass <pass>    Default OpenWrt/QWRT ubus password
  --udp-port <port>     Optional UDP fallback port (0=disabled, e.g. 19051)
  --force-run           Run even if zmesh.global.enabled=0
  --dump-modules        Print loaded modules & profiles JSON and exit
  -h, --help            Show this help message
";

/// Entrypoint for `zmeshd` multicall applet (`extra_protos` allows Wave 3 vendor hook-in).
pub fn run_zmeshd_with_extra(
    args: &[String],
    register_extras: fn(&mut ProtocolRegistry),
) -> i32 {
    if args.iter().skip(1).any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return 0;
    }

    set_process_name("zmeshd");

    let mut root = PathBuf::from("/");
    let mut explicit_conf: Option<PathBuf> = None;
    let mut dump_only = false;
    let mut force_run = false;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" if i + 1 < args.len() => {
                root = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--config" if i + 1 < args.len() => {
                explicit_conf = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--dump-modules" => {
                dump_only = true;
                i += 1;
            }
            "--force-run" => {
                force_run = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let mut ctrl = MeshController::new(root);
    register_extras(&mut ctrl.registry);

    // Direct UCI load first (zero shell JSON generator)
    let uci_loaded = ctrl.state.load_uci_config();
    if let Some(ref cp) = explicit_conf {
        ctrl.state.conf_path = cp.clone();
        if ctrl.state.load_json_config(cp) {
            ctrl.state.enabled = true;
        }
    } else if !uci_loaded {
        let cp = ctrl.state.conf_path.clone();
        let _ = ctrl.state.load_json_config(&cp);
    }
    ctrl.state.gate.load_enrolled();

    // Apply CLI overrides
    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "--sock" if i + 1 < args.len() => {
                ctrl.state.sock_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--profile-dir" if i + 1 < args.len() => {
                ctrl.state.profile_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bridge" if i + 1 < args.len() => {
                let b = args[i + 1].clone();
                ctrl.state.bridge = b.clone();
                ctrl.state.net.bridge = b.clone();
                ctrl.state.dp.bridge = b;
                i += 2;
            }
            "--role" if i + 1 < args.len() => {
                ctrl.state.role = MeshRole::from_str_lossy(&args[i + 1]);
                i += 2;
            }
            "--ssid" if i + 1 < args.len() => {
                ctrl.state.intent.ssid = args[i + 1].clone();
                i += 2;
            }
            "--psk" if i + 1 < args.len() => {
                ctrl.state.intent.passphrase = args[i + 1].clone();
                i += 2;
            }
            "--encryption" if i + 1 < args.len() => {
                ctrl.state.intent.akm_mask = AkmFlags::from_encryption_str(&args[i + 1]);
                i += 2;
            }
            "--ubus-user" if i + 1 < args.len() => {
                ctrl.state.default_user = args[i + 1].clone();
                i += 2;
            }
            "--ubus-pass" if i + 1 < args.len() => {
                ctrl.state.default_pass = args[i + 1].clone();
                i += 2;
            }
            "--udp-port" if i + 1 < args.len() => {
                ctrl.state.udp_port = args[i + 1].parse().unwrap_or(0);
                ctrl.state.net.udp_port = ctrl.state.udp_port;
                i += 2;
            }
            "--config" | "--root" if i + 1 < args.len() => i += 2,
            "--dump-modules" | "--force-run" => i += 1,
            "--mod-dir" | "--hook-dir" if i + 1 < args.len() => i += 2,
            other => {
                eprintln!("zmeshd: unknown option '{other}'\n{USAGE}");
                return 2;
            }
        }
    }

    let pdir = ctrl.state.profile_dir.clone();
    let _ = ctrl.registry.scan_profile_dir(&pdir);

    if dump_only {
        println!("{}", ctrl.registry.dump_json());
        return 0;
    }

    // ZERO ALWAYS-ON DAEMON INVARIANT: when zmesh.global.enabled=0 or role='agent', exit 0 cleanly (0 RAM)!
    if (!ctrl.state.enabled || !ctrl.state.role.is_controller()) && !force_run {
        return 0;
    }

    ctrl.state.load_cluster_ft_state();
    let boot_now = monotonic_ms();
    ctrl.state.probe_local_hapd();
    ctrl.state.last_hapd_probe_ms = boot_now;
    ctrl.state.poll_local_hapd_stations(boot_now);
    ctrl.state.reconcile_ft_state(boot_now);

    let extra_ets = ctrl.registry.collect_ethertypes();
    let _ = ctrl.state.net.open(&extra_ets);
    let _ = ctrl.state.dp.open(&ctrl.state.net);

    let sock_path = ctrl.state.sock_path.clone();
    let Ok(ipc) = IpcServer::bind(&sock_path) else {
        eprintln!("zmeshd: failed to bind {}", sock_path.display());
        return 1;
    };

    unsafe {
        signal(SIGINT, on_stop_signal as *const () as usize);
        signal(SIGTERM, on_stop_signal as *const () as usize);
        signal(SIGHUP, on_reload_signal as *const () as usize);
        signal(SIGPIPE, SIG_IGN);
    }
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);

    if ctrl.state.role.is_controller() && ctrl.state.profile_is_set() {
        let _ = ctrl
            .state
            .send_autocfg_renew(MCAST_1905_MAC, &[BAND_24G, BAND_5G]);
    }

    let mut last_tick_ms = monotonic_ms();
    let mut last_disc_ms = last_tick_ms;

    while !STOP_FLAG.load(Ordering::Relaxed) {
        if RELOAD_FLAG.swap(false, Ordering::SeqCst) {
            ctrl.handle_sighup_reload(monotonic_ms());
        }

        let mut pfds = Vec::with_capacity(16 + ctrl.state.hapd_clients.len());
        pfds.push(pollfd {
            fd: ipc.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        });
        if ctrl.state.net.l2_fd >= 0 {
            pfds.push(pollfd {
                fd: ctrl.state.net.l2_fd,
                events: POLLIN,
                revents: 0,
            });
        }
        if ctrl.state.net.udp_fd >= 0 {
            pfds.push(pollfd {
                fd: ctrl.state.net.udp_fd,
                events: POLLIN,
                revents: 0,
            });
        }
        if ctrl.state.dp.nl_ev_fd >= 0 {
            pfds.push(pollfd {
                fd: ctrl.state.dp.nl_ev_fd,
                events: POLLIN,
                revents: 0,
            });
        }
        let hapd_pfd_start = pfds.len();
        for hc in &ctrl.state.hapd_clients {
            let fd = hc.as_raw_fd();
            if fd >= 0 {
                pfds.push(pollfd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                });
            }
        }
        let hapd_pfd_end = pfds.len();
        let base_pfd_len = pfds.len();
        let mut timeout_ms = 500i32;
        ctrl.registry.fill_pollfds(&mut pfds, &mut timeout_ms);

        let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as _, timeout_ms.clamp(50, 500)) };
        let now_ms = monotonic_ms();

        if rc < 0 {
            if std::io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }

        if rc > 0 {
            // 1. IPC JSON-RPC connections
            if (pfds[0].revents & POLLIN) != 0 {
                ipc.accept_and_serve(&mut ctrl);
            }
            // 2. L2 raw frames (0x893A / 0x88CC)
            while let Some((src, dst, et, payload)) = ctrl.state.net.recv_l2() {
                let _ = ctrl.process_rx_frame(src, dst, et, &payload);
            }
            // 3. UDP ZM19 fallback frames
            while let Some((src_al, cmdu)) = ctrl.state.net.recv_udp() {
                let dst = ctrl.state.net.local_mac;
                let _ = ctrl.process_rx_frame(src_al, dst, ZMESH_ETH_P_1905, &cmdu);
            }
            // 4. L0 Reactive Netlink FDB jump events
            let local_macs: Vec<[u8; 6]> = ctrl
                .state
                .local_radios
                .iter()
                .map(|r| r.bssid)
                .collect();
            let migrations =
                ctrl.state
                    .dp
                    .pump_netlink(&mut ctrl.state.net, |m| local_macs.contains(m), now_ms);
            for mig in migrations {
                ctrl.state.roam.on_datapath_roam(mig.sta_mac, now_ms);
                ctrl.state.roam_events += 1;
                ctrl.state.last_roam_mac = format_mac(&mig.sta_mac);
                ctrl.state.last_roam_ms = now_ms;
            }
            // 5. Local hostapd control socket unsolicited events
            if hapd_pfd_end > hapd_pfd_start
                && pfds[hapd_pfd_start..hapd_pfd_end]
                    .iter()
                    .any(|p| p.revents != 0)
            {
                ctrl.state.drain_local_hapd_events(now_ms);
                if ctrl.state.hapd_needs_reprobe || ctrl.state.hapd_poll_due {
                    ctrl.state.maintain_local_hapd(now_ms);
                }
            }
            // 6. Protocol custom pollfds
            if pfds.len() > base_pfd_len {
                ctrl.registry
                    .on_pollfds(&mut ctrl.state, &pfds[base_pfd_len..]);
            }
        }

        if now_ms.saturating_sub(last_tick_ms) >= 500 {
            last_tick_ms = now_ms;
            ctrl.on_tick(now_ms);
        }
        if ctrl.state.role.is_controller() && now_ms.saturating_sub(last_disc_ms) >= 30_000 {
            last_disc_ms = now_ms;
            ctrl.state.send_discovery();
        }
    }

    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue24_invariants_never_stack_mesh0_bh_ap_wired_suppresses_and_extra_bss_dedup() {
        // 1. Wired backhaul suppresses mesh0
        let wired = BackhaulCoexPlan::resolve("wired", true, false);
        assert!(!wired.allow_mesh0);
        assert!(!wired.allow_zmesh_bh_ap);
        assert_eq!(wired.wsc_bh_mode, BH_MODE_WIRED);

        // 2. Auto policy with active wired uplink suppresses mesh0
        let auto_wired = BackhaulCoexPlan::resolve("auto", true, false);
        assert!(!auto_wired.allow_mesh0);
        assert!(!auto_wired.allow_zmesh_bh_ap);

        // 3. Wireless/auto without wired uplink: NEVER stack mesh0 + zmesh_bh_ap on 5G!
        let coex_blocked = BackhaulCoexPlan::resolve("wireless", false, true);
        assert!(!(coex_blocked.allow_mesh0 && coex_blocked.allow_zmesh_bh_ap));
        assert!(!coex_blocked.allow_mesh0);
        assert!(coex_blocked.allow_zmesh_bh_ap);

        let mesh0_clean = BackhaulCoexPlan::resolve("wireless", false, false);
        assert!(mesh0_clean.allow_mesh0);
        assert!(!mesh0_clean.allow_zmesh_bh_ap);

        // 4. extra_bss dedup against primary SSID & duplicate extra BSS
        let primary = HostBss {
            ssid: "FerroHome".into(),
            passphrase: "SecretPassword".into(),
            akm_mask: AkmFlags::new(AkmFlags::PSK2_SAE),
            kind: ZMESH_HOST_BSS_PRIMARY,
            hidden: false,
            acl_policy: ZMESH_HOST_ACL_OFF,
        };
        let dup_guest = HostBss {
            ssid: "FerroHome".into(), // duplicates primary!
            kind: ZMESH_HOST_BSS_GUEST,
            ..Default::default()
        };
        let iot = HostBss {
            ssid: "Ferro-IoT".into(),
            kind: ZMESH_HOST_BSS_IOT,
            ..Default::default()
        };
        let dup_iot = HostBss {
            ssid: "Ferro-IoT-2".into(),
            kind: ZMESH_HOST_BSS_IOT, // duplicate kind
            ..Default::default()
        };
        let band = dedup_band_bss(primary, &[Some(&dup_guest), Some(&iot), Some(&dup_iot)]);
        assert_eq!(band.bss.len(), 2);
        assert_eq!(band.bss[0].ssid, "FerroHome");
        assert_eq!(band.bss[1].ssid, "Ferro-IoT");

        // 5. Local MLD alias socket dedup prefers _linkN over parent alias
        let bss = [0x02, 0x5a, 0x4d, 0x11, 0x22, 0x33];
        let mut rads = vec![
            RadioIr { ifname: "zte-mld0".into(), bssid: bss, present: true, ..Default::default() },
            RadioIr { ifname: "zte-mld0_link0".into(), bssid: bss, present: true, ..Default::default() },
        ];
        dedup_local_hapd_radios(&mut rads);
        assert_eq!(rads.len(), 1);
        assert_eq!(rads[0].ifname, "zte-mld0_link0");
    }

    #[test]
    fn disabled_uci_exits_cleanly_zero_daemon_and_fttr0_auto_enroll_works() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-uci-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '0'\n\toption ssid 'Home7'\n\toption fttr_auto_enroll '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n",
        )
        .unwrap();

        // Direct UCI check: enabled=0 -> run_zmeshd exits 0 immediately without binding socket!
        let rc = run_zmeshd_with_extra(
            &[
                "zmeshd".into(),
                "--root".into(),
                dir.display().to_string(),
            ],
            |_| {},
        );
        assert_eq!(rc, 0);

        let mut ctrl = MeshController::new(dir.clone());
        assert!(ctrl.state.load_uci_config());
        assert!(!ctrl.state.enabled);
        assert_eq!(ctrl.state.intent.ssid, "Home7");
        assert!(ctrl.state.fttr_master);
        assert!(ctrl.state.gate.is_trusted_port("fttr0"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn roam_q4_ewma_protects_2g_iot_and_mlo_and_emits_soft_btm_for_weak_dual_band() {
        let mut eng = RoamEngine::default();
        let cfg = RoamConfig::default();
        let al0 = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        let al1 = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x02];
        let bss0 = [0x02, 0x5a, 0x4d, 0x10, 0x00, 0x01];
        let bss1 = [0x02, 0x5a, 0x4d, 0x20, 0x00, 0x01];

        let cands = vec![
            RoamCandBss {
                slot: 0,
                owner_al: al0,
                bssid: bss0,
                mld_addr: [0; 6],
                ssid: "FerroHome".into(),
                proto_id: "local_hapd".into(),
                band: 1,
                channel: 36,
                bw_mhz: 80,
                op_class: 115,
                chan_util_pct: 10,
                backhaul: BackhaulTier::Wired,
                hops: 0,
                is_he: true,
                has_11r: true,
            },
            RoamCandBss {
                slot: 1,
                owner_al: al1,
                bssid: bss1,
                mld_addr: [0; 6],
                ssid: "FerroHome".into(),
                proto_id: "zmesh_ext".into(),
                band: 1,
                channel: 149,
                bw_mhz: 80,
                op_class: 124,
                chan_util_pct: 10,
                backhaul: BackhaulTier::Wired,
                hops: 1,
                is_he: true,
                has_11r: true,
            },
        ];

        // Dual-band STA weakens below -72 dBm after 8s assoc grace -> Soft BTM emitted to al1!
        let sta = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let cli = ClientIr {
            mac: sta,
            bssid: bss0,
            band: "5G".into(),
            signal_dbm: -78,
            tx_mbps: 100,
            rx_mbps: 100,
            conn_type: "wifi".into(),
            source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
            ..Default::default()
        };
        eng.observe_sta(al0, 0, &cli, -78, -72, 1000);
        eng.observe_sta(al0, 0, &cli, -78, -72, 11_000);

        let plans = eng.arbitrate(&cands, &cfg, true, 12_000);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].dst_slot, 1);
        assert_eq!(
            plans[0].decision,
            SteerDecision::SoftBtm { target_bssid: bss1 }
        );
    }

    #[test]
    fn arbitrate_allows_same_mld_2g_to_5g_blocks_5g_to_2g_and_dual_link_mlo() {
        let mut eng = RoamEngine::default();
        let cfg = RoamConfig::default();
        let al0 = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        let ap_mld = [0x02, 0x5a, 0x4d, 0x99, 0x00, 0x01];
        let bss_2g = [0x02, 0x5a, 0x4d, 0x10, 0x00, 0x01];
        let bss_5g = [0x02, 0x5a, 0x4d, 0x10, 0x00, 0x02];

        let cands = vec![
            RoamCandBss {
                slot: 0,
                owner_al: al0,
                bssid: bss_2g,
                mld_addr: ap_mld,
                ssid: "FerroHome".into(),
                proto_id: "local_hapd".into(),
                band: 0,
                channel: 6,
                bw_mhz: 20,
                op_class: 81,
                chan_util_pct: 5,
                backhaul: BackhaulTier::Wired,
                hops: 0,
                is_he: true,
                has_11r: false,
            },
            RoamCandBss {
                slot: 0,
                owner_al: al0,
                bssid: bss_5g,
                mld_addr: ap_mld,
                ssid: "FerroHome".into(),
                proto_id: "local_hapd".into(),
                band: 1,
                channel: 44,
                bw_mhz: 80,
                op_class: 128,
                chan_util_pct: 10,
                backhaul: BackhaulTier::Wired,
                hops: 0,
                is_he: true,
                has_11r: false,
            },
        ];

        // 1. Single-link-2.4G MLO STA (never seen on 5G yet!) -> inferred dual-band -> SoftBtm to 5G
        let mlo_2g = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x01];
        let cli_mlo_2g = ClientIr {
            mac: mlo_2g,
            bssid: bss_2g,
            mld_addr: mlo_2g,
            band: "2.4G".into(),
            phy_mode: "eht".into(),
            signal_dbm: -52,
            btm_capable: true,
            conn_type: "wifi".into(),
            source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
            ..Default::default()
        };
        eng.observe_sta(al0, 0, &cli_mlo_2g, -78, -72, 1_000);
        eng.observe_sta(al0, 0, &cli_mlo_2g, -78, -72, 11_000);
        let plans = eng.arbitrate(&cands, &cfg, false, 11_000);
        assert_eq!(plans.len(), 1);
        assert_eq!(plans[0].req.sta_mac, mlo_2g);
        assert_eq!(
            plans[0].decision,
            SteerDecision::SoftBtm {
                target_bssid: bss_5g
            }
        );

        // 2. Legacy dual-band STA (HE/BTM on 2.4G, never seen on 5G) -> SoftBtm to 5G
        let mut eng2 = RoamEngine::default();
        let leg = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x02];
        let cli_leg = ClientIr {
            mac: leg,
            bssid: bss_2g,
            band: "2.4G".into(),
            phy_mode: "he".into(),
            signal_dbm: -55,
            btm_capable: true,
            conn_type: "wifi".into(),
            source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
            ..Default::default()
        };
        eng2.observe_sta(al0, 0, &cli_leg, -78, -72, 1_000);
        eng2.observe_sta(al0, 0, &cli_leg, -78, -72, 11_000);
        let plans2 = eng2.arbitrate(&cands, &cfg, false, 11_000);
        assert_eq!(plans2.len(), 1);
        assert_eq!(plans2[0].req.sta_mac, leg);
        assert_eq!(
            plans2[0].decision,
            SteerDecision::SoftBtm {
                target_bssid: bss_5g
            }
        );

        // 3. Dual-link MLO STA (present on BOTH link0 and link1) -> NEVER steered
        let mut eng3 = RoamEngine::default();
        let mlo_dual = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x03];
        let cli_dual_2g = ClientIr {
            mac: mlo_dual,
            bssid: bss_2g,
            mld_addr: mlo_dual,
            band: "2.4G".into(),
            phy_mode: "eht".into(),
            signal_dbm: -50,
            btm_capable: true,
            conn_type: "wifi".into(),
            source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
            ..Default::default()
        };
        let cli_dual_5g = ClientIr {
            bssid: bss_5g,
            band: "5G".into(),
            signal_dbm: -54,
            ..cli_dual_2g.clone()
        };
        eng3.observe_sta(al0, 0, &cli_dual_2g, -78, -72, 1_000);
        eng3.observe_sta(al0, 0, &cli_dual_5g, -78, -72, 1_000);
        eng3.observe_sta(al0, 0, &cli_dual_2g, -78, -72, 11_000);
        eng3.observe_sta(al0, 0, &cli_dual_5g, -78, -72, 11_000);
        assert!(eng3.arbitrate(&cands, &cfg, false, 11_000).is_empty());

        // 4. Weak 5G STA on link1 -> NEVER steered down to same-MLD link0 (2.4G)
        let mut eng4 = RoamEngine::default();
        let weak_5g = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x04];
        let cli_weak_5g = ClientIr {
            mac: weak_5g,
            bssid: bss_5g,
            band: "5G".into(),
            phy_mode: "he".into(),
            signal_dbm: -78,
            btm_capable: true,
            conn_type: "wifi".into(),
            source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
            ..Default::default()
        };
        eng4.observe_sta(al0, 0, &cli_weak_5g, -78, -72, 1_000);
        eng4.observe_sta(al0, 0, &cli_weak_5g, -78, -72, 11_000);
        assert!(eng4.arbitrate(&cands, &cfg, false, 11_000).is_empty());

        // 5. Pure 11n non-BTM 2.4G IoT -> NEVER steered to 5G
        let mut eng5 = RoamEngine::default();
        let iot = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x05];
        let cli_iot = ClientIr {
            mac: iot,
            bssid: bss_2g,
            band: "2.4G".into(),
            phy_mode: "ht".into(),
            signal_dbm: -48,
            btm_capable: false,
            conn_type: "wifi".into(),
            source_bit: ZMESH_CLI_SRC_LOCAL_HAPD,
            ..Default::default()
        };
        eng5.observe_sta(al0, 0, &cli_iot, -78, -72, 1_000);
        eng5.observe_sta(al0, 0, &cli_iot, -78, -72, 11_000);
        assert!(eng5.arbitrate(&cands, &cfg, false, 11_000).is_empty());
    }

    #[test]
    fn local_hapd_probe_mld_addr_station_ingestion_and_reload_reprobe() {
        use std::os::unix::net::UnixDatagram;
        use std::sync::{Arc, Mutex};
        use std::thread;
        use std::time::Duration;

        // 1. Unit-verify all three MLD address keys (`mld_addr[0]`, `mld_addr`, `mld_address`)
        //    plus `ext_capab` BTM bit parsing.
        let expected_mld = [0x02, 0x5a, 0x4d, 0x99, 0x00, 0x01];
        for key in ["mld_addr[0]", "mld_addr", "mld_address"] {
            let mut st = BTreeMap::new();
            st.insert("bssid[0]".into(), "02:5a:4d:10:00:01".into());
            st.insert(key.into(), "02:5a:4d:99:00:01".into());
            st.insert("channel".into(), "6".into());
            st.insert("freq".into(), "2437".into());
            st.insert("ssid[0]".into(), "FerroHome".into());
            st.insert("state".into(), "ENABLED".into());
            let rad = parse_hapd_status_radio("zte-mld0_link0", &st).expect("parse radio");
            assert_eq!(rad.mld_addr, expected_mld, "key={key}");
            assert_eq!(rad.band, 0);
            assert!(!rad.disabled);
        }
        assert!(parse_ext_capab_btm("04000802000000400040"));
        assert!(parse_ext_capab_btm("04 00 08 02"));
        assert!(!parse_ext_capab_btm("04000002"));
        assert!(!parse_ext_capab_btm("0400"));

        // 2. End-to-end mock hostapd UnixDatagram sockets for link0 (2.4G) and link1 (5G)
        let base = std::env::temp_dir().join(format!(
            "ferro-mesh-hapd-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let hapd_dir = base.join("hostapd");
        let run_dir = base.join("run");
        fs::create_dir_all(&hapd_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let btm_cmds: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let spawn_mock_hapd = |sock_path: PathBuf,
                               status_reply: String,
                               stas: Vec<(String, String)>,
                               stop: Arc<AtomicBool>,
                               btm_cmds: Arc<Mutex<Vec<String>>>,
                               send_event_on_btm: bool| {
            let sock = UnixDatagram::bind(&sock_path).unwrap();
            sock.set_read_timeout(Some(Duration::from_millis(25)))
                .unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop.load(Ordering::Relaxed) {
                    let Ok((n, peer)) = sock.recv_from(&mut buf) else {
                        continue;
                    };
                    let Some(peer_path) = peer.as_pathname() else {
                        continue;
                    };
                    let cmd = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                    if cmd == "STATUS" {
                        let _ = sock.send_to(status_reply.as_bytes(), peer_path);
                    } else if cmd == "ATTACH" || cmd == "DETACH" {
                        let _ = sock.send_to(b"OK\n", peer_path);
                    } else if cmd == "STA-FIRST" {
                        let reply = stas.first().map(|(_, body)| body.as_str()).unwrap_or("");
                        let _ = sock.send_to(reply.as_bytes(), peer_path);
                    } else if let Some(prev) = cmd.strip_prefix("STA-NEXT ") {
                        let pos = stas.iter().position(|(m, _)| m == prev);
                        let reply = pos
                            .and_then(|i| stas.get(i + 1))
                            .map(|(_, body)| body.as_str())
                            .unwrap_or("");
                        let _ = sock.send_to(reply.as_bytes(), peer_path);
                    } else if cmd.starts_with("BSS_TM_REQ ") {
                        btm_cmds.lock().unwrap().push(cmd.to_string());
                        let _ = sock.send_to(b"OK\n", peer_path);
                        if send_event_on_btm {
                            let _ = sock.send_to(
                                b"<3>BSS-TM-RESP a6:b0:4d:f6:ae:10 status_code=0 target_bssid=02:5a:4d:10:00:02",
                                peer_path,
                            );
                        }
                    } else {
                        let _ = sock.send_to(b"UNKNOWN COMMAND\n", peer_path);
                    }
                }
            })
        };

        let link0_stas = vec![
            (
                "a6:b0:4d:f6:ae:10".to_string(),
                concat!(
                    "a6:b0:4d:f6:ae:10\n",
                    "flags=[AUTH][ASSOC][AUTHORIZED][WMM][HT][HE][EHT]\n",
                    "signal=-52\n",
                    "tx_rate_info=2868 mcs 11 eht\n",
                    "rx_rate_info=2400 mcs 11 he\n",
                    "connected_time=65\n",
                    "ext_capab=04000802000000400040\n",
                    "mld_addr=a6:b0:4d:f6:ae:10\n",
                )
                .to_string(),
            ),
            (
                "12:34:56:78:9a:20".to_string(),
                concat!(
                    "12:34:56:78:9a:20\n",
                    "flags=[AUTH][ASSOC][AUTHORIZED][WMM][HT]\n",
                    "vht_caps_info=0x339179b2\n",
                    "signal=-56\n",
                    "connected_time=80\n",
                    "ext_capab=04000802\n",
                )
                .to_string(),
            ),
            (
                "30:40:50:60:70:40".to_string(),
                concat!(
                    "30:40:50:60:70:40\n",
                    "flags=[AUTH][ASSOC][AUTHORIZED][WMM][HT]\n",
                    "signal=-48\n",
                    "connected_time=200\n",
                    "ext_capab=00000000\n",
                )
                .to_string(),
            ),
        ];

        let t0 = spawn_mock_hapd(
            hapd_dir.join("zte-mld0_link0"),
            concat!(
                "state=ENABLED\n",
                "bssid[0]=02:5a:4d:10:00:01\n",
                "mld_addr[0]=02:5a:4d:99:00:01\n",
                "ssid[0]=FerroHome\n",
                "freq=2437\n",
                "channel=6\n",
            )
            .to_string(),
            link0_stas,
            stop.clone(),
            btm_cmds.clone(),
            true,
        );

        let mut ctrl = MeshController::new(base.clone());
        ctrl.state.run_dir = run_dir.display().to_string();
        ctrl.state.hapd_dir = hapd_dir.clone();
        ctrl.state.net.local_mac = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        ctrl.state.intent.ssid = "FerroHome".into();

        // Initial probe sees ONLY link0 (simulating link1 still starting / DFS CAC)
        ctrl.state.probe_local_hapd();
        assert_eq!(ctrl.state.local_radios.len(), 1);
        assert_eq!(ctrl.state.local_radios[0].mld_addr, expected_mld);

        // Poll stations on link0 at t=1_000: ingests all 3 STAs and infers capabilities
        ctrl.state.poll_local_hapd_stations(1_000);
        assert_eq!(ctrl.state.local_clients.len(), 3);
        let mlo_mac = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x10];
        let vht_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0x20];
        let iot_mac = [0x30, 0x40, 0x50, 0x60, 0x70, 0x40];

        let st_mlo = ctrl.state.roam.find_sta(&mlo_mac).expect("mlo tracked");
        assert_ne!(st_mlo.cap_flags & STA_CAP_DUAL_BAND, 0);
        assert_ne!(st_mlo.cap_flags & STA_CAP_BTM, 0);
        assert!(!st_mlo.is_mlo_active);

        let st_vht = ctrl.state.roam.find_sta(&vht_mac).expect("vht tracked");
        assert_ne!(st_vht.cap_flags & STA_CAP_DUAL_BAND, 0);
        assert_ne!(st_vht.cap_flags & STA_CAP_BTM, 0);

        let st_iot = ctrl.state.roam.find_sta(&iot_mac).expect("iot tracked");
        assert_eq!(st_iot.cap_flags & STA_CAP_DUAL_BAND, 0);
        assert_eq!(st_iot.cap_flags & STA_CAP_BTM, 0);

        // Now bring up link1 (5G, same MLD via `mld_addr=`) — simulate hostapd reload / link count change!
        let t1 = spawn_mock_hapd(
            hapd_dir.join("zte-mld0_link1"),
            concat!(
                "state=ENABLED\n",
                "bssid[0]=02:5a:4d:10:00:02\n",
                "mld_addr=02:5a:4d:99:00:01\n",
                "ssid[0]=FerroHome\n",
                "freq=5220\n",
                "channel=44\n",
            )
            .to_string(),
            Vec::new(),
            stop.clone(),
            btm_cmds.clone(),
            false,
        );

        // Advance past 10s periodic re-probe + 8s assoc grace:
        // on_tick() detects link count change (1 -> 2), re-probes link1, polls stations,
        // and arbitrates same-MLD 2.4G -> 5G Soft BTM!
        ctrl.on_tick(12_000);
        assert_eq!(ctrl.state.local_radios.len(), 2);
        assert_eq!(ctrl.state.local_radios[1].mld_addr, expected_mld);

        let cmds = btm_cmds.lock().unwrap().clone();
        assert!(
            !cmds.is_empty(),
            "expected BSS_TM_REQ dispatched over local hostapd socket"
        );
        assert!(cmds[0].starts_with("BSS_TM_REQ "));
        assert!(cmds[0].contains("disassoc_imminent=0"));
        assert!(
            cmds[0].contains("neighbor=02:5a:4d:10:00:02,0x"),
            "BSS_TM_REQ neighbor must be comma-formatted, got: {}",
            cmds[0]
        );
        assert!(!cmds.iter().any(|c| c.contains("30:40:50:60:70:40")));

        // Drain the unsolicited `<3>BSS-TM-RESP ... status_code=0` event sent by mock link0!
        ctrl.state.drain_local_hapd_events(12_100);
        assert_eq!(ctrl.state.roam.btm_accepted, 1);

        // DFS-CAC-COMPLETED event marks hapd_needs_reprobe
        ctrl.state
            .handle_hapd_event("<3>DFS-CAC-COMPLETED freq=5260", None, 12_200);
        assert!(ctrl.state.hapd_needs_reprobe);

        // Verify reconcile_ft_state marks ft_sync_pending on effective_11r/mdid transitions
        ctrl.state.ft_sync_pending = false;
        ctrl.state.roam_cfg.mobility_domain = 0x5b6c;
        ctrl.state.reconcile_ft_state(12_300);
        assert!(ctrl.state.ft_sync_pending);
        assert_eq!(ctrl.state.last_reconciled_mdid, 0x5b6c);
        ctrl.state.ft_sync_pending = false;
        ctrl.state.reconcile_ft_state(12_400);
        assert!(!ctrl.state.ft_sync_pending);

        stop.store(true, Ordering::Relaxed);
        t0.join().unwrap();
        t1.join().unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dispatch_unicast_steer_rejects_hostapd_fail_without_marking_btm_sent() {
        use std::os::unix::net::UnixDatagram;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;

        let base = std::env::temp_dir().join(format!(
            "ferro-mesh-btm-fail-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let hapd_dir = base.join("hapd");
        let run_dir = base.join("run");
        fs::create_dir_all(&hapd_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        let srv_path = hapd_dir.join("phy0-ap0");
        let srv = UnixDatagram::bind(&srv_path).unwrap();
        srv.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop2.load(Ordering::Relaxed) {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else { continue };
                let Some(pp) = peer.as_pathname() else { continue };
                let cmd = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                if cmd == "STATUS" {
                    let _ = srv.send_to(b"state=ENABLED\nbssid[0]=02:5a:4d:10:00:01\nfreq=2437\n", pp);
                } else if cmd == "ATTACH" {
                    let _ = srv.send_to(b"OK\n", pp);
                } else if cmd.starts_with("BSS_TM_REQ ") {
                    assert!(cmd.contains("neighbor=02:5a:4d:10:00:02,0x"));
                    let _ = srv.send_to(b"FAIL\n", pp);
                }
            }
        });

        let mut ctrl = MeshController::new(base.clone());
        ctrl.state.run_dir = run_dir.display().to_string();
        ctrl.state.hapd_dir = hapd_dir.clone();
        ctrl.state.probe_local_hapd();
        assert_eq!(ctrl.state.hapd_clients.len(), 1);

        let res = ctrl.dispatch_unicast_steer(
            0,
            0,
            [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01],
            &RoamReqIr {
                sta_mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                src_bssid: [0x02, 0x5a, 0x4d, 0x10, 0x00, 0x01],
                dst_bssid: [0x02, 0x5a, 0x4d, 0x10, 0x00, 0x02],
                dst_channel: 36,
                dst_op_class: 115,
                disassoc_timer: 0,
                steer_flags: ZMESH_STEER_F_SOFT,
                wildcard_target: false,
                cand_nr_hex: vec!["025a4d10000200000000732407".into()],
                ifname: String::new(),
            },
            1_000,
        );
        assert!(res.is_err(), "FAIL response must return Err");
        assert_eq!(ctrl.state.roam.soft_btm_sent, 0);

        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn reconcile_ft_state_tracks_child_exit_and_retries_with_backoff() {
        use std::os::unix::fs::PermissionsExt;

        let base = std::env::temp_dir().join(format!(
            "ferro-mesh-ft-reap-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("var/run/zte-wifi7")).unwrap();

        let script = base.join("mock_sync.sh");
        let mode_file = base.join("mode");
        fs::write(&mode_file, "fail").unwrap();
        fs::write(
            &script,
            format!(
                "#!/bin/sh\nmode=$(cat \"{}\")\ncase \"$mode\" in\n  fail) exit 1 ;;\n  defer) touch \"{}\"; exit 0 ;;\n  ok) rm -f \"{}\"; exit 0 ;;\n  *) exit 2 ;;\nesac\n",
                mode_file.display(),
                base.join("var/run/zte-wifi7/zmesh-sync.pending").display(),
                base.join("var/run/zte-wifi7/zmesh-sync.pending").display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();

        let mut ctrl = MeshController::new(base.clone());
        ctrl.state.ft_sync_cmd = Some(script.clone());
        ctrl.state.roam_cfg.roam_11r_mode = Roam11rMode::On;

        // 1. Transition triggers spawn; ft_sync_pending stays TRUE on spawn!
        ctrl.state.reconcile_ft_state(10_000);
        assert_eq!(ctrl.state.ft_sync_spawns, 1);
        assert!(ctrl.state.ft_sync_pending, "pending must NOT be cleared on spawn");

        // Wait for child #1 (`exit 1`) to finish, then reap at t=11_000 -> keeps pending + backoff 2s (until 13_000)
        ctrl.state.ft_sync_child.as_mut().unwrap().wait().unwrap();
        ctrl.state.reconcile_ft_state(11_000);
        assert!(ctrl.state.ft_sync_child.is_none());
        assert!(ctrl.state.ft_sync_pending, "non-zero exit must keep ft_sync_pending=true");
        assert_eq!(ctrl.state.ft_sync_fail_streak, 1);

        // Before backoff expires (t=12_500 < 13_000): must NOT respawn
        ctrl.state.reconcile_ft_state(12_500);
        assert_eq!(ctrl.state.ft_sync_spawns, 1);

        // 2. After backoff expires (t=13_000): respawns with deferred lock exit (exit 0 + pending sentinel)
        fs::write(&mode_file, "defer").unwrap();
        ctrl.state.reconcile_ft_state(13_000);
        assert_eq!(ctrl.state.ft_sync_spawns, 2);
        ctrl.state.ft_sync_child.as_mut().unwrap().wait().unwrap();
        ctrl.state.reconcile_ft_state(13_500);
        assert!(ctrl.state.ft_sync_pending, "deferred lock exit must keep ft_sync_pending=true");
        assert_eq!(ctrl.state.ft_sync_fail_streak, 2);
        // Streak 2 backoff = 4000 ms (until 17_500)
        ctrl.state.reconcile_ft_state(16_000);
        assert_eq!(ctrl.state.ft_sync_spawns, 2);

        // 3. Clean exit 0 (no pending sentinel) clears ft_sync_pending and resets streak
        fs::write(&mode_file, "ok").unwrap();
        ctrl.state.reconcile_ft_state(17_500);
        assert_eq!(ctrl.state.ft_sync_spawns, 3);
        assert!(ctrl.state.ft_sync_pending, "must wait for reap before clearing pending");
        ctrl.state.ft_sync_child.as_mut().unwrap().wait().unwrap();
        ctrl.state.reconcile_ft_state(18_000);
        assert!(!ctrl.state.ft_sync_pending, "exit 0 reap must clear ft_sync_pending");
        assert_eq!(ctrl.state.ft_sync_fail_streak, 0);

        // 4. Transition during inflight child keeps pending true even when old child exits 0
        ctrl.state.roam_cfg.mobility_domain = 0x1122;
        ctrl.state.reconcile_ft_state(20_000);
        assert_eq!(ctrl.state.ft_sync_spawns, 4);
        ctrl.state.ft_sync_child.as_mut().unwrap().wait().unwrap();
        ctrl.state.roam_cfg.mobility_domain = 0x3344;
        ctrl.state.reconcile_ft_state(20_500);
        assert!(ctrl.state.ft_sync_pending, "concurrent transition must stay pending after old child exits 0");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zte_easymesh_r1_m1_0x85_ruid_profile_gate_dev_iden_ext_and_per_band_renew() {
        use crate::crypto::{dh1536_pubkey, rng_fill};
        use crate::wire_1905::{
            cmdu_parse, wsc_build_m1_cmdu, wsc_parse_m2_tlv, CmduWriter, FLAG_LAST_FRAG,
            TLV_AP_RADIO_BASIC_CAPS, TLV_AP_RADIO_ID, TLV_SUPPORTED_FREQ_BAND,
            TLV_VENDOR_SPECIFIC, TLV_WSC, WSC_ATTR_AUTH_TYPE_FLAGS, WSC_ATTR_ENCR_TYPE_FLAGS,
            WSC_ATTR_ENROLLEE_NONCE, WSC_ATTR_MAC_ADDR, WSC_ATTR_MANUFACTURER,
            WSC_ATTR_MODEL_NAME, WSC_ATTR_MSG_TYPE, WSC_ATTR_PUBLIC_KEY, WSC_ATTR_RF_BANDS,
            WSC_ATTR_SERIAL_NUMBER, WSC_ATTR_UUID_E, WSC_ATTR_VENDOR_EXT, WSC_ATTR_VERSION,
            ZMESH_EXT_OUI, ZTE_OUI,
        };

        fn build_stock_zte_r1_m1(
            sess: &mut WscSession,
            al_mac: &[u8; 6],
            ruid: &[u8; 6],
            rf_band: u8,
            mid: u16,
        ) -> Vec<u8> {
            // Re-seed crypto state via standard helper, then emit EasyMesh-R1 0x85 TLV (no 0x82) + ZTE metadata
            let _ = wsc_build_m1_cmdu(sess, al_mac, ruid, mid, None).unwrap();
            sess.clear();
            sess.enrollee_mac = *al_mac;
            rng_fill(&mut sess.dh_priv);
            rng_fill(&mut sess.nonce_e);
            sess.dh_pub = dh1536_pubkey(&sess.dh_priv).unwrap();

            let mut uuid_e = [0x5au8; 16];
            uuid_e[10..16].copy_from_slice(al_mac);

            let mut m1 = Vec::with_capacity(384);
            let put_attr = |b: &mut Vec<u8>, attr: u16, val: &[u8]| {
                b.extend_from_slice(&attr.to_be_bytes());
                b.extend_from_slice(&(val.len() as u16).to_be_bytes());
                b.extend_from_slice(val);
            };
            put_attr(&mut m1, WSC_ATTR_VERSION, &[0x10]);
            put_attr(&mut m1, WSC_ATTR_MSG_TYPE, &[0x04]);
            put_attr(&mut m1, WSC_ATTR_UUID_E, &uuid_e);
            put_attr(&mut m1, WSC_ATTR_MAC_ADDR, al_mac);
            put_attr(&mut m1, WSC_ATTR_ENROLLEE_NONCE, &sess.nonce_e);
            put_attr(&mut m1, WSC_ATTR_PUBLIC_KEY, &sess.dh_pub);
            // EasyMesh-R1 AuthTypeFlags without SAE bit (0x0023)
            put_attr(&mut m1, WSC_ATTR_AUTH_TYPE_FLAGS, &0x0023u16.to_be_bytes());
            put_attr(&mut m1, WSC_ATTR_ENCR_TYPE_FLAGS, &0x0009u16.to_be_bytes());
            put_attr(&mut m1, WSC_ATTR_MANUFACTURER, b"ZTE");
            put_attr(&mut m1, WSC_ATTR_MODEL_NAME, b"ZXHN G1611");
            put_attr(&mut m1, WSC_ATTR_SERIAL_NUMBER, b"ZTEGD7124363");
            put_attr(&mut m1, WSC_ATTR_RF_BANDS, &[rf_band]);
            put_attr(&mut m1, WSC_ATTR_VENDOR_EXT, &[0x00, 0x37, 0x2a, 0x00, 0x01, 0x20]);

            sess.m1_raw = m1.clone();
            sess.last_msg_raw = m1.clone();
            sess.active = true;

            let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_WSC, mid, FLAG_LAST_FRAG);
            // Multi-AP R1 WSC M1 carries TLV 0x85 (`AP Radio Basic Capabilities`), NOT TLV 0x82
            let mut rbc = [0u8; 7];
            rbc[..6].copy_from_slice(ruid);
            rbc[6] = 1;
            w.put_tlv(TLV_AP_RADIO_BASIC_CAPS, &rbc).unwrap();
            w.put_tlv(TLV_WSC, &m1).unwrap();
            w.put_vendor_tlv(&ZTE_OUI, &[0x02, 0x00, 0x09]).unwrap();
            w.finish()
        }

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-zte-r1-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut ctrl = MeshController::new(dir.clone());
        ctrl.state.net.local_mac = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        ctrl.state.net.tx_capture = Some(Vec::new());
        ctrl.state.gate.wps_gate = false;
        ctrl.state.fh_cfg.local_model = "G100S".to_string();

        let agent_al = [0x74, 0x97, 0x81, 0x10, 0x20, 0x30];
        let ruid_2g = [0x74, 0x97, 0x81, 0x10, 0x20, 0x31];
        let ruid_5g = [0x74, 0x97, 0x81, 0x10, 0x20, 0x32];

        // 1. Default open `"ZMesh"` profile MUST reject sending M2 (`#510` gate)
        let mut enrollee_2g = WscSession::default();
        let m1_2g = build_stock_zte_r1_m1(&mut enrollee_2g, &agent_al, &ruid_2g, 0x01, 1);
        ctrl.process_rx_frame(agent_al, ctrl.state.net.local_mac, ZMESH_ETH_P_1905, &m1_2g)
            .unwrap();
        assert!(ctrl.state.net.tx_capture.as_ref().unwrap().is_empty());
        assert_eq!(ctrl.state.wsc_handshakes, 0);
        let idx = ctrl.state.find_node_idx(&agent_al).expect("node recorded on M1");
        assert_eq!(ctrl.state.nodes[idx].proto_id, "zte_oem");

        // 2. Configure live Wi-Fi profile; check Autoconfig Search -> 00:19:C6 DevIdenExt Resp + Discovery
        ctrl.state.intent.ssid = "FerroMLO-7".into();
        ctrl.state.intent.passphrase = "SecretMesh2026!".into();
        ctrl.state.intent.akm_mask = AkmFlags::new(AkmFlags::PSK2_SAE);
        ctrl.state.renew_profile_loaded();

        let mut sw = CmduWriter::new(CMDU_AP_AUTOCFG_SEARCH, 2, FLAG_LAST_FRAG);
        sw.put_tlv(crate::wire_1905::TLV_AL_MAC, &agent_al).unwrap();
        sw.put_tlv(TLV_AUTOCFG_FREQ_BAND, &[BAND_5G]).unwrap();
        sw.put_vendor_tlv(&ZTE_OUI, &[0x02, 0x00, 0x09]).unwrap();
        ctrl.process_rx_frame(agent_al, MCAST_1905_MAC, ZMESH_ETH_P_1905, &sw.finish())
            .unwrap();
        ctrl.state.send_discovery();
        {
            let cap = ctrl.state.net.tx_capture.as_mut().unwrap();
            assert_eq!(cap.len(), 2);
            for (i, label) in [(0, "AutoconfigResp"), (1, "Discovery")] {
                let (_, tlvs) = cmdu_parse(&cap[i].2).unwrap();
                let vendors: Vec<_> = tlvs
                    .items
                    .iter()
                    .filter(|t| t.ty == TLV_VENDOR_SPECIFIC)
                    .collect();
                assert_eq!(vendors.len(), 2, "{label}");
                assert_eq!(&vendors[0].val[..3], &ZTE_OUI, "{label}");
                assert_eq!(&vendors[1].val[..3], &ZMESH_EXT_OUI, "{label}");
            }
            cap.clear();
        }

        // 3. 2.4G M1 with 0x85 RUID -> Controller echoes ruid_2g in 0x82 and omits 02:5A:4D from M2
        let m1_2g_ok = build_stock_zte_r1_m1(&mut enrollee_2g, &agent_al, &ruid_2g, 0x01, 3);
        ctrl.process_rx_frame(agent_al, ctrl.state.net.local_mac, ZMESH_ETH_P_1905, &m1_2g_ok)
            .unwrap();
        {
            let cap = ctrl.state.net.tx_capture.as_mut().unwrap();
            assert_eq!(cap.len(), 1);
            let (hdr, m2_tlvs) = cmdu_parse(&cap[0].2).unwrap();
            assert_eq!(hdr.msg_type, CMDU_AP_AUTOCFG_WSC);
            assert_eq!(m2_tlvs.find(TLV_AP_RADIO_ID).unwrap().val, &ruid_2g);
            assert!(
                m2_tlvs.find_vendor(&ZMESH_EXT_OUI).is_none(),
                "standard M2 must omit private 02:5A:4D TLV"
            );
            let got = wsc_parse_m2_tlv(&mut enrollee_2g, m2_tlvs.find(TLV_WSC).unwrap().val).unwrap();
            assert_eq!(got.ssid, "FerroMLO-7");
            assert_eq!(got.passphrase, "SecretMesh2026!");
            // EasyMesh-R1 peer without SAE flag automatically downgrades to PSK2
            assert_eq!(got.akm_mask, AkmFlags::new(AkmFlags::PSK2));
            cap.clear();
        }
        assert_eq!(ctrl.state.node_ext[idx].renew_bands, ZMESH_RENEW_2G);
        assert!(!ctrl.state.node_ext[idx].renew_assumed_all);

        // 4. Advance past wait window -> renew_tick emits unicast Renew ONLY for missing 5G band
        let base_ms = ctrl.state.node_ext[idx].renew_next_ms;
        ctrl.state.nodes[idx].last_seen_ms = base_ms;
        ctrl.state.renew_tick(base_ms + 1);
        {
            let cap = ctrl.state.net.tx_capture.as_mut().unwrap();
            assert_eq!(cap.len(), 1);
            assert_eq!(cap[0].0, agent_al);
            let (hdr, rtlvs) = cmdu_parse(&cap[0].2).unwrap();
            assert_eq!(hdr.msg_type, crate::wire_1905::CMDU_AP_AUTOCFG_RENEW);
            assert_eq!(rtlvs.find(TLV_SUPPORTED_FREQ_BAND).unwrap().val, &[BAND_5G]);
            cap.clear();
        }

        // 5. 5G M1 arrives with ruid_5g in 0x85 -> both bands complete, renew_tick stays quiet
        let mut enrollee_5g = WscSession::default();
        let m1_5g = build_stock_zte_r1_m1(&mut enrollee_5g, &agent_al, &ruid_5g, 0x02, 4);
        ctrl.process_rx_frame(agent_al, ctrl.state.net.local_mac, ZMESH_ETH_P_1905, &m1_5g)
            .unwrap();
        {
            let cap = ctrl.state.net.tx_capture.as_mut().unwrap();
            assert_eq!(cap.len(), 1);
            let (_, m2_tlvs) = cmdu_parse(&cap[0].2).unwrap();
            assert_eq!(m2_tlvs.find(TLV_AP_RADIO_ID).unwrap().val, &ruid_5g);
            cap.clear();
        }
        assert_eq!(ctrl.state.node_ext[idx].renew_bands, ZMESH_RENEW_BANDS);
        let far_ms = base_ms + 400_000;
        ctrl.state.nodes[idx].last_seen_ms = far_ms;
        ctrl.state.renew_tick(far_ms);
        assert!(ctrl.state.net.tx_capture.as_ref().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sighup_reload_refreshes_enrolled_and_bridge_ports_and_resets_changed_profile() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-sighup-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/zmesh")).unwrap();
        fs::write(
            dir.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption ssid 'InitHome'\n\toption passphrase 'Password1111'\n",
        )
        .unwrap();

        let mut ctrl = MeshController::new(dir.clone());
        assert!(ctrl.state.load_uci_config());
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let idx = ctrl.state.upsert_node(mac, "zte_oem").unwrap();
        ctrl.state.node_ext[idx].renew_bands = ZMESH_RENEW_BANDS;
        ctrl.state.node_ext[idx].renew_tries = 2;

        // Externally update enrolled list and Wi-Fi SSID before SIGHUP reload
        fs::write(dir.join("etc/zmesh/enrolled"), "02:11:22:33:44:55\n").unwrap();
        fs::write(
            dir.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption ssid 'RenamedHome'\n\toption passphrase 'Password1111'\n",
        )
        .unwrap();
        ctrl.handle_sighup_reload(10_000);

        assert!(ctrl.state.gate.is_enrolled_or_alias(&mac));
        assert_eq!(ctrl.state.intent.ssid, "RenamedHome");
        assert_eq!(ctrl.state.node_ext[idx].renew_bands, 0);
        assert_eq!(ctrl.state.node_ext[idx].renew_tries, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn p1a_p1b_wsc_distinct_enrollee_mac_and_virtual_al_mac_fttr0_fallback() {
        use crate::crypto::{dh1536_pubkey, rng_fill};
        use crate::wire_1905::{
            wsc_build_m1_cmdu, CmduWriter, FLAG_LAST_FRAG, TLV_AL_MAC, TLV_AP_RADIO_BASIC_CAPS,
            TLV_WSC, WSC_ATTR_AUTH_TYPE_FLAGS, WSC_ATTR_ENCR_TYPE_FLAGS, WSC_ATTR_ENROLLEE_NONCE,
            WSC_ATTR_MAC_ADDR, WSC_ATTR_MANUFACTURER, WSC_ATTR_MSG_TYPE, WSC_ATTR_PUBLIC_KEY,
            WSC_ATTR_RF_BANDS, WSC_ATTR_UUID_E, WSC_ATTR_VENDOR_EXT, WSC_ATTR_VERSION, ZTE_OUI,
        };

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-p1ab-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let mut ctrl = MeshController::new(dir.clone());
        ctrl.state.net.local_mac = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        ctrl.state.net.tx_capture = Some(Vec::new());
        ctrl.state.intent.ssid = "FerroP1AB".into();
        ctrl.state.intent.passphrase = "SecretPassP1AB".into();
        ctrl.state.intent.akm_mask = AkmFlags::new(AkmFlags::PSK2);
        ctrl.state.renew_profile_loaded();

        // 1. P1-B: Agent advertises a virtual AL_MAC != outer Ethernet src_mac before any M1 enrollment.
        //    Only outer `l2_src` is present in FDB on trusted port `fttr0` while wps_gate=true.
        ctrl.state.gate.wps_gate = true;
        ctrl.state.gate.set_trusted_ports(vec!["fttr0".to_string()]);
        let l2_src = [0x74, 0x97, 0x81, 0xaa, 0xbb, 0x10];
        let virtual_al = [0x74, 0x97, 0x81, 0xaa, 0xbb, 0x11];
        ctrl.state.dp.record_sta_port(l2_src, 9, "fttr0", 1_000);

        let mut tw = CmduWriter::new(CMDU_TOPO_RESPONSE, 5, FLAG_LAST_FRAG);
        tw.put_tlv(TLV_AL_MAC, &virtual_al).unwrap();
        tw.put_vendor_tlv(&ZTE_OUI, &[0x02, 0x00, 0x09]).unwrap();
        ctrl.process_rx_frame(l2_src, ctrl.state.net.local_mac, ZMESH_ETH_P_1905, &tw.finish())
            .unwrap();

        let vidx = ctrl.state.find_node_idx(&virtual_al).unwrap();
        assert_eq!(ctrl.state.node_ext[vidx].last_l2_src, l2_src);
        assert!(
            ctrl.state.peer_admitted(virtual_al),
            "virtual AL MAC must pass admission via last_l2_src on trusted port fttr0"
        );
        // SIGHUP reload preserves `last_l2_src` even when resetting Renew state on profile change
        ctrl.state.intent.ssid = "FerroP1AB-2".into();
        ctrl.state.renew_profile_loaded();
        assert_eq!(ctrl.state.node_ext[vidx].last_l2_src, l2_src);
        assert!(ctrl.state.peer_admitted(virtual_al));

        // 2. P1-A: M1 has `enrollee_mac` = 2.4G Radio MAC (`radio_2g`) != L2 `src_mac` (`l2_src`)
        //    -> `widx` (`radio_2g`) must be marked `ZMESH_RENEW_BANDS` so renew_tick never spams it,
        //    while `sidx` (`l2_src`, if present) gets only `ZMESH_RENEW_2G`.
        let radio_2g = [0x74, 0x97, 0x81, 0xaa, 0xbb, 0x12];
        let sidx = ctrl.state.upsert_node(l2_src, "zte_oem").unwrap();
        ctrl.state.nodes[sidx].online = true;
        ctrl.state.nodes[sidx].last_seen_ms = 1_000;

        let mut sess = WscSession::default();
        let _ = wsc_build_m1_cmdu(&mut sess, &radio_2g, &radio_2g, 6, None).unwrap();
        sess.clear();
        sess.enrollee_mac = radio_2g;
        rng_fill(&mut sess.dh_priv);
        rng_fill(&mut sess.nonce_e);
        sess.dh_pub = dh1536_pubkey(&sess.dh_priv).unwrap();
        let mut uuid_e = [0x5au8; 16];
        uuid_e[10..16].copy_from_slice(&radio_2g);
        let mut m1 = Vec::new();
        let put_attr = |b: &mut Vec<u8>, a: u16, v: &[u8]| {
            b.extend_from_slice(&a.to_be_bytes());
            b.extend_from_slice(&(v.len() as u16).to_be_bytes());
            b.extend_from_slice(v);
        };
        put_attr(&mut m1, WSC_ATTR_VERSION, &[0x10]);
        put_attr(&mut m1, WSC_ATTR_MSG_TYPE, &[0x04]);
        put_attr(&mut m1, WSC_ATTR_UUID_E, &uuid_e);
        put_attr(&mut m1, WSC_ATTR_MAC_ADDR, &radio_2g);
        put_attr(&mut m1, WSC_ATTR_ENROLLEE_NONCE, &sess.nonce_e);
        put_attr(&mut m1, WSC_ATTR_PUBLIC_KEY, &sess.dh_pub);
        put_attr(&mut m1, WSC_ATTR_AUTH_TYPE_FLAGS, &0x0023u16.to_be_bytes());
        put_attr(&mut m1, WSC_ATTR_ENCR_TYPE_FLAGS, &0x0009u16.to_be_bytes());
        put_attr(&mut m1, WSC_ATTR_MANUFACTURER, b"ZTE");
        put_attr(&mut m1, WSC_ATTR_RF_BANDS, &[0x01]);
        put_attr(&mut m1, WSC_ATTR_VENDOR_EXT, &[0x00, 0x37, 0x2a, 0x00, 0x01, 0x20]);

        let mut mw = CmduWriter::new(CMDU_AP_AUTOCFG_WSC, 6, FLAG_LAST_FRAG);
        let mut rbc = [0u8; 7];
        rbc[..6].copy_from_slice(&radio_2g);
        rbc[6] = 1;
        mw.put_tlv(TLV_AP_RADIO_BASIC_CAPS, &rbc).unwrap();
        mw.put_tlv(TLV_WSC, &m1).unwrap();
        mw.put_vendor_tlv(&ZTE_OUI, &[0x02, 0x00, 0x09]).unwrap();
        ctrl.process_rx_frame(l2_src, ctrl.state.net.local_mac, ZMESH_ETH_P_1905, &mw.finish())
            .unwrap();

        let widx = ctrl.state.find_node_idx(&radio_2g).unwrap();
        assert_eq!(ctrl.state.node_ext[widx].renew_bands, ZMESH_RENEW_BANDS);
        assert_eq!(ctrl.state.node_ext[sidx].renew_bands, ZMESH_RENEW_2G);

        // Clean up `vidx` and `sidx` from renew_tick contention, then verify `widx` is NOT renewed again
        ctrl.state.node_ext[vidx].renew_bands = ZMESH_RENEW_BANDS;
        ctrl.state.node_ext[sidx].renew_bands = ZMESH_RENEW_BANDS;
        ctrl.state.net.tx_capture.as_mut().unwrap().clear();
        let due_ms = ctrl.state.node_ext[widx].renew_next_ms + 1;
        ctrl.state.nodes[widx].last_seen_ms = due_ms;
        ctrl.state.renew_tick(due_ms);
        assert!(ctrl.state.net.tx_capture.as_ref().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue22_e2e_rust_agent_wsc_m1_to_controller_split_band_m2_and_uci_apply() {
        use crate::agent::backend_zwrt::{HostapdCtrl, UciDocument, ZwrtBackend};
        use crate::agent::core::{AgentCore, AgentError, AgentState, Band, RadioInfo};
        use crate::wire_1905::{
            wsc_find_attr, WSC_ATTR_ASSOC_STATE, WSC_ATTR_AUTH_TYPE_FLAGS,
            WSC_ATTR_CONFIG_ERROR, WSC_ATTR_CONFIG_METHODS, WSC_ATTR_CONN_TYPE_FLAGS,
            WSC_ATTR_DEVICE_NAME, WSC_ATTR_DEV_PASS_ID, WSC_ATTR_ENCR_TYPE_FLAGS,
            WSC_ATTR_ENROLLEE_NONCE, WSC_ATTR_MAC_ADDR, WSC_ATTR_MANUFACTURER,
            WSC_ATTR_MODEL_NAME, WSC_ATTR_MODEL_NUMBER, WSC_ATTR_MSG_TYPE, WSC_ATTR_OS_VERSION,
            WSC_ATTR_PRIM_DEV_TYPE, WSC_ATTR_PUBLIC_KEY, WSC_ATTR_RF_BANDS,
            WSC_ATTR_SERIAL_NUMBER, WSC_ATTR_UUID_E, WSC_ATTR_VENDOR_EXT, WSC_ATTR_VERSION,
            WSC_ATTR_WPS_STATE,
        };

        struct StubHapd;
        impl HostapdCtrl for StubHapd {
            fn request(&mut self, ifname: &str, cmd: &str) -> Result<String, AgentError> {
                if cmd == "STATUS" {
                    if ifname.contains("phy0") {
                        return Ok(
                            "state=ENABLED\nbssid[0]=78:52:37:ce:20:f1\nssid[0]=Init2G\nchannel=6\nfreq=2437\n"
                                .to_string(),
                        );
                    }
                    return Ok(
                        "state=ENABLED\nbssid[0]=78:52:37:ce:20:f2\nssid[0]=Init5G\nchannel=36\nfreq=5180\n"
                            .to_string(),
                    );
                }
                Ok("OK\n".to_string())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-issue22-e2e-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let ctrl_root = dir.join("ctrl");
        let agent_root = dir.join("agent");
        fs::create_dir_all(&ctrl_root).unwrap();
        fs::create_dir_all(agent_root.join("etc/config")).unwrap();
        fs::write(
            agent_root.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'HE20'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ifname 'phy0-ap0'\n\toption ssid 'Init2G'\n\toption encryption 'psk2'\n\toption key 'old2gpass'\n\n\
             config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'HE80'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption network 'lan'\n\toption mode 'ap'\n\toption ifname 'phy1-ap0'\n\toption ssid 'Init5G'\n\toption encryption 'psk2'\n\toption key 'old5gpass'\n",
        )
        .unwrap();

        // Clean unbound Rust zmesh-agent with ZTE OUI (G100S-17N3)
        let agent_mac = [0x78, 0x52, 0x37, 0xce, 0x20, 0xfe];
        let ctrl_mac = [0x78, 0x52, 0x37, 0x00, 0x00, 0x01];
        let mut agent = AgentCore::new(agent_mac, "br-lan");
        agent.set_device_identity("ZTE", "G100S-17N3", "ZTEG100S0001");
        let mut backend = ZwrtBackend::with_hostapd(&agent_root, "br-lan", false, StubHapd);
        agent.radios = vec![
            RadioInfo {
                ruid: [0x78, 0x52, 0x37, 0xce, 0x20, 0xf1],
                bssid: [0x78, 0x52, 0x37, 0xce, 0x20, 0xf1],
                band: Band::Band2G,
                channel: 6,
                bw_mhz: 20,
                txpower_dbm: 20,
                phy_name: "phy0".into(),
                ifname: "phy0-ap0".into(),
                ssid: "Init2G".into(),
                country: "CN".into(),
                htmode: "HE20".into(),
                up: true,
                disabled: false,
                util: 10,
                sta_count: 0,
            },
            RadioInfo {
                ruid: [0x78, 0x52, 0x37, 0xce, 0x20, 0xf2],
                bssid: [0x78, 0x52, 0x37, 0xce, 0x20, 0xf2],
                band: Band::Band5G,
                channel: 36,
                bw_mhz: 80,
                txpower_dbm: 23,
                phy_name: "phy1".into(),
                ifname: "phy1-ap0".into(),
                ssid: "Init5G".into(),
                country: "CN".into(),
                htmode: "HE80".into(),
                up: true,
                disabled: false,
                util: 15,
                sta_count: 0,
            },
        ];
        assert_eq!(agent.state, AgentState::Unbound);
        assert!(!agent.configured);

        // Rust zmeshd Controller with split-band 2.4G != 5G AND zte_acd=true
        let mut ctrl = MeshController::new(ctrl_root);
        ctrl.state.net.local_mac = ctrl_mac;
        ctrl.state.net.tx_capture = Some(Vec::new());
        ctrl.state.gate.wps_gate = false;
        ctrl.state.fh_cfg.zte_acd = true;
        ctrl.state.intent.split_band = true;
        ctrl.state.intent.ssid = "Xiaomi_301".into();
        ctrl.state.intent.passphrase = "aa222301".into();
        ctrl.state.intent.akm_mask = AkmFlags::new(AkmFlags::PSK2);
        ctrl.state.intent.ssid_5g = "Xiaomi_301_5G".into();
        ctrl.state.intent.passphrase_5g = "bb555666".into();
        ctrl.state.intent.akm_mask_5g = AkmFlags::new(AkmFlags::PSK2_SAE);
        ctrl.state.rebuild_fronthaul();
        ctrl.state.renew_profile_loaded();

        // Step 1: Agent transmits AP-Autoconfig Search -> Controller replies with AP-Autoconfig Response
        let search = agent.build_autocfg_search(Band::Band5G);
        ctrl.process_rx_frame(agent_mac, MCAST_1905_MAC, ZMESH_ETH_P_1905, &search)
            .unwrap();
        let resp_frame = {
            let cap = ctrl.state.net.tx_capture.as_mut().unwrap();
            assert_eq!(cap.len(), 1);
            cap.remove(0).2
        };

        // Step 2: Agent handles Response -> transmits full WSC 2.0 M1 (NOT 12-byte stub!)
        let r1 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &resp_frame, 1_000)
            .unwrap();
        assert!(r1.accepted);
        let m1_frame = r1.reply.expect("agent must transmit WSC M1");
        let (m1_hdr, m1_tlvs) = cmdu_parse(&m1_frame).unwrap();
        assert_eq!(m1_hdr.msg_type, CMDU_AP_AUTOCFG_WSC);
        let wsc_val = m1_tlvs.find(TLV_WSC).expect("M1 WSC TLV").val;
        assert!(wsc_val.len() >= 280, "WSC M1 too short: {} bytes", wsc_val.len());
        // Verify mandatory WFA EasyMesh / WSC 2.0 M1 attributes
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_VERSION), Some(&[0x10][..]));
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_MSG_TYPE), Some(&[0x04][..]));
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_UUID_E).unwrap().len(), 16);
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_MAC_ADDR), Some(&agent_mac[..]));
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_ENROLLEE_NONCE).unwrap().len(), 16);
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_PUBLIC_KEY).unwrap().len(), 192);
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_AUTH_TYPE_FLAGS).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_ENCR_TYPE_FLAGS).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_CONN_TYPE_FLAGS).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_CONFIG_METHODS).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_WPS_STATE).is_some());
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_MANUFACTURER), Some(&b"ZTE"[..]));
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_MODEL_NAME), Some(&b"G100S-17N3"[..]));
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_MODEL_NUMBER).is_some());
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_SERIAL_NUMBER), Some(&b"ZTEG100S0001"[..]));
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_PRIM_DEV_TYPE).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_DEVICE_NAME).is_some());
        assert_eq!(wsc_find_attr(wsc_val, WSC_ATTR_RF_BANDS), Some(&[0x03][..]));
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_ASSOC_STATE).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_CONFIG_ERROR).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_DEV_PASS_ID).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_OS_VERSION).is_some());
        assert!(wsc_find_attr(wsc_val, WSC_ATTR_VENDOR_EXT).is_some());
        // Verify ZMesh-Ext Caps parses cleanly with backend_id = "zwrt"
        let (_, ext_payload) = m1_tlvs.find_ext_sub(ExtSubType::Caps).expect("Ext Caps TLV");
        let parsed_caps = ext_parse_caps(ext_payload).expect("ext_parse_caps must succeed");
        assert_eq!(parsed_caps.backend_id, "zwrt");
        assert_ne!(parsed_caps.caps_bitmap & EXT_CAP_WSC_PER_BAND, 0);

        // Step 3: Controller parses M1 -> sends dual-TLV encrypted WSC M2 (2.4G + 5G)
        ctrl.process_rx_frame(agent_mac, ctrl_mac, ZMESH_ETH_P_1905, &m1_frame)
            .unwrap();
        let m2_frame = {
            let cap = ctrl.state.net.tx_capture.as_mut().unwrap();
            assert_eq!(cap.len(), 1);
            cap.remove(0).2
        };
        let nidx = ctrl.state.find_node_idx(&agent_mac).expect("agent registered");
        assert!(ctrl.state.node_ext[nidx].wsc_m2_sent);
        assert!(ctrl.state.nodes[nidx].encrypted_ready);
        assert_eq!(ctrl.state.nodes[nidx].tx_status, "synced");
        assert_eq!(ctrl.state.nodes[nidx].profile_id, "zwrt");
        assert_eq!(ctrl.state.nodes[nidx].model, "G100S-17N3");
        let (_, m2_tlvs) = cmdu_parse(&m2_frame).unwrap();
        let m2_wsc_count = m2_tlvs.items.iter().filter(|t| t.ty == TLV_WSC).count();
        assert_eq!(m2_wsc_count, 2, "split-band dual-band agent must receive 2 WSC M2 TLVs");

        // Step 4: Agent decrypts & verifies both WSC M2 TLVs and writes distinct 2.4G/5G UCI configs
        let r2 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &m2_frame, 2_000)
            .unwrap();
        assert!(r2.accepted);
        assert!(agent.configured);
        assert!(agent.controller_pinned);
        assert_eq!(agent.controller_mac, ctrl_mac);
        assert_eq!(agent.state, AgentState::Bound);
        assert_eq!(agent.wsc_completed, 2);

        let b2 = agent.band_intents[0].as_ref().expect("2.4G intent");
        let b5 = agent.band_intents[1].as_ref().expect("5G intent");
        assert_eq!(b2.ssid, "Xiaomi_301");
        assert_eq!(b2.passphrase, "aa222301");
        assert_eq!(b5.ssid, "Xiaomi_301_5G");
        assert_eq!(b5.passphrase, "bb555666");

        let wireless_txt = fs::read_to_string(agent_root.join("etc/config/wireless")).unwrap();
        let doc = UciDocument::parse(&wireless_txt);
        let iface_2g = doc.sections.iter().find(|s| s.name == "default_radio0").unwrap();
        let iface_5g = doc.sections.iter().find(|s| s.name == "default_radio1").unwrap();
        assert_eq!(iface_2g.opt("ssid"), Some("Xiaomi_301"));
        assert_eq!(iface_2g.opt("key"), Some("aa222301"));
        assert_eq!(iface_5g.opt("ssid"), Some("Xiaomi_301_5G"));
        assert_eq!(iface_5g.opt("key"), Some("bb555666"));

        // Step 5: Controller queries Topology -> Agent responds with both radios -> Controller records radios
        let tq = build_topo_query(99);
        let r3 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &tq, 3_000)
            .unwrap();
        let topo_resp = r3.reply.expect("agent must answer CMDU_TOPO_QUERY");
        ctrl.process_rx_frame(agent_mac, ctrl_mac, ZMESH_ETH_P_1905, &topo_resp)
            .unwrap();
        assert_eq!(ctrl.state.nodes[nidx].radios.len(), 2);
        assert!(ctrl.state.nodes[nidx].radios.iter().any(|r| r.band == 0));
        assert!(ctrl.state.nodes[nidx].radios.iter().any(|r| r.band == 1));

        // Step 6: Unified Smart Connect / MLO mode (split_band=false) sends single unified WSC M2
        ctrl.state.intent.split_band = false;
        ctrl.state.intent.ssid = "FerroMLO-Unified".into();
        ctrl.state.intent.passphrase = "UnifiedPass2026".into();
        ctrl.state.intent.akm_mask = AkmFlags::new(AkmFlags::PSK2_SAE);
        ctrl.state.rebuild_fronthaul();
        ctrl.state.renew_profile_loaded();

        let renew = build_autocfg_renew(100, &ctrl_mac, BAND_5G);
        let r4 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &renew, 10_000)
            .unwrap();
        let m1_unified = r4.reply.expect("agent re-onboards on Renew");
        ctrl.process_rx_frame(agent_mac, ctrl_mac, ZMESH_ETH_P_1905, &m1_unified)
            .unwrap();
        let m2_unified = ctrl.state.net.tx_capture.as_mut().unwrap().remove(0).2;
        let (_, u_tlvs) = cmdu_parse(&m2_unified).unwrap();
        assert_eq!(u_tlvs.items.iter().filter(|t| t.ty == TLV_WSC).count(), 1);
        agent
            .handle_cmdu(&mut backend, ctrl_mac, &m2_unified, 11_000)
            .unwrap();
        let wireless_u = fs::read_to_string(agent_root.join("etc/config/wireless")).unwrap();
        let doc_u = UciDocument::parse(&wireless_u);
        assert_eq!(
            doc_u.sections.iter().find(|s| s.name == "default_radio0").unwrap().opt("ssid"),
            Some("FerroMLO-Unified")
        );
        assert_eq!(
            doc_u.sections.iter().find(|s| s.name == "default_radio1").unwrap().opt("ssid"),
            Some("FerroMLO-Unified")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue22_controller_stock_zte_and_legacy_624_5g_sync_never_uses_2g_cred() {
        use crate::wire_1905::{wsc_build_m1_cmdu_ex, wsc_parse_m2_tlv, WscDeviceInfo};

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-issue22-5g-sync-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let ctrl_mac = [0x78, 0x52, 0x37, 0x00, 0x00, 0x01];
        let mut ctrl = MeshController::new(dir.clone());
        ctrl.state.net.local_mac = ctrl_mac;
        ctrl.state.net.tx_capture = Some(Vec::new());
        ctrl.state.gate.wps_gate = false;
        ctrl.state.fh_cfg.zte_acd = true;
        ctrl.state.intent.split_band = true;
        ctrl.state.intent.ssid = "Xiaomi_301".into();
        ctrl.state.intent.passphrase = "aa222301".into();
        ctrl.state.intent.akm_mask = AkmFlags::new(AkmFlags::PSK2);
        ctrl.state.intent.ssid_5g = "Xiaomi_301_5G".into();
        ctrl.state.intent.passphrase_5g = "bb555666".into();
        ctrl.state.intent.akm_mask_5g = AkmFlags::new(AkmFlags::PSK2_SAE);
        ctrl.state.rebuild_fronthaul();
        ctrl.state.renew_profile_loaded();

        // Scenario A: Legacy 6.2.4 C zmesh-agent on ZTE hardware (rf_bands=0x03 + WSC_PER_BAND)
        let ap624_mac = [0x78, 0x52, 0x37, 0xce, 0x20, 0xaa];
        let mut sess624 = WscSession::default();
        let ext624 = ExtCapsMsg {
            caps_bitmap: EXT_CAP_EASYMESH_R2 | EXT_CAP_WSC_M1M2 | EXT_CAP_WSC_PER_BAND,
            role: 1,
            proto_mode: 0,
            backend_id: "zwrt".into(),
        };
        let dev624 = WscDeviceInfo {
            manufacturer: "ZTE",
            model_name: "G100S-17N3",
            rf_bands: 0x03,
            ..Default::default()
        };
        let m1_624 =
            wsc_build_m1_cmdu_ex(&mut sess624, &ap624_mac, &ap624_mac, None, Some(&dev624), 10, Some(&ext624))
                .unwrap();
        ctrl.process_rx_frame(ap624_mac, ctrl_mac, ZMESH_ETH_P_1905, &m1_624)
            .unwrap();
        let m2_624 = ctrl.state.net.tx_capture.as_mut().unwrap().remove(0).2;
        let (_, m2_tlvs) = cmdu_parse(&m2_624).unwrap();
        let wsc_items: Vec<_> = m2_tlvs.items.iter().filter(|t| t.ty == TLV_WSC).collect();
        assert_eq!(wsc_items.len(), 2);
        let got_2g = wsc_parse_m2_tlv(&mut sess624, wsc_items[0].val).unwrap();
        let got_5g = wsc_parse_m2_tlv(&mut sess624, wsc_items[1].val).unwrap();
        assert_eq!((got_2g.band_mask, got_2g.ssid.as_str(), got_2g.passphrase.as_str()), (0x01, "Xiaomi_301", "aa222301"));
        assert_eq!((got_5g.band_mask, got_5g.ssid.as_str(), got_5g.passphrase.as_str()), (0x02, "Xiaomi_301_5G", "bb555666"));

        // Scenario B: Stock ZTE EasyMesh AP (no ZMESH_EXT) sending separate 2.4G (0x01) and 5G (0x02) M1s
        let zte_ap = [0x78, 0x52, 0x37, 0x11, 0x22, 0x33];
        let mut sess_z5 = WscSession::default();
        let dev_z5 = WscDeviceInfo {
            manufacturer: "ZTE",
            model_name: "G7615TV2",
            rf_bands: 0x02,
            ..Default::default()
        };
        let m1_z5 =
            wsc_build_m1_cmdu_ex(&mut sess_z5, &zte_ap, &zte_ap, None, Some(&dev_z5), 11, None)
                .unwrap();
        ctrl.process_rx_frame(zte_ap, ctrl_mac, ZMESH_ETH_P_1905, &m1_z5)
            .unwrap();
        let m2_z5 = ctrl.state.net.tx_capture.as_mut().unwrap().remove(0).2;
        let (_, z5_tlvs) = cmdu_parse(&m2_z5).unwrap();
        let got_z5 = wsc_parse_m2_tlv(&mut sess_z5, z5_tlvs.find(TLV_WSC).unwrap().val).unwrap();
        assert_eq!(got_z5.ssid, "Xiaomi_301_5G");
        assert_eq!(got_z5.passphrase, "bb555666");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn issue20_part_a_stable_model_backhaul_radios_and_client_band_mapping() {
        use crate::wire_1905::{
            CmduWriter, FLAG_LAST_FRAG, TLV_1905_NEIGHBOR, TLV_AL_MAC, TLV_AP_HE_CAPS,
            TLV_AP_OPER_BSS, TLV_AP_RADIO_BASIC_CAPS, TLV_ASSOC_CLIENTS, TLV_DEVICE_IDENT,
            TLV_DEVICE_INFO, TLV_OPER_CHAN_REPORT,
        };

        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-issue20-topo-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/net/lan1")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/fttr0")).unwrap();
        fs::write(dir.join("sys/class/net/lan1/speed"), "2500\n").unwrap();
        fs::write(dir.join("sys/class/net/fttr0/speed"), "1000\n").unwrap();

        let ctrl_mac = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        let mut ctrl = MeshController::new(dir.clone());
        ctrl.state.net.local_mac = ctrl_mac;
        ctrl.state.net.tx_capture = Some(Vec::new());
        ctrl.state.gate.wps_gate = false;

        let node_a = [0x78, 0x52, 0x37, 0xaa, 0x00, 0x01]; // G7615TV2 on lan1
        let node_b = [0x78, 0x52, 0x37, 0xbb, 0x00, 0x02]; // G1612V2 cascaded via FTTR under Node-A
        let node_c = [0xe0, 0xb6, 0x68, 0xcc, 0x00, 0x03]; // AX3000 Pro+ direct on fttr0
        ctrl.state.dp.record_sta_port(node_a, 2, "lan1", 1_000);
        ctrl.state.dp.record_sta_port(node_b, 2, "lan1", 1_000);
        ctrl.state.dp.record_sta_port(node_c, 9, "fttr0", 1_000);

        // 1. Node-A sends Topology Response with Device Ident (real model G7615TV2),
        //    2 Operational BSSes (2.4G + 5G), and Associated Clients (STA1 on 2.4G, STA2 on 5G)
        let ruid_2g = [0x78, 0x52, 0x37, 0xaa, 0x00, 0x10];
        let ruid_5g = [0x78, 0x52, 0x37, 0xaa, 0x00, 0x20];
        let bssid_2g = [0x78, 0x52, 0x37, 0xaa, 0x00, 0x11];
        let bssid_5g = [0x78, 0x52, 0x37, 0xaa, 0x00, 0x21];
        let sta_2g = [0xaa, 0x11, 0x22, 0x33, 0x44, 0x01];
        let sta_5g = [0xaa, 0x11, 0x22, 0x33, 0x44, 0x02];

        let mut ident_a = [0u8; 192];
        ident_a[..8].copy_from_slice(b"G7615TV2");
        ident_a[64..67].copy_from_slice(b"ZTE");
        ident_a[128..136].copy_from_slice(b"G7615TV2");

        let mut oper_bss = vec![2u8]; // 2 radios
        oper_bss.extend_from_slice(&ruid_2g);
        oper_bss.push(1);
        oper_bss.extend_from_slice(&bssid_2g);
        oper_bss.push(6);
        oper_bss.extend_from_slice(b"Home2G");
        oper_bss.extend_from_slice(&ruid_5g);
        oper_bss.push(1);
        oper_bss.extend_from_slice(&bssid_5g);
        oper_bss.push(7);
        oper_bss.extend_from_slice(b"Home-5G");

        let mut dev_info = Vec::new();
        dev_info.extend_from_slice(&node_a);
        dev_info.push(3); // eth + 2.4G + 5G
        dev_info.extend_from_slice(&node_a);
        dev_info.extend_from_slice(&0x0001u16.to_be_bytes());
        dev_info.push(0);
        // 2.4G AP interface on ch 11
        dev_info.extend_from_slice(&bssid_2g);
        dev_info.extend_from_slice(&0x0108u16.to_be_bytes());
        dev_info.push(10);
        dev_info.extend_from_slice(&bssid_2g);
        dev_info.extend_from_slice(&[0x00, 0x01, 11, 0x00]); // AP, 40MHz, ch 11
        // 5G AP interface on ch 36
        dev_info.extend_from_slice(&bssid_5g);
        dev_info.extend_from_slice(&0x0108u16.to_be_bytes());
        dev_info.push(10);
        dev_info.extend_from_slice(&bssid_5g);
        dev_info.extend_from_slice(&[0x00, 0x02, 36, 0x00]); // AP, 80MHz, ch 36

        let mut assoc = vec![2u8];
        assoc.extend_from_slice(&bssid_2g);
        assoc.extend_from_slice(&1u16.to_be_bytes());
        assoc.extend_from_slice(&sta_2g);
        assoc.extend_from_slice(&120u16.to_be_bytes());
        assoc.extend_from_slice(&bssid_5g);
        assoc.extend_from_slice(&1u16.to_be_bytes());
        assoc.extend_from_slice(&sta_5g);
        assoc.extend_from_slice(&60u16.to_be_bytes());

        let mut tw_a = CmduWriter::new(CMDU_TOPO_RESPONSE, 1, FLAG_LAST_FRAG);
        tw_a.put_tlv(TLV_DEVICE_INFO, &dev_info).unwrap();
        tw_a.put_tlv(TLV_DEVICE_IDENT, &ident_a).unwrap();
        tw_a.put_tlv(TLV_AP_OPER_BSS, &oper_bss).unwrap();
        tw_a.put_tlv(TLV_ASSOC_CLIENTS, &assoc).unwrap();
        tw_a.put_vendor_tlv(&ZTE_OUI, &[0x02, 0x00, 0x09]).unwrap();
        ctrl.process_rx_frame(node_a, ctrl_mac, ZMESH_ETH_P_1905, &tw_a.finish())
            .unwrap();

        // 2. Hammer Node-A with 20 alternating standard EasyMesh & ZTE-OEM frames -> zero model/vendor flapping!
        for seq in 2u16..22 {
            let mut fw = CmduWriter::new(crate::wire_1905::CMDU_TOPO_DISCOVERY, seq, FLAG_LAST_FRAG);
            fw.put_tlv(TLV_AL_MAC, &node_a).unwrap();
            if seq % 2 == 0 {
                fw.put_vendor_tlv(&ZTE_OUI, &[0x02, 0x00, 0x01]).unwrap();
            }
            ctrl.process_rx_frame(node_a, MCAST_1905_MAC, ZMESH_ETH_P_1905, &fw.finish())
                .unwrap();
            let idx_a = ctrl.state.find_node_idx(&node_a).unwrap();
            assert_eq!(ctrl.state.nodes[idx_a].vendor, "ZTE", "vendor flapped at seq={seq}");
            assert_eq!(ctrl.state.nodes[idx_a].model, "G7615TV2", "model flapped at seq={seq}");
        }

        // 3. Partial single-radio Oper Chan Report & AP Cap Report MUST merge without erasing sibling band
        let mut cap_w = CmduWriter::new(CMDU_AP_CAP_REPORT, 30, FLAG_LAST_FRAG);
        // Radio Basic Caps for 5G RUID (opclass 115 = 5G) + HE Caps
        cap_w
            .put_tlv(TLV_AP_RADIO_BASIC_CAPS, &[0x78, 0x52, 0x37, 0xaa, 0x00, 0x20, 4, 1, 115, 23, 0])
            .unwrap();
        cap_w
            .put_tlv(TLV_AP_HE_CAPS, &[0x78, 0x52, 0x37, 0xaa, 0x00, 0x20, 4, 0, 0, 0, 0, 0x61, 0])
            .unwrap();
        ctrl.process_rx_frame(node_a, ctrl_mac, ZMESH_ETH_P_1905, &cap_w.finish())
            .unwrap();

        let mut ocr_w = CmduWriter::new(CMDU_OPER_CHAN_REPORT, 31, FLAG_LAST_FRAG);
        ocr_w
            .put_tlv(TLV_OPER_CHAN_REPORT, &[0x78, 0x52, 0x37, 0xaa, 0x00, 0x20, 1, 128, 36, 23])
            .unwrap();
        ctrl.process_rx_frame(node_a, ctrl_mac, ZMESH_ETH_P_1905, &ocr_w.finish())
            .unwrap();

        let idx_a = ctrl.state.find_node_idx(&node_a).unwrap();
        assert_eq!(ctrl.state.nodes[idx_a].backhaul, BackhaulTier::Wired);
        assert_eq!(ctrl.state.nodes[idx_a].backhaul_port, "lan1");
        assert_eq!(ctrl.state.nodes[idx_a].link_tx_mbps, 2500);
        assert_eq!(ctrl.state.nodes[idx_a].link_rx_mbps, 2500);
        assert_eq!(ctrl.state.nodes[idx_a].radios.len(), 2, "must retain both 2.4G and 5G radios");
        let c_2g = ctrl.state.node_clients[idx_a].iter().find(|r| r.info.mac == sta_2g).unwrap();
        let c_5g = ctrl.state.node_clients[idx_a].iter().find(|r| r.info.mac == sta_5g).unwrap();
        assert_eq!(c_2g.info.band, "2.4G");
        assert_eq!(c_5g.info.band, "5G");

        // 4. Node-B (G1612V2) reports ZTE DevIdenExt model + 1905 neighbor pointing to Node-A (G7615TV2)
        //    -> recognized as FTTR cascade (parent=Node-A, hops=2, backhaul=Fttr)
        let mut tw_b = CmduWriter::new(CMDU_TOPO_RESPONSE, 40, FLAG_LAST_FRAG);
        tw_b.put_tlv(TLV_AL_MAC, &node_b).unwrap();
        let mut nbr_b = Vec::new();
        nbr_b.extend_from_slice(&node_b);
        nbr_b.extend_from_slice(&node_a);
        nbr_b.push(0x00);
        tw_b.put_tlv(TLV_1905_NEIGHBOR, &nbr_b).unwrap();
        let mut raw_b = tw_b.finish();
        append_zte_dev_iden_ext(&mut raw_b, &node_b, "G1612V2", None).unwrap();
        ctrl.process_rx_frame(node_b, ctrl_mac, ZMESH_ETH_P_1905, &raw_b)
            .unwrap();
        let idx_b = ctrl.state.find_node_idx(&node_b).unwrap();
        assert_eq!(ctrl.state.nodes[idx_b].vendor, "ZTE");
        assert_eq!(ctrl.state.nodes[idx_b].model, "G1612V2");
        assert_eq!(ctrl.state.nodes[idx_b].parent_mac, node_a);
        assert_eq!(ctrl.state.nodes[idx_b].hops, 2);
        assert_eq!(ctrl.state.nodes[idx_b].backhaul, BackhaulTier::Fttr);

        // 5. Node-C directly on fttr0 -> backhaul=Fttr, backhaul_port="fttr0", link_tx_mbps=1000;
        //    on_tick dispatches Topo/AP-Cap/Chan-Pref/Link-Metric queries for node missing radios
        let mut tw_c = CmduWriter::new(crate::wire_1905::CMDU_TOPO_DISCOVERY, 50, FLAG_LAST_FRAG);
        tw_c.put_tlv(TLV_AL_MAC, &node_c).unwrap();
        let mut raw_c = tw_c.finish();
        append_zte_dev_iden_ext(&mut raw_c, &node_c, "AX3000 Pro+", None).unwrap();
        ctrl.process_rx_frame(node_c, MCAST_1905_MAC, ZMESH_ETH_P_1905, &raw_c)
            .unwrap();
        let idx_c = ctrl.state.find_node_idx(&node_c).unwrap();
        assert_eq!(ctrl.state.nodes[idx_c].model, "AX3000 Pro+");
        assert_eq!(ctrl.state.nodes[idx_c].backhaul, BackhaulTier::Fttr);
        assert_eq!(ctrl.state.nodes[idx_c].backhaul_port, "fttr0");
        assert_eq!(ctrl.state.nodes[idx_c].link_tx_mbps, 1000);

        ctrl.state.net.tx_capture.as_mut().unwrap().clear();
        ctrl.on_tick(50_000);
        let queried_types: Vec<u16> = ctrl
            .state
            .net
            .tx_capture
            .as_ref()
            .unwrap()
            .iter()
            .filter(|(dst, _, _)| *dst == node_c)
            .filter_map(|(_, _, pkt)| cmdu_parse(pkt).ok().map(|(h, _)| h.msg_type))
            .collect();
        assert!(queried_types.contains(&CMDU_TOPO_QUERY));
        assert!(queried_types.contains(&crate::wire_1905::CMDU_AP_CAP_QUERY));
        assert!(queried_types.contains(&crate::wire_1905::CMDU_CHAN_PREF_QUERY));
        assert!(queried_types.contains(&crate::wire_1905::CMDU_LINK_METRIC_QUERY));

        let _ = fs::remove_dir_all(&dir);
    }
}
