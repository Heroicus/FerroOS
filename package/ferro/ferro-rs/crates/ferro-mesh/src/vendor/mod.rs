// SPDX-License-Identifier: GPL-2.0-only
//! Third-party vendor protocol engines and declarative device profiles for `ferro-mesh`.
//!
//! Reuses `crate::ir`, `crate::crypto`, `crate::wire_1905`, and `crate::lldp` directly
//! (zero external crates; 100% portable scalar Rust, NO ARMv8 Crypto Extensions).

#![allow(dead_code)]

pub mod profiles;

#[cfg(any(test, feature = "proto-tplink"))]
pub mod tplink_tpds;

#[cfg(any(test, feature = "proto-owrt-ubus"))]
pub mod owrt_ubus;

#[cfg(any(test, feature = "proto-aimesh"))]
pub mod aimesh;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::crypto::{self, CryptoError, Sha1, Sha256};
use crate::ir::{AkmFlags, HostApi, MeshError};
use crate::lldp as core_lldp;
use crate::wire_1905 as core_1905;

// =========================================================================
// 1. Canonical IR Re-Exports & Constants (Unified with `crate::ir`)
// =========================================================================

pub use crate::ir::{
    ActionIr, ActionKind, BackhaulTier, ClientIr, IntentIr, IrEvent, IrEventKind,
    MeshRole as NodeRole, NodeCred, NodeIr, NrEntryIr, PortIr, RadioIr, TxFrame,
    WifiDialect as Dialect,
};

pub const ETH_P_1905: u16 = crate::ir::ZMESH_ETH_P_1905;
pub const ETH_P_LLDP: u16 = crate::ir::ZMESH_ETH_P_LLDP;
pub const MCAST_1905_MAC: [u8; 6] = core_1905::MCAST_1905_MAC;
pub const TPDS_OUI: [u8; 3] = [0x00, 0x0A, 0xEB];
pub const AIMESH_OUI: [u8; 3] = core_lldp::AIMESH_OUI;
pub const EXT_OUI: [u8; 3] = core_1905::ZMESH_EXT_OUI;

pub const AKM_PSK2: u8 = AkmFlags::PSK2;
pub const AKM_SAE: u8 = AkmFlags::SAE;
pub const AKM_PSK2_SAE: u8 = AkmFlags::PSK2_SAE;
pub const AKM_OPEN: u8 = AkmFlags::OPEN;
pub const AKM_OWE: u8 = AkmFlags::OWE;
pub const AKM_F_SAE_COMPAT: u8 = AkmFlags::F_SAE_COMPAT;
pub const AKM_SAE_COMPAT: u8 = AkmFlags::SAE_COMPAT;

pub const CAP_LED: u16 = crate::ir::ZMESH_CAP_LED;
pub const CAP_REBOOT: u16 = crate::ir::ZMESH_CAP_REBOOT;
pub const CAP_RADIO_OVERRIDE: u16 = crate::ir::ZMESH_CAP_RADIO_OVERRIDE;
pub const CAP_UPGRADE: u16 = crate::ir::ZMESH_CAP_UPGRADE;
pub const CAP_STEER: u16 = crate::ir::ZMESH_CAP_STEER;
pub const CAP_KICK: u16 = crate::ir::ZMESH_CAP_KICK;
pub const CAP_PORTS: u16 = crate::ir::ZMESH_CAP_PORTS;
pub const CAP_LOCATE: u16 = crate::ir::ZMESH_CAP_LOCATE;
pub const CAP_11R_FT: u16 = crate::ir::ZMESH_CAP_11R_FT;

pub const STEER_F_SOFT: u8 = crate::ir::ZMESH_STEER_F_SOFT;
pub const STEER_F_HARD: u8 = crate::ir::ZMESH_STEER_F_HARD;

pub const RV_CHANNEL: u16 = crate::ir::ZMESH_RV_CHANNEL;
pub const RV_BW: u16 = crate::ir::ZMESH_RV_BW;
pub const RV_TXPOWER: u16 = crate::ir::ZMESH_RV_TXPOWER;
pub const RV_UTIL: u16 = crate::ir::ZMESH_RV_UTIL;
pub const RV_STA: u16 = crate::ir::ZMESH_RV_STA;
pub const RV_STATE: u16 = crate::ir::ZMESH_RV_STATE;

pub const SET_CHANNEL: u8 = crate::ir::ZMESH_SET_CHANNEL;
pub const SET_HTMODE: u8 = crate::ir::ZMESH_SET_HTMODE;
pub const SET_TXPOWER: u8 = crate::ir::ZMESH_SET_TXPOWER;
pub const SET_POWER_LEVEL: u8 = crate::ir::ZMESH_SET_POWER_LEVEL;
pub const SET_DISABLED: u8 = crate::ir::ZMESH_SET_DISABLED;

pub const GEN_HT: u8 = crate::ir::ZMESH_GEN_HT;
pub const GEN_VHT: u8 = crate::ir::ZMESH_GEN_VHT;
pub const GEN_HE: u8 = crate::ir::ZMESH_GEN_HE;
pub const GEN_EHT: u8 = crate::ir::ZMESH_GEN_EHT;

pub const CLI_SRC_1905_ASSOC: u8 = crate::ir::ZMESH_CLI_SRC_1905_ASSOC;
pub const CLI_SRC_1905_METRICS: u8 = crate::ir::ZMESH_CLI_SRC_1905_METRICS;
pub const CLI_SRC_OEM_WIFI: u8 = crate::ir::ZMESH_CLI_SRC_OEM_WIFI;
pub const CLI_SRC_OEM_WIRED: u8 = crate::ir::ZMESH_CLI_SRC_OEM_WIRED;
pub const CLI_SRC_LOCAL_HAPD: u8 = crate::ir::ZMESH_CLI_SRC_LOCAL_HAPD;

// IEEE 1905.1 / Multi-AP CMDU Message Types
pub const CMDU_TOPO_DISCOVERY: u16 = core_1905::CMDU_TOPO_DISCOVERY;
pub const CMDU_TOPO_NOTIFICATION: u16 = core_1905::CMDU_TOPO_NOTIFICATION;
pub const CMDU_TOPO_QUERY: u16 = core_1905::CMDU_TOPO_QUERY;
pub const CMDU_TOPO_RESPONSE: u16 = core_1905::CMDU_TOPO_RESPONSE;
pub const CMDU_VENDOR_SPECIFIC: u16 = core_1905::CMDU_VENDOR_SPECIFIC;
pub const CMDU_LINK_METRIC_QUERY: u16 = core_1905::CMDU_LINK_METRIC_QUERY;
pub const CMDU_LINK_METRIC_RESP: u16 = core_1905::CMDU_LINK_METRIC_RESP;
pub const CMDU_AP_AUTOCFG_SEARCH: u16 = core_1905::CMDU_AP_AUTOCFG_SEARCH;
pub const CMDU_AP_AUTOCFG_RESP: u16 = core_1905::CMDU_AP_AUTOCFG_RESP;
pub const CMDU_AP_AUTOCFG_WSC: u16 = core_1905::CMDU_AP_AUTOCFG_WSC;
pub const CMDU_AP_AUTOCFG_RENEW: u16 = core_1905::CMDU_AP_AUTOCFG_RENEW;
pub const CMDU_1905_ACK: u16 = core_1905::CMDU_1905_ACK;
pub const CMDU_AP_CAP_QUERY: u16 = core_1905::CMDU_AP_CAP_QUERY;
pub const CMDU_AP_CAP_REPORT: u16 = core_1905::CMDU_AP_CAP_REPORT;
pub const CMDU_AP_METRICS_QUERY: u16 = core_1905::CMDU_AP_METRICS_QUERY;
pub const CMDU_AP_METRICS_RESP: u16 = core_1905::CMDU_AP_METRICS_RESP;
pub const CMDU_ASSOC_STA_METRICS_Q: u16 = core_1905::CMDU_ASSOC_STA_METRICS_Q;
pub const CMDU_ASSOC_STA_METRICS_R: u16 = core_1905::CMDU_ASSOC_STA_METRICS_R;

pub const FLAG_1905_LAST_FRAG: u8 = core_1905::FLAG_LAST_FRAG;
pub const FLAG_1905_RELAY: u8 = core_1905::FLAG_RELAY;

// IEEE 1905.1 / Multi-AP TLV Types
pub const TLV_EOM: u8 = core_1905::TLV_EOM;
pub const TLV_AL_MAC: u8 = core_1905::TLV_AL_MAC;
pub const TLV_MAC_ADDR: u8 = core_1905::TLV_MAC_ADDR;
pub const TLV_DEVICE_INFO: u8 = core_1905::TLV_DEVICE_INFO;
pub const TLV_1905_NEIGHBOR: u8 = core_1905::TLV_1905_NEIGHBOR;
pub const TLV_LINK_METRIC_QUERY: u8 = 0x08;
pub const TLV_TX_LINK_METRIC: u8 = core_1905::TLV_TX_LINK_METRIC;
pub const TLV_RX_LINK_METRIC: u8 = core_1905::TLV_RX_LINK_METRIC;
pub const TLV_VENDOR_SPECIFIC: u8 = core_1905::TLV_VENDOR_SPECIFIC;
pub const TLV_LINK_METRIC_RESULT: u8 = 0x0C;
pub const TLV_AUTOCFG_FREQ_BAND: u8 = core_1905::TLV_AUTOCFG_FREQ_BAND;
pub const TLV_SUPPORTED_ROLE: u8 = core_1905::TLV_SUPPORTED_ROLE;
pub const TLV_SUPPORTED_FREQ_BAND: u8 = core_1905::TLV_SUPPORTED_FREQ_BAND;
pub const TLV_WSC: u8 = core_1905::TLV_WSC;
pub const TLV_SUPPORTED_SERVICE: u8 = core_1905::TLV_SUPPORTED_SERVICE;
pub const TLV_AP_RADIO_ID: u8 = core_1905::TLV_AP_RADIO_ID;
pub const TLV_AP_OPER_BSS: u8 = core_1905::TLV_AP_OPER_BSS;
pub const TLV_ASSOC_CLIENTS: u8 = core_1905::TLV_ASSOC_CLIENTS;
pub const TLV_AP_RADIO_BASIC_CAPS: u8 = core_1905::TLV_AP_RADIO_BASIC_CAPS;
pub const TLV_AP_METRIC_QUERY: u8 = 0x93;
pub const TLV_ASSOC_STA_LINK_METRIC: u8 = core_1905::TLV_ASSOC_STA_LINK_METRIC;
pub const TLV_AP_CAP: u8 = 0xA1;
pub const TLV_MULTIAP_PROFILE: u8 = core_1905::TLV_MULTIAP_PROFILE;

pub const MAX_RADIOS: usize = crate::ir::ZMESH_MAX_RADIOS;
pub const MAX_PORTS: usize = crate::ir::ZMESH_MAX_PORTS;
pub const MAX_NR_ENTRIES: usize = crate::ir::ZMESH_MAX_NR_ENTRIES;
pub const MAX_BTM_CANDS: usize = crate::ir::ZMESH_MAX_BTM_CANDS;
pub const MAX_NODES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VendorError {
    Invalid,
    Unsupported,
    Parse,
    NoSpace,
    NoEntry,
    Auth,
    Io,
    Channel,
    Mode,
    NotReady,
}

impl From<VendorError> for MeshError {
    fn from(e: VendorError) -> Self {
        match e {
            VendorError::Invalid => MeshError::Inval,
            VendorError::Unsupported => MeshError::Unsupported,
            VendorError::Parse => MeshError::Parse,
            VendorError::NoSpace => MeshError::NoSpc,
            VendorError::NoEntry => MeshError::NoEnt,
            VendorError::Auth => MeshError::Auth,
            VendorError::Io => MeshError::Io,
            VendorError::Channel => MeshError::Channel,
            VendorError::Mode => MeshError::Mode,
            VendorError::NotReady => MeshError::NotReady,
        }
    }
}

impl From<MeshError> for VendorError {
    fn from(e: MeshError) -> Self {
        match e {
            MeshError::Inval => VendorError::Invalid,
            MeshError::Unsupported => VendorError::Unsupported,
            MeshError::Parse => VendorError::Parse,
            MeshError::NoSpc | MeshError::NoMem => VendorError::NoSpace,
            MeshError::NoEnt => VendorError::NoEntry,
            MeshError::Auth => VendorError::Auth,
            MeshError::Io => VendorError::Io,
            MeshError::Channel => VendorError::Channel,
            MeshError::Mode => VendorError::Mode,
            MeshError::NotReady => VendorError::NotReady,
            MeshError::Exist | MeshError::AbiMismatch | MeshError::Msg(_) => VendorError::Invalid,
        }
    }
}

impl From<CryptoError> for VendorError {
    fn from(e: CryptoError) -> Self {
        match e {
            CryptoError::InvalidInput | CryptoError::TrivialPeerKey => VendorError::Invalid,
            CryptoError::InvalidPadding | CryptoError::AuthFailed => VendorError::Auth,
            CryptoError::PemDecode => VendorError::Parse,
            CryptoError::KeyGenFailed => VendorError::Io,
        }
    }
}

#[derive(Debug, Clone)]
pub struct TlvItem<'a> {
    pub tlv_type: u8,
    pub val: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct RxFrame<'a> {
    pub ethertype: u16,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub oui: Option<[u8; 3]>,
    pub msg_type: u16,
    pub payload: &'a [u8],
    pub tlvs: Vec<TlvItem<'a>>,
}

#[derive(Debug, Clone)]
pub struct HostConfig {
    pub local_al_mac: [u8; 6],
    pub ssid: String,
    pub passphrase: String,
    pub akm_mask: u8,
    pub split_band: bool,
    pub ssid_5g: String,
    pub passphrase_5g: String,
    pub akm_mask_5g: u8,
    pub bridge_if: String,
    pub local_ip: String,
    pub now_ms: u64,
    pub pairing_open: bool,
    pub is_controller: bool,
    pub is_agent_role: bool,
    pub state_dir: String,
}

impl Default for HostConfig {
    fn default() -> Self {
        Self {
            local_al_mac: [0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01],
            ssid: "ZMesh".to_string(),
            passphrase: String::new(),
            akm_mask: AKM_PSK2_SAE,
            split_band: false,
            ssid_5g: String::new(),
            passphrase_5g: String::new(),
            akm_mask_5g: 0,
            bridge_if: "br-lan".to_string(),
            local_ip: String::new(),
            now_ms: 0,
            pairing_open: false,
            is_controller: true,
            is_agent_role: false,
            state_dir: "/etc/zmesh".to_string(),
        }
    }
}

impl HostConfig {
    /// Band credentials matching `zmesh_host_band_cred()` in `zmesh_mod_abi.h`.
    pub fn band_cred(&self, band: u8) -> (&str, &str, u8) {
        let hi = self.split_band && band >= 1 && !self.ssid_5g.is_empty();
        let ssid = if hi { &self.ssid_5g } else { &self.ssid };
        let akm = if hi && self.akm_mask_5g != 0 {
            self.akm_mask_5g
        } else {
            self.akm_mask
        };
        let mut pass = if hi && !self.passphrase_5g.is_empty() {
            self.passphrase_5g.as_str()
        } else {
            self.passphrase.as_str()
        };
        if hi && (akm & (AKM_OPEN | AKM_OWE)) != 0 {
            pass = "";
        }
        (ssid.as_str(), pass, akm)
    }
}

/// Host callback trait passed into stateful vendor protocol engines.
pub trait VendorHostApi {
    fn config(&self) -> &HostConfig;
    fn send_l2(&mut self, dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Result<(), VendorError>;
    fn send_cmdu(
        &mut self,
        dst_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Result<(), VendorError>;
    fn find_node(&self, al_mac: [u8; 6]) -> Option<&NodeIr>;
    fn find_node_mut(&mut self, al_mac: [u8; 6]) -> Option<&mut NodeIr>;
    fn find_or_add_node(&mut self, al_mac: [u8; 6], proto_id: &str) -> Option<&mut NodeIr>;
    fn report_client(&mut self, node_al: [u8; 6], cli: &ClientIr);
    fn prune_node_clients(&mut self, node_al: [u8; 6], source_mask: u8, min_seen_ms: u64);
    fn next_mid(&mut self) -> u16;
    fn get_node_cred(&self, _al_mac: [u8; 6], _mgmt_ip: &str) -> Option<NodeCred> {
        None
    }
    fn is_node_unbound(&self, _al_mac: [u8; 6]) -> bool {
        false
    }
}

/// Unified static trait implemented by third-party vendor protocol engines.
pub trait VendorProtocol {
    fn id(&self) -> &'static str;
    fn match_frame(&self, rx: &RxFrame<'_>) -> u8;
    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, VendorError>;
    fn on_rx_cmdu(
        &mut self,
        _host: &mut dyn VendorHostApi,
        _src_mac: [u8; 6],
        _msg_type: u16,
        _mid: u16,
        _flags: u8,
        _tlv_buf: &[u8],
    ) -> bool {
        false
    }
    fn on_tick(&mut self, _host: &mut dyn VendorHostApi, _nodes: &mut [NodeIr]) {}
    fn exec_action(
        &mut self,
        _host: &mut dyn VendorHostApi,
        _target: &mut NodeIr,
        _act: &ActionIr,
    ) -> Result<(), VendorError> {
        Err(VendorError::Unsupported)
    }
}

/// Zero-copy bridge exposing [`crate::ir::HostApi`] to [`VendorHostApi`] implementations.
pub struct HostApiBridge<'a> {
    host: &'a mut dyn HostApi,
    cfg: HostConfig,
}

impl<'a> HostApiBridge<'a> {
    pub fn new(host: &'a mut dyn HostApi) -> Self {
        let intent = host.intent();
        let state_dir = std::env::var("ZMESH_STATE_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "/etc/zmesh".to_string());
        let cfg = HostConfig {
            local_al_mac: host.local_al_mac(),
            ssid: intent.ssid.clone(),
            passphrase: intent.passphrase.clone(),
            akm_mask: intent.akm_mask.bits(),
            split_band: intent.split_band,
            ssid_5g: intent.ssid_5g.clone(),
            passphrase_5g: intent.passphrase_5g.clone(),
            akm_mask_5g: intent.akm_mask_5g.bits(),
            bridge_if: host.bridge_if().to_string(),
            local_ip: host.local_ip().to_string(),
            now_ms: host.now_ms(),
            pairing_open: host.pairing_open(),
            is_controller: host.is_controller(),
            is_agent_role: host.is_agent_role(),
            state_dir,
        };
        Self { host, cfg }
    }
}

impl<'a> VendorHostApi for HostApiBridge<'a> {
    fn config(&self) -> &HostConfig {
        &self.cfg
    }

    fn send_l2(&mut self, dst_mac: [u8; 6], ethertype: u16, payload: &[u8]) -> Result<(), VendorError> {
        self.host
            .send_l2(dst_mac, ethertype, payload)
            .map_err(VendorError::from)
    }

    fn send_cmdu(
        &mut self,
        dst_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Result<(), VendorError> {
        self.host
            .send_cmdu_frag(dst_mac, msg_type, mid, flags, tlv_buf)
            .map_err(VendorError::from)
    }

    fn find_node(&self, al_mac: [u8; 6]) -> Option<&NodeIr> {
        self.host.find_node(al_mac)
    }

    fn find_node_mut(&mut self, al_mac: [u8; 6]) -> Option<&mut NodeIr> {
        self.host.find_node_mut(al_mac)
    }

    fn find_or_add_node(&mut self, al_mac: [u8; 6], proto_id: &str) -> Option<&mut NodeIr> {
        self.host.find_or_add_node(al_mac, proto_id)
    }

    fn report_client(&mut self, node_al: [u8; 6], cli: &ClientIr) {
        self.host.report_client(node_al, cli);
    }

    fn prune_node_clients(&mut self, node_al: [u8; 6], source_mask: u8, min_seen_ms: u64) {
        self.host.prune_node_clients(node_al, source_mask, min_seen_ms);
    }

    fn next_mid(&mut self) -> u16 {
        self.host.next_mid()
    }

    fn get_node_cred(&self, al_mac: [u8; 6], mgmt_ip: &str) -> Option<NodeCred> {
        self.host.get_node_cred(al_mac, mgmt_ip)
    }

    fn is_node_unbound(&self, al_mac: [u8; 6]) -> bool {
        self.host.is_node_unbound(al_mac)
    }
}

/// Converts a canonical [`crate::ir::RxFrame`] view into a vendor [`RxFrame`] view.
pub(crate) fn vendor_rx_from_ir<'a>(rx: &crate::ir::RxFrame<'a>) -> RxFrame<'a> {
    let tlvs = match rx.tlvs {
        Some(idx) => idx
            .items
            .iter()
            .map(|t| TlvItem {
                tlv_type: t.ty,
                val: t.val,
            })
            .collect(),
        None => Vec::new(),
    };
    RxFrame {
        ethertype: rx.ethertype,
        src_mac: rx.src_mac,
        dst_mac: rx.dst_mac,
        oui: rx.oui,
        msg_type: rx.msg_type,
        payload: rx.payload,
        tlvs,
    }
}

// =========================================================================
// 2. Helper Utilities (Reusing `crate::ir`, `crate::wire_1905`, `crate::lldp`)
// =========================================================================

pub use crate::ir::{
    chan_width_ok, format_mac as format_mac_lower, htmode_parse, is_verified_unicast_bssid,
    mac_is_zero, zmesh_mode_bit as mode_bit,
};
pub use crate::wire_1905::calc_global_opclass;
pub use ferro_sys::libc_ffi::monotonic_ms as mono_ms;

pub fn format_mac_upper(mac: &[u8; 6]) -> String {
    format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Accepts `aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, or bare 12-hex-digit MACs.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let mut nibs = [0u8; 12];
    let mut n = 0usize;
    for b in s.trim().bytes() {
        if b == b':' || b == b'-' {
            continue;
        }
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => 10 + (b - b'a'),
            b'A'..=b'F' => 10 + (b - b'A'),
            _ => return None,
        };
        if n >= 12 {
            return None;
        }
        nibs[n] = v;
        n += 1;
    }
    if n != 12 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        out[i] = (nibs[i * 2] << 4) | nibs[i * 2 + 1];
    }
    Some(out)
}

pub fn contains_icase(hay: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    hay.to_ascii_lowercase()
        .contains(&needle.to_ascii_lowercase())
}

pub fn chan_bit(band: u8, ch: u8) -> Option<u8> {
    crate::ir::zmesh_chan_bit(band, ch).map(|b| b as u8)
}

pub fn radio_cfg_check(r: &RadioIr, set: u8, ch: u8, htmode: &str) -> Result<(), VendorError> {
    crate::ir::radio_cfg_check(r, set, ch, htmode).map_err(VendorError::from)
}

#[allow(clippy::too_many_arguments)]
pub fn build_11k_nr_hex(
    bssid: [u8; 6],
    band: u8,
    ch: u8,
    bw_mhz: u16,
    is_he: bool,
    is_11r: bool,
    with_pref: bool,
    pref: u8,
) -> String {
    core_1905::build_11k_nr_body(&bssid, band, ch, bw_mhz, is_he, is_11r, with_pref, pref)
        .map(|(_, hex)| hex)
        .unwrap_or_default()
}

pub fn tlv_scan<'a>(buf: &'a [u8]) -> Result<Vec<TlvItem<'a>>, VendorError> {
    let idx = core_1905::tlv_scan(buf).map_err(VendorError::from)?;
    Ok(idx
        .items
        .into_iter()
        .map(|t| TlvItem {
            tlv_type: t.ty,
            val: t.val,
        })
        .collect())
}

pub fn tlv_find<'a>(tlvs: &'a [TlvItem<'a>], t: u8) -> Option<&'a [u8]> {
    tlvs.iter().find(|item| item.tlv_type == t).map(|i| i.val)
}

pub fn tlv_find_vendor<'a>(tlvs: &'a [TlvItem<'a>], oui: &[u8; 3]) -> Option<&'a [u8]> {
    tlvs.iter()
        .find(|item| {
            item.tlv_type == TLV_VENDOR_SPECIFIC
                && item.val.len() >= 3
                && &item.val[..3] == oui
        })
        .map(|i| i.val)
}

pub fn realtime_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// =========================================================================
// 3. IEEE 802.1AB LLDP (0x88CC) Adapter over `crate::lldp`
// =========================================================================

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LldpInfo {
    pub has_chassis_mac: bool,
    pub chassis_mac: [u8; 6],
    pub has_port_mac: bool,
    pub port_mac: [u8; 6],
    pub port_ifname: String,
    pub has_ttl: bool,
    pub ttl_sec: u16,
    pub sys_name: String,
    pub sys_descr: String,
    pub mgmt_ipv4: String,
    pub mgmt_ipv6: String,
    pub has_aimesh_oui: bool,
    pub aimesh_subtype: u8,
    pub aimesh_info: Vec<u8>,
}

pub fn lldp_parse(buf: &[u8]) -> Result<LldpInfo, VendorError> {
    let info = core_lldp::lldp_parse(buf).map_err(VendorError::from)?;
    Ok(LldpInfo {
        has_chassis_mac: info.chassis_mac.is_some(),
        chassis_mac: info.chassis_mac.unwrap_or([0; 6]),
        has_port_mac: info.port_mac.is_some(),
        port_mac: info.port_mac.unwrap_or([0; 6]),
        port_ifname: info.port_ifname,
        has_ttl: info.ttl_sec.is_some(),
        ttl_sec: info.ttl_sec.unwrap_or(0),
        sys_name: info.sys_name,
        sys_descr: info.sys_descr,
        mgmt_ipv4: info.mgmt_ipv4,
        mgmt_ipv6: info.mgmt_ipv6,
        has_aimesh_oui: info.has_aimesh_oui,
        aimesh_subtype: info.aimesh_subtype,
        aimesh_info: info.aimesh_info,
    })
}

#[allow(clippy::too_many_arguments)]
pub fn lldp_build(
    chassis_mac: [u8; 6],
    port_ifname: Option<&str>,
    ttl_sec: u16,
    sys_name: Option<&str>,
    sys_descr: Option<&str>,
    opt_ipv4: Option<[u8; 4]>,
    opt_org: Option<([u8; 3], u8, &[u8])>,
) -> Vec<u8> {
    core_lldp::lldp_build(
        &chassis_mac,
        port_ifname,
        ttl_sec,
        sys_name,
        sys_descr,
        opt_ipv4,
        opt_org,
    )
    .unwrap_or_default()
}

// =========================================================================
// 4. Minimal Strict RFC 8259 JSON Parser & Escaper
// =========================================================================

#[derive(Debug, Clone, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Array(Vec<JsonVal>),
    Object(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        match self {
            Self::Object(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_string_lossy(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            Self::Int(i) => Some(i.to_string()),
            Self::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Int(1) => Some(true),
            Self::Int(0) => Some(false),
            Self::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "1" | "true" | "on" | "yes" => Some(true),
                "0" | "false" | "off" | "no" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Array(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn as_obj(&self) -> Option<&[(String, JsonVal)]> {
        match self {
            Self::Object(o) => Some(o.as_slice()),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key)?.as_str()
    }

    pub fn get_string_lossy(&self, key: &str) -> Option<String> {
        self.get(key)?.as_string_lossy()
    }

    pub fn get_i64(&self, key: &str) -> Option<i64> {
        self.get(key)?.as_i64()
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key)?.as_bool()
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    struct P<'a> {
        b: &'a [u8],
        pos: usize,
    }
    impl<'a> P<'a> {
        fn peek(&self) -> Option<u8> {
            self.b.get(self.pos).copied()
        }
        fn skip_ws(&mut self) {
            while let Some(c) = self.peek() {
                if matches!(c, b' ' | b'\t' | b'\r' | b'\n') {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        fn parse_val(&mut self, depth: usize) -> Result<JsonVal, String> {
            if depth > 48 {
                return Err("depth exceeded".into());
            }
            self.skip_ws();
            match self.peek().ok_or_else(|| "eof".to_string())? {
                b'n' => self.lit(b"null", JsonVal::Null),
                b't' => self.lit(b"true", JsonVal::Bool(true)),
                b'f' => self.lit(b"false", JsonVal::Bool(false)),
                b'"' => self.parse_str().map(JsonVal::Str),
                b'[' => self.parse_arr(depth + 1),
                b'{' => self.parse_obj(depth + 1),
                b'-' | b'0'..=b'9' => self.parse_num(),
                c => Err(format!("unexpected byte 0x{c:02x}")),
            }
        }
        fn lit(&mut self, pat: &[u8], v: JsonVal) -> Result<JsonVal, String> {
            if self.b[self.pos..].starts_with(pat) {
                self.pos += pat.len();
                Ok(v)
            } else {
                Err("invalid literal".into())
            }
        }
        fn parse_str(&mut self) -> Result<String, String> {
            if self.peek() != Some(b'"') {
                return Err("expected quote".into());
            }
            self.pos += 1;
            let mut out = String::new();
            while self.pos < self.b.len() {
                let c = self.b[self.pos];
                if c == b'"' {
                    self.pos += 1;
                    return Ok(out);
                }
                if c == b'\\' {
                    self.pos += 1;
                    let esc = *self.b.get(self.pos).ok_or_else(|| "eof esc".to_string())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            if self.pos + 4 > self.b.len() {
                                return Err("short unicode".into());
                            }
                            let hex = std::str::from_utf8(&self.b[self.pos..self.pos + 4])
                                .map_err(|_| "bad utf8")?;
                            let code = u16::from_str_radix(hex, 16).map_err(|_| "bad hex")?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(code as u32) {
                                out.push(ch);
                            }
                        }
                        other => out.push(other as char),
                    }
                    continue;
                }
                let rest = std::str::from_utf8(&self.b[self.pos..]).map_err(|_| "bad utf8")?;
                let ch = rest.chars().next().ok_or_else(|| "eof str".to_string())?;
                out.push(ch);
                self.pos += ch.len_utf8();
            }
            Err("unterminated string".into())
        }
        fn parse_num(&mut self) -> Result<JsonVal, String> {
            let start = self.pos;
            if self.peek() == Some(b'-') {
                self.pos += 1;
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            let mut is_float = false;
            if self.peek() == Some(b'.') {
                is_float = true;
                self.pos += 1;
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            if matches!(self.peek(), Some(b'e' | b'E')) {
                is_float = true;
                self.pos += 1;
                if matches!(self.peek(), Some(b'+' | b'-')) {
                    self.pos += 1;
                }
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            let s = std::str::from_utf8(&self.b[start..self.pos]).map_err(|_| "bad num")?;
            if is_float {
                let f = s.parse::<f64>().map_err(|_| "bad float")?;
                if !f.is_finite() {
                    return Err("non-finite".into());
                }
                Ok(JsonVal::Float(f))
            } else {
                s.parse::<i64>()
                    .map(JsonVal::Int)
                    .map_err(|_| "bad int".into())
            }
        }
        fn parse_arr(&mut self, depth: usize) -> Result<JsonVal, String> {
            self.pos += 1;
            let mut items = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b']') {
                self.pos += 1;
                return Ok(JsonVal::Array(items));
            }
            loop {
                items.push(self.parse_val(depth)?);
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                        self.skip_ws();
                    }
                    Some(b']') => {
                        self.pos += 1;
                        return Ok(JsonVal::Array(items));
                    }
                    _ => return Err("expected , or ]".into()),
                }
            }
        }
        fn parse_obj(&mut self, depth: usize) -> Result<JsonVal, String> {
            self.pos += 1;
            let mut pairs = Vec::new();
            self.skip_ws();
            if self.peek() == Some(b'}') {
                self.pos += 1;
                return Ok(JsonVal::Object(pairs));
            }
            loop {
                self.skip_ws();
                let k = self.parse_str()?;
                self.skip_ws();
                if self.peek() != Some(b':') {
                    return Err("expected :".into());
                }
                self.pos += 1;
                let v = self.parse_val(depth)?;
                pairs.push((k, v));
                self.skip_ws();
                match self.peek() {
                    Some(b',') => {
                        self.pos += 1;
                        self.skip_ws();
                    }
                    Some(b'}') => {
                        self.pos += 1;
                        return Ok(JsonVal::Object(pairs));
                    }
                    _ => return Err("expected , or }".into()),
                }
            }
        }
    }

    let mut p = P {
        b: input.as_bytes(),
        pos: 0,
    };
    let val = p.parse_val(0)?;
    p.skip_ws();
    if p.pos != p.b.len() {
        return Err("trailing characters".into());
    }
    Ok(val)
}

// =========================================================================
// 5. Portable Scalar Crypto Re-Exports (Delegated to `crate::crypto`)
// =========================================================================

pub use crate::crypto::{
    aes128_cbc_encrypt_pkcs7 as aes128_cbc_seal_padded,
    aes256_ecb_encrypt_pkcs7 as aes256_ecb_seal_padded, crc32 as crc32_ieee, crc32_raw0,
    ct_eq as consttime_eq, derive_ft_kh_key, hmac_sha1, hmac_sha256, hmac_sha256_spans,
    lzma1_compress, md5, pbkdf2_hmac_sha1, rng_fill as rng_bytes, sha256, wsc_kdf_keys,
    zeroize_slice as wipe_secret, MODP1536_BYTES as MODP1536_LEN, RSA2048_BYTES,
};

pub fn sha256_spans(spans: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    for sp in spans {
        h.update(sp);
    }
    h.finalize()
}

pub fn sha1_spans(spans: &[&[u8]]) -> [u8; 20] {
    let mut h = Sha1::new();
    for sp in spans {
        h.update(sp);
    }
    h.finalize()
}

pub fn aes128_cbc_open_padded(
    key: &[u8; 16],
    iv: &[u8; 16],
    ct: &[u8],
) -> Result<Vec<u8>, VendorError> {
    crypto::aes128_cbc_decrypt_pkcs7(key, iv, ct).map_err(VendorError::from)
}

pub fn aes256_ecb_open_padded(key: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, VendorError> {
    crypto::aes256_ecb_decrypt_pkcs7(key, ct).map_err(VendorError::from)
}

pub fn aes128_ccm_encrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    pt: &[u8],
    tag_len: usize,
) -> Result<(Vec<u8>, Vec<u8>), VendorError> {
    crypto::aes128_ccm_encrypt(key, nonce, aad, pt, tag_len).map_err(VendorError::from)
}

pub fn aes128_ccm_decrypt(
    key: &[u8; 16],
    nonce: &[u8],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8],
) -> Result<Vec<u8>, VendorError> {
    crypto::aes128_ccm_decrypt(key, nonce, aad, ct, tag).map_err(VendorError::from)
}

pub fn dh1536_pubkey(secret: &[u8; MODP1536_LEN]) -> Result<[u8; MODP1536_LEN], VendorError> {
    crypto::dh1536_pubkey(secret).map_err(VendorError::from)
}

pub fn dh1536_shared(
    secret: &[u8; MODP1536_LEN],
    peer_pub: &[u8; MODP1536_LEN],
) -> Result<[u8; MODP1536_LEN], VendorError> {
    crypto::dh1536_shared(secret, peer_pub).map_err(VendorError::from)
}

/// Thin wrapper over [`crate::crypto::Rsa2048Key`] preserving method ergonomics for AiMesh.
pub struct Rsa2048Key(crypto::Rsa2048Key);

impl Rsa2048Key {
    pub fn keygen() -> Result<Self, VendorError> {
        crypto::rsa2048_keygen()
            .map(Self)
            .map_err(VendorError::from)
    }

    pub fn export_spki_pem(&self) -> Result<String, VendorError> {
        crypto::rsa2048_export_spki_pem(&self.0).map_err(VendorError::from)
    }

    pub fn import_spki_pem(pem: &str) -> Result<([u8; RSA2048_BYTES], u32), VendorError> {
        crypto::rsa2048_import_spki_pem(pem).map_err(VendorError::from)
    }

    pub fn pub_encrypt_pkcs1(
        n_be: &[u8; RSA2048_BYTES],
        e: u32,
        input: &[u8],
    ) -> Result<[u8; RSA2048_BYTES], VendorError> {
        crypto::rsa2048_pub_encrypt_pkcs1(n_be, e, input).map_err(VendorError::from)
    }

    pub fn priv_decrypt_pkcs1(&self, ct: &[u8; RSA2048_BYTES]) -> Result<Vec<u8>, VendorError> {
        crypto::rsa2048_priv_decrypt_pkcs1(&self.0, ct).map_err(VendorError::from)
    }
}

// =========================================================================
// 6. Vendor Registry (Highest-Score Dispatch)
// =========================================================================

pub struct VendorRegistry {
    pub profiles: profiles::ProfileStore,
    #[cfg(any(test, feature = "proto-tplink"))]
    pub tplink: tplink_tpds::TplinkTpdsEngine,
    #[cfg(any(test, feature = "proto-owrt-ubus"))]
    pub owrt_ubus: owrt_ubus::OwrtUbusEngine,
    #[cfg(any(test, feature = "proto-aimesh"))]
    pub aimesh: aimesh::AiMeshEngine,
}

impl VendorRegistry {
    pub fn new(profile_dir: Option<&std::path::Path>) -> Self {
        let profiles = match profile_dir {
            Some(d) => profiles::ProfileStore::load_with_override_dir(d),
            None => profiles::ProfileStore::load_embedded(),
        }
        .unwrap_or_default();
        Self {
            profiles,
            #[cfg(any(test, feature = "proto-tplink"))]
            tplink: tplink_tpds::TplinkTpdsEngine::new(),
            #[cfg(any(test, feature = "proto-owrt-ubus"))]
            owrt_ubus: owrt_ubus::OwrtUbusEngine::new(),
            #[cfg(any(test, feature = "proto-aimesh"))]
            aimesh: aimesh::AiMeshEngine::new(),
        }
    }

    /// Match frame against all enabled vendor modules; highest score wins (e.g. AiMesh 92 > OWRT 75).
    #[allow(unused_variables, unused_mut)]
    pub fn translate_rx(&self, rx: &RxFrame<'_>) -> Result<IrEvent, VendorError> {
        let mut best_score = 0u8;
        let mut best_id = "";
        #[cfg(any(test, feature = "proto-tplink"))]
        {
            let s = self.tplink.match_frame(rx);
            if s > best_score {
                best_score = s;
                best_id = "tplink_tpds";
            }
        }
        #[cfg(any(test, feature = "proto-aimesh"))]
        {
            let s = self.aimesh.match_frame(rx);
            if s > best_score {
                best_score = s;
                best_id = "aimesh";
            }
        }
        #[cfg(any(test, feature = "proto-owrt-ubus"))]
        {
            let s = self.owrt_ubus.match_frame(rx);
            if s > best_score {
                best_score = s;
                best_id = "owrt_ubus";
            }
        }
        if best_score == 0 {
            return Err(VendorError::Unsupported);
        }
        match best_id {
            #[cfg(any(test, feature = "proto-tplink"))]
            "tplink_tpds" => self.tplink.decode_to_ir(rx),
            #[cfg(any(test, feature = "proto-aimesh"))]
            "aimesh" => self.aimesh.decode_to_ir(rx),
            #[cfg(any(test, feature = "proto-owrt-ubus"))]
            "owrt_ubus" => self.owrt_ubus.decode_to_ir(rx),
            _ => Err(VendorError::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_kats_sha256_sha1_md5_crc32_aes_ccm_dh_lzma() {
        // SHA-256("abc")
        let d256 = sha256(b"abc");
        assert_eq!(
            d256,
            [
                0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d,
                0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10,
                0xff, 0x61, 0xf2, 0x00, 0x15, 0xad
            ]
        );
        // SHA-1("abc")
        let d1 = sha1_spans(&[b"abc"]);
        assert_eq!(
            d1,
            [
                0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78,
                0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
            ]
        );
        // MD5("abc")
        let dm = md5(b"abc");
        assert_eq!(
            dm,
            [
                0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28,
                0xe1, 0x7f, 0x72
            ]
        );
        // CRC32 IEEE vs raw0
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_ne!(crc32_raw0(0, b"ABCD"), crc32_ieee(b"ABCD"));

        // FIPS 197 AES-128 single block via CBC with 0 IV
        let k128 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let ct = aes128_cbc_seal_padded(&k128, &[0; 16], &pt);
        assert_eq!(
            &ct[..16],
            &[
                0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70,
                0xb4, 0xc5, 0x5a
            ]
        );
        assert_eq!(aes128_cbc_open_padded(&k128, &[0; 16], &ct).unwrap(), pt);

        // FIPS 197 AES-256 single block via ECB
        let mut k256 = [0u8; 32];
        for (i, b) in k256.iter_mut().enumerate() {
            *b = i as u8;
        }
        let ct256 = aes256_ecb_seal_padded(&k256, &pt);
        assert_eq!(
            &ct256[..16],
            &[
                0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b,
                0x49, 0x60, 0x89
            ]
        );
        assert_eq!(aes256_ecb_open_padded(&k256, &ct256).unwrap(), pt);

        // AES-128-CCM round-trip & tamper detection
        let (ccm_ct, ccm_tag) =
            aes128_ccm_encrypt(&k128, b"12345678", b"aad-header", b"hello tpds", 16).unwrap();
        let dec = aes128_ccm_decrypt(&k128, b"12345678", b"aad-header", &ccm_ct, &ccm_tag).unwrap();
        assert_eq!(dec, b"hello tpds");
        let mut bad_tag = ccm_tag.clone();
        bad_tag[0] ^= 1;
        assert!(aes128_ccm_decrypt(&k128, b"12345678", b"aad-header", &ccm_ct, &bad_tag).is_err());

        // RFC 3526 MODP-1536 DH agreement
        let mut sa = [0u8; MODP1536_LEN];
        let mut sb = [0u8; MODP1536_LEN];
        sa[MODP1536_LEN - 1] = 0x55;
        sa[0] = 0x81;
        sb[MODP1536_LEN - 1] = 0x33;
        sb[0] = 0x91;
        let pa = dh1536_pubkey(&sa).unwrap();
        let pb = dh1536_pubkey(&sb).unwrap();
        assert_eq!(dh1536_shared(&sa, &pb).unwrap(), dh1536_shared(&sb, &pa).unwrap());

        // LZMA1 FORMAT_ALONE header check
        let lz = lzma1_compress(b"{\"wireless\":true}");
        assert!(lz.len() >= 18);
        assert_eq!(&lz[..5], &[0x00, 0x00, 0x10, 0x00, 0x00]);
        assert_eq!(u64::from_le_bytes(lz[5..13].try_into().unwrap()), 17);

        // FT-SAE KH key derivation
        let kh = derive_ft_kh_key("SuperSecretPass", 0x5A4D, "ZMesh").unwrap();
        assert_eq!(kh.len(), 32);
        assert_eq!(kh, derive_ft_kh_key("SuperSecretPass", 0x5A4D, "ZMesh").unwrap());
    }

    #[test]
    fn registry_lldp_priority_aimesh_92_beats_owrt_75() {
        let reg = VendorRegistry::new(None);
        let mac = [0xF8, 0x32, 0xE4, 0xAA, 0xBB, 0x02];
        let lldp_ai = lldp_build(
            mac,
            Some("eth0"),
            120,
            Some("QWRT-Node"),
            Some("QWRT 25.12.2 r26.12.20 @ QWRT"),
            Some([192, 168, 1, 3]),
            Some((AIMESH_OUI, 0x01, b"RE")),
        );
        let rx_ai = RxFrame {
            ethertype: ETH_P_LLDP,
            src_mac: mac,
            dst_mac: [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E],
            oui: None,
            msg_type: 0,
            payload: &lldp_ai,
            tlvs: Vec::new(),
        };
        let ev = reg.translate_rx(&rx_ai).unwrap();
        assert_eq!(ev.source_proto, "aimesh");
        assert_eq!(ev.node.vendor, "QWRT (QMesh)");

        let lldp_owrt = lldp_build(
            mac,
            Some("eth0"),
            120,
            Some("QWRT-Legacy"),
            Some("QWRT 25.12.2 r26.12.05 @ QWRT"),
            Some([192, 168, 1, 3]),
            None,
        );
        let rx_owrt = RxFrame {
            ethertype: ETH_P_LLDP,
            src_mac: mac,
            dst_mac: [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E],
            oui: None,
            msg_type: 0,
            payload: &lldp_owrt,
            tlvs: Vec::new(),
        };
        let ev2 = reg.translate_rx(&rx_owrt).unwrap();
        assert_eq!(ev2.source_proto, "owrt_ubus");
        assert_eq!(ev2.node.vendor, "QWRT");
    }
}
