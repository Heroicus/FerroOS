// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust EasyMesh R2 + ZMesh-Ext v1 dual-mode agent state machine.
//!
//! Self-contained (`std` only) core implementing:
//! - Agent lifecycle FSM (`Unbound -> Searching -> Onboarding -> Bound -> Applying2Pc -> Rollback`)
//! - Controller pinning with 180 s expiry and takeover protection
//! - Periodic AP-Autoconfig Search and AP-Metrics heartbeat scheduling
//! - Two-phase commit (2PC) apply with dead-man's switch automatic rollback
//! - Per-MAC ACL block timers strictly capped at 32 entries per band
//! - Clean `SIGINT`/`SIGTERM` shutdown signaling

use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

/// IEEE 1905.1a EtherType.
pub const ETH_P_1905: u16 = 0x893A;
/// IEEE 1905.1a nearest-bridge multicast MAC (`01:80:C2:00:00:13`).
pub const MCAST_1905_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x13];
/// IEEE 1905.1a CMDU header length (8 bytes).
pub const CMDU_HDR_LEN: usize = 8;
pub const CMDU_FLAG_LAST_FRAG: u8 = 0x80;
pub const CMDU_FLAG_RELAY: u8 = 0x40;

// IEEE 1905.1 / EasyMesh R2 CMDU message types
pub const CMDU_TOPO_DISCOVERY: u16 = 0x0000;
pub const CMDU_TOPO_NOTIFICATION: u16 = 0x0001;
pub const CMDU_TOPO_QUERY: u16 = 0x0002;
pub const CMDU_TOPO_RESPONSE: u16 = 0x0003;
pub const CMDU_VENDOR_SPECIFIC: u16 = 0x0004;
pub const CMDU_AP_AUTOCFG_SEARCH: u16 = 0x0007;
pub const CMDU_AP_AUTOCFG_RESP: u16 = 0x0008;
pub const CMDU_AP_AUTOCFG_WSC: u16 = 0x0009;
pub const CMDU_AP_AUTOCFG_RENEW: u16 = 0x000A;
pub const CMDU_1905_ACK: u16 = 0x8000;
pub const CMDU_AP_CAP_QUERY: u16 = 0x8001;
pub const CMDU_AP_CAP_REPORT: u16 = 0x8002;
pub const CMDU_AP_METRICS_QUERY: u16 = 0x800B;
pub const CMDU_AP_METRICS_RESP: u16 = 0x800C;
pub const CMDU_CLIENT_STEER_REQ: u16 = 0x8014;
pub const CMDU_CLIENT_STEER_BTM: u16 = 0x8015;
pub const CMDU_CLIENT_ASSOC_CTRL: u16 = 0x8016;

// IEEE 1905.1 / Multi-AP TLV types
pub const TLV_EOM: u8 = 0x00;
pub const TLV_AL_MAC: u8 = 0x01;
pub const TLV_MAC_ADDR: u8 = 0x02;
pub const TLV_VENDOR_SPECIFIC: u8 = 0x0B;
pub const TLV_SEARCHED_ROLE: u8 = 0x0D;
pub const TLV_AUTOCFG_FREQ_BAND: u8 = 0x0E;
pub const TLV_SUPPORTED_ROLE: u8 = 0x0F;
pub const TLV_SUPPORTED_FREQ_BAND: u8 = 0x10;
pub const TLV_WSC: u8 = 0x11;
pub const TLV_SUPPORTED_SERVICE: u8 = 0x80;
pub const TLV_SEARCHED_SERVICE: u8 = 0x81;
pub const TLV_AP_METRICS: u8 = 0x94;
pub const TLV_STEERING_REQ: u8 = 0x9B;
pub const TLV_CLIENT_ASSOC_CTRL: u8 = 0x9D;
pub const TLV_MULTIAP_PROFILE: u8 = 0xB3;

pub const ROLE_REGISTRAR: u8 = 0x00;
pub const MAP_SVC_CONTROLLER: u8 = 0x00;
pub const MAP_SVC_AGENT: u8 = 0x01;
pub const MAP_PROFILE_R2: u8 = 0x02;

// ZMesh-Ext v1 (LAA OUI 02:5A:4D)
pub const ZMESH_EXT_OUI: [u8; 3] = [0x02, 0x5A, 0x4D];
pub const ZMESH_EXT_MAGIC: u8 = 0x5A;
pub const ZMESH_EXT_VERSION: u8 = 0x01;
pub const ZMESH_EXT_HDR_LEN: usize = 7;

pub const ZMESH_EXT_CAP_EASYMESH_R2: u32 = 1 << 0;
pub const ZMESH_EXT_CAP_WSC_M1M2: u32 = 1 << 1;
pub const ZMESH_EXT_CAP_IR_DELTA: u32 = 1 << 2;
pub const ZMESH_EXT_CAP_2PC_ROLLBACK: u32 = 1 << 3;
pub const ZMESH_EXT_CAP_ROAM_STEER: u32 = 1 << 4;
pub const ZMESH_EXT_CAP_MULTI_SSID_VLAN: u32 = 1 << 5;
pub const ZMESH_EXT_CAP_UDP_FALLBACK: u32 = 1 << 6;
pub const ZMESH_EXT_CAP_CONTROLLER_READY: u32 = 1 << 7;
pub const ZMESH_EXT_CAP_WSC_PER_BAND: u32 = 1 << 8;
pub const ZMESH_EXT_CAP_BACKHAUL: u32 = 1 << 9;
pub const ZMESH_EXT_CAP_RADIO_CFG: u32 = 1 << 10;

// Unified AKM bitmask
pub const AKM_PSK2: u8 = 0x01;
pub const AKM_SAE: u8 = 0x02;
pub const AKM_PSK2_SAE: u8 = 0x03;
pub const AKM_OPEN: u8 = 0x04;
pub const AKM_OWE: u8 = 0x08;
pub const AKM_F_SAE_COMPAT: u8 = 0x10;
pub const AKM_SAE_COMPAT: u8 = AKM_PSK2_SAE | AKM_F_SAE_COMPAT;

// Timing constants
/// Controller pin expiry: 180 s (3x the 60 s 1905.1 discovery period).
pub const CTRL_PIN_TIMEOUT_MS: u64 = 180_000;
/// Periodic re-sync request window for configured agents.
pub const CONFIG_DUE_MS: u64 = 120_000;
/// Default 2PC dead-man's switch timeout in seconds.
pub const DEFAULT_2PC_DEADLINE_SEC: u16 = 45;
/// Periodic AP-Autoconfig Search cadence while unbound/searching.
pub const SEARCH_INTERVAL_MS: u64 = 10_000;
/// Periodic AP-Metrics heartbeat cadence while bound.
pub const HEARTBEAT_INTERVAL_MS: u64 = 30_000;
/// Window during which an in-flight WSC M1 awaits its M2.
pub const WSC_INFLIGHT_MS: u64 = 5_000;
/// Maximum simultaneous per-MAC ACL block timers allowed per frequency band.
pub const MAX_ACL_BLOCKS_PER_BAND: usize = 32;

// ----------------------------------------------------------------------------
// Clean SIGINT / SIGTERM shutdown flag
// ----------------------------------------------------------------------------

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn on_term_signal(_sig: std::ffi::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[cfg(unix)]
extern "C" {
    fn signal(sig: std::ffi::c_int, handler: usize) -> usize;
}

/// Installs `SIGINT` and `SIGTERM` handlers that set the cooperative stop flag.
pub fn install_signal_handlers() {
    #[cfg(unix)]
    unsafe {
        const SIGINT: std::ffi::c_int = 2;
        const SIGTERM: std::ffi::c_int = 15;
        let _ = signal(SIGINT, on_term_signal as *const () as usize);
        let _ = signal(SIGTERM, on_term_signal as *const () as usize);
    }
}

/// Programmatically requests graceful shutdown (also triggered by `SIGINT`/`SIGTERM`).
pub fn request_shutdown() {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Returns `true` if shutdown was requested via signal or API.
pub fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

/// Clears the cooperative shutdown flag (useful for tests or re-init).
pub fn reset_shutdown_flag() {
    SHUTDOWN_REQUESTED.store(false, Ordering::SeqCst);
}

// ----------------------------------------------------------------------------
// Core Domain Types
// ----------------------------------------------------------------------------

/// Frequency band identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Band {
    Band2G = 0,
    Band5G = 1,
    Band6G = 2,
}

impl Band {
    pub fn from_1905_code(code: u8) -> Option<Self> {
        match code {
            0x00 => Some(Self::Band2G),
            0x01 => Some(Self::Band5G),
            0x04 => Some(Self::Band6G),
            _ => None,
        }
    }

    pub fn to_1905_code(self) -> u8 {
        match self {
            Self::Band2G => 0x00,
            Self::Band5G => 0x01,
            Self::Band6G => 0x04,
        }
    }

    pub fn mask_bit(self) -> u8 {
        1u8 << (self as u8)
    }

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Band2G => "2g",
            Self::Band5G => "5g",
            Self::Band6G => "6g",
        }
    }
}

/// Dual-mode protocol operating mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProtoMode {
    EasyMeshStd,
    ZMeshExt,
}

/// ZMesh-Ext v1 TLV subtype codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExtSubtype {
    Caps = 0x01,
    IntentDelta = 0x02,
    TwoPcCtrl = 0x03,
    RoamSteer = 0x04,
    Telemetry = 0x05,
    AuthMac = 0x06,
    PortState = 0x07,
    Serial = 0x08,
    RoamFlush = 0x09,
    NeighborList = 0x0A,
    FtConfig = 0x0B,
    RadioState = 0x0C,
}

impl ExtSubtype {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::Caps),
            0x02 => Some(Self::IntentDelta),
            0x03 => Some(Self::TwoPcCtrl),
            0x04 => Some(Self::RoamSteer),
            0x05 => Some(Self::Telemetry),
            0x06 => Some(Self::AuthMac),
            0x07 => Some(Self::PortState),
            0x08 => Some(Self::Serial),
            0x09 => Some(Self::RoamFlush),
            0x0A => Some(Self::NeighborList),
            0x0B => Some(Self::FtConfig),
            0x0C => Some(Self::RadioState),
            _ => None,
        }
    }
}

/// Two-phase commit control phases.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TwoPcPhase {
    Prepare = 1,
    Ack = 2,
    Commit = 3,
    Rollback = 4,
    Nack = 5,
}

impl TwoPcPhase {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Prepare),
            2 => Some(Self::Ack),
            3 => Some(Self::Commit),
            4 => Some(Self::Rollback),
            5 => Some(Self::Nack),
            _ => None,
        }
    }
}

/// Agent finite-state machine states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentState {
    Unbound,
    Searching,
    Onboarding,
    Bound,
    Applying2Pc,
    Rollback,
}

impl AgentState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unbound => "unbound",
            Self::Searching => "searching",
            Self::Onboarding => "onboarding",
            Self::Bound => "bound",
            Self::Applying2Pc => "applying_2pc",
            Self::Rollback => "rollback",
        }
    }
}

/// Errors returned by agent core or backends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentError {
    InvalidArgument(String),
    ParseError(String),
    CapacityExceeded(String),
    BackendFailed(String),
    StateError(String),
    Io(String),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(s) => write!(f, "invalid argument: {}", s),
            Self::ParseError(s) => write!(f, "parse error: {}", s),
            Self::CapacityExceeded(s) => write!(f, "capacity exceeded: {}", s),
            Self::BackendFailed(s) => write!(f, "backend error: {}", s),
            Self::StateError(s) => write!(f, "state error: {}", s),
            Self::Io(s) => write!(f, "io error: {}", s),
        }
    }
}

/// Radio hardware/runtime description reported by a backend.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioInfo {
    pub ruid: [u8; 6],
    pub bssid: [u8; 6],
    pub band: Band,
    pub channel: u8,
    pub bw_mhz: u16,
    pub txpower_dbm: i8,
    pub phy_name: String,
    pub ifname: String,
    pub ssid: String,
    pub country: String,
    pub htmode: String,
    pub up: bool,
    pub disabled: bool,
    pub util: u8,
    pub sta_count: u16,
}

/// Associated STA link telemetry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaMetric {
    pub mac: [u8; 6],
    pub bssid: [u8; 6],
    pub ifname: String,
    pub band: Band,
    pub rssi_dbm: i8,
    pub rcpi: u8,
    pub tx_mbps: u16,
    pub rx_mbps: u16,
}

/// 802.11k neighbor report entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NeighborEntry {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub op_class: u8,
    pub channel: u8,
    pub band: Band,
    pub nr_hex: String,
}

/// Per-radio tuning parameters inside an intent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioConfigIntent {
    pub band: Band,
    pub channel: Option<u8>,
    pub htmode: Option<String>,
    pub txpower_dbm: Option<i8>,
    pub disabled: Option<bool>,
}

/// Canonical Mesh configuration intent pushed by the controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentIr {
    pub tx_id: u32,
    pub ssid: String,
    pub passphrase: String,
    pub akm_mask: u8,
    pub channel_2g: u8,
    pub channel_5g: u8,
    pub htmode_2g: Option<String>,
    pub htmode_5g: Option<String>,
    pub band_steering: bool,
    pub roam_11k: bool,
    pub roam_11v: bool,
    pub roam_11r: bool,
    pub mdid: u16,
    /// `0` = all bands, otherwise bitmask (`bit0=2.4G`, `bit1=5G`, `bit2=6G`).
    pub band_mask: u8,
    pub radio_cfgs: Vec<RadioConfigIntent>,
}

impl Default for IntentIr {
    fn default() -> Self {
        Self {
            tx_id: 0,
            ssid: String::new(),
            passphrase: String::new(),
            akm_mask: AKM_PSK2_SAE,
            channel_2g: 0,
            channel_5g: 0,
            htmode_2g: None,
            htmode_5g: None,
            band_steering: true,
            roam_11k: true,
            roam_11v: true,
            roam_11r: false,
            mdid: 0x4D53,
            band_mask: 0,
            radio_cfgs: Vec::new(),
        }
    }
}

/// Client steering (802.11v BTM) request from the controller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoamReqIr {
    pub sta_mac: [u8; 6],
    pub src_bssid: [u8; 6],
    pub dst_bssid: [u8; 6],
    pub dst_channel: u8,
    pub dst_op_class: u8,
    pub disassoc_timer: u16,
    pub ifname: String,
    pub cand_nr_hex: Vec<String>,
}

/// Outcome summary of applying an intent on a device backend.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ApplyReport {
    pub changed_sections: usize,
    pub ft_11r_suppressed_by_mlo: bool,
    pub background_radar_disabled: bool,
    pub notes: Vec<String>,
}

/// Device backend abstraction implemented by `ZwrtBackend` and test mocks.
pub trait AgentBackend {
    fn id(&self) -> &str;
    fn probe_radios(&mut self) -> Result<Vec<RadioInfo>, AgentError>;
    fn apply_intent(&mut self, intent: &IntentIr) -> Result<ApplyReport, AgentError>;
    fn confirm_2pc(&mut self, tx_id: u32) -> Result<(), AgentError>;
    fn rollback(&mut self, tx_id: u32) -> Result<(), AgentError>;
    fn send_btm(&mut self, req: &RoamReqIr) -> Result<(), AgentError>;
    fn assoc_ctrl(&mut self, sta_mac: [u8; 6], ifname: &str, block: bool)
        -> Result<(), AgentError>;
    fn collect_stas(&mut self) -> Result<Vec<StaMetric>, AgentError>;
    fn sync_neighbors(&mut self, entries: &[NeighborEntry]) -> Result<(), AgentError>;
}

// ----------------------------------------------------------------------------
// Per-MAC ACL Block Timers (capped at 32 per band)
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AclBlockEntry {
    pub band: Band,
    pub sta_mac: [u8; 6],
    pub ifname: String,
    pub expire_ms: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AclInsertOutcome {
    Inserted,
    Refreshed,
}

/// Fixed-capacity per-band ACL block table enforcing `<= 32` entries per band.
#[derive(Clone, Debug, Default)]
pub struct AclBlockTable {
    bands: [Vec<AclBlockEntry>; 3],
}

impl AclBlockTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn block_sta(
        &mut self,
        band: Band,
        sta_mac: [u8; 6],
        ifname: &str,
        duration_ms: u64,
        now_ms: u64,
    ) -> Result<AclInsertOutcome, AgentError> {
        if duration_ms == 0 {
            return Err(AgentError::InvalidArgument(
                "ACL block duration must be > 0".into(),
            ));
        }
        let expire_ms = now_ms.saturating_add(duration_ms);
        let list = &mut self.bands[band.index()];
        list.retain(|e| e.expire_ms > now_ms);

        if let Some(existing) = list.iter_mut().find(|e| e.sta_mac == sta_mac) {
            existing.ifname = ifname.to_string();
            existing.expire_ms = expire_ms;
            return Ok(AclInsertOutcome::Refreshed);
        }

        if list.len() >= MAX_ACL_BLOCKS_PER_BAND {
            return Err(AgentError::CapacityExceeded(format!(
                "band {} ACL block table full (cap {})",
                band.as_str(),
                MAX_ACL_BLOCKS_PER_BAND
            )));
        }

        list.push(AclBlockEntry {
            band,
            sta_mac,
            ifname: ifname.to_string(),
            expire_ms,
        });
        Ok(AclInsertOutcome::Inserted)
    }

    pub fn unblock_sta(&mut self, band: Band, sta_mac: [u8; 6]) -> Option<AclBlockEntry> {
        let list = &mut self.bands[band.index()];
        if let Some(pos) = list.iter().position(|e| e.sta_mac == sta_mac) {
            Some(list.remove(pos))
        } else {
            None
        }
    }

    pub fn expire(&mut self, now_ms: u64) -> Vec<AclBlockEntry> {
        let mut expired = Vec::new();
        for list in &mut self.bands {
            let mut i = 0;
            while i < list.len() {
                if list[i].expire_ms <= now_ms {
                    expired.push(list.remove(i));
                } else {
                    i += 1;
                }
            }
        }
        expired
    }

    pub fn drain_all(&mut self) -> Vec<AclBlockEntry> {
        let mut all = Vec::new();
        for list in &mut self.bands {
            all.append(list);
        }
        all
    }

    pub fn active_count(&self, band: Band) -> usize {
        self.bands[band.index()].len()
    }

    pub fn total_active(&self) -> usize {
        self.bands.iter().map(Vec::len).sum()
    }

    pub fn is_blocked(&self, band: Band, sta_mac: [u8; 6], now_ms: u64) -> bool {
        self.bands[band.index()]
            .iter()
            .any(|e| e.sta_mac == sta_mac && e.expire_ms > now_ms)
    }
}

// ----------------------------------------------------------------------------
// Minimal Self-Contained IEEE 1905.1a + ZMesh-Ext v1 Codec
// ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmduHeader {
    pub version: u8,
    pub msg_type: u16,
    pub mid: u16,
    pub fid: u8,
    pub flags: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlvItem {
    pub tlv_type: u8,
    pub value: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedCmdu {
    pub hdr: CmduHeader,
    pub tlvs: Vec<TlvItem>,
}

impl ParsedCmdu {
    pub fn find_tlv(&self, tlv_type: u8) -> Option<&[u8]> {
        self.tlvs
            .iter()
            .find(|t| t.tlv_type == tlv_type)
            .map(|t| t.value.as_slice())
    }

    pub fn find_all_tlvs(&self, tlv_type: u8) -> Vec<&[u8]> {
        self.tlvs
            .iter()
            .filter(|t| t.tlv_type == tlv_type)
            .map(|t| t.value.as_slice())
            .collect()
    }

    /// Finds the payload after the 7-byte ZMesh-Ext v1 header for `subtype`.
    pub fn find_ext_sub(&self, subtype: ExtSubtype) -> Option<(u8, &[u8])> {
        for t in &self.tlvs {
            if t.tlv_type == TLV_VENDOR_SPECIFIC
                && t.value.len() >= ZMESH_EXT_HDR_LEN
                && t.value[0..3] == ZMESH_EXT_OUI
                && t.value[3] == ZMESH_EXT_MAGIC
                && t.value[4] == ZMESH_EXT_VERSION
                && t.value[5] == subtype as u8
            {
                return Some((t.value[6], &t.value[ZMESH_EXT_HDR_LEN..]));
            }
        }
        None
    }
}

/// Parses an IEEE 1905.1a CMDU buffer (starting at the 8-byte CMDU header).
pub fn parse_cmdu(buf: &[u8]) -> Result<ParsedCmdu, AgentError> {
    if buf.len() < CMDU_HDR_LEN {
        return Err(AgentError::ParseError("CMDU shorter than 8 bytes".into()));
    }
    let hdr = CmduHeader {
        version: buf[0],
        msg_type: u16::from_be_bytes([buf[2], buf[3]]),
        mid: u16::from_be_bytes([buf[4], buf[5]]),
        fid: buf[6],
        flags: buf[7],
    };
    let mut tlvs = Vec::new();
    let mut pos = CMDU_HDR_LEN;
    while pos + 3 <= buf.len() {
        let tlv_type = buf[pos];
        let tlv_len = u16::from_be_bytes([buf[pos + 1], buf[pos + 2]]) as usize;
        pos += 3;
        if tlv_type == TLV_EOM {
            break;
        }
        if pos + tlv_len > buf.len() {
            return Err(AgentError::ParseError(format!(
                "TLV 0x{:02x} truncated (need {}, have {})",
                tlv_type,
                tlv_len,
                buf.len() - pos
            )));
        }
        tlvs.push(TlvItem {
            tlv_type,
            value: buf[pos..pos + tlv_len].to_vec(),
        });
        pos += tlv_len;
    }
    Ok(ParsedCmdu { hdr, tlvs })
}

/// Builder for IEEE 1905.1a CMDUs with automatic EOM terminator.
pub struct CmduBuilder {
    buf: Vec<u8>,
}

impl CmduBuilder {
    pub fn new(msg_type: u16, mid: u16, flags: u8) -> Self {
        let mut buf = Vec::with_capacity(128);
        buf.push(0x00); // version 0
        buf.push(0x00); // reserved
        buf.extend_from_slice(&msg_type.to_be_bytes());
        buf.extend_from_slice(&mid.to_be_bytes());
        buf.push(0x00); // fid
        buf.push(flags);
        Self { buf }
    }

    pub fn push_tlv(&mut self, tlv_type: u8, val: &[u8]) {
        self.buf.push(tlv_type);
        let len = val.len().min(u16::MAX as usize) as u16;
        self.buf.extend_from_slice(&len.to_be_bytes());
        self.buf.extend_from_slice(&val[..len as usize]);
    }

    pub fn push_ext_tlv(&mut self, subtype: ExtSubtype, flags: u8, payload: &[u8]) {
        let mut body = Vec::with_capacity(ZMESH_EXT_HDR_LEN + payload.len());
        body.extend_from_slice(&ZMESH_EXT_OUI);
        body.push(ZMESH_EXT_MAGIC);
        body.push(ZMESH_EXT_VERSION);
        body.push(subtype as u8);
        body.push(flags);
        body.extend_from_slice(payload);
        self.push_tlv(TLV_VENDOR_SPECIFIC, &body);
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.buf.extend_from_slice(&[TLV_EOM, 0x00, 0x00]);
        self.buf
    }
}

/// Encodes ZMesh-Ext v1 `Caps` payload:
/// `caps_bitmap(4B BE) + role(1B) + proto_mode(1B) + backend_len(1B) + backend_id`.
pub fn encode_ext_caps_with_backend(
    caps_bitmap: u32,
    role: u8,
    mode: ProtoMode,
    backend_id: &str,
) -> Vec<u8> {
    let b = backend_id.as_bytes();
    let blen = b.len().min(31);
    let mut out = Vec::with_capacity(7 + blen);
    out.extend_from_slice(&caps_bitmap.to_be_bytes());
    out.push(role);
    out.push(match mode {
        ProtoMode::EasyMeshStd => 0,
        ProtoMode::ZMeshExt => 1,
    });
    out.push(blen as u8);
    out.extend_from_slice(&b[..blen]);
    out
}

/// Encodes ZMesh-Ext v1 `Caps` payload using the default `"zwrt"` backend ID.
pub fn encode_ext_caps(caps_bitmap: u32, role: u8, mode: ProtoMode) -> Vec<u8> {
    encode_ext_caps_with_backend(caps_bitmap, role, mode, "zwrt")
}

/// Parses ZMesh-Ext v1 `Caps` payload (`caps_bitmap`, `role`, `proto_mode`).
/// Accepts both 6-byte legacy payloads and 7+N-byte payloads carrying `backend_id`.
pub fn decode_ext_caps(payload: &[u8]) -> Option<(u32, u8, ProtoMode)> {
    if payload.len() < 6 {
        return None;
    }
    let caps = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let role = payload[4];
    let mode = if payload[5] == 1 {
        ProtoMode::ZMeshExt
    } else {
        ProtoMode::EasyMeshStd
    };
    Some((caps, role, mode))
}

/// Encodes ZMesh-Ext v1 `2PC` payload: `tx_id(4B BE) + phase(1B) + err(1B) + deadline_sec(2B BE)`.
pub fn encode_ext_2pc(tx_id: u32, phase: TwoPcPhase, err_code: u8, deadline_sec: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&tx_id.to_be_bytes());
    out.push(phase as u8);
    out.push(err_code);
    out.extend_from_slice(&deadline_sec.to_be_bytes());
    out
}

/// Decodes ZMesh-Ext v1 `2PC` payload.
pub fn decode_ext_2pc(payload: &[u8]) -> Option<(u32, TwoPcPhase, u8, u16)> {
    if payload.len() < 8 {
        return None;
    }
    let tx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let phase = TwoPcPhase::from_u8(payload[4])?;
    let err_code = payload[5];
    let deadline_sec = u16::from_be_bytes([payload[6], payload[7]]);
    Some((tx_id, phase, err_code, deadline_sec))
}

/// Encodes a compact ZMesh-Ext v1 `IntentDelta` payload for wire transport & testing.
pub fn encode_ext_intent(intent: &IntentIr) -> Vec<u8> {
    let ssid_b = intent.ssid.as_bytes();
    let pass_b = intent.passphrase.as_bytes();
    let ssid_len = ssid_b.len().min(32) as u8;
    let pass_len = pass_b.len().min(64) as u8;
    let mut flags = 0u8;
    if intent.band_steering {
        flags |= 1 << 0;
    }
    if intent.roam_11k {
        flags |= 1 << 1;
    }
    if intent.roam_11v {
        flags |= 1 << 2;
    }
    if intent.roam_11r {
        flags |= 1 << 3;
    }
    let mut out = Vec::with_capacity(14 + ssid_len as usize + pass_len as usize);
    out.extend_from_slice(&intent.tx_id.to_be_bytes());
    out.push(intent.akm_mask);
    out.push(intent.channel_2g);
    out.push(intent.channel_5g);
    out.push(flags);
    out.extend_from_slice(&intent.mdid.to_be_bytes());
    out.push(intent.band_mask);
    out.push(ssid_len);
    out.extend_from_slice(&ssid_b[..ssid_len as usize]);
    out.push(pass_len);
    out.extend_from_slice(&pass_b[..pass_len as usize]);
    out
}

/// Decodes a compact ZMesh-Ext v1 `IntentDelta` payload.
pub fn decode_ext_intent(payload: &[u8]) -> Result<IntentIr, AgentError> {
    if payload.len() < 13 {
        return Err(AgentError::ParseError("intent payload too short".into()));
    }
    let tx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let akm_mask = payload[4];
    let channel_2g = payload[5];
    let channel_5g = payload[6];
    let flags = payload[7];
    let mdid = u16::from_be_bytes([payload[8], payload[9]]);
    let band_mask = payload[10];
    let ssid_len = payload[11] as usize;
    let pos = 12;
    if pos + ssid_len + 1 > payload.len() {
        return Err(AgentError::ParseError("intent SSID truncated".into()));
    }
    let ssid = String::from_utf8_lossy(&payload[pos..pos + ssid_len]).to_string();
    let pass_len_pos = pos + ssid_len;
    let pass_len = payload[pass_len_pos] as usize;
    let pass_start = pass_len_pos + 1;
    if pass_start + pass_len > payload.len() {
        return Err(AgentError::ParseError("intent passphrase truncated".into()));
    }
    let passphrase = String::from_utf8_lossy(&payload[pass_start..pass_start + pass_len]).to_string();

    Ok(IntentIr {
        tx_id,
        ssid,
        passphrase,
        akm_mask,
        channel_2g,
        channel_5g,
        htmode_2g: None,
        htmode_5g: None,
        band_steering: (flags & (1 << 0)) != 0,
        roam_11k: (flags & (1 << 1)) != 0,
        roam_11v: (flags & (1 << 2)) != 0,
        roam_11r: (flags & (1 << 3)) != 0,
        mdid,
        band_mask,
        radio_cfgs: Vec::new(),
    })
}

/// Formats a 6-byte MAC address as lowercase `aa:bb:cc:dd:ee:ff`.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parses a `aa:bb:cc:dd:ee:ff` MAC string.
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut out = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

pub fn mac_is_zero(mac: [u8; 6]) -> bool {
    mac == [0u8; 6]
}

// ----------------------------------------------------------------------------
// Pending 2PC & Tick Actions
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pending2Pc {
    pub tx_id: u32,
    pub armed_ms: u64,
    pub deadline_sec: u16,
    pub had_prior_config: bool,
}

impl Pending2Pc {
    pub fn deadline_ms(&self) -> u64 {
        self.armed_ms
            .saturating_add(u64::from(self.deadline_sec) * 1_000)
    }
}

/// Actions emitted by `AgentCore::tick(now_ms)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentTickAction {
    SendSearch { band: Band, frame: Vec<u8> },
    SendApMetricsHeartbeat { frame: Vec<u8> },
    ControllerPinExpired { prev_controller: [u8; 6] },
    RollbackTriggered { tx_id: u32, reason: String },
    AclUnblocked { band: Band, sta_mac: [u8; 6], ifname: String },
}

/// Result of handling an incoming IEEE 1905.1a / ZMesh-Ext v1 CMDU.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleCmduResult {
    pub accepted: bool,
    pub reply: Option<Vec<u8>>,
    pub note: String,
}

// ----------------------------------------------------------------------------
// Agent Core FSM
// ----------------------------------------------------------------------------

pub struct AgentCore {
    pub al_mac: [u8; 6],
    pub bridge: String,
    pub backend_id: String,
    pub vendor: String,
    pub model: String,
    pub serial_number: String,
    pub state: AgentState,
    pub proto_mode: ProtoMode,
    pub controller_mac: [u8; 6],
    pub controller_pinned: bool,
    pub controller_pin_stale: bool,
    pub controller_seen_ms: u64,
    pub controller_ext_caps: u32,
    pub configured: bool,
    pub config_due: bool,
    pub config_due_ms: u64,
    pub current_intent: Option<IntentIr>,
    /// Last committed per-band wireless intent (`[2.4G, 5G, 6G]`).
    pub band_intents: [Option<IntentIr>; 3],
    pub pending_2pc: Option<Pending2Pc>,
    pub wsc_sess: crate::wire_1905::WscSession,
    pub wsc_completed: u64,
    pub wsc_inflight_until_ms: u64,
    pub last_search_ms: u64,
    pub last_heartbeat_ms: u64,
    pub mid_seq: u16,
    pub radios: Vec<RadioInfo>,
    pub stas: Vec<StaMetric>,
    pub acl_blocks: AclBlockTable,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub ext_upgrades: u64,
    pub intents_applied: u64,
    pub commits_run: u64,
    pub rollbacks_run: u64,
    pub btms_dispatched: u64,
    pub last_rollback_tx_id: Option<u32>,
}

impl AgentCore {
    pub fn new(al_mac: [u8; 6], bridge: impl Into<String>) -> Self {
        Self {
            al_mac,
            bridge: bridge.into(),
            backend_id: "zwrt".to_string(),
            vendor: "ZWRT".to_string(),
            model: "ZMesh-Agent".to_string(),
            serial_number: String::new(),
            state: AgentState::Unbound,
            proto_mode: ProtoMode::EasyMeshStd,
            controller_mac: [0u8; 6],
            controller_pinned: false,
            controller_pin_stale: false,
            controller_seen_ms: 0,
            controller_ext_caps: 0,
            configured: false,
            config_due: false,
            config_due_ms: 0,
            current_intent: None,
            band_intents: [None, None, None],
            pending_2pc: None,
            wsc_sess: crate::wire_1905::WscSession::default(),
            wsc_completed: 0,
            wsc_inflight_until_ms: 0,
            last_search_ms: 0,
            last_heartbeat_ms: 0,
            mid_seq: 1,
            radios: Vec::new(),
            stas: Vec::new(),
            acl_blocks: AclBlockTable::new(),
            rx_frames: 0,
            tx_frames: 0,
            ext_upgrades: 0,
            intents_applied: 0,
            commits_run: 0,
            rollbacks_run: 0,
            btms_dispatched: 0,
            last_rollback_tx_id: None,
        }
    }

    pub fn set_device_identity(
        &mut self,
        vendor: impl Into<String>,
        model: impl Into<String>,
        serial_number: impl Into<String>,
    ) {
        let v = vendor.into();
        if !v.trim().is_empty() {
            self.vendor = v.trim().to_string();
        }
        let m = model.into();
        if !m.trim().is_empty() {
            self.model = m.trim().to_string();
        }
        let s = serial_number.into();
        if !s.trim().is_empty() {
            self.serial_number = s.trim().to_string();
        }
    }

    fn local_ext_caps_msg(&self) -> crate::wire_1905::ExtCapsMsg {
        crate::wire_1905::ExtCapsMsg {
            caps_bitmap: self.local_ext_caps(),
            role: MAP_SVC_AGENT,
            proto_mode: match self.proto_mode {
                ProtoMode::EasyMeshStd => 0,
                ProtoMode::ZMeshExt => 1,
            },
            backend_id: self.backend_id.clone(),
        }
    }

    pub fn local_ext_caps(&self) -> u32 {
        ZMESH_EXT_CAP_EASYMESH_R2
            | ZMESH_EXT_CAP_WSC_M1M2
            | ZMESH_EXT_CAP_IR_DELTA
            | ZMESH_EXT_CAP_2PC_ROLLBACK
            | ZMESH_EXT_CAP_ROAM_STEER
            | ZMESH_EXT_CAP_UDP_FALLBACK
            | ZMESH_EXT_CAP_WSC_PER_BAND
            | ZMESH_EXT_CAP_BACKHAUL
            | ZMESH_EXT_CAP_RADIO_CFG
    }

    fn next_mid(&mut self) -> u16 {
        let m = self.mid_seq;
        self.mid_seq = self.mid_seq.wrapping_add(1).max(1);
        m
    }

    /// Transitions `Unbound -> Searching` so periodic search frames begin.
    pub fn start_search(&mut self) {
        if self.state == AgentState::Unbound {
            self.state = AgentState::Searching;
        }
    }

    /// Returns `true` if a non-controller peer is blocked by an active pin.
    pub fn pin_blocks(&self, src_mac: [u8; 6]) -> bool {
        self.controller_pinned && !self.controller_pin_stale && self.controller_mac != src_mac
    }

    /// Pins (or refreshes) the active controller MAC.
    pub fn pin_controller(&mut self, ctrl_mac: [u8; 6], now_ms: u64) {
        let takeover = !self.controller_pinned || self.controller_mac != ctrl_mac;
        self.controller_mac = ctrl_mac;
        self.controller_pinned = true;
        self.controller_pin_stale = false;
        self.controller_seen_ms = now_ms;
        if takeover {
            self.config_due = true;
            self.config_due_ms = now_ms;
        }
    }

    /// Marks the current controller pin stale so another controller may take over.
    pub fn expire_controller_pin(&mut self) {
        if self.controller_pinned {
            self.controller_pin_stale = true;
        }
    }

    /// Releases controller binding completely (e.g. local controller yield).
    pub fn release_controller(&mut self) {
        self.controller_pinned = false;
        self.controller_pin_stale = false;
        self.controller_mac = [0u8; 6];
        self.controller_seen_ms = 0;
        self.configured = false;
        self.config_due = false;
        self.pending_2pc = None;
        self.wsc_sess.clear();
        self.wsc_inflight_until_ms = 0;
        self.proto_mode = ProtoMode::EasyMeshStd;
        self.state = AgentState::Unbound;
    }

    pub fn needs_search(&self) -> bool {
        !self.configured || self.config_due || self.state == AgentState::Searching
    }

    pub fn search_due(&self, now_ms: u64) -> bool {
        if !self.needs_search() {
            return false;
        }
        if self.wsc_inflight_until_ms > now_ms {
            return false;
        }
        if self.state == AgentState::Applying2Pc || self.state == AgentState::Rollback {
            return false;
        }
        self.last_search_ms == 0 || now_ms.saturating_sub(self.last_search_ms) >= SEARCH_INTERVAL_MS
    }

    /// Builds an IEEE 1905.1a AP-Autoconfig Search (`0x0007`) CMDU with ZMesh-Ext v1 Caps.
    pub fn build_autocfg_search(&mut self, band: Band) -> Vec<u8> {
        let mid = self.next_mid();
        let mut w = CmduBuilder::new(CMDU_AP_AUTOCFG_SEARCH, mid, CMDU_FLAG_LAST_FRAG | CMDU_FLAG_RELAY);
        w.push_tlv(TLV_AL_MAC, &self.al_mac);
        w.push_tlv(TLV_SEARCHED_ROLE, &[ROLE_REGISTRAR]);
        w.push_tlv(TLV_AUTOCFG_FREQ_BAND, &[band.to_1905_code()]);
        w.push_tlv(TLV_SEARCHED_SERVICE, &[0x01, MAP_SVC_CONTROLLER]);
        w.push_tlv(TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
        let caps = encode_ext_caps_with_backend(
            self.local_ext_caps(),
            MAP_SVC_AGENT,
            self.proto_mode,
            &self.backend_id,
        );
        w.push_ext_tlv(ExtSubtype::Caps, 0, &caps);
        self.tx_frames += 1;
        w.finish()
    }

    /// Builds an IEEE 1905.1a AP-Metrics Response (`0x800C`) heartbeat CMDU.
    pub fn build_ap_metrics_heartbeat(&mut self) -> Vec<u8> {
        let mid = self.next_mid();
        let mut w = CmduBuilder::new(CMDU_AP_METRICS_RESP, mid, CMDU_FLAG_LAST_FRAG);
        w.push_tlv(TLV_AL_MAC, &self.al_mac);
        for r in &self.radios {
            let mut m = Vec::with_capacity(13);
            m.extend_from_slice(&r.bssid);
            m.push(r.util);
            m.extend_from_slice(&r.sta_count.to_be_bytes());
            m.push(0x80); // ESP AC_BE present
            m.extend_from_slice(&[0x00, 0x00, 0x00]);
            w.push_tlv(TLV_AP_METRICS, &m);
        }
        let caps = encode_ext_caps_with_backend(
            self.local_ext_caps(),
            MAP_SVC_AGENT,
            self.proto_mode,
            &self.backend_id,
        );
        w.push_ext_tlv(ExtSubtype::Caps, 0, &caps);
        self.tx_frames += 1;
        w.finish()
    }

    /// Builds a full WFA EasyMesh / WSC 2.0 M1 (`0x0009`) CMDU with MODP-1536 DH public key,
    /// Enrollee Nonce, UUID-E, MAC, Auth/Encr/Conn/Config/WPS State, Device Identity, RF Bands,
    /// Primary Device Type, OS Version, WFA Version2, AP Radio ID/Basic Caps, and ZMesh-Ext Caps.
    pub fn build_wsc_m1(&mut self, band: Band) -> Vec<u8> {
        let mid = self.next_mid();
        let sel_radio = self
            .radios
            .iter()
            .find(|r| r.band == band)
            .or_else(|| self.radios.first());
        let ruid = sel_radio
            .map(|r| {
                if !mac_is_zero(r.ruid) {
                    r.ruid
                } else if !mac_is_zero(r.bssid) {
                    r.bssid
                } else {
                    self.al_mac
                }
            })
            .unwrap_or(self.al_mac);

        let mut rf_bands = 0u8;
        for r in &self.radios {
            rf_bands |= match r.band {
                Band::Band2G => 0x01,
                Band::Band5G => 0x02,
                Band::Band6G => 0x04,
            };
        }
        if rf_bands == 0 {
            rf_bands = 0x03; // Default dual-band (2.4G | 5G) when radios not yet probed
        }

        let radio_ir = sel_radio.map(|r| crate::ir::RadioIr {
            ruid,
            bssid: r.bssid,
            band: r.band as u8,
            channel: r.channel,
            bw_mhz: r.bw_mhz,
            txpower: r.txpower_dbm,
            present: true,
            up: r.up,
            disabled: r.disabled,
            ..Default::default()
        });
        let dev_info = crate::wire_1905::WscDeviceInfo {
            manufacturer: &self.vendor,
            model_name: &self.model,
            model_number: "1.0",
            serial_number: &self.serial_number,
            device_name: &self.model,
            rf_bands,
            configured: self.configured,
        };
        let ext = self.local_ext_caps_msg();
        let frame = crate::wire_1905::wsc_build_m1_cmdu_ex(
            &mut self.wsc_sess,
            &self.al_mac,
            &ruid,
            radio_ir.as_ref(),
            Some(&dev_info),
            mid,
            Some(&ext),
        )
        .unwrap_or_default();
        self.tx_frames += 1;
        frame
    }

    /// Builds an IEEE 1905.1a Topology Response (`0x0003`) carrying Device Info, Device Ident,
    /// AP Operational BSS, Associated Clients, Supported Service, Multi-AP Profile, and Ext Caps.
    pub fn build_topo_response(&mut self, mid: u16) -> Vec<u8> {
        let mut w = CmduBuilder::new(CMDU_TOPO_RESPONSE, mid, CMDU_FLAG_LAST_FRAG);
        // 1. TLV 0x03 Device Information
        let mut dev = Vec::with_capacity(7 + (1 + self.radios.len()) * 20);
        dev.extend_from_slice(&self.al_mac);
        let nif = (1 + self.radios.len()).min(255) as u8;
        dev.push(nif);
        // Wired bridge/eth interface
        dev.extend_from_slice(&self.al_mac);
        dev.extend_from_slice(&0x0001u16.to_be_bytes()); // IEEE 802.3ab Gigabit Ethernet
        dev.push(0);
        for r in self.radios.iter().take(254) {
            let imac = if !mac_is_zero(r.bssid) {
                r.bssid
            } else if !mac_is_zero(r.ruid) {
                r.ruid
            } else {
                self.al_mac
            };
            dev.extend_from_slice(&imac);
            let mtype: u16 = if r.htmode.starts_with("EHT") {
                0x0109
            } else if r.htmode.starts_with("HE") {
                0x0108
            } else if r.band == Band::Band5G {
                0x0105
            } else {
                0x0103
            };
            dev.extend_from_slice(&mtype.to_be_bytes());
            dev.push(10); // IEEE 802.11 media-specific info (10B)
            dev.extend_from_slice(&imac);
            dev.push(0x00); // role = AP (0x00)
            let bw_code = match r.bw_mhz {
                320.. => 5,
                160..=319 => 3,
                80..=159 => 2,
                40..=79 => 1,
                _ => 0,
            };
            dev.push(bw_code);
            dev.push(r.channel);
            dev.push(0);
        }
        w.push_tlv(0x03, &dev);

        // 2. TLV 0x15 Device Identification (64B friendly name, 64B vendor, 64B model)
        let mut ident = [0u8; 192];
        let name_b = self.model.as_bytes();
        ident[..name_b.len().min(63)].copy_from_slice(&name_b[..name_b.len().min(63)]);
        let vend_b = self.vendor.as_bytes();
        ident[64..64 + vend_b.len().min(63)].copy_from_slice(&vend_b[..vend_b.len().min(63)]);
        let mod_b = self.model.as_bytes();
        ident[128..128 + mod_b.len().min(63)].copy_from_slice(&mod_b[..mod_b.len().min(63)]);
        w.push_tlv(0x15, &ident);

        // 3. TLV 0x83 AP Operational BSS
        if !self.radios.is_empty() {
            let mut oper = Vec::with_capacity(64);
            oper.push(self.radios.len().min(255) as u8);
            for r in self.radios.iter().take(255) {
                let ruid = if !mac_is_zero(r.ruid) { r.ruid } else { r.bssid };
                let bssid = if !mac_is_zero(r.bssid) { r.bssid } else { ruid };
                oper.extend_from_slice(&ruid);
                oper.push(1);
                oper.extend_from_slice(&bssid);
                let sb = r.ssid.as_bytes();
                let sl = sb.len().min(32);
                oper.push(sl as u8);
                oper.extend_from_slice(&sb[..sl]);
            }
            w.push_tlv(0x83, &oper);
        }

        // 4. TLV 0x84 Associated Clients
        if !self.stas.is_empty() && !self.radios.is_empty() {
            let mut assoc = Vec::with_capacity(64);
            assoc.push(0); // nbss placeholder
            let mut nbss = 0u8;
            for r in &self.radios {
                let matched: Vec<&StaMetric> = self
                    .stas
                    .iter()
                    .filter(|s| s.bssid == r.bssid || (mac_is_zero(s.bssid) && s.band == r.band))
                    .collect();
                if matched.is_empty() {
                    continue;
                }
                nbss = nbss.saturating_add(1);
                assoc.extend_from_slice(&r.bssid);
                assoc.extend_from_slice(&(matched.len().min(u16::MAX as usize) as u16).to_be_bytes());
                for st in matched {
                    assoc.extend_from_slice(&st.mac);
                    assoc.extend_from_slice(&0u16.to_be_bytes());
                }
            }
            if nbss > 0 {
                assoc[0] = nbss;
                w.push_tlv(0x84, &assoc);
            }
        }

        w.push_tlv(TLV_SUPPORTED_SERVICE, &[1, MAP_SVC_AGENT]);
        w.push_tlv(TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
        let caps = encode_ext_caps_with_backend(
            self.local_ext_caps(),
            MAP_SVC_AGENT,
            self.proto_mode,
            &self.backend_id,
        );
        w.push_ext_tlv(ExtSubtype::Caps, 0, &caps);
        self.tx_frames += 1;
        w.finish()
    }

    /// Builds an IEEE 1905.1a AP Capability Report (`0x8002`) carrying Radio Basic Capabilities
    /// and Operating Channel Report TLVs for each local radio.
    pub fn build_ap_cap_report(&mut self, mid: u16) -> Vec<u8> {
        let mut w = CmduBuilder::new(CMDU_AP_CAP_REPORT, mid, CMDU_FLAG_LAST_FRAG);
        for r in &self.radios {
            let ruid = if !mac_is_zero(r.ruid) { r.ruid } else { r.bssid };
            if mac_is_zero(ruid) {
                continue;
            }
            let ch = if r.channel > 0 {
                r.channel
            } else if r.band == Band::Band2G {
                6
            } else {
                36
            };
            let oc = crate::wire_1905::calc_global_opclass(r.band as u8, ch, r.bw_mhz.max(20));
            let txp = r.txpower_dbm.clamp(1, 30) as u8;
            let mut rbc = [0u8; 11];
            rbc[..6].copy_from_slice(&ruid);
            rbc[6] = 4;
            rbc[7] = 1;
            rbc[8] = oc;
            rbc[9] = txp;
            rbc[10] = 0;
            w.push_tlv(0x85, &rbc);

            let mut ocr = [0u8; 10];
            ocr[..6].copy_from_slice(&ruid);
            ocr[6] = 1;
            ocr[7] = oc;
            ocr[8] = ch;
            ocr[9] = txp;
            w.push_tlv(0x8F, &ocr);
        }
        let caps = encode_ext_caps_with_backend(
            self.local_ext_caps(),
            MAP_SVC_AGENT,
            self.proto_mode,
            &self.backend_id,
        );
        w.push_ext_tlv(ExtSubtype::Caps, 0, &caps);
        self.tx_frames += 1;
        w.finish()
    }

    /// Builds a ZMesh-Ext 2PC ACK/NACK (`0x0004`) reply.
    fn build_2pc_reply(&mut self, tx_id: u32, phase: TwoPcPhase, err_code: u8, deadline_sec: u16) -> Vec<u8> {
        let mid = self.next_mid();
        let mut w = CmduBuilder::new(CMDU_VENDOR_SPECIFIC, mid, CMDU_FLAG_LAST_FRAG);
        w.push_tlv(TLV_AL_MAC, &self.al_mac);
        let payload = encode_ext_2pc(tx_id, phase, err_code, deadline_sec);
        w.push_ext_tlv(ExtSubtype::TwoPcCtrl, 0, &payload);
        self.tx_frames += 1;
        w.finish()
    }

    /// Inspects optional ZMesh-Ext v1 capability TLV and upgrades dual-mode state when eligible.
    fn inspect_ext_caps(&mut self, cmdu: &ParsedCmdu) {
        if let Some((_flags, payload)) = cmdu.find_ext_sub(ExtSubtype::Caps) {
            if let Some((caps, _role, _mode)) = decode_ext_caps(payload) {
                self.controller_ext_caps = caps;
                if (caps & ZMESH_EXT_CAP_CONTROLLER_READY) != 0
                    && self.proto_mode != ProtoMode::ZMeshExt
                {
                    self.proto_mode = ProtoMode::ZMeshExt;
                    self.ext_upgrades += 1;
                }
            }
        }
    }

    /// Refreshes cached radio & STA telemetry from the backend.
    pub fn refresh_telemetry(&mut self, backend: &mut dyn AgentBackend) -> Result<(), AgentError> {
        self.radios = backend.probe_radios()?;
        self.stas = backend.collect_stas()?;
        Ok(())
    }

    /// Starts a 2PC apply transaction, arming the dead-man's switch rollback timer.
    pub fn begin_2pc_apply(
        &mut self,
        backend: &mut dyn AgentBackend,
        intent: IntentIr,
        deadline_sec: u16,
        now_ms: u64,
    ) -> Result<ApplyReport, AgentError> {
        let had_prior = self.configured;
        let dl = if deadline_sec == 0 {
            DEFAULT_2PC_DEADLINE_SEC
        } else {
            deadline_sec
        };
        let tx_id = intent.tx_id;
        self.state = AgentState::Applying2Pc;
        self.pending_2pc = Some(Pending2Pc {
            tx_id,
            armed_ms: now_ms,
            deadline_sec: dl,
            had_prior_config: had_prior,
        });
        match backend.apply_intent(&intent) {
            Ok(report) => {
                self.current_intent = Some(intent);
                self.intents_applied += 1;
                self.wsc_inflight_until_ms = 0;
                Ok(report)
            }
            Err(e) => {
                self.trigger_rollback(backend, tx_id, "apply failed");
                Err(e)
            }
        }
    }

    /// Confirms an active 2PC transaction, disarming the dead-man timer and entering `Bound`.
    pub fn commit_2pc(
        &mut self,
        backend: &mut dyn AgentBackend,
        tx_id: u32,
        now_ms: u64,
    ) -> Result<(), AgentError> {
        let Some(pending) = &self.pending_2pc else {
            return Err(AgentError::StateError("no pending 2PC transaction".into()));
        };
        if pending.tx_id != tx_id {
            return Err(AgentError::InvalidArgument(format!(
                "2PC tx_id mismatch (expected {}, got {})",
                pending.tx_id, tx_id
            )));
        }
        backend.confirm_2pc(tx_id)?;
        self.pending_2pc = None;
        self.configured = true;
        self.config_due = false;
        self.commits_run += 1;
        self.state = AgentState::Bound;
        if self.controller_pinned {
            self.controller_seen_ms = now_ms;
        }
        Ok(())
    }

    /// Executes 2PC rollback, transitions to `AgentState::Rollback`, and invokes backend rollback.
    pub fn trigger_rollback(
        &mut self,
        backend: &mut dyn AgentBackend,
        tx_id: u32,
        _reason: &str,
    ) {
        let _ = backend.rollback(tx_id);
        self.pending_2pc = None;
        self.rollbacks_run += 1;
        self.last_rollback_tx_id = Some(tx_id);
        self.state = AgentState::Rollback;
    }

    /// Leaves `AgentState::Rollback` once rollback recovery is acknowledged, returning
    /// to `Bound` (if a previous config was active) or `Searching`.
    pub fn recover_from_rollback(&mut self) {
        if self.state == AgentState::Rollback {
            self.state = if self.configured {
                AgentState::Bound
            } else {
                AgentState::Searching
            };
        }
    }

    /// Blocks a STA MAC on `band` (capped at 32/band) and notifies the backend.
    pub fn add_acl_block(
        &mut self,
        backend: &mut dyn AgentBackend,
        band: Band,
        sta_mac: [u8; 6],
        ifname: &str,
        duration_ms: u64,
        now_ms: u64,
    ) -> Result<AclInsertOutcome, AgentError> {
        let outcome = self
            .acl_blocks
            .block_sta(band, sta_mac, ifname, duration_ms, now_ms)?;
        backend.assoc_ctrl(sta_mac, ifname, true)?;
        Ok(outcome)
    }

    /// Processes an incoming IEEE 1905.1a / ZMesh-Ext v1 CMDU frame.
    pub fn handle_cmdu(
        &mut self,
        backend: &mut dyn AgentBackend,
        src_mac: [u8; 6],
        raw_cmdu: &[u8],
        now_ms: u64,
    ) -> Result<HandleCmduResult, AgentError> {
        if mac_is_zero(src_mac) {
            return Err(AgentError::InvalidArgument("zero source MAC".into()));
        }
        let parsed = parse_cmdu(raw_cmdu)?;
        self.rx_frames += 1;

        // Refresh controller last-seen timestamp on any frame from the pinned controller.
        if self.controller_pinned && self.controller_mac == src_mac {
            self.controller_seen_ms = now_ms;
            self.controller_pin_stale = false;
        }

        match parsed.hdr.msg_type {
            CMDU_AP_AUTOCFG_RESP => {
                if self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "ignored autocfg response from non-pinned controller".into(),
                    });
                }
                self.pin_controller(src_mac, now_ms);
                self.inspect_ext_caps(&parsed);
                if self.wsc_inflight_until_ms > now_ms {
                    return Ok(HandleCmduResult {
                        accepted: true,
                        reply: None,
                        note: "WSC M1 already in flight".into(),
                    });
                }
                let band = parsed
                    .find_tlv(TLV_SUPPORTED_FREQ_BAND)
                    .and_then(|v| v.first().copied())
                    .and_then(Band::from_1905_code)
                    .unwrap_or(Band::Band5G);
                self.state = AgentState::Onboarding;
                self.wsc_inflight_until_ms = now_ms.saturating_add(WSC_INFLIGHT_MS);
                let reply = self.build_wsc_m1(band);
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(reply),
                    note: "pinned controller and transmitted WSC M1".into(),
                })
            }
            CMDU_AP_AUTOCFG_RENEW => {
                if self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "rejected spoofed renew from non-pinned controller".into(),
                    });
                }
                self.pin_controller(src_mac, now_ms);
                self.inspect_ext_caps(&parsed);
                self.wsc_inflight_until_ms = now_ms.saturating_add(WSC_INFLIGHT_MS);
                self.state = AgentState::Onboarding;
                let band = parsed
                    .find_tlv(TLV_SUPPORTED_FREQ_BAND)
                    .and_then(|v| v.first().copied())
                    .and_then(Band::from_1905_code)
                    .unwrap_or(Band::Band5G);
                let reply = self.build_wsc_m1(band);
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(reply),
                    note: "renew accepted; re-onboarding with WSC M1".into(),
                })
            }
            CMDU_AP_AUTOCFG_WSC => {
                if self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "rejected WSC M2 from non-pinned controller".into(),
                    });
                }
                self.pin_controller(src_mac, now_ms);
                self.inspect_ext_caps(&parsed);

                // Path A: ZMesh-Ext v1 IntentDelta carrying explicit 2PC prepare
                if let Some((_flags, payload)) = parsed.find_ext_sub(ExtSubtype::IntentDelta) {
                    let intent = decode_ext_intent(payload)?;
                    let deadline = parsed
                        .find_ext_sub(ExtSubtype::TwoPcCtrl)
                        .and_then(|(_, p)| decode_ext_2pc(p))
                        .map(|(_, _, _, dl)| dl)
                        .unwrap_or(DEFAULT_2PC_DEADLINE_SEC);
                    let tx_id = intent.tx_id;
                    self.begin_2pc_apply(backend, intent, deadline, now_ms)?;
                    if self.proto_mode == ProtoMode::EasyMeshStd {
                        self.commit_2pc(backend, tx_id, now_ms)?;
                        let ack =
                            CmduBuilder::new(CMDU_1905_ACK, parsed.hdr.mid, CMDU_FLAG_LAST_FRAG)
                                .finish();
                        self.tx_frames += 1;
                        return Ok(HandleCmduResult {
                            accepted: true,
                            reply: Some(ack),
                            note: "applied EasyMesh R2 M2 config and bound".into(),
                        });
                    }
                    let reply = self.build_2pc_reply(tx_id, TwoPcPhase::Ack, 0, deadline);
                    return Ok(HandleCmduResult {
                        accepted: true,
                        reply: Some(reply),
                        note: "applied 2PC prepare; awaiting commit".into(),
                    });
                }

                // Path B: Standard WSC 2.0 M2 (1 or multiple per-band WSC TLVs with DH1536 + HMAC + AES-128-CBC)
                let wsc_tlvs = parsed.find_all_tlvs(TLV_WSC);
                if wsc_tlvs.is_empty() {
                    return Err(AgentError::ParseError(
                        "WSC M2 missing WSC/Intent TLV".into(),
                    ));
                }
                if !self.wsc_sess.active {
                    return Err(AgentError::StateError(
                        "received WSC M2 without an active WSC M1 session".into(),
                    ));
                }

                self.wsc_sess.rcfg = Default::default();
                let mut applied = 0usize;
                let mut last_err: Option<AgentError> = None;
                for wsc_val in wsc_tlvs {
                    match crate::wire_1905::wsc_parse_m2_tlv(&mut self.wsc_sess, wsc_val) {
                        Ok(wire_intent) => {
                            self.wsc_completed = self.wsc_completed.saturating_add(1);
                            let tx_id = self.wsc_completed as u32;
                            let rcfg = &self.wsc_sess.rcfg;
                            let (roam_11k, roam_11v, roam_11r, mdid) =
                                if rcfg.present && (rcfg.policy & 0x01) != 0 {
                                    (
                                        (rcfg.policy & 0x02) != 0,
                                        (rcfg.policy & 0x04) != 0,
                                        (rcfg.policy & 0x08) != 0,
                                        if rcfg.mdid != 0 { rcfg.mdid } else { 0x5A4D },
                                    )
                                } else {
                                    (wire_intent.roam_11k, wire_intent.roam_11v, false, 0x5A4D)
                                };
                            let radio_cfgs: Vec<RadioConfigIntent> = rcfg
                                .radios
                                .iter()
                                .map(|rc| RadioConfigIntent {
                                    band: match rc.band {
                                        0 => Band::Band2G,
                                        1 => Band::Band5G,
                                        _ => Band::Band6G,
                                    },
                                    channel: if (rc.set & crate::ir::ZMESH_SET_CHANNEL) != 0 {
                                        Some(rc.channel)
                                    } else {
                                        None
                                    },
                                    htmode: if (rc.set & crate::ir::ZMESH_SET_HTMODE) != 0
                                        && !rc.htmode.is_empty()
                                    {
                                        Some(rc.htmode.clone())
                                    } else {
                                        None
                                    },
                                    txpower_dbm: if (rc.set & crate::ir::ZMESH_SET_TXPOWER) != 0
                                        && rc.txpower_dbm > 0
                                    {
                                        Some(rc.txpower_dbm)
                                    } else {
                                        None
                                    },
                                    disabled: if (rc.set & crate::ir::ZMESH_SET_DISABLED) != 0 {
                                        Some(rc.disabled)
                                    } else {
                                        None
                                    },
                                })
                                .collect();
                            let intent = IntentIr {
                                tx_id,
                                ssid: wire_intent.ssid,
                                passphrase: wire_intent.passphrase,
                                akm_mask: wire_intent.akm_mask.bits(),
                                channel_2g: 0,
                                channel_5g: 0,
                                htmode_2g: None,
                                htmode_5g: None,
                                band_steering: true,
                                roam_11k,
                                roam_11v,
                                roam_11r,
                                mdid,
                                band_mask: wire_intent.band_mask,
                                radio_cfgs,
                            };
                            let intent_snap = intent.clone();
                            self.begin_2pc_apply(
                                backend,
                                intent,
                                DEFAULT_2PC_DEADLINE_SEC,
                                now_ms,
                            )?;
                            // Standard WSC M2 has no 2PC Commit phase from controller; commit immediately.
                            self.commit_2pc(backend, tx_id, now_ms)?;
                            if intent_snap.band_mask == 0 {
                                self.band_intents[0] = Some(intent_snap.clone());
                                self.band_intents[1] = Some(intent_snap);
                            } else {
                                if (intent_snap.band_mask & 0x01) != 0 {
                                    self.band_intents[0] = Some(intent_snap.clone());
                                }
                                if (intent_snap.band_mask & 0x02) != 0 {
                                    self.band_intents[1] = Some(intent_snap.clone());
                                }
                                if (intent_snap.band_mask & 0x04) != 0 {
                                    self.band_intents[2] = Some(intent_snap);
                                }
                            }
                            applied += 1;
                        }
                        Err(crate::ir::MeshError::Unsupported) => {
                            // Multi-AP Teardown or backhaul-only BSS: skip cleanly
                            continue;
                        }
                        Err(e) => {
                            last_err = Some(AgentError::ParseError(format!(
                                "WSC M2 verification/decryption failed: {}",
                                e
                            )));
                        }
                    }
                }

                if applied == 0 {
                    return Err(last_err.unwrap_or_else(|| {
                        AgentError::ParseError("WSC M2 contained no usable fronthaul credential".into())
                    }));
                }

                self.wsc_sess.clear();
                self.wsc_inflight_until_ms = 0;
                self.configured = true;
                self.config_due = false;
                self.state = AgentState::Bound;
                let _ = self.refresh_telemetry(backend);
                let ack =
                    CmduBuilder::new(CMDU_1905_ACK, parsed.hdr.mid, CMDU_FLAG_LAST_FRAG).finish();
                self.tx_frames += 1;
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(ack),
                    note: format!("decrypted and applied {} WSC M2 credential(s); bound", applied),
                })
            }
            CMDU_TOPO_QUERY => {
                let _ = self.refresh_telemetry(backend);
                let reply = self.build_topo_response(parsed.hdr.mid);
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(reply),
                    note: "replied with 1905 Topology Response".into(),
                })
            }
            CMDU_AP_CAP_QUERY => {
                let _ = self.refresh_telemetry(backend);
                let reply = self.build_ap_cap_report(parsed.hdr.mid);
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(reply),
                    note: "replied with AP Capability Report".into(),
                })
            }
            CMDU_VENDOR_SPECIFIC => {
                if self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "rejected vendor CMDU from non-pinned peer".into(),
                    });
                }
                self.inspect_ext_caps(&parsed);

                if let Some((_flags, payload)) = parsed.find_ext_sub(ExtSubtype::TwoPcCtrl) {
                    let Some((tx_id, phase, _err, deadline_sec)) = decode_ext_2pc(payload) else {
                        return Err(AgentError::ParseError("malformed 2PC TLV".into()));
                    };
                    match phase {
                        TwoPcPhase::Prepare => {
                            let Some((_, intent_bytes)) = parsed.find_ext_sub(ExtSubtype::IntentDelta)
                            else {
                                let nack = self.build_2pc_reply(tx_id, TwoPcPhase::Nack, 1, 0);
                                return Ok(HandleCmduResult {
                                    accepted: false,
                                    reply: Some(nack),
                                    note: "2PC prepare missing IntentDelta".into(),
                                });
                            };
                            let mut intent = decode_ext_intent(intent_bytes)?;
                            intent.tx_id = tx_id;
                            self.pin_controller(src_mac, now_ms);
                            match self.begin_2pc_apply(backend, intent, deadline_sec, now_ms) {
                                Ok(_) => {
                                    let ack = self.build_2pc_reply(
                                        tx_id,
                                        TwoPcPhase::Ack,
                                        0,
                                        if deadline_sec == 0 {
                                            DEFAULT_2PC_DEADLINE_SEC
                                        } else {
                                            deadline_sec
                                        },
                                    );
                                    return Ok(HandleCmduResult {
                                        accepted: true,
                                        reply: Some(ack),
                                        note: "2PC prepare applied; dead-man armed".into(),
                                    });
                                }
                                Err(e) => {
                                    let nack = self.build_2pc_reply(tx_id, TwoPcPhase::Nack, 2, 0);
                                    return Ok(HandleCmduResult {
                                        accepted: false,
                                        reply: Some(nack),
                                        note: format!("2PC prepare failed and rolled back: {}", e),
                                    });
                                }
                            }
                        }
                        TwoPcPhase::Commit => {
                            self.commit_2pc(backend, tx_id, now_ms)?;
                            let ack = self.build_2pc_reply(tx_id, TwoPcPhase::Ack, 0, 0);
                            return Ok(HandleCmduResult {
                                accepted: true,
                                reply: Some(ack),
                                note: "2PC committed; agent bound".into(),
                            });
                        }
                        TwoPcPhase::Rollback => {
                            self.trigger_rollback(backend, tx_id, "controller requested rollback");
                            let ack = self.build_2pc_reply(tx_id, TwoPcPhase::Ack, 0, 0);
                            return Ok(HandleCmduResult {
                                accepted: true,
                                reply: Some(ack),
                                note: "2PC rollback executed".into(),
                            });
                        }
                        TwoPcPhase::Ack | TwoPcPhase::Nack => {
                            return Ok(HandleCmduResult {
                                accepted: true,
                                reply: None,
                                note: "2PC status frame noted".into(),
                            });
                        }
                    }
                }

                Ok(HandleCmduResult {
                    accepted: true,
                    reply: None,
                    note: "vendor CMDU processed".into(),
                })
            }
            CMDU_AP_METRICS_QUERY => {
                if self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "ignored metrics query from non-pinned peer".into(),
                    });
                }
                let _ = self.refresh_telemetry(backend);
                let reply = self.build_ap_metrics_heartbeat();
                self.last_heartbeat_ms = now_ms;
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(reply),
                    note: "replied with AP-Metrics".into(),
                })
            }
            CMDU_CLIENT_ASSOC_CTRL => {
                if !self.controller_pinned || self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "rejected assoc control from non-pinned peer".into(),
                    });
                }
                // Format: BSSID(6) + ctrl(1: 0=block, 1=unblock) + validity_sec(2 BE) + count(1) + MACs(6*N)
                let Some(val) = parsed.find_tlv(TLV_CLIENT_ASSOC_CTRL) else {
                    return Err(AgentError::ParseError("missing Client Assoc Control TLV".into()));
                };
                if val.len() < 10 {
                    return Err(AgentError::ParseError("short Client Assoc Control TLV".into()));
                }
                let bssid: [u8; 6] = val[0..6].try_into().unwrap_or([0u8; 6]);
                let unblock = val[6] == 1;
                let validity_sec = u16::from_be_bytes([val[7], val[8]]).max(1);
                let sta_count = val[9] as usize;
                let (band, ifname) = self
                    .radios
                    .iter()
                    .find(|r| r.bssid == bssid)
                    .map(|r| (r.band, r.ifname.clone()))
                    .unwrap_or((Band::Band5G, "phy1-ap0".to_string()));
                for idx in 0..sta_count {
                    let off = 10 + idx * 6;
                    if off + 6 > val.len() {
                        break;
                    }
                    let sta_mac: [u8; 6] = val[off..off + 6].try_into().unwrap_or([0u8; 6]);
                    if unblock {
                        let _ = self.acl_blocks.unblock_sta(band, sta_mac);
                        let _ = backend.assoc_ctrl(sta_mac, &ifname, false);
                    } else {
                        let _ = self.add_acl_block(
                            backend,
                            band,
                            sta_mac,
                            &ifname,
                            u64::from(validity_sec) * 1_000,
                            now_ms,
                        );
                    }
                }
                let ack = CmduBuilder::new(CMDU_1905_ACK, parsed.hdr.mid, CMDU_FLAG_LAST_FRAG)
                    .finish();
                self.tx_frames += 1;
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(ack),
                    note: "processed client association control".into(),
                })
            }
            CMDU_CLIENT_STEER_REQ => {
                if !self.controller_pinned || self.pin_blocks(src_mac) {
                    return Ok(HandleCmduResult {
                        accepted: false,
                        reply: None,
                        note: "rejected steering request from non-pinned peer".into(),
                    });
                }
                // Minimal Steering Request TLV check: BSSID(6) + mode(1) + window(2) + disassoc(2) + sta_cnt(1) + STA(6)
                if let Some(val) = parsed.find_tlv(TLV_STEERING_REQ) {
                    if val.len() >= 18 && val[11] >= 1 {
                        let src_bssid: [u8; 6] = val[0..6].try_into().unwrap_or([0u8; 6]);
                        let disassoc = u16::from_be_bytes([val[9], val[10]]);
                        let sta_mac: [u8; 6] = val[12..18].try_into().unwrap_or([0u8; 6]);
                        let ifname = self
                            .radios
                            .iter()
                            .find(|r| r.bssid == src_bssid)
                            .map(|r| r.ifname.clone())
                            .unwrap_or_else(|| "phy1-ap0".to_string());
                        let req = RoamReqIr {
                            sta_mac,
                            src_bssid,
                            dst_bssid: [0u8; 6],
                            dst_channel: 0,
                            dst_op_class: 0,
                            disassoc_timer: disassoc,
                            ifname,
                            cand_nr_hex: Vec::new(),
                        };
                        backend.send_btm(&req)?;
                        self.btms_dispatched += 1;
                    }
                }
                let ack = CmduBuilder::new(CMDU_1905_ACK, parsed.hdr.mid, CMDU_FLAG_LAST_FRAG)
                    .finish();
                self.tx_frames += 1;
                Ok(HandleCmduResult {
                    accepted: true,
                    reply: Some(ack),
                    note: "dispatched BTM steering request".into(),
                })
            }
            _ => Ok(HandleCmduResult {
                accepted: true,
                reply: None,
                note: format!("ignored CMDU type 0x{:04x}", parsed.hdr.msg_type),
            }),
        }
    }

    /// Periodic state machine tick driving:
    /// 1. 2PC dead-man's switch expiry -> automatic rollback
    /// 2. Controller pin 180 s expiry
    /// 3. Per-MAC ACL block timer expiry
    /// 4. Periodic AP-Autoconfig Search and AP-Metrics heartbeat
    pub fn tick(
        &mut self,
        backend: &mut dyn AgentBackend,
        now_ms: u64,
    ) -> Vec<AgentTickAction> {
        let mut actions = Vec::new();

        // 1. 2PC dead-man's switch watchdog
        if let Some(pending) = self.pending_2pc.clone() {
            if now_ms >= pending.deadline_ms() {
                self.trigger_rollback(backend, pending.tx_id, "2PC dead-man timer expired");
                actions.push(AgentTickAction::RollbackTriggered {
                    tx_id: pending.tx_id,
                    reason: format!("dead-man timeout after {}s", pending.deadline_sec),
                });
            }
        }

        // 2. Controller pin 180 s expiry
        if self.controller_pinned
            && !self.controller_pin_stale
            && self.controller_seen_ms > 0
            && now_ms.saturating_sub(self.controller_seen_ms) >= CTRL_PIN_TIMEOUT_MS
        {
            self.controller_pin_stale = true;
            actions.push(AgentTickAction::ControllerPinExpired {
                prev_controller: self.controller_mac,
            });
        }

        // 3. Re-sync timer for configured agent when controller silent > CONFIG_DUE_MS
        if self.configured
            && !self.config_due
            && self.pending_2pc.is_none()
            && self.controller_seen_ms > 0
            && now_ms.saturating_sub(self.controller_seen_ms) >= CONFIG_DUE_MS
        {
            self.config_due = true;
            self.config_due_ms = now_ms;
        }

        // 4. Expire per-MAC ACL block timers
        for expired in self.acl_blocks.expire(now_ms) {
            let _ = backend.assoc_ctrl(expired.sta_mac, &expired.ifname, false);
            actions.push(AgentTickAction::AclUnblocked {
                band: expired.band,
                sta_mac: expired.sta_mac,
                ifname: expired.ifname,
            });
        }

        // 5. Auto-transition Unbound -> Searching on first tick if needed
        if self.state == AgentState::Unbound {
            self.state = AgentState::Searching;
        }

        // 6. Periodic AP-Autoconfig Search when unbound/config_due
        if self.search_due(now_ms) {
            self.last_search_ms = now_ms;
            let frame = self.build_autocfg_search(Band::Band5G);
            actions.push(AgentTickAction::SendSearch {
                band: Band::Band5G,
                frame,
            });
        }

        // 7. Periodic AP-Metrics heartbeat while Bound
        if self.state == AgentState::Bound
            && self.configured
            && (self.last_heartbeat_ms == 0
                || now_ms.saturating_sub(self.last_heartbeat_ms) >= HEARTBEAT_INTERVAL_MS)
        {
            let _ = self.refresh_telemetry(backend);
            self.last_heartbeat_ms = now_ms;
            let frame = self.build_ap_metrics_heartbeat();
            actions.push(AgentTickAction::SendApMetricsHeartbeat { frame });
        }

        actions
    }

    /// Graceful shutdown handler invoked on `SIGINT`/`SIGTERM`.
    pub fn shutdown(&mut self, backend: &mut dyn AgentBackend) {
        if let Some(pending) = self.pending_2pc.clone() {
            self.trigger_rollback(backend, pending.tx_id, "shutdown during uncommitted 2PC");
        }
        for entry in self.acl_blocks.drain_all() {
            let _ = backend.assoc_ctrl(entry.sta_mac, &entry.ifname, false);
        }
    }

    /// Renders compact JSON status for `--status` / `/tmp/zmesh-agent/status.json`.
    pub fn status_json(&self) -> String {
        let mut radios_json = String::from("[");
        for (i, r) in self.radios.iter().enumerate() {
            if i > 0 {
                radios_json.push(',');
            }
            radios_json.push_str(&format!(
                "{{\"band\":\"{}\",\"bssid\":\"{}\",\"channel\":{},\"bw_mhz\":{},\"ssid\":\"{}\"}}",
                r.band.as_str(),
                format_mac(r.bssid),
                r.channel,
                r.bw_mhz,
                r.ssid.replace('\\', "\\\\").replace('"', "\\\"")
            ));
        }
        radios_json.push(']');
        format!(
            "{{\"al_mac\":\"{}\",\"bridge\":\"{}\",\"profile_id\":\"{}\",\"vendor\":\"{}\",\"model\":\"{}\",\
\"state\":\"{}\",\"proto_mode\":\"{}\",\"controller_mac\":\"{}\",\"controller_pinned\":{},\
\"controller_pin_stale\":{},\"configured\":{},\"wsc_completed\":{},\"pending_2pc\":{},\
\"acl_blocks\":{},\"commits\":{},\"rollbacks\":{},\"radios\":{}}}",
            format_mac(self.al_mac),
            self.bridge,
            self.backend_id,
            self.vendor.replace('\\', "\\\\").replace('"', "\\\""),
            self.model.replace('\\', "\\\\").replace('"', "\\\""),
            self.state.as_str(),
            match self.proto_mode {
                ProtoMode::EasyMeshStd => "easymesh",
                ProtoMode::ZMeshExt => "zmesh-ext",
            },
            format_mac(self.controller_mac),
            self.controller_pinned,
            self.controller_pin_stale,
            self.configured,
            self.wsc_completed,
            self.pending_2pc.is_some(),
            self.acl_blocks.total_active(),
            self.commits_run,
            self.rollbacks_run,
            radios_json,
        )
    }
}
