// SPDX-License-Identifier: GPL-2.0-only
//! Canonical Intermediate Representation (`zmesh-ir`) and static `MeshProtocol` trait.
//!
//! Replaces `libzmeshd_ir.so` + `dlopen()` with zero-overhead static Rust trait dispatch
//! shared cleanly across core protocols (`protocols/*`), vendor protocols (`vendor/*`),
//! controller (`controller.rs`), and agent (`agent/*`).

use std::fmt;

use ferro_sys::libc_ffi::pollfd;

pub const ZMESH_VERSION_STR: &str = "1.0.0";
pub const ZMESH_MOD_ABI_VERSION: u32 = 4;
pub const ZMESH_ETH_P_1905: u16 = 0x893a;
pub const ZMESH_ETH_P_LLDP: u16 = 0x88cc;
pub const ZMESH_UDP_FALLBACK_PORT: u16 = 19051;

pub const ZMESH_MAX_TLVS: usize = 64;
pub const ZMESH_MAX_NODES: usize = 64;
pub const ZMESH_MAX_RADIOS: usize = 4;
pub const ZMESH_MAX_VAPS: usize = 16;
pub const ZMESH_MAX_PORTS: usize = 12;
pub const ZMESH_MAX_NR_ENTRIES: usize = 12;
pub const ZMESH_MAX_BTM_CANDS: usize = 3;
pub const ZMESH_MAX_RADIO_CFG: usize = 4;

pub const ZMESH_HOST_BANDS: usize = 3;
pub const ZMESH_HOST_BSS_MAX: usize = 4;
pub const ZMESH_HOST_ACL_MAX: usize = 256;

pub const ZMESH_HOST_BSS_PRIMARY: u8 = 0;
pub const ZMESH_HOST_BSS_GUEST: u8 = 1;
pub const ZMESH_HOST_BSS_IOT: u8 = 2;

pub const ZMESH_HOST_ACL_OFF: u8 = 0;
pub const ZMESH_HOST_ACL_ALLOW: u8 = 1;
pub const ZMESH_HOST_ACL_DENY: u8 = 2;

pub const ZMESH_RSSI_INVALID: i8 = -127;

// ============================================================================
// Errors
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MeshError {
    Inval,
    NoMem,
    NoSpc,
    NoEnt,
    Exist,
    AbiMismatch,
    Unsupported,
    Io,
    Parse,
    Auth,
    Channel,
    Mode,
    NotReady,
    Msg(String),
}

impl MeshError {
    pub fn as_rpc_str(&self) -> &str {
        match self {
            Self::Unsupported => "unsupported",
            Self::Inval => "invalid argument",
            Self::NoEnt => "not found",
            Self::Auth => "not authenticated",
            Self::Io => "io error",
            Self::NoSpc => "no space",
            Self::Channel => "channel not supported",
            Self::Mode => "mode not supported",
            Self::NotReady => "radio capabilities not known yet",
            Self::Msg(s) => s.as_str(),
            _ => "action failed",
        }
    }
}

impl fmt::Display for MeshError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.as_rpc_str())
    }
}

impl std::error::Error for MeshError {}

// ============================================================================
// Bitmasks & Enums
// ============================================================================

/// Unified AKM bitmask shared across `zmeshd`, WSC M2, ZMesh-Ext v1, and `zmesh-agent`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AkmFlags(pub u8);

impl AkmFlags {
    pub const PSK2: u8 = 0x01;
    pub const SAE: u8 = 0x02;
    pub const PSK2_SAE: u8 = 0x03;
    pub const OPEN: u8 = 0x04;
    pub const OWE: u8 = 0x08;
    pub const F_SAE_COMPAT: u8 = 0x10;
    pub const SAE_COMPAT: u8 = Self::PSK2_SAE | Self::F_SAE_COMPAT; // 0x13

    #[inline]
    pub const fn new(bits: u8) -> Self {
        Self(bits)
    }

    #[inline]
    pub const fn bits(self) -> u8 {
        self.0
    }

    #[inline]
    pub const fn contains(self, mask: u8) -> bool {
        (self.0 & mask) == mask
    }

    #[inline]
    pub const fn intersects(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }

    #[inline]
    pub const fn is_open_or_owe(self) -> bool {
        (self.0 & (Self::OPEN | Self::OWE)) != 0
    }

    pub fn from_encryption_str(enc: &str) -> Self {
        match enc.trim().to_ascii_lowercase().as_str() {
            "none" | "open" | "" => Self(Self::OPEN),
            "owe" => Self(Self::OWE),
            "psk2" | "psk2+ccmp" | "psk-mixed" | "psk-mixed+ccmp" => Self(Self::PSK2),
            "sae" => Self(Self::SAE),
            "sae-compat" => Self(Self::SAE_COMPAT),
            "sae-mixed" | "psk2+sae" | "wpa2-wpa3" => Self(Self::PSK2_SAE),
            _ => Self(Self::PSK2_SAE),
        }
    }

    pub fn to_encryption_str(self) -> &'static str {
        if self.0 == Self::SAE_COMPAT {
            "sae-compat"
        } else if self.contains(Self::PSK2_SAE) {
            "sae-mixed"
        } else if self.contains(Self::SAE) {
            "sae"
        } else if self.contains(Self::OWE) {
            "owe"
        } else if self.contains(Self::OPEN) || self.0 == 0 {
            "none"
        } else {
            "psk2"
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum MeshRole {
    #[default]
    Controller = 0,
    Agent = 1,
    Auto = 2,
}

impl MeshRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Controller => "controller",
            Self::Agent => "agent",
            Self::Auto => "auto",
        }
    }

    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "agent" => Self::Agent,
            "auto" => Self::Auto,
            _ => Self::Controller,
        }
    }

    pub fn is_controller(self) -> bool {
        !matches!(self, Self::Agent)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum BackhaulTier {
    Wired = 0,
    Wifi4Addr = 1,
    WifiMtkIe = 2,
    L2Tun = 3,
    Mesh80211s = 4,
    #[default]
    Unknown = 5,
    Fttr = 6,
}

impl BackhaulTier {
    pub fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Wired,
            1 => Self::Wifi4Addr,
            2 => Self::WifiMtkIe,
            3 => Self::L2Tun,
            4 => Self::Mesh80211s,
            6 => Self::Fttr,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wired => "ethernet",
            Self::Wifi4Addr => "wifi_4addr",
            Self::WifiMtkIe => "wifi_mtk",
            Self::L2Tun => "l2tun",
            Self::Mesh80211s => "80211s",
            Self::Fttr => "fttr",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum WifiDialect {
    #[default]
    None = 0,
    Nl80211 = 1,
    MtwifiJedi = 2,
    MtwifiLogan = 3,
    QcawifiCfg80211 = 4,
    QcawifiWext = 5,
    BrcmWl = 6,
    Rtk8192cd = 7,
}

impl WifiDialect {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Nl80211 => "nl80211",
            Self::MtwifiJedi => "mtwifi_jedi",
            Self::MtwifiLogan => "mtwifi_logan",
            Self::QcawifiCfg80211 => "qcawifi_cfg80211",
            Self::QcawifiWext => "qcawifi_wext",
            Self::BrcmWl => "brcm_wl",
            Self::Rtk8192cd => "rtk_8192cd",
        }
    }

    pub fn from_name(name: &str) -> Self {
        match name.trim().to_ascii_lowercase().as_str() {
            "nl80211" => Self::Nl80211,
            "mtwifi_jedi" => Self::MtwifiJedi,
            "mtwifi_logan" => Self::MtwifiLogan,
            "qcawifi_cfg80211" => Self::QcawifiCfg80211,
            "qcawifi_wext" => Self::QcawifiWext,
            "brcm_wl" => Self::BrcmWl,
            "rtk_8192cd" => Self::Rtk8192cd,
            _ => Self::None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum IrEventKind {
    #[default]
    None = 0,
    NodeSeen = 1,
    TopoUpdate = 2,
    ApAutocfg = 3,
    StaRoam = 4,
    OemTelemetry = 5,
}

// Node capabilities bitmask
pub const ZMESH_CAP_LED: u16 = 1 << 0;
pub const ZMESH_CAP_REBOOT: u16 = 1 << 1;
pub const ZMESH_CAP_RADIO_OVERRIDE: u16 = 1 << 2;
pub const ZMESH_CAP_UPGRADE: u16 = 1 << 3;
pub const ZMESH_CAP_STEER: u16 = 1 << 4;
pub const ZMESH_CAP_KICK: u16 = 1 << 5;
pub const ZMESH_CAP_PORTS: u16 = 1 << 6;
pub const ZMESH_CAP_LOCATE: u16 = 1 << 7;
pub const ZMESH_CAP_11R_FT: u16 = 1 << 8;

// Module capabilities bitmask
pub const ZMESH_MOD_CAP_EASYMESH: u32 = 1 << 0;
pub const ZMESH_MOD_CAP_OEM_VENDOR: u32 = 1 << 1;
pub const ZMESH_MOD_CAP_ROAM_BTM: u32 = 1 << 2;
pub const ZMESH_MOD_CAP_OTA: u32 = 1 << 3;
pub const ZMESH_MOD_CAP_ZMESH_EXT: u32 = 1 << 4;
pub const ZMESH_MOD_CAP_EXPERIMENTAL: u32 = 1 << 5;
pub const ZMESH_MOD_CAP_AGENTLESS_L3: u32 = 1 << 6;

// Steering mode flags
pub const ZMESH_STEER_F_SOFT: u8 = 1 << 0;
pub const ZMESH_STEER_F_HARD: u8 = 1 << 1;

// Radio valid measurement bitmask
pub const ZMESH_RV_CHANNEL: u16 = 1 << 0;
pub const ZMESH_RV_BW: u16 = 1 << 1;
pub const ZMESH_RV_TXPOWER: u16 = 1 << 2;
pub const ZMESH_RV_UTIL: u16 = 1 << 3;
pub const ZMESH_RV_STA: u16 = 1 << 4;
pub const ZMESH_RV_STATE: u16 = 1 << 5;

// Radio config refusal codes
pub const ZMESH_RCFG_OK: u8 = 0;
pub const ZMESH_RCFG_ERR_CHANNEL: u8 = 1;
pub const ZMESH_RCFG_ERR_MODE: u8 = 2;
pub const ZMESH_RCFG_ERR_BACKHAUL: u8 = 3;
pub const ZMESH_RCFG_ERR_WRITE: u8 = 4;
pub const ZMESH_RCFG_ERR_NORADIO: u8 = 5;
pub const ZMESH_RCFG_WAIT: u8 = 6;

// Radio config field presence bitmask
pub const ZMESH_SET_CHANNEL: u8 = 1 << 0;
pub const ZMESH_SET_HTMODE: u8 = 1 << 1;
pub const ZMESH_SET_TXPOWER: u8 = 1 << 2;
pub const ZMESH_SET_POWER_LEVEL: u8 = 1 << 3;
pub const ZMESH_SET_DISABLED: u8 = 1 << 4;

// PHY generation indices
pub const ZMESH_GEN_HT: u8 = 0;
pub const ZMESH_GEN_VHT: u8 = 1;
pub const ZMESH_GEN_HE: u8 = 2;
pub const ZMESH_GEN_EHT: u8 = 3;

// Client telemetry source bits
pub const ZMESH_CLI_SRC_1905_ASSOC: u8 = 1 << 0;
pub const ZMESH_CLI_SRC_1905_METRICS: u8 = 1 << 1;
pub const ZMESH_CLI_SRC_OEM_WIFI: u8 = 1 << 2;
pub const ZMESH_CLI_SRC_OEM_WIRED: u8 = 1 << 3;
pub const ZMESH_CLI_SRC_LOCAL_HAPD: u8 = 1 << 4;

/// Exact mode capability bit (`gen`: 0=HT..3=EHT, `w_idx`: 0=20..4=320 MHz).
#[inline]
pub const fn zmesh_mode_bit(gen: u8, w_idx: u8) -> u32 {
    1u32 << ((gen as u32) * 5 + (w_idx as u32))
}

/// Exact channel bit position in `RadioIr::chans` matching `zmesh_chan_bit()` in `zmesh_ir.h`.
#[inline]
pub const fn zmesh_chan_bit(band: u8, ch: u8) -> Option<u32> {
    if band == 0 {
        if ch >= 1 && ch <= 14 {
            Some((ch - 1) as u32)
        } else {
            None
        }
    } else if band == 1 {
        if ch >= 36 && ch <= 64 && (ch - 36) % 4 == 0 {
            Some(((ch - 36) / 4) as u32)
        } else if ch >= 100 && ch <= 144 && (ch - 100) % 4 == 0 {
            Some(8 + ((ch - 100) / 4) as u32)
        } else if ch >= 149 && ch <= 177 && (ch - 149) % 4 == 0 {
            Some(20 + ((ch - 149) / 4) as u32)
        } else {
            None
        }
    } else if ch >= 1 && ch <= 233 && (ch - 1) % 4 == 0 {
        Some(((ch - 1) / 4) as u32)
    } else {
        None
    }
}

/// Non-DFS 5 GHz channels safe for 802.11s wireless backhaul (no radar CAC).
#[inline]
pub const fn zmesh_bh_channel_ok(ch: u8) -> bool {
    (ch >= 36 && ch <= 48 && ch % 4 == 0) || (ch >= 149 && ch <= 165 && ch % 4 == 1)
}

pub fn htmode_parse(htmode: &str) -> Option<(u8, u16)> {
    const NAMES: [&str; 4] = ["HT", "VHT", "HE", "EHT"];
    for (g, prefix) in NAMES.iter().enumerate() {
        if let Some(rest) = htmode.strip_prefix(prefix) {
            let w: u16 = rest.parse().ok()?;
            if matches!(w, 20 | 40 | 80 | 160 | 320) {
                return Some((g as u8, w));
            }
            return None;
        }
    }
    None
}

pub fn htmode_format(gen: u8, width: u16) -> String {
    const NAMES: [&str; 4] = ["HT", "VHT", "HE", "EHT"];
    if (gen as usize) < NAMES.len() && width != 0 {
        format!("{}{}", NAMES[gen as usize], width)
    } else {
        String::new()
    }
}

pub fn chan_width_ok(chans: u64, band: u8, ch: u8, width: u16) -> bool {
    let Some(bit) = zmesh_chan_bit(band, ch) else {
        return false;
    };
    let n = (width / 20) as u32;
    if n < 1 || (chans & (1u64 << bit)) == 0 {
        return false;
    }
    if band == 0 {
        return width <= if ch == 14 { 20 } else { 40 };
    }
    let (mut base, end) = if band == 1 {
        if bit < 8 {
            (0u32, 8u32)
        } else if bit < 20 {
            (8u32, 20u32)
        } else {
            (20u32, 28u32)
        }
    } else {
        (0u32, 59u32)
    };
    base += (bit - base) / n * n;
    if base + n > end {
        return false;
    }
    for i in base..base + n {
        if (chans & (1u64 << i)) == 0 {
            return false;
        }
    }
    true
}

pub fn radio_cfg_check(r: &RadioIr, set: u8, ch: u8, htmode: &str) -> Result<(), MeshError> {
    if (set & (ZMESH_SET_CHANNEL | ZMESH_SET_HTMODE)) == 0 {
        return Ok(());
    }
    let parsed = htmode_parse(htmode);
    if (set & ZMESH_SET_HTMODE) != 0 {
        let Some((gen, width)) = parsed else {
            return Err(MeshError::Mode);
        };
        if r.modes == 0 {
            return Err(MeshError::NotReady);
        }
        let mut wi = 0u8;
        while wi < 5 && width > (20u16 << wi) {
            wi += 1;
        }
        if wi >= 5 || (r.modes & zmesh_mode_bit(gen, wi)) == 0 {
            return Err(MeshError::Mode);
        }
    }
    if ch == 0 {
        return Ok(());
    }
    if r.chans == 0 {
        return Err(MeshError::NotReady);
    }
    if (set & ZMESH_SET_CHANNEL) != 0 && !chan_width_ok(r.chans, r.band, ch, 20) {
        return Err(MeshError::Channel);
    }
    if let Some((_, width)) = parsed {
        if !chan_width_ok(r.chans, r.band, ch, width) {
            return Err(if (set & ZMESH_SET_HTMODE) != 0 {
                MeshError::Mode
            } else {
                MeshError::Channel
            });
        }
    }
    Ok(())
}

// ============================================================================
// MAC Helpers
// ============================================================================

#[inline]
pub fn mac_is_zero(mac: &[u8; 6]) -> bool {
    *mac == [0u8; 6]
}

#[inline]
pub fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
    !mac_is_zero(mac) && (mac[0] & 0x01) == 0
}

/// Rejects zero, multicast, and 6-byte printable ASCII pseudo-RUIDs like `"MAP24G"` / `"NP24G0"`.
pub fn is_verified_unicast_bssid(mac: &[u8; 6]) -> bool {
    if !is_valid_unicast_mac(mac) {
        return false;
    }
    let all_ascii = mac.iter().all(|&b| (0x20..=0x7e).contains(&b));
    !all_ascii
}

pub fn format_mac(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let t = s.trim();
    let sep = if t.contains(':') {
        ':'
    } else if t.contains('-') {
        '-'
    } else {
        return None;
    };
    let mut out = [0u8; 6];
    let mut parts = t.split(sep);
    for slot in &mut out {
        let tok = parts.next()?;
        if tok.is_empty() || tok.len() > 2 {
            return None;
        }
        *slot = u8::from_str_radix(tok, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

// ============================================================================
// Canonical IR Data Structures
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NrEntryIr {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub op_class: u8,
    pub channel: u8,
    pub band: u8,
    pub bw_mhz: u16,
    pub nr_hex26: String,
    pub btm_hex32: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PortIr {
    pub slot: u8,
    pub ifname: String,
    pub label: String,
    pub role: String,
    pub up: bool,
    pub is_uplink: bool,
    pub speed_mbps: u32,
    pub max_speed_mbps: u32,
    pub duplex: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioIr {
    pub ruid: [u8; 6],
    pub bssid: [u8; 6],
    pub mld_addr: [u8; 6],
    pub mld_link_id: i8,
    pub bssid_verified: bool,
    pub ruid_inferred: bool,
    pub band: u8, // 0=2.4G, 1=5G, 2=6G
    pub channel: u8,
    pub bw_mhz: u16,
    pub max_nss: u8,
    pub txpower: i8,
    pub chan_util_pct: u8,
    pub disabled: bool,
    pub present: bool,
    pub sta_count: u16,
    pub nr_hash: u32,
    pub dialect: WifiDialect,
    pub ifname: String,
    pub htmode: String,
    pub ssid: String,
    pub power_level: String,
    pub txpower_label: String,
    pub chan_pref_summary: String,
    pub valid: u16,
    pub subband: u8, // 0 = primary, 1 = second 5G ("5gh")
    pub up: bool,
    pub modes: u32,
    pub chans: u64,
    pub cfg_known: bool,
    pub cfg_channel: u8,
    pub cfg_htmode: String,
    pub cfg_txpower: i8,
    pub cfg_err: u8,
}

impl Default for RadioIr {
    fn default() -> Self {
        Self {
            ruid: [0; 6],
            bssid: [0; 6],
            mld_addr: [0; 6],
            mld_link_id: -1,
            bssid_verified: false,
            ruid_inferred: false,
            band: 0,
            channel: 0,
            bw_mhz: 0,
            max_nss: 0,
            txpower: 0,
            chan_util_pct: 0,
            disabled: false,
            present: false,
            sta_count: 0,
            nr_hash: 0,
            dialect: WifiDialect::None,
            ifname: String::new(),
            htmode: String::new(),
            ssid: String::new(),
            power_level: String::new(),
            txpower_label: String::new(),
            chan_pref_summary: String::new(),
            valid: 0,
            subband: 0,
            up: false,
            modes: 0,
            chans: 0,
            cfg_known: false,
            cfg_channel: 0,
            cfg_htmode: String::new(),
            cfg_txpower: 0,
            cfg_err: 0,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RadioCfgIr {
    pub band: u8,
    pub subband: u8,
    pub set: u8,
    pub channel: u8,
    pub htmode: String,
    pub txpower_dbm: i8,
    pub power_level: u8, // 1=high, 2=middle, 3=low
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIr {
    pub al_mac: [u8; 6],
    pub parent_mac: [u8; 6],
    pub name: String,
    pub vendor: String,
    pub model: String,
    pub serial_number: String,
    pub proto_id: String,
    pub profile_id: String,
    pub mgmt_ip: String,
    pub fw_ver: String,
    pub hw_ver: String,
    pub backhaul_port: String,
    pub rx_ifname: String,
    pub role: MeshRole,
    pub backhaul: BackhaulTier,
    pub link_tier: u8,
    pub hops: u8,
    pub link_rssi_dbm: i8,
    pub rssi_offset_db: i8,
    pub link_tx_mbps: u16,
    pub link_rx_mbps: u16,
    pub light_state: i8,
    pub caps_mask: u16,
    pub ssh_managed: bool,
    pub online: bool,
    pub last_seen_ms: u64,
    pub rx_packets: u32,
    pub nr_pushed_hash: u32,
    pub radios: Vec<RadioIr>,
    pub ports: Vec<PortIr>,
    pub eth_layout: String,
    pub encrypted_ready: bool,
    pub need_re_pair: bool,
    pub tx_status: String,
}

impl Default for NodeIr {
    fn default() -> Self {
        Self {
            al_mac: [0; 6],
            parent_mac: [0; 6],
            name: String::new(),
            vendor: String::new(),
            model: String::new(),
            serial_number: String::new(),
            proto_id: String::new(),
            profile_id: String::new(),
            mgmt_ip: String::new(),
            fw_ver: String::new(),
            hw_ver: String::new(),
            backhaul_port: String::new(),
            rx_ifname: String::new(),
            role: MeshRole::Agent,
            backhaul: BackhaulTier::Unknown,
            link_tier: 0,
            hops: 0,
            link_rssi_dbm: 0,
            rssi_offset_db: 0,
            link_tx_mbps: 0,
            link_rx_mbps: 0,
            light_state: -1,
            caps_mask: 0,
            ssh_managed: false,
            online: false,
            last_seen_ms: 0,
            rx_packets: 0,
            nr_pushed_hash: 0,
            radios: Vec::new(),
            ports: Vec::new(),
            eth_layout: String::new(),
            encrypted_ready: false,
            need_re_pair: false,
            tx_status: String::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientIr {
    pub mac: [u8; 6],
    pub bssid: [u8; 6],
    pub mld_addr: [u8; 6],
    pub ip: String,
    pub hostname: String,
    pub conn_type: String,
    pub band: String,
    pub vap_role: String,
    pub port_label: String,
    pub phy_mode: String,
    pub signal_dbm: i8,
    pub tx_mbps: u16,
    pub rx_mbps: u16,
    pub raw_dl_rate: u32,
    pub raw_ul_rate: u32,
    pub online_sec: u32,
    pub source_bit: u8,
    pub btm_capable: bool,
    pub rrm_capable: bool,
    pub roam_count: u16,
}

/// Canonical node/client actions (ordinals `0..=16` strictly locked to `zmesh_ir.h` FG-ZRM-28).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum ActionKind {
    #[default]
    None = 0,
    LedOn = 1,
    LedOff = 2,
    Reboot = 3,
    Locate = 4,
    TxPower = 5,
    RadioCfg = 6,
    WirelessSync = 7,
    Kick = 8,
    Block = 9,
    Unblock = 10,
    Steer = 11,
    Unbind = 12,
    Adopt = 13,
    SyncNr = 14,
    RoamFlush = 15,
    SyncFt = 16,
}

impl ActionKind {
    pub fn from_rpc_name(name: &str) -> Self {
        match name {
            "led_on" => Self::LedOn,
            "led_off" => Self::LedOff,
            "reboot" => Self::Reboot,
            "locate" => Self::Locate,
            "txpower" => Self::TxPower,
            "radio_cfg" => Self::RadioCfg,
            "wireless_sync" => Self::WirelessSync,
            "kick" => Self::Kick,
            "block" => Self::Block,
            "unblock" => Self::Unblock,
            "steer" => Self::Steer,
            "unbind" => Self::Unbind,
            "adopt" => Self::Adopt,
            "sync_nr" => Self::SyncNr,
            "roam_flush" => Self::RoamFlush,
            "sync_ft" => Self::SyncFt,
            _ => Self::None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ActionIr {
    pub kind: ActionKind,
    pub band: u8,
    pub subband: u8,
    pub channel: u8,
    pub htmode: String,
    pub power_level: String,
    pub txpower_dbm: i8,
    pub disabled: bool,
    pub sta_mac: [u8; 6],
    pub src_bssid: [u8; 6],
    pub target_bssid: [u8; 6],
    pub new_owner_al: [u8; 6],
    pub disassoc_timer: u16,
    pub steer_flags: u8,
    pub cand_nr_hex: Vec<String>,
    pub nr_entries: Vec<NrEntryIr>,
    pub ft_enable: bool,
    pub mdid: u16,
    pub kh_key_hex: String,
    pub set: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntentIr {
    pub tx_id: u32,
    pub ssid: String,
    pub passphrase: String,
    pub akm_mask: AkmFlags,
    pub channel_2g: u8,
    pub channel_5g: u8,
    pub band_steering: bool,
    pub roam_11k: bool,
    pub roam_11v: bool,
    pub roam_11r: bool,
    pub mdid: u16,
    /// WSC RF Bands bitmask (`0`=all bands, `0x01`=2.4G, `0x02`=5G, `0x04`=6G/5GH).
    pub band_mask: u8,
    pub split_band: bool,
    pub ssid_5g: String,
    pub passphrase_5g: String,
    pub akm_mask_5g: AkmFlags,
    pub ssid_5gh: String,
    pub passphrase_5gh: String,
    pub akm_mask_5gh: AkmFlags,
}

impl Default for IntentIr {
    fn default() -> Self {
        Self {
            tx_id: 0,
            ssid: "ZMesh".to_string(),
            passphrase: String::new(),
            akm_mask: AkmFlags::new(AkmFlags::PSK2_SAE),
            channel_2g: 0,
            channel_5g: 0,
            band_steering: true,
            roam_11k: true,
            roam_11v: true,
            roam_11r: false,
            mdid: 0x5a4d,
            band_mask: 0,
            split_band: false,
            ssid_5g: String::new(),
            passphrase_5g: String::new(),
            akm_mask_5g: AkmFlags::new(0),
            ssid_5gh: String::new(),
            passphrase_5gh: String::new(),
            akm_mask_5gh: AkmFlags::new(0),
        }
    }
}

impl IntentIr {
    /// Returns `(ssid, passphrase, akm_mask)` for `band` (`0=2.4G, 1=5G, 2=6G`),
    /// honoring split-band fallback & open/OWE passphrase clearing (exact parity with `zmesh_host_band_cred`).
    pub fn band_cred(&self, band: u8) -> (&str, &str, AkmFlags) {
        let hi = self.split_band
            && band >= 1
            && (!self.ssid_5g.is_empty()
                || !self.passphrase_5g.is_empty()
                || self.akm_mask_5g.bits() != 0);
        let ssid = if hi && !self.ssid_5g.is_empty() {
            self.ssid_5g.as_str()
        } else {
            self.ssid.as_str()
        };
        let akm = if hi && self.akm_mask_5g.bits() != 0 {
            self.akm_mask_5g
        } else {
            self.akm_mask
        };
        let pass = if hi && akm.is_open_or_owe() {
            ""
        } else if hi && !self.passphrase_5g.is_empty() {
            self.passphrase_5g.as_str()
        } else if akm.is_open_or_owe() {
            ""
        } else {
            self.passphrase.as_str()
        };
        (ssid, pass, akm)
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoamReqIr {
    pub sta_mac: [u8; 6],
    pub src_bssid: [u8; 6],
    pub dst_bssid: [u8; 6],
    pub dst_channel: u8,
    pub dst_op_class: u8,
    pub disassoc_timer: u16,
    pub steer_flags: u8,
    pub wildcard_target: bool,
    pub cand_nr_hex: Vec<String>,
    pub ifname: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IrEvent {
    pub kind: IrEventKind,
    pub source_proto: String,
    pub src_mac: [u8; 6],
    pub node: NodeIr,
    pub roam: RoamReqIr,
    pub summary: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NodeCred {
    pub host: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub has_explicit: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostBss {
    pub ssid: String,
    pub passphrase: String,
    pub akm_mask: AkmFlags,
    pub kind: u8,
    pub hidden: bool,
    pub acl_policy: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostBand {
    pub bss: Vec<HostBss>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostFronthaul {
    pub band: [HostBand; ZMESH_HOST_BANDS],
    pub wifi5_compat: bool,
    pub beacon_int_ms: u16,
    pub acl_cfg_cnt: u16,
    pub acl_macs: Vec<[u8; 6]>,
    pub txpower_pct: [u8; ZMESH_HOST_BANDS],
    pub max_hop: u8,
}

impl Default for HostFronthaul {
    fn default() -> Self {
        Self {
            band: [HostBand::default(), HostBand::default(), HostBand::default()],
            wifi5_compat: false,
            beacon_int_ms: 100,
            acl_cfg_cnt: 0,
            acl_macs: Vec::new(),
            txpower_pct: [0; ZMESH_HOST_BANDS],
            max_hop: 4,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceProfile {
    pub id: String,
    pub vendor: String,
    pub model: String,
    pub dialect: WifiDialect,
    pub bridge: String,
    pub preempt_stop: String,
    pub preempt_protect: String,
    pub quirks: String,
    pub source_path: String,
    pub rssi_offset_db: i8,
}

// ============================================================================
// Wire Frame & Protocol Trait Contract (Plug-in Point for Core & Vendor Protocols)
// ============================================================================

/// Zero-copy RX frame handed to `MeshProtocol::match_frame` & `decode_to_ir`.
pub struct RxFrame<'a> {
    pub ethertype: u16,
    pub src_mac: [u8; 6],
    pub dst_mac: [u8; 6],
    pub oui: Option<[u8; 3]>,
    pub msg_type: u16,
    pub payload: &'a [u8],
    pub tlvs: Option<&'a crate::wire_1905::TlvIndex<'a>>,
}

/// Lowered L2 wire frame emitted by `MeshProtocol::lower_intent` / `lower_roam`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TxFrame {
    pub ethertype: u16,
    pub dst_mac: [u8; 6],
    pub payload: Vec<u8>,
}

/// Static descriptor metadata for each protocol implementation (replaces `zmesh_mod_desc`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub version: &'static str,
    pub vendor: &'static str,
    pub ethertype: u16,
    pub oui: Option<[u8; 3]>,
    pub caps: u32,
}

/// Host callback interface exposed by the controller to protocol implementations
/// (Rust equivalent of `struct zmesh_mod_host_api` v4).
pub trait HostApi {
    fn local_al_mac(&self) -> [u8; 6];
    fn intent(&self) -> &IntentIr;
    fn local_ip(&self) -> &str;
    fn now_ms(&self) -> u64;
    fn pairing_open(&self) -> bool;
    fn bridge_if(&self) -> &str;
    fn is_agent_role(&self) -> bool;
    fn is_controller(&self) -> bool;
    /// Returns `Some(&HostFronthaul)` when `zte_acd=1`, or `None` when ACD is disabled.
    fn fronthaul(&self) -> Option<&HostFronthaul>;
    fn run_dir(&self) -> &str;
    fn conf_gen(&self) -> u32;
    fn mgmt_only(&self) -> bool;
    fn fttr_master(&self) -> bool;
    fn mesh_enabled(&self) -> bool;

    fn send_l2(&mut self, dst_mac: [u8; 6], ethertype: u16, payload: &[u8])
        -> Result<(), MeshError>;
    fn send_cmdu_frag(
        &mut self,
        dst_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Result<(), MeshError>;
    fn find_or_add_node(&mut self, al_mac: [u8; 6], proto_id: &str) -> Option<&mut NodeIr>;
    fn find_node(&self, al_mac: [u8; 6]) -> Option<&NodeIr>;
    fn find_node_mut(&mut self, al_mac: [u8; 6]) -> Option<&mut NodeIr>;
    fn report_client(&mut self, node_al: [u8; 6], cli: &ClientIr);
    fn update_client(&mut self, node_al: [u8; 6], cli: &ClientIr);
    fn drop_client(&mut self, node_al: [u8; 6], sta_mac: [u8; 6], source_mask: u8);
    fn prune_node_clients(&mut self, node_al: [u8; 6], source_mask: u8, min_seen_ms: u64);
    fn next_mid(&mut self) -> u16;
    fn get_node_cred(&self, al_mac: [u8; 6], mgmt_ip: &str) -> Option<NodeCred>;
    fn is_node_unbound(&self, al_mac: [u8; 6]) -> bool;
    fn peer_admitted(&self, src_mac: [u8; 6]) -> bool;
}

/// Static Rust protocol trait replacing `dlopen()` / `libzmeshd_ir.so`.
///
/// Implemented by core protocols (`easymesh`, `zte_oem`, `zmesh_ext`, `zml2`) and
/// vendor protocols (`tplink_tpds`, `owrt_ubus`, `aimesh`).
pub trait MeshProtocol: Send {
    fn meta(&self) -> ProtocolMeta;

    /// Match score `[0..=100]`; `0` means this protocol does not handle `rx`.
    fn match_frame(&self, rx: &RxFrame<'_>) -> i32;

    /// Project wire frame into a canonical [`IrEvent`].
    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, MeshError>;

    /// Lower canonical [`IntentIr`] into a wire [`TxFrame`].
    fn lower_intent(&mut self, _target: &NodeIr, _intent: &IntentIr) -> Result<TxFrame, MeshError> {
        Err(MeshError::Unsupported)
    }

    /// Lower a roaming steering request into a wire [`TxFrame`].
    fn lower_roam(&mut self, _target: &NodeIr, _req: &RoamReqIr) -> Result<TxFrame, MeshError> {
        Err(MeshError::Unsupported)
    }

    /// Optional stateful 1905 CMDU hook (invoked after fragment reassembly).
    /// Returns `Ok(true)` if fully handled, `Ok(false)` to continue normal IR dispatch.
    fn on_rx_cmdu(
        &mut self,
        _host: &mut dyn HostApi,
        _src_mac: [u8; 6],
        _msg_type: u16,
        _mid: u16,
        _flags: u8,
        _tlv_buf: &[u8],
    ) -> Result<bool, MeshError> {
        Ok(false)
    }

    /// Optional periodic controller tick (~500 ms).
    fn on_tick(&mut self, _host: &mut dyn HostApi, _nodes: &mut [NodeIr]) {}

    /// Optional canonical node/client action executor.
    fn exec_action(
        &mut self,
        _host: &mut dyn HostApi,
        _target: &mut NodeIr,
        _act: &ActionIr,
    ) -> Result<(), MeshError> {
        Err(MeshError::Unsupported)
    }

    /// Optional custom JSON-RPC method hook (ABI v3).
    fn ipc_call(&mut self, _host: &mut dyn HostApi, _req: &str) -> Option<String> {
        None
    }

    /// Optional extra pollfds registered into the controller `poll(2)` loop (ABI v3).
    fn fill_pollfds(&self, _out: &mut Vec<pollfd>, _timeout_ms: &mut i32) {}

    /// Optional pollfd readiness callback (ABI v3).
    fn on_pollfds(&mut self, _host: &mut dyn HostApi, _pfds: &[pollfd]) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chan_bit_and_width_validation_match_c_header() {
        assert_eq!(zmesh_chan_bit(0, 1), Some(0));
        assert_eq!(zmesh_chan_bit(0, 14), Some(13));
        assert_eq!(zmesh_chan_bit(0, 15), None);
        assert_eq!(zmesh_chan_bit(1, 36), Some(0));
        assert_eq!(zmesh_chan_bit(1, 64), Some(7));
        assert_eq!(zmesh_chan_bit(1, 100), Some(8));
        assert_eq!(zmesh_chan_bit(1, 144), Some(19));
        assert_eq!(zmesh_chan_bit(1, 149), Some(20));
        assert_eq!(zmesh_chan_bit(1, 177), Some(27));
        assert_eq!(zmesh_chan_bit(1, 42), None); // 80 MHz center, not primary
        assert_eq!(zmesh_chan_bit(2, 1), Some(0));
        assert_eq!(zmesh_chan_bit(2, 233), Some(58));
        assert_eq!(zmesh_chan_bit(2, 2), None);

        // Channels 36, 40, 44, 48 -> 80 MHz ok, 160 MHz not ok
        let ch_36_48 = (1u64 << 0) | (1u64 << 1) | (1u64 << 2) | (1u64 << 3);
        assert!(chan_width_ok(ch_36_48, 1, 36, 80));
        assert!(!chan_width_ok(ch_36_48, 1, 36, 160));
        // 2.4G ch 14 cannot do 40 MHz
        let ch_2g = (1u64 << 14) - 1;
        assert!(chan_width_ok(ch_2g, 0, 14, 20));
        assert!(!chan_width_ok(ch_2g, 0, 14, 40));
    }

    #[test]
    fn action_kind_ordinals_locked_0_to_16() {
        assert_eq!(ActionKind::None as u8, 0);
        assert_eq!(ActionKind::Adopt as u8, 13);
        assert_eq!(ActionKind::SyncNr as u8, 14);
        assert_eq!(ActionKind::RoamFlush as u8, 15);
        assert_eq!(ActionKind::SyncFt as u8, 16);
    }

    #[test]
    fn akm_and_split_band_cred_rules() {
        let mut intent = IntentIr {
            ssid: "Main2G".into(),
            passphrase: "Secret24G".into(),
            akm_mask: AkmFlags::new(AkmFlags::PSK2_SAE),
            split_band: true,
            ssid_5g: "Main5G".into(),
            passphrase_5g: String::new(),
            akm_mask_5g: AkmFlags::new(AkmFlags::OPEN),
            ..Default::default()
        };
        // Open 5G never inherits 2.4G passphrase
        assert_eq!(intent.band_cred(1), ("Main5G", "", AkmFlags::new(AkmFlags::OPEN)));
        // Encrypted 5G with blank passphrase inherits 2.4G passphrase
        intent.akm_mask_5g = AkmFlags::new(AkmFlags::SAE_COMPAT);
        assert_eq!(
            intent.band_cred(1),
            ("Main5G", "Secret24G", AkmFlags::new(AkmFlags::SAE_COMPAT))
        );
    }

    #[test]
    fn verified_bssid_rejects_ascii_pseudo_ruids() {
        assert!(!is_verified_unicast_bssid(b"MAP24G"));
        assert!(!is_verified_unicast_bssid(b"NP5G00"));
        assert!(!is_verified_unicast_bssid(&[0x01, 0x80, 0xc2, 0x00, 0x00, 0x13]));
        assert!(is_verified_unicast_bssid(&[0x02, 0x5a, 0x4d, 0xaa, 0xbb, 0x01]));
    }
}
