// SPDX-License-Identifier: GPL-2.0-only
//! TP-Link EasyMesh / TPDS Protocol Engine (OUI `00:0A:EB`).
//!
//! 1:1 pure-Rust scalar port of `proto_tplink_tpds.c`:
//! - 26-entry TP-Link MAC OUI table (+ LAA / VAP nibble fallback) & CAP `0x68` loop guard
//! - WSC 2.0 8-step M1..M7->M8 + WSC_Done pairing (V1 PKr CRC32, V2 0x03 token,
//!   V2 0x02 LZMA1 CSM v1 wireless JSON, V2 0x06 `cap_al_mac`)
//! - Pairwise 4-way handshake (`0x53`..`0x57`) + CAP `topology_db` sync (`rid "1"/"2"`)
//!   + LAN uplink confirm (`0x60->0x61` / `0x62->0x63`)
//! - AES-128-CCM encrypted CMDU TX/RX (`sub=0x59` 37B AAD + `sub=0x58` `PN||0x00||CT||Tag16`)
//!   + undecryptable-`0x59` fast rekey recovery + multi-TLV `0x6A` reassembly
//! - 6-module 4s periodic polling (`device_info`, `led`, `port_manage`, `wireless`,
//!   `hosts_info`, `mapd`) + 3s `0x4C` `bh_info` + 10s CAP discovery `0x0000`
//!   + TLV `0x96` Q8.8 RSSI decode + direct actions (`LED`, `TXPOWER`, `RADIO_CFG`,
//!   `WIRELESS_SYNC`, `STEER 0x4A`, `KICK/BLOCK/UNBLOCK 0x49`).

use std::fs;
use std::path::PathBuf;

use super::{
    aes128_cbc_open_padded, aes128_cbc_seal_padded, aes128_ccm_decrypt, aes128_ccm_encrypt,
    chan_bit, chan_width_ok, consttime_eq, crc32_ieee, dh1536_pubkey, dh1536_shared,
    hmac_sha1, hmac_sha256, hmac_sha256_spans, is_verified_unicast_bssid, json_escape,
    lzma1_compress, mac_is_zero, md5, mono_ms, parse_json, parse_mac, pbkdf2_hmac_sha1,
    realtime_sec, rng_bytes, sha256, tlv_find, tlv_find_vendor, wipe_secret, wsc_kdf_keys,
    ActionIr, ActionKind, BackhaulTier, ClientIr, HostConfig, IntentIr, IrEvent, IrEventKind,
    JsonVal, NodeIr, NodeRole, PortIr, RadioIr, RxFrame, TxFrame, VendorError, VendorHostApi,
    VendorProtocol, AKM_OPEN, AKM_SAE, CAP_KICK, CAP_LED, CAP_PORTS, CAP_RADIO_OVERRIDE,
    CAP_STEER, CAP_UPGRADE, CLI_SRC_1905_METRICS, CLI_SRC_OEM_WIFI, CLI_SRC_OEM_WIRED,
    CMDU_1905_ACK, CMDU_AP_AUTOCFG_RESP, CMDU_AP_AUTOCFG_SEARCH, CMDU_AP_AUTOCFG_WSC,
    CMDU_AP_CAP_QUERY, CMDU_AP_CAP_REPORT, CMDU_AP_METRICS_QUERY, CMDU_AP_METRICS_RESP,
    CMDU_ASSOC_STA_METRICS_Q, CMDU_ASSOC_STA_METRICS_R, CMDU_LINK_METRIC_QUERY,
    CMDU_LINK_METRIC_RESP, CMDU_TOPO_DISCOVERY, CMDU_TOPO_QUERY, CMDU_TOPO_RESPONSE,
    CMDU_VENDOR_SPECIFIC, ETH_P_1905, FLAG_1905_LAST_FRAG, MAX_NODES, MAX_PORTS, MAX_RADIOS,
    MCAST_1905_MAC, MODP1536_LEN, RV_CHANNEL, SET_CHANNEL, SET_HTMODE, SET_POWER_LEVEL,
    SET_TXPOWER, TLV_AL_MAC, TLV_AP_CAP, TLV_AP_METRIC_QUERY, TLV_AP_OPER_BSS,
    TLV_AP_RADIO_BASIC_CAPS, TLV_AP_RADIO_ID, TLV_ASSOC_CLIENTS, TLV_ASSOC_STA_LINK_METRIC,
    TLV_AUTOCFG_FREQ_BAND, TLV_DEVICE_INFO, TLV_EOM, TLV_LINK_METRIC_QUERY,
    TLV_LINK_METRIC_RESULT, TLV_MAC_ADDR, TLV_MULTIAP_PROFILE, TLV_RX_LINK_METRIC,
    TLV_SUPPORTED_FREQ_BAND, TLV_SUPPORTED_ROLE, TLV_SUPPORTED_SERVICE, TLV_TX_LINK_METRIC,
    TLV_VENDOR_SPECIFIC, TLV_WSC, TLV_1905_NEIGHBOR, TPDS_OUI,
};

const TP_MAX_WSC_SESS: usize = 4;
const TP_MAX_STA_CACHE: usize = 64;
const TP_SUB6A_BUF_CAP: usize = 16384;
const TP_WSC_TIMEOUT_MS: u64 = 60_000;
const TP_CAP_SEEN_TTL_MS: u64 = 120_000;
const TP_RSSI_FRESH_MS: u64 = 25_000;
const TP_RADIO_ANSWER_MS: u64 = 15_000;

pub const TP_WSC_MSG_M1: u8 = 0x04;
pub const TP_WSC_MSG_M2: u8 = 0x05;
pub const TP_WSC_MSG_M3: u8 = 0x07;
pub const TP_WSC_MSG_M4: u8 = 0x08;
pub const TP_WSC_MSG_M5: u8 = 0x09;
pub const TP_WSC_MSG_M6: u8 = 0x0A;
pub const TP_WSC_MSG_M7: u8 = 0x0B;
pub const TP_WSC_MSG_M8: u8 = 0x0C;
pub const TP_WSC_MSG_ACK: u8 = 0x0D;
pub const TP_WSC_MSG_NACK: u8 = 0x0E;
pub const TP_WSC_MSG_DONE: u8 = 0x0F;

const TP_WSC_V2_EXT: [u8; 6] = [0x00, 0x37, 0x2A, 0x00, 0x01, 0x20];
const TP_CAPS_BASE: u16 = CAP_UPGRADE | CAP_STEER | CAP_KICK;
// CAP_REBOOT intentionally omitted: TPDS reboot loses agent/bridge state on stock REs.
const TP_CAPS_READY: u16 =
    CAP_LED | CAP_RADIO_OVERRIDE | CAP_UPGRADE | CAP_STEER | CAP_KICK | CAP_PORTS;

/// 26-entry TP-Link hardware MAC OUI table (1:1 parity with `proto_tplink_tpds.c`).
pub const TPLINK_OUI_TABLE: [u32; 26] = [
    0x001D0F, 0x14EBB6, 0x1C3BF3, 0x246968,
    0x30B5C2, 0x3460F9, 0x40ED00, 0x50C7BF,
    0x54AF97, 0x5C628B, 0x5CA6E6, 0x60A4B7,
    0x6C5AB0, 0x74DA88, 0x788CB5, 0x80EA07,
    0x98DAC4, 0x9C4782, 0xA8574E, 0xB09575,
    0xC006C3, 0xC0C9E3, 0xD80D17, 0xE848B8,
    0xEC086B, 0xF4F26D,
];

pub fn is_exact_tplink_oui(oui: u32) -> bool {
    TPLINK_OUI_TABLE.contains(&oui)
}

/// Checks 26-entry TP-Link OUI table plus LAA bit (0x02) and Realtek/QCA VAP nibble fallback.
pub fn is_tplink_mac(mac: &[u8; 6]) -> bool {
    if mac_is_zero(mac) {
        return false;
    }
    let oui = ((mac[0] as u32) << 16) | ((mac[1] as u32) << 8) | (mac[2] as u32);
    if is_exact_tplink_oui(oui) {
        return true;
    }
    if (mac[0] & 0x02) != 0 {
        let base_oui =
            (((mac[0] & !0x02) as u32) << 16) | ((mac[1] as u32) << 8) | (mac[2] as u32);
        if is_exact_tplink_oui(base_oui) {
            return true;
        }
        let rtk_oui = ((((mac[0] & 0xF0) | 0x08) as u32) << 16)
            | ((mac[1] as u32) << 8)
            | (mac[2] as u32);
        if is_exact_tplink_oui(rtk_oui) {
            return true;
        }
    }
    false
}

fn is_same_device_mac(a: &[u8; 6], b: &[u8; 6]) -> bool {
    if a == b {
        return true;
    }
    if a[1..5] != b[1..5] || (a[0] & 0xF0) != (b[0] & 0xF0) {
        return false;
    }
    a[5].abs_diff(b[5]) <= 16
}

#[derive(Debug, Clone, Default)]
struct StaCache {
    used: bool,
    mac: [u8; 6],
    bssid: [u8; 6],
    band: String,
    vap_role: String,
    hostname: String,
    ip: String,
    phy_mode: String,
    signal_dbm: i8,
    tx_mbps: u16,
    rx_mbps: u16,
    from_mapd: bool,
    from_hosts: bool,
    rssi_ms: u64,
    last_seen_ms: u64,
}

#[derive(Debug, Clone)]
pub struct TpPeerCtx {
    pub used: bool,
    pub al_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub pw_ready: bool,
    pub topo_synced: bool,
    pub uplink_confirmed: bool,
    pub pmk_locked: bool,
    pub pmk_idx: u8,
    pub mesh_id: [u8; 8],
    pub anonce: [u8; 32],
    pub snonce: [u8; 32],
    pub ptk: [u8; 20],
    pub ucast_key: [u8; 16],
    pub mcast_key: [u8; 16],
    pub tx_pn: u64,
    pub rx_pn_ucast: u64,
    pub rx_pn_mcast: u64,
    pub rx_pn_ucast_init: bool,
    pub rx_pn_mcast_init: bool,
    pub poll_step: u8,
    pub radio_sent_ms: u64,
    pub led_caps: u8,
    pub wlan_no_bs: bool,
    pub mapd_no_guest: bool,
    pub has_mapd_seen: bool,
    pub topo_sync_sent: bool,
    pub last_seen_ms: u64,
    pub last_54_sent_ms: u64,
    pub pw_ok_ms: u64,
    pub last_poll_ms: u64,
    pub last_bh_ms: u64,
    pub last_disc_ms: u64,
    pub last_kick_ms: u64,
    pub last_mapd_ms: u64,
    sub6a_buf: Vec<u8>,
    layout_max: Vec<u32>,
    sta_cache: Vec<StaCache>,
}

impl Default for TpPeerCtx {
    fn default() -> Self {
        Self {
            used: false,
            al_mac: [0; 6],
            src_mac: [0; 6],
            pw_ready: false,
            topo_synced: false,
            uplink_confirmed: false,
            pmk_locked: false,
            pmk_idx: 0,
            mesh_id: [0; 8],
            anonce: [0; 32],
            snonce: [0; 32],
            ptk: [0; 20],
            ucast_key: [0; 16],
            mcast_key: [0; 16],
            tx_pn: 0,
            rx_pn_ucast: 0,
            rx_pn_mcast: 0,
            rx_pn_ucast_init: false,
            rx_pn_mcast_init: false,
            poll_step: 0,
            radio_sent_ms: 0,
            led_caps: 0,
            wlan_no_bs: false,
            mapd_no_guest: false,
            has_mapd_seen: false,
            topo_sync_sent: false,
            last_seen_ms: 0,
            last_54_sent_ms: 0,
            pw_ok_ms: 0,
            last_poll_ms: 0,
            last_bh_ms: 0,
            last_disc_ms: 0,
            last_kick_ms: 0,
            last_mapd_ms: 0,
            sub6a_buf: Vec::new(),
            layout_max: Vec::new(),
            sta_cache: Vec::new(),
        }
    }
}

#[derive(Clone)]
struct TpWscSess {
    used: bool,
    stage: u8,
    al_mac: [u8; 6],
    src_mac: [u8; 6],
    m1_mac: [u8; 6],
    ruid: Option<[u8; 6]>,
    rf_bands: u8,
    auth_flags: u16,
    n1: [u8; 16],
    n2: [u8; 16],
    auth_key: [u8; 32],
    kw_key: [u8; 16],
    pke: [u8; MODP1536_LEN],
    pkr: [u8; MODP1536_LEN],
    psk1: [u8; 16],
    psk2: [u8; 16],
    r_s1: [u8; 16],
    r_s2: [u8; 16],
    e_hash1: [u8; 32],
    e_hash2: [u8; 32],
    last_msg: Vec<u8>,
    ts_ms: u64,
}

impl Default for TpWscSess {
    fn default() -> Self {
        Self {
            used: false,
            stage: 0,
            al_mac: [0; 6],
            src_mac: [0; 6],
            m1_mac: [0; 6],
            ruid: None,
            rf_bands: 1,
            auth_flags: 0x0021,
            n1: [0; 16],
            n2: [0; 16],
            auth_key: [0; 32],
            kw_key: [0; 16],
            pke: [0; MODP1536_LEN],
            pkr: [0; MODP1536_LEN],
            psk1: [0; 16],
            psk2: [0; 16],
            r_s1: [0; 16],
            r_s2: [0; 16],
            e_hash1: [0; 32],
            e_hash2: [0; 32],
            last_msg: Vec::new(),
            ts_ms: 0,
        }
    }
}

impl TpWscSess {
    fn clear(&mut self) {
        wipe_secret(&mut self.auth_key);
        wipe_secret(&mut self.kw_key);
        wipe_secret(&mut self.psk1);
        wipe_secret(&mut self.psk2);
        wipe_secret(&mut self.r_s1);
        wipe_secret(&mut self.r_s2);
        *self = Self::default();
    }
}

#[derive(Default)]
struct CapSeen {
    mac: [u8; 6],
    seen_ms: u64,
}

pub struct TplinkTpdsEngine {
    peers: Vec<TpPeerCtx>,
    wsc_sessions: Vec<TpWscSess>,
    caps_seen: Vec<CapSeen>,
    keys_ready: bool,
    pub ucast_key: [u8; 16],
    pub mcast_key: [u8; 16],
    pub ucast_pn: u64,
    pub mcast_pn: u64,
    pmk_valid: bool,
    pmk_token: [u8; 32],
    pmk: [u8; 32],
    salt_ready: bool,
    token_salt: [u8; 16],
    fallback_bh_key: String,
    auth_peers_loaded: bool,
    auth_peers: Vec<[u8; 6]>,
    token_seeds: Vec<String>,
    last_bh_ms: u64,
    last_disc_ms: u64,
    mid_seq: u16,
    persist_state: bool,
}

impl Default for TplinkTpdsEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TplinkTpdsEngine {
    pub fn new() -> Self {
        Self {
            peers: Vec::new(),
            wsc_sessions: (0..TP_MAX_WSC_SESS).map(|_| TpWscSess::default()).collect(),
            caps_seen: Vec::new(),
            keys_ready: false,
            ucast_key: [0; 16],
            mcast_key: [0; 16],
            ucast_pn: 0,
            mcast_pn: 0,
            pmk_valid: false,
            pmk_token: [0; 32],
            pmk: [0; 32],
            salt_ready: false,
            token_salt: [0; 16],
            fallback_bh_key: String::new(),
            auth_peers_loaded: false,
            auth_peers: Vec::new(),
            token_seeds: Vec::new(),
            last_bh_ms: 0,
            last_disc_ms: 0,
            mid_seq: 100,
            persist_state: true,
        }
    }

    pub fn set_persist_state(&mut self, enable: bool) {
        self.persist_state = enable;
    }

    pub fn set_test_salt(&mut self, salt: [u8; 16]) {
        self.token_salt = salt;
        self.fallback_bh_key = "0123456789abcdef0123456789abcdef".to_string();
        self.salt_ready = true;
    }

    pub fn set_test_keys(&mut self, ucast: [u8; 16], mcast: [u8; 16], start_pn: u64) {
        self.ucast_key = ucast;
        self.mcast_key = mcast;
        self.ucast_pn = start_pn;
        self.mcast_pn = start_pn;
        self.keys_ready = true;
    }

    pub fn find_peer(&self, al_mac: [u8; 6], src_mac: [u8; 6]) -> Option<&TpPeerCtx> {
        self.peers.iter().find(|p| {
            p.used
                && ((!mac_is_zero(&al_mac) && (p.al_mac == al_mac || p.src_mac == al_mac))
                    || (!mac_is_zero(&src_mac) && (p.src_mac == src_mac || p.al_mac == src_mac)))
        })
    }

    fn find_peer_idx(&self, al_mac: [u8; 6], src_mac: [u8; 6]) -> Option<usize> {
        self.peers.iter().position(|p| {
            p.used
                && ((!mac_is_zero(&al_mac) && (p.al_mac == al_mac || p.src_mac == al_mac))
                    || (!mac_is_zero(&src_mac) && (p.src_mac == src_mac || p.al_mac == src_mac)))
        })
    }

    fn find_or_alloc_peer_idx(&mut self, al_mac: [u8; 6], src_mac: [u8; 6], now_ms: u64) -> usize {
        if let Some(i) = self.find_peer_idx(al_mac, src_mac) {
            if !mac_is_zero(&al_mac) {
                self.peers[i].al_mac = al_mac;
            }
            if !mac_is_zero(&src_mac) {
                self.peers[i].src_mac = src_mac;
            }
            self.peers[i].last_seen_ms = now_ms;
            return i;
        }
        let mut p = TpPeerCtx::default();
        p.used = true;
        p.al_mac = if !mac_is_zero(&al_mac) { al_mac } else { src_mac };
        p.src_mac = if !mac_is_zero(&src_mac) { src_mac } else { al_mac };
        p.last_seen_ms = now_ms;
        if self.peers.len() < MAX_NODES {
            self.peers.push(p);
            self.peers.len() - 1
        } else {
            let oldest = self
                .peers
                .iter()
                .enumerate()
                .min_by_key(|(_, x)| x.last_seen_ms)
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.peers[oldest] = p;
            oldest
        }
    }

    fn drop_peer(&mut self, al_mac: [u8; 6], src_mac: [u8; 6]) {
        self.peers.retain(|p| {
            !(p.al_mac == al_mac
                || p.src_mac == al_mac
                || p.al_mac == src_mac
                || p.src_mac == src_mac)
        });
    }

    fn cap_mark(&mut self, mac: [u8; 6], now_ms: u64) {
        if mac_is_zero(&mac) {
            return;
        }
        if let Some(c) = self.caps_seen.iter_mut().find(|c| c.mac == mac) {
            c.seen_ms = now_ms;
            return;
        }
        if self.caps_seen.len() < MAX_NODES {
            self.caps_seen.push(CapSeen { mac, seen_ms: now_ms });
        } else if let Some(oldest) = self.caps_seen.iter_mut().min_by_key(|c| c.seen_ms) {
            *oldest = CapSeen { mac, seen_ms: now_ms };
        }
    }

    fn cap_known(&self, mac: [u8; 6], now_ms: u64) -> bool {
        if mac_is_zero(&mac) {
            return false;
        }
        self.caps_seen.iter().any(|c| {
            c.mac == mac && (now_ms < c.seen_ms || now_ms - c.seen_ms <= TP_CAP_SEEN_TTL_MS)
        })
    }

    fn cap_forget(&mut self, mac: [u8; 6]) {
        self.caps_seen.retain(|c| c.mac != mac);
    }

    fn ensure_keys(&mut self) {
        if self.keys_ready {
            return;
        }
        rng_bytes(&mut self.ucast_key);
        rng_bytes(&mut self.mcast_key);
        self.ucast_key[0] |= 0x01;
        self.mcast_key[0] |= 0x02;
        let sec = realtime_sec();
        let base_pn = if sec > 1_700_000_000 {
            sec << 20
        } else {
            1u64 << 52
        };
        self.ucast_pn = base_pn;
        self.mcast_pn = base_pn;
        self.keys_ready = true;
    }

    fn ensure_token_salt(&mut self, state_dir: &str) {
        if self.salt_ready {
            return;
        }
        let mut raw = [0u8; 32];
        let mut loaded = false;
        if self.persist_state {
            let path = PathBuf::from(state_dir).join("tpds_secret.bin");
            if let Ok(bytes) = fs::read(&path) {
                if bytes.len() == 32 {
                    raw.copy_from_slice(&bytes);
                    loaded = true;
                }
            }
            if !loaded {
                rng_bytes(&mut raw);
                let _ = fs::create_dir_all(state_dir);
                let tmp = PathBuf::from(state_dir).join("tpds_secret.bin.tmp");
                if fs::write(&tmp, &raw).is_ok() {
                    let _ = fs::rename(&tmp, &path);
                }
            }
        } else {
            rng_bytes(&mut raw);
        }
        self.token_salt.copy_from_slice(&raw[..16]);
        let mut hex = String::with_capacity(32);
        for &b in &raw[16..32] {
            hex.push_str(&format!("{b:02x}"));
        }
        self.fallback_bh_key = hex;
        wipe_secret(&mut raw);
        self.salt_ready = true;
    }

    fn load_auth_peers(&mut self, state_dir: &str) {
        if self.auth_peers_loaded {
            return;
        }
        self.auth_peers_loaded = true;
        if !self.persist_state {
            return;
        }
        let path = PathBuf::from(state_dir).join("tpds_peers.list");
        if let Ok(content) = fs::read_to_string(path) {
            for line in content.lines() {
                if let Some(m) = parse_mac(line) {
                    if !mac_is_zero(&m) && (m[0] & 1) == 0 && !self.auth_peers.contains(&m) {
                        self.auth_peers.push(m);
                    }
                }
            }
        }
    }

    fn save_auth_peers(&self, state_dir: &str) {
        if !self.persist_state {
            return;
        }
        let _ = fs::create_dir_all(state_dir);
        let path = PathBuf::from(state_dir).join("tpds_peers.list");
        let tmp = PathBuf::from(state_dir).join("tpds_peers.list.tmp");
        let mut body = String::new();
        for m in &self.auth_peers {
            body.push_str(&format!(
                "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}\n",
                m[0], m[1], m[2], m[3], m[4], m[5]
            ));
        }
        if fs::write(&tmp, body).is_ok() {
            let _ = fs::rename(&tmp, &path);
        }
    }

    fn is_auth_peer(&mut self, state_dir: &str, mac: [u8; 6]) -> bool {
        if mac_is_zero(&mac) {
            return false;
        }
        self.load_auth_peers(state_dir);
        self.auth_peers.contains(&mac)
    }

    fn record_auth_peer(&mut self, state_dir: &str, mac: [u8; 6]) {
        if mac_is_zero(&mac) || (mac[0] & 1) != 0 {
            return;
        }
        self.load_auth_peers(state_dir);
        if !self.auth_peers.contains(&mac) && self.auth_peers.len() < MAX_NODES {
            self.auth_peers.push(mac);
            self.save_auth_peers(state_dir);
        }
    }

    fn forget_auth_peer(&mut self, state_dir: &str, mac: [u8; 6]) {
        self.load_auth_peers(state_dir);
        let before = self.auth_peers.len();
        self.auth_peers.retain(|&m| m != mac);
        if self.auth_peers.len() != before {
            self.save_auth_peers(state_dir);
        }
    }

    /// Controller identity token = SHA256("ZWRT-TP-TOKEN!" || local_al_mac || token_salt || ssid).
    pub fn build_identity_token(&mut self, cfg: &HostConfig, ssid_opt: Option<&str>) -> [u8; 32] {
        self.ensure_token_salt(&cfg.state_dir);
        let ssid = ssid_opt
            .filter(|s| !s.is_empty())
            .or_else(|| (!cfg.ssid.is_empty()).then_some(cfg.ssid.as_str()))
            .unwrap_or("ZWRT");
        let slen = ssid.len().min(32);
        let mut seed = Vec::with_capacity(36 + slen);
        seed.extend_from_slice(b"ZWRT-TP-TOKEN!");
        seed.extend_from_slice(&cfg.local_al_mac);
        seed.extend_from_slice(&self.token_salt);
        seed.extend_from_slice(&ssid.as_bytes()[..slen]);
        let tok = sha256(&seed);
        wipe_secret(&mut seed);
        tok
    }

    fn pick_token_seed(&mut self, cfg: &HostConfig, idx: u8) -> String {
        self.token_seeds.clear();
        if !cfg.ssid.is_empty() {
            self.token_seeds.push(cfg.ssid.clone());
        }
        if !cfg.ssid_5g.is_empty() && !self.token_seeds.contains(&cfg.ssid_5g) {
            self.token_seeds.push(cfg.ssid_5g.clone());
        }
        if !self.token_seeds.iter().any(|s| s == "ZWRT") {
            self.token_seeds.push("ZWRT".to_string());
        }
        self.token_seeds[(idx as usize) % self.token_seeds.len()].clone()
    }

    /// IEEE 802.11i-style PRF-SHA1 with UTF-32LE `"Pairwise key expansion"` (88B).
    pub fn derive_ptk(
        pmk: &[u8; 32],
        peer_nonce: &[u8; 32],
        peer_mac: &[u8; 6],
        local_nonce: &[u8; 32],
        local_mac: &[u8; 6],
    ) -> [u8; 20] {
        const LBL: &[u8] = b"Pairwise key expansion";
        let mut buf = [0u8; 88 + 1 + 76 + 1];
        for (i, &c) in LBL.iter().enumerate() {
            buf[i * 4] = c;
        }
        let mut off = 88;
        buf[off] = 0;
        off += 1;
        if local_mac < peer_mac {
            buf[off..off + 6].copy_from_slice(local_mac);
            buf[off + 6..off + 12].copy_from_slice(peer_mac);
        } else {
            buf[off..off + 6].copy_from_slice(peer_mac);
            buf[off + 6..off + 12].copy_from_slice(local_mac);
        }
        off += 12;
        if local_nonce < peer_nonce {
            buf[off..off + 32].copy_from_slice(local_nonce);
            buf[off + 32..off + 64].copy_from_slice(peer_nonce);
        } else {
            buf[off..off + 32].copy_from_slice(peer_nonce);
            buf[off + 32..off + 64].copy_from_slice(local_nonce);
        }
        off += 64;
        buf[off] = 0;
        off += 1;
        let out = hmac_sha1(pmk, &buf[..off]);
        wipe_secret(&mut buf);
        out
    }

    pub fn build_ctrl_mesh_id(local_al_mac: &[u8; 6]) -> [u8; 9] {
        let mut out = [0u8; 9];
        out[0] = 0x01;
        let s = format!("ZWRT{:02X}{:02X}", local_al_mac[4], local_al_mac[5]);
        out[1..9].copy_from_slice(&s.as_bytes()[..8]);
        out
    }

    fn tlv_put(buf: &mut Vec<u8>, t: u8, val: &[u8]) {
        buf.push(t);
        buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
        buf.extend_from_slice(val);
    }

    pub fn tlv_put_vendor_sub(buf: &mut Vec<u8>, sub: u8, val: &[u8]) {
        let tlv_len = (6 + val.len()) as u16;
        buf.push(TLV_VENDOR_SPECIFIC);
        buf.extend_from_slice(&tlv_len.to_be_bytes());
        buf.extend_from_slice(&TPDS_OUI);
        buf.push(sub);
        buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
        buf.extend_from_slice(val);
    }

    fn sub_tlv_put(buf: &mut Vec<u8>, stype: u8, val: &[u8]) {
        buf.push(stype);
        buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
        buf.extend_from_slice(val);
    }

    fn tlv_put_common_tail(local_al_mac: &[u8; 6], buf: &mut Vec<u8>) {
        let mid_buf = Self::build_ctrl_mesh_id(local_al_mac);
        Self::tlv_put_vendor_sub(buf, 0x01, &mid_buf);
        Self::tlv_put_vendor_sub(buf, 0xA8, &[0x01]);
        Self::tlv_put_vendor_sub(buf, 0x68, local_al_mac);
    }

    fn sub68_is_self(val: &[u8], al_mac: [u8; 6], src_mac: [u8; 6]) -> bool {
        if val.len() < 12 || val[..3] != TPDS_OUI || val[3] != 0x68 {
            return false;
        }
        let sl = u16::from_be_bytes([val[4], val[5]]) as usize;
        if sl < 6 {
            return false;
        }
        &val[6..12] == al_mac.as_slice() || &val[6..12] == src_mac.as_slice()
    }

    /// Build AES-128-CCM encrypted CMDU TLV envelope (`sub=0x59` 37B AAD + `sub=0x58` `PN||0x00||CT||Tag16`).
    pub fn build_encrypted_envelope(
        &mut self,
        local_al_mac: [u8; 6],
        dst_mac: [u8; 6],
        mtype: u16,
        mid: u16,
        is_mcast: bool,
        inner_tp_sub: u8,
        inner_tlvs: &[u8],
    ) -> Result<(Vec<u8>, u64), VendorError> {
        self.ensure_keys();
        let mut pt = Vec::with_capacity(inner_tlvs.len() + 3);
        pt.extend_from_slice(inner_tlvs);
        pt.extend_from_slice(&[0x00, 0x00, 0x00]); // EOM TLV inside ciphertext

        let pn = if is_mcast {
            self.mcast_pn += 1;
            self.mcast_pn
        } else {
            self.ucast_pn += 1;
            self.ucast_pn
        };
        let pn_le = pn.to_le_bytes();
        let key = if is_mcast { self.mcast_key } else { self.ucast_key };

        let ct_tag_len = pt.len() + 16;
        let sub58_val_len = 9 + ct_tag_len;
        let sub58_tlv_total = (3 + 6 + sub58_val_len) as u16;

        let mut aad = Vec::with_capacity(37);
        aad.extend_from_slice(&dst_mac);
        aad.extend_from_slice(&local_al_mac);
        aad.extend_from_slice(&ETH_P_1905.to_be_bytes());
        aad.push(0x00);
        aad.push(0x00);
        aad.extend_from_slice(&mtype.to_be_bytes());
        aad.extend_from_slice(&mid.to_be_bytes());
        aad.push(0x00); // fid = 0
        aad.push(FLAG_1905_LAST_FRAG);

        let mut sub59_val = [0u8; 6];
        sub59_val[0] = 0x01;
        sub59_val[1..3].copy_from_slice(&37u16.to_be_bytes());
        sub59_val[3..5].copy_from_slice(&sub58_tlv_total.to_be_bytes());
        sub59_val[5] = inner_tp_sub;
        Self::tlv_put_vendor_sub(&mut aad, 0x59, &sub59_val);
        debug_assert_eq!(aad.len(), 37);

        let (ct, tag) = aes128_ccm_encrypt(&key, &pn_le, &aad, &pt, 16)?;

        let mut out_tlvs = Vec::with_capacity(15 + 18 + ct_tag_len);
        out_tlvs.extend_from_slice(&aad[22..37]);

        out_tlvs.push(TLV_VENDOR_SPECIFIC);
        out_tlvs.extend_from_slice(&((6 + 9 + ct_tag_len) as u16).to_be_bytes());
        out_tlvs.extend_from_slice(&TPDS_OUI);
        out_tlvs.push(0x58);
        out_tlvs.extend_from_slice(&((9 + ct_tag_len) as u16).to_be_bytes());
        out_tlvs.extend_from_slice(&pn_le);
        out_tlvs.push(0x00);
        out_tlvs.extend_from_slice(&ct);
        out_tlvs.extend_from_slice(&tag);
        Ok((out_tlvs, pn))
    }

    fn send_encrypted_cmdu(
        &mut self,
        host: &mut dyn VendorHostApi,
        dst_mac: [u8; 6],
        mtype: u16,
        mid: u16,
        is_mcast: bool,
        inner_tp_sub: u8,
        inner_tlvs: &[u8],
    ) -> Result<(), VendorError> {
        let local_al = host.config().local_al_mac;
        let (tlvs, pn) = self.build_encrypted_envelope(
            local_al,
            dst_mac,
            mtype,
            mid,
            is_mcast,
            inner_tp_sub,
            inner_tlvs,
        )?;
        if !is_mcast {
            if let Some(idx) = self.find_peer_idx(dst_mac, dst_mac) {
                self.peers[idx].tx_pn = pn;
            }
        }
        host.send_cmdu(dst_mac, mtype, mid, FLAG_1905_LAST_FRAG, &tlvs)
    }

    pub fn is_sub59_header(tlv_buf: &[u8]) -> bool {
        if tlv_buf.len() < 15 || tlv_buf[0] != TLV_VENDOR_SPECIFIC {
            return false;
        }
        let l59 = u16::from_be_bytes([tlv_buf[1], tlv_buf[2]]) as usize;
        l59 >= 12 && 3 + l59 <= tlv_buf.len() && tlv_buf[3..6] == TPDS_OUI && tlv_buf[6] == 0x59
    }

    #[allow(clippy::too_many_arguments)]
    fn try_decrypt_one_envelope(
        &self,
        local_al_mac: [u8; 6],
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        fid: u8,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Option<(usize, Vec<u8>, u64, bool)> {
        if !self.keys_ready || tlv_buf.len() < 15 + 18 || tlv_buf[0] != TLV_VENDOR_SPECIFIC {
            return None;
        }
        let l59 = u16::from_be_bytes([tlv_buf[1], tlv_buf[2]]) as usize;
        if l59 < 12 || 3 + l59 > tlv_buf.len() || tlv_buf[3..6] != TPDS_OUI || tlv_buf[6] != 0x59 {
            return None;
        }
        let s59_len = u16::from_be_bytes([tlv_buf[7], tlv_buf[8]]) as usize;
        if s59_len < 6 || 6 + s59_len > l59 {
            return None;
        }
        let v59 = &tlv_buf[9..9 + s59_len];
        if v59[0] != 0x01 {
            return None;
        }
        let aad_len = u16::from_be_bytes([v59[1], v59[2]]) as usize;
        if !(22..=160).contains(&aad_len) {
            return None;
        }
        let t58_off = aad_len - 22;
        if t58_off >= tlv_buf.len() || tlv_buf.len() - t58_off < 18 {
            return None;
        }
        let t58 = &tlv_buf[t58_off..];
        if t58[0] != TLV_VENDOR_SPECIFIC {
            return None;
        }
        let l58 = u16::from_be_bytes([t58[1], t58[2]]) as usize;
        if l58 < 6 + 9 + 16 || 3 + l58 > t58.len() || t58[3..6] != TPDS_OUI || t58[6] != 0x58 {
            return None;
        }
        let s58_len = u16::from_be_bytes([t58[7], t58[8]]) as usize;
        if s58_len < 9 + 16 || 6 + s58_len > l58 {
            return None;
        }

        let env_len = t58_off + 3 + l58;
        let pn = &t58[9..17];
        let ct_len = s58_len - 9 - 16;
        let ct = &t58[18..18 + ct_len];
        let tag = &t58[18 + ct_len..18 + ct_len + 16];

        let mut aad = vec![0u8; aad_len];
        aad[6..12].copy_from_slice(&src_mac);
        aad[12..14].copy_from_slice(&ETH_P_1905.to_be_bytes());
        aad[16..18].copy_from_slice(&msg_type.to_be_bytes());
        aad[18..20].copy_from_slice(&mid.to_be_bytes());
        aad[20] = fid;
        if t58_off > 0 {
            aad[22..22 + t58_off].copy_from_slice(&tlv_buf[..t58_off]);
        }

        let dst_cands = [local_al_mac, MCAST_1905_MAC];
        let key_cands = [self.ucast_key, self.mcast_key];
        let mut flag_cands = vec![flags];
        if flags != FLAG_1905_LAST_FRAG {
            flag_cands.push(FLAG_1905_LAST_FRAG);
        }
        if flags != 0x00 {
            flag_cands.push(0x00);
        }

        for (di, dst) in dst_cands.iter().enumerate() {
            aad[..6].copy_from_slice(dst);
            for &fl in &flag_cands {
                aad[21] = fl;
                for ki in 0..2 {
                    let idx = if di == 0 { ki } else { 1 - ki };
                    if let Ok(mut plain) = aes128_ccm_decrypt(&key_cands[idx], pn, &aad, ct, tag) {
                        // Trim at EOM TLV
                        let mut vlen = 0usize;
                        while vlen + 3 <= plain.len() {
                            let t = plain[vlen];
                            let l = u16::from_be_bytes([plain[vlen + 1], plain[vlen + 2]]) as usize;
                            if t == TLV_EOM && l == 0 {
                                break;
                            }
                            if vlen + 3 + l > plain.len() {
                                break;
                            }
                            vlen += 3 + l;
                        }
                        plain.truncate(vlen);
                        let pn_u64 = u64::from_le_bytes(pn.try_into().unwrap());
                        return Some((env_len, plain, pn_u64, idx == 1));
                    }
                }
            }
        }
        None
    }

    /// Decrypt single or multi-fragment consecutive `sub=0x59 + sub=0x58` envelopes.
    pub fn try_decrypt_cmdu(
        &self,
        local_al_mac: [u8; 6],
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Option<(Vec<u8>, u64, bool)> {
        let mut off = 0usize;
        let mut total_plain = Vec::new();
        let mut max_pn = 0u64;
        let mut first_mcast = false;
        let mut fid = 0usize;

        while off < tlv_buf.len() && Self::is_sub59_header(&tlv_buf[off..]) {
            if fid > 255 {
                return None;
            }
            let (cons, seg, seg_pn, seg_mcast) = self.try_decrypt_one_envelope(
                local_al_mac,
                src_mac,
                msg_type,
                mid,
                fid as u8,
                flags,
                &tlv_buf[off..],
            )?;
            if cons == 0 || (fid > 0 && first_mcast != seg_mcast) {
                return None;
            }
            if fid == 0 {
                first_mcast = seg_mcast;
                max_pn = seg_pn;
            } else if seg_pn > max_pn {
                max_pn = seg_pn;
            }
            total_plain.extend_from_slice(&seg);
            off += cons;
            while off + 3 <= tlv_buf.len()
                && tlv_buf[off] == TLV_EOM
                && u16::from_be_bytes([tlv_buf[off + 1], tlv_buf[off + 2]]) == 0
            {
                off += 3;
            }
            fid += 1;
        }
        while off < tlv_buf.len() && tlv_buf[off] == 0 {
            off += 1;
        }
        if fid == 0 || off != tlv_buf.len() {
            return None;
        }
        Some((total_plain, max_pn, first_mcast))
    }

    // ---- Passthrough DS (sub 0x6A), BH Info (0x4C), CAP Discovery (0x0000) ----

    fn send_passthrough_ds(
        &mut self,
        host: &mut dyn VendorHostApi,
        dst_mac: [u8; 6],
        req_id: &str,
        json: &str,
    ) -> Result<(), VendorError> {
        if req_id.is_empty() || req_id.len() > 31 || json.len() + 1 > 1080 {
            return Err(VendorError::Invalid);
        }
        let mut pay = Vec::with_capacity(json.len() + 48);
        Self::sub_tlv_put(&mut pay, 0x02, req_id.as_bytes());
        Self::sub_tlv_put(&mut pay, 0x03, &[0x00]);
        let mut jnul = json.as_bytes().to_vec();
        jnul.push(0x00); // TP-Link jsonObjectFromString expects NUL-terminated JSON
        Self::sub_tlv_put(&mut pay, 0x04, &jnul);
        pay.extend_from_slice(&[0x00, 0x00, 0x00]);

        let mut inner = Vec::with_capacity(pay.len() + 64);
        Self::tlv_put_vendor_sub(&mut inner, 0x6A, &pay);
        Self::tlv_put_common_tail(&host.config().local_al_mac, &mut inner);
        let mid = host.next_mid();
        self.send_encrypted_cmdu(host, dst_mac, CMDU_VENDOR_SPECIFIC, mid, false, 0x6A, &inner)
    }

    fn send_bh_info_inform(&mut self, host: &mut dyn VendorHostApi) {
        let local_al = host.config().local_al_mac;
        let mut bh = [0u8; 102];
        bh[0] = 0x03; // version 3
        bh[4] = 0x01; // is_controller
        bh[7..13].copy_from_slice(&local_al);
        bh[13] = 0xE8;
        bh[14] = 0x03; // 1000 Mbps LE16
        bh[15..21].copy_from_slice(&local_al);
        bh[21] = 0x03; // wan_status = online + Internet
        let mid_buf = Self::build_ctrl_mesh_id(&local_al);
        bh[23..31].copy_from_slice(&mid_buf[1..9]);
        let mut nsta = 0usize;
        for p in &self.peers {
            if p.used && p.uplink_confirmed && nsta < 8 {
                bh[54 + nsta * 6..54 + nsta * 6 + 6].copy_from_slice(&p.al_mac);
                nsta += 1;
            }
        }
        bh[53] = nsta as u8;
        let mut inner = Vec::with_capacity(160);
        Self::tlv_put_vendor_sub(&mut inner, 0x4C, &bh);
        Self::tlv_put_common_tail(&local_al, &mut inner);
        let mid = host.next_mid();
        let _ = self.send_encrypted_cmdu(
            host,
            MCAST_1905_MAC,
            CMDU_VENDOR_SPECIFIC,
            mid,
            true,
            0x4C,
            &inner,
        );
    }

    fn send_cap_discovery(&self, host: &mut dyn VendorHostApi) {
        let local_al = host.config().local_al_mac;
        let mid_buf = Self::build_ctrl_mesh_id(&local_al);
        let mut tlvs = Vec::with_capacity(160);
        Self::tlv_put(&mut tlvs, TLV_AL_MAC, &local_al);
        Self::tlv_put(&mut tlvs, TLV_MAC_ADDR, &local_al);
        Self::tlv_put_vendor_sub(&mut tlvs, 0x92, &[0x01]);
        Self::tlv_put_vendor_sub(&mut tlvs, 0x01, &mid_buf);
        Self::tlv_put(&mut tlvs, TLV_SUPPORTED_SERVICE, &[0x01, 0x00]);
        Self::tlv_put_vendor_sub(&mut tlvs, 0x02, &[0x00, 0x00, 0x06]);
        Self::tlv_put_vendor_sub(&mut tlvs, 0xA8, &[0x01]);
        Self::tlv_put_vendor_sub(&mut tlvs, 0xA7, &[0x00, 0x00, 0x00, 0x22]);
        Self::tlv_put_vendor_sub(&mut tlvs, 0x68, &local_al);
        let mid = host.next_mid();
        let _ = host.send_cmdu(
            MCAST_1905_MAC,
            CMDU_TOPO_DISCOVERY,
            mid,
            FLAG_1905_LAST_FRAG,
            &tlvs,
        );
    }

    fn sync_cap_to_re_topo_db(
        &mut self,
        host: &mut dyn VendorHostApi,
        dst_mac: [u8; 6],
        do_set: bool,
    ) {
        let m = host.config().local_al_mac;
        let mac_key = format!("{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}", m[0], m[1], m[2], m[3], m[4], m[5]);
        if !do_set {
            let j = format!(
                "{{\"method\":\"add\",\"mapd\":{{\"table\":\"topology_db\",\"name\":\"{mac_key}\",\"para\":{{\"mac\":\"{mac_key}\",\"name\":\"ZWRT\",\"model\":\"ZWRT\"}}}}}}"
            );
            let _ = self.send_passthrough_ds(host, dst_mac, "1", &j);
        } else {
            let j = format!(
                "{{\"method\":\"set\",\"mapd\":{{\"{mac_key}\":{{\"mac\":\"{mac_key}\",\"name\":\"ZWRT\",\"model\":\"ZWRT\"}}}}}}"
            );
            let _ = self.send_passthrough_ds(host, dst_mac, "2", &j);
        }
    }

    fn send_wlan_get(&mut self, host: &mut dyn VendorHostApi, src_mac: [u8; 6], no_bs: bool) {
        if no_bs {
            let _ = self.send_passthrough_ds(
                host,
                src_mac,
                "wlan_get_2",
                "{\"method\":\"get\",\"wireless\":{\"name\":[\"wlan_host_2g\",\"wlan_host_5g\"]}}",
            );
        } else {
            let _ = self.send_passthrough_ds(
                host,
                src_mac,
                "wlan_get",
                "{\"method\":\"get\",\"wireless\":{\"name\":[\"wlan_bs\",\"wlan_host_2g\",\"wlan_host_5g\"]}}",
            );
        }
    }

    fn send_mapd_get(&mut self, host: &mut dyn VendorHostApi, src_mac: [u8; 6], no_guest: bool) {
        if no_guest {
            let _ = self.send_passthrough_ds(
                host,
                src_mac,
                "sta_mapd_2",
                "{\"method\":\"get\",\"mapd\":{\"name\":[\"wlan_sta_list_2g\",\"wlan_sta_list_5g\"]}}",
            );
        } else {
            let _ = self.send_passthrough_ds(
                host,
                src_mac,
                "sta_mapd",
                "{\"method\":\"get\",\"mapd\":{\"name\":[\"wlan_sta_list_2g\",\"wlan_sta_list_5g\",\"wlan_sta_list_guest\"]}}",
            );
        }
    }

    pub fn build_wireless_json(
        cfg: &HostConfig,
        for_m8: bool,
        compat_psk: bool,
        bands_only: bool,
    ) -> String {
        let fmt_band = |is_bs: bool, bs_en: bool, is_5g: bool| -> String {
            let mut ssid = if !cfg.ssid.is_empty() { cfg.ssid.as_str() } else { "ZWRT" };
            let mut akm = cfg.akm_mask;
            let mut key = cfg.passphrase.as_str();
            if is_5g && cfg.split_band && !cfg.ssid_5g.is_empty() {
                ssid = cfg.ssid_5g.as_str();
                if !cfg.passphrase_5g.is_empty() {
                    key = cfg.passphrase_5g.as_str();
                }
                if cfg.akm_mask_5g != 0 {
                    akm = cfg.akm_mask_5g;
                }
            }
            if (akm & AKM_OPEN) != 0 {
                key = "";
            }
            let auth = if !compat_psk && (akm & AKM_SAE) != 0 { "3" } else { "0" };
            let essid = json_escape(ssid);
            let ekey = json_escape(key);
            if is_bs {
                let bs = if bs_en { "1" } else { "0" };
                if !key.is_empty() {
                    format!("\"bs_enable\":\"{bs}\",\"wifi_enable\":\"1\",\"ssid\":\"{essid}\",\"ssidbrd\":\"1\",\"encryption\":\"1\",\"key\":\"{ekey}\",\"auth\":\"{auth}\",\"cipher\":\"1\"")
                } else {
                    format!("\"bs_enable\":\"{bs}\",\"wifi_enable\":\"1\",\"ssid\":\"{essid}\",\"ssidbrd\":\"1\",\"encryption\":\"0\",\"key\":\"\"")
                }
            } else if !key.is_empty() {
                format!("\"enable\":\"1\",\"ssid\":\"{essid}\",\"ssidbrd\":\"1\",\"encryption\":\"1\",\"key\":\"{ekey}\",\"auth\":\"{auth}\",\"cipher\":\"1\"")
            } else {
                format!("\"enable\":\"1\",\"ssid\":\"{essid}\",\"ssidbrd\":\"1\",\"encryption\":\"0\",\"key\":\"\"")
            }
        };
        let bs_en = !cfg.split_band;
        let f_2g = fmt_band(false, false, false);
        let f_5g = fmt_band(false, false, true);
        if for_m8 {
            let f_bs = fmt_band(true, bs_en, false);
            format!("{{\"wifi-web\":{{\"wlan_bs\":{{{f_bs}}},\"wlan_host_2g\":{{{f_2g}}},\"wlan_host_5g\":{{{f_5g}}}}}}}")
        } else if bands_only {
            format!("{{\"method\":\"set\",\"wireless\":{{\"wlan_host_2g\":{{{f_2g}}},\"wlan_host_5g\":{{{f_5g}}}}}}}")
        } else {
            let f_bs = fmt_band(true, bs_en, false);
            format!("{{\"method\":\"set\",\"wireless\":{{\"wlan_bs\":{{{f_bs}}},\"wlan_host_2g\":{{{f_2g}}},\"wlan_host_5g\":{{{f_5g}}}}}}}")
        }
    }

    /// Build TP-Link LZMA1-compressed CSM v1 wireless JSON blob used inside WSC M8 `0x1049 V2 sub 0x02`.
    pub fn build_csm_lzma_blob(cfg: &HostConfig) -> Vec<u8> {
        let j = Self::build_wireless_json(cfg, true, false, false);
        let jb = j.as_bytes();
        let mod_payload_len = 34 + jb.len();
        let uncomp_len = 84 + mod_payload_len;
        let mut uncomp = vec![0u8; uncomp_len];
        uncomp[80..82].copy_from_slice(&1u16.to_be_bytes());
        uncomp[82..84].copy_from_slice(&(mod_payload_len as u16).to_be_bytes());
        uncomp[84..92].copy_from_slice(b"wireless");
        uncomp[116..118].copy_from_slice(&(jb.len() as u16).to_be_bytes());
        uncomp[118..118 + jb.len()].copy_from_slice(jb);
        let digest = md5(&uncomp[84..]);
        uncomp[..16].copy_from_slice(&digest);

        let lz = lzma1_compress(&uncomp);
        wipe_secret(&mut uncomp);
        let mut blob = Vec::with_capacity(8 + lz.len());
        blob.extend_from_slice(&(uncomp_len as u32).to_be_bytes());
        blob.extend_from_slice(&(lz.len() as u32).to_be_bytes());
        blob.extend_from_slice(&lz);
        blob
    }

    // ---- WSC 2.0 8-Step Engine (M1..M8 + WSC_Done) ----

    fn wsc_put(out: &mut Vec<u8>, attr: u16, val: &[u8]) {
        out.extend_from_slice(&attr.to_be_bytes());
        out.extend_from_slice(&(val.len() as u16).to_be_bytes());
        out.extend_from_slice(val);
    }

    fn wsc_peek_msg_type(wsc: &[u8]) -> u8 {
        let mut off = 0usize;
        while off + 4 <= wsc.len() {
            let a = u16::from_be_bytes([wsc[off], wsc[off + 1]]);
            let l = u16::from_be_bytes([wsc[off + 2], wsc[off + 3]]) as usize;
            if off + 4 + l > wsc.len() {
                break;
            }
            if a == 0x1022 && l == 1 {
                return wsc[off + 4];
            }
            off += 4 + l;
        }
        0
    }

    fn wsc_secret_hash(
        auth_key: &[u8; 32],
        snonce: &[u8; 16],
        psk: &[u8; 16],
        pke: &[u8; MODP1536_LEN],
        pkr: &[u8; MODP1536_LEN],
    ) -> [u8; 32] {
        hmac_sha256_spans(auth_key, &[snonce, psk, pke, pkr])
    }

    fn wsc_find_sess_idx(&mut self, src_mac: [u8; 6], n2: &[u8; 16], now_ms: u64) -> Option<usize> {
        for (i, s) in self.wsc_sessions.iter_mut().enumerate() {
            if !s.used {
                continue;
            }
            if now_ms > s.ts_ms && now_ms - s.ts_ms > TP_WSC_TIMEOUT_MS {
                s.clear();
                continue;
            }
            if &s.n2 == n2 && (s.src_mac == src_mac || s.al_mac == src_mac) {
                return Some(i);
            }
        }
        None
    }

    fn wsc_alloc_sess_idx(&mut self, src_mac: [u8; 6], al_mac: [u8; 6], now_ms: u64) -> usize {
        for s in &mut self.wsc_sessions {
            if s.used && now_ms > s.ts_ms && now_ms - s.ts_ms > TP_WSC_TIMEOUT_MS {
                s.clear();
            }
        }
        if let Some(i) = self
            .wsc_sessions
            .iter()
            .position(|s| s.used && (s.src_mac == src_mac || s.al_mac == al_mac))
        {
            self.wsc_sessions[i].clear();
            return i;
        }
        if let Some(i) = self.wsc_sessions.iter().position(|s| !s.used) {
            return i;
        }
        let oldest = self
            .wsc_sessions
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| s.ts_ms)
            .map(|(i, _)| i)
            .unwrap_or(0);
        self.wsc_sessions[oldest].clear();
        oldest
    }

    fn wsc_send_reply(
        &self,
        host: &mut dyn VendorHostApi,
        dst_mac: [u8; 6],
        rx_mid: u16,
        opt_ruid: Option<[u8; 6]>,
        wsc_msg: &[u8],
    ) {
        let mut tlvs = Vec::with_capacity(wsc_msg.len() + 96);
        Self::tlv_put_vendor_sub(&mut tlvs, 0x92, &[0x01]);
        if let Some(r) = opt_ruid {
            Self::tlv_put(&mut tlvs, TLV_AP_RADIO_ID, &r);
        }
        Self::tlv_put(&mut tlvs, TLV_WSC, wsc_msg);
        Self::tlv_put_common_tail(&host.config().local_al_mac, &mut tlvs);
        let _ = host.send_cmdu(dst_mac, CMDU_AP_AUTOCFG_WSC, rx_mid, 0, &tlvs);
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_wsc_m1(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        al_mac: [u8; 6],
        opt_ruid: Option<[u8; 6]>,
        rx_mid: u16,
        m1: &[u8],
    ) {
        const DEV_TYPE: [u8; 8] = [0x00, 0x06, 0x00, 0x50, 0xF2, 0x04, 0x00, 0x01];
        const OS_VER: [u8; 4] = [0x80, 0x00, 0x00, 0x01];
        let mut m1_mac = None;
        let mut n1 = None;
        let mut pke = None;
        let mut rf_bands = 0x01u8;
        let mut auth_flags = 0x0021u16;
        let mut off = 0usize;
        while off + 4 <= m1.len() {
            let attr = u16::from_be_bytes([m1[off], m1[off + 1]]);
            let alen = u16::from_be_bytes([m1[off + 2], m1[off + 3]]) as usize;
            if off + 4 + alen > m1.len() {
                return;
            }
            let av = &m1[off + 4..off + 4 + alen];
            match attr {
                0x1020 if alen == 6 => m1_mac = Some(av.try_into().unwrap()),
                0x101A if alen == 16 => n1 = Some(av.try_into().unwrap()),
                0x1032 if alen == MODP1536_LEN => pke = Some(av.try_into().unwrap()),
                0x103C if alen == 1 => rf_bands = av[0],
                0x1004 if alen == 2 => auth_flags = u16::from_be_bytes([av[0], av[1]]),
                _ => {}
            }
            off += 4 + alen;
        }
        let (Some(m1_mac), Some(n1), Some(pke)) = (m1_mac, n1, pke) else {
            return;
        };
        let peer_id = if !mac_is_zero(&al_mac) { al_mac } else { m1_mac };
        let cfg = host.config().clone();
        let unbound = host.is_node_unbound(peer_id);
        if unbound && !cfg.pairing_open {
            self.forget_auth_peer(&cfg.state_dir, peer_id);
            return;
        }
        let existing_ready = host
            .find_node(peer_id)
            .map(|n| n.encrypted_ready)
            .unwrap_or(false);
        let authorized = !unbound
            && (existing_ready
                || self.is_auth_peer(&cfg.state_dir, peer_id)
                || self.is_auth_peer(&cfg.state_dir, m1_mac));
        if !cfg.pairing_open && !authorized {
            return;
        }

        let mut priv_r = [0u8; MODP1536_LEN];
        rng_bytes(&mut priv_r);
        priv_r[0] |= 0x80;
        priv_r[MODP1536_LEN - 1] |= 0x01;
        let Ok(pub_r) = dh1536_pubkey(&priv_r) else {
            wipe_secret(&mut priv_r);
            return;
        };
        let Ok(mut shared) = dh1536_shared(&priv_r, &pke) else {
            wipe_secret(&mut priv_r);
            return;
        };
        wipe_secret(&mut priv_r);

        let mut n2 = [0u8; 16];
        let mut uuid_r = [0u8; 16];
        rng_bytes(&mut n2);
        rng_bytes(&mut uuid_r);
        let (auth_key, kw_key) = wsc_kdf_keys(&shared, &n1, &m1_mac, &n2);
        wipe_secret(&mut shared);

        let mut msg = Vec::with_capacity(512);
        Self::wsc_put(&mut msg, 0x104A, &[0x10]);
        Self::wsc_put(&mut msg, 0x1022, &[TP_WSC_MSG_M2]);
        Self::wsc_put(&mut msg, 0x101A, &n1);
        Self::wsc_put(&mut msg, 0x1039, &n2);
        Self::wsc_put(&mut msg, 0x1048, &uuid_r);
        Self::wsc_put(&mut msg, 0x1032, &pub_r);
        Self::wsc_put(&mut msg, 0x1004, &0x0021u16.to_be_bytes());
        Self::wsc_put(&mut msg, 0x1010, &0x0009u16.to_be_bytes());
        Self::wsc_put(&mut msg, 0x100D, &[0x01]);
        Self::wsc_put(&mut msg, 0x1008, &0x2480u16.to_be_bytes());
        Self::wsc_put(&mut msg, 0x1021, b"ZWRT");
        Self::wsc_put(&mut msg, 0x1023, b"ZXSLC SR1010");
        Self::wsc_put(&mut msg, 0x1024, b"V3.0");
        Self::wsc_put(&mut msg, 0x1042, b"00000000");
        Self::wsc_put(&mut msg, 0x1054, &DEV_TYPE);
        Self::wsc_put(&mut msg, 0x1011, b"ZWRT");
        Self::wsc_put(&mut msg, 0x103C, &[rf_bands]);
        Self::wsc_put(&mut msg, 0x1002, &0x0000u16.to_be_bytes());
        Self::wsc_put(&mut msg, 0x1009, &0x0000u16.to_be_bytes());
        Self::wsc_put(&mut msg, 0x1012, &0x0004u16.to_be_bytes());
        Self::wsc_put(&mut msg, 0x102D, &OS_VER);
        Self::wsc_put(&mut msg, 0x1049, &TP_WSC_V2_EXT);
        let mac_tag = hmac_sha256_spans(&auth_key, &[m1, &msg]);
        Self::wsc_put(&mut msg, 0x1005, &mac_tag[..8]);

        let now_ms = if cfg.now_ms > 0 { cfg.now_ms } else { mono_ms() };
        let si = self.wsc_alloc_sess_idx(src_mac, al_mac, now_ms);
        let s = &mut self.wsc_sessions[si];
        s.used = true;
        s.stage = 2;
        s.ts_ms = now_ms;
        s.al_mac = al_mac;
        s.src_mac = src_mac;
        s.m1_mac = m1_mac;
        s.ruid = opt_ruid;
        s.rf_bands = rf_bands;
        s.auth_flags = auth_flags;
        s.n1 = n1;
        s.n2 = n2;
        s.auth_key = auth_key;
        s.kw_key = kw_key;
        s.pke = pke;
        s.pkr = pub_r;
        let full_psk = hmac_sha256(&auth_key, b"0000");
        s.psk1.copy_from_slice(&full_psk[..16]);
        s.psk2.copy_from_slice(&full_psk[..16]);
        rng_bytes(&mut s.r_s1);
        rng_bytes(&mut s.r_s2);
        s.last_msg = msg.clone();

        self.wsc_send_reply(host, src_mac, rx_mid, opt_ruid, &msg);
    }

    fn handle_wsc_m3(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        rx_mid: u16,
        m3: &[u8],
    ) {
        let mut n2 = None;
        let mut eh1 = None;
        let mut eh2 = None;
        let mut rx_auth = None;
        let mut auth_off = 0usize;
        let mut off = 0usize;
        while off + 4 <= m3.len() {
            let a = u16::from_be_bytes([m3[off], m3[off + 1]]);
            let l = u16::from_be_bytes([m3[off + 2], m3[off + 3]]) as usize;
            if off + 4 + l > m3.len() {
                return;
            }
            let av = &m3[off + 4..off + 4 + l];
            match a {
                0x1039 if l == 16 => n2 = Some(av.try_into().unwrap()),
                0x1014 if l == 32 => eh1 = Some(av.try_into().unwrap()),
                0x1015 if l == 32 => eh2 = Some(av.try_into().unwrap()),
                0x1005 if l == 8 => {
                    auth_off = off;
                    rx_auth = Some(av);
                }
                _ => {}
            }
            off += 4 + l;
        }
        let (Some(n2), Some(eh1), Some(eh2), Some(rx_auth)) = (n2, eh1, eh2, rx_auth) else {
            return;
        };
        let now_ms = host.config().now_ms.max(1);
        let Some(si) = self.wsc_find_sess_idx(src_mac, &n2, now_ms) else {
            return;
        };
        if self.wsc_sessions[si].stage != 2 {
            return;
        }
        let calc = hmac_sha256_spans(
            &self.wsc_sessions[si].auth_key,
            &[&self.wsc_sessions[si].last_msg, &m3[..auth_off]],
        );
        if !consttime_eq(rx_auth, &calc[..8]) {
            return;
        }

        let s = &mut self.wsc_sessions[si];
        s.e_hash1 = eh1;
        s.e_hash2 = eh2;
        let r_hash1 = Self::wsc_secret_hash(&s.auth_key, &s.r_s1, &s.psk1, &s.pke, &s.pkr);
        let r_hash2 = Self::wsc_secret_hash(&s.auth_key, &s.r_s2, &s.psk2, &s.pke, &s.pkr);

        let mut plain = Vec::with_capacity(64);
        Self::wsc_put(&mut plain, 0x103F, &s.r_s1);
        Self::wsc_put(&mut plain, 0x1049, &TP_WSC_V2_EXT);
        let kwa = hmac_sha256(&s.auth_key, &plain);
        Self::wsc_put(&mut plain, 0x101E, &kwa[..8]);

        let mut iv = [0u8; 16];
        rng_bytes(&mut iv);
        let ct = aes128_cbc_seal_padded(&s.kw_key, &iv, &plain);
        wipe_secret(&mut plain);
        let mut enc = Vec::with_capacity(16 + ct.len());
        enc.extend_from_slice(&iv);
        enc.extend_from_slice(&ct);

        let mut msg = Vec::with_capacity(256);
        Self::wsc_put(&mut msg, 0x104A, &[0x10]);
        Self::wsc_put(&mut msg, 0x1022, &[TP_WSC_MSG_M4]);
        Self::wsc_put(&mut msg, 0x101A, &s.n1);
        Self::wsc_put(&mut msg, 0x103D, &r_hash1);
        Self::wsc_put(&mut msg, 0x103E, &r_hash2);
        Self::wsc_put(&mut msg, 0x1018, &enc);
        Self::wsc_put(&mut msg, 0x1049, &TP_WSC_V2_EXT);
        let tag = hmac_sha256_spans(&s.auth_key, &[m3, &msg]);
        Self::wsc_put(&mut msg, 0x1005, &tag[..8]);

        s.stage = 4;
        s.ts_ms = now_ms;
        s.last_msg = msg.clone();
        let ruid = s.ruid;
        self.wsc_send_reply(host, src_mac, rx_mid, ruid, &msg);
    }

    fn handle_wsc_m5(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        rx_mid: u16,
        m5: &[u8],
    ) {
        let mut n2 = None;
        let mut enc_ptr = None;
        let mut rx_auth = None;
        let mut auth_off = 0usize;
        let mut off = 0usize;
        while off + 4 <= m5.len() {
            let a = u16::from_be_bytes([m5[off], m5[off + 1]]);
            let l = u16::from_be_bytes([m5[off + 2], m5[off + 3]]) as usize;
            if off + 4 + l > m5.len() {
                return;
            }
            let av = &m5[off + 4..off + 4 + l];
            match a {
                0x1039 if l == 16 => n2 = Some(av.try_into().unwrap()),
                0x1018 if l >= 32 => enc_ptr = Some(av),
                0x1005 if l == 8 => {
                    auth_off = off;
                    rx_auth = Some(av);
                }
                _ => {}
            }
            off += 4 + l;
        }
        let (Some(n2), Some(enc_ptr), Some(rx_auth)) = (n2, enc_ptr, rx_auth) else {
            return;
        };
        let now_ms = host.config().now_ms.max(1);
        let Some(si) = self.wsc_find_sess_idx(src_mac, &n2, now_ms) else {
            return;
        };
        if self.wsc_sessions[si].stage != 4 {
            return;
        }
        let calc = hmac_sha256_spans(
            &self.wsc_sessions[si].auth_key,
            &[&self.wsc_sessions[si].last_msg, &m5[..auth_off]],
        );
        if !consttime_eq(rx_auth, &calc[..8]) {
            return;
        }
        let iv: [u8; 16] = enc_ptr[..16].try_into().unwrap();
        let Ok(mut dec) = aes128_cbc_open_padded(&self.wsc_sessions[si].kw_key, &iv, &enc_ptr[16..])
        else {
            return;
        };

        let mut es1: Option<[u8; 16]> = None;
        let mut kw_ok = false;
        let mut soff = 0usize;
        while soff + 4 <= dec.len() {
            let sa = u16::from_be_bytes([dec[soff], dec[soff + 1]]);
            let sl = u16::from_be_bytes([dec[soff + 2], dec[soff + 3]]) as usize;
            if soff + 4 + sl > dec.len() {
                break;
            }
            let sv = &dec[soff + 4..soff + 4 + sl];
            if sa == 0x1016 && sl == 16 {
                es1 = Some(sv.try_into().unwrap());
            } else if sa == 0x101E && sl == 8 {
                let k = hmac_sha256(&self.wsc_sessions[si].auth_key, &dec[..soff]);
                kw_ok = consttime_eq(sv, &k[..8]);
            }
            soff += 4 + sl;
        }
        wipe_secret(&mut dec);
        let Some(mut es1) = es1 else { return };
        if !kw_ok {
            wipe_secret(&mut es1);
            return;
        }
        let s = &mut self.wsc_sessions[si];
        let eh1_calc = Self::wsc_secret_hash(&s.auth_key, &es1, &s.psk1, &s.pke, &s.pkr);
        wipe_secret(&mut es1);
        if !consttime_eq(&eh1_calc, &s.e_hash1) {
            return;
        }

        let mut plain = Vec::with_capacity(64);
        Self::wsc_put(&mut plain, 0x1040, &s.r_s2);
        Self::wsc_put(&mut plain, 0x1049, &TP_WSC_V2_EXT);
        let kwa = hmac_sha256(&s.auth_key, &plain);
        Self::wsc_put(&mut plain, 0x101E, &kwa[..8]);

        let mut iv2 = [0u8; 16];
        rng_bytes(&mut iv2);
        let ct = aes128_cbc_seal_padded(&s.kw_key, &iv2, &plain);
        wipe_secret(&mut plain);
        let mut enc = Vec::with_capacity(16 + ct.len());
        enc.extend_from_slice(&iv2);
        enc.extend_from_slice(&ct);

        let mut msg = Vec::with_capacity(200);
        Self::wsc_put(&mut msg, 0x104A, &[0x10]);
        Self::wsc_put(&mut msg, 0x1022, &[TP_WSC_MSG_M6]);
        Self::wsc_put(&mut msg, 0x101A, &s.n1);
        Self::wsc_put(&mut msg, 0x1018, &enc);
        Self::wsc_put(&mut msg, 0x1049, &TP_WSC_V2_EXT);
        let tag = hmac_sha256_spans(&s.auth_key, &[m5, &msg]);
        Self::wsc_put(&mut msg, 0x1005, &tag[..8]);

        s.stage = 6;
        s.ts_ms = now_ms;
        s.last_msg = msg.clone();
        let ruid = s.ruid;
        self.wsc_send_reply(host, src_mac, rx_mid, ruid, &msg);
    }

    fn handle_wsc_m7(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        rx_mid: u16,
        m7: &[u8],
    ) {
        let mut n2 = None;
        let mut enc_ptr = None;
        let mut rx_auth = None;
        let mut auth_off = 0usize;
        let mut off = 0usize;
        while off + 4 <= m7.len() {
            let a = u16::from_be_bytes([m7[off], m7[off + 1]]);
            let l = u16::from_be_bytes([m7[off + 2], m7[off + 3]]) as usize;
            if off + 4 + l > m7.len() {
                return;
            }
            let av = &m7[off + 4..off + 4 + l];
            match a {
                0x1039 if l == 16 => n2 = Some(av.try_into().unwrap()),
                0x1018 if l >= 32 => enc_ptr = Some(av),
                0x1005 if l == 8 => {
                    auth_off = off;
                    rx_auth = Some(av);
                }
                _ => {}
            }
            off += 4 + l;
        }
        let (Some(n2), Some(enc_ptr), Some(rx_auth)) = (n2, enc_ptr, rx_auth) else {
            return;
        };
        let cfg = host.config().clone();
        let now_ms = cfg.now_ms.max(1);
        let Some(si) = self.wsc_find_sess_idx(src_mac, &n2, now_ms) else {
            return;
        };
        if self.wsc_sessions[si].stage != 6 {
            return;
        }
        let calc = hmac_sha256_spans(
            &self.wsc_sessions[si].auth_key,
            &[&self.wsc_sessions[si].last_msg, &m7[..auth_off]],
        );
        if !consttime_eq(rx_auth, &calc[..8]) {
            return;
        }
        let iv: [u8; 16] = enc_ptr[..16].try_into().unwrap();
        let Ok(mut dec) = aes128_cbc_open_padded(&self.wsc_sessions[si].kw_key, &iv, &enc_ptr[16..])
        else {
            return;
        };

        let mut es2: Option<[u8; 16]> = None;
        let mut kw_ok = false;
        let mut soff = 0usize;
        while soff + 4 <= dec.len() {
            let sa = u16::from_be_bytes([dec[soff], dec[soff + 1]]);
            let sl = u16::from_be_bytes([dec[soff + 2], dec[soff + 3]]) as usize;
            if soff + 4 + sl > dec.len() {
                break;
            }
            let sv = &dec[soff + 4..soff + 4 + sl];
            if sa == 0x1017 && sl == 16 {
                es2 = Some(sv.try_into().unwrap());
            } else if sa == 0x101E && sl == 8 {
                let k = hmac_sha256(&self.wsc_sessions[si].auth_key, &dec[..soff]);
                kw_ok = consttime_eq(sv, &k[..8]);
            }
            soff += 4 + sl;
        }
        wipe_secret(&mut dec);
        let Some(mut es2) = es2 else { return };
        if !kw_ok {
            wipe_secret(&mut es2);
            return;
        }
        let eh2_calc = Self::wsc_secret_hash(
            &self.wsc_sessions[si].auth_key,
            &es2,
            &self.wsc_sessions[si].psk2,
            &self.wsc_sessions[si].pke,
            &self.wsc_sessions[si].pkr,
        );
        wipe_secret(&mut es2);
        if !consttime_eq(&eh2_calc, &self.wsc_sessions[si].e_hash2) {
            return;
        }

        self.ensure_token_salt(&cfg.state_dir);
        let tok = self.build_identity_token(&cfg, None);
        let cfg_blob = Self::build_csm_lzma_blob(&cfg);
        let mid_buf = Self::build_ctrl_mesh_id(&cfg.local_al_mac);
        let bh_key = if (cfg.akm_mask & AKM_OPEN) == 0 && cfg.passphrase.len() >= 8 {
            cfg.passphrase.clone()
        } else {
            self.fallback_bh_key.clone()
        };

        // 0x1049 V1 Identity IE: CRC-32(PKr, 192) LE bytes at [9+4, 9+6, 9+8, 9+10]
        let mut tp_v1 = [0u8; 25];
        tp_v1[..9].copy_from_slice(&[0x00, 0x0A, 0xEB, 0x00, 0x00, 0x02, 0x01, 0x01, 0x10]);
        rng_bytes(&mut tp_v1[9..25]);
        let pkr_crc = crc32_ieee(&self.wsc_sessions[si].pkr);
        tp_v1[9 + 4] = (pkr_crc & 0xFF) as u8;
        tp_v1[9 + 6] = ((pkr_crc >> 8) & 0xFF) as u8;
        tp_v1[9 + 8] = ((pkr_crc >> 16) & 0xFF) as u8;
        tp_v1[9 + 10] = ((pkr_crc >> 24) & 0xFF) as u8;

        // 0x1049 V2 sub 0x03 (32B identity_token)
        let mut tp_tok = [0u8; 42];
        tp_tok[..10].copy_from_slice(&[0x00, 0x0A, 0xEB, 0x00, 0x00, 0x02, 0x02, 0x03, 0x00, 0x20]);
        tp_tok[10..42].copy_from_slice(&tok);

        const TP_VER: [u8; 12] = [0x00, 0x0A, 0xEB, 0x00, 0x00, 0x02, 0x02, 0x04, 0x00, 0x02, 0x00, 0x00];

        // 0x1049 V2 sub 0x02 (LZMA1 JSON config)
        let mut tp_cfg = Vec::with_capacity(12 + cfg_blob.len());
        tp_cfg.extend_from_slice(&[0x00, 0x0A, 0xEB, 0x00, 0x00, 0x02, 0x02, 0x02]);
        tp_cfg.extend_from_slice(&((cfg_blob.len() + 2) as u16).to_be_bytes());
        tp_cfg.extend_from_slice(&(cfg_blob.len() as u16).to_be_bytes());
        tp_cfg.extend_from_slice(&cfg_blob);

        let m1_mac = self.wsc_sessions[si].m1_mac;
        let al_mac = self.wsc_sessions[si].al_mac;
        let auth_peer = if !mac_is_zero(&al_mac) { al_mac } else { m1_mac };
        self.record_auth_peer(&cfg.state_dir, auth_peer);

        let mut cred = Vec::with_capacity(1024);
        Self::wsc_put(&mut cred, 0x1026, &[1]);
        Self::wsc_put(&mut cred, 0x1045, &mid_buf[1..9]);
        Self::wsc_put(&mut cred, 0x1003, &0x0020u16.to_be_bytes());
        Self::wsc_put(&mut cred, 0x100F, &0x0008u16.to_be_bytes());
        Self::wsc_put(&mut cred, 0x1027, bh_key.as_bytes());
        Self::wsc_put(&mut cred, 0x1049, &tp_v1);
        Self::wsc_put(&mut cred, 0x1049, &tp_tok);
        Self::wsc_put(&mut cred, 0x1049, &TP_VER);
        Self::wsc_put(&mut cred, 0x1049, &tp_cfg);
        Self::wsc_put(&mut cred, 0x1020, &m1_mac);

        let mut tp_cap = [0u8; 16];
        tp_cap[..10].copy_from_slice(&[0x00, 0x0A, 0xEB, 0x00, 0x00, 0x02, 0x02, 0x06, 0x00, 0x06]);
        tp_cap[10..16].copy_from_slice(&cfg.local_al_mac);

        let mut plain = Vec::with_capacity(cred.len() + 64);
        Self::wsc_put(&mut plain, 0x100E, &cred);
        Self::wsc_put(&mut plain, 0x1049, &tp_cap);
        Self::wsc_put(&mut plain, 0x1049, &TP_WSC_V2_EXT);
        let kwa = hmac_sha256(&self.wsc_sessions[si].auth_key, &plain);
        Self::wsc_put(&mut plain, 0x101E, &kwa[..8]);

        let mut iv2 = [0u8; 16];
        rng_bytes(&mut iv2);
        let ct = aes128_cbc_seal_padded(&self.wsc_sessions[si].kw_key, &iv2, &plain);
        wipe_secret(&mut plain);
        let mut enc = Vec::with_capacity(16 + ct.len());
        enc.extend_from_slice(&iv2);
        enc.extend_from_slice(&ct);

        let s = &mut self.wsc_sessions[si];
        let mut msg = Vec::with_capacity(enc.len() + 96);
        Self::wsc_put(&mut msg, 0x104A, &[0x10]);
        Self::wsc_put(&mut msg, 0x1022, &[TP_WSC_MSG_M8]);
        Self::wsc_put(&mut msg, 0x101A, &s.n1);
        Self::wsc_put(&mut msg, 0x1018, &enc);
        Self::wsc_put(&mut msg, 0x1049, &TP_WSC_V2_EXT);
        let tag = hmac_sha256_spans(&s.auth_key, &[m7, &msg]);
        Self::wsc_put(&mut msg, 0x1005, &tag[..8]);

        s.stage = 8;
        s.ts_ms = now_ms;
        let ruid = s.ruid;
        self.wsc_send_reply(host, src_mac, rx_mid, ruid, &msg);
    }

    fn handle_wsc_done(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        rx_mid: u16,
        msg: &[u8],
    ) {
        let mut n1: Option<[u8; 16]> = None;
        let mut n2: Option<[u8; 16]> = None;
        let mut off = 0usize;
        while off + 4 <= msg.len() {
            let a = u16::from_be_bytes([msg[off], msg[off + 1]]);
            let l = u16::from_be_bytes([msg[off + 2], msg[off + 3]]) as usize;
            if off + 4 + l > msg.len() {
                return;
            }
            let av = &msg[off + 4..off + 4 + l];
            if a == 0x101A && l == 16 {
                n1 = Some(av.try_into().unwrap());
            } else if a == 0x1039 && l == 16 {
                n2 = Some(av.try_into().unwrap());
            }
            off += 4 + l;
        }
        let (Some(n1), Some(n2)) = (n1, n2) else { return };
        let now_ms = host.config().now_ms.max(1);
        let Some(si) = self.wsc_find_sess_idx(src_mac, &n2, now_ms) else {
            return;
        };
        if self.wsc_sessions[si].stage != 8 || self.wsc_sessions[si].n1 != n1 {
            return;
        }
        let mut ack = Vec::with_capacity(64);
        Self::wsc_put(&mut ack, 0x104A, &[0x10]);
        Self::wsc_put(&mut ack, 0x1022, &[TP_WSC_MSG_ACK]);
        Self::wsc_put(&mut ack, 0x101A, &n1);
        Self::wsc_put(&mut ack, 0x1039, &n2);
        Self::wsc_put(&mut ack, 0x1049, &TP_WSC_V2_EXT);
        self.wsc_send_reply(host, src_mac, rx_mid, None, &ack);

        let al_mac = self.wsc_sessions[si].al_mac;
        let idx = self.find_or_alloc_peer_idx(al_mac, src_mac, now_ms);
        self.sync_node_ir(host, idx);
        self.wsc_sessions[si].clear();
    }

    // ---- Pairwise 4-Way Handshake (0x53..0x57) + Uplink Confirm (0x60/0x62) + 0x6A JSON ----

    fn sync_node_ir(&self, host: &mut dyn VendorHostApi, peer_idx: usize) {
        let p = &self.peers[peer_idx];
        let now_ms = host.config().now_ms;
        if let Some(node) = host.find_or_add_node(p.al_mac, "tplink_tpds") {
            node.vendor = "TP-Link".to_string();
            node.proto_id = "tplink_tpds".to_string();
            if node.model.is_empty() {
                node.model = "TPDS-Agent".to_string();
            }
            node.role = NodeRole::Agent;
            if node.backhaul == BackhaulTier::Unknown {
                node.backhaul = BackhaulTier::Wired;
            }
            node.online = true;
            node.last_seen_ms = now_ms;
            node.caps_mask |= TP_CAPS_BASE;
            if p.pw_ready {
                node.encrypted_ready = true;
                node.need_re_pair = false;
                node.caps_mask |= TP_CAPS_READY;
            } else {
                node.encrypted_ready = false;
            }
        }
    }

    fn handle_vendor_sub(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        src_mac: [u8; 6],
        mid: u16,
        sub: u8,
        sv: &[u8],
    ) {
        let cfg = host.config().clone();
        let now_ms = cfg.now_ms;

        match sub {
            0x53 => {
                // Pairwise M1 (RE -> CAP): 0x01 ver=1, 0x02 ANonce(32B)
                let mut ver = 0u8;
                let mut anonce: Option<[u8; 32]> = None;
                let mut p = 0usize;
                while p + 3 <= sv.len() {
                    let st = sv[p];
                    let stl = u16::from_be_bytes([sv[p + 1], sv[p + 2]]) as usize;
                    if st == 0 && stl == 0 {
                        break;
                    }
                    if p + 3 + stl > sv.len() {
                        break;
                    }
                    if st == 0x01 && stl == 1 {
                        ver = sv[p + 3];
                    } else if st == 0x02 && stl == 32 {
                        anonce = Some(sv[p + 3..p + 35].try_into().unwrap());
                    }
                    p += 3 + stl;
                }
                let Some(anonce) = anonce else { return };
                if ver != 0x01 {
                    return;
                }
                let anonce_changed = self.peers[peer_idx].anonce != anonce;
                let prev_ready = self.peers[peer_idx].pw_ready;
                let retry_after_54 = !prev_ready
                    && self.peers[peer_idx].last_54_sent_ms > 0
                    && now_ms >= self.peers[peer_idx].last_54_sent_ms
                    && now_ms - self.peers[peer_idx].last_54_sent_ms <= 30_000;
                self.peers[peer_idx].anonce = anonce;

                if anonce_changed {
                    if prev_ready
                        && !self.peers[peer_idx].topo_synced
                        && self.peers[peer_idx].pw_ok_ms > 0
                        && now_ms >= self.peers[peer_idx].pw_ok_ms
                        && now_ms - self.peers[peer_idx].pw_ok_ms <= 10_000
                        && self.keys_ready
                    {
                        if self.ucast_pn < (1u64 << 60) {
                            self.ucast_pn += 1u64 << 42;
                        }
                        if self.mcast_pn < (1u64 << 60) {
                            self.mcast_pn += 1u64 << 42;
                        }
                    }
                    let peer = &mut self.peers[peer_idx];
                    peer.pw_ready = false;
                    peer.rx_pn_ucast = 0;
                    peer.rx_pn_ucast_init = false;
                    peer.rx_pn_mcast = 0;
                    peer.rx_pn_mcast_init = false;
                    peer.topo_synced = false;
                    peer.topo_sync_sent = false;
                    peer.uplink_confirmed = false;
                    peer.poll_step = 0;
                    peer.sub6a_buf.clear();
                    if retry_after_54 {
                        peer.pmk_locked = false;
                        peer.pmk_idx = peer.pmk_idx.wrapping_add(1);
                    } else if !peer.pmk_locked {
                        peer.pmk_idx = 0;
                    }
                } else if !prev_ready {
                    self.peers[peer_idx].pmk_locked = false;
                    self.peers[peer_idx].pmk_idx = self.peers[peer_idx].pmk_idx.wrapping_add(1);
                }

                if anonce_changed || self.peers[peer_idx].snonce == [0u8; 32] {
                    rng_bytes(&mut self.peers[peer_idx].snonce);
                }

                let pmk_idx = self.peers[peer_idx].pmk_idx;
                let seed_ssid = self.pick_token_seed(&cfg, pmk_idx);
                let mut tok = self.build_identity_token(&cfg, Some(&seed_ssid));
                let mid_buf = Self::build_ctrl_mesh_id(&cfg.local_al_mac);
                self.peers[peer_idx].mesh_id.copy_from_slice(&mid_buf[1..9]);

                if !self.pmk_valid || self.pmk_token != tok {
                    let mesh_id = self.peers[peer_idx].mesh_id;
                    pbkdf2_hmac_sha1(&tok, &mesh_id, 4096, &mut self.pmk);
                    self.pmk_token = tok;
                    self.pmk_valid = true;
                }
                wipe_secret(&mut tok);

                let peer = &mut self.peers[peer_idx];
                peer.ptk = Self::derive_ptk(
                    &self.pmk,
                    &peer.anonce,
                    &peer.al_mac,
                    &peer.snonce,
                    &cfg.local_al_mac,
                );

                // M2 (sub=0x54): 0x01 ver=1 | 0x04 SNonce(32) | 0x05 MIC(16) | 00 00 00
                let mut pay = Vec::with_capacity(64);
                Self::sub_tlv_put(&mut pay, 0x01, &[0x01]);
                Self::sub_tlv_put(&mut pay, 0x04, &peer.snonce);
                let mic = hmac_sha1(&peer.ptk[..16], &pay);
                Self::sub_tlv_put(&mut pay, 0x05, &mic[..16]);
                pay.extend_from_slice(&[0x00, 0x00, 0x00]);

                let mut rtlv = Vec::with_capacity(140);
                Self::tlv_put_vendor_sub(&mut rtlv, 0x54, &pay);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut rtlv);
                let out_mid = host.next_mid();
                if host
                    .send_cmdu(src_mac, CMDU_VENDOR_SPECIFIC, out_mid, FLAG_1905_LAST_FRAG, &rtlv)
                    .is_ok()
                {
                    self.peers[peer_idx].last_54_sent_ms = now_ms;
                }
            }
            0x55 => {
                // Pairwise M3 (RE -> CAP): verify 0x05 MIC, reply 0x56 with wrapped keys
                let mut peer_mic: Option<&[u8]> = None;
                let mut mic_off = 0usize;
                let mut p = 0usize;
                while p + 3 <= sv.len() {
                    let st = sv[p];
                    let stl = u16::from_be_bytes([sv[p + 1], sv[p + 2]]) as usize;
                    if st == 0 && stl == 0 {
                        break;
                    }
                    if p + 3 + stl > sv.len() {
                        break;
                    }
                    if st == 0x05 && stl == 16 {
                        peer_mic = Some(&sv[p + 3..p + 19]);
                        mic_off = p;
                        break;
                    }
                    p += 3 + stl;
                }
                let Some(peer_mic) = peer_mic else { return };
                if mic_off == 0 {
                    return;
                }
                let exp_mic = hmac_sha1(&self.peers[peer_idx].ptk[..16], &sv[..mic_off]);
                if !consttime_eq(&exp_mic[..16], peer_mic) {
                    self.peers[peer_idx].pmk_locked = false;
                    self.peers[peer_idx].pmk_idx = self.peers[peer_idx].pmk_idx.wrapping_add(1);
                    return;
                }
                self.peers[peer_idx].pmk_locked = true;
                self.peers[peer_idx].last_54_sent_ms = 0;

                self.ensure_keys();
                let kek: [u8; 16] = self.peers[peer_idx].ptk[..16].try_into().unwrap();
                let wrap_key = |k16: &[u8; 16]| -> [u8; 48] {
                    let mut out = [0u8; 48];
                    let mut iv = [0u8; 16];
                    rng_bytes(&mut iv);
                    out[..16].copy_from_slice(&iv);
                    let ct = aes128_cbc_seal_padded(&kek, &iv, k16);
                    out[16..48].copy_from_slice(&ct[..32]);
                    out
                };
                let wrap_uc = wrap_key(&self.ucast_key);
                let wrap_mc = wrap_key(&self.mcast_key);
                let mut pn_pair = [0u8; 16];
                pn_pair[..8].copy_from_slice(&self.ucast_pn.to_le_bytes());
                pn_pair[8..16].copy_from_slice(&self.mcast_pn.to_le_bytes());

                let mut pay = Vec::with_capacity(192);
                Self::sub_tlv_put(&mut pay, 0x01, &[0x01]);
                Self::sub_tlv_put(&mut pay, 0x06, &cfg.local_al_mac);
                Self::sub_tlv_put(&mut pay, 0x07, &wrap_uc);
                Self::sub_tlv_put(&mut pay, 0x08, &wrap_mc);
                Self::sub_tlv_put(&mut pay, 0x0B, &pn_pair);
                let mic = hmac_sha1(&kek, &pay);
                Self::sub_tlv_put(&mut pay, 0x05, &mic[..16]);
                pay.extend_from_slice(&[0x00, 0x00, 0x00]);

                let mut rtlv = Vec::with_capacity(260);
                Self::tlv_put_vendor_sub(&mut rtlv, 0x56, &pay);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut rtlv);
                let out_mid = host.next_mid();
                if host
                    .send_cmdu(src_mac, CMDU_VENDOR_SPECIFIC, out_mid, FLAG_1905_LAST_FRAG, &rtlv)
                    .is_ok()
                {
                    let peer = &mut self.peers[peer_idx];
                    peer.ucast_key = self.ucast_key;
                    peer.mcast_key = self.mcast_key;
                    peer.tx_pn = self.ucast_pn;
                    peer.pw_ready = true;
                    peer.pw_ok_ms = now_ms;
                    peer.last_bh_ms = now_ms;
                    self.sync_node_ir(host, peer_idx);
                    self.send_bh_info_inform(host);
                }
            }
            0x57 => {
                // Pairwise M5 complete ACK -> sync CAP MAC into RE /mapd/topology_db
                let peer = &mut self.peers[peer_idx];
                peer.pw_ready = true;
                peer.pw_ok_ms = now_ms;
                peer.last_bh_ms = now_ms;
                peer.topo_sync_sent = true;
                self.sync_node_ir(host, peer_idx);
                self.sync_cap_to_re_topo_db(host, src_mac, false);
            }
            0x60 => {
                // Encrypted LAN Uplink Confirm -> reply encrypted 0x61 echoing exact mid
                let mut inner = Vec::with_capacity(64);
                Self::tlv_put_vendor_sub(&mut inner, 0x61, &cfg.local_al_mac);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut inner);
                if self
                    .send_encrypted_cmdu(host, src_mac, CMDU_VENDOR_SPECIFIC, mid, false, 0x61, &inner)
                    .is_ok()
                {
                    self.peers[peer_idx].pw_ready = true;
                    self.peers[peer_idx].uplink_confirmed = true;
                    self.sync_node_ir(host, peer_idx);
                    self.send_bh_info_inform(host);
                }
            }
            0x62 => {
                // Encrypted LAN Uplink Cancel -> reply encrypted 0x63 echoing exact mid
                let mut inner = Vec::with_capacity(64);
                Self::tlv_put_vendor_sub(&mut inner, 0x63, &[]);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut inner);
                if self
                    .send_encrypted_cmdu(host, src_mac, CMDU_VENDOR_SPECIFIC, mid, false, 0x63, &inner)
                    .is_ok()
                {
                    self.peers[peer_idx].uplink_confirmed = false;
                }
            }
            0x6A => {
                self.handle_sub6a_json(host, peer_idx, src_mac, sv);
            }
            _ => {}
        }
    }

    fn handle_sub6a_json(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        src_mac: [u8; 6],
        sv: &[u8],
    ) {
        let mut rid = String::from("?");
        let mut has_dir = false;
        let mut dir = 0x01u8;
        let mut js_raw: Option<&[u8]> = None;
        let mut p = 0usize;
        while p + 3 <= sv.len() {
            let st = sv[p];
            let stl = u16::from_be_bytes([sv[p + 1], sv[p + 2]]) as usize;
            if st == 0 && stl == 0 {
                break;
            }
            if p + 3 + stl > sv.len() {
                break;
            }
            let val = &sv[p + 3..p + 3 + stl];
            if st == 0x02 && !val.is_empty() {
                rid = String::from_utf8_lossy(val).to_string();
            } else if st == 0x03 && stl == 1 {
                has_dir = true;
                dir = val[0];
            } else if st == 0x04 && !val.is_empty() {
                let end = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                js_raw = Some(&val[..end]);
            }
            p += 3 + stl;
        }
        if (has_dir && dir == 0x00) || js_raw.is_none() {
            return;
        }
        let jstr = String::from_utf8_lossy(js_raw.unwrap()).to_string();
        if jstr.is_empty() {
            return;
        }
        let parsed = parse_json(&jstr).ok();
        let al_mac = self.peers[peer_idx].al_mac;
        let ok_err0 = jstr.contains("\"error_code\":0");

        match rid.as_str() {
            "1" => {
                if jstr.contains("-40203") {
                    self.sync_cap_to_re_topo_db(host, src_mac, true);
                } else if ok_err0 {
                    self.peers[peer_idx].topo_synced = true;
                    self.send_cap_discovery(host);
                    self.send_bh_info_inform(host);
                }
            }
            "2" => {
                self.peers[peer_idx].topo_synced = true;
                self.send_cap_discovery(host);
                self.send_bh_info_inform(host);
            }
            "dev_info" => {
                if let Some(ref root) = parsed {
                    self.parse_dev_info_json(host, peer_idx, al_mac, root);
                }
            }
            "led_get" => {
                if let Some(ref root) = parsed {
                    self.parse_led_json(host, peer_idx, al_mac, root);
                }
            }
            "led_on" | "led_off" => {
                let want_on = rid == "led_on";
                if !ok_err0 {
                    self.peers[peer_idx].led_caps = 1;
                    let fb = format!(
                        "{{\"method\":\"set\",\"led\":{{\"config\":{{\"mesh_led_enable\":{}}}}}}}",
                        if want_on { 1 } else { 0 }
                    );
                    let _ = self.send_passthrough_ds(
                        host,
                        src_mac,
                        if want_on { "led_on_1" } else { "led_off_1" },
                        &fb,
                    );
                } else if let Some(n) = host.find_node_mut(al_mac) {
                    n.light_state = if want_on { 1 } else { 0 };
                }
            }
            "led_on_1" | "led_off_1" => {
                if ok_err0 {
                    if let Some(n) = host.find_node_mut(al_mac) {
                        n.light_state = if rid == "led_on_1" { 1 } else { 0 };
                    }
                }
            }
            "port_get" => {
                if let Some(ref root) = parsed {
                    self.parse_port_json(host, peer_idx, al_mac, root);
                }
            }
            "wlan_get" | "wlan_get_2" => {
                if rid == "wlan_get" && !jstr.contains("wlan_host_2g") && !ok_err0 {
                    self.peers[peer_idx].wlan_no_bs = true;
                    self.send_wlan_get(host, src_mac, true);
                } else if let Some(ref root) = parsed {
                    if let Some(node) = host.find_node_mut(al_mac) {
                        Self::parse_wlan_json(node, root);
                    }
                }
            }
            "wlan_set" | "wlan_set_2" | "wlan_set_c" => {
                if ok_err0 {
                    let no_bs = self.peers[peer_idx].wlan_no_bs;
                    self.send_wlan_get(host, src_mac, no_bs);
                } else if rid == "wlan_set" {
                    let j = Self::build_wireless_json(host.config(), false, true, false);
                    let _ = self.send_passthrough_ds(host, src_mac, "wlan_set_c", &j);
                }
            }
            r if r.starts_with("pwr_") && r.len() == 8 => {
                if ok_err0 {
                    self.radio_answer(host, peer_idx, al_mac, true);
                    let no_bs = self.peers[peer_idx].wlan_no_bs;
                    self.send_wlan_get(host, src_mac, no_bs);
                } else {
                    let bname = if &r[4..6] == "2g" { "wlan_host_2g" } else { "wlan_host_5g" };
                    let lv = match &r[7..8] {
                        "0" => "high",
                        "1" => "middle",
                        _ => "low",
                    };
                    let fb = format!("{{\"method\":\"set\",\"wireless\":{{\"{bname}\":{{\"power\":\"{lv}\"}}}}}}");
                    let _ = self.send_passthrough_ds(host, src_mac, "pwr_s", &fb);
                }
            }
            "pwr_s" | "rcfg_2g" | "rcfg_5g" => {
                self.radio_answer(host, peer_idx, al_mac, ok_err0);
                let no_bs = self.peers[peer_idx].wlan_no_bs;
                self.send_wlan_get(host, src_mac, no_bs);
            }
            "sta_mapd" | "sta_mapd_2" => {
                if rid == "sta_mapd" && !jstr.contains("wlan_sta_list_2g") && !ok_err0 {
                    self.peers[peer_idx].mapd_no_guest = true;
                    self.send_mapd_get(host, src_mac, true);
                } else if let Some(ref root) = parsed {
                    self.parse_mapd_json(host, peer_idx, root);
                }
            }
            "hosts_get" => {
                if let Some(ref root) = parsed {
                    self.parse_hosts_json(host, peer_idx, al_mac, root);
                }
            }
            _ => {}
        }
    }

    fn radio_answer(&mut self, host: &mut dyn VendorHostApi, peer_idx: usize, al_mac: [u8; 6], ok: bool) {
        self.peers[peer_idx].radio_sent_ms = 0;
        if let Some(node) = host.find_node_mut(al_mac) {
            if !ok {
                node.tx_status = "radio_failed".to_string();
            } else if node.tx_status == "radio_failed" {
                node.tx_status.clear();
            }
        }
    }

    fn parse_dev_info_json(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        al_mac: [u8; 6],
        root: &JsonVal,
    ) {
        let info = root
            .get("device_info")
            .and_then(|v| v.get("info"))
            .or_else(|| root.get("data").and_then(|d| d.get("device_info")).and_then(|v| v.get("info")))
            .or_else(|| root.get("info"))
            .unwrap_or(root);
        let first_str = |keys: &[&str]| -> Option<String> {
            keys.iter()
                .find_map(|k| info.get_string_lossy(k))
                .filter(|s| !s.is_empty())
        };
        let mut layout_max = Vec::new();
        let layout_s = first_str(&["etherPortLayout", "ether_port_layout"]);
        if let Some(ref ls) = layout_s {
            for part in ls.split('-').take(MAX_PORTS) {
                let mbps = match part.trim().parse::<i64>().unwrap_or(3) {
                    5 => 10_000,
                    4 => 2_500,
                    3 => 1_000,
                    2 => 100,
                    1 => 10,
                    v if v >= 100 => v as u32,
                    _ => 1_000,
                };
                layout_max.push(mbps);
            }
            self.peers[peer_idx].layout_max = layout_max.clone();
        }
        if let Some(node) = host.find_node_mut(al_mac) {
            if let Some(v) = first_str(&["sw_version", "sw_ver", "firmware_version", "soft_ver", "softVer"]) {
                node.fw_ver = v;
            }
            if let Some(v) = first_str(&["hw_version", "hw_ver", "hardware_version", "hardVer"]) {
                node.hw_ver = v;
            }
            if let Some(v) = first_str(&["device_model", "model_name", "modelName", "device_name", "product_name"]) {
                node.model = v;
            }
            if let Some(v) = first_str(&["ip", "lan_ip"]) {
                if v != "0.0.0.0" && v != "::" {
                    node.mgmt_ip = v;
                }
            }
            if let Some(ls) = layout_s {
                node.eth_layout = ls;
                if node.ports.is_empty() {
                    for (i, &mbps) in layout_max.iter().enumerate() {
                        node.ports.push(PortIr {
                            slot: (i + 1) as u8,
                            ifname: format!("port{}", i + 1),
                            label: if mbps >= 2500 {
                                format!("2.5G-{}", i + 1)
                            } else {
                                format!("LAN{}", i + 1)
                            },
                            role: "lan".to_string(),
                            up: false,
                            is_uplink: false,
                            speed_mbps: 0,
                            max_speed_mbps: mbps,
                            duplex: String::new(),
                        });
                    }
                }
            }
        }
    }

    fn parse_led_json(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        al_mac: [u8; 6],
        root: &JsonVal,
    ) {
        let cfg = root
            .get("led")
            .and_then(|v| v.get("config"))
            .or_else(|| root.get("data").and_then(|d| d.get("led")).and_then(|v| v.get("config")))
            .or_else(|| root.get("config"))
            .unwrap_or(root);
        let mut lcaps = 0u8;
        if cfg.get("mesh_led_enable").is_some() {
            lcaps |= 0x01;
        }
        if cfg.get("sys_led_enable").is_some() {
            lcaps |= 0x02;
        }
        if lcaps != 0 {
            self.peers[peer_idx].led_caps = lcaps;
        }
        let state = cfg
            .get("sys_led_enable")
            .and_then(|v| v.as_bool())
            .or_else(|| cfg.get("mesh_led_enable").and_then(|v| v.as_bool()));
        if let (Some(on), Some(node)) = (state, host.find_node_mut(al_mac)) {
            node.light_state = if on { 1 } else { 0 };
        }
    }

    fn parse_port_json(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        al_mac: [u8; 6],
        root: &JsonVal,
    ) {
        let pm = root
            .get("port_manage")
            .or_else(|| root.get("data").and_then(|d| d.get("port_manage")))
            .unwrap_or(root);
        let phy_arr = if let Some(dinfo) = pm.get("dev_info") {
            if let Some(arr) = dinfo.as_array() {
                if arr.first().and_then(|e| e.get("phy_info")).is_none()
                    && arr.first().map(|e| e.get("status").is_some() || e.get("nego_rate").is_some()).unwrap_or(false)
                {
                    Some(arr)
                } else {
                    arr.iter()
                        .find(|dev| {
                            ["mac", "dev_mac", "al_mac"]
                                .iter()
                                .find_map(|k| dev.get_str(k))
                                .and_then(parse_mac)
                                .map(|m| is_same_device_mac(&m, &al_mac))
                                .unwrap_or(false)
                        })
                        .or_else(|| if arr.len() == 1 { arr.first() } else { None })
                        .and_then(|dev| dev.get("phy_info"))
                        .and_then(|v| v.as_array())
                }
            } else {
                None
            }
        } else {
            pm.get("phy_info").and_then(|v| v.as_array())
        };
        let Some(phy_arr) = phy_arr else { return };
        let layout_max = self.peers[peer_idx].layout_max.clone();
        let mut ports = Vec::new();
        let mut up_cnt = 0usize;
        let mut only_up = None;
        let mut has_explicit_uplink = false;

        let parse_rate = |v: &JsonVal, def: u32| -> u32 {
            let Some(s) = v.as_string_lossy() else { return 0 };
            let st = s.trim();
            if st.is_empty() || st == "0" {
                return 0;
            }
            if let Some(g) = st.strip_suffix('G').or_else(|| st.strip_suffix('g')) {
                return (g.parse::<f64>().unwrap_or(0.0) * 1000.0).round() as u32;
            }
            if let Some(m) = st.strip_suffix('M').or_else(|| st.strip_suffix('m')) {
                return m.parse::<f64>().unwrap_or(0.0).round() as u32;
            }
            match st.parse::<i64>().unwrap_or(0) {
                v if v >= 10 => v as u32,
                5 => 10_000,
                4 => 2_500,
                3 => 1_000,
                2 => 100,
                1 => 10,
                _ => def,
            }
        };

        for (cnt, phy) in phy_arr.iter().take(MAX_PORTS).enumerate() {
            let cap = phy.get("speed").map(|v| parse_rate(v, 0)).unwrap_or(0);
            let max_m = if cap >= 100 {
                cap
            } else {
                layout_max.get(cnt).copied().unwrap_or(1000)
            };
            let is_up = phy
                .get("status")
                .or_else(|| phy.get("link"))
                .and_then(|v| {
                    v.as_bool().or_else(|| {
                        v.as_str().map(|s| s.eq_ignore_ascii_case("up"))
                    })
                })
                .unwrap_or(false);
            let role_s = phy
                .get_string_lossy("role")
                .or_else(|| phy.get_string_lossy("port_role"))
                .unwrap_or_default();
            let role_n = role_s.parse::<i64>().unwrap_or(0);
            let is_up_role = role_s.eq_ignore_ascii_case("wan")
                || role_s.eq_ignore_ascii_case("uplink")
                || (6..=9).contains(&role_n);
            let mut spd = 0u32;
            if is_up {
                spd = phy
                    .get("nego_rate")
                    .or_else(|| phy.get("speed"))
                    .or_else(|| phy.get("rate"))
                    .map(|v| parse_rate(v, max_m))
                    .unwrap_or(max_m);
                if spd == 0 {
                    spd = max_m;
                }
            }
            if is_up_role {
                has_explicit_uplink = true;
            }
            if is_up {
                up_cnt += 1;
                only_up = Some(cnt);
            }
            ports.push(PortIr {
                slot: (cnt + 1) as u8,
                ifname: format!("port{}", cnt + 1),
                label: if max_m >= 2500 {
                    format!("2.5G-{}", cnt + 1)
                } else if is_up_role && cnt == 0 {
                    "WAN/LAN1".to_string()
                } else {
                    format!("LAN{}", cnt + 1)
                },
                role: if is_up_role { "uplink" } else { "lan" }.to_string(),
                up: is_up,
                is_uplink: is_up_role,
                speed_mbps: spd,
                max_speed_mbps: max_m,
                duplex: if is_up { "full" } else { "" }.to_string(),
            });
        }
        if !has_explicit_uplink && up_cnt == 1 {
            if let Some(i) = only_up {
                ports[i].role = "uplink".to_string();
                ports[i].is_uplink = true;
            }
        }
        if !ports.is_empty() {
            if let Some(node) = host.find_node_mut(al_mac) {
                if let Some(up) = ports.iter().find(|p| p.is_uplink && p.up) {
                    node.backhaul_port = up.label.clone();
                    if node.backhaul == BackhaulTier::Wired && up.speed_mbps > 0 {
                        let sp = up.speed_mbps.min(65535) as u16;
                        node.link_tx_mbps = sp;
                        node.link_rx_mbps = sp;
                    }
                }
                node.ports = ports;
            }
        }
    }

    fn parse_wlan_json(node: &mut NodeIr, root: &JsonVal) {
        let wl = root.get("wireless").unwrap_or(root);
        for (band, key) in [(0u8, "wlan_host_2g"), (1u8, "wlan_host_5g")] {
            let Some(obj) = wl.get(key) else { continue };
            let r = if let Some(pos) = node.radios.iter().position(|r| r.band == band) {
                &mut node.radios[pos]
            } else if node.radios.len() < MAX_RADIOS {
                let mut r = RadioIr::default();
                r.band = band;
                r.present = true;
                r.ifname = if band == 0 { "wlan_2g" } else { "wlan_5g" }.to_string();
                node.radios.push(r);
                node.radios.last_mut().unwrap()
            } else {
                continue;
            };
            r.present = true;
            if let Some(ps) = obj.get_string_lossy("power") {
                match ps.to_ascii_lowercase().as_str() {
                    "0" | "high" | "max" => {
                        r.power_level = "high".to_string();
                        r.txpower_label = "High".to_string();
                    }
                    "1" | "middle" | "mid" | "medium" => {
                        r.power_level = "middle".to_string();
                        r.txpower_label = "Medium".to_string();
                    }
                    "2" | "low" | "min" => {
                        r.power_level = "low".to_string();
                        r.txpower_label = "Low".to_string();
                    }
                    _ => {}
                }
            }
            if let Some(ch_s) = obj.get_string_lossy("channel") {
                let ch = if ch_s.eq_ignore_ascii_case("auto") {
                    Some(0u8)
                } else {
                    ch_s.parse::<u8>().ok()
                };
                if let Some(c) = ch {
                    r.cfg_known = true;
                    r.cfg_channel = c;
                    if (r.valid & RV_CHANNEL) == 0 {
                        r.channel = c;
                    }
                }
            }
            if let Some(bw) = obj
                .get_string_lossy("bandwidth")
                .or_else(|| obj.get_string_lossy("htmode"))
            {
                let (mhz, htm) = match bw.to_ascii_uppercase().as_str() {
                    "1" | "20" | "HT20" | "VHT20" | "HE20" => (20, "HE20".to_string()),
                    "2" | "40" | "HT40" | "VHT40" | "HE40" => (40, "HE40".to_string()),
                    "3" | "80" | "VHT80" | "HE80" => (80, "HE80".to_string()),
                    "4" | "5" | "160" | "VHT160" | "HE160" => (160, "HE160".to_string()),
                    "0" | "AUTO" => (0, "auto".to_string()),
                    _ => (0, bw.clone()),
                };
                r.bw_mhz = mhz;
                r.htmode = htm.clone();
                r.cfg_known = true;
                r.cfg_htmode = htm;
            }
            if let Some(en) = obj.get("enable").and_then(|v| v.as_bool()) {
                r.disabled = !en;
            } else if let Some(dis) = obj.get("disabled").and_then(|v| v.as_bool()) {
                r.disabled = dis;
            }
            if let Some(ssid) = obj.get_str("ssid").filter(|s| !s.is_empty()) {
                r.ssid = ssid.to_string();
            }
        }
    }

    fn sta_cache_mut(peer: &mut TpPeerCtx, mac: [u8; 6], create: bool) -> Option<&mut StaCache> {
        if mac_is_zero(&mac) {
            return None;
        }
        if let Some(pos) = peer.sta_cache.iter().position(|s| s.used && s.mac == mac) {
            return Some(&mut peer.sta_cache[pos]);
        }
        if !create {
            return None;
        }
        let mut sc = StaCache::default();
        sc.used = true;
        sc.mac = mac;
        if peer.sta_cache.len() < TP_MAX_STA_CACHE {
            peer.sta_cache.push(sc);
            peer.sta_cache.last_mut()
        } else {
            let oldest = peer
                .sta_cache
                .iter()
                .enumerate()
                .min_by_key(|(_, s)| s.last_seen_ms)
                .map(|(i, _)| i)
                .unwrap_or(0);
            peer.sta_cache[oldest] = sc;
            Some(&mut peer.sta_cache[oldest])
        }
    }

    fn report_sta(host: &mut dyn VendorHostApi, al_mac: [u8; 6], sc: &StaCache, src_bit: u8) {
        let cli = ClientIr {
            mac: sc.mac,
            bssid: sc.bssid,
            ip: sc.ip.clone(),
            hostname: sc.hostname.clone(),
            conn_type: "wifi".to_string(),
            band: if sc.band.is_empty() { "5G".into() } else { sc.band.clone() },
            vap_role: if sc.vap_role.is_empty() { "main".into() } else { sc.vap_role.clone() },
            port_label: String::new(),
            phy_mode: sc.phy_mode.clone(),
            signal_dbm: sc.signal_dbm,
            tx_mbps: sc.tx_mbps,
            rx_mbps: sc.rx_mbps,
            online_sec: 0,
            source_bit: src_bit,
            ..Default::default()
        };
        host.report_client(al_mac, &cli);
    }

    fn parse_json_rssi(obj: &JsonVal) -> i8 {
        for k in ["rssi", "sta_rssi", "rssi_dbm"] {
            if let Some(rv) = obj.get_i64(k) {
                if (-105..0).contains(&rv) {
                    return rv as i8;
                }
                if (15..=105).contains(&rv) {
                    return -(rv as i8);
                }
            }
        }
        if let Some(rv) = obj.get_i64("signal") {
            if (-105..0).contains(&rv) {
                return rv as i8;
            }
        }
        0
    }

    fn parse_mapd_json(&mut self, host: &mut dyn VendorHostApi, peer_idx: usize, root: &JsonVal) {
        const LISTS: &[(&str, &str, &str)] = &[
            ("wlan_sta_list_2g", "2.4G", "main"),
            ("wlan_sta_list_5g", "5G", "main"),
            ("wlan_sta_list_5g2", "5G", "main"),
            ("wlan_sta_list_guest", "2.4G", "guest"),
            ("wlan_sta_list_guest_5g", "5G", "guest"),
        ];
        let md = root.get("mapd").unwrap_or(root);
        if !LISTS.iter().any(|(k, _, _)| md.get(k).is_some()) {
            return;
        }
        let now_ms = host.config().now_ms;
        let al_mac = self.peers[peer_idx].al_mac;
        for sc in &mut self.peers[peer_idx].sta_cache {
            sc.from_mapd = false;
        }
        let mut reported = 0usize;
        let mut to_report = Vec::new();
        for &(key, band, vrole) in LISTS {
            let Some(lst) = md.get(key) else { continue };
            let mut entries = Vec::new();
            if let Some(arr) = lst.as_array() {
                for el in arr {
                    if el.get("mac").is_some() || el.get("sta_mac").is_some() || el.get("addr").is_some() {
                        entries.push(el);
                    } else if let Some(obj) = el.as_obj() {
                        for (_, sub) in obj {
                            entries.push(sub);
                        }
                    }
                }
            } else if let Some(obj) = lst.as_obj() {
                for (_, sub) in obj {
                    entries.push(sub);
                }
            }
            for e in entries {
                let Some(cmac) = ["mac", "sta_mac", "addr"]
                    .iter()
                    .find_map(|k| e.get_str(k))
                    .and_then(parse_mac)
                else {
                    continue;
                };
                if let Some(sc) = Self::sta_cache_mut(&mut self.peers[peer_idx], cmac, true) {
                    sc.from_mapd = true;
                    sc.last_seen_ms = now_ms;
                    sc.band = band.to_string();
                    sc.vap_role = vrole.to_string();
                    let rssi = Self::parse_json_rssi(e);
                    if rssi < 0 {
                        sc.signal_dbm = rssi;
                        sc.rssi_ms = now_ms;
                    }
                    if let Some(v) = ["tx_rate", "tx_mbps", "down_rate"].iter().find_map(|k| e.get_i64(k)) {
                        if v > 0 {
                            sc.tx_mbps = v.min(65535) as u16;
                        }
                    }
                    if let Some(v) = ["rx_rate", "rx_mbps", "up_rate"].iter().find_map(|k| e.get_i64(k)) {
                        if v > 0 {
                            sc.rx_mbps = v.min(65535) as u16;
                        }
                    }
                    if let Some(hn) = ["hostname", "name"].iter().find_map(|k| e.get_str(k)) {
                        sc.hostname = hn.to_string();
                    }
                    to_report.push(sc.clone());
                    reported += 1;
                }
            }
        }
        for sc in &to_report {
            Self::report_sta(host, al_mac, sc, CLI_SRC_OEM_WIFI);
        }
        if reported > 0 {
            self.peers[peer_idx].has_mapd_seen = true;
            self.peers[peer_idx].last_mapd_ms = now_ms;
        }
        if self.peers[peer_idx].has_mapd_seen {
            let cutoff = now_ms.saturating_sub(45_000);
            host.prune_node_clients(al_mac, CLI_SRC_OEM_WIFI, cutoff);
        }
    }

    fn parse_hosts_json(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        al_mac: [u8; 6],
        root: &JsonVal,
    ) {
        let hi = root
            .get("hosts_info")
            .and_then(|v| v.get("host_info"))
            .or_else(|| root.get("host_info"))
            .unwrap_or(root);
        let allow_wired = host
            .find_node(al_mac)
            .map(|n| n.ports.is_empty() || n.ports.iter().any(|p| !p.is_uplink && p.up))
            .unwrap_or(true);
        let now_ms = host.config().now_ms;

        fn push_container<'a>(raw_entries: &mut Vec<&'a JsonVal>, ev: &'a JsonVal) {
            if ev.get("mac").is_some() || ev.get("host_mac").is_some() {
                raw_entries.push(ev);
            } else if let Some(obj) = ev.as_obj() {
                for (_, sub) in obj {
                    if sub.get("mac").is_some() || sub.get("host_mac").is_some() {
                        raw_entries.push(sub);
                    }
                }
            }
        }
        let mut raw_entries: Vec<&JsonVal> = Vec::new();
        if let Some(arr) = hi.as_array() {
            for ev in arr {
                push_container(&mut raw_entries, ev);
            }
        } else if let Some(obj) = hi.as_obj() {
            for (_, ev) in obj {
                push_container(&mut raw_entries, ev);
            }
        }

        let mut wired_reports = Vec::new();
        let mut wifi_reports = Vec::new();
        for h in raw_entries {
            let Some(cmac) = ["mac", "host_mac"].iter().find_map(|k| h.get_str(k)).and_then(parse_mac)
            else {
                continue;
            };
            if h.get_string_lossy("is_mesh").as_deref() == Some("1") {
                continue;
            }
            let hstr = ["hostname", "name"]
                .iter()
                .find_map(|k| h.get_str(k))
                .unwrap_or("")
                .to_string();
            let ipstr = ["ip", "ipaddr"]
                .iter()
                .find_map(|k| h.get_str(k))
                .filter(|&s| s != "0.0.0.0" && s != "::")
                .unwrap_or("")
                .to_string();

            let mut was_mapd = false;
            if let Some(sc) = Self::sta_cache_mut(&mut self.peers[peer_idx], cmac, false) {
                if !hstr.is_empty() {
                    sc.hostname = hstr.clone();
                }
                if !ipstr.is_empty() {
                    sc.ip = ipstr.clone();
                }
                was_mapd = sc.from_mapd;
            }

            if let Some(pm) = ["parent_mac", "cap_mac", "device_mac"]
                .iter()
                .find_map(|k| h.get_str(k))
                .and_then(parse_mac)
            {
                if !is_same_device_mac(&pm, &al_mac) {
                    continue;
                }
            }
            let wt = ["type", "wire_type", "conn_type"]
                .iter()
                .find_map(|k| h.get_string_lossy(k))
                .unwrap_or_default();
            let wm = h.get_string_lossy("wifi_mode").unwrap_or_default();
            let is_wired = (wt == "0"
                || wt.eq_ignore_ascii_case("wired")
                || wt.eq_ignore_ascii_case("ether")
                || (wt.is_empty() && wm.is_empty()))
                && !was_mapd;
            let is_wifi = wt == "1"
                || wt.eq_ignore_ascii_case("wireless")
                || wt.eq_ignore_ascii_case("wifi");

            if is_wired && allow_wired {
                wired_reports.push(ClientIr {
                    mac: cmac,
                    bssid: [0; 6],
                    ip: ipstr,
                    hostname: hstr,
                    conn_type: "wired".to_string(),
                    band: "LAN".to_string(),
                    vap_role: "lan".to_string(),
                    port_label: "LAN".to_string(),
                    phy_mode: "eth".to_string(),
                    signal_dbm: 0,
                    tx_mbps: 0,
                    rx_mbps: 0,
                    online_sec: 0,
                    source_bit: CLI_SRC_OEM_WIRED,
                    ..Default::default()
                });
            } else if is_wifi {
                if let Some(sc) = Self::sta_cache_mut(&mut self.peers[peer_idx], cmac, true) {
                    sc.from_hosts = true;
                    sc.last_seen_ms = now_ms;
                    if wm == "0" {
                        sc.band = "2.4G".to_string();
                    } else if wm == "1" || wm == "2" {
                        sc.band = "5G".to_string();
                    }
                    if sc.vap_role.is_empty() {
                        sc.vap_role = "main".to_string();
                    }
                    if !hstr.is_empty() {
                        sc.hostname = hstr;
                    }
                    if !ipstr.is_empty() {
                        sc.ip = ipstr;
                    }
                    let rssi = Self::parse_json_rssi(h);
                    if rssi < 0
                        && (sc.rssi_ms == 0
                            || now_ms < sc.rssi_ms
                            || now_ms - sc.rssi_ms > TP_RSSI_FRESH_MS)
                    {
                        sc.signal_dbm = rssi;
                    }
                    if let Some(phy) = h.get_string_lossy("phy_mode") {
                        sc.phy_mode = match phy.as_str() {
                            "7" => "11be".to_string(),
                            "6" => "11ax".to_string(),
                            "5" => "11ac".to_string(),
                            "4" => "11n".to_string(),
                            _ => phy,
                        };
                    }
                    wifi_reports.push(sc.clone());
                }
            }
        }
        for c in &wired_reports {
            host.report_client(al_mac, c);
        }
        for sc in &wifi_reports {
            Self::report_sta(host, al_mac, sc, CLI_SRC_OEM_WIFI);
        }
        host.prune_node_clients(al_mac, CLI_SRC_OEM_WIRED, now_ms);
        if !self.peers[peer_idx].has_mapd_seen
            || now_ms.saturating_sub(self.peers[peer_idx].last_mapd_ms) > 30_000
        {
            host.prune_node_clients(al_mac, CLI_SRC_OEM_WIFI, now_ms);
        }
    }

    /// Decode TP-Link TLV `0x96` Associated STA Link Metrics including LE signed Q8.8 RSSI.
    pub fn parse_tlv_0x96(&mut self, host: &mut dyn VendorHostApi, peer_idx: usize, val: &[u8]) {
        let al_mac = self.peers[peer_idx].al_mac;
        let now_ms = host.config().now_ms;
        let radio_map: Vec<([u8; 6], u8)> = host
            .find_node(al_mac)
            .map(|n| n.radios.iter().map(|r| (r.bssid, r.band)).collect())
            .unwrap_or_default();

        let norm_rate = |raw: u32| -> u16 {
            if raw == 0 || raw == u32::MAX {
                return 0;
            }
            let mbps = if raw > 100_000 { (raw + 500) / 1000 } else { raw };
            if mbps <= 11_520 { mbps as u16 } else { 0 }
        };

        let mut off = 0usize;
        let mut to_report = Vec::new();
        while off + 7 <= val.len() {
            let sta_mac: [u8; 6] = val[off..off + 6].try_into().unwrap();
            let nbss = val[off + 6] as usize;
            let rec_len = 7 + nbss * 19;
            if nbss == 0 || off + rec_len > val.len() {
                break;
            }
            let b0 = &val[off + 7..off + 26];
            let bssid: [u8; 6] = b0[..6].try_into().unwrap();
            let dl_raw = u32::from_be_bytes([b0[10], b0[11], b0[12], b0[13]]);
            let ul_raw = u32::from_be_bytes([b0[14], b0[15], b0[16], b0[17]]);
            let ul_m = norm_rate(ul_raw);
            let mut dl_m = norm_rate(dl_raw);
            let mut rssi_dbm = 0i8;

            if b0[10] == 0 && b0[11] == 0 && dl_raw != ul_raw && (0x97..=0xF1).contains(&b0[13]) {
                let q88 = i16::from_le_bytes([b0[12], b0[13]]);
                let rssi = (if q88 >= 0 { q88 as i32 + 128 } else { q88 as i32 - 128 }) / 256;
                if (-105..=-15).contains(&rssi) {
                    rssi_dbm = rssi as i8;
                }
                dl_m = 0;
            } else if (1..=220).contains(&b0[18]) && !(b0[10] == 0 && b0[11] == 0) {
                let rssi = ((b0[18] as i32) / 2 - 110).clamp(-105, -15);
                rssi_dbm = rssi as i8;
            }

            if let Some(sc) = Self::sta_cache_mut(&mut self.peers[peer_idx], sta_mac, true) {
                if sc.bssid != bssid && !mac_is_zero(&sc.bssid) {
                    sc.signal_dbm = 0;
                }
                sc.bssid = bssid;
                sc.last_seen_ms = now_ms;
                if rssi_dbm < 0 {
                    sc.signal_dbm = rssi_dbm;
                    sc.rssi_ms = now_ms;
                }
                if dl_m > 0 {
                    sc.tx_mbps = dl_m;
                }
                if ul_m > 0 {
                    sc.rx_mbps = ul_m;
                }
                if let Some(&(_, band)) = radio_map.iter().find(|&&(b, _)| b == bssid) {
                    sc.band = if band == 0 { "2.4G" } else { "5G" }.to_string();
                }
                to_report.push(sc.clone());
            }
            off += rec_len;
        }
        for sc in &to_report {
            Self::report_sta(host, al_mac, sc, CLI_SRC_1905_METRICS);
        }
    }

    fn send_topo_response(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        src_mac: [u8; 6],
        mid: u16,
        encrypted: bool,
    ) {
        let local_al = host.config().local_al_mac;
        let peer_al = if !mac_is_zero(&self.peers[peer_idx].al_mac) {
            self.peers[peer_idx].al_mac
        } else {
            src_mac
        };
        let mut dev_info = [0u8; 16];
        dev_info[..6].copy_from_slice(&local_al);
        dev_info[6] = 1;
        dev_info[7..13].copy_from_slice(&local_al);
        dev_info[14] = 0x01; // IEEE 802.3ab

        let mut nbr = Vec::with_capacity(6 + 7 * 8);
        nbr.extend_from_slice(&local_al);
        nbr.extend_from_slice(&peer_al);
        nbr.push(0);
        for p in &self.peers {
            if !p.used {
                continue;
            }
            let pal = if mac_is_zero(&p.al_mac) { p.src_mac } else { p.al_mac };
            if pal != peer_al && nbr.len() + 7 <= 62 {
                nbr.extend_from_slice(&pal);
                nbr.push(0);
            }
        }
        let mut op_bss = Vec::with_capacity(32);
        op_bss.push(2);
        for r in 0..2u8 {
            let mut ruid = local_al;
            ruid[5] = ruid[5].wrapping_add(r);
            op_bss.extend_from_slice(&ruid);
            op_bss.push(0);
        }

        let mut rtlvs = Vec::with_capacity(256);
        Self::tlv_put_vendor_sub(&mut rtlvs, 0x92, &[0x01]);
        Self::tlv_put(&mut rtlvs, TLV_DEVICE_INFO, &dev_info);
        Self::tlv_put(&mut rtlvs, TLV_1905_NEIGHBOR, &nbr);
        Self::tlv_put(&mut rtlvs, TLV_SUPPORTED_SERVICE, &[0x01, 0x00]);
        Self::tlv_put(&mut rtlvs, TLV_AP_OPER_BSS, &op_bss);
        Self::tlv_put_common_tail(&local_al, &mut rtlvs);

        if encrypted || self.peers[peer_idx].pw_ready {
            let _ = self.send_encrypted_cmdu(host, src_mac, CMDU_TOPO_RESPONSE, mid, false, 0x00, &rtlvs);
        } else {
            let _ = host.send_cmdu(src_mac, CMDU_TOPO_RESPONSE, mid, FLAG_1905_LAST_FRAG, &rtlvs);
        }
    }

    fn send_empty_reply(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        encrypted: bool,
    ) {
        let mut rtlvs = Vec::with_capacity(64);
        Self::tlv_put_common_tail(&host.config().local_al_mac, &mut rtlvs);
        if encrypted || self.peers[peer_idx].pw_ready {
            let _ = self.send_encrypted_cmdu(host, src_mac, msg_type, mid, false, 0x00, &rtlvs);
        } else {
            let _ = host.send_cmdu(src_mac, msg_type, mid, FLAG_1905_LAST_FRAG, &rtlvs);
        }
    }

    fn handle_link_metric_query(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        src_mac: [u8; 6],
        mid: u16,
        tlv_buf: &[u8],
        encrypted: bool,
    ) {
        let local_al = host.config().local_al_mac;
        let peer_al = if !mac_is_zero(&self.peers[peer_idx].al_mac) {
            self.peers[peer_idx].al_mac
        } else {
            src_mac
        };
        let mut req = 0x02u8;
        let mut p = 0usize;
        while p + 3 <= tlv_buf.len() {
            let t = tlv_buf[p];
            let l = u16::from_be_bytes([tlv_buf[p + 1], tlv_buf[p + 2]]) as usize;
            if t == TLV_EOM && l == 0 {
                break;
            }
            if p + 3 + l > tlv_buf.len() {
                break;
            }
            if t == TLV_LINK_METRIC_QUERY && l >= 2 {
                req = if tlv_buf[p + 3] == 0x01 && l >= 8 { tlv_buf[p + 10] } else { tlv_buf[p + 4] };
                break;
            }
            p += 3 + l;
        }
        let mut rtlvs = Vec::with_capacity(192);
        if req == 0x00 || req == 0x02 || req > 0x02 {
            let mut txm = [0u8; 41];
            txm[..6].copy_from_slice(&local_al);
            txm[6..12].copy_from_slice(&peer_al);
            txm[12..18].copy_from_slice(&local_al);
            txm[18..24].copy_from_slice(&src_mac);
            txm[25] = 0x01;
            txm[31..35].copy_from_slice(&1000u32.to_be_bytes());
            txm[35..37].copy_from_slice(&1000u16.to_be_bytes());
            txm[37..39].copy_from_slice(&100u16.to_be_bytes());
            txm[39..41].copy_from_slice(&1000u16.to_be_bytes());
            Self::tlv_put(&mut rtlvs, TLV_TX_LINK_METRIC, &txm);
        }
        if req == 0x01 || req == 0x02 || req > 0x02 {
            let mut rxm = [0u8; 35];
            rxm[..6].copy_from_slice(&local_al);
            rxm[6..12].copy_from_slice(&peer_al);
            rxm[12..18].copy_from_slice(&local_al);
            rxm[18..24].copy_from_slice(&src_mac);
            rxm[25] = 0x01;
            rxm[30..34].copy_from_slice(&1000u32.to_be_bytes());
            rxm[34] = 0xFF;
            Self::tlv_put(&mut rtlvs, TLV_RX_LINK_METRIC, &rxm);
        }
        if rtlvs.is_empty() {
            Self::tlv_put(&mut rtlvs, TLV_LINK_METRIC_RESULT, &[0x00]);
        }
        Self::tlv_put_common_tail(&local_al, &mut rtlvs);
        if encrypted || self.peers[peer_idx].pw_ready {
            let _ = self.send_encrypted_cmdu(host, src_mac, CMDU_LINK_METRIC_RESP, mid, false, 0x00, &rtlvs);
        } else {
            let _ = host.send_cmdu(src_mac, CMDU_LINK_METRIC_RESP, mid, FLAG_1905_LAST_FRAG, &rtlvs);
        }
    }

    fn send_ap_cap_report(
        &mut self,
        host: &mut dyn VendorHostApi,
        peer_idx: usize,
        src_mac: [u8; 6],
        mid: u16,
        encrypted: bool,
    ) {
        let local_al = host.config().local_al_mac;
        let mut rtlvs = Vec::with_capacity(256);
        Self::tlv_put(&mut rtlvs, TLV_AP_CAP, &[0xC0]);
        for r in 0..2u8 {
            let mut ruid = local_al;
            ruid[5] = ruid[5].wrapping_add(r);
            let mut bcap = [0u8; 11];
            bcap[..6].copy_from_slice(&ruid);
            bcap[6] = 4;
            bcap[7] = 1;
            bcap[8] = if r == 0 { 81 } else { 128 };
            bcap[9] = 23;
            Self::tlv_put(&mut rtlvs, TLV_AP_RADIO_BASIC_CAPS, &bcap);
        }
        Self::tlv_put(&mut rtlvs, TLV_MULTIAP_PROFILE, &[0x02]);
        Self::tlv_put_common_tail(&local_al, &mut rtlvs);
        if encrypted || self.peers[peer_idx].pw_ready {
            let _ = self.send_encrypted_cmdu(host, src_mac, CMDU_AP_CAP_REPORT, mid, false, 0x00, &rtlvs);
        } else {
            let _ = host.send_cmdu(src_mac, CMDU_AP_CAP_REPORT, mid, FLAG_1905_LAST_FRAG, &rtlvs);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn process_tlvs(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        tlv_buf: &[u8],
        was_decrypted: bool,
    ) -> bool {
        let cfg = host.config().clone();
        let now_ms = cfg.now_ms;
        let mut orig_al = src_mac;
        let mut has_orig_al = false;
        let mut has_tp_oui = was_decrypted;
        let mut wsc_slice: Option<&[u8]> = None;
        let mut ruid_opt: Option<[u8; 6]> = None;
        let mut sub68: Option<&[u8]> = None;
        let mut search_band = 0x01u8;

        let mut p = 0usize;
        while p + 3 <= tlv_buf.len() {
            let t = tlv_buf[p];
            let l = u16::from_be_bytes([tlv_buf[p + 1], tlv_buf[p + 2]]) as usize;
            if t == TLV_EOM && l == 0 {
                break;
            }
            if p + 3 + l > tlv_buf.len() {
                break;
            }
            let v = &tlv_buf[p + 3..p + 3 + l];
            match t {
                TLV_AL_MAC if l >= 6 && v[..6] != cfg.local_al_mac => {
                    orig_al.copy_from_slice(&v[..6]);
                    has_orig_al = true;
                }
                TLV_DEVICE_INFO if l >= 6 && !has_orig_al && v[..6] != cfg.local_al_mac => {
                    orig_al.copy_from_slice(&v[..6]);
                    has_orig_al = true;
                }
                TLV_AP_RADIO_ID if l >= 6 => {
                    ruid_opt = Some(v[..6].try_into().unwrap());
                }
                TLV_WSC if l > 0 => {
                    wsc_slice = Some(v);
                }
                TLV_AUTOCFG_FREQ_BAND if l >= 1 => {
                    search_band = v[0];
                }
                TLV_VENDOR_SPECIFIC if l >= 6 && v[..3] == TPDS_OUI => {
                    has_tp_oui = true;
                    if v[3] == 0x68 {
                        sub68 = Some(v);
                    }
                }
                _ => {}
            }
            p += 3 + l;
        }

        if orig_al == cfg.local_al_mac {
            return was_decrypted;
        }

        if let Some(s68) = sub68 {
            if Self::sub68_is_self(s68, orig_al, src_mac) {
                self.cap_mark(orig_al, now_ms);
                self.cap_mark(src_mac, now_ms);
            } else if !was_decrypted
                && s68.len() >= 12
                && u16::from_be_bytes([s68[4], s68[5]]) >= 6
                && s68[6..12] == cfg.local_al_mac
            {
                self.cap_forget(orig_al);
                self.cap_forget(src_mac);
            }
        }

        if self.cap_known(orig_al, now_ms) || self.cap_known(src_mac, now_ms) {
            for ws in &mut self.wsc_sessions {
                if ws.used && ws.src_mac == src_mac {
                    ws.clear();
                }
            }
            self.drop_peer(orig_al, src_mac);
            return was_decrypted;
        }

        let has_peer = self.find_peer_idx(orig_al, src_mac).is_some();
        let has_wsc = msg_type == CMDU_AP_AUTOCFG_WSC
            && self.wsc_sessions.iter().any(|s| s.used && s.src_mac == src_mac);
        if !has_tp_oui && !has_peer && !is_tplink_mac(&src_mac) && !is_tplink_mac(&orig_al) && !has_wsc {
            return false;
        }

        let peer_idx = self.find_or_alloc_peer_idx(orig_al, src_mac, now_ms);
        self.sync_node_ir(host, peer_idx);

        if msg_type == CMDU_AP_AUTOCFG_SEARCH {
            let mut rtlvs = Vec::with_capacity(128);
            Self::tlv_put_vendor_sub(&mut rtlvs, 0x92, &[0x01]);
            Self::tlv_put(&mut rtlvs, TLV_SUPPORTED_ROLE, &[0x00]);
            Self::tlv_put(&mut rtlvs, TLV_SUPPORTED_FREQ_BAND, &[search_band]);
            Self::tlv_put(&mut rtlvs, TLV_SUPPORTED_SERVICE, &[0x01, 0x00]);
            Self::tlv_put_common_tail(&cfg.local_al_mac, &mut rtlvs);
            let _ = host.send_cmdu(src_mac, CMDU_AP_AUTOCFG_RESP, mid, FLAG_1905_LAST_FRAG, &rtlvs);
            return true;
        }

        if msg_type == CMDU_AP_AUTOCFG_WSC {
            if let Some(wsc) = wsc_slice.filter(|w| w.len() >= 4) {
                match Self::wsc_peek_msg_type(wsc) {
                    TP_WSC_MSG_M1 => self.handle_wsc_m1(host, src_mac, orig_al, ruid_opt, mid, wsc),
                    TP_WSC_MSG_M3 => self.handle_wsc_m3(host, src_mac, mid, wsc),
                    TP_WSC_MSG_M5 => self.handle_wsc_m5(host, src_mac, mid, wsc),
                    TP_WSC_MSG_M7 => self.handle_wsc_m7(host, src_mac, mid, wsc),
                    TP_WSC_MSG_DONE => self.handle_wsc_done(host, src_mac, mid, wsc),
                    TP_WSC_MSG_NACK => {
                        for ws in &mut self.wsc_sessions {
                            if ws.used && ws.src_mac == src_mac {
                                ws.clear();
                            }
                        }
                    }
                    _ => {}
                }
                return true;
            }
        }

        if msg_type == CMDU_TOPO_DISCOVERY {
            let mut dp = 0usize;
            while dp + 3 <= tlv_buf.len() {
                let dt = tlv_buf[dp];
                let dl = u16::from_be_bytes([tlv_buf[dp + 1], tlv_buf[dp + 2]]) as usize;
                if dt == TLV_EOM && dl == 0 {
                    break;
                }
                if dp + 3 + dl > tlv_buf.len() {
                    break;
                }
                if dt == TLV_VENDOR_SPECIFIC
                    && dl >= 6
                    && tlv_buf[dp + 3..dp + 6] == TPDS_OUI
                    && tlv_buf[dp + 6] == 0x00
                {
                    self.send_cap_discovery(host);
                    break;
                }
                dp += 3 + dl;
            }
            return true;
        }

        if msg_type == CMDU_TOPO_QUERY {
            self.send_topo_response(host, peer_idx, src_mac, mid, was_decrypted);
            return true;
        }
        if msg_type == CMDU_LINK_METRIC_QUERY {
            self.handle_link_metric_query(host, peer_idx, src_mac, mid, tlv_buf, was_decrypted);
            return true;
        }
        if msg_type == CMDU_AP_CAP_QUERY {
            self.send_ap_cap_report(host, peer_idx, src_mac, mid, was_decrypted);
            return true;
        }
        if msg_type == CMDU_AP_METRICS_QUERY {
            self.send_empty_reply(host, peer_idx, src_mac, CMDU_AP_METRICS_RESP, mid, was_decrypted);
            return true;
        }
        if msg_type == CMDU_ASSOC_STA_METRICS_Q {
            self.send_empty_reply(host, peer_idx, src_mac, CMDU_ASSOC_STA_METRICS_R, mid, was_decrypted);
            return true;
        }

        let mut handled = was_decrypted;
        if was_decrypted
            && matches!(
                msg_type,
                CMDU_AP_CAP_REPORT | 0x800A | CMDU_AP_METRICS_RESP | CMDU_ASSOC_STA_METRICS_R
            )
        {
            self.send_empty_reply(host, peer_idx, src_mac, CMDU_1905_ACK, mid, true);
            handled = true;
        }

        self.peers[peer_idx].sub6a_buf.clear();
        let mut p = 0usize;
        while p + 3 <= tlv_buf.len() {
            let t = tlv_buf[p];
            let l = u16::from_be_bytes([tlv_buf[p + 1], tlv_buf[p + 2]]) as usize;
            if t == TLV_EOM && l == 0 {
                break;
            }
            if p + 3 + l > tlv_buf.len() {
                break;
            }
            let v = &tlv_buf[p + 3..p + 3 + l];
            if t == TLV_VENDOR_SPECIFIC && l >= 6 && v[..3] == TPDS_OUI {
                let sub = v[3];
                let sl = u16::from_be_bytes([v[4], v[5]]) as usize;
                if 6 + sl <= l {
                    if sub == 0x93 && sl > 0 {
                        let m_cand: String = v[6..6 + sl]
                            .iter()
                            .copied()
                            .take_while(|&c| c != 0)
                            .filter(|&c| (0x20..0x7F).contains(&c))
                            .map(|c| c as char)
                            .collect();
                        let trimmed = m_cand.trim();
                        if !trimmed.is_empty() {
                            if let Some(n) = host.find_node_mut(self.peers[peer_idx].al_mac) {
                                n.model = trimmed.to_string();
                            }
                        }
                    } else if sub == 0x6A {
                        if was_decrypted
                            && self.peers[peer_idx].sub6a_buf.len() + sl <= TP_SUB6A_BUF_CAP
                        {
                            self.peers[peer_idx].sub6a_buf.extend_from_slice(&v[6..6 + sl]);
                            handled = true;
                        }
                    } else if matches!(sub, 0x53 | 0x55 | 0x57)
                        || (was_decrypted && matches!(sub, 0x60 | 0x62))
                    {
                        self.handle_vendor_sub(host, peer_idx, src_mac, mid, sub, &v[6..6 + sl]);
                        handled = true;
                    }
                }
            } else if t == TLV_ASSOC_STA_LINK_METRIC
                && l >= 7
                && matches!(msg_type, CMDU_AP_METRICS_RESP | CMDU_ASSOC_STA_METRICS_R)
            {
                self.parse_tlv_0x96(host, peer_idx, v);
                handled = true;
            } else if t == TLV_ASSOC_CLIENTS && l >= 1 {
                let mut ao = 1usize;
                let nbss = v[0];
                for _ in 0..nbss {
                    if ao + 8 > l {
                        break;
                    }
                    let bssid: [u8; 6] = v[ao..ao + 6].try_into().unwrap();
                    let ncli = u16::from_be_bytes([v[ao + 6], v[ao + 7]]);
                    ao += 8;
                    for _ in 0..ncli {
                        if ao + 8 > l {
                            break;
                        }
                        let cmac: [u8; 6] = v[ao..ao + 6].try_into().unwrap();
                        if let Some(sc) = Self::sta_cache_mut(&mut self.peers[peer_idx], cmac, true) {
                            sc.bssid = bssid;
                            sc.last_seen_ms = now_ms;
                        }
                        ao += 8;
                    }
                }
            }
            p += 3 + l;
        }

        if !self.peers[peer_idx].sub6a_buf.is_empty() {
            let reassembled = std::mem::take(&mut self.peers[peer_idx].sub6a_buf);
            self.handle_vendor_sub(host, peer_idx, src_mac, mid, 0x6A, &reassembled);
            handled = true;
        }
        handled
    }

    fn parse_power_level(act: &ActionIr) -> Option<u8> {
        if !act.power_level.is_empty() {
            return match act.power_level.to_ascii_lowercase().as_str() {
                "0" | "high" | "max" => Some(0),
                "1" | "middle" | "mid" | "medium" => Some(1),
                "2" | "low" | "min" => Some(2),
                _ => None,
            };
        }
        if act.txpower_dbm <= 0 {
            return None;
        }
        if act.txpower_dbm >= 18 {
            Some(0)
        } else if act.txpower_dbm >= 12 {
            Some(1)
        } else {
            Some(2)
        }
    }

    fn parse_bw_code(htmode: &str) -> Option<u8> {
        match htmode.to_ascii_uppercase().as_str() {
            "0" | "AUTO" => Some(0),
            "1" | "20" | "HT20" | "VHT20" | "HE20" | "EHT20" => Some(1),
            "2" | "40" | "HT40" | "VHT40" | "HE40" | "EHT40" => Some(2),
            "3" | "80" | "VHT80" | "HE80" | "EHT80" => Some(3),
            "4" | "5" | "160" | "VHT160" | "HE160" | "EHT160" => Some(4),
            _ => None,
        }
    }

    pub fn build_radio_json(act: &ActionIr) -> Result<(String, String), VendorError> {
        if act.band > 1 || act.subband != 0 {
            return Err(VendorError::Unsupported);
        }
        let band = if act.band == 0 { "2g" } else { "5g" };
        if act.kind == ActionKind::TxPower {
            if (act.set & !(SET_TXPOWER | SET_POWER_LEVEL)) != 0 {
                return Err(VendorError::Unsupported);
            }
            let lv = Self::parse_power_level(act).ok_or(VendorError::Invalid)?;
            if act.set == 0 {
                return Err(VendorError::Invalid);
            }
            return Ok((
                format!("pwr_{band}_{lv}"),
                format!("{{\"method\":\"set\",\"wireless\":{{\"wlan_host_{band}\":{{\"power\":\"{lv}\"}}}}}}"),
            ));
        }
        if (act.set & !(SET_CHANNEL | SET_HTMODE)) != 0 {
            return Err(VendorError::Unsupported);
        }
        if act.set == 0 {
            return Err(VendorError::Invalid);
        }
        let mut fields = Vec::new();
        if (act.set & SET_CHANNEL) != 0 {
            if act.channel != 0 && chan_bit(act.band, act.channel).is_none() {
                return Err(VendorError::Invalid);
            }
            fields.push(format!("\"channel\":\"{}\"", act.channel));
        }
        if (act.set & SET_HTMODE) != 0 {
            let bw_code = Self::parse_bw_code(&act.htmode).ok_or(VendorError::Invalid)?;
            if act.band == 0 && bw_code > 2 {
                return Err(VendorError::Invalid);
            }
            if act.band == 1 && (act.set & SET_CHANNEL) != 0 && act.channel != 0 && bw_code > 1 {
                let width = 10u16 << bw_code;
                if !chan_width_ok((1u64 << 24) - 1, 1, act.channel, width) {
                    return Err(VendorError::Mode);
                }
            }
            fields.push(format!("\"bandwidth\":\"{bw_code}\""));
        }
        Ok((
            format!("rcfg_{band}"),
            format!("{{\"method\":\"set\",\"wireless\":{{\"wlan_host_{band}\":{{{}}}}}}}", fields.join(",")),
        ))
    }

    pub fn lower_intent(&mut self, target: &NodeIr, intent: &IntentIr) -> Result<TxFrame, VendorError> {
        let js = format!(
            "{{\"tx\":{},\"ssid\":\"{}\",\"ch2\":{},\"ch5\":{}}}",
            intent.tx_id,
            json_escape(&intent.ssid),
            intent.channel_2g,
            intent.channel_5g
        );
        let mut buf = Vec::with_capacity(64 + js.len());
        buf.push(0x00);
        buf.push(0x00);
        buf.extend_from_slice(&CMDU_VENDOR_SPECIFIC.to_be_bytes());
        buf.extend_from_slice(&self.mid_seq.to_be_bytes());
        self.mid_seq = self.mid_seq.wrapping_add(1);
        buf.push(0x00);
        buf.push(FLAG_1905_LAST_FRAG);
        Self::tlv_put_vendor_sub(&mut buf, 0x6A, js.as_bytes());
        buf.extend_from_slice(&[0x00, 0x00, 0x00]);
        Ok(TxFrame {
            ethertype: ETH_P_1905,
            dst_mac: target.al_mac,
            payload: buf,
        })
    }
}

impl VendorProtocol for TplinkTpdsEngine {
    fn id(&self) -> &'static str {
        "tplink_tpds"
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> u8 {
        if rx.ethertype != ETH_P_1905 {
            return 0;
        }
        let al_mac = tlv_find(&rx.tlvs, TLV_AL_MAC)
            .filter(|v| v.len() >= 6)
            .map(|v| v[..6].try_into().unwrap())
            .unwrap_or(rx.src_mac);
        let is_cap = rx.tlvs.iter().any(|t| {
            t.tlv_type == TLV_VENDOR_SPECIFIC && Self::sub68_is_self(t.val, al_mac, rx.src_mac)
        });
        if is_cap || self.cap_known(rx.src_mac, mono_ms()) {
            return 0;
        }
        if tlv_find_vendor(&rx.tlvs, &TPDS_OUI).is_some() || rx.oui == Some(TPDS_OUI) {
            return 95;
        }
        if is_tplink_mac(&rx.src_mac) || is_tplink_mac(&al_mac) {
            return 85;
        }
        if self.find_peer(rx.src_mac, rx.src_mac).is_some() {
            return 85;
        }
        0
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, VendorError> {
        let al_mac = tlv_find(&rx.tlvs, TLV_AL_MAC)
            .filter(|v| v.len() >= 6)
            .map(|v| v[..6].try_into().unwrap())
            .unwrap_or(rx.src_mac);
        let mut sub = 0u8;
        let mut model = String::from("TPDS-Agent");
        if let Some(vt) = tlv_find_vendor(&rx.tlvs, &TPDS_OUI) {
            if vt.len() >= 4 {
                sub = vt[3];
            }
        }
        for t in &rx.tlvs {
            if t.tlv_type == TLV_VENDOR_SPECIFIC && t.val.len() >= 7 && t.val[..3] == TPDS_OUI && t.val[3] == 0x93 {
                let sl = u16::from_be_bytes([t.val[4], t.val[5]]) as usize;
                if 6 + sl <= t.val.len() && sl > 0 {
                    let s: String = t.val[6..6 + sl]
                        .iter()
                        .copied()
                        .take_while(|&c| c != 0)
                        .filter(|&c| (0x20..0x7F).contains(&c))
                        .map(|c| c as char)
                        .collect();
                    if !s.trim().is_empty() {
                        model = s.trim().to_string();
                    }
                }
            }
        }
        let mut node = NodeIr::default();
        node.al_mac = al_mac;
        node.vendor = "TP-Link".to_string();
        node.model = model;
        node.proto_id = "tplink_tpds".to_string();
        node.role = NodeRole::Agent;
        node.backhaul = BackhaulTier::Wired;
        node.caps_mask = TP_CAPS_BASE;
        node.online = true;
        if let Some(peer) = self.find_peer(al_mac, rx.src_mac) {
            if peer.pw_ready {
                node.encrypted_ready = true;
                node.caps_mask |= TP_CAPS_READY;
            }
        }
        Ok(IrEvent {
            kind: if rx.msg_type == CMDU_VENDOR_SPECIFIC {
                IrEventKind::OemTelemetry
            } else {
                IrEventKind::NodeSeen
            },
            source_proto: "tplink_tpds".to_string(),
            src_mac: rx.src_mac,
            node,
            roam: Default::default(),
            summary: format!("TP-Link TPDS 00:0A:EB CMDU 0x{:04x} sub 0x{:02x}", rx.msg_type, sub),
        })
    }

    fn on_rx_cmdu(
        &mut self,
        host: &mut dyn VendorHostApi,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> bool {
        let cfg = host.config().clone();
        if !cfg.is_controller || src_mac == cfg.local_al_mac || tlv_buf.is_empty() {
            return false;
        }
        let now_ms = cfg.now_ms;

        if Self::is_sub59_header(tlv_buf) {
            if let Some((plain, rx_pn, used_mcast)) =
                self.try_decrypt_cmdu(cfg.local_al_mac, src_mac, msg_type, mid, flags, tlv_buf)
            {
                if let Some(pi) = self.find_peer_idx(src_mac, src_mac) {
                    let p = &mut self.peers[pi];
                    let (last_pn, init) = if used_mcast {
                        (&mut p.rx_pn_mcast, &mut p.rx_pn_mcast_init)
                    } else {
                        (&mut p.rx_pn_ucast, &mut p.rx_pn_ucast_init)
                    };
                    if *init && rx_pn <= *last_pn {
                        return true; // Replay dropped
                    }
                    *last_pn = rx_pn;
                    *init = true;
                }
                return self.process_tlvs(host, src_mac, msg_type, mid, &plain, true);
            }
            // Undecryptable sub=0x59 fast rekey recovery (2s rate limit)
            if self.cap_known(src_mac, now_ms) {
                return true;
            }
            let pi = self.find_or_alloc_peer_idx(src_mac, src_mac, now_ms);
            {
                let p = &mut self.peers[pi];
                p.pw_ready = false;
                p.rx_pn_ucast = 0;
                p.rx_pn_ucast_init = false;
                p.rx_pn_mcast = 0;
                p.rx_pn_mcast_init = false;
                p.topo_synced = false;
                p.topo_sync_sent = false;
            }
            self.sync_node_ir(host, pi);
            if self.peers[pi].last_kick_ms == 0
                || now_ms < self.peers[pi].last_kick_ms
                || now_ms - self.peers[pi].last_kick_ms >= 2_000
            {
                self.peers[pi].last_kick_ms = now_ms;
                self.ensure_keys();
                self.send_cap_discovery(host);
                self.send_bh_info_inform(host);
            }
            return true;
        }
        self.process_tlvs(host, src_mac, msg_type, mid, tlv_buf, false)
    }

    fn on_tick(&mut self, host: &mut dyn VendorHostApi, nodes: &mut [NodeIr]) {
        let cfg = host.config().clone();
        if !cfg.is_controller {
            return;
        }
        let now_ms = cfg.now_ms;

        for node in nodes.iter_mut() {
            if (node.proto_id == "tplink_tpds" || is_tplink_mac(&node.al_mac))
                && !self.cap_known(node.al_mac, now_ms)
            {
                let pi = if let Some(i) = self.find_peer_idx(node.al_mac, node.al_mac) {
                    Some(i)
                } else if node.online {
                    Some(self.find_or_alloc_peer_idx(
                        node.al_mac,
                        node.al_mac,
                        if node.last_seen_ms > 0 { node.last_seen_ms } else { now_ms },
                    ))
                } else {
                    None
                };
                if let Some(i) = pi {
                    node.caps_mask |= TP_CAPS_BASE;
                    if self.peers[i].pw_ready {
                        node.encrypted_ready = true;
                        node.caps_mask |= TP_CAPS_READY;
                    }
                }
            }
        }

        let mut has_active_tp = false;
        for i in 0..self.peers.len() {
            if !self.peers[i].used {
                continue;
            }
            let last_seen = self.peers[i].last_seen_ms;
            if now_ms > last_seen && now_ms - last_seen > 60_000 {
                if self.peers[i].pw_ready && now_ms - last_seen > 90_000 {
                    self.peers[i].pw_ready = false;
                }
                continue;
            }
            has_active_tp = true;
            let al_mac = self.peers[i].al_mac;
            let src_mac = self.peers[i].src_mac;
            let rsent = self.peers[i].radio_sent_ms;
            if rsent != 0 && now_ms > rsent && now_ms - rsent > TP_RADIO_ANSWER_MS {
                self.radio_answer(host, i, al_mac, false);
            }
            if !self.peers[i].pw_ready {
                continue;
            }
            if !self.peers[i].topo_synced
                && !self.peers[i].topo_sync_sent
                && now_ms >= self.peers[i].pw_ok_ms
                && now_ms - self.peers[i].pw_ok_ms >= 3_000
            {
                self.peers[i].topo_sync_sent = true;
                self.sync_cap_to_re_topo_db(host, src_mac, false);
            }
            let last_poll = self.peers[i].last_poll_ms;
            if last_poll == 0 || now_ms < last_poll || now_ms - last_poll >= 4_000 {
                self.peers[i].last_poll_ms = now_ms;
                let step = self.peers[i].poll_step % 6;
                self.peers[i].poll_step = self.peers[i].poll_step.wrapping_add(1);
                let wlan_no_bs = self.peers[i].wlan_no_bs;
                let mapd_no_guest = self.peers[i].mapd_no_guest;
                match step {
                    0 => {
                        let _ = self.send_passthrough_ds(
                            host,
                            src_mac,
                            "dev_info",
                            "{\"method\":\"get\",\"device_info\":{\"name\":\"info\"}}",
                        );
                    }
                    1 => {
                        let _ = self.send_passthrough_ds(
                            host,
                            src_mac,
                            "led_get",
                            "{\"method\":\"get\",\"led\":{\"name\":\"config\"}}",
                        );
                    }
                    2 => {
                        let _ = self.send_passthrough_ds(
                            host,
                            src_mac,
                            "port_get",
                            "{\"method\":\"get\",\"port_manage\":{\"table\":\"dev_info\"}}",
                        );
                    }
                    3 => self.send_wlan_get(host, src_mac, wlan_no_bs),
                    4 => {
                        let _ = self.send_passthrough_ds(
                            host,
                            src_mac,
                            "hosts_get",
                            "{\"method\":\"get\",\"hosts_info\":{\"table\":\"host_info\"}}",
                        );
                    }
                    _ => self.send_mapd_get(host, src_mac, mapd_no_guest),
                }
            }
        }

        if has_active_tp
            && (self.last_bh_ms == 0 || now_ms < self.last_bh_ms || now_ms - self.last_bh_ms >= 3_000)
        {
            self.last_bh_ms = now_ms;
            self.send_bh_info_inform(host);
        }

        if self.last_disc_ms == 0 || now_ms < self.last_disc_ms || now_ms - self.last_disc_ms >= 10_000 {
            self.last_disc_ms = now_ms;
            self.send_cap_discovery(host);
            for i in 0..self.peers.len() {
                if !self.peers[i].used || !self.peers[i].pw_ready {
                    continue;
                }
                if now_ms > self.peers[i].last_seen_ms && now_ms - self.peers[i].last_seen_ms > 60_000 {
                    continue;
                }
                self.peers[i].last_disc_ms = now_ms;
                let src_mac = self.peers[i].src_mac;
                let al_mac = self.peers[i].al_mac;
                let mut qtlvs = Vec::with_capacity(96);
                Self::tlv_put_vendor_sub(&mut qtlvs, 0x92, &[0x01]);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut qtlvs);
                let qmid = host.next_mid();
                let _ = self.send_encrypted_cmdu(host, src_mac, CMDU_TOPO_QUERY, qmid, false, 0x00, &qtlvs);

                let bssids: Vec<[u8; 6]> = host
                    .find_node(al_mac)
                    .map(|n| {
                        n.radios
                            .iter()
                            .filter(|r| !mac_is_zero(&r.bssid))
                            .take(6)
                            .map(|r| r.bssid)
                            .collect()
                    })
                    .unwrap_or_default();
                if !bssids.is_empty() {
                    let mut mq = Vec::with_capacity(1 + bssids.len() * 6);
                    mq.push(bssids.len() as u8);
                    for b in &bssids {
                        mq.extend_from_slice(b);
                    }
                    let mut mtlvs = Vec::with_capacity(96);
                    Self::tlv_put(&mut mtlvs, TLV_AP_METRIC_QUERY, &mq);
                    Self::tlv_put_common_tail(&cfg.local_al_mac, &mut mtlvs);
                    let mmid = host.next_mid();
                    let _ = self.send_encrypted_cmdu(
                        host,
                        src_mac,
                        CMDU_AP_METRICS_QUERY,
                        mmid,
                        false,
                        0x00,
                        &mtlvs,
                    );
                }
            }
        }
    }

    fn exec_action(
        &mut self,
        host: &mut dyn VendorHostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), VendorError> {
        let Some(pi) = self.find_peer_idx(target.al_mac, target.al_mac) else {
            return Err(VendorError::Auth);
        };
        if !self.peers[pi].pw_ready {
            return Err(VendorError::Auth);
        }
        let src_mac = self.peers[pi].src_mac;
        let cfg = host.config().clone();

        match act.kind {
            ActionKind::LedOn | ActionKind::LedOff => {
                let want_on = act.kind == ActionKind::LedOn;
                let (rid, json) = if self.peers[pi].led_caps == 1 {
                    (
                        if want_on { "led_on_1" } else { "led_off_1" },
                        format!(
                            "{{\"method\":\"set\",\"led\":{{\"config\":{{\"mesh_led_enable\":{}}}}}}}",
                            if want_on { 1 } else { 0 }
                        ),
                    )
                } else {
                    (
                        if want_on { "led_on" } else { "led_off" },
                        format!(
                            "{{\"method\":\"set\",\"led\":{{\"config\":{{\"mesh_led_enable\":{},\"sys_led_enable\":\"{}\"}}}}}}",
                            if want_on { 1 } else { 0 },
                            if want_on { "on" } else { "off" }
                        ),
                    )
                };
                self.send_passthrough_ds(host, src_mac, rid, &json)?;
                target.light_state = if want_on { 1 } else { 0 };
                self.peers[pi].poll_step = 1;
                Ok(())
            }
            ActionKind::Reboot => Err(VendorError::Unsupported),
            ActionKind::TxPower | ActionKind::RadioCfg => {
                let (rid, json) = Self::build_radio_json(act)?;
                self.send_passthrough_ds(host, src_mac, &rid, &json)?;
                self.peers[pi].radio_sent_ms = cfg.now_ms;
                Ok(())
            }
            ActionKind::WirelessSync => {
                let json = Self::build_wireless_json(&cfg, false, false, false);
                self.send_passthrough_ds(host, src_mac, "wlan_set", &json)
            }
            ActionKind::Steer => {
                if mac_is_zero(&act.sta_mac)
                    || !is_verified_unicast_bssid(&act.target_bssid)
                    || (!mac_is_zero(&cfg.local_al_mac) && act.target_bssid == cfg.local_al_mac)
                {
                    return Err(VendorError::Invalid);
                }
                let mut val = [0u8; 22];
                val[..6].copy_from_slice(&cfg.local_al_mac);
                val[6..12].copy_from_slice(&act.sta_mac);
                val[16..22].copy_from_slice(&act.target_bssid);
                let mut pay = Vec::with_capacity(30);
                Self::sub_tlv_put(&mut pay, 0x01, &val);
                pay.extend_from_slice(&[0x00, 0x00, 0x00]);
                let mut inner = Vec::with_capacity(128);
                Self::tlv_put_vendor_sub(&mut inner, 0x4A, &pay);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut inner);
                let mid = host.next_mid();
                self.send_encrypted_cmdu(host, src_mac, CMDU_VENDOR_SPECIFIC, mid, false, 0x4A, &inner)
            }
            ActionKind::Kick | ActionKind::Block | ActionKind::Unblock => {
                if mac_is_zero(&act.sta_mac) {
                    return Err(VendorError::Invalid);
                }
                let mut val = [0u8; 12];
                val[..6].copy_from_slice(&cfg.local_al_mac);
                val[6..12].copy_from_slice(&act.sta_mac);
                let mut pay = Vec::with_capacity(20);
                let stype = if act.kind == ActionKind::Unblock { 0x02 } else { 0x01 };
                Self::sub_tlv_put(&mut pay, stype, &val);
                pay.extend_from_slice(&[0x00, 0x00, 0x00]);
                let mut inner = Vec::with_capacity(128);
                Self::tlv_put_vendor_sub(&mut inner, 0x49, &pay);
                Self::tlv_put_common_tail(&cfg.local_al_mac, &mut inner);
                let mid = host.next_mid();
                self.send_encrypted_cmdu(host, src_mac, CMDU_VENDOR_SPECIFIC, mid, false, 0x49, &inner)
            }
            _ => Err(VendorError::Unsupported),
        }
    }
}

impl crate::ir::MeshProtocol for TplinkTpdsEngine {
    fn meta(&self) -> crate::ir::ProtocolMeta {
        crate::ir::ProtocolMeta {
            id: "tplink_tpds",
            name: "TP-Link EasyMesh / TPDS (00:0A:EB)",
            version: "1.0.0",
            vendor: "TP-Link",
            ethertype: crate::ir::ZMESH_ETH_P_1905,
            oui: Some(TPDS_OUI),
            caps: crate::ir::ZMESH_MOD_CAP_EASYMESH
                | crate::ir::ZMESH_MOD_CAP_OEM_VENDOR
                | crate::ir::ZMESH_MOD_CAP_ROAM_BTM
                | crate::ir::ZMESH_MOD_CAP_OTA,
        }
    }

    fn match_frame(&self, rx: &crate::ir::RxFrame<'_>) -> i32 {
        let vrx = super::vendor_rx_from_ir(rx);
        VendorProtocol::match_frame(self, &vrx) as i32
    }

    fn decode_to_ir(&self, rx: &crate::ir::RxFrame<'_>) -> Result<IrEvent, crate::ir::MeshError> {
        let vrx = super::vendor_rx_from_ir(rx);
        VendorProtocol::decode_to_ir(self, &vrx).map_err(Into::into)
    }

    fn lower_intent(
        &mut self,
        target: &NodeIr,
        intent: &IntentIr,
    ) -> Result<TxFrame, crate::ir::MeshError> {
        TplinkTpdsEngine::lower_intent(self, target, intent).map_err(Into::into)
    }

    fn on_rx_cmdu(
        &mut self,
        host: &mut dyn crate::ir::HostApi,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> Result<bool, crate::ir::MeshError> {
        let mut bridge = super::HostApiBridge::new(host);
        Ok(VendorProtocol::on_rx_cmdu(
            self,
            &mut bridge,
            src_mac,
            msg_type,
            mid,
            flags,
            tlv_buf,
        ))
    }

    fn on_tick(&mut self, host: &mut dyn crate::ir::HostApi, nodes: &mut [NodeIr]) {
        let mut bridge = super::HostApiBridge::new(host);
        VendorProtocol::on_tick(self, &mut bridge, nodes);
    }

    fn exec_action(
        &mut self,
        host: &mut dyn crate::ir::HostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), crate::ir::MeshError> {
        let mut bridge = super::HostApiBridge::new(host);
        VendorProtocol::exec_action(self, &mut bridge, target, act).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::TlvItem;

    struct MockHost {
        cfg: HostConfig,
        nodes: Vec<NodeIr>,
        clients: Vec<([u8; 6], ClientIr)>,
        sent: Vec<([u8; 6], u16, u16, u8, Vec<u8>)>,
        mid: u16,
    }

    impl MockHost {
        fn new() -> Self {
            let mut cfg = HostConfig::default();
            cfg.local_al_mac = [0x02, 0x5A, 0x4D, 0x00, 0x11, 0x22];
            cfg.ssid = "FerroMesh".to_string();
            cfg.passphrase = "Pass#2026!".to_string();
            cfg.akm_mask = super::super::AKM_PSK2_SAE;
            cfg.pairing_open = true;
            cfg.is_controller = true;
            cfg.now_ms = 10_000;
            Self {
                cfg,
                nodes: Vec::new(),
                clients: Vec::new(),
                sent: Vec::new(),
                mid: 1,
            }
        }
    }

    impl VendorHostApi for MockHost {
        fn config(&self) -> &HostConfig {
            &self.cfg
        }
        fn send_l2(&mut self, _: [u8; 6], _: u16, _: &[u8]) -> Result<(), VendorError> {
            Ok(())
        }
        fn send_cmdu(
            &mut self,
            dst_mac: [u8; 6],
            msg_type: u16,
            mid: u16,
            flags: u8,
            tlv_buf: &[u8],
        ) -> Result<(), VendorError> {
            self.sent.push((dst_mac, msg_type, mid, flags, tlv_buf.to_vec()));
            Ok(())
        }
        fn find_node(&self, al_mac: [u8; 6]) -> Option<&NodeIr> {
            self.nodes.iter().find(|n| n.al_mac == al_mac)
        }
        fn find_node_mut(&mut self, al_mac: [u8; 6]) -> Option<&mut NodeIr> {
            self.nodes.iter_mut().find(|n| n.al_mac == al_mac)
        }
        fn find_or_add_node(&mut self, al_mac: [u8; 6], proto_id: &str) -> Option<&mut NodeIr> {
            if let Some(pos) = self.nodes.iter().position(|n| n.al_mac == al_mac) {
                return Some(&mut self.nodes[pos]);
            }
            let mut n = NodeIr::default();
            n.al_mac = al_mac;
            n.proto_id = proto_id.to_string();
            self.nodes.push(n);
            self.nodes.last_mut()
        }
        fn report_client(&mut self, node_al: [u8; 6], cli: &ClientIr) {
            self.clients.push((node_al, cli.clone()));
        }
        fn prune_node_clients(&mut self, _: [u8; 6], _: u8, _: u64) {}
        fn next_mid(&mut self) -> u16 {
            let m = self.mid;
            self.mid = self.mid.wrapping_add(1);
            m
        }
    }

    #[test]
    fn oui_table_and_cap_loop_guard() {
        assert_eq!(TPLINK_OUI_TABLE.len(), 26);
        assert!(is_tplink_mac(&[0x50, 0xC7, 0xBF, 0x11, 0x22, 0x33]));
        // LAA locally administered bit set (0x52 = 0x50 | 0x02)
        assert!(is_tplink_mac(&[0x52, 0xC7, 0xBF, 0x11, 0x22, 0x33]));
        assert!(!is_tplink_mac(&[0xF8, 0x32, 0xE4, 0x11, 0x22, 0x33]));

        let eng = TplinkTpdsEngine::new();
        let peer_mac = [0x50, 0xC7, 0xBF, 0x01, 0x02, 0x03];
        // Self-0x68 CAP announcement must score 0 (never adopt sibling controller!)
        let mut cap68 = Vec::new();
        cap68.extend_from_slice(&TPDS_OUI);
        cap68.push(0x68);
        cap68.extend_from_slice(&6u16.to_be_bytes());
        cap68.extend_from_slice(&peer_mac);
        let rx_cap = RxFrame {
            ethertype: ETH_P_1905,
            src_mac: peer_mac,
            dst_mac: MCAST_1905_MAC,
            oui: Some(TPDS_OUI),
            msg_type: CMDU_TOPO_DISCOVERY,
            payload: &[],
            tlvs: vec![TlvItem {
                tlv_type: TLV_VENDOR_SPECIFIC,
                val: &cap68,
            }],
        };
        assert_eq!(eng.match_frame(&rx_cap), 0);

        // Normal TPDS vendor TLV scores 95
        let mut sub93 = Vec::new();
        sub93.extend_from_slice(&TPDS_OUI);
        sub93.push(0x93);
        sub93.extend_from_slice(&10u16.to_be_bytes());
        sub93.extend_from_slice(b"TL-7DR6430");
        let rx_re = RxFrame {
            ethertype: ETH_P_1905,
            src_mac: peer_mac,
            dst_mac: MCAST_1905_MAC,
            oui: Some(TPDS_OUI),
            msg_type: CMDU_TOPO_DISCOVERY,
            payload: &[],
            tlvs: vec![TlvItem {
                tlv_type: TLV_VENDOR_SPECIFIC,
                val: &sub93,
            }],
        };
        assert_eq!(eng.match_frame(&rx_re), 95);
        let ev = eng.decode_to_ir(&rx_re).unwrap();
        assert_eq!(ev.node.model, "TL-7DR6430");
    }

    #[test]
    fn four_way_handshake_ccm_multi_tlv_6a_and_6module_polling() {
        let mut host = MockHost::new();
        let mut eng = TplinkTpdsEngine::new();
        eng.set_persist_state(false);
        eng.set_test_salt([0x42; 16]);
        eng.set_test_keys([0x11; 16], [0x22; 16], 100);
        let re_mac = [0x50, 0xC7, 0xBF, 0xAA, 0xBB, 0xCC];
        let anonce = [0xAA; 32];

        // 1. Send Pairwise M1 (sub 0x53)
        let mut pay53 = Vec::new();
        TplinkTpdsEngine::sub_tlv_put(&mut pay53, 0x01, &[0x01]);
        TplinkTpdsEngine::sub_tlv_put(&mut pay53, 0x02, &anonce);
        pay53.extend_from_slice(&[0, 0, 0]);
        let mut tlv53 = Vec::new();
        TplinkTpdsEngine::tlv_put_vendor_sub(&mut tlv53, 0x53, &pay53);
        assert!(eng.on_rx_cmdu(&mut host, re_mac, CMDU_VENDOR_SPECIFIC, 1, FLAG_1905_LAST_FRAG, &tlv53));
        assert_eq!(host.sent.len(), 1);
        let m2_tlv = &host.sent[0].4;
        assert_eq!(m2_tlv[6], 0x54); // M2 sent

        // Extract SNonce from M2, derive PTK as RE, and send valid M3 (0x55)
        let p = eng.find_peer(re_mac, re_mac).unwrap().clone();
        let mut pay55 = Vec::new();
        TplinkTpdsEngine::sub_tlv_put(&mut pay55, 0x01, &[0x01]);
        let m3_mic = hmac_sha1(&p.ptk[..16], &pay55);
        TplinkTpdsEngine::sub_tlv_put(&mut pay55, 0x05, &m3_mic[..16]);
        pay55.extend_from_slice(&[0, 0, 0]);
        let mut tlv55 = Vec::new();
        TplinkTpdsEngine::tlv_put_vendor_sub(&mut tlv55, 0x55, &pay55);
        host.sent.clear();
        assert!(eng.on_rx_cmdu(&mut host, re_mac, CMDU_VENDOR_SPECIFIC, 2, FLAG_1905_LAST_FRAG, &tlv55));
        assert!(eng.find_peer(re_mac, re_mac).unwrap().pw_ready);
        // Should have emitted M4 (0x56) and bh_info (0x4C)
        assert!(host.sent.len() >= 2);

        // 2. Send M5 (0x57) -> triggers topo_db sync (rid "1")
        host.sent.clear();
        let mut tlv57 = Vec::new();
        TplinkTpdsEngine::tlv_put_vendor_sub(&mut tlv57, 0x57, &[0x01, 0x00, 0x01, 0x01]);
        assert!(eng.on_rx_cmdu(&mut host, re_mac, CMDU_VENDOR_SPECIFIC, 3, FLAG_1905_LAST_FRAG, &tlv57));
        assert!(!host.sent.is_empty());

        // 3. Test multi-TLV 0x6A reassembly inside AES-128-CCM (0x59 + 0x58)
        let full_dev_json = "{\"device_info\":{\"info\":{\"device_model\":\"TL-XDR5480\",\"sw_version\":\"1.0.9\",\"ip\":\"192.168.10.22\",\"etherPortLayout\":\"4-3-3-3\"}}}\0";
        let mut sub6a_all = Vec::new();
        TplinkTpdsEngine::sub_tlv_put(&mut sub6a_all, 0x02, b"dev_info");
        TplinkTpdsEngine::sub_tlv_put(&mut sub6a_all, 0x03, &[0x01]);
        TplinkTpdsEngine::sub_tlv_put(&mut sub6a_all, 0x04, full_dev_json.as_bytes());
        let split = sub6a_all.len() / 2;
        let mut inner_split = Vec::new();
        TplinkTpdsEngine::tlv_put_vendor_sub(&mut inner_split, 0x6A, &sub6a_all[..split]);
        TplinkTpdsEngine::tlv_put_vendor_sub(&mut inner_split, 0x6A, &sub6a_all[split..]);

        // Encrypt as if sent by RE -> CAP
        let mut enc_sender = TplinkTpdsEngine::new();
        enc_sender.set_test_keys(eng.ucast_key, eng.mcast_key, 500);
        let (env, _) = enc_sender
            .build_encrypted_envelope(
                re_mac,
                host.cfg.local_al_mac,
                CMDU_VENDOR_SPECIFIC,
                42,
                false,
                0x6A,
                &inner_split,
            )
            .unwrap();
        assert!(eng.on_rx_cmdu(&mut host, re_mac, CMDU_VENDOR_SPECIFIC, 42, FLAG_1905_LAST_FRAG, &env));
        let nd = host.find_node(re_mac).unwrap();
        assert_eq!(nd.model, "TL-XDR5480");
        assert_eq!(nd.fw_ver, "1.0.9");
        assert_eq!(nd.mgmt_ip, "192.168.10.22");
        assert_eq!(nd.ports.len(), 4);
        assert_eq!(nd.ports[0].max_speed_mbps, 2500);

        // Replay of same PN must be ignored (returns true without corrupting state)
        assert!(eng.on_rx_cmdu(&mut host, re_mac, CMDU_VENDOR_SPECIFIC, 42, FLAG_1905_LAST_FRAG, &env));

        // 4. Test 6-module 4s polling cycle
        host.sent.clear();
        let mut nodes_snap = host.nodes.clone();
        for step in 0..6u64 {
            host.cfg.now_ms = 20_000 + step * 4_500;
            eng.on_tick(&mut host, &mut nodes_snap);
        }
        assert!(host.sent.len() >= 6);

        // 5. Test TLV 0x96 Q8.8 RSSI decode (-52 dBm => 0xCC00 LE16 => [0x00, 0xCC])
        let mut t96 = Vec::new();
        t96.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33]); // sta
        t96.push(1); // nbss
        t96.extend_from_slice(&[0x50, 0xC7, 0xBF, 0xAA, 0xBB, 0xCD]); // bssid
        t96.extend_from_slice(&[0, 0, 0, 0]); // age
        t96.extend_from_slice(&[0x00, 0x00, 0x00, 0xCC]); // Q8.8 -52 dBm
        t96.extend_from_slice(&1201u32.to_be_bytes()); // ul_raw = 1201 Mbps
        t96.push(116); // rcpi
        let mut tlv96_frame = Vec::new();
        TplinkTpdsEngine::tlv_put(&mut tlv96_frame, TLV_ASSOC_STA_LINK_METRIC, &t96);
        let pi = eng.find_peer_idx(re_mac, re_mac).unwrap();
        eng.parse_tlv_0x96(&mut host, pi, &t96);
        assert_eq!(host.clients.last().unwrap().1.signal_dbm, -52);
        assert_eq!(host.clients.last().unwrap().1.rx_mbps, 1201);

        // 6. Test direct actions: Reboot refused, RadioCfg & Steer accepted
        let mut target = host.find_node(re_mac).unwrap().clone();
        let reboot_act = ActionIr { kind: ActionKind::Reboot, ..Default::default() };
        assert_eq!(eng.exec_action(&mut host, &mut target, &reboot_act), Err(VendorError::Unsupported));

        let radio_act = ActionIr {
            kind: ActionKind::RadioCfg,
            band: 1,
            set: SET_CHANNEL | SET_HTMODE,
            channel: 36,
            htmode: "HE80".to_string(),
            ..Default::default()
        };
        assert!(eng.exec_action(&mut host, &mut target, &radio_act).is_ok());

        let steer_act = ActionIr {
            kind: ActionKind::Steer,
            sta_mac: [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33],
            target_bssid: [0x50, 0xC7, 0xBF, 0xAA, 0xBB, 0xCD],
            ..Default::default()
        };
        assert!(eng.exec_action(&mut host, &mut target, &steer_act).is_ok());
    }

    #[test]
    fn wsc_m1_to_m8_and_csm_lzma_builder() {
        let mut host = MockHost::new();
        let mut eng = TplinkTpdsEngine::new();
        eng.set_persist_state(false);
        eng.set_test_salt([0x77; 16]);
        let re_mac = [0x50, 0xC7, 0xBF, 0x99, 0x88, 0x77];

        // Enrollee keypair & M1
        let mut priv_e = [0u8; MODP1536_LEN];
        priv_e[0] = 0x85;
        priv_e[MODP1536_LEN - 1] = 0x11;
        let pub_e = dh1536_pubkey(&priv_e).unwrap();
        let n1 = [0x12u8; 16];
        let mut m1 = Vec::new();
        TplinkTpdsEngine::wsc_put(&mut m1, 0x104A, &[0x10]);
        TplinkTpdsEngine::wsc_put(&mut m1, 0x1022, &[TP_WSC_MSG_M1]);
        TplinkTpdsEngine::wsc_put(&mut m1, 0x1020, &re_mac);
        TplinkTpdsEngine::wsc_put(&mut m1, 0x101A, &n1);
        TplinkTpdsEngine::wsc_put(&mut m1, 0x1032, &pub_e);
        TplinkTpdsEngine::wsc_put(&mut m1, 0x103C, &[0x03]);
        let mut cmdu_m1 = Vec::new();
        TplinkTpdsEngine::tlv_put(&mut cmdu_m1, TLV_WSC, &m1);
        assert!(eng.on_rx_cmdu(&mut host, re_mac, CMDU_AP_AUTOCFG_WSC, 10, FLAG_1905_LAST_FRAG, &cmdu_m1));
        assert_eq!(host.sent.len(), 1);

        // Verify LZMA1 CSM v1 blob structure
        let blob = TplinkTpdsEngine::build_csm_lzma_blob(&host.cfg);
        let uncomp_len = u32::from_be_bytes(blob[0..4].try_into().unwrap()) as usize;
        let lzma_len = u32::from_be_bytes(blob[4..8].try_into().unwrap()) as usize;
        assert_eq!(blob.len(), 8 + lzma_len);
        assert!(uncomp_len > 118);
        assert_eq!(&blob[8..13], &[0x00, 0x00, 0x10, 0x00, 0x00]);
    }
}
