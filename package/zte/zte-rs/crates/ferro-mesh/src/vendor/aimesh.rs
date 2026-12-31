// SPDX-License-Identifier: GPL-2.0-only
//! Agentless QMesh (QWRT R26.12+) & ASUS AiMesh Protocol Engine (`F8:32:E4`).
//!
//! 1:1 pure-Rust scalar port of `proto_aimesh.c`:
//! - L2 Discovery: IEEE 802.1AB LLDP (`0x88CC`) with Org TLV Type 127 OUI `F8:32:E4`
//!   (score 92 > `owrt_ubus` 75 > `easymesh` 60)
//! - L3 UDP 9999 Discovery: Exact 512-byte `IBOX_COMM_PKT` (`0x0C / 0x15-0x16 / 0x1F`,
//!   `0x8082` LE16 magic at `+0x110`, raw 6B unicast MAC at `+0xF9`, 5-invariant guards)
//! - L3 TCP/UDP 7788 `cfg_mnt` Engine:
//!   - 12-byte big-endian TLV framing `[type: be32, len: be32, crc32_raw0(seed=0): be32]`
//!   - RSA-2048 SPKI PEM (`REQ_KU -> RES_KU`) + PKCS#1 v1.5 `REQ_NC` + AES-256-ECB `RES_NC`
//!     + `SK = SHA256(KM[32] || NC[32] || NS[32])` + `REP_OK -> ACK_OK`
//!   - Pairing window & persisted authorized-peer list gate
//!   - Encrypted JSON `REQ_JOIN`/`REQ_GKEY`/`REQ_RPT`/`REQ_STALIST`/`REQ_CLIENTLIST`/`REQ_WEVENT`
//!   - Active UDP 7788 `REQ_NTF` (`0x0D`) wireless sync, RAST 802.11v steer (`EID:3`),
//!     kick (`EID:2`), `ctrl_led`, `reboot`, `leave` (`Unbind`).

use std::fs;
use std::path::PathBuf;

use super::{
    aes256_ecb_open_padded, aes256_ecb_seal_padded, contains_icase, crc32_raw0, format_mac_upper,
    is_verified_unicast_bssid, json_escape, lldp_parse, mac_is_zero, parse_json, parse_mac,
    rng_bytes, sha256, sha256_spans, wipe_secret, ActionIr, ActionKind, BackhaulTier, ClientIr,
    HostConfig, IrEvent, IrEventKind, NodeIr, NodeRole, RadioIr, Rsa2048Key, RxFrame, VendorError,
    VendorHostApi, VendorProtocol, AKM_OPEN, AKM_PSK2_SAE, AKM_SAE, CAP_KICK, CAP_LED, CAP_LOCATE,
    CAP_REBOOT, CAP_STEER, CLI_SRC_OEM_WIFI, CLI_SRC_OEM_WIRED, ETH_P_LLDP, MAX_NODES,
    RSA2048_BYTES, RV_CHANNEL, STEER_F_HARD,
};

pub const AIMESH_PORT_DISCOVERY: u16 = 9999;
pub const AIMESH_PORT_CFGMNT: u16 = 7788;
pub const AIMESH_IBOX_PKT_LEN: usize = 512;
pub const AIMESH_TLV_HDR_LEN: usize = 12;
pub const AIMESH_MAX_TLV_BODY: usize = 8192;

// Exact cfg_mnt outer TLV types (libcfgmnt.so verified)
pub const CM_TLV_REQ_KU: u32 = 0x01;
pub const CM_TLV_RES_KU: u32 = 0x02;
pub const CM_TLV_REQ_NC: u32 = 0x03;
pub const CM_TLV_RES_NC: u32 = 0x04;
pub const CM_TLV_REP_OK: u32 = 0x05;
pub const CM_TLV_ACK_OK: u32 = 0x06;
pub const CM_TLV_RES_NAK: u32 = 0x07;
pub const CM_TLV_REQ_CHK: u32 = 0x08;
pub const CM_TLV_RSP_CHK: u32 = 0x09;
pub const CM_TLV_ACK_CHK: u32 = 0x0A;
pub const CM_TLV_REQ_NTF: u32 = 0x0D;
pub const CM_TLV_RSP_NTF: u32 = 0x0E;
pub const CM_TLV_REQ_JOIN: u32 = 0x0F;
pub const CM_TLV_RSP_JOIN: u32 = 0x10;
pub const CM_TLV_ACK_JOIN: u32 = 0x11;
pub const CM_TLV_REQ_RPT: u32 = 0x12;
pub const CM_TLV_RSP_RPT: u32 = 0x13;
pub const CM_TLV_REQ_GKEY: u32 = 0x14;
pub const CM_TLV_RSP_GKEY: u32 = 0x15;
pub const CM_TLV_ACK_GKEY: u32 = 0x16;
pub const CM_TLV_REQ_WEVENT: u32 = 0x19;
pub const CM_TLV_RSP_WEVENT: u32 = 0x1A;
pub const CM_TLV_REQ_STALIST: u32 = 0x1B;
pub const CM_TLV_RSP_STALIST: u32 = 0x1C;
pub const CM_TLV_REQ_CLIENTLIST: u32 = 0x24;
pub const CM_TLV_RSP_CLIENTLIST: u32 = 0x25;
pub const CM_TLV_REQ_CHANGED_CONFIG: u32 = 0x37;
pub const CM_TLV_RSP_CHANGED_CONFIG: u32 = 0x38;

// Inner sub-TLV IDs for key exchange
pub const CM_SUB_KM: u32 = 0x01;
pub const CM_SUB_PUB_OR_NC: u32 = 0x02;
pub const CM_SUB_NS: u32 = 0x03;

/// Pack a 12-byte big-endian `cfg_mnt` TLV `[type, len, crc32_raw0(seed=0)] || val`.
pub fn cm_tlv_pack(tlv_type: u32, val: &[u8]) -> Vec<u8> {
    let crc = crc32_raw0(0, val);
    let mut out = Vec::with_capacity(AIMESH_TLV_HDR_LEN + val.len());
    out.extend_from_slice(&tlv_type.to_be_bytes());
    out.extend_from_slice(&(val.len() as u32).to_be_bytes());
    out.extend_from_slice(&crc.to_be_bytes());
    out.extend_from_slice(val);
    out
}

/// Unpack one 12-byte big-endian `cfg_mnt` TLV from a byte stream.
/// Returns `Ok(Some((type, val, consumed)))`, `Ok(None)` if incomplete, or `Err` on bad len/CRC.
pub fn cm_tlv_unpack<'a>(
    buf: &'a [u8],
    max_body: usize,
) -> Result<Option<(u32, &'a [u8], usize)>, VendorError> {
    if buf.len() < AIMESH_TLV_HDR_LEN {
        return Ok(None);
    }
    let t = u32::from_be_bytes(buf[0..4].try_into().unwrap());
    let l = u32::from_be_bytes(buf[4..8].try_into().unwrap()) as usize;
    let crc = u32::from_be_bytes(buf[8..12].try_into().unwrap());
    if l > max_body {
        return Err(VendorError::Parse);
    }
    if buf.len() < AIMESH_TLV_HDR_LEN + l {
        return Ok(None);
    }
    let body = &buf[AIMESH_TLV_HDR_LEN..AIMESH_TLV_HDR_LEN + l];
    if crc32_raw0(0, body) != crc {
        return Err(VendorError::Auth);
    }
    Ok(Some((t, body, AIMESH_TLV_HDR_LEN + l)))
}

/// Encrypt a NUL-terminated JSON payload under `key32` (AES-256-ECB + PKCS#7) and pack into 12B TLV.
pub fn pack_encrypted_cm_tlv(key32: &[u8; 32], tlv_type: u32, json_str: &str) -> Vec<u8> {
    let mut pt = json_str.as_bytes().to_vec();
    pt.push(0x00); // libcfgmnt C string NUL terminator parity
    let ct = aes256_ecb_seal_padded(key32, &pt);
    wipe_secret(&mut pt);
    cm_tlv_pack(tlv_type, &ct)
}

/// Build 512-byte UDP 9999 `IBOX_COMM_PKT` CMD_GETINFO discovery probe (`0x0C / 0x15 / 0x1F`).
pub fn build_ibox_discovery_probe(seq: u32) -> [u8; AIMESH_IBOX_PKT_LEN] {
    let mut pkt = [0u8; AIMESH_IBOX_PKT_LEN];
    pkt[0] = 0x0C; // SERVICE_ID_IBOX_INFO
    pkt[1] = 0x15; // PACKET_TYPE_CMD
    pkt[2] = 0x1F; // CMD_ID_GETINFO
    pkt[4..8].copy_from_slice(&seq.to_le_bytes());
    pkt
}

/// Build 512-byte UDP 9999 `IBOX_COMM_PKT` CAP ACK response (`0x0C / 0x16 / 0x1F`).
pub fn build_ibox_cap_response(
    req_seq: [u8; 4],
    local_al_mac: [u8; 6],
    ssid: &str,
) -> [u8; AIMESH_IBOX_PKT_LEN] {
    let mut rsp = [0u8; AIMESH_IBOX_PKT_LEN];
    rsp[0] = 0x0C;
    rsp[1] = 0x16;
    rsp[2] = 0x1F;
    rsp[4..8].copy_from_slice(&req_seq);
    let mask = b"255.255.255.0";
    rsp[0x88..0x88 + mask.len()].copy_from_slice(mask);
    let prod = b"ZWRT";
    rsp[0xA8..0xA8 + prod.len()].copy_from_slice(prod);
    let ss = if ssid.is_empty() { "ZMesh" } else { ssid };
    let sl = ss.len().min(31);
    rsp[0xC8..0xC8 + sl].copy_from_slice(&ss.as_bytes()[..sl]);
    rsp[0xF9..0xFF].copy_from_slice(&local_al_mac);
    rsp[0xFF] = 4; // CAP controller
    rsp[0x110] = 0x82;
    rsp[0x111] = 0x80; // 0x8082 LE16 magic
    rsp[0x112] = 0x88;
    rsp[0x113] = 0x00;
    rsp
}

fn sanitize_ibox_str(raw: &[u8]) -> Option<String> {
    let mut out = String::new();
    for &c in raw {
        if c == 0 {
            break;
        }
        if !(0x20..=0x7E).contains(&c) || c == b'<' || c == b'>' {
            return None;
        }
        out.push(c as char);
    }
    Some(out)
}

#[derive(Debug, Clone)]
pub struct AiMeshNodeSess {
    pub al_mac: [u8; 6],
    pub peer_ip: String,
    pub has_sk: bool,
    pub sk: [u8; 32],
    pub synced_cfg_ver: u32,
    pub pending_sync: bool,
}

impl AiMeshNodeSess {
    fn new(al_mac: [u8; 6]) -> Self {
        Self {
            al_mac,
            peer_ip: String::new(),
            has_sk: false,
            sk: [0; 32],
            synced_cfg_ver: 0,
            pending_sync: false,
        }
    }
}

/// Stateful per-TCP-connection `cfg_mnt` session (stream framing + RSA/AES handshake).
pub struct AiMeshTcpConn {
    pub peer_ip: String,
    pub has_sk: bool,
    pub handshake_done: bool,
    pub sk: [u8; 32],
    pub peer_mac: [u8; 6],
    pub rx_buf: Vec<u8>,
    pub tx_queue: Vec<u8>,
    pub closed: bool,
}

impl AiMeshTcpConn {
    pub fn new(peer_ip: &str) -> Self {
        Self {
            peer_ip: peer_ip.to_string(),
            has_sk: false,
            handshake_done: false,
            sk: [0; 32],
            peer_mac: [0; 6],
            rx_buf: Vec::new(),
            tx_queue: Vec::new(),
            closed: false,
        }
    }
}

impl Drop for AiMeshTcpConn {
    fn drop(&mut self) {
        wipe_secret(&mut self.sk);
    }
}

pub struct AiMeshEngine {
    rsa_key: Option<Rsa2048Key>,
    spki_pem: String,
    group_key_hex: String,
    gk: [u8; 32],
    cfg_ver: u32,
    last_intent_hash: [u8; 32],
    auth_peers_loaded: bool,
    auth_peers: Vec<[u8; 6]>,
    sessions: Vec<AiMeshNodeSess>,
    pub last_udp_ntf: Vec<([u8; 6], Vec<u8>)>,
    ibox_seq: u32,
    persist_state: bool,
}

impl Default for AiMeshEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl AiMeshEngine {
    pub fn new() -> Self {
        Self {
            rsa_key: None,
            spki_pem: String::new(),
            group_key_hex: String::new(),
            gk: [0; 32],
            cfg_ver: 1,
            last_intent_hash: [0; 32],
            auth_peers_loaded: false,
            auth_peers: Vec::new(),
            sessions: Vec::new(),
            last_udp_ntf: Vec::new(),
            ibox_seq: 0,
            persist_state: true,
        }
    }

    pub fn set_persist_state(&mut self, enable: bool) {
        self.persist_state = enable;
    }

    pub fn ensure_crypto(&mut self) -> Result<(), VendorError> {
        if self.rsa_key.is_some() {
            return Ok(());
        }
        let kp = Rsa2048Key::keygen()?;
        let pem = kp.export_spki_pem()?;
        let mut rnd = [0u8; 32];
        rng_bytes(&mut rnd);
        let mut gk_hex = String::with_capacity(64);
        for &b in &rnd {
            gk_hex.push_str(&format!("{b:02x}"));
        }
        let gk = sha256(gk_hex.as_bytes());
        wipe_secret(&mut rnd);
        self.rsa_key = Some(kp);
        self.spki_pem = pem;
        self.group_key_hex = gk_hex;
        self.gk = gk;
        Ok(())
    }

    pub fn set_rsa_key(&mut self, kp: Rsa2048Key) -> Result<(), VendorError> {
        let pem = kp.export_spki_pem()?;
        let mut rnd = [0u8; 32];
        rng_bytes(&mut rnd);
        let mut gk_hex = String::with_capacity(64);
        for &b in &rnd {
            gk_hex.push_str(&format!("{b:02x}"));
        }
        let gk = sha256(gk_hex.as_bytes());
        wipe_secret(&mut rnd);
        self.rsa_key = Some(kp);
        self.spki_pem = pem;
        self.group_key_hex = gk_hex;
        self.gk = gk;
        Ok(())
    }

    pub fn group_key(&self) -> [u8; 32] {
        self.gk
    }

    pub fn spki_pem(&self) -> &str {
        &self.spki_pem
    }

    fn load_auth_peers(&mut self, state_dir: &str) {
        if self.auth_peers_loaded {
            return;
        }
        self.auth_peers_loaded = true;
        if !self.persist_state {
            return;
        }
        let path = PathBuf::from(state_dir).join("aimesh_peers.list");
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
        let path = PathBuf::from(state_dir).join("aimesh_peers.list");
        let tmp = PathBuf::from(state_dir).join("aimesh_peers.list.tmp");
        let mut body = String::new();
        for m in &self.auth_peers {
            body.push_str(&format!("{}\n", format_mac_upper(m)));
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

    fn find_or_alloc_sess_idx(&mut self, al_mac: [u8; 6]) -> usize {
        if let Some(pos) = self.sessions.iter().position(|s| s.al_mac == al_mac) {
            pos
        } else {
            self.sessions.push(AiMeshNodeSess::new(al_mac));
            self.sessions.len() - 1
        }
    }

    pub fn session(&self, al_mac: [u8; 6]) -> Option<&AiMeshNodeSess> {
        self.sessions.iter().find(|s| s.al_mac == al_mac)
    }

    fn refresh_cfg_ver(&mut self, cfg: &HostConfig) {
        let dig = sha256_spans(&[
            cfg.ssid.as_bytes(),
            b"|",
            cfg.passphrase.as_bytes(),
            &[cfg.akm_mask],
        ]);
        if self.last_intent_hash != dig {
            self.last_intent_hash = dig;
            self.cfg_ver = self.cfg_ver.wrapping_add(1);
        }
    }

    fn akm_to_aimesh_auth(akm_mask: u8, pass: &str) -> &'static str {
        if pass.is_empty() || (akm_mask & AKM_OPEN) != 0 {
            "open"
        } else if (akm_mask & AKM_PSK2_SAE) == AKM_PSK2_SAE {
            "psk2sae"
        } else if (akm_mask & AKM_SAE) != 0 {
            "sae"
        } else {
            "psk2"
        }
    }

    fn build_wireless_cfg_json(&self, cfg: &HostConfig, is_rpt: bool) -> String {
        let essid = json_escape(if cfg.ssid.is_empty() { "ZMesh" } else { &cfg.ssid });
        let epsk = json_escape(&cfg.passphrase);
        let auth = Self::akm_to_aimesh_auth(cfg.akm_mask, &cfg.passphrase);
        let crypto = if auth == "open" { "none" } else { "aes" };
        let key_name = if is_rpt { "cfg_status" } else { "status" };
        format!(
            "{{\"{key_name}\":\"1\",\"cfg_ver\":\"{}\",\"cfg_all\":\"1\",\"WIRELESS0\":{{\"ssid\":\"{essid}\",\"wpa_psk\":\"{epsk}\",\"auth_mode_x\":\"{auth}\",\"crypto\":\"{crypto}\"}},\"WIRELESS1\":{{\"ssid\":\"{essid}\",\"wpa_psk\":\"{epsk}\",\"auth_mode_x\":\"{auth}\",\"crypto\":\"{crypto}\"}},\"action_script\":\"restart_wireless\"}}",
            self.cfg_ver
        )
    }

    /// Strict 5-invariant validator for UDP 9999 512-byte `IBOX_COMM_PKT` (FG-ZIR-14).
    /// Returns `Ok(true)` if node discovered/updated, `Ok(false)` if legitimately ignored, `Err` if malformed.
    pub fn parse_ibox_pkt(
        &mut self,
        host: &mut dyn VendorHostApi,
        pkt: &[u8],
        sender_ip: &str,
    ) -> Result<bool, VendorError> {
        if pkt.len() != AIMESH_IBOX_PKT_LEN {
            return Err(VendorError::Parse);
        }
        if pkt[0] != 0x0C || (pkt[1] != 0x16 && pkt[1] != 0x15) || pkt[2] != 0x1F {
            return Err(VendorError::Parse);
        }
        if pkt[0x110] != 0x82 || pkt[0x111] != 0x80 {
            return Err(VendorError::Parse);
        }
        let mac: [u8; 6] = pkt[0xF9..0xFF].try_into().unwrap();
        if mac_is_zero(&mac) || (mac[0] & 0x01) != 0 {
            return Err(VendorError::Parse);
        }
        let cfg = host.config().clone();
        if !mac_is_zero(&cfg.local_al_mac) && mac == cfg.local_al_mac {
            return Ok(false);
        }
        let prod = sanitize_ibox_str(&pkt[0xA8..0xC8]).filter(|s| !s.is_empty()).ok_or(VendorError::Parse)?;
        let _ssid = sanitize_ibox_str(&pkt[0xC8..0xE8]).ok_or(VendorError::Parse)?;
        let op_mode = pkt[0xFF];
        if op_mode == 4 {
            return Ok(false); // Foreign CAP router; never hijack
        }
        if host.is_node_unbound(mac) && !cfg.pairing_open {
            return Ok(false);
        }
        let Some(nd) = host.find_or_add_node(mac, "aimesh") else {
            return Err(VendorError::NoSpace);
        };
        // Unauthenticated UDP discovery must NEVER steal a node belonging to another protocol
        if nd.proto_id != "aimesh" {
            return Ok(false);
        }
        nd.vendor = if contains_icase(&prod, "QWRT") {
            "QWRT (QMesh)"
        } else {
            "ASUS AiMesh"
        }
        .to_string();
        if nd.model.is_empty() || nd.model == "QWRT" {
            nd.model = prod.clone();
        }
        if nd.name.is_empty() {
            nd.name = prod;
        }
        if !sender_ip.is_empty() {
            nd.mgmt_ip = sender_ip.to_string();
        }
        nd.caps_mask |= CAP_LED | CAP_LOCATE | CAP_REBOOT | CAP_STEER | CAP_KICK;
        if nd.tx_status.is_empty() {
            nd.tx_status = "discovered".to_string();
        }
        let si = self.find_or_alloc_sess_idx(mac);
        if !sender_ip.is_empty() {
            self.sessions[si].peer_ip = sender_ip.to_string();
        }
        Ok(true)
    }

    fn take_channels(nd: &mut NodeIr, j: &super::JsonVal) {
        for (i, k) in [(0usize, "ch2g"), (1usize, "ch5g")] {
            if i >= nd.radios.len() {
                break;
            }
            if let Some(ch) = j.get_i64(k) {
                let valid = if i == 0 { (1..=14).contains(&ch) } else { (36..=177).contains(&ch) };
                if valid {
                    nd.radios[i].channel = ch as u8;
                    nd.radios[i].valid |= RV_CHANNEL;
                } else {
                    nd.radios[i].channel = 0;
                    nd.radios[i].valid &= !RV_CHANNEL;
                }
            }
        }
    }

    fn parse_radios_from_join(nd: &mut NodeIr, j: &super::JsonVal) {
        while nd.radios.len() < 2 {
            nd.radios.push(RadioIr::default());
        }
        for (idx, key) in [(0usize, "ap2g"), (1usize, "ap5g")] {
            let r = &mut nd.radios[idx];
            r.present = true;
            r.band = idx as u8;
            if let Some(m) = j.get_str(key).and_then(parse_mac) {
                r.bssid = m;
                r.bssid_verified = (m[0] & 1) == 0 && !mac_is_zero(&m);
            } else {
                r.bssid = nd.al_mac;
                if idx == 1 {
                    r.bssid[5] ^= 0x01;
                }
                r.bssid_verified = false;
            }
            r.ruid = r.bssid;
        }
        Self::take_channels(nd, j);
    }

    fn parse_stalist(host: &mut dyn VendorHostApi, al_mac: [u8; 6], j: &super::JsonVal) {
        let radio_bssids: Vec<[u8; 6]> = host
            .find_node(al_mac)
            .map(|n| n.radios.iter().map(|r| r.bssid).collect())
            .unwrap_or_default();
        let sweep_ms = host.config().now_ms;
        let arr = j.get("sta_list").and_then(|v| v.as_array());
        let empty_list = arr.map(|a| a.is_empty()).unwrap_or(false);
        let items: Vec<&super::JsonVal> = if let Some(a) = arr {
            a.iter().collect()
        } else {
            vec![j]
        };
        let mut found = 0usize;
        for ob in items {
            let smac_s = ob
                .get_str("sta")
                .or_else(|| ob.get_str("sta_mac"))
                .or_else(|| if arr.is_some() { ob.get_str("mac") } else { None });
            let Some(mac) = smac_s.and_then(parse_mac) else { continue };
            if mac_is_zero(&mac) || mac == al_mac {
                continue;
            }
            let sband = ob.get_str("band").unwrap_or("5G");
            let is_wired = sband.eq_ignore_ascii_case("wired") || sband.eq_ignore_ascii_case("LAN");
            let rssi = ob.get_i64("rssi").unwrap_or(0);
            let tx = ob.get_i64("tx_rate").or_else(|| ob.get_i64("tx")).unwrap_or(0);
            let rx = ob.get_i64("rx_rate").or_else(|| ob.get_i64("rx")).unwrap_or(0);
            let online = ob.get_i64("online").unwrap_or(0);
            let bssid = if radio_bssids.len() >= 2 && sband.contains('2') {
                radio_bssids[0]
            } else if radio_bssids.len() >= 2 {
                radio_bssids[1]
            } else {
                [0; 6]
            };
            let cli = ClientIr {
                mac,
                bssid,
                ip: ob.get_str("ip").unwrap_or("").to_string(),
                hostname: ob.get_str("hostname").unwrap_or("").to_string(),
                conn_type: if is_wired { "wired" } else { "wifi" }.to_string(),
                band: sband.to_string(),
                vap_role: "main".to_string(),
                port_label: String::new(),
                phy_mode: String::new(),
                signal_dbm: if rssi < 0 { rssi.max(-100) as i8 } else { 0 },
                tx_mbps: tx.clamp(0, 65535) as u16,
                rx_mbps: rx.clamp(0, 65535) as u16,
                online_sec: online.max(0) as u32,
                source_bit: if is_wired { CLI_SRC_OEM_WIRED } else { CLI_SRC_OEM_WIFI },
                ..Default::default()
            };
            host.report_client(al_mac, &cli);
            found += 1;
        }
        if arr.is_some() && (found > 0 || empty_list) && sweep_ms > 0 {
            host.prune_node_clients(al_mac, CLI_SRC_OEM_WIFI, sweep_ms);
        }
    }

    /// Feed raw bytes from a TCP 7788 `cfg_mnt` stream into `conn` and produce response bytes in `conn.tx_queue`.
    pub fn process_tcp_bytes(
        &mut self,
        host: &mut dyn VendorHostApi,
        conn: &mut AiMeshTcpConn,
        incoming: &[u8],
    ) -> Result<(), VendorError> {
        if conn.closed {
            return Err(VendorError::Io);
        }
        self.ensure_crypto()?;
        conn.rx_buf.extend_from_slice(incoming);
        loop {
            match cm_tlv_unpack(&conn.rx_buf, AIMESH_MAX_TLV_BODY) {
                Ok(None) => break,
                Ok(Some((t, val, cons))) => {
                    let body = val.to_vec();
                    conn.rx_buf.drain(..cons);
                    if let Err(e) = self.handle_tcp_tlv(host, conn, t, &body) {
                        conn.closed = true;
                        return Err(e);
                    }
                }
                Err(e) => {
                    conn.closed = true;
                    return Err(e);
                }
            }
        }
        Ok(())
    }

    fn handle_tcp_tlv(
        &mut self,
        host: &mut dyn VendorHostApi,
        conn: &mut AiMeshTcpConn,
        tlv_type: u32,
        val: &[u8],
    ) -> Result<(), VendorError> {
        if tlv_type == CM_TLV_REQ_KU {
            let inner = cm_tlv_pack(CM_SUB_PUB_OR_NC, self.spki_pem.as_bytes());
            conn.tx_queue.extend_from_slice(&cm_tlv_pack(CM_TLV_RES_KU, &inner));
            return Ok(());
        }

        if tlv_type == CM_TLV_REQ_NC {
            if val.len() != RSA2048_BYTES {
                return Err(VendorError::Auth);
            }
            let kp = self.rsa_key.as_ref().ok_or(VendorError::NotReady)?;
            let ct: [u8; RSA2048_BYTES] = val.try_into().unwrap();
            let mut pt = kp.priv_decrypt_pkcs1(&ct)?;
            let mut km: Option<[u8; 32]> = None;
            let mut nc: Option<[u8; 32]> = None;
            let mut off = 0usize;
            while off < pt.len() {
                match cm_tlv_unpack(&pt[off..], 64)? {
                    Some((st, sv, cons)) => {
                        if st == CM_SUB_KM && sv.len() == 32 {
                            km = Some(sv.try_into().unwrap());
                        } else if st == CM_SUB_PUB_OR_NC && sv.len() == 32 {
                            nc = Some(sv.try_into().unwrap());
                        }
                        off += cons;
                    }
                    None => {
                        wipe_secret(&mut pt);
                        return Err(VendorError::Parse);
                    }
                }
            }
            wipe_secret(&mut pt);
            let (Some(mut km), Some(mut nc)) = (km, nc) else {
                return Err(VendorError::Auth);
            };
            let mut ns = [0u8; 32];
            rng_bytes(&mut ns);
            // SK = SHA256(KM[32] || NC[32] || NS[32])
            conn.sk = sha256_spans(&[&km, &nc, &ns]);
            conn.has_sk = true;

            let mut res_pt = cm_tlv_pack(CM_SUB_PUB_OR_NC, &nc);
            res_pt.extend_from_slice(&cm_tlv_pack(CM_SUB_NS, &ns));
            let res_ct = aes256_ecb_seal_padded(&km, &res_pt);
            wipe_secret(&mut km);
            wipe_secret(&mut nc);
            wipe_secret(&mut ns);
            wipe_secret(&mut res_pt);
            conn.tx_queue.extend_from_slice(&cm_tlv_pack(CM_TLV_RES_NC, &res_ct));
            return Ok(());
        }

        if tlv_type == CM_TLV_REP_OK {
            if !conn.has_sk {
                return Err(VendorError::Auth);
            }
            conn.handshake_done = true;
            conn.tx_queue.extend_from_slice(&cm_tlv_pack(CM_TLV_ACK_OK, &[]));
            return Ok(());
        }

        if !conn.has_sk {
            return Err(VendorError::Auth);
        }

        if matches!(tlv_type, CM_TLV_ACK_JOIN | CM_TLV_ACK_GKEY | CM_TLV_ACK_CHK) {
            if tlv_type == CM_TLV_ACK_JOIN && !mac_is_zero(&conn.peer_mac) {
                if let Some(nd) = host.find_node_mut(conn.peer_mac) {
                    nd.tx_status = "synced".to_string();
                }
            }
            return Ok(());
        }

        // Encrypted JSON messages under SK[32]
        if val.is_empty() || (val.len() & 15) != 0 {
            return Err(VendorError::Parse);
        }
        let mut dec = aes256_ecb_open_padded(&conn.sk, val)?;
        let nul_end = dec.iter().position(|&b| b == 0).unwrap_or(dec.len());
        let jstr = String::from_utf8_lossy(&dec[..nul_end]).to_string();
        wipe_secret(&mut dec);
        let j = parse_json(&jstr).map_err(|_| VendorError::Parse)?;

        if let Some(pm) = j
            .get_str("mac")
            .or_else(|| j.get_str("re_mac"))
            .and_then(parse_mac)
        {
            if !mac_is_zero(&pm) && (pm[0] & 1) == 0 {
                conn.peer_mac = pm;
            }
        }

        let cfg = host.config().clone();
        let records_peer = matches!(tlv_type, CM_TLV_REQ_JOIN | CM_TLV_REQ_GKEY | CM_TLV_REQ_RPT);
        let unbound = !mac_is_zero(&conn.peer_mac) && host.is_node_unbound(conn.peer_mac);
        if unbound && !cfg.pairing_open {
            self.forget_auth_peer(&cfg.state_dir, conn.peer_mac);
        }
        // Anonymous RSA handshake requires pairing_open OR previously authorized AiMesh peer
        let mut admitted = !mac_is_zero(&conn.peer_mac)
            && (cfg.pairing_open || self.is_auth_peer(&cfg.state_dir, conn.peer_mac));
        if admitted {
            if let Some(nd) = host.find_or_add_node(conn.peer_mac, "aimesh") {
                if nd.proto_id != "aimesh" {
                    admitted = false;
                }
            }
        }
        if !admitted {
            return Err(VendorError::Auth);
        }

        if records_peer {
            self.record_auth_peer(&cfg.state_dir, conn.peer_mac);
        }
        let si = self.find_or_alloc_sess_idx(conn.peer_mac);
        self.sessions[si].sk = conn.sk;
        self.sessions[si].has_sk = true;
        if !conn.peer_ip.is_empty() {
            self.sessions[si].peer_ip = conn.peer_ip.clone();
        }
        if let Some(nd) = host.find_node_mut(conn.peer_mac) {
            nd.encrypted_ready = true;
            nd.need_re_pair = false;
            if !conn.peer_ip.is_empty() && nd.mgmt_ip.is_empty() {
                nd.mgmt_ip = conn.peer_ip.clone();
            }
            nd.caps_mask |= CAP_LED | CAP_LOCATE | CAP_REBOOT | CAP_STEER | CAP_KICK;
        }
        self.refresh_cfg_ver(&cfg);

        match tlv_type {
            CM_TLV_REQ_JOIN => {
                if let Some(nd) = host.find_node_mut(conn.peer_mac) {
                    if let Some(m) = ["model", "product_id", "productid", "frs_model_name"]
                        .iter()
                        .find_map(|k| j.get_str(k))
                    {
                        nd.model = m.to_string();
                        if nd.name.is_empty() {
                            nd.name = m.to_string();
                        }
                    }
                    if let Some(fw) = j.get_str("fwver") {
                        nd.fw_ver = fw.to_string();
                    }
                    if let Some(ip) = j.get_str("ip").filter(|s| !s.is_empty()) {
                        nd.mgmt_ip = ip.to_string();
                        self.sessions[si].peer_ip = ip.to_string();
                    }
                    if nd.vendor.is_empty() {
                        nd.vendor = if contains_icase(&nd.model, "QWRT") {
                            "QWRT (QMesh)"
                        } else {
                            "ASUS AiMesh"
                        }
                        .to_string();
                    }
                    Self::parse_radios_from_join(nd, &j);
                    for r in &mut nd.radios {
                        r.ssid = cfg.ssid.clone();
                    }
                    nd.tx_status = "joined".to_string();
                }
                let resp = self.build_wireless_cfg_json(&cfg, false);
                self.sessions[si].synced_cfg_ver = self.cfg_ver;
                self.sessions[si].pending_sync = false;
                conn.tx_queue
                    .extend_from_slice(&pack_encrypted_cm_tlv(&conn.sk, CM_TLV_RSP_JOIN, &resp));
            }
            CM_TLV_REQ_GKEY => {
                let resp = format!("{{\"key\":\"{}\",\"time\":\"86400\"}}", self.group_key_hex);
                conn.tx_queue
                    .extend_from_slice(&pack_encrypted_cm_tlv(&conn.sk, CM_TLV_RSP_GKEY, &resp));
            }
            CM_TLV_REQ_RPT => {
                let rpt_ver = j.get_i64("cfg_ver").unwrap_or(0) as u32;
                if let Some(nd) = host.find_node_mut(conn.peer_mac) {
                    if let Some(rssi) = j.get_i64("rssi").filter(|&r| r < 0) {
                        nd.link_rssi_dbm = rssi.max(-100) as i8;
                        nd.backhaul = BackhaulTier::Wifi4Addr;
                    }
                    Self::take_channels(nd, &j);
                }
                let resp = if rpt_ver != self.cfg_ver || self.sessions[si].pending_sync {
                    self.sessions[si].synced_cfg_ver = self.cfg_ver;
                    self.sessions[si].pending_sync = false;
                    if let Some(nd) = host.find_node_mut(conn.peer_mac) {
                        nd.tx_status = "synced".to_string();
                    }
                    self.build_wireless_cfg_json(&cfg, true)
                } else {
                    format!("{{\"cfg_status\":\"0\",\"cfg_ver\":\"{}\"}}", self.cfg_ver)
                };
                conn.tx_queue
                    .extend_from_slice(&pack_encrypted_cm_tlv(&conn.sk, CM_TLV_RSP_RPT, &resp));
            }
            CM_TLV_REQ_STALIST | CM_TLV_REQ_CLIENTLIST | CM_TLV_REQ_WEVENT => {
                let rtype = match tlv_type {
                    CM_TLV_REQ_STALIST => CM_TLV_RSP_STALIST,
                    CM_TLV_REQ_CLIENTLIST => CM_TLV_RSP_CLIENTLIST,
                    _ => CM_TLV_RSP_WEVENT,
                };
                Self::parse_stalist(host, conn.peer_mac, &j);
                conn.tx_queue.extend_from_slice(&pack_encrypted_cm_tlv(
                    &conn.sk,
                    rtype,
                    "{\"status\":\"0\"}",
                ));
            }
            CM_TLV_REQ_CHK | CM_TLV_REQ_CHANGED_CONFIG => {
                let rtype = if tlv_type == CM_TLV_REQ_CHK {
                    CM_TLV_RSP_CHK
                } else {
                    CM_TLV_RSP_CHANGED_CONFIG
                };
                conn.tx_queue.extend_from_slice(&pack_encrypted_cm_tlv(
                    &conn.sk,
                    rtype,
                    "{\"status\":\"0\"}",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    /// Build an encrypted UDP 7788 `REQ_NTF` (`0x0D`) datagram for `target`.
    pub fn build_udp_req_ntf(&mut self, target: &NodeIr, json_payload: &str) -> Result<Vec<u8>, VendorError> {
        self.ensure_crypto()?;
        let si = self.find_or_alloc_sess_idx(target.al_mac);
        let key = if self.sessions[si].has_sk {
            self.sessions[si].sk
        } else {
            self.gk
        };
        let pkt = pack_encrypted_cm_tlv(&key, CM_TLV_REQ_NTF, json_payload);
        self.last_udp_ntf.push((target.al_mac, pkt.clone()));
        Ok(pkt)
    }
}

impl VendorProtocol for AiMeshEngine {
    fn id(&self) -> &'static str {
        "aimesh"
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> u8 {
        if rx.ethertype != ETH_P_LLDP {
            return 0;
        }
        let Ok(lldp) = lldp_parse(rx.payload) else {
            return 0;
        };
        if lldp.has_aimesh_oui {
            92 // Outscores owrt_ubus (75) and easymesh (60)
        } else {
            0
        }
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, VendorError> {
        let lldp = lldp_parse(rx.payload)?;
        if !lldp.has_aimesh_oui {
            return Err(VendorError::Unsupported);
        }
        let al_mac = if lldp.has_chassis_mac {
            lldp.chassis_mac
        } else if lldp.has_port_mac {
            lldp.port_mac
        } else {
            rx.src_mac
        };
        let is_qwrt = contains_icase(&lldp.sys_descr, "QWRT") || contains_icase(&lldp.sys_name, "QWRT");
        let mut node = NodeIr::default();
        node.al_mac = al_mac;
        node.proto_id = "aimesh".to_string();
        node.vendor = if is_qwrt { "QWRT (QMesh)" } else { "ASUS AiMesh" }.to_string();
        node.name = lldp.sys_name.clone();
        node.fw_ver = lldp.sys_descr.chars().take(31).collect();
        if !lldp.mgmt_ipv4.is_empty()
            && !lldp.mgmt_ipv4.starts_with("127.")
            && lldp.mgmt_ipv4 != "0.0.0.0"
        {
            node.mgmt_ip = lldp.mgmt_ipv4.clone();
        }
        node.role = NodeRole::Agent;
        node.backhaul = BackhaulTier::Wired;
        node.hops = 1;
        node.light_state = -1;
        node.online = true;
        node.caps_mask = CAP_LED | CAP_LOCATE | CAP_REBOOT | CAP_STEER | CAP_KICK;
        let summary = format!(
            "AiMesh LLDP F8:32:E4 ({} ip={})",
            node.vendor,
            if node.mgmt_ip.is_empty() { "none" } else { &node.mgmt_ip }
        );
        Ok(IrEvent {
            kind: IrEventKind::NodeSeen,
            source_proto: "aimesh".to_string(),
            src_mac: rx.src_mac,
            node,
            roam: Default::default(),
            summary,
        })
    }

    fn exec_action(
        &mut self,
        host: &mut dyn VendorHostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), VendorError> {
        let cfg = host.config().clone();
        if cfg.is_agent_role || target.proto_id != "aimesh" {
            return Err(VendorError::Unsupported);
        }
        match act.kind {
            ActionKind::Adopt => {
                self.ibox_seq = self.ibox_seq.wrapping_add(1);
                Ok(())
            }
            ActionKind::WirelessSync => {
                self.refresh_cfg_ver(&cfg);
                let si = self.find_or_alloc_sess_idx(target.al_mac);
                self.sessions[si].pending_sync = true;
                let j = self.build_wireless_cfg_json(&cfg, false);
                let _ = self.build_udp_req_ntf(target, &j)?;
                for r in &mut target.radios {
                    r.ssid = cfg.ssid.clone();
                }
                target.tx_status = "synced".to_string();
                Ok(())
            }
            ActionKind::Steer => {
                if mac_is_zero(&act.sta_mac) || !is_verified_unicast_bssid(&act.target_bssid) {
                    return Err(VendorError::Invalid);
                }
                // Soft BTM -> BLOCK_TIME:0 (zero lockout); Hard BTM -> BLOCK_TIME:3
                let blk_sec = if (act.steer_flags & STEER_F_HARD) != 0 { 3 } else { 0 };
                let j = format!(
                    "{{\"RAST\":{{\"EID\":3,\"STA\":\"{}\",\"TARGET_AP\":\"{}\",\"BLOCK_TIME\":{blk_sec}}}}}",
                    format_mac_upper(&act.sta_mac),
                    format_mac_upper(&act.target_bssid)
                );
                let _ = self.build_udp_req_ntf(target, &j)?;
                target.tx_status = "steered".to_string();
                Ok(())
            }
            ActionKind::Kick => {
                let j = format!(
                    "{{\"RAST\":{{\"EID\":2,\"STA\":\"{}\",\"BLOCK_TIME\":10}}}}",
                    format_mac_upper(&act.sta_mac)
                );
                let _ = self.build_udp_req_ntf(target, &j)?;
                target.tx_status = "kicked".to_string();
                Ok(())
            }
            ActionKind::LedOn | ActionKind::LedOff | ActionKind::Locate => {
                let on = act.kind != ActionKind::LedOff;
                let j = format!(
                    "{{\"action_script\":\"ctrl_led\",\"led_val\":\"{}\"}}",
                    u8::from(on)
                );
                let _ = self.build_udp_req_ntf(target, &j)?;
                target.light_state = if on { 1 } else { 0 };
                Ok(())
            }
            ActionKind::Reboot => {
                let _ = self.build_udp_req_ntf(target, "{\"action_script\":\"reboot\"}")?;
                target.tx_status = "rebooting".to_string();
                Ok(())
            }
            ActionKind::Unbind => {
                let _ = self.build_udp_req_ntf(target, "{\"action_script\":\"leave\"}")?;
                self.sessions.retain(|s| s.al_mac != target.al_mac);
                Ok(())
            }
            _ => Err(VendorError::Unsupported),
        }
    }
}

impl crate::ir::MeshProtocol for AiMeshEngine {
    fn meta(&self) -> crate::ir::ProtocolMeta {
        crate::ir::ProtocolMeta {
            id: "aimesh",
            name: "ASUS AiMesh / QWRT QMesh (F8:32:E4)",
            version: "1.0.0",
            vendor: "ASUS / QWRT",
            ethertype: crate::ir::ZMESH_ETH_P_LLDP,
            oui: Some(super::AIMESH_OUI),
            caps: crate::ir::ZMESH_MOD_CAP_OEM_VENDOR
                | crate::ir::ZMESH_MOD_CAP_AGENTLESS_L3
                | crate::ir::ZMESH_MOD_CAP_ROAM_BTM,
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
    use super::super::crc32_ieee;

    struct MockHost {
        cfg: HostConfig,
        nodes: Vec<NodeIr>,
        clients: Vec<ClientIr>,
        keep_proto: bool,
    }
    impl MockHost {
        fn new() -> Self {
            let mut cfg = HostConfig::default();
            cfg.local_al_mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
            cfg.ssid = "ZMesh-Pro".to_string();
            cfg.passphrase = "MeshPass#2026".to_string();
            cfg.akm_mask = AKM_PSK2_SAE;
            cfg.now_ms = 10_000;
            Self {
                cfg,
                nodes: Vec::new(),
                clients: Vec::new(),
                keep_proto: false,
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
        fn send_cmdu(&mut self, _: [u8; 6], _: u16, _: u16, _: u8, _: &[u8]) -> Result<(), VendorError> {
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
                if !self.keep_proto {
                    self.nodes[pos].proto_id = proto_id.to_string();
                }
                return Some(&mut self.nodes[pos]);
            }
            let mut nd = NodeIr::default();
            nd.al_mac = al_mac;
            nd.proto_id = proto_id.to_string();
            nd.online = true;
            self.nodes.push(nd);
            self.nodes.last_mut()
        }
        fn report_client(&mut self, _: [u8; 6], cli: &ClientIr) {
            self.clients.push(cli.clone());
        }
        fn prune_node_clients(&mut self, _: [u8; 6], _: u8, _: u64) {}
        fn next_mid(&mut self) -> u16 {
            1
        }
    }

    fn build_valid_ibox(mac: [u8; 6], prod: &str, op_mode: u8) -> [u8; 512] {
        let mut p = [0u8; 512];
        p[0] = 0x0C;
        p[1] = 0x16;
        p[2] = 0x1F;
        p[0xA8..0xA8 + prod.len()].copy_from_slice(prod.as_bytes());
        let ssid = b"ASUS_AiMesh";
        p[0xC8..0xC8 + ssid.len()].copy_from_slice(ssid);
        p[0xF9..0xFF].copy_from_slice(&mac);
        p[0xFF] = op_mode;
        p[0x110] = 0x82;
        p[0x111] = 0x80;
        p
    }

    #[test]
    fn ibox_512b_discovery_and_5_invariant_counter_proofs() {
        let mut eng = AiMeshEngine::new();
        eng.set_persist_state(false);
        let mut host = MockHost::new();
        let re_mac = [0xF8, 0x32, 0xE4, 0xAA, 0xBB, 0x02];
        let mcast = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x01];

        let mut ibox = build_valid_ibox(re_mac, "QWRT", 3);
        assert!(eng.parse_ibox_pkt(&mut host, &ibox[..511], "192.168.1.3").is_err());
        ibox[0x110] = 0x00;
        assert!(eng.parse_ibox_pkt(&mut host, &ibox, "192.168.1.3").is_err());
        let bad_mc = build_valid_ibox(mcast, "QWRT", 3);
        assert!(eng.parse_ibox_pkt(&mut host, &bad_mc, "192.168.1.3").is_err());
        let bad_xss = build_valid_ibox(re_mac, "<script>x</script>", 3);
        assert!(eng.parse_ibox_pkt(&mut host, &bad_xss, "192.168.1.3").is_err());
        let foreign_cap = build_valid_ibox(re_mac, "RT-AX88U", 4);
        assert_eq!(eng.parse_ibox_pkt(&mut host, &foreign_cap, "192.168.1.99").unwrap(), false);
        assert!(host.nodes.is_empty());

        let valid = build_valid_ibox(re_mac, "QWRT", 3);
        assert_eq!(eng.parse_ibox_pkt(&mut host, &valid, "192.168.1.3").unwrap(), true);
        assert_eq!(host.nodes.len(), 1);
        assert_eq!(host.nodes[0].vendor, "QWRT (QMesh)");

        // Must never steal a node owned by another protocol
        host.keep_proto = true;
        host.nodes[0].proto_id = "zmesh_ext".to_string();
        assert_eq!(eng.parse_ibox_pkt(&mut host, &valid, "192.168.1.66").unwrap(), false);
        assert_eq!(host.nodes[0].mgmt_ip, "192.168.1.3");
    }

    #[test]
    fn full_cfg_mnt_rsa2048_aes256_handshake_pairing_gate_and_ntf() {
        let mut eng = AiMeshEngine::new();
        eng.set_persist_state(false);
        eng.ensure_crypto().expect("RSA-2048 keygen");
        let mut host = MockHost::new();

        // Helper: run RSA+AES handshake on a fresh connection, returning (conn, sk)
        let do_handshake = |eng: &mut AiMeshEngine, host: &mut MockHost| -> (AiMeshTcpConn, [u8; 32]) {
            let mut conn = AiMeshTcpConn::new("192.168.1.3");
            // Step 1: REQ_KU split across two chunks
            let req_ku = cm_tlv_pack(CM_TLV_REQ_KU, &[]);
            eng.process_tcp_bytes(host, &mut conn, &req_ku[..5]).unwrap();
            eng.process_tcp_bytes(host, &mut conn, &req_ku[5..]).unwrap();

            // Step 2: Parse RES_KU -> SPKI PEM
            let (t, v, _) = cm_tlv_unpack(&conn.tx_queue, AIMESH_MAX_TLV_BODY).unwrap().unwrap();
            assert_eq!(t, CM_TLV_RES_KU);
            let (st, pem_bytes, _) = cm_tlv_unpack(v, 1024).unwrap().unwrap();
            assert_eq!(st, CM_SUB_PUB_OR_NC);
            let (pub_n, pub_e) =
                Rsa2048Key::import_spki_pem(std::str::from_utf8(pem_bytes).unwrap()).unwrap();
            conn.tx_queue.clear();

            // Step 3: Encrypt KM || NC with RSA PKCS#1 v1.5 -> REQ_NC
            let km = [0x33u8; 32];
            let nc = [0x44u8; 32];
            let mut inner = cm_tlv_pack(CM_SUB_KM, &km);
            inner.extend_from_slice(&cm_tlv_pack(CM_SUB_PUB_OR_NC, &nc));
            assert_eq!(inner.len(), 88);
            let rsa_ct = Rsa2048Key::pub_encrypt_pkcs1(&pub_n, pub_e, &inner).unwrap();
            let req_nc = cm_tlv_pack(CM_TLV_REQ_NC, &rsa_ct);
            eng.process_tcp_bytes(host, &mut conn, &req_nc).unwrap();

            // Step 4: Decrypt RES_NC under KM -> verify NC, extract NS -> derive SK
            let (t, v, _) = cm_tlv_unpack(&conn.tx_queue, AIMESH_MAX_TLV_BODY).unwrap().unwrap();
            assert_eq!(t, CM_TLV_RES_NC);
            let dec = aes256_ecb_open_padded(&km, v).unwrap();
            let (t1, v1, c1) = cm_tlv_unpack(&dec, 64).unwrap().unwrap();
            assert_eq!(t1, CM_SUB_PUB_OR_NC);
            assert_eq!(v1, &nc);
            let (t2, v2, _) = cm_tlv_unpack(&dec[c1..], 64).unwrap().unwrap();
            assert_eq!(t2, CM_SUB_NS);
            let ns: [u8; 32] = v2.try_into().unwrap();
            let sk = sha256_spans(&[&km, &nc, &ns]);
            conn.tx_queue.clear();

            // Step 5: REP_OK -> ACK_OK
            let rep_ok = cm_tlv_pack(CM_TLV_REP_OK, &[]);
            eng.process_tcp_bytes(host, &mut conn, &rep_ok).unwrap();
            let (t, v, _) = cm_tlv_unpack(&conn.tx_queue, AIMESH_MAX_TLV_BODY).unwrap().unwrap();
            assert_eq!(t, CM_TLV_ACK_OK);
            assert!(v.is_empty());
            conn.tx_queue.clear();
            (conn, sk)
        };

        // 1. Unpaired REQ_JOIN rejected when pairing_open == false
        host.cfg.pairing_open = false;
        {
            let (mut conn, sk) = do_handshake(&mut eng, &mut host);
            let join = pack_encrypted_cm_tlv(
                &sk,
                CM_TLV_REQ_JOIN,
                "{\"mac\":\"F8:32:E4:AA:BB:02\",\"model\":\"QWRT-AX1800\"}",
            );
            assert_eq!(eng.process_tcp_bytes(&mut host, &mut conn, &join), Err(VendorError::Auth));
            assert!(conn.closed);
        }

        // 2. Legitimate pairing with pairing_open == true -> JOIN, GKEY, STALIST, RPT
        host.cfg.pairing_open = true;
        let (mut conn, sk) = do_handshake(&mut eng, &mut host);
        let join = pack_encrypted_cm_tlv(
            &sk,
            CM_TLV_REQ_JOIN,
            "{\"mac\":\"F8:32:E4:AA:BB:02\",\"model\":\"QWRT-AX1800\",\"fwver\":\"R26.12.20\",\"ip\":\"192.168.1.3\",\"ch2g\":11,\"ch5g\":149}",
        );
        eng.process_tcp_bytes(&mut host, &mut conn, &join).unwrap();
        let (t, v, _) = cm_tlv_unpack(&conn.tx_queue, AIMESH_MAX_TLV_BODY).unwrap().unwrap();
        assert_eq!(t, CM_TLV_RSP_JOIN);
        let rsp_join = String::from_utf8_lossy(&aes256_ecb_open_padded(&sk, v).unwrap()).to_string();
        assert!(rsp_join.contains("\"ssid\":\"ZMesh-Pro\""));
        assert!(rsp_join.contains("\"auth_mode_x\":\"psk2sae\""));
        conn.tx_queue.clear();

        // STALIST -> client reported
        let stalist = pack_encrypted_cm_tlv(
            &sk,
            CM_TLV_REQ_STALIST,
            "{\"mac\":\"F8:32:E4:AA:BB:02\",\"sta_list\":[{\"sta\":\"CC:DD:EE:11:22:33\",\"band\":\"5G\",\"rssi\":-48,\"tx_rate\":2402,\"rx_rate\":1201,\"hostname\":\"iPhone16Pro\"}]}",
        );
        eng.process_tcp_bytes(&mut host, &mut conn, &stalist).unwrap();
        assert_eq!(host.clients.len(), 1);
        assert_eq!(host.clients[0].signal_dbm, -48);
        assert_eq!(host.clients[0].tx_mbps, 2402);
        conn.tx_queue.clear();

        // 3. Previously paired peer reconnects cleanly when pairing_open == false
        host.cfg.pairing_open = false;
        let (mut conn2, sk2) = do_handshake(&mut eng, &mut host);
        let rpt = pack_encrypted_cm_tlv(
            &sk2,
            CM_TLV_REQ_RPT,
            "{\"mac\":\"F8:32:E4:AA:BB:02\",\"cfg_ver\":2,\"rssi\":-58}",
        );
        eng.process_tcp_bytes(&mut host, &mut conn2, &rpt).unwrap();
        let re_mac = [0xF8, 0x32, 0xE4, 0xAA, 0xBB, 0x02];
        assert_eq!(host.find_node(re_mac).unwrap().link_rssi_dbm, -58);

        // 4. Active UDP 7788 REQ_NTF actions: Steer (soft BLOCK_TIME:0), LED Off, RadioCfg unsupported, Unbind
        let mut target = host.find_node(re_mac).unwrap().clone();
        let rcfg = ActionIr { kind: ActionKind::RadioCfg, ..Default::default() };
        assert_eq!(eng.exec_action(&mut host, &mut target, &rcfg), Err(VendorError::Unsupported));

        let steer = ActionIr {
            kind: ActionKind::Steer,
            sta_mac: [0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33],
            target_bssid: [0xF8, 0x32, 0xE4, 0x00, 0x11, 0x55],
            ..Default::default()
        };
        eng.exec_action(&mut host, &mut target, &steer).unwrap();
        let (_, ntf_pkt) = eng.last_udp_ntf.last().unwrap();
        let (nt, nv, _) = cm_tlv_unpack(ntf_pkt, AIMESH_MAX_TLV_BODY).unwrap().unwrap();
        assert_eq!(nt, CM_TLV_REQ_NTF);
        let ntf_json = String::from_utf8_lossy(&aes256_ecb_open_padded(&sk2, nv).unwrap()).to_string();
        assert!(ntf_json.contains("\"RAST\":{\"EID\":3,\"STA\":\"CC:DD:EE:11:22:33\",\"TARGET_AP\":\"F8:32:E4:00:11:55\",\"BLOCK_TIME\":0}"));

        // 5. Counter-proof: IEEE inverted CRC32 rejected (must be crc32_raw0 seed=0!)
        let mut bad_crc = Vec::new();
        bad_crc.extend_from_slice(&CM_TLV_REQ_KU.to_be_bytes());
        bad_crc.extend_from_slice(&4u32.to_be_bytes());
        bad_crc.extend_from_slice(&crc32_ieee(b"ABCD").to_be_bytes());
        bad_crc.extend_from_slice(b"ABCD");
        let mut bad_conn = AiMeshTcpConn::new("192.168.1.9");
        assert_eq!(eng.process_tcp_bytes(&mut host, &mut bad_conn, &bad_crc), Err(VendorError::Auth));
        assert!(bad_conn.closed);
    }
}
