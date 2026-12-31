// SPDX-License-Identifier: GPL-2.0-only
//! Agentless QWRT / OpenWrt / ImmortalWrt Protocol Engine (`0x88CC` LLDP + HTTP `/ubus`).
//!
//! 1:1 pure-Rust port of `proto_owrt_ubus.c`:
//! - LLDP `0x88CC` SysDescr probe (`QWRT` / `OpenWrt` / `ImmortalWrt` / `LEDE` -> score 75;
//!   yields 0 unconditionally when ASUS/QMesh OUI `F8:32:E4` is present so AiMesh 92 wins!)
//! - Non-blocking HTTP/1.1 `POST /ubus` JSON-RPC 2.0 state machine:
//!   - `session.login` single-attempt `auth_locked` lockout guard (clears only when cred hash changes)
//!   - `system.board`, `uci.get("wireless")`, `network.wireless.status`, `iwinfo.info/assoclist/freqlist`,
//!     `network.device.status`
//!   - `uci.set` + `uci.delete` + `uci.apply(rollback=true, timeout=30)` + `uci.confirm` 2PC rollback
//!   - `hostapd.<if>.bss_transition_request` / `del_client` + structured `file.exec` `hostapd_cli` fallback
//!   - `hostapd.<if>.rrm_nr_set` + `hostapd_cli remove_neighbor / set_neighbor` fallback
//!   - Strict MLO interface exclusion (`zte_wifi7_mlo`, `zte-mld0`, `mlo`, `mld`, multi-device)

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use super::{
    build_11k_nr_hex, chan_bit, contains_icase, derive_ft_kh_key, format_mac_lower, htmode_parse,
    is_verified_unicast_bssid, json_escape, lldp_parse, mac_is_zero, mode_bit, parse_json,
    parse_mac, radio_cfg_check, sha256_spans, wipe_secret, ActionIr, ActionKind, BackhaulTier,
    ClientIr, Dialect, HostConfig, IrEvent, IrEventKind, JsonVal, NodeCred, NodeIr, NodeRole,
    NrEntryIr, PortIr, RadioIr, RxFrame, VendorError, VendorHostApi, VendorProtocol, AKM_OPEN,
    AKM_OWE, AKM_PSK2_SAE, AKM_SAE, AKM_SAE_COMPAT, CAP_11R_FT, CAP_KICK, CAP_PORTS,
    CAP_RADIO_OVERRIDE, CAP_REBOOT, CAP_STEER, CLI_SRC_OEM_WIFI, ETH_P_LLDP, MAX_BTM_CANDS,
    MAX_NR_ENTRIES, MAX_PORTS, MAX_RADIOS, RV_BW, RV_CHANNEL, RV_STA, RV_STATE, RV_TXPOWER,
    SET_CHANNEL, SET_DISABLED, SET_HTMODE, SET_TXPOWER, STEER_F_HARD, STEER_F_SOFT,
};

const OWRT_RPC_TIMEOUT_MS: u64 = 3_000;
const OWRT_POLL_PERIOD_MS: u64 = 5_000;
const OWRT_RETRY_BACKOFF_MS: u64 = 5_000;
const OWRT_CHANS_RETRY_MS: u64 = 30_000;
const OWRT_CHANS_PERIOD_MS: u64 = 300_000;
const OWRT_WRITE_TRIES: u8 = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OwrtStep {
    #[default]
    Idle,
    Login,
    SysBoard,
    UciGetWireless,
    WifiStatus,
    Iwinfo2g,
    Iwinfo5g,
    Assoc2g,
    Assoc5g,
    Chans2g,
    Chans5g,
    NetdevStatus,
    UciSet2g,
    UciDelFt2g,
    UciSet5g,
    UciDelFt5g,
    UciSetRadio2g,
    UciSetRadio5g,
    UciApply,
    UciConfirm,
    HostapdAct,
    HostapdCliAct,
    HostapdNrSet,
    HostapdCliNrRm,
    HostapdCliNrSet,
    Reboot,
}

impl OwrtStep {
    fn bit(self) -> u64 {
        1u64 << (self as u32)
    }

    fn is_write(self) -> bool {
        matches!(
            self,
            Self::UciSet2g
                | Self::UciDelFt2g
                | Self::UciSet5g
                | Self::UciDelFt5g
                | Self::UciSetRadio2g
                | Self::UciSetRadio5g
                | Self::UciApply
        )
    }
}

/// Pluggable HTTP `/ubus` transport (real non-blocking TCP or in-memory digital twin for tests).
pub trait UbusTransport {
    fn exchange(&mut self, cred: &NodeCred, http_req: &str) -> Result<String, VendorError>;
}

/// Production non-blocking-connect HTTP/1.1 client with strict timeout (never stalls daemon loop).
#[derive(Default)]
pub struct TcpUbusTransport;

impl UbusTransport for TcpUbusTransport {
    fn exchange(&mut self, cred: &NodeCred, http_req: &str) -> Result<String, VendorError> {
        let port = if cred.port == 0 { 80 } else { cred.port };
        let host = cred.host.split('%').next().unwrap_or(&cred.host);
        let addr_s = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let addr: SocketAddr = addr_s.parse().map_err(|_| VendorError::Invalid)?;
        // Reject loopback / unspecified / multicast
        match addr.ip() {
            std::net::IpAddr::V4(v4) => {
                let o0 = v4.octets()[0];
                if o0 == 0 || o0 == 127 || o0 >= 224 {
                    return Err(VendorError::Invalid);
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                    return Err(VendorError::Invalid);
                }
            }
        }
        let mut stream = TcpStream::connect_timeout(&addr, Duration::from_millis(OWRT_RPC_TIMEOUT_MS))
            .map_err(|_| VendorError::Io)?;
        let _ = stream.set_read_timeout(Some(Duration::from_millis(OWRT_RPC_TIMEOUT_MS)));
        let _ = stream.set_write_timeout(Some(Duration::from_millis(OWRT_RPC_TIMEOUT_MS)));
        stream
            .write_all(http_req.as_bytes())
            .map_err(|_| VendorError::Io)?;
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 2048];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len() + n > 65536 {
                        return Err(VendorError::NoSpace);
                    }
                    buf.extend_from_slice(&tmp[..n]);
                }
                Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(_) => return Err(VendorError::Io),
            }
        }
        String::from_utf8(buf).map_err(|_| VendorError::Parse)
    }
}

#[derive(Debug, Clone, Default)]
struct PendingRadioSet {
    set: u8,
    channel: u8,
    htmode: String,
    txpower: i8,
    disabled: bool,
    rev: u8,
    sent_rev: u8,
}

#[derive(Debug, Clone, Default)]
pub struct OwrtPeer {
    pub al_mac: [u8; 6],
    pub sid: String,
    cred_hash: Option<[u8; 32]>,
    pub auth_locked: bool,
    pub board_done: bool,
    relogin_tried: bool,
    uci_wireless_done: bool,
    uci_sec_2g: String,
    uci_sec_5g: String,
    uci_dev: [String; 2],
    uci_shared: [bool; 2],
    ap_if_2g: String,
    ap_if_5g: String,
    ask_chans: u8,
    next_chans_ms: [u64; 2],
    pub pending_sync: bool,
    sync_uci_fresh: bool,
    del_compat_2g: bool,
    del_compat_5g: bool,
    pending_radio: [PendingRadioSet; 2],
    write_tries: u8,
    denied_steps: u64,
    ft_state_known: bool,
    ft_enabled: bool,
    ft_mdid: u16,
    pub pending_confirm: bool,
    pub pending_reboot: bool,
    pub pending_act: bool,
    act_is_kick: bool,
    act_sta: [u8; 6],
    act_src_bssid: [u8; 6],
    act_bssid: [u8; 6],
    act_channel: u8,
    act_steer_flags: u8,
    act_cand_nr_hex: Vec<String>,
    act_timer: u16,
    act_ifname: String,
    pending_nr_sync: bool,
    nr_band_idx: usize,
    nr_cli_idx: usize,
    nr_rm_idx: usize,
    nr_entries: Vec<NrEntryIr>,
    nr_vap_bssid: [[u8; 6]; 2],
    nr_vap_ssid: [String; 2],
    nr_prev_bssids: [Vec<[u8; 6]>; 2],
    last_poll_ms: u64,
    next_allowed_ms: u64,
    sweep_start_ms: u64,
    rpc_seq: u32,
    resume_step: OwrtStep,
}

impl OwrtPeer {
    fn new(al_mac: [u8; 6]) -> Self {
        Self {
            al_mac,
            resume_step: OwrtStep::Idle,
            ..Default::default()
        }
    }
}

pub struct OwrtUbusEngine {
    peers: Vec<OwrtPeer>,
}

impl Default for OwrtUbusEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl OwrtUbusEngine {
    pub fn new() -> Self {
        Self { peers: Vec::new() }
    }

    pub fn is_openwrt_sysdescr(s: &str) -> bool {
        contains_icase(s, "QWRT")
            || contains_icase(s, "OpenWrt")
            || contains_icase(s, "ImmortalWrt")
            || contains_icase(s, "LEDE")
    }

    pub fn detect_distro_vendor(s: &str) -> &'static str {
        if contains_icase(s, "QWRT") {
            "QWRT"
        } else if contains_icase(s, "ImmortalWrt") {
            "ImmortalWrt"
        } else {
            "OpenWrt"
        }
    }

    pub fn akm_to_uci_encryption(akm_mask: u8, pass: &str) -> &'static str {
        if (akm_mask & AKM_OWE) != 0 {
            "owe"
        } else if pass.is_empty() || (akm_mask & AKM_OPEN) != 0 {
            "none"
        } else if (akm_mask & AKM_SAE_COMPAT) == AKM_SAE_COMPAT {
            "sae-compat"
        } else if (akm_mask & AKM_PSK2_SAE) == AKM_PSK2_SAE {
            "sae-mixed"
        } else if (akm_mask & AKM_SAE) != 0 {
            "sae"
        } else {
            "psk2+ccmp"
        }
    }

    pub fn is_mlo_iface(sec: &str, ifn: &str, obj: Option<&JsonVal>) -> bool {
        if sec == "zte_wifi7_mlo" || ifn == "zte-mld0" {
            return true;
        }
        let Some(o) = obj else { return false };
        if o.get_str("ifname") == Some("zte-mld0") {
            return true;
        }
        if o.get_bool("mlo") == Some(true) {
            return true;
        }
        if o.get_str("mld").map(|s| !s.trim().is_empty()).unwrap_or(false) {
            return true;
        }
        match o.get("device") {
            Some(JsonVal::Array(a)) => {
                a.len() > 1
                    || a.iter().any(|v| {
                        v.as_str()
                            .map(|s| s.contains(' ') || s.contains(','))
                            .unwrap_or(false)
                    })
            }
            Some(JsonVal::Str(s)) => s.contains(' ') || s.contains(','),
            _ => false,
        }
    }

    pub fn htmode_ok(s: &str, band: u8) -> bool {
        let Some((gen, width)) = htmode_parse(s) else {
            return false;
        };
        if width > 160 {
            return false;
        }
        if band == 0 && width > 40 {
            return false;
        }
        if gen == 0 && width > 40 {
            return false;
        }
        true
    }

    /// Decode an HTTP/1.1 response supporting both `Content-Length` and RFC 7230 `Transfer-Encoding: chunked`.
    pub fn parse_http_response_body(raw: &str) -> Result<String, VendorError> {
        let sep = raw.find("\r\n\r\n").ok_or(VendorError::Parse)?;
        let hdrs = &raw[..sep];
        let body = &raw[sep + 4..];

        let mut is_chunked = false;
        let mut content_len: Option<usize> = None;
        for line in hdrs.lines().skip(1) {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("Transfer-Encoding")
                    && v.to_ascii_lowercase().contains("chunked")
                {
                    is_chunked = true;
                } else if k.trim().eq_ignore_ascii_case("Content-Length") {
                    content_len = v.trim().parse::<usize>().ok();
                }
            }
        }
        if is_chunked {
            let mut out = String::new();
            let mut rest = body;
            loop {
                let crlf = rest.find("\r\n").ok_or(VendorError::Parse)?;
                let sz_hex = rest[..crlf].split(';').next().unwrap_or("").trim();
                let sz = usize::from_str_radix(sz_hex, 16).map_err(|_| VendorError::Parse)?;
                rest = &rest[crlf + 2..];
                if sz == 0 {
                    return Ok(out);
                }
                if rest.len() < sz + 2 {
                    return Err(VendorError::Parse);
                }
                out.push_str(&rest[..sz]);
                rest = &rest[sz + 2..];
            }
        }
        if let Some(cl) = content_len {
            if body.len() < cl {
                return Err(VendorError::Parse);
            }
            return Ok(body[..cl].to_string());
        }
        Ok(body.to_string())
    }

    pub fn peer(&self, al_mac: [u8; 6]) -> Option<&OwrtPeer> {
        self.peers.iter().find(|p| p.al_mac == al_mac)
    }

    fn peer_idx(&mut self, al_mac: [u8; 6]) -> usize {
        if let Some(pos) = self.peers.iter().position(|p| p.al_mac == al_mac) {
            pos
        } else {
            self.peers.push(OwrtPeer::new(al_mac));
            self.peers.len() - 1
        }
    }

    fn compute_cred_hash(cred: &NodeCred) -> [u8; 32] {
        sha256_spans(&[
            cred.host.as_bytes(),
            b":",
            cred.username.as_bytes(),
            b":",
            cred.password.as_bytes(),
        ])
    }

    fn ssid_to_hex(ssid: &str) -> String {
        let mut out = String::with_capacity(ssid.len() * 2);
        for &b in ssid.as_bytes().iter().take(32) {
            out.push_str(&format!("{b:02x}"));
        }
        out
    }

    /// Build exact HTTP/1.1 `POST /ubus` JSON-RPC 2.0 request for `step`.
    pub fn build_http_request(
        &mut self,
        pi: usize,
        cfg: &HostConfig,
        cred: &NodeCred,
        step: OwrtStep,
    ) -> Option<String> {
        let p = &mut self.peers[pi];
        p.rpc_seq = p.rpc_seq.wrapping_add(1);
        let id = p.rpc_seq;
        let sid = if p.sid.is_empty() {
            "00000000000000000000000000000000"
        } else {
            p.sid.as_str()
        };

        let body = match step {
            OwrtStep::Login => {
                let u = json_escape(if cred.username.is_empty() { "root" } else { &cred.username });
                let pw = json_escape(&cred.password);
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"00000000000000000000000000000000\",\"session\",\"login\",{{\"username\":\"{u}\",\"password\":\"{pw}\"}}]}}"
                )
            }
            OwrtStep::SysBoard => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"system\",\"board\",{{}}]}}"
            ),
            OwrtStep::UciGetWireless => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"uci\",\"get\",{{\"config\":\"wireless\"}}]}}"
            ),
            OwrtStep::WifiStatus => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"network.wireless\",\"status\",{{}}]}}"
            ),
            OwrtStep::Iwinfo2g | OwrtStep::Iwinfo5g => {
                let ifn = if step == OwrtStep::Iwinfo2g { &p.ap_if_2g } else { &p.ap_if_5g };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"iwinfo\",\"info\",{{\"device\":\"{}\"}}]}}",
                    json_escape(ifn)
                )
            }
            OwrtStep::Assoc2g | OwrtStep::Assoc5g => {
                let ifn = if step == OwrtStep::Assoc2g { &p.ap_if_2g } else { &p.ap_if_5g };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"iwinfo\",\"assoclist\",{{\"device\":\"{}\"}}]}}",
                    json_escape(ifn)
                )
            }
            OwrtStep::Chans2g | OwrtStep::Chans5g => {
                let b = usize::from(step == OwrtStep::Chans5g);
                let ifn = if b == 0 { &p.ap_if_2g } else { &p.ap_if_5g };
                let dev = if ifn.is_empty() { &p.uci_dev[b] } else { ifn };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"iwinfo\",\"freqlist\",{{\"device\":\"{}\"}}]}}",
                    json_escape(dev)
                )
            }
            OwrtStep::NetdevStatus => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"network.device\",\"status\",{{}}]}}"
            ),
            OwrtStep::UciSet2g | OwrtStep::UciSet5g => {
                let is_5g = step == OwrtStep::UciSet5g;
                let sec = if is_5g { p.uci_sec_5g.clone() } else { p.uci_sec_2g.clone() };
                if sec.is_empty() {
                    return None;
                }
                let (eff_ssid, eff_pass, eff_akm) = cfg.band_cred(u8::from(is_5g));
                let enc = Self::akm_to_uci_encryption(eff_akm, eff_pass);
                if is_5g {
                    p.del_compat_5g = true;
                } else {
                    p.del_compat_2g = true;
                }
                let sec_ext = match enc {
                    "sae-compat" => ",\"ieee80211w\":\"0\"",
                    "sae" | "owe" => ",\"ieee80211w\":\"2\"",
                    "sae-mixed" => ",\"ieee80211w\":\"1\"",
                    _ => "",
                };
                let mut ft_ext = String::new();
                if p.ft_state_known {
                    let can_ft = p.ft_enabled && enc != "none" && enc != "owe" && eff_pass.len() >= 8;
                    let is_sae = matches!(enc, "sae" | "sae-mixed" | "sae-compat");
                    let mdid = if p.ft_mdid != 0 { p.ft_mdid } else { 0x5A4D };
                    if can_ft && is_sae {
                        if let Some(kh) = derive_ft_kh_key(eff_pass, mdid, eff_ssid) {
                            ft_ext = format!(
                                ",\"ieee80211r\":\"1\",\"mobility_domain\":\"{mdid:04x}\",\"ft_over_ds\":\"0\",\"ft_psk_generate_local\":\"0\",\"r0kh\":[\"ff:ff:ff:ff:ff:ff,*,{kh}\"],\"r1kh\":[\"00:00:00:00:00:00,00:00:00:00:00:00,{kh}\"]"
                            );
                        }
                    } else if can_ft {
                        ft_ext = format!(
                            ",\"ieee80211r\":\"1\",\"mobility_domain\":\"{mdid:04x}\",\"ft_over_ds\":\"0\",\"ft_psk_generate_local\":\"1\""
                        );
                    } else {
                        ft_ext = ",\"ieee80211r\":\"0\"".to_string();
                    }
                }
                let key_val = if enc == "owe" { "" } else { eff_pass };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"uci\",\"set\",{{\"config\":\"wireless\",\"section\":\"{}\",\"values\":{{\"ssid\":\"{}\",\"encryption\":\"{enc}\",\"key\":\"{}\",\"ieee80211k\":\"1\",\"ieee80211v\":\"1\",\"bss_transition\":\"1\"{sec_ext}{ft_ext}}}}}]}}",
                    json_escape(&sec),
                    json_escape(eff_ssid),
                    json_escape(key_val),
                )
            }
            OwrtStep::UciDelFt2g | OwrtStep::UciDelFt5g => {
                let is_5g = step == OwrtStep::UciDelFt5g;
                let sec = if is_5g { &p.uci_sec_5g } else { &p.uci_sec_2g };
                let (_, b_key, b_akm) = cfg.band_cred(u8::from(is_5g));
                let enc = Self::akm_to_uci_encryption(b_akm, b_key);
                let mut opts: Vec<&str> = Vec::new();
                if p.ft_state_known && !p.ft_enabled {
                    opts.push("\"r0kh\"");
                    opts.push("\"r1kh\"");
                    opts.push("\"ft_psk_generate_local\"");
                }
                opts.push("\"gcmp256\"");
                opts.push("\"sae_ext_key\"");
                if matches!(enc, "owe" | "none") {
                    opts.push("\"key\"");
                }
                if !matches!(enc, "sae-compat" | "sae" | "sae-mixed" | "owe") {
                    opts.push("\"ieee80211w\"");
                }
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"uci\",\"delete\",{{\"config\":\"wireless\",\"section\":\"{}\",\"options\":[{}]}}]}}",
                    json_escape(sec),
                    opts.join(",")
                )
            }
            OwrtStep::UciSetRadio2g | OwrtStep::UciSetRadio5g => {
                let b = usize::from(step == OwrtStep::UciSetRadio5g);
                let dev = p.uci_dev[b].clone();
                let rs = &mut p.pending_radio[b];
                if dev.is_empty() || rs.set == 0 {
                    return None;
                }
                let mut kvs = Vec::new();
                if (rs.set & SET_CHANNEL) != 0 {
                    let ch_s = if rs.channel == 0 { "auto".to_string() } else { rs.channel.to_string() };
                    kvs.push(format!("\"channel\":\"{ch_s}\""));
                }
                if (rs.set & SET_HTMODE) != 0 {
                    kvs.push(format!("\"htmode\":\"{}\"", json_escape(&rs.htmode)));
                }
                if (rs.set & SET_TXPOWER) != 0 {
                    kvs.push(format!("\"txpower\":\"{}\"", rs.txpower));
                }
                if (rs.set & SET_DISABLED) != 0 {
                    kvs.push(format!("\"disabled\":\"{}\"", u8::from(rs.disabled)));
                }
                rs.sent_rev = rs.rev;
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"uci\",\"set\",{{\"config\":\"wireless\",\"section\":\"{}\",\"values\":{{{}}}}}]}}",
                    json_escape(&dev),
                    kvs.join(",")
                )
            }
            OwrtStep::UciApply => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"uci\",\"apply\",{{\"rollback\":true,\"timeout\":30}}]}}"
            ),
            OwrtStep::UciConfirm => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"uci\",\"confirm\",{{}}]}}"
            ),
            OwrtStep::HostapdAct => {
                let smac = format_mac_lower(&p.act_sta);
                let eif = json_escape(&p.act_ifname);
                let is_soft = (p.act_steer_flags & STEER_F_SOFT) != 0
                    && (p.act_steer_flags & STEER_F_HARD) == 0;
                let tmr = if is_soft { 0 } else if p.act_timer != 0 { p.act_timer } else { 100 };
                if p.act_is_kick {
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"hostapd.{eif}\",\"del_client\",{{\"addr\":\"{smac}\",\"reason\":5,\"deauth\":true,\"ban_time\":3000}}]}}"
                    )
                } else {
                    let mut nbrs: Vec<String> = p
                        .act_cand_nr_hex
                        .iter()
                        .take(MAX_BTM_CANDS)
                        .filter(|h| h.len() >= 26)
                        .map(|h| format!("\"{}\"", &h[..h.len().min(32)]))
                        .collect();
                    if nbrs.is_empty() && is_verified_unicast_bssid(&p.act_bssid) {
                        let ch = if p.act_channel != 0 { p.act_channel } else { 36 };
                        let hx = build_11k_nr_hex(
                            p.act_bssid,
                            u8::from(ch > 14),
                            ch,
                            80,
                            true,
                            false,
                            true,
                            0xFF,
                        );
                        nbrs.push(format!("\"{hx}\""));
                    }
                    let imm = if is_soft { "false" } else { "true" };
                    if nbrs.is_empty() {
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"hostapd.{eif}\",\"bss_transition_request\",{{\"addr\":\"{smac}\",\"disassociation_imminent\":{imm},\"disassociation_timer\":{tmr},\"abridged\":true}}]}}"
                        )
                    } else {
                        format!(
                            "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"hostapd.{eif}\",\"bss_transition_request\",{{\"addr\":\"{smac}\",\"neighbors\":[{}],\"disassociation_imminent\":{imm},\"disassociation_timer\":{tmr},\"abridged\":true}}]}}",
                            nbrs.join(",")
                        )
                    }
                }
            }
            OwrtStep::HostapdCliAct => {
                // Structured argv array via file.exec (ZERO /bin/sh -c!)
                let smac = format_mac_lower(&p.act_sta);
                let eif = json_escape(&p.act_ifname);
                let is_soft = (p.act_steer_flags & STEER_F_SOFT) != 0
                    && (p.act_steer_flags & STEER_F_HARD) == 0;
                let tmr = if is_soft { 0 } else if p.act_timer != 0 { p.act_timer } else { 100 };
                if p.act_is_kick {
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"file\",\"exec\",{{\"command\":\"/usr/sbin/hostapd_cli\",\"params\":[\"-i\",\"{eif}\",\"deauthenticate\",\"{smac}\"]}}]}}"
                    )
                } else {
                    let mut extra = String::new();
                    for hx in p.act_cand_nr_hex.iter().take(MAX_BTM_CANDS) {
                        if hx.len() >= 26 {
                            let info = u32::from_le_bytes([
                                u8::from_str_radix(&hx[12..14], 16).unwrap_or(0),
                                u8::from_str_radix(&hx[14..16], 16).unwrap_or(0),
                                u8::from_str_radix(&hx[16..18], 16).unwrap_or(0),
                                u8::from_str_radix(&hx[18..20], 16).unwrap_or(0),
                            ]);
                            let oc = u8::from_str_radix(&hx[20..22], 16).unwrap_or(0);
                            let ch = u8::from_str_radix(&hx[22..24], 16).unwrap_or(0);
                            let ph = u8::from_str_radix(&hx[24..26], 16).unwrap_or(0);
                            extra.push_str(&format!(
                                ",\"neighbor={}:{}:{}:{}:{}:{},0x{info:08x},{oc},{ch},{ph}\"",
                                &hx[0..2], &hx[2..4], &hx[4..6], &hx[6..8], &hx[8..10], &hx[10..12]
                            ));
                        }
                    }
                    let imm = u8::from(!is_soft);
                    format!(
                        "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"file\",\"exec\",{{\"command\":\"/usr/sbin/hostapd_cli\",\"params\":[\"-i\",\"{eif}\",\"bss_tm_req\",\"{smac}\",\"disassoc_imminent={imm}\",\"disassoc_timer={tmr}\",\"abridged=1\",\"pref=1\"{extra}]}}]}}"
                    )
                }
            }
            OwrtStep::HostapdNrSet => {
                let ifn = if p.nr_band_idx == 0 && !p.ap_if_2g.is_empty() {
                    &p.ap_if_2g
                } else if !p.ap_if_5g.is_empty() {
                    &p.ap_if_5g
                } else {
                    "ath0"
                };
                let (band_ssid, _, _) = cfg.band_cred(p.nr_band_idx as u8);
                let want_ssid = if !p.nr_vap_ssid[p.nr_band_idx].is_empty() {
                    p.nr_vap_ssid[p.nr_band_idx].as_str()
                } else {
                    band_ssid
                };
                let mut list = Vec::new();
                for e in p.nr_entries.iter().take(MAX_NR_ENTRIES) {
                    if e.nr_hex26.is_empty() || e.ssid.is_empty() {
                        continue;
                    }
                    if !mac_is_zero(&p.nr_vap_bssid[p.nr_band_idx]) && p.nr_vap_bssid[p.nr_band_idx] == e.bssid {
                        continue;
                    }
                    if !want_ssid.is_empty() && want_ssid != e.ssid {
                        continue;
                    }
                    list.push(format!(
                        "[\"{}\",\"{}\",\"{}\"]",
                        format_mac_lower(&e.bssid),
                        json_escape(&e.ssid),
                        e.nr_hex26
                    ));
                }
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"hostapd.{}\",\"rrm_nr_set\",{{\"list\":[{}]}}]}}",
                    json_escape(ifn),
                    list.join(",")
                )
            }
            OwrtStep::HostapdCliNrRm => {
                let b = p.nr_band_idx;
                let mut stale = None;
                while p.nr_rm_idx < p.nr_prev_bssids[b].len() {
                    let old_m = p.nr_prev_bssids[b][p.nr_rm_idx];
                    p.nr_rm_idx += 1;
                    if !p.nr_entries.iter().any(|e| e.bssid == old_m) {
                        stale = Some(old_m);
                        break;
                    }
                }
                let rmac = stale?;
                let ifn = if b == 0 && !p.ap_if_2g.is_empty() { &p.ap_if_2g } else { &p.ap_if_5g };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"file\",\"exec\",{{\"command\":\"/usr/sbin/hostapd_cli\",\"params\":[\"-i\",\"{}\",\"remove_neighbor\",\"{}\"]}}]}}",
                    json_escape(ifn),
                    format_mac_lower(&rmac)
                )
            }
            OwrtStep::HostapdCliNrSet => {
                let b = p.nr_band_idx;
                if p.nr_cli_idx >= p.nr_entries.len() {
                    return None;
                }
                let e = &p.nr_entries[p.nr_cli_idx];
                p.nr_cli_idx += 1;
                let ifn = if b == 0 && !p.ap_if_2g.is_empty() { &p.ap_if_2g } else { &p.ap_if_5g };
                format!(
                    "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"file\",\"exec\",{{\"command\":\"/usr/sbin/hostapd_cli\",\"params\":[\"-i\",\"{}\",\"set_neighbor\",\"{}\",\"ssid={}\",\"nr={}\"]}}]}}",
                    json_escape(ifn),
                    format_mac_lower(&e.bssid),
                    Self::ssid_to_hex(&e.ssid),
                    e.nr_hex26
                )
            }
            OwrtStep::Reboot => format!(
                "{{\"jsonrpc\":\"2.0\",\"id\":{id},\"method\":\"call\",\"params\":[\"{sid}\",\"system\",\"reboot\",{{}}]}}"
            ),
            OwrtStep::Idle => return None,
        };

        let host_hdr = if cred.host.starts_with("unix:") {
            "localhost".to_string()
        } else if cred.host.contains(':') {
            let bare = cred.host.split('%').next().unwrap_or(&cred.host);
            format!("[{bare}]")
        } else {
            cred.host.clone()
        };
        Some(format!(
            "POST /ubus HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ))
    }

    fn next_write_step(p: &OwrtPeer, finished: OwrtStep) -> OwrtStep {
        const ORDER: [OwrtStep; 6] = [
            OwrtStep::UciSet2g,
            OwrtStep::UciDelFt2g,
            OwrtStep::UciSet5g,
            OwrtStep::UciDelFt5g,
            OwrtStep::UciSetRadio2g,
            OwrtStep::UciSetRadio5g,
        ];
        if finished == OwrtStep::UciApply {
            return OwrtStep::Idle;
        }
        let mut from = 0usize;
        let mut started = false;
        for (i, &s) in ORDER.iter().enumerate() {
            if s == finished {
                from = i + 1;
                started = true;
            }
        }
        let need_del_ft = p.ft_state_known && !p.ft_enabled;
        for &s in &ORDER[from..] {
            let due = match s {
                OwrtStep::UciSet2g => p.pending_sync && !p.uci_sec_2g.is_empty(),
                OwrtStep::UciDelFt2g => {
                    p.pending_sync && !p.uci_sec_2g.is_empty() && (need_del_ft || p.del_compat_2g)
                }
                OwrtStep::UciSet5g => p.pending_sync && !p.uci_sec_5g.is_empty(),
                OwrtStep::UciDelFt5g => {
                    p.pending_sync && !p.uci_sec_5g.is_empty() && (need_del_ft || p.del_compat_5g)
                }
                OwrtStep::UciSetRadio2g => p.pending_radio[0].set != 0 && !p.uci_dev[0].is_empty(),
                OwrtStep::UciSetRadio5g => p.pending_radio[1].set != 0 && !p.uci_dev[1].is_empty(),
                _ => false,
            };
            if due {
                return s;
            }
        }
        if started { OwrtStep::UciApply } else { OwrtStep::Idle }
    }

    fn pick_next_step(&mut self, pi: usize, finished: OwrtStep) -> OwrtStep {
        let p = &mut self.peers[pi];
        if p.sid.is_empty() {
            return OwrtStep::Login;
        }
        if finished == OwrtStep::Login {
            if p.resume_step != OwrtStep::Idle && p.resume_step != OwrtStep::Login {
                let r = p.resume_step;
                p.resume_step = OwrtStep::Idle;
                return r;
            }
            if !p.board_done {
                return OwrtStep::SysBoard;
            }
        }
        if p.pending_confirm && finished != OwrtStep::UciApply && finished != OwrtStep::UciConfirm {
            return OwrtStep::UciConfirm;
        }
        if p.pending_confirm && finished == OwrtStep::UciApply {
            return OwrtStep::Idle;
        }
        if p.pending_reboot {
            p.pending_reboot = false;
            return OwrtStep::Reboot;
        }
        if p.pending_act {
            p.pending_act = false;
            return OwrtStep::HostapdAct;
        }
        if p.pending_nr_sync && (!p.ap_if_2g.is_empty() || !p.ap_if_5g.is_empty()) {
            if p.nr_band_idx == 0 && p.ap_if_2g.is_empty() {
                p.nr_band_idx = 1;
            }
            if p.nr_band_idx == 0 || !p.ap_if_5g.is_empty() {
                return OwrtStep::HostapdNrSet;
            }
            p.pending_nr_sync = false;
        }
        if !p.board_done && finished != OwrtStep::SysBoard {
            return OwrtStep::SysBoard;
        }
        if finished == OwrtStep::SysBoard {
            return OwrtStep::UciGetWireless;
        }
        if finished == OwrtStep::UciGetWireless {
            return OwrtStep::WifiStatus;
        }
        if p.pending_sync && !p.sync_uci_fresh && finished != OwrtStep::UciApply && !finished.is_write() {
            return OwrtStep::UciGetWireless;
        }
        let ws = Self::next_write_step(p, finished);
        if ws != OwrtStep::Idle {
            return ws;
        }
        match finished {
            OwrtStep::WifiStatus => {
                if !p.ap_if_2g.is_empty() {
                    OwrtStep::Iwinfo2g
                } else if !p.ap_if_5g.is_empty() {
                    OwrtStep::Iwinfo5g
                } else {
                    Self::next_chans_step(p)
                }
            }
            OwrtStep::Iwinfo2g => {
                if !p.ap_if_5g.is_empty() {
                    OwrtStep::Iwinfo5g
                } else {
                    OwrtStep::Assoc2g
                }
            }
            OwrtStep::Iwinfo5g => {
                if !p.ap_if_2g.is_empty() {
                    OwrtStep::Assoc2g
                } else {
                    OwrtStep::Assoc5g
                }
            }
            OwrtStep::Assoc2g => {
                if !p.ap_if_5g.is_empty() {
                    OwrtStep::Assoc5g
                } else {
                    Self::next_chans_step(p)
                }
            }
            OwrtStep::Assoc5g | OwrtStep::Chans2g | OwrtStep::Chans5g => Self::next_chans_step(p),
            OwrtStep::NetdevStatus => OwrtStep::Idle,
            OwrtStep::Idle => {
                if p.uci_sec_2g.is_empty() && p.uci_sec_5g.is_empty() {
                    OwrtStep::UciGetWireless
                } else {
                    OwrtStep::WifiStatus
                }
            }
            _ => OwrtStep::Idle,
        }
    }

    fn next_chans_step(p: &mut OwrtPeer) -> OwrtStep {
        for b in 0..2u8 {
            if (p.ask_chans & (1 << b)) != 0 {
                p.ask_chans &= !(1 << b);
                return if b == 0 { OwrtStep::Chans2g } else { OwrtStep::Chans5g };
            }
        }
        OwrtStep::NetdevStatus
    }

    fn ensure_band_radio(nd: &mut NodeIr, band: u8) -> Option<&mut RadioIr> {
        if let Some(pos) = nd.radios.iter().position(|r| r.band == band) {
            nd.radios[pos].present = true;
            return Some(&mut nd.radios[pos]);
        }
        if nd.radios.len() >= MAX_RADIOS {
            return None;
        }
        let mut r = RadioIr::default();
        r.band = band;
        r.present = true;
        nd.radios.push(r);
        nd.radios.last_mut()
    }

    fn infer_band_hint(band_s: &str, ch: i64, dev: &str, ifn: &str) -> u8 {
        if band_s.eq_ignore_ascii_case("2g") || band_s.eq_ignore_ascii_case("2.4g") {
            return 0;
        }
        if band_s.eq_ignore_ascii_case("6g") {
            return 2;
        }
        if band_s.eq_ignore_ascii_case("5g") {
            return 1;
        }
        if (1..=14).contains(&ch) {
            return 0;
        }
        if ch > 14 {
            return 1;
        }
        if ifn.starts_with("rax") || ifn == "ath1" || ifn == "wlan1" || ifn.starts_with("phy1") {
            return 1;
        }
        if ifn.starts_with("ra") || ifn == "ath0" || ifn == "wlan0" || ifn.starts_with("phy0") {
            return 0;
        }
        if dev.contains("1_2") || dev == "wifi1" || dev == "radio1" {
            return 1;
        }
        0
    }

    fn apply_rpc_payload(
        &mut self,
        pi: usize,
        step: OwrtStep,
        host: &mut dyn VendorHostApi,
        nd: &mut NodeIr,
        payload: Option<&JsonVal>,
    ) {
        let now_ms = host.config().now_ms;
        match step {
            OwrtStep::Login => {
                let sid = payload
                    .and_then(|v| v.get_str("ubus_rpc_session"))
                    .unwrap_or("");
                if sid.len() < 16 {
                    self.peers[pi].sid.clear();
                    self.peers[pi].auth_locked = true;
                    nd.need_re_pair = true;
                    nd.tx_status = "auth_failed".to_string();
                } else {
                    self.peers[pi].sid = sid.to_string();
                    self.peers[pi].auth_locked = false;
                    nd.need_re_pair = false;
                    nd.encrypted_ready = true;
                    nd.tx_status = "authenticated".to_string();
                }
            }
            OwrtStep::SysBoard => {
                if let Some(pb) = payload {
                    if let Some(h) = pb.get_str("hostname").filter(|s| !s.is_empty()) {
                        nd.name = h.to_string();
                    }
                    if let Some(m) = pb.get_str("model").filter(|s| !s.is_empty()) {
                        nd.model = m.to_string();
                    }
                    if let Some(b) = pb.get_str("board_name").filter(|s| !s.is_empty()) {
                        nd.hw_ver = b.to_string();
                    }
                    if let Some(rel) = pb.get("release") {
                        if let Some(d) = rel.get_str("description").filter(|s| !s.is_empty()) {
                            nd.fw_ver = d.to_string();
                            nd.vendor = Self::detect_distro_vendor(d).to_string();
                        }
                    }
                }
                self.peers[pi].board_done = true;
            }
            OwrtStep::UciGetWireless => {
                if let Some(vals) = payload.and_then(|v| v.get("values")).and_then(|v| v.as_obj()) {
                    let p = &mut self.peers[pi];
                    p.uci_sec_2g.clear();
                    p.uci_sec_5g.clear();
                    p.ap_if_2g.clear();
                    p.ap_if_5g.clear();
                    p.ask_chans = 0;
                    p.uci_wireless_done = true;
                    p.sync_uci_fresh = true;
                    nd.caps_mask |= CAP_11R_FT;

                    let mut devs: Vec<(String, String, u8)> = Vec::new();
                    for (sec, sb) in vals {
                        if sb.get_str(".type") != Some("wifi-device") {
                            continue;
                        }
                        let band_s = sb.get_str("band").unwrap_or("");
                        let ch = sb.get_i64("channel").unwrap_or(0);
                        let b = Self::infer_band_hint(band_s, ch, sec, "");
                        let path = sb.get_str("path").or_else(|| sb.get_str("phy")).unwrap_or("").to_string();
                        devs.push((sec.clone(), path, b));
                        if (b as usize) < 2 && p.uci_dev[b as usize].is_empty() {
                            p.uci_dev[b as usize] = sec.clone();
                        }
                        if (b as usize) < 2 && p.uci_dev[b as usize] != *sec {
                            continue;
                        }
                        if let Some(r) = Self::ensure_band_radio(nd, b) {
                            let dt = sb.get_str("type").unwrap_or("");
                            r.dialect = if dt.eq_ignore_ascii_case("mtwifi") || sec.starts_with("mt") {
                                Dialect::MtwifiLogan
                            } else if sec.starts_with("wifi") {
                                Dialect::QcawifiCfg80211
                            } else {
                                Dialect::Nl80211
                            };
                            r.cfg_known = true;
                            r.cfg_channel = if (1..=255).contains(&ch) { ch as u8 } else { 0 };
                            r.cfg_htmode = sb.get_str("htmode").unwrap_or("").to_string();
                            let pwr = sb.get_i64("txpower").unwrap_or(0);
                            r.cfg_txpower = if r.dialect == Dialect::MtwifiLogan || !(1..=36).contains(&pwr) {
                                0
                            } else {
                                pwr as i8
                            };
                        }
                    }
                    p.uci_shared = [false, false];
                    for d in 0..devs.len() {
                        for k in 0..d {
                            if (devs[d].2 as usize) < 2
                                && devs[k].2 == devs[d].2
                                && !devs[d].1.is_empty()
                                && devs[k].1 == devs[d].1
                            {
                                p.uci_shared[devs[d].2 as usize] = true;
                            }
                        }
                    }
                    for (sec, sb) in vals {
                        if sb.get_str(".type") != Some("wifi-iface") {
                            continue;
                        }
                        if sb.get_str("mode").map(|m| m != "ap").unwrap_or(false) {
                            continue;
                        }
                        let dev = sb.get_str("device").unwrap_or("");
                        let ifn = sb.get_str("ifname").unwrap_or("");
                        if Self::is_mlo_iface(sec, ifn, Some(sb)) {
                            continue;
                        }
                        let b = devs
                            .iter()
                            .find(|(n, _, _)| n == dev)
                            .map(|x| x.2)
                            .unwrap_or_else(|| Self::infer_band_hint("", 0, dev, ifn));
                        if (b as usize) < 2 && !p.uci_dev[b as usize].is_empty() && p.uci_dev[b as usize] != dev {
                            continue;
                        }
                        if b == 0 && p.uci_sec_2g.is_empty() {
                            p.uci_sec_2g = sec.clone();
                            if !ifn.is_empty() {
                                p.ap_if_2g = ifn.to_string();
                            }
                        } else if b == 1 && p.uci_sec_5g.is_empty() {
                            p.uci_sec_5g = sec.clone();
                            if !ifn.is_empty() {
                                p.ap_if_5g = ifn.to_string();
                            }
                        }
                        if let Some(r) = Self::ensure_band_radio(nd, b) {
                            if let Some(ssid) = sb.get_str("ssid").filter(|s| !s.is_empty()) {
                                r.ssid = ssid.to_string();
                            }
                            if !ifn.is_empty() && r.ifname.is_empty() {
                                r.ifname = ifn.to_string();
                            }
                        }
                    }
                }
            }
            OwrtStep::WifiStatus => {
                if let Some(obj) = payload.and_then(|v| v.as_obj()) {
                    let p = &mut self.peers[pi];
                    let old_2g = p.ap_if_2g.clone();
                    let old_5g = p.ap_if_5g.clone();
                    p.ap_if_2g.clear();
                    p.ap_if_5g.clear();
                    for (rname, rb) in obj {
                        let cfg = rb.get("config");
                        let band_s = cfg.and_then(|c| c.get_str("band")).unwrap_or("");
                        let ch = cfg.and_then(|c| c.get_i64("channel")).unwrap_or(0);
                        let b = Self::infer_band_hint(band_s, ch, rname, "");
                        let dis = rb.get_bool("disabled").unwrap_or(false);
                        let up = rb.get_bool("up").unwrap_or(true);
                        if (b as usize) < 2 {
                            if p.uci_dev[b as usize].is_empty() {
                                p.uci_dev[b as usize] = rname.clone();
                            }
                            if p.uci_dev[b as usize] != *rname {
                                continue;
                            }
                        }
                        if let Some(r) = Self::ensure_band_radio(nd, b) {
                            r.disabled = dis;
                            r.up = up && !dis;
                            r.valid |= RV_STATE;
                        }
                        if let Some(ifaces) = rb.get("interfaces").and_then(|v| v.as_array()) {
                            let uci_sec = if b == 0 { p.uci_sec_2g.as_str() } else { p.uci_sec_5g.as_str() };
                            let mut chosen_if = String::new();
                            let mut chosen_ssid = String::new();
                            for iface in ifaces {
                                let sec = iface.get_str("section").unwrap_or("");
                                let ifn = iface.get_str("ifname").unwrap_or("");
                                let ic = iface.get("config");
                                let mode = ic.and_then(|c| c.get_str("mode")).unwrap_or("ap");
                                if mode != "ap" {
                                    continue;
                                }
                                if Self::is_mlo_iface(sec, ifn, ic) || Self::is_mlo_iface(sec, ifn, Some(iface)) {
                                    continue;
                                }
                                let is_best = !uci_sec.is_empty() && sec == uci_sec;
                                if p.uci_wireless_done && !uci_sec.is_empty() && !is_best {
                                    continue;
                                }
                                chosen_if = if !ifn.is_empty() {
                                    ifn.to_string()
                                } else if is_best {
                                    if b == 0 { old_2g.clone() } else { old_5g.clone() }
                                } else {
                                    String::new()
                                };
                                chosen_ssid = ic.and_then(|c| c.get_str("ssid")).unwrap_or("").to_string();
                                if is_best {
                                    break;
                                }
                            }
                            if up && !dis && !chosen_if.is_empty() {
                                if b == 0 {
                                    p.ap_if_2g = chosen_if.clone();
                                } else if b == 1 {
                                    p.ap_if_5g = chosen_if.clone();
                                }
                            }
                            if let Some(r) = Self::ensure_band_radio(nd, b) {
                                if !chosen_if.is_empty() {
                                    r.ifname = chosen_if;
                                }
                                if !chosen_ssid.is_empty() {
                                    r.ssid = chosen_ssid;
                                }
                            }
                        }
                    }
                    for b in 0..2usize {
                        if !p.uci_dev[b].is_empty()
                            && !p.uci_shared[b]
                            && now_ms >= p.next_chans_ms[b]
                        {
                            p.ask_chans |= 1 << b;
                            p.next_chans_ms[b] = now_ms + OWRT_CHANS_RETRY_MS;
                        }
                    }
                }
            }
            OwrtStep::Iwinfo2g | OwrtStep::Iwinfo5g => {
                let b = u8::from(step == OwrtStep::Iwinfo5g);
                if let (Some(pb), Some(r)) = (payload, Self::ensure_band_radio(nd, b)) {
                    if let Some(mac) = pb.get_str("bssid").and_then(parse_mac) {
                        if !mac_is_zero(&mac) {
                            r.bssid = mac;
                            r.ruid = mac;
                            r.bssid_verified = (mac[0] & 1) == 0;
                        }
                    }
                    if let Some(ssid) = pb.get_str("ssid").filter(|s| !s.is_empty()) {
                        r.ssid = ssid.to_string();
                    }
                    if let Some(ch) = pb.get_i64("channel") {
                        if (1..=255).contains(&ch) {
                            r.channel = ch as u8;
                            r.valid |= RV_CHANNEL;
                        }
                    }
                    if let Some(pwr) = pb.get_i64("txpower") {
                        if (1..=36).contains(&pwr) {
                            r.txpower = pwr as i8;
                            r.valid |= RV_TXPOWER;
                        }
                    }
                    if let Some(ht) = pb.get_str("htmode") {
                        if let Some((_, w)) = htmode_parse(ht) {
                            r.htmode = ht.to_string();
                            r.bw_mhz = w;
                            r.valid |= RV_BW;
                        }
                    }
                    if let Some(arr) = pb.get("htmodes").and_then(|v| v.as_array()) {
                        let mut modes = 0u32;
                        for el in arr {
                            if let Some((gen, w)) = el.as_str().and_then(htmode_parse) {
                                let wi = match w {
                                    20 => 0,
                                    40 => 1,
                                    80 => 2,
                                    160 => 3,
                                    320 => 4,
                                    _ => continue,
                                };
                                modes |= mode_bit(gen, wi);
                            }
                        }
                        if modes != 0 {
                            r.modes = modes;
                        }
                    }
                }
            }
            OwrtStep::Chans2g | OwrtStep::Chans5g => {
                let b = u8::from(step == OwrtStep::Chans5g);
                if let Some(arr) = payload.and_then(|v| v.get("results")).and_then(|v| v.as_array()) {
                    let mut chans = 0u64;
                    for el in arr {
                        if el.get_bool("restricted") == Some(true) {
                            continue;
                        }
                        let ch = el.get_i64("channel").unwrap_or(0);
                        let mhz = el.get_i64("mhz").unwrap_or(0);
                        let ok = if b == 0 { mhz > 0 && mhz < 3000 } else { (5000..5950).contains(&mhz) };
                        if ok && (1..=255).contains(&ch) {
                            if let Some(bit) = chan_bit(b, ch as u8) {
                                chans |= 1u64 << bit;
                            }
                        }
                    }
                    if let Some(r) = Self::ensure_band_radio(nd, b) {
                        r.chans = chans;
                        if chans != 0 {
                            self.peers[pi].next_chans_ms[b as usize] = now_ms + OWRT_CHANS_PERIOD_MS;
                        }
                    }
                }
            }
            OwrtStep::Assoc2g | OwrtStep::Assoc5g => {
                let b = u8::from(step == OwrtStep::Assoc5g);
                let bssid = nd
                    .radios
                    .iter()
                    .find(|r| r.band == b)
                    .map(|r| r.bssid)
                    .unwrap_or([0; 6]);
                let mut cnt = 0u16;
                if let Some(arr) = payload.and_then(|v| v.get("results")).and_then(|v| v.as_array()) {
                    for el in arr {
                        let Some(mac) = el.get_str("mac").and_then(parse_mac) else { continue };
                        if mac_is_zero(&mac) {
                            continue;
                        }
                        let sig = el.get_i64("signal").unwrap_or(0);
                        let tx = el
                            .get("tx")
                            .and_then(|v| v.get_i64("rate"))
                            .map(|r| ((r.max(0) as u32 + 500) / 1000).min(65535) as u16)
                            .unwrap_or(0);
                        let rx = el
                            .get("rx")
                            .and_then(|v| v.get_i64("rate"))
                            .map(|r| ((r.max(0) as u32 + 500) / 1000).min(65535) as u16)
                            .unwrap_or(0);
                        let cli = ClientIr {
                            mac,
                            bssid,
                            ip: String::new(),
                            hostname: String::new(),
                            conn_type: "wifi".to_string(),
                            band: if b == 0 { "2.4G" } else { "5G" }.to_string(),
                            vap_role: "main".to_string(),
                            port_label: String::new(),
                            phy_mode: String::new(),
                            signal_dbm: if sig < 0 { sig.max(-100) as i8 } else { 0 },
                            tx_mbps: tx,
                            rx_mbps: rx,
                            online_sec: el.get_i64("connected_time").unwrap_or(0).max(0) as u32,
                            source_bit: CLI_SRC_OEM_WIFI,
                            ..Default::default()
                        };
                        host.report_client(nd.al_mac, &cli);
                        cnt = cnt.saturating_add(1);
                    }
                }
                if let Some(r) = Self::ensure_band_radio(nd, b) {
                    r.sta_count = cnt;
                    r.valid |= RV_STA;
                }
            }
            OwrtStep::NetdevStatus => {
                if let Some(obj) = payload.and_then(|v| v.as_obj()) {
                    let mut ports = Vec::new();
                    for (ifn, db) in obj {
                        if ifn.contains('.') || ifn.contains('-') {
                            continue;
                        }
                        if !(ifn.starts_with("wan")
                            || ifn.starts_with("lan")
                            || ifn.starts_with("port")
                            || ifn.starts_with("eth"))
                        {
                            continue;
                        }
                        let dtype = db.get_str("type").unwrap_or("");
                        if dtype.eq_ignore_ascii_case("bridge") || dtype.eq_ignore_ascii_case("wireless") {
                            continue;
                        }
                        let up = db.get_bool("carrier").or_else(|| db.get_bool("up")).unwrap_or(false);
                        let spd = if up {
                            db.get_string_lossy("speed")
                                .and_then(|s| s.trim_end_matches(|c: char| !c.is_ascii_digit()).parse::<u32>().ok())
                                .unwrap_or(0)
                        } else {
                            0
                        };
                        if ports.len() < MAX_PORTS {
                            ports.push(PortIr {
                                slot: (ports.len() + 1) as u8,
                                ifname: ifn.clone(),
                                label: ifn.to_ascii_uppercase(),
                                role: if ifn.starts_with("wan") { "wan" } else { "lan" }.to_string(),
                                up,
                                is_uplink: false,
                                speed_mbps: spd,
                                max_speed_mbps: spd.max(1000),
                                duplex: if up { "full" } else { "" }.to_string(),
                            });
                        }
                    }
                    if !ports.is_empty() {
                        nd.ports = ports;
                        nd.caps_mask |= CAP_PORTS;
                    }
                }
            }
            OwrtStep::UciApply => {
                let p = &mut self.peers[pi];
                for rs in &mut p.pending_radio {
                    if rs.sent_rev == rs.rev {
                        rs.set = 0;
                    }
                }
                p.write_tries = 0;
                p.pending_sync = false;
                p.sync_uci_fresh = false;
                p.pending_confirm = true;
                nd.tx_status = "2pc_applied".to_string();
            }
            OwrtStep::UciConfirm => {
                let p = &mut self.peers[pi];
                p.pending_confirm = false;
                p.last_poll_ms = 0;
                p.next_chans_ms = [0, 0];
                nd.tx_status = "synced".to_string();
            }
            OwrtStep::HostapdAct | OwrtStep::HostapdCliAct => {
                nd.tx_status = if self.peers[pi].act_is_kick { "kicked" } else { "steered" }.to_string();
            }
            OwrtStep::HostapdNrSet => {
                let b = self.peers[pi].nr_band_idx;
                let snap: Vec<[u8; 6]> = self.peers[pi].nr_entries.iter().map(|e| e.bssid).collect();
                self.peers[pi].nr_prev_bssids[b] = snap;
                if b == 0 && !self.peers[pi].ap_if_5g.is_empty() {
                    self.peers[pi].nr_band_idx = 1;
                } else {
                    self.peers[pi].pending_nr_sync = false;
                    self.peers[pi].nr_band_idx = 0;
                }
            }
            OwrtStep::Reboot => {
                nd.tx_status = "rebooting".to_string();
            }
            _ => {}
        }
    }

    /// Drive one or more non-blocking RPC steps against `transport` for `nd`.
    pub fn drive_peer_with(
        &mut self,
        host: &mut dyn VendorHostApi,
        nd: &mut NodeIr,
        transport: &mut dyn UbusTransport,
        max_steps: usize,
    ) {
        if nd.proto_id != "owrt_ubus" || host.is_node_unbound(nd.al_mac) {
            return;
        }
        let Some(mut cred) = host.get_node_cred(nd.al_mac, &nd.mgmt_ip) else {
            return;
        };
        if cred.host.is_empty() {
            return;
        }
        let pi = self.peer_idx(nd.al_mac);
        let chash = Self::compute_cred_hash(&cred);
        if self.peers[pi].cred_hash != Some(chash) {
            self.peers[pi].cred_hash = Some(chash);
            self.peers[pi].auth_locked = false;
            self.peers[pi].denied_steps = 0;
            self.peers[pi].sid.clear();
            nd.need_re_pair = false;
        }
        if self.peers[pi].auth_locked {
            wipe_secret(unsafe { cred.password.as_bytes_mut() });
            return;
        }

        let cfg = host.config().clone();
        if cfg.now_ms < self.peers[pi].next_allowed_ms {
            wipe_secret(unsafe { cred.password.as_bytes_mut() });
            return;
        }

        let mut step = self.pick_next_step(pi, OwrtStep::Idle);
        for _ in 0..max_steps {
            if step == OwrtStep::Idle {
                self.peers[pi].last_poll_ms = cfg.now_ms;
                break;
            }
            let Some(req) = self.build_http_request(pi, &cfg, &cred, step) else {
                step = self.pick_next_step(pi, step);
                continue;
            };
            let Ok(raw_resp) = transport.exchange(&cred, &req) else {
                self.peers[pi].next_allowed_ms = cfg.now_ms + OWRT_RETRY_BACKOFF_MS;
                nd.tx_status = "conn_failed".to_string();
                break;
            };
            let Ok(body) = Self::parse_http_response_body(&raw_resp) else {
                self.peers[pi].next_allowed_ms = cfg.now_ms + OWRT_RETRY_BACKOFF_MS;
                break;
            };
            let Ok(json) = parse_json(&body) else {
                self.peers[pi].next_allowed_ms = cfg.now_ms + OWRT_RETRY_BACKOFF_MS;
                break;
            };
            nd.online = true;
            nd.last_seen_ms = cfg.now_ms;
            nd.rx_packets = nd.rx_packets.saturating_add(1);

            let err_code = json.get("error").and_then(|e| e.get_i64("code")).unwrap_or(0);
            let res_arr = json.get("result").and_then(|r| r.as_array());
            let ubus_rc = res_arr
                .and_then(|a| a.first())
                .and_then(|v| v.as_i64())
                .unwrap_or(-1);

            // FG-ZIR-08: Permission denied -> single-attempt auth lockout on Login, single re-login once otherwise
            if err_code == -32002 || ubus_rc == 6 {
                if step == OwrtStep::Login {
                    self.peers[pi].sid.clear();
                    self.peers[pi].auth_locked = true;
                    nd.need_re_pair = true;
                    nd.encrypted_ready = false;
                    nd.tx_status = "auth_failed".to_string();
                    break;
                }
                if !self.peers[pi].relogin_tried && (self.peers[pi].denied_steps & step.bit()) == 0 {
                    self.peers[pi].sid.clear();
                    self.peers[pi].relogin_tried = true;
                    self.peers[pi].resume_step = if step.is_write() { OwrtStep::Idle } else { step };
                    step = OwrtStep::Login;
                    continue;
                }
                self.peers[pi].relogin_tried = false;
                self.peers[pi].denied_steps |= step.bit();
                step = self.handle_step_failure(pi, step, nd, 6, cfg.now_ms);
                continue;
            }
            if err_code != 0 || ubus_rc != 0 {
                step = self.handle_step_failure(pi, step, nd, ubus_rc, cfg.now_ms);
                continue;
            }
            if step != OwrtStep::Login {
                self.peers[pi].relogin_tried = false;
                self.peers[pi].denied_steps &= !step.bit();
            }
            let payload = res_arr.and_then(|a| a.get(1));
            self.apply_rpc_payload(pi, step, host, nd, payload);
            if self.peers[pi].auth_locked {
                break;
            }
            step = self.pick_next_step(pi, step);
        }
        wipe_secret(unsafe { cred.password.as_bytes_mut() });
    }

    fn handle_step_failure(
        &mut self,
        pi: usize,
        step: OwrtStep,
        nd: &mut NodeIr,
        ubus_rc: i64,
        now_ms: u64,
    ) -> OwrtStep {
        match step {
            OwrtStep::HostapdAct => OwrtStep::HostapdCliAct,
            OwrtStep::HostapdNrSet => {
                self.peers[pi].nr_rm_idx = 0;
                self.peers[pi].nr_cli_idx = 0;
                OwrtStep::HostapdCliNrSet
            }
            OwrtStep::UciApply if ubus_rc == 5 => {
                self.peers[pi].pending_sync = false;
                for rs in &mut self.peers[pi].pending_radio {
                    rs.set = 0;
                }
                nd.tx_status = "synced".to_string();
                OwrtStep::Idle
            }
            OwrtStep::UciSet2g
            | OwrtStep::UciSet5g
            | OwrtStep::UciSetRadio2g
            | OwrtStep::UciSetRadio5g
            | OwrtStep::UciApply => {
                self.peers[pi].write_tries += 1;
                if self.peers[pi].write_tries >= OWRT_WRITE_TRIES {
                    self.peers[pi].pending_sync = false;
                    self.peers[pi].pending_radio[0].set = 0;
                    self.peers[pi].pending_radio[1].set = 0;
                    self.peers[pi].write_tries = 0;
                    nd.tx_status = "apply_failed".to_string();
                } else {
                    self.peers[pi].next_allowed_ms = now_ms + OWRT_RETRY_BACKOFF_MS;
                }
                OwrtStep::Idle
            }
            OwrtStep::UciConfirm => {
                self.peers[pi].pending_confirm = false;
                nd.tx_status = if ubus_rc == 5 { "authenticated" } else { "apply_failed" }.to_string();
                OwrtStep::Idle
            }
            OwrtStep::SysBoard => {
                self.peers[pi].board_done = true;
                self.pick_next_step(pi, step)
            }
            _ => OwrtStep::Idle,
        }
    }

    pub fn queue_radio_set(
        &mut self,
        pi: usize,
        target: &NodeIr,
        act: &ActionIr,
    ) -> Result<(), VendorError> {
        let can = SET_CHANNEL | SET_HTMODE | SET_TXPOWER | SET_DISABLED;
        if (act.set & !can) != 0 || act.band > 1 || act.subband != 0 {
            return Err(VendorError::Unsupported);
        }
        if act.set == 0 {
            return Err(VendorError::Invalid);
        }
        if ((act.set & SET_HTMODE) != 0 && act.htmode.eq_ignore_ascii_case("auto"))
            || ((act.set & SET_TXPOWER) != 0 && act.txpower_dbm == 0)
        {
            return Err(VendorError::Unsupported);
        }
        if (act.set & SET_CHANNEL) != 0 && act.channel != 0 && chan_bit(act.band, act.channel).is_none() {
            return Err(VendorError::Invalid);
        }
        if (act.set & SET_HTMODE) != 0 && !Self::htmode_ok(&act.htmode, act.band) {
            return Err(VendorError::Invalid);
        }
        let Some(r) = target.radios.iter().find(|r| r.band == act.band) else {
            return Err(VendorError::NoEntry);
        };
        if (act.set & SET_TXPOWER) != 0 {
            if !(1..=30).contains(&act.txpower_dbm) {
                return Err(VendorError::Invalid);
            }
            if r.dialect == Dialect::MtwifiLogan {
                return Err(VendorError::Unsupported);
            }
        }
        let b = act.band as usize;
        if self.peers[pi].uci_dev[b].is_empty() {
            return Err(VendorError::NoEntry);
        }
        if (act.set & SET_DISABLED) != 0 && act.disabled && target.backhaul != BackhaulTier::Wired {
            return Err(VendorError::Unsupported);
        }
        let tune = act.set & (SET_CHANNEL | SET_HTMODE);
        if tune != 0 {
            let rs = &self.peers[pi].pending_radio[b];
            let ch = if (tune & SET_CHANNEL) != 0 {
                act.channel
            } else if (rs.set & SET_CHANNEL) != 0 {
                rs.channel
            } else {
                r.cfg_channel
            };
            let ht = if (tune & SET_HTMODE) != 0 {
                act.htmode.as_str()
            } else if (rs.set & SET_HTMODE) != 0 {
                rs.htmode.as_str()
            } else {
                r.cfg_htmode.as_str()
            };
            if ch != 0 && self.peers[pi].uci_shared[b] {
                return Err(VendorError::Unsupported);
            }
            radio_cfg_check(r, tune, ch, ht)?;
        }
        let rs = &mut self.peers[pi].pending_radio[b];
        if (act.set & SET_CHANNEL) != 0 {
            rs.channel = act.channel;
        }
        if (act.set & SET_HTMODE) != 0 {
            rs.htmode = act.htmode.clone();
        }
        if (act.set & SET_TXPOWER) != 0 {
            rs.txpower = act.txpower_dbm;
        }
        if (act.set & SET_DISABLED) != 0 {
            rs.disabled = act.disabled;
        }
        rs.set |= act.set;
        rs.rev = rs.rev.wrapping_add(1);
        Ok(())
    }

    fn resolve_peer_ap_if(&self, pi: usize, target: &NodeIr, src_bssid: [u8; 6], band: u8) -> String {
        let p = &self.peers[pi];
        if !mac_is_zero(&src_bssid) {
            if !mac_is_zero(&p.nr_vap_bssid[0]) && p.nr_vap_bssid[0] == src_bssid && !p.ap_if_2g.is_empty() {
                return p.ap_if_2g.clone();
            }
            if !mac_is_zero(&p.nr_vap_bssid[1]) && p.nr_vap_bssid[1] == src_bssid && !p.ap_if_5g.is_empty() {
                return p.ap_if_5g.clone();
            }
            if let Some(r) = target.radios.iter().find(|r| r.bssid == src_bssid) {
                if !r.ifname.is_empty() {
                    return r.ifname.clone();
                }
            }
        }
        if band == 0 && !p.ap_if_2g.is_empty() {
            p.ap_if_2g.clone()
        } else if !p.ap_if_5g.is_empty() {
            p.ap_if_5g.clone()
        } else if !p.ap_if_2g.is_empty() {
            p.ap_if_2g.clone()
        } else {
            "ath0".to_string()
        }
    }

    pub fn exec_action_with(
        &mut self,
        host: &mut dyn VendorHostApi,
        target: &mut NodeIr,
        act: &ActionIr,
        transport: &mut dyn UbusTransport,
    ) -> Result<(), VendorError> {
        if target.proto_id != "owrt_ubus" {
            return Err(VendorError::Unsupported);
        }
        let pi = self.peer_idx(target.al_mac);
        match act.kind {
            ActionKind::Adopt => {
                self.peers[pi].auth_locked = false;
                self.peers[pi].next_allowed_ms = 0;
                target.need_re_pair = false;
                self.drive_peer_with(host, target, transport, 8);
                Ok(())
            }
            ActionKind::Unbind => {
                self.peers.remove(pi);
                Ok(())
            }
            ActionKind::WirelessSync => {
                self.peers[pi].pending_sync = true;
                self.peers[pi].sync_uci_fresh = false;
                self.peers[pi].write_tries = 0;
                self.peers[pi].next_allowed_ms = 0;
                self.drive_peer_with(host, target, transport, 12);
                Ok(())
            }
            ActionKind::RadioCfg | ActionKind::TxPower => {
                self.queue_radio_set(pi, target, act)?;
                self.peers[pi].write_tries = 0;
                if !self.peers[pi].pending_confirm {
                    self.peers[pi].next_allowed_ms = 0;
                }
                self.drive_peer_with(host, target, transport, 8);
                Ok(())
            }
            ActionKind::Steer | ActionKind::Kick => {
                let ifn = self.resolve_peer_ap_if(pi, target, act.src_bssid, act.band);
                let p = &mut self.peers[pi];
                p.pending_act = true;
                p.act_is_kick = act.kind == ActionKind::Kick;
                p.act_sta = act.sta_mac;
                p.act_src_bssid = act.src_bssid;
                p.act_bssid = act.target_bssid;
                p.act_channel = act.channel;
                p.act_steer_flags = act.steer_flags;
                p.act_cand_nr_hex = act.cand_nr_hex.iter().take(MAX_BTM_CANDS).cloned().collect();
                p.act_timer = if act.disassoc_timer != 0 { act.disassoc_timer } else { 100 };
                p.act_ifname = ifn;
                p.next_allowed_ms = 0;
                self.drive_peer_with(host, target, transport, 4);
                Ok(())
            }
            ActionKind::SyncNr => {
                let p = &mut self.peers[pi];
                p.nr_entries = act.nr_entries.iter().take(MAX_NR_ENTRIES).cloned().collect();
                p.nr_vap_bssid = [[0; 6]; 2];
                p.nr_vap_ssid = [String::new(), String::new()];
                for r in &target.radios {
                    if (r.band as usize) < 2 {
                        p.nr_vap_bssid[r.band as usize] = r.bssid;
                        p.nr_vap_ssid[r.band as usize] = r.ssid.clone();
                    }
                }
                p.pending_nr_sync = true;
                p.nr_band_idx = if !p.ap_if_2g.is_empty() { 0 } else { 1 };
                p.nr_rm_idx = 0;
                p.nr_cli_idx = 0;
                p.next_allowed_ms = 0;
                self.drive_peer_with(host, target, transport, 6);
                Ok(())
            }
            ActionKind::SyncFt => {
                let p = &mut self.peers[pi];
                p.ft_state_known = true;
                p.ft_enabled = act.ft_enable;
                p.ft_mdid = if act.mdid != 0 { act.mdid } else { 0x5A4D };
                p.pending_sync = true;
                p.sync_uci_fresh = false;
                p.write_tries = 0;
                p.next_allowed_ms = 0;
                self.drive_peer_with(host, target, transport, 12);
                Ok(())
            }
            ActionKind::Reboot => {
                self.peers[pi].pending_reboot = true;
                self.peers[pi].next_allowed_ms = 0;
                self.drive_peer_with(host, target, transport, 2);
                Ok(())
            }
            _ => Err(VendorError::Unsupported),
        }
    }
}

impl VendorProtocol for OwrtUbusEngine {
    fn id(&self) -> &'static str {
        "owrt_ubus"
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> u8 {
        if rx.ethertype != ETH_P_LLDP {
            return 0;
        }
        let Ok(lldp) = lldp_parse(rx.payload) else {
            return 0;
        };
        // FG-ZIR-03: yield unconditionally to AiMesh (score 92) whenever F8:32:E4 OUI is present
        if lldp.has_aimesh_oui {
            return 0;
        }
        if Self::is_openwrt_sysdescr(&lldp.sys_descr) {
            75
        } else {
            0
        }
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, VendorError> {
        let lldp = lldp_parse(rx.payload)?;
        if lldp.has_aimesh_oui || !Self::is_openwrt_sysdescr(&lldp.sys_descr) {
            return Err(VendorError::Unsupported);
        }
        let al_mac = if lldp.has_chassis_mac {
            lldp.chassis_mac
        } else if lldp.has_port_mac {
            lldp.port_mac
        } else {
            rx.src_mac
        };
        let mut node = NodeIr::default();
        node.al_mac = al_mac;
        node.proto_id = "owrt_ubus".to_string();
        node.vendor = Self::detect_distro_vendor(&lldp.sys_descr).to_string();
        node.name = lldp.sys_name.clone();
        node.fw_ver = lldp.sys_descr.chars().take(31).collect();
        node.mgmt_ip = if !lldp.mgmt_ipv4.is_empty() {
            lldp.mgmt_ipv4.clone()
        } else {
            lldp.mgmt_ipv6.clone()
        };
        node.role = NodeRole::Agent;
        node.backhaul = BackhaulTier::Wired;
        node.hops = 1;
        node.light_state = -1;
        node.online = true;
        node.caps_mask = CAP_REBOOT | CAP_RADIO_OVERRIDE | CAP_STEER | CAP_KICK | CAP_11R_FT;
        let summary = format!(
            "LLDP {} ({} ip={})",
            node.vendor,
            if node.name.is_empty() { "OpenWrt" } else { &node.name },
            if node.mgmt_ip.is_empty() { "none" } else { &node.mgmt_ip }
        );
        Ok(IrEvent {
            kind: IrEventKind::NodeSeen,
            source_proto: "owrt_ubus".to_string(),
            src_mac: rx.src_mac,
            node,
            roam: Default::default(),
            summary,
        })
    }

    fn on_tick(&mut self, host: &mut dyn VendorHostApi, nodes: &mut [NodeIr]) {
        let mut tr = TcpUbusTransport;
        for nd in nodes.iter_mut() {
            if nd.proto_id == "owrt_ubus" {
                self.drive_peer_with(host, nd, &mut tr, 4);
            }
        }
    }

    fn exec_action(
        &mut self,
        host: &mut dyn VendorHostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), VendorError> {
        let mut tr = TcpUbusTransport;
        self.exec_action_with(host, target, act, &mut tr)
    }
}

impl crate::ir::MeshProtocol for OwrtUbusEngine {
    fn meta(&self) -> crate::ir::ProtocolMeta {
        crate::ir::ProtocolMeta {
            id: "owrt_ubus",
            name: "OpenWrt / QWRT Agentless LLDP + ubus",
            version: "1.0.0",
            vendor: "OpenWrt",
            ethertype: crate::ir::ZMESH_ETH_P_LLDP,
            oui: None,
            caps: crate::ir::ZMESH_MOD_CAP_AGENTLESS_L3 | crate::ir::ZMESH_MOD_CAP_ROAM_BTM,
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
    use super::super::{lldp_build, AIMESH_OUI};

    struct TwinHost {
        cfg: HostConfig,
        cred: NodeCred,
        clients: Vec<ClientIr>,
    }
    impl VendorHostApi for TwinHost {
        fn config(&self) -> &HostConfig {
            &self.cfg
        }
        fn send_l2(&mut self, _: [u8; 6], _: u16, _: &[u8]) -> Result<(), VendorError> {
            Ok(())
        }
        fn send_cmdu(&mut self, _: [u8; 6], _: u16, _: u16, _: u8, _: &[u8]) -> Result<(), VendorError> {
            Ok(())
        }
        fn find_node(&self, _: [u8; 6]) -> Option<&NodeIr> {
            None
        }
        fn find_node_mut(&mut self, _: [u8; 6]) -> Option<&mut NodeIr> {
            None
        }
        fn find_or_add_node(&mut self, _: [u8; 6], _: &str) -> Option<&mut NodeIr> {
            None
        }
        fn report_client(&mut self, _: [u8; 6], cli: &ClientIr) {
            self.clients.push(cli.clone());
        }
        fn prune_node_clients(&mut self, _: [u8; 6], _: u8, _: u64) {}
        fn next_mid(&mut self) -> u16 {
            1
        }
        fn get_node_cred(&self, _: [u8; 6], _: &str) -> Option<NodeCred> {
            Some(self.cred.clone())
        }
    }

    struct MockUbus {
        expected_pass: String,
        fail_hostapd_ubus: bool,
        calls: Vec<String>,
        use_chunked: bool,
    }

    impl MockUbus {
        fn http_wrap(&self, body: &str) -> String {
            if self.use_chunked {
                format!(
                    "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
                    body.len(),
                    body
                )
            } else {
                format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                )
            }
        }
    }

    impl UbusTransport for MockUbus {
        fn exchange(&mut self, _cred: &NodeCred, http_req: &str) -> Result<String, VendorError> {
            let body = http_req.split("\r\n\r\n").nth(1).unwrap_or("");
            self.calls.push(body.to_string());
            let resp = if body.contains("\"session\",\"login\"") {
                if body.contains(&format!("\"password\":\"{}\"", self.expected_pass)) {
                    r#"{"jsonrpc":"2.0","id":1,"result":[0,{"ubus_rpc_session":"0123456789abcdef0123456789abcdef"}]}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":1,"result":[6]}"#
                }
            } else if body.contains("\"system\",\"board\"") {
                r#"{"jsonrpc":"2.0","id":2,"result":[0,{"hostname":"QWRT-AP","model":"Xiaomi AX3600","board_name":"xiaomi,ax3600","release":{"description":"QWRT R26.12"}}]}"#
            } else if body.contains("\"uci\",\"get\"") {
                r#"{"jsonrpc":"2.0","id":3,"result":[0,{"values":{"wifi0":{".type":"wifi-device","band":"2g","channel":"6"},"wifi1":{".type":"wifi-device","band":"5g","channel":"36"},"ath0":{".type":"wifi-iface","device":"wifi0","mode":"ap","ifname":"ath0","ssid":"Old2G"},"ath1":{".type":"wifi-iface","device":"wifi1","mode":"ap","ifname":"ath1","ssid":"Old5G"},"zte_wifi7_mlo":{".type":"wifi-iface","device":["wifi0","wifi1"],"mode":"ap","ifname":"zte-mld0","mlo":"1"}}}]}"#
            } else if body.contains("\"network.wireless\",\"status\"") {
                r#"{"jsonrpc":"2.0","id":4,"result":[0,{"wifi0":{"up":true,"disabled":false,"config":{"band":"2g"},"interfaces":[{"section":"ath0","ifname":"ath0","config":{"mode":"ap","ssid":"Old2G"}}]},"wifi1":{"up":true,"disabled":false,"config":{"band":"5g"},"interfaces":[{"section":"ath1","ifname":"ath1","config":{"mode":"ap","ssid":"Old5G"}}]}}]}"#
            } else if body.contains("\"iwinfo\",\"info\"") {
                r#"{"jsonrpc":"2.0","id":5,"result":[0,{"bssid":"02:11:22:33:44:55","ssid":"Old5G","channel":36,"txpower":20,"htmode":"HE80","htmodes":["HE20","HE40","HE80"]}]}"#
            } else if body.contains("\"iwinfo\",\"assoclist\"") {
                r#"{"jsonrpc":"2.0","id":6,"result":[0,{"results":[{"mac":"aa:bb:cc:dd:ee:01","signal":-58,"connected_time":120,"tx":{"rate":1201000},"rx":{"rate":866000}}]}]}"#
            } else if body.contains("\"iwinfo\",\"freqlist\"") {
                r#"{"jsonrpc":"2.0","id":7,"result":[0,{"results":[{"channel":36,"mhz":5180,"restricted":false},{"channel":40,"mhz":5200,"restricted":false},{"channel":44,"mhz":5220,"restricted":false},{"channel":48,"mhz":5240,"restricted":false}]}]}"#
            } else if body.contains("\"network.device\",\"status\"") {
                r#"{"jsonrpc":"2.0","id":8,"result":[0,{"lan1":{"type":"Network device","carrier":true,"speed":"1000F"}}]}"#
            } else if body.contains("\"uci\",\"set\"")
                || body.contains("\"uci\",\"delete\"")
                || body.contains("\"uci\",\"apply\"")
                || body.contains("\"uci\",\"confirm\"")
            {
                r#"{"jsonrpc":"2.0","id":9,"result":[0]}"#
            } else if body.contains("\"bss_transition_request\"") {
                if self.fail_hostapd_ubus {
                    r#"{"jsonrpc":"2.0","id":10,"error":{"code":-32000,"message":"Object not found"}}"#
                } else {
                    r#"{"jsonrpc":"2.0","id":10,"result":[0]}"#
                }
            } else if body.contains("\"file\",\"exec\"") {
                r#"{"jsonrpc":"2.0","id":11,"result":[0,{"code":0}]}"#
            } else {
                r#"{"jsonrpc":"2.0","id":99,"result":[0]}"#
            };
            Ok(self.http_wrap(resp))
        }
    }

    #[test]
    fn lldp_probe_scores_75_and_yields_to_aimesh() {
        let eng = OwrtUbusEngine::new();
        let mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x01];
        let p_owrt = lldp_build(
            mac,
            Some("eth0"),
            120,
            Some("OpenWrt-AP"),
            Some("OpenWrt 25.12.6 r12345"),
            Some([192, 168, 10, 5]),
            None,
        );
        let rx = RxFrame {
            ethertype: ETH_P_LLDP,
            src_mac: mac,
            dst_mac: [0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E],
            oui: None,
            msg_type: 0,
            payload: &p_owrt,
            tlvs: Vec::new(),
        };
        assert_eq!(eng.match_frame(&rx), 75);
        let ev = eng.decode_to_ir(&rx).unwrap();
        assert_eq!(ev.node.vendor, "OpenWrt");
        assert_eq!(ev.node.mgmt_ip, "192.168.10.5");

        // With AiMesh OUI F8:32:E4 -> yields 0 unconditionally
        let p_ai = lldp_build(
            mac,
            Some("eth0"),
            120,
            Some("QWRT-AP"),
            Some("QWRT 25.12"),
            Some([192, 168, 10, 6]),
            Some((AIMESH_OUI, 1, b"RE")),
        );
        let rx2 = RxFrame { payload: &p_ai, ..rx };
        assert_eq!(eng.match_frame(&rx2), 0);
    }

    #[test]
    fn login_lockout_2pc_uci_apply_confirm_and_hostapd_cli_fallback() {
        let mut eng = OwrtUbusEngine::new();
        let mut cfg = HostConfig::default();
        cfg.ssid = "FerroWiFi".to_string();
        cfg.passphrase = "StrongPass#2026".to_string();
        cfg.now_ms = 50_000;
        let mut host = TwinHost {
            cfg,
            cred: NodeCred {
                host: "twin:owrt".to_string(),
                port: 80,
                username: "root".to_string(),
                password: "wrong".to_string(),
                has_explicit: true,
            },
            clients: Vec::new(),
        };
        let mut nd = NodeIr::default();
        nd.al_mac = [0x02, 0xAA, 0xBB, 0xCC, 0xDD, 0x09];
        nd.proto_id = "owrt_ubus".to_string();
        nd.mgmt_ip = "192.168.10.9".to_string();

        let mut ubus = MockUbus {
            expected_pass: "admin123".to_string(),
            fail_hostapd_ubus: true,
            calls: Vec::new(),
            use_chunked: true,
        };

        // 1. Wrong password -> single-attempt auth_locked (FG-ZIR-08)
        eng.drive_peer_with(&mut host, &mut nd, &mut ubus, 4);
        assert_eq!(ubus.calls.len(), 1);
        assert!(eng.peer(nd.al_mac).unwrap().auth_locked);
        assert_eq!(nd.tx_status, "auth_failed");
        // Second call with unchanged wrong password makes ZERO network calls!
        eng.drive_peer_with(&mut host, &mut nd, &mut ubus, 4);
        assert_eq!(ubus.calls.len(), 1);

        // 2. Credential change clears lockout and completes full board + wireless + iwinfo + assoc + netdev
        host.cred.password = "admin123".to_string();
        eng.drive_peer_with(&mut host, &mut nd, &mut ubus, 16);
        assert!(!eng.peer(nd.al_mac).unwrap().auth_locked);
        assert_eq!(nd.model, "Xiaomi AX3600");
        assert!(!host.clients.is_empty());
        assert_eq!(host.clients[0].tx_mbps, 1201);
        assert_eq!(nd.ports.len(), 1);
        // MLO iface zte_wifi7_mlo MUST be excluded from sync targets
        assert_eq!(eng.peer(nd.al_mac).unwrap().uci_sec_2g, "ath0");
        assert_eq!(eng.peer(nd.al_mac).unwrap().uci_sec_5g, "ath1");

        // 3. WirelessSync executes uci.set -> uci.apply(rollback=true, timeout=30) -> uci.confirm
        ubus.calls.clear();
        let sync_act = ActionIr { kind: ActionKind::WirelessSync, ..Default::default() };
        eng.exec_action_with(&mut host, &mut nd, &sync_act, &mut ubus).unwrap();
        assert!(ubus.calls.iter().any(|c| c.contains("\"uci\",\"apply\"") && c.contains("\"rollback\":true,\"timeout\":30")));
        assert!(eng.peer(nd.al_mac).unwrap().pending_confirm);
        assert_eq!(nd.tx_status, "2pc_applied");
        // Next tick sends uci.confirm
        eng.drive_peer_with(&mut host, &mut nd, &mut ubus, 2);
        assert!(ubus.calls.iter().any(|c| c.contains("\"uci\",\"confirm\"")));
        assert!(!eng.peer(nd.al_mac).unwrap().pending_confirm);
        assert_eq!(nd.tx_status, "synced");

        // 4. Steer tries hostapd.<if>.bss_transition_request then falls back to structured file.exec hostapd_cli!
        ubus.calls.clear();
        let steer_act = ActionIr {
            kind: ActionKind::Steer,
            band: 1,
            sta_mac: [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01],
            target_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x66],
            channel: 36,
            steer_flags: STEER_F_SOFT,
            ..Default::default()
        };
        eng.exec_action_with(&mut host, &mut nd, &steer_act, &mut ubus).unwrap();
        assert!(ubus.calls.iter().any(|c| c.contains("\"bss_transition_request\"")));
        assert!(ubus.calls.iter().any(|c| c.contains("\"/usr/sbin/hostapd_cli\"") && c.contains("\"bss_tm_req\"") && c.contains("\"disassoc_imminent=0\"")));
        assert_eq!(nd.tx_status, "steered");
    }
}
