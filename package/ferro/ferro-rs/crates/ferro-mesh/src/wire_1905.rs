// SPDX-License-Identifier: GPL-2.0-only
//! IEEE 1905.1a / WFA EasyMesh R1–R3+ / WSC 2.0 M1–M8 / ZMesh-Ext v1 (OUI `02:5A:4D`)
//! wire codec, 8-slot fragment reassembly (`MAX_CMDU_LEN = 8192`), 128-slot dedup ring,
//! and 8-slot ACK retransmit queue.
//!
//! Strictly bounds-checked — zero panics on any truncated, malformed, or fuzz input.

use crate::crypto::{
    aes128_cbc_decrypt_pkcs7, aes128_cbc_encrypt_pkcs7, ct_eq, dh1536_pubkey, dh1536_shared,
    hmac_sha256, hmac_sha256_spans, rng_fill, wsc_kdf_keys, zeroize_slice, MODP1536_BYTES,
};
use crate::ir::{
    htmode_format, htmode_parse, is_valid_unicast_mac, is_verified_unicast_bssid, mac_is_zero,
    AkmFlags, BackhaulTier, ClientIr, IntentIr, MeshError, NodeIr, NrEntryIr, PortIr, RadioCfgIr,
    RadioIr, RoamReqIr, ZMESH_MAX_BTM_CANDS, ZMESH_MAX_NR_ENTRIES, ZMESH_MAX_PORTS,
    ZMESH_MAX_RADIOS, ZMESH_MAX_RADIO_CFG, ZMESH_MAX_TLVS, ZMESH_MAX_VAPS, ZMESH_RSSI_INVALID,
    ZMESH_RV_BW,
    ZMESH_RV_CHANNEL, ZMESH_RV_STA, ZMESH_RV_STATE, ZMESH_RV_TXPOWER, ZMESH_RV_UTIL,
    ZMESH_SET_HTMODE, ZMESH_STEER_F_HARD, ZMESH_STEER_F_SOFT,
};

// ============================================================================
// Constants: IEEE 1905.1a / EasyMesh R1–R3+ / ZMesh-Ext v1
// ============================================================================

pub const CMDU_HDR_LEN: usize = 8;
pub const CMDU_FRAG_MTU: usize = 1470;
pub const MAX_CMDU_LEN: usize = 8192;
pub const REASM_SLOTS: usize = 8;
pub const REASM_TIMEOUT_MS: u64 = 4_000;
pub const DEDUP_RING_SLOTS: usize = 128;
pub const DEDUP_TTL_MS: u64 = 10_000;
pub const ACK_QUEUE_SLOTS: usize = 8;

pub const FLAG_LAST_FRAG: u8 = 0x80;
pub const FLAG_RELAY: u8 = 0x40;

pub const MCAST_1905_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x13];
pub const ZMESH_EXT_OUI: [u8; 3] = [0x02, 0x5a, 0x4d];
pub const ZTE_OUI: [u8; 3] = [0x00, 0x19, 0xc6];

pub const ZMESH_EXT_MAGIC: u8 = 0x5a;
pub const ZMESH_EXT_VERSION: u8 = 0x01;
pub const ZMESH_EXT_HDR_LEN: usize = 7;

pub const ZMESH_EXT_FLAG_ACK_REQ: u8 = 0x01;
pub const ZMESH_EXT_FLAG_SIGNED: u8 = 0x02;
pub const ZMESH_EXT_FLAG_UDP_ENCAP: u8 = 0x04;

// IEEE 1905.1 / EasyMesh R1–R3+ CMDU Message Types (0x0000..0x8028)
pub const CMDU_TOPO_DISCOVERY: u16 = 0x0000;
pub const CMDU_TOPO_NOTIFICATION: u16 = 0x0001;
pub const CMDU_TOPO_QUERY: u16 = 0x0002;
pub const CMDU_TOPO_RESPONSE: u16 = 0x0003;
pub const CMDU_VENDOR_SPECIFIC: u16 = 0x0004;
pub const CMDU_LINK_METRIC_QUERY: u16 = 0x0005;
pub const CMDU_LINK_METRIC_RESP: u16 = 0x0006;
pub const CMDU_AP_AUTOCFG_SEARCH: u16 = 0x0007;
pub const CMDU_AP_AUTOCFG_RESP: u16 = 0x0008;
pub const CMDU_AP_AUTOCFG_WSC: u16 = 0x0009;
pub const CMDU_AP_AUTOCFG_RENEW: u16 = 0x000a;
pub const CMDU_1905_ACK: u16 = 0x8000;
pub const CMDU_AP_CAP_QUERY: u16 = 0x8001;
pub const CMDU_AP_CAP_REPORT: u16 = 0x8002;
pub const CMDU_MAP_POLICY_CFG_REQ: u16 = 0x8003;
pub const CMDU_CHAN_PREF_QUERY: u16 = 0x8004;
pub const CMDU_CHAN_PREF_REPORT: u16 = 0x8005;
pub const CMDU_CHAN_SEL_REQ: u16 = 0x8006;
pub const CMDU_CHAN_SEL_RESP: u16 = 0x8007;
pub const CMDU_OPER_CHAN_REPORT: u16 = 0x8008;
pub const CMDU_CLIENT_CAP_QUERY: u16 = 0x8009;
pub const CMDU_CLIENT_CAP_REPORT: u16 = 0x800a;
pub const CMDU_AP_METRICS_QUERY: u16 = 0x800b;
pub const CMDU_AP_METRICS_RESP: u16 = 0x800c;
pub const CMDU_ASSOC_STA_METRICS_Q: u16 = 0x800d;
pub const CMDU_ASSOC_STA_METRICS_R: u16 = 0x800e;
pub const CMDU_UNASSOC_STA_METRICS_Q: u16 = 0x800f;
pub const CMDU_UNASSOC_STA_METRICS_R: u16 = 0x8010;
pub const CMDU_BEACON_METRICS_Q: u16 = 0x8011;
pub const CMDU_BEACON_METRICS_R: u16 = 0x8012;
pub const CMDU_COMBINED_INFRA_METRICS: u16 = 0x8013;
pub const CMDU_CLIENT_STEER_REQ: u16 = 0x8014;
pub const CMDU_CLIENT_STEER_BTM: u16 = 0x8015;
pub const CMDU_CLIENT_ASSOC_CTRL_REQ: u16 = 0x8016;
pub const CMDU_CLIENT_STEER_COMPLETED: u16 = 0x8017;
pub const CMDU_HIGHER_LAYER_DATA: u16 = 0x8018;
pub const CMDU_BACKHAUL_STEER_REQ: u16 = 0x8019;
pub const CMDU_BACKHAUL_STEER_RESP: u16 = 0x801a;
pub const CMDU_CHANNEL_SCAN_REQ: u16 = 0x801b;
pub const CMDU_CHANNEL_SCAN_REPORT: u16 = 0x801c;
pub const CMDU_CAC_REQ: u16 = 0x8020;
pub const CMDU_CAC_TERMINATION: u16 = 0x8021;
pub const CMDU_CLIENT_DISASSOC_STATS: u16 = 0x8022;
pub const CMDU_SERVICE_PRIO_REQ: u16 = 0x8023;
pub const CMDU_ERROR_RESPONSE: u16 = 0x8024;
pub const CMDU_ASSOC_STATUS_NOTIF: u16 = 0x8025;
pub const CMDU_TUNNELED: u16 = 0x8026;
pub const CMDU_BACKHAUL_STA_CAP_QUERY: u16 = 0x8027;
pub const CMDU_BACKHAUL_STA_CAP_REPORT: u16 = 0x8028;

// IEEE 1905.1 / Multi-AP R1–R3+ TLV Types (0x00..0xE7)
pub const TLV_EOM: u8 = 0x00;
pub const TLV_AL_MAC: u8 = 0x01;
pub const TLV_MAC_ADDR: u8 = 0x02;
pub const TLV_DEVICE_INFO: u8 = 0x03;
pub const TLV_1905_NEIGHBOR: u8 = 0x07;
pub const TLV_LINK_METRIC_QUERY: u8 = 0x08;
pub const TLV_TX_LINK_METRIC: u8 = 0x09;
pub const TLV_RX_LINK_METRIC: u8 = 0x0a;
pub const TLV_VENDOR_SPECIFIC: u8 = 0x0b;
pub const TLV_LINK_METRIC_RESULT: u8 = 0x0c;
pub const TLV_SEARCHED_ROLE: u8 = 0x0d;
pub const TLV_AUTOCFG_FREQ_BAND: u8 = 0x0e;
pub const TLV_SUPPORTED_ROLE: u8 = 0x0f;
pub const TLV_SUPPORTED_FREQ_BAND: u8 = 0x10;
pub const TLV_WSC: u8 = 0x11;
pub const TLV_DEVICE_IDENT: u8 = 0x15;
pub const TLV_SUPPORTED_SERVICE: u8 = 0x80;
pub const TLV_SEARCHED_SERVICE: u8 = 0x81;
pub const TLV_AP_RADIO_ID: u8 = 0x82;
pub const TLV_AP_OPER_BSS: u8 = 0x83;
pub const TLV_ASSOC_CLIENTS: u8 = 0x84;
pub const TLV_AP_RADIO_BASIC_CAPS: u8 = 0x85;
pub const TLV_AP_HT_CAPS: u8 = 0x86;
pub const TLV_AP_VHT_CAPS: u8 = 0x87;
pub const TLV_AP_HE_CAPS: u8 = 0x88;
pub const TLV_STEERING_POLICY: u8 = 0x89;
pub const TLV_METRIC_RPT_POLICY: u8 = 0x8a;
pub const TLV_CHANNEL_PREF: u8 = 0x8b;
pub const TLV_TX_POWER_LIMIT: u8 = 0x8d;
pub const TLV_CHAN_SEL_RESP: u8 = 0x8e;
pub const TLV_OPER_CHAN_REPORT: u8 = 0x8f;
pub const TLV_CLIENT_ASSOC_EVENT: u8 = 0x92;
pub const TLV_AP_METRIC_QUERY: u8 = 0x93;
pub const TLV_AP_METRICS: u8 = 0x94;
pub const TLV_STA_MAC_ADDR: u8 = 0x95;
pub const TLV_ASSOC_STA_LINK_METRIC: u8 = 0x96;
pub const TLV_STEERING_REQ: u8 = 0x9b;
pub const TLV_CLIENT_ASSOC_CTRL_REQ: u8 = 0x9d;
pub const TLV_STEERING_BTM_RPT: u8 = 0x9e;
pub const TLV_AP_CAP: u8 = 0xa1;
pub const TLV_ASSOC_STA_TRAFFIC_STATS: u8 = 0xa2;
pub const TLV_AP_WIFI6_CAPS: u8 = 0xaa;
pub const TLV_MULTIAP_PROFILE: u8 = 0xb3;
pub const TLV_EHT_OPERATIONS: u8 = 0xc7;
pub const TLV_EXT_ASSOC_STA_METRIC: u8 = 0xc8;
pub const TLV_WIFI7_AGENT_CAPS: u8 = 0xd4;
pub const TLV_AP_MLD_CONFIG: u8 = 0xe7;

pub const ROLE_REGISTRAR: u8 = 0x00;
pub const BAND_24G: u8 = 0x00;
pub const BAND_5G: u8 = 0x01;
pub const BAND_6G: u8 = 0x04;
pub const MAP_SVC_CONTROLLER: u8 = 0x00;
pub const MAP_SVC_AGENT: u8 = 0x01;
pub const MAP_PROFILE_R2: u8 = 0x02;

// ZMesh-Ext v1 subtypes
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ExtSubType {
    Caps = 0x01,
    IntentDelta = 0x02,
    TwoPcCtrl = 0x03,
    RoamSteer = 0x04,
    Telemetry = 0x05,
    AuthMac = 0x06,
    PortState = 0x07,
    Serial = 0x08,
    RoamFlush = 0x09,
    NeighborList = 0x0a,
    FtConfig = 0x0b,
    RadioState = 0x0c,
}

pub const EXT_CAP_EASYMESH_R2: u32 = 1 << 0;
pub const EXT_CAP_WSC_M1M2: u32 = 1 << 1;
pub const EXT_CAP_IR_DELTA: u32 = 1 << 2;
pub const EXT_CAP_2PC_ROLLBACK: u32 = 1 << 3;
pub const EXT_CAP_ROAM_STEER: u32 = 1 << 4;
pub const EXT_CAP_MULTI_SSID_VLAN: u32 = 1 << 5;
pub const EXT_CAP_UDP_FALLBACK: u32 = 1 << 6;
pub const EXT_CAP_CONTROLLER_READY: u32 = 1 << 7;
pub const EXT_CAP_WSC_PER_BAND: u32 = 1 << 8;
pub const EXT_CAP_BACKHAUL: u32 = 1 << 9;
pub const EXT_CAP_RADIO_CFG: u32 = 1 << 10;

pub const TWO_PC_PREPARE: u8 = 1;
pub const TWO_PC_ACK: u8 = 2;
pub const TWO_PC_COMMIT: u8 = 3;
pub const TWO_PC_ROLLBACK: u8 = 4;
pub const TWO_PC_NACK: u8 = 5;

pub const BH_MODE_WIRED: u8 = 0;
pub const BH_MODE_AUTO: u8 = 1;
pub const BH_MODE_WIRELESS: u8 = 2;

pub const WSC_POLICY_11K: u8 = 1 << 0;
pub const WSC_POLICY_11V: u8 = 1 << 1;
pub const WSC_POLICY_11R: u8 = 1 << 2;
pub const WSC_POLICY_VALID: u8 = 1 << 7;

pub const UDP_ENCAP_HDR_LEN: usize = 14;

// ============================================================================
// Core CMDU Header, Zero-Copy TLV Scanner & Writer
// ============================================================================

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CmduHdr {
    pub version: u8,
    pub msg_type: u16,
    pub mid: u16,
    pub fid: u8,
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlvSpan<'a> {
    pub ty: u8,
    pub val: &'a [u8],
}

#[derive(Clone, Debug, Default)]
pub struct TlvIndex<'a> {
    pub items: Vec<TlvSpan<'a>>,
    pub truncated: bool,
}

impl<'a> TlvIndex<'a> {
    pub fn find(&self, ty: u8) -> Option<TlvSpan<'a>> {
        self.items.iter().copied().find(|t| t.ty == ty)
    }

    pub fn find_vendor(&self, oui: &[u8; 3]) -> Option<TlvSpan<'a>> {
        self.items
            .iter()
            .copied()
            .find(|t| t.ty == TLV_VENDOR_SPECIFIC && t.val.len() >= 3 && &t.val[..3] == oui)
    }

    pub fn find_ext_sub(&self, sub: ExtSubType) -> Option<(u8, &'a [u8])> {
        for s in &self.items {
            if s.ty == TLV_VENDOR_SPECIFIC
                && s.val.len() >= ZMESH_EXT_HDR_LEN
                && s.val[..3] == ZMESH_EXT_OUI
                && s.val[3] == ZMESH_EXT_MAGIC
                && s.val[4] == ZMESH_EXT_VERSION
                && s.val[5] == sub as u8
            {
                return Some((s.val[6], &s.val[ZMESH_EXT_HDR_LEN..]));
            }
        }
        None
    }
}

/// Zero-copy, panic-free IEEE 1905.1 TLV scanner (stops cleanly on EOM `0x00`).
pub fn tlv_scan(buf: &[u8]) -> Result<TlvIndex<'_>, MeshError> {
    let mut items = Vec::new();
    let mut truncated = false;
    let mut off = 0usize;

    while off + 3 <= buf.len() {
        let ty = buf[off];
        let tlen = u16::from_be_bytes([buf[off + 1], buf[off + 2]]) as usize;
        off += 3;
        if ty == TLV_EOM {
            break;
        }
        if off.checked_add(tlen).is_none_or(|end| end > buf.len()) {
            truncated = true;
            break;
        }
        if items.len() < ZMESH_MAX_TLVS {
            items.push(TlvSpan {
                ty,
                val: &buf[off..off + tlen],
            });
        } else {
            truncated = true;
        }
        off += tlen;
    }
    Ok(TlvIndex { items, truncated })
}

/// Parse an IEEE 1905.1a CMDU buffer into header + indexed TLV spans.
pub fn cmdu_parse(buf: &[u8]) -> Result<(CmduHdr, TlvIndex<'_>), MeshError> {
    if buf.len() < CMDU_HDR_LEN {
        return Err(MeshError::Parse);
    }
    let hdr = CmduHdr {
        version: buf[0],
        msg_type: u16::from_be_bytes([buf[2], buf[3]]),
        mid: u16::from_be_bytes([buf[4], buf[5]]),
        fid: buf[6],
        flags: buf[7],
    };
    let tlvs = tlv_scan(&buf[CMDU_HDR_LEN..])?;
    Ok((hdr, tlvs))
}

pub struct CmduWriter {
    buf: Vec<u8>,
}

impl CmduWriter {
    pub fn new(msg_type: u16, mid: u16, flags: u8) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.push(0x00); // Message Version = 0
        buf.push(0x00); // Reserved
        buf.extend_from_slice(&msg_type.to_be_bytes());
        buf.extend_from_slice(&mid.to_be_bytes());
        buf.push(0x00); // FID = 0
        buf.push(flags);
        Self { buf }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    pub fn put_tlv(&mut self, ty: u8, val: &[u8]) -> Result<(), MeshError> {
        if val.len() > u16::MAX as usize {
            return Err(MeshError::NoSpc);
        }
        self.buf.push(ty);
        self.buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
        self.buf.extend_from_slice(val);
        Ok(())
    }

    pub fn put_vendor_tlv(&mut self, oui: &[u8; 3], body: &[u8]) -> Result<(), MeshError> {
        if body.len() > 65532 {
            return Err(MeshError::NoSpc);
        }
        let total = (3 + body.len()) as u16;
        self.buf.push(TLV_VENDOR_SPECIFIC);
        self.buf.extend_from_slice(&total.to_be_bytes());
        self.buf.extend_from_slice(oui);
        self.buf.extend_from_slice(body);
        Ok(())
    }

    pub fn put_ext_tlv(
        &mut self,
        sub: ExtSubType,
        flags: u8,
        payload: &[u8],
    ) -> Result<(), MeshError> {
        if payload.len() > 65500 {
            return Err(MeshError::NoSpc);
        }
        let total = (ZMESH_EXT_HDR_LEN + payload.len()) as u16;
        self.buf.push(TLV_VENDOR_SPECIFIC);
        self.buf.extend_from_slice(&total.to_be_bytes());
        self.buf.extend_from_slice(&ZMESH_EXT_OUI);
        self.buf.push(ZMESH_EXT_MAGIC);
        self.buf.push(ZMESH_EXT_VERSION);
        self.buf.push(sub as u8);
        self.buf.push(flags);
        self.buf.extend_from_slice(payload);
        Ok(())
    }

    pub fn finish(mut self) -> Vec<u8> {
        self.buf.extend_from_slice(&[TLV_EOM, 0x00, 0x00]);
        self.buf
    }
}

/// Fragments a TLV payload stream (`tlv_buf`, without CMDU header) into <=1470B CMDU fragments
/// respecting TLV boundaries when possible and terminating each fragment with EOM `00 00 00`.
pub fn fragment_cmdu(msg_type: u16, mid: u16, flags: u8, tlv_buf: &[u8]) -> Vec<Vec<u8>> {
    // Strip trailing EOM if caller included one; we emit EOM per fragment.
    let body = if tlv_buf.len() >= 3 && tlv_buf[tlv_buf.len() - 3..] == [0, 0, 0] {
        &tlv_buf[..tlv_buf.len() - 3]
    } else {
        tlv_buf
    };

    if body.is_empty() {
        let mut out = Vec::with_capacity(CMDU_HDR_LEN + 3);
        out.extend_from_slice(&[0x00, 0x00]);
        out.extend_from_slice(&msg_type.to_be_bytes());
        out.extend_from_slice(&mid.to_be_bytes());
        out.push(0x00);
        out.push(flags | FLAG_LAST_FRAG);
        out.extend_from_slice(&[0x00, 0x00, 0x00]);
        return vec![out];
    }

    let mut frags = Vec::new();
    let mut off = 0usize;
    let mut fid = 0u8;
    let mut tlv_rem = 0usize;

    while off < body.len() {
        let rem = body.len() - off;
        let chunk = if rem <= CMDU_FRAG_MTU {
            rem
        } else if tlv_rem >= CMDU_FRAG_MTU {
            CMDU_FRAG_MTU
        } else {
            let mut scan = tlv_rem;
            let mut best = 0usize;
            while scan + 3 <= rem && scan <= CMDU_FRAG_MTU {
                let tlen = u16::from_be_bytes([body[off + scan + 1], body[off + scan + 2]]) as usize;
                let next = scan + 3 + tlen;
                if next <= CMDU_FRAG_MTU && next <= rem {
                    scan = next;
                    best = scan;
                } else {
                    break;
                }
            }
            if best > 0 {
                best
            } else {
                CMDU_FRAG_MTU
            }
        };

        // Advance tlv_rem across `chunk`
        let mut p = 0usize;
        if tlv_rem > 0 {
            if chunk <= tlv_rem {
                tlv_rem -= chunk;
                p = chunk;
            } else {
                p = tlv_rem;
                tlv_rem = 0;
            }
        }
        while p < chunk {
            if p + 3 <= rem {
                let tlen = u16::from_be_bytes([body[off + p + 1], body[off + p + 2]]) as usize;
                let need = 3 + tlen;
                if p + need <= chunk {
                    p += need;
                } else {
                    tlv_rem = (p + need) - chunk;
                    break;
                }
            } else {
                break;
            }
        }

        let is_last = off + chunk >= body.len();
        let fflags = if is_last {
            flags | FLAG_LAST_FRAG
        } else {
            flags & !FLAG_LAST_FRAG
        };

        let mut pkt = Vec::with_capacity(CMDU_HDR_LEN + chunk + 3);
        pkt.extend_from_slice(&[0x00, 0x00]);
        pkt.extend_from_slice(&msg_type.to_be_bytes());
        pkt.extend_from_slice(&mid.to_be_bytes());
        pkt.push(fid);
        pkt.push(fflags);
        pkt.extend_from_slice(&body[off..off + chunk]);
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]);
        frags.push(pkt);

        off += chunk;
        fid = fid.wrapping_add(1);
    }
    frags
}

// ============================================================================
// 8-Slot Fragment Reassembly (MAX_CMDU_LEN = 8192)
// ============================================================================

#[derive(Clone, Debug, Default)]
struct ReasmSlot {
    active: bool,
    src_mac: [u8; 6],
    msg_type: u16,
    mid: u16,
    next_fid: u8,
    ts_ms: u64,
    mid_tlv_rem: usize,
    buf: Vec<u8>,
}

/// 8-slot IEEE 1905.1a CMDU fragment reassembler capped at `MAX_CMDU_LEN = 8192`.
#[derive(Clone, Debug)]
pub struct CmduReassembler {
    slots: [ReasmSlot; REASM_SLOTS],
}

impl Default for CmduReassembler {
    fn default() -> Self {
        Self::new()
    }
}

fn strip_nonlast_frag_eom(frag: &[u8], mid_tlv_rem: &mut usize) -> usize {
    let mut off = 0usize;
    if *mid_tlv_rem > 0 {
        if frag.len() <= *mid_tlv_rem {
            *mid_tlv_rem -= frag.len();
            return frag.len();
        }
        off = *mid_tlv_rem;
        *mid_tlv_rem = 0;
    }
    while off + 3 <= frag.len() {
        let ty = frag[off];
        let tlen = u16::from_be_bytes([frag[off + 1], frag[off + 2]]) as usize;
        if ty == TLV_EOM && tlen == 0 {
            return off;
        }
        let next = off + 3 + tlen;
        if next > frag.len() {
            *mid_tlv_rem = next - frag.len();
            return frag.len();
        }
        off = next;
    }
    frag.len()
}

impl CmduReassembler {
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| ReasmSlot::default()),
        }
    }

    /// Feeds one CMDU fragment (`hdr` + `frag` TLV payload).
    /// - Returns `Ok(Some(full_tlv_bytes))` when a complete CMDU is ready (including single-fragment).
    /// - Returns `Ok(None)` while waiting for remaining fragments or ignoring duplicate `fid`.
    /// - Returns `Err(MeshError::NoSpc | MeshError::Parse)` on overflow or out-of-order gap.
    pub fn push(
        &mut self,
        src_mac: [u8; 6],
        hdr: &CmduHdr,
        frag: &[u8],
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, MeshError> {
        let is_last = (hdr.flags & FLAG_LAST_FRAG) != 0;
        if hdr.fid == 0 && is_last {
            if frag.len() > MAX_CMDU_LEN {
                return Err(MeshError::NoSpc);
            }
            return Ok(Some(frag.to_vec()));
        }

        let mut matched: Option<usize> = None;
        let mut free_idx: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;

        for (i, s) in self.slots.iter_mut().enumerate() {
            if s.active && now_ms.saturating_sub(s.ts_ms) > REASM_TIMEOUT_MS {
                s.active = false;
                s.buf.clear();
            }
            if s.active && s.src_mac == src_mac && s.msg_type == hdr.msg_type && s.mid == hdr.mid {
                matched = Some(i);
            }
            if !s.active && free_idx.is_none() {
                free_idx = Some(i);
            }
            if s.ts_ms < oldest_ts {
                oldest_ts = s.ts_ms;
                oldest_idx = i;
            }
        }

        if hdr.fid == 0 {
            let idx = matched.or(free_idx).unwrap_or(oldest_idx);
            let slot = &mut self.slots[idx];
            slot.active = false;
            slot.mid_tlv_rem = 0;
            let add_len = strip_nonlast_frag_eom(frag, &mut slot.mid_tlv_rem);
            if add_len > MAX_CMDU_LEN {
                return Err(MeshError::NoSpc);
            }
            slot.src_mac = src_mac;
            slot.msg_type = hdr.msg_type;
            slot.mid = hdr.mid;
            slot.next_fid = 1;
            slot.ts_ms = now_ms;
            slot.buf.clear();
            slot.buf.extend_from_slice(&frag[..add_len]);
            slot.active = true;
            return Ok(None);
        }

        let Some(idx) = matched else {
            return Err(MeshError::Parse);
        };
        let slot = &mut self.slots[idx];
        if hdr.fid < slot.next_fid {
            return Ok(None); // Duplicate fragment
        }
        if hdr.fid != slot.next_fid {
            slot.active = false;
            slot.buf.clear();
            return Err(MeshError::Parse);
        }

        let add_len = if is_last {
            frag.len()
        } else {
            strip_nonlast_frag_eom(frag, &mut slot.mid_tlv_rem)
        };
        if slot.buf.len().saturating_add(add_len) > MAX_CMDU_LEN {
            slot.active = false;
            slot.buf.clear();
            return Err(MeshError::NoSpc);
        }
        slot.buf.extend_from_slice(&frag[..add_len]);
        slot.next_fid = slot.next_fid.wrapping_add(1);
        slot.ts_ms = now_ms;

        if !is_last {
            return Ok(None);
        }
        slot.active = false;
        Ok(Some(std::mem::take(&mut slot.buf)))
    }
}

// ============================================================================
// 128-Slot CMDU Deduplication Ring
// ============================================================================

#[derive(Clone, Copy, Debug, Default)]
struct DedupEntry {
    used: bool,
    src_mac: [u8; 6],
    msg_type: u16,
    mid: u16,
    fid: u8,
    ts_ms: u64,
}

#[derive(Clone, Debug)]
pub struct CmduDedupRing {
    ring: [DedupEntry; DEDUP_RING_SLOTS],
    head: usize,
}

impl Default for CmduDedupRing {
    fn default() -> Self {
        Self::new()
    }
}

impl CmduDedupRing {
    pub fn new() -> Self {
        Self {
            ring: [DedupEntry::default(); DEDUP_RING_SLOTS],
            head: 0,
        }
    }

    /// Returns `true` if `(src_mac, msg_type, mid, fid)` was already seen within `DEDUP_TTL_MS`.
    /// Otherwise records it in the 128-slot ring and returns `false`.
    pub fn check_and_insert(
        &mut self,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        fid: u8,
        now_ms: u64,
    ) -> bool {
        for e in &self.ring {
            if e.used
                && e.src_mac == src_mac
                && e.msg_type == msg_type
                && e.mid == mid
                && e.fid == fid
                && now_ms.saturating_sub(e.ts_ms) <= DEDUP_TTL_MS
            {
                return true;
            }
        }
        self.ring[self.head] = DedupEntry {
            used: true,
            src_mac,
            msg_type,
            mid,
            fid,
            ts_ms: now_ms,
        };
        self.head = (self.head + 1) % DEDUP_RING_SLOTS;
        false
    }
}

// ============================================================================
// 8-Slot ACK Retransmit Queue
// ============================================================================

#[derive(Clone, Debug, Default)]
struct AckPendingSlot {
    active: bool,
    dst_mac: [u8; 6],
    msg_type: u16,
    mid: u16,
    frame: Vec<u8>,
    last_sent_ms: u64,
    retries: u8,
    max_retries: u8,
    interval_ms: u64,
}

#[derive(Clone, Debug)]
pub struct AckRetransmitQueue {
    slots: [AckPendingSlot; ACK_QUEUE_SLOTS],
}

impl Default for AckRetransmitQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl AckRetransmitQueue {
    pub fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AckPendingSlot::default()),
        }
    }

    pub fn enqueue(
        &mut self,
        dst_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        frame: Vec<u8>,
        now_ms: u64,
        max_retries: u8,
        interval_ms: u64,
    ) {
        let idx = self
            .slots
            .iter()
            .position(|s| {
                !s.active || (s.dst_mac == dst_mac && s.msg_type == msg_type && s.mid == mid)
            })
            .unwrap_or_else(|| {
                self.slots
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, s)| s.last_sent_ms)
                    .map(|(i, _)| i)
                    .unwrap_or(0)
            });
        self.slots[idx] = AckPendingSlot {
            active: true,
            dst_mac,
            msg_type,
            mid,
            frame,
            last_sent_ms: now_ms,
            retries: 0,
            max_retries: max_retries.max(1),
            interval_ms: interval_ms.max(100),
        };
    }

    pub fn on_ack(&mut self, src_mac: [u8; 6], mid: u16) -> bool {
        let mut matched = false;
        for s in &mut self.slots {
            if s.active && s.mid == mid && (s.dst_mac == src_mac || s.dst_mac == MCAST_1905_MAC) {
                s.active = false;
                s.frame.clear();
                matched = true;
            }
        }
        matched
    }

    pub fn poll_due(&mut self, now_ms: u64) -> Vec<([u8; 6], Vec<u8>)> {
        let mut out = Vec::new();
        for s in &mut self.slots {
            if !s.active {
                continue;
            }
            if now_ms.saturating_sub(s.last_sent_ms) < s.interval_ms {
                continue;
            }
            if s.retries >= s.max_retries {
                s.active = false;
                s.frame.clear();
                continue;
            }
            s.retries += 1;
            s.last_sent_ms = now_ms;
            out.push((s.dst_mac, s.frame.clone()));
        }
        out
    }

    pub fn active_count(&self) -> usize {
        self.slots.iter().filter(|s| s.active).count()
    }
}

// ============================================================================
// ZMesh-Ext v1 Messages & Sign/Verify
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExtCapsMsg {
    pub caps_bitmap: u32,
    pub role: u8,
    pub proto_mode: u8,
    pub backend_id: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ext2pcMsg {
    pub tx_id: u32,
    pub phase: u8,
    pub err_code: u8,
    pub deadline_sec: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtTelemetryMsg {
    pub radio_count: u8,
    pub sta_count: u8,
    pub chan_util: u16,
    pub min_rcpi: i8,
    pub link_tier: u8,
    pub uptime_s: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtRoamFlushMsg {
    pub sta_mac: [u8; 6],
    pub new_owner_al: [u8; 6],
    pub new_bssid: [u8; 6],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ExtFtConfigMsg {
    pub enable: bool,
    pub mdid: u16,
    pub ft_flags: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClientAssocEv {
    pub al_mac: [u8; 6],
    pub sta_mac: [u8; 6],
    pub bssid: [u8; 6],
    pub joined: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BtmReportEv {
    pub src_bssid: [u8; 6],
    pub sta_mac: [u8; 6],
    pub status_code: u8,
    pub target_bssid: Option<[u8; 6]>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MapPolicyCfg {
    pub rpt_interval_sec: u8,
    pub rssi_thr_2g_dbm: i8,
    pub rssi_thr_5g_dbm: i8,
    pub rcpi_hyst_db: u8,
    pub chan_util_thresh: u8,
    pub steer_policy: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChanSelRespItem {
    pub ruid: [u8; 6],
    pub status_code: u8,
}

pub fn ext_put_caps(w: &mut CmduWriter, caps: &ExtCapsMsg, flags: u8) -> Result<(), MeshError> {
    let b = caps.backend_id.as_bytes();
    let blen = b.len().min(31);
    let mut body = Vec::with_capacity(7 + blen);
    body.extend_from_slice(&caps.caps_bitmap.to_be_bytes());
    body.push(caps.role);
    body.push(caps.proto_mode);
    body.push(blen as u8);
    body.extend_from_slice(&b[..blen]);
    w.put_ext_tlv(ExtSubType::Caps, flags, &body)
}

pub fn ext_parse_caps(payload: &[u8]) -> Result<ExtCapsMsg, MeshError> {
    if payload.len() < 7 {
        return Err(MeshError::Parse);
    }
    let blen = payload[6] as usize;
    if 7 + blen > payload.len() {
        return Err(MeshError::Parse);
    }
    let take = blen.min(31);
    let backend_id = String::from_utf8_lossy(&payload[7..7 + take]).into_owned();
    Ok(ExtCapsMsg {
        caps_bitmap: u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
        role: payload[4],
        proto_mode: payload[5],
        backend_id,
    })
}

pub fn ext_put_intent(w: &mut CmduWriter, intent: &IntentIr, flags: u8) -> Result<(), MeshError> {
    let sb = intent.ssid.as_bytes();
    let slen = sb.len().min(32);
    let pb = intent.passphrase.as_bytes();
    let plen = pb.len().min(64);
    let mut rflags = 0u8;
    if intent.band_steering {
        rflags |= 0x01;
    }
    if intent.roam_11k {
        rflags |= 0x02;
    }
    if intent.roam_11v {
        rflags |= 0x04;
    }
    if intent.roam_11r {
        rflags |= 0x08;
    }
    let mut body = Vec::with_capacity(10 + slen + plen);
    body.extend_from_slice(&intent.tx_id.to_be_bytes());
    body.push(intent.akm_mask.bits());
    body.push(intent.channel_2g);
    body.push(intent.channel_5g);
    body.push(rflags);
    body.push(slen as u8);
    body.extend_from_slice(&sb[..slen]);
    body.push(plen as u8);
    body.extend_from_slice(&pb[..plen]);
    w.put_ext_tlv(ExtSubType::IntentDelta, flags, &body)
}

pub fn ext_parse_intent(payload: &[u8]) -> Result<IntentIr, MeshError> {
    if payload.len() < 10 {
        return Err(MeshError::Parse);
    }
    let tx_id = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
    let akm_mask = AkmFlags::new(payload[4]);
    let channel_2g = payload[5];
    let channel_5g = payload[6];
    let rflags = payload[7];
    let slen = payload[8] as usize;
    if slen > 32 || 9 + slen + 1 > payload.len() {
        return Err(MeshError::Parse);
    }
    let ssid = String::from_utf8_lossy(&payload[9..9 + slen]).into_owned();
    let plen_off = 9 + slen;
    let plen = payload[plen_off] as usize;
    if plen > 64 || plen_off + 1 + plen > payload.len() {
        return Err(MeshError::Parse);
    }
    let passphrase =
        String::from_utf8_lossy(&payload[plen_off + 1..plen_off + 1 + plen]).into_owned();
    Ok(IntentIr {
        tx_id,
        ssid,
        passphrase,
        akm_mask,
        channel_2g,
        channel_5g,
        band_steering: (rflags & 0x01) != 0,
        roam_11k: (rflags & 0x02) != 0,
        roam_11v: (rflags & 0x04) != 0,
        roam_11r: (rflags & 0x08) != 0,
        ..Default::default()
    })
}

pub fn ext_put_2pc(w: &mut CmduWriter, msg: &Ext2pcMsg, flags: u8) -> Result<(), MeshError> {
    let mut body = [0u8; 8];
    body[0..4].copy_from_slice(&msg.tx_id.to_be_bytes());
    body[4] = msg.phase;
    body[5] = msg.err_code;
    body[6..8].copy_from_slice(&msg.deadline_sec.to_be_bytes());
    w.put_ext_tlv(ExtSubType::TwoPcCtrl, flags, &body)
}

pub fn ext_parse_2pc(payload: &[u8]) -> Result<Ext2pcMsg, MeshError> {
    if payload.len() < 8 {
        return Err(MeshError::Parse);
    }
    Ok(Ext2pcMsg {
        tx_id: u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]),
        phase: payload[4],
        err_code: payload[5],
        deadline_sec: u16::from_be_bytes([payload[6], payload[7]]),
    })
}

pub fn ext_put_telemetry(
    w: &mut CmduWriter,
    tel: &ExtTelemetryMsg,
    flags: u8,
) -> Result<(), MeshError> {
    let mut body = [0u8; 10];
    body[0] = tel.radio_count;
    body[1] = tel.sta_count;
    body[2..4].copy_from_slice(&tel.chan_util.to_be_bytes());
    body[4] = tel.min_rcpi as u8;
    body[5] = tel.link_tier;
    body[6..10].copy_from_slice(&tel.uptime_s.to_be_bytes());
    w.put_ext_tlv(ExtSubType::Telemetry, flags, &body)
}

pub fn ext_parse_telemetry(payload: &[u8]) -> Result<ExtTelemetryMsg, MeshError> {
    if payload.len() < 10 {
        return Err(MeshError::Parse);
    }
    Ok(ExtTelemetryMsg {
        radio_count: payload[0],
        sta_count: payload[1],
        chan_util: u16::from_be_bytes([payload[2], payload[3]]),
        min_rcpi: payload[4] as i8,
        link_tier: payload[5],
        uptime_s: u32::from_be_bytes([payload[6], payload[7], payload[8], payload[9]]),
    })
}

pub fn ext_put_roam_flush(
    w: &mut CmduWriter,
    msg: &ExtRoamFlushMsg,
    flags: u8,
) -> Result<(), MeshError> {
    let mut body = [0u8; 18];
    body[0..6].copy_from_slice(&msg.sta_mac);
    body[6..12].copy_from_slice(&msg.new_owner_al);
    body[12..18].copy_from_slice(&msg.new_bssid);
    w.put_ext_tlv(ExtSubType::RoamFlush, flags, &body)
}

pub fn ext_parse_roam_flush(payload: &[u8]) -> Result<ExtRoamFlushMsg, MeshError> {
    if payload.len() < 6 {
        return Err(MeshError::Parse);
    }
    let mut out = ExtRoamFlushMsg::default();
    out.sta_mac.copy_from_slice(&payload[..6]);
    if payload.len() >= 12 {
        out.new_owner_al.copy_from_slice(&payload[6..12]);
    }
    if payload.len() >= 18 {
        out.new_bssid.copy_from_slice(&payload[12..18]);
    }
    Ok(out)
}

pub fn ext_put_ft_config(
    w: &mut CmduWriter,
    msg: &ExtFtConfigMsg,
    flags: u8,
) -> Result<(), MeshError> {
    let mdid = if msg.mdid == 0 { 0x5a4d } else { msg.mdid };
    let body = [
        u8::from(msg.enable),
        (mdid >> 8) as u8,
        (mdid & 0xff) as u8,
        msg.ft_flags,
    ];
    w.put_ext_tlv(ExtSubType::FtConfig, flags, &body)
}

pub fn ext_parse_ft_config(payload: &[u8]) -> Result<ExtFtConfigMsg, MeshError> {
    if payload.len() < 4 {
        return Err(MeshError::Parse);
    }
    let raw_mdid = u16::from_be_bytes([payload[1], payload[2]]);
    Ok(ExtFtConfigMsg {
        enable: payload[0] != 0,
        mdid: if raw_mdid == 0 { 0x5a4d } else { raw_mdid },
        ft_flags: payload[3],
    })
}

pub fn ext_put_ports(w: &mut CmduWriter, ports: &[PortIr], flags: u8) -> Result<(), MeshError> {
    let mut body = Vec::with_capacity(2 + ports.len() * 16);
    body.push(1u8);
    body.push(0u8); // placeholder count
    let mut cnt = 0u8;
    for p in ports.iter().take(ZMESH_MAX_PORTS) {
        let nb = p.ifname.as_bytes();
        let nlen = nb.len().min(15);
        let mut pflags = 0u8;
        if p.up {
            pflags |= 0x01;
        }
        if p.is_uplink {
            pflags |= 0x02;
        }
        if p.ifname == "fttr0" || p.ifname == "pon" {
            pflags |= 0x04;
        }
        if p.duplex == "full" {
            pflags |= 0x08;
        }
        if p.role == "wan" {
            pflags |= 0x10;
        }
        let spd = p.speed_mbps.min(u16::MAX as u32) as u16;
        let mspd = p.max_speed_mbps.min(u16::MAX as u32) as u16;
        body.push(p.slot);
        body.push(pflags);
        body.extend_from_slice(&spd.to_be_bytes());
        body.extend_from_slice(&mspd.to_be_bytes());
        body.push(nlen as u8);
        body.extend_from_slice(&nb[..nlen]);
        cnt += 1;
    }
    body[1] = cnt;
    w.put_ext_tlv(ExtSubType::PortState, flags, &body)
}

pub fn ext_parse_ports(payload: &[u8]) -> Result<Vec<PortIr>, MeshError> {
    if payload.len() < 2 || payload[0] != 1 {
        return Err(MeshError::Parse);
    }
    let cnt = payload[1] as usize;
    let mut off = 2usize;
    let mut out = Vec::new();
    for _ in 0..cnt.min(ZMESH_MAX_PORTS) {
        if off + 7 > payload.len() {
            break;
        }
        let slot = payload[off];
        let pflags = payload[off + 1];
        let speed_mbps = u16::from_be_bytes([payload[off + 2], payload[off + 3]]) as u32;
        let max_speed_mbps = u16::from_be_bytes([payload[off + 4], payload[off + 5]]) as u32;
        let nlen = payload[off + 6] as usize;
        if off + 7 + nlen > payload.len() {
            break;
        }
        let raw_name = String::from_utf8_lossy(&payload[off + 7..off + 7 + nlen.min(15)]).into_owned();
        off += 7 + nlen;

        let (ifname, label, role, is_uplink) = if (pflags & 0x04) != 0 {
            ("fttr0".to_string(), "FTTR0".to_string(), "uplink".to_string(), true)
        } else {
            let lbl = raw_name.to_ascii_uppercase();
            let up = (pflags & 0x02) != 0;
            let r = if up {
                "uplink"
            } else if (pflags & 0x10) != 0 {
                "wan"
            } else {
                "lan"
            };
            (raw_name, lbl, r.to_string(), up)
        };
        out.push(PortIr {
            slot,
            ifname,
            label,
            role,
            up: (pflags & 0x01) != 0,
            is_uplink,
            speed_mbps,
            max_speed_mbps,
            duplex: if (pflags & 0x08) != 0 {
                "full".to_string()
            } else {
                String::new()
            },
        });
    }
    Ok(out)
}

pub fn ext_parse_radio_state(payload: &[u8], node: &mut NodeIr) -> Result<(), MeshError> {
    const RADIO_STATE_LEN: usize = 42;
    if payload.len() < 2 || payload[0] != 1 {
        return Err(MeshError::Parse);
    }
    let count = payload[1] as usize;
    let mut pos = 2usize;
    for _ in 0..count {
        if pos >= payload.len() {
            return Err(MeshError::Parse);
        }
        let rlen = payload[pos] as usize;
        if rlen < RADIO_STATE_LEN || pos + 1 + rlen > payload.len() {
            return Err(MeshError::Parse);
        }
        pos += 1 + rlen;
    }

    for r in &mut node.radios {
        r.present = false;
    }
    pos = 2;
    for _ in 0..count {
        let rlen = payload[pos] as usize;
        let p = &payload[pos + 1..pos + 1 + rlen];
        pos += 1 + rlen;

        let mut ruid = [0u8; 6];
        ruid.copy_from_slice(&p[0..6]);
        let mut bssid = [0u8; 6];
        bssid.copy_from_slice(&p[6..12]);

        let existing_idx = node
            .radios
            .iter()
            .position(|r| !r.present && r.ruid == ruid)
            .or_else(|| {
                if !mac_is_zero(&bssid) {
                    node.radios
                        .iter()
                        .position(|r| !r.present && r.bssid == bssid)
                } else {
                    None
                }
            });

        let target_idx = if let Some(idx) = existing_idx {
            idx
        } else if node.radios.len() < ZMESH_MAX_RADIOS {
            node.radios.push(RadioIr::default());
            node.radios.len() - 1
        } else if let Some(idx) = node.radios.iter().position(|r| !r.present) {
            node.radios[idx] = RadioIr::default();
            idx
        } else {
            continue;
        };

        let old = node.radios[target_idx].clone();
        let v = (p[15] & 0x3f) as u16;
        let mut r = RadioIr {
            ssid: old.ssid,
            ifname: old.ifname,
            chan_pref_summary: old.chan_pref_summary,
            mld_addr: old.mld_addr,
            mld_link_id: old.mld_link_id,
            nr_hash: old.nr_hash,
            dialect: old.dialect,
            max_nss: old.max_nss,
            present: true,
            ruid,
            bssid,
            bssid_verified: is_verified_unicast_bssid(&bssid),
            band: p[12],
            subband: p[13],
            valid: v | ZMESH_RV_STATE,
            up: (p[14] & 0x01) != 0,
            disabled: (p[14] & 0x02) != 0,
            modes: u32::from_be_bytes([p[24], p[25], p[26], p[27]]),
            chans: ((u32::from_be_bytes([p[28], p[29], p[30], p[31]]) as u64) << 32)
                | (u32::from_be_bytes([p[32], p[33], p[34], p[35]]) as u64),
            cfg_known: true,
            cfg_channel: p[36],
            cfg_htmode: htmode_format(p[37], u16::from_be_bytes([p[38], p[39]])),
            cfg_txpower: p[40] as i8,
            cfg_err: p[41],
            ..Default::default()
        };
        if (v & ZMESH_RV_CHANNEL) != 0 {
            r.channel = p[16];
        }
        if (v & ZMESH_RV_BW) != 0 {
            r.bw_mhz = u16::from_be_bytes([p[17], p[18]]);
            r.htmode = htmode_format(p[19], r.bw_mhz);
        }
        if (v & ZMESH_RV_TXPOWER) != 0 {
            r.txpower = p[20] as i8;
        }
        if (v & ZMESH_RV_UTIL) != 0 {
            r.chan_util_pct = (((p[21] as u16) * 100 + 127) / 255) as u8;
        }
        if (v & ZMESH_RV_STA) != 0 {
            r.sta_count = u16::from_be_bytes([p[22], p[23]]);
        }
        node.radios[target_idx] = r;
    }
    node.radios.retain(|r| r.present);
    Ok(())
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + b - b'a'),
        b'A'..=b'F' => Some(10 + b - b'A'),
        _ => None,
    }
}

fn decode_cand16(hx: &str, def_pref: u8) -> Option<[u8; 16]> {
    let bytes = hx.as_bytes();
    let nbytes = if bytes.len() >= 32 {
        16usize
    } else if bytes.len() >= 26 {
        13usize
    } else {
        return None;
    };
    let mut out = [0u8; 16];
    for i in 0..nbytes {
        let hi = decode_hex_nibble(bytes[i * 2])?;
        let lo = decode_hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    if nbytes == 13 {
        out[13] = 0x03;
        out[14] = 0x01;
        out[15] = def_pref;
    }
    Some(out)
}

pub fn ext_put_roam(w: &mut CmduWriter, req: &RoamReqIr, flags: u8) -> Result<(), MeshError> {
    const PREFS: [u8; 3] = [0xff, 0xc8, 0x96];
    let is_soft = (req.steer_flags & ZMESH_STEER_F_SOFT) != 0
        && (req.steer_flags & ZMESH_STEER_F_HARD) == 0;
    let (wflags, timer_tu) = if is_soft {
        (0x02 | 0x04, 0u16)
    } else {
        let hard_bit = if (req.steer_flags & ZMESH_STEER_F_HARD) != 0 {
            0x08
        } else {
            0x00
        };
        (
            0x01 | 0x02 | hard_bit,
            if req.disassoc_timer != 0 {
                req.disassoc_timer
            } else {
                100
            },
        )
    };
    let ch = if req.dst_channel != 0 {
        req.dst_channel
    } else {
        36
    };
    let opc = if req.dst_op_class != 0 {
        req.dst_op_class
    } else {
        calc_global_opclass(if ch <= 14 { 0 } else { 1 }, ch, 20)
    };

    let mut body = Vec::with_capacity(24 + ZMESH_MAX_BTM_CANDS * 16);
    body.extend_from_slice(&req.sta_mac);
    body.extend_from_slice(&req.dst_bssid);
    body.push(req.dst_channel);
    body.push(wflags);
    body.extend_from_slice(&timer_tu.to_be_bytes());
    body.extend_from_slice(&req.src_bssid);
    body.push(opc);
    body.push(0); // placeholder cand count
    let mut ccnt = 0u8;
    for (i, hx) in req.cand_nr_hex.iter().take(ZMESH_MAX_BTM_CANDS).enumerate() {
        if let Some(c16) = decode_cand16(hx, PREFS[i]) {
            body.extend_from_slice(&c16);
            ccnt += 1;
        }
    }
    body[23] = ccnt;
    w.put_ext_tlv(ExtSubType::RoamSteer, flags, &body)
}

pub fn ext_parse_roam(payload: &[u8]) -> Result<RoamReqIr, MeshError> {
    if payload.len() < 16 {
        return Err(MeshError::Parse);
    }
    let mut out = RoamReqIr::default();
    out.sta_mac.copy_from_slice(&payload[0..6]);
    out.dst_bssid.copy_from_slice(&payload[6..12]);
    out.dst_channel = payload[12];
    let wflags = payload[13];
    out.disassoc_timer = u16::from_be_bytes([payload[14], payload[15]]);
    if (wflags & 0x01) == 0 {
        out.steer_flags = ZMESH_STEER_F_SOFT;
    } else if (wflags & 0x08) != 0 {
        out.steer_flags = ZMESH_STEER_F_HARD;
    }
    if payload.len() >= 24 {
        out.src_bssid.copy_from_slice(&payload[16..22]);
        out.dst_op_class = payload[22];
        let raw_cnt = (payload[23] as usize).min(ZMESH_MAX_BTM_CANDS);
        for c in 0..raw_cnt {
            let start = 24 + c * 16;
            if start + 16 > payload.len() {
                break;
            }
            out.cand_nr_hex
                .push(crate::crypto::hex_encode(&payload[start..start + 16]));
        }
    }
    Ok(out)
}

pub fn ext_put_neighbor_list(
    w: &mut CmduWriter,
    entries: &[NrEntryIr],
    flags: u8,
) -> Result<(), MeshError> {
    let mut body = Vec::with_capacity(1 + entries.len() * 32);
    body.push(0); // count placeholder
    let mut written = 0u8;
    for e in entries.iter().take(ZMESH_MAX_NR_ENTRIES) {
        let nr13 = if let Some(c16) = decode_cand16(&e.nr_hex26, 0xff) {
            let mut a = [0u8; 13];
            a.copy_from_slice(&c16[..13]);
            a
        } else if let Some((raw, _)) =
            build_11k_nr_body(&e.bssid, e.band, e.channel, e.bw_mhz, true, false, false, 0)
        {
            let mut a = [0u8; 13];
            a.copy_from_slice(&raw[..13]);
            a
        } else {
            continue;
        };
        let sb = e.ssid.as_bytes();
        let slen = sb.len().min(32);
        body.extend_from_slice(&e.bssid);
        body.extend_from_slice(&nr13);
        body.push(slen as u8);
        body.extend_from_slice(&sb[..slen]);
        written += 1;
    }
    body[0] = written;
    w.put_ext_tlv(ExtSubType::NeighborList, flags, &body)
}

pub fn ext_parse_neighbor_list(payload: &[u8]) -> Result<Vec<NrEntryIr>, MeshError> {
    if payload.is_empty() {
        return Err(MeshError::Parse);
    }
    let total = payload[0] as usize;
    let mut off = 1usize;
    let mut out = Vec::new();
    for _ in 0..total {
        if off + 20 > payload.len() {
            return Err(MeshError::Parse);
        }
        let slen = payload[off + 19] as usize;
        if slen > 32 || off + 20 + slen > payload.len() {
            return Err(MeshError::Parse);
        }
        if out.len() < ZMESH_MAX_NR_ENTRIES {
            let mut bssid = [0u8; 6];
            bssid.copy_from_slice(&payload[off..off + 6]);
            let nr13 = &payload[off + 6..off + 19];
            let op_class = nr13[10];
            let channel = nr13[11];
            let band = if op_class >= 131 {
                2
            } else if channel <= 14 {
                0
            } else {
                1
            };
            let nr_hex26 = crate::crypto::hex_encode(nr13);
            let btm_hex32 = format!("{nr_hex26}0301ff");
            let ssid = String::from_utf8_lossy(&payload[off + 20..off + 20 + slen]).into_owned();
            out.push(NrEntryIr {
                bssid,
                ssid,
                op_class,
                channel,
                band,
                bw_mhz: 0,
                nr_hex26,
                btm_hex32,
            });
        }
        off += 20 + slen;
    }
    Ok(out)
}

/// Appends an HMAC-SHA256 anti-replay authentication TLV (`ExtSubType::AuthMac`).
pub fn ext_sign_cmdu(
    w: &mut CmduWriter,
    psk: &[u8],
    seq: u32,
    nonce: &[u8; 8],
) -> Result<(), MeshError> {
    if psk.is_empty() {
        return Err(MeshError::Inval);
    }
    let mut body = [0u8; 28];
    body[0..4].copy_from_slice(&seq.to_be_bytes());
    body[4..12].copy_from_slice(nonce);
    let mut tag = hmac_sha256_spans(psk, &[w.as_bytes(), &body[..12]]);
    body[12..28].copy_from_slice(&tag[..16]);
    zeroize_slice(&mut tag);
    w.put_ext_tlv(ExtSubType::AuthMac, ZMESH_EXT_FLAG_SIGNED, &body)
}

/// Verifies an HMAC-SHA256 signed ZMesh-Ext v1 CMDU and returns the strictly increasing `seq`.
pub fn ext_verify_cmdu(
    cmdu_buf: &[u8],
    tlvs: &TlvIndex<'_>,
    psk: &[u8],
    last_seen_seq: u32,
) -> Result<u32, MeshError> {
    if psk.is_empty() {
        return Err(MeshError::Inval);
    }
    let (_, auth) = tlvs.find_ext_sub(ExtSubType::AuthMac).ok_or(MeshError::Auth)?;
    if auth.len() < 28 {
        return Err(MeshError::Auth);
    }
    let base_ptr = cmdu_buf.as_ptr() as usize;
    let auth_ptr = auth.as_ptr() as usize;
    let hdr_overhead = 3 + ZMESH_EXT_HDR_LEN;
    if auth_ptr < base_ptr + CMDU_HDR_LEN + hdr_overhead || auth_ptr > base_ptr + cmdu_buf.len() {
        return Err(MeshError::Parse);
    }
    let seq = u32::from_be_bytes([auth[0], auth[1], auth[2], auth[3]]);
    if seq <= last_seen_seq {
        return Err(MeshError::Auth);
    }
    let tlv_start = (auth_ptr - base_ptr) - hdr_overhead;
    let mut tag = hmac_sha256_spans(psk, &[&cmdu_buf[..tlv_start], &auth[..12]]);
    let ok = ct_eq(&tag[..16], &auth[12..28]);
    zeroize_slice(&mut tag);
    if !ok {
        return Err(MeshError::Auth);
    }
    Ok(seq)
}

// ============================================================================
// Standard IEEE 1905.1 / EasyMesh R1–R3+ Builders & Helpers
// ============================================================================

pub fn is_valid_primary_channel(band: u8, ch: u8) -> bool {
    if ch == 0 {
        return false;
    }
    if band == 0 {
        return (1..=14).contains(&ch);
    }
    if band == 2 {
        return ch == 2 || ((1..=233).contains(&ch) && (ch - 1) % 4 == 0);
    }
    ((36..=64).contains(&ch) && (ch - 36) % 4 == 0)
        || ((100..=144).contains(&ch) && (ch - 100) % 4 == 0)
        || ((149..=177).contains(&ch) && (ch - 149) % 4 == 0)
}

pub fn calc_global_opclass(band: u8, ch: u8, _bw_mhz: u16) -> u8 {
    if band == 2 || (band != 0 && ch > 177) {
        return if ch == 2 { 136 } else { 131 };
    }
    if band == 0 || (1..=14).contains(&ch) {
        return if ch == 14 { 82 } else { 81 };
    }
    match ch {
        36..=48 => 115,
        52..=64 => 118,
        100..=144 => 121,
        149..=161 => 124,
        165..=255 => 125,
        _ => 115,
    }
}

pub fn calc_chan_opclass(band: u8, ch: u8, bw_mhz: u16) -> u8 {
    if band == 2 || (band != 0 && ch > 177) {
        return match bw_mhz {
            320.. => 137,
            160.. => 134,
            80.. => 133,
            40.. => 132,
            _ => {
                if ch == 2 {
                    136
                } else {
                    131
                }
            }
        };
    }
    if band == 0 || (1..=14).contains(&ch) {
        if bw_mhz >= 40 {
            return if (8..=13).contains(&ch) { 84 } else { 83 };
        }
        return if ch == 14 { 82 } else { 81 };
    }
    if bw_mhz >= 160 {
        return 129;
    }
    if bw_mhz >= 80 {
        return 128;
    }
    if bw_mhz >= 40 {
        return match ch {
            36..=48 => {
                if ch == 40 || ch == 48 {
                    117
                } else {
                    116
                }
            }
            52..=64 => {
                if ch == 56 || ch == 64 {
                    120
                } else {
                    119
                }
            }
            100..=144 => {
                if matches!(ch, 104 | 112 | 120 | 128 | 136 | 144) {
                    123
                } else {
                    122
                }
            }
            149..=161 => {
                if ch == 153 || ch == 161 {
                    127
                } else {
                    126
                }
            }
            165..=255 => 125,
            _ => 116,
        };
    }
    calc_global_opclass(1, ch, 20)
}

pub fn opclass_to_bw_mhz(oc: u8) -> u16 {
    match oc {
        81 | 82 | 115 | 118 | 121 | 124 | 125 | 131 | 136 => 20,
        83 | 84 | 116 | 117 | 119 | 120 | 122 | 123 | 126 | 127 | 132 => 40,
        128 | 133 => 80,
        129 | 130 | 134 | 135 => 160,
        137 => 320,
        _ => 0,
    }
}

pub fn opclass_to_band(oc: u8) -> Option<u8> {
    match oc {
        131..=137 => Some(2),
        115..=130 => Some(1),
        81..=84 => Some(0),
        _ => None,
    }
}

pub fn infer_band_from_ruid(ruid: &[u8; 6]) -> Option<u8> {
    let mut s = String::with_capacity(6);
    for (i, &c) in ruid.iter().enumerate() {
        if c == 0 {
            if ruid[i + 1..].iter().any(|&x| x != 0) {
                return None;
            }
            break;
        }
        if !(0x20..=0x7e).contains(&c) {
            return None;
        }
        s.push((c as char).to_ascii_uppercase());
    }
    if s.len() < 4 {
        return None;
    }
    if s.contains("24G")
        || s.contains("2.4G")
        || s.starts_with("MAP24")
        || s.starts_with("MAP2G")
        || s.starts_with("NP2G")
        || s.starts_with("WL2G")
    {
        return Some(0);
    }
    if s.contains("6G")
        && (s.starts_with("MAP")
            || s.starts_with("NP")
            || s.starts_with("WL")
            || s.starts_with("6G"))
    {
        return Some(2);
    }
    if s.contains("5G")
        && (s.starts_with("MAP")
            || s.starts_with("NP")
            || s.starts_with("WL")
            || s.starts_with("5G"))
    {
        return Some(1);
    }
    None
}

pub fn sanitize_rssi_dbm(raw_dbm: i32, offset_db: i32) -> i8 {
    if raw_dbm == 0 || raw_dbm > -10 || raw_dbm <= -105 {
        return ZMESH_RSSI_INVALID;
    }
    let off = offset_db.clamp(-12, 12);
    (raw_dbm + off).clamp(-100, -15) as i8
}

pub fn rcpi_to_dbm(rcpi: u8) -> i8 {
    if rcpi == 0 || rcpi >= 220 {
        return ZMESH_RSSI_INVALID;
    }
    sanitize_rssi_dbm((rcpi / 2) as i32 - 110, 0)
}

/// Builds a 13B (without pref) or 16B (with `03 01 <pref>`) IEEE 802.11k Neighbor Report body.
pub fn build_11k_nr_body(
    bssid: &[u8; 6],
    band: u8,
    ch: u8,
    bw_mhz: u16,
    is_he: bool,
    is_11r: bool,
    with_pref: bool,
    pref: u8,
) -> Option<(Vec<u8>, String)> {
    if !is_valid_primary_channel(band, ch) {
        return None;
    }
    let mut info = 0x0000_0002u32 | 0x0000_0004 | 0x0000_0800 | 0x0002_0000;
    if band == 1 {
        info |= 0x0004_0000;
    }
    if is_he {
        info |= 0x0020_0000;
    }
    if is_11r {
        info |= 0x0000_0008 | 0x0001_0000;
    }
    let mut raw = Vec::with_capacity(if with_pref { 16 } else { 13 });
    raw.extend_from_slice(bssid);
    raw.extend_from_slice(&info.to_le_bytes());
    raw.push(calc_global_opclass(band, ch, bw_mhz));
    raw.push(ch);
    raw.push(if is_he {
        14
    } else if band == 1 {
        9
    } else {
        7
    });
    if with_pref {
        raw.extend_from_slice(&[0x03, 0x01, pref]);
    }
    let hex = crate::crypto::hex_encode(&raw);
    Some((raw, hex))
}

pub fn build_discovery(
    mid: u16,
    al_mac: &[u8; 6],
    if_mac: &[u8; 6],
    opt_ext: Option<&ExtCapsMsg>,
) -> Vec<u8> {
    let mut w = CmduWriter::new(CMDU_TOPO_DISCOVERY, mid, FLAG_LAST_FRAG | FLAG_RELAY);
    let _ = w.put_tlv(TLV_AL_MAC, al_mac);
    let _ = w.put_tlv(TLV_MAC_ADDR, if_mac);
    if let Some(ext) = opt_ext {
        let _ = ext_put_caps(&mut w, ext, 0);
    }
    w.finish()
}

pub fn build_topo_query(mid: u16) -> Vec<u8> {
    let mut w = CmduWriter::new(CMDU_TOPO_QUERY, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
    w.finish()
}

pub fn build_ap_cap_query(mid: u16) -> Vec<u8> {
    CmduWriter::new(CMDU_AP_CAP_QUERY, mid, FLAG_LAST_FRAG).finish()
}

pub fn build_chan_pref_query(mid: u16) -> Vec<u8> {
    CmduWriter::new(CMDU_CHAN_PREF_QUERY, mid, FLAG_LAST_FRAG).finish()
}

pub fn build_link_metric_query(mid: u16) -> Vec<u8> {
    let mut w = CmduWriter::new(CMDU_LINK_METRIC_QUERY, mid, FLAG_LAST_FRAG);
    // IEEE 1905.1 §6.4.10: query all neighbors (0x00), both TX and RX link metrics (0x02)
    let _ = w.put_tlv(TLV_LINK_METRIC_QUERY, &[0x00, 0x02]);
    w.finish()
}

/// Extracts neighbor 1905 AL-MACs from `TLV_1905_NEIGHBOR (0x07)` TLVs.
pub fn extract_1905_neighbors(tlvs: &TlvIndex<'_>) -> Vec<[u8; 6]> {
    let mut out = Vec::new();
    for t in &tlvs.items {
        if t.ty != TLV_1905_NEIGHBOR || t.val.len() < 13 {
            continue;
        }
        // 6B local interface MAC + N * (6B neighbor AL-MAC + 1B bridge flag)
        let mut pos = 6usize;
        while pos + 7 <= t.val.len() {
            let mut m = [0u8; 6];
            m.copy_from_slice(&t.val[pos..pos + 6]);
            if is_valid_unicast_mac(&m) && !out.contains(&m) {
                out.push(m);
            }
            pos += 7;
        }
    }
    out
}

pub fn build_ack(mid: u16) -> Vec<u8> {
    CmduWriter::new(CMDU_1905_ACK, mid, FLAG_LAST_FRAG).finish()
}

pub fn build_autocfg_search(
    mid: u16,
    al_mac: &[u8; 6],
    band: u8,
    opt_ext: Option<&ExtCapsMsg>,
) -> Vec<u8> {
    let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_SEARCH, mid, FLAG_LAST_FRAG | FLAG_RELAY);
    let _ = w.put_tlv(TLV_AL_MAC, al_mac);
    let _ = w.put_tlv(TLV_SEARCHED_ROLE, &[ROLE_REGISTRAR]);
    let _ = w.put_tlv(TLV_AUTOCFG_FREQ_BAND, &[band]);
    let _ = w.put_tlv(TLV_SEARCHED_SERVICE, &[1, MAP_SVC_CONTROLLER]);
    let _ = w.put_tlv(TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
    if let Some(ext) = opt_ext {
        let _ = ext_put_caps(&mut w, ext, 0);
    }
    w.finish()
}

pub fn build_autocfg_resp(mid: u16, band: u8, opt_ext: Option<&ExtCapsMsg>) -> Vec<u8> {
    let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_RESP, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_SUPPORTED_ROLE, &[ROLE_REGISTRAR]);
    let _ = w.put_tlv(TLV_SUPPORTED_FREQ_BAND, &[band]);
    let _ = w.put_tlv(TLV_SUPPORTED_SERVICE, &[1, MAP_SVC_CONTROLLER]);
    let _ = w.put_tlv(TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
    if let Some(ext) = opt_ext {
        let _ = ext_put_caps(&mut w, ext, 0);
    }
    w.finish()
}

fn find_zmesh_ext_vendor_tlv(body_with_hdr: &[u8], start: usize) -> usize {
    let mut pos = start;
    while pos + 3 <= body_with_hdr.len() {
        let tt = body_with_hdr[pos];
        let tl = u16::from_be_bytes([body_with_hdr[pos + 1], body_with_hdr[pos + 2]]) as usize;
        if tt == TLV_EOM {
            break;
        }
        if tl > body_with_hdr.len() - pos - 3 {
            break;
        }
        if tt == TLV_VENDOR_SPECIFIC && tl >= 3 && &body_with_hdr[pos + 3..pos + 6] == &ZMESH_EXT_OUI
        {
            return pos;
        }
        pos += 3 + tl;
    }
    body_with_hdr.len()
}

/// Inserts ZTE OEM `DevIdenExt` vendor TLV (`00:19:C6`, ver `0x02`, band `0x00`, type `0x09`)
/// ahead of any `ZMesh-Ext (02:5A:4D)` vendor TLV and before the trailing EOM (`00 00 00`).
pub fn append_zte_dev_iden_ext(
    cmdu: &mut Vec<u8>,
    al_mac: &[u8; 6],
    model: &str,
    market_sign: Option<&str>,
) -> Result<(), MeshError> {
    if cmdu.len() < CMDU_HDR_LEN + 3 {
        return Err(MeshError::Inval);
    }
    let base_len = cmdu.len() - 3;
    if cmdu[base_len] != TLV_EOM || cmdu[base_len + 1] != 0 || cmdu[base_len + 2] != 0 {
        return Err(MeshError::Parse);
    }

    let mdl = model.trim();
    let mdl = if mdl.is_empty() { "ZXSLC SR1010" } else { mdl };
    let mlen = mdl.len().min(48);
    let msign = market_sign.filter(|s| !s.is_empty()).unwrap_or("8000");
    let slen = msign.len().min(15);

    let mut vbuf = Vec::with_capacity(200);
    // 6B ZTE Vendor Header (OUI 00:19:C6, ver=0x02, band=0x00, type=0x09)
    vbuf.extend_from_slice(&ZTE_OUI);
    vbuf.push(0x02);
    vbuf.push(0x00);
    vbuf.push(0x09);

    // Sub-TLV 0x40 (VendorDevIdenExt): BE3600 Pro layout (165B minimum padded payload)
    let sub40_hdr = vbuf.len();
    vbuf.push(0x40);
    vbuf.extend_from_slice(&[0x00, 0x00]);
    let sub40_start = vbuf.len();

    let serial = format!(
        "ZWRT{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        al_mac[0], al_mac[1], al_mac[2], al_mac[3], al_mac[4], al_mac[5]
    );
    let mut serial_blk = [0u8; 128];
    let sb = serial.as_bytes();
    let copy_n = sb.len().min(serial_blk.len());
    serial_blk[..copy_n].copy_from_slice(&sb[..copy_n]);
    vbuf.extend_from_slice(&serial_blk);

    vbuf.push(0x00); // str[0]: ""
    vbuf.push(mlen as u8);
    vbuf.extend_from_slice(&mdl.as_bytes()[..mlen]);
    vbuf.push(3); // str[2]: "ZTE"
    vbuf.extend_from_slice(b"ZTE");
    vbuf.push(slen as u8);
    vbuf.extend_from_slice(&msign.as_bytes()[..slen]);
    vbuf.push(0x00); // str[4]: ""
    vbuf.extend_from_slice(&[0x00, 0x00, 0x00, 0x80]); // BE32 0x00000080
    vbuf.extend_from_slice(&[0u8; 9]); // reserved tail
    while vbuf.len() - sub40_start < 165 {
        vbuf.push(0x00);
    }
    let sub40_len = (vbuf.len() - sub40_start) as u16;
    vbuf[sub40_hdr + 1..sub40_hdr + 3].copy_from_slice(&sub40_len.to_be_bytes());

    // Sub-TLV 0x41 (DeviceVersion): 03 02 01
    vbuf.push(0x41);
    vbuf.extend_from_slice(&3u16.to_be_bytes());
    vbuf.extend_from_slice(&[0x03, 0x02, 0x01]);

    if cmdu.len() + 3 + vbuf.len() > MAX_CMDU_LEN {
        return Err(MeshError::NoSpc);
    }

    let insert_at = find_zmesh_ext_vendor_tlv(&cmdu[..base_len], CMDU_HDR_LEN);
    let mut tlv = Vec::with_capacity(3 + vbuf.len());
    tlv.push(TLV_VENDOR_SPECIFIC);
    tlv.extend_from_slice(&(vbuf.len() as u16).to_be_bytes());
    tlv.extend_from_slice(&vbuf);
    cmdu.splice(insert_at..insert_at, tlv);
    Ok(())
}

pub fn build_autocfg_renew(mid: u16, al_mac: &[u8; 6], band: u8) -> Vec<u8> {
    let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_RENEW, mid, FLAG_LAST_FRAG | FLAG_RELAY);
    let _ = w.put_tlv(TLV_AL_MAC, al_mac);
    let _ = w.put_tlv(TLV_SUPPORTED_ROLE, &[ROLE_REGISTRAR]);
    let _ = w.put_tlv(TLV_SUPPORTED_FREQ_BAND, &[band]);
    w.finish()
}

pub fn build_client_steer(mid: u16, req: &RoamReqIr) -> Vec<u8> {
    let ch = if req.dst_channel != 0 {
        req.dst_channel
    } else {
        36
    };
    let op_class = if req.dst_op_class != 0 {
        req.dst_op_class
    } else {
        calc_global_opclass(if ch <= 14 { 0 } else { 1 }, ch, 20)
    };
    let is_soft = (req.steer_flags & ZMESH_STEER_F_SOFT) != 0
        && (req.steer_flags & ZMESH_STEER_F_HARD) == 0;
    let timer_tu = if is_soft {
        0
    } else if req.disassoc_timer != 0 {
        req.disassoc_timer
    } else {
        100
    };

    let mut steer = [0u8; 27];
    steer[0..6].copy_from_slice(&req.src_bssid);
    steer[6] = if is_soft { 0xa0 } else { 0xe0 };
    steer[9..11].copy_from_slice(&timer_tu.to_be_bytes());
    steer[11] = 1;
    steer[12..18].copy_from_slice(&req.sta_mac);
    steer[18] = 1;
    if req.wildcard_target {
        steer[19..25].fill(0xff);
        steer[25] = 0;
        steer[26] = 0;
    } else {
        steer[19..25].copy_from_slice(&req.dst_bssid);
        steer[25] = op_class;
        steer[26] = ch;
    }

    let mut w = CmduWriter::new(CMDU_CLIENT_STEER_REQ, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_STEERING_REQ, &steer);
    w.finish()
}

pub fn build_btm_report(mid: u16, ev: &BtmReportEv) -> Vec<u8> {
    let mut rpt = Vec::with_capacity(19);
    rpt.extend_from_slice(&ev.src_bssid);
    rpt.extend_from_slice(&ev.sta_mac);
    rpt.push(ev.status_code);
    if let Some(t) = ev.target_bssid {
        if !mac_is_zero(&t) {
            rpt.extend_from_slice(&t);
        }
    }
    let mut w = CmduWriter::new(CMDU_CLIENT_STEER_BTM, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_STEERING_BTM_RPT, &rpt);
    w.finish()
}

pub fn parse_btm_report(tlvs: &TlvIndex<'_>) -> Option<BtmReportEv> {
    let sp = tlvs.find(TLV_STEERING_BTM_RPT)?;
    if sp.val.len() < 13 {
        return None;
    }
    let mut src_bssid = [0u8; 6];
    let mut sta_mac = [0u8; 6];
    src_bssid.copy_from_slice(&sp.val[0..6]);
    sta_mac.copy_from_slice(&sp.val[6..12]);
    let status_code = sp.val[12];
    let target_bssid = if sp.val.len() >= 19 {
        let mut t = [0u8; 6];
        t.copy_from_slice(&sp.val[13..19]);
        if mac_is_zero(&t) {
            None
        } else {
            Some(t)
        }
    } else {
        None
    };
    Some(BtmReportEv {
        src_bssid,
        sta_mac,
        status_code,
        target_bssid,
    })
}

pub fn build_topo_notif_assoc(
    mid: u16,
    al_mac: &[u8; 6],
    sta_mac: &[u8; 6],
    bssid: &[u8; 6],
    joined: bool,
) -> Vec<u8> {
    let mut ev = [0u8; 13];
    ev[0..6].copy_from_slice(sta_mac);
    ev[6..12].copy_from_slice(bssid);
    ev[12] = if joined { 0x80 } else { 0x00 };
    let mut w = CmduWriter::new(CMDU_TOPO_NOTIFICATION, mid, FLAG_LAST_FRAG | FLAG_RELAY);
    let _ = w.put_tlv(TLV_AL_MAC, al_mac);
    let _ = w.put_tlv(TLV_CLIENT_ASSOC_EVENT, &ev);
    w.finish()
}

pub fn parse_client_assoc_event(
    tlvs: &TlvIndex<'_>,
    fallback_al: &[u8; 6],
) -> Option<ClientAssocEv> {
    let tev = tlvs.find(TLV_CLIENT_ASSOC_EVENT)?;
    if tev.val.len() < 13 {
        return None;
    }
    let mut al_mac = *fallback_al;
    if let Some(tal) = tlvs.find(TLV_AL_MAC) {
        if tal.val.len() >= 6 {
            al_mac.copy_from_slice(&tal.val[..6]);
        }
    }
    let mut sta_mac = [0u8; 6];
    let mut bssid = [0u8; 6];
    sta_mac.copy_from_slice(&tev.val[0..6]);
    bssid.copy_from_slice(&tev.val[6..12]);
    Some(ClientAssocEv {
        al_mac,
        sta_mac,
        bssid,
        joined: (tev.val[12] & 0x80) != 0,
    })
}

pub fn build_map_policy_cfg(mid: u16, radios: &[RadioIr], cfg: &MapPolicyCfg) -> Vec<u8> {
    let util_byte = if cfg.chan_util_thresh == 0 {
        0u8
    } else if cfg.chan_util_thresh <= 100 {
        (((cfg.chan_util_thresh as u32) * 255 + 50) / 100).min(255) as u8
    } else {
        cfg.chan_util_thresh
    };
    let sp_mode = if cfg.steer_policy <= 2 {
        cfg.steer_policy
    } else {
        0
    };
    let mut steer_pol = vec![0u8, 0u8, 0u8];
    let mut metric_pol = vec![cfg.rpt_interval_sec, 0u8];
    let mut k = 0u8;
    for r in radios.iter().take(ZMESH_MAX_RADIOS) {
        let ruid = if !mac_is_zero(&r.ruid) {
            r.ruid
        } else {
            r.bssid
        };
        if !r.present || mac_is_zero(&ruid) {
            continue;
        }
        let dbm = if r.band == 0 {
            cfg.rssi_thr_2g_dbm
        } else {
            cfg.rssi_thr_5g_dbm
        };
        let thr_rcpi = (((dbm as i32) + 110) * 2).clamp(20, 200) as u8;
        let hyst_rcpi = cfg.rcpi_hyst_db.min(127) * 2;
        steer_pol.extend_from_slice(&ruid);
        steer_pol.push(sp_mode);
        steer_pol.push(util_byte);
        steer_pol.push(thr_rcpi);

        metric_pol.extend_from_slice(&ruid);
        metric_pol.push(thr_rcpi);
        metric_pol.push(hyst_rcpi);
        metric_pol.push(util_byte);
        metric_pol.push(0xc0);
        k += 1;
    }
    steer_pol[2] = k;
    metric_pol[1] = k;

    let mut w = CmduWriter::new(CMDU_MAP_POLICY_CFG_REQ, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_STEERING_POLICY, &steer_pol);
    let _ = w.put_tlv(TLV_METRIC_RPT_POLICY, &metric_pol);
    w.finish()
}

pub fn build_chan_sel_req(
    mid: u16,
    ruid: &[u8; 6],
    op_class: u8,
    channel: u8,
    txpower_dbm: u8,
) -> Result<Vec<u8>, MeshError> {
    if mac_is_zero(ruid) {
        return Err(MeshError::Inval);
    }
    let mut cp = Vec::with_capacity(64);
    cp.extend_from_slice(ruid);
    cp.push(0); // oc_cnt placeholder
    let mut oc_cnt = 0u8;
    if op_class > 0 && channel > 0 {
        cp.push(op_class);
        cp.push(1);
        cp.push(channel);
        cp.push(15 << 4);
        oc_cnt += 1;
    } else if op_class > 0 {
        cp.push(op_class);
        cp.push(0);
        cp.push(15 << 4);
        oc_cnt += 1;
    }
    cp[6] = oc_cnt;

    let mut w = CmduWriter::new(CMDU_CHAN_SEL_REQ, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_CHANNEL_PREF, &cp);
    if txpower_dbm > 0 {
        let mut tpl = [0u8; 7];
        tpl[..6].copy_from_slice(ruid);
        tpl[6] = txpower_dbm;
        let _ = w.put_tlv(TLV_TX_POWER_LIMIT, &tpl);
    }
    Ok(w.finish())
}

pub fn build_client_assoc_ctrl(
    mid: u16,
    bssid: &[u8; 6],
    block: bool,
    validity_sec: u16,
    sta_mac: &[u8; 6],
) -> Result<Vec<u8>, MeshError> {
    if mac_is_zero(bssid) || mac_is_zero(sta_mac) {
        return Err(MeshError::Inval);
    }
    let mut req = [0u8; 16];
    req[0..6].copy_from_slice(bssid);
    req[6] = if block { 0x00 } else { 0x01 };
    let val = if block { validity_sec } else { 0 };
    req[7..9].copy_from_slice(&val.to_be_bytes());
    req[9] = 1;
    req[10..16].copy_from_slice(sta_mac);

    let mut w = CmduWriter::new(CMDU_CLIENT_ASSOC_CTRL_REQ, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_CLIENT_ASSOC_CTRL_REQ, &req);
    Ok(w.finish())
}

pub fn build_ap_metrics_query(mid: u16, radios: &[RadioIr]) -> Result<Vec<u8>, MeshError> {
    let mut q = vec![0u8];
    let mut nb = 0u8;
    for r in radios.iter().take(ZMESH_MAX_RADIOS) {
        if r.present && !mac_is_zero(&r.bssid) {
            q.extend_from_slice(&r.bssid);
            nb += 1;
        }
    }
    if nb == 0 {
        return Err(MeshError::NoEnt);
    }
    q[0] = nb;
    let mut w = CmduWriter::new(CMDU_AP_METRICS_QUERY, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_AP_METRIC_QUERY, &q);
    Ok(w.finish())
}

pub fn build_assoc_sta_metrics_query(mid: u16, sta_mac: &[u8; 6]) -> Result<Vec<u8>, MeshError> {
    if mac_is_zero(sta_mac) {
        return Err(MeshError::Inval);
    }
    let mut w = CmduWriter::new(CMDU_ASSOC_STA_METRICS_Q, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_STA_MAC_ADDR, sta_mac);
    Ok(w.finish())
}

/// Builds fragment-safe Controller Topology Response (`0x0003`) TLV bytes (no CMDU header, no EOM).
pub fn build_ctrl_topo_resp_tlvs(
    al_mac: &[u8; 6],
    local_radios: &[RadioIr],
    local_clients: &[ClientIr],
    opt_ext: Option<&ExtCapsMsg>,
) -> Vec<u8> {
    fn put_raw(out: &mut Vec<u8>, ty: u8, val: &[u8]) {
        if val.len() <= u16::MAX as usize {
            out.push(ty);
            out.extend_from_slice(&(val.len() as u16).to_be_bytes());
            out.extend_from_slice(val);
        }
    }

    let valid_rads: Vec<&RadioIr> = local_radios
        .iter()
        .take(ZMESH_MAX_RADIOS)
        .filter(|r| {
            r.present
                && !r.disabled
                && r.bssid_verified
                && is_verified_unicast_bssid(&r.bssid)
        })
        .collect();

    let mut out = Vec::with_capacity(512);
    // 1. TLV 0x03 Device Information
    let mut dev = Vec::with_capacity(16 + valid_rads.len() * 19);
    dev.extend_from_slice(al_mac);
    dev.push((1 + valid_rads.len()) as u8);
    dev.extend_from_slice(al_mac);
    dev.extend_from_slice(&[0x00, 0x01, 0x00]); // IEEE 802.3ab
    for r in &valid_rads {
        let bwc = if r.bw_mhz >= 160 {
            3
        } else if r.bw_mhz >= 80 {
            2
        } else if r.bw_mhz >= 40 {
            1
        } else {
            0
        };
        dev.extend_from_slice(&r.bssid);
        dev.extend_from_slice(&[0x01, 0x08, 10]); // 802.11ax, 10B media info
        dev.extend_from_slice(&r.bssid);
        dev.push(0x00); // AP role
        dev.push(bwc);
        dev.push(r.channel);
        dev.push(r.channel);
    }
    put_raw(&mut out, TLV_DEVICE_INFO, &dev);

    // 2. TLV 0x83 AP Operational BSS
    if !valid_rads.is_empty() {
        let mut bss = Vec::new();
        bss.push(valid_rads.len() as u8);
        for r in &valid_rads {
            let ruid = if mac_is_zero(&r.ruid) {
                r.bssid
            } else {
                r.ruid
            };
            let sb = r.ssid.as_bytes();
            let slen = sb.len().min(32);
            bss.extend_from_slice(&ruid);
            bss.push(1);
            bss.extend_from_slice(&r.bssid);
            bss.push(slen as u8);
            bss.extend_from_slice(&sb[..slen]);
        }
        put_raw(&mut out, TLV_AP_OPER_BSS, &bss);
    }

    // 3. TLV 0x84 Associated Clients (chunked <= 120 STAs per TLV)
    for r in &valid_rads {
        let matching: Vec<&ClientIr> = local_clients
            .iter()
            .filter(|c| !mac_is_zero(&c.mac) && c.bssid == r.bssid)
            .take(120)
            .collect();
        if matching.is_empty() {
            continue;
        }
        let mut assoc = Vec::with_capacity(9 + matching.len() * 8);
        assoc.push(1);
        assoc.extend_from_slice(&r.bssid);
        assoc.extend_from_slice(&(matching.len() as u16).to_be_bytes());
        for cl in matching {
            let age = cl.online_sec.min(65535) as u16;
            assoc.extend_from_slice(&cl.mac);
            assoc.extend_from_slice(&age.to_be_bytes());
        }
        put_raw(&mut out, TLV_ASSOC_CLIENTS, &assoc);
    }

    put_raw(&mut out, TLV_SUPPORTED_SERVICE, &[1, MAP_SVC_CONTROLLER]);
    put_raw(&mut out, TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
    if let Some(ext) = opt_ext {
        let mut w = CmduWriter::new(0, 0, 0);
        if ext_put_caps(&mut w, ext, 0).is_ok() {
            out.extend_from_slice(&w.as_bytes()[CMDU_HDR_LEN..]);
        }
    }
    out
}

/// Parses TLV `0x96` (Associated STA Link Metrics).
pub fn parse_sta_link_metrics(val: &[u8]) -> Option<ClientIr> {
    if val.len() < 7 || val[6] == 0 || val.len() < 7 + (val[6] as usize) * 19 {
        return None;
    }
    let mut cli = ClientIr::default();
    cli.mac.copy_from_slice(&val[0..6]);
    cli.bssid.copy_from_slice(&val[7..13]);
    let dl = u32::from_be_bytes([val[17], val[18], val[19], val[20]]);
    let ul = u32::from_be_bytes([val[21], val[22], val[23], val[24]]);
    let rcpi = val[25];
    cli.raw_dl_rate = dl;
    cli.raw_ul_rate = ul;
    cli.tx_mbps = (if dl > 10000 { dl / 1000 } else { dl }).min(65535) as u16;
    cli.rx_mbps = (if ul > 10000 { ul / 1000 } else { ul }).min(65535) as u16;
    cli.signal_dbm = rcpi_to_dbm(rcpi);
    cli.conn_type = "wifi".to_string();
    cli.source_bit = crate::ir::ZMESH_CLI_SRC_1905_METRICS;
    Some(cli)
}

/// Parses TLV `0xC8` (Associated STA Extended Link Metrics, Multi-AP R2 §17.2.62).
pub fn parse_ext_sta_link_metrics(val: &[u8]) -> Option<([u8; 6], [u8; 6], u16, u16)> {
    if val.len() < 7 || val[6] == 0 || val.len() < 7 + (val[6] as usize) * 22 {
        return None;
    }
    let mut sta = [0u8; 6];
    let mut bssid = [0u8; 6];
    sta.copy_from_slice(&val[0..6]);
    bssid.copy_from_slice(&val[7..13]);
    let dl_kbps = u32::from_be_bytes([val[13], val[14], val[15], val[16]]);
    let ul_kbps = u32::from_be_bytes([val[17], val[18], val[19], val[20]]);
    let dl_m = ((dl_kbps / 1000) + u32::from(dl_kbps % 1000 >= 500)).min(65535) as u16;
    let ul_m = ((ul_kbps / 1000) + u32::from(ul_kbps % 1000 >= 500)).min(65535) as u16;
    Some((sta, bssid, dl_m, ul_m))
}

/// Applies TLV `0x94` AP Metrics to matching radio in `node`.
pub fn apply_ap_metrics_tlv(val: &[u8], node: &mut NodeIr) -> bool {
    if val.len() < 9 {
        return false;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&val[0..6]);
    if mac_is_zero(&bssid) {
        return false;
    }
    for r in &mut node.radios {
        if r.bssid == bssid || r.ruid == bssid {
            r.chan_util_pct = (((val[6] as u16) * 100 + 127) / 255) as u8;
            r.sta_count = u16::from_be_bytes([val[7], val[8]]);
            r.valid |= ZMESH_RV_UTIL | ZMESH_RV_STA;
            return true;
        }
    }
    false
}

fn infer_band_from_ssid_hint(ssid: &str) -> Option<u8> {
    let lo = ssid.trim().to_ascii_lowercase();
    if lo.is_empty() {
        return None;
    }
    let has_suffix = |suf: &str| {
        if let Some(prefix) = lo.strip_suffix(suf) {
            prefix.is_empty()
                || prefix.ends_with('-')
                || prefix.ends_with('_')
                || prefix.ends_with(' ')
                || prefix.ends_with('.')
        } else {
            false
        }
    };
    if has_suffix("6ghz") || has_suffix("6g") {
        Some(2)
    } else if has_suffix("5ghz") || has_suffix("5g") {
        Some(1)
    } else if has_suffix("2.4ghz") || has_suffix("2.4g") || has_suffix("2ghz") || has_suffix("2g") {
        Some(0)
    } else {
        None
    }
}

fn radio_mtype_rank(mtype: u16) -> u8 {
    match mtype {
        0x0109 => 6, // 11be
        0x0108 => 5, // 11ax
        0x0105 => 4, // 11ac
        0x0103 | 0x0104 => 3, // 11n
        0x0102 | 0x0101 => 2, // 11a / 11g
        0x0100 => 1, // 11b
        _ => 0,
    }
}

fn fill_radio_htmode_from_mtype(r: &mut RadioIr, mtype: u16) {
    if r.bw_mhz == 0 {
        return;
    }
    let pfx = if mtype == 0x0109 || r.bw_mhz >= 320 || r.htmode.starts_with("EHT") {
        "EHT"
    } else if mtype == 0x0108 || r.htmode.starts_with("HE") {
        "HE"
    } else if mtype == 0x0105 && r.band != 0 {
        "VHT"
    } else {
        "HT"
    };
    r.htmode = format!("{pfx}{}", r.bw_mhz);
}

/// Parses ZTE OEM `DevIdenExt` vendor TLV (`00:19:C6`, ver `0x02`, type `0x09`, sub-TLV `0x40`)
/// to extract hardware serial number, model name, and vendor string when advertised by stock ZTE nodes.
fn parse_zte_dev_iden_ext_tlv(val: &[u8], node: &mut NodeIr) {
    if val.len() < 9 || val[..3] != ZTE_OUI || val[3] != 0x02 || val[5] != 0x09 {
        return;
    }
    let mut pos = 6usize;
    while pos + 3 <= val.len() {
        let st = val[pos];
        let sl = u16::from_be_bytes([val[pos + 1], val[pos + 2]]) as usize;
        pos += 3;
        if pos + sl > val.len() {
            break;
        }
        let sv = &val[pos..pos + sl];
        if st == 0x40 && sv.len() >= 132 {
            // Layout: 128B null-padded serial + 5 length-prefixed strings:
            //   str[0]=reserved/name, str[1]=model, str[2]=vendor, str[3]=market_sign, str[4]=extra
            let serial = cstr_clean(&sv[..128], 31);
            if !serial.is_empty() && node.serial_number.is_empty() {
                node.serial_number = serial;
            }
            let mut off = 128usize;
            let mut strs: [String; 5] = Default::default();
            for s in &mut strs {
                if off >= sv.len() {
                    break;
                }
                let l = sv[off] as usize;
                off += 1;
                if off + l > sv.len() {
                    break;
                }
                *s = cstr_clean(&sv[off..off + l], 47);
                off += l;
            }
            if !strs[2].is_empty() {
                node.vendor = strs[2].clone();
            }
            if !strs[1].is_empty() {
                node.model = strs[1].clone();
            }
            if !strs[0].is_empty() && node.name.is_empty() {
                node.name = strs[0].clone();
            }
        }
        pos += sl;
    }
}

/// Extracts IEEE 1905.1 / EasyMesh R1–R3+ topology & radio TLVs into `node`.
pub fn extract_topo_tlvs(tlvs: &TlvIndex<'_>, node: &mut NodeIr) {
    let mut bss_map: Vec<([u8; 6], usize)> = Vec::new();
    let mut band_conf = [0u8; ZMESH_MAX_RADIOS];
    let mut radio_mtype = [0u16; ZMESH_MAX_RADIOS];
    let mut has_oper_bss = false;
    let has_rs = tlvs.find_ext_sub(ExtSubType::RadioState).is_some();

    // Seed band confidence from pre-existing radios
    for (ri, r) in node.radios.iter().take(ZMESH_MAX_RADIOS).enumerate() {
        if !r.present {
            continue;
        }
        if r.channel > 0 {
            band_conf[ri] = 3;
        } else if infer_band_from_ruid(&r.ruid).is_some() {
            band_conf[ri] = 2;
        } else if r.band != 0 {
            band_conf[ri] = 1;
        }
    }

    // 1. Pre-pass: 0x83 AP Operational BSS registers canonical physical RUIDs & all BSS mappings
    for t in &tlvs.items {
        if t.ty == TLV_AP_OPER_BSS && !t.val.is_empty() {
            has_oper_bss = true;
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
                let r_idx = find_or_add_radio(node, ruid, false);
                if let Some(idx) = r_idx {
                    if let Some(rb) = infer_band_from_ruid(&ruid) {
                        if idx < ZMESH_MAX_RADIOS && band_conf[idx] < 2 {
                            node.radios[idx].band = rb;
                            band_conf[idx] = 2;
                        }
                    }
                }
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
                    if let Some(idx) = r_idx {
                        if !mac_is_zero(&bssid) && bss_map.len() < ZMESH_MAX_VAPS {
                            bss_map.push((bssid, idx));
                        }
                        let r = &mut node.radios[idx];
                        if mac_is_zero(&r.bssid) && !mac_is_zero(&bssid) {
                            r.bssid = bssid;
                            r.bssid_verified = is_verified_unicast_bssid(&bssid);
                        }
                        if slen > 0 {
                            let ssid_str =
                                String::from_utf8_lossy(&t.val[pos..pos + slen.min(32)])
                                    .into_owned();
                            if r.ssid.is_empty() {
                                r.ssid = ssid_str.clone();
                                if !mac_is_zero(&bssid) {
                                    r.bssid = bssid;
                                    r.bssid_verified = is_verified_unicast_bssid(&bssid);
                                }
                            }
                            if idx < ZMESH_MAX_RADIOS && band_conf[idx] < 1 {
                                if let Some(sb) = infer_band_from_ssid_hint(&ssid_str) {
                                    r.band = sb;
                                    band_conf[idx] = 1;
                                }
                            }
                        }
                    }
                    pos += slen;
                }
            }
        }
    }

    // 2. Main pass over Device Ident (0x15), ZTE DevIdenExt (0x0B), Device Info (0x03),
    //    Radio Basic Caps (0x85), HT/VHT/HE/WiFi6 Caps (0x86/0x87/0x88/0xAA),
    //    Oper Chan (0x8F), AP Metrics (0x94), EHT/Wi-Fi 7 TLVs (0xC7/0xD4/0xE7)
    for t in &tlvs.items {
        match t.ty {
            TLV_DEVICE_IDENT if t.val.len() >= 192 => {
                let s_name = cstr_clean(&t.val[0..64], 47);
                let s_vend = cstr_clean(&t.val[64..128], 31);
                let s_mod = cstr_clean(&t.val[128..192], 47);
                if !s_name.is_empty() && node.name.is_empty() {
                    node.name = s_name;
                }
                if !s_vend.is_empty() {
                    node.vendor = s_vend;
                }
                if !s_mod.is_empty() {
                    node.model = s_mod;
                }
            }
            TLV_VENDOR_SPECIFIC if t.val.len() >= 9 && t.val[..3] == ZTE_OUI => {
                parse_zte_dev_iden_ext_tlv(t.val, node);
            }
            TLV_DEVICE_INFO if t.val.len() >= 7 => {
                if mac_is_zero(&node.al_mac) {
                    node.al_mac.copy_from_slice(&t.val[0..6]);
                }
                let nif = t.val[6] as usize;
                let mut pos = 7usize;
                for _ in 0..nif {
                    if pos + 9 > t.val.len() {
                        break;
                    }
                    let mut imac = [0u8; 6];
                    imac.copy_from_slice(&t.val[pos..pos + 6]);
                    let mtype = u16::from_be_bytes([t.val[pos + 6], t.val[pos + 7]]);
                    let mlen = t.val[pos + 8] as usize;
                    pos += 9;
                    if pos + mlen > t.val.len() {
                        break;
                    }
                    if !has_rs && (0x0100..=0x010f).contains(&mtype) {
                        let (mut det_band, mut det_conf) = if mtype <= 0x0101 || mtype == 0x0103 {
                            (0u8, 2u8)
                        } else if matches!(mtype, 0x0102 | 0x0104 | 0x0105) {
                            (1u8, 2u8)
                        } else {
                            (0u8, 0u8)
                        };
                        let mut det_ch = 0u8;
                        let mut det_bw = 0u16;
                        let mut role_nibble = 0u8;
                        let mut bssid = [0u8; 6];

                        if mlen >= 10 {
                            bssid.copy_from_slice(&t.val[pos..pos + 6]);
                            role_nibble = (t.val[pos + 6] >> 4) & 0x0f;
                            let bw_code = t.val[pos + 7];
                            let raw_ch = t.val[pos + 8];
                            if role_nibble == 0x04 {
                                if !mac_is_zero(&bssid) {
                                    node.backhaul = BackhaulTier::Wifi4Addr;
                                }
                                pos += mlen;
                                continue;
                            }
                            if raw_ch > 0 {
                                let ch_band = if raw_ch <= 14 { 0 } else { 1 };
                                det_band = ch_band;
                                det_conf = 3;
                                if is_valid_primary_channel(ch_band, raw_ch) {
                                    det_ch = raw_ch;
                                }
                            }
                            det_bw = match bw_code {
                                0 if det_ch > 0 => 20,
                                1 => 40,
                                2 => 80,
                                3 | 4 => 160,
                                5.. => 320,
                                _ => 0,
                            };
                            if det_ch == 0 && raw_ch == 0 && det_bw >= 80 && det_conf == 0 {
                                det_band = 1;
                                det_conf = 1;
                            }
                        }

                        if role_nibble == 0x00 {
                            let mut r_idx = bss_map
                                .iter()
                                .find(|&&(bm, _)| bm == imac || (!mac_is_zero(&bssid) && bm == bssid))
                                .map(|&(_, idx)| idx);
                            if r_idx.is_none() {
                                r_idx = node.radios.iter().position(|r| {
                                    r.ruid == imac
                                        || r.bssid == imac
                                        || ((r.ruid[0] & 0xf0) == (imac[0] & 0xf0)
                                            && r.ruid[1..] == imac[1..])
                                        || (!mac_is_zero(&bssid)
                                            && (r.ruid == bssid
                                                || r.bssid == bssid
                                                || ((r.ruid[0] & 0xf0) == (bssid[0] & 0xf0)
                                                    && r.ruid[1..] == bssid[1..])))
                                });
                            }
                            if r_idx.is_none() && !has_oper_bss {
                                if det_conf > 0 {
                                    r_idx = node.radios.iter().enumerate().position(|(ri, r)| {
                                        ri < ZMESH_MAX_RADIOS
                                            && band_conf[ri] > 0
                                            && r.band == det_band
                                    });
                                }
                                if r_idx.is_none() {
                                    let is_ascii = infer_band_from_ruid(&imac).is_some();
                                    r_idx = find_or_add_radio(node, imac, !is_ascii);
                                }
                            }
                            if let Some(idx) = r_idx {
                                let r = &mut node.radios[idx];
                                r.present = true;
                                if mac_is_zero(&r.bssid) && is_verified_unicast_bssid(&bssid) {
                                    r.bssid = bssid;
                                    r.bssid_verified = true;
                                }
                                if idx < ZMESH_MAX_RADIOS {
                                    if radio_mtype_rank(mtype) > radio_mtype_rank(radio_mtype[idx])
                                    {
                                        radio_mtype[idx] = mtype;
                                    }
                                    if det_conf > band_conf[idx]
                                        && !(r.band == 2 && band_conf[idx] >= 2)
                                    {
                                        r.band = det_band;
                                        band_conf[idx] = det_conf;
                                    }
                                }
                                if det_ch > 0 {
                                    r.channel = det_ch;
                                    r.valid |= ZMESH_RV_CHANNEL;
                                }
                                if det_bw > r.bw_mhz {
                                    r.bw_mhz = det_bw;
                                    fill_radio_htmode_from_mtype(
                                        r,
                                        if idx < ZMESH_MAX_RADIOS && radio_mtype[idx] != 0 {
                                            radio_mtype[idx]
                                        } else {
                                            mtype
                                        },
                                    );
                                    r.valid |= ZMESH_RV_BW;
                                }
                            }
                        }
                    }
                    pos += mlen;
                }
            }
            TLV_AP_RADIO_BASIC_CAPS if !has_rs && t.val.len() >= 8 => {
                let mut ruid = [0u8; 6];
                ruid.copy_from_slice(&t.val[0..6]);
                if let Some(idx) = find_or_add_radio(node, ruid, false) {
                    let noc = t.val[7] as usize;
                    let mut pos = 8usize;
                    let (mut has_2g, mut has_5g, mut has_6g) = (false, false, false);
                    for _ in 0..noc {
                        if pos + 3 > t.val.len() {
                            break;
                        }
                        let oc = t.val[pos];
                        let nno = t.val[pos + 2] as usize;
                        pos += 3;
                        if pos + nno > t.val.len() {
                            break;
                        }
                        if let Some(ob) = opclass_to_band(oc) {
                            match ob {
                                2 => has_6g = true,
                                1 => has_5g = true,
                                _ => has_2g = true,
                            }
                        }
                        pos += nno;
                    }
                    if idx < ZMESH_MAX_RADIOS {
                        if let Some(rb) = infer_band_from_ruid(&ruid) {
                            if band_conf[idx] < 2 {
                                node.radios[idx].band = rb;
                                band_conf[idx] = 2;
                            }
                        }
                        if (has_6g || has_5g || has_2g) && band_conf[idx] <= 3 {
                            node.radios[idx].band = if has_6g {
                                2
                            } else if has_5g {
                                1
                            } else {
                                0
                            };
                            band_conf[idx] = 3;
                        }
                    }
                }
            }
            TLV_AP_HT_CAPS if !has_rs && t.val.len() >= 7 => {
                let mut ruid = [0u8; 6];
                ruid.copy_from_slice(&t.val[0..6]);
                if let Some(idx) = find_or_add_radio(node, ruid, false) {
                    let flags = t.val[6];
                    let nss = ((flags >> 6) & 0x03) + 1;
                    let hbw = if (flags & 0x02) != 0 { 40 } else { 20 };
                    let r = &mut node.radios[idx];
                    if nss > r.max_nss {
                        r.max_nss = nss;
                    }
                    if idx < ZMESH_MAX_RADIOS {
                        if let Some(rb) = infer_band_from_ruid(&ruid) {
                            if band_conf[idx] < 2 {
                                r.band = rb;
                                band_conf[idx] = 2;
                            }
                        }
                        if radio_mtype_rank(0x0103) > radio_mtype_rank(radio_mtype[idx]) {
                            radio_mtype[idx] = 0x0103;
                        }
                    }
                    if r.bw_mhz == 0 && hbw > r.bw_mhz {
                        r.bw_mhz = hbw;
                        fill_radio_htmode_from_mtype(r, 0x0103);
                    }
                }
            }
            TLV_AP_VHT_CAPS if !has_rs && t.val.len() >= 12 => {
                let mut ruid = [0u8; 6];
                ruid.copy_from_slice(&t.val[0..6]);
                if let Some(idx) = find_or_add_radio(node, ruid, false) {
                    let nss = ((t.val[10] >> 5) & 0x07) + 1;
                    let vbw = if (t.val[11] & 0xc0) != 0 { 160 } else { 80 };
                    let r = &mut node.radios[idx];
                    if nss > r.max_nss {
                        r.max_nss = nss;
                    }
                    if idx < ZMESH_MAX_RADIOS {
                        if band_conf[idx] < 2 {
                            r.band = 1;
                            band_conf[idx] = 2;
                        }
                        if radio_mtype_rank(0x0105) > radio_mtype_rank(radio_mtype[idx]) {
                            radio_mtype[idx] = 0x0105;
                        }
                    }
                    if r.bw_mhz < vbw {
                        r.bw_mhz = vbw;
                        fill_radio_htmode_from_mtype(r, 0x0105);
                    }
                }
            }
            TLV_AP_HE_CAPS if !has_rs && t.val.len() >= 9 => {
                let mcs_len = t.val[6] as usize;
                if 7 + mcs_len + 2 <= t.val.len() {
                    let mut ruid = [0u8; 6];
                    ruid.copy_from_slice(&t.val[0..6]);
                    if let Some(idx) = find_or_add_radio(node, ruid, false) {
                        let f1 = t.val[7 + mcs_len];
                        let nss = ((f1 >> 5) & 0x07) + 1;
                        let r = &mut node.radios[idx];
                        if nss > r.max_nss {
                            r.max_nss = nss;
                        }
                        if idx < ZMESH_MAX_RADIOS {
                            if let Some(rb) = infer_band_from_ruid(&ruid) {
                                if band_conf[idx] < 2 {
                                    r.band = rb;
                                    band_conf[idx] = 2;
                                }
                            }
                            if radio_mtype_rank(0x0108) > radio_mtype_rank(radio_mtype[idx]) {
                                radio_mtype[idx] = 0x0108;
                            }
                            if (f1 & 0x03) != 0
                                && !(r.band == 0 && band_conf[idx] > 0)
                                && r.bw_mhz < 160
                            {
                                r.bw_mhz = 160;
                                fill_radio_htmode_from_mtype(r, 0x0108);
                            }
                        }
                    }
                }
            }
            TLV_AP_WIFI6_CAPS if !has_rs && t.val.len() >= 7 => {
                let mut ruid = [0u8; 6];
                ruid.copy_from_slice(&t.val[0..6]);
                if let Some(idx) = find_or_add_radio(node, ruid, false) {
                    if idx < ZMESH_MAX_RADIOS
                        && radio_mtype_rank(0x0108) > radio_mtype_rank(radio_mtype[idx])
                    {
                        radio_mtype[idx] = 0x0108;
                    }
                    let r = &mut node.radios[idx];
                    if r.bw_mhz > 0 && !r.htmode.starts_with("EHT") {
                        r.htmode = format!("HE{}", r.bw_mhz);
                    }
                }
            }
            TLV_OPER_CHAN_REPORT if !has_rs && t.val.len() >= 8 => {
                let mut ruid = [0u8; 6];
                ruid.copy_from_slice(&t.val[0..6]);
                let cnt = t.val[6] as usize;
                let txp_off = 7 + cnt * 2;
                if let Some(idx) = find_or_add_radio(node, ruid, false) {
                    let r = &mut node.radios[idx];
                    for k in 0..cnt {
                        let base = 7 + k * 2;
                        if base + 2 > t.val.len() {
                            break;
                        }
                        let oc = t.val[base];
                        let ch = t.val[base + 1];
                        if let Some(b) = opclass_to_band(oc) {
                            r.band = b;
                            if idx < ZMESH_MAX_RADIOS {
                                band_conf[idx] = 3;
                            }
                        }
                        let bw = opclass_to_bw_mhz(oc);
                        if bw > r.bw_mhz {
                            r.bw_mhz = bw;
                            if r.htmode.is_empty() {
                                r.htmode = format!("HE{bw}");
                            }
                            r.valid |= ZMESH_RV_BW;
                        }
                        if is_valid_primary_channel(r.band, ch) {
                            r.channel = ch;
                            r.valid |= ZMESH_RV_CHANNEL;
                        }
                    }
                    if txp_off < t.val.len() {
                        let txp = t.val[txp_off] as i8;
                        if txp > 0 && txp <= 40 {
                            r.txpower = txp;
                            r.valid |= ZMESH_RV_TXPOWER;
                        }
                    }
                }
            }
            TLV_AP_METRICS if !has_rs => {
                let _ = apply_ap_metrics_tlv(t.val, node);
            }
            TLV_EHT_OPERATIONS | TLV_WIFI7_AGENT_CAPS | TLV_AP_MLD_CONFIG => {
                for r in &mut node.radios {
                    if r.bw_mhz > 0 && !r.htmode.starts_with("EHT") {
                        r.htmode = format!("EHT{}", r.bw_mhz);
                    }
                }
            }
            _ => {}
        }
    }

    // Upgrade htmode from highest detected mtype if needed
    for (ri, r) in node.radios.iter_mut().take(ZMESH_MAX_RADIOS).enumerate() {
        if r.bw_mhz > 0 && (radio_mtype[ri] != 0 || r.htmode.is_empty()) {
            fill_radio_htmode_from_mtype(r, radio_mtype[ri]);
        }
    }

    // Also apply ZMesh-Ext RADIO_STATE when present (authoritative)
    if let Some((_, rs)) = tlvs.find_ext_sub(ExtSubType::RadioState) {
        let _ = ext_parse_radio_state(rs, node);
        for r in &mut node.radios {
            if r.band == 0 && r.channel > 14 {
                r.band = 1;
            }
        }
    }
}

fn cstr_clean(bytes: &[u8], max_len: usize) -> String {
    let mut out = String::new();
    for &b in bytes {
        if b == 0 || out.len() >= max_len {
            break;
        }
        if (0x20..=0x7e).contains(&b) {
            out.push(b as char);
        }
    }
    out.trim().to_string()
}

fn find_or_add_radio(node: &mut NodeIr, ruid: [u8; 6], inferred: bool) -> Option<usize> {
    if mac_is_zero(&ruid) {
        return None;
    }
    if let Some(i) = node
        .radios
        .iter()
        .position(|r| r.ruid == ruid || r.bssid == ruid)
    {
        node.radios[i].present = true;
        if !inferred && node.radios[i].ruid_inferred {
            node.radios[i].ruid = ruid;
            node.radios[i].ruid_inferred = false;
        }
        return Some(i);
    }
    if node.radios.len() >= ZMESH_MAX_RADIOS {
        return None;
    }
    node.radios.push(RadioIr {
        ruid,
        ruid_inferred: inferred,
        present: true,
        ..Default::default()
    });
    Some(node.radios.len() - 1)
}

// ============================================================================
// WSC 2.0 M1–M8 Enrollee & Registrar Codec
// ============================================================================

pub const WSC_ATTR_ASSOC_STATE: u16 = 0x1002;
pub const WSC_ATTR_AUTH_TYPE: u16 = 0x1003;
pub const WSC_ATTR_AUTH_TYPE_FLAGS: u16 = 0x1004;
pub const WSC_ATTR_AUTHENTICATOR: u16 = 0x1005;
pub const WSC_ATTR_CONFIG_METHODS: u16 = 0x1008;
pub const WSC_ATTR_CONFIG_ERROR: u16 = 0x1009;
pub const WSC_ATTR_CONN_TYPE_FLAGS: u16 = 0x100d;
pub const WSC_ATTR_CREDENTIAL: u16 = 0x100e;
pub const WSC_ATTR_ENCR_TYPE: u16 = 0x100f;
pub const WSC_ATTR_ENCR_TYPE_FLAGS: u16 = 0x1010;
pub const WSC_ATTR_DEVICE_NAME: u16 = 0x1011;
pub const WSC_ATTR_DEV_PASS_ID: u16 = 0x1012;
pub const WSC_ATTR_E_HASH1: u16 = 0x1014;
pub const WSC_ATTR_E_HASH2: u16 = 0x1015;
pub const WSC_ATTR_E_SNONCE1: u16 = 0x1016;
pub const WSC_ATTR_E_SNONCE2: u16 = 0x1017;
pub const WSC_ATTR_ENCR_SETTINGS: u16 = 0x1018;
pub const WSC_ATTR_ENROLLEE_NONCE: u16 = 0x101a;
pub const WSC_ATTR_KEY_WRAP_AUTH: u16 = 0x101e;
pub const WSC_ATTR_MAC_ADDR: u16 = 0x1020;
pub const WSC_ATTR_MANUFACTURER: u16 = 0x1021;
pub const WSC_ATTR_MSG_TYPE: u16 = 0x1022;
pub const WSC_ATTR_MODEL_NAME: u16 = 0x1023;
pub const WSC_ATTR_MODEL_NUMBER: u16 = 0x1024;
pub const WSC_ATTR_NETWORK_KEY: u16 = 0x1027;
pub const WSC_ATTR_OS_VERSION: u16 = 0x102d;
pub const WSC_ATTR_PUBLIC_KEY: u16 = 0x1032;
pub const WSC_ATTR_R_HASH1: u16 = 0x103d;
pub const WSC_ATTR_R_HASH2: u16 = 0x103e;
pub const WSC_ATTR_R_SNONCE1: u16 = 0x103f;
pub const WSC_ATTR_R_SNONCE2: u16 = 0x1040;
pub const WSC_ATTR_REGISTRAR_NONCE: u16 = 0x1039;
pub const WSC_ATTR_RF_BANDS: u16 = 0x103c;
pub const WSC_ATTR_SERIAL_NUMBER: u16 = 0x1042;
pub const WSC_ATTR_WPS_STATE: u16 = 0x1044;
pub const WSC_ATTR_SSID: u16 = 0x1045;
pub const WSC_ATTR_UUID_E: u16 = 0x1047;
pub const WSC_ATTR_UUID_R: u16 = 0x1048;
pub const WSC_ATTR_VENDOR_EXT: u16 = 0x1049;
pub const WSC_ATTR_VERSION: u16 = 0x104a;
pub const WSC_ATTR_PRIM_DEV_TYPE: u16 = 0x1054;

pub const WSC_ZMESH_BACKHAUL: u8 = 0x01;
pub const WSC_ZMESH_RADIO_CFG: u8 = 0x02;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum WscMsgType {
    M1 = 0x04,
    M2 = 0x05,
    M3 = 0x07,
    M4 = 0x08,
    M5 = 0x09,
    M6 = 0x0a,
    M7 = 0x0b,
    M8 = 0x0c,
    Done = 0x0f,
}

impl WscMsgType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x04 => Some(Self::M1),
            0x05 => Some(Self::M2),
            0x07 => Some(Self::M3),
            0x08 => Some(Self::M4),
            0x09 => Some(Self::M5),
            0x0a => Some(Self::M6),
            0x0b => Some(Self::M7),
            0x0c => Some(Self::M8),
            0x0f => Some(Self::Done),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WscBackhaulExt {
    pub present: bool,
    pub mode: u8,
    pub channel: u8,
    pub mesh_id: String,
    pub key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WscRadioCfgExt {
    pub present: bool,
    pub policy: u8,
    pub mdid: u16,
    pub radios: Vec<RadioCfgIr>,
}

/// WSC 2.0 M1–M8 Enrollee / Registrar session (automatically zeroizes secrets on `Drop`).
#[derive(Clone)]
pub struct WscSession {
    pub dh_priv: [u8; MODP1536_BYTES],
    pub dh_pub: [u8; MODP1536_BYTES],
    pub peer_pub: [u8; MODP1536_BYTES],
    pub dh_shared: [u8; MODP1536_BYTES],
    pub nonce_e: [u8; 16],
    pub nonce_r: [u8; 16],
    pub enrollee_mac: [u8; 6],
    pub auth_key: [u8; 32],
    pub wrap_key: [u8; 16],
    pub last_msg_raw: Vec<u8>,
    pub m1_raw: Vec<u8>,
    pub peer_auth_flags: u16,
    pub peer_encr_flags: u16,
    pub peer_rf_bands: u8,
    pub peer_vendor: String,
    pub peer_model: String,
    pub peer_serial: String,
    pub bh: WscBackhaulExt,
    pub rcfg: WscRadioCfgExt,
    pub active: bool,
}

impl Default for WscSession {
    fn default() -> Self {
        Self {
            dh_priv: [0; MODP1536_BYTES],
            dh_pub: [0; MODP1536_BYTES],
            peer_pub: [0; MODP1536_BYTES],
            dh_shared: [0; MODP1536_BYTES],
            nonce_e: [0; 16],
            nonce_r: [0; 16],
            enrollee_mac: [0; 6],
            auth_key: [0; 32],
            wrap_key: [0; 16],
            last_msg_raw: Vec::new(),
            m1_raw: Vec::new(),
            peer_auth_flags: 0,
            peer_encr_flags: 0,
            peer_rf_bands: 0,
            peer_vendor: String::new(),
            peer_model: String::new(),
            peer_serial: String::new(),
            bh: WscBackhaulExt::default(),
            rcfg: WscRadioCfgExt::default(),
            active: false,
        }
    }
}

impl Drop for WscSession {
    fn drop(&mut self) {
        self.clear();
    }
}

impl WscSession {
    pub fn clear(&mut self) {
        zeroize_slice(&mut self.dh_priv);
        zeroize_slice(&mut self.dh_shared);
        zeroize_slice(&mut self.auth_key);
        zeroize_slice(&mut self.wrap_key);
        self.m1_raw.clear();
        self.last_msg_raw.clear();
        self.bh.key.clear();
        self.bh.present = false;
        self.rcfg.present = false;
        self.active = false;
    }
}

fn wsc_put_attr(buf: &mut Vec<u8>, attr: u16, val: &[u8]) {
    buf.extend_from_slice(&attr.to_be_bytes());
    buf.extend_from_slice(&(val.len() as u16).to_be_bytes());
    buf.extend_from_slice(val);
}

fn wsc_put_u8(buf: &mut Vec<u8>, attr: u16, v: u8) {
    wsc_put_attr(buf, attr, &[v]);
}

fn wsc_put_u16(buf: &mut Vec<u8>, attr: u16, v: u16) {
    wsc_put_attr(buf, attr, &v.to_be_bytes());
}

pub fn wsc_find_attr(buf: &[u8], target: u16) -> Option<&[u8]> {
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let t = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let l = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        if off + l > buf.len() {
            return None;
        }
        if t == target {
            return Some(&buf[off..off + l]);
        }
        off += l;
    }
    None
}

fn wsc_for_each_attr<'a>(buf: &'a [u8], target: u16, mut f: impl FnMut(&'a [u8])) {
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let t = u16::from_be_bytes([buf[off], buf[off + 1]]);
        let l = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
        off += 4;
        if off + l > buf.len() {
            break;
        }
        if t == target {
            f(&buf[off..off + l]);
        }
        off += l;
    }
}

/// Optional Enrollee device identity metadata embedded into WSC 2.0 M1 attributes.
#[derive(Clone, Debug)]
pub struct WscDeviceInfo<'a> {
    pub manufacturer: &'a str,
    pub model_name: &'a str,
    pub model_number: &'a str,
    pub serial_number: &'a str,
    pub device_name: &'a str,
    /// WSC RF Bands bitmask (`0x01`=2.4G, `0x02`=5G, `0x03`=2.4G+5G, `0x04`=6G).
    pub rf_bands: u8,
    pub configured: bool,
}

impl Default for WscDeviceInfo<'static> {
    fn default() -> Self {
        Self {
            manufacturer: "ZWRT",
            model_name: "ZMesh-Agent",
            model_number: "1.0",
            serial_number: "",
            device_name: "ZMesh-Agent",
            rf_bands: 0x03,
            configured: false,
        }
    }
}

/// Builds a complete WFA EasyMesh / WSC 2.0 M1 attribute payload (MODP-1536 DH keypair,
/// Enrollee Nonce, UUID-E, MAC, Auth/Encr/Conn/Config/WPS State, Device Identity, RF Bands,
/// Primary Device Type, Assoc/Config Error, Device Password ID, OS Version, WFA Version2).
pub fn wsc_build_m1_attrs(
    sess: &mut WscSession,
    al_mac: &[u8; 6],
    dev_info: Option<&WscDeviceInfo<'_>>,
) -> Result<Vec<u8>, MeshError> {
    const WFA_EXT_V2: [u8; 6] = [0x00, 0x37, 0x2a, 0x00, 0x01, 0x20];
    const PRIM_DEV: [u8; 8] = [0x00, 0x06, 0x00, 0x50, 0xf2, 0x04, 0x00, 0x01];
    const OS_VER: [u8; 4] = [0x80, 0x00, 0x00, 0x00];

    let def = WscDeviceInfo::default();
    let info = dev_info.unwrap_or(&def);
    let manuf = if info.manufacturer.trim().is_empty() {
        "ZWRT"
    } else {
        info.manufacturer.trim()
    };
    let model = if info.model_name.trim().is_empty() {
        "ZMesh-Agent"
    } else {
        info.model_name.trim()
    };
    let model_num = if info.model_number.trim().is_empty() {
        "1.0"
    } else {
        info.model_number.trim()
    };
    let dev_name = if info.device_name.trim().is_empty() {
        model
    } else {
        info.device_name.trim()
    };
    let default_serial = format!(
        "ZWRT{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        al_mac[0], al_mac[1], al_mac[2], al_mac[3], al_mac[4], al_mac[5]
    );
    let serial = if info.serial_number.trim().is_empty() {
        default_serial.as_str()
    } else {
        info.serial_number.trim()
    };
    let rf_bands = if info.rf_bands != 0 {
        info.rf_bands
    } else {
        0x03
    };
    let wps_state = if info.configured { 0x02u8 } else { 0x01u8 };

    sess.clear();
    sess.enrollee_mac = *al_mac;
    rng_fill(&mut sess.dh_priv);
    rng_fill(&mut sess.nonce_e);
    sess.dh_pub = dh1536_pubkey(&sess.dh_priv).map_err(|_| MeshError::Io)?;

    let mut uuid_e = [0x5au8; 16];
    uuid_e[10..16].copy_from_slice(al_mac);

    let mut m1 = Vec::with_capacity(512);
    wsc_put_u8(&mut m1, WSC_ATTR_VERSION, 0x10);
    wsc_put_u8(&mut m1, WSC_ATTR_MSG_TYPE, WscMsgType::M1 as u8);
    wsc_put_attr(&mut m1, WSC_ATTR_UUID_E, &uuid_e);
    wsc_put_attr(&mut m1, WSC_ATTR_MAC_ADDR, al_mac);
    wsc_put_attr(&mut m1, WSC_ATTR_ENROLLEE_NONCE, &sess.nonce_e);
    wsc_put_attr(&mut m1, WSC_ATTR_PUBLIC_KEY, &sess.dh_pub);
    wsc_put_u16(&mut m1, WSC_ATTR_AUTH_TYPE_FLAGS, 0x0063);
    wsc_put_u16(&mut m1, WSC_ATTR_ENCR_TYPE_FLAGS, 0x0009);
    wsc_put_u8(&mut m1, WSC_ATTR_CONN_TYPE_FLAGS, 0x01);
    wsc_put_u16(&mut m1, WSC_ATTR_CONFIG_METHODS, 0x0108);
    wsc_put_u8(&mut m1, WSC_ATTR_WPS_STATE, wps_state);
    wsc_put_attr(
        &mut m1,
        WSC_ATTR_MANUFACTURER,
        &manuf.as_bytes()[..manuf.len().min(64)],
    );
    wsc_put_attr(
        &mut m1,
        WSC_ATTR_MODEL_NAME,
        &model.as_bytes()[..model.len().min(32)],
    );
    wsc_put_attr(
        &mut m1,
        WSC_ATTR_MODEL_NUMBER,
        &model_num.as_bytes()[..model_num.len().min(32)],
    );
    wsc_put_attr(
        &mut m1,
        WSC_ATTR_SERIAL_NUMBER,
        &serial.as_bytes()[..serial.len().min(32)],
    );
    wsc_put_attr(&mut m1, WSC_ATTR_PRIM_DEV_TYPE, &PRIM_DEV);
    wsc_put_attr(
        &mut m1,
        WSC_ATTR_DEVICE_NAME,
        &dev_name.as_bytes()[..dev_name.len().min(32)],
    );
    wsc_put_u8(&mut m1, WSC_ATTR_RF_BANDS, rf_bands);
    wsc_put_u16(&mut m1, WSC_ATTR_ASSOC_STATE, 0x0000);
    wsc_put_u16(&mut m1, WSC_ATTR_CONFIG_ERROR, 0x0000);
    wsc_put_u16(&mut m1, WSC_ATTR_DEV_PASS_ID, 0x0000);
    wsc_put_attr(&mut m1, WSC_ATTR_OS_VERSION, &OS_VER);
    wsc_put_attr(&mut m1, WSC_ATTR_VENDOR_EXT, &WFA_EXT_V2);

    sess.m1_raw = m1.clone();
    sess.last_msg_raw = m1.clone();
    sess.active = true;
    Ok(m1)
}

pub fn wsc_build_m1_cmdu_ex(
    sess: &mut WscSession,
    al_mac: &[u8; 6],
    ruid: &[u8; 6],
    radio: Option<&RadioIr>,
    dev_info: Option<&WscDeviceInfo<'_>>,
    mid: u16,
    opt_ext: Option<&ExtCapsMsg>,
) -> Result<Vec<u8>, MeshError> {
    let m1 = wsc_build_m1_attrs(sess, al_mac, dev_info)?;
    let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_WSC, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_AP_RADIO_ID, ruid);
    if let Some(rd) = radio {
        let oc = calc_global_opclass(rd.band, rd.channel.max(if rd.band == 0 { 6 } else { 36 }), rd.bw_mhz.max(20));
        let mut rbc = [0u8; 11];
        rbc[..6].copy_from_slice(ruid);
        rbc[6] = 4; // max BSS supported
        rbc[7] = 1; // 1 operating class
        rbc[8] = oc;
        rbc[9] = rd.txpower.clamp(1, 30) as u8;
        rbc[10] = 0; // 0 non-operable channels
        let _ = w.put_tlv(TLV_AP_RADIO_BASIC_CAPS, &rbc);
    }
    let _ = w.put_tlv(TLV_WSC, &m1);
    if let Some(ext) = opt_ext {
        let _ = ext_put_caps(&mut w, ext, 0);
    }
    Ok(w.finish())
}

pub fn wsc_build_m1_cmdu(
    sess: &mut WscSession,
    al_mac: &[u8; 6],
    ruid: &[u8; 6],
    mid: u16,
    opt_ext: Option<&ExtCapsMsg>,
) -> Result<Vec<u8>, MeshError> {
    wsc_build_m1_cmdu_ex(sess, al_mac, ruid, None, None, mid, opt_ext)
}

pub fn wsc_parse_m1_tlv(wsc_val: &[u8], sess: &mut WscSession) -> Result<(), MeshError> {
    if wsc_val.len() < 32 || wsc_val.len() > 1024 {
        return Err(MeshError::Parse);
    }
    sess.clear();
    let mtype = wsc_find_attr(wsc_val, WSC_ATTR_MSG_TYPE).ok_or(MeshError::Parse)?;
    if mtype != [WscMsgType::M1 as u8] {
        return Err(MeshError::Parse);
    }
    let mac = wsc_find_attr(wsc_val, WSC_ATTR_MAC_ADDR).ok_or(MeshError::Parse)?;
    let nonce = wsc_find_attr(wsc_val, WSC_ATTR_ENROLLEE_NONCE).ok_or(MeshError::Parse)?;
    let pubk = wsc_find_attr(wsc_val, WSC_ATTR_PUBLIC_KEY).ok_or(MeshError::Parse)?;
    if mac.len() != 6 || nonce.len() != 16 || pubk.len() != MODP1536_BYTES {
        return Err(MeshError::Parse);
    }

    sess.enrollee_mac.copy_from_slice(mac);
    sess.nonce_e.copy_from_slice(nonce);
    sess.peer_pub.copy_from_slice(pubk);
    sess.m1_raw = wsc_val.to_vec();
    sess.last_msg_raw = wsc_val.to_vec();
    if let Some(a) = wsc_find_attr(wsc_val, WSC_ATTR_AUTH_TYPE_FLAGS) {
        if a.len() == 2 {
            sess.peer_auth_flags = u16::from_be_bytes([a[0], a[1]]);
        }
    }
    if let Some(a) = wsc_find_attr(wsc_val, WSC_ATTR_ENCR_TYPE_FLAGS) {
        if a.len() == 2 {
            sess.peer_encr_flags = u16::from_be_bytes([a[0], a[1]]);
        }
    }
    if let Some(a) = wsc_find_attr(wsc_val, WSC_ATTR_RF_BANDS) {
        if a.len() == 1 {
            sess.peer_rf_bands = a[0];
        }
    }
    if let Some(a) = wsc_find_attr(wsc_val, WSC_ATTR_MANUFACTURER) {
        sess.peer_vendor = cstr_clean(a, 31);
    }
    if let Some(a) = wsc_find_attr(wsc_val, WSC_ATTR_MODEL_NAME) {
        sess.peer_model = cstr_clean(a, 47);
    }
    if let Some(a) = wsc_find_attr(wsc_val, WSC_ATTR_SERIAL_NUMBER) {
        sess.peer_serial = cstr_clean(a, 31);
    }
    sess.active = true;
    Ok(())
}

fn wsc_build_m2_attrs(
    sess: &mut WscSession,
    ruid: &[u8; 6],
    intent: &IntentIr,
    rf_bands: u8,
    manufacturer: Option<&str>,
) -> Result<Vec<u8>, MeshError> {
    const WFA_MAP_EXT: [u8; 6] = [0x00, 0x37, 0x2a, 0x06, 0x01, 0x20];
    const WFA_VER2_EXT: [u8; 6] = [0x00, 0x37, 0x2a, 0x00, 0x01, 0x20];
    const PRIM_DEV: [u8; 8] = [0x00, 0x06, 0x00, 0x50, 0xf2, 0x04, 0x00, 0x01];
    const OS_VER: [u8; 4] = [0x80, 0x00, 0x00, 0x00];

    if !sess.active {
        return Err(MeshError::Inval);
    }
    let manuf = manufacturer.filter(|s| !s.is_empty()).unwrap_or("ZWRT");
    let mbytes = &manuf.as_bytes()[..manuf.len().min(64)];

    rng_fill(&mut sess.dh_priv);
    rng_fill(&mut sess.nonce_r);
    let mut iv = [0u8; 16];
    rng_fill(&mut iv);
    sess.dh_pub = dh1536_pubkey(&sess.dh_priv).map_err(|_| MeshError::Io)?;
    sess.dh_shared = dh1536_shared(&sess.dh_priv, &sess.peer_pub).map_err(|_| MeshError::Auth)?;
    let (ak, wk) = wsc_kdf_keys(&sess.dh_shared, &sess.nonce_e, &sess.enrollee_mac, &sess.nonce_r);
    sess.auth_key = ak;
    sess.wrap_key = wk;

    let eff_rf = if rf_bands != 0 {
        rf_bands
    } else {
        sess.peer_rf_bands
    };
    let band_idx = if eff_rf == 0x02 || eff_rf == 0x04 {
        1u8
    } else {
        0u8
    };
    let (eff_ssid, eff_pass, eff_akm) = if intent.split_band
        && eff_rf == 0x04
        && !intent.ssid_5gh.is_empty()
    {
        let akm = if intent.akm_mask_5gh.bits() != 0 {
            intent.akm_mask_5gh
        } else {
            intent.akm_mask
        };
        let p = if akm.is_open_or_owe() {
            ""
        } else if !intent.passphrase_5gh.is_empty() {
            intent.passphrase_5gh.as_str()
        } else {
            intent.passphrase.as_str()
        };
        (intent.ssid_5gh.as_str(), p, akm)
    } else {
        intent.band_cred(band_idx)
    };

    let peer_has_sae = sess.peer_auth_flags == 0 || (sess.peer_auth_flags & 0x0040) != 0;
    let (auth_type, encr_type) = if eff_pass.is_empty() || eff_akm.intersects(AkmFlags::OPEN) {
        (0x0001u16, 0x0001u16)
    } else if eff_akm.contains(AkmFlags::PSK2_SAE) {
        (if peer_has_sae { 0x0060 } else { 0x0020 }, 0x0008)
    } else if eff_akm.intersects(AkmFlags::SAE) {
        (if peer_has_sae { 0x0040 } else { 0x0020 }, 0x0008)
    } else {
        (0x0020, 0x0008)
    };
    let auth_flags_m2 = if peer_has_sae { 0x0063u16 } else { 0x0023u16 };

    let mut plain = Vec::with_capacity(256);
    let sb = eff_ssid.as_bytes();
    let pb = eff_pass.as_bytes();
    wsc_put_attr(&mut plain, WSC_ATTR_SSID, &sb[..sb.len().min(32)]);
    wsc_put_u16(&mut plain, WSC_ATTR_AUTH_TYPE, auth_type);
    wsc_put_u16(&mut plain, WSC_ATTR_ENCR_TYPE, encr_type);
    wsc_put_attr(&mut plain, WSC_ATTR_NETWORK_KEY, &pb[..pb.len().min(64)]);
    wsc_put_attr(&mut plain, WSC_ATTR_MAC_ADDR, &sess.enrollee_mac);
    wsc_put_attr(&mut plain, WSC_ATTR_VENDOR_EXT, &WFA_MAP_EXT);

    if sess.bh.present {
        let mut v = Vec::with_capacity(7 + 95);
        v.extend_from_slice(&ZMESH_EXT_OUI);
        v.push(WSC_ZMESH_BACKHAUL);
        v.push(sess.bh.mode);
        v.push(sess.bh.channel);
        let idb = sess.bh.mesh_id.as_bytes();
        let idl = idb.len().min(32);
        let kb = sess.bh.key.as_bytes();
        let kl = kb.len().min(63);
        v.push(idl as u8);
        v.extend_from_slice(&idb[..idl]);
        v.extend_from_slice(&kb[..kl]);
        wsc_put_attr(&mut plain, WSC_ATTR_VENDOR_EXT, &v);
        zeroize_slice(&mut v);
        sess.bh.present = false;
    }

    if sess.rcfg.present {
        let n = sess.rcfg.radios.len().min(ZMESH_MAX_RADIO_CFG);
        let mut v = Vec::with_capacity(9 + n * 11);
        v.extend_from_slice(&ZMESH_EXT_OUI);
        v.push(WSC_ZMESH_RADIO_CFG);
        v.push(1);
        v.push(sess.rcfg.policy);
        v.extend_from_slice(&sess.rcfg.mdid.to_be_bytes());
        v.push(n as u8);
        for r in sess.rcfg.radios.iter().take(n) {
            let mut set = r.set;
            let (gen, width) = if (set & ZMESH_SET_HTMODE) != 0 {
                if let Some((g, w)) = htmode_parse(&r.htmode) {
                    (g, w)
                } else {
                    set &= !ZMESH_SET_HTMODE;
                    (0, 0)
                }
            } else {
                (0, 0)
            };
            v.push(10);
            v.push(r.band);
            v.push(r.subband);
            v.push(set);
            v.push(r.channel);
            v.push(gen);
            v.extend_from_slice(&width.to_be_bytes());
            v.push(r.txpower_dbm as u8);
            v.push(r.power_level);
            v.push(u8::from(r.disabled));
        }
        wsc_put_attr(&mut plain, WSC_ATTR_VENDOR_EXT, &v);
        sess.rcfg.present = false;
    }

    let mut kwa = hmac_sha256(&sess.auth_key, &plain);
    wsc_put_attr(&mut plain, WSC_ATTR_KEY_WRAP_AUTH, &kwa[..8]);
    zeroize_slice(&mut kwa);

    let ct = aes128_cbc_encrypt_pkcs7(&sess.wrap_key, &iv, &plain);
    zeroize_slice(&mut plain);
    let mut enc = Vec::with_capacity(16 + ct.len());
    enc.extend_from_slice(&iv);
    enc.extend_from_slice(&ct);

    let mut uuid_r = [0xa5u8; 16];
    uuid_r[10..16].copy_from_slice(ruid);

    let mut m2 = Vec::with_capacity(640);
    wsc_put_u8(&mut m2, WSC_ATTR_VERSION, 0x10);
    wsc_put_u8(&mut m2, WSC_ATTR_MSG_TYPE, WscMsgType::M2 as u8);
    wsc_put_attr(&mut m2, WSC_ATTR_ENROLLEE_NONCE, &sess.nonce_e);
    wsc_put_attr(&mut m2, WSC_ATTR_REGISTRAR_NONCE, &sess.nonce_r);
    wsc_put_attr(&mut m2, WSC_ATTR_UUID_R, &uuid_r);
    wsc_put_attr(&mut m2, WSC_ATTR_PUBLIC_KEY, &sess.dh_pub);
    wsc_put_u16(&mut m2, WSC_ATTR_AUTH_TYPE_FLAGS, auth_flags_m2);
    wsc_put_u16(&mut m2, WSC_ATTR_ENCR_TYPE_FLAGS, 0x0009);
    wsc_put_u8(&mut m2, WSC_ATTR_CONN_TYPE_FLAGS, 0x01);
    wsc_put_u16(&mut m2, WSC_ATTR_CONFIG_METHODS, 0x0108);
    wsc_put_attr(&mut m2, WSC_ATTR_MANUFACTURER, mbytes);
    wsc_put_attr(&mut m2, WSC_ATTR_MODEL_NAME, b"ZWRT");
    wsc_put_attr(&mut m2, WSC_ATTR_MODEL_NUMBER, b"1.0");
    wsc_put_attr(&mut m2, WSC_ATTR_SERIAL_NUMBER, b"ZWRT0001");
    wsc_put_attr(&mut m2, WSC_ATTR_PRIM_DEV_TYPE, &PRIM_DEV);
    wsc_put_attr(&mut m2, WSC_ATTR_DEVICE_NAME, b"ZWRT-Controller");
    wsc_put_u8(&mut m2, WSC_ATTR_RF_BANDS, rf_bands);
    wsc_put_u16(&mut m2, WSC_ATTR_ASSOC_STATE, 0x0000);
    wsc_put_u16(&mut m2, WSC_ATTR_CONFIG_ERROR, 0x0000);
    wsc_put_u16(&mut m2, WSC_ATTR_DEV_PASS_ID, 0x0000);
    wsc_put_attr(&mut m2, WSC_ATTR_OS_VERSION, &OS_VER);
    wsc_put_attr(&mut m2, WSC_ATTR_VENDOR_EXT, &WFA_VER2_EXT);
    wsc_put_attr(&mut m2, WSC_ATTR_ENCR_SETTINGS, &enc);

    let mut auth_tag = hmac_sha256_spans(&sess.auth_key, &[&sess.m1_raw, &m2]);
    wsc_put_attr(&mut m2, WSC_ATTR_AUTHENTICATOR, &auth_tag[..8]);
    zeroize_slice(&mut auth_tag);
    sess.last_msg_raw = m2.clone();
    Ok(m2)
}

pub fn wsc_build_m2_cmdu(
    sess: &mut WscSession,
    ruid: &[u8; 6],
    intent: &IntentIr,
    mid: u16,
    opt_ext: Option<&ExtCapsMsg>,
) -> Result<Vec<u8>, MeshError> {
    let rf_bands = if sess.peer_rf_bands != 0 {
        sess.peer_rf_bands
    } else {
        0x03
    };
    let m2 = wsc_build_m2_attrs(sess, ruid, intent, rf_bands, None)?;
    let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_WSC, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_AP_RADIO_ID, ruid);
    let _ = w.put_tlv(TLV_WSC, &m2);
    if let Some(ext) = opt_ext {
        let _ = ext_put_caps(&mut w, ext, 0);
    }
    Ok(w.finish())
}

pub fn wsc_build_m2_tlvs(
    sess: &mut WscSession,
    ruid: &[u8; 6],
    intents: &[IntentIr],
    rf_bands: u8,
    manufacturer: Option<&str>,
) -> Result<Vec<u8>, MeshError> {
    if intents.is_empty() {
        return Err(MeshError::Inval);
    }
    let mut out = Vec::with_capacity(9 + intents.len() * 640 + 3);
    out.push(TLV_AP_RADIO_ID);
    out.extend_from_slice(&6u16.to_be_bytes());
    out.extend_from_slice(ruid);
    for intent in intents {
        let m2 = wsc_build_m2_attrs(sess, ruid, intent, rf_bands, manufacturer)?;
        out.push(TLV_WSC);
        out.extend_from_slice(&(m2.len() as u16).to_be_bytes());
        out.extend_from_slice(&m2);
    }
    out.extend_from_slice(&[TLV_EOM, 0, 0]);
    Ok(out)
}

/// Builds a multi-band `CMDU_AP_AUTOCFG_WSC` carrying one WSC M2 TLV per `(intent, rf_band)` pair
/// (exact parity with legacy `zmesh_wsc_build_m2_multi_cmdu`: 2.4G TLV with `rf=0x01`, 5G TLV with `rf=0x02`/`0x06`).
pub fn wsc_build_m2_multi_cmdu(
    sess: &mut WscSession,
    ruid: &[u8; 6],
    intents: &[IntentIr],
    rf_bands: &[u8],
    mid: u16,
    opt_ext: Option<&ExtCapsMsg>,
) -> Result<Vec<u8>, MeshError> {
    if intents.is_empty() || intents.len() != rf_bands.len() || intents.len() > 2 {
        return Err(MeshError::Inval);
    }
    let bh_snap = sess.bh.clone();
    let rcfg_snap = sess.rcfg.clone();
    let mut w = CmduWriter::new(CMDU_AP_AUTOCFG_WSC, mid, FLAG_LAST_FRAG);
    let _ = w.put_tlv(TLV_AP_RADIO_ID, ruid);
    for (idx, (intent, &rf)) in intents.iter().zip(rf_bands.iter()).enumerate() {
        // Attach backhaul/rcfg extensions on the final WSC TLV (or both if single)
        if idx + 1 < intents.len() {
            sess.bh.present = false;
            sess.rcfg.present = false;
        } else {
            sess.bh = bh_snap.clone();
            sess.rcfg = rcfg_snap.clone();
        }
        let m2 = wsc_build_m2_attrs(sess, ruid, intent, rf, None)?;
        w.put_tlv(TLV_WSC, &m2)?;
    }
    if let Some(ext) = opt_ext {
        let _ = ext_put_caps(&mut w, ext, 0);
    }
    Ok(w.finish())
}

fn wsc_parse_zmesh_vendor_exts(plain: &[u8], sess: &mut WscSession) {
    wsc_for_each_attr(plain, WSC_ATTR_VENDOR_EXT, |v| {
        if v.len() < 4 || v[..3] != ZMESH_EXT_OUI {
            return;
        }
        match v[3] {
            WSC_ZMESH_BACKHAUL if v.len() >= 7 => {
                let mode = v[4];
                let channel = v[5];
                let idl = v[6] as usize;
                if 7 + idl <= v.len() {
                    let mesh_id = String::from_utf8_lossy(&v[7..7 + idl]).into_owned();
                    let key = String::from_utf8_lossy(&v[7 + idl..]).into_owned();
                    sess.bh = WscBackhaulExt {
                        present: true,
                        mode,
                        channel,
                        mesh_id,
                        key,
                    };
                }
            }
            WSC_ZMESH_RADIO_CFG if v.len() >= 9 && v[4] == 1 => {
                let policy = v[5];
                let mdid = u16::from_be_bytes([v[6], v[7]]);
                let cnt = (v[8] as usize).min(ZMESH_MAX_RADIO_CFG);
                let mut pos = 9usize;
                let mut radios = Vec::with_capacity(cnt);
                for _ in 0..cnt {
                    if pos >= v.len() {
                        break;
                    }
                    let elen = v[pos] as usize;
                    pos += 1;
                    if elen < 10 || pos + elen > v.len() {
                        break;
                    }
                    let band = v[pos];
                    let subband = v[pos + 1];
                    let set = v[pos + 2];
                    let channel = v[pos + 3];
                    let gen = v[pos + 4];
                    let width = u16::from_be_bytes([v[pos + 5], v[pos + 6]]);
                    let txpower_dbm = v[pos + 7] as i8;
                    let power_level = v[pos + 8];
                    let disabled = v[pos + 9] != 0;
                    let htmode = if (set & ZMESH_SET_HTMODE) != 0 && width >= 20 {
                        htmode_format(gen, width)
                    } else {
                        String::new()
                    };
                    radios.push(RadioCfgIr {
                        band,
                        subband,
                        set,
                        channel,
                        htmode,
                        txpower_dbm,
                        power_level,
                        disabled,
                    });
                    pos += elen;
                }
                sess.rcfg = WscRadioCfgExt {
                    present: true,
                    policy,
                    mdid,
                    radios,
                };
            }
            _ => {}
        }
    });
}

fn wsc_map_ext_should_skip(buf: &[u8]) -> bool {
    let mut skip = false;
    wsc_for_each_attr(buf, WSC_ATTR_VENDOR_EXT, |v| {
        if v.len() >= 6 && v[..3] == [0x00, 0x37, 0x2a] {
            let mut pos = 3usize;
            while pos + 2 <= v.len() {
                let st = v[pos];
                let sl = v[pos + 1] as usize;
                if pos + 2 + sl > v.len() {
                    break;
                }
                if st == 0x06 && sl >= 1 {
                    let map_ext = v[pos + 2];
                    // Multi-AP Teardown (0x10) or pure-backhaul-only BSS (0x40 without 0x20 fronthaul)
                    if (map_ext & 0x10) != 0 || ((map_ext & 0x40) != 0 && (map_ext & 0x20) == 0) {
                        skip = true;
                    }
                }
                pos += 2 + sl;
            }
        }
    });
    skip
}

pub fn wsc_parse_m2_tlv(sess: &mut WscSession, wsc_val: &[u8]) -> Result<IntentIr, MeshError> {
    if !sess.active || wsc_val.len() < 64 {
        return Err(MeshError::Parse);
    }
    let mtype = wsc_find_attr(wsc_val, WSC_ATTR_MSG_TYPE).ok_or(MeshError::Parse)?;
    if mtype != [WscMsgType::M2 as u8] {
        return Err(MeshError::Parse);
    }
    let ne = wsc_find_attr(wsc_val, WSC_ATTR_ENROLLEE_NONCE).ok_or(MeshError::Auth)?;
    if ne.len() != 16 || !ct_eq(ne, &sess.nonce_e) {
        return Err(MeshError::Auth);
    }
    let nr = wsc_find_attr(wsc_val, WSC_ATTR_REGISTRAR_NONCE).ok_or(MeshError::Parse)?;
    let pubk = wsc_find_attr(wsc_val, WSC_ATTR_PUBLIC_KEY).ok_or(MeshError::Parse)?;
    let enc = wsc_find_attr(wsc_val, WSC_ATTR_ENCR_SETTINGS).ok_or(MeshError::Parse)?;
    let auth = wsc_find_attr(wsc_val, WSC_ATTR_AUTHENTICATOR).ok_or(MeshError::Auth)?;
    if nr.len() != 16 || pubk.len() != MODP1536_BYTES || enc.len() < 32 || auth.len() != 8 {
        return Err(MeshError::Parse);
    }

    let auth_off = (auth.as_ptr() as usize)
        .checked_sub(wsc_val.as_ptr() as usize)
        .and_then(|o| o.checked_sub(4))
        .ok_or(MeshError::Auth)?;

    sess.nonce_r.copy_from_slice(nr);
    sess.peer_pub.copy_from_slice(pubk);
    sess.dh_shared = dh1536_shared(&sess.dh_priv, &sess.peer_pub).map_err(|_| MeshError::Auth)?;
    let (ak, wk) = wsc_kdf_keys(&sess.dh_shared, &sess.nonce_e, &sess.enrollee_mac, &sess.nonce_r);
    sess.auth_key = ak;
    sess.wrap_key = wk;

    let mut tag = hmac_sha256_spans(&sess.auth_key, &[&sess.m1_raw, &wsc_val[..auth_off]]);
    let ok = ct_eq(&tag[..8], auth);
    zeroize_slice(&mut tag);
    if !ok {
        return Err(MeshError::Auth);
    }

    let iv: [u8; 16] = enc[..16].try_into().map_err(|_| MeshError::Parse)?;
    let mut plain =
        aes128_cbc_decrypt_pkcs7(&sess.wrap_key, &iv, &enc[16..]).map_err(|_| MeshError::Auth)?;
    let kwa = wsc_find_attr(&plain, WSC_ATTR_KEY_WRAP_AUTH).ok_or(MeshError::Auth)?;
    if kwa.len() != 8 {
        zeroize_slice(&mut plain);
        return Err(MeshError::Auth);
    }
    let kwa_off = (kwa.as_ptr() as usize)
        .checked_sub(plain.as_ptr() as usize)
        .and_then(|o| o.checked_sub(4))
        .ok_or(MeshError::Auth)?;
    let mut exp_kwa = hmac_sha256(&sess.auth_key, &plain[..kwa_off]);
    let kwa_ok = ct_eq(&exp_kwa[..8], kwa);
    zeroize_slice(&mut exp_kwa);
    if !kwa_ok {
        zeroize_slice(&mut plain);
        return Err(MeshError::Auth);
    }

    wsc_parse_zmesh_vendor_exts(&plain[..kwa_off], sess);

    let src = wsc_find_attr(&plain[..kwa_off], WSC_ATTR_CREDENTIAL).unwrap_or(&plain[..kwa_off]);
    if wsc_map_ext_should_skip(src) {
        zeroize_slice(&mut plain);
        return Err(MeshError::Unsupported);
    }
    let Some(ssid_b) = wsc_find_attr(src, WSC_ATTR_SSID) else {
        zeroize_slice(&mut plain);
        return Err(MeshError::Parse);
    };
    if ssid_b.is_empty() || ssid_b.len() > 32 {
        zeroize_slice(&mut plain);
        return Err(MeshError::Parse);
    }
    let band_mask = wsc_find_attr(src, WSC_ATTR_RF_BANDS)
        .or_else(|| wsc_find_attr(wsc_val, WSC_ATTR_RF_BANDS))
        .filter(|b| !b.is_empty())
        .map(|b| b[0] & 0x07)
        .unwrap_or(0);
    let mut intent = IntentIr {
        ssid: String::from_utf8_lossy(ssid_b).into_owned(),
        band_mask,
        roam_11k: true,
        roam_11v: true,
        ..Default::default()
    };
    if let Some(psk_b) = wsc_find_attr(src, WSC_ATTR_NETWORK_KEY) {
        if !psk_b.is_empty() && psk_b.len() <= 64 {
            let at = wsc_find_attr(src, WSC_ATTR_AUTH_TYPE)
                .filter(|b| b.len() == 2)
                .map(|b| u16::from_be_bytes([b[0], b[1]]))
                .unwrap_or(0x0020);
            intent.passphrase = String::from_utf8_lossy(psk_b).into_owned();
            intent.akm_mask = if (at & 0x0060) == 0x0060 {
                AkmFlags::new(AkmFlags::PSK2_SAE)
            } else if (at & 0x0040) != 0 {
                AkmFlags::new(AkmFlags::SAE)
            } else {
                AkmFlags::new(AkmFlags::PSK2)
            };
        } else {
            intent.akm_mask = AkmFlags::new(AkmFlags::OPEN);
        }
    } else {
        intent.akm_mask = AkmFlags::new(AkmFlags::OPEN);
    }

    sess.last_msg_raw = wsc_val.to_vec();
    zeroize_slice(&mut plain);
    Ok(intent)
}

/// Builds an authenticated WSC 2.0 M3–M8 message (Registrar or Enrollee) chaining the
/// previous message's raw bytes into the 8-byte HMAC-SHA256 `Authenticator` and wrapping any
/// encrypted attributes with AES-128-CBC + `KeyWrapAuth`.
pub fn wsc_build_exchange_msg(
    sess: &mut WscSession,
    msg_type: WscMsgType,
    plain_attrs: &[(u16, &[u8])],
    encrypted_attrs: &[(u16, &[u8])],
) -> Result<Vec<u8>, MeshError> {
    if !sess.active || sess.last_msg_raw.is_empty() {
        return Err(MeshError::Inval);
    }
    let mut msg = Vec::with_capacity(256);
    wsc_put_u8(&mut msg, WSC_ATTR_VERSION, 0x10);
    wsc_put_u8(&mut msg, WSC_ATTR_MSG_TYPE, msg_type as u8);
    // Odd messages (M3, M5, M7) carry Registrar Nonce; even (M4, M6, M8) carry Enrollee Nonce
    match msg_type {
        WscMsgType::M3 | WscMsgType::M5 | WscMsgType::M7 => {
            wsc_put_attr(&mut msg, WSC_ATTR_REGISTRAR_NONCE, &sess.nonce_r);
        }
        WscMsgType::M4 | WscMsgType::M6 | WscMsgType::M8 => {
            wsc_put_attr(&mut msg, WSC_ATTR_ENROLLEE_NONCE, &sess.nonce_e);
        }
        WscMsgType::Done => {
            wsc_put_attr(&mut msg, WSC_ATTR_ENROLLEE_NONCE, &sess.nonce_e);
            wsc_put_attr(&mut msg, WSC_ATTR_REGISTRAR_NONCE, &sess.nonce_r);
        }
        _ => return Err(MeshError::Inval),
    }
    for &(attr, val) in plain_attrs {
        wsc_put_attr(&mut msg, attr, val);
    }
    if !encrypted_attrs.is_empty() {
        let mut inner = Vec::with_capacity(128);
        for &(attr, val) in encrypted_attrs {
            wsc_put_attr(&mut inner, attr, val);
        }
        let mut kwa = hmac_sha256(&sess.auth_key, &inner);
        wsc_put_attr(&mut inner, WSC_ATTR_KEY_WRAP_AUTH, &kwa[..8]);
        zeroize_slice(&mut kwa);

        let mut iv = [0u8; 16];
        rng_fill(&mut iv);
        let ct = aes128_cbc_encrypt_pkcs7(&sess.wrap_key, &iv, &inner);
        zeroize_slice(&mut inner);
        let mut enc = Vec::with_capacity(16 + ct.len());
        enc.extend_from_slice(&iv);
        enc.extend_from_slice(&ct);
        wsc_put_attr(&mut msg, WSC_ATTR_ENCR_SETTINGS, &enc);
    }
    if msg_type != WscMsgType::Done {
        let mut auth = hmac_sha256_spans(&sess.auth_key, &[&sess.last_msg_raw, &msg]);
        wsc_put_attr(&mut msg, WSC_ATTR_AUTHENTICATOR, &auth[..8]);
        zeroize_slice(&mut auth);
    }
    sess.last_msg_raw = msg.clone();
    Ok(msg)
}

/// Verifies an incoming WSC 2.0 M3–M8 message (Authenticator + optional AES-128-CBC Encrypted
/// Settings + KeyWrapAuth) and returns `(msg_type, decrypted_inner_bytes)`.
pub fn wsc_verify_exchange_msg(
    sess: &mut WscSession,
    wsc_val: &[u8],
) -> Result<(WscMsgType, Vec<u8>), MeshError> {
    if !sess.active || sess.last_msg_raw.is_empty() || wsc_val.len() < 16 {
        return Err(MeshError::Parse);
    }
    let mt_b = wsc_find_attr(wsc_val, WSC_ATTR_MSG_TYPE).ok_or(MeshError::Parse)?;
    if mt_b.len() != 1 {
        return Err(MeshError::Parse);
    }
    let msg_type = WscMsgType::from_u8(mt_b[0]).ok_or(MeshError::Parse)?;
    match msg_type {
        WscMsgType::M3 | WscMsgType::M5 | WscMsgType::M7 => {
            let nr = wsc_find_attr(wsc_val, WSC_ATTR_REGISTRAR_NONCE).ok_or(MeshError::Auth)?;
            if !ct_eq(nr, &sess.nonce_r) {
                return Err(MeshError::Auth);
            }
        }
        WscMsgType::M4 | WscMsgType::M6 | WscMsgType::M8 => {
            let ne = wsc_find_attr(wsc_val, WSC_ATTR_ENROLLEE_NONCE).ok_or(MeshError::Auth)?;
            if !ct_eq(ne, &sess.nonce_e) {
                return Err(MeshError::Auth);
            }
        }
        WscMsgType::Done => {
            sess.last_msg_raw = wsc_val.to_vec();
            return Ok((msg_type, Vec::new()));
        }
        _ => return Err(MeshError::Parse),
    }

    let auth = wsc_find_attr(wsc_val, WSC_ATTR_AUTHENTICATOR).ok_or(MeshError::Auth)?;
    if auth.len() != 8 {
        return Err(MeshError::Auth);
    }
    let auth_off = (auth.as_ptr() as usize)
        .checked_sub(wsc_val.as_ptr() as usize)
        .and_then(|o| o.checked_sub(4))
        .ok_or(MeshError::Auth)?;
    let mut exp = hmac_sha256_spans(&sess.auth_key, &[&sess.last_msg_raw, &wsc_val[..auth_off]]);
    let ok = ct_eq(&exp[..8], auth);
    zeroize_slice(&mut exp);
    if !ok {
        return Err(MeshError::Auth);
    }

    let mut decrypted = Vec::new();
    if let Some(enc) = wsc_find_attr(wsc_val, WSC_ATTR_ENCR_SETTINGS) {
        if enc.len() < 32 {
            return Err(MeshError::Parse);
        }
        let iv: [u8; 16] = enc[..16].try_into().map_err(|_| MeshError::Parse)?;
        let mut plain = aes128_cbc_decrypt_pkcs7(&sess.wrap_key, &iv, &enc[16..])
            .map_err(|_| MeshError::Auth)?;
        let kwa = wsc_find_attr(&plain, WSC_ATTR_KEY_WRAP_AUTH).ok_or(MeshError::Auth)?;
        if kwa.len() != 8 {
            zeroize_slice(&mut plain);
            return Err(MeshError::Auth);
        }
        let kwa_off = (kwa.as_ptr() as usize)
            .checked_sub(plain.as_ptr() as usize)
            .and_then(|o| o.checked_sub(4))
            .ok_or(MeshError::Auth)?;
        let mut exp_kwa = hmac_sha256(&sess.auth_key, &plain[..kwa_off]);
        let kwa_ok = ct_eq(&exp_kwa[..8], kwa);
        zeroize_slice(&mut exp_kwa);
        if !kwa_ok {
            zeroize_slice(&mut plain);
            return Err(MeshError::Auth);
        }
        decrypted = plain[..kwa_off].to_vec();
        zeroize_slice(&mut plain);
    }

    sess.last_msg_raw = wsc_val.to_vec();
    Ok((msg_type, decrypted))
}

// ============================================================================
// Optional UDP Fallback ("ZM19") Encap/Decap
// ============================================================================

pub fn udp_encap(al_mac: &[u8; 6], flags: u8, cmdu: &[u8]) -> Result<Vec<u8>, MeshError> {
    if cmdu.len() < CMDU_HDR_LEN || cmdu.len() > 65500 {
        return Err(MeshError::Inval);
    }
    let mut out = Vec::with_capacity(UDP_ENCAP_HDR_LEN + cmdu.len());
    out.extend_from_slice(b"ZM19");
    out.push(1);
    out.push(flags);
    out.extend_from_slice(&(cmdu.len() as u16).to_be_bytes());
    out.extend_from_slice(al_mac);
    out.extend_from_slice(cmdu);
    Ok(out)
}

pub fn udp_decap(pkt: &[u8]) -> Result<([u8; 6], u8, &[u8]), MeshError> {
    if pkt.len() < UDP_ENCAP_HDR_LEN + CMDU_HDR_LEN {
        return Err(MeshError::Parse);
    }
    if &pkt[..4] != b"ZM19" || pkt[4] != 1 {
        return Err(MeshError::Parse);
    }
    let clen = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    if clen < CMDU_HDR_LEN || UDP_ENCAP_HDR_LEN + clen > pkt.len() {
        return Err(MeshError::Parse);
    }
    let mut al = [0u8; 6];
    al.copy_from_slice(&pkt[8..14]);
    Ok((al, pkt[5], &pkt[UDP_ENCAP_HDR_LEN..UDP_ENCAP_HDR_LEN + clen]))
}

/// Checks whether a parsed 1905 CMDU carries an explicit unicast AL-MAC TLV.
pub fn find_explicit_al_mac(tlvs: &TlvIndex<'_>) -> Option<[u8; 6]> {
    for ty in [TLV_AL_MAC, TLV_DEVICE_INFO, TLV_TX_LINK_METRIC, TLV_RX_LINK_METRIC] {
        if let Some(sp) = tlvs.find(ty) {
            let min_len = if ty == TLV_TX_LINK_METRIC || ty == TLV_RX_LINK_METRIC {
                12
            } else {
                6
            };
            if sp.val.len() >= min_len {
                let mut m = [0u8; 6];
                m.copy_from_slice(&sp.val[..6]);
                if is_valid_unicast_mac(&m) {
                    return Some(m);
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cmdu_fragment_and_8slot_reassembly_roundtrip_and_bounds() {
        // Build a 4000B TLV payload (> 2 fragments, < MAX_CMDU_LEN=8192)
        let mut raw_tlvs = Vec::new();
        for i in 0u8..4 {
            raw_tlvs.push(TLV_VENDOR_SPECIFIC);
            raw_tlvs.extend_from_slice(&1000u16.to_be_bytes());
            raw_tlvs.extend(std::iter::repeat_n(0x40 + i, 1000));
        }
        raw_tlvs.extend_from_slice(&[0, 0, 0]);

        let frags = fragment_cmdu(CMDU_TOPO_RESPONSE, 0x1234, 0, &raw_tlvs);
        assert!(frags.len() >= 3);

        let mut reasm = CmduReassembler::new();
        let src = [0x02, 0x5a, 0x4d, 0x01, 0x02, 0x03];
        let mut complete = None;
        for (idx, f) in frags.iter().enumerate() {
            let (hdr, _) = cmdu_parse(f).unwrap();
            assert_eq!(hdr.fid, idx as u8);
            let res = reasm.push(src, &hdr, &f[CMDU_HDR_LEN..], 1000 + idx as u64).unwrap();
            if idx + 1 < frags.len() {
                assert!(res.is_none());
            } else {
                complete = res;
            }
        }
        let body = complete.expect("reassembled body");
        let parsed = tlv_scan(&body).unwrap();
        assert_eq!(parsed.items.len(), 4);
        assert_eq!(parsed.items[3].val.len(), 1000);
        assert!(parsed.items[3].val.iter().all(|&b| b == 0x43));

        // Exceeding MAX_CMDU_LEN (8192) is cleanly rejected with NoSpc
        let huge = vec![0xaa; MAX_CMDU_LEN + 64];
        let hdr0 = CmduHdr {
            version: 0,
            msg_type: CMDU_TOPO_RESPONSE,
            mid: 0x9999,
            fid: 0,
            flags: FLAG_LAST_FRAG,
        };
        assert_eq!(reasm.push(src, &hdr0, &huge, 5000), Err(MeshError::NoSpc));
    }

    #[test]
    fn dedup_ring_128_and_ack_retransmit_queue_8() {
        let mut dedup = CmduDedupRing::new();
        let mac = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert!(!dedup.check_and_insert(mac, CMDU_TOPO_DISCOVERY, 1, 0, 1000));
        assert!(dedup.check_and_insert(mac, CMDU_TOPO_DISCOVERY, 1, 0, 2000));
        // Expired after DEDUP_TTL_MS
        assert!(!dedup.check_and_insert(mac, CMDU_TOPO_DISCOVERY, 1, 0, 20_000));
        // Fill 128 distinct MIDs -> evicts slot 0
        for mid in 10u16..138 {
            assert!(!dedup.check_and_insert(mac, CMDU_TOPO_DISCOVERY, mid, 0, 20_001));
        }
        assert!(!dedup.check_and_insert(mac, CMDU_TOPO_DISCOVERY, 1, 0, 20_002));

        let mut ackq = AckRetransmitQueue::new();
        for mid in 1u16..=8 {
            ackq.enqueue(mac, CMDU_CLIENT_STEER_REQ, mid, vec![0xaa; 16], 100, 2, 500);
        }
        assert_eq!(ackq.active_count(), 8);
        assert!(ackq.on_ack(mac, 3));
        assert_eq!(ackq.active_count(), 7);
        assert!(ackq.poll_due(400).is_empty());
        assert_eq!(ackq.poll_due(700).len(), 7);
        assert_eq!(ackq.poll_due(1300).len(), 7);
        // After max_retries (2) exhausted, next poll expires all 7
        assert!(ackq.poll_due(1900).is_empty());
        assert_eq!(ackq.active_count(), 0);
    }

    #[test]
    fn wsc_m1_m2_and_m3_to_m8_full_exchange_roundtrip() {
        let al = [0x02, 0x5a, 0x4d, 0xaa, 0xbb, 0x01];
        let ruid = [0x02, 0x5a, 0x4d, 0xaa, 0xbb, 0x02];
        let mut enrollee = WscSession::default();
        let mut registrar = WscSession::default();

        let m1_cmdu = wsc_build_m1_cmdu(&mut enrollee, &al, &ruid, 1, None).unwrap();
        let (_, m1_tlvs) = cmdu_parse(&m1_cmdu).unwrap();
        let m1_span = m1_tlvs.find(TLV_WSC).unwrap();
        wsc_parse_m1_tlv(m1_span.val, &mut registrar).unwrap();

        let intent = IntentIr {
            ssid: "FerroHome-7".into(),
            passphrase: "UltraSecretKey2026".into(),
            akm_mask: AkmFlags::new(AkmFlags::PSK2_SAE),
            ..Default::default()
        };
        let m2_cmdu = wsc_build_m2_cmdu(&mut registrar, &ruid, &intent, 2, None).unwrap();
        let (_, m2_tlvs) = cmdu_parse(&m2_cmdu).unwrap();
        let m2_span = m2_tlvs.find(TLV_WSC).unwrap();
        let got = wsc_parse_m2_tlv(&mut enrollee, m2_span.val).unwrap();
        assert_eq!(got.ssid, "FerroHome-7");
        assert_eq!(got.passphrase, "UltraSecretKey2026");
        assert_eq!(got.akm_mask, AkmFlags::new(AkmFlags::PSK2_SAE));

        // Continue WSC M3 -> M4 -> M5 -> M6 -> M7 -> M8 authenticated exchange
        let m3 = wsc_build_exchange_msg(
            &mut enrollee,
            WscMsgType::M3,
            &[(WSC_ATTR_E_HASH1, &[0x11; 32]), (WSC_ATTR_E_HASH2, &[0x22; 32])],
            &[],
        )
        .unwrap();
        assert_eq!(wsc_verify_exchange_msg(&mut registrar, &m3).unwrap().0, WscMsgType::M3);

        let m4 = wsc_build_exchange_msg(
            &mut registrar,
            WscMsgType::M4,
            &[(WSC_ATTR_R_HASH1, &[0x33; 32]), (WSC_ATTR_R_HASH2, &[0x44; 32])],
            &[(WSC_ATTR_R_SNONCE1, &[0x55; 16])],
        )
        .unwrap();
        let (t4, dec4) = wsc_verify_exchange_msg(&mut enrollee, &m4).unwrap();
        assert_eq!(t4, WscMsgType::M4);
        assert_eq!(wsc_find_attr(&dec4, WSC_ATTR_R_SNONCE1), Some(&[0x55; 16][..]));

        let m5 = wsc_build_exchange_msg(
            &mut enrollee,
            WscMsgType::M5,
            &[],
            &[(WSC_ATTR_E_SNONCE1, &[0x66; 16])],
        )
        .unwrap();
        assert_eq!(wsc_verify_exchange_msg(&mut registrar, &m5).unwrap().0, WscMsgType::M5);

        let m6 = wsc_build_exchange_msg(
            &mut registrar,
            WscMsgType::M6,
            &[],
            &[(WSC_ATTR_R_SNONCE2, &[0x77; 16])],
        )
        .unwrap();
        assert_eq!(wsc_verify_exchange_msg(&mut enrollee, &m6).unwrap().0, WscMsgType::M6);

        let m7 = wsc_build_exchange_msg(
            &mut enrollee,
            WscMsgType::M7,
            &[],
            &[(WSC_ATTR_E_SNONCE2, &[0x88; 16])],
        )
        .unwrap();
        assert_eq!(wsc_verify_exchange_msg(&mut registrar, &m7).unwrap().0, WscMsgType::M7);

        let m8 = wsc_build_exchange_msg(
            &mut registrar,
            WscMsgType::M8,
            &[],
            &[(WSC_ATTR_SSID, b"FerroHome-7")],
        )
        .unwrap();
        let (t8, dec8) = wsc_verify_exchange_msg(&mut enrollee, &m8).unwrap();
        assert_eq!(t8, WscMsgType::M8);
        assert_eq!(wsc_find_attr(&dec8, WSC_ATTR_SSID), Some(&b"FerroHome-7"[..]));
    }

    #[test]
    fn zmesh_ext_hmac_sign_verify_and_anti_replay() {
        let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, 42, FLAG_LAST_FRAG);
        let tpc = Ext2pcMsg {
            tx_id: 7,
            phase: TWO_PC_PREPARE,
            err_code: 0,
            deadline_sec: 45,
        };
        ext_put_2pc(&mut w, &tpc, ZMESH_EXT_FLAG_ACK_REQ).unwrap();
        ext_sign_cmdu(&mut w, b"mesh-psk-1234", 10, &[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
        let pkt = w.finish();
        let (_, tlvs) = cmdu_parse(&pkt).unwrap();
        assert_eq!(ext_verify_cmdu(&pkt, &tlvs, b"mesh-psk-1234", 9), Ok(10));
        // Replay rejected
        assert_eq!(
            ext_verify_cmdu(&pkt, &tlvs, b"mesh-psk-1234", 10),
            Err(MeshError::Auth)
        );
        // Wrong key rejected
        assert_eq!(
            ext_verify_cmdu(&pkt, &tlvs, b"wrong-key", 0),
            Err(MeshError::Auth)
        );
    }

    #[test]
    fn fuzz_truncation_safety_0_to_4096_bytes_zero_panics() {
        let mut lcg = 0x1234_5678_9abc_def0u64;
        let mut next_byte = || {
            lcg = lcg.wrapping_mul(6364136223846793005).wrapping_add(1);
            (lcg >> 56) as u8
        };
        let mut reasm = CmduReassembler::new();
        for len in [0usize, 1, 2, 3, 7, 8, 9, 11, 15, 32, 64, 255, 1024, 4096] {
            let buf: Vec<u8> = (0..len).map(|_| next_byte()).collect();
            let _ = tlv_scan(&buf);
            if let Ok((hdr, tlvs)) = cmdu_parse(&buf) {
                let mut node = NodeIr::default();
                extract_topo_tlvs(&tlvs, &mut node);
                let _ = parse_btm_report(&tlvs);
                let _ = parse_client_assoc_event(&tlvs, &[0; 6]);
                let _ = reasm.push([2, 0, 0, 0, 0, 1], &hdr, &buf[CMDU_HDR_LEN..], len as u64);
            }
            let _ = udp_decap(&buf);
            let _ = parse_sta_link_metrics(&buf);
            let _ = parse_ext_sta_link_metrics(&buf);
            let _ = ext_parse_caps(&buf);
            let _ = ext_parse_intent(&buf);
            let _ = ext_parse_roam(&buf);
            let _ = ext_parse_ports(&buf);
            let _ = ext_parse_neighbor_list(&buf);
            let mut s = WscSession::default();
            let _ = wsc_parse_m1_tlv(&buf, &mut s);
        }
    }

    #[test]
    fn zte_dev_iden_ext_tlv_is_180b_and_precedes_zmesh_ext() {
        let al = [0x02, 0x5a, 0x4d, 0x11, 0x22, 0x33];
        let ext = ExtCapsMsg {
            caps_bitmap: EXT_CAP_EASYMESH_R2 | EXT_CAP_CONTROLLER_READY,
            role: 0,
            proto_mode: 1,
            backend_id: "ferro-mesh".to_string(),
        };
        let mut rsp = build_autocfg_resp(9, BAND_5G, Some(&ext));
        append_zte_dev_iden_ext(&mut rsp, &al, "", None).unwrap();

        let (hdr, tlvs) = cmdu_parse(&rsp).unwrap();
        assert_eq!(hdr.msg_type, CMDU_AP_AUTOCFG_RESP);
        assert_eq!(&rsp[rsp.len() - 3..], &[TLV_EOM, 0x00, 0x00]);

        let vendors: Vec<_> = tlvs
            .items
            .iter()
            .filter(|t| t.ty == TLV_VENDOR_SPECIFIC)
            .collect();
        assert_eq!(vendors.len(), 2);
        assert_eq!(&vendors[0].val[..6], &[0x00, 0x19, 0xc6, 0x02, 0x00, 0x09]);
        assert_eq!(vendors[0].val.len(), 180);
        assert_eq!(&vendors[1].val[..3], &ZMESH_EXT_OUI);
        // Sub-TLV 0x40 (len=165) starts with ZWRT<AL_MAC> and ends with Sub-TLV 0x41 (03 02 01)
        assert_eq!(vendors[0].val[6], 0x40);
        assert_eq!(u16::from_be_bytes([vendors[0].val[7], vendors[0].val[8]]), 165);
        assert!(vendors[0].val[9..25].starts_with(b"ZWRT025A4D112233"));
        assert_eq!(&vendors[0].val[174..180], &[0x41, 0x00, 0x03, 0x03, 0x02, 0x01]);
    }
}
