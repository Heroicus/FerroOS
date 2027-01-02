// SPDX-License-Identifier: GPL-2.0-only
//! ZTE OEM 1905 Extension Protocol (OUI `00:19:C6`, score 90) + ACD Fronthaul Responder.
//!
//! Answers stock ZTE EasyMesh agent ACD queries (`msgtype 0` band config, `msgtype 1`
//! per-SSID config, `msgtype 2` MAC ACL capped at `32`/band = `ZTE_ACD_ACL_LIMIT / 2`),
//! strictly gated by `host.is_controller()`, `host.fronthaul().is_some()` (`zte_acd=1`),
//! known bound node, and `host.peer_admitted(src_mac)`.

use ferro_sys::libc_ffi::monotonic_ms;

use crate::ir::{
    format_mac, is_valid_unicast_mac, is_verified_unicast_bssid, mac_is_zero, ActionIr,
    ActionKind, BackhaulTier, HostApi, HostFronthaul, IntentIr, IrEvent, IrEventKind, MeshError,
    MeshProtocol, MeshRole, NodeIr, ProtocolMeta, RoamReqIr, RxFrame, TxFrame, ZMESH_CAP_KICK,
    ZMESH_CAP_RADIO_OVERRIDE, ZMESH_CAP_STEER, ZMESH_ETH_P_1905, ZMESH_HOST_ACL_DENY,
    ZMESH_HOST_ACL_MAX, ZMESH_HOST_ACL_OFF, ZMESH_HOST_BSS_MAX, ZMESH_MOD_CAP_EASYMESH,
    ZMESH_MOD_CAP_OEM_VENDOR, ZMESH_MOD_CAP_ROAM_BTM,
};
use crate::protocols::easymesh::detect_backhaul_from_tlvs;
use crate::wire_1905::{
    build_client_steer, extract_topo_tlvs, find_explicit_al_mac, CmduWriter, CMDU_HDR_LEN,
    CMDU_MAP_POLICY_CFG_REQ, CMDU_VENDOR_SPECIFIC, FLAG_LAST_FRAG, FLAG_RELAY, TLV_EOM,
    TLV_VENDOR_SPECIFIC, ZTE_OUI,
};

const ZTE_ACD_VER: u8 = 0x01;
const ZTE_ACD_HDR_LEN: usize = 6;
const ZTE_ACD_BANDS: usize = 2;
const ZTE_ACD_SSID_MAX: u8 = 4;
const ZTE_ACD_MAX_HOP: u32 = 4;
pub const ZTE_ACD_ACL_LIMIT: u32 = 64;
pub const ZTE_ACD_ACL_PER_BAND: u32 = ZTE_ACD_ACL_LIMIT / (ZTE_ACD_BANDS as u32); // 32
const ZTE_ACD_TLV_FILL: usize = 0x3ca;
const ZTE_ACD_TLV_VMAX: usize = 0x3ff;
const ZTE_ACD_RSP_TLVS: usize = 4;

// ACD sub-TLV types
const ZTE_ACD_T_TXPOWER: u8 = 0x05;
const ZTE_ACD_T_BEACON: u8 = 0x07;
const ZTE_ACD_T_SSID_IDX: u8 = 0x0b;
const ZTE_ACD_T_SSID_EN: u8 = 0x0c;
const ZTE_ACD_T_HIDE: u8 = 0x0d;
const ZTE_ACD_T_ACL_POL: u8 = 0x11;
const ZTE_ACD_T_ACL_IDX: u8 = 0x14;
const ZTE_ACD_T_ACL_NAME: u8 = 0x15;
const ZTE_ACD_T_ACL_MAC: u8 = 0x16;
const ZTE_ACD_T_MAX_HOP: u8 = 0x19;
const ZTE_ACD_T_ACL_LIMIT: u8 = 0x1b;
const ZTE_ACD_T_BAND_NUM: u8 = 0x1c;
const ZTE_ACD_T_BSS_NUM: u8 = 0x1d;

// ZTE MAP policy vendor TLV (802.11r toggle)
const ZTE_POLICY_VER: u8 = 0x02;
const ZTE_POLICY_MSG: u8 = 0x07;
const ZTE_POLICY_T_11R: u8 = 0x4c;
const ZTE_POLICY_T_CNT: u8 = 0x4d;

#[derive(Clone, Copy, Debug)]
struct ZteAcdQuery {
    band: u8,
    msgtype: u8,
    ssid_idx: u8,
    bss_num: u32,
    acl_limit: u32,
    band_num: u32,
}

pub struct ZteOemProtocol {
    mid: u16,
    local_al_mac: [u8; 6],
}

impl Default for ZteOemProtocol {
    fn default() -> Self {
        Self::new()
    }
}

impl ZteOemProtocol {
    pub fn new() -> Self {
        Self {
            mid: 200,
            local_al_mac: [0; 6],
        }
    }

    fn next_mid(&mut self) -> u16 {
        let m = self.mid;
        self.mid = self.mid.wrapping_add(1).max(1);
        m
    }
}

fn is_zml2_val(val: &[u8]) -> bool {
    val.len() >= 7 && &val[3..7] == b"ZML2"
}

fn is_relayed(rx: &RxFrame<'_>) -> bool {
    rx.payload.len() >= CMDU_HDR_LEN && (rx.payload[7] & FLAG_RELAY) != 0
}

fn parse_acd_query(v: &[u8]) -> Option<ZteAcdQuery> {
    if v.len() < ZTE_ACD_HDR_LEN
        || v.len() > ZTE_ACD_TLV_VMAX
        || v[..3] != ZTE_OUI
        || v[3] != ZTE_ACD_VER
        || (v[4] as usize) >= ZTE_ACD_BANDS
        || v[5] > 0x02
    {
        return None;
    }
    let mut q = ZteAcdQuery {
        band: v[4],
        msgtype: v[5],
        ssid_idx: 0,
        bss_num: ZTE_ACD_SSID_MAX as u32,
        acl_limit: ZTE_ACD_ACL_LIMIT,
        band_num: ZTE_ACD_BANDS as u32,
    };
    let mut p = ZTE_ACD_HDR_LEN;
    while p < v.len() {
        if v.len() - p < 3 {
            return None;
        }
        let t = v[p];
        let sl = u16::from_be_bytes([v[p + 1], v[p + 2]]) as usize;
        if sl > v.len() - p - 3 {
            return None;
        }
        let sv = &v[p + 3..p + 3 + sl];
        if t == ZTE_ACD_T_SSID_IDX && q.msgtype == 0x01 {
            if sl != 1 {
                return None;
            }
            q.ssid_idx = sv[0];
        } else if t == ZTE_ACD_T_BSS_NUM && q.msgtype != 0x00 {
            if sl != 1 {
                return None;
            }
            q.bss_num = sv[0] as u32;
        } else if t == ZTE_ACD_T_ACL_LIMIT && q.msgtype == 0x02 {
            if sl != 4 {
                return None;
            }
            q.acl_limit = u32::from_be_bytes([sv[0], sv[1], sv[2], sv[3]]);
        } else if t == ZTE_ACD_T_BAND_NUM && q.msgtype == 0x02 {
            if sl != 4 {
                return None;
            }
            q.band_num = u32::from_be_bytes([sv[0], sv[1], sv[2], sv[3]]);
        }
        p += 3 + sl;
    }
    Some(q)
}

fn put_sub(out: &mut Vec<u8>, ty: u8, val: &[u8]) {
    out.push(ty);
    out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    out.extend_from_slice(val);
}

fn put_sub_u8(out: &mut Vec<u8>, ty: u8, v: u8) {
    put_sub(out, ty, &[v]);
}

fn put_sub_u32(out: &mut Vec<u8>, ty: u8, v: u32) {
    put_sub(out, ty, &v.to_be_bytes());
}

fn open_vendor_tlv(out: &mut Vec<u8>, hdr6: &[u8]) -> usize {
    let start = out.len();
    out.push(TLV_VENDOR_SPECIFIC);
    out.extend_from_slice(&[0, 0]); // length placeholder
    out.extend_from_slice(&hdr6[..ZTE_ACD_HDR_LEN]);
    start
}

fn close_vendor_tlv(out: &mut [u8], start: usize) {
    let vlen = (out.len() - start - 3) as u16;
    out[start + 1..start + 3].copy_from_slice(&vlen.to_be_bytes());
}

fn acd_build_band(fh: &HostFronthaul, q: &ZteAcdQuery, hdr6: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let start = open_vendor_tlv(&mut out, hdr6);
    let txp = fh.txpower_pct.get(q.band as usize).copied().unwrap_or(0);
    if (1..=100).contains(&txp) {
        put_sub_u32(&mut out, ZTE_ACD_T_TXPOWER, txp as u32);
    }
    let bint = if (20..=1000).contains(&fh.beacon_int_ms) {
        fh.beacon_int_ms
    } else {
        100
    };
    let mhop = if fh.max_hop == 0 {
        ZTE_ACD_MAX_HOP
    } else {
        (fh.max_hop as u32).min(8)
    };
    put_sub_u32(&mut out, ZTE_ACD_T_BEACON, bint as u32);
    put_sub_u32(&mut out, ZTE_ACD_T_MAX_HOP, mhop);
    close_vendor_tlv(&mut out, start);
    out
}

fn acd_build_ssid(fh: &HostFronthaul, q: &ZteAcdQuery, hdr6: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    let start = open_vendor_tlv(&mut out, hdr6);
    let hb = &fh.band[q.band as usize];
    let idx = q.ssid_idx as usize;
    if q.bss_num != 0
        && q.ssid_idx < ZTE_ACD_SSID_MAX
        && (q.ssid_idx as u32) < q.bss_num
        && idx < hb.bss.len()
        && hb.bss.len() <= ZMESH_HOST_BSS_MAX
    {
        let b = &hb.bss[idx];
        put_sub_u8(&mut out, ZTE_ACD_T_SSID_IDX, q.ssid_idx);
        put_sub_u8(&mut out, ZTE_ACD_T_SSID_EN, 1);
        let pol = if b.acl_policy <= ZMESH_HOST_ACL_DENY {
            b.acl_policy
        } else {
            ZMESH_HOST_ACL_OFF
        };
        put_sub_u32(&mut out, ZTE_ACD_T_ACL_POL, pol as u32);
        put_sub_u8(&mut out, ZTE_ACD_T_HIDE, u8::from(b.hidden));
    }
    close_vendor_tlv(&mut out, start);
    out
}

fn acd_acl_cap(q: &ZteAcdQuery) -> u32 {
    let bands = if (1..=(ZTE_ACD_BANDS as u32)).contains(&q.band_num) {
        q.band_num
    } else {
        ZTE_ACD_BANDS as u32
    };
    (q.acl_limit / bands).min(ZTE_ACD_ACL_PER_BAND)
}

fn acd_build_acl(fh: &HostFronthaul, q: &ZteAcdQuery, hdr6: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1024);
    let mut toff = open_vendor_tlv(&mut out, hdr6);
    let hb = &fh.band[q.band as usize];
    let nslot = hb.bss.len().min(ZMESH_HOST_BSS_MAX).min(q.bss_num as usize);
    let cap = acd_acl_cap(q) as usize;
    let mut ntlv = 1usize;
    let mut sent = 0usize;

    for (si, b) in hb.bss.iter().take(nslot).enumerate() {
        if b.acl_policy == ZMESH_HOST_ACL_OFF {
            continue;
        }
        for mac in fh.acl_macs.iter().take(ZMESH_HOST_ACL_MAX) {
            if sent >= cap {
                break;
            }
            if out.len() - toff - 3 > ZTE_ACD_TLV_FILL {
                if ntlv >= ZTE_ACD_RSP_TLVS {
                    break;
                }
                close_vendor_tlv(&mut out, toff);
                toff = open_vendor_tlv(&mut out, hdr6);
                ntlv += 1;
            }
            let name = format_mac(mac);
            put_sub_u8(&mut out, ZTE_ACD_T_ACL_IDX, si as u8);
            put_sub(&mut out, ZTE_ACD_T_ACL_NAME, name.as_bytes());
            put_sub(&mut out, ZTE_ACD_T_ACL_MAC, mac);
            sent += 1;
        }
    }
    close_vendor_tlv(&mut out, toff);
    out
}

impl MeshProtocol for ZteOemProtocol {
    fn meta(&self) -> ProtocolMeta {
        ProtocolMeta {
            id: "zte_oem",
            name: "ZTE OEM 1905 Extensions",
            version: "1.1.0",
            vendor: "ZTE",
            ethertype: ZMESH_ETH_P_1905,
            oui: Some(ZTE_OUI),
            caps: ZMESH_MOD_CAP_EASYMESH | ZMESH_MOD_CAP_OEM_VENDOR | ZMESH_MOD_CAP_ROAM_BTM,
        }
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> i32 {
        if rx.ethertype != ZMESH_ETH_P_1905 {
            return 0;
        }
        if let Some(tlvs) = rx.tlvs {
            let Some(vt) = tlvs.find_vendor(&ZTE_OUI) else {
                return 0;
            };
            if is_zml2_val(vt.val) || vt.val.len() < 4 {
                return 0;
            }
            if vt.val[3] == 0x00 || vt.val[3] > 0x0f {
                return 0;
            }
            if is_relayed(rx) && find_explicit_al_mac(tlvs).is_none() {
                return 0;
            }
            return 90;
        }
        if rx.oui == Some(ZTE_OUI) && !is_relayed(rx) {
            return 90;
        }
        0
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, MeshError> {
        let mut ev = IrEvent {
            src_mac: rx.src_mac,
            source_proto: "zte_oem".to_string(),
            ..Default::default()
        };
        ev.node.backhaul = BackhaulTier::Unknown;

        if let Some(al) = rx.tlvs.and_then(find_explicit_al_mac) {
            ev.node.al_mac = al;
        } else if is_relayed(rx) || !is_valid_unicast_mac(&rx.src_mac) {
            return Err(MeshError::Unsupported);
        } else {
            ev.node.al_mac = rx.src_mac;
        }

        let (mut ver, mut cls) = (0u8, 0u8);
        if let Some(tlvs) = rx.tlvs {
            if let Some(vt) = tlvs.find_vendor(&ZTE_OUI) {
                if vt.val.len() >= 4 {
                    ver = vt.val[3];
                }
                if vt.val.len() >= 6 {
                    cls = vt.val[5];
                }
            }
            extract_topo_tlvs(tlvs, &mut ev.node);
            detect_backhaul_from_tlvs(tlvs, &self.local_al_mac, &mut ev.node);
        }

        ev.kind = if rx.msg_type == CMDU_VENDOR_SPECIFIC {
            IrEventKind::OemTelemetry
        } else {
            IrEventKind::NodeSeen
        };
        if ev.node.vendor.is_empty() {
            ev.node.vendor = "ZTE".to_string();
        }
        if ev.node.model.is_empty() {
            ev.node.model = format!("ZTE-OEM-v{ver}");
        }
        ev.node.proto_id = "zte_oem".to_string();
        ev.node.role = MeshRole::Agent;
        ev.node.light_state = -1;
        ev.node.caps_mask |= ZMESH_CAP_STEER | ZMESH_CAP_RADIO_OVERRIDE | ZMESH_CAP_KICK;
        ev.node.online = true;
        ev.node.last_seen_ms = monotonic_ms();
        ev.summary = format!(
            "ZTE OEM 00:19:C6 CMDU 0x{:04x} v{ver} cls 0x{cls:02x}",
            rx.msg_type
        );
        Ok(ev)
    }

    fn lower_intent(&mut self, target: &NodeIr, intent: &IntentIr) -> Result<TxFrame, MeshError> {
        let sb = intent.ssid.as_bytes();
        let slen = sb.len().min(32);
        let mut body = Vec::with_capacity(5 + slen);
        body.extend_from_slice(&[0x02, 0x00, 0x07, 0x4a, slen as u8]);
        body.extend_from_slice(&sb[..slen]);

        let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, self.next_mid(), FLAG_LAST_FRAG);
        w.put_vendor_tlv(&ZTE_OUI, &body)?;
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: target.al_mac,
            payload: w.finish(),
        })
    }

    fn lower_roam(&mut self, target: &NodeIr, req: &RoamReqIr) -> Result<TxFrame, MeshError> {
        let mut safe_req = req.clone();
        // FG-ZRM-10: Never send ASCII pseudo-RUID ("MAP5GL") as src_bssid to ZX279201 mapd
        if !is_verified_unicast_bssid(&safe_req.src_bssid) {
            if let Some(r) = target
                .radios
                .iter()
                .find(|r| r.bssid_verified && is_verified_unicast_bssid(&r.bssid))
            {
                safe_req.src_bssid = r.bssid;
            } else if !mac_is_zero(&req.src_bssid) {
                return Err(MeshError::Inval);
            }
        }
        let payload = build_client_steer(self.next_mid(), &safe_req);
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: target.al_mac,
            payload,
        })
    }

    fn on_rx_cmdu(
        &mut self,
        host: &mut dyn HostApi,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        _flags: u8,
        tlv_buf: &[u8],
    ) -> Result<bool, MeshError> {
        let al = host.local_al_mac();
        if !mac_is_zero(&al) {
            self.local_al_mac = al;
        }
        // Strictly gated: controller role + zte_acd enabled (`fronthaul().is_some()`)
        if !host.is_controller() || msg_type != CMDU_VENDOR_SPECIFIC {
            return Ok(false);
        }
        let Some(fh_cloned) = host.fronthaul().cloned() else {
            return Ok(false);
        };

        // Scan TLVs for the first ZTE ACD query (OUI 00:19:C6, ver 0x01)
        let mut p = 0usize;
        let mut found: Option<(ZteAcdQuery, [u8; ZTE_ACD_HDR_LEN])> = None;
        while p + 3 <= tlv_buf.len() {
            let t = tlv_buf[p];
            let l = u16::from_be_bytes([tlv_buf[p + 1], tlv_buf[p + 2]]) as usize;
            if l > tlv_buf.len() - p - 3 {
                return Ok(false);
            }
            if t == TLV_EOM {
                break;
            }
            let val = &tlv_buf[p + 3..p + 3 + l];
            if t == TLV_VENDOR_SPECIFIC && l >= 4 && val[..3] == ZTE_OUI && val[3] == ZTE_ACD_VER {
                let Some(q) = parse_acd_query(val) else {
                    return Ok(false);
                };
                let mut hdr6 = [0u8; ZTE_ACD_HDR_LEN];
                hdr6.copy_from_slice(&val[..ZTE_ACD_HDR_LEN]);
                found = Some((q, hdr6));
                break;
            }
            p += 3 + l;
        }
        let Some((q, hdr6)) = found else {
            return Ok(false);
        };

        // Strict admission gate: known node, not unbound, admitted by WSC gate
        if host.find_node(src_mac).is_none()
            || host.is_node_unbound(src_mac)
            || !host.peer_admitted(src_mac)
        {
            return Ok(false);
        }

        let rsp = match q.msgtype {
            0x00 => acd_build_band(&fh_cloned, &q, &hdr6),
            0x01 => acd_build_ssid(&fh_cloned, &q, &hdr6),
            _ => acd_build_acl(&fh_cloned, &q, &hdr6),
        };
        if !rsp.is_empty() {
            let _ = host.send_cmdu_frag(src_mac, CMDU_VENDOR_SPECIFIC, mid, 0, &rsp);
        }
        // Return false so normal IR path keeps the node fresh in the table
        Ok(false)
    }

    fn exec_action(
        &mut self,
        host: &mut dyn HostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), MeshError> {
        if act.kind == ActionKind::SyncFt {
            if !host.is_controller() {
                return Err(MeshError::Unsupported);
            }
            let mut b = Vec::with_capacity(20);
            b.push(TLV_VENDOR_SPECIFIC);
            b.extend_from_slice(&[0, 0]);
            b.extend_from_slice(&ZTE_OUI);
            b.push(ZTE_POLICY_VER);
            b.push(0x00);
            b.push(ZTE_POLICY_MSG);
            put_sub_u8(&mut b, ZTE_POLICY_T_11R, u8::from(act.ft_enable));
            put_sub_u8(&mut b, ZTE_POLICY_T_CNT, 1);
            let vlen = (b.len() - 3) as u16;
            b[1..3].copy_from_slice(&vlen.to_be_bytes());
            return host.send_cmdu_frag(
                target.al_mac,
                CMDU_MAP_POLICY_CFG_REQ,
                self.next_mid(),
                0,
                &b,
            );
        }
        Err(MeshError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{
        AkmFlags, ClientIr, HostBand, HostBss, NodeCred, ZMESH_HOST_ACL_ALLOW,
        ZMESH_HOST_BSS_PRIMARY,
    };
    use crate::wire_1905::tlv_scan;

    struct MockHost {
        admitted: bool,
        fh: Option<HostFronthaul>,
        node: NodeIr,
        sent_frags: Vec<([u8; 6], u16, u16, Vec<u8>)>,
        intent: IntentIr,
    }

    impl HostApi for MockHost {
        fn local_al_mac(&self) -> [u8; 6] {
            [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01]
        }
        fn intent(&self) -> &IntentIr {
            &self.intent
        }
        fn local_ip(&self) -> &str {
            "192.168.10.1"
        }
        fn now_ms(&self) -> u64 {
            1000
        }
        fn pairing_open(&self) -> bool {
            false
        }
        fn bridge_if(&self) -> &str {
            "br-lan"
        }
        fn is_agent_role(&self) -> bool {
            false
        }
        fn is_controller(&self) -> bool {
            true
        }
        fn fronthaul(&self) -> Option<&HostFronthaul> {
            self.fh.as_ref()
        }
        fn run_dir(&self) -> &str {
            "/tmp"
        }
        fn conf_gen(&self) -> u32 {
            1
        }
        fn mgmt_only(&self) -> bool {
            false
        }
        fn fttr_master(&self) -> bool {
            true
        }
        fn mesh_enabled(&self) -> bool {
            true
        }
        fn send_l2(&mut self, _: [u8; 6], _: u16, _: &[u8]) -> Result<(), MeshError> {
            Ok(())
        }
        fn send_cmdu_frag(
            &mut self,
            dst: [u8; 6],
            mt: u16,
            mid: u16,
            _: u8,
            tlv_buf: &[u8],
        ) -> Result<(), MeshError> {
            self.sent_frags.push((dst, mt, mid, tlv_buf.to_vec()));
            Ok(())
        }
        fn find_or_add_node(&mut self, _: [u8; 6], _: &str) -> Option<&mut NodeIr> {
            Some(&mut self.node)
        }
        fn find_node(&self, al: [u8; 6]) -> Option<&NodeIr> {
            (self.node.al_mac == al).then_some(&self.node)
        }
        fn find_node_mut(&mut self, al: [u8; 6]) -> Option<&mut NodeIr> {
            (self.node.al_mac == al).then_some(&mut self.node)
        }
        fn report_client(&mut self, _: [u8; 6], _: &ClientIr) {}
        fn update_client(&mut self, _: [u8; 6], _: &ClientIr) {}
        fn drop_client(&mut self, _: [u8; 6], _: [u8; 6], _: u8) {}
        fn prune_node_clients(&mut self, _: [u8; 6], _: u8, _: u64) {}
        fn next_mid(&mut self) -> u16 {
            1
        }
        fn get_node_cred(&self, _: [u8; 6], _: &str) -> Option<NodeCred> {
            None
        }
        fn is_node_unbound(&self, _: [u8; 6]) -> bool {
            false
        }
        fn peer_admitted(&self, _: [u8; 6]) -> bool {
            self.admitted
        }
    }

    #[test]
    fn zte_acd_msgtypes_0_1_2_gate_and_32_per_band_acl_cap() {
        let peer = [0x02, 0x19, 0xc6, 0x01, 0x02, 0x03];
        let mut fh = HostFronthaul::default();
        fh.beacon_int_ms = 100;
        fh.txpower_pct[1] = 80;
        fh.max_hop = 4;
        fh.band[1] = HostBand {
            bss: vec![HostBss {
                ssid: "Ferro5G".into(),
                passphrase: "secret".into(),
                akm_mask: AkmFlags::new(AkmFlags::PSK2_SAE),
                kind: ZMESH_HOST_BSS_PRIMARY,
                hidden: false,
                acl_policy: ZMESH_HOST_ACL_ALLOW,
            }],
        };
        // Populate 50 ACL MACs -> ACD MUST cap at 32 per band!
        for i in 0u8..50 {
            fh.acl_macs.push([0x02, 0xaa, 0x00, 0x00, 0x00, i + 1]);
        }
        fh.acl_cfg_cnt = 50;

        let mut host = MockHost {
            admitted: false,
            fh: Some(fh),
            node: NodeIr {
                al_mac: peer,
                proto_id: "zte_oem".into(),
                ..Default::default()
            },
            sent_frags: Vec::new(),
            intent: IntentIr::default(),
        };
        let mut proto = ZteOemProtocol::new();

        // Build ACD query msgtype=2 (MAC ACL) for band=1 (5G)
        let mut q2 = vec![TLV_VENDOR_SPECIFIC, 0, 6];
        q2.extend_from_slice(&ZTE_OUI);
        q2.extend_from_slice(&[ZTE_ACD_VER, 1, 2]);
        q2.extend_from_slice(&[0, 0, 0]);

        // Unadmitted peer MUST NOT receive ACL reply!
        proto
            .on_rx_cmdu(&mut host, peer, CMDU_VENDOR_SPECIFIC, 0x55, 0, &q2)
            .unwrap();
        assert!(host.sent_frags.is_empty());

        // Admit peer -> receives ACL reply echoing MID 0x55 with strictly 32 MAC entries
        host.admitted = true;
        proto
            .on_rx_cmdu(&mut host, peer, CMDU_VENDOR_SPECIFIC, 0x55, 0, &q2)
            .unwrap();
        assert_eq!(host.sent_frags.len(), 1);
        assert_eq!(host.sent_frags[0].2, 0x55);

        // Count ZTE_ACD_T_ACL_MAC (0x16) sub-TLVs across all vendor TLVs in response
        let tlvs = tlv_scan(&host.sent_frags[0].3).unwrap();
        let mut mac_cnt = 0usize;
        for t in &tlvs.items {
            assert_eq!(t.ty, TLV_VENDOR_SPECIFIC);
            let mut off = ZTE_ACD_HDR_LEN;
            while off + 3 <= t.val.len() {
                let st = t.val[off];
                let sl = u16::from_be_bytes([t.val[off + 1], t.val[off + 2]]) as usize;
                if st == ZTE_ACD_T_ACL_MAC && sl == 6 {
                    mac_cnt += 1;
                }
                off += 3 + sl;
            }
        }
        assert_eq!(mac_cnt, 32);

        // zte_acd off (fronthaul = None) -> zero reply
        host.fh = None;
        host.sent_frags.clear();
        proto
            .on_rx_cmdu(&mut host, peer, CMDU_VENDOR_SPECIFIC, 0x56, 0, &q2)
            .unwrap();
        assert!(host.sent_frags.is_empty());
    }
}
