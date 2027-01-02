// SPDX-License-Identifier: GPL-2.0-only
//! WFA EasyMesh R1–R3+ / IEEE 1905.1a baseline protocol module (score 60).

use ferro_sys::libc_ffi::monotonic_ms;

use crate::ir::{
    is_valid_unicast_mac, mac_is_zero, ActionIr, BackhaulTier, HostApi, IntentIr, IrEvent,
    IrEventKind, MeshError, MeshProtocol, MeshRole, NodeIr, ProtocolMeta, RoamReqIr, RxFrame,
    TxFrame, ZMESH_CAP_KICK, ZMESH_CAP_RADIO_OVERRIDE, ZMESH_CAP_STEER, ZMESH_ETH_P_1905,
    ZMESH_MOD_CAP_EASYMESH, ZMESH_MOD_CAP_ROAM_BTM,
};
use crate::wire_1905::{
    build_autocfg_renew, build_client_steer, extract_topo_tlvs, find_explicit_al_mac,
    wsc_find_attr, TlvIndex, BAND_24G, BAND_5G, CMDU_1905_ACK, CMDU_AP_AUTOCFG_RENEW,
    CMDU_AP_AUTOCFG_RESP, CMDU_AP_AUTOCFG_SEARCH, CMDU_AP_AUTOCFG_WSC, CMDU_AP_CAP_QUERY,
    CMDU_AP_METRICS_QUERY, CMDU_ASSOC_STA_METRICS_Q, CMDU_BACKHAUL_STEER_REQ,
    CMDU_BEACON_METRICS_Q, CMDU_CHAN_PREF_QUERY, CMDU_CHAN_SEL_REQ, CMDU_CLIENT_ASSOC_CTRL_REQ,
    CMDU_CLIENT_CAP_QUERY, CMDU_CLIENT_STEER_BTM, CMDU_CLIENT_STEER_COMPLETED,
    CMDU_CLIENT_STEER_REQ, CMDU_HDR_LEN, CMDU_LINK_METRIC_QUERY, CMDU_MAP_POLICY_CFG_REQ,
    CMDU_TOPO_QUERY, CMDU_TOPO_RESPONSE, CMDU_UNASSOC_STA_METRICS_Q, CMDU_VENDOR_SPECIFIC,
    FLAG_RELAY, MAP_SVC_AGENT, MAP_SVC_CONTROLLER, MCAST_1905_MAC, TLV_DEVICE_INFO,
    TLV_MULTIAP_PROFILE, TLV_RX_LINK_METRIC, TLV_SUPPORTED_SERVICE, TLV_TX_LINK_METRIC, TLV_WSC,
    WSC_ATTR_MAC_ADDR, WSC_ATTR_MANUFACTURER, WSC_ATTR_MODEL_NAME, WSC_ATTR_MSG_TYPE,
    WSC_ATTR_SERIAL_NUMBER, WscMsgType,
};

pub struct EasyMeshProtocol {
    mid: u16,
    local_al_mac: [u8; 6],
}

impl Default for EasyMeshProtocol {
    fn default() -> Self {
        Self::new()
    }
}

impl EasyMeshProtocol {
    pub fn new() -> Self {
        Self {
            mid: 1,
            local_al_mac: [0; 6],
        }
    }

    fn next_mid(&mut self) -> u16 {
        let m = self.mid;
        self.mid = self.mid.wrapping_add(1).max(1);
        m
    }
}

fn is_relayed(rx: &RxFrame<'_>) -> bool {
    rx.payload.len() >= CMDU_HDR_LEN && (rx.payload[7] & FLAG_RELAY) != 0
}

fn is_non_discovery_cmdu(msg_type: u16) -> bool {
    matches!(
        msg_type,
        CMDU_TOPO_QUERY
            | CMDU_VENDOR_SPECIFIC
            | CMDU_LINK_METRIC_QUERY
            | CMDU_1905_ACK
            | CMDU_AP_CAP_QUERY
            | CMDU_MAP_POLICY_CFG_REQ
            | CMDU_CHAN_PREF_QUERY
            | CMDU_CHAN_SEL_REQ
            | CMDU_CLIENT_CAP_QUERY
            | CMDU_AP_METRICS_QUERY
            | CMDU_ASSOC_STA_METRICS_Q
            | CMDU_UNASSOC_STA_METRICS_Q
            | CMDU_BEACON_METRICS_Q
            | CMDU_CLIENT_STEER_REQ
            | CMDU_CLIENT_ASSOC_CTRL_REQ
            | CMDU_CLIENT_STEER_COMPLETED
            | CMDU_BACKHAUL_STEER_REQ
    )
}

fn clean_ascii(src: &[u8], max_len: usize) -> String {
    let mut s = String::new();
    for &b in src {
        if b == 0 || s.len() >= max_len {
            break;
        }
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        }
    }
    s
}

fn parse_wsc_m1_identity(
    tlvs: &TlvIndex<'_>,
    node_opt: Option<&mut NodeIr>,
) -> (Option<[u8; 6]>, bool) {
    let Some(wsc) = tlvs.find(TLV_WSC) else {
        return (None, false);
    };
    if wsc.val.len() < 8 {
        return (None, false);
    }
    let mt = wsc_find_attr(wsc.val, WSC_ATTR_MSG_TYPE)
        .filter(|b| b.len() == 1)
        .map(|b| b[0])
        .unwrap_or(0);
    if mt == WscMsgType::M2 as u8 {
        return (None, true);
    }
    if mt != WscMsgType::M1 as u8 {
        return (None, false);
    }
    let mac = wsc_find_attr(wsc.val, WSC_ATTR_MAC_ADDR)
        .filter(|b| b.len() == 6)
        .and_then(|b| {
            let mut m = [0u8; 6];
            m.copy_from_slice(b);
            is_valid_unicast_mac(&m).then_some(m)
        });
    if let Some(nd) = node_opt {
        if nd.vendor.is_empty() {
            if let Some(a) = wsc_find_attr(wsc.val, WSC_ATTR_MANUFACTURER) {
                nd.vendor = clean_ascii(a, 31);
            }
        }
        if nd.model.is_empty() {
            if let Some(a) = wsc_find_attr(wsc.val, WSC_ATTR_MODEL_NAME) {
                nd.model = clean_ascii(a, 47);
            }
        }
        if nd.serial_number.is_empty() {
            if let Some(a) = wsc_find_attr(wsc.val, WSC_ATTR_SERIAL_NUMBER) {
                nd.serial_number = clean_ascii(a, 31);
            }
        }
    }
    (mac, false)
}

pub(crate) fn detect_backhaul_from_tlvs(
    tlvs: &TlvIndex<'_>,
    local_al: &[u8; 6],
    node: &mut NodeIr,
) {
    let has_local = !mac_is_zero(local_al);
    let (mut saw_local_wifi, mut saw_local_eth) = (false, false);
    let (mut saw_any_wifi, mut saw_any_eth) = (false, false);

    for t in &tlvs.items {
        if t.ty == TLV_DEVICE_INFO && t.val.len() >= 7 {
            let nif = t.val[6] as usize;
            let mut pos = 7usize;
            for _ in 0..nif {
                if pos + 9 > t.val.len() {
                    break;
                }
                let mtype = u16::from_be_bytes([t.val[pos + 6], t.val[pos + 7]]);
                let mlen = t.val[pos + 8] as usize;
                pos += 9;
                if pos + mlen > t.val.len() {
                    break;
                }
                if (0x0100..=0x010f).contains(&mtype) && mlen >= 10 {
                    let role = (t.val[pos + 6] >> 4) & 0x0f;
                    let mut bss = [0u8; 6];
                    bss.copy_from_slice(&t.val[pos..pos + 6]);
                    if role == 0x04 && !mac_is_zero(&bss) {
                        node.backhaul = BackhaulTier::Wifi4Addr;
                        return;
                    }
                }
                pos += mlen;
            }
        } else if (t.ty == TLV_TX_LINK_METRIC || t.ty == TLV_RX_LINK_METRIC) && t.val.len() >= 12 {
            let stride = if t.ty == TLV_TX_LINK_METRIC { 29 } else { 23 };
            let to_local = has_local && &t.val[6..12] == local_al;
            let mut pos = 12usize;
            while pos + stride <= t.val.len() {
                let itype = u16::from_be_bytes([t.val[pos + 12], t.val[pos + 13]]);
                let is_wifi = (0x0100..=0x010f).contains(&itype);
                let is_eth = itype <= 0x0001;
                if is_wifi {
                    saw_any_wifi = true;
                    if to_local {
                        saw_local_wifi = true;
                    }
                } else if is_eth {
                    saw_any_eth = true;
                    if to_local {
                        saw_local_eth = true;
                    }
                }
                if t.ty == TLV_TX_LINK_METRIC && (to_local || !has_local) && node.link_tx_mbps == 0
                {
                    let phy = u16::from_be_bytes([t.val[pos + 27], t.val[pos + 28]]);
                    let cap = u16::from_be_bytes([t.val[pos + 23], t.val[pos + 24]]);
                    if phy > 0 && phy != 0xffff {
                        node.link_tx_mbps = phy;
                    } else if cap > 0 && cap != 0xffff {
                        node.link_tx_mbps = cap;
                    }
                }
                pos += stride;
            }
        }
    }

    if (saw_local_wifi && !saw_local_eth) || (!saw_local_eth && saw_any_wifi && !saw_any_eth) {
        node.backhaul = BackhaulTier::Wifi4Addr;
    } else if (saw_local_eth && !saw_local_wifi) || (!saw_local_wifi && saw_any_eth && !saw_any_wifi)
    {
        node.backhaul = BackhaulTier::Wired;
    }
}

impl MeshProtocol for EasyMeshProtocol {
    fn meta(&self) -> ProtocolMeta {
        ProtocolMeta {
            id: "easymesh",
            name: "WFA EasyMesh R1-R3+ (IEEE 1905.1a)",
            version: "1.0.0",
            vendor: "WFA",
            ethertype: ZMESH_ETH_P_1905,
            oui: None,
            caps: ZMESH_MOD_CAP_EASYMESH | ZMESH_MOD_CAP_ROAM_BTM,
        }
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> i32 {
        if rx.ethertype != ZMESH_ETH_P_1905 || is_non_discovery_cmdu(rx.msg_type) {
            return 0;
        }
        let explicit = rx.tlvs.and_then(find_explicit_al_mac);
        let (wsc_mac, is_m2) = if rx.msg_type == CMDU_AP_AUTOCFG_WSC {
            rx.tlvs
                .map(|t| parse_wsc_m1_identity(t, None))
                .unwrap_or((None, false))
        } else {
            (None, false)
        };
        let has_id = explicit.is_some() || wsc_mac.is_some();
        if is_relayed(rx) && !has_id {
            return 0;
        }
        if rx.msg_type == CMDU_AP_AUTOCFG_WSC && !has_id && is_m2 {
            return 0;
        }
        60
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, MeshError> {
        if is_non_discovery_cmdu(rx.msg_type) {
            return Err(MeshError::Unsupported);
        }
        let mut ev = IrEvent {
            src_mac: rx.src_mac,
            source_proto: "easymesh".to_string(),
            ..Default::default()
        };
        ev.node.backhaul = BackhaulTier::Unknown;

        let mut is_m2 = false;
        let explicit = if let Some(tlvs) = rx.tlvs {
            if let Some(al) = find_explicit_al_mac(tlvs) {
                Some(al)
            } else if rx.msg_type == CMDU_AP_AUTOCFG_WSC {
                let (m, m2) = parse_wsc_m1_identity(tlvs, Some(&mut ev.node));
                is_m2 = m2;
                m
            } else {
                None
            }
        } else {
            None
        };

        if let Some(al) = explicit {
            ev.node.al_mac = al;
        } else if is_relayed(rx) || is_m2 || !is_valid_unicast_mac(&rx.src_mac) {
            return Err(MeshError::Unsupported);
        } else {
            ev.node.al_mac = rx.src_mac;
        }

        let mut map_ver = 1u8;
        if let Some(tlvs) = rx.tlvs {
            if let Some(svc) = tlvs.find(TLV_SUPPORTED_SERVICE) {
                if svc.val.len() >= 2 && svc.val[0] >= 1 {
                    let nsvc = svc.val[0] as usize;
                    let mut has_ctrl = false;
                    let mut has_agent = false;
                    for k in 0..nsvc {
                        if let Some(&b) = svc.val.get(1 + k) {
                            if b == MAP_SVC_CONTROLLER {
                                has_ctrl = true;
                            } else if b == MAP_SVC_AGENT {
                                has_agent = true;
                            }
                        }
                    }
                    ev.node.role = if has_ctrl && !has_agent {
                        MeshRole::Controller
                    } else {
                        MeshRole::Agent
                    };
                }
            }
            if let Some(prof) = tlvs.find(TLV_MULTIAP_PROFILE) {
                if let Some(&v) = prof.val.first() {
                    map_ver = v;
                }
            }
            extract_topo_tlvs(tlvs, &mut ev.node);
            detect_backhaul_from_tlvs(tlvs, &self.local_al_mac, &mut ev.node);
        }

        ev.node.caps_mask |= ZMESH_CAP_STEER | ZMESH_CAP_RADIO_OVERRIDE | ZMESH_CAP_KICK;
        ev.node.light_state = -1;
        ev.kind = match rx.msg_type {
            CMDU_TOPO_RESPONSE => IrEventKind::TopoUpdate,
            CMDU_AP_AUTOCFG_SEARCH
            | CMDU_AP_AUTOCFG_RESP
            | CMDU_AP_AUTOCFG_WSC
            | CMDU_AP_AUTOCFG_RENEW => IrEventKind::ApAutocfg,
            CMDU_CLIENT_STEER_BTM => IrEventKind::StaRoam,
            _ => IrEventKind::NodeSeen,
        };
        if ev.node.vendor.is_empty() {
            ev.node.vendor = "WFA EasyMesh".to_string();
        }
        if ev.node.model.is_empty() {
            ev.node.model = format!("EasyMesh-R{map_ver}");
        }
        ev.node.proto_id = "easymesh".to_string();
        ev.node.online = true;
        ev.node.last_seen_ms = monotonic_ms();
        ev.summary = format!("1905.1 CMDU 0x{:04x} (R{map_ver})", rx.msg_type);
        Ok(ev)
    }

    fn lower_intent(&mut self, _target: &NodeIr, intent: &IntentIr) -> Result<TxFrame, MeshError> {
        let band = if intent.channel_5g > 0 {
            BAND_5G
        } else {
            BAND_24G
        };
        let payload = build_autocfg_renew(self.next_mid(), &self.local_al_mac, band);
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: MCAST_1905_MAC,
            payload,
        })
    }

    fn lower_roam(&mut self, target: &NodeIr, req: &RoamReqIr) -> Result<TxFrame, MeshError> {
        let payload = build_client_steer(self.next_mid(), req);
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: target.al_mac,
            payload,
        })
    }

    fn on_rx_cmdu(
        &mut self,
        host: &mut dyn HostApi,
        _src_mac: [u8; 6],
        _msg_type: u16,
        _mid: u16,
        _flags: u8,
        _tlv_buf: &[u8],
    ) -> Result<bool, MeshError> {
        let al = host.local_al_mac();
        if !mac_is_zero(&al) {
            self.local_al_mac = al;
        }
        Ok(false)
    }

    fn exec_action(
        &mut self,
        host: &mut dyn HostApi,
        _target: &mut NodeIr,
        _act: &ActionIr,
    ) -> Result<(), MeshError> {
        let al = host.local_al_mac();
        if !mac_is_zero(&al) {
            self.local_al_mac = al;
        }
        Err(MeshError::Unsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_1905::{
        cmdu_parse, CmduWriter, CMDU_CLIENT_STEER_REQ, CMDU_HDR_LEN, FLAG_LAST_FRAG, TLV_AL_MAC,
    };

    #[test]
    fn easymesh_scores_60_decodes_r2_topo_and_lowers_renew_and_steer() {
        let mut proto = EasyMeshProtocol::new();
        proto.local_al_mac = [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01];
        let peer_al = [0x02, 0x5a, 0x4d, 0x11, 0x22, 0x33];

        let mut w = CmduWriter::new(CMDU_TOPO_RESPONSE, 42, FLAG_LAST_FRAG);
        w.put_tlv(TLV_AL_MAC, &peer_al).unwrap();
        w.put_tlv(TLV_SUPPORTED_SERVICE, &[1, MAP_SVC_AGENT]).unwrap();
        w.put_tlv(TLV_MULTIAP_PROFILE, &[2]).unwrap();
        let raw = w.finish();
        let (hdr, tlvs) = cmdu_parse(&raw).unwrap();

        let rx = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: peer_al,
            dst_mac: proto.local_al_mac,
            oui: None,
            msg_type: hdr.msg_type,
            payload: &raw[CMDU_HDR_LEN..],
            tlvs: Some(&tlvs),
        };
        assert_eq!(proto.match_frame(&rx), 60);

        let ev = proto.decode_to_ir(&rx).unwrap();
        assert_eq!(ev.kind, IrEventKind::TopoUpdate);
        assert_eq!(ev.node.al_mac, peer_al);
        assert_eq!(ev.node.role, MeshRole::Agent);
        assert_eq!(ev.node.model, "EasyMesh-R2");

        let intent = IntentIr {
            ssid: "FerroEM".into(),
            channel_5g: 36,
            ..Default::default()
        };
        let tx = proto.lower_intent(&ev.node, &intent).unwrap();
        assert_eq!(tx.ethertype, ZMESH_ETH_P_1905);
        assert_eq!(tx.dst_mac, MCAST_1905_MAC);
        let (rhdr, _) = cmdu_parse(&tx.payload).unwrap();
        assert_eq!(rhdr.msg_type, CMDU_AP_AUTOCFG_RENEW);

        let roam_tx = proto
            .lower_roam(
                &ev.node,
                &RoamReqIr {
                    sta_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
                    src_bssid: [0x02, 0x5a, 0x4d, 0x11, 0x22, 0x33],
                    dst_bssid: [0x02, 0x5a, 0x4d, 0x44, 0x55, 0x66],
                    dst_channel: 36,
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(roam_tx.dst_mac, peer_al);
        assert_eq!(
            cmdu_parse(&roam_tx.payload).unwrap().0.msg_type,
            CMDU_CLIENT_STEER_REQ
        );
    }
}
