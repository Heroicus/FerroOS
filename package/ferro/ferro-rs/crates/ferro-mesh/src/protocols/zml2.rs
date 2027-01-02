// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh Native L2 Protocol (`ZML2`, score 95).
//! Wire format: IEEE 1905.1 CMDU `0x0004`, TLV `0x0B` -> OUI(3) | `"ZML2"`(4) | sub(`0xF1..0xF6`).

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::monotonic_ms;

use crate::ir::{
    BackhaulTier, IntentIr, IrEvent, IrEventKind, MeshError, MeshProtocol, MeshRole, NodeIr,
    ProtocolMeta, RoamReqIr, RxFrame, TxFrame, ZMESH_ETH_P_1905, ZMESH_MOD_CAP_EASYMESH,
    ZMESH_MOD_CAP_OTA, ZMESH_MOD_CAP_ROAM_BTM,
};
use crate::wire_1905::{
    build_client_steer, CmduWriter, TlvIndex, TlvSpan, CMDU_VENDOR_SPECIFIC, FLAG_LAST_FRAG,
    FLAG_RELAY, MCAST_1905_MAC, TLV_VENDOR_SPECIFIC, ZMESH_EXT_OUI,
};

pub struct Zml2Protocol {
    mid: u16,
}

impl Default for Zml2Protocol {
    fn default() -> Self {
        Self::new()
    }
}

impl Zml2Protocol {
    pub fn new() -> Self {
        Self { mid: 300 }
    }

    fn next_mid(&mut self) -> u16 {
        let m = self.mid;
        self.mid = self.mid.wrapping_add(1).max(1);
        m
    }
}

fn find_zml2_tlv<'a>(tlvs: &'a TlvIndex<'a>) -> Option<TlvSpan<'a>> {
    tlvs.items
        .iter()
        .copied()
        .find(|s| s.ty == TLV_VENDOR_SPECIFIC && s.val.len() >= 8 && &s.val[3..7] == b"ZML2")
}

impl MeshProtocol for Zml2Protocol {
    fn meta(&self) -> ProtocolMeta {
        ProtocolMeta {
            id: "zml2",
            name: "ZMesh Native L2 (ZML2)",
            version: "1.0.0",
            vendor: "ZMesh",
            ethertype: ZMESH_ETH_P_1905,
            oui: Some(ZMESH_EXT_OUI),
            caps: ZMESH_MOD_CAP_EASYMESH | ZMESH_MOD_CAP_ROAM_BTM | ZMESH_MOD_CAP_OTA,
        }
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> i32 {
        if rx.ethertype != ZMESH_ETH_P_1905 {
            return 0;
        }
        if rx.tlvs.and_then(find_zml2_tlv).is_some() {
            return 95;
        }
        if rx.payload.len() >= 8 && &rx.payload[3..7] == b"ZML2" {
            return 95;
        }
        0
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, MeshError> {
        let mut ev = IrEvent {
            src_mac: rx.src_mac,
            source_proto: "zml2".to_string(),
            ..Default::default()
        };
        ev.node.al_mac = rx.src_mac;
        let mut sub = 0xf1u8;
        if let Some(zt) = rx.tlvs.and_then(find_zml2_tlv) {
            sub = zt.val[7];
            if matches!(sub, 0xf2 | 0xf3 | 0xf4) && zt.val.len() >= 14 {
                ev.node.al_mac.copy_from_slice(&zt.val[8..14]);
            }
        }
        ev.kind = if sub == 0xf1 {
            IrEventKind::NodeSeen
        } else {
            IrEventKind::ApAutocfg
        };
        ev.node.vendor = "ZMesh".to_string();
        ev.node.model = "ZML2-Peer".to_string();
        ev.node.proto_id = "zml2".to_string();
        ev.node.role = MeshRole::Agent;
        ev.node.backhaul = BackhaulTier::Unknown;
        ev.node.online = true;
        ev.node.last_seen_ms = monotonic_ms();
        ev.summary = format!("ZML2 L2 frame sub 0x{sub:02x}");
        Ok(ev)
    }

    fn lower_intent(&mut self, _target: &NodeIr, intent: &IntentIr) -> Result<TxFrame, MeshError> {
        let mut jw = JsonWriter::with_capacity(128);
        jw.begin_obj();
        jw.kv_u64("tx", intent.tx_id as u64);
        jw.kv_str("ssid", &intent.ssid);
        jw.kv_u64("r11k", u64::from(intent.roam_11k));
        jw.kv_u64("r11v", u64::from(intent.roam_11v));
        jw.end_obj();
        let js = jw.into_string();
        if js.len() > 248 {
            return Err(MeshError::NoSpc);
        }

        let mut body = Vec::with_capacity(7 + js.len());
        body.extend_from_slice(b"ZML2");
        body.push(0xf1);
        body.extend_from_slice(&(js.len() as u16).to_be_bytes());
        body.extend_from_slice(js.as_bytes());

        let mut w = CmduWriter::new(
            CMDU_VENDOR_SPECIFIC,
            self.next_mid(),
            FLAG_LAST_FRAG | FLAG_RELAY,
        );
        w.put_vendor_tlv(&ZMESH_EXT_OUI, &body)?;
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: MCAST_1905_MAC,
            payload: w.finish(),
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_1905::{cmdu_parse, CMDU_HDR_LEN};

    #[test]
    fn zml2_scores_95_roundtrips_intent_frame_and_extracts_peer_al_mac() {
        let mut proto = Zml2Protocol::new();
        let target = NodeIr {
            al_mac: [0x02, 0x5a, 0x4d, 0x99, 0x88, 0x77],
            proto_id: "zml2".into(),
            ..Default::default()
        };
        let intent = IntentIr {
            tx_id: 7,
            ssid: "FerroL2".into(),
            roam_11k: true,
            roam_11v: true,
            ..Default::default()
        };
        let tx = proto.lower_intent(&target, &intent).unwrap();
        let (hdr, tlvs) = cmdu_parse(&tx.payload).unwrap();

        let rx = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: target.al_mac,
            dst_mac: MCAST_1905_MAC,
            oui: Some(ZMESH_EXT_OUI),
            msg_type: hdr.msg_type,
            payload: &tx.payload[CMDU_HDR_LEN..],
            tlvs: Some(&tlvs),
        };
        assert_eq!(proto.match_frame(&rx), 95);
        let ev = proto.decode_to_ir(&rx).unwrap();
        assert_eq!(ev.kind, IrEventKind::NodeSeen);
        assert_eq!(ev.node.al_mac, target.al_mac);
        assert_eq!(ev.node.proto_id, "zml2");
    }
}
