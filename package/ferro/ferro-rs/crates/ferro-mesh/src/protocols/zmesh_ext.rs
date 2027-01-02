// SPDX-License-Identifier: GPL-2.0-only
//! ZMesh-Ext v1 Protocol (OUI `02:5A:4D`, score 96): HMAC-SHA256 2PC, radio/NR/FT-11r sync.

use ferro_sys::libc_ffi::monotonic_ms;

use crate::ir::{
    is_verified_unicast_bssid, mac_is_zero, ActionIr, ActionKind, BackhaulTier, HostApi, IntentIr,
    IrEvent, IrEventKind, MeshError, MeshProtocol, MeshRole, NodeIr, ProtocolMeta, RoamReqIr,
    RxFrame, TxFrame, ZMESH_CAP_11R_FT, ZMESH_CAP_PORTS, ZMESH_CAP_RADIO_OVERRIDE, ZMESH_CAP_STEER,
    ZMESH_ETH_P_1905, ZMESH_MAX_BTM_CANDS, ZMESH_MOD_CAP_EASYMESH, ZMESH_MOD_CAP_EXPERIMENTAL,
    ZMESH_MOD_CAP_ROAM_BTM, ZMESH_MOD_CAP_ZMESH_EXT, ZMESH_STEER_F_HARD, ZMESH_STEER_F_SOFT,
};
use crate::wire_1905::{
    calc_global_opclass, ext_parse_2pc, ext_parse_caps, ext_parse_ports, ext_parse_telemetry,
    ext_put_2pc, ext_put_ft_config, ext_put_intent, ext_put_neighbor_list, ext_put_roam,
    ext_put_roam_flush, ext_sign_cmdu, extract_topo_tlvs, find_explicit_al_mac, CmduWriter,
    Ext2pcMsg, ExtFtConfigMsg, ExtRoamFlushMsg, ExtSubType, CMDU_CLIENT_STEER_REQ, CMDU_HDR_LEN,
    CMDU_TOPO_RESPONSE, CMDU_VENDOR_SPECIFIC, EXT_CAP_RADIO_CFG, FLAG_LAST_FRAG, FLAG_RELAY,
    TLV_DEVICE_INFO, TLV_STEERING_REQ, TWO_PC_PREPARE, ZMESH_EXT_FLAG_ACK_REQ, ZMESH_EXT_HDR_LEN,
    ZMESH_EXT_MAGIC, ZMESH_EXT_OUI, ZMESH_EXT_VERSION,
};

pub struct ZMeshExtProtocol {
    mid: u16,
    hmac_seq: u32,
}

impl Default for ZMeshExtProtocol {
    fn default() -> Self {
        Self::new()
    }
}

impl ZMeshExtProtocol {
    pub fn new() -> Self {
        Self {
            mid: 500,
            hmac_seq: 1,
        }
    }

    fn next_mid(&mut self) -> u16 {
        let m = self.mid;
        self.mid = self.mid.wrapping_add(1).max(1);
        m
    }

    /// Encodes a signed HMAC-SHA256 2PC PREPARE/COMMIT/ROLLBACK CMDU for authenticated peers.
    pub fn build_signed_2pc_cmdu(
        &mut self,
        tx_id: u32,
        phase: u8,
        psk: &[u8],
        nonce: &[u8; 8],
    ) -> Result<Vec<u8>, MeshError> {
        let seq = self.hmac_seq;
        self.hmac_seq = self.hmac_seq.wrapping_add(1).max(1);
        let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, self.next_mid(), FLAG_LAST_FRAG);
        ext_put_2pc(
            &mut w,
            &Ext2pcMsg {
                tx_id,
                phase,
                err_code: 0,
                deadline_sec: 45,
            },
            ZMESH_EXT_FLAG_ACK_REQ,
        )?;
        ext_sign_cmdu(&mut w, psk, seq, nonce)?;
        Ok(w.finish())
    }
}

fn encode_roam_cmdu(mid: u16, req: &RoamReqIr) -> Result<Vec<u8>, MeshError> {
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
    steer[19..25].copy_from_slice(&req.dst_bssid);
    steer[25] = op_class;
    steer[26] = ch;

    let mut w = CmduWriter::new(CMDU_CLIENT_STEER_REQ, mid, FLAG_LAST_FRAG);
    w.put_tlv(TLV_STEERING_REQ, &steer)?;
    ext_put_roam(&mut w, req, ZMESH_EXT_FLAG_ACK_REQ)?;
    Ok(w.finish())
}

impl MeshProtocol for ZMeshExtProtocol {
    fn meta(&self) -> ProtocolMeta {
        ProtocolMeta {
            id: "zmesh_ext",
            name: "ZMesh-Ext v1 (zmesh-agent Bridge)",
            version: "1.0.0",
            vendor: "ZMesh",
            ethertype: ZMESH_ETH_P_1905,
            oui: Some(ZMESH_EXT_OUI),
            caps: ZMESH_MOD_CAP_EASYMESH
                | ZMESH_MOD_CAP_ZMESH_EXT
                | ZMESH_MOD_CAP_ROAM_BTM
                | ZMESH_MOD_CAP_EXPERIMENTAL,
        }
    }

    fn match_frame(&self, rx: &RxFrame<'_>) -> i32 {
        if rx.ethertype != ZMESH_ETH_P_1905 {
            return 0;
        }
        if let Some(tlvs) = rx.tlvs {
            const SUBS: [ExtSubType; 9] = [
                ExtSubType::Caps,
                ExtSubType::TwoPcCtrl,
                ExtSubType::Telemetry,
                ExtSubType::IntentDelta,
                ExtSubType::RoamSteer,
                ExtSubType::RoamFlush,
                ExtSubType::NeighborList,
                ExtSubType::FtConfig,
                ExtSubType::RadioState,
            ];
            if SUBS.iter().any(|&s| tlvs.find_ext_sub(s).is_some()) {
                return 96;
            }
        }
        if rx.oui == Some(ZMESH_EXT_OUI)
            && rx.payload.len() >= ZMESH_EXT_HDR_LEN
            && rx.payload[3] == ZMESH_EXT_MAGIC
            && rx.payload[4] == ZMESH_EXT_VERSION
        {
            return 96;
        }
        0
    }

    fn decode_to_ir(&self, rx: &RxFrame<'_>) -> Result<IrEvent, MeshError> {
        let mut ev = IrEvent {
            src_mac: rx.src_mac,
            source_proto: "zmesh_ext".to_string(),
            ..Default::default()
        };
        ev.node.role = MeshRole::Agent;
        ev.node.ssh_managed = true;
        ev.node.online = true;
        ev.node.caps_mask |= ZMESH_CAP_STEER | ZMESH_CAP_11R_FT;
        ev.node.light_state = -1;
        ev.node.last_seen_ms = monotonic_ms();
        ev.node.proto_id = "zmesh_ext".to_string();
        ev.node.backhaul = BackhaulTier::Unknown;

        let is_relayed = rx.payload.len() >= CMDU_HDR_LEN && (rx.payload[7] & FLAG_RELAY) != 0;

        if let Some(tlvs) = rx.tlvs {
            if let Some(al) = find_explicit_al_mac(tlvs) {
                ev.node.al_mac = al;
            } else if is_relayed {
                return Err(MeshError::Unsupported);
            } else {
                ev.node.al_mac = rx.src_mac;
            }

            extract_topo_tlvs(tlvs, &mut ev.node);
            if ev.node.vendor.is_empty() {
                ev.node.vendor = "ZMesh-Agent".to_string();
            }
            if ev.node.model.is_empty() {
                ev.node.model = "ZMesh-Ext-v1".to_string();
            }

            if let Some(dev) = tlvs.find(TLV_DEVICE_INFO) {
                if dev.val.len() >= 7 {
                    let nif = dev.val[6] as usize;
                    let mut pos = 7usize;
                    for _ in 0..nif {
                        if pos + 9 > dev.val.len() {
                            break;
                        }
                        let mtype = u16::from_be_bytes([dev.val[pos + 6], dev.val[pos + 7]]);
                        let mlen = dev.val[pos + 8] as usize;
                        pos += 9;
                        if pos + mlen > dev.val.len() {
                            break;
                        }
                        if (0x0100..=0x010f).contains(&mtype)
                            && mlen >= 10
                            && ((dev.val[pos + 6] >> 4) & 0x0f) == 0x04
                        {
                            let mut b = [0u8; 6];
                            b.copy_from_slice(&dev.val[pos..pos + 6]);
                            if !mac_is_zero(&b) {
                                ev.node.backhaul = BackhaulTier::Wifi4Addr;
                                break;
                            }
                        }
                        pos += mlen;
                    }
                }
            }

            if let Some((_, p)) = tlvs.find_ext_sub(ExtSubType::Telemetry) {
                if let Ok(tel) = ext_parse_telemetry(p) {
                    if tel.link_tier <= BackhaulTier::Mesh80211s as u8 {
                        ev.node.link_tier = tel.link_tier + 1;
                        ev.node.backhaul = BackhaulTier::from_u8(tel.link_tier);
                    }
                }
            }

            if let Some((_, p)) = tlvs.find_ext_sub(ExtSubType::PortState) {
                if let Ok(ports) = ext_parse_ports(p) {
                    if !ports.is_empty() {
                        ev.node.ports = ports;
                        ev.node.caps_mask |= ZMESH_CAP_PORTS;
                    }
                }
            }

            if let Some((_, p)) = tlvs.find_ext_sub(ExtSubType::Serial) {
                if !p.is_empty() {
                    let take = p.len().min(31);
                    ev.node.serial_number = String::from_utf8_lossy(&p[..take]).into_owned();
                }
            }

            if let Some((_, p)) = tlvs.find_ext_sub(ExtSubType::Caps) {
                if let Ok(caps) = ext_parse_caps(p) {
                    if (caps.caps_bitmap & EXT_CAP_RADIO_CFG) != 0 {
                        ev.node.caps_mask |= ZMESH_CAP_RADIO_OVERRIDE;
                    }
                    ev.kind = if rx.msg_type == CMDU_TOPO_RESPONSE {
                        IrEventKind::TopoUpdate
                    } else {
                        IrEventKind::NodeSeen
                    };
                    if !caps.backend_id.is_empty() {
                        ev.node.profile_id = caps.backend_id.clone();
                        if ev.node.model == "ZMesh-Ext-v1" {
                            ev.node.model = format!("agent:{}", caps.backend_id);
                        }
                    }
                    ev.summary = format!(
                        "ZMesh-Ext v1 CAPS=0x{:08x} mode={} backend={} radios={}",
                        caps.caps_bitmap,
                        caps.proto_mode,
                        if caps.backend_id.is_empty() {
                            "none"
                        } else {
                            &caps.backend_id
                        },
                        ev.node.radios.len()
                    );
                    return Ok(ev);
                }
            }

            if let Some((_, p)) = tlvs.find_ext_sub(ExtSubType::TwoPcCtrl) {
                if let Ok(tpc) = ext_parse_2pc(p) {
                    ev.kind = IrEventKind::ApAutocfg;
                    ev.summary = format!(
                        "ZMesh-Ext v1 2PC tx={} phase={} err={}",
                        tpc.tx_id, tpc.phase, tpc.err_code
                    );
                    return Ok(ev);
                }
            }

            if let Some((_, p)) = tlvs.find_ext_sub(ExtSubType::Telemetry) {
                if let Ok(tel) = ext_parse_telemetry(p) {
                    ev.kind = IrEventKind::OemTelemetry;
                    ev.summary = format!(
                        "ZMesh-Ext v1 tel radios={} stas={} util={}",
                        tel.radio_count, tel.sta_count, tel.chan_util
                    );
                    return Ok(ev);
                }
            }
        } else {
            if is_relayed {
                return Err(MeshError::Unsupported);
            }
            ev.node.al_mac = rx.src_mac;
            ev.node.vendor = "ZMesh-Agent".to_string();
            ev.node.model = "ZMesh-Ext-v1".to_string();
        }

        ev.kind = IrEventKind::NodeSeen;
        ev.summary = format!("ZMesh-Ext v1 CMDU 0x{:04x}", rx.msg_type);
        Ok(ev)
    }

    fn lower_intent(&mut self, target: &NodeIr, intent: &IntentIr) -> Result<TxFrame, MeshError> {
        let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, self.next_mid(), FLAG_LAST_FRAG);
        ext_put_intent(&mut w, intent, ZMESH_EXT_FLAG_ACK_REQ)?;
        ext_put_ft_config(
            &mut w,
            &ExtFtConfigMsg {
                enable: intent.roam_11r,
                mdid: if intent.mdid != 0 {
                    intent.mdid
                } else {
                    0x5a4d
                },
                ft_flags: 0,
            },
            0,
        )?;
        ext_put_2pc(
            &mut w,
            &Ext2pcMsg {
                tx_id: intent.tx_id,
                phase: TWO_PC_PREPARE,
                err_code: 0,
                deadline_sec: 45,
            },
            ZMESH_EXT_FLAG_ACK_REQ,
        )?;
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: target.al_mac,
            payload: w.finish(),
        })
    }

    fn lower_roam(&mut self, target: &NodeIr, req: &RoamReqIr) -> Result<TxFrame, MeshError> {
        let payload = encode_roam_cmdu(self.next_mid(), req)?;
        Ok(TxFrame {
            ethertype: ZMESH_ETH_P_1905,
            dst_mac: target.al_mac,
            payload,
        })
    }

    fn exec_action(
        &mut self,
        host: &mut dyn HostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), MeshError> {
        if target.proto_id != "zmesh_ext" {
            return Err(MeshError::Unsupported);
        }
        let mid = host.next_mid();
        match act.kind {
            ActionKind::RoamFlush => {
                if mac_is_zero(&act.sta_mac) {
                    return Err(MeshError::Inval);
                }
                let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, mid, FLAG_LAST_FRAG);
                ext_put_roam_flush(
                    &mut w,
                    &ExtRoamFlushMsg {
                        sta_mac: act.sta_mac,
                        new_owner_al: act.new_owner_al,
                        new_bssid: act.target_bssid,
                    },
                    0,
                )?;
                host.send_l2(target.al_mac, ZMESH_ETH_P_1905, &w.finish())
            }
            ActionKind::SyncNr => {
                let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, mid, FLAG_LAST_FRAG);
                ext_put_neighbor_list(&mut w, &act.nr_entries, 0)?;
                host.send_l2(target.al_mac, ZMESH_ETH_P_1905, &w.finish())
            }
            ActionKind::Steer => {
                if mac_is_zero(&act.sta_mac)
                    || !is_verified_unicast_bssid(&act.target_bssid)
                    || act.channel == 0
                {
                    return Err(MeshError::Inval);
                }
                let req = RoamReqIr {
                    sta_mac: act.sta_mac,
                    src_bssid: act.src_bssid,
                    dst_bssid: act.target_bssid,
                    dst_channel: act.channel,
                    dst_op_class: 0,
                    disassoc_timer: act.disassoc_timer,
                    steer_flags: act.steer_flags,
                    wildcard_target: false,
                    cand_nr_hex: act
                        .cand_nr_hex
                        .iter()
                        .take(ZMESH_MAX_BTM_CANDS)
                        .cloned()
                        .collect(),
                    ifname: String::new(),
                };
                let pkt = encode_roam_cmdu(mid, &req)?;
                host.send_l2(target.al_mac, ZMESH_ETH_P_1905, &pkt)
            }
            ActionKind::SyncFt => {
                let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, mid, FLAG_LAST_FRAG);
                ext_put_ft_config(
                    &mut w,
                    &ExtFtConfigMsg {
                        enable: act.ft_enable,
                        mdid: if act.mdid != 0 { act.mdid } else { 0x5a4d },
                        ft_flags: 0,
                    },
                    0,
                )?;
                host.send_l2(target.al_mac, ZMESH_ETH_P_1905, &w.finish())
            }
            _ => Err(MeshError::Unsupported),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire_1905::{
        cmdu_parse, ext_put_caps, ext_sign_cmdu, ext_verify_cmdu, ExtCapsMsg, CMDU_HDR_LEN,
        EXT_CAP_2PC_ROLLBACK, EXT_CAP_RADIO_CFG,
    };

    #[test]
    fn zmesh_ext_scores_96_decodes_caps_and_lowers_2pc_ft_intent_with_hmac() {
        let mut proto = ZMeshExtProtocol::new();
        let peer_al = [0x02, 0x5a, 0x4d, 0xaa, 0xbb, 0x01];

        let mut w = CmduWriter::new(CMDU_VENDOR_SPECIFIC, 7, FLAG_LAST_FRAG);
        ext_put_caps(
            &mut w,
            &ExtCapsMsg {
                caps_bitmap: EXT_CAP_2PC_ROLLBACK | EXT_CAP_RADIO_CFG,
                role: 2,
                proto_mode: 1,
                backend_id: "openwrt-mt76".into(),
            },
            0,
        )
        .unwrap();
        ext_sign_cmdu(&mut w, b"cluster-key", 1, &[0x11; 8]).unwrap();
        let raw = w.finish();
        let (hdr, tlvs) = cmdu_parse(&raw).unwrap();
        assert_eq!(ext_verify_cmdu(&raw, &tlvs, b"cluster-key", 0).unwrap(), 1);

        let rx = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: peer_al,
            dst_mac: [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01],
            oui: Some(ZMESH_EXT_OUI),
            msg_type: hdr.msg_type,
            payload: &raw[CMDU_HDR_LEN..],
            tlvs: Some(&tlvs),
        };
        assert_eq!(proto.match_frame(&rx), 96);
        let ev = proto.decode_to_ir(&rx).unwrap();
        assert_eq!(ev.node.proto_id, "zmesh_ext");
        assert_eq!(ev.node.al_mac, peer_al);
        assert!(ev.node.model.contains("openwrt-mt76"));

        let intent = IntentIr {
            tx_id: 99,
            ssid: "FerroExt".into(),
            passphrase: "SuperSecretPassphrase".into(),
            roam_11r: true,
            mdid: 0x5a4d,
            ..Default::default()
        };
        let tx = proto.lower_intent(&ev.node, &intent).unwrap();
        assert_eq!(tx.dst_mac, peer_al);

        let (_, tlvs_out) = cmdu_parse(&tx.payload).unwrap();
        assert!(tlvs_out.find_ext_sub(ExtSubType::IntentDelta).is_some());
        assert!(tlvs_out.find_ext_sub(ExtSubType::FtConfig).is_some());
        assert!(tlvs_out.find_ext_sub(ExtSubType::TwoPcCtrl).is_some());
    }
}
