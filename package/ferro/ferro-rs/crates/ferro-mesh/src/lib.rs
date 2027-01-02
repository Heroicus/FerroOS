// SPDX-License-Identifier: GPL-2.0-only
//! `ferro-mesh`: Pure-Rust ZMesh controller (`zmeshd`), agent (`zmesh-agent`),
//! CLI (`zmesh-ctl`), and mesh upgrade (`zmesh-upgrade`).
//!
//! Architecture:
//! - Portable scalar zero-dep crypto (`crypto`) — Cortex-A53 SIGILL-safe
//! - Canonical IR & static `MeshProtocol` trait (`ir`) — zero `dlopen` / `libzmeshd_ir.so`
//! - IEEE 1905.1a CMDU + WSC M1–M8 (`wire_1905`) & IEEE 802.1AB LLDP (`lldp`)
//! - AF_PACKET + cBPF + `fttr0` trusted-port gate (`transport`)
//! - Sub-millisecond L0 reactive roaming datapath + ZX279133 NPU ioctl (`datapath`)
//! - Static core protocol suite (`protocols::{easymesh,zte_oem,zmesh_ext,zml2}`)
//! - Single-threaded `poll(2)` controller + UCI/FT/roam engine (`controller`)
//! - Unix Domain Socket JSON-RPC 2.0 server (`ipc`)
//! - CLI (`ctl`) & HTTP/80 firmware streamer (`upgrade`)
//! - EasyMesh R2 + ZMesh-Ext v1 + FTTR Auto-Adopt agent (`agent`)

pub mod agent;
pub mod controller;
pub mod crypto;
pub mod ctl;
pub mod datapath;
pub mod ipc;
pub mod ir;
pub mod lldp;
pub mod protocols;
pub mod transport;
pub mod upgrade;
pub mod vendor;
pub mod wire_1905;

pub use controller::{run_zmeshd_with_extra, ControllerState, MeshController};
pub use ir::{HostApi, MeshError, MeshProtocol, ProtocolMeta};
pub use protocols::ProtocolRegistry;

/// Registers compile-time enabled third-party vendor protocol engines (`vendor/*`)
/// and embeds all declarative vendor device profiles into `reg`.
pub fn register_extra_protocols(reg: &mut ProtocolRegistry) {
    #[cfg(feature = "proto-tplink")]
    {
        let _ = reg.register(Box::new(vendor::tplink_tpds::TplinkTpdsEngine::new()));
    }
    #[cfg(feature = "proto-owrt-ubus")]
    {
        let _ = reg.register(Box::new(vendor::owrt_ubus::OwrtUbusEngine::new()));
    }
    #[cfg(feature = "proto-aimesh")]
    {
        let _ = reg.register(Box::new(vendor::aimesh::AiMeshEngine::new()));
    }

    if let Ok(store) = vendor::profiles::ProfileStore::load_embedded() {
        for prof in store.all() {
            let ir_prof = prof.to_ir();
            if let Some(existing) = reg.profiles.iter_mut().find(|p| p.id == ir_prof.id) {
                *existing = ir_prof;
            } else {
                reg.profiles.push(ir_prof);
            }
        }
    }
}

/// Entrypoint for `zmeshd` multicall applet.
pub fn run_zmeshd(args: &[String]) -> i32 {
    controller::run_zmeshd_with_extra(args, register_extra_protocols)
}

/// Entrypoint for `zmesh-agent` multicall applet.
pub fn run_agent(args: &[String]) -> i32 {
    agent::run_agent_main(args)
}

/// Entrypoint for `zmesh-ctl` multicall applet.
pub fn run_ctl(args: &[String]) -> i32 {
    ctl::run_ctl(args)
}

/// Entrypoint for `zmesh-upgrade` multicall applet.
pub fn run_upgrade(args: &[String]) -> i32 {
    upgrade::run_upgrade(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_entrypoints_return_zero_on_help() {
        assert_eq!(run_zmeshd(&["zmeshd".into(), "--help".into()]), 0);
        assert_eq!(run_agent(&["zmesh-agent".into(), "--help".into()]), 0);
        assert_eq!(run_ctl(&["zmesh-ctl".into(), "--help".into()]), 0);
        assert_eq!(run_upgrade(&["zmesh-upgrade".into(), "--help".into()]), 0);
    }

    #[test]
    fn register_extra_protocols_wires_feature_gated_vendors_and_profiles() {
        let mut reg = ProtocolRegistry::new();
        reg.register_core_builtins();
        register_extra_protocols(&mut reg);

        assert_eq!(reg.has_module("tplink_tpds"), cfg!(feature = "proto-tplink"));
        assert_eq!(reg.has_module("owrt_ubus"), cfg!(feature = "proto-owrt-ubus"));
        assert_eq!(reg.has_module("aimesh"), cfg!(feature = "proto-aimesh"));

        let expected_extra = usize::from(cfg!(feature = "proto-tplink"))
            + usize::from(cfg!(feature = "proto-owrt-ubus"))
            + usize::from(cfg!(feature = "proto-aimesh"));
        assert_eq!(reg.slots.len(), 4 + expected_extra);

        // All 5 rich embedded declarative profiles must be present in registry
        for id in [
            "generic_openwrt_nl80211",
            "mtk_mtwifi_generic",
            "qca_qsdk_generic",
            "qwrt_qcom_qsdk12",
            "qwrt_unified",
        ] {
            let p = reg.find_profile(id).expect("missing embedded profile in registry");
            assert!(!p.quirks.is_empty());
        }

        let dump = reg.dump_json();
        assert!(dump.contains(r#""abi_version":4"#));
        assert!(dump.contains(r#""id":"qwrt_qcom_qsdk12""#));
        if cfg!(feature = "proto-tplink") {
            assert!(dump.contains(r#""id":"tplink_tpds""#));
            assert!(dump.contains(r#""oui":"00:0A:EB""#));
        }
        if cfg!(feature = "proto-owrt-ubus") {
            assert!(dump.contains(r#""id":"owrt_ubus""#));
        }
        if cfg!(feature = "proto-aimesh") {
            assert!(dump.contains(r#""id":"aimesh""#));
            assert!(dump.contains(r#""oui":"F8:32:E4""#));
        }
    }

    #[cfg(all(
        feature = "proto-tplink",
        feature = "proto-owrt-ubus",
        feature = "proto-aimesh"
    ))]
    #[test]
    fn seven_protocol_score_precedence_and_host_api_bridge_end_to_end() {
        use crate::ir::{
            ActionIr, ActionKind, IntentIr, NodeIr, RxFrame, ZMESH_ETH_P_1905, ZMESH_ETH_P_LLDP,
        };
        use crate::lldp::{lldp_build, AIMESH_OUI};
        use crate::wire_1905::{
            cmdu_parse, CmduWriter, CMDU_TOPO_DISCOVERY, CMDU_VENDOR_SPECIFIC, FLAG_LAST_FRAG,
        };

        let mut reg = ProtocolRegistry::new();
        reg.register_core_builtins();
        register_extra_protocols(&mut reg);
        assert_eq!(reg.slots.len(), 7);

        // 1. TP-Link TPDS (OUI 00:0A:EB) scores 95 > EasyMesh (60)
        let tp_mac = [0x50, 0xC7, 0xBF, 0x11, 0x22, 0x33];
        let mut w = CmduWriter::new(CMDU_TOPO_DISCOVERY, 11, FLAG_LAST_FRAG);
        let mut sub93 = vec![0x93, 0x00, 0x0A];
        sub93.extend_from_slice(b"TL-XDR5480");
        w.put_vendor_tlv(&vendor::TPDS_OUI, &sub93).unwrap();
        let pkt = w.finish();
        let (hdr, tlvs) = cmdu_parse(&pkt).unwrap();
        let rx_tp = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: tp_mac,
            dst_mac: crate::wire_1905::MCAST_1905_MAC,
            oui: Some(vendor::TPDS_OUI),
            msg_type: hdr.msg_type,
            payload: &pkt,
            tlvs: Some(&tlvs),
        };
        let ev_tp = reg.translate_rx(&rx_tp).unwrap();
        assert_eq!(ev_tp.source_proto, "tplink_tpds");
        assert_eq!(ev_tp.node.model, "TL-XDR5480");

        // 2. LLDP with AiMesh OUI F8:32:E4 -> aimesh (92) beats owrt_ubus (75)
        let q_mac = [0xF8, 0x32, 0xE4, 0xAA, 0xBB, 0x02];
        let lldp_ai = lldp_build(
            &q_mac,
            Some("eth0"),
            120,
            Some("QWRT-AP"),
            Some("QWRT 25.12.2 r26.12.20 @ QWRT"),
            Some([192, 168, 10, 3]),
            Some((AIMESH_OUI, 0x01, b"RE")),
        )
        .unwrap();
        let rx_ai = RxFrame {
            ethertype: ZMESH_ETH_P_LLDP,
            src_mac: q_mac,
            dst_mac: crate::lldp::LLDP_MCAST_MAC,
            oui: None,
            msg_type: 0,
            payload: &lldp_ai,
            tlvs: None,
        };
        let ev_ai = reg.translate_rx(&rx_ai).unwrap();
        assert_eq!(ev_ai.source_proto, "aimesh");
        assert_eq!(ev_ai.node.vendor, "QWRT (QMesh)");

        // 3. LLDP without AiMesh OUI -> owrt_ubus (75)
        let lldp_owrt = lldp_build(
            &q_mac,
            Some("eth0"),
            120,
            Some("OpenWrt-AP"),
            Some("OpenWrt 25.12.6"),
            Some([192, 168, 10, 4]),
            None,
        )
        .unwrap();
        let rx_owrt = RxFrame {
            ethertype: ZMESH_ETH_P_LLDP,
            src_mac: q_mac,
            dst_mac: crate::lldp::LLDP_MCAST_MAC,
            oui: None,
            msg_type: 0,
            payload: &lldp_owrt,
            tlvs: None,
        };
        let ev_owrt = reg.translate_rx(&rx_owrt).unwrap();
        assert_eq!(ev_owrt.source_proto, "owrt_ubus");
        assert_eq!(ev_owrt.node.vendor, "OpenWrt");

        // 4. Lower intent through ProtocolRegistry for tplink_tpds
        let tp_node = NodeIr {
            al_mac: tp_mac,
            proto_id: "tplink_tpds".to_string(),
            ..Default::default()
        };
        let intent = IntentIr {
            tx_id: 7,
            ssid: "FerroMesh".to_string(),
            channel_2g: 6,
            channel_5g: 36,
            ..Default::default()
        };
        let tx = reg.lower_intent(&tp_node, &intent).unwrap();
        assert_eq!(tx.ethertype, ZMESH_ETH_P_1905);
        assert_eq!(tx.dst_mac, tp_mac);
        assert_eq!(
            u16::from_be_bytes([tx.payload[2], tx.payload[3]]),
            CMDU_VENDOR_SPECIFIC
        );

        // 5. HostApi bridge end-to-end via ControllerState + ProtocolRegistry::exec_action
        let mut ctrl = MeshController::new(std::path::PathBuf::from("/nonexistent-ferro-test"));
        register_extra_protocols(&mut ctrl.registry);
        let mut ai_target = NodeIr {
            al_mac: q_mac,
            proto_id: "aimesh".to_string(),
            online: true,
            ..Default::default()
        };
        let steer_act = ActionIr {
            kind: ActionKind::Steer,
            sta_mac: [0xCC, 0xDD, 0xEE, 0x11, 0x22, 0x33],
            target_bssid: [0xF8, 0x32, 0xE4, 0x00, 0x11, 0x55],
            ..Default::default()
        };
        ctrl.registry
            .exec_action(&mut ctrl.state, &mut ai_target, &steer_act)
            .unwrap();
        assert_eq!(ai_target.tx_status, "steered");

        // Refusing unsupported RadioCfg on AiMesh strictly isolates to aimesh (no fallthrough!)
        let rcfg_act = ActionIr {
            kind: ActionKind::RadioCfg,
            ..Default::default()
        };
        assert_eq!(
            ctrl.registry
                .exec_action(&mut ctrl.state, &mut ai_target, &rcfg_act),
            Err(MeshError::Unsupported)
        );
    }
}
