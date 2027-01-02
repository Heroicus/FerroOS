// SPDX-License-Identifier: GPL-2.0-only
//! Static Rust protocol registry (`ProtocolRegistry`) and core 4 protocol implementations:
//! - [`easymesh`]: WFA EasyMesh R1–R3+ (score 60)
//! - [`zte_oem`]: ZTE OEM 1905 Extensions + ACD Fronthaul (OUI `00:19:C6`, score 90)
//! - [`zmesh_ext`]: ZMesh-Ext v1 (OUI `02:5A:4D`, score 96)
//! - [`zml2`]: ZMesh Native L2 (score 95)
//!
//! Vendor protocols (`tplink_tpds`, `owrt_ubus`, `aimesh`) plug straight in via
//! [`ProtocolRegistry::register`] with ZERO `dlopen` / ZERO `libzmeshd_ir.so`.

pub mod easymesh;
pub mod zmesh_ext;
pub mod zml2;
pub mod zte_oem;

use std::fs;
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::pollfd;

use crate::ir::{
    ActionIr, DeviceProfile, HostApi, IntentIr, IrEvent, MeshError, MeshProtocol, NodeIr,
    ProtocolMeta, RoamReqIr, RxFrame, TxFrame, WifiDialect, ZMESH_MOD_ABI_VERSION,
    ZMESH_MOD_CAP_EXPERIMENTAL,
};

pub struct ProtocolSlot {
    pub proto: Box<dyn MeshProtocol>,
    pub meta: ProtocolMeta,
    pub enabled: bool,
    pub rx_matched: u64,
    pub tx_lowered: u64,
    pub source: String,
}

/// Static protocol dispatcher & device profile registry (zero `dlopen`).
pub struct ProtocolRegistry {
    pub slots: Vec<ProtocolSlot>,
    pub profiles: Vec<DeviceProfile>,
}

impl Default for ProtocolRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtocolRegistry {
    pub fn new() -> Self {
        Self {
            slots: Vec::new(),
            profiles: Vec::new(),
        }
    }

    /// Registers the 4 core builtin protocols (`easymesh`, `zte_oem`, `zmesh_ext`, `zml2`)
    /// and loads built-in declarative device profiles.
    pub fn register_core_builtins(&mut self) {
        let _ = self.register(Box::new(easymesh::EasyMeshProtocol::new()));
        let _ = self.register(Box::new(zte_oem::ZteOemProtocol::new()));
        let _ = self.register(Box::new(zmesh_ext::ZMeshExtProtocol::new()));
        let _ = self.register(Box::new(zml2::Zml2Protocol::new()));
        self.register_builtin_profiles();
    }

    /// Registers any [`MeshProtocol`] implementation (core or vendor).
    pub fn register(&mut self, proto: Box<dyn MeshProtocol>) -> Result<(), MeshError> {
        let meta = proto.meta();
        if meta.id.is_empty() || meta.name.is_empty() {
            return Err(MeshError::Inval);
        }
        if self.slots.iter().any(|s| s.meta.id == meta.id) {
            return Err(MeshError::Exist);
        }
        self.slots.push(ProtocolSlot {
            proto,
            meta,
            enabled: true,
            rx_matched: 0,
            tx_lowered: 0,
            source: "builtin".to_string(),
        });
        Ok(())
    }

    pub fn has_module(&self, id: &str) -> bool {
        self.slots.iter().any(|s| s.enabled && s.meta.id == id)
    }

    pub fn has_capability(&self, cap_mask: u32) -> bool {
        self.slots
            .iter()
            .any(|s| s.enabled && (s.meta.caps & cap_mask) != 0)
    }

    pub fn first_with_capability(&self, cap_mask: u32) -> Option<&'static str> {
        self.slots
            .iter()
            .find(|s| s.enabled && (s.meta.caps & cap_mask) != 0)
            .map(|s| s.meta.id)
    }

    pub fn collect_ethertypes(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for s in &self.slots {
            if s.enabled && s.meta.ethertype != 0 && !out.contains(&s.meta.ethertype) {
                out.push(s.meta.ethertype);
            }
        }
        out
    }

    pub fn find_profile(&self, id: &str) -> Option<&DeviceProfile> {
        self.profiles.iter().find(|p| p.id == id)
    }

    pub fn load_profile_json(&mut self, raw: &str, source_path: &str) -> Result<(), MeshError> {
        let val = JsonValue::parse(raw).map_err(|_| MeshError::Parse)?;
        let id = val.get_str("id").unwrap_or("").trim();
        if id.is_empty() {
            return Err(MeshError::Parse);
        }
        if self.find_profile(id).is_some() {
            return Err(MeshError::Exist);
        }
        let off_db = val.get_i64("rssi_offset_db").unwrap_or(0).clamp(-12, 12) as i8;
        self.profiles.push(DeviceProfile {
            id: id.to_string(),
            vendor: val.get_str("vendor").unwrap_or("").to_string(),
            model: val.get_str("model").unwrap_or("").to_string(),
            dialect: WifiDialect::from_name(val.get_str("dialect").unwrap_or("")),
            bridge: val.get_str("bridge").unwrap_or("").to_string(),
            preempt_stop: val.get_str("preempt_stop").unwrap_or("").to_string(),
            preempt_protect: val.get_str("preempt_protect").unwrap_or("").to_string(),
            quirks: val.get_str("quirks").unwrap_or("").to_string(),
            source_path: source_path.to_string(),
            rssi_offset_db: off_db,
        });
        Ok(())
    }

    pub fn scan_profile_dir(&mut self, dir: &Path) -> usize {
        let Ok(rd) = fs::read_dir(dir) else {
            return 0;
        };
        let mut loaded = 0usize;
        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("json") {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&p) {
                if self.load_profile_json(&raw, &p.display().to_string()).is_ok() {
                    loaded += 1;
                }
            }
        }
        loaded
    }

    fn register_builtin_profiles(&mut self) {
        const BUILTINS: &[(&str, &str)] = &[
            (
                "builtin:generic_openwrt",
                r#"{"id":"generic_openwrt","vendor":"OpenWrt","model":"Generic OpenWrt","dialect":"nl80211","bridge":"br-lan","rssi_offset_db":0}"#,
            ),
            (
                "builtin:qwrt_unified",
                r#"{"id":"qwrt_unified","vendor":"Qualcomm","model":"QWRT Unified","dialect":"qcawifi_cfg80211","bridge":"br-lan","rssi_offset_db":0}"#,
            ),
            (
                "builtin:mtk_mtwifi_generic",
                r#"{"id":"mtk_mtwifi_generic","vendor":"MediaTek","model":"MTK MTWiFi","dialect":"mtwifi_logan","bridge":"br-lan","rssi_offset_db":0}"#,
            ),
        ];
        for &(src, js) in BUILTINS {
            let _ = self.load_profile_json(js, src);
        }
    }

    /// Score-based RX frame translation (highest score > 0 wins).
    pub fn translate_rx(&mut self, rx: &RxFrame<'_>) -> Result<IrEvent, MeshError> {
        let mut best_idx: Option<usize> = None;
        let mut best_score = 0i32;

        for (i, s) in self.slots.iter().enumerate() {
            if !s.enabled {
                continue;
            }
            let sc = s.proto.match_frame(rx);
            if sc > best_score {
                best_score = sc;
                best_idx = Some(i);
            }
        }
        let Some(idx) = best_idx else {
            return Err(MeshError::Unsupported);
        };
        let mut ev = self.slots[idx].proto.decode_to_ir(rx)?;
        self.slots[idx].rx_matched += 1;
        ev.source_proto = self.slots[idx].meta.id.to_string();
        Ok(ev)
    }

    pub fn lower_intent(
        &mut self,
        target: &NodeIr,
        intent: &IntentIr,
    ) -> Result<TxFrame, MeshError> {
        for s in &mut self.slots {
            if s.enabled && s.meta.id == target.proto_id {
                let tx = s.proto.lower_intent(target, intent)?;
                s.tx_lowered += 1;
                return Ok(tx);
            }
        }
        Err(MeshError::NoEnt)
    }

    pub fn lower_roam(
        &mut self,
        target: &NodeIr,
        req: &RoamReqIr,
    ) -> Result<TxFrame, MeshError> {
        for s in &mut self.slots {
            if s.enabled && s.meta.id == target.proto_id {
                let tx = s.proto.lower_roam(target, req)?;
                s.tx_lowered += 1;
                return Ok(tx);
            }
        }
        Err(MeshError::NoEnt)
    }

    pub fn dispatch_rx_cmdu(
        &mut self,
        host: &mut dyn HostApi,
        src_mac: [u8; 6],
        msg_type: u16,
        mid: u16,
        flags: u8,
        tlv_buf: &[u8],
    ) -> bool {
        for s in &mut self.slots {
            if !s.enabled {
                continue;
            }
            if let Ok(true) = s
                .proto
                .on_rx_cmdu(host, src_mac, msg_type, mid, flags, tlv_buf)
            {
                s.rx_matched += 1;
                return true;
            }
        }
        false
    }

    pub fn dispatch_tick(&mut self, host: &mut dyn HostApi, nodes: &mut [NodeIr]) {
        for s in &mut self.slots {
            if s.enabled {
                s.proto.on_tick(host, nodes);
            }
        }
    }

    /// Executes an action strictly isolated to `target.proto_id` (FG-ZRM-05: never falls
    /// through across vendor modules!).
    pub fn exec_action(
        &mut self,
        host: &mut dyn HostApi,
        target: &mut NodeIr,
        act: &ActionIr,
    ) -> Result<(), MeshError> {
        if !target.proto_id.is_empty() {
            for s in &mut self.slots {
                if s.enabled && s.meta.id == target.proto_id {
                    let res = s.proto.exec_action(host, target, act);
                    if res.is_ok() {
                        s.tx_lowered += 1;
                    }
                    return res;
                }
            }
            return Err(MeshError::Unsupported);
        }
        for s in &mut self.slots {
            if !s.enabled {
                continue;
            }
            if s.proto.exec_action(host, target, act).is_ok() {
                s.tx_lowered += 1;
                return Ok(());
            }
        }
        Err(MeshError::Unsupported)
    }

    pub fn dispatch_ipc_call(&mut self, host: &mut dyn HostApi, req: &str) -> Option<String> {
        for s in &mut self.slots {
            if s.enabled {
                if let Some(resp) = s.proto.ipc_call(host, req) {
                    return Some(resp);
                }
            }
        }
        None
    }

    pub fn fill_pollfds(&self, out: &mut Vec<pollfd>, timeout_ms: &mut i32) {
        for s in &self.slots {
            if s.enabled {
                s.proto.fill_pollfds(out, timeout_ms);
            }
        }
    }

    pub fn on_pollfds(&mut self, host: &mut dyn HostApi, pfds: &[pollfd]) {
        for s in &mut self.slots {
            if s.enabled {
                s.proto.on_pollfds(host, pfds);
            }
        }
    }

    /// Serializes `zmesh.modules.list` result object matching `zmeshd_ir_dump_json` byte-for-byte.
    pub fn dump_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(2048);
        w.begin_obj();
        w.kv_u64("abi_version", ZMESH_MOD_ABI_VERSION as u64);
        w.key_arr("modules");
        for s in &self.slots {
            let oui_s = match s.meta.oui {
                Some([a, b, c]) => format!("{a:02X}:{b:02X}:{c:02X}"),
                None => String::new(),
            };
            w.begin_obj();
            w.kv_str("id", s.meta.id);
            w.kv_str("name", s.meta.name);
            w.kv_str("version", s.meta.version);
            w.kv_str("vendor", s.meta.vendor);
            w.kv_str("mode", "builtin");
            w.kv_str("oui", &oui_s);
            w.kv_str("ethertype", &format!("0x{:04x}", s.meta.ethertype));
            w.kv_u64("caps", s.meta.caps as u64);
            w.kv_bool("enabled", s.enabled);
            w.kv_bool(
                "experimental",
                (s.meta.caps & ZMESH_MOD_CAP_EXPERIMENTAL) != 0,
            );
            w.kv_u64("rx_matched", s.rx_matched);
            w.kv_u64("tx_lowered", s.tx_lowered);
            w.kv_str("source", &s.source);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("profiles");
        for p in &self.profiles {
            w.begin_obj();
            w.kv_str("id", &p.id);
            w.kv_str("vendor", &p.vendor);
            w.kv_str("model", &p.model);
            w.kv_str("dialect", p.dialect.as_str());
            w.kv_str("bridge", &p.bridge);
            w.kv_i64("rssi_offset_db", p.rssi_offset_db as i64);
            w.kv_str("preempt_stop", &p.preempt_stop);
            w.kv_str("quirks", &p.quirks);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{ZMESH_ETH_P_1905, ZMESH_HOST_ACL_ALLOW, ZMESH_HOST_BSS_PRIMARY};
    use crate::wire_1905::{
        cmdu_parse, ext_put_caps, CmduWriter, ExtCapsMsg, CMDU_TOPO_RESPONSE, CMDU_VENDOR_SPECIFIC,
        EXT_CAP_RADIO_CFG, FLAG_LAST_FRAG, TLV_AL_MAC, ZTE_OUI,
    };

    #[test]
    fn score_dispatch_prefers_specific_oui_over_easymesh_baseline() {
        let mut reg = ProtocolRegistry::new();
        reg.register_core_builtins();
        assert_eq!(reg.slots.len(), 4);

        let al = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];

        // 1. Plain EasyMesh 0x0003 -> easymesh (score 60)
        let mut w = CmduWriter::new(CMDU_TOPO_RESPONSE, 1, FLAG_LAST_FRAG);
        w.put_tlv(TLV_AL_MAC, &al).unwrap();
        let pkt = w.finish();
        let (hdr, tlvs) = cmdu_parse(&pkt).unwrap();
        let rx = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: al,
            dst_mac: [0xff; 6],
            oui: None,
            msg_type: hdr.msg_type,
            payload: &pkt,
            tlvs: Some(&tlvs),
        };
        let ev = reg.translate_rx(&rx).unwrap();
        assert_eq!(ev.source_proto, "easymesh");

        // 2. ZTE OEM OUI 00:19:C6 -> zte_oem (score 90)
        let mut w2 = CmduWriter::new(CMDU_VENDOR_SPECIFIC, 2, FLAG_LAST_FRAG);
        w2.put_vendor_tlv(&ZTE_OUI, &[0x01, 0x00, 0x00]).unwrap();
        let pkt2 = w2.finish();
        let (hdr2, tlvs2) = cmdu_parse(&pkt2).unwrap();
        let rx2 = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: al,
            dst_mac: [0xff; 6],
            oui: Some(ZTE_OUI),
            msg_type: hdr2.msg_type,
            payload: &pkt2,
            tlvs: Some(&tlvs2),
        };
        let ev2 = reg.translate_rx(&rx2).unwrap();
        assert_eq!(ev2.source_proto, "zte_oem");

        // 3. ZMesh-Ext v1 OUI 02:5A:4D -> zmesh_ext (score 96)
        let mut w3 = CmduWriter::new(CMDU_TOPO_RESPONSE, 3, FLAG_LAST_FRAG);
        w3.put_tlv(TLV_AL_MAC, &al).unwrap();
        ext_put_caps(
            &mut w3,
            &ExtCapsMsg {
                caps_bitmap: EXT_CAP_RADIO_CFG,
                role: 1,
                proto_mode: 1,
                backend_id: "zwrt".into(),
            },
            0,
        )
        .unwrap();
        let pkt3 = w3.finish();
        let (hdr3, tlvs3) = cmdu_parse(&pkt3).unwrap();
        let rx3 = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: al,
            dst_mac: [0xff; 6],
            oui: None,
            msg_type: hdr3.msg_type,
            payload: &pkt3,
            tlvs: Some(&tlvs3),
        };
        let ev3 = reg.translate_rx(&rx3).unwrap();
        assert_eq!(ev3.source_proto, "zmesh_ext");
        assert_eq!(ev3.node.profile_id, "zwrt");

        // 4. ZML2 -> zml2 (score 95)
        let mut w4 = CmduWriter::new(CMDU_VENDOR_SPECIFIC, 4, FLAG_LAST_FRAG);
        w4.put_vendor_tlv(&ZTE_OUI, b"ZML2\xf1\x00\x02{}").unwrap();
        let pkt4 = w4.finish();
        let (hdr4, tlvs4) = cmdu_parse(&pkt4).unwrap();
        let rx4 = RxFrame {
            ethertype: ZMESH_ETH_P_1905,
            src_mac: al,
            dst_mac: [0xff; 6],
            oui: Some(ZTE_OUI),
            msg_type: hdr4.msg_type,
            payload: &pkt4,
            tlvs: Some(&tlvs4),
        };
        let ev4 = reg.translate_rx(&rx4).unwrap();
        assert_eq!(ev4.source_proto, "zml2");

        let _ = (ZMESH_HOST_ACL_ALLOW, ZMESH_HOST_BSS_PRIMARY);
        let dump = reg.dump_json();
        assert!(dump.contains(r#""abi_version":4"#));
        assert!(dump.contains(r#""id":"easymesh""#));
        assert!(dump.contains(r#""id":"zte_oem""#));
        assert!(dump.contains(r#""id":"zmesh_ext""#));
        assert!(dump.contains(r#""id":"zml2""#));
    }
}
