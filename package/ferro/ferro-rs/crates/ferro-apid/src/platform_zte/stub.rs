// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Core graceful stub implementation for `platform_zte` when built without
//! the `platform-zte` Cargo feature (zero ZTE / ZWRT dependencies).

use std::fs;
use std::io;
use std::path::Path;

use ferro_common::rate_slots::HwClientReadback;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::ENOENT;

use super::{
    FttrCapabilityMatrix, NpuIp4Range, NpuIp6Range, NpuTunV2ApplyResp, NpuTunV2StatsResp,
    OltControllerStack, OltOwnershipSnapshot, PoeMe349Decoded, PonFactoryCache, PonShmSnapshot,
    ResolvedWanBinding, UsbWanOffloadKind, UsbWanProbe, WanBindResolveErr, WanFlushHwProg,
    WanFlushOutcome, NPU_TUN_PORT_WORDS,
};
use crate::live_hw::LivePonDetail;

pub fn npu_ctl_dev_present() -> bool {
    false
}

pub fn npu_get_clients() -> Option<Vec<HwClientReadback>> {
    None
}

pub fn wan_collect_phys(sysroot: Option<&Path>) -> Vec<String> {
    ferro_common::net::collect_wan_phys_ports(sysroot)
}

pub fn probe_usb_wan_offload(_sysroot: Option<&Path>) -> UsbWanProbe {
    let status = UsbWanOffloadKind::UnsupportedPlatformTopology;
    let reason = "zte_platform_not_compiled";
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("status", status.as_str());
    w.kv_bool("usb_wan_d22_supported", false);
    w.kv_null("board_compatible");
    w.kv_null("smac0_occupant_label");
    w.kv_null("smac0_dt_node");
    w.kv_bool("direct_multi_port", false);
    w.kv_bool("dsa_topology", false);
    w.kv_bool("patch435_debugfs_present", false);
    w.kv_str("forwarding_path", "cpu_linux_bridge_or_nat");
    w.kv_str("reason", reason);
    w.end_obj();
    UsbWanProbe {
        status,
        smac0_occupant_label: None,
        reason: reason.to_string(),
        raw_json: w.into_string(),
    }
}

pub fn wan_resolve_binding(
    sysroot: Option<&Path>,
    logical_wan: &str,
    opt_sid: Option<u16>,
) -> Result<ResolvedWanBinding, WanBindResolveErr> {
    if opt_sid == Some(0xffff) {
        return Err(WanBindResolveErr::Other(
            "pppoe_sid 0xffff is forbidden by Patch 749".to_string(),
        ));
    }
    let (ifindex, vlan_id) =
        ferro_common::net::resolve_generic_wan_binding(sysroot, logical_wan).unwrap_or((0, 0));
    Ok(ResolvedWanBinding {
        ifindex,
        vlan_id,
        pppoe_sid: opt_sid.unwrap_or(0),
    })
}

pub fn wan_flush_binding(
    logical_wan: &str,
    _board_id: &str,
    ifindex: u32,
    vlan_id: u16,
    pppoe_sid: u16,
) -> Result<WanFlushOutcome, String> {
    if ifindex > i32::MAX as u32 {
        return Err("ifindex out of range".to_string());
    }
    if vlan_id > 4094 {
        return Err("vlan_id must be in 0..=4094".to_string());
    }
    if pppoe_sid == 0xffff {
        return Err("pppoe_sid 0xffff is forbidden by Patch 749".to_string());
    }
    Ok(WanFlushOutcome {
        logical_wan_id: logical_wan.to_string(),
        ifindex,
        vlan_id,
        pppoe_sid,
        new_generation: 0,
        wanid_mask: 0,
        matched: 0,
        flushed: 0,
        convergence_str: "not_applicable".to_string(),
        short_status: "not_applicable",
        is_ok: true,
        hw_prog: WanFlushHwProg::NotApplicable,
    })
}

pub fn flush_wan_binding_for_iface(_iface: &str) {}

pub fn fttr_matrix_for_board(board_slug: &str) -> FttrCapabilityMatrix {
    FttrCapabilityMatrix::unsupported(
        board_slug,
        "FTTR Mini-OLT hardware adapter is not enabled in this FerroOS build",
    )
}

pub fn fttr_probe_matrix(sysroot: Option<&Path>) -> FttrCapabilityMatrix {
    let read_compat = |abs: &str| {
        let p = ferro_common::tx::resolve_sysroot_path(sysroot, abs);
        fs::read(p).ok()
    };
    let compat_raw = read_compat("/proc/device-tree/compatible")
        .or_else(|| read_compat("/sys/firmware/devicetree/base/compatible"));
    let slug = match compat_raw {
        Some(bytes) => {
            let joined = bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(",");
            if joined.trim().is_empty() {
                "device-tree-unavailable".to_string()
            } else {
                let lower = joined.to_ascii_lowercase();
                if lower.contains("g100p-17n6") {
                    "g100p-17n6".to_string()
                } else if lower.contains("g100p-17n3-256m") || lower.contains("g100p-17n3") {
                    "g100p-17n3-256m".to_string()
                } else if lower.contains("g100s-17n3") {
                    "g100s-17n3".to_string()
                } else if lower.contains("g7715v5") {
                    "g7715v5".to_string()
                } else {
                    joined.trim().to_string()
                }
            }
        }
        None => "device-tree-unavailable".to_string(),
    };
    FttrCapabilityMatrix::unsupported(
        slug,
        "FTTR Mini-OLT hardware adapter is not enabled in this FerroOS build",
    )
}

pub fn olt_inspect_ownership(_sysroot: Option<&Path>) -> OltOwnershipSnapshot {
    OltOwnershipSnapshot::empty()
}

pub fn olt_resolve_conflict(
    _sysroot: Option<&Path>,
    _winner: OltControllerStack,
) -> Result<(OltOwnershipSnapshot, String), String> {
    Err("ZTE FTTR OLT controller adapter not compiled in".to_string())
}

pub fn olt_clear_stale_lock(
    _sysroot: Option<&Path>,
    _stack: OltControllerStack,
) -> Result<bool, String> {
    Ok(false)
}

pub fn olt_disable_stack(
    _sysroot: Option<&Path>,
    _stack: OltControllerStack,
) -> Result<bool, String> {
    Ok(false)
}

pub fn fttr_omci_parse_poe_me349(
    _me_inst: u16,
    _attr_mask: u16,
    _bytes: &[u8],
) -> PoeMe349Decoded {
    PoeMe349Decoded {
        operational_enabled: false,
        current_power_mw: None,
        max_power_mw: Some(15_400),
        detection_status: "disabled".to_string(),
        power_class: "Class0".to_string(),
        power_class_label: "Class 0 (≤15.4W)".to_string(),
        power_priority: 0,
    }
}

pub fn fttr_omci_iptv_ext_vlan_rule_count(
    vlan_id: u16,
    _pbit: u8,
    mcast_vlan: Option<u16>,
) -> usize {
    match mcast_vlan {
        Some(mv) if mv != vlan_id && (1..=4094).contains(&mv) => 3,
        _ => 2,
    }
}

pub fn fttr_omci_validate_vlan_tagging_filter(vids: &[u16]) -> Result<(), String> {
    if vids.is_empty() || vids.len() > 12 {
        return Err("ME 84 VLAN 过滤表条目数必须在 1..=12 范围内".to_string());
    }
    for &v in vids {
        if v == 0 || v > 4094 {
            return Err(format!("ME 84 VLAN ID 超出有效范围 (1..=4094): {v}"));
        }
    }
    Ok(())
}

pub fn fetch_fttr_olt_live() -> Option<String> {
    None
}

pub fn pon_shm_snapshot(_now_ms: u64, _touch_viewer: bool) -> Option<PonShmSnapshot> {
    None
}

pub fn pon_ddm_and_diag() -> Option<LivePonDetail> {
    None
}

pub fn pon_is_n6(compat_path: &Path) -> bool {
    fs::read(compat_path)
        .is_ok_and(|bytes| bytes.split(|&b| b == 0).next() == Some(b"zte,g100p-17n6".as_slice()))
}

pub fn pon_sn_valid(sn: &str) -> bool {
    let b = sn.as_bytes();
    if b.len() == 16 {
        return b.iter().all(|c| c.is_ascii_hexdigit());
    }
    if b.len() == 12 {
        return b[..4].iter().all(|c| c.is_ascii_alphanumeric())
            && b[4..].iter().all(|c| c.is_ascii_hexdigit());
    }
    false
}

pub fn pon_parse_mode_name(tok: &str) -> Option<&'static str> {
    match tok.trim().to_ascii_lowercase().as_str() {
        "0" | "epon" | "epon-1g" | "1gepon" => Some("epon"),
        "1" | "10gepon" | "10gepon_asym" | "10gepon-asym" | "epon-10g" | "xepon" => {
            Some("10gepon_asym")
        }
        "4" | "10gepon_sym" | "10gepon-sym" | "10g-epon" => Some("10gepon_sym"),
        "6" | "gpon" | "2.5g-gpon" => Some("gpon"),
        "7" | "xgpon" | "xg-pon" | "10gpon" => Some("xgpon"),
        "8" | "xgspon" | "xgs-pon" => Some("xgspon"),
        _ => None,
    }
}

pub fn pon_factory_cache(_raw: &str) -> Option<PonFactoryCache> {
    None
}

pub fn live_sqm_status_json() -> Option<String> {
    None
}

pub fn live_lowlat_status_json() -> Option<String> {
    None
}

pub fn live_npu_status_json() -> Option<String> {
    None
}

pub fn live_mru_status_json() -> Option<String> {
    None
}

pub fn npu_flow_op_get() -> Option<bool> {
    Some(false)
}

#[allow(clippy::too_many_arguments)]
pub fn npu_tun_v2_apply_full(
    _mode: &str,
    _tun_dev: Option<&str>,
    _lan_dev: &str,
    _fakeip4_net: u32,
    _fakeip4_plen: u8,
    _fakeip6_hi: u64,
    _fakeip6_lo: u64,
    _fakeip6_plen: u8,
    _route_fwmark: u32,
    _bypass_v4: &[NpuIp4Range],
    _bypass_v6: &[NpuIp6Range],
    _port_bitmap: &[u32; NPU_TUN_PORT_WORDS],
) -> io::Result<NpuTunV2ApplyResp> {
    Err(io::Error::from_raw_os_error(ENOENT))
}

pub fn npu_tun_v2_disable() -> io::Result<()> {
    Ok(())
}

pub fn npu_tun_v2_get_stats() -> io::Result<NpuTunV2StatsResp> {
    Err(io::Error::from_raw_os_error(ENOENT))
}
