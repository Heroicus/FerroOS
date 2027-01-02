// SPDX-License-Identifier: GPL-2.0-only
//! Concrete ZTE ZX27913x / ZX279201 hardware implementation for `platform_zte`.

use std::fs;
use std::io;
use std::os::raw::c_void;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use ferro_common::rate_slots::HwClientReadback;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{
    close, connect, copy_str_to_buf, cstr_from_buf, ioctl_ptr, read, setsockopt, sockaddr_un,
    socket, socklen_t, timeval, write, AF_UNIX, EINTR, ENOENT, ENOTTY, EOPNOTSUPP, O_CLOEXEC,
    O_RDONLY, O_RDWR, SOCK_STREAM, SOL_SOCKET, SO_RCVTIMEO, SO_SNDTIMEO, OwnedFd,
};
use ferro_sys::sysfs::resolve_path;
use ferro_sys::uapi_npu::{
    zte_npu_clients_resp, ZteNpuFlowOpReq, ZteNpuIp4Range, ZteNpuIp6Range, ZteNpuTunV2Req,
    ZTE_NPU_CTL_DEV_PATH, ZTE_NPU_CTL_IOC_FLOW_OP, ZTE_NPU_CTL_IOC_TUN_CFG_V2,
    ZTE_NPU_CTL_MAX_CLIENTS, ZTE_NPU_CTL_VERSION, ZTE_NPU_FLOW_API_VERSION, ZTE_NPU_FLOW_OP_GET,
    ZTE_NPU_TUN_V2_F_DL_DIRECT, ZTE_NPU_TUN_V2_F_ENABLED, ZTE_NPU_TUN_V2_F_PPU_DPORT,
    ZTE_NPU_TUN_V2_F_ROUTE_FIB, ZTE_NPU_TUN_V2_OP_APPLY_FULL, ZTE_NPU_TUN_V2_OP_DISABLE,
    ZTE_NPU_TUN_V2_OP_GET_STATS, ZTE_NPU_TUN_V2_PORT_BYTES, ZTE_NPU_TUN_V2_PORT_WORDS,
    ZTE_NPU_TUN_V2_S_ACTIVE, ZTE_NPU_TUN_V2_S_DL_DIRECT_READY, ZTE_NPU_TUN_V2_S_PPU_DPORT_ARMED,
    ZTE_NPU_TUN_V2_S_PPU_TUN_ARMED,
};
use ferro_sys::uapi_pon::{
    zte_pon_diag_snap, zte_pon_info, ZTE_PON_DEV_PATH, ZTE_PON_IOC_GET_DIAG_SNAP,
    ZTE_PON_IOC_GET_INFO, ZTE_PON_MAX_FLOWS, ZTE_PON_VLAN_PUSH_ANI, ZTE_PON_VLAN_TRANSLATE,
};
use ferro_sys::uapi_shm::{
    zte_pon_shm, ZTE_PON_SHM_MAX_PORTS, ZTE_PON_SHM_PATH, ZTE_ZX201_LAN1_INDEX,
    ZTE_ZX201_PHY_VALID, ZTE_ZX201_READY_VALID, ZTE_ZX201_SPI_LINKS,
};
use zte_npu_ctl::fttr::{
    clear_stale_olt_owner_lock_with_root, disable_uci_stack_with_root,
    inspect_olt_ownership_with_root, probe_fttr_capabilities_with, resolve_olt_conflict_with_root,
    FttrBoardId as ZteFttrBoardId, FttrCapabilityMatrix as ZteFttrMatrix,
    FttrSupportTier as ZteFttrTier, OltControllerStack as ZteOltStack,
    OltOwnershipSnapshot as ZteOltOwnership,
};
use zte_npu_ctl::npu_ctl::{LinuxNpuCtl, NpuCtl};
use zte_npu_ctl::wan_ports::{
    collect_wan_phys_ports_with, flush_wan_binding, probe_usb_wan_offload_with,
    resolve_wan_binding_with_sid, FlushConvergenceState, RealTopologyFs, UsbWanOffload,
    WanBindingResolveError, WanLineIdentity,
};
use zte_pon_core::crypto::secure_zero;
use zte_pon_core::types::{
    auth_meaning_str, mode_to_str, onu_state_str, ZTE_PON_CALIB_STATE, ZTE_PON_SOCK_PATH,
};
use zte_pon_core::uci_cfg::io::cached_factory_info;
use zte_pon_core::uci_cfg::{load_uci_cfg, parse_factory_cache_str, read_bosa_ddm_raw};
use zwrt_olt::omci::{
    build_iptv_ext_vlan_rules, build_vlan_tagging_filter_payload, parse_poe_me349_attrs,
};

use super::{
    FttrCapabilityMatrix, FttrSupportTier, NpuIp4Range, NpuIp6Range, NpuTunV2ApplyResp,
    NpuTunV2StatsResp, OltControllerStack, OltOwnershipSnapshot, PoeMe349Decoded, PonFactoryCache,
    PonShmPort, PonShmSnapshot, ResolvedWanBinding, UsbWanOffloadKind, UsbWanProbe,
    WanBindResolveErr, WanFlushHwProg, WanFlushOutcome, NPU_TUN_PORT_WORDS,
};
use crate::live_hw::LivePonDetail;

const _: () = assert!(NPU_TUN_PORT_WORDS == ZTE_NPU_TUN_V2_PORT_WORDS);
const _: () = assert!(std::mem::size_of::<NpuIp4Range>() == std::mem::size_of::<ZteNpuIp4Range>());
const _: () = assert!(std::mem::size_of::<NpuIp6Range>() == std::mem::size_of::<ZteNpuIp6Range>());

fn topo_fs(sysroot: Option<&Path>) -> RealTopologyFs {
    match sysroot {
        Some(r) => RealTopologyFs::with_root(r.to_path_buf()),
        None => RealTopologyFs::new(),
    }
}

pub fn npu_ctl_dev_present() -> bool {
    Path::new(ZTE_NPU_CTL_DEV_PATH).exists()
}

pub fn npu_get_clients() -> Option<Vec<HwClientReadback>> {
    if !Path::new(ZTE_NPU_CTL_DEV_PATH).exists() {
        return None;
    }
    let mut resp = Box::new(zte_npu_clients_resp::default());
    resp.version = ZTE_NPU_CTL_VERSION;
    LinuxNpuCtl::new().get_clients(&mut resp).ok()?;
    let cnt = (resp.count as usize).min(ZTE_NPU_CTL_MAX_CLIENTS);
    let mut out = Vec::with_capacity(cnt);
    for ce in &resp.entries[..cnt] {
        out.push(HwClientReadback {
            mac: ce.mac,
            slot: ce.slot,
            programmed: ce.programmed != 0,
            error: ce.error,
            burst_bytes: ce.burst_bytes,
            upload_bps: ce.upload_bps,
            download_bps: ce.download_bps,
        });
    }
    Some(out)
}

pub fn wan_collect_phys(sysroot: Option<&Path>) -> Vec<String> {
    let compat_path =
        ferro_common::tx::resolve_sysroot_path(sysroot, "/proc/device-tree/compatible");
    let is_non_zte_dt = fs::read(compat_path)
        .map(|b| {
            let s = String::from_utf8_lossy(&b).to_ascii_lowercase();
            !s.trim_matches('\0').trim().is_empty() && !s.contains("zte,")
        })
        .unwrap_or(false);
    if is_non_zte_dt {
        return ferro_common::net::collect_wan_phys_ports(sysroot);
    }
    let fs_ops = topo_fs(sysroot);
    let phys = collect_wan_phys_ports_with(&fs_ops);
    let cnt = (phys.count as usize).min(phys.ifnames.len());
    (0..cnt)
        .map(|i| cstr_from_buf(&phys.ifnames[i]).to_string())
        .collect()
}

pub fn probe_usb_wan_offload(sysroot: Option<&Path>) -> UsbWanProbe {
    let fs_ops = topo_fs(sysroot);
    let rep = probe_usb_wan_offload_with(&fs_ops);
    let status = match rep.status {
        UsbWanOffload::UnsupportedSmac0InUse => UsbWanOffloadKind::UnsupportedSmac0InUse,
        UsbWanOffload::UnsupportedPlatformTopology => {
            UsbWanOffloadKind::UnsupportedPlatformTopology
        }
        UsbWanOffload::SupportedD22Active => UsbWanOffloadKind::SupportedD22Active,
        UsbWanOffload::SupportedD22Available => UsbWanOffloadKind::SupportedD22Available,
        UsbWanOffload::Unknown => UsbWanOffloadKind::Unknown,
    };
    let raw_json = rep.to_json();
    UsbWanProbe {
        status,
        smac0_occupant_label: rep.smac0_occupant_label,
        reason: rep.reason,
        raw_json,
    }
}

pub fn wan_resolve_binding(
    sysroot: Option<&Path>,
    logical_wan: &str,
    opt_sid: Option<u16>,
) -> Result<ResolvedWanBinding, WanBindResolveErr> {
    let fs_ops = topo_fs(sysroot);
    match resolve_wan_binding_with_sid(&fs_ops, logical_wan, opt_sid) {
        Ok(b) => Ok(ResolvedWanBinding {
            ifindex: b.ifindex,
            vlan_id: b.vlan_id,
            pppoe_sid: b.pppoe_sid,
        }),
        Err(WanBindingResolveError::AmbiguousSharedBindingNeedsSid {
            logical_wan,
            lower_device,
            vlan_id,
            peers,
        }) => Err(WanBindResolveErr::AmbiguousSharedBindingNeedsSid {
            logical_wan,
            lower_device,
            vlan_id,
            peers,
        }),
        Err(e) => Err(WanBindResolveErr::Other(e.to_string())),
    }
}

pub fn wan_flush_binding(
    logical_wan: &str,
    board_id: &str,
    ifindex: u32,
    vlan_id: u16,
    pppoe_sid: u16,
) -> Result<WanFlushOutcome, String> {
    let mut identity = WanLineIdentity {
        logical_wan_id: logical_wan.to_string(),
        board_id: board_id.to_string(),
        lower_device: logical_wan.to_string(),
        lower_ifindex: ifindex,
        vlan_id,
        pppoe_session_id: pppoe_sid,
        connection_generation: 1,
        routing_table: 100,
        policy_generation: 1,
        observed_wanid_mask: 0,
    };
    let ctl = LinuxNpuCtl::new();
    let outcome = flush_wan_binding(&mut identity, &ctl, true).map_err(|e| e.to_string())?;
    let (short_status, hw_prog) = match outcome.convergence {
        FlushConvergenceState::NoActiveFlows => ("no_active_flows", WanFlushHwProg::True),
        FlushConvergenceState::FlushedResyncPending => ("flushed", WanFlushHwProg::True),
        FlushConvergenceState::PartialFlushDegraded { .. } => {
            (outcome.convergence.as_str(), WanFlushHwProg::False)
        }
        FlushConvergenceState::UnsupportedByKernel
        | FlushConvergenceState::AmbiguousBindingSkipped
        | FlushConvergenceState::Failed { .. } => {
            (outcome.convergence.as_str(), WanFlushHwProg::Unknown)
        }
    };
    Ok(WanFlushOutcome {
        logical_wan_id: outcome.logical_wan_id,
        ifindex: outcome.ifindex,
        vlan_id: outcome.vlan_id,
        pppoe_sid: outcome.pppoe_sid,
        new_generation: outcome.new_generation,
        wanid_mask: outcome.wanid_mask,
        matched: outcome.matched,
        flushed: outcome.flushed,
        convergence_str: outcome.convergence.as_str().to_string(),
        short_status,
        is_ok: outcome.convergence.is_ok(),
        hw_prog,
    })
}

pub fn flush_wan_binding_for_iface(iface: &str) {
    let _ = zte_npu_ctl::flush_wan_binding_for_iface(iface);
}

fn map_fttr_tier(t: ZteFttrTier) -> FttrSupportTier {
    match t {
        ZteFttrTier::ExperimentalUni56 => FttrSupportTier::ExperimentalUni56,
        ZteFttrTier::Unsupported => FttrSupportTier::Unsupported,
    }
}

fn map_fttr_matrix(m: ZteFttrMatrix) -> FttrCapabilityMatrix {
    let raw_json = m.to_json();
    let slug = match &m.board_id {
        ZteFttrBoardId::G100s17n3 => "g100s-17n3".to_string(),
        ZteFttrBoardId::G100p17n3_256m => "g100p-17n3-256m".to_string(),
        ZteFttrBoardId::G100p17n6 => "g100p-17n6".to_string(),
        ZteFttrBoardId::G7715v5 => "g7715v5".to_string(),
        ZteFttrBoardId::Unknown(s) => s.clone(),
    };
    FttrCapabilityMatrix {
        board_id_slug: slug,
        support_tier: map_fttr_tier(m.support_tier),
        board_vid: m.board_vid,
        companion_chip: m.companion_chip,
        optical_i2c_bus: m.optical_i2c_bus,
        vlan_aware_tx: m.vlan_aware_tx,
        user_facing_note: m.user_facing_note,
        raw_json,
    }
}

pub fn fttr_matrix_for_board(board_slug: &str) -> FttrCapabilityMatrix {
    let id = match board_slug {
        "g100s-17n3" => ZteFttrBoardId::G100s17n3,
        "g100p-17n3-256m" => ZteFttrBoardId::G100p17n3_256m,
        "g100p-17n6" => ZteFttrBoardId::G100p17n6,
        "g7715v5" => ZteFttrBoardId::G7715v5,
        other => ZteFttrBoardId::Unknown(other.to_string()),
    };
    map_fttr_matrix(ZteFttrMatrix::for_board(id))
}

pub fn fttr_probe_matrix(sysroot: Option<&Path>) -> FttrCapabilityMatrix {
    let fs_ops = topo_fs(sysroot);
    map_fttr_matrix(probe_fttr_capabilities_with(&fs_ops))
}

fn map_olt_stack_from(s: ZteOltStack) -> OltControllerStack {
    match s {
        ZteOltStack::ZteFttrd => OltControllerStack::ZteFttrd,
        ZteOltStack::ZwrtOlt => OltControllerStack::ZwrtOlt,
        ZteOltStack::ZteMiniolt => OltControllerStack::ZteMiniolt,
    }
}

fn map_olt_stack_to(s: OltControllerStack) -> ZteOltStack {
    match s {
        OltControllerStack::ZteFttrd => ZteOltStack::ZteFttrd,
        OltControllerStack::ZwrtOlt => ZteOltStack::ZwrtOlt,
        OltControllerStack::ZteMiniolt => ZteOltStack::ZteMiniolt,
    }
}

fn map_olt_ownership(o: ZteOltOwnership) -> OltOwnershipSnapshot {
    let raw_json = o.to_json();
    OltOwnershipSnapshot {
        active_owner: o.active_owner.map(map_olt_stack_from),
        enabled_in_uci: o
            .enabled_in_uci
            .into_iter()
            .map(map_olt_stack_from)
            .collect(),
        legacy_locks_present: o
            .legacy_locks_present
            .into_iter()
            .map(map_olt_stack_from)
            .collect(),
        holder_alive: o.holder_alive,
        holder_pid: o.holder_pid,
        peripheral_device: o.peripheral_device,
        has_conflict: o.has_conflict,
        optical_safety_decoupled_from_web: o.optical_safety_decoupled_from_web,
        raw_json,
    }
}

pub fn olt_inspect_ownership(sysroot: Option<&Path>) -> OltOwnershipSnapshot {
    map_olt_ownership(inspect_olt_ownership_with_root(sysroot))
}

pub fn olt_resolve_conflict(
    sysroot: Option<&Path>,
    winner: OltControllerStack,
) -> Result<(OltOwnershipSnapshot, String), String> {
    let res = resolve_olt_conflict_with_root(sysroot, map_olt_stack_to(winner))
        .map_err(|e| e.to_string())?;
    let json = res.to_json();
    Ok((map_olt_ownership(res.snapshot), json))
}

pub fn olt_clear_stale_lock(
    sysroot: Option<&Path>,
    stack: OltControllerStack,
) -> Result<bool, String> {
    clear_stale_olt_owner_lock_with_root(sysroot, map_olt_stack_to(stack))
        .map_err(|e| e.to_string())
}

pub fn olt_disable_stack(
    sysroot: Option<&Path>,
    stack: OltControllerStack,
) -> Result<bool, String> {
    disable_uci_stack_with_root(sysroot, map_olt_stack_to(stack)).map_err(|e| e.to_string())
}

pub fn fttr_omci_parse_poe_me349(
    me_inst: u16,
    attr_mask: u16,
    bytes: &[u8],
) -> PoeMe349Decoded {
    let decoded = parse_poe_me349_attrs(me_inst, attr_mask, bytes);
    PoeMe349Decoded {
        operational_enabled: decoded.operational_enabled,
        current_power_mw: decoded.current_power_mw,
        max_power_mw: decoded.max_power_mw,
        detection_status: decoded.detection_status.as_str().to_string(),
        power_class: format!("{:?}", decoded.power_class),
        power_class_label: decoded.power_class.label().to_string(),
        power_priority: decoded.power_priority,
    }
}

pub fn fttr_omci_iptv_ext_vlan_rule_count(
    vlan_id: u16,
    pbit: u8,
    mcast_vlan: Option<u16>,
) -> usize {
    build_iptv_ext_vlan_rules(vlan_id, pbit, mcast_vlan).len()
}

pub fn fttr_omci_validate_vlan_tagging_filter(vids: &[u16]) -> Result<(), String> {
    build_vlan_tagging_filter_payload(vids)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn fetch_fttr_olt_live() -> Option<String> {
    zwrt_olt::status_json()
}

// ---------------------------------------------------------------------------
// PON SHM & live /dev/zte-pon detail
// ---------------------------------------------------------------------------
struct CachedShm {
    reader: Option<zte_pon_core::pon_shm::ShmReader>,
    ino: u64,
}

fn project_pon_shm(s: &zte_pon_shm) -> PonShmSnapshot {
    let count = (s.port_count as usize).min(ZTE_PON_SHM_MAX_PORTS).max(1);
    let mut ports = Vec::with_capacity(count);
    for pt in &s.ports[..count] {
        ports.push(PonShmPort {
            name: cstr_from_buf(&pt.name).to_string(),
            cap: cstr_from_buf(&pt.cap).to_string(),
            duplex: cstr_from_buf(&pt.duplex).to_string(),
            present: pt.present != 0,
            up: pt.up != 0,
            speed_mbps: pt.speed_mbps,
            rx_bps: pt.rx_bps,
            tx_bps: pt.tx_bps,
            rx_bytes: pt.rx_bytes,
            tx_bytes: pt.tx_bytes,
        });
    }
    let links = s.npu_zx201_flags;
    let lan1 = &s.ports[ZTE_ZX201_LAN1_INDEX];
    let zx201_speed_mbps = if (links & ZTE_ZX201_SPI_LINKS) != 0 && lan1.speed_mbps > 0 {
        Some(lan1.speed_mbps as u64)
    } else {
        None
    };
    let zx201_lan1_up_valid =
        (links & ZTE_ZX201_SPI_LINKS) == 0 || (links & ZTE_ZX201_PHY_VALID) != 0;

    PonShmSnapshot {
        sys_uptime_sec: s.sys_uptime_sec as u64,
        sys_cpu_cur_khz: s.sys_cpu_cur_khz as u64,
        sys_cpu_max_khz: s.sys_cpu_max_khz as u64,
        sys_cpu_gov: cstr_from_buf(&s.sys_cpu_gov).to_string(),
        sys_load1: cstr_from_buf(&s.sys_load1).to_string(),
        sys_mem_total_kb: s.sys_mem_total_kb,
        sys_mem_used_kb: s.sys_mem_used_kb,
        sys_mem_avail_kb: s.sys_mem_avail_kb,
        sys_zram_total_kb: s.sys_zram_total_kb,
        sys_zram_used_kb: s.sys_zram_used_kb,
        sys_temp_cpu_x10: s.sys_temp_cpu_x10,
        sys_temp_wifi5_x10: s.sys_temp_wifi5_x10,
        sys_temp_wifi24_x10: s.sys_temp_wifi24_x10,
        opt_valid_ddm: s.opt_valid_ddm != 0,
        opt_temp_x100: s.opt_temp_x100,
        opt_rx_dbm_x100: s.opt_rx_dbm_x100,
        opt_tx_dbm_x100: s.opt_tx_dbm_x100,
        opt_bias_ua10: s.opt_bias_ua10,
        drv_present: s.drv_present != 0,
        mode_str: cstr_from_buf(&s.mode_str).to_string(),
        onu_state_str: cstr_from_buf(&s.onu_state_str).to_string(),
        onu_state_num: s.onu_state_num,
        olt_vendor_id: cstr_from_buf(&s.olt_vendor_id).to_string(),
        fac_vendor_id: cstr_from_buf(&s.fac_vendor_id).to_string(),
        onu_id_str: cstr_from_buf(&s.onu_id_str).to_string(),
        eqd: s.eqd,
        service_ready: s.service_ready != 0,
        loid_auth_status: s.loid_auth_status,
        pond_auth_status: s.pond_auth_status,
        npu_flow_offload: s.npu_flow_offload != 0,
        npu_flow_offload_hw: s.npu_flow_offload_hw != 0,
        npu_fullcone: s.npu_fullcone,
        npu_zcam_used: s.npu_zcam_used,
        zx201_ready_valid: (links & ZTE_ZX201_READY_VALID) != 0,
        zx201_ready: s.npu_zx201_ready != 0,
        zx201_speed_mbps,
        zx201_lan1_up_valid,
        zx201_lan1_index: ZTE_ZX201_LAN1_INDEX,
        ports,
    }
}

pub fn pon_shm_snapshot(now_ms: u64, touch_viewer: bool) -> Option<PonShmSnapshot> {
    static RW_SHM: OnceLock<Mutex<CachedShm>> = OnceLock::new();
    static RO_SHM: OnceLock<Mutex<CachedShm>> = OnceLock::new();
    let lock = if touch_viewer { &RW_SHM } else { &RO_SHM };
    let mtx = lock.get_or_init(|| {
        Mutex::new(CachedShm {
            reader: None,
            ino: 0,
        })
    });
    let meta_ino = fs::metadata(ZTE_PON_SHM_PATH).ok().map(|m| m.ino())?;
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    if g.reader.is_none() || g.ino != meta_ino {
        g.reader = zte_pon_core::pon_shm::ShmReader::open(ZTE_PON_SHM_PATH, touch_viewer).ok();
        g.ino = meta_ino;
    }
    let reader = g.reader.as_ref()?;
    let snap = reader.read_snapshot()?;
    if touch_viewer {
        if snap.mono_ms != 0 && now_ms.saturating_sub(snap.mono_ms) <= 60_000 {
            reader.touch_viewer_ms(now_ms);
            Some(project_pon_shm(&snap))
        } else {
            None
        }
    } else {
        Some(project_pon_shm(&snap))
    }
}

fn clean_cli_dash(s: &str) -> String {
    let t = s.trim();
    if t.is_empty() || t == "-" || t.eq_ignore_ascii_case("n/a") || t.eq_ignore_ascii_case("none") {
        String::new()
    } else {
        t.to_string()
    }
}

fn mw_to_dbm(mw: f64) -> f64 {
    if mw <= 0.0001 {
        -40.0
    } else {
        10.0 * mw.log10()
    }
}

fn read_bosa_model_name() -> String {
    let mut chip = if ferro_sys::pon::is_n6(Path::new("/proc/device-tree/compatible")) {
        "unknown".to_string()
    } else {
        "GN28L96/97".to_string()
    };
    if let Ok(body) = fs::read_to_string(ZTE_PON_CALIB_STATE) {
        for line in body.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let v = v.trim();
            if !v.is_empty() && matches!(k, "calib_chip" | "chip") {
                chip = v.to_string();
            }
        }
    }
    if chip.is_empty() {
        "BOSA".to_string()
    } else {
        clean_cli_dash(&chip)
    }
}

fn is_valid_json_obj(s: &str) -> bool {
    let t = s.trim();
    t.len() >= 2 && t.starts_with('{') && t.ends_with('}')
}

fn query_pond_ipc_json(cmd: &str) -> Option<String> {
    let fd = unsafe { socket(AF_UNIX, SOCK_STREAM, 0) };
    if fd < 0 {
        return None;
    }
    let tv = timeval {
        tv_sec: 1,
        tv_usec: 0,
    };
    unsafe {
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const timeval as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
        let _ = setsockopt(
            fd,
            SOL_SOCKET,
            SO_SNDTIMEO,
            &tv as *const timeval as *const c_void,
            std::mem::size_of::<timeval>() as socklen_t,
        );
    }
    let mut sun = sockaddr_un::default();
    copy_str_to_buf(&mut sun.sun_path, ZTE_PON_SOCK_PATH);
    if unsafe {
        connect(
            fd,
            &sun as *const sockaddr_un as *const c_void,
            std::mem::size_of::<sockaddr_un>() as socklen_t,
        )
    } < 0
    {
        unsafe { close(fd) };
        return None;
    }

    let bytes = cmd.as_bytes();
    let mut sent = 0usize;
    while sent < bytes.len() {
        let w = unsafe {
            write(
                fd,
                bytes[sent..].as_ptr() as *const c_void,
                bytes.len() - sent,
            )
        };
        if w > 0 {
            sent += w as usize;
        } else if w < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            unsafe { close(fd) };
            return None;
        }
    }

    let mut resp = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let mut read_err = false;
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n > 0 {
            resp.extend_from_slice(&buf[..n as usize]);
            if resp.len() > 262_144 {
                read_err = true;
                break;
            }
        } else if n == 0 {
            break;
        } else if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
            continue;
        } else {
            read_err = true;
            break;
        }
    }
    unsafe { close(fd) };
    if read_err {
        return None;
    }
    let s = String::from_utf8(resp).ok()?;
    let trimmed = s.trim();
    is_valid_json_obj(trimmed).then(|| trimmed.to_string())
}

fn format_kernel_datapath_fallback(info: &zte_pon_info, snap: &zte_pon_diag_snap) -> String {
    let cnt = (snap.flow_count as usize).min(ZTE_PON_MAX_FLOWS);
    let mut j = JsonWriter::with_capacity(512);
    j.begin_obj();
    j.kv_bool("service_ready", info.service_ready != 0);
    j.kv_str("source", "kernel");
    j.kv_u64("count", cnt as u64);
    j.key_arr("candidates");
    for f in &snap.flows[..cnt] {
        let compat_vid = if (1..=4094).contains(&f.uni_vid) {
            f.uni_vid
        } else if (1..=4094).contains(&f.ani_vid) {
            f.ani_vid
        } else {
            4096
        };
        let vlan_act_str = match f.vlan_act {
            ZTE_PON_VLAN_TRANSLATE => "translate",
            ZTE_PON_VLAN_PUSH_ANI => "push_ani",
            _ => "pass",
        };
        j.begin_obj();
        j.kv_u64("alloc_id", f.alloc_id as u64);
        j.kv_u64("gem_id", f.gem_id as u64);
        j.kv_u64("tcont", f.tcont_idx as u64);
        j.kv_u64("vlan_id", compat_vid as u64);
        j.kv_u64("uni_vid", f.uni_vid as u64);
        j.kv_u64("ani_vid", f.ani_vid as u64);
        j.kv_u64("vlan_act", f.vlan_act as u64);
        j.kv_str("vlan_act_str", vlan_act_str);
        j.kv_null("pbit_mask");
        j.kv_bool("multicast", f.multicast != 0);
        j.kv_bool("aes_enable", f.aes_enable != 0);
        j.end_obj();
    }
    j.end_arr();
    j.end_obj();
    j.into_string()
}

pub fn pon_ddm_and_diag() -> Option<LivePonDetail> {
    let fd = OwnedFd::open(ZTE_PON_DEV_PATH, O_RDONLY | O_CLOEXEC, 0).ok()?;
    let mut info = zte_pon_info::default();
    ioctl_ptr(fd.raw(), ZTE_PON_IOC_GET_INFO, &mut info).ok()?;

    let mut fac = cached_factory_info().unwrap_or_default();
    let mut ucfg = load_uci_cfg(
        Some("/etc/config/pon"),
        Some("/etc/config/zte-pon"),
        Some(&fac),
    )
    .unwrap_or_default();

    let netdev = if ucfg.netdev.is_empty() {
        "pon".to_string()
    } else {
        ucfg.netdev.clone()
    };
    let i2c_bus = ucfg.i2c_bus;

    unsafe {
        secure_zero(fac.loid_passwd.as_bytes_mut());
        secure_zero(fac.regid.as_bytes_mut());
        secure_zero(ucfg.loid_passwd.as_bytes_mut());
        secure_zero(ucfg.regid.as_bytes_mut());
    }

    let raw_label = onu_state_str(info.onu_state, info.pon_mode);
    let o_state_label = clean_cli_dash(raw_label);
    let o_state = clean_cli_dash(raw_label.split_ascii_whitespace().next().unwrap_or(""));

    let mut out = LivePonDetail {
        mode: clean_cli_dash(mode_to_str(info.pon_mode)),
        o_state,
        o_state_label,
        tx_laser: Some(info.tx_enabled != 0),
        los: Some(info.rx_los != 0),
        pll_lock: Some(info.pll_locked != 0),
        cdr_lock: Some(info.cdr_locked != 0),
        sync_lock: Some(info.ds_synced != 0),
        onu_id: Some(info.onu_id as u64),
        eqd: Some(info.eqd as u64),
        active_sn: clean_cli_dash(cstr_from_buf(&info.sn)),
        active_loid: clean_cli_dash(cstr_from_buf(&info.loid)),
        auth_status: if info.loid_auth_status == 0xff {
            "unreported".to_string()
        } else {
            clean_cli_dash(auth_meaning_str(info.loid_auth_status as i32))
        },
        bosa_model: read_bosa_model_name(),
        ..LivePonDetail::default()
    };

    if let (Some(a2), _) = read_bosa_ddm_raw(Some(i2c_bus)) {
        let temp_raw = i16::from_be_bytes([a2[0], a2[1]]);
        let vcc_raw = u16::from_be_bytes([a2[2], a2[3]]);
        let bias_raw = u16::from_be_bytes([a2[4], a2[5]]);
        let tx_raw = u16::from_be_bytes([a2[6], a2[7]]);
        let rx_raw = u16::from_be_bytes([a2[8], a2[9]]);

        let temp_c = (temp_raw as f64) / 256.0;
        let vcc_v = (vcc_raw as f64) * 0.0001;
        let bias_ma = (bias_raw as f64) * 0.002;
        let tx_dbm = mw_to_dbm((tx_raw as f64) * 0.0001);
        let rx_dbm = mw_to_dbm((rx_raw as f64) * 0.0001);

        out.rx_dbm = rx_dbm.is_finite().then_some(rx_dbm);
        out.tx_dbm = tx_dbm.is_finite().then_some(tx_dbm);
        out.bias_ma = bias_ma.is_finite().then_some(bias_ma);
        out.temp_c = temp_c.is_finite().then_some(temp_c);
        out.voltage_v = vcc_v.is_finite().then_some(vcc_v);
    }

    let base_net = format!("/sys/class/net/{netdev}");
    if Path::new(&base_net).exists() {
        out.pon_mac = fs::read_to_string(format!("{base_net}/address"))
            .ok()
            .map(|m| clean_cli_dash(&m))
            .unwrap_or_default();
        out.pon_rx_pkts = Some(
            fs::read_to_string(format!("{base_net}/statistics/rx_packets"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0),
        );
        out.pon_tx_pkts = Some(
            fs::read_to_string(format!("{base_net}/statistics/tx_packets"))
                .ok()
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(0),
        );
    } else {
        out.pon_rx_pkts = Some(0);
        out.pon_tx_pkts = Some(0);
    }

    out.daemon_status_json = query_pond_ipc_json("STATUS\n");
    out.daemon_datapath_json = query_pond_ipc_json("DATAPATH\n").or_else(|| {
        let mut snap = Box::new(zte_pon_diag_snap::default());
        ioctl_ptr(fd.raw(), ZTE_PON_IOC_GET_DIAG_SNAP, snap.as_mut())
            .ok()
            .map(|_| format_kernel_datapath_fallback(&info, &snap))
    });

    Some(out)
}

pub fn pon_is_n6(compat_path: &Path) -> bool {
    ferro_sys::pon::is_n6(compat_path)
}

pub fn pon_sn_valid(sn: &str) -> bool {
    ferro_sys::pon::valid_sn(sn)
}

pub fn pon_parse_mode_name(tok: &str) -> Option<&'static str> {
    ferro_sys::pon::parse_mode(tok).map(ferro_sys::pon::mode_name)
}

pub fn pon_factory_cache(raw: &str) -> Option<PonFactoryCache> {
    let f = parse_factory_cache_str(raw)?;
    Some(PonFactoryCache {
        valid: f.valid,
        sn: f.sn,
        model: f.model,
        hw_ver: f.hw_ver,
        vendor_id: f.vendor_id,
        vssn: f.vssn,
        mac: f.mac,
        param_part: f.param_part,
    })
}

// ---------------------------------------------------------------------------
// Live status JSON adapters
// ---------------------------------------------------------------------------
pub fn live_sqm_status_json() -> Option<String> {
    zte_sqm_ctl::json_views::status_json_linux()
}

pub fn live_lowlat_status_json() -> Option<String> {
    Some(zte_npu_ctl::lowlat::status_json())
}

pub fn live_npu_status_json() -> Option<String> {
    Some(zte_sqm_helpers::npu_status::status_json())
}

pub fn live_mru_status_json() -> Option<String> {
    Some(zte_sqm_helpers::mru::status_json())
}

// ---------------------------------------------------------------------------
// NPU Flow Op GET & TUN v2 ioctl
// ---------------------------------------------------------------------------
pub fn npu_flow_op_get() -> Option<bool> {
    match OwnedFd::open(ZTE_NPU_CTL_DEV_PATH, O_RDONLY | O_CLOEXEC, 0) {
        Ok(fd) => {
            let mut req = ZteNpuFlowOpReq {
                version: ZTE_NPU_FLOW_API_VERSION,
                op: ZTE_NPU_FLOW_OP_GET,
                ..Default::default()
            };
            match ioctl_ptr(fd.raw(), ZTE_NPU_CTL_IOC_FLOW_OP, &mut req) {
                Ok(_) => Some(true),
                Err(e) => match e.raw_os_error() {
                    Some(ENOENT) => Some(true),
                    Some(ENOTTY | EOPNOTSUPP) => Some(false),
                    _ => None,
                },
            }
        }
        Err(e) if e.raw_os_error() == Some(ENOENT) => Some(false),
        Err(_) => None,
    }
}

fn ioctl_tun_v2(req: &mut ZteNpuTunV2Req, read_only_ok: bool) -> io::Result<()> {
    let dev_path = resolve_path(ZTE_NPU_CTL_DEV_PATH);
    if !dev_path.exists() {
        return Err(io::Error::from_raw_os_error(ENOENT));
    }
    let dev_s = dev_path.to_string_lossy();
    let fd = if read_only_ok {
        OwnedFd::open(&dev_s, O_RDONLY | O_CLOEXEC, 0)
            .or_else(|_| OwnedFd::open(&dev_s, O_RDWR | O_CLOEXEC, 0))?
    } else {
        OwnedFd::open(&dev_s, O_RDWR | O_CLOEXEC, 0)?
    };
    for attempt in 0..3 {
        match ioctl_ptr(fd.raw(), ZTE_NPU_CTL_IOC_TUN_CFG_V2, req) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted && attempt < 2 => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

#[allow(clippy::too_many_arguments)]
pub fn npu_tun_v2_apply_full(
    mode: &str,
    tun_dev: Option<&str>,
    lan_dev: &str,
    fakeip4_net: u32,
    fakeip4_plen: u8,
    fakeip6_hi: u64,
    fakeip6_lo: u64,
    fakeip6_plen: u8,
    route_fwmark: u32,
    bypass_v4: &[NpuIp4Range],
    bypass_v6: &[NpuIp6Range],
    port_bitmap: &[u32; NPU_TUN_PORT_WORDS],
) -> io::Result<NpuTunV2ApplyResp> {
    let v4: Vec<ZteNpuIp4Range> = bypass_v4
        .iter()
        .map(|r| ZteNpuIp4Range {
            start_host: r.start_host,
            end_host: r.end_host,
        })
        .collect();
    let v6: Vec<ZteNpuIp6Range> = bypass_v6
        .iter()
        .map(|r| ZteNpuIp6Range {
            start_hi: r.start_hi,
            start_lo: r.start_lo,
            end_hi: r.end_hi,
            end_lo: r.end_lo,
        })
        .collect();
    let mut req = ZteNpuTunV2Req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_TUN_V2_OP_APPLY_FULL,
        route_fwmark,
        fakeip4_net,
        fakeip4_plen,
        fakeip6_hi,
        fakeip6_lo,
        fakeip6_plen,
        bypass_v4_count: v4.len() as u32,
        bypass_v4_ptr: if v4.is_empty() { 0 } else { v4.as_ptr() as u64 },
        bypass_v6_count: v6.len() as u32,
        bypass_v6_ptr: if v6.is_empty() { 0 } else { v6.as_ptr() as u64 },
        port_bitmap_bytes: ZTE_NPU_TUN_V2_PORT_BYTES,
        port_bitmap_ptr: port_bitmap.as_ptr() as u64,
        ..Default::default()
    };
    if matches!(mode, "tun" | "mixed") && tun_dev.is_some() {
        req.flags = ZTE_NPU_TUN_V2_F_ENABLED
            | ZTE_NPU_TUN_V2_F_ROUTE_FIB
            | ZTE_NPU_TUN_V2_F_DL_DIRECT
            | ZTE_NPU_TUN_V2_F_PPU_DPORT;
    }
    if let Some(dev) = tun_dev {
        copy_str_to_buf(&mut req.tun_name, dev);
    }
    copy_str_to_buf(&mut req.lan_name, lan_dev);
    ioctl_tun_v2(&mut req, false)?;
    Ok(NpuTunV2ApplyResp {
        active: (req.status_flags & ZTE_NPU_TUN_V2_S_ACTIVE) != 0,
        ppu_tun_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_TUN_ARMED) != 0,
        ppu_dport_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_DPORT_ARMED) != 0,
        dl_direct_ready: (req.status_flags & ZTE_NPU_TUN_V2_S_DL_DIRECT_READY) != 0,
    })
}

pub fn npu_tun_v2_disable() -> io::Result<()> {
    if !resolve_path(ZTE_NPU_CTL_DEV_PATH).exists() {
        return Ok(());
    }
    let mut req = ZteNpuTunV2Req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_TUN_V2_OP_DISABLE,
        ..Default::default()
    };
    ioctl_tun_v2(&mut req, false)
}

pub fn npu_tun_v2_get_stats() -> io::Result<NpuTunV2StatsResp> {
    if !resolve_path(ZTE_NPU_CTL_DEV_PATH).exists() {
        return Err(io::Error::from_raw_os_error(ENOENT));
    }
    let mut req = ZteNpuTunV2Req {
        version: ZTE_NPU_CTL_VERSION,
        op: ZTE_NPU_TUN_V2_OP_GET_STATS,
        ..Default::default()
    };
    ioctl_tun_v2(&mut req, true)?;
    Ok(NpuTunV2StatsResp {
        active: (req.status_flags & ZTE_NPU_TUN_V2_S_ACTIVE) != 0,
        ppu_tun_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_TUN_ARMED) != 0,
        ppu_dport_armed: (req.status_flags & ZTE_NPU_TUN_V2_S_PPU_DPORT_ARMED) != 0,
        dl_direct_ready: (req.status_flags & ZTE_NPU_TUN_V2_S_DL_DIRECT_READY) != 0,
        rx_fakeip_hits: req.rx_fakeip_hits,
        rx_route_hits: req.rx_route_hits,
        rx_dport_bypasses: req.rx_dport_bypasses,
        rx_cn_acl_bypasses: req.rx_cn_acl_bypasses,
        tx_dl_direct_pkts: req.tx_dl_direct_pkts,
    })
}
