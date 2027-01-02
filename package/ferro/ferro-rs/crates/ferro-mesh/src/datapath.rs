// SPDX-License-Identifier: GPL-2.0-only
//! Sub-millisecond L0 Reactive Roaming Datapath Engine.
//!
//! Combines:
//! 1. `NETLINK_ROUTE` (`RTNLGRP_NEIGH | RTNLGRP_LINK`) bridge FDB move monitoring +
//!    `ferro_netd::netlink::read_bridge_fdb()` (`/sys/class/net/<br>/brforward`) lookup
//! 2. 32-slot, 250 ms `(sta_mac, new_bssid, new_ifindex)` idempotency cache
//! 3. Native `<40 us` `RTM_DELNEIGH` (`AF_BRIDGE`, `NTF_MASTER` + `NTF_SELF`) on `old_ifindex`
//! 4. Direct ZX279133 NPU ioctl `/dev/zx279133-ctl` `ZTE_NPU_CTL_IOC_MESH_ROAM` (`'N', 0x0b`,
//!    exact 24-byte ABI struct, **ALWAYS `flags = 0` for single-STA flush, NEVER `ALL_BACKHAUL`!**)
//! 5. 60-byte IEEE 802.3 RARP (`0x8035`, `ARPOP_RREQUEST = 3`, `eth.h_source = sta_mac`) out
//!    non-local bridge ports (strictly excluding `new_ifindex` and pure local AP VAPs).

use std::fs;
use std::os::raw::c_int;
#[cfg(feature = "platform-zte")]
use std::os::raw::c_ulong;
#[cfg(target_os = "linux")]
use std::os::raw::c_void;
use std::path::{Path, PathBuf};

use ferro_sys::libc_ffi::{close, ETH_P_RARP};
#[cfg(feature = "platform-zte")]
use ferro_sys::libc_ffi::iowr;
#[cfg(target_os = "linux")]
use ferro_sys::libc_ffi::{
    bind, fcntl, recvfrom, sendto, setsockopt, socket, socklen_t, AF_NETLINK, EINTR, F_GETFL,
    F_SETFL, O_NONBLOCK, SOCK_RAW, SOL_SOCKET, SO_RCVBUF,
};
#[cfg(all(target_os = "linux", feature = "platform-zte"))]
use ferro_sys::libc_ffi::{ioctl_ptr, open_path, ENODEV, ENOENT, O_CLOEXEC, O_RDWR};
#[cfg(all(target_os = "linux", feature = "platform-zte"))]
use ferro_sys::uapi_npu::ZTE_NPU_CTL_DEV_PATH;
#[cfg(feature = "platform-zte")]
use ferro_sys::uapi_npu::ZTE_NPU_CTL_IOC_MAGIC;
use ferro_netd::netlink::{
    build_del_fdb_entry, parse_brforward_bytes, NTF_MASTER, NTF_SELF, NUD_PERMANENT,
};
#[cfg(target_os = "linux")]
use ferro_netd::netlink::{
    NdMsg, NlAttrIter, NlMsgIter, AF_BRIDGE, NDA_LLADDR, NDA_MASTER, NETLINK_ROUTE, NLMSG_DONE,
    NLMSG_ERROR, RTM_DELLINK, RTM_NEWLINK, RTM_NEWNEIGH,
};

use crate::ir::{is_valid_unicast_mac, mac_is_zero, MeshError};
use crate::transport::L2Transport;

pub const DP_IDEM_CACHE_SLOTS: usize = 32;
pub const DP_IDEM_WINDOW_MS: u64 = 250;
pub const DP_PORT_CACHE_SLOTS: usize = 256;

/// Never set this flag in single-STA roaming flush (`FG-ZRM-26`).
pub const ZTE_NPU_MESH_ROAM_F_ALL_BACKHAUL: u32 = 1 << 0;

/// Exact 24-byte kernel UAPI struct for `ZTE_NPU_CTL_IOC_MESH_ROAM` (`'N', 0x0b`).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ZteNpuMeshRoamReq {
    pub sta_mac: [u8; 6],
    pub vid: u16,
    pub new_ifindex: u32,
    pub flags: u32,
    pub flushed_fdb: u32,
    pub flushed_flows: u32,
}

const _: () = assert!(std::mem::size_of::<ZteNpuMeshRoamReq>() == 24);
const _: () = assert!(std::mem::offset_of!(ZteNpuMeshRoamReq, sta_mac) == 0);
const _: () = assert!(std::mem::offset_of!(ZteNpuMeshRoamReq, vid) == 6);
const _: () = assert!(std::mem::offset_of!(ZteNpuMeshRoamReq, new_ifindex) == 8);
const _: () = assert!(std::mem::offset_of!(ZteNpuMeshRoamReq, flags) == 12);
const _: () = assert!(std::mem::offset_of!(ZteNpuMeshRoamReq, flushed_fdb) == 16);
const _: () = assert!(std::mem::offset_of!(ZteNpuMeshRoamReq, flushed_flows) == 20);

/// Encoded Linux ioctl number `_IOWR('N', 0x0b, struct zte_npu_mesh_roam_req)` = `0xC018_4E0B`.
#[cfg(feature = "platform-zte")]
pub const ZTE_NPU_CTL_IOC_MESH_ROAM: c_ulong =
    iowr::<ZteNpuMeshRoamReq>(ZTE_NPU_CTL_IOC_MAGIC, 0x0b);
#[cfg(feature = "platform-zte")]
const _: () = assert!(ZTE_NPU_CTL_IOC_MESH_ROAM == 0xc018_4e0b);

#[cfg(target_os = "linux")]
const RTMGRP_LINK: u32 = 1;
#[cfg(target_os = "linux")]
const RTMGRP_NEIGH: u32 = 4;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

/// Returns `true` iff `ifname` is a pure local non-WDS AP VAP (excluded from RARP fanout).
/// Never excludes WDS, `.sta`, `apcli*`, `mesh*`, or `fttr*` backhaul interfaces.
pub fn is_pure_local_ap_if(ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    let low = ifname.to_ascii_lowercase();
    if low.contains("wds")
        || low.contains(".sta")
        || low.starts_with("apcli")
        || low.starts_with("mesh")
        || low.starts_with("fttr")
    {
        return false;
    }
    if ifname.starts_with("phy") && ifname.contains("-ap") {
        return true;
    }
    if ifname.starts_with("zte-mld") {
        return true;
    }
    if let Some(rest) = ifname.strip_prefix("wlan") {
        return rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit());
    }
    if let Some(rest) = ifname.strip_prefix("ath") {
        return rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit());
    }
    if let Some(rest) = ifname.strip_prefix("rax") {
        return rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit());
    }
    if let Some(rest) = ifname.strip_prefix("ra") {
        return rest.as_bytes().first().is_some_and(|b| b.is_ascii_digit());
    }
    false
}

fn is_sysfs_local_wifi_ap(sysfs_root: &Path, ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    let low = ifname.to_ascii_lowercase();
    if low.contains("wds")
        || low.contains(".sta")
        || low.starts_with("apcli")
        || low.starts_with("mesh")
        || low.starts_with("fttr")
    {
        return false;
    }
    sysfs_root.join(ifname).join("phy80211").exists()
}

/// Builds the exact 60-byte IEEE 802.3 RARP frame (`0x8035`, `ARPOP_RREQUEST = 3`,
/// `eth.h_source = sta_mac`) used to re-learn downstream switches & FTTR slaves.
pub fn build_roam_rarp_frame(sta_mac: [u8; 6]) -> [u8; 60] {
    let mut frame = [0u8; 60];
    frame[0..6].fill(0xff); // broadcast dst
    frame[6..12].copy_from_slice(&sta_mac); // eth.h_source = sta_mac
    frame[12..14].copy_from_slice(&ETH_P_RARP.to_be_bytes());
    frame[14..16].copy_from_slice(&1u16.to_be_bytes()); // ARPHRD_ETHER
    frame[16..18].copy_from_slice(&0x0800u16.to_be_bytes()); // ETH_P_IP
    frame[18] = 6; // ar_hln
    frame[19] = 4; // ar_pln
    frame[20..22].copy_from_slice(&3u16.to_be_bytes()); // ARPOP_RREQUEST (3)
    frame[22..28].copy_from_slice(&sta_mac); // ar_sha
    frame[32..38].copy_from_slice(&sta_mac); // ar_tha
    frame
}

#[derive(Clone, Debug, Default)]
struct IdemSlot {
    used: bool,
    sta_mac: [u8; 6],
    bssid: [u8; 6],
    new_ifindex: u32,
    ts_ms: u64,
}

#[derive(Clone, Debug, Default)]
struct StaPortSlot {
    used: bool,
    sta_mac: [u8; 6],
    ifindex: u32,
    ifname: String,
    ts_ms: u64,
}

/// Recorded datapath actions for zero-hardware host unit tests and diagnostics.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DatapathTestRecorder {
    pub fdb_dels: Vec<([u8; 6], u32, u8)>, // (sta_mac, old_ifindex, ndm_flags)
    pub npu_reqs: Vec<ZteNpuMeshRoamReq>,
    pub rarps: Vec<(u32, String, [u8; 60])>, // (slave_ifindex, slave_ifname, 60B frame)
    pub fake_npu_fdb: u32,
    pub fake_npu_flows: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortMigrationEvent {
    pub sta_mac: [u8; 6],
    pub old_ifindex: u32,
    pub old_ifname: String,
    pub new_ifindex: u32,
    pub new_ifname: String,
}

pub struct RoamDatapath {
    pub bridge: String,
    pub sysfs_root: PathBuf,
    pub fast_offload: bool,
    pub nl_ev_fd: c_int,
    pub nl_cmd_fd: c_int,
    pub npu_fd: c_int,
    pub npu_probed_absent: bool,
    nl_seq: u32,
    slave_port_no: Vec<(u32, String, u16)>, // (ifindex, ifname, bridge port_no)
    idem: [IdemSlot; DP_IDEM_CACHE_SLOTS],
    sta_ports: Vec<StaPortSlot>,

    // Telemetry counters
    pub reactive_migrations: u64,
    pub fdb_flushes: u64,
    pub npu_roam_flushes: u64,
    pub npu_flushed_fdb: u64,
    pub npu_flushed_flows: u64,
    pub rarp_sent: u64,
    pub idem_suppressed: u64,

    /// Optional recorder intercepting FDB del / NPU ioctl / RARP TX for host testing.
    pub recorder: Option<DatapathTestRecorder>,
}

impl RoamDatapath {
    pub fn new(bridge: &str, fast_offload: bool) -> Self {
        Self {
            bridge: if bridge.is_empty() {
                "br-lan".to_string()
            } else {
                bridge.to_string()
            },
            sysfs_root: PathBuf::from("/sys/class/net"),
            fast_offload,
            nl_ev_fd: -1,
            nl_cmd_fd: -1,
            npu_fd: -1,
            npu_probed_absent: false,
            nl_seq: 1,
            slave_port_no: Vec::new(),
            idem: std::array::from_fn(|_| IdemSlot::default()),
            sta_ports: Vec::with_capacity(64),
            reactive_migrations: 0,
            fdb_flushes: 0,
            npu_roam_flushes: 0,
            npu_flushed_fdb: 0,
            npu_flushed_flows: 0,
            rarp_sent: 0,
            idem_suppressed: 0,
            recorder: None,
        }
    }

    pub fn npu_available(&self) -> bool {
        self.npu_fd >= 0 || self.recorder.is_some()
    }

    pub fn sync_bridge_ports(&mut self, net: &L2Transport) {
        self.slave_port_no.clear();
        for s in &net.slaves {
            let path = self
                .sysfs_root
                .join(&self.bridge)
                .join("brif")
                .join(&s.ifname)
                .join("port_no");
            let pno = fs::read_to_string(&path)
                .ok()
                .and_then(|raw| parse_u16_auto(raw.trim()))
                .unwrap_or(0);
            self.slave_port_no
                .push((s.ifindex, s.ifname.clone(), pno));
        }
    }

    pub fn set_slave_port_no_for_test(&mut self, ifindex: u32, ifname: &str, port_no: u16) {
        if let Some(slot) = self.slave_port_no.iter_mut().find(|s| s.0 == ifindex) {
            slot.1 = ifname.to_string();
            slot.2 = port_no;
        } else {
            self.slave_port_no
                .push((ifindex, ifname.to_string(), port_no));
        }
    }

    pub fn open(&mut self, net: &L2Transport) -> Result<(), MeshError> {
        self.sync_bridge_ports(net);
        #[cfg(target_os = "linux")]
        {
            let fd_ev = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
            if fd_ev >= 0 {
                unsafe {
                    let fl = fcntl(fd_ev, F_GETFL, 0);
                    if fl >= 0 {
                        let _ = fcntl(fd_ev, F_SETFL, fl | O_NONBLOCK);
                    }
                    let rcvbuf: c_int = 262_144;
                    let _ = setsockopt(
                        fd_ev,
                        SOL_SOCKET,
                        SO_RCVBUF,
                        &rcvbuf as *const c_int as *const c_void,
                        std::mem::size_of::<c_int>() as socklen_t,
                    );
                }
                let sa = SockAddrNl {
                    nl_family: AF_NETLINK as u16,
                    nl_pad: 0,
                    nl_pid: 0,
                    nl_groups: RTMGRP_LINK | RTMGRP_NEIGH,
                };
                if unsafe {
                    bind(
                        fd_ev,
                        &sa as *const SockAddrNl as *const c_void,
                        std::mem::size_of::<SockAddrNl>() as socklen_t,
                    )
                } == 0
                {
                    self.nl_ev_fd = fd_ev;
                } else {
                    unsafe { close(fd_ev) };
                }
            }

            let fd_cmd = unsafe { socket(AF_NETLINK, SOCK_RAW, NETLINK_ROUTE) };
            if fd_cmd >= 0 {
                unsafe {
                    let fl = fcntl(fd_cmd, F_GETFL, 0);
                    if fl >= 0 {
                        let _ = fcntl(fd_cmd, F_SETFL, fl | O_NONBLOCK);
                    }
                }
                let sa = SockAddrNl {
                    nl_family: AF_NETLINK as u16,
                    nl_pad: 0,
                    nl_pid: 0,
                    nl_groups: 0,
                };
                if unsafe {
                    bind(
                        fd_cmd,
                        &sa as *const SockAddrNl as *const c_void,
                        std::mem::size_of::<SockAddrNl>() as socklen_t,
                    )
                } == 0
                {
                    self.nl_cmd_fd = fd_cmd;
                } else {
                    unsafe { close(fd_cmd) };
                }
            }
        }
        Ok(())
    }

    pub fn close(&mut self) {
        if self.nl_ev_fd >= 0 {
            unsafe { close(self.nl_ev_fd) };
            self.nl_ev_fd = -1;
        }
        if self.nl_cmd_fd >= 0 {
            unsafe { close(self.nl_cmd_fd) };
            self.nl_cmd_fd = -1;
        }
        if self.npu_fd >= 0 {
            unsafe { close(self.npu_fd) };
            self.npu_fd = -1;
        }
    }

    pub fn get_sta_port(&self, sta_mac: &[u8; 6]) -> Option<(u32, String)> {
        self.sta_ports
            .iter()
            .find(|s| s.used && &s.sta_mac == sta_mac)
            .map(|s| (s.ifindex, s.ifname.clone()))
    }

    pub fn record_sta_port(
        &mut self,
        sta_mac: [u8; 6],
        ifindex: u32,
        ifname: &str,
        now_ms: u64,
    ) {
        if mac_is_zero(&sta_mac) || ifindex == 0 {
            return;
        }
        if let Some(slot) = self.sta_ports.iter_mut().find(|s| s.used && s.sta_mac == sta_mac) {
            slot.ifindex = ifindex;
            slot.ifname = ifname.to_string();
            slot.ts_ms = now_ms;
            return;
        }
        if self.sta_ports.len() < DP_PORT_CACHE_SLOTS {
            self.sta_ports.push(StaPortSlot {
                used: true,
                sta_mac,
                ifindex,
                ifname: ifname.to_string(),
                ts_ms: now_ms,
            });
            return;
        }
        if let Some(oldest) = self.sta_ports.iter_mut().min_by_key(|s| s.ts_ms) {
            *oldest = StaPortSlot {
                used: true,
                sta_mac,
                ifindex,
                ifname: ifname.to_string(),
                ts_ms: now_ms,
            };
        }
    }

    /// Resolves the bridge port `(ifindex, ifname)` for `mac`, checking live cache first and
    /// falling back to binary `/sys/class/net/<br>/brforward` via `ferro_netd::netlink`.
    pub fn lookup_fdb_port(&self, mac: &[u8; 6]) -> Option<(u32, String)> {
        if mac_is_zero(mac) {
            return None;
        }
        if let Some((idx, name)) = self.get_sta_port(mac) {
            if idx > 0 {
                return Some((idx, name));
            }
        }
        let entries = if self.sysfs_root == PathBuf::from("/sys/class/net") {
            ferro_netd::netlink::read_bridge_fdb(&self.bridge).ok()?
        } else {
            let raw = fs::read(self.sysfs_root.join(&self.bridge).join("brforward")).ok()?;
            parse_brforward_bytes(&raw)
        };
        for e in entries {
            if e.is_local || &e.mac != mac {
                continue;
            }
            if let Some((idx, name, _)) = self
                .slave_port_no
                .iter()
                .find(|(_, _, pno)| *pno == e.port_no)
            {
                if *idx > 0 {
                    return Some((*idx, name.clone()));
                }
            }
        }
        None
    }

    fn check_and_mark_idempotent(
        &mut self,
        sta_mac: [u8; 6],
        new_bssid: Option<[u8; 6]>,
        new_ifindex: u32,
        now_ms: u64,
    ) -> bool {
        let bss = new_bssid.unwrap_or([0; 6]);
        let mut free_i: Option<usize> = None;
        let mut oldest_i = 0usize;

        for i in 0..DP_IDEM_CACHE_SLOTS {
            let s = &mut self.idem[i];
            if !s.used {
                if free_i.is_none() {
                    free_i = Some(i);
                }
                continue;
            }
            if s.ts_ms < self.idem[oldest_i].ts_ms {
                oldest_i = i;
            }
            let s = &mut self.idem[i];
            if s.sta_mac != sta_mac {
                continue;
            }
            if now_ms >= s.ts_ms && now_ms - s.ts_ms < DP_IDEM_WINDOW_MS {
                let same_if =
                    s.new_ifindex == new_ifindex || s.new_ifindex == 0 || new_ifindex == 0;
                let same_bss = s.bssid == bss || mac_is_zero(&s.bssid) || mac_is_zero(&bss);
                if same_if && same_bss {
                    if mac_is_zero(&s.bssid) && !mac_is_zero(&bss) {
                        s.bssid = bss;
                    }
                    if s.new_ifindex == 0 && new_ifindex != 0 {
                        s.new_ifindex = new_ifindex;
                    }
                    self.idem_suppressed += 1;
                    return true;
                }
            }
        }

        let slot = free_i.unwrap_or(oldest_i);
        self.idem[slot] = IdemSlot {
            used: true,
            sta_mac,
            bssid: bss,
            new_ifindex,
            ts_ms: now_ms,
        };
        false
    }

    fn send_fdb_del_one(&mut self, sta_mac: [u8; 6], old_ifindex: u32, ndm_flags: u8) {
        if let Some(ref mut rec) = self.recorder {
            rec.fdb_dels.push((sta_mac, old_ifindex, ndm_flags));
        }
        #[cfg(target_os = "linux")]
        if self.nl_cmd_fd >= 0 {
            self.nl_seq = self.nl_seq.wrapping_add(1).max(1);
            let msg = build_del_fdb_entry(self.nl_seq, old_ifindex as i32, sta_mac, None, ndm_flags);
            let dst = SockAddrNl {
                nl_family: AF_NETLINK as u16,
                nl_pad: 0,
                nl_pid: 0,
                nl_groups: 0,
            };
            unsafe {
                let _ = sendto(
                    self.nl_cmd_fd,
                    msg.as_ptr() as *const c_void,
                    msg.len(),
                    0,
                    &dst as *const SockAddrNl as *const c_void,
                    std::mem::size_of::<SockAddrNl>() as socklen_t,
                );
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = build_del_fdb_entry(self.nl_seq, old_ifindex as i32, sta_mac, None, ndm_flags);
        }
    }

    fn invoke_npu_roam_flush(&mut self, sta_mac: [u8; 6], new_ifindex: u32) {
        if !self.fast_offload {
            return;
        }
        // FG-ZRM-26: STRICTLY flags = 0 for single-STA flush — NEVER ALL_BACKHAUL!
        let mut req = ZteNpuMeshRoamReq {
            sta_mac,
            vid: 0,
            new_ifindex,
            flags: 0,
            flushed_fdb: 0,
            flushed_flows: 0,
        };
        debug_assert_eq!(req.flags & ZTE_NPU_MESH_ROAM_F_ALL_BACKHAUL, 0);

        if let Some(ref mut rec) = self.recorder {
            req.flushed_fdb = rec.fake_npu_fdb;
            req.flushed_flows = rec.fake_npu_flows;
            rec.npu_reqs.push(req);
            self.npu_roam_flushes += 1;
            self.npu_flushed_fdb += req.flushed_fdb as u64;
            self.npu_flushed_flows += req.flushed_flows as u64;
            return;
        }

        #[cfg(all(target_os = "linux", feature = "platform-zte"))]
        {
            if self.npu_fd < 0 && !self.npu_probed_absent {
                match open_path(ZTE_NPU_CTL_DEV_PATH, O_RDWR | O_CLOEXEC, 0) {
                    Ok(fd) => self.npu_fd = fd,
                    Err(e) => {
                        if matches!(e.raw_os_error(), Some(ENOENT | ENODEV | 6)) {
                            self.npu_probed_absent = true;
                        }
                    }
                }
            }
            if self.npu_fd >= 0 && ioctl_ptr(self.npu_fd, ZTE_NPU_CTL_IOC_MESH_ROAM, &mut req).is_ok()
            {
                self.npu_roam_flushes += 1;
                self.npu_flushed_fdb += req.flushed_fdb as u64;
                self.npu_flushed_flows += req.flushed_flows as u64;
            }
        }
        #[cfg(not(all(target_os = "linux", feature = "platform-zte")))]
        {
            let _ = &mut req;
        }
    }

    fn send_rarp_except_port(
        &mut self,
        net: &mut L2Transport,
        sta_mac: [u8; 6],
        new_ifindex: u32,
    ) {
        let frame = build_roam_rarp_frame(sta_mac);
        let slaves: Vec<(u32, String)> = net
            .slaves
            .iter()
            .map(|s| (s.ifindex, s.ifname.clone()))
            .collect();

        for (sidx, sif) in slaves {
            if sidx == 0 {
                continue;
            }
            // FG-ZRM-27: NEVER transmit RARP back into new_ifindex
            if new_ifindex > 0 && sidx == new_ifindex {
                continue;
            }
            // Skip pure local non-WDS AP VAPs (including zte-mld* & any phy80211 non-backhaul wifi)
            if is_pure_local_ap_if(&sif) || is_sysfs_local_wifi_ap(&self.sysfs_root, &sif) {
                continue;
            }
            if let Some(ref mut rec) = self.recorder {
                rec.rarps.push((sidx, sif, frame));
                self.rarp_sent += 1;
                continue;
            }
            if net.send_raw_on_ifindex(sidx, &frame).is_ok() {
                self.rarp_sent += 1;
            }
        }
    }

    /// Executes the full L0 roaming datapath flush (idempotency -> FDB del -> NPU ioctl -> RARP).
    #[allow(clippy::too_many_arguments)]
    pub fn exec_roam_flush(
        &mut self,
        net: &mut L2Transport,
        sta_mac: [u8; 6],
        new_bssid: Option<[u8; 6]>,
        old_ifindex: u32,
        new_ifindex: u32,
        new_ifname: &str,
        now_ms: u64,
    ) -> bool {
        if !is_valid_unicast_mac(&sta_mac) {
            return false;
        }
        if self.check_and_mark_idempotent(sta_mac, new_bssid, new_ifindex, now_ms) {
            return false;
        }
        if new_ifindex > 0 {
            self.record_sta_port(sta_mac, new_ifindex, new_ifname, now_ms);
        }
        if old_ifindex > 0 && old_ifindex != new_ifindex {
            self.send_fdb_del_one(sta_mac, old_ifindex, NTF_MASTER);
            self.send_fdb_del_one(sta_mac, old_ifindex, NTF_SELF);
            self.fdb_flushes += 1;
        }
        self.invoke_npu_roam_flush(sta_mac, new_ifindex);
        self.send_rarp_except_port(net, sta_mac, new_ifindex);
        true
    }

    /// Handles a learned bridge FDB entry (`RTM_NEWNEIGH`). Returns `Some(PortMigrationEvent)`
    /// when a physical bridge port jump is detected and flushed.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_fdb_learn(
        &mut self,
        net: &mut L2Transport,
        sta_mac: [u8; 6],
        new_ifindex: u32,
        opt_ifname: Option<&str>,
        ndm_state: u16,
        ignore_mac: impl Fn(&[u8; 6]) -> bool,
        now_ms: u64,
    ) -> Option<PortMigrationEvent> {
        if new_ifindex == 0 || !is_valid_unicast_mac(&sta_mac) {
            return None;
        }
        if (ndm_state & NUD_PERMANENT) != 0 {
            return None;
        }
        if !mac_is_zero(&net.local_mac) && sta_mac == net.local_mac {
            return None;
        }
        if ignore_mac(&sta_mac) {
            return None;
        }
        if !net.slaves.is_empty() && !net.slaves.iter().any(|s| s.ifindex == new_ifindex) {
            return None;
        }
        let new_ifname = opt_ifname
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                net.slaves
                    .iter()
                    .find(|s| s.ifindex == new_ifindex)
                    .map(|s| s.ifname.clone())
            })
            .unwrap_or_default();

        let Some((prev_ifindex, prev_ifname)) = self.get_sta_port(&sta_mac) else {
            self.record_sta_port(sta_mac, new_ifindex, &new_ifname, now_ms);
            return None;
        };
        if prev_ifindex == 0 || prev_ifindex == new_ifindex {
            self.record_sta_port(sta_mac, new_ifindex, &new_ifname, now_ms);
            return None;
        }

        self.reactive_migrations += 1;
        let _ = self.exec_roam_flush(
            net,
            sta_mac,
            None,
            prev_ifindex,
            new_ifindex,
            &new_ifname,
            now_ms,
        );
        Some(PortMigrationEvent {
            sta_mac,
            old_ifindex: prev_ifindex,
            old_ifname: prev_ifname,
            new_ifindex,
            new_ifname,
        })
    }

    /// Drains non-blocking `NETLINK_ROUTE` events (up to 32 recvmsg rounds) and returns any
    /// detected physical port migrations.
    pub fn pump_netlink(
        &mut self,
        net: &mut L2Transport,
        ignore_mac: impl Fn(&[u8; 6]) -> bool,
        now_ms: u64,
    ) -> Vec<PortMigrationEvent> {
        #[cfg(target_os = "linux")]
        {
            let mut events = Vec::new();
            if self.nl_ev_fd < 0 {
                return events;
            }
            let mut buf = vec![0u8; 16384];
            for _ in 0..32 {
                let n = unsafe {
                    recvfrom(
                        self.nl_ev_fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    )
                };
                if n < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error();
                    if err == Some(EINTR) {
                        continue;
                    }
                    if err == Some(105) {
                        // ENOBUFS: resync bridge slaves
                        net.refresh_slaves();
                        self.sync_bridge_ports(net);
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
                let mut need_refresh = false;
                for (hdr, payload) in NlMsgIter::new(&buf[..n as usize]) {
                    if hdr.nlmsg_type == NLMSG_DONE || hdr.nlmsg_type == NLMSG_ERROR {
                        break;
                    }
                    if hdr.nlmsg_type == RTM_NEWLINK || hdr.nlmsg_type == RTM_DELLINK {
                        need_refresh = true;
                        continue;
                    }
                    if hdr.nlmsg_type == RTM_NEWNEIGH
                        && payload.len() >= std::mem::size_of::<NdMsg>()
                    {
                        let nd: NdMsg = unsafe {
                            std::ptr::read_unaligned(payload.as_ptr() as *const NdMsg)
                        };
                        if nd.ndm_family != AF_BRIDGE || nd.ndm_ifindex <= 0 {
                            continue;
                        }
                        let mut lladdr: Option<[u8; 6]> = None;
                        let mut master_idx = 0u32;
                        for (ty, val) in
                            NlAttrIter::new(&payload[std::mem::size_of::<NdMsg>()..])
                        {
                            if ty == NDA_LLADDR && val.len() >= 6 {
                                let mut m = [0u8; 6];
                                m.copy_from_slice(&val[..6]);
                                lladdr = Some(m);
                            } else if ty == NDA_MASTER && val.len() >= 4 {
                                master_idx = u32::from_ne_bytes([val[0], val[1], val[2], val[3]]);
                            }
                        }
                        let Some(mac) = lladdr else {
                            continue;
                        };
                        if master_idx > 0 && net.ifindex > 0 && master_idx != net.ifindex {
                            continue;
                        }
                        if let Some(ev) = self.handle_fdb_learn(
                            net,
                            mac,
                            nd.ndm_ifindex as u32,
                            None,
                            nd.ndm_state,
                            &ignore_mac,
                            now_ms,
                        ) {
                            events.push(ev);
                        }
                    }
                }
                if need_refresh {
                    net.refresh_slaves();
                    self.sync_bridge_ports(net);
                }
            }
            events
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (net, ignore_mac, now_ms);
            Vec::new()
        }
    }
}

impl Drop for RoamDatapath {
    fn drop(&mut self) {
        self.close();
    }
}

fn parse_u16_auto(s: &str) -> Option<u16> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).ok()
    } else {
        s.parse::<u16>().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::BridgeSlave;

    #[test]
    fn npu_mesh_roam_abi_is_exact_24_bytes_and_never_all_backhaul() {
        assert_eq!(std::mem::size_of::<ZteNpuMeshRoamReq>(), 24);
        #[cfg(feature = "platform-zte")]
        assert_eq!(ZTE_NPU_CTL_IOC_MESH_ROAM, 0xc018_4e0b);
        assert_eq!(ZTE_NPU_MESH_ROAM_F_ALL_BACKHAUL, 1);

        let mut net = L2Transport::new("br-lan", 0);
        net.slaves = vec![
            BridgeSlave { ifindex: 10, ifname: "phy0-ap0".into(), mac: [0; 6] },
            BridgeSlave { ifindex: 11, ifname: "fttr0".into(), mac: [0; 6] },
            BridgeSlave { ifindex: 12, ifname: "lan2".into(), mac: [0; 6] },
            BridgeSlave { ifindex: 13, ifname: "mesh0".into(), mac: [0; 6] },
        ];
        let mut dp = RoamDatapath::new("br-lan", true);
        dp.recorder = Some(DatapathTestRecorder {
            fake_npu_fdb: 1,
            fake_npu_flows: 4,
            ..Default::default()
        });

        let sta = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let bss_new = [0x02, 0x5a, 0x4d, 0x11, 0x22, 0x33];

        // First learn on phy0-ap0 (10) -> no migration
        assert!(dp
            .handle_fdb_learn(&mut net, sta, 10, Some("phy0-ap0"), 0x02, |_| false, 1000)
            .is_none());

        // Jump to fttr0 (11) -> triggers reactive migration + FDB del + NPU ioctl + RARP
        let ev = dp
            .handle_fdb_learn(&mut net, sta, 11, Some("fttr0"), 0x02, |_| false, 1100)
            .expect("port migration");
        assert_eq!(ev.old_ifindex, 10);
        assert_eq!(ev.new_ifindex, 11);
        assert_eq!(dp.reactive_migrations, 1);
        assert_eq!(dp.fdb_flushes, 1);
        assert_eq!(dp.npu_roam_flushes, 1);
        assert_eq!(dp.npu_flushed_fdb, 1);
        assert_eq!(dp.npu_flushed_flows, 4);

        let rec = dp.recorder.as_ref().unwrap();
        // Native RTM_DELNEIGH fired for NTF_MASTER and NTF_SELF on old_ifindex=10
        assert_eq!(rec.fdb_dels, vec![(sta, 10, NTF_MASTER), (sta, 10, NTF_SELF)]);
        // NPU ioctl STRICTLY flags == 0 (NEVER ALL_BACKHAUL!)
        assert_eq!(rec.npu_reqs.len(), 1);
        assert_eq!(rec.npu_reqs[0].sta_mac, sta);
        assert_eq!(rec.npu_reqs[0].new_ifindex, 11);
        assert_eq!(rec.npu_reqs[0].flags, 0);
        // RARP sent ONLY to lan2 (12) and mesh0 (13) — skipped phy0-ap0 (pure local AP) & fttr0 (new_ifindex)!
        assert_eq!(rec.rarps.len(), 2);
        assert_eq!(rec.rarps[0].1, "lan2");
        assert_eq!(rec.rarps[1].1, "mesh0");
        assert_eq!(&rec.rarps[0].2[6..12], &sta);
        assert_eq!(&rec.rarps[0].2[12..14], &[0x80, 0x35]);
        assert_eq!(&rec.rarps[0].2[20..22], &[0x00, 0x03]); // ARPOP_RREQUEST

        // Duplicate flush within 250 ms window suppressed by 32-slot idempotency cache!
        assert!(!dp.exec_roam_flush(&mut net, sta, Some(bss_new), 10, 11, "fttr0", 1200));
        assert_eq!(dp.idem_suppressed, 1);
        assert_eq!(dp.npu_roam_flushes, 1);

        // After 250 ms window expires, new flush executes cleanly
        assert!(dp.exec_roam_flush(&mut net, sta, Some(bss_new), 10, 11, "fttr0", 1400));
        assert_eq!(dp.npu_roam_flushes, 2);
    }

    #[test]
    fn pure_local_ap_filter_preserves_backhaul_interfaces() {
        assert!(is_pure_local_ap_if("phy0-ap0"));
        assert!(is_pure_local_ap_if("zte-mld0"));
        assert!(is_pure_local_ap_if("zte-mld0.link1"));
        assert!(is_pure_local_ap_if("wlan0"));
        assert!(is_pure_local_ap_if("ath1"));
        assert!(is_pure_local_ap_if("ra0"));
        assert!(is_pure_local_ap_if("rax0"));
        assert!(!is_pure_local_ap_if("phy0-ap0.sta1"));
        assert!(!is_pure_local_ap_if("zte-mld0.sta1"));
        assert!(!is_pure_local_ap_if("wds0"));
        assert!(!is_pure_local_ap_if("mesh0"));
        assert!(!is_pure_local_ap_if("fttr0"));
        assert!(!is_pure_local_ap_if("apcli0"));
        assert!(!is_pure_local_ap_if("lan1"));

        // Verify sysfs phy80211 check suppresses custom AP names from RARP fanout
        let sysfs_dir = std::env::temp_dir().join(format!("ferro-dp-phy80211-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sysfs_dir);
        fs::create_dir_all(sysfs_dir.join("customwifi0/phy80211")).unwrap();
        assert!(is_sysfs_local_wifi_ap(&sysfs_dir, "customwifi0"));
        assert!(!is_sysfs_local_wifi_ap(&sysfs_dir, "lan1"));
        let _ = fs::remove_dir_all(&sysfs_dir);
    }
}
