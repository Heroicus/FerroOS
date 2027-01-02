// SPDX-License-Identifier: GPL-2.0-only
//! Linux `AF_PACKET` L2 raw transport with dynamic cBPF EtherType filter (`0x893A`, `0x88CC`),
//! UDP `"ZM19"` fallback, and `fttr0` trusted-port / WSC enrollment gate.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};

use ferro_common::atomic_io;
use ferro_sys::libc_ffi::{
    bind, close, fcntl, ifname_to_index, recvfrom, setsockopt, socket, socklen_t,
    sock_filter, sockaddr_in, AF_INET, AF_PACKET, EINTR, ETH_P_ALL, F_GETFL, F_SETFL, O_NONBLOCK,
    SOCK_DGRAM, SOCK_RAW, SOL_SOCKET, SO_REUSEADDR,
};
#[cfg(target_os = "linux")]
use ferro_sys::libc_ffi::{sendto, sock_fprog, sockaddr_ll, SO_ATTACH_FILTER};

use crate::ir::{
    format_mac, mac_is_zero, parse_mac, MeshError, ZMESH_ETH_P_1905, ZMESH_ETH_P_LLDP,
    ZMESH_MAX_NODES,
};
#[cfg(target_os = "linux")]
use crate::lldp::LLDP_MCAST_MAC;
use crate::wire_1905::udp_decap;
#[cfg(target_os = "linux")]
use crate::wire_1905::MCAST_1905_MAC;

pub const MAX_BRIDGE_SLAVES: usize = 32;

// Linux classic BPF instruction constants (linux/filter.h)
const BPF_LD_H_ABS: u16 = 0x28; // BPF_LD | BPF_H | BPF_ABS
const BPF_JMP_JEQ_K: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
const BPF_RET_K: u16 = 0x06; // BPF_RET | BPF_K

#[cfg(target_os = "linux")]
const SOL_PACKET: c_int = 263;
#[cfg(target_os = "linux")]
const PACKET_ADD_MEMBERSHIP: c_int = 1;
#[cfg(target_os = "linux")]
const PACKET_MR_MULTICAST: u16 = 0;
#[cfg(target_os = "linux")]
const PACKET_OUTGOING: u8 = 4;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PacketMreq {
    mr_ifindex: c_int,
    mr_type: u16,
    mr_alen: u16,
    mr_address: [u8; 8],
}

/// Builds a classic BPF filter accepting ONLY IEEE 1905.1 (`0x893A`), LLDP (`0x88CC`),
/// and any deduplicated `extra_ethertypes` (capped at 10 EtherTypes total).
pub fn build_ethertype_bpf_filter(extra_ethertypes: &[u16]) -> Vec<sock_filter> {
    let mut list = Vec::with_capacity(10);
    list.push(ZMESH_ETH_P_1905);
    list.push(ZMESH_ETH_P_LLDP);
    for &et in extra_ethertypes {
        if et != 0 && !list.contains(&et) && list.len() < 10 {
            list.push(et);
        }
    }

    let n = list.len();
    let mut insns = Vec::with_capacity(n + 3);
    // Load EtherType (2 bytes at Ethernet header offset 12)
    insns.push(sock_filter {
        code: BPF_LD_H_ABS,
        jt: 0,
        jf: 0,
        k: 12,
    });
    for (i, &et) in list.iter().enumerate() {
        let jt = (n - i) as u8; // jump past remaining checks + reject to accept
        insns.push(sock_filter {
            code: BPF_JMP_JEQ_K,
            jt,
            jf: 0,
            k: et as u32,
        });
    }
    // Reject
    insns.push(sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: 0,
    });
    // Accept up to 1600 bytes
    insns.push(sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: 1600,
    });
    insns
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BridgeSlave {
    pub ifindex: u32,
    pub ifname: String,
    pub mac: [u8; 6],
}

pub struct L2Transport {
    pub bridge: String,
    pub ifindex: u32,
    pub local_mac: [u8; 6],
    pub l2_fd: c_int,
    pub l2_active: bool,
    pub udp_fd: c_int,
    pub udp_port: u16,
    pub udp_active: bool,
    pub slaves: Vec<BridgeSlave>,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub tx_errors: u64,
    /// Optional TX capture sink used in host tests when no raw socket is open.
    pub tx_capture: Option<Vec<([u8; 6], u16, Vec<u8>)>>,
}

impl L2Transport {
    pub fn new(bridge: &str, udp_port: u16) -> Self {
        Self {
            bridge: if bridge.is_empty() {
                "br-lan".to_string()
            } else {
                bridge.to_string()
            },
            ifindex: 0,
            // Deterministic locally-administered fallback AL-MAC until NIC MAC is read
            local_mac: [0x02, 0x5a, 0x4d, 0x00, 0x00, 0x01],
            l2_fd: -1,
            l2_active: false,
            udp_fd: -1,
            udp_port,
            udp_active: false,
            slaves: Vec::new(),
            rx_frames: 0,
            tx_frames: 0,
            tx_errors: 0,
            tx_capture: None,
        }
    }

    pub fn open(&mut self, extra_ethertypes: &[u16]) -> Result<(), MeshError> {
        let l2_res = self.open_l2(extra_ethertypes);
        self.open_udp_fallback();
        l2_res
    }

    #[cfg(not(target_os = "linux"))]
    fn open_l2(&mut self, _extra_ethertypes: &[u16]) -> Result<(), MeshError> {
        let _ = AF_PACKET;
        let _ = ETH_P_ALL;
        let _ = SOCK_RAW;
        Err(MeshError::Unsupported)
    }

    #[cfg(target_os = "linux")]
    fn open_l2(&mut self, extra_ethertypes: &[u16]) -> Result<(), MeshError> {
        let fd = unsafe { socket(AF_PACKET, SOCK_RAW, (ETH_P_ALL.to_be()) as c_int) };
        if fd < 0 {
            return Err(MeshError::Io);
        }
        let idx = ifname_to_index(&self.bridge);
        if idx == 0 {
            unsafe { close(fd) };
            return Err(MeshError::NoEnt);
        }
        self.ifindex = idx;

        if let Some(mac) = read_sysfs_mac(&self.bridge) {
            self.local_mac = mac;
        }

        // Attach classic BPF filter accepting ONLY 0x893A, 0x88CC, and extra module EtherTypes
        let insns = build_ethertype_bpf_filter(extra_ethertypes);
        let prog = sock_fprog {
            len: insns.len() as u16,
            filter: insns.as_ptr(),
        };
        unsafe {
            let _ = setsockopt(
                fd,
                SOL_SOCKET,
                SO_ATTACH_FILTER,
                &prog as *const sock_fprog as *const c_void,
                std::mem::size_of::<sock_fprog>() as socklen_t,
            );
        }

        // Bind with sll_ifindex = 0 so LLDP (01:80:C2:00:00:0E) arriving on bridge slave ports
        // is still captured when bridge group_fwd_mask == 0.
        let sll = sockaddr_ll {
            sll_family: AF_PACKET as u16,
            sll_protocol: ETH_P_ALL.to_be(),
            sll_ifindex: 0,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let rc = unsafe {
            bind(
                fd,
                &sll as *const sockaddr_ll as *const c_void,
                std::mem::size_of::<sockaddr_ll>() as socklen_t,
            )
        };
        if rc < 0 {
            unsafe { close(fd) };
            return Err(MeshError::Io);
        }

        self.join_multicast(fd, idx, MCAST_1905_MAC);
        self.join_multicast(fd, idx, LLDP_MCAST_MAC);

        unsafe {
            let fl = fcntl(fd, F_GETFL, 0);
            if fl >= 0 {
                let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            }
        }

        self.l2_fd = fd;
        self.l2_active = true;
        self.refresh_slaves();
        Ok(())
    }

    #[cfg(target_os = "linux")]
    fn join_multicast(&self, fd: c_int, ifindex: u32, mac: [u8; 6]) {
        if fd < 0 || ifindex == 0 {
            return;
        }
        let mut mreq = PacketMreq {
            mr_ifindex: ifindex as c_int,
            mr_type: PACKET_MR_MULTICAST,
            mr_alen: 6,
            mr_address: [0; 8],
        };
        mreq.mr_address[..6].copy_from_slice(&mac);
        unsafe {
            let _ = setsockopt(
                fd,
                SOL_PACKET,
                PACKET_ADD_MEMBERSHIP,
                &mreq as *const PacketMreq as *const c_void,
                std::mem::size_of::<PacketMreq>() as socklen_t,
            );
        }
    }

    pub fn refresh_slaves(&mut self) {
        let cur_idx = ifname_to_index(&self.bridge);
        if cur_idx > 0 {
            self.ifindex = cur_idx;
        }
        #[cfg(target_os = "linux")]
        if self.l2_fd >= 0 && self.ifindex > 0 {
            self.join_multicast(self.l2_fd, self.ifindex, MCAST_1905_MAC);
            self.join_multicast(self.l2_fd, self.ifindex, LLDP_MCAST_MAC);
        }

        let brif_path = format!("/sys/class/net/{}/brif", self.bridge);
        let Ok(rd) = fs::read_dir(&brif_path) else {
            return;
        };
        self.slaves.clear();
        for entry in rd.flatten() {
            if self.slaves.len() >= MAX_BRIDGE_SLAVES {
                break;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name.starts_with('.') {
                continue;
            }
            let sidx = ifname_to_index(&name);
            if sidx == 0 {
                continue;
            }
            let mac = read_sysfs_mac(&name).unwrap_or([0; 6]);
            #[cfg(target_os = "linux")]
            if self.l2_fd >= 0 {
                self.join_multicast(self.l2_fd, sidx, LLDP_MCAST_MAC);
            }
            self.slaves.push(BridgeSlave {
                ifindex: sidx,
                ifname: name,
                mac,
            });
        }
    }

    fn open_udp_fallback(&mut self) {
        if self.udp_port == 0 {
            return;
        }
        let fd = unsafe { socket(AF_INET, SOCK_DGRAM, 0) };
        if fd < 0 {
            return;
        }
        let one: c_int = 1;
        unsafe {
            let _ = setsockopt(
                fd,
                SOL_SOCKET,
                SO_REUSEADDR,
                &one as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as socklen_t,
            );
        }
        let sin = sockaddr_in {
            sin_family: AF_INET as u16,
            sin_port: self.udp_port.to_be(),
            sin_addr: ferro_sys::libc_ffi::in_addr { s_addr: 0 },
            sin_zero: [0; 8],
        };
        let rc = unsafe {
            bind(
                fd,
                &sin as *const sockaddr_in as *const c_void,
                std::mem::size_of::<sockaddr_in>() as socklen_t,
            )
        };
        if rc < 0 {
            unsafe { close(fd) };
            return;
        }
        unsafe {
            let fl = fcntl(fd, F_GETFL, 0);
            if fl >= 0 {
                let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            }
        }
        self.udp_fd = fd;
        self.udp_active = true;
    }

    pub fn close(&mut self) {
        if self.l2_fd >= 0 {
            unsafe { close(self.l2_fd) };
            self.l2_fd = -1;
        }
        if self.udp_fd >= 0 {
            unsafe { close(self.udp_fd) };
            self.udp_fd = -1;
        }
        self.l2_active = false;
        self.udp_active = false;
    }

    pub fn send_l2(
        &mut self,
        dst_mac: [u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> Result<(), MeshError> {
        if payload.is_empty() || payload.len() > 1536 - 14 {
            return Err(MeshError::Inval);
        }
        if let Some(ref mut cap) = self.tx_capture {
            cap.push((dst_mac, ethertype, payload.to_vec()));
        }
        if !self.l2_active || self.l2_fd < 0 {
            self.tx_frames += 1;
            return Ok(());
        }

        #[cfg(target_os = "linux")]
        {
            let mut frame = Vec::with_capacity((14 + payload.len()).max(60));
            frame.extend_from_slice(&dst_mac);
            frame.extend_from_slice(&self.local_mac);
            frame.extend_from_slice(&ethertype.to_be_bytes());
            frame.extend_from_slice(payload);
            if frame.len() < 60 {
                frame.resize(60, 0);
            }

            let mut sll = sockaddr_ll {
                sll_family: AF_PACKET as u16,
                sll_protocol: 0,
                sll_ifindex: self.ifindex as c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0; 8],
            };
            sll.sll_addr[..6].copy_from_slice(&dst_mac);
            let mut n = unsafe {
                sendto(
                    self.l2_fd,
                    frame.as_ptr() as *const c_void,
                    frame.len(),
                    0,
                    &sll as *const sockaddr_ll as *const c_void,
                    std::mem::size_of::<sockaddr_ll>() as socklen_t,
                )
            };
            if n < 0 {
                let old_idx = self.ifindex;
                self.refresh_slaves();
                if self.ifindex > 0 && self.ifindex != old_idx {
                    sll.sll_ifindex = self.ifindex as c_int;
                    n = unsafe {
                        sendto(
                            self.l2_fd,
                            frame.as_ptr() as *const c_void,
                            frame.len(),
                            0,
                            &sll as *const sockaddr_ll as *const c_void,
                            std::mem::size_of::<sockaddr_ll>() as socklen_t,
                        )
                    };
                }
            }
            if n < 0 {
                self.tx_errors += 1;
                return Err(MeshError::Io);
            }
            self.tx_frames += 1;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            self.tx_frames += 1;
            Ok(())
        }
    }

    /// Sends a raw pre-built Ethernet frame (e.g. 60B RARP) directly out a specific bridge slave.
    pub fn send_raw_on_ifindex(&mut self, ifindex: u32, frame: &[u8]) -> Result<(), MeshError> {
        if !self.l2_active || self.l2_fd < 0 || frame.len() < 14 {
            return Err(MeshError::Unsupported);
        }
        #[cfg(target_os = "linux")]
        {
            let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
            let mut sll = sockaddr_ll {
                sll_family: AF_PACKET as u16,
                sll_protocol: ethertype.to_be(),
                sll_ifindex: ifindex as c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0; 8],
            };
            sll.sll_addr[..6].copy_from_slice(&frame[..6]);
            let n = unsafe {
                sendto(
                    self.l2_fd,
                    frame.as_ptr() as *const c_void,
                    frame.len(),
                    0,
                    &sll as *const sockaddr_ll as *const c_void,
                    std::mem::size_of::<sockaddr_ll>() as socklen_t,
                )
            };
            if n < 0 {
                self.tx_errors += 1;
                return Err(MeshError::Io);
            }
            self.tx_frames += 1;
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (ifindex, frame);
            Err(MeshError::Unsupported)
        }
    }

    /// Non-blocking L2 receive returning `(src_mac, dst_mac, ethertype, payload)`.
    pub fn recv_l2(&mut self) -> Option<([u8; 6], [u8; 6], u16, Vec<u8>)> {
        if !self.l2_active || self.l2_fd < 0 {
            return None;
        }
        #[cfg(target_os = "linux")]
        {
            let mut frame = [0u8; 1600];
            let mut sll = sockaddr_ll::default();
            let mut slen = std::mem::size_of::<sockaddr_ll>() as socklen_t;
            let n = unsafe {
                recvfrom(
                    self.l2_fd,
                    frame.as_mut_ptr() as *mut c_void,
                    frame.len(),
                    0,
                    &mut sll as *mut sockaddr_ll as *mut c_void,
                    &mut slen,
                )
            };
            if n < 14 {
                return None;
            }
            if sll.sll_pkttype == PACKET_OUTGOING {
                return None;
            }
            let et = u16::from_be_bytes([frame[12], frame[13]]);
            let rx_if = sll.sll_ifindex as u32;
            if et == ZMESH_ETH_P_LLDP {
                let ok = rx_if == self.ifindex || self.slaves.iter().any(|s| s.ifindex == rx_if);
                if !ok {
                    return None;
                }
            } else if rx_if != self.ifindex {
                let cur = ifname_to_index(&self.bridge);
                if cur > 0 && cur != self.ifindex {
                    self.refresh_slaves();
                }
                if rx_if != self.ifindex {
                    return None;
                }
            }
            let mut dst = [0u8; 6];
            let mut src = [0u8; 6];
            dst.copy_from_slice(&frame[0..6]);
            src.copy_from_slice(&frame[6..12]);
            if src == self.local_mac {
                return None;
            }
            self.rx_frames += 1;
            Some((src, dst, et, frame[14..n as usize].to_vec()))
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    /// Non-blocking UDP `"ZM19"` receive returning `(src_al_mac, cmdu_bytes)`.
    pub fn recv_udp(&mut self) -> Option<([u8; 6], Vec<u8>)> {
        if !self.udp_active || self.udp_fd < 0 {
            return None;
        }
        let mut pkt = [0u8; 1600];
        let n = loop {
            let r = unsafe {
                recvfrom(
                    self.udp_fd,
                    pkt.as_mut_ptr() as *mut c_void,
                    pkt.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if r < 0 && io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                continue;
            }
            break r;
        };
        if n <= 0 {
            return None;
        }
        let Ok((al, _flags, cmdu)) = udp_decap(&pkt[..n as usize]) else {
            return None;
        };
        self.rx_frames += 1;
        Some((al, cmdu.to_vec()))
    }
}

impl Drop for L2Transport {
    fn drop(&mut self) {
        self.close();
    }
}

fn read_sysfs_mac(ifname: &str) -> Option<[u8; 6]> {
    let raw = fs::read_to_string(format!("/sys/class/net/{ifname}/address")).ok()?;
    parse_mac(raw.trim())
}

// ============================================================================
// Trusted-Port & WSC Enrollment Gate (`fttr0` + `/etc/zmesh/enrolled`)
// ============================================================================

#[derive(Clone, Debug, Default)]
pub struct TrustedPortGate {
    pub wps_gate: bool,
    pub trusted_ports: Vec<String>,
    pub enrolled: Vec<[u8; 6]>,
    pub aliases: Vec<([u8; 6], [u8; 6])>, // (enrollee_mac, src_mac)
    pub enroll_path: PathBuf,
}

impl TrustedPortGate {
    pub fn new(enroll_path: impl Into<PathBuf>) -> Self {
        Self {
            wps_gate: true,
            trusted_ports: Vec::new(),
            enrolled: Vec::new(),
            aliases: Vec::new(),
            enroll_path: enroll_path.into(),
        }
    }

    pub fn set_trusted_ports(&mut self, ports: Vec<String>) {
        let mut seen = BTreeSet::new();
        self.trusted_ports.clear();
        for p in ports {
            let trimmed = p.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                self.trusted_ports.push(trimmed.to_string());
            }
        }
    }

    pub fn add_trusted_port(&mut self, port: &str) {
        let p = port.trim();
        if !p.is_empty() && !self.trusted_ports.iter().any(|x| x == p) {
            self.trusted_ports.push(p.to_string());
        }
    }

    pub fn is_trusted_port(&self, ifname: &str) -> bool {
        !ifname.is_empty() && self.trusted_ports.iter().any(|p| p == ifname)
    }

    pub fn load_enrolled(&mut self) {
        let Ok(raw) = fs::read_to_string(&self.enroll_path) else {
            return;
        };
        for line in raw.lines() {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let mut toks = t.split_whitespace();
            let Some(m1) = toks.next().and_then(parse_mac) else {
                continue;
            };
            if mac_is_zero(&m1) {
                continue;
            }
            if let Some(m2) = toks.next().and_then(parse_mac) {
                if !mac_is_zero(&m2) && m1 != m2 {
                    self.record_alias_no_save(m1, m2);
                }
            }
            if !self.enrolled.contains(&m1) && self.enrolled.len() < ZMESH_MAX_NODES {
                self.enrolled.push(m1);
            }
        }
    }

    pub fn save_enrolled(&self) {
        if self.enroll_path.as_os_str().is_empty() {
            return;
        }
        let mut out = String::new();
        for mac in &self.enrolled {
            out.push_str(&format_mac(mac));
            out.push('\n');
        }
        for (e, s) in &self.aliases {
            if self.enrolled.contains(e) || self.enrolled.contains(s) {
                out.push_str(&format!("{} {}\n", format_mac(e), format_mac(s)));
            }
        }
        let _ = atomic_io::write_atomic(&self.enroll_path, out.as_bytes(), 0o600);
    }

    fn record_alias_no_save(&mut self, enrollee_mac: [u8; 6], src_mac: [u8; 6]) {
        if mac_is_zero(&enrollee_mac) || mac_is_zero(&src_mac) || enrollee_mac == src_mac {
            return;
        }
        if !self.aliases.contains(&(enrollee_mac, src_mac)) {
            if self.aliases.len() >= ZMESH_MAX_NODES {
                self.aliases.remove(0);
            }
            self.aliases.push((enrollee_mac, src_mac));
        }
    }

    pub fn record_alias(&mut self, enrollee_mac: [u8; 6], src_mac: [u8; 6]) {
        self.record_alias_no_save(enrollee_mac, src_mac);
        if self.enrolled.contains(&enrollee_mac) || self.enrolled.contains(&src_mac) {
            self.save_enrolled();
        }
    }

    pub fn is_enrolled_or_alias(&self, mac: &[u8; 6]) -> bool {
        if self.enrolled.contains(mac) {
            return true;
        }
        self.aliases
            .iter()
            .any(|(e, s)| (e == mac && self.enrolled.contains(s)) || (s == mac && self.enrolled.contains(e)))
    }

    pub fn enroll(&mut self, mac: [u8; 6]) {
        if mac_is_zero(&mac) || self.enrolled.contains(&mac) || self.enrolled.len() >= ZMESH_MAX_NODES
        {
            return;
        }
        self.enrolled.push(mac);
        self.save_enrolled();
    }

    pub fn remove_enrolled(&mut self, mac: [u8; 6]) {
        let mut targets = vec![mac];
        for (e, s) in &self.aliases {
            if *e == mac && !targets.contains(s) {
                targets.push(*s);
            } else if *s == mac && !targets.contains(e) {
                targets.push(*e);
            }
        }
        self.enrolled.retain(|m| !targets.contains(m));
        self.aliases
            .retain(|(e, s)| !targets.contains(e) && !targets.contains(s));
        self.save_enrolled();
    }

    /// Evaluates WSC/ACD peer admission:
    /// - Gate disabled (`wps_gate == false`) -> admitted
    /// - Pairing window open -> admitted & auto-enrolls `target_mac`
    /// - Enrolled or alias of enrolled -> admitted (`"enrolled"`)
    /// - Seen on a trusted bridge port (e.g. `fttr0`) -> admitted & auto-enrolls (`"trusted_port"`)
    pub fn admit_peer(
        &mut self,
        src_mac: [u8; 6],
        target_mac: [u8; 6],
        rx_port: Option<&str>,
        pairing_open: bool,
        auto_enroll: bool,
    ) -> Option<&'static str> {
        if !self.wps_gate {
            return Some("gate_off");
        }
        if pairing_open {
            if auto_enroll {
                self.enroll(target_mac);
            }
            return Some("pairing_window");
        }
        if self.is_enrolled_or_alias(&target_mac) || self.is_enrolled_or_alias(&src_mac) {
            return Some("enrolled");
        }
        if let Some(port) = rx_port {
            if self.is_trusted_port(port) {
                if auto_enroll {
                    self.enroll(target_mac);
                }
                return Some("trusted_port");
            }
        }
        None
    }

    /// Non-mutating admission check (used by `HostApi::peer_admitted` & ACD gate).
    pub fn is_peer_admitted(
        &self,
        src_mac: &[u8; 6],
        rx_port: Option<&str>,
        pairing_open: bool,
    ) -> bool {
        if !self.wps_gate || pairing_open || self.is_enrolled_or_alias(src_mac) {
            return true;
        }
        rx_port.is_some_and(|p| self.is_trusted_port(p))
    }

    pub fn enroll_path(&self) -> &Path {
        &self.enroll_path
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cbpf_filter_accepts_only_1905_and_lldp_plus_extras() {
        let prog = build_ethertype_bpf_filter(&[]);
        assert_eq!(prog.len(), 5);
        assert_eq!(prog[0], sock_filter { code: BPF_LD_H_ABS, jt: 0, jf: 0, k: 12 });
        assert_eq!(prog[1], sock_filter { code: BPF_JMP_JEQ_K, jt: 2, jf: 0, k: 0x893a });
        assert_eq!(prog[2], sock_filter { code: BPF_JMP_JEQ_K, jt: 1, jf: 0, k: 0x88cc });
        assert_eq!(prog[3], sock_filter { code: BPF_RET_K, jt: 0, jf: 0, k: 0 });
        assert_eq!(prog[4], sock_filter { code: BPF_RET_K, jt: 0, jf: 0, k: 1600 });

        // Dedup & extra ethertype support
        let prog2 = build_ethertype_bpf_filter(&[0x893a, 0x88b6, 0x88b6, 0]);
        assert_eq!(prog2.len(), 6);
        assert_eq!(prog2[3].k, 0x88b6);
    }

    #[test]
    fn fttr0_trusted_port_gate_and_enrolled_persistence() {
        let tmp = std::env::temp_dir().join(format!(
            "ferro-mesh-enrolled-test-{}.txt",
            std::process::id()
        ));
        let _ = fs::remove_file(&tmp);

        let mut gate = TrustedPortGate::new(&tmp);
        gate.add_trusted_port("fttr0");
        let unknown_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let fttr_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];

        // Untrusted port denied while pairing closed
        assert_eq!(gate.admit_peer(unknown_mac, unknown_mac, Some("lan1"), false, true), None);
        // Trusted port fttr0 admitted & persisted
        assert_eq!(
            gate.admit_peer(fttr_mac, fttr_mac, Some("fttr0"), false, true),
            Some("trusted_port")
        );
        assert!(gate.is_enrolled_or_alias(&fttr_mac));

        // Reload from disk verifies persistence
        let mut gate2 = TrustedPortGate::new(&tmp);
        gate2.load_enrolled();
        assert!(gate2.is_enrolled_or_alias(&fttr_mac));
        assert!(gate2.is_peer_admitted(&fttr_mac, None, false));
        assert!(!gate2.is_peer_admitted(&unknown_mac, None, false));

        // Remove unbinds cleanly
        gate2.remove_enrolled(fttr_mac);
        assert!(!gate2.is_enrolled_or_alias(&fttr_mac));
        let _ = fs::remove_file(&tmp);
    }
}
