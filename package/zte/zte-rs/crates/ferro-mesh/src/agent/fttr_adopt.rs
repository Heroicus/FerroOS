// SPDX-License-Identifier: GPL-2.0-only
//! 3-Layer Zero-False-Positive Scheme A FTTR Sub-ONT Auto-Adoption FSM.
//!
//! Gate hierarchy before modifying `br-lan` / `dhcp` / `network` / `pon`:
//! - **L0 (Yield)**: Never runs if the local device is an active Mesh Controller,
//!   active FTTR OLT Master, has `prplmesh` enabled, or is user-disabled.
//! - **L1 (OMCI / `zte-pond`)**: `/var/run/zte-pond.sock` reports `olt_equipment_id`
//!   starting with `"ZWRT-FTTR"`, `DATAPATH` reports `service_ready == true`, auth is OK,
//!   and `/sys/class/net/pon/carrier == '1'`.
//! - **L2 (UCI / ISP-WAN Guard)**: Rejects adoption if disabled by UCI or if `wan` /
//!   `pon.<vid>` / `pppoe-*` has active ISP PPPoE/DHCP/static WAN credentials — NEVER
//!   hijacks an ISP WAN ONU.
//! - **L3 (Unbridged `AF_PACKET` `0x893A` Probe)**: Probes unbridged `pon` with IEEE
//!   1905.1 `AP-Autoconfig Search` (`0x0007`) and waits for upstream Controller
//!   `AP-Autoconfig Response` (`0x0008`) or `AP-Autoconfig Renew` (`0x000A`).
//!
//! Only after L0 + L1 + L2 + L3 ALL pass does atomic adoption run with:
//! - Backup of `/etc/config/{network,dhcp,firewall,wireless,zmesh,zte_mesh,pon}`
//! - Atomic `/etc/zte-mesh-net-pending` boot-recovery sentinel
//! - `45 s` dead-man rollback watchdog if DHCPv4 + controller pin do not confirm in time

use std::fs;
use std::io;
use std::net::Ipv4Addr;
#[cfg(target_os = "linux")]
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_os = "linux")]
use zte_sys::libc_ffi::{
    bind, close, recvfrom, sendto, setsockopt, socket, sockaddr_ll, socklen_t, AF_INET, AF_PACKET,
    EAGAIN, EINTR, ENODEV, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW,
};
use zwrt_netd::netlink::{AddrInfo, IpAddrKind, LinkInfo};
#[cfg(target_os = "linux")]
use zwrt_netd::netlink::{ioctl_get_flags, ioctl_ifindex, ioctl_set_flags, RtNetlinkSocket, IFF_UP};

use super::backend_zwrt::UciDocument;
use super::core::{
    format_mac, mac_is_zero, parse_cmdu, Band, CmduBuilder, CMDU_AP_AUTOCFG_RENEW,
    CMDU_AP_AUTOCFG_RESP, CMDU_AP_AUTOCFG_SEARCH, CMDU_FLAG_LAST_FRAG, CMDU_FLAG_RELAY,
    ETH_P_1905, MAP_PROFILE_R2, MAP_SVC_CONTROLLER, MCAST_1905_MAC, ROLE_REGISTRAR, TLV_AL_MAC,
    TLV_AUTOCFG_FREQ_BAND, TLV_MULTIAP_PROFILE, TLV_SEARCHED_ROLE, TLV_SEARCHED_SERVICE,
};

pub const DEFAULT_POND_SOCK_PATH: &str = "/var/run/zte-pond.sock";
pub const PENDING_SENTINEL_REL: &str = "etc/zte-mesh-net-pending";
pub const BACKUP_DIR_REL: &str = "etc/zmesh-adopt-backup";
pub const DEFAULT_FTTR_DEADMAN_SEC: u16 = 45;
pub const FTTR_OLT_EQUIP_PREFIX: &str = "ZWRT-FTTR";
pub const FTTR_PROBE_INTERVAL_MS: u64 = 2_000;

pub const BACKUP_CONFIG_FILES: &[&str] = &[
    "network",
    "dhcp",
    "firewall",
    "wireless",
    "zmesh",
    "zte_mesh",
    "pon",
];

// ----------------------------------------------------------------------------
// State & Diagnostic Types
// ----------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FttrState {
    Idle,
    Yielded,
    BlockedL2,
    ProbingL3,
    Adopting2Pc,
    Adopted,
    RolledBack,
}

impl FttrState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Yielded => "yielded",
            Self::BlockedL2 => "blocked_l2",
            Self::ProbingL3 => "probing_l3",
            Self::Adopting2Pc => "adopting_2pc",
            Self::Adopted => "adopted",
            Self::RolledBack => "rolled_back",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct FttrL1Info {
    pub pond_reachable: bool,
    pub is_zwrt_fttr: bool,
    pub service_ready: bool,
    pub pon_carrier: bool,
    pub auth_ok: bool,
    pub olt_vendor: String,
    pub olt_equipment_id: String,
    pub onu_sn: String,
}

impl FttrL1Info {
    pub fn passed(&self) -> bool {
        self.pond_reachable
            && self.is_zwrt_fttr
            && self.service_ready
            && self.pon_carrier
            && self.auth_ok
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GateVerdict {
    pub passed: bool,
    pub reason: String,
}

impl GateVerdict {
    pub fn allow(reason: impl Into<String>) -> Self {
        Self {
            passed: true,
            reason: reason.into(),
        }
    }

    pub fn deny(reason: impl Into<String>) -> Self {
        Self {
            passed: false,
            reason: reason.into(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootRecoveryReport {
    pub recovered: bool,
    pub restored_files: Vec<String>,
    pub sentinel_removed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FttrTickOutcome {
    pub state: FttrState,
    pub need_reopen_l2: bool,
    pub probe_sent: bool,
    pub rolled_back: bool,
    pub reason: String,
}

// ----------------------------------------------------------------------------
// Injectable Traits (Pond IPC, L3 Probe Socket, System Adoption Ops)
// ----------------------------------------------------------------------------

/// Client for `/var/run/zte-pond.sock` line-oriented JSON status queries.
pub trait PondClient {
    fn query(&mut self, cmd: &str) -> io::Result<String>;
}

/// Real Unix stream client targeting `/var/run/zte-pond.sock`.
#[derive(Clone, Debug)]
pub struct UnixPondClient {
    pub sock_path: PathBuf,
}

impl UnixPondClient {
    pub fn new(sock_path: impl Into<PathBuf>) -> Self {
        Self {
            sock_path: sock_path.into(),
        }
    }
}

impl PondClient for UnixPondClient {
    fn query(&mut self, cmd: &str) -> io::Result<String> {
        #[cfg(unix)]
        {
            use std::io::{Read, Write};
            use std::os::unix::net::UnixStream;
            use std::time::Duration;

            let mut stream = UnixStream::connect(&self.sock_path)?;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(800)));
            let mut line = cmd.to_string();
            if !line.ends_with('\n') {
                line.push('\n');
            }
            stream.write_all(line.as_bytes())?;
            let mut buf = Vec::with_capacity(1024);
            let mut chunk = [0u8; 512];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.ends_with(b"\n") || buf.len() >= 8192 {
                            break;
                        }
                    }
                    Err(e)
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
            Ok(String::from_utf8_lossy(&buf).to_string())
        }
        #[cfg(not(unix))]
        {
            let _ = cmd;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Unix socket pond IPC unsupported on this platform",
            ))
        }
    }
}

/// Unbridged L2 `AF_PACKET` (`0x893A`) probe transport on `pon`.
pub trait FttrProbeTransport {
    fn send_eth_frame(&mut self, ifname: &str, frame: &[u8]) -> io::Result<()>;
    fn recv_eth_frame(&mut self, ifname: &str) -> io::Result<Option<Vec<u8>>>;
}

#[cfg(target_os = "linux")]
const SOL_PACKET: c_int = 263;
#[cfg(target_os = "linux")]
const PACKET_ADD_MEMBERSHIP: c_int = 1;
#[cfg(target_os = "linux")]
const PACKET_MR_MULTICAST: u16 = 0;
#[cfg(target_os = "linux")]
const PACKET_OUTGOING: u8 = 4;
#[cfg(target_os = "linux")]
const ENETDOWN: c_int = 100;

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct PacketMreq {
    mr_ifindex: c_int,
    mr_type: u16,
    mr_alen: u16,
    mr_address: [u8; 8],
}

#[cfg(target_os = "linux")]
fn resolve_linux_ifindex(ifname: &str) -> Option<u32> {
    let sysfs_path = format!("/sys/class/net/{ifname}/ifindex");
    if let Ok(raw) = fs::read_to_string(sysfs_path) {
        if let Ok(idx) = raw.trim().parse::<u32>() {
            if idx > 0 {
                return Some(idx);
            }
        }
    }
    ioctl_ifindex(ifname).ok().filter(|&idx| idx > 0)
}

/// Live Linux `AF_PACKET` (`ETH_P_1905`) raw probe transport on unbridged `pon`.
#[derive(Default)]
pub struct SysFttrProbeTransport {
    #[cfg(target_os = "linux")]
    raw_fd: Option<c_int>,
    #[cfg(target_os = "linux")]
    bound_ifindex: u32,
    #[cfg(target_os = "linux")]
    bound_ifname: String,
}

impl SysFttrProbeTransport {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the underlying raw packet socket FD if currently open on Linux.
    pub fn raw_fd(&self) -> Option<std::os::raw::c_int> {
        #[cfg(target_os = "linux")]
        {
            self.raw_fd
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    #[cfg(target_os = "linux")]
    fn close_fd(&mut self) {
        if let Some(fd) = self.raw_fd.take() {
            unsafe {
                let _ = close(fd);
            }
        }
        self.bound_ifindex = 0;
        self.bound_ifname.clear();
    }

    #[cfg(target_os = "linux")]
    fn ensure_open(&mut self, ifname: &str) -> io::Result<(c_int, u32)> {
        let ifindex = resolve_linux_ifindex(ifname)
            .ok_or_else(|| io::Error::from_raw_os_error(ENODEV))?;

        if let Some(fd) = self.raw_fd {
            if self.bound_ifindex == ifindex && self.bound_ifname == ifname {
                return Ok((fd, ifindex));
            }
            self.close_fd();
        }

        // Ensure unconfigured `pon` netdev is administratively UP before L3 optical 0x893A probe.
        if let Ok(flags) = ioctl_get_flags(ifname) {
            if (flags & IFF_UP) == 0 {
                let _ = ioctl_set_flags(ifname, flags | IFF_UP);
            }
        }

        let proto_be = ETH_P_1905.to_be();
        let fd = unsafe {
            socket(
                AF_PACKET,
                SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                proto_be as c_int,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        let sll = sockaddr_ll {
            sll_family: AF_PACKET as u16,
            sll_protocol: proto_be,
            sll_ifindex: ifindex as c_int,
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
            let err = io::Error::last_os_error();
            unsafe {
                let _ = close(fd);
            }
            return Err(err);
        }

        // Join IEEE 1905.1 multicast MAC (01:80:C2:00:00:13) on `pon` so AP-Autoconfig Renew
        // multicast frames from the upstream FTTR OLT controller are accepted without promiscuous mode.
        let mut mreq = PacketMreq {
            mr_ifindex: ifindex as c_int,
            mr_type: PACKET_MR_MULTICAST,
            mr_alen: 6,
            mr_address: [0; 8],
        };
        mreq.mr_address[..6].copy_from_slice(&MCAST_1905_MAC);
        unsafe {
            let _ = setsockopt(
                fd,
                SOL_PACKET,
                PACKET_ADD_MEMBERSHIP,
                &mreq as *const PacketMreq as *const c_void,
                std::mem::size_of::<PacketMreq>() as socklen_t,
            );
        }

        self.raw_fd = Some(fd);
        self.bound_ifindex = ifindex;
        self.bound_ifname = ifname.to_string();
        Ok((fd, ifindex))
    }
}

#[cfg(target_os = "linux")]
impl Drop for SysFttrProbeTransport {
    fn drop(&mut self) {
        self.close_fd();
    }
}

impl FttrProbeTransport for SysFttrProbeTransport {
    fn send_eth_frame(&mut self, ifname: &str, frame: &[u8]) -> io::Result<()> {
        if frame.len() < 14 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Ethernet frame shorter than 14 bytes",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let (fd, ifindex) = self.ensure_open(ifname)?;
            let mut padded;
            let tx_slice: &[u8] = if frame.len() < 60 {
                padded = Vec::with_capacity(60);
                padded.extend_from_slice(frame);
                padded.resize(60, 0);
                &padded
            } else {
                frame
            };
            let ethertype = u16::from_be_bytes([tx_slice[12], tx_slice[13]]);
            let mut sll = sockaddr_ll {
                sll_family: AF_PACKET as u16,
                sll_protocol: ethertype.to_be(),
                sll_ifindex: ifindex as c_int,
                sll_hatype: 0,
                sll_pkttype: 0,
                sll_halen: 6,
                sll_addr: [0; 8],
            };
            sll.sll_addr[..6].copy_from_slice(&tx_slice[..6]);
            loop {
                let n = unsafe {
                    sendto(
                        fd,
                        tx_slice.as_ptr() as *const c_void,
                        tx_slice.len(),
                        0,
                        &sll as *const sockaddr_ll as *const c_void,
                        std::mem::size_of::<sockaddr_ll>() as socklen_t,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    if matches!(err.raw_os_error(), Some(ENODEV) | Some(ENETDOWN)) {
                        self.close_fd();
                    }
                    return Err(err);
                }
                return Ok(());
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ifname;
            Ok(())
        }
    }

    fn recv_eth_frame(&mut self, ifname: &str) -> io::Result<Option<Vec<u8>>> {
        #[cfg(target_os = "linux")]
        {
            let (fd, ifindex) = self.ensure_open(ifname)?;
            let mut buf = [0u8; 1600];
            loop {
                let mut sll = sockaddr_ll::default();
                let mut slen = std::mem::size_of::<sockaddr_ll>() as socklen_t;
                let n = unsafe {
                    recvfrom(
                        fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        &mut sll as *mut sockaddr_ll as *mut c_void,
                        &mut slen,
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    if err.kind() == io::ErrorKind::WouldBlock || err.raw_os_error() == Some(EAGAIN)
                    {
                        return Ok(None);
                    }
                    if matches!(err.raw_os_error(), Some(ENODEV) | Some(ENETDOWN)) {
                        self.close_fd();
                    }
                    return Err(err);
                }
                if n < 14 || sll.sll_pkttype == PACKET_OUTGOING {
                    continue;
                }
                if sll.sll_ifindex as u32 != ifindex {
                    continue;
                }
                return Ok(Some(buf[..n as usize].to_vec()));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = ifname;
            Ok(None)
        }
    }
}

/// Returns `true` iff `ip` is a valid DHCP-assigned LAN unicast IPv4 address
/// (non-unspecified, non-loopback `127.0.0.0/8`, non-link-local `169.254.0.0/16`,
/// non-multicast, non-broadcast).
pub fn is_valid_bridge_dhcp_ipv4(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_multicast()
        && !ip.is_broadcast()
}

/// Evaluates an RTNETLINK `(links, addrs)` snapshot for a valid IPv4 address on `bridge`.
pub fn links_and_addrs_have_bridge_ipv4(
    bridge: &str,
    links: &[LinkInfo],
    addrs: &[AddrInfo],
) -> bool {
    let Some(br_ifindex) = links
        .iter()
        .find(|l| l.name == bridge && l.ifindex > 0)
        .map(|l| l.ifindex as u32)
    else {
        return false;
    };
    addrs.iter().any(|a| {
        a.ifindex == br_ifindex
            && matches!(a.addr, IpAddrKind::V4(ip) if is_valid_bridge_dhcp_ipv4(ip))
    })
}

/// System side-effect operations executed during atomic adoption / rollback.
pub trait FttrSystemOps {
    fn apply_adoption(&mut self, root_prefix: &Path, bridge: &str, pon_ifname: &str) -> io::Result<()>;
    fn reload_after_rollback(&mut self, root_prefix: &Path) -> io::Result<()>;
    fn has_bridge_dhcp_ipv4(&mut self, root_prefix: &Path, bridge: &str) -> bool;
}

/// Live/sandbox system operations for FTTR adoption.
#[derive(Clone, Debug, Default)]
pub struct SysFttrOps {
    pub dry_run: bool,
    pub apply_calls: u64,
    pub rollback_reloads: u64,
}

impl FttrSystemOps for SysFttrOps {
    fn apply_adoption(
        &mut self,
        root_prefix: &Path,
        bridge: &str,
        pon_ifname: &str,
    ) -> io::Result<()> {
        self.apply_calls += 1;
        if self.dry_run {
            return Ok(());
        }
        // Mutate UCI files cleanly under root_prefix (works identically in sandbox and live root)
        let cfg_dir = root_prefix.join("etc/config");
        fs::create_dir_all(&cfg_dir)?;

        // Mark zmesh global role=agent & fttr_slave=1
        let zmesh_path = cfg_dir.join("zmesh");
        let zmesh_raw = fs::read_to_string(&zmesh_path).unwrap_or_default();
        let mut zmesh_doc = UciDocument::parse(&zmesh_raw);
        if let Some(sec) = zmesh_doc.find_section_mut("global", "global") {
            sec.set_opt("role", "agent");
            sec.set_opt("fttr_slave", "1");
            sec.set_opt("enabled", "1");
            sec.set_opt("bridge", bridge);
        } else {
            let mut sec = super::backend_zwrt::UciSection::new("global", "global");
            sec.set_opt("role", "agent");
            sec.set_opt("fttr_slave", "1");
            sec.set_opt("enabled", "1");
            sec.set_opt("bridge", bridge);
            zmesh_doc.sections.push(sec);
        }
        atomic_write(&zmesh_path, &zmesh_doc.render())?;

        // Mark pon.main.fttr_slave=1 if pon config exists
        let pon_path = cfg_dir.join("pon");
        if pon_path.exists() {
            let pon_raw = fs::read_to_string(&pon_path).unwrap_or_default();
            let mut pon_doc = UciDocument::parse(&pon_raw);
            if let Some(sec) = pon_doc
                .sections
                .iter_mut()
                .find(|s| s.name == "main")
            {
                sec.set_opt("fttr_slave", "1");
            }
            atomic_write(&pon_path, &pon_doc.render())?;
        }

        // Disable wan/wan6 auto & bridge pon into br-lan in /etc/config/network
        let net_path = cfg_dir.join("network");
        if net_path.exists() {
            let net_raw = fs::read_to_string(&net_path).unwrap_or_default();
            let mut net_doc = UciDocument::parse(&net_raw);
            for sec in &mut net_doc.sections {
                if sec.sec_type == "interface" && matches!(sec.name.as_str(), "wan" | "wan6") {
                    sec.set_opt("auto", "0");
                }
                if sec.sec_type == "device" && sec.opt("name") == Some(bridge) {
                    let ports = sec.lists.entry("ports".into()).or_default();
                    if !ports.iter().any(|p| p == pon_ifname) {
                        ports.push(pon_ifname.to_string());
                    }
                }
            }
            atomic_write(&net_path, &net_doc.render())?;
        }

        // Disable local DHCP server on lan
        let dhcp_path = cfg_dir.join("dhcp");
        if dhcp_path.exists() {
            let dhcp_raw = fs::read_to_string(&dhcp_path).unwrap_or_default();
            let mut dhcp_doc = UciDocument::parse(&dhcp_raw);
            if let Some(sec) = dhcp_doc.find_section_mut("dhcp", "lan") {
                sec.set_opt("ignore", "1");
                sec.set_opt("ra", "disabled");
                sec.set_opt("dhcpv6", "disabled");
            }
            atomic_write(&dhcp_path, &dhcp_doc.render())?;
        }

        if root_prefix == Path::new("/") {
            let _ = Command::new("/etc/init.d/zmeshd").arg("stop").status();
            let _ = Command::new("/etc/init.d/dnsmasq").arg("restart").status();
            let _ = Command::new("/etc/init.d/network").arg("reload").status();
        }
        Ok(())
    }

    fn reload_after_rollback(&mut self, root_prefix: &Path) -> io::Result<()> {
        self.rollback_reloads += 1;
        if self.dry_run || root_prefix != Path::new("/") {
            return Ok(());
        }
        let _ = Command::new("/etc/init.d/dnsmasq").arg("restart").status();
        let _ = Command::new("/etc/init.d/network").arg("reload").status();
        let _ = Command::new("/usr/bin/zte-pondctl").arg("reload").status();
        Ok(())
    }

    fn has_bridge_dhcp_ipv4(&mut self, root_prefix: &Path, bridge: &str) -> bool {
        #[cfg(target_os = "linux")]
        if root_prefix == Path::new("/") {
            if let Ok(mut nl) = RtNetlinkSocket::open() {
                if let (Ok(links), Ok(addrs)) =
                    (nl.dump_links(), nl.dump_addrs(AF_INET as u8))
                {
                    return links_and_addrs_have_bridge_ipv4(bridge, &links, &addrs);
                }
            }
            return false;
        }

        // Sandbox hook: presence of `<root>/var/run/zmesh-dhcp-ok-<bridge>` signals lease
        let marker = root_prefix
            .join("var/run")
            .join(format!("zmesh-dhcp-ok-{}", bridge));
        marker.exists()
    }
}

// ----------------------------------------------------------------------------
// Pure Gate Evaluators (L0, L1, L2, L3, Boot Recovery)
// ----------------------------------------------------------------------------

/// Sanitizes an OMCI ASCII token by stripping NULs, control chars, and outer whitespace.
pub fn sanitize_token(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .collect::<String>()
        .trim()
        .to_string()
}

/// Returns `true` if `dev` is a PON VLAN L3 subinterface (`pon.<digits>` or `pon.<digits>.<digits>`).
pub fn is_pon_l3_dev_name(dev: &str) -> bool {
    let Some(rest) = dev.strip_prefix("pon.") else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.is_empty() || parts.len() > 2 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn read_uci_doc(root_prefix: &Path, cfg_name: &str) -> Option<UciDocument> {
    let path = root_prefix.join("etc/config").join(cfg_name);
    let raw = fs::read_to_string(path).ok()?;
    Some(UciDocument::parse(&raw))
}

fn read_mesh_opt(root_prefix: &Path, key: &str) -> Option<String> {
    for cfg in ["zmesh", "zte_mesh"] {
        if let Some(doc) = read_uci_doc(root_prefix, cfg) {
            if let Some(sec) = doc
                .find_section("global", "global")
                .or_else(|| doc.sections.iter().find(|s| s.sec_type == "global"))
            {
                if let Some(v) = sec.opt(key) {
                    if !v.is_empty() {
                        return Some(v.to_string());
                    }
                }
            }
        }
    }
    None
}

fn read_sysfs_trimmed(root_prefix: &Path, rel_path: &str) -> Option<String> {
    fs::read_to_string(root_prefix.join(rel_path))
        .ok()
        .map(|s| s.trim().to_string())
}

/// Returns `true` if `pon_ifname` is already a member port of `bridge`.
pub fn is_pon_bridged(root_prefix: &Path, bridge: &str, pon_ifname: &str) -> bool {
    root_prefix
        .join("sys/class/net")
        .join(bridge)
        .join("brif")
        .join(pon_ifname)
        .exists()
}

/// **L0 Gate**: Controller / FTTR-Master Yield check.
///
/// Returns `GateVerdict { passed: false, reason }` if FTTR auto-adoption MUST yield
/// (never runs on an active Mesh Controller or active FTTR OLT Master!).
pub fn evaluate_l0_yield(root_prefix: &Path) -> GateVerdict {
    // 1. prplmesh exclusivity
    if let Some(prpl) = read_uci_doc(root_prefix, "prplmesh") {
        if prpl
            .sections
            .iter()
            .any(|s| s.opt_bool("enabled"))
        {
            return GateVerdict::deny("local prplmesh enabled");
        }
    }

    // 2. Explicit user/agent disable
    if read_mesh_opt(root_prefix, "user_disabled").as_deref() == Some("1") {
        return GateVerdict::deny("local zmesh user_disabled=1");
    }
    if read_mesh_opt(root_prefix, "agent_disabled").as_deref() == Some("1") {
        return GateVerdict::deny("local zmesh agent_disabled=1");
    }

    // 3. Local Mesh Controller active yield
    for cfg in ["zmesh", "zte_mesh"] {
        if let Some(doc) = read_uci_doc(root_prefix, cfg) {
            if let Some(sec) = doc
                .find_section("global", "global")
                .or_else(|| doc.sections.iter().find(|s| s.sec_type == "global"))
            {
                let enabled = sec.opt_bool("enabled");
                let role = sec.opt("role").unwrap_or("controller");
                let fttr_master = sec.opt_bool("fttr_master");
                if fttr_master {
                    return GateVerdict::deny("local node configured as FTTR master");
                }
                if enabled && role == "controller" {
                    return GateVerdict::deny(format!("local {} controller active", cfg));
                }
                if enabled
                    && role == "auto"
                    && sec.opt("passphrase").map(|v| !v.is_empty()).unwrap_or(false)
                {
                    return GateVerdict::deny(format!("local {} auto-controller active", cfg));
                }
            }
        }
    }

    // 4. Local FTTR OLT Master yield (`zwrt-olt` / `pon.main.mode=olt` / active `fttr0` OLT port)
    if let Some(olt) = read_uci_doc(root_prefix, "olt")
        .or_else(|| read_uci_doc(root_prefix, "zwrt_olt"))
    {
        if olt.sections.iter().any(|s| s.opt_bool("enabled")) {
            return GateVerdict::deny("local zwrt-olt FTTR master enabled");
        }
    }
    if let Some(pon) = read_uci_doc(root_prefix, "pon") {
        if pon.sections.iter().any(|s| {
            s.opt("mode")
                .map(|m| m.eq_ignore_ascii_case("olt"))
                .unwrap_or(false)
                || s.opt_bool("fttr_master")
        }) {
            return GateVerdict::deny("local pon configured in FTTR OLT master mode");
        }
    }
    let cascade = read_mesh_opt(root_prefix, "fttr_cascade").as_deref() == Some("1");
    let is_fttr_slave = read_mesh_opt(root_prefix, "fttr_slave").as_deref() == Some("1");
    if !cascade
        && !is_fttr_slave
        && read_sysfs_trimmed(root_prefix, "sys/class/net/fttr0/carrier").as_deref() == Some("1")
    {
        return GateVerdict::deny("local fttr0 OLT downlink carrier active (FTTR master)");
    }

    GateVerdict::allow("L0 passed: local node is neither Mesh controller nor FTTR OLT master")
}

/// Minimal zero-dependency JSON string field extractor (`"key":"value"`).
pub fn extract_json_str(json: &str, key: &str) -> Option<String> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if !after.starts_with('"') {
        return None;
    }
    let mut out = String::new();
    let mut escaped = false;
    for ch in after[1..].chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else if ch == '"' {
            return Some(out);
        } else {
            out.push(ch);
        }
    }
    None
}

/// Minimal zero-dependency JSON boolean field extractor (`"key":true|false`).
pub fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let needle = format!("\"{}\"", key);
    let idx = json.find(&needle)?;
    let rest = &json[idx + needle.len()..];
    let colon = rest.find(':')?;
    let after = rest[colon + 1..].trim_start();
    if after.starts_with("true") {
        Some(true)
    } else if after.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

/// **L1 Gate**: Query `/var/run/zte-pond.sock` for `ZWRT-FTTR` + `service_ready` + `pon` carrier.
pub fn evaluate_l1_pond(
    root_prefix: &Path,
    pon_ifname: &str,
    pond: &mut dyn PondClient,
) -> FttrL1Info {
    let mut info = FttrL1Info {
        auth_ok: true,
        ..FttrL1Info::default()
    };

    if let Ok(status_json) = pond.query("STATUS") {
        info.pond_reachable = true;
        if let Some(v) = extract_json_str(&status_json, "olt_vendor_id") {
            info.olt_vendor = sanitize_token(&v);
        }
        if let Some(eq) = extract_json_str(&status_json, "olt_equipment_id") {
            info.olt_equipment_id = sanitize_token(&eq);
        }
        if let Some(sn) = extract_json_str(&status_json, "onu_sn")
            .or_else(|| extract_json_str(&status_json, "sn"))
        {
            info.onu_sn = sanitize_token(&sn);
        }
        if let Some(ok) = extract_json_bool(&status_json, "auth_ok") {
            info.auth_ok = ok;
        } else if let Some(st) = extract_json_str(&status_json, "auth_status") {
            let low = st.to_ascii_lowercase();
            info.auth_ok = !matches!(low.as_str(), "failed" | "rejected" | "denied" | "unauth");
        }
        info.is_zwrt_fttr = info.olt_equipment_id.starts_with(FTTR_OLT_EQUIP_PREFIX);
    }

    if info.pond_reachable {
        if let Ok(dp_json) = pond.query("DATAPATH") {
            info.service_ready = extract_json_bool(&dp_json, "service_ready").unwrap_or(false);
        }
    }

    let carrier_rel = format!("sys/class/net/{}/carrier", pon_ifname);
    info.pon_carrier = read_sysfs_trimmed(root_prefix, &carrier_rel).as_deref() == Some("1");

    info
}

/// **L2 Gate**: UCI flags & ISP-WAN Guard (NEVER hijacks an ISP WAN ONU!).
pub fn evaluate_l2_isp_wan_guard(root_prefix: &Path) -> GateVerdict {
    if read_mesh_opt(root_prefix, "auto_adopt_fttr").as_deref() == Some("0") {
        return GateVerdict::deny("auto_adopt_fttr=0");
    }
    if read_mesh_opt(root_prefix, "user_disabled").as_deref() == Some("1") {
        return GateVerdict::deny("user_disabled=1");
    }
    if read_mesh_opt(root_prefix, "auto_adopt_state").as_deref() == Some("disabled") {
        return GateVerdict::deny("auto_adopt_state=disabled");
    }

    // 1. Live `pppoe-*` netdev check in `/sys/class/net`
    let net_dir = root_prefix.join("sys/class/net");
    if let Ok(entries) = fs::read_dir(&net_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("pppoe-") {
                let carrier = fs::read_to_string(entry.path().join("carrier"))
                    .unwrap_or_else(|_| "1".into());
                if carrier.trim() != "0" {
                    return GateVerdict::deny(format!("active ISP PPPoE netdev {}", name));
                }
            }
        }
    }

    // 2. `/etc/config/network` ISP WAN credentials & active L3 PON WAN check
    if let Some(net) = read_uci_doc(root_prefix, "network") {
        for sec in &net.sections {
            if sec.sec_type != "interface" {
                continue;
            }
            if matches!(sec.name.as_str(), "loopback" | "lan") {
                continue;
            }
            if sec.opt_bool("disabled") || sec.opt("auto") == Some("0") {
                continue;
            }
            // Internal ZTE PON management channel is explicitly excluded from ISP WAN guard
            if sec.opt_bool("zte_pon_mgmt") {
                continue;
            }
            let proto = sec.opt("proto").unwrap_or("").trim().to_ascii_lowercase();
            let dev = sec
                .opt("device")
                .or_else(|| sec.opt("ifname"))
                .unwrap_or("")
                .trim();
            let is_wan_name = sec.name == "wan" || sec.name.starts_with("wan");
            let is_pon_vlan = is_pon_l3_dev_name(dev);
            let defaultroute_enabled = sec.opt("defaultroute") != Some("0");

            if proto == "pppoe" {
                let has_creds = sec.opt("username").map(|v| !v.is_empty()).unwrap_or(false)
                    || sec.opt("password").map(|v| !v.is_empty()).unwrap_or(false);
                if has_creds || is_wan_name || is_pon_vlan {
                    return GateVerdict::deny(format!(
                        "active ISP PPPoE WAN on interface '{}' (device='{}')",
                        sec.name, dev
                    ));
                }
            } else if proto == "dhcp" || proto == "dhcpv6" {
                if is_pon_vlan {
                    return GateVerdict::deny(format!(
                        "active ISP DHCP PON-VLAN WAN on '{}' ({})",
                        sec.name, dev
                    ));
                }
                if is_wan_name && defaultroute_enabled && !dev.is_empty() && dev != "pon" {
                    let has_isp_hint = sec.opt("clientid").map(|v| !v.is_empty()).unwrap_or(false)
                        || sec.opt("vendorid").map(|v| !v.is_empty()).unwrap_or(false)
                        || read_sysfs_trimmed(
                            root_prefix,
                            &format!("sys/class/net/{}/carrier", dev),
                        )
                        .as_deref()
                            == Some("1");
                    if has_isp_hint {
                        return GateVerdict::deny(format!(
                            "active ISP DHCP WAN on '{}' (device='{}')",
                            sec.name, dev
                        ));
                    }
                }
            } else if proto == "static" {
                let has_static_wan = sec.opt("ipaddr").map(|v| !v.is_empty()).unwrap_or(false)
                    && (sec.opt("gateway").map(|v| !v.is_empty()).unwrap_or(false)
                        || is_pon_vlan
                        || is_wan_name);
                if has_static_wan && defaultroute_enabled {
                    return GateVerdict::deny(format!(
                        "active ISP static WAN on '{}' (device='{}')",
                        sec.name, dev
                    ));
                }
            }
        }
    }

    GateVerdict::allow("L2 passed: no active ISP WAN or user block")
}

/// Builds an unbridged L2 Ethernet `0x893A` probe frame carrying `AP-Autoconfig Search` (`0x0007`).
pub fn build_l3_probe_frame(src_mac: [u8; 6], mid: u16) -> Vec<u8> {
    let mut w = CmduBuilder::new(
        CMDU_AP_AUTOCFG_SEARCH,
        mid,
        CMDU_FLAG_LAST_FRAG | CMDU_FLAG_RELAY,
    );
    w.push_tlv(TLV_AL_MAC, &src_mac);
    w.push_tlv(TLV_SEARCHED_ROLE, &[ROLE_REGISTRAR]);
    w.push_tlv(TLV_AUTOCFG_FREQ_BAND, &[Band::Band5G.to_1905_code()]);
    w.push_tlv(TLV_SEARCHED_SERVICE, &[0x01, MAP_SVC_CONTROLLER]);
    w.push_tlv(TLV_MULTIAP_PROFILE, &[MAP_PROFILE_R2]);
    let cmdu = w.finish();

    let mut frame = Vec::with_capacity(14 + cmdu.len());
    frame.extend_from_slice(&MCAST_1905_MAC);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&ETH_P_1905.to_be_bytes());
    frame.extend_from_slice(&cmdu);
    frame
}

/// Inspects a raw L2 Ethernet frame received on unbridged `pon`.
/// Returns `Some((ctrl_mac, msg_type))` iff it is an upstream Controller
/// `AP-Autoconfig Response` (`0x0008`) or `AP-Autoconfig Renew` (`0x000A`).
pub fn inspect_l3_probe_rx(frame: &[u8], local_pon_mac: [u8; 6]) -> Option<([u8; 6], u16)> {
    if frame.len() < 14 + 8 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_P_1905 {
        return None;
    }
    let src_mac: [u8; 6] = frame[6..12].try_into().ok()?;
    if mac_is_zero(src_mac) || src_mac == local_pon_mac {
        return None;
    }
    let parsed = parse_cmdu(&frame[14..]).ok()?;
    if matches!(
        parsed.hdr.msg_type,
        CMDU_AP_AUTOCFG_RESP | CMDU_AP_AUTOCFG_RENEW
    ) {
        Some((src_mac, parsed.hdr.msg_type))
    } else {
        None
    }
}

/// Boot-time crash recovery for interrupted FTTR adoption.
///
/// If `<root>/etc/zte-mesh-net-pending` exists at boot, restores backed-up configs
/// from `<root>/etc/zmesh-adopt-backup/` into `<root>/etc/config/` and removes the
/// pending sentinel file.
pub fn recover_pending_boot(root_prefix: &Path) -> io::Result<BootRecoveryReport> {
    let sentinel = root_prefix.join(PENDING_SENTINEL_REL);
    if !sentinel.exists() {
        return Ok(BootRecoveryReport {
            recovered: false,
            restored_files: Vec::new(),
            sentinel_removed: false,
        });
    }

    let backup_dir = root_prefix.join(BACKUP_DIR_REL);
    let cfg_dir = root_prefix.join("etc/config");
    fs::create_dir_all(&cfg_dir)?;

    let mut restored_files = Vec::new();
    if backup_dir.is_dir() {
        for name in BACKUP_CONFIG_FILES {
            let src = backup_dir.join(name);
            if src.is_file() {
                let data = fs::read(&src)?;
                let dst = cfg_dir.join(name);
                atomic_write_bytes(&dst, &data)?;
                restored_files.push((*name).to_string());
            }
        }
    }

    fs::remove_file(&sentinel)?;
    Ok(BootRecoveryReport {
        recovered: true,
        restored_files,
        sentinel_removed: true,
    })
}

fn atomic_write(path: &Path, content: &str) -> io::Result<()> {
    atomic_write_bytes(path, content.as_bytes())
}

fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("fttr.tmp");
    fs::write(&tmp, bytes)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ----------------------------------------------------------------------------
// FTTR Auto-Adopt FSM Engine
// ----------------------------------------------------------------------------

pub struct FttrAdoptFsm {
    pub enabled: bool,
    pub dry_run: bool,
    pub root_prefix: PathBuf,
    pub bridge: String,
    pub pon_ifname: String,
    pub pon_mac: [u8; 6],
    pub state: FttrState,
    pub ctrl_mac: [u8; 6],
    pub deadman_sec: u16,
    pub last_probe_tx_ms: u64,
    pub adopt_started_ms: u64,
    pub last_ctrl_seen_ms: u64,
    pub probe_tx_cnt: u32,
    pub probe_rx_ctrl_cnt: u32,
    pub probe_mid: u16,
    pub last_l1: FttrL1Info,
    pub last_reason: String,
}

impl FttrAdoptFsm {
    pub fn new(
        root_prefix: impl Into<PathBuf>,
        bridge: impl Into<String>,
        pon_mac: [u8; 6],
        enabled: bool,
        dry_run: bool,
    ) -> Self {
        Self {
            enabled,
            dry_run,
            root_prefix: root_prefix.into(),
            bridge: bridge.into(),
            pon_ifname: "pon".to_string(),
            pon_mac,
            state: FttrState::Idle,
            ctrl_mac: [0u8; 6],
            deadman_sec: DEFAULT_FTTR_DEADMAN_SEC,
            last_probe_tx_ms: 0,
            adopt_started_ms: 0,
            last_ctrl_seen_ms: 0,
            probe_tx_cnt: 0,
            probe_rx_ctrl_cnt: 0,
            probe_mid: 1,
            last_l1: FttrL1Info::default(),
            last_reason: String::new(),
        }
    }

    pub fn sentinel_path(&self) -> PathBuf {
        self.root_prefix.join(PENDING_SENTINEL_REL)
    }

    /// Records that a valid upstream controller was heard on the LAN bridge.
    pub fn notify_controller_seen(&mut self, now_ms: u64) {
        self.last_ctrl_seen_ms = now_ms;
    }

    pub fn backup_dir(&self) -> PathBuf {
        self.root_prefix.join(BACKUP_DIR_REL)
    }

    pub fn deadman_deadline_ms(&self) -> u64 {
        let sec = if self.deadman_sec == 0 {
            DEFAULT_FTTR_DEADMAN_SEC
        } else {
            self.deadman_sec
        };
        self.adopt_started_ms.saturating_add(u64::from(sec) * 1_000)
    }

    fn backup_configs(&self) -> io::Result<()> {
        let bak = self.backup_dir();
        let cfg = self.root_prefix.join("etc/config");
        fs::create_dir_all(&bak)?;
        for name in BACKUP_CONFIG_FILES {
            let src = cfg.join(name);
            if src.is_file() {
                let data = fs::read(&src)?;
                atomic_write_bytes(&bak.join(name), &data)?;
            }
        }
        Ok(())
    }

    fn write_pending_sentinel(&self, now_ms: u64) -> io::Result<()> {
        let body = format!(
            "started_ms={}\ndeadman_sec={}\nbridge={}\npon={}\ncontroller={}\n",
            now_ms,
            self.deadman_sec,
            self.bridge,
            self.pon_ifname,
            format_mac(self.ctrl_mac)
        );
        atomic_write(&self.sentinel_path(), &body)
    }

    /// Executes atomic adoption: backup -> write `/etc/zte-mesh-net-pending` -> apply net ops.
    fn begin_atomic_adoption(
        &mut self,
        sys_ops: &mut dyn FttrSystemOps,
        ctrl_mac: [u8; 6],
        now_ms: u64,
    ) -> io::Result<()> {
        self.ctrl_mac = ctrl_mac;
        if !self.dry_run {
            self.backup_configs()?;
            self.write_pending_sentinel(now_ms)?;
        }
        self.adopt_started_ms = now_ms;
        self.state = FttrState::Adopting2Pc;
        self.last_reason = format!(
            "atomic adoption started (controller={}, deadman={}s)",
            format_mac(ctrl_mac),
            self.deadman_sec
        );
        if let Err(e) = sys_ops.apply_adoption(&self.root_prefix, &self.bridge, &self.pon_ifname) {
            let _ = self.rollback_adoption(sys_ops, "apply_adoption failed");
            return Err(e);
        }
        Ok(())
    }

    /// Confirms adoption once `br-lan` has DHCPv4 and the controller is pinned.
    /// Removes `/etc/zte-mesh-net-pending` and transitions to `FttrState::Adopted`.
    pub fn confirm_adoption(&mut self) -> io::Result<bool> {
        if self.state != FttrState::Adopting2Pc {
            return Ok(false);
        }
        let sentinel = self.sentinel_path();
        if sentinel.exists() {
            fs::remove_file(&sentinel)?;
        }
        self.state = FttrState::Adopted;
        self.last_reason = format!(
            "confirmed FTTR Sub-ONT agent (controller={})",
            format_mac(self.ctrl_mac)
        );
        Ok(true)
    }

    /// Restores configs from `/etc/zmesh-adopt-backup`, removes `/etc/zte-mesh-net-pending`,
    /// reloads system services, and enters `FttrState::RolledBack`.
    pub fn rollback_adoption(
        &mut self,
        sys_ops: &mut dyn FttrSystemOps,
        reason: &str,
    ) -> io::Result<()> {
        let _ = recover_pending_boot(&self.root_prefix)?;
        let _ = sys_ops.reload_after_rollback(&self.root_prefix);
        self.state = FttrState::RolledBack;
        self.last_reason = format!("rolled back: {}", reason);
        Ok(())
    }

    /// Advances the 3-layer FTTR Auto-Adopt FSM by one tick.
    pub fn tick(
        &mut self,
        pond: &mut dyn PondClient,
        probe: &mut dyn FttrProbeTransport,
        sys_ops: &mut dyn FttrSystemOps,
        controller_pinned: bool,
        now_ms: u64,
    ) -> FttrTickOutcome {
        if !self.enabled {
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: "fttr auto-adopt disabled".into(),
            };
        }

        // Handle active 2PC adoption window first (confirm or 45 s dead-man rollback)
        if self.state == FttrState::Adopting2Pc {
            let ctrl_ok = controller_pinned
                || (self.last_ctrl_seen_ms > 0 && self.last_ctrl_seen_ms >= self.adopt_started_ms);
            if ctrl_ok && sys_ops.has_bridge_dhcp_ipv4(&self.root_prefix, &self.bridge) {
                let _ = self.confirm_adoption();
                return FttrTickOutcome {
                    state: self.state,
                    need_reopen_l2: false,
                    probe_sent: false,
                    rolled_back: false,
                    reason: self.last_reason.clone(),
                };
            }
            if now_ms >= self.deadman_deadline_ms() {
                let _ = self.rollback_adoption(
                    sys_ops,
                    &format!("{}s dead-man timer expired", self.deadman_sec),
                );
                return FttrTickOutcome {
                    state: self.state,
                    need_reopen_l2: false,
                    probe_sent: false,
                    rolled_back: true,
                    reason: self.last_reason.clone(),
                };
            }
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: "waiting for br-lan DHCPv4 and controller pin".into(),
            };
        }

        if self.state == FttrState::Adopted {
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: "already adopted".into(),
            };
        }

        // Layer L0: Controller / FTTR-Master Yield
        let l0 = evaluate_l0_yield(&self.root_prefix);
        if !l0.passed {
            self.state = FttrState::Yielded;
            self.last_reason = l0.reason.clone();
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: l0.reason,
            };
        }

        // Already bridged into br-lan -> already adopted on optical bridge
        if is_pon_bridged(&self.root_prefix, &self.bridge, &self.pon_ifname) {
            self.state = FttrState::Adopted;
            self.last_reason = "pon already bridged in br-lan".into();
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: self.last_reason.clone(),
            };
        }

        // Layer L1: /var/run/zte-pond.sock (ZWRT-FTTR + service_ready + pon carrier up)
        let l1 = evaluate_l1_pond(&self.root_prefix, &self.pon_ifname, pond);
        self.last_l1 = l1.clone();
        if !l1.passed() {
            self.state = FttrState::Idle;
            self.last_reason = format!(
                "L1 not ready (pond={}, zwrt_fttr={}, service_ready={}, carrier={}, auth={})",
                l1.pond_reachable, l1.is_zwrt_fttr, l1.service_ready, l1.pon_carrier, l1.auth_ok
            );
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: self.last_reason.clone(),
            };
        }

        // Layer L2: UCI / ISP-WAN Guard (NEVER hijacks ISP WAN!)
        let l2 = evaluate_l2_isp_wan_guard(&self.root_prefix);
        if !l2.passed {
            self.state = FttrState::BlockedL2;
            self.last_reason = l2.reason.clone();
            return FttrTickOutcome {
                state: self.state,
                need_reopen_l2: false,
                probe_sent: false,
                rolled_back: false,
                reason: l2.reason,
            };
        }

        // Layer L3: Unbridged AF_PACKET 0x893A probe on `pon`
        self.state = FttrState::ProbingL3;
        let mut probe_sent = false;
        if self.last_probe_tx_ms == 0
            || now_ms.saturating_sub(self.last_probe_tx_ms) >= FTTR_PROBE_INTERVAL_MS
        {
            let frame = build_l3_probe_frame(self.pon_mac, self.probe_mid);
            self.probe_mid = self.probe_mid.wrapping_add(1).max(1);
            if probe.send_eth_frame(&self.pon_ifname, &frame).is_ok() {
                self.last_probe_tx_ms = now_ms;
                self.probe_tx_cnt += 1;
                probe_sent = true;
            }
        }

        if let Ok(Some(rx)) = probe.recv_eth_frame(&self.pon_ifname) {
            if let Some((ctrl_mac, msg_type)) = inspect_l3_probe_rx(&rx, self.pon_mac) {
                self.probe_rx_ctrl_cnt += 1;
                self.last_reason = format!(
                    "L3 confirmed upstream controller {} via CMDU 0x{:04x}",
                    format_mac(ctrl_mac),
                    msg_type
                );
                if self.begin_atomic_adoption(sys_ops, ctrl_mac, now_ms).is_ok() {
                    return FttrTickOutcome {
                        state: self.state,
                        need_reopen_l2: true,
                        probe_sent,
                        rolled_back: false,
                        reason: self.last_reason.clone(),
                    };
                }
            }
        }

        FttrTickOutcome {
            state: self.state,
            need_reopen_l2: false,
            probe_sent,
            rolled_back: false,
            reason: "L3 probing unbridged pon for upstream controller".into(),
        }
    }
}
