// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `zmesh-agent`: EasyMesh R2 + ZMesh-Ext v1 dual-mode agent,
//! 3-Layer FTTR Sub-ONT Auto-Adopt (Scheme A), native OpenWrt 25.12 ZWRT backend,
//! and 802.11s wireless backhaul loop guard.
//!
//! Completely self-contained (`std`-only, zero external crates).

pub mod backhaul;
pub mod backend_zwrt;
pub mod core;
pub mod fttr_adopt;

use std::fs;
use std::io;
#[cfg(target_os = "linux")]
use std::os::raw::{c_char, c_uint};
use std::os::raw::{c_int, c_ulong, c_void};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use ferro_sys::libc_ffi::{
    in_addr, poll, pollfd, recvfrom, sendto, setsockopt, sockaddr_in, socklen_t, AF_INET, EINTR,
    POLLERR, POLLHUP, POLLIN, SOL_SOCKET, SO_BROADCAST,
};
#[cfg(target_os = "linux")]
use ferro_sys::libc_ffi::{
    bind, close, cstr_ptr_to_string, if_indextoname, socket, sockaddr_ll, AF_PACKET,
    ETH_P_LOOP_GUARD, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW,
};

use crate::ir::ZMESH_UDP_FALLBACK_PORT;
use crate::transport::L2Transport;
use crate::wire_1905::{udp_decap, udp_encap};

pub use self::backhaul::{
    build_probe_frame, is_non_dfs_5g_channel, parse_probe_frame, parse_sysfs_port_no,
    resolve_uplink_port_from_sysfs, select_no_cac_mesh0_width, validate_mesh0_activation,
    BackhaulConfig, BackhaulEngine, BackhaulGuardViolation, BackhaulMode, BackhaulOps,
    BackhaulState, BridgeWiredPort, DfsChannelState, MeshLinkState, ProbePacket, SysBackhaulOps,
    BH_CONF_PATH, BH_ETHERTYPE, BH_IFNAME, BH_WDS_AP_IFNAME,
};
pub use self::backend_zwrt::{
    akm_to_uci_security, enforce_cn_eht160_radar_guard, has_managed_mlo, is_mlo_iface,
    HostapdCtrl, UciDocument, UciSection, UnixHostapdCtrl, ZwrtBackend,
};
pub use self::core::{
    install_signal_handlers, request_shutdown, reset_shutdown_flag, shutdown_requested,
    AclBlockEntry, AclBlockTable, AclInsertOutcome, AgentBackend, AgentCore, AgentError,
    AgentState, AgentTickAction, ApplyReport, Band, CmduBuilder, ExtSubtype, HandleCmduResult,
    IntentIr, NeighborEntry, Pending2Pc, ProtoMode, RadioConfigIntent, RadioInfo, RoamReqIr,
    StaMetric, TwoPcPhase, CTRL_PIN_TIMEOUT_MS, DEFAULT_2PC_DEADLINE_SEC, MAX_ACL_BLOCKS_PER_BAND,
};
pub use self::fttr_adopt::{
    build_l3_probe_frame, evaluate_l0_yield, evaluate_l1_pond, evaluate_l2_isp_wan_guard,
    inspect_l3_probe_rx, is_pon_bridged, is_pon_l3_dev_name, is_valid_bridge_dhcp_ipv4,
    links_and_addrs_have_bridge_ipv4, recover_pending_boot, BootRecoveryReport, FttrAdoptFsm,
    FttrL1Info, FttrProbeTransport, FttrState, FttrSystemOps, FttrTickOutcome, GateVerdict,
    PondClient, SysFttrOps, SysFttrProbeTransport, UnixPondClient, DEFAULT_FTTR_DEADMAN_SEC,
    DEFAULT_POND_SOCK_PATH, FTTR_OLT_EQUIP_PREFIX, PENDING_SENTINEL_REL,
};

pub const AGENT_VERSION: &str = "2.0.0-rust";

/// Sets the OS process/thread name (up to 15 bytes + NUL) via Linux `prctl(PR_SET_NAME)`.
pub fn set_process_name(name: &str) {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::{c_int, c_ulong};
        const PR_SET_NAME: c_int = 15;
        extern "C" {
            fn prctl(
                option: c_int,
                arg2: c_ulong,
                arg3: c_ulong,
                arg4: c_ulong,
                arg5: c_ulong,
            ) -> c_int;
        }
        let mut buf = [0u8; 16];
        let bytes = name.as_bytes();
        let n = bytes.len().min(15);
        buf[..n].copy_from_slice(&bytes[..n]);
        unsafe {
            let _ = prctl(
                PR_SET_NAME,
                buf.as_ptr() as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
                0 as c_ulong,
            );
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = name;
    }
}

/// Reason why `zmesh-agent` should run or exit cleanly with 0 KB RAM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ActivationReason {
    FttrSlave,
    AgentEnabledFlag,
    RoleAgent,
    YieldPrplmesh,
    DisabledByUser,
    ControllerIdleZeroRam,
    ControllerActiveYield,
}

/// Evaluated activation policy for `zmesh-agent`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivationStatus {
    pub active: bool,
    pub reason: ActivationReason,
    pub role: String,
    pub enabled: bool,
    pub fttr_slave: bool,
    pub bridge: String,
    pub backend: String,
    pub auto_adopt_fttr: bool,
}

fn read_uci_doc(root: &Path, name: &str) -> Option<UciDocument> {
    let raw = fs::read_to_string(root.join("etc/config").join(name)).ok()?;
    Some(UciDocument::parse(&raw))
}

fn read_global_opt(doc: Option<&UciDocument>, key: &str) -> Option<String> {
    let d = doc?;
    let sec = d.find_zmesh_global()?;
    sec.opt(key).map(ToString::to_string)
}

/// Evaluates whether `zmesh-agent` should run based on `/etc/config/{zmesh,zte_mesh,prplmesh}`.
///
/// Enforces the zero-new-always-on-daemon invariant:
/// - `role == "controller" && enabled == 0 && fttr_slave == 0` -> `active = false` (exit 0 immediately).
/// - `role == "agent"` (enabled or unadopted) or `fttr_slave == 1` or `agent_enabled == 1` -> `active = true`.
/// - `prplmesh.config.enabled == 1`, `agent_disabled == 1`, or `user_disabled == 1` -> `active = false`.
pub fn check_agent_active(root_prefix: &Path) -> ActivationStatus {
    let prpl = read_uci_doc(root_prefix, "prplmesh");
    let zmesh = read_uci_doc(root_prefix, "zmesh");
    let zte_mesh = read_uci_doc(root_prefix, "zte_mesh");

    let role = read_global_opt(zmesh.as_ref(), "role")
        .or_else(|| read_global_opt(zte_mesh.as_ref(), "role"))
        .unwrap_or_else(|| "controller".to_string());
    let enabled = read_global_opt(zmesh.as_ref(), "enabled").as_deref() == Some("1");
    let fttr_slave = read_global_opt(zmesh.as_ref(), "fttr_slave").as_deref() == Some("1");
    let agent_enabled = read_global_opt(zmesh.as_ref(), "agent_enabled").as_deref() == Some("1");
    let agent_disabled = read_global_opt(zmesh.as_ref(), "agent_disabled").as_deref() == Some("1")
        || read_global_opt(zte_mesh.as_ref(), "agent_disabled").as_deref() == Some("1");
    let user_disabled = read_global_opt(zmesh.as_ref(), "user_disabled").as_deref() == Some("1")
        || read_global_opt(zte_mesh.as_ref(), "user_disabled").as_deref() == Some("1");
    let onboard_state = read_global_opt(zmesh.as_ref(), "onboard_state").unwrap_or_default();
    let bridge = read_global_opt(zmesh.as_ref(), "bridge")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "br-lan".to_string());
    let backend = read_global_opt(zmesh.as_ref(), "backend")
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "zwrt".to_string());
    let auto_adopt_fttr =
        read_global_opt(zmesh.as_ref(), "auto_adopt_fttr").as_deref() != Some("0")
            && read_global_opt(zte_mesh.as_ref(), "auto_adopt_fttr").as_deref() != Some("0");

    let prpl_enabled = prpl
        .as_ref()
        .map(|d| d.sections.iter().any(|s| s.opt_bool("enabled")))
        .unwrap_or(false);

    let (active, reason) = if prpl_enabled {
        (false, ActivationReason::YieldPrplmesh)
    } else if agent_disabled || user_disabled {
        (false, ActivationReason::DisabledByUser)
    } else if fttr_slave {
        (true, ActivationReason::FttrSlave)
    } else if agent_enabled {
        (true, ActivationReason::AgentEnabledFlag)
    } else if role == "agent" && (enabled || onboard_state != "adopted") {
        (true, ActivationReason::RoleAgent)
    } else if role == "controller" && !enabled {
        (false, ActivationReason::ControllerIdleZeroRam)
    } else {
        (false, ActivationReason::ControllerActiveYield)
    };

    ActivationStatus {
        active,
        reason,
        role,
        enabled,
        fttr_slave,
        bridge,
        backend,
        auto_adopt_fttr,
    }
}

fn read_iface_mac(root_prefix: &Path, ifname: &str) -> Option<[u8; 6]> {
    let addr_path = root_prefix
        .join("sys/class/net")
        .join(ifname)
        .join("address");
    let raw = fs::read_to_string(addr_path).ok()?;
    let mac = core::parse_mac(&raw)?;
    if core::mac_is_zero(mac) {
        None
    } else {
        Some(mac)
    }
}

fn read_al_mac(root_prefix: &Path, bridge: &str) -> [u8; 6] {
    read_iface_mac(root_prefix, bridge).unwrap_or([0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01])
}

/// Resolves a Linux interface index to its netdev name via `<root>/sys/class/net/*/ifindex`.
pub fn resolve_ifname_by_ifindex(root_prefix: &Path, ifindex: u32) -> Option<String> {
    if ifindex == 0 {
        return None;
    }
    let net_dir = root_prefix.join("sys/class/net");
    let rd = fs::read_dir(net_dir).ok()?;
    for entry in rd.flatten() {
        let Ok(raw) = fs::read_to_string(entry.path().join("ifindex")) else {
            continue;
        };
        if raw.trim().parse::<u32>().ok() == Some(ifindex) {
            return Some(entry.file_name().to_string_lossy().to_string());
        }
    }
    None
}

#[cfg(target_os = "linux")]
const PACKET_OUTGOING: u8 = 4;

/// Dedicated non-blocking `AF_PACKET` `ETH_P_LOOP_GUARD` (`0x88B6`) raw receiver so
/// loop-guard probes are captured on ANY interface even when isolated out of `br-lan`.
struct LoopGuardSocket {
    #[cfg(target_os = "linux")]
    fd: c_int,
}

impl LoopGuardSocket {
    fn open() -> Self {
        #[cfg(target_os = "linux")]
        {
            let proto_be = ETH_P_LOOP_GUARD.to_be();
            let fd = unsafe {
                socket(
                    AF_PACKET,
                    SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC,
                    proto_be as c_int,
                )
            };
            if fd < 0 {
                return Self { fd: -1 };
            }
            let sll = sockaddr_ll {
                sll_family: AF_PACKET as u16,
                sll_protocol: proto_be,
                sll_ifindex: 0, // Bind across ALL interfaces (including isolated ports & mesh0)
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
                unsafe {
                    let _ = close(fd);
                }
                return Self { fd: -1 };
            }
            Self { fd }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {}
        }
    }

    fn raw_fd(&self) -> Option<c_int> {
        #[cfg(target_os = "linux")]
        {
            if self.fd >= 0 {
                Some(self.fd)
            } else {
                None
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            None
        }
    }

    fn recv(&self, root_prefix: &Path) -> Option<(String, i32, Vec<u8>)> {
        #[cfg(target_os = "linux")]
        {
            if self.fd < 0 {
                return None;
            }
            let mut buf = [0u8; 1600];
            loop {
                let mut sll = sockaddr_ll::default();
                let mut slen = std::mem::size_of::<sockaddr_ll>() as socklen_t;
                let n = unsafe {
                    recvfrom(
                        self.fd,
                        buf.as_mut_ptr() as *mut c_void,
                        buf.len(),
                        0,
                        &mut sll as *mut sockaddr_ll as *mut c_void,
                        &mut slen,
                    )
                };
                if n < 0 {
                    if io::Error::last_os_error().raw_os_error() == Some(EINTR) {
                        continue;
                    }
                    return None;
                }
                if n < 14 || sll.sll_pkttype == PACKET_OUTGOING {
                    continue;
                }
                let ifindex = sll.sll_ifindex;
                if ifindex <= 0 {
                    continue;
                }
                let ifname = resolve_ifname_by_ifindex(root_prefix, ifindex as u32)
                    .unwrap_or_else(|| {
                        let mut name_buf = [0 as c_char; 16];
                        let ptr =
                            unsafe { if_indextoname(ifindex as c_uint, name_buf.as_mut_ptr()) };
                        cstr_ptr_to_string(ptr as *const c_char)
                    });
                return Some((ifname, ifindex, buf[..n as usize].to_vec()));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root_prefix;
            None
        }
    }
}

impl Drop for LoopGuardSocket {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        if self.fd >= 0 {
            unsafe {
                let _ = close(self.fd);
            }
            self.fd = -1;
        }
    }
}

fn enable_udp_broadcast(transport: &L2Transport) {
    if !transport.udp_active || transport.udp_fd < 0 {
        return;
    }
    let one: c_int = 1;
    unsafe {
        let _ = setsockopt(
            transport.udp_fd,
            SOL_SOCKET,
            SO_BROADCAST,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        );
    }
}

fn send_udp_to(transport: &mut L2Transport, al_mac: [u8; 6], cmdu: &[u8], dst: &sockaddr_in) -> bool {
    if !transport.udp_active || transport.udp_fd < 0 {
        return false;
    }
    let Ok(pkt) = udp_encap(&al_mac, 0, cmdu) else {
        return false;
    };
    let n = unsafe {
        sendto(
            transport.udp_fd,
            pkt.as_ptr() as *const c_void,
            pkt.len(),
            0,
            dst as *const sockaddr_in as *const c_void,
            std::mem::size_of::<sockaddr_in>() as socklen_t,
        )
    };
    if n < 0 {
        transport.tx_errors += 1;
        false
    } else {
        transport.tx_frames += 1;
        true
    }
}

fn send_udp_bcast(transport: &mut L2Transport, al_mac: [u8; 6], cmdu: &[u8]) -> bool {
    if !transport.udp_active || transport.udp_fd < 0 || transport.udp_port == 0 {
        return false;
    }
    let dst = sockaddr_in {
        sin_family: AF_INET as u16,
        sin_port: transport.udp_port.to_be(),
        sin_addr: in_addr { s_addr: u32::MAX },
        sin_zero: [0; 8],
    };
    send_udp_to(transport, al_mac, cmdu, &dst)
}

fn recv_udp_with_peer(transport: &mut L2Transport) -> Option<([u8; 6], Vec<u8>, sockaddr_in)> {
    if !transport.udp_active || transport.udp_fd < 0 {
        return None;
    }
    let mut pkt = [0u8; 1600];
    let mut peer = sockaddr_in::default();
    let mut slen = std::mem::size_of::<sockaddr_in>() as socklen_t;
    let n = loop {
        let r = unsafe {
            recvfrom(
                transport.udp_fd,
                pkt.as_mut_ptr() as *mut c_void,
                pkt.len(),
                0,
                &mut peer as *mut sockaddr_in as *mut c_void,
                &mut slen,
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
    transport.rx_frames += 1;
    Some((al, cmdu.to_vec(), peer))
}

/// Processes one incoming IEEE 1905.1a / ZMesh-Ext v1 CMDU, transmits any generated reply
/// back over L2 (and UDP when received via UDP), and syncs controller liveness into
/// `FttrAdoptFsm` and `BackhaulEngine`.
#[allow(clippy::too_many_arguments)]
pub fn handle_rx_cmdu_and_reply(
    agent: &mut AgentCore,
    backend: &mut dyn AgentBackend,
    fttr: &mut FttrAdoptFsm,
    bh: &mut BackhaulEngine,
    transport: &mut L2Transport,
    src_mac: [u8; 6],
    cmdu_bytes: &[u8],
    udp_peer: Option<sockaddr_in>,
    last_ctrl_udp_peer: &mut Option<sockaddr_in>,
    now_ms: u64,
) -> Option<HandleCmduResult> {
    let res = agent.handle_cmdu(backend, src_mac, cmdu_bytes, now_ms).ok()?;
    if res.accepted && agent.controller_pinned && agent.controller_mac == src_mac {
        fttr.notify_controller_seen(now_ms);
        bh.set_controller_mac(agent.controller_mac);
        if let Some(peer) = udp_peer {
            *last_ctrl_udp_peer = Some(peer);
        }
    }
    if let Some(ref reply) = res.reply {
        let _ = transport.send_l2(src_mac, core::ETH_P_1905, reply);
        if let Some(ref peer) = udp_peer {
            if !send_udp_to(transport, agent.al_mac, reply, peer) {
                let _ = send_udp_bcast(transport, agent.al_mac, reply);
            }
        }
    }
    Some(res)
}

/// Executes EVERY `AgentTickAction` emitted by `AgentCore::tick()`, transmitting
/// `SendSearch` to `MCAST_1905_MAC` (`01:80:C2:00:00:13`) + UDP broadcast and
/// `SendApMetricsHeartbeat` to `controller_mac` + UDP fallback.
pub fn dispatch_agent_tick_actions(
    actions: &[AgentTickAction],
    al_mac: [u8; 6],
    controller_mac: [u8; 6],
    transport: &mut L2Transport,
    ctrl_udp_peer: Option<&sockaddr_in>,
    verbose: bool,
) -> usize {
    let mut tx_count = 0usize;
    for action in actions {
        match action {
            AgentTickAction::SendSearch { band, frame } => {
                let _ = transport.send_l2(core::MCAST_1905_MAC, core::ETH_P_1905, frame);
                let _ = send_udp_bcast(transport, al_mac, frame);
                tx_count += 1;
                if verbose {
                    eprintln!(
                        "zmesh-agent: tx AP-Autoconfig Search band={} len={}",
                        band.as_str(),
                        frame.len()
                    );
                }
            }
            AgentTickAction::SendApMetricsHeartbeat { frame } => {
                let dst = if core::mac_is_zero(controller_mac) {
                    core::MCAST_1905_MAC
                } else {
                    controller_mac
                };
                let _ = transport.send_l2(dst, core::ETH_P_1905, frame);
                if let Some(peer) = ctrl_udp_peer {
                    let _ = send_udp_to(transport, al_mac, frame, peer);
                } else {
                    let _ = send_udp_bcast(transport, al_mac, frame);
                }
                tx_count += 1;
                if verbose {
                    eprintln!(
                        "zmesh-agent: tx AP-Metrics heartbeat dst={} len={}",
                        core::format_mac(dst),
                        frame.len()
                    );
                }
            }
            AgentTickAction::ControllerPinExpired { prev_controller } => {
                if verbose {
                    eprintln!(
                        "zmesh-agent: controller pin expired prev={}",
                        core::format_mac(*prev_controller)
                    );
                }
            }
            AgentTickAction::RollbackTriggered { tx_id, reason } => {
                if verbose {
                    eprintln!(
                        "zmesh-agent: 2PC rollback triggered tx_id={} reason={}",
                        tx_id, reason
                    );
                }
            }
            AgentTickAction::AclUnblocked {
                band,
                sta_mac,
                ifname,
            } => {
                if verbose {
                    eprintln!(
                        "zmesh-agent: ACL expired band={} sta={} ifname={}",
                        band.as_str(),
                        core::format_mac(*sta_mac),
                        ifname
                    );
                }
            }
        }
    }
    tx_count
}

fn print_usage(prog: &str) {
    println!(
        "Usage: {} [options]\n\
         \n\
         Options:\n\
           -h, --help             Show this help message and exit\n\
           --version              Print version and exit\n\
           --check-active         Exit 0 if agent should run (role=agent or fttr_slave=1), else 1\n\
           --root <dir>           Filesystem root prefix (default: /)\n\
           --bridge <if>          LAN bridge interface (default: br-lan)\n\
           --backend <id>         Device backend (default: zwrt)\n\
           --udp-port <port>      UDP fallback port (0 = disabled)\n\
           --work-dir <dir>       Runtime state directory\n\
           --deadman-sec <sec>    Override 2PC / FTTR dead-man timer seconds (default: 45)\n\
           --fttr-adopt           Enable 3-layer FTTR auto-adopt FSM\n\
           --no-fttr-adopt        Disable 3-layer FTTR auto-adopt FSM\n\
           --fttr-dry-run         Evaluate FTTR adoption without mutating network config\n\
           --fttr-probe-once      Run one L0/L1/L2/L3 FTTR probe evaluation and print JSON\n\
           --list-backends        List built-in device backends as JSON\n\
           --probe                Probe local radios and print JSON\n\
           --status               Print agent status JSON\n\
           --dry-run              Do not write wireless UCI or reload wifi\n\
           --once                 Run one cooperative tick and exit\n\
           -v, --verbose          Enable verbose logging",
        prog
    );
}

/// Entrypoint for the `zmesh-agent` multicall applet.
pub fn run_agent_main(args: &[String]) -> i32 {
    set_process_name("zmesh-agent");

    let prog = args
        .first()
        .map(String::as_str)
        .unwrap_or("zmesh-agent");

    let mut root_prefix = PathBuf::from("/");
    let mut bridge: Option<String> = None;
    let mut backend_id: Option<String> = None;
    let mut check_active = false;
    let mut list_backends = false;
    let mut do_probe = false;
    let mut do_status = false;
    let mut fttr_adopt_opt: Option<bool> = None;
    let mut fttr_dry_run = false;
    let mut fttr_probe_once = false;
    let mut dry_run = false;
    let mut once = false;
    let mut verbose = false;
    let mut udp_port: u16 = ZMESH_UDP_FALLBACK_PORT;
    let mut deadman_sec: u16 = DEFAULT_FTTR_DEADMAN_SEC;
    let mut work_dir: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_usage(prog);
                return 0;
            }
            "--version" => {
                println!("zmesh-agent {}", AGENT_VERSION);
                return 0;
            }
            "--check-active" => check_active = true,
            "--list-backends" => list_backends = true,
            "--probe" => do_probe = true,
            "--status" => do_status = true,
            "--fttr-adopt" => fttr_adopt_opt = Some(true),
            "--no-fttr-adopt" => fttr_adopt_opt = Some(false),
            "--fttr-dry-run" => fttr_dry_run = true,
            "--fttr-probe-once" => fttr_probe_once = true,
            "--dry-run" => dry_run = true,
            "--once" => once = true,
            "-v" | "--verbose" => verbose = true,
            "--root" if i + 1 < args.len() => {
                i += 1;
                root_prefix = PathBuf::from(&args[i]);
            }
            "--bridge" if i + 1 < args.len() => {
                i += 1;
                bridge = Some(args[i].clone());
            }
            "--backend" if i + 1 < args.len() => {
                i += 1;
                backend_id = Some(args[i].clone());
            }
            "--udp-port" if i + 1 < args.len() => {
                i += 1;
                if let Ok(p) = args[i].parse::<u16>() {
                    udp_port = p;
                }
            }
            "--work-dir" if i + 1 < args.len() => {
                i += 1;
                work_dir = Some(PathBuf::from(&args[i]));
            }
            "--deadman-sec" if i + 1 < args.len() => {
                i += 1;
                if let Ok(v) = args[i].parse::<u16>() {
                    if v > 0 {
                        deadman_sec = v;
                    }
                }
            }
            unknown => {
                eprintln!("zmesh-agent: unknown option '{}'", unknown);
                return 2;
            }
        }
        i += 1;
    }

    if list_backends {
        println!("{{\"ok\":true,\"backends\":[\"zwrt\"]}}");
        return 0;
    }

    let act = check_agent_active(&root_prefix);
    if check_active {
        return if act.active { 0 } else { 1 };
    }

    let bridge_name = bridge.unwrap_or_else(|| act.bridge.clone());
    let backend_name = backend_id.unwrap_or_else(|| act.backend.clone());
    if backend_name != "zwrt" {
        eprintln!("zmesh-agent: unsupported backend '{}'", backend_name);
        return 2;
    }

    // Boot-time crash recovery before any network or wireless action
    let _ = recover_pending_boot(&root_prefix);

    let al_mac = read_al_mac(&root_prefix, &bridge_name);
    let mut backend = ZwrtBackend::new(&root_prefix, &bridge_name, dry_run);

    if do_probe {
        match backend.probe_radios() {
            Ok(radios) => {
                println!(
                    "{{\"ok\":true,\"backend\":\"zwrt\",\"radio_count\":{}}}",
                    radios.len()
                );
                return 0;
            }
            Err(e) => {
                println!("{{\"ok\":false,\"error\":\"{}\"}}", e);
                return 1;
            }
        }
    }

    if do_status {
        let core = AgentCore::new(al_mac, &bridge_name);
        println!("{}", core.status_json());
        return 0;
    }

    if fttr_probe_once {
        let l0 = evaluate_l0_yield(&root_prefix);
        let bridged = is_pon_bridged(&root_prefix, &bridge_name, "pon");
        let mut pond = UnixPondClient::new(DEFAULT_POND_SOCK_PATH);
        let l1 = evaluate_l1_pond(&root_prefix, "pon", &mut pond);
        let l2 = evaluate_l2_isp_wan_guard(&root_prefix);
        println!(
            "{{\"yielded\":{},\"yield_reason\":\"{}\",\"pon_bridged\":{},\"l1_ok\":{},\"l2_ok\":{},\"l2_reason\":\"{}\"}}",
            !l0.passed, l0.reason, bridged, l1.passed(), l2.passed, l2.reason
        );
        return 0;
    }

    // Zero new always-on daemon invariant: exit 0 immediately when inactive (0 KB RAM)!
    if !act.active {
        return 0;
    }

    install_signal_handlers();

    // Open L2 (0x893A/0x88CC) + UDP ("ZM19") transport and dedicated 0x88B6 loop-guard socket.
    let mut transport = L2Transport::new(&bridge_name, udp_port);
    let _ = transport.open(&[]);
    enable_udp_broadcast(&transport);
    let effective_al_mac = if transport.l2_active && !core::mac_is_zero(transport.local_mac) {
        transport.local_mac
    } else {
        transport.local_mac = al_mac;
        al_mac
    };
    let loop_sock = LoopGuardSocket::open();

    let mut agent = AgentCore::new(effective_al_mac, &bridge_name);
    agent.backend_id = backend_name;
    if let Ok(model_str) = fs::read_to_string(root_prefix.join("tmp/sysinfo/model")) {
        let trimmed = model_str.trim();
        if !trimmed.is_empty() {
            let vendor = if trimmed.to_ascii_uppercase().contains("ZTE") {
                "ZTE"
            } else {
                "ZWRT"
            };
            agent.set_device_identity(vendor, trimmed, "");
        }
    }
    let _ = agent.refresh_telemetry(&mut backend);
    let status_dir = work_dir.unwrap_or_else(|| root_prefix.join("tmp/zmesh-agent"));
    let write_agent_status = |ag: &AgentCore| {
        if fs::create_dir_all(&status_dir).is_ok() {
            let tmp = status_dir.join("status.json.tmp");
            let dst = status_dir.join("status.json");
            if fs::write(&tmp, ag.status_json()).is_ok() {
                let _ = fs::rename(&tmp, &dst);
            }
        }
    };
    write_agent_status(&agent);
    let pon_mac = read_iface_mac(&root_prefix, "pon").unwrap_or(effective_al_mac);
    let fttr_enabled = fttr_adopt_opt.unwrap_or(act.auto_adopt_fttr);
    let mut fttr = FttrAdoptFsm::new(
        &root_prefix,
        &bridge_name,
        pon_mac,
        fttr_enabled,
        fttr_dry_run,
    );
    fttr.deadman_sec = deadman_sec;
    let mut pond = UnixPondClient::new(DEFAULT_POND_SOCK_PATH);
    let mut probe_tx = SysFttrProbeTransport::new();
    let mut fttr_sys = SysFttrOps {
        dry_run: fttr_dry_run,
        ..SysFttrOps::default()
    };
    let mut bh = BackhaulEngine::new(effective_al_mac, 0x5A4D_0001);
    let mut bh_ops = SysBackhaulOps::new(&root_prefix, &bridge_name, dry_run);
    bh_ops.conf_path = root_prefix.join(BH_CONF_PATH.trim_start_matches('/'));
    if let Ok(bh_cfg) = BackhaulConfig::load(&bh_ops.conf_path) {
        bh.set_config(&mut bh_ops, bh_cfg, 1);
    }

    let mut last_ctrl_udp_peer: Option<sockaddr_in> = None;
    let start = Instant::now();
    loop {
        let now_ms = start.elapsed().as_millis() as u64 + 1;

        // 1. Drain incoming IEEE 1905.1a (0x893A) frames on bridge L2 transport
        for _ in 0..64 {
            let Some((src_mac, _dst_mac, ethertype, payload)) = transport.recv_l2() else {
                break;
            };
            if ethertype != core::ETH_P_1905 {
                continue;
            }
            let _ = handle_rx_cmdu_and_reply(
                &mut agent,
                &mut backend,
                &mut fttr,
                &mut bh,
                &mut transport,
                src_mac,
                &payload,
                None,
                &mut last_ctrl_udp_peer,
                now_ms,
            );
        }

        // 2. Drain incoming UDP "ZM19" fallback CMDUs
        for _ in 0..64 {
            let Some((src_al, cmdu_bytes, peer_sin)) = recv_udp_with_peer(&mut transport) else {
                break;
            };
            if src_al == agent.al_mac {
                continue;
            }
            let _ = handle_rx_cmdu_and_reply(
                &mut agent,
                &mut backend,
                &mut fttr,
                &mut bh,
                &mut transport,
                src_al,
                &cmdu_bytes,
                Some(peer_sin),
                &mut last_ctrl_udp_peer,
                now_ms,
            );
        }

        // 3. Drain incoming 0x88B6 loop-guard probes on ALL interfaces (even isolated ports)
        for _ in 0..64 {
            let Some((rx_ifname, rx_ifindex, frame)) = loop_sock.recv(&root_prefix) else {
                break;
            };
            if !rx_ifname.is_empty() {
                bh.on_probe(&mut bh_ops, &rx_ifname, &frame, now_ms);
            } else if rx_ifindex > 0 {
                bh.rx_frame(&mut bh_ops, now_ms, rx_ifindex, &frame);
            }
        }

        // 4. Advance agent FSM and transmit EVERY AgentTickAction (Search / Heartbeat)
        let actions = agent.tick(&mut backend, now_ms);
        let _ = dispatch_agent_tick_actions(
            &actions,
            agent.al_mac,
            agent.controller_mac,
            &mut transport,
            last_ctrl_udp_peer.as_ref(),
            verbose,
        );

        // 5. Advance 3-layer FTTR Auto-Adopt FSM and reopen L2 after pon bridging
        if fttr.enabled {
            let fttr_out = fttr.tick(
                &mut pond,
                &mut probe_tx,
                &mut fttr_sys,
                agent.controller_pinned,
                now_ms,
            );
            if fttr_out.need_reopen_l2 {
                transport.close();
                let _ = transport.open(&[]);
                enable_udp_broadcast(&transport);
                if transport.l2_active && !core::mac_is_zero(transport.local_mac) {
                    agent.al_mac = transport.local_mac;
                }
            }
        }

        // 6. Advance 802.11s wireless backhaul loop guard
        bh.tick(&mut bh_ops, now_ms, agent.controller_seen_ms);
        write_agent_status(&agent);

        if once || shutdown_requested() {
            agent.shutdown(&mut backend);
            bh.stop(&mut bh_ops, now_ms);
            transport.close();
            break;
        }

        // 7. Sub-millisecond event-driven poll(2) across all active transport FDs
        let mut pfds = Vec::with_capacity(4);
        if transport.l2_active && transport.l2_fd >= 0 {
            pfds.push(pollfd {
                fd: transport.l2_fd,
                events: POLLIN,
                revents: 0,
            });
        }
        if transport.udp_active && transport.udp_fd >= 0 {
            pfds.push(pollfd {
                fd: transport.udp_fd,
                events: POLLIN,
                revents: 0,
            });
        }
        if let Some(lfd) = loop_sock.raw_fd() {
            pfds.push(pollfd {
                fd: lfd,
                events: POLLIN,
                revents: 0,
            });
        }
        if fttr.enabled {
            if let Some(pfd) = probe_tx.raw_fd() {
                pfds.push(pollfd {
                    fd: pfd,
                    events: POLLIN,
                    revents: 0,
                });
            }
        }

        if pfds.is_empty() {
            thread::sleep(Duration::from_millis(200));
        } else {
            let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as c_ulong, 200) };
            if rc < 0 {
                if io::Error::last_os_error().raw_os_error() != Some(EINTR) {
                    thread::sleep(Duration::from_millis(50));
                }
            } else if rc > 0 {
                let err_without_in = pfds
                    .iter()
                    .any(|p| (p.revents & (POLLERR | POLLHUP)) != 0 && (p.revents & POLLIN) == 0);
                if err_without_in {
                    thread::sleep(Duration::from_millis(100));
                }
            }
        }
    }

    0
}

// ============================================================================
// Comprehensive Unit Tests (standalone `rustc --edition 2021 --test -D warnings`)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::io;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempSandbox {
        dir: PathBuf,
    }

    impl TempSandbox {
        fn new(label: &str) -> Self {
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "ferro_2e_agent_{}_{}_{}",
                label,
                std::process::id(),
                seq
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create sandbox dir");
            Self { dir }
        }

        fn write(&self, rel: &str, content: &str) {
            let p = self.dir.join(rel);
            if let Some(parent) = p.parent() {
                fs::create_dir_all(parent).expect("create parent");
            }
            fs::write(p, content).expect("write sandbox file");
        }

        fn mkdir(&self, rel: &str) {
            fs::create_dir_all(self.dir.join(rel)).expect("mkdir sandbox");
        }

        fn read(&self, rel: &str) -> String {
            fs::read_to_string(self.dir.join(rel)).expect("read sandbox file")
        }

        fn exists(&self, rel: &str) -> bool {
            self.dir.join(rel).exists()
        }
    }

    impl Drop for TempSandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    // --- Mock Backend for Core FSM tests ---
    #[derive(Default)]
    struct MockBackend {
        applied: Vec<IntentIr>,
        committed: Vec<u32>,
        rolled_back: Vec<u32>,
        acl_ops: Vec<([u8; 6], String, bool)>,
        btms: Vec<RoamReqIr>,
        fail_apply: bool,
    }

    impl AgentBackend for MockBackend {
        fn id(&self) -> &str {
            "mock"
        }

        fn probe_radios(&mut self) -> Result<Vec<RadioInfo>, AgentError> {
            Ok(vec![RadioInfo {
                ruid: [0xAA, 0xBB, 0xCC, 0x00, 0x01, 0x01],
                bssid: [0xAA, 0xBB, 0xCC, 0x10, 0x01, 0x01],
                band: Band::Band5G,
                channel: 36,
                bw_mhz: 160,
                txpower_dbm: 23,
                phy_name: "radio1".into(),
                ifname: "phy1-ap0".into(),
                ssid: "TestMesh".into(),
                country: "CN".into(),
                htmode: "EHT160".into(),
                up: true,
                disabled: false,
                util: 22,
                sta_count: 3,
            }])
        }

        fn apply_intent(&mut self, intent: &IntentIr) -> Result<ApplyReport, AgentError> {
            if self.fail_apply {
                return Err(AgentError::BackendFailed("simulated apply failure".into()));
            }
            self.applied.push(intent.clone());
            Ok(ApplyReport {
                changed_sections: 2,
                ..ApplyReport::default()
            })
        }

        fn confirm_2pc(&mut self, tx_id: u32) -> Result<(), AgentError> {
            self.committed.push(tx_id);
            Ok(())
        }

        fn rollback(&mut self, tx_id: u32) -> Result<(), AgentError> {
            self.rolled_back.push(tx_id);
            Ok(())
        }

        fn send_btm(&mut self, req: &RoamReqIr) -> Result<(), AgentError> {
            self.btms.push(req.clone());
            Ok(())
        }

        fn assoc_ctrl(
            &mut self,
            sta_mac: [u8; 6],
            ifname: &str,
            block: bool,
        ) -> Result<(), AgentError> {
            self.acl_ops.push((sta_mac, ifname.to_string(), block));
            Ok(())
        }

        fn collect_stas(&mut self) -> Result<Vec<StaMetric>, AgentError> {
            Ok(Vec::new())
        }

        fn sync_neighbors(&mut self, _entries: &[NeighborEntry]) -> Result<(), AgentError> {
            Ok(())
        }
    }

    // --- Mock Hostapd ctrl_iface ---
    #[derive(Default)]
    struct MockHostapd {
        commands: Vec<(String, String)>,
    }

    impl HostapdCtrl for MockHostapd {
        fn request(&mut self, ifname: &str, cmd: &str) -> Result<String, AgentError> {
            self.commands.push((ifname.to_string(), cmd.to_string()));
            Ok("OK\n".into())
        }
    }

    // --- Mock Pond Client ---
    struct MockPond {
        status: io::Result<String>,
        datapath: io::Result<String>,
    }

    impl PondClient for MockPond {
        fn query(&mut self, cmd: &str) -> io::Result<String> {
            match cmd.trim() {
                "STATUS" => match &self.status {
                    Ok(s) => Ok(s.clone()),
                    Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
                },
                "DATAPATH" => match &self.datapath {
                    Ok(s) => Ok(s.clone()),
                    Err(e) => Err(io::Error::new(e.kind(), e.to_string())),
                },
                _ => Err(io::Error::new(io::ErrorKind::InvalidInput, "unknown cmd")),
            }
        }
    }

    // --- Mock L3 Probe Transport ---
    #[derive(Default)]
    struct MockProbeTransport {
        tx_frames: Vec<Vec<u8>>,
        rx_queue: Vec<Vec<u8>>,
    }

    impl FttrProbeTransport for MockProbeTransport {
        fn send_eth_frame(&mut self, _ifname: &str, frame: &[u8]) -> io::Result<()> {
            self.tx_frames.push(frame.to_vec());
            Ok(())
        }

        fn recv_eth_frame(&mut self, _ifname: &str) -> io::Result<Option<Vec<u8>>> {
            if self.rx_queue.is_empty() {
                Ok(None)
            } else {
                Ok(Some(self.rx_queue.remove(0)))
            }
        }
    }

    // --- Mock Backhaul Ops ---
    struct MockBhOps {
        ports: Vec<BridgeWiredPort>,
        mesh: MeshLinkState,
        has_bh_ap_5g: bool,
        dfs_states: BTreeMap<u8, DfsChannelState>,
        uplink: Option<String>,
        probes_sent: Vec<(i32, Vec<u8>)>,
        events: Vec<String>,
        helper_up_calls: u32,
        helper_down_calls: u32,
    }

    impl MockBhOps {
        fn new() -> Self {
            Self {
                ports: vec![
                    BridgeWiredPort {
                        name: "lan1".into(),
                        ifindex: 10,
                        carrier: true,
                        carrier_changes: 1,
                        isolated: false,
                    },
                    BridgeWiredPort {
                        name: "lan2".into(),
                        ifindex: 11,
                        carrier: true,
                        carrier_changes: 1,
                        isolated: false,
                    },
                ],
                mesh: MeshLinkState::default(),
                has_bh_ap_5g: false,
                dfs_states: BTreeMap::new(),
                uplink: Some("lan1".into()),
                probes_sent: Vec::new(),
                events: Vec::new(),
                helper_up_calls: 0,
                helper_down_calls: 0,
            }
        }
    }

    impl BackhaulOps for MockBhOps {
        fn list_wired_ports(&mut self) -> Vec<BridgeWiredPort> {
            self.ports.clone()
        }

        fn inspect_mesh0(&mut self) -> MeshLinkState {
            self.mesh
        }

        fn set_port_isolated(&mut self, port: &str, isolated: bool) -> bool {
            self.events.push(format!("isolate:{}:{}", port, isolated));
            if port == BH_IFNAME {
                self.mesh.isolated = isolated;
                return true;
            }
            if let Some(p) = self.ports.iter_mut().find(|p| p.name == port) {
                p.isolated = isolated;
                true
            } else {
                false
            }
        }

        fn set_mesh0_attached(&mut self, attached: bool) -> bool {
            self.events.push(format!("attach_mesh0:{}", attached));
            self.mesh.attached = attached;
            true
        }

        fn send_probe(&mut self, ifindex: i32, frame: &[u8]) {
            self.probes_sent.push((ifindex, frame.to_vec()));
        }

        fn run_helper(&mut self, up: bool, _channel: u8) -> bool {
            if up {
                self.helper_up_calls += 1;
                self.mesh = MeshLinkState {
                    ifindex: 99,
                    running: true,
                    attached: false,
                    isolated: true,
                };
            } else {
                self.helper_down_calls += 1;
                self.mesh = MeshLinkState::default();
            }
            true
        }

        fn detect_uplink_port(&mut self, _ctrl: [u8; 6]) -> Option<String> {
            self.uplink.clone()
        }

        fn has_zmesh_bh_ap_5g(&mut self) -> bool {
            self.has_bh_ap_5g
        }

        fn check_dfs_state(&mut self, ch: u8) -> DfsChannelState {
            if let Some(&st) = self.dfs_states.get(&ch) {
                st
            } else if is_non_dfs_5g_channel(ch) {
                DfsChannelState::NonRadar
            } else {
                DfsChannelState::UsableNeedsCac
            }
        }
    }

    fn make_ctrl_autocfg_resp(ext_ready: bool) -> Vec<u8> {
        let mut w = CmduBuilder::new(core::CMDU_AP_AUTOCFG_RESP, 10, core::CMDU_FLAG_LAST_FRAG);
        w.push_tlv(core::TLV_SUPPORTED_ROLE, &[core::ROLE_REGISTRAR]);
        w.push_tlv(core::TLV_SUPPORTED_FREQ_BAND, &[Band::Band5G.to_1905_code()]);
        if ext_ready {
            let caps = core::encode_ext_caps(
                core::ZMESH_EXT_CAP_CONTROLLER_READY | core::ZMESH_EXT_CAP_2PC_ROLLBACK,
                core::MAP_SVC_CONTROLLER,
                ProtoMode::ZMeshExt,
            );
            w.push_ext_tlv(ExtSubtype::Caps, 0, &caps);
        }
        w.finish()
    }

    fn make_2pc_prepare_cmdu(intent: &IntentIr, deadline_sec: u16) -> Vec<u8> {
        let mut w = CmduBuilder::new(core::CMDU_VENDOR_SPECIFIC, 20, core::CMDU_FLAG_LAST_FRAG);
        let tpc = core::encode_ext_2pc(intent.tx_id, TwoPcPhase::Prepare, 0, deadline_sec);
        w.push_ext_tlv(ExtSubtype::TwoPcCtrl, 0, &tpc);
        let delta = core::encode_ext_intent(intent);
        w.push_ext_tlv(ExtSubtype::IntentDelta, 0, &delta);
        w.finish()
    }

    fn make_2pc_ctrl_cmdu(tx_id: u32, phase: TwoPcPhase) -> Vec<u8> {
        let mut w = CmduBuilder::new(core::CMDU_VENDOR_SPECIFIC, 21, core::CMDU_FLAG_LAST_FRAG);
        let tpc = core::encode_ext_2pc(tx_id, phase, 0, 0);
        w.push_ext_tlv(ExtSubtype::TwoPcCtrl, 0, &tpc);
        w.finish()
    }

    fn make_eth_1905_frame(src_mac: [u8; 6], msg_type: u16) -> Vec<u8> {
        let cmdu = CmduBuilder::new(msg_type, 7, core::CMDU_FLAG_LAST_FRAG).finish();
        let mut f = Vec::with_capacity(14 + cmdu.len());
        f.extend_from_slice(&core::MCAST_1905_MAC);
        f.extend_from_slice(&src_mac);
        f.extend_from_slice(&core::ETH_P_1905.to_be_bytes());
        f.extend_from_slice(&cmdu);
        f
    }

    // ------------------------------------------------------------------------
    // 1. Agent Core FSM, 180s Controller Pin, 2PC Dead-Man Rollback, ACL Cap
    // ------------------------------------------------------------------------

    #[test]
    fn test_agent_fsm_dual_mode_lifecycle_and_2pc_commit() {
        let mut agent = AgentCore::new([0x02, 0x5A, 0x4D, 0x01, 0x02, 0x03], "br-lan");
        let mut backend = MockBackend::default();
        let ctrl_mac = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

        assert_eq!(agent.state, AgentState::Unbound);
        let actions = agent.tick(&mut backend, 1_000);
        assert_eq!(agent.state, AgentState::Searching);
        assert!(actions
            .iter()
            .any(|a| matches!(a, AgentTickAction::SendSearch { .. })));

        // Controller responds with ZMesh-Ext v1 ready -> pins & upgrades to ZMeshExt + Onboarding
        let resp = make_ctrl_autocfg_resp(true);
        let r = agent
            .handle_cmdu(&mut backend, ctrl_mac, &resp, 2_000)
            .expect("handle autocfg resp");
        assert!(r.accepted);
        assert!(r.reply.is_some());
        assert_eq!(agent.state, AgentState::Onboarding);
        assert_eq!(agent.proto_mode, ProtoMode::ZMeshExt);
        assert!(agent.controller_pinned);
        assert_eq!(agent.controller_mac, ctrl_mac);

        // 2PC Prepare -> Applying2Pc (dead-man armed)
        let intent = IntentIr {
            tx_id: 42,
            ssid: "FerroHome".into(),
            passphrase: "supersecretpassword".into(),
            channel_5g: 36,
            ..IntentIr::default()
        };
        let prep = make_2pc_prepare_cmdu(&intent, 45);
        let r2 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &prep, 3_000)
            .expect("handle 2pc prepare");
        assert!(r2.accepted);
        assert_eq!(agent.state, AgentState::Applying2Pc);
        assert_eq!(backend.applied.len(), 1);
        assert!(agent.pending_2pc.is_some());

        // 2PC Commit -> Bound
        let commit = make_2pc_ctrl_cmdu(42, TwoPcPhase::Commit);
        let r3 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &commit, 4_000)
            .expect("handle 2pc commit");
        assert!(r3.accepted);
        assert_eq!(agent.state, AgentState::Bound);
        assert!(agent.configured);
        assert!(agent.pending_2pc.is_none());
        assert_eq!(backend.committed, vec![42]);

        // Periodic AP-Metrics heartbeat emitted while Bound
        let hb_actions = agent.tick(&mut backend, 35_000);
        assert!(hb_actions
            .iter()
            .any(|a| matches!(a, AgentTickAction::SendApMetricsHeartbeat { .. })));
    }

    #[test]
    fn test_controller_pin_blocks_spoof_and_expires_after_180s() {
        let mut agent = AgentCore::new([0x02, 0x5A, 0x4D, 0x01, 0x02, 0x04], "br-lan");
        let mut backend = MockBackend::default();
        let ctrl_a = [0xAA, 0x00, 0x00, 0x00, 0x00, 0x01];
        let ctrl_b = [0xBB, 0x00, 0x00, 0x00, 0x00, 0x02];

        agent.start_search();
        let resp = make_ctrl_autocfg_resp(true);
        assert!(agent
            .handle_cmdu(&mut backend, ctrl_a, &resp, 10_000)
            .unwrap()
            .accepted);
        assert_eq!(agent.controller_mac, ctrl_a);

        // Before 180 s (at 189_999 ms), foreign controller B is rejected!
        let spoof = agent
            .handle_cmdu(&mut backend, ctrl_b, &resp, 10_000 + CTRL_PIN_TIMEOUT_MS - 1)
            .unwrap();
        assert!(!spoof.accepted);
        assert_eq!(agent.controller_mac, ctrl_a);

        // At 180 s silence (190_000 ms), tick expires the controller pin!
        let acts = agent.tick(&mut backend, 10_000 + CTRL_PIN_TIMEOUT_MS);
        assert!(acts.iter().any(|a| matches!(
            a,
            AgentTickAction::ControllerPinExpired { prev_controller } if *prev_controller == ctrl_a
        )));
        assert!(agent.controller_pin_stale);

        // Now controller B can legitimately take over
        let takeover = agent
            .handle_cmdu(&mut backend, ctrl_b, &resp, 10_000 + CTRL_PIN_TIMEOUT_MS + 100)
            .unwrap();
        assert!(takeover.accepted);
        assert_eq!(agent.controller_mac, ctrl_b);
        assert!(!agent.controller_pin_stale);
    }

    #[test]
    fn test_2pc_deadman_switch_automatic_rollback_and_recovery() {
        let mut agent = AgentCore::new([0x02, 0x5A, 0x4D, 0x01, 0x02, 0x05], "br-lan");
        let mut backend = MockBackend::default();
        let ctrl_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        agent.pin_controller(ctrl_mac, 1_000);
        agent.proto_mode = ProtoMode::ZMeshExt;

        let intent = IntentIr {
            tx_id: 99,
            ssid: "NewSSID".into(),
            passphrase: "password1234".into(),
            ..IntentIr::default()
        };
        let prep = make_2pc_prepare_cmdu(&intent, 45);
        agent.handle_cmdu(&mut backend, ctrl_mac, &prep, 5_000).unwrap();
        assert_eq!(agent.state, AgentState::Applying2Pc);

        // Before 45 s deadline -> still Applying2Pc
        let acts_before = agent.tick(&mut backend, 49_999);
        assert_eq!(agent.state, AgentState::Applying2Pc);
        assert!(acts_before
            .iter()
            .all(|a| !matches!(a, AgentTickAction::RollbackTriggered { .. })));

        // At 5_000 + 45_000 = 50_000 ms -> dead-man switch fires -> Rollback!
        let acts_at = agent.tick(&mut backend, 50_000);
        assert_eq!(agent.state, AgentState::Rollback);
        assert_eq!(backend.rolled_back, vec![99]);
        assert_eq!(agent.rollbacks_run, 1);
        assert!(acts_at.iter().any(|a| matches!(
            a,
            AgentTickAction::RollbackTriggered { tx_id: 99, .. }
        )));

        // Clean recovery back to Searching (since never previously bound)
        agent.recover_from_rollback();
        assert_eq!(agent.state, AgentState::Searching);
    }

    #[test]
    fn test_acl_block_timers_strict_32_per_band_cap_and_expiry() {
        let mut agent = AgentCore::new([0x02, 0x5A, 0x4D, 0x01, 0x02, 0x06], "br-lan");
        let mut backend = MockBackend::default();

        // Fill Band5G up to exact 32-entry cap
        for i in 0..MAX_ACL_BLOCKS_PER_BAND {
            let mac = [0xDE, 0xAD, 0x00, 0x00, 0x05, i as u8];
            let res = agent.add_acl_block(&mut backend, Band::Band5G, mac, "phy1-ap0", 10_000, 1_000);
            assert_eq!(res, Ok(AclInsertOutcome::Inserted));
        }
        assert_eq!(agent.acl_blocks.active_count(Band::Band5G), 32);

        // 33rd unique MAC on Band5G MUST be rejected
        let extra_5g = [0xDE, 0xAD, 0x00, 0x00, 0x05, 0xFF];
        let err = agent.add_acl_block(&mut backend, Band::Band5G, extra_5g, "phy1-ap0", 10_000, 2_000);
        assert!(matches!(err, Err(AgentError::CapacityExceeded(_))));

        // Band2G has its own independent 32-entry quota!
        let sta_2g = [0xDE, 0xAD, 0x00, 0x00, 0x02, 0x01];
        assert_eq!(
            agent.add_acl_block(&mut backend, Band::Band2G, sta_2g, "phy0-ap0", 5_000, 2_000),
            Ok(AclInsertOutcome::Inserted)
        );
        assert_eq!(agent.acl_blocks.active_count(Band::Band2G), 1);

        // At 7_000 ms, Band2G entry expires and unblocks via backend.assoc_ctrl(..., false)
        let acts = agent.tick(&mut backend, 7_000);
        assert_eq!(agent.acl_blocks.active_count(Band::Band2G), 0);
        assert!(acts.iter().any(|a| matches!(
            a,
            AgentTickAction::AclUnblocked { band: Band::Band2G, sta_mac, .. } if *sta_mac == sta_2g
        )));
        assert!(backend
            .acl_ops
            .iter()
            .any(|(m, ifn, blk)| *m == sta_2g && ifn == "phy0-ap0" && !blk));

        // At 11_000 ms, all 32 Band5G entries expire -> new entry now succeeds
        let _ = agent.tick(&mut backend, 11_000);
        assert_eq!(agent.acl_blocks.active_count(Band::Band5G), 0);
        assert_eq!(
            agent.add_acl_block(&mut backend, Band::Band5G, extra_5g, "phy1-ap0", 10_000, 11_001),
            Ok(AclInsertOutcome::Inserted)
        );
    }

    #[test]
    fn test_clean_signal_shutdown_rolls_back_uncommitted_2pc_and_clears_acls() {
        reset_shutdown_flag();
        assert!(!shutdown_requested());
        request_shutdown();
        assert!(shutdown_requested());

        let mut agent = AgentCore::new([0x02, 0x5A, 0x4D, 0x01, 0x02, 0x07], "br-lan");
        let mut backend = MockBackend::default();
        let intent = IntentIr {
            tx_id: 77,
            ssid: "MeshShutdown".into(),
            passphrase: "password1234".into(),
            ..IntentIr::default()
        };
        agent.begin_2pc_apply(&mut backend, intent, 45, 1_000).unwrap();
        agent
            .add_acl_block(&mut backend, Band::Band5G, [1, 2, 3, 4, 5, 6], "phy1-ap0", 30_000, 1_000)
            .unwrap();

        agent.shutdown(&mut backend);
        assert_eq!(backend.rolled_back, vec![77]);
        assert_eq!(agent.acl_blocks.total_active(), 0);
        assert!(backend
            .acl_ops
            .iter()
            .any(|(m, _, blk)| *m == [1, 2, 3, 4, 5, 6] && !blk));
        reset_shutdown_flag();
    }

    // ------------------------------------------------------------------------
    // 2. FTTR 3-Layer Zero-False-Positive Auto-Adopt + ISP-WAN Guard + Recovery
    // ------------------------------------------------------------------------

    #[test]
    fn test_fttr_l0_yields_on_local_mesh_controller_or_fttr_master() {
        // Case A: Local active Mesh Controller
        let sb_ctrl = TempSandbox::new("fttr_l0_ctrl");
        sb_ctrl.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption enabled '1'\n\toption role 'controller'\n",
        );
        let v = evaluate_l0_yield(&sb_ctrl.dir);
        assert!(!v.passed);
        assert!(v.reason.contains("controller"));

        // Case B: Local FTTR OLT Master (`pon.main.mode=olt`)
        let sb_olt = TempSandbox::new("fttr_l0_olt");
        sb_olt.write(
            "etc/config/pon",
            "config pon 'main'\n\toption mode 'olt'\n",
        );
        let v2 = evaluate_l0_yield(&sb_olt.dir);
        assert!(!v2.passed);
        assert!(v2.reason.contains("OLT master"));

        // Case C: Active `fttr0` carrier (FTTR master downlink)
        let sb_fttr0 = TempSandbox::new("fttr_l0_fttr0");
        sb_fttr0.write("sys/class/net/fttr0/carrier", "1\n");
        let v3 = evaluate_l0_yield(&sb_fttr0.dir);
        assert!(!v3.passed);
        assert!(v3.reason.contains("fttr0"));

        // Case D: Clean Sub-ONT candidate passes L0
        let sb_ok = TempSandbox::new("fttr_l0_ok");
        sb_ok.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption enabled '0'\n\toption role 'agent'\n",
        );
        assert!(evaluate_l0_yield(&sb_ok.dir).passed);
    }

    #[test]
    fn test_fttr_l1_pond_zwrt_fttr_service_ready_and_carrier() {
        let sb = TempSandbox::new("fttr_l1");
        sb.write("sys/class/net/pon/carrier", "1\n");

        let mut good_pond = MockPond {
            status: Ok(r#"{"olt_vendor_id":"ZWRT","olt_equipment_id":"ZWRT-FTTR-G100S","auth_status":"ok","onu_sn":"ZTEG12345678"}"#.into()),
            datapath: Ok(r#"{"service_ready":true}"#.into()),
        };
        let info = evaluate_l1_pond(&sb.dir, "pon", &mut good_pond);
        assert!(info.passed());
        assert_eq!(info.olt_equipment_id, "ZWRT-FTTR-G100S");
        assert_eq!(info.onu_sn, "ZTEG12345678");

        // Non-FTTR ISP OLT MUST fail L1
        let mut isp_olt = MockPond {
            status: Ok(r#"{"olt_vendor_id":"HWTC","olt_equipment_id":"MA5800-X7","auth_status":"ok"}"#.into()),
            datapath: Ok(r#"{"service_ready":true}"#.into()),
        };
        assert!(!evaluate_l1_pond(&sb.dir, "pon", &mut isp_olt).passed());

        // service_ready=false MUST fail L1
        let mut not_ready = MockPond {
            status: Ok(r#"{"olt_equipment_id":"ZWRT-FTTR-1"}"#.into()),
            datapath: Ok(r#"{"service_ready":false}"#.into()),
        };
        assert!(!evaluate_l1_pond(&sb.dir, "pon", &mut not_ready).passed());

        // pon carrier down MUST fail L1
        sb.write("sys/class/net/pon/carrier", "0\n");
        assert!(!evaluate_l1_pond(&sb.dir, "pon", &mut good_pond).passed());
    }

    #[test]
    fn test_fttr_l2_never_hijacks_isp_wan_pppoe_dhcp_or_static() {
        // 1. ISP PPPoE credentials on wan -> BLOCKED
        let sb_pppoe = TempSandbox::new("fttr_l2_pppoe");
        sb_pppoe.write(
            "etc/config/network",
            "config interface 'wan'\n\toption device 'pon.41'\n\toption proto 'pppoe'\n\toption username 'isp_user@ct'\n\toption password 'secret'\n",
        );
        let v = evaluate_l2_isp_wan_guard(&sb_pppoe.dir);
        assert!(!v.passed);
        assert!(v.reason.contains("PPPoE"));

        // 2. ISP DHCP on PON VLAN (pon.100) -> BLOCKED
        let sb_dhcp = TempSandbox::new("fttr_l2_dhcp");
        sb_dhcp.write(
            "etc/config/network",
            "config interface 'wan'\n\toption device 'pon.100'\n\toption proto 'dhcp'\n",
        );
        assert!(!evaluate_l2_isp_wan_guard(&sb_dhcp.dir).passed);

        // 3. ISP Static IP on wan -> BLOCKED
        let sb_static = TempSandbox::new("fttr_l2_static");
        sb_static.write(
            "etc/config/network",
            "config interface 'wan'\n\toption device 'eth0'\n\toption proto 'static'\n\toption ipaddr '203.0.113.10'\n\toption gateway '203.0.113.1'\n",
        );
        assert!(!evaluate_l2_isp_wan_guard(&sb_static.dir).passed);

        // 4. Live pppoe-wan netdev in sysfs -> BLOCKED
        let sb_netdev = TempSandbox::new("fttr_l2_netdev");
        sb_netdev.write("sys/class/net/pppoe-wan/carrier", "1\n");
        assert!(!evaluate_l2_isp_wan_guard(&sb_netdev.dir).passed);

        // 5. Internal zte_pon_mgmt + disabled wan -> ALLOWED
        let sb_clean = TempSandbox::new("fttr_l2_clean");
        sb_clean.write(
            "etc/config/network",
            "config interface 'pon_mgmt'\n\toption device 'pon.4090'\n\toption proto 'dhcp'\n\toption zte_pon_mgmt '1'\n\n\
             config interface 'wan'\n\toption device 'pon'\n\toption proto 'dhcp'\n\toption auto '0'\n",
        );
        assert!(evaluate_l2_isp_wan_guard(&sb_clean.dir).passed);
    }

    #[test]
    fn test_fttr_full_l0_l1_l2_l3_adopt_45s_deadman_rollback_and_boot_recovery() {
        let sb = TempSandbox::new("fttr_full");
        sb.write("sys/class/net/pon/carrier", "1\n");
        let orig_net = "config device 'br_lan'\n\toption name 'br-lan'\n\tlist ports 'lan1'\n\n\
                        config interface 'wan'\n\toption device 'pon'\n\toption proto 'none'\n\toption auto '0'\n";
        let orig_dhcp = "config dhcp 'lan'\n\toption ignore '0'\n";
        sb.write("etc/config/network", orig_net);
        sb.write("etc/config/dhcp", orig_dhcp);
        sb.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption enabled '0'\n\toption role 'agent'\n",
        );

        let mut pond = MockPond {
            status: Ok(r#"{"olt_vendor_id":"ZWRT","olt_equipment_id":"ZWRT-FTTR-PRO","auth_ok":true}"#.into()),
            datapath: Ok(r#"{"service_ready":true}"#.into()),
        };
        let mut probe = MockProbeTransport::default();
        let mut sys_ops = SysFttrOps::default();
        let local_pon_mac = [0x02, 0x5A, 0x4D, 0xAA, 0xBB, 0x01];
        let ctrl_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

        let mut fsm = FttrAdoptFsm::new(&sb.dir, "br-lan", local_pon_mac, true, false);

        // Tick 1: passes L0+L1+L2, enters ProbingL3 and sends 0x893A probe on unbridged pon
        let out1 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 1_000);
        assert_eq!(out1.state, FttrState::ProbingL3);
        assert!(out1.probe_sent);
        assert_eq!(probe.tx_frames.len(), 1);
        assert!(!sb.exists(PENDING_SENTINEL_REL));

        // Inject upstream Controller AP-Autoconfig Response (0x0008) over unbridged pon!
        probe
            .rx_queue
            .push(make_eth_1905_frame(ctrl_mac, core::CMDU_AP_AUTOCFG_RESP));

        // Tick 2: L3 confirmed -> atomic adoption + /etc/zte-mesh-net-pending created + 45s dead-man armed
        let out2 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 3_500);
        assert_eq!(out2.state, FttrState::Adopting2Pc);
        assert!(out2.need_reopen_l2);
        assert!(sb.exists(PENDING_SENTINEL_REL));
        assert!(sb.read("etc/config/zmesh").contains("option fttr_slave '1'"));
        assert!(sb.read("etc/config/dhcp").contains("option ignore '1'"));

        // Tick 3: before 45 s (at 48_499 ms) without DHCP/pin -> still Adopting2Pc
        let out3 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 3_500 + 44_999);
        assert_eq!(out3.state, FttrState::Adopting2Pc);
        assert!(!out3.rolled_back);

        // Tick 4: at 45 s (48_500 ms) -> dead-man rollback restores original UCI configs & clears sentinel!
        let out4 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 3_500 + 45_000);
        assert_eq!(out4.state, FttrState::RolledBack);
        assert!(out4.rolled_back);
        assert!(!sb.exists(PENDING_SENTINEL_REL));
        assert_eq!(sb.read("etc/config/network"), orig_net);
        assert_eq!(sb.read("etc/config/dhcp"), orig_dhcp);

        // Simulated power-loss boot recovery test: recreate sentinel + mutated config + backup
        sb.write("etc/config/dhcp", "config dhcp 'lan'\n\toption ignore '1'\n");
        sb.write(PENDING_SENTINEL_REL, "started_ms=1000\ndeadman_sec=45\n");
        let rec = recover_pending_boot(&sb.dir).expect("boot recovery");
        assert!(rec.recovered);
        assert!(rec.sentinel_removed);
        assert!(rec.restored_files.contains(&"dhcp".to_string()));
        assert!(!sb.exists(PENDING_SENTINEL_REL));
        assert_eq!(sb.read("etc/config/dhcp"), orig_dhcp);
    }

    // ------------------------------------------------------------------------
    // 3. ZWRT Backend: Atomic UCI, MLO/11r Mutual Exclusion, CN EHT160 Guard
    // ------------------------------------------------------------------------

    #[test]
    fn test_zwrt_backend_cn_eht160_background_radar_zero_and_mlo_11r_exclusion() {
        let sb = TempSandbox::new("zwrt_guards");
        let initial_wireless = "\
config wifi-device 'radio0'
\toption band '2g'
\toption channel '6'
\toption country 'CN'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption band '5g'
\toption channel '36'
\toption country 'CN'
\toption htmode 'EHT160'
\toption background_radar '1'

config wifi-iface 'zte_wifi7_mlo'
\toption device 'radio0 radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'OldMLO'
\toption encryption 'sae-mixed'
\toption key 'oldpassword123'
\toption ieee80211r '1'
\toption mobility_domain 'abcd'
";
        sb.write("etc/config/wireless", initial_wireless);

        let mut backend = ZwrtBackend::with_hostapd(&sb.dir, "br-lan", false, MockHostapd::default());
        let intent = IntentIr {
            tx_id: 501,
            ssid: "FerroWiFi7".into(),
            passphrase: "strongpassword99".into(),
            akm_mask: core::AKM_SAE_COMPAT,
            channel_5g: 44,
            htmode_5g: Some("EHT160".into()),
            roam_11k: true,
            roam_11v: true,
            roam_11r: true, // Requested ON, MUST be suppressed by active MLO!
            mdid: 0x1234,
            ..IntentIr::default()
        };

        let report = backend.apply_intent(&intent).expect("apply intent");
        assert!(report.background_radar_disabled);
        assert!(report.ft_11r_suppressed_by_mlo);

        let doc = backend.load_wireless().expect("reload wireless");
        let r1 = doc.find_section("wifi-device", "radio1").unwrap();
        assert_eq!(r1.opt("htmode"), Some("EHT160"));
        assert_eq!(r1.opt("background_radar"), Some("0"));
        assert_eq!(r1.opt("channel"), Some("44"));

        let mlo = doc.find_section("wifi-iface", "zte_wifi7_mlo").unwrap();
        assert_eq!(mlo.opt("ssid"), Some("FerroWiFi7"));
        assert_eq!(mlo.opt("encryption"), Some("sae-compat"));
        assert_eq!(mlo.opt("ieee80211r"), Some("0"));
        assert_eq!(mlo.opt("mobility_domain"), None);

        // 2PC rollback restores exact original wireless file
        backend.rollback(501).expect("rollback");
        assert_eq!(sb.read("etc/config/wireless"), initial_wireless);
    }

    #[test]
    fn test_zwrt_backend_enables_11r_when_no_mlo_and_dispatches_hostapd_ctrl() {
        let sb = TempSandbox::new("zwrt_11r_ok");
        sb.write(
            "etc/config/wireless",
            "config wifi-device 'radio1'\n\toption band '5g'\n\toption country 'CN'\n\toption htmode 'EHT80'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ifname 'phy1-ap0'\n",
        );

        let mut backend = ZwrtBackend::with_hostapd(&sb.dir, "br-lan", false, MockHostapd::default());
        let intent = IntentIr {
            tx_id: 502,
            ssid: "MeshFT".into(),
            passphrase: "meshpassword123".into(),
            akm_mask: core::AKM_PSK2_SAE,
            roam_11k: true,
            roam_11v: true,
            roam_11r: true,
            mdid: 0x4A5B,
            ..IntentIr::default()
        };
        let rep = backend.apply_intent(&intent).expect("apply 11r");
        assert!(!rep.ft_11r_suppressed_by_mlo);

        let doc = backend.load_wireless().unwrap();
        let ap = doc.find_section("wifi-iface", "default_radio1").unwrap();
        assert_eq!(ap.opt("ieee80211r"), Some("1"));
        assert_eq!(ap.opt("mobility_domain"), Some("4a5b"));
        // SAE mixed uses deterministic ZMESH-FT-KH-v1 key holders with ft_psk_generate_local='0'
        assert_eq!(ap.opt("ft_psk_generate_local"), Some("0"));
        let expected_kh = ferro_wifi_ctl::sync_local_wifi::derive_ft_kh_key(
            "meshpassword123",
            Some("4a5b"),
            "MeshFT",
        );
        assert_eq!(
            ap.lists.get("r0kh").map(Vec::as_slice),
            Some(&[format!("ff:ff:ff:ff:ff:ff,*,{expected_kh}")][..])
        );
        assert_eq!(
            ap.lists.get("r1kh").map(Vec::as_slice),
            Some(&[format!("00:00:00:00:00:00,00:00:00:00:00:00,{expected_kh}")][..])
        );

        // Pure PSK2 sets ft_psk_generate_local='1' and removes r0kh/r1kh
        let psk_intent = IntentIr {
            tx_id: 503,
            ssid: "MeshPSK".into(),
            passphrase: "meshpassword123".into(),
            akm_mask: core::AKM_PSK2,
            roam_11k: true,
            roam_11v: true,
            roam_11r: true,
            mdid: 0x4A5B,
            ..IntentIr::default()
        };
        backend.apply_intent(&psk_intent).expect("apply psk 11r");
        let doc_psk = backend.load_wireless().unwrap();
        let ap_psk = doc_psk.find_section("wifi-iface", "default_radio1").unwrap();
        assert_eq!(ap_psk.opt("ft_psk_generate_local"), Some("1"));
        assert!(!ap_psk.lists.contains_key("r0kh"));
        assert!(!ap_psk.lists.contains_key("r1kh"));

        // Verify hostapd ctrl_iface commands (comma-formatted BTM neighbor)
        backend
            .assoc_ctrl([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF], "phy1-ap0", true)
            .unwrap();
        backend
            .send_btm(&RoamReqIr {
                sta_mac: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                src_bssid: [0; 6],
                dst_bssid: [0; 6],
                dst_channel: 36,
                dst_op_class: 115,
                disassoc_timer: 100,
                ifname: "phy1-ap0".into(),
                cand_nr_hex: vec!["aabbccddeeff00000000732407".into()],
            })
            .unwrap();
        assert_eq!(backend.hostapd.commands.len(), 2);
        assert!(backend.hostapd.commands[0].1.starts_with("DENY_ACL ADD_MAC"));
        assert!(backend.hostapd.commands[1].1.starts_with("BSS_TM_REQ 11:22:33:44:55:66"));
        assert!(
            backend.hostapd.commands[1]
                .1
                .contains("neighbor=aa:bb:cc:dd:ee:ff,0x00000000,115,36,7"),
            "cmd was: {}",
            backend.hostapd.commands[1].1
        );
    }

    // ------------------------------------------------------------------------
    // 4. 802.11s Backhaul FSM + 0x88B6 Loop Guard + Issue #24 Invariants
    // ------------------------------------------------------------------------

    #[test]
    fn test_backhaul_fsm_off_wired_listen_active_and_0x88b6_loop_guard() {
        let ctrl_mac = [0xC0, 0x01, 0x02, 0x03, 0x04, 0x05];
        let agent_id = [0x02, 0x5A, 0x4D, 0x10, 0x20, 0x30];
        let mut ops = MockBhOps::new();
        let mut bh = BackhaulEngine::new(agent_id, 0xCAFE_BABE);
        assert_eq!(bh.state, BackhaulState::Off);

        let cfg = BackhaulConfig {
            mode: BackhaulMode::Auto,
            channel: 36,
            controller: ctrl_mac,
            mesh_id: "FerroBH".into(),
            key: "backhaulkey123".into(),
        };
        bh.set_config(&mut ops, cfg, 1_000);
        assert_eq!(bh.state, BackhaulState::Wired);

        // Wired path alive -> mesh0 stays suppressed!
        bh.tick(&mut ops, 20_000, 19_000);
        assert_eq!(bh.state, BackhaulState::Wired);
        assert_eq!(ops.helper_up_calls, 0);

        // Wired controller silent for > 35 s -> Wired -> Listen -> helper creates mesh0
        bh.tick(&mut ops, 55_000, 19_000);
        assert_eq!(bh.state, BackhaulState::Listen);
        bh.tick(&mut ops, 56_000, 19_000);
        assert_eq!(ops.helper_up_calls, 1);
        assert!(ops.mesh.running);

        // Controller frame arrives over mesh0 (ifindex 99) -> Listen -> Active!
        let ctrl_frame = make_eth_1905_frame(ctrl_mac, core::CMDU_TOPO_DISCOVERY);
        bh.tick(&mut ops, 57_000, 19_000); // picks up mesh_ifindex=99
        bh.rx_frame(&mut ops, 57_500, 99, &ctrl_frame);
        bh.tick(&mut ops, 58_000, 19_000);
        assert_eq!(bh.state, BackhaulState::Active);
        // Both wired ports MUST be isolated immediately on Active!
        assert_eq!(bh.is_port_isolated("lan1"), Some(true));
        assert_eq!(bh.is_port_isolated("lan2"), Some(true));
        assert!(ops.mesh.attached && ops.mesh.isolated);

        // Active emits 0x88B6 loop probes on wired ports
        bh.tick(&mut ops, 59_000, 19_000);
        assert!(!ops.probes_sent.is_empty());
        let (_ifidx, probe_frame) = ops.probes_sent.last().unwrap().clone();
        let parsed = parse_probe_frame(&probe_frame).expect("valid 0x88B6 probe");
        assert_eq!(parsed.sender_id, agent_id);
        assert_eq!(parsed.nonce, 0xCAFE_BABE);

        // After echo-free 3000 ms window, non-uplink port `lan2` opens while `lan1` (old uplink) stays isolated!
        bh.tick(&mut ops, 61_500, 19_000);
        assert_eq!(bh.is_port_isolated("lan2"), Some(false));
        assert_eq!(bh.is_port_isolated("lan1"), Some(true));

        // Now simulate a loop: our OWN 0x88B6 probe from lan2 (ifindex 11) echoes back on mesh0 (ifindex 99)!
        ops.events.clear();
        let loop_probe = build_probe_frame(agent_id, 0xCAFE_BABE, 11, 0);
        bh.rx_frame(&mut ops, 62_000, 99, &loop_probe);
        // MUST immediately close mesh0 FIRST and transition Active -> Wired!
        assert_eq!(bh.state, BackhaulState::Wired);
        assert_eq!(ops.events.first().map(String::as_str), Some("attach_mesh0:false"));
        assert!(ops.helper_down_calls >= 1);
    }

    #[test]
    fn test_issue24_invariants_wired_suppression_no_stacking_and_zero_runtime_cac() {
        let ctrl_mac = [0xC0, 0x01, 0x02, 0x03, 0x04, 0x06];
        let agent_id = [0x02, 0x5A, 0x4D, 0x10, 0x20, 0x31];

        // Invariant 1: Wired backhaul suppresses mesh0
        assert_eq!(
            validate_mesh0_activation(BackhaulMode::Wired, false, false, 36, 80, |_| {
                DfsChannelState::NonRadar
            }),
            Err(BackhaulGuardViolation::WiredModeSuppressesMesh0)
        );
        assert_eq!(
            validate_mesh0_activation(BackhaulMode::Auto, true, false, 36, 80, |_| {
                DfsChannelState::NonRadar
            }),
            Err(BackhaulGuardViolation::WiredPathActiveSuppressesMesh0)
        );

        // Invariant 2: NEVER stack mesh0 + zmesh_bh_ap on 5 GHz
        assert_eq!(
            validate_mesh0_activation(BackhaulMode::Wireless, false, true, 36, 80, |_| {
                DfsChannelState::NonRadar
            }),
            Err(BackhaulGuardViolation::StackedWithZmeshBhAp5g)
        );
        let mut ops = MockBhOps::new();
        ops.has_bh_ap_5g = true;
        let mut bh = BackhaulEngine::new(agent_id, 1);
        bh.set_config(
            &mut ops,
            BackhaulConfig {
                mode: BackhaulMode::Wireless,
                channel: 36,
                controller: ctrl_mac,
                mesh_id: "FerroBH".into(),
                key: "backhaulkey123".into(),
            },
            1_000,
        );
        assert_eq!(bh.state, BackhaulState::Off);
        assert_eq!(
            bh.last_violation,
            Some(BackhaulGuardViolation::StackedWithZmeshBhAp5g)
        );
        assert_eq!(ops.helper_up_calls, 0);

        // Invariant 3: NEVER trigger DFS CAC on runtime mesh0 creation
        assert!(!is_non_dfs_5g_channel(52));
        assert!(!is_non_dfs_5g_channel(64));
        assert!(!is_non_dfs_5g_channel(100));
        assert!(is_non_dfs_5g_channel(36));
        assert!(is_non_dfs_5g_channel(149));

        // Direct DFS channel rejected outright
        assert_eq!(
            validate_mesh0_activation(BackhaulMode::Wireless, false, false, 52, 80, |_| {
                DfsChannelState::UsableNeedsCac
            }),
            Err(BackhaulGuardViolation::DfsChannelNotAllowed)
        );

        // Channel 36 at 160 MHz spans 52..64 (DFS): if 52..64 need CAC, MUST clamp down to 80 MHz!
        let clamped = select_no_cac_mesh0_width(36, 160, |ch| {
            if is_non_dfs_5g_channel(ch) {
                DfsChannelState::NonRadar
            } else {
                DfsChannelState::UsableNeedsCac
            }
        });
        assert_eq!(clamped, Some(80));

        // If 52..64 DFS is already Available, 160 MHz may be kept without triggering CAC
        let full = select_no_cac_mesh0_width(36, 160, |ch| {
            if is_non_dfs_5g_channel(ch) {
                DfsChannelState::NonRadar
            } else {
                DfsChannelState::Available
            }
        });
        assert_eq!(full, Some(160));
    }

    #[test]
    fn test_backhaul_config_save_load_roundtrip() {
        let sb = TempSandbox::new("bh_cfg");
        let p = sb.dir.join("etc/zmesh/backhaul");
        let cfg = BackhaulConfig {
            mode: BackhaulMode::Auto,
            channel: 149,
            controller: [0xAA, 0xBB, 0xCC, 0x11, 0x22, 0x33],
            mesh_id: "FerroMeshBH".into(),
            key: "SuperSecretMeshKey".into(),
        };
        assert!(cfg.is_valid());
        cfg.save(&p).expect("save backhaul cfg");
        let loaded = BackhaulConfig::load(&p).expect("load backhaul cfg");
        assert_eq!(loaded, cfg);
    }

    // ------------------------------------------------------------------------
    // 5. CLI Entrypoint (`--help`, `--check-active`, Zero Always-On Daemon)
    // ------------------------------------------------------------------------

    #[test]
    fn test_cli_help_version_list_backends_and_check_active_zero_daemon() {
        // --help -> 0, --version -> 0, --list-backends -> 0
        assert_eq!(run_agent_main(&["zmesh-agent".into(), "--help".into()]), 0);
        assert_eq!(run_agent_main(&["zmesh-agent".into(), "--version".into()]), 0);
        assert_eq!(
            run_agent_main(&["zmesh-agent".into(), "--list-backends".into()]),
            0
        );

        // Zero always-on daemon: role=controller && enabled=0 && fttr_slave=0
        let sb_idle = TempSandbox::new("cli_idle_ctrl");
        sb_idle.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption role 'controller'\n\toption enabled '0'\n\toption fttr_slave '0'\n",
        );
        let root_str = sb_idle.dir.to_string_lossy().to_string();
        assert_eq!(
            run_agent_main(&[
                "zmesh-agent".into(),
                "--root".into(),
                root_str.clone(),
                "--check-active".into(),
            ]),
            1
        );
        // Normal daemon invocation exits 0 IMMEDIATELY (0 KB RAM, no loop)!
        assert_eq!(
            run_agent_main(&["zmesh-agent".into(), "--root".into(), root_str]),
            0
        );

        // Active when role=agent
        let sb_agent = TempSandbox::new("cli_role_agent");
        sb_agent.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption role 'agent'\n\toption enabled '1'\n\toption fttr_slave '0'\n",
        );
        assert_eq!(
            run_agent_main(&[
                "zmesh-agent".into(),
                "--root".into(),
                sb_agent.dir.to_string_lossy().to_string(),
                "--check-active".into(),
            ]),
            0
        );

        // Active when fttr_slave=1
        let sb_fttr = TempSandbox::new("cli_fttr_slave");
        sb_fttr.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption role 'controller'\n\toption enabled '0'\n\toption fttr_slave '1'\n",
        );
        assert_eq!(
            run_agent_main(&[
                "zmesh-agent".into(),
                "--root".into(),
                sb_fttr.dir.to_string_lossy().to_string(),
                "--check-active".into(),
            ]),
            0
        );

        // Inactive when prplmesh enabled even if role=agent
        let sb_prpl = TempSandbox::new("cli_prpl");
        sb_prpl.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption role 'agent'\n\toption enabled '1'\n",
        );
        sb_prpl.write(
            "etc/config/prplmesh",
            "config prplmesh 'config'\n\toption enabled '1'\n",
        );
        assert_eq!(
            run_agent_main(&[
                "zmesh-agent".into(),
                "--root".into(),
                sb_prpl.dir.to_string_lossy().to_string(),
                "--check-active".into(),
            ]),
            1
        );

        // One-shot daemon run on active agent with --once exits cleanly
        let sb_once = TempSandbox::new("cli_once");
        sb_once.write(
            "etc/config/zmesh",
            "config global 'global'\n\toption role 'agent'\n\toption enabled '1'\n",
        );
        sb_once.write(
            "etc/config/wireless",
            "config wifi-device 'radio1'\n\toption band '5g'\n\toption country 'CN'\n",
        );
        assert_eq!(
            run_agent_main(&[
                "zmesh-agent".into(),
                "--root".into(),
                sb_once.dir.to_string_lossy().to_string(),
                "--dry-run".into(),
                "--no-fttr-adopt".into(),
                "--once".into(),
            ]),
            0
        );
    }

    #[test]
    fn test_easymesh_std_interop_renew_steer_and_assoc_ctrl_cmdu() {
        let mut agent = AgentCore::new([0x02, 0x5A, 0x4D, 0x09, 0x08, 0x07], "br-lan");
        let mut backend = MockBackend::default();
        agent.refresh_telemetry(&mut backend).unwrap();
        let ctrl_mac = [0x22, 0x33, 0x44, 0x55, 0x66, 0x77];

        // Standard EasyMesh R2 controller (NO ZMesh-Ext TLV)
        let resp = make_ctrl_autocfg_resp(false);
        let r1 = agent.handle_cmdu(&mut backend, ctrl_mac, &resp, 1_000).unwrap();
        assert!(r1.accepted);
        assert_eq!(agent.proto_mode, ProtoMode::EasyMeshStd);
        assert_eq!(agent.state, AgentState::Onboarding);

        // Registrar parses real WSC 2.0 M1 from Agent and builds encrypted WSC M2
        let m1_raw = r1.reply.expect("agent must transmit WSC M1");
        let (_, m1_tlvs) = crate::wire_1905::cmdu_parse(&m1_raw).unwrap();
        let m1_wsc = m1_tlvs.find(core::TLV_WSC).expect("M1 WSC TLV");
        assert!(m1_wsc.val.len() >= 260, "M1 must carry full WSC 2.0 attributes + 192B DH pubkey");
        let mut registrar = crate::wire_1905::WscSession::default();
        crate::wire_1905::wsc_parse_m1_tlv(m1_wsc.val, &mut registrar).unwrap();
        let m2_intent = crate::ir::IntentIr {
            ssid: "StdEasyMeshSSID".into(),
            passphrase: "EasyMeshPassword2026".into(),
            akm_mask: crate::ir::AkmFlags::new(crate::ir::AkmFlags::PSK2_SAE),
            ..Default::default()
        };
        let m2_raw = crate::wire_1905::wsc_build_m2_cmdu(
            &mut registrar,
            &agent.radios[0].ruid,
            &m2_intent,
            31,
            None,
        )
        .unwrap();

        // Standard WSC M2 decrypts, verifies HMAC/KeyWrapAuth, and commits immediately into Bound
        let r2 = agent
            .handle_cmdu(&mut backend, ctrl_mac, &m2_raw, 2_000)
            .unwrap();
        assert!(r2.accepted);
        assert_eq!(agent.state, AgentState::Bound);
        assert!(agent.configured);
        assert_eq!(backend.applied[0].ssid, "StdEasyMeshSSID");
        assert_eq!(backend.applied[0].passphrase, "EasyMeshPassword2026");

        // Client Association Control CMDU (0x8016) blocks STA with timer
        let sta = [0xAA, 0x11, 0x22, 0x33, 0x44, 0x55];
        let mut acl_val = Vec::new();
        acl_val.extend_from_slice(&agent.radios[0].bssid);
        acl_val.push(0); // block
        acl_val.extend_from_slice(&15u16.to_be_bytes());
        acl_val.push(1);
        acl_val.extend_from_slice(&sta);
        let mut acl_cmdu = CmduBuilder::new(core::CMDU_CLIENT_ASSOC_CTRL, 32, core::CMDU_FLAG_LAST_FRAG);
        acl_cmdu.push_tlv(core::TLV_CLIENT_ASSOC_CTRL, &acl_val);
        assert!(agent
            .handle_cmdu(&mut backend, ctrl_mac, &acl_cmdu.finish(), 3_000)
            .unwrap()
            .accepted);
        assert!(agent.acl_blocks.is_blocked(Band::Band5G, sta, 4_000));

        // Client Steering Request CMDU (0x8014) dispatches BTM
        let mut steer_val = Vec::new();
        steer_val.extend_from_slice(&agent.radios[0].bssid);
        steer_val.push(0x80);
        steer_val.extend_from_slice(&0u16.to_be_bytes());
        steer_val.extend_from_slice(&20u16.to_be_bytes());
        steer_val.push(1);
        steer_val.extend_from_slice(&sta);
        let mut steer_cmdu = CmduBuilder::new(core::CMDU_CLIENT_STEER_REQ, 33, core::CMDU_FLAG_LAST_FRAG);
        steer_cmdu.push_tlv(core::TLV_STEERING_REQ, &steer_val);
        assert!(agent
            .handle_cmdu(&mut backend, ctrl_mac, &steer_cmdu.finish(), 3_500)
            .unwrap()
            .accepted);
        assert_eq!(backend.btms.len(), 1);
        assert_eq!(backend.btms[0].sta_mac, sta);

        // Renew (0x000A) from pinned controller re-enters Onboarding
        let renew = CmduBuilder::new(core::CMDU_AP_AUTOCFG_RENEW, 34, core::CMDU_FLAG_LAST_FRAG).finish();
        assert!(agent
            .handle_cmdu(&mut backend, ctrl_mac, &renew, 10_000)
            .unwrap()
            .accepted);
        assert_eq!(agent.state, AgentState::Onboarding);
    }

    #[test]
    fn test_fttr_l3_renew_confirm_path_and_already_bridged_detection() {
        let local_pon_mac = [0x02, 0x5A, 0x4D, 0xCC, 0xDD, 0x01];
        let ctrl_mac = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];

        // L3 frame filter rejects self-MAC, non-1905 EtherType, and non-controller CMDU (0x0000)
        assert_eq!(
            inspect_l3_probe_rx(&make_eth_1905_frame(local_pon_mac, core::CMDU_AP_AUTOCFG_RESP), local_pon_mac),
            None
        );
        assert_eq!(
            inspect_l3_probe_rx(&make_eth_1905_frame(ctrl_mac, core::CMDU_TOPO_DISCOVERY), local_pon_mac),
            None
        );
        assert_eq!(
            inspect_l3_probe_rx(&make_eth_1905_frame(ctrl_mac, core::CMDU_AP_AUTOCFG_RENEW), local_pon_mac),
            Some((ctrl_mac, core::CMDU_AP_AUTOCFG_RENEW))
        );

        // Full confirm path via 0x000A Renew -> Adopting2Pc -> Adopted (sentinel removed!)
        let sb = TempSandbox::new("fttr_confirm");
        sb.write("sys/class/net/pon/carrier", "1\n");
        sb.write("etc/config/zmesh", "config global 'global'\n\toption enabled '0'\n\toption role 'agent'\n");
        let mut pond = MockPond {
            status: Ok(r#"{"olt_equipment_id":"ZWRT-FTTR-MINI","auth_ok":true}"#.into()),
            datapath: Ok(r#"{"service_ready":true}"#.into()),
        };
        let mut probe = MockProbeTransport::default();
        probe.rx_queue.push(make_eth_1905_frame(ctrl_mac, core::CMDU_AP_AUTOCFG_RENEW));
        let mut sys_ops = SysFttrOps::default();
        let mut fsm = FttrAdoptFsm::new(&sb.dir, "br-lan", local_pon_mac, true, false);

        let o1 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 1_000);
        assert_eq!(o1.state, FttrState::Adopting2Pc);
        assert!(sb.exists(PENDING_SENTINEL_REL));

        // Simulate br-lan DHCPv4 lease + controller pinned -> confirmed Adopted!
        sb.write("var/run/zmesh-dhcp-ok-br-lan", "192.168.1.50\n");
        let o2 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, true, 5_000);
        assert_eq!(o2.state, FttrState::Adopted);
        assert!(!sb.exists(PENDING_SENTINEL_REL));

        // Already bridged pon detected directly via brif/pon directory
        let sb_br = TempSandbox::new("fttr_bridged");
        sb_br.mkdir("sys/class/net/br-lan/brif/pon");
        assert!(is_pon_bridged(&sb_br.dir, "br-lan", "pon"));
        let mut fsm_br = FttrAdoptFsm::new(&sb_br.dir, "br-lan", local_pon_mac, true, false);
        let o_br = fsm_br.tick(&mut pond, &mut probe, &mut sys_ops, false, 1_000);
        assert_eq!(o_br.state, FttrState::Adopted);
    }

    #[test]
    fn test_zwrt_reserved_uplink_channel_and_akm_and_neighbors() {
        assert_eq!(akm_to_uci_security(core::AKM_OPEN), ("none", None, false));
        assert_eq!(akm_to_uci_security(core::AKM_OWE), ("owe", Some("2"), false));
        assert_eq!(akm_to_uci_security(core::AKM_PSK2), ("psk2+ccmp", Some("1"), true));
        assert_eq!(akm_to_uci_security(core::AKM_SAE), ("sae", Some("2"), true));
        assert_eq!(akm_to_uci_security(core::AKM_PSK2_SAE), ("sae-mixed", Some("1"), true));
        assert_eq!(akm_to_uci_security(core::AKM_SAE_COMPAT), ("sae-compat", Some("1"), true));

        let sb = TempSandbox::new("zwrt_reserve");
        sb.write(
            "etc/config/wireless",
            "config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption country 'CN'\n\toption htmode 'EHT80'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ifname 'phy1-ap0'\n",
        );
        let mut backend = ZwrtBackend::with_hostapd(&sb.dir, "br-lan", false, MockHostapd::default());
        backend.reserve_uplink(36);

        let intent = IntentIr {
            tx_id: 601,
            ssid: "MeshBackhaulSafe".into(),
            passphrase: "validpassphrase".into(),
            channel_5g: 149, // Must NOT override reserved backhaul channel 36!
            ..IntentIr::default()
        };
        backend.apply_intent(&intent).unwrap();
        let doc = backend.load_wireless().unwrap();
        assert_eq!(
            doc.find_section("wifi-device", "radio1").unwrap().opt("channel"),
            Some("36")
        );

        // Rejects unsafe control chars in SSID
        let bad = IntentIr {
            ssid: "Bad\nSSID".into(),
            passphrase: "validpassphrase".into(),
            ..IntentIr::default()
        };
        assert!(matches!(
            backend.apply_intent(&bad),
            Err(AgentError::InvalidArgument(_))
        ));

        // Neighbor report sync emits SET_NEIGHBOR
        backend
            .sync_neighbors(&[NeighborEntry {
                bssid: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66],
                ssid: "MeshBackhaulSafe".into(),
                op_class: 128,
                channel: 36,
                band: Band::Band5G,
                nr_hex: "11223344556600000000802407".into(),
            }])
            .unwrap();
        assert!(backend
            .hostapd
            .commands
            .iter()
            .any(|(ifn, cmd)| ifn == "phy1-ap0" && cmd.starts_with("SET_NEIGHBOR 11:22:33:44:55:66")));
    }

    #[test]
    fn test_backhaul_peer_tiebreaker_and_user_isolated_port_preserved() {
        let ctrl_mac = [0xC0, 0x01, 0x02, 0x03, 0x04, 0x07];
        let higher_id = [0x02, 0x5A, 0x4D, 0xFF, 0x00, 0x02];
        let lower_peer_id = [0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01];

        let mut ops = MockBhOps::new();
        ops.ports.push(BridgeWiredPort {
            name: "lan3".into(),
            ifindex: 12,
            carrier: true,
            carrier_changes: 1,
            isolated: true, // Pre-isolated by user before backhaul starts!
        });
        let mut bh = BackhaulEngine::new(higher_id, 0x1234_5678);
        bh.set_config(
            &mut ops,
            BackhaulConfig {
                mode: BackhaulMode::Auto,
                channel: 36,
                controller: ctrl_mac,
                mesh_id: "FerroBH".into(),
                key: "backhaulkey123".into(),
            },
            1_000,
        );
        // Initial Wired tick records lan3 as user-isolated
        bh.tick(&mut ops, 2_000, 2_000);
        assert_eq!(bh.is_port_isolated("lan3"), Some(true));

        // Receive 0x88B6 probe from lower-ID peer slave on lan2 (ifindex 11) -> enters guard & closes lan2
        let peer_probe = build_probe_frame(lower_peer_id, 0x9999, 11, 0);
        bh.rx_frame(&mut ops, 3_000, 11, &peer_probe);
        assert!(bh.guard);
        assert_eq!(bh.is_port_isolated("lan2"), Some(true));

        // Stopping backhaul restores lan2, but MUST NEVER un-isolate user-isolated lan3!
        bh.stop(&mut ops, 4_000);
        assert_eq!(bh.is_port_isolated("lan2"), Some(false));
        assert_eq!(bh.is_port_isolated("lan3"), Some(true));
        assert!(ops.ports.iter().find(|p| p.name == "lan3").unwrap().isolated);
    }

    // ------------------------------------------------------------------------
    // 6. Live Transport Dispatch, FDB Uplink Resolution, and DHCPv4 Validation
    // ------------------------------------------------------------------------

    #[test]
    fn test_agent_tick_action_serialization_and_dispatch_search_and_heartbeat() {
        let al_mac = [0x02, 0x5A, 0x4D, 0xAA, 0x11, 0x22];
        let ctrl_mac = [0x10, 0x22, 0x33, 0x44, 0x55, 0x66];
        let sb = TempSandbox::new("tick_dispatch");

        let mut agent = AgentCore::new(al_mac, "br-lan");
        let mut backend = MockBackend::default();
        let mut fttr = FttrAdoptFsm::new(&sb.dir, "br-lan", al_mac, true, false);
        let mut bh = BackhaulEngine::new(al_mac, 0x5A4D_0002);
        let mut transport = L2Transport::new("br-lan", 0);
        transport.tx_capture = Some(Vec::new());
        let mut last_ctrl_udp: Option<sockaddr_in> = None;

        // 1. First tick emits SendSearch -> dispatch transmits 0x893A CMDU to MCAST_1905_MAC!
        let search_actions = agent.tick(&mut backend, 1_000);
        let tx1 = dispatch_agent_tick_actions(
            &search_actions,
            agent.al_mac,
            agent.controller_mac,
            &mut transport,
            last_ctrl_udp.as_ref(),
            false,
        );
        assert_eq!(tx1, 1);
        let cap1 = transport.tx_capture.as_ref().unwrap();
        assert_eq!(cap1.len(), 1);
        assert_eq!(cap1[0].0, core::MCAST_1905_MAC);
        assert_eq!(cap1[0].1, core::ETH_P_1905);
        let parsed_search = core::parse_cmdu(&cap1[0].2).expect("valid search CMDU");
        assert_eq!(parsed_search.hdr.msg_type, core::CMDU_AP_AUTOCFG_SEARCH);
        assert_eq!(parsed_search.find_tlv(core::TLV_AL_MAC), Some(&al_mac[..]));
        assert!(parsed_search.find_ext_sub(ExtSubtype::Caps).is_some());

        // 2. Incoming controller AP-Autoconfig Response transmits WSC M1 reply and updates FTTR + BH!
        let resp = make_ctrl_autocfg_resp(true);
        let res = handle_rx_cmdu_and_reply(
            &mut agent,
            &mut backend,
            &mut fttr,
            &mut bh,
            &mut transport,
            ctrl_mac,
            &resp,
            None,
            &mut last_ctrl_udp,
            2_000,
        )
        .expect("handled controller response");
        assert!(res.accepted);
        assert_eq!(fttr.last_ctrl_seen_ms, 2_000);
        assert_eq!(bh.cfg.controller, ctrl_mac);
        {
            let cap = transport.tx_capture.as_ref().unwrap();
            assert_eq!(cap.len(), 2);
            assert_eq!(cap[1].0, ctrl_mac);
            assert_eq!(cap[1].1, core::ETH_P_1905);
            let parsed_m1 = core::parse_cmdu(&cap[1].2).expect("valid WSC M1 reply");
            assert_eq!(parsed_m1.hdr.msg_type, core::CMDU_AP_AUTOCFG_WSC);
        }

        // 3. Complete 2PC Prepare + Commit -> Bound -> next tick emits SendApMetricsHeartbeat to ctrl_mac!
        let intent = IntentIr {
            tx_id: 77,
            ssid: "FerroLive".into(),
            passphrase: "livepassphrase99".into(),
            channel_5g: 36,
            ..IntentIr::default()
        };
        let prep = make_2pc_prepare_cmdu(&intent, 45);
        assert!(handle_rx_cmdu_and_reply(
            &mut agent,
            &mut backend,
            &mut fttr,
            &mut bh,
            &mut transport,
            ctrl_mac,
            &prep,
            None,
            &mut last_ctrl_udp,
            3_000,
        )
        .unwrap()
        .accepted);
        let commit = make_2pc_ctrl_cmdu(77, TwoPcPhase::Commit);
        assert!(handle_rx_cmdu_and_reply(
            &mut agent,
            &mut backend,
            &mut fttr,
            &mut bh,
            &mut transport,
            ctrl_mac,
            &commit,
            None,
            &mut last_ctrl_udp,
            4_000,
        )
        .unwrap()
        .accepted);
        assert_eq!(agent.state, AgentState::Bound);

        transport.tx_capture.as_mut().unwrap().clear();
        let hb_actions = agent.tick(&mut backend, 35_000);
        let tx_hb = dispatch_agent_tick_actions(
            &hb_actions,
            agent.al_mac,
            agent.controller_mac,
            &mut transport,
            last_ctrl_udp.as_ref(),
            false,
        );
        assert_eq!(tx_hb, 1);
        let cap_hb = transport.tx_capture.as_ref().unwrap();
        assert_eq!(cap_hb.len(), 1);
        assert_eq!(cap_hb[0].0, ctrl_mac);
        assert_eq!(cap_hb[0].1, core::ETH_P_1905);
        let parsed_hb = core::parse_cmdu(&cap_hb[0].2).expect("valid heartbeat CMDU");
        assert_eq!(parsed_hb.hdr.msg_type, core::CMDU_AP_METRICS_RESP);
        assert_eq!(parsed_hb.find_tlv(core::TLV_AL_MAC), Some(&al_mac[..]));
        assert!(parsed_hb.find_tlv(core::TLV_AP_METRICS).is_some());
    }

    #[test]
    fn test_backhaul_brforward_and_brif_port_no_uplink_detection_and_on_probe() {
        use ferro_netd::netlink::RawBrFdbEntry;

        assert_eq!(parse_sysfs_port_no("0x1\n"), Some(1));
        assert_eq!(parse_sysfs_port_no("0x1a"), Some(26));
        assert_eq!(parse_sysfs_port_no("12\n"), Some(12));
        assert_eq!(parse_sysfs_port_no("invalid"), None);

        let sb = TempSandbox::new("bh_fdb");
        let ctrl_mac = [0xC0, 0xFF, 0xEE, 0x11, 0x22, 0x33];
        let local_mac = [0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01];
        let wifi_ctrl_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];

        // Populate synthetic sysfs brif/*/port_no (kernel hex 0x%x & decimal) + ifindex
        sb.write("sys/class/net/br-lan/brif/lan1/port_no", "0x1\n");
        sb.write("sys/class/net/br-lan/brif/lan2/port_no", "0x1a\n");
        sb.write("sys/class/net/br-lan/brif/phy1-ap0/port_no", "0x3\n");
        sb.write("sys/class/net/lan1/ifindex", "10\n");
        sb.write("sys/class/net/lan2/ifindex", "11\n");
        sb.write("sys/class/net/mesh0/ifindex", "99\n");

        // Verify sll_ifindex -> ifname lookup via /sys/class/net/*/ifindex
        assert_eq!(resolve_ifname_by_ifindex(&sb.dir, 10).as_deref(), Some("lan1"));
        assert_eq!(resolve_ifname_by_ifindex(&sb.dir, 11).as_deref(), Some("lan2"));
        assert_eq!(resolve_ifname_by_ifindex(&sb.dir, 99).as_deref(), Some("mesh0"));
        assert_eq!(resolve_ifname_by_ifindex(&sb.dir, 0), None);
        assert_eq!(resolve_ifname_by_ifindex(&sb.dir, 777), None);

        // Build exact 16-byte Linux kernel __fdb_entry brforward binary table:
        // - local entry for ctrl_mac on port 1 (MUST be ignored because is_local=1!)
        // - older non-local entry for ctrl_mac on port 1 (ageing=500)
        // - fresher non-local entry for ctrl_mac on port 26 / 0x1a (lan2, ageing=5)
        // - non-local entry for wifi_ctrl_mac on port 3 (phy1-ap0 -> wireless, MUST be excluded!)
        let entries = [
            RawBrFdbEntry {
                mac_addr: local_mac,
                port_no: 1,
                is_local: 1,
                ageing_timer_value: 0,
                port_hi: 0,
                pad0: 0,
                unused: 0,
            },
            RawBrFdbEntry {
                mac_addr: ctrl_mac,
                port_no: 1,
                is_local: 1,
                ageing_timer_value: 0,
                port_hi: 0,
                pad0: 0,
                unused: 0,
            },
            RawBrFdbEntry {
                mac_addr: ctrl_mac,
                port_no: 1,
                is_local: 0,
                ageing_timer_value: 500,
                port_hi: 0,
                pad0: 0,
                unused: 0,
            },
            RawBrFdbEntry {
                mac_addr: ctrl_mac,
                port_no: 0x1a,
                is_local: 0,
                ageing_timer_value: 5,
                port_hi: 0,
                pad0: 0,
                unused: 0,
            },
            RawBrFdbEntry {
                mac_addr: wifi_ctrl_mac,
                port_no: 3,
                is_local: 0,
                ageing_timer_value: 1,
                port_hi: 0,
                pad0: 0,
                unused: 0,
            },
        ];
        let mut raw_fdb = Vec::with_capacity(entries.len() * 16);
        for e in &entries {
            let bytes = unsafe { std::slice::from_raw_parts(e as *const _ as *const u8, 16) };
            raw_fdb.extend_from_slice(bytes);
        }
        fs::write(sb.dir.join("sys/class/net/br-lan/brforward"), &raw_fdb).unwrap();

        let mut sys_bh = SysBackhaulOps::new(&sb.dir, "br-lan", true);
        assert_eq!(sys_bh.detect_uplink_port(ctrl_mac).as_deref(), Some("lan2"));
        // Local-only MAC & wireless-only MAC & zero MAC must return None
        assert_eq!(sys_bh.detect_uplink_port(local_mac), None);
        assert_eq!(sys_bh.detect_uplink_port(wifi_ctrl_mac), None);
        assert_eq!(sys_bh.detect_uplink_port([0u8; 6]), None);

        // Verify send_probe_on_ifname resolves sysfs ifindex cleanly in sandbox/dry_run
        let probe_frame = build_probe_frame(local_mac, 0x1122_3344, 10, 0);
        assert!(sys_bh.send_probe_on_ifname("lan1", &probe_frame).is_ok());
        assert!(sys_bh.send_probe_on_ifname("nonexistent99", &probe_frame).is_err());

        // Verify BackhaulEngine::on_probe dispatches by interface name (including mesh0 echo!)
        let mut ops = MockBhOps::new();
        let mut bh = BackhaulEngine::new(local_mac, 0xCAFE_1234);
        bh.set_config(
            &mut ops,
            BackhaulConfig {
                mode: BackhaulMode::Auto,
                channel: 36,
                controller: [0; 6],
                mesh_id: "FerroBH".into(),
                key: "backhaulkey123".into(),
            },
            1_000,
        );
        bh.set_controller_mac(ctrl_mac);
        assert_eq!(bh.cfg.controller, ctrl_mac);

        // Receive peer probe by ifname `"lan2"` -> engages loop guard and isolates lan2!
        let peer_probe = build_probe_frame([0x02, 0x00, 0x00, 0x00, 0x00, 0x01], 0x9999, 11, 0);
        bh.on_probe(&mut ops, "lan2", &peer_probe, 2_000);
        assert!(bh.guard);
        assert_eq!(bh.is_port_isolated("lan2"), Some(true));
    }

    #[test]
    fn test_fttr_dhcp_ipv4_validation_rejects_loopback_and_link_local() {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use ferro_netd::netlink::{AddrInfo, IpAddrKind, LinkInfo};

        // Direct IPv4 classifier checks
        assert!(!is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(169, 254, 1, 20)));
        assert!(!is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(169, 254, 255, 254)));
        assert!(!is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(192, 168, 1, 50)));
        assert!(is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(10, 0, 0, 2)));
        assert!(is_valid_bridge_dhcp_ipv4(Ipv4Addr::new(172, 16, 10, 5)));

        let links = vec![
            LinkInfo {
                ifindex: 1,
                name: "lo".into(),
                mtu: 65536,
                flags: 0,
                up: true,
                running: true,
                lower_up: true,
                mac: None,
                master_ifindex: None,
                operstate: 0,
                kind: None,
            },
            LinkInfo {
                ifindex: 7,
                name: "br-lan".into(),
                mtu: 1500,
                flags: 0,
                up: true,
                running: true,
                lower_up: true,
                mac: Some([0x02, 0x5A, 0x4D, 0x00, 0x00, 0x01]),
                master_ifindex: None,
                operstate: 6,
                kind: Some("bridge".into()),
            },
        ];

        // Only loopback / link-local 169.254.x.x / IPv6 / other-iface IPv4 -> MUST return false!
        let bad_addrs = vec![
            AddrInfo {
                ifindex: 1,
                family: 2,
                prefix_len: 8,
                addr: IpAddrKind::V4(Ipv4Addr::new(127, 0, 0, 1)),
                label: Some("lo".into()),
            },
            AddrInfo {
                ifindex: 7,
                family: 2,
                prefix_len: 16,
                addr: IpAddrKind::V4(Ipv4Addr::new(169, 254, 42, 7)),
                label: Some("br-lan".into()),
            },
            AddrInfo {
                ifindex: 7,
                family: 10,
                prefix_len: 64,
                addr: IpAddrKind::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
                label: None,
            },
            AddrInfo {
                ifindex: 9,
                family: 2,
                prefix_len: 24,
                addr: IpAddrKind::V4(Ipv4Addr::new(192, 168, 99, 2)),
                label: Some("wan".into()),
            },
        ];
        assert!(!links_and_addrs_have_bridge_ipv4("br-lan", &links, &bad_addrs));
        assert!(!links_and_addrs_have_bridge_ipv4("br-missing", &links, &bad_addrs));

        // Adding a valid DHCPv4 lease on br-lan (ifindex 7) -> MUST return true!
        let mut good_addrs = bad_addrs;
        good_addrs.push(AddrInfo {
            ifindex: 7,
            family: 2,
            prefix_len: 24,
            addr: IpAddrKind::V4(Ipv4Addr::new(192, 168, 1, 88)),
            label: Some("br-lan".into()),
        });
        assert!(links_and_addrs_have_bridge_ipv4("br-lan", &links, &good_addrs));

        // Also verify FttrAdoptFsm::notify_controller_seen confirms Adopting2Pc once DHCP marker exists
        let sb = TempSandbox::new("fttr_notify_seen");
        sb.write("sys/class/net/pon/carrier", "1\n");
        sb.write("etc/config/zmesh", "config global 'global'\n\toption enabled '0'\n\toption role 'agent'\n");
        let mut pond = MockPond {
            status: Ok(r#"{"olt_equipment_id":"ZWRT-FTTR-PRO","auth_ok":true}"#.into()),
            datapath: Ok(r#"{"service_ready":true}"#.into()),
        };
        let mut probe = MockProbeTransport::default();
        let ctrl_mac = [0x44, 0x55, 0x66, 0x77, 0x88, 0x99];
        probe.rx_queue.push(make_eth_1905_frame(ctrl_mac, core::CMDU_AP_AUTOCFG_RESP));
        let mut sys_ops = SysFttrOps::default();
        let mut fsm = FttrAdoptFsm::new(&sb.dir, "br-lan", [0x02, 0x5A, 0x4D, 1, 2, 3], true, false);
        let o1 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 1_000);
        assert_eq!(o1.state, FttrState::Adopting2Pc);

        // DHCP present, controller NOT yet seen -> stays Adopting2Pc
        sb.write("var/run/zmesh-dhcp-ok-br-lan", "192.168.1.88\n");
        let o2 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 2_000);
        assert_eq!(o2.state, FttrState::Adopting2Pc);

        // notify_controller_seen(2_500) -> confirms Adopted!
        fsm.notify_controller_seen(2_500);
        let o3 = fsm.tick(&mut pond, &mut probe, &mut sys_ops, false, 3_000);
        assert_eq!(o3.state, FttrState::Adopted);
    }

    #[test]
    fn zmesh_global_section_type_matches_role_l0_yield_and_adoption_no_duplicate() {
        let sb = TempSandbox::new("zmesh_global_sec_match");
        // Production OpenWrt format: `config zmesh 'global'` (section type is `zmesh`, not `global`)
        sb.write(
            "etc/config/zmesh",
            "config zmesh 'global'\n\toption enabled '1'\n\toption role 'agent'\n",
        );
        let act = check_agent_active(&sb.dir);
        assert!(act.active);
        assert_eq!(act.reason, ActivationReason::RoleAgent);

        // L0 yield detects active controller in `config zmesh 'global'`
        let sb_ctrl = TempSandbox::new("zmesh_global_l0");
        sb_ctrl.write(
            "etc/config/zmesh",
            "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n",
        );
        let v = evaluate_l0_yield(&sb_ctrl.dir);
        assert!(!v.passed, "L0 yield must detect config zmesh 'global' controller");

        // apply_adoption updates `config zmesh 'global'` in-place (ZERO duplicate section!)
        let mut ops = SysFttrOps::default();
        ops.apply_adoption(&sb_ctrl.dir, "br-lan", "pon").unwrap();
        let rendered = sb_ctrl.read("etc/config/zmesh");
        assert_eq!(rendered.matches("config ").count(), 1, "duplicate section in:\n{rendered}");
        assert!(rendered.contains("option fttr_slave '1'"));
        assert!(rendered.contains("option role 'agent'"));

        // Missing file creates `config zmesh 'global'`
        let sb_empty = TempSandbox::new("zmesh_global_create");
        ops.apply_adoption(&sb_empty.dir, "br-lan", "pon").unwrap();
        assert!(sb_empty.read("etc/config/zmesh").starts_with("config zmesh 'global'\n"));
    }

    #[test]
    fn zwrt_backend_excludes_shadow_aps_enforces_mlo_sec_rejects_fail_and_collects_real_stas() {
        use std::os::unix::net::UnixDatagram;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;
        use std::thread;

        let sb = TempSandbox::new("zwrt_full");
        sb.write(
            "etc/config/wireless",
            "config wifi-device 'radio1'\n\toption band '5g'\n\toption country 'CN'\n\toption htmode 'EHT80'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ifname 'phy1-ap0'\n\toption ssid 'PrimaryOld'\n\n\
             config wifi-iface 'zmesh_guest_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'GuestKeep'\n\toption isolate '1'\n\n\
             config wifi-iface 'disabled_shadow'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption ssid 'ShadowKeep'\n\toption disabled '1'\n\n\
             config wifi-iface 'zte_wifi7_mlo'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'MloOld'\n\toption encryption 'psk2'\n\toption key 'oldpass123'\n",
        );

        // Apply intent with PSK2 + 11r: guest/disabled shadow APs untouched; MLO forced to sae-mixed + 11r='0'; lock created
        let mut be = ZwrtBackend::with_hostapd(&sb.dir, "br-lan", false, MockHostapd::default());
        be.apply_intent(&IntentIr {
            tx_id: 601,
            ssid: "NewMesh".into(),
            passphrase: "meshpassword123".into(),
            akm_mask: core::AKM_PSK2,
            roam_11r: true,
            mdid: 0x5a4d,
            ..IntentIr::default()
        })
        .unwrap();
        assert!(sb.exists("var/run/zte-wifi7/lock"));
        let doc = be.load_wireless().unwrap();
        assert_eq!(doc.find_section("wifi-iface", "zmesh_guest_radio1").unwrap().opt("ssid"), Some("GuestKeep"));
        assert_eq!(doc.find_section("wifi-iface", "disabled_shadow").unwrap().opt("ssid"), Some("ShadowKeep"));
        let mlo = doc.find_section("wifi-iface", "zte_wifi7_mlo").unwrap();
        assert_eq!(mlo.opt("encryption"), Some("sae-mixed"));
        assert_eq!(mlo.opt("ieee80211r"), Some("0"));

        // Verify real STATUS + STA-FIRST + STA-NEXT + BSS_TM_REQ FAIL handling via HapdCtrlClient datagram socket
        let sock_root = PathBuf::from(format!("/tmp/fzwrt-{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_root);
        let hapd_dir = sock_root.join("h");
        let run_dir = sock_root.join("r");
        fs::create_dir_all(&hapd_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        let srv_path = hapd_dir.join("phy1-ap0");
        let srv = UnixDatagram::bind(&srv_path).unwrap();
        srv.set_read_timeout(Some(std::time::Duration::from_millis(200))).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop2 = stop.clone();
        let t = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while !stop2.load(Ordering::Relaxed) {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else { continue };
                let Some(pp) = peer.as_pathname() else { continue };
                let cmd = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                match cmd {
                    "STATUS" => {
                        let _ = srv.send_to(b"<3>CTRL-EVENT-TEST\n", pp);
                        let _ = srv.send_to(
                            b"state=ENABLED\nbssid[0]=02:11:22:33:44:55\nssid[0]=NewMesh\nchannel=44\n",
                            pp,
                        );
                    }
                    "STA-FIRST" => {
                        let _ = srv.send_to(
                            b"aa:bb:cc:dd:ee:01\nsignal=-54\ntx_rate_info=2400 mcs 11\nrx_rate_info=1200 mcs 9\n",
                            pp,
                        );
                    }
                    "STA-NEXT aa:bb:cc:dd:ee:01" => {
                        let _ = srv.send_to(b"FAIL\n", pp);
                    }
                    c if c.starts_with("BSS_TM_REQ ") => {
                        let _ = srv.send_to(b"FAIL\n", pp);
                    }
                    _ => {
                        let _ = srv.send_to(b"UNKNOWN COMMAND\n", pp);
                    }
                }
            }
        });

        let mut live_be = ZwrtBackend::new(&sb.dir, "br-lan", false);
        live_be.hostapd.ctrl_dir = hapd_dir.clone();
        live_be.hostapd.run_dir = run_dir.clone();
        let rads = live_be.probe_radios().unwrap();
        assert_eq!(rads[0].bssid, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let stas = live_be.collect_stas().unwrap();
        assert_eq!(stas.len(), 1);
        assert_eq!(stas[0].mac, [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        assert_eq!(stas[0].bssid, [0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(stas[0].rssi_dbm, -54);

        let btm_err = live_be.send_btm(&RoamReqIr {
            sta_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
            src_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            dst_bssid: [0; 6],
            dst_channel: 36,
            dst_op_class: 115,
            disassoc_timer: 0,
            ifname: "phy1-ap0".into(),
            cand_nr_hex: vec!["02112233446600000000732407".into()],
        });
        assert!(btm_err.is_err(), "FAIL reply on BSS_TM_REQ must return Err");

        stop.store(true, Ordering::Relaxed);
        t.join().unwrap();
        let _ = fs::remove_dir_all(&sock_root);
    }

    #[test]
    fn backhaul_wired_port_and_uplink_exclude_zte_mld_and_phy80211() {
        let sb = TempSandbox::new("mld_port_excl");
        sb.write("sys/class/net/br-lan/brif/lan1/port_no", "0x1\n");
        sb.write("sys/class/net/lan1/ifindex", "2\n");
        sb.write("sys/class/net/lan1/carrier", "1\n");

        sb.write("sys/class/net/br-lan/brif/zte-mld0/port_no", "0x2\n");
        sb.write("sys/class/net/zte-mld0/ifindex", "15\n");
        sb.mkdir("sys/class/net/zte-mld0/phy80211");

        sb.write("sys/class/net/br-lan/brif/wlx0/port_no", "0x3\n");
        sb.write("sys/class/net/wlx0/ifindex", "16\n");
        sb.mkdir("sys/class/net/wlx0/phy80211");

        let mut ops = SysBackhaulOps::new(&sb.dir, "br-lan", false);
        let wired = ops.list_wired_ports();
        assert_eq!(wired.len(), 1);
        assert_eq!(wired[0].name, "lan1");
    }
}
