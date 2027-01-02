// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust RFC 5389 STUN NAT1 hole-punching, keepalive & `fw4`/DNS/webhook sync.
//!
//! Security & portability invariants:
//! - Zero external crates.io dependencies (`std` + `ferro-common` + `zte-sys` only).
//! - Portable across macOS host tests AND Linux `aarch64-unknown-linux-musl`
//!   (explicit per-OS `SO_REUSEADDR` / `SO_REUSEPORT` / `AF_INET6` / `sockaddr_in*` ABI).
//! - Zero shell-interpreter spawns: invokes `/sbin/fw4` and `/usr/bin/curl --config -` directly.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::os::raw::{c_int, c_void};
use std::os::unix::io::FromRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ferro_common::atomic_io::write_atomic;
use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::tx::{is_live_openwrt_root, realtime_sec, resolve_sysroot_path};
use ferro_common::uci::UciPackage;
use ferro_sys::libc_ffi::{
    bind, close, connect, fcntl, getsockopt, monotonic_ns, poll, pollfd, setsockopt, socket,
    socklen_t, F_GETFL, F_SETFL, O_NONBLOCK, POLLERR, POLLHUP, POLLOUT, SOCK_DGRAM, SOCK_STREAM,
};

use crate::config::{validate_uci_id, GateConfig, StunConfig, StunProto};
use crate::dns_providers::{self, CurlTransport, HttpRequest, HttpTransport};

pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_SUCCESS: u16 = 0x0101;
pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const ATTR_MAPPED_ADDRESS: u16 = 0x0001;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

/// Volatile tmpfs runtime state path for STUN mappings (avoids flash wear and UCI clobber races).
pub const STUN_RUNTIME_STATE_PATH: &str = "/run/ferro/gate-stun-state.json";
/// Cross-process advisory lock protecting `/etc/config/ferro_gate` UCI read-modify-write sequences.
pub const GATE_UCI_LOCK_PATH: &str = "/run/ferro/.ferro-gate-uci.lock";

const STUN_STATE_LOCK_PATH: &str = "/run/ferro/.gate-stun-state.lock";
const FW4_UCI_LOCK_PATH: &str = "/run/ferro/.ferro-gate-fw4.lock";
const FW4_BIN: &str = "/sbin/fw4";
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_STUN_TCP_BODY: usize = 4096;

static TX_FALLBACK_SEQ: AtomicU64 = AtomicU64::new(1);

// Portable OS socket constants (macOS Darwin vs Linux musl/glibc)
const OS_AF_INET: c_int = 2;
#[cfg(target_os = "macos")]
const OS_AF_INET6: c_int = 30;
#[cfg(not(target_os = "macos"))]
const OS_AF_INET6: c_int = 10;

#[cfg(target_os = "macos")]
const OS_SOL_SOCKET: c_int = 0xffff;
#[cfg(not(target_os = "macos"))]
const OS_SOL_SOCKET: c_int = 1;

#[cfg(target_os = "macos")]
const OS_SO_REUSEADDR: c_int = 0x0004;
#[cfg(not(target_os = "macos"))]
const OS_SO_REUSEADDR: c_int = 2;

#[cfg(target_os = "macos")]
const OS_SO_REUSEPORT: c_int = 0x0200;
#[cfg(not(target_os = "macos"))]
const OS_SO_REUSEPORT: c_int = 15;

#[cfg(target_os = "macos")]
const OS_SO_ERROR: c_int = 0x1007;
#[cfg(not(target_os = "macos"))]
const OS_SO_ERROR: c_int = 4;

#[cfg(target_os = "macos")]
const OS_EINPROGRESS: c_int = 36;
#[cfg(not(target_os = "macos"))]
const OS_EINPROGRESS: c_int = 115;

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct OsSockAddrIn {
    sin_len: u8,
    sin_family: u8,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(not(target_os = "macos"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct OsSockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct OsSockAddrIn6 {
    sin6_len: u8,
    sin6_family: u8,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[cfg(not(target_os = "macos"))]
#[repr(C)]
#[derive(Clone, Copy)]
struct OsSockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

fn make_sockaddr_in(ip: Ipv4Addr, port: u16) -> OsSockAddrIn {
    let addr = u32::from_ne_bytes(ip.octets());
    #[cfg(target_os = "macos")]
    {
        OsSockAddrIn {
            sin_len: std::mem::size_of::<OsSockAddrIn>() as u8,
            sin_family: OS_AF_INET as u8,
            sin_port: port.to_be(),
            sin_addr: addr,
            sin_zero: [0; 8],
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        OsSockAddrIn {
            sin_family: OS_AF_INET as u16,
            sin_port: port.to_be(),
            sin_addr: addr,
            sin_zero: [0; 8],
        }
    }
}

fn make_sockaddr_in6(ip: Ipv6Addr, port: u16, scope_id: u32) -> OsSockAddrIn6 {
    #[cfg(target_os = "macos")]
    {
        OsSockAddrIn6 {
            sin6_len: std::mem::size_of::<OsSockAddrIn6>() as u8,
            sin6_family: OS_AF_INET6 as u8,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: ip.octets(),
            sin6_scope_id: scope_id,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        OsSockAddrIn6 {
            sin6_family: OS_AF_INET6 as u16,
            sin6_port: port.to_be(),
            sin6_flowinfo: 0,
            sin6_addr: ip.octets(),
            sin6_scope_id: scope_id,
        }
    }
}

struct RawFdGuard(c_int);
impl RawFdGuard {
    fn into_raw(mut self) -> c_int {
        let fd = self.0;
        self.0 = -1;
        fd
    }
}
impl Drop for RawFdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe {
                close(self.0);
            }
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StunProbeResult {
    pub ok: bool,
    pub id: String,
    pub mapped_ip: String,
    pub mapped_port: u16,
    pub nat_hint: String,
    pub error: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StunRuntimeEntry {
    pub id: String,
    pub mapped_ip: String,
    pub mapped_port: u16,
    pub published_ip: String,
    pub published_port: u16,
    pub last_probe_at: u64,
    pub last_error: String,
}

/// Read volatile STUN runtime state from `<sysroot>/run/ferro/gate-stun-state.json`.
/// Returns an empty map if the tmpfs state file does not yet exist or is unreadable.
pub fn read_stun_runtime_state(sysroot: Option<&Path>) -> BTreeMap<String, StunRuntimeEntry> {
    let path = resolve_sysroot_path(sysroot, STUN_RUNTIME_STATE_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let Ok(val) = JsonValue::parse(&raw) else {
        return BTreeMap::new();
    };
    let Some(pairs) = val.as_obj() else {
        return BTreeMap::new();
    };

    let mut out = BTreeMap::new();
    for (key, item) in pairs {
        let id = item.get_str("id").unwrap_or(key).to_string();
        if id.is_empty() {
            continue;
        }
        let mapped_ip = item.get_str("mapped_ip").unwrap_or("").to_string();
        let mapped_port = item
            .get_u64("mapped_port")
            .and_then(|p| u16::try_from(p).ok())
            .unwrap_or(0);
        let last_probe_at = item.get_u64("last_probe_at").unwrap_or(0);
        let last_error = item.get_str("last_error").unwrap_or("").to_string();
        let (published_ip, published_port) = match (
            item.get_str("published_ip"),
            item.get_u64("published_port").and_then(|p| u16::try_from(p).ok()),
        ) {
            (Some(pip), Some(pport)) => (pip.to_string(), pport),
            (Some(pip), None) => (pip.to_string(), 0),
            (None, _) if last_error.is_empty() => (mapped_ip.clone(), mapped_port),
            (None, _) => (String::new(), 0),
        };
        out.insert(
            id.clone(),
            StunRuntimeEntry {
                id,
                mapped_ip,
                mapped_port,
                published_ip,
                published_port,
                last_probe_at,
                last_error,
            },
        );
    }
    out
}

/// Atomically persist volatile STUN runtime state to `<sysroot>/run/ferro/gate-stun-state.json`
/// (tmpfs ONLY — zero flash writes).
pub fn write_stun_runtime_state(
    state: &BTreeMap<String, StunRuntimeEntry>,
    sysroot: Option<&Path>,
) -> Result<(), String> {
    let path = resolve_sysroot_path(sysroot, STUN_RUNTIME_STATE_PATH);
    let pairs: Vec<(String, JsonValue)> = state
        .iter()
        .map(|(k, e)| {
            (
                k.clone(),
                JsonValue::Object(vec![
                    ("id".to_string(), JsonValue::Str(e.id.clone())),
                    ("mapped_ip".to_string(), JsonValue::Str(e.mapped_ip.clone())),
                    (
                        "mapped_port".to_string(),
                        JsonValue::Uint(e.mapped_port as u64),
                    ),
                    (
                        "published_ip".to_string(),
                        JsonValue::Str(e.published_ip.clone()),
                    ),
                    (
                        "published_port".to_string(),
                        JsonValue::Uint(e.published_port as u64),
                    ),
                    ("last_probe_at".to_string(), JsonValue::Uint(e.last_probe_at)),
                    ("last_error".to_string(), JsonValue::Str(e.last_error.clone())),
                ]),
            )
        })
        .collect();
    let json = JsonValue::Object(pairs).to_json_string();
    write_atomic(&path, json.as_bytes(), 0o644)
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
}

fn update_stun_runtime_entry(
    entry: StunRuntimeEntry,
    sysroot: Option<&Path>,
) -> Result<(), String> {
    let lock_path = resolve_sysroot_path(sysroot, STUN_STATE_LOCK_PATH);
    let _lock = FileLock::lock(&lock_path)
        .map_err(|e| format!("failed acquiring stun runtime lock {}: {e}", lock_path.display()))?;
    let mut map = read_stun_runtime_state(sysroot);
    map.insert(entry.id.clone(), entry);
    write_stun_runtime_state(&map, sysroot)
}

// ============================================================================
// Pure-Rust RFC 5389 STUN Binding Request / Response Codec
// ============================================================================

/// Generate a random 12-byte RFC 5389 STUN transaction ID.
pub fn random_tx_id() -> [u8; 12] {
    let mut tx = [0u8; 12];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut tx).is_ok() {
            return tx;
        }
    }
    let ns = monotonic_ns();
    let seq = TX_FALLBACK_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    tx[0..8].copy_from_slice(&(ns ^ seq.rotate_left(17)).to_be_bytes());
    tx[8..12].copy_from_slice(&(pid ^ (seq as u32)).to_be_bytes());
    tx
}

/// Build a 20-byte RFC 5389 STUN Binding Request (`0x0001`, len `0`, cookie `0x2112A442`, `tx_id`).
pub fn build_binding_request(tx_id: [u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(&tx_id);
    pkt
}

/// Parse an RFC 5389 STUN Binding Success Response (`0x0101`), preferring `XOR-MAPPED-ADDRESS`
/// (`0x0020`, IPv4 & IPv6) and falling back to `MAPPED-ADDRESS` (`0x0001`).
pub fn parse_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Result<SocketAddr, String> {
    if pkt.len() < 20 {
        return Err(format!("STUN packet too short ({} bytes)", pkt.len()));
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    if msg_type != STUN_BINDING_SUCCESS {
        return Err(format!(
            "unexpected STUN message type 0x{msg_type:04x} (expected 0x0101)"
        ));
    }
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if (msg_len % 4) != 0 || 20 + msg_len > pkt.len() {
        return Err(format!(
            "invalid STUN message length {msg_len} for packet size {}",
            pkt.len()
        ));
    }
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if cookie != STUN_MAGIC_COOKIE {
        return Err(format!("invalid STUN magic cookie 0x{cookie:08x}"));
    }
    if &pkt[8..20] != expected_tx_id {
        return Err("STUN transaction ID mismatch".to_string());
    }

    let end = 20 + msg_len;
    let mut pos = 20usize;
    let mut xor_mapped: Option<SocketAddr> = None;
    let mut mapped: Option<SocketAddr> = None;

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            return Err("STUN attribute exceeds message boundary".to_string());
        }
        let val = &pkt[pos..pos + attr_len];
        let padded = (attr_len + 3) & !3;
        pos = pos.saturating_add(padded);

        match attr_type {
            ATTR_XOR_MAPPED_ADDRESS => {
                if let Some(addr) = decode_addr_attr(val, true, expected_tx_id) {
                    xor_mapped = Some(addr);
                }
            }
            ATTR_MAPPED_ADDRESS => {
                if let Some(addr) = decode_addr_attr(val, false, expected_tx_id) {
                    mapped = Some(addr);
                }
            }
            _ => {}
        }
    }

    xor_mapped
        .or(mapped)
        .ok_or_else(|| "STUN response missing XOR-MAPPED-ADDRESS and MAPPED-ADDRESS".to_string())
}

fn decode_addr_attr(val: &[u8], xor: bool, tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if val.len() < 8 {
        return None;
    }
    let family = val[1];
    let raw_port = u16::from_be_bytes([val[2], val[3]]);
    let port = if xor {
        raw_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
    } else {
        raw_port
    };

    match family {
        0x01 => {
            // IPv4
            let raw_ip = u32::from_be_bytes([val[4], val[5], val[6], val[7]]);
            let ip = if xor {
                raw_ip ^ STUN_MAGIC_COOKIE
            } else {
                raw_ip
            };
            Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port))
        }
        0x02 => {
            // IPv6
            if val.len() < 20 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&val[4..20]);
            if xor {
                let mut mask = [0u8; 16];
                mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                mask[4..16].copy_from_slice(tx_id);
                for i in 0..16 {
                    octets[i] ^= mask[i];
                }
            }
            Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

// ============================================================================
// Portable SO_REUSEADDR + SO_REUSEPORT STUN Socket Probe (UDP & TCP)
// ============================================================================

fn create_reusable_bound_fd(ipv6: bool, sock_type: c_int, local_port: u16) -> Result<RawFdGuard, String> {
    let domain = if ipv6 { OS_AF_INET6 } else { OS_AF_INET };
    let fd = unsafe { socket(domain, sock_type, 0) };
    if fd < 0 {
        return Err(format!("socket() failed: {}", io::Error::last_os_error()));
    }
    let guard = RawFdGuard(fd);

    let one: c_int = 1;
    let rc_ra = unsafe {
        setsockopt(
            guard.0,
            OS_SOL_SOCKET,
            OS_SO_REUSEADDR,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        )
    };
    if rc_ra < 0 {
        return Err(format!(
            "setsockopt(SO_REUSEADDR) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let rc_rp = unsafe {
        setsockopt(
            guard.0,
            OS_SOL_SOCKET,
            OS_SO_REUSEPORT,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as socklen_t,
        )
    };
    if rc_rp < 0 {
        return Err(format!(
            "setsockopt(SO_REUSEPORT) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let bind_rc = if ipv6 {
        let sa = make_sockaddr_in6(Ipv6Addr::UNSPECIFIED, local_port, 0);
        unsafe {
            bind(
                guard.0,
                &sa as *const OsSockAddrIn6 as *const c_void,
                std::mem::size_of::<OsSockAddrIn6>() as socklen_t,
            )
        }
    } else {
        let sa = make_sockaddr_in(Ipv4Addr::UNSPECIFIED, local_port);
        unsafe {
            bind(
                guard.0,
                &sa as *const OsSockAddrIn as *const c_void,
                std::mem::size_of::<OsSockAddrIn>() as socklen_t,
            )
        }
    };
    if bind_rc < 0 {
        return Err(format!(
            "bind(local_port={local_port}) failed: {}",
            io::Error::last_os_error()
        ));
    }

    Ok(guard)
}

fn connect_fd_with_timeout(fd: c_int, target: SocketAddr, timeout: Duration) -> Result<(), String> {
    let orig_flags = unsafe { fcntl(fd, F_GETFL, 0) };
    if orig_flags < 0 {
        return Err(format!("fcntl(F_GETFL) failed: {}", io::Error::last_os_error()));
    }
    if unsafe { fcntl(fd, F_SETFL, orig_flags | O_NONBLOCK) } < 0 {
        return Err(format!("fcntl(F_SETFL) failed: {}", io::Error::last_os_error()));
    }

    let rc = match target {
        SocketAddr::V4(v4) => {
            let sa = make_sockaddr_in(*v4.ip(), v4.port());
            unsafe {
                connect(
                    fd,
                    &sa as *const OsSockAddrIn as *const c_void,
                    std::mem::size_of::<OsSockAddrIn>() as socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sa = make_sockaddr_in6(*v6.ip(), v6.port(), v6.scope_id());
            unsafe {
                connect(
                    fd,
                    &sa as *const OsSockAddrIn6 as *const c_void,
                    std::mem::size_of::<OsSockAddrIn6>() as socklen_t,
                )
            }
        }
    };

    let mut connect_res = Ok(());
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(OS_EINPROGRESS) {
            connect_res = Err(format!("TCP connect({target}) failed: {err}"));
        } else {
            let mut pfd = pollfd {
                fd,
                events: POLLOUT,
                revents: 0,
            };
            let timeout_ms = timeout.as_millis().clamp(1, i32::MAX as u128) as c_int;
            let prc = unsafe { poll(&mut pfd, 1, timeout_ms) };
            if prc == 0 {
                connect_res = Err(format!("TCP connect({target}) timed out"));
            } else if prc < 0 {
                connect_res = Err(format!("poll() failed: {}", io::Error::last_os_error()));
            } else if (pfd.revents & (POLLERR | POLLHUP)) != 0 || (pfd.revents & POLLOUT) != 0 {
                let mut so_err: c_int = 0;
                let mut len = std::mem::size_of::<c_int>() as socklen_t;
                let grc = unsafe {
                    getsockopt(
                        fd,
                        OS_SOL_SOCKET,
                        OS_SO_ERROR,
                        &mut so_err as *mut c_int as *mut c_void,
                        &mut len,
                    )
                };
                if grc < 0 {
                    connect_res = Err(format!(
                        "getsockopt(SO_ERROR) failed: {}",
                        io::Error::last_os_error()
                    ));
                } else if so_err != 0 {
                    connect_res = Err(format!(
                        "TCP connect({target}) failed: {}",
                        io::Error::from_raw_os_error(so_err)
                    ));
                }
            }
        }
    }

    let _ = unsafe { fcntl(fd, F_SETFL, orig_flags) };
    connect_res
}

fn resolve_stun_target(stun_server: &str) -> Result<SocketAddr, String> {
    let mut addrs: Vec<SocketAddr> = stun_server
        .to_socket_addrs()
        .map_err(|e| format!("failed resolving STUN server '{stun_server}': {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("STUN server '{stun_server}' resolved to no addresses"));
    }
    // Prefer IPv4 first for NAT1 hole-punching, falling back to IPv6
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
    Ok(addrs[0])
}

/// Perform an RFC 5389 STUN Binding probe from `local_port` (bound with `SO_REUSEADDR`
/// + `SO_REUSEPORT` so it cleanly shares the NAT1 port with the listening service).
pub fn stun_probe_socket(
    local_port: u16,
    proto: StunProto,
    stun_server: &str,
    timeout: Duration,
) -> Result<SocketAddr, String> {
    let target = resolve_stun_target(stun_server)?;
    let tx_id = random_tx_id();
    let req_pkt = build_binding_request(tx_id);

    match proto {
        StunProto::Udp => {
            let guard = create_reusable_bound_fd(target.is_ipv6(), SOCK_DGRAM, local_port)?;
            let sock = unsafe { UdpSocket::from_raw_fd(guard.into_raw()) };
            // Connecting the UDP socket binds the 4-tuple so the kernel routes STUN replies
            // exclusively to this socket even when another SO_REUSEPORT listener shares local_port.
            sock.connect(target)
                .map_err(|e| format!("STUN UDP connect({target}) failed: {e}"))?;
            let deadline = Instant::now() + timeout;
            let mut last_err = "STUN UDP probe timed out".to_string();

            // Up to 2 transmissions within timeout for UDP packet-loss resilience
            for attempt in 0..2 {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    break;
                }
                let slice_timeout = if attempt == 0 {
                    (remain / 2).max(Duration::from_millis(250)).min(remain)
                } else {
                    remain
                };
                let _ = sock.set_write_timeout(Some(slice_timeout));
                let _ = sock.set_read_timeout(Some(slice_timeout));

                sock.send(&req_pkt)
                    .map_err(|e| format!("STUN UDP send({target}) failed: {e}"))?;

                let mut buf = [0u8; 1024];
                loop {
                    match sock.recv(&mut buf) {
                        Ok(n) => match parse_binding_response(&buf[..n], &tx_id) {
                            Ok(mapped) => return Ok(mapped),
                            Err(e) => {
                                // Ignore unrelated packets until timeout
                                last_err = e;
                                if Instant::now() >= deadline {
                                    break;
                                }
                            }
                        },
                        Err(e) => {
                            last_err = format!("STUN UDP recv failed: {e}");
                            break;
                        }
                    }
                }
            }
            Err(last_err)
        }
        StunProto::Tcp => {
            let guard = create_reusable_bound_fd(target.is_ipv6(), SOCK_STREAM, local_port)?;
            let deadline = Instant::now() + timeout;
            connect_fd_with_timeout(guard.0, target, timeout)?;
            let mut stream = unsafe { TcpStream::from_raw_fd(guard.into_raw()) };

            let remain = deadline
                .saturating_duration_since(Instant::now())
                .max(Duration::from_millis(100));
            let _ = stream.set_write_timeout(Some(remain));
            let _ = stream.set_read_timeout(Some(remain));

            stream
                .write_all(&req_pkt)
                .map_err(|e| format!("STUN TCP write failed: {e}"))?;

            let mut hdr = [0u8; 20];
            stream
                .read_exact(&mut hdr)
                .map_err(|e| format!("STUN TCP read header failed: {e}"))?;
            let msg_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
            if (msg_len % 4) != 0 || msg_len > MAX_STUN_TCP_BODY {
                return Err(format!("invalid STUN TCP body length {msg_len}"));
            }
            let mut full = Vec::with_capacity(20 + msg_len);
            full.extend_from_slice(&hdr);
            if msg_len > 0 {
                let mut body = vec![0u8; msg_len];
                stream
                    .read_exact(&mut body)
                    .map_err(|e| format!("STUN TCP read body failed: {e}"))?;
                full.extend_from_slice(&body);
            }
            parse_binding_response(&full, &tx_id)
        }
    }
}

// ============================================================================
// Firewall (`fw4` UCI Redirect) & External (DNS / Webhook) Sync
// ============================================================================

fn is_loopback_target(addr: &str) -> bool {
    let t = addr.trim();
    if t.eq_ignore_ascii_case("localhost") {
        return true;
    }
    t.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

fn reload_fw4_if_live(sysroot: Option<&Path>) -> Result<(), String> {
    if is_live_openwrt_root(sysroot) && Path::new(FW4_BIN).exists() {
        let st = Command::new(FW4_BIN)
            .arg("reload")
            .env_remove("LD_PRELOAD")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| format!("failed running {FW4_BIN} reload: {e}"))?;
        if !st.status.success() {
            let err = String::from_utf8_lossy(&st.stderr).trim().to_string();
            return Err(format!("fw4 reload failed: {err}"));
        }
    }
    Ok(())
}

/// Remove `config redirect 'ferro_stun_<id>'` from `<sysroot>/etc/config/firewall`
/// (reloading `/sbin/fw4 reload` on live OpenWrt if removed). Returns `Ok(true)` iff removed.
pub fn remove_fw4_stun_redirect(id: &str, sysroot: Option<&Path>) -> Result<bool, String> {
    validate_uci_id(id, "stun.id")?;
    let lock_path = resolve_sysroot_path(sysroot, FW4_UCI_LOCK_PATH);
    let _lock = FileLock::lock(&lock_path)
        .map_err(|e| format!("failed acquiring fw4 lock {}: {e}", lock_path.display()))?;

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let sec_name = format!("ferro_stun_{id}");
    let mut pkg = UciPackage::load_or_empty(root, "firewall")
        .map_err(|e| format!("failed loading firewall UCI: {e}"))?;
    let removed = pkg.delete_section(&sec_name);
    if !removed {
        return Ok(false);
    }
    let changed = pkg
        .save_if_dirty()
        .map_err(|e| format!("failed saving firewall UCI: {e}"))?;
    if changed {
        reload_fw4_if_live(sysroot)?;
    }
    Ok(changed)
}

/// Atomically manage `config redirect 'ferro_stun_<id>'` in `<sysroot>/etc/config/firewall`
/// routing WAN `src_dport = listen_port` -> `dest_ip = target_addr`, `dest_port = target_port`,
/// and reload `/sbin/fw4` on live OpenWrt systems (skipped under tempdir test sysroot).
///
/// For loopback targets (`127.0.0.1`, `::1`, `localhost`), both `dest` and `dest_ip` are omitted
/// so OpenWrt `fw4` emits a valid local `redirect to :<target_port>` instead of Martian-dropped DNAT.
pub fn sync_fw4_stun_redirect(
    rule: &StunConfig,
    _mapped_ip: &str,
    _mapped_port: u16,
    sysroot: Option<&Path>,
) -> Result<(), String> {
    if !rule.sync_fw4 {
        return Ok(());
    }
    validate_uci_id(&rule.id, "stun.id")?;
    if rule.listen_port == 0 || rule.target_port == 0 {
        return Err(format!("stun '{}' invalid listen/target port", rule.id));
    }

    let lock_path = resolve_sysroot_path(sysroot, FW4_UCI_LOCK_PATH);
    let _lock = FileLock::lock(&lock_path)
        .map_err(|e| format!("failed acquiring fw4 lock {}: {e}", lock_path.display()))?;

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let sec_name = format!("ferro_stun_{}", rule.id);
    let label = if rule.name.trim().is_empty() {
        format!("FerroGate STUN {}", rule.id)
    } else {
        format!("FerroGate STUN {}", rule.name.trim())
    };
    let is_loopback = is_loopback_target(&rule.target_addr);

    let mut pkg = UciPackage::load_or_empty(root, "firewall")
        .map_err(|e| format!("failed loading firewall UCI: {e}"))?;
    pkg.ensure_named_section("redirect", &sec_name);
    pkg.set(&sec_name, "name", &label);
    pkg.set(&sec_name, "target", "DNAT");
    pkg.set(&sec_name, "src", "wan");
    if is_loopback {
        pkg.delete_option(&sec_name, "dest");
        pkg.delete_option(&sec_name, "dest_ip");
    } else {
        pkg.set(&sec_name, "dest", "lan");
        pkg.set(&sec_name, "dest_ip", rule.target_addr.trim());
    }
    pkg.set(&sec_name, "proto", rule.protocol.as_str());
    pkg.set(&sec_name, "src_dport", &rule.listen_port.to_string());
    pkg.set(&sec_name, "dest_port", &rule.target_port.to_string());
    pkg.set(&sec_name, "enabled", if rule.enabled { "1" } else { "0" });

    let changed = pkg
        .save_if_dirty()
        .map_err(|e| format!("failed saving firewall UCI: {e}"))?;

    if changed {
        reload_fw4_if_live(sysroot)?;
    }
    Ok(())
}

/// Expand `{ip}`, `{port}`, and `{addr}` (`{ip}:{port}` for IPv4, `[{ip}]:{port}` for IPv6)
/// placeholders in a STUN webhook URL template, strictly validating IP/port and rejecting control chars.
pub fn expand_webhook_url(
    template: &str,
    mapped_ip: &str,
    mapped_port: u16,
) -> Result<String, String> {
    let tmpl = template.trim();
    if !(tmpl.starts_with("https://") || tmpl.starts_with("http://")) {
        return Err("STUN webhook URL must start with http:// or https://".to_string());
    }
    if tmpl
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f)
    {
        return Err("STUN webhook URL must not contain whitespace or control characters".to_string());
    }
    let ip: IpAddr = mapped_ip
        .trim()
        .parse()
        .map_err(|_| format!("invalid mapped_ip '{mapped_ip}' for webhook substitution"))?;
    if mapped_port == 0 {
        return Err("mapped_port must be 1..=65535 for webhook substitution".to_string());
    }

    let ip_str = ip.to_string();
    let port_str = mapped_port.to_string();
    let addr_str = SocketAddr::new(ip, mapped_port).to_string();
    let expanded = tmpl
        .replace("{addr}", &addr_str)
        .replace("{ip}", &ip_str)
        .replace("{port}", &port_str);

    if expanded.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("expanded STUN webhook URL contains invalid characters".to_string());
    }
    Ok(expanded)
}

/// Publish STUN mapping to optional DNS (SRV/TXT via `dns_providers`) and/or Webhook POST
/// (via `/usr/bin/curl --globoff --config -` over stdin).
pub fn sync_stun_external(
    rule: &StunConfig,
    mapped_ip: &str,
    mapped_port: u16,
    sysroot: Option<&Path>,
) -> Result<(), String> {
    let transport = CurlTransport::new(15);
    sync_stun_external_with(rule, mapped_ip, mapped_port, sysroot, &transport)
}

pub fn sync_stun_external_with(
    rule: &StunConfig,
    mapped_ip: &str,
    mapped_port: u16,
    sysroot: Option<&Path>,
    transport: &dyn HttpTransport,
) -> Result<(), String> {
    // 1. Optional DNS publish (TXT or SRV)
    let dns_domain = rule.sync_dns_domain.trim();
    if !dns_domain.is_empty() {
        let creds = dns_providers::resolve_credentials(
            &rule.sync_dns_provider,
            &rule.sync_ddns_section,
            "",
            "",
            "",
            sysroot,
        )?;
        if rule.sync_dns_record_type.trim().eq_ignore_ascii_case("SRV") {
            dns_providers::upsert_srv_record_with(&creds, dns_domain, mapped_ip, mapped_port, transport)?;
        } else {
            let val = format!("{mapped_ip}:{mapped_port}");
            dns_providers::upsert_txt_record_with(&creds, dns_domain, &val, transport)?;
        }
    }

    // 2. Optional Webhook POST (URL with {ip}/{port}/{addr} expansion & JSON body via curl stdin config)
    let webhook = rule.sync_webhook_url.trim();
    if !webhook.is_empty() {
        let url = expand_webhook_url(webhook, mapped_ip, mapped_port)?;
        let body = JsonValue::Object(vec![
            ("id".to_string(), JsonValue::Str(rule.id.clone())),
            ("name".to_string(), JsonValue::Str(rule.name.clone())),
            (
                "protocol".to_string(),
                JsonValue::Str(rule.protocol.as_str().to_string()),
            ),
            (
                "mapped_ip".to_string(),
                JsonValue::Str(mapped_ip.to_string()),
            ),
            (
                "mapped_port".to_string(),
                JsonValue::Uint(mapped_port as u64),
            ),
        ])
        .to_json_string();

        let req = HttpRequest {
            method: "POST".to_string(),
            url,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: Some(body),
        };
        let resp = transport.send(&req)?;
        if !(200..300).contains(&resp.status) {
            return Err(format!("STUN webhook returned HTTP {}", resp.status));
        }
    }

    Ok(())
}

// ============================================================================
// High-Level Probe, Daemon Keepalive Sync & CLI Dispatcher
// ============================================================================

fn nat_hint_for(local_port: u16, mapped_port: u16) -> String {
    if local_port > 0 && mapped_port == local_port {
        "nat1_port_preserved".to_string()
    } else {
        "nat1_port_mapped".to_string()
    }
}

fn probe_rule_runtime_with(
    rule: &StunConfig,
    force_sync: bool,
    sysroot: Option<&Path>,
    timeout: Duration,
    transport: &dyn HttpTransport,
) -> StunProbeResult {
    let now = realtime_sec();
    let prev_map = read_stun_runtime_state(sysroot);
    let prev_entry = prev_map.get(&rule.id);
    let (prev_ip, prev_port, prev_pub_ip, prev_pub_port) = match prev_entry {
        Some(e) => (
            e.mapped_ip.as_str(),
            e.mapped_port,
            e.published_ip.as_str(),
            e.published_port,
        ),
        None => (
            rule.mapped_ip.as_str(),
            rule.mapped_port,
            rule.mapped_ip.as_str(),
            rule.mapped_port,
        ),
    };

    match stun_probe_socket(rule.listen_port, rule.protocol, &rule.stun_server, timeout) {
        Ok(mapped) => {
            let mapped_ip = mapped.ip().to_string();
            let mapped_port = mapped.port();
            let hint = nat_hint_for(rule.listen_port, mapped_port);
            let changed = prev_pub_ip != mapped_ip || prev_pub_port != mapped_port;

            let mut sync_err = String::new();
            if force_sync || changed {
                if rule.sync_fw4 {
                    if let Err(e) = sync_fw4_stun_redirect(rule, &mapped_ip, mapped_port, sysroot) {
                        sync_err = e;
                    }
                }
                if sync_err.is_empty() {
                    if let Err(e) =
                        sync_stun_external_with(rule, &mapped_ip, mapped_port, sysroot, transport)
                    {
                        sync_err = e;
                    }
                }
            }

            // Track last successfully published mapping SEPARATELY from last observed mapping
            // so failed updates retry cleanly on subsequent probes!
            let (published_ip, published_port) = if sync_err.is_empty() {
                (mapped_ip.clone(), mapped_port)
            } else {
                (prev_pub_ip.to_string(), prev_pub_port)
            };

            // Persist volatile mapping strictly in tmpfs `/run/ferro/gate-stun-state.json`
            // (zero flash writes, zero cross-process `/etc/config/ferro_gate` UCI clobber).
            let _ = update_stun_runtime_entry(
                StunRuntimeEntry {
                    id: rule.id.clone(),
                    mapped_ip: mapped_ip.clone(),
                    mapped_port,
                    published_ip,
                    published_port,
                    last_probe_at: now,
                    last_error: sync_err.clone(),
                },
                sysroot,
            );

            StunProbeResult {
                ok: sync_err.is_empty(),
                id: rule.id.clone(),
                mapped_ip,
                mapped_port,
                nat_hint: hint,
                error: sync_err,
            }
        }
        Err(err) => {
            let _ = update_stun_runtime_entry(
                StunRuntimeEntry {
                    id: rule.id.clone(),
                    mapped_ip: prev_ip.to_string(),
                    mapped_port: prev_port,
                    published_ip: prev_pub_ip.to_string(),
                    published_port: prev_pub_port,
                    last_probe_at: now,
                    last_error: err.clone(),
                },
                sysroot,
            );
            StunProbeResult {
                ok: false,
                id: rule.id.clone(),
                mapped_ip: String::new(),
                mapped_port: 0,
                nat_hint: String::new(),
                error: err,
            }
        }
    }
}

/// Periodic NAT1 keepalive probe: updates tmpfs `/run/ferro/gate-stun-state.json` ONLY
/// (never touches `/etc/config/ferro_gate` flash) and triggers `fw4` / DNS / webhook sync
/// ONLY when `(mapped_ip, mapped_port)` actually changes.
pub fn probe_keepalive(id: &str, sysroot: Option<&Path>) -> Result<StunProbeResult, String> {
    let transport = CurlTransport::new(15);
    probe_keepalive_with(id, sysroot, DEFAULT_PROBE_TIMEOUT, &transport)
}

fn probe_keepalive_with(
    id: &str,
    sysroot: Option<&Path>,
    timeout: Duration,
    transport: &dyn HttpTransport,
) -> Result<StunProbeResult, String> {
    let cfg = GateConfig::load(sysroot)?;
    let rule = cfg
        .stuns
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("stun rule '{}' not found in configuration", id))?;
    Ok(probe_rule_runtime_with(
        rule,
        false,
        sysroot,
        timeout,
        transport,
    ))
}

/// Probe a single configured STUN rule once (manual UI/CLI action), syncing `fw4`, DNS, and
/// webhook immediately and recording volatile mapping state in tmpfs `/run/ferro/gate-stun-state.json`.
pub fn probe_once(id: &str, sysroot: Option<&Path>) -> Result<StunProbeResult, String> {
    let cfg = GateConfig::load(sysroot)?;
    let rule = cfg
        .stuns
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| format!("stun rule '{}' not found in configuration", id))?;
    let transport = CurlTransport::new(15);
    Ok(probe_rule_runtime_with(
        rule,
        true,
        sysroot,
        DEFAULT_PROBE_TIMEOUT,
        &transport,
    ))
}

/// Probe and sync all enabled STUN rules via `probe_keepalive` (zero flash wear, change-gated sync).
pub fn probe_and_sync_all_enabled(sysroot: Option<&Path>) -> Vec<StunProbeResult> {
    let Ok(cfg) = GateConfig::load(sysroot) else {
        return Vec::new();
    };
    let enabled_ids: Vec<String> = cfg
        .stuns
        .iter()
        .filter(|s| s.enabled)
        .map(|s| s.id.clone())
        .collect();

    let mut out = Vec::with_capacity(enabled_ids.len());
    for id in enabled_ids {
        match probe_keepalive(&id, sysroot) {
            Ok(res) => out.push(res),
            Err(err) => out.push(StunProbeResult {
                ok: false,
                id,
                mapped_ip: String::new(),
                mapped_port: 0,
                nat_hint: String::new(),
                error: err,
            }),
        }
    }
    out
}

/// CLI entrypoint for `ferro-gate stun <probe-once <id> | probe-all>`.
pub fn run_stun_cli(args: &[String], sysroot: Option<&Path>) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("help");
    match cmd {
        "probe-once" => {
            let Some(id) = args.get(1).map(String::as_str).filter(|s| !s.is_empty()) else {
                eprintln!("Usage: ferro-gate stun probe-once <id>");
                return 2;
            };
            match probe_once(id, sysroot) {
                Ok(res) if res.ok => {
                    println!(
                        "stun probe ok: id={} mapped={}:{} hint={}",
                        res.id, res.mapped_ip, res.mapped_port, res.nat_hint
                    );
                    0
                }
                Ok(res) => {
                    eprintln!("stun probe failed for '{}': {}", res.id, res.error);
                    1
                }
                Err(e) => {
                    eprintln!("stun probe error for '{id}': {e}");
                    1
                }
            }
        }
        "probe-all" => {
            let results = probe_and_sync_all_enabled(sysroot);
            let mut failed = 0usize;
            for res in &results {
                if res.ok {
                    println!(
                        "stun probe ok: id={} mapped={}:{} hint={}",
                        res.id, res.mapped_ip, res.mapped_port, res.nat_hint
                    );
                } else {
                    failed += 1;
                    eprintln!("stun probe failed: id={} {}", res.id, res.error);
                }
            }
            if failed == 0 {
                0
            } else {
                1
            }
        }
        _ => {
            eprintln!("Usage: ferro-gate stun <probe-once <id> | probe-all>");
            2
        }
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::net::{TcpListener, UdpSocket};
    use std::path::PathBuf;
    use std::thread;

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_test_sysroot(tag: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-gate-stun-{tag}-{}-{seq}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    fn build_mock_stun_response(
        tx_id: &[u8; 12],
        attr_type: u16,
        addr: SocketAddr,
    ) -> Vec<u8> {
        let xor = attr_type == ATTR_XOR_MAPPED_ADDRESS;
        let mut attr_val = Vec::new();
        attr_val.push(0x00); // reserved
        let port = if xor {
            addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16)
        } else {
            addr.port()
        };
        match addr.ip() {
            IpAddr::V4(v4) => {
                attr_val.push(0x01);
                attr_val.extend_from_slice(&port.to_be_bytes());
                let raw = u32::from(v4);
                let enc = if xor { raw ^ STUN_MAGIC_COOKIE } else { raw };
                attr_val.extend_from_slice(&enc.to_be_bytes());
            }
            IpAddr::V6(v6) => {
                attr_val.push(0x02);
                attr_val.extend_from_slice(&port.to_be_bytes());
                let mut oct = v6.octets();
                if xor {
                    let mut mask = [0u8; 16];
                    mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
                    mask[4..16].copy_from_slice(tx_id);
                    for i in 0..16 {
                        oct[i] ^= mask[i];
                    }
                }
                attr_val.extend_from_slice(&oct);
            }
        }

        let mut attr = Vec::new();
        attr.extend_from_slice(&attr_type.to_be_bytes());
        attr.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
        attr.extend_from_slice(&attr_val);

        let mut pkt = Vec::with_capacity(20 + attr.len());
        pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
        pkt.extend_from_slice(&(attr.len() as u16).to_be_bytes());
        pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
        pkt.extend_from_slice(tx_id);
        pkt.extend_from_slice(&attr);
        pkt
    }

    #[test]
    fn rfc5389_codec_decodes_xor_mapped_v4_v6_and_fallback_mapped() {
        let tx = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
        let req = build_binding_request(tx);
        assert_eq!(&req[0..2], &[0x00, 0x01]);
        assert_eq!(&req[2..4], &[0x00, 0x00]);
        assert_eq!(&req[4..8], &STUN_MAGIC_COOKIE.to_be_bytes());
        assert_eq!(&req[8..20], &tx);

        // 1. XOR-MAPPED-ADDRESS IPv4
        let v4_addr: SocketAddr = "203.0.113.42:54321".parse().unwrap();
        let resp_v4 = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, v4_addr);
        assert_eq!(parse_binding_response(&resp_v4, &tx).unwrap(), v4_addr);

        // 2. XOR-MAPPED-ADDRESS IPv6
        let v6_addr: SocketAddr = "[2001:db8::cafe:1234]:48888".parse().unwrap();
        let resp_v6 = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, v6_addr);
        assert_eq!(parse_binding_response(&resp_v6, &tx).unwrap(), v6_addr);

        // 3. Fallback MAPPED-ADDRESS IPv4
        let mapped_v4: SocketAddr = "198.51.100.7:18443".parse().unwrap();
        let resp_mapped = build_mock_stun_response(&tx, ATTR_MAPPED_ADDRESS, mapped_v4);
        assert_eq!(
            parse_binding_response(&resp_mapped, &tx).unwrap(),
            mapped_v4
        );

        // 4. Reject mismatched tx_id and bad cookie
        let bad_tx = [0xff; 12];
        assert!(parse_binding_response(&resp_v4, &bad_tx).is_err());
        let mut bad_cookie = resp_v4.clone();
        bad_cookie[4] ^= 0xff;
        assert!(parse_binding_response(&bad_cookie, &tx).is_err());
    }

    #[test]
    fn loopback_mock_stun_udp_and_tcp_responders_with_fw4_sync() {
        // 1. UDP loopback STUN responder (returns XOR-MAPPED-ADDRESS IPv4)
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let expected_udp: SocketAddr = "198.51.100.20:39001".parse().unwrap();
        let udp_handle = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_srv.recv_from(&mut buf).unwrap();
            assert_eq!(n, 20);
            let mut tx = [0u8; 12];
            tx.copy_from_slice(&buf[8..20]);
            let resp = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, expected_udp);
            udp_srv.send_to(&resp, peer).unwrap();
        });

        let got_udp = stun_probe_socket(
            0,
            StunProto::Udp,
            &udp_addr.to_string(),
            Duration::from_secs(2),
        )
        .unwrap();
        udp_handle.join().unwrap();
        assert_eq!(got_udp, expected_udp);

        // 2. TCP loopback STUN responder (returns XOR-MAPPED-ADDRESS IPv6!) + probe_once + fw4 UCI sync
        let tcp_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_addr = tcp_srv.local_addr().unwrap();
        let expected_tcp: SocketAddr = "203.0.113.88:28443".parse().unwrap();
        let tcp_handle = thread::spawn(move || {
            let (mut conn, _) = tcp_srv.accept().unwrap();
            let mut req = [0u8; 20];
            conn.read_exact(&mut req).unwrap();
            assert_eq!(&req[0..2], &[0x00, 0x01]);
            let mut tx = [0u8; 12];
            tx.copy_from_slice(&req[8..20]);
            let resp = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, expected_tcp);
            conn.write_all(&resp).unwrap();
        });

        // Pick a free local port first, then release and probe via probe_once
        let probe_sock = TcpListener::bind("0.0.0.0:0").unwrap();
        let free_local_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let root = make_test_sysroot("fw4_sync");
        let mut cfg = GateConfig::default();
        cfg.stuns.push(StunConfig {
            id: "ssh_nat1".to_string(),
            name: "NAT1 HTTPS".to_string(),
            enabled: true,
            protocol: StunProto::Tcp,
            listen_port: free_local_port,
            target_addr: "192.168.10.50".to_string(),
            target_port: 8443,
            stun_server: tcp_addr.to_string(),
            sync_fw4: true,
            ..StunConfig::default()
        });
        cfg.save(Some(&root)).unwrap();

        let res = probe_once("ssh_nat1", Some(&root)).unwrap();
        tcp_handle.join().unwrap();

        assert!(res.ok, "unexpected stun error: {}", res.error);
        assert_eq!(res.mapped_ip, "203.0.113.88");
        assert_eq!(res.mapped_port, 28443);

        // Verify firewall UCI redirect created atomically in tempdir sysroot
        let fw = UciPackage::load(&root, "firewall").unwrap();
        assert_eq!(fw.get("ferro_stun_ssh_nat1", "src"), Some("wan"));
        assert_eq!(fw.get("ferro_stun_ssh_nat1", "dest"), Some("lan"));
        assert_eq!(fw.get("ferro_stun_ssh_nat1", "proto"), Some("tcp"));
        assert_eq!(
            fw.get("ferro_stun_ssh_nat1", "src_dport"),
            Some(free_local_port.to_string().as_str())
        );
        assert_eq!(
            fw.get("ferro_stun_ssh_nat1", "dest_ip"),
            Some("192.168.10.50")
        );
        assert_eq!(fw.get("ferro_stun_ssh_nat1", "dest_port"), Some("8443"));

        // Verify volatile runtime state persisted in tmpfs `/run/ferro/gate-stun-state.json`
        // while `/etc/config/ferro_gate` on flash remained untouched!
        let rt_state = read_stun_runtime_state(Some(&root));
        let entry = rt_state.get("ssh_nat1").expect("runtime state entry");
        assert_eq!(entry.mapped_ip, "203.0.113.88");
        assert_eq!(entry.mapped_port, 28443);
        assert!(entry.last_probe_at > 0);
        assert!(entry.last_error.is_empty());

        let reloaded = GateConfig::load(Some(&root)).unwrap();
        assert_eq!(reloaded.stuns[0].mapped_ip, "");
        assert_eq!(reloaded.stuns[0].mapped_port, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stun_external_webhook_and_dns_srv_sync_offline() {
        let root = make_test_sysroot("ext_sync");
        fs::write(
            root.join("etc/config/ddns"),
            "config service 'cf_nat'\n\toption service_name 'cloudflare.com-v4'\n\toption domain 'example.com'\n\toption username 'Bearer'\n\toption password 'cf_tok'\n",
        )
        .unwrap();

        let rule = StunConfig {
            id: "nat_web".to_string(),
            name: "Web NAT1".to_string(),
            enabled: true,
            protocol: StunProto::Tcp,
            listen_port: 18443,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8443,
            sync_dns_provider: "cloudflare".to_string(),
            sync_ddns_section: "cf_nat".to_string(),
            sync_dns_domain: "_https._tcp.example.com".to_string(),
            sync_dns_record_type: "SRV".to_string(),
            sync_webhook_url: "https://hook.example.com/stun".to_string(),
            ..StunConfig::default()
        };

        struct HookAndDnsMock {
            calls: RefCell<Vec<HttpRequest>>,
        }
        impl HttpTransport for HookAndDnsMock {
            fn send(&self, req: &HttpRequest) -> Result<dns_providers::HttpResponse, String> {
                self.calls.borrow_mut().push(req.clone());
                if req.url.contains("/zones?name=") {
                    return Ok(dns_providers::HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: r#"{"success":true,"result":[{"id":"z9"}]}"#.to_string(),
                    });
                }
                if req.url.contains("/dns_records") {
                    return Ok(dns_providers::HttpResponse {
                        status: 200,
                        headers: vec![],
                        body: r#"{"success":true,"result":[]}"#.to_string(),
                    });
                }
                Ok(dns_providers::HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: r#"{"ok":true}"#.to_string(),
                })
            }
        }

        let mock = HookAndDnsMock {
            calls: RefCell::new(Vec::new()),
        };
        sync_stun_external_with(&rule, "203.0.113.55", 41234, Some(&root), &mock).unwrap();

        let calls = mock.calls.borrow();
        assert_eq!(calls.len(), 4); // CF zone lookup + list SRV + POST SRV + webhook POST
        assert_eq!(calls[3].url, "https://hook.example.com/stun");
        let hook_json = JsonValue::parse(calls[3].body.as_deref().unwrap()).unwrap();
        assert_eq!(hook_json.get_str("id"), Some("nat_web"));
        assert_eq!(hook_json.get_str("protocol"), Some("tcp"));
        assert_eq!(hook_json.get_str("mapped_ip"), Some("203.0.113.55"));
        assert_eq!(hook_json.get_u64("mapped_port"), Some(41234));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn reuseport_allows_stun_probe_sharing_active_udp_port() {
        // Bind a first UDP socket with SO_REUSEADDR + SO_REUSEPORT, then probe from the EXACT same port
        let first_guard = create_reusable_bound_fd(false, SOCK_DGRAM, 0).unwrap();
        let first_sock = unsafe { UdpSocket::from_raw_fd(first_guard.into_raw()) };
        let shared_port = first_sock.local_addr().unwrap().port();

        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let expected: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 99)), shared_port);
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = srv.recv_from(&mut buf).unwrap();
            assert_eq!(n, 20);
            assert_eq!(peer.port(), shared_port);
            let mut tx = [0u8; 12];
            tx.copy_from_slice(&buf[8..20]);
            let resp = build_mock_stun_response(&tx, ATTR_MAPPED_ADDRESS, expected);
            srv.send_to(&resp, peer).unwrap();
        });

        let mapped = stun_probe_socket(
            shared_port,
            StunProto::Udp,
            &srv_addr.to_string(),
            Duration::from_secs(2),
        )
        .unwrap();
        handle.join().unwrap();
        drop(first_sock);
        assert_eq!(mapped, expected);
    }

    #[test]
    fn probe_and_sync_all_enabled_and_cli_paths() {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let expected: SocketAddr = "198.51.100.77:41000".parse().unwrap();
        let handle = thread::spawn(move || {
            let mut buf = [0u8; 64];
            let (n, peer) = udp_srv.recv_from(&mut buf).unwrap();
            assert_eq!(n, 20);
            let mut tx = [0u8; 12];
            tx.copy_from_slice(&buf[8..20]);
            let resp = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, expected);
            udp_srv.send_to(&resp, peer).unwrap();
        });

        let probe_sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        let free_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let root = make_test_sysroot("probe_all");
        let mut cfg = GateConfig::default();
        cfg.stuns.push(StunConfig {
            id: "active_udp".to_string(),
            name: "Active UDP".to_string(),
            enabled: true,
            protocol: StunProto::Udp,
            listen_port: free_port,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8443,
            stun_server: udp_addr.to_string(),
            sync_fw4: true,
            ..StunConfig::default()
        });
        cfg.stuns.push(StunConfig {
            id: "disabled_rule".to_string(),
            enabled: false,
            protocol: StunProto::Udp,
            listen_port: 19999,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8443,
            stun_server: "127.0.0.1:1".to_string(),
            ..StunConfig::default()
        });
        cfg.save(Some(&root)).unwrap();

        let results = probe_and_sync_all_enabled(Some(&root));
        handle.join().unwrap();
        assert_eq!(results.len(), 1);
        assert!(results[0].ok);
        assert_eq!(results[0].id, "active_udp");
        assert_eq!(results[0].mapped_ip, "198.51.100.77");
        assert_eq!(results[0].mapped_port, 41000);

        // Loopback target omits BOTH dest and dest_ip so fw4 emits local redirect (no Martian DNAT!)
        let fw = UciPackage::load(&root, "firewall").unwrap();
        assert_eq!(fw.get("ferro_stun_active_udp", "dest"), None);
        assert_eq!(fw.get("ferro_stun_active_udp", "dest_ip"), None);
        assert_eq!(fw.get("ferro_stun_active_udp", "dest_port"), Some("8443"));

        // CLI usage & unknown rule exit codes
        assert_eq!(run_stun_cli(&[], Some(&root)), 2);
        assert_eq!(run_stun_cli(&["probe-once".to_string()], Some(&root)), 2);
        assert_eq!(
            run_stun_cli(&["probe-once".to_string(), "nope".to_string()], Some(&root)),
            1
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn fw4_redirect_loopback_omits_dest_ip_lan_sets_dest_ip_and_remove_cleans_section() {
        let root = make_test_sysroot("fw4_lifecycle");

        // 1. LAN target sets dest='lan' and dest_ip='192.168.10.50'
        let mut rule = StunConfig {
            id: "web_nat".to_string(),
            name: "Web".to_string(),
            enabled: true,
            protocol: StunProto::Tcp,
            listen_port: 18443,
            target_addr: "192.168.10.50".to_string(),
            target_port: 8443,
            sync_fw4: true,
            ..StunConfig::default()
        };
        sync_fw4_stun_redirect(&rule, "203.0.113.1", 40000, Some(&root)).unwrap();
        let fw1 = UciPackage::load(&root, "firewall").unwrap();
        assert_eq!(fw1.get("ferro_stun_web_nat", "dest"), Some("lan"));
        assert_eq!(
            fw1.get("ferro_stun_web_nat", "dest_ip"),
            Some("192.168.10.50")
        );

        // 2. Switching to loopback 127.0.0.1 deletes both dest & dest_ip (no Martian DNAT)
        rule.target_addr = "127.0.0.1".to_string();
        sync_fw4_stun_redirect(&rule, "203.0.113.1", 40000, Some(&root)).unwrap();
        let fw2 = UciPackage::load(&root, "firewall").unwrap();
        assert_eq!(fw2.get("ferro_stun_web_nat", "dest"), None);
        assert_eq!(fw2.get("ferro_stun_web_nat", "dest_ip"), None);
        assert_eq!(fw2.get("ferro_stun_web_nat", "dest_port"), Some("8443"));

        // 3. Switching to IPv6 loopback ::1 also omits dest & dest_ip
        rule.target_addr = "::1".to_string();
        sync_fw4_stun_redirect(&rule, "203.0.113.1", 40000, Some(&root)).unwrap();
        let fw3 = UciPackage::load(&root, "firewall").unwrap();
        assert_eq!(fw3.get("ferro_stun_web_nat", "dest"), None);
        assert_eq!(fw3.get("ferro_stun_web_nat", "dest_ip"), None);

        // 4. remove_fw4_stun_redirect cleanly removes section & is idempotent
        assert!(remove_fw4_stun_redirect("web_nat", Some(&root)).unwrap());
        let fw4 = UciPackage::load(&root, "firewall").unwrap();
        assert!(fw4.section_by_name("ferro_stun_web_nat").is_none());
        assert!(!remove_fw4_stun_redirect("web_nat", Some(&root)).unwrap());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn probe_keepalive_writes_tmpfs_only_and_skips_external_sync_when_unchanged() {
        let udp_srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp_srv.local_addr().unwrap();
        let first_mapped: SocketAddr = "198.51.100.80:45001".parse().unwrap();
        let changed_mapped: SocketAddr = "198.51.100.80:45002".parse().unwrap();

        let handle = thread::spawn(move || {
            for target_mapped in [first_mapped, first_mapped, changed_mapped] {
                let mut buf = [0u8; 64];
                let (n, peer) = udp_srv.recv_from(&mut buf).unwrap();
                assert_eq!(n, 20);
                let mut tx = [0u8; 12];
                tx.copy_from_slice(&buf[8..20]);
                let resp = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, target_mapped);
                udp_srv.send_to(&resp, peer).unwrap();
            }
        });

        let probe_sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        let free_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let root = make_test_sysroot("keepalive_no_flash");
        let mut cfg = GateConfig::default();
        cfg.stuns.push(StunConfig {
            id: "hb_rule".to_string(),
            name: "Keepalive Rule".to_string(),
            enabled: true,
            protocol: StunProto::Udp,
            listen_port: free_port,
            target_addr: "127.0.0.1".to_string(),
            target_port: 8443,
            stun_server: udp_addr.to_string(),
            sync_fw4: true,
            sync_webhook_url: "https://hook.example.com/update?ip={ip}&port={port}&addr={addr}"
                .to_string(),
            ..StunConfig::default()
        });
        let cfg_path = cfg.save(Some(&root)).unwrap();
        let cfg_before = fs::read(&cfg_path).unwrap();

        struct CountingHook {
            urls: RefCell<Vec<String>>,
        }
        impl HttpTransport for CountingHook {
            fn send(&self, req: &HttpRequest) -> Result<dns_providers::HttpResponse, String> {
                self.urls.borrow_mut().push(req.url.clone());
                Ok(dns_providers::HttpResponse {
                    status: 200,
                    headers: vec![],
                    body: "ok".to_string(),
                })
            }
        }
        let hook = CountingHook {
            urls: RefCell::new(Vec::new()),
        };

        // 1st probe: initial mapping -> triggers webhook + writes tmpfs state
        let r1 =
            probe_keepalive_with("hb_rule", Some(&root), Duration::from_secs(2), &hook).unwrap();
        assert!(r1.ok);
        assert_eq!(r1.mapped_port, 45001);
        assert_eq!(hook.urls.borrow().len(), 1);
        assert_eq!(
            hook.urls.borrow()[0],
            "https://hook.example.com/update?ip=198.51.100.80&port=45001&addr=198.51.100.80:45001"
        );

        // 2nd probe: mapping UNCHANGED -> MUST NOT invoke webhook again!
        let r2 =
            probe_keepalive_with("hb_rule", Some(&root), Duration::from_secs(2), &hook).unwrap();
        assert!(r2.ok);
        assert_eq!(r2.mapped_port, 45001);
        assert_eq!(hook.urls.borrow().len(), 1);

        // 3rd probe: mapped port CHANGED -> triggers webhook once more with new port!
        let r3 =
            probe_keepalive_with("hb_rule", Some(&root), Duration::from_secs(2), &hook).unwrap();
        assert!(r3.ok);
        assert_eq!(r3.mapped_port, 45002);
        assert_eq!(hook.urls.borrow().len(), 2);
        assert_eq!(
            hook.urls.borrow()[1],
            "https://hook.example.com/update?ip=198.51.100.80&port=45002&addr=198.51.100.80:45002"
        );

        handle.join().unwrap();

        // Flash `/etc/config/ferro_gate` remained byte-for-byte untouched across all 3 heartbeats!
        assert_eq!(fs::read(&cfg_path).unwrap(), cfg_before);
        // Runtime state in tmpfs `/run/ferro/gate-stun-state.json` reflects latest mapping!
        let state = read_stun_runtime_state(Some(&root));
        assert_eq!(state["hb_rule"].mapped_ip, "198.51.100.80");
        assert_eq!(state["hb_rule"].mapped_port, 45002);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn webhook_placeholder_expansion_and_validation() {
        assert_eq!(
            expand_webhook_url(
                "https://api.example.com/stun/{ip}/{port}?target={addr}",
                "203.0.113.9",
                12345
            )
            .unwrap(),
            "https://api.example.com/stun/203.0.113.9/12345?target=203.0.113.9:12345"
        );
        assert_eq!(
            expand_webhook_url(
                "https://api.example.com/stun?a={addr}&i={ip}&p={port}",
                "2001:db8::1",
                8443
            )
            .unwrap(),
            "https://api.example.com/stun?a=[2001:db8::1]:8443&i=2001:db8::1&p=8443"
        );
        // Reject invalid IP, port 0, control chars, whitespace, or non-http(s) scheme
        assert!(expand_webhook_url("https://h/{ip}", "1.2.3.4&evil=1", 80).is_err());
        assert!(expand_webhook_url("https://h/{port}", "1.2.3.4", 0).is_err());
        assert!(expand_webhook_url("https://h/a b", "1.2.3.4", 80).is_err());
        assert!(expand_webhook_url("https://h/a\nb", "1.2.3.4", 80).is_err());
        assert!(expand_webhook_url("file:///etc/passwd", "1.2.3.4", 80).is_err());
    }

    #[test]
    fn published_mapping_tracked_separately_so_failed_updates_retry() {
        use crate::dns_providers::HttpResponse;
        use std::cell::Cell;
        let root = make_test_sysroot("pub_retry");
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        let mapped = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 77)), 48888);
        let probe_sock = UdpSocket::bind("0.0.0.0:0").unwrap();
        let free_port = probe_sock.local_addr().unwrap().port();
        drop(probe_sock);

        let handle = thread::spawn(move || {
            let mut buf = [0u8; 128];
            for _ in 0..3 {
                let (n, peer) = srv.recv_from(&mut buf).unwrap();
                let mut tx = [0u8; 12];
                tx.copy_from_slice(&buf[8..20]);
                assert!(n >= 20);
                let resp = build_mock_stun_response(&tx, ATTR_XOR_MAPPED_ADDRESS, mapped);
                srv.send_to(&resp, peer).unwrap();
            }
        });

        let mut cfg = GateConfig::default();
        cfg.stuns.push(StunConfig {
            id: "retry_rule".to_string(),
            enabled: true,
            protocol: StunProto::Udp,
            listen_port: free_port,
            stun_server: srv_addr.to_string(),
            sync_fw4: false,
            sync_webhook_url: "https://hook.example.com/u?ip={ip}&port={port}".to_string(),
            ..StunConfig::default()
        });
        cfg.save(Some(&root)).unwrap();

        struct FlakyHook {
            fail_first: Cell<bool>,
            calls: Cell<u32>,
        }
        impl HttpTransport for FlakyHook {
            fn send(&self, _req: &HttpRequest) -> Result<HttpResponse, String> {
                let c = self.calls.get() + 1;
                self.calls.set(c);
                if self.fail_first.get() && c == 1 {
                    return Err("transient webhook 503".to_string());
                }
                Ok(HttpResponse {
                    status: 200,
                    headers: Vec::new(),
                    body: "ok".to_string(),
                })
            }
        }
        let hook = FlakyHook {
            fail_first: Cell::new(true),
            calls: Cell::new(0),
        };

        // 1. Observed mapping succeeds, webhook fails -> observed saved, published stays empty!
        let r1 =
            probe_keepalive_with("retry_rule", Some(&root), Duration::from_secs(5), &hook).unwrap();
        assert!(!r1.ok);
        let st1 = read_stun_runtime_state(Some(&root));
        assert_eq!(st1["retry_rule"].mapped_ip, "203.0.113.77");
        assert_eq!(st1["retry_rule"].mapped_port, 48888);
        assert_eq!(st1["retry_rule"].published_ip, "");
        assert_eq!(st1["retry_rule"].published_port, 0);

        // 2. Same mapping on probe #2 MUST retry webhook and mark published once it succeeds!
        let r2 =
            probe_keepalive_with("retry_rule", Some(&root), Duration::from_secs(5), &hook).unwrap();
        assert!(r2.ok, "expected retry to publish cleanly: {r2:?}");
        assert_eq!(hook.calls.get(), 2);
        let st2 = read_stun_runtime_state(Some(&root));
        assert_eq!(st2["retry_rule"].published_ip, "203.0.113.77");
        assert_eq!(st2["retry_rule"].published_port, 48888);

        // 3. Probe #3 sees matching published mapping -> skips webhook!
        let r3 =
            probe_keepalive_with("retry_rule", Some(&root), Duration::from_secs(5), &hook).unwrap();
        assert!(r3.ok, "{r3:?}");
        assert_eq!(hook.calls.get(), 2);

        handle.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
pub(crate) fn build_test_binding_response_for_tests(
    tx_id: [u8; 12],
    mapped: SocketAddr,
) -> Vec<u8> {
    let mut attr_val = Vec::new();
    attr_val.push(0x00);
    let port = mapped.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
    match mapped.ip() {
        IpAddr::V4(v4) => {
            attr_val.push(0x01);
            attr_val.extend_from_slice(&port.to_be_bytes());
            let ip = u32::from_be_bytes(v4.octets()) ^ STUN_MAGIC_COOKIE;
            attr_val.extend_from_slice(&ip.to_be_bytes());
        }
        IpAddr::V6(v6) => {
            attr_val.push(0x02);
            attr_val.extend_from_slice(&port.to_be_bytes());
            let mut mask = [0u8; 16];
            mask[0..4].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
            mask[4..16].copy_from_slice(&tx_id);
            let mut oct = v6.octets();
            for (o, m) in oct.iter_mut().zip(mask.iter()) {
                *o ^= m;
            }
            attr_val.extend_from_slice(&oct);
        }
    }
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&STUN_BINDING_SUCCESS.to_be_bytes());
    pkt.extend_from_slice(&((4 + attr_val.len()) as u16).to_be_bytes());
    pkt.extend_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt.extend_from_slice(&tx_id);
    pkt.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());
    pkt.extend_from_slice(&(attr_val.len() as u16).to_be_bytes());
    pkt.extend_from_slice(&attr_val);
    pkt
}
