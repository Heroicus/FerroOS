// SPDX-License-Identifier: GPL-2.0-only
//! On-demand `procd` multi-listener FerroGate daemon with `SIGHUP` zero-drop reload.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::os::raw::{c_int, c_void};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use ferro_common::tx::resolve_sysroot_path;
use ferro_sys::libc_ffi::{
    self, monotonic_ms, poll, pollfd, realtime_sec, signal, F_GETFL, F_SETFL, O_NONBLOCK, POLLIN,
    SIGHUP, SIGINT, SIGPIPE, SIGTERM, SIG_IGN,
};

use crate::acme;
use crate::config::{GateConfig, ListenerConfig, ListenerProto, SiteMode};
use crate::metrics::{spawn_metrics_uds_server, MetricsHub};
use crate::proxy::{
    connect_passthrough_upstream, connect_tcp_timeout, handle_http_connection,
    match_tls_passthrough_site, probe_upstream_health,
};
use crate::sni_mux::{classify_peeked, peek_stream, relay_bidirectional, PeekedProtocol};
use crate::stun;
use crate::tls_dyn::{read_cert_expiry_epoch, CertStore, TlsStream};
use crate::waf::WafEngine;

const CONN_THREAD_STACK_BYTES: usize = 96 * 1024;
const LISTENER_THREAD_STACK_BYTES: usize = 64 * 1024;
const BG_THREAD_STACK_BYTES: usize = 96 * 1024;
const PEEK_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(15);
const MUX_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const HEALTH_INTERVAL_SEC: u64 = 15;
const ACME_CHECK_INTERVAL_SEC: u64 = 12 * 3600;

// Portable OS socket ABI constants (macOS Darwin vs Linux musl/glibc)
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

const OS_IPPROTO_IPV6: c_int = 41;
#[cfg(target_os = "macos")]
const OS_IPV6_V6ONLY: c_int = 27;
#[cfg(not(target_os = "macos"))]
const OS_IPV6_V6ONLY: c_int = 26;

const OS_F_SETFD: c_int = 2;
const OS_FD_CLOEXEC: c_int = 1;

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
                libc_ffi::close(self.0);
            }
            self.0 = -1;
        }
    }
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
static SIGNAL_WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
}

fn notify_signal_pipe() {
    let wfd = SIGNAL_WAKE_WRITE_FD.load(Ordering::Relaxed);
    if wfd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc_ffi::write(wfd, &byte as *const u8 as *const c_void, 1);
        }
    }
}

extern "C" fn handle_stop_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

extern "C" fn handle_reload_signal(_sig: c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

fn install_signal_handlers() {
    unsafe {
        signal(SIGTERM, handle_stop_signal as *const () as usize);
        signal(SIGINT, handle_stop_signal as *const () as usize);
        signal(SIGHUP, handle_reload_signal as *const () as usize);
        signal(SIGPIPE, SIG_IGN);
    }
}

/// Non-blocking self-pipe used to interrupt `poll(2)` immediately on shutdown or reload
/// so idle listeners and the production daemon control loop sleep at 0 Hz.
struct WakePipe {
    rfd: c_int,
    wfd: c_int,
}

impl WakePipe {
    fn open() -> Option<Self> {
        let mut fds = [-1 as c_int; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        for &fd in &fds {
            unsafe {
                let _ = libc_ffi::fcntl(fd, OS_F_SETFD, OS_FD_CLOEXEC);
                let fl = libc_ffi::fcntl(fd, F_GETFL);
                if fl >= 0 {
                    let _ = libc_ffi::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
                }
            }
        }
        Some(Self {
            rfd: fds[0],
            wfd: fds[1],
        })
    }

    fn raw_fd(&self) -> c_int {
        self.rfd
    }

    fn notify(&self) {
        let byte: u8 = 1;
        unsafe {
            let _ = libc_ffi::write(self.wfd, &byte as *const u8 as *const c_void, 1);
        }
    }

    fn drain(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe {
                libc_ffi::read(self.rfd, buf.as_mut_ptr() as *mut c_void, buf.len())
            };
            if n <= 0 {
                break;
            }
        }
    }
}

impl Drop for WakePipe {
    fn drop(&mut self) {
        unsafe {
            let _ = libc_ffi::close(self.rfd);
            let _ = libc_ffi::close(self.wfd);
        }
    }
}

struct SignalWakeGuard {
    pipe: WakePipe,
}

impl SignalWakeGuard {
    fn install() -> Option<Self> {
        let pipe = WakePipe::open()?;
        SIGNAL_WAKE_WRITE_FD.store(pipe.wfd, Ordering::Release);
        Some(Self { pipe })
    }

    fn raw_fd(&self) -> c_int {
        self.pipe.raw_fd()
    }

    fn drain(&self) {
        self.pipe.drain();
    }
}

impl Drop for SignalWakeGuard {
    fn drop(&mut self) {
        SIGNAL_WAKE_WRITE_FD.store(-1, Ordering::Release);
    }
}

/// Sequence-stamped condvar wake primitive for background workers (zero lost wakeups,
/// immediate shutdown/reload reaction, zero sub-second polling).
struct WakeSignal {
    seq: Mutex<u64>,
    cvar: Condvar,
}

impl WakeSignal {
    fn new() -> Self {
        Self {
            seq: Mutex::new(0),
            cvar: Condvar::new(),
        }
    }

    fn seq(&self) -> u64 {
        *self.seq.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn notify(&self) {
        let mut g = self.seq.lock().unwrap_or_else(|e| e.into_inner());
        *g = g.wrapping_add(1);
        self.cvar.notify_all();
    }

    fn wait_since(&self, observed_seq: u64, timeout: Option<Duration>) {
        let g = self.seq.lock().unwrap_or_else(|e| e.into_inner());
        if *g != observed_seq {
            return;
        }
        match timeout {
            Some(dur) => {
                drop(self.cvar.wait_timeout(g, dur));
            }
            None => {
                drop(self.cvar.wait(g));
            }
        }
    }
}

struct ConnGuard {
    counter: Arc<AtomicU32>,
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_conn(counter: &Arc<AtomicU32>, max_conns: u32) -> Option<ConnGuard> {
    let mut cur = counter.load(Ordering::Relaxed);
    loop {
        if cur >= max_conns {
            return None;
        }
        match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Relaxed) {
            Ok(_) => {
                return Some(ConnGuard {
                    counter: counter.clone(),
                });
            }
            Err(actual) => cur = actual,
        }
    }
}

struct MetricsConnGuard {
    metrics: Arc<MetricsHub>,
    listener_id: String,
    ip: String,
}

impl Drop for MetricsConnGuard {
    fn drop(&mut self) {
        self.metrics.on_conn_close(&self.listener_id, &self.ip);
    }
}

struct DaemonShared {
    config: Arc<RwLock<Arc<GateConfig>>>,
    cert_store: Arc<RwLock<CertStore>>,
    waf: Arc<WafEngine>,
    metrics: Arc<MetricsHub>,
    active_conns: Arc<AtomicU32>,
}

struct RunningListener {
    listen_addr: String,
    port: u16,
    stop: Arc<AtomicBool>,
    wake: Option<Arc<WakePipe>>,
    handle: thread::JoinHandle<()>,
}

impl RunningListener {
    fn stop_and_join(self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(ref w) = self.wake {
            w.notify();
        }
        let _ = self.handle.join();
    }
}

/// Canonical daemon entry point invoked by `ferro-gate daemon`.
/// Exits immediately with `0` (0 threads, 0 sockets) when `!cfg.needs_daemon()`.
pub fn run_daemon(sysroot: Option<&Path>) -> i32 {
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);
    install_signal_handlers();
    run_daemon_inner(sysroot, None, None)
}

/// Testable daemon entry point with explicit atomic stop/reload controls (no process signals required).
pub fn run_daemon_with_controls(
    sysroot: Option<&Path>,
    ext_stop: Arc<AtomicBool>,
    ext_reload: Arc<AtomicBool>,
) -> i32 {
    run_daemon_inner(sysroot, Some(ext_stop), Some(ext_reload))
}

fn should_stop(ext_stop: &Option<Arc<AtomicBool>>) -> bool {
    STOP_FLAG.load(Ordering::Relaxed)
        || ext_stop
            .as_ref()
            .map(|f| f.load(Ordering::Relaxed))
            .unwrap_or(false)
}

fn take_reload(ext_reload: &Option<Arc<AtomicBool>>) -> bool {
    let sig = RELOAD_FLAG.swap(false, Ordering::SeqCst);
    let ext = ext_reload
        .as_ref()
        .map(|f| f.swap(false, Ordering::SeqCst))
        .unwrap_or(false);
    sig || ext
}

fn run_daemon_inner(
    sysroot: Option<&Path>,
    ext_stop: Option<Arc<AtomicBool>>,
    ext_reload: Option<Arc<AtomicBool>>,
) -> i32 {
    let initial_cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("ferro-gate daemon config load failed: {e}");
            return 1;
        }
    };
    if !initial_cfg.needs_daemon() {
        return 0;
    }
    if let Err(e) = initial_cfg.validate() {
        eprintln!("ferro-gate daemon config invalid: {e}");
        return 1;
    }

    let metrics = Arc::new(MetricsHub::new());
    metrics.sync_config(&initial_cfg);

    let cert_store = Arc::new(RwLock::new(CertStore::load_from_config(
        &initial_cfg,
        sysroot,
    )));
    let config_arc = Arc::new(RwLock::new(Arc::new(initial_cfg.clone())));
    let shared = Arc::new(DaemonShared {
        config: config_arc,
        cert_store,
        waf: Arc::new(WafEngine::new()),
        metrics: metrics.clone(),
        active_conns: Arc::new(AtomicU32::new(0)),
    });

    let global_stop = Arc::new(AtomicBool::new(false));
    let use_signal_pipe = ext_stop.is_none() && ext_reload.is_none();
    let sig_wake = if use_signal_pipe {
        SignalWakeGuard::install()
    } else {
        None
    };

    // Spawn UDS metrics server.
    let sock_path = resolve_sysroot_path(sysroot, &initial_cfg.global.metrics_sock);
    let uds_handle = match spawn_metrics_uds_server(sock_path, metrics.clone(), global_stop.clone())
    {
        Ok(h) => Some(h),
        Err(e) => {
            eprintln!("ferro-gate metrics UDS bind warning: {e}");
            None
        }
    };

    let stun_reset = Arc::new(AtomicBool::new(false));
    let stun_wake = Arc::new(WakeSignal::new());
    let maint_wake = Arc::new(WakeSignal::new());

    // Spawn background health-probe + 12h ACME renewal check thread, and an independent
    // STUN keepalive thread so slow backend DNS never starves STUN NAT1 keepalives.
    let bg_handle = spawn_background_worker(
        shared.clone(),
        sysroot.map(Path::to_path_buf),
        global_stop.clone(),
        ext_reload.clone(),
        maint_wake.clone(),
    );
    let stun_handle = spawn_stun_worker_with_wake(
        shared.clone(),
        sysroot.map(Path::to_path_buf),
        global_stop.clone(),
        stun_reset.clone(),
        Some(stun_wake.clone()),
    );

    // Reconcile initial listeners.
    let mut active_cfg = initial_cfg;
    let mut running: BTreeMap<String, RunningListener> = BTreeMap::new();
    let mut bind_retries: HashMap<String, (usize, u64)> = HashMap::new();
    reconcile_listeners(
        &active_cfg,
        &shared,
        &global_stop,
        &mut running,
        &mut bind_retries,
        monotonic_ms(),
    );

    // Main control loop: react to SIGHUP reloads, transient bind retries, and SIGTERM/SIGINT stops.
    while !should_stop(&ext_stop) {
        if take_reload(&ext_reload) {
            match GateConfig::load(sysroot).and_then(|c| c.validate().map(|()| c)) {
                Ok(new_cfg) => {
                    if !new_cfg.needs_daemon() {
                        break;
                    }
                    let new_store = CertStore::load_from_config(&new_cfg, sysroot);
                    shared
                        .cert_store
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .replace_from(new_store);
                    shared.metrics.sync_config(&new_cfg);
                    *shared.config.write().unwrap_or_else(|e| e.into_inner()) =
                        Arc::new(new_cfg.clone());
                    active_cfg = new_cfg;
                    bind_retries.clear();
                    stun_reset.store(true, Ordering::SeqCst);
                    stun_wake.notify();
                    maint_wake.notify();
                    reconcile_listeners(
                        &active_cfg,
                        &shared,
                        &global_stop,
                        &mut running,
                        &mut bind_retries,
                        monotonic_ms(),
                    );
                }
                Err(e) => {
                    eprintln!("ferro-gate SIGHUP reload ignored (invalid config): {e}");
                }
            }
            continue;
        } else if !bind_retries.is_empty() {
            let now_ms = monotonic_ms();
            if bind_retries.values().any(|&(_, due)| now_ms >= due) {
                reconcile_listeners(
                    &active_cfg,
                    &shared,
                    &global_stop,
                    &mut running,
                    &mut bind_retries,
                    now_ms,
                );
                continue;
            }
        }

        let next_retry_wait_ms = if bind_retries.is_empty() {
            None
        } else {
            let now_ms = monotonic_ms();
            bind_retries
                .values()
                .map(|&(_, due)| due.saturating_sub(now_ms))
                .min()
        };

        if let Some(ref sw) = sig_wake {
            // Production daemon: sleep at 0 Hz on the signal self-pipe until a signal,
            // ACME reload, or the next scheduled bind retry deadline.
            let timeout_ms: c_int = match next_retry_wait_ms {
                Some(ms) => ms.min(60_000) as c_int,
                None => -1,
            };
            let mut pfd = pollfd {
                fd: sw.raw_fd(),
                events: POLLIN,
                revents: 0,
            };
            let rc = unsafe { poll(&mut pfd, 1, timeout_ms) };
            if rc > 0 && (pfd.revents & POLLIN) != 0 {
                sw.drain();
            }
        } else {
            let wait_ms = next_retry_wait_ms.map_or(50, |ms| ms.clamp(10, 50));
            thread::sleep(Duration::from_millis(wait_ms));
        }
    }

    // Graceful shutdown: wake & stop all acceptors, UDS server, STUN worker, and maintenance worker.
    global_stop.store(true, Ordering::SeqCst);
    stun_wake.notify();
    maint_wake.notify();
    for (_, rl) in running {
        rl.stop_and_join();
    }
    if let Some(h) = uds_handle {
        let _ = h.join();
    }
    if let Some(h) = stun_handle {
        let _ = h.join();
    }
    if let Some(h) = bg_handle {
        let _ = h.join();
    }
    0
}

fn bind_socket_addr_reuseport(sa: SocketAddr, dual_stack: bool) -> io::Result<TcpListener> {
    let domain = match sa {
        SocketAddr::V4(_) => OS_AF_INET,
        SocketAddr::V6(_) => OS_AF_INET6,
    };
    let fd = unsafe { libc_ffi::socket(domain, libc_ffi::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let guard = RawFdGuard(fd);
    unsafe {
        let _ = libc_ffi::fcntl(fd, OS_F_SETFD, OS_FD_CLOEXEC);
    }

    let one: c_int = 1;
    let rc_ra = unsafe {
        libc_ffi::setsockopt(
            fd,
            OS_SOL_SOCKET,
            OS_SO_REUSEADDR,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
        )
    };
    if rc_ra < 0 {
        return Err(io::Error::last_os_error());
    }

    let rc_rp = unsafe {
        libc_ffi::setsockopt(
            fd,
            OS_SOL_SOCKET,
            OS_SO_REUSEPORT,
            &one as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
        )
    };
    if rc_rp < 0 {
        return Err(io::Error::last_os_error());
    }

    if matches!(sa, SocketAddr::V6(_)) && dual_stack {
        let zero: c_int = 0;
        let _ = unsafe {
            libc_ffi::setsockopt(
                fd,
                OS_IPPROTO_IPV6,
                OS_IPV6_V6ONLY,
                &zero as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
            )
        };
    }

    let rc_bind = match sa {
        SocketAddr::V4(v4) => {
            let sin = make_sockaddr_in(*v4.ip(), v4.port());
            unsafe {
                libc_ffi::bind(
                    fd,
                    &sin as *const OsSockAddrIn as *const c_void,
                    std::mem::size_of::<OsSockAddrIn>() as libc_ffi::socklen_t,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let sin6 = make_sockaddr_in6(*v6.ip(), v6.port(), v6.scope_id());
            unsafe {
                libc_ffi::bind(
                    fd,
                    &sin6 as *const OsSockAddrIn6 as *const c_void,
                    std::mem::size_of::<OsSockAddrIn6>() as libc_ffi::socklen_t,
                )
            }
        }
    };
    if rc_bind < 0 {
        return Err(io::Error::last_os_error());
    }

    let rc_listen = unsafe { libc_ffi::listen(fd, 128) };
    if rc_listen < 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(unsafe { TcpListener::from_raw_fd(guard.into_raw()) })
}

/// Bind a TCP listener with portable `SO_REUSEADDR` + `SO_REUSEPORT` so TCP STUN rules
/// sharing the same port as an active FerroGate listener coexist without `EADDRINUSE`.
fn bind_tcp_listener(addr: &str, port: u16) -> io::Result<TcpListener> {
    let trimmed = addr.trim();
    if trimmed == "::" {
        // Dual-stack IPv6 wildcard (`[::]:port`) with IPv4 fallback if IPv6 is disabled.
        match bind_socket_addr_reuseport(
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port),
            true,
        ) {
            Ok(l) => Ok(l),
            Err(_) => bind_socket_addr_reuseport(
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                false,
            ),
        }
    } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
        let dual = ip.is_ipv6() && ip.is_unspecified();
        bind_socket_addr_reuseport(SocketAddr::new(ip, port), dual)
    } else {
        let mut last_err = io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("unable to resolve listen address {trimmed}:{port}"),
        );
        for sa in (trimmed, port).to_socket_addrs()? {
            match bind_socket_addr_reuseport(sa, false) {
                Ok(l) => return Ok(l),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

const BIND_BACKOFF_SCHEDULE_MS: [u64; 6] = [250, 500, 1_000, 2_000, 4_000, 10_000];

fn reconcile_listeners(
    cfg: &GateConfig,
    shared: &Arc<DaemonShared>,
    global_stop: &Arc<AtomicBool>,
    running: &mut BTreeMap<String, RunningListener>,
    bind_retries: &mut HashMap<String, (usize, u64)>,
    now_ms: u64,
) {
    let desired: BTreeMap<String, &ListenerConfig> = cfg
        .listeners
        .iter()
        .filter(|l| l.enabled)
        .map(|l| (l.id.clone(), l))
        .collect();

    // 1. Stop listeners that were explicitly removed or disabled (keep unchanged or
    //    bind-address-changed listeners alive until replacement successfully binds!).
    let to_remove: Vec<String> = running
        .keys()
        .filter(|id| !desired.contains_key(*id))
        .cloned()
        .collect();
    for id in to_remove {
        bind_retries.remove(&id);
        if let Some(rl) = running.remove(&id) {
            rl.stop_and_join();
        }
    }

    // 2. Bind-before-close new or changed-endpoint listeners, with bounded retry backoff.
    for (id, lcfg) in desired {
        if let Some(existing) = running.get(&id) {
            if existing.listen_addr == lcfg.listen_addr && existing.port == lcfg.port {
                bind_retries.remove(&id);
                continue;
            }
        }
        if let Some(&(_, due_ms)) = bind_retries.get(&id) {
            if now_ms < due_ms {
                continue;
            }
        }

        let attempt_res = bind_tcp_listener(&lcfg.listen_addr, lcfg.port).and_then(|tcp| {
            tcp.set_nonblocking(true)?;
            let l_stop = Arc::new(AtomicBool::new(false));
            let l_stop_bg = l_stop.clone();
            let wake = WakePipe::open().map(Arc::new);
            let wake_bg = wake.clone();
            let g_stop = global_stop.clone();
            let sh = shared.clone();
            let lid = id.clone();

            thread::Builder::new()
                .name(format!("fg-acc-{id}"))
                .stack_size(LISTENER_THREAD_STACK_BYTES)
                .spawn(move || {
                    run_listener_accept_loop(tcp, lid, sh, g_stop, l_stop_bg, wake_bg);
                })
                .map(|handle| RunningListener {
                    listen_addr: lcfg.listen_addr.clone(),
                    port: lcfg.port,
                    stop: l_stop,
                    wake,
                    handle,
                })
        });

        match attempt_res {
            Ok(new_rl) => {
                bind_retries.remove(&id);
                if let Some(old_rl) = running.insert(id, new_rl) {
                    old_rl.stop_and_join();
                }
            }
            Err(e) => {
                let cur_step = bind_retries.get(&id).map_or(0, |&(s, _)| s);
                let delay = BIND_BACKOFF_SCHEDULE_MS
                    [cur_step.min(BIND_BACKOFF_SCHEDULE_MS.len() - 1)];
                let next_step = (cur_step + 1).min(BIND_BACKOFF_SCHEDULE_MS.len() - 1);
                bind_retries.insert(id.clone(), (next_step, now_ms.saturating_add(delay)));
                if cur_step == 0 {
                    eprintln!(
                        "ferro-gate listener '{id}' bind {}:{} failed (keeping existing listener active, retry in {delay}ms): {e}",
                        lcfg.listen_addr, lcfg.port
                    );
                }
            }
        }
    }
}

fn run_listener_accept_loop(
    listener: TcpListener,
    listener_id: String,
    shared: Arc<DaemonShared>,
    global_stop: Arc<AtomicBool>,
    listener_stop: Arc<AtomicBool>,
    wake: Option<Arc<WakePipe>>,
) {
    let fd = listener.as_raw_fd();
    while !global_stop.load(Ordering::Relaxed) && !listener_stop.load(Ordering::Relaxed) {
        let ready = if let Some(ref w) = wake {
            let mut pfds = [
                pollfd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                },
                pollfd {
                    fd: w.raw_fd(),
                    events: POLLIN,
                    revents: 0,
                },
            ];
            let prc = unsafe { poll(pfds.as_mut_ptr(), 2, -1) };
            if prc <= 0 {
                continue;
            }
            if (pfds[1].revents & POLLIN) != 0 {
                w.drain();
                if global_stop.load(Ordering::Relaxed) || listener_stop.load(Ordering::Relaxed) {
                    break;
                }
            }
            (pfds[0].revents & POLLIN) != 0
        } else {
            let mut pfd = pollfd {
                fd,
                events: POLLIN,
                revents: 0,
            };
            let prc = unsafe { poll(&mut pfd, 1, 1000) };
            prc > 0 && (pfd.revents & POLLIN) != 0
        };
        if !ready {
            continue;
        }
        loop {
            match listener.accept() {
                Ok((stream, peer)) => {
                    let max_conns = shared
                        .config
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .global
                        .max_conns;
                    let Some(conn_guard) = try_acquire_conn(&shared.active_conns, max_conns) else {
                        // Reject cleanly when at `max_conns` cap instead of risking OOM.
                        drop(stream);
                        continue;
                    };

                    // Important on macOS/BSD: accepted socket may inherit O_NONBLOCK from listener.
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_nodelay(true);
                    // Enforce bounded default socket timeouts immediately after accept so no
                    // protocol dispatch path can ever block indefinitely.
                    let _ = stream.set_read_timeout(Some(DEFAULT_CLIENT_IO_TIMEOUT));
                    let _ = stream.set_write_timeout(Some(DEFAULT_CLIENT_IO_TIMEOUT));

                    let sh = shared.clone();
                    let lid = listener_id.clone();
                    let peer_ip = normalize_peer_ip(peer.ip());
                    let spawned = thread::Builder::new()
                        .name("fg-conn".to_string())
                        .stack_size(CONN_THREAD_STACK_BYTES)
                        .spawn(move || {
                            let _guard = conn_guard;
                            handle_accepted_connection(stream, &lid, &peer_ip, &sh);
                        });
                    if spawned.is_err() {
                        // ConnGuard drops automatically here.
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}

fn normalize_peer_ip(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.to_string()
            } else {
                v6.to_string()
            }
        }
    }
}

fn handle_accepted_connection(
    stream: TcpStream,
    listener_id: &str,
    peer_ip: &str,
    shared: &DaemonShared,
) {
    shared.metrics.on_conn_open(listener_id, peer_ip);
    let _mguard = MetricsConnGuard {
        metrics: shared.metrics.clone(),
        listener_id: listener_id.to_string(),
        ip: peer_ip.to_string(),
    };

    let cfg = shared
        .config
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(listener) = cfg
        .listeners
        .iter()
        .find(|l| l.id == listener_id && l.enabled)
    else {
        return;
    };

    match listener.protocol {
        ListenerProto::Http => {
            handle_http_connection(
                stream,
                listener,
                &cfg,
                &shared.waf,
                &shared.metrics,
                peer_ip,
            );
        }
        ListenerProto::Https => {
            let sni = match peek_stream(&stream, PEEK_TIMEOUT) {
                Ok(buf) => match classify_peeked(&buf) {
                    PeekedProtocol::Tls { sni } => sni,
                    _ => return,
                },
                Err(_) => return,
            };
            handle_tls_connection(stream, listener, &cfg, shared, peer_ip, sni.as_deref());
        }
        ListenerProto::Mux => {
            let Ok(peeked) = peek_stream(&stream, PEEK_TIMEOUT) else {
                return;
            };
            if peeked.is_empty() {
                return;
            }
            match classify_peeked(&peeked) {
                PeekedProtocol::Tls { sni } => {
                    handle_tls_connection(stream, listener, &cfg, shared, peer_ip, sni.as_deref());
                }
                PeekedProtocol::Ssh => {
                    if !listener.mux_ssh_target.is_empty() {
                        relay_raw_target(
                            stream,
                            &listener.mux_ssh_target,
                            &listener.id,
                            None,
                            peer_ip,
                            &shared.metrics,
                        );
                    }
                }
                PeekedProtocol::Http => {
                    handle_http_connection(
                        stream,
                        listener,
                        &cfg,
                        &shared.waf,
                        &shared.metrics,
                        peer_ip,
                    );
                }
                PeekedProtocol::Unknown => {
                    if !listener.mux_fallback_target.is_empty() {
                        relay_raw_target(
                            stream,
                            &listener.mux_fallback_target,
                            &listener.id,
                            None,
                            peer_ip,
                            &shared.metrics,
                        );
                    }
                }
            }
        }
    }
}

fn handle_tls_connection(
    stream: TcpStream,
    listener: &ListenerConfig,
    cfg: &GateConfig,
    shared: &DaemonShared,
    peer_ip: &str,
    sni: Option<&str>,
) {
    // 1. Check `SiteMode::TlsPassthrough` first (zero-decrypt raw TCP relay).
    if let Some(site) = match_tls_passthrough_site(&cfg.sites, &listener.id, sni.unwrap_or("")) {
        shared.metrics.on_site_open(&site.id);
        let res = connect_passthrough_upstream(site, &shared.metrics);
        match res {
            Ok((upstream, _chosen)) => {
                shared
                    .metrics
                    .record_request(&listener.id, Some(&site.id), peer_ip, 200, false);
                let m = shared.metrics.clone();
                let lid = listener.id.clone();
                let sid = site.id.clone();
                let ip = peer_ip.to_string();
                let _ = relay_bidirectional(stream, upstream, move |r, t| {
                    m.record_bytes(&lid, Some(&sid), &ip, r, t);
                });
            }
            Err(_) => {
                shared
                    .metrics
                    .record_request(&listener.id, Some(&site.id), peer_ip, 502, false);
            }
        }
        shared.metrics.on_site_close(&site.id);
        return;
    }

    // 2. Otherwise terminate TLS via `tls_dyn` and hand off to HTTP/1.1 + WS proxy.
    let site_cert = sni
        .and_then(|host| crate::proxy::match_site(&cfg.sites, &listener.id, host, "/"))
        .and_then(|s| (!s.tls_cert_id.is_empty()).then_some(s.tls_cert_id.as_str()));
    let pref_cert = site_cert.or_else(|| {
        if listener.tls_cert_id.is_empty() {
            None
        } else {
            Some(listener.tls_cert_id.as_str())
        }
    });
    let Ok(tls) = TlsStream::accept(&shared.cert_store, stream, pref_cert, sni) else {
        return;
    };
    handle_http_connection(tls, listener, cfg, &shared.waf, &shared.metrics, peer_ip);
}

fn relay_raw_target(
    client: TcpStream,
    target: &str,
    listener_id: &str,
    site_id: Option<&str>,
    peer_ip: &str,
    metrics: &Arc<MetricsHub>,
) {
    match connect_tcp_timeout(target, MUX_CONNECT_TIMEOUT) {
        Ok(upstream) => {
            metrics.record_request(listener_id, site_id, peer_ip, 200, false);
            let m = metrics.clone();
            let lid = listener_id.to_string();
            let sid = site_id.map(str::to_string);
            let ip = peer_ip.to_string();
            let _ = relay_bidirectional(client, upstream, move |r, t| {
                m.record_bytes(&lid, sid.as_deref(), &ip, r, t);
            });
        }
        Err(_) => {
            metrics.record_request(listener_id, site_id, peer_ip, 502, false);
        }
    }
}

/// Dedicated STUN NAT1 keepalive worker: scheduled independently from backend health probes and
/// ACME renewals so slow backend DNS never starves STUN keepalives. Resets timers on `SIGHUP`.
#[cfg(test)]
fn spawn_stun_worker(
    shared: Arc<DaemonShared>,
    sysroot: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    stun_reset: Arc<AtomicBool>,
) -> Option<thread::JoinHandle<()>> {
    spawn_stun_worker_with_wake(shared, sysroot, stop, stun_reset, None)
}

fn spawn_stun_worker_with_wake(
    shared: Arc<DaemonShared>,
    sysroot: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    stun_reset: Arc<AtomicBool>,
    wake: Option<Arc<WakeSignal>>,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("fg-bg-stun".to_string())
        .stack_size(BG_THREAD_STACK_BYTES)
        .spawn(move || {
            let mut stun_last_sec: HashMap<String, u64> = HashMap::new();

            while !stop.load(Ordering::Relaxed) {
                let wake_seq = wake.as_ref().map(|w| w.seq()).unwrap_or(0);
                if stun_reset.swap(false, Ordering::SeqCst) {
                    stun_last_sec.clear();
                }

                let now_sec = monotonic_ms() / 1000;
                let cfg = shared
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();

                let mut next_wait_sec: Option<u64> = None;
                for st in &cfg.stuns {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    if !st.enabled {
                        continue;
                    }
                    let interval = (st.keepalive_sec as u64).max(5);
                    let prev = stun_last_sec.get(&st.id).copied().unwrap_or(0);
                    let rem = if now_sec.saturating_sub(prev) >= interval || prev == 0 {
                        stun_last_sec.insert(st.id.clone(), now_sec);
                        let _ = stun::probe_keepalive(&st.id, sysroot.as_deref());
                        interval
                    } else {
                        interval.saturating_sub(now_sec.saturating_sub(prev)).max(1)
                    };
                    next_wait_sec = Some(next_wait_sec.map_or(rem, |cur| cur.min(rem)));
                }

                if stop.load(Ordering::Relaxed) || stun_reset.load(Ordering::Relaxed) {
                    continue;
                }
                if let Some(ref w) = wake {
                    // Event-driven sleep: 0 Hz when no STUN rule is enabled, exact keepalive
                    // cadence when enabled, and <1ms wakeup on SIGHUP/shutdown.
                    w.wait_since(wake_seq, next_wait_sec.map(Duration::from_secs));
                } else {
                    for _ in 0..10 {
                        if stop.load(Ordering::Relaxed) || stun_reset.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        })
        .ok()
}

/// Background maintenance worker:
/// - Periodic TCP/HTTP upstream health probes
/// - 12-hour ACME certificate expiry & auto-renewal check
fn spawn_background_worker(
    shared: Arc<DaemonShared>,
    sysroot: Option<PathBuf>,
    stop: Arc<AtomicBool>,
    ext_reload: Option<Arc<AtomicBool>>,
    wake: Arc<WakeSignal>,
) -> Option<thread::JoinHandle<()>> {
    thread::Builder::new()
        .name("fg-bg-maint".to_string())
        .stack_size(BG_THREAD_STACK_BYTES)
        .spawn(move || {
            let mut last_health_sec = 0u64;
            let mut last_acme_sec = monotonic_ms() / 1000;

            while !stop.load(Ordering::Relaxed) {
                let wake_seq = wake.seq();
                let now_sec = monotonic_ms() / 1000;
                let cfg = shared
                    .config
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();

                let has_health_targets = cfg.sites.iter().any(|s| {
                    s.enabled
                        && matches!(s.mode, SiteMode::Proxy | SiteMode::TlsPassthrough)
                        && (!s.upstreams.is_empty() || !s.backup_upstreams.is_empty())
                });

                // 1. Upstream health probes every HEALTH_INTERVAL_SEC.
                if has_health_targets && now_sec.saturating_sub(last_health_sec) >= HEALTH_INTERVAL_SEC
                {
                    last_health_sec = now_sec;
                    for s in &cfg.sites {
                        if !s.enabled
                            || !matches!(s.mode, SiteMode::Proxy | SiteMode::TlsPassthrough)
                        {
                            continue;
                        }
                        for u in s.upstreams.iter().chain(s.backup_upstreams.iter()) {
                            if stop.load(Ordering::Relaxed) {
                                return;
                            }
                            let healthy = probe_upstream_health(u, &s.health_path);
                            shared.metrics.set_upstream_health(&s.id, u, healthy);
                        }
                    }
                }

                let has_acme_targets =
                    cfg.global.acme_auto_renew && cfg.acme.iter().any(|a| a.enabled);

                // 2. 12-hour ACME auto-renewal check.
                if has_acme_targets
                    && now_sec.saturating_sub(last_acme_sec) >= ACME_CHECK_INTERVAL_SEC
                {
                    last_acme_sec = now_sec;
                    let now_epoch = realtime_sec();
                    let certs_root = resolve_sysroot_path(sysroot.as_deref(), &cfg.global.certs_dir);
                    let mut renewed_any = false;
                    for a in &cfg.acme {
                        if !a.enabled {
                            continue;
                        }
                        let chain = certs_root.join(&a.id).join("fullchain.pem");
                        let exp = read_cert_expiry_epoch(&chain).unwrap_or(a.expires_at);
                        let window = (a.renew_before_days as u64).saturating_mul(86_400);
                        if exp == 0 || exp.saturating_sub(now_epoch) < window {
                            if let Ok(rep) = acme::issue_cert(&a.id, sysroot.as_deref()) {
                                if rep.ok {
                                    renewed_any = true;
                                }
                            }
                        }
                    }
                    if renewed_any {
                        RELOAD_FLAG.store(true, Ordering::SeqCst);
                        if let Some(ref f) = ext_reload {
                            f.store(true, Ordering::SeqCst);
                        }
                        notify_signal_pipe();
                    }
                }

                if stop.load(Ordering::Relaxed) {
                    return;
                }

                // Sleep directly until the next scheduled health/ACME check (or indefinitely
                // when neither is enabled), waking immediately on reload or shutdown.
                let now_after = monotonic_ms() / 1000;
                let mut wait_sec: Option<u64> = None;
                if has_health_targets {
                    let rem = HEALTH_INTERVAL_SEC
                        .saturating_sub(now_after.saturating_sub(last_health_sec))
                        .max(1);
                    wait_sec = Some(rem);
                }
                if has_acme_targets {
                    let rem = ACME_CHECK_INTERVAL_SEC
                        .saturating_sub(now_after.saturating_sub(last_acme_sec))
                        .max(1);
                    wait_sec = Some(wait_sec.map_or(rem, |cur| cur.min(rem)));
                }
                wake.wait_since(wake_seq, wait_sec.map(Duration::from_secs));
            }
        })
        .ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DefaultAction, GateGlobal, SiteConfig};
    use crate::metrics::query_daemon_metrics_json;
    use crate::sni_mux::build_test_client_hello;
    use ferro_common::json::JsonValue;
    use std::fs;
    use std::io::{Read, Write};
    use std::net::Shutdown;

    fn pick_free_port() -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    }

    #[test]
    fn disabled_config_exits_immediately_with_zero_resources() {
        let tmp = PathBuf::from(format!(
            "/tmp/fg-disabled-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let rc = run_daemon(Some(&tmp));
        assert_eq!(rc, 0);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn end_to_end_mux_daemon_ssh_tls_passthrough_http_waf_and_uds_metrics() {
        let tmp = PathBuf::from(format!(
            "/tmp/fg-daemon-e2e-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        fs::create_dir_all(&tmp).unwrap();

        // 1. Mock SSH upstream
        let ssh_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let ssh_port = ssh_srv.local_addr().unwrap().port();
        let ssh_th = thread::spawn(move || {
            let (mut s, _) = ssh_srv.accept().unwrap();
            let mut buf = Vec::new();
            s.read_to_end(&mut buf).unwrap();
            assert_eq!(&buf, b"SSH-2.0-OpenSSH_9.6\r\n");
            s.write_all(b"SSH-2.0-FerroDropbear\r\n").unwrap();
        });

        // 2. Mock TLS SNI passthrough upstream (receives raw untouched ClientHello; ignores empty health probes!)
        let tls_up_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let tls_up_port = tls_up_srv.local_addr().unwrap().port();
        let expected_hello = build_test_client_hello(Some("vault.ferro.test"));
        let expected_hello_bg = expected_hello.clone();
        let tls_up_th = thread::spawn(move || {
            let deadline = monotonic_ms() + 8000;
            while monotonic_ms() < deadline {
                let Ok((mut s, _)) = tls_up_srv.accept() else {
                    break;
                };
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
                if buf.is_empty() {
                    // Empty TCP connect from background health prober; wait for real TLS passthrough.
                    continue;
                }
                assert_eq!(buf, expected_hello_bg);
                s.write_all(b"RAW_TLS_SERVER_HELLO").unwrap();
                break;
            }
        });

        // 3. Mock HTTP backend
        let http_up_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_up_port = http_up_srv.local_addr().unwrap().port();
        let http_up_th = thread::spawn(move || {
            // Serve potential health probe + actual HTTP request.
            http_up_srv.set_nonblocking(false).unwrap();
            let deadline = monotonic_ms() + 8000;
            while monotonic_ms() < deadline {
                let Ok((mut s, _)) = http_up_srv.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                let txt = String::from_utf8_lossy(&buf[..n]);
                let resp = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nMUX_HTTP_!";
                let _ = s.write_all(resp.as_bytes());
                if txt.contains("GET /from-mux") {
                    break;
                }
            }
        });

        let mux_port = pick_free_port();
        let mut cfg = GateConfig {
            global: GateGlobal {
                enabled: true,
                max_conns: 64,
                metrics_sock: "/run/ferro/gate.sock".to_string(),
                certs_dir: "/etc/ferro-gate/certs".to_string(),
                acme_auto_renew: false,
            },
            ..GateConfig::default()
        };
        cfg.listeners.push(ListenerConfig {
            id: "mux_main".to_string(),
            name: "Single-Port Mux".to_string(),
            enabled: true,
            listen_addr: "127.0.0.1".to_string(),
            port: mux_port,
            protocol: ListenerProto::Mux,
            default_action: DefaultAction::Drop444,
            mux_ssh_target: format!("127.0.0.1:{ssh_port}"),
            waf_enabled: true,
            waf_rps: 50,
            waf_burst: 50,
            ..ListenerConfig::default()
        });
        cfg.sites.push(SiteConfig {
            id: "vault_pt".to_string(),
            listener_id: "mux_main".to_string(),
            domains: vec!["vault.ferro.test".to_string()],
            mode: SiteMode::TlsPassthrough,
            upstreams: vec![format!("tcp://127.0.0.1:{tls_up_port}")],
            ..SiteConfig::default()
        });
        cfg.sites.push(SiteConfig {
            id: "web_app".to_string(),
            listener_id: "mux_main".to_string(),
            domains: vec!["web.ferro.test".to_string()],
            mode: SiteMode::Proxy,
            upstreams: vec![format!("http://127.0.0.1:{http_up_port}")],
            ..SiteConfig::default()
        });
        cfg.save(Some(&tmp)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let reload = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let reload_bg = reload.clone();
        let tmp_bg = tmp.clone();
        let daemon_th = thread::spawn(move || {
            run_daemon_with_controls(Some(&tmp_bg), stop_bg, reload_bg)
        });

        // Wait for daemon listener to come up.
        let mux_addr = format!("127.0.0.1:{mux_port}");
        let mut ready = false;
        for _ in 0..40 {
            if TcpStream::connect(&mux_addr).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "daemon mux listener did not start in time");

        // Test 1: SSH mux raw relay
        {
            let mut cli = TcpStream::connect(&mux_addr).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            cli.write_all(b"SSH-2.0-OpenSSH_9.6\r\n").unwrap();
            cli.shutdown(Shutdown::Write).unwrap();
            let mut out = Vec::new();
            cli.read_to_end(&mut out).unwrap();
            assert_eq!(&out, b"SSH-2.0-FerroDropbear\r\n");
        }

        // Test 2: TLS SNI passthrough raw relay
        {
            let mut cli = TcpStream::connect(&mux_addr).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            cli.write_all(&expected_hello).unwrap();
            cli.shutdown(Shutdown::Write).unwrap();
            let mut out = Vec::new();
            cli.read_to_end(&mut out).unwrap();
            assert_eq!(&out, b"RAW_TLS_SERVER_HELLO");
        }

        // Test 3: Plain HTTP proxy on same mux port
        {
            let mut cli = TcpStream::connect(&mux_addr).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            cli.write_all(
                b"GET /from-mux HTTP/1.1\r\nHost: web.ferro.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut out = Vec::new();
            cli.read_to_end(&mut out).unwrap();
            let s = String::from_utf8_lossy(&out);
            assert!(s.starts_with("HTTP/1.1 200 OK"), "got: {s}");
            assert!(s.ends_with("MUX_HTTP_!"));
        }

        // Test 4: WAF blocks `/.env` on same mux port
        {
            let mut cli = TcpStream::connect(&mux_addr).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            cli.write_all(
                b"GET /.env HTTP/1.1\r\nHost: web.ferro.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut out = Vec::new();
            cli.read_to_end(&mut out).unwrap();
            let s = String::from_utf8_lossy(&out);
            assert!(s.starts_with("HTTP/1.1 403 Forbidden"), "got: {s}");
        }

        // Test 5: Live UDS metrics JSON reflects all requests!
        let sock_path = resolve_sysroot_path(Some(&tmp), "/run/ferro/gate.sock");
        let raw_json =
            query_daemon_metrics_json(&sock_path).expect("UDS metrics socket should respond");
        let parsed = JsonValue::parse(&raw_json).expect("metrics must be valid JSON");
        assert!(parsed.get_u64("total_requests").unwrap_or(0) >= 4);
        assert!(parsed.get_u64("waf_blocked_total").unwrap_or(0) >= 1);
        assert_eq!(parsed.get_array("sparkline_qps_60s").unwrap().len(), 60);

        // Test 6: Hot-reload adds a Fixed site without restarting daemon!
        cfg.sites.push(SiteConfig {
            id: "reloaded_fixed".to_string(),
            listener_id: "mux_main".to_string(),
            domains: vec!["reloaded.ferro.test".to_string()],
            mode: SiteMode::Fixed,
            fixed_status: 200,
            fixed_body: "HOT_RELOADED_OK".to_string(),
            ..SiteConfig::default()
        });
        cfg.save(Some(&tmp)).unwrap();
        reload.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(250));

        {
            let mut cli = TcpStream::connect(&mux_addr).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            cli.write_all(
                b"GET / HTTP/1.1\r\nHost: reloaded.ferro.test\r\nConnection: close\r\n\r\n",
            )
            .unwrap();
            let mut out = Vec::new();
            cli.read_to_end(&mut out).unwrap();
            let s = String::from_utf8_lossy(&out);
            assert!(s.starts_with("HTTP/1.1 200 OK"), "got: {s}");
            assert!(s.ends_with("HOT_RELOADED_OK"));
        }

        // Shutdown daemon cleanly.
        stop.store(true, Ordering::SeqCst);
        assert_eq!(daemon_th.join().unwrap(), 0);
        ssh_th.join().unwrap();
        tls_up_th.join().unwrap();
        http_up_th.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn active_conns_cap_rejects_excess_and_releases_on_drop() {
        let ctr = Arc::new(AtomicU32::new(0));
        let g1 = try_acquire_conn(&ctr, 2).expect("conn 1 allowed");
        let g2 = try_acquire_conn(&ctr, 2).expect("conn 2 allowed");
        assert!(try_acquire_conn(&ctr, 2).is_none(), "conn 3 must be rejected");
        assert_eq!(ctr.load(Ordering::Relaxed), 2);
        drop(g1);
        assert_eq!(ctr.load(Ordering::Relaxed), 1);
        let g3 = try_acquire_conn(&ctr, 2).expect("conn 3 allowed after release");
        drop(g2);
        drop(g3);
        assert_eq!(ctr.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn end_to_end_mux_tls_termination_sets_x_forwarded_proto_https() {
        if !crate::tls_dyn::probe_tls_capabilities().libssl_available {
            return;
        }
        let tmp = PathBuf::from(format!(
            "/tmp/fg-mux-tls-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        let cert_dir = tmp.join("etc/ferro-gate/certs/muxcert");
        fs::create_dir_all(&cert_dir).unwrap();
        let gen = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "10",
                "-subj",
                "/CN=tls.ferro.test",
                "-keyout",
            ])
            .arg(cert_dir.join("privkey.pem"))
            .arg("-out")
            .arg(cert_dir.join("fullchain.pem"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !gen.map(|s| s.success()).unwrap_or(false) {
            let _ = fs::remove_dir_all(&tmp);
            return;
        }

        let up_srv = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_port = up_srv.local_addr().unwrap().port();
        let up_th = thread::spawn(move || {
            let deadline = monotonic_ms() + 8000;
            while monotonic_ms() < deadline {
                let Ok((mut s, _)) = up_srv.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = s.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    continue;
                }
                let txt = String::from_utf8_lossy(&buf[..n]);
                let is_https = txt.to_ascii_lowercase().contains("x-forwarded-proto: https");
                let body = format!("TLS_BACKEND:https={is_https}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
                if txt.contains("GET /tls-check") {
                    break;
                }
            }
        });

        let mux_port = pick_free_port();
        let mut cfg = GateConfig {
            global: GateGlobal {
                enabled: true,
                max_conns: 32,
                metrics_sock: "/run/ferro/gate.sock".to_string(),
                certs_dir: "/etc/ferro-gate/certs".to_string(),
                acme_auto_renew: false,
            },
            ..GateConfig::default()
        };
        cfg.acme.push(crate::config::AcmeConfig {
            id: "muxcert".to_string(),
            domains: vec!["tls.ferro.test".to_string()],
            ..crate::config::AcmeConfig::default()
        });
        cfg.listeners.push(ListenerConfig {
            id: "mux_tls".to_string(),
            enabled: true,
            listen_addr: "127.0.0.1".to_string(),
            port: mux_port,
            protocol: ListenerProto::Mux,
            tls_cert_id: "muxcert".to_string(),
            waf_enabled: false,
            ..ListenerConfig::default()
        });
        cfg.sites.push(SiteConfig {
            id: "tls_app".to_string(),
            listener_id: "mux_tls".to_string(),
            domains: vec!["tls.ferro.test".to_string()],
            mode: SiteMode::Proxy,
            upstreams: vec![format!("http://127.0.0.1:{up_port}")],
            tls_cert_id: "muxcert".to_string(),
            ..SiteConfig::default()
        });
        cfg.save(Some(&tmp)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let reload = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let reload_bg = reload.clone();
        let tmp_bg = tmp.clone();
        let daemon_th = thread::spawn(move || {
            run_daemon_with_controls(Some(&tmp_bg), stop_bg, reload_bg)
        });

        let mux_addr = format!("127.0.0.1:{mux_port}");
        for _ in 0..40 {
            if TcpStream::connect(&mux_addr).is_ok() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }

        let mut cli = std::process::Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &mux_addr,
                "-servername",
                "tls.ferro.test",
                "-quiet",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = cli.stdin.take() {
            let _ = stdin.write_all(
                b"GET /tls-check HTTP/1.1\r\nHost: tls.ferro.test\r\nConnection: close\r\n\r\n",
            );
        }
        let out = cli.wait_with_output().unwrap();
        let body = String::from_utf8_lossy(&out.stdout);
        assert!(
            body.contains("TLS_BACKEND:https=true"),
            "expected TLS termination + X-Forwarded-Proto: https, got:\n{body}"
        );

        stop.store(true, Ordering::SeqCst);
        assert_eq!(daemon_th.join().unwrap(), 0);
        up_th.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn tcp_listener_sets_so_reuseport_for_stun_port_sharing() {
        let port = pick_free_port();
        let l1 = bind_tcp_listener("127.0.0.1", port).expect("first SO_REUSEPORT bind");
        // Second listener on the exact same IP:port (like a TCP STUN keepalive socket) must succeed.
        let l2 = bind_tcp_listener("127.0.0.1", port)
            .expect("second SO_REUSEPORT bind on same port must succeed without EADDRINUSE");
        assert_eq!(l1.local_addr().unwrap().port(), port);
        assert_eq!(l2.local_addr().unwrap().port(), port);
    }

    #[test]
    fn stalled_tls_handshake_releases_active_conn_slot() {
        if !crate::tls_dyn::probe_tls_capabilities().libssl_available {
            return;
        }
        let tmp = PathBuf::from(format!(
            "/tmp/fg-stall-slot-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        let cert_dir = tmp.join("stallslot");
        fs::create_dir_all(&cert_dir).unwrap();
        let gen = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "10",
                "-subj",
                "/CN=slot.ferro.test",
                "-keyout",
            ])
            .arg(cert_dir.join("privkey.pem"))
            .arg("-out")
            .arg(cert_dir.join("fullchain.pem"))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
        if !gen.map(|s| s.success()).unwrap_or(false) {
            let _ = fs::remove_dir_all(&tmp);
            return;
        }

        let mut cfg = GateConfig::default();
        cfg.acme.push(crate::config::AcmeConfig {
            id: "stallslot".to_string(),
            domains: vec!["slot.ferro.test".to_string()],
            ..crate::config::AcmeConfig::default()
        });
        let store = Arc::new(RwLock::new(CertStore::load_from_dir(&cfg, &tmp)));
        let active_conns = Arc::new(AtomicU32::new(0));

        let listener = bind_tcp_listener("127.0.0.1", pick_free_port()).unwrap();
        let addr = listener.local_addr().unwrap();

        let cli_th = thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            let _ = c.write_all(&[0x16u8, 0x03, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0xFC]);
            thread::sleep(Duration::from_millis(600));
        });

        let (sock, _) = listener.accept().unwrap();
        let guard = try_acquire_conn(&active_conns, 1).expect("slot acquired");
        assert_eq!(active_conns.load(Ordering::Relaxed), 1);
        let ac_bg = active_conns.clone();
        let store_bg = store.clone();
        let worker = thread::spawn(move || {
            let _g = guard;
            let res = TlsStream::accept_with_timeout(
                &store_bg,
                sock,
                Some("stallslot"),
                None,
                Duration::from_millis(250),
            );
            assert!(res.is_err());
        });

        worker.join().unwrap();
        assert_eq!(
            ac_bg.load(Ordering::Relaxed),
            0,
            "active_conns slot MUST be released after stalled ClientHello timeout"
        );
        cli_th.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn reload_bind_before_close_keeps_old_listener_and_retries_transient_failure() {
        let tmp = PathBuf::from(format!(
            "/tmp/fg-bind-retry-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        fs::create_dir_all(&tmp).unwrap();

        let port_a = pick_free_port();
        let port_b = pick_free_port();
        assert_ne!(port_a, port_b);

        let mut cfg = GateConfig {
            global: GateGlobal {
                enabled: true,
                max_conns: 32,
                metrics_sock: "/run/ferro/gate.sock".to_string(),
                certs_dir: "/etc/ferro-gate/certs".to_string(),
                acme_auto_renew: false,
            },
            ..GateConfig::default()
        };
        cfg.listeners.push(ListenerConfig {
            id: "mux_main".to_string(),
            enabled: true,
            listen_addr: "127.0.0.1".to_string(),
            port: port_a,
            protocol: ListenerProto::Http,
            default_action: DefaultAction::Drop444,
            ..ListenerConfig::default()
        });
        cfg.sites.push(SiteConfig {
            id: "fixed_ok".to_string(),
            listener_id: "mux_main".to_string(),
            domains: vec!["ok.ferro.test".to_string()],
            mode: SiteMode::Fixed,
            fixed_status: 200,
            fixed_body: "ALIVE".to_string(),
            ..SiteConfig::default()
        });
        cfg.save(Some(&tmp)).unwrap();

        let stop = Arc::new(AtomicBool::new(false));
        let reload = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let reload_bg = reload.clone();
        let tmp_bg = tmp.clone();
        let th = thread::spawn(move || run_daemon_with_controls(Some(&tmp_bg), stop_bg, reload_bg));

        let addr_a = format!("127.0.0.1:{port_a}");
        let addr_b = format!("127.0.0.1:{port_b}");
        let mut ready = false;
        for _ in 0..40 {
            if TcpStream::connect(&addr_a).is_ok() {
                ready = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(ready, "initial listener on port_a failed to start");

        // Occupy port_b exclusively so reload bind on port_b fails transiently
        let blocker = TcpListener::bind(&addr_b).unwrap();
        cfg.listeners[0].port = port_b;
        cfg.save(Some(&tmp)).unwrap();
        reload.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(300));

        // Old listener on port_a MUST remain alive and serving HTTP requests!
        {
            let mut cli = TcpStream::connect(&addr_a).unwrap();
            cli.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            cli.write_all(b"GET / HTTP/1.1\r\nHost: ok.ferro.test\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut out = Vec::new();
            cli.read_to_end(&mut out).unwrap();
            assert!(String::from_utf8_lossy(&out).ends_with("ALIVE"));
        }

        // Release port_b -> backoff retry binds port_b and closes port_a cleanly!
        drop(blocker);
        let mut rebound = false;
        for _ in 0..40 {
            if let Ok(mut cli) = TcpStream::connect(&addr_b) {
                let _ = cli.set_read_timeout(Some(Duration::from_secs(2)));
                if cli
                    .write_all(b"GET / HTTP/1.1\r\nHost: ok.ferro.test\r\nConnection: close\r\n\r\n")
                    .is_ok()
                {
                    let mut out = Vec::new();
                    let _ = cli.read_to_end(&mut out);
                    if String::from_utf8_lossy(&out).ends_with("ALIVE") {
                        rebound = true;
                        break;
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        assert!(rebound, "listener failed to bind port_b via backoff retry");

        stop.store(true, Ordering::SeqCst);
        assert_eq!(th.join().unwrap(), 0);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn independent_stun_worker_resets_keepalive_timer_on_sighup_reload() {
        use std::net::UdpSocket;
        let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
        let srv_addr = srv.local_addr().unwrap();
        srv.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let probes = Arc::new(AtomicU32::new(0));
        let probes_bg = probes.clone();
        let srv_th = thread::spawn(move || {
            let mut buf = [0u8; 256];
            for _ in 0..2 {
                let Ok((n, peer)) = srv.recv_from(&mut buf) else {
                    break;
                };
                if n >= 20 {
                    probes_bg.fetch_add(1, Ordering::Relaxed);
                    let mut tx_id = [0u8; 12];
                    tx_id.copy_from_slice(&buf[8..20]);
                    let resp = crate::stun::build_test_binding_response_for_tests(
                        tx_id,
                        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9)), 44444),
                    );
                    let _ = srv.send_to(&resp, peer);
                }
            }
        });

        let tmp = PathBuf::from(format!(
            "/tmp/fg-stun-reset-{}-{}",
            std::process::id(),
            monotonic_ms()
        ));
        fs::create_dir_all(&tmp).unwrap();
        let mut cfg = GateConfig {
            global: GateGlobal {
                enabled: true,
                max_conns: 32,
                metrics_sock: "/run/ferro/gate.sock".to_string(),
                certs_dir: "/etc/ferro-gate/certs".to_string(),
                acme_auto_renew: false,
            },
            ..GateConfig::default()
        };
        let probe_udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        let udp_listen_port = probe_udp.local_addr().unwrap().port();
        drop(probe_udp);
        cfg.stuns.push(crate::config::StunConfig {
            id: "s_reset".to_string(),
            enabled: true,
            protocol: crate::config::StunProto::Udp,
            listen_port: udp_listen_port,
            stun_server: srv_addr.to_string(),
            keepalive_sec: 300, // very long timer: ONLY SIGHUP reset should fire probe #2 promptly!
            sync_fw4: false,
            ..crate::config::StunConfig::default()
        });
        cfg.save(Some(&tmp)).unwrap();

        let shared = Arc::new(DaemonShared {
            config: Arc::new(RwLock::new(Arc::new(cfg))),
            cert_store: Arc::new(RwLock::new(CertStore::empty())),
            waf: Arc::new(WafEngine::new()),
            metrics: Arc::new(MetricsHub::new()),
            active_conns: Arc::new(AtomicU32::new(0)),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let stun_reset = Arc::new(AtomicBool::new(false));
        let h = spawn_stun_worker(shared, Some(tmp.clone()), stop.clone(), stun_reset.clone()).unwrap();

        // Wait for initial probe #1
        for _ in 0..30 {
            if probes.load(Ordering::Relaxed) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(probes.load(Ordering::Relaxed), 1);

        // Simulate SIGHUP reload resetting STUN timer -> probe #2 fires immediately despite 300s interval!
        stun_reset.store(true, Ordering::SeqCst);
        for _ in 0..30 {
            if probes.load(Ordering::Relaxed) >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(probes.load(Ordering::Relaxed), 2);

        stop.store(true, Ordering::SeqCst);
        h.join().unwrap();
        srv_th.join().unwrap();
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn event_driven_wake_signal_and_listener_wake_pipe_stop_promptly() {
        // 1. WakeSignal wakes an indefinitely sleeping background worker immediately (<200ms)
        let wake = Arc::new(WakeSignal::new());
        let stop = Arc::new(AtomicBool::new(false));
        let shared = Arc::new(DaemonShared {
            config: Arc::new(RwLock::new(Arc::new(GateConfig::default()))),
            cert_store: Arc::new(RwLock::new(CertStore::empty())),
            waf: Arc::new(WafEngine::new()),
            metrics: Arc::new(MetricsHub::new()),
            active_conns: Arc::new(AtomicU32::new(0)),
        });
        let bg = spawn_background_worker(
            shared.clone(),
            None,
            stop.clone(),
            None,
            wake.clone(),
        )
        .unwrap();
        let stun_reset = Arc::new(AtomicBool::new(false));
        let stun_wake = Arc::new(WakeSignal::new());
        let stun_bg = spawn_stun_worker_with_wake(
            shared.clone(),
            None,
            stop.clone(),
            stun_reset,
            Some(stun_wake.clone()),
        )
        .unwrap();

        // 2. Listener accept loop sleeps at poll(-1) and exits immediately on WakePipe notify
        let tcp = bind_tcp_listener("127.0.0.1", pick_free_port()).unwrap();
        tcp.set_nonblocking(true).unwrap();
        let l_stop = Arc::new(AtomicBool::new(false));
        let l_wake = Arc::new(WakePipe::open().expect("WakePipe::open"));
        let acc = thread::spawn({
            let l_stop = l_stop.clone();
            let l_wake = l_wake.clone();
            let stop = stop.clone();
            move || {
                run_listener_accept_loop(
                    tcp,
                    "idle_acc".to_string(),
                    shared,
                    stop,
                    l_stop,
                    Some(l_wake),
                );
            }
        });

        thread::sleep(Duration::from_millis(30));
        let t0 = monotonic_ms();
        stop.store(true, Ordering::SeqCst);
        l_stop.store(true, Ordering::SeqCst);
        l_wake.notify();
        wake.notify();
        stun_wake.notify();
        acc.join().unwrap();
        bg.join().unwrap();
        stun_bg.join().unwrap();
        let elapsed = monotonic_ms().saturating_sub(t0);
        assert!(
            elapsed < 500,
            "event-driven shutdown must complete immediately, took {elapsed}ms"
        );
    }
}
