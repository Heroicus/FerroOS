// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven `ferro-npu-proxy watch` supervisor (`SIGUSR1` self-pipe + hotplug `event`)
//! with 750 ms WAN-flap debounce, seeded startup state (zero Tick #1 `npu0` teardown),
//! guaranteed `OP_UPDATE` on PPPoE/WAN redial BEFORE latching `last_wan`, 3-miss fail-open
//! (`DegradedBypass`), and automatic restoration.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::raw::{c_int, c_void};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};

use ferro_common::atomic_io;
use ferro_sys::libc_ffi::{
    close, fcntl, kill, poll, pollfd, read, signal, write, EINTR, F_GETFL, F_SETFL, O_NONBLOCK,
    POLLIN, SIGINT, SIGTERM, SIGUSR1,
};

use crate::status::ENABLED_FLAG;
use crate::sys::{resolve_root, Clock, CmdRunner, RealCmdRunner, SystemClock};

pub const WATCH_PID_FILE: &str = "/var/run/ferro-npu-proxy.pid";
pub const EVENT_STAMP_FILE: &str = "/var/run/ferro-npu-proxy.event";
pub const DEBOUNCE_MS: u64 = 750;
pub const HEARTBEAT_INTERVAL_MS: u64 = 25_000;
pub const FAILOVER_MISS_THRESHOLD: u8 = 3;
pub const BACKOFF_SCHEDULE_MS: [u64; 5] = [2_000, 4_000, 8_000, 16_000, 30_000];

const F_GETFD: c_int = 1;
const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
}

static SIG_PIPE_WR: AtomicI32 = AtomicI32::new(-1);

extern "C" fn handle_sigusr1(_sig: c_int) {
    let fd = SIG_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b: u8 = b'U';
        unsafe {
            let _ = write(fd, &b as *const u8 as *const c_void, 1);
        }
    }
}

extern "C" fn handle_sigterm(_sig: c_int) {
    let fd = SIG_PIPE_WR.load(Ordering::Relaxed);
    if fd >= 0 {
        let b: u8 = b'Q';
        unsafe {
            let _ = write(fd, &b as *const u8 as *const c_void, 1);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    Disabled,
    WaitingWan,
    Active,
    DegradedBypass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanProbe {
    pub enabled: bool,
    pub wan_ready: bool,
    pub wan_v4: Option<Ipv4Addr>,
    pub wan_v6: Option<Ipv6Addr>,
    /// True if `npu0` already exists in the kernel with the configured carrier.
    pub tunnel_present: bool,
}

pub trait WatchOps {
    fn check_wan(&mut self) -> WanProbe;
    fn update_tunnel_endpoint(&mut self) -> Result<(), String>;
    /// Send authenticated heartbeat; `force_update=true` sends `OP_UPDATE` (`op=1`),
    /// `false` sends `OP_PING` (`op=2`). When `refresh_cgnat_port=true`, clears any
    /// stale pre-redial `observed_port` and probes directly from `local_udp_port`
    /// (`FLAG_USE_OBS_PORT`) while kernel FOU is unbound (always rebinding FOU on exit).
    fn send_heartbeat(&mut self, force_update: bool, refresh_cgnat_port: bool) -> Option<u64>;
    fn enter_degraded_bypass(&mut self, reason: &str) -> Result<(), String>;
    fn exit_degraded_bypass(&mut self) -> Result<(), String>;
    fn sync_clash_if_changed(&mut self);
    fn wan_session_tag(&mut self) -> Option<String> {
        None
    }
}

/// Deterministic supervisor state machine (unit-tested with mock `WatchOps`).
pub struct WatchMachine {
    state: WatchState,
    debounce_until_ms: Option<u64>,
    next_hb_ms: u64,
    consecutive_misses: u8,
    backoff_step: usize,
    last_wan_v4: Option<Ipv4Addr>,
    last_wan_v6: Option<Ipv6Addr>,
    last_session_tag: Option<String>,
    pending_session_refresh: bool,
}

impl Default for WatchMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchMachine {
    pub fn new() -> Self {
        Self::new_seeded(None, None, false)
    }

    /// Seed initial WAN IP & active state when `npu0` is already up so Tick #1 never
    /// triggers a spurious `ip link del npu0` or unbinds `@ft` hardware offload!
    pub fn new_seeded(
        last_wan_v4: Option<Ipv4Addr>,
        last_wan_v6: Option<Ipv6Addr>,
        initial_active: bool,
    ) -> Self {
        Self::new_seeded_with_failover(last_wan_v4, last_wan_v6, initial_active, false)
    }

    /// Seed initial state including persisted `failover_active` so a restarted watcher resumes
    /// directly in `DegradedBypass` instead of skipping route + DNS restoration!
    pub fn new_seeded_with_failover(
        last_wan_v4: Option<Ipv4Addr>,
        last_wan_v6: Option<Ipv6Addr>,
        initial_active: bool,
        failover_active: bool,
    ) -> Self {
        if failover_active {
            return Self {
                state: WatchState::DegradedBypass,
                debounce_until_ms: Some(0),
                next_hb_ms: 0,
                consecutive_misses: FAILOVER_MISS_THRESHOLD,
                backoff_step: 0,
                last_wan_v4,
                last_wan_v6,
                last_session_tag: None,
                pending_session_refresh: true,
            };
        }
        Self {
            state: if initial_active {
                WatchState::Active
            } else {
                WatchState::WaitingWan
            },
            debounce_until_ms: if initial_active { None } else { Some(0) },
            next_hb_ms: 0,
            consecutive_misses: 0,
            backoff_step: 0,
            last_wan_v4,
            last_wan_v6,
            last_session_tag: None,
            pending_session_refresh: !initial_active,
        }
    }

    pub fn state(&self) -> WatchState {
        self.state
    }

    pub fn consecutive_misses(&self) -> u8 {
        self.consecutive_misses
    }

    pub fn last_wan_v4(&self) -> Option<Ipv4Addr> {
        self.last_wan_v4
    }

    pub fn last_wan_v6(&self) -> Option<Ipv6Addr> {
        self.last_wan_v6
    }

    pub fn on_net_event(&mut self, now_ms: u64) {
        if self.state == WatchState::Disabled {
            return;
        }
        self.backoff_step = 0;
        self.pending_session_refresh = true;
        self.debounce_until_ms = Some(now_ms.saturating_add(DEBOUNCE_MS));
    }

    /// Execute one supervisor tick at monotonic `now_ms`.
    pub fn tick(&mut self, now_ms: u64, ops: &mut dyn WatchOps) {
        if let Some(due) = self.debounce_until_ms {
            if now_ms < due {
                return;
            }
            self.debounce_until_ms = None;
            self.reconcile(now_ms, true, ops);
            return;
        }
        if now_ms >= self.next_hb_ms {
            self.reconcile(now_ms, false, ops);
        }
    }

    /// Compute poll timeout in milliseconds until the next scheduled debounce or heartbeat.
    pub fn next_wait_ms(&self, now_ms: u64) -> i32 {
        let target = match self.debounce_until_ms {
            Some(due) => due,
            None => self.next_hb_ms,
        };
        let rem = target.saturating_sub(now_ms).clamp(100, 5_000);
        rem as i32
    }

    fn reconcile(&mut self, now_ms: u64, net_event: bool, ops: &mut dyn WatchOps) {
        // 1. Inspect WAN state FIRST before probing so periodic PPPoE redials detect
        //    `ip_changed` and send `OP_UPDATE` (`op=1`) instead of `OP_PING` (`op=2`)!
        let w = ops.check_wan();
        if !w.enabled {
            self.state = WatchState::Disabled;
            return;
        }
        if !w.wan_ready {
            self.pending_session_refresh = true;
            if self.state == WatchState::Active {
                let _ = ops.enter_degraded_bypass("WAN 链路中断，已自动旁路直连");
                self.state = WatchState::DegradedBypass;
            } else if self.state != WatchState::DegradedBypass {
                self.state = WatchState::WaitingWan;
            }
            self.schedule_backoff(now_ms);
            return;
        }

        let cur_session_tag = ops.wan_session_tag();
        let session_changed = self.last_session_tag.is_some()
            && cur_session_tag.is_some()
            && cur_session_tag != self.last_session_tag;
        if session_changed {
            self.pending_session_refresh = true;
        }

        let ip_changed = (w.wan_v4.is_some() && w.wan_v4 != self.last_wan_v4)
            || (w.wan_v6.is_some() && w.wan_v6 != self.last_wan_v6);
        let need_tunnel_update =
            ip_changed || !w.tunnel_present || self.state == WatchState::WaitingWan;
        let force_update = net_event
            || ip_changed
            || need_tunnel_update
            || self.pending_session_refresh
            || self.state != WatchState::Active;
        let refresh_cgnat_port =
            net_event || self.pending_session_refresh || ip_changed || !w.tunnel_present || self.state != WatchState::Active;

        // Cold boot (`!w.tunnel_present`): probe `OP_UPDATE` from `local_udp_port` BEFORE
        // `update_tunnel_endpoint()` binds kernel FOU so CGNAT port discovery succeeds without
        // EADDRINUSE, and STILL bring up the tunnel even if the probe times out!
        // Live redial (`w.tunnel_present && ip_changed`): update `npu0` local IP in-place first,
        // then `send_heartbeat(true, true)` clears stale `observed_port`, unbinds FOU -> probes
        // from `local_udp_port` -> unconditionally rebinds FOU!
        let (tunnel_ok, hb_ok) = if !w.tunnel_present {
            let hb = ops.send_heartbeat(force_update, refresh_cgnat_port).is_some();
            let tun = ops.update_tunnel_endpoint().is_ok();
            (tun, hb)
        } else {
            let tun = if need_tunnel_update {
                ops.update_tunnel_endpoint().is_ok()
            } else {
                true
            };
            let hb = if tun {
                ops.send_heartbeat(force_update, refresh_cgnat_port).is_some()
            } else {
                false
            };
            (tun, hb)
        };

        if tunnel_ok && hb_ok {
            if self.state == WatchState::DegradedBypass {
                if ops.exit_degraded_bypass().is_err() {
                    self.schedule_backoff(now_ms);
                    return;
                }
                self.state = WatchState::Active;
            } else {
                self.state = WatchState::Active;
            }
            // ONLY latch `last_wan_v4/v6` & clear pending refresh AFTER the VPS confirmed
            // `OP_UPDATE` and (when recovering) routes + DNS restoration succeeded!
            self.last_wan_v4 = w.wan_v4;
            self.last_wan_v6 = w.wan_v6;
            if cur_session_tag.is_some() {
                self.last_session_tag = cur_session_tag;
            }
            self.pending_session_refresh = false;
            self.consecutive_misses = 0;
            self.backoff_step = 0;
            ops.sync_clash_if_changed();
            self.next_hb_ms = now_ms.saturating_add(HEARTBEAT_INTERVAL_MS);
        } else {
            self.consecutive_misses = self.consecutive_misses.saturating_add(1);
            if self.consecutive_misses >= FAILOVER_MISS_THRESHOLD
                && self.state != WatchState::DegradedBypass
            {
                let _ = ops.enter_degraded_bypass("VPS 连续 3 次心跳超时，已自动旁路直连防断网");
                self.state = WatchState::DegradedBypass;
            }
            self.schedule_backoff(now_ms);
        }
    }

    fn schedule_backoff(&mut self, now_ms: u64) {
        let delay = BACKOFF_SCHEDULE_MS[self.backoff_step.min(BACKOFF_SCHEDULE_MS.len() - 1)];
        self.backoff_step = (self.backoff_step + 1).min(BACKOFF_SCHEDULE_MS.len() - 1);
        self.next_hb_ms = now_ms.saturating_add(delay);
    }
}

/// Signal the running `ferro-npu-proxy watch` daemon (via PID file) with `SIGUSR1` or `SIGTERM`.
pub fn signal_watch_daemon(root: &Path, sig: c_int) -> bool {
    let pid_path = resolve_root(root, WATCH_PID_FILE);
    let Ok(raw) = fs::read_to_string(&pid_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<i32>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    unsafe { kill(pid, sig) == 0 }
}

/// Non-blocking hotplug trigger (`ferro-npu-proxy event --action A --iface I`):
/// wakes the running `watch` supervisor via `SIGUSR1` (which calls `WatchMachine::on_net_event`),
/// or starts the procd init service if enabled but not yet running.
pub fn cmd_event(root: &Path, action: &str, iface: &str) -> Result<String, String> {
    if !resolve_root(root, ENABLED_FLAG).exists() {
        return Ok("disabled; ignored event".to_string());
    }
    let stamp = format!("action={action} iface={iface}\n");
    let _ = atomic_io::write_atomic_str(&resolve_root(root, EVENT_STAMP_FILE), &stamp, 0o644);
    if signal_watch_daemon(root, SIGUSR1) {
        return Ok(format!("signaled watch daemon (action={action} iface={iface})"));
    }
    let init_path = resolve_root(root, "/etc/init.d/ferro-npu-proxy");
    if crate::sys::is_live_root(root) && init_path.exists() {
        let _ = RealCmdRunner.run("/etc/init.d/ferro-npu-proxy", &["start"], 5_000);
        return Ok(format!("started procd watch service (action={action} iface={iface})"));
    }
    Ok(format!("recorded event (action={action} iface={iface})"))
}

fn set_nonblock_cloexec(fd: c_int) {
    unsafe {
        let fl = fcntl(fd, F_GETFL, 0);
        if fl >= 0 {
            let _ = fcntl(fd, F_SETFL, fl | O_NONBLOCK);
        }
        let fdf = fcntl(fd, F_GETFD, 0);
        if fdf >= 0 {
            let _ = fcntl(fd, F_SETFD, fdf | FD_CLOEXEC);
        }
    }
}

/// Run the live procd-managed `ferro-npu-proxy watch` supervisor loop with self-pipe
/// `SIGUSR1` (hotplug -> `on_net_event`) and `SIGTERM`/`SIGINT` clean exit.
pub fn run_watch_loop(
    root: &Path,
    wm: &mut WatchMachine,
    ops: &mut dyn WatchOps,
) -> Result<(), String> {
    let mut fds = [-1 as c_int; 2];
    if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
        return Err("failed creating signal self-pipe".to_string());
    }
    let (rd_fd, wr_fd) = (fds[0], fds[1]);
    set_nonblock_cloexec(rd_fd);
    set_nonblock_cloexec(wr_fd);
    SIG_PIPE_WR.store(wr_fd, Ordering::Relaxed);
    unsafe {
        signal(SIGUSR1, handle_sigusr1 as *const () as usize);
        signal(SIGTERM, handle_sigterm as *const () as usize);
        signal(SIGINT, handle_sigterm as *const () as usize);
    }

    let pid_path = resolve_root(root, WATCH_PID_FILE);
    let _ = atomic_io::write_atomic_str(&pid_path, &format!("{}\n", std::process::id()), 0o644);

    let clock = SystemClock;
    loop {
        let now = clock.now_ms();
        wm.tick(now, ops);
        if wm.state() == WatchState::Disabled {
            break;
        }
        let wait_ms = wm.next_wait_ms(clock.now_ms());
        let mut pfd = pollfd {
            fd: rd_fd,
            events: POLLIN,
            revents: 0,
        };
        let rc = unsafe { poll(&mut pfd as *mut pollfd, 1, wait_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == EINTR {
                continue;
            }
            break;
        }
        if rc > 0 && (pfd.revents & POLLIN) != 0 {
            let mut buf = [0u8; 32];
            let mut stop = false;
            let mut net_ev = false;
            loop {
                let n = unsafe { read(rd_fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
                if n <= 0 {
                    break;
                }
                for &b in &buf[..n as usize] {
                    if b == b'Q' {
                        stop = true;
                    } else if b == b'U' {
                        net_ev = true;
                    }
                }
            }
            if stop {
                break;
            }
            if net_ev {
                wm.on_net_event(clock.now_ms());
            }
        }
    }

    SIG_PIPE_WR.store(-1, Ordering::Relaxed);
    unsafe {
        let _ = close(rd_fd);
        let _ = close(wr_fd);
    }
    let _ = fs::remove_file(&pid_path);
    Ok(())
}
