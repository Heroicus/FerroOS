// SPDX-License-Identifier: GPL-2.0-only
//! CLI entrypoint, single-owner OLT mutex integration (`zwrt_olt::owner_lock`),
//! async-signal-safe `SIGINT`/`SIGTERM` self-pipe wakeup, `poll(2)` daemon event loop,
//! and guaranteed Laser Safety Iron Law shutdown for `zte-fttrd` (`ferro-fttr`).

use std::os::raw::{c_int, c_ulong, c_void};
use std::os::unix::io::RawFd;
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::Arc;

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{UbusClient, DEFAULT_UBUS_SOCK};
use ferro_sys::libc_ffi::{
    close, fcntl, poll, pollfd, read, set_process_name, signal, write, F_GETFL, F_SETFL,
    O_NONBLOCK, POLLIN, SIGINT, SIGPIPE, SIGTERM, SIG_IGN,
};
use zwrt_olt::bus::{LinuxSpiBus, Zx279201Bus};
use zwrt_olt::owner_lock::{acquire_olt_ownership_with_root, env_sysroot, OltControllerStack};

use crate::bosa;
use crate::config;
use crate::ipc::{self, UbusFttrAdapter, UdsRpcServer};
use crate::omci;
use crate::types::{
    log_err, log_info, reg, DriftMode, FttrContext, OnuState, DEFAULT_UDS_SOCK,
    FTTR_LASER_LEASE_FEED_MS, FTTR_LOS_SCAN_MS,
};
use crate::zx201;

const USAGE: &str = "\
Usage: zte-fttrd [--stop-hw | --diag | --reg <addr> [<value>] | call <method> [json] | --help]
Without arguments: run the daemon (started by /etc/init.d/zte-fttrd)
";

// ============================================================================
// Async-Signal-Safe SIGINT/SIGTERM Self-Pipe Wakeup
// ============================================================================

static SIGNAL_WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
}

extern "C" fn handle_shutdown_signal(_sig: c_int) {
    let fd = SIGNAL_WAKE_WRITE_FD.load(Ordering::Relaxed);
    if fd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = write(fd, &byte as *const u8 as *const c_void, 1);
        }
    }
}

fn set_fd_nonblock_cloexec(fd: RawFd) {
    const F_SETFD: c_int = 2;
    const FD_CLOEXEC: c_int = 1;
    unsafe {
        let flags = fcntl(fd, F_GETFL);
        if flags >= 0 {
            let _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
        let _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
}

struct SignalPipeGuard {
    read_fd: RawFd,
    write_fd: RawFd,
}

impl SignalPipeGuard {
    fn install() -> Option<Self> {
        let mut fds: [c_int; 2] = [-1, -1];
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        set_fd_nonblock_cloexec(fds[0]);
        set_fd_nonblock_cloexec(fds[1]);
        SIGNAL_WAKE_WRITE_FD.store(fds[1], Ordering::Release);
        unsafe {
            let _ = signal(SIGPIPE, SIG_IGN);
            let _ = signal(SIGINT, handle_shutdown_signal as *const () as usize);
            let _ = signal(SIGTERM, handle_shutdown_signal as *const () as usize);
        }
        Some(Self {
            read_fd: fds[0],
            write_fd: fds[1],
        })
    }

    fn read_fd(&self) -> RawFd {
        self.read_fd
    }

    fn drain_triggered(&self) -> bool {
        let mut buf = [0u8; 16];
        let mut triggered = false;
        loop {
            let n = unsafe { read(self.read_fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
            if n > 0 {
                triggered = true;
            } else {
                break;
            }
        }
        triggered
    }
}

impl Drop for SignalPipeGuard {
    fn drop(&mut self) {
        SIGNAL_WAKE_WRITE_FD.store(-1, Ordering::Release);
        if self.read_fd >= 0 {
            unsafe {
                close(self.read_fd);
            }
        }
        if self.write_fd >= 0 {
            unsafe {
                close(self.write_fd);
            }
        }
    }
}

// ============================================================================
// Guaranteed Laser Safety Teardown (Laser Safety Iron Law)
// ============================================================================

/// Guaranteed laser-off + lease disarm + GPIO6 low + `fttr_onu_mask=0x00000000` teardown.
pub fn laser_safety_shutdown(ctx: &mut FttrContext) {
    ctx.cancel_pending_relight();
    let _ = zx201::olt_set_laser(ctx, false);
    let _ = zx201::reg_write(ctx, reg::GPIO_OUT, 0);
    ctx.sysfs.write_sysfs(
        "/sys/class/net/fttr0/device/fttr_onu_mask",
        "0x00000000\n",
    );
    zx201::led_update(ctx);
    omci::omci_close(ctx);
    omci::cleanup_all(ctx);
    ctx.i2c = None;
    ctx.bus = None;
}

#[cfg(target_os = "linux")]
fn bring_miniolt_down() {
    use std::os::raw::{c_char, c_short};
    use ferro_sys::libc_ffi::{ioctl, socket, AF_INET, SOCK_CLOEXEC, SOCK_DGRAM};

    const SIOCGIFFLAGS: c_ulong = 0x8913;
    const SIOCSIFFLAGS: c_ulong = 0x8914;
    const IFF_UP: c_short = 0x1;

    #[repr(C)]
    struct IfreqFlags {
        ifr_name: [c_char; 16],
        ifr_flags: c_short,
        _pad: [u8; 22],
    }

    let s = unsafe { socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0) };
    if s < 0 {
        return;
    }
    let mut ifr = IfreqFlags {
        ifr_name: [0; 16],
        ifr_flags: 0,
        _pad: [0; 22],
    };
    for (dst, &b) in ifr.ifr_name.iter_mut().zip(b"mini-olt".iter()) {
        *dst = b as c_char;
    }
    if unsafe { ioctl(s, SIOCGIFFLAGS, &mut ifr as *mut IfreqFlags) } == 0
        && (ifr.ifr_flags & IFF_UP) != 0
    {
        ifr.ifr_flags &= !IFF_UP;
        let _ = unsafe { ioctl(s, SIOCSIFFLAGS, &mut ifr as *mut IfreqFlags) };
    }
    unsafe {
        close(s);
    }
}

#[cfg(not(target_os = "linux"))]
fn bring_miniolt_down() {}

fn stop_hw_only() -> i32 {
    let mut ctx = FttrContext::live();
    let bus = Arc::new(LinuxSpiBus::open_default());
    ctx.bus = Some(bus);
    let _ = zx201::olt_set_laser(&mut ctx, false);
    let _ = zx201::reg_write(&ctx, reg::GPIO_OUT, 0);
    zx201::led_update(&mut ctx);
    ctx.sysfs.write_sysfs(
        "/sys/class/net/fttr0/device/fttr_onu_mask",
        "0x00000000\n",
    );
    bring_miniolt_down();
    0
}

fn parse_u32_auto(s: &str) -> Option<u32> {
    let t = s.trim();
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()
    } else if let Some(oct) = t.strip_prefix('0').filter(|r| !r.is_empty()) {
        u32::from_str_radix(oct, 8).ok()
    } else {
        t.parse::<u32>().ok()
    }
}

fn run_reg_cmd(args: &[String]) -> i32 {
    let Some(addr) = args.first().and_then(|s| parse_u32_auto(s)) else {
        eprint!("{USAGE}");
        return 2;
    };
    let bus = LinuxSpiBus::open_default();
    if let Some(val_s) = args.get(1) {
        let Some(wv) = parse_u32_auto(val_s) else {
            eprint!("{USAGE}");
            return 2;
        };
        let wrc = match bus.write32(addr, wv) {
            Ok(()) => 0,
            Err(_) => -5,
        };
        println!("W 0x{addr:06x} = 0x{wv:08x} (rc={wrc})");
    }
    match bus.read32(addr) {
        Ok(rv) => {
            println!("R 0x{addr:06x} = 0x{rv:08x} (rc=0)");
            0
        }
        Err(_) => {
            println!("R 0x{addr:06x} = 0x00000000 (rc=-5)");
            1
        }
    }
}

fn run_call_cmd(args: &[String]) -> i32 {
    let Some(method) = args.first() else {
        eprint!("{USAGE}");
        return 2;
    };
    let params = match args.get(1) {
        Some(raw) => match JsonValue::parse(raw) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("zte-fttrd: invalid JSON argument: {e}");
                return 2;
            }
        },
        None => JsonValue::Object(Vec::new()),
    };

    let sock_path = match env_sysroot() {
        Some(root) => root.join(DEFAULT_UDS_SOCK.trim_start_matches('/')),
        None => Path::new(DEFAULT_UDS_SOCK).to_path_buf(),
    };

    if sock_path.exists() {
        match ipc::uds_rpc_call(&sock_path, method, &params, 5000) {
            Ok(res) => {
                println!("{}", res.to_json_string());
                return 0;
            }
            Err(e) => {
                eprintln!("zte-fttrd: call '{method}' failed: {e}");
                return 1;
            }
        }
    }

    match UbusClient::connect_default().and_then(|mut c| c.call("zte.fttr", method, &params)) {
        Ok(res) => {
            println!("{}", res.to_json_string());
            0
        }
        Err(e) => {
            eprintln!("zte-fttrd: call '{method}' failed: {e}");
            1
        }
    }
}

// ============================================================================
// Main Daemon `poll(2)` Event Loop
// ============================================================================

const LEASE_INIT_PHASE_MS: i64 = 200;
const DRIFT_INIT_PHASE_MS: i64 = 550;
const LOS_INIT_PHASE_MS: i64 = 900;
const MAX_HW_INIT_RETRIES: u8 = 5;

struct TimerSchedule {
    poll_due_ms: i64,
    prov_due_ms: Option<i64>,
    lease_due_ms: i64,
    drift_due_ms: i64,
    los_due_ms: i64,
    ubus_reconnect_due_ms: i64,
    hw_retry_due_ms: Option<i64>,
}

impl TimerSchedule {
    fn new(now_ms: i64) -> Self {
        // Stagger the three 1 Hz timers (+200ms / +550ms / +900ms) so SPI/sysfs
        // wakes never align on the same second boundary while keeping the initial
        // laser lease feed strictly ahead of the 1000ms cadence (5000ms hw lease).
        Self {
            poll_due_ms: now_ms + 1000,
            prov_due_ms: None,
            lease_due_ms: now_ms + LEASE_INIT_PHASE_MS.min(FTTR_LASER_LEASE_FEED_MS),
            drift_due_ms: now_ms + DRIFT_INIT_PHASE_MS,
            los_due_ms: now_ms + LOS_INIT_PHASE_MS.min(FTTR_LOS_SCAN_MS),
            ubus_reconnect_due_ms: now_ms + 5000,
            hw_retry_due_ms: None,
        }
    }

    fn next_timeout_ms(&self, now_ms: i64, ctx: &FttrContext, has_ubus: bool) -> i32 {
        let mut earliest = self
            .poll_due_ms
            .min(self.lease_due_ms)
            .min(self.drift_due_ms)
            .min(self.los_due_ms);
        if let Some(p) = self.prov_due_ms {
            earliest = earliest.min(p);
        }
        if let Some(r) = ctx.relight_due_ms {
            earliest = earliest.min(r);
        }
        if let Some(h) = self.hw_retry_due_ms {
            earliest = earliest.min(h);
        }
        if !has_ubus {
            earliest = earliest.min(self.ubus_reconnect_due_ms);
        }
        earliest.saturating_sub(now_ms).clamp(0, 10_000) as i32
    }
}

fn run_poll_step(ctx: &mut FttrContext) -> i64 {
    if ctx.relight_pending {
        return 500;
    }
    if !ctx.cfg.enabled || !ctx.laser_on {
        bosa::poll_ddm_and_lut(ctx);
        zx201::led_update(ctx);
        return 10_000;
    }

    bosa::poll_ddm_and_lut(ctx);
    let next_ms = if zx201::olt_poll_ploam_and_ranging(ctx) {
        ctx.idle_ticks = 0;
        let ranging_pending = ctx
            .onus
            .iter()
            .any(|o| o.present && o.state == OnuState::O4Ranging);
        if ctx.relight_pending {
            500
        } else if ranging_pending {
            150
        } else {
            2000
        }
    } else if ctx.relight_pending {
        ctx.idle_ticks = 0;
        500
    } else if ctx.garbled_streak > 0 {
        ctx.idle_ticks = 0;
        2000
    } else {
        if ctx.idle_ticks < 32 {
            ctx.idle_ticks += 1;
        }
        if ctx.idle_ticks < 5 {
            2000
        } else if ctx.idle_ticks < 15 {
            5000
        } else {
            10_000
        }
    };

    zx201::led_update(ctx);
    zx201::sync_datapath_sysfs(ctx, false);
    ctx.arm_prov_timer();
    next_ms
}

fn run_daemon() -> i32 {
    set_process_name("zte-fttrd");

    let sysroot = env_sysroot();
    let _owner_guard = match acquire_olt_ownership_with_root(
        sysroot.as_deref(),
        OltControllerStack::ZteFttrd,
        std::process::id(),
        false,
    ) {
        Ok(g) => g,
        Err(e) => {
            log_err(&format!("owner lock refused: {e}"));
            return 1;
        }
    };

    let Some(sig_pipe) = SignalPipeGuard::install() else {
        log_err("failed to install signal wakeup pipe");
        return 1;
    };

    let mut ctx = match sysroot.as_deref() {
        Some(root) => FttrContext::new(
            Arc::new(crate::types::SystemClock),
            Arc::new(crate::types::RealSysfsIo::new(root)),
        ),
        None => FttrContext::live(),
    };

    let root_path = ctx.sysfs.sysroot().to_path_buf();
    config::load_uci_config(&root_path, &mut ctx);
    zx201::sync_datapath_sysfs(&mut ctx, true);

    if let Err(rc) = omci::omci_open(&mut ctx) {
        log_err(&format!("omci_open(mini-olt) failed (-{rc}); OMCI disabled"));
    }
    let mut olt_ok = zx201::olt_hw_init(&mut ctx).is_ok();
    let mut bosa_ok = bosa::bosa_init(&mut ctx).is_ok();
    if olt_ok && bosa_ok && ctx.cfg.enabled && ctx.bosa.calibrated {
        if let Err(rc) = zx201::olt_set_laser(&mut ctx, true) {
            log_err(&format!(
                "initial laser-on failed (-{rc}); scheduling bounded relight retry"
            ));
            ctx.schedule_relight(2000);
        } else {
            ctx.clock.sleep_us(5000);
            bosa::poll_ddm_and_lut(&mut ctx);
        }
    }

    let uds_path = ctx.resolve_path(DEFAULT_UDS_SOCK);
    let uds_server = match UdsRpcServer::bind(&uds_path) {
        Ok(srv) => Some(srv),
        Err(e) => {
            log_err(&format!(
                "UDS server bind {} failed: {e}",
                uds_path.display()
            ));
            None
        }
    };

    let ubus_path = ctx.resolve_path(DEFAULT_UBUS_SOCK);
    let mut ubus_adapter = match UbusFttrAdapter::connect_and_register(&ubus_path) {
        Ok(ad) => Some(ad),
        Err(e) => {
            log_info(&format!(
                "ubus connect ({}) deferred: {e}",
                ubus_path.display()
            ));
            None
        }
    };

    let now0 = ctx.mono_ms();
    let mut timers = TimerSchedule::new(now0);
    let mut hw_init_retries: u8 = 0;
    if !(olt_ok && bosa_ok) {
        timers.hw_retry_due_ms = Some(now0 + 2000);
    }

    loop {
        let now = ctx.mono_ms();

        // Apply any immediate poll reschedule or prov timer arming requested by RPC/OMCI
        if let Some(delay) = ctx.poll_reschedule_ms.take() {
            timers.poll_due_ms = now + delay;
        }
        if ctx.prov_timer_armed && timers.prov_due_ms.is_none() {
            timers.prov_due_ms = Some(now + 250);
        }

        let mut pfds: Vec<pollfd> = Vec::with_capacity(4);
        let sig_idx = pfds.len();
        pfds.push(pollfd {
            fd: sig_pipe.read_fd(),
            events: POLLIN,
            revents: 0,
        });

        let uds_idx = uds_server.as_ref().map(|s| {
            let idx = pfds.len();
            pfds.push(pollfd {
                fd: s.raw_fd(),
                events: POLLIN,
                revents: 0,
            });
            idx
        });

        let ubus_idx = ubus_adapter.as_ref().map(|u| {
            let idx = pfds.len();
            pfds.push(pollfd {
                fd: u.raw_fd(),
                events: POLLIN,
                revents: 0,
            });
            idx
        });

        let omci_idx = ctx.omci.as_ref().and_then(|t| t.raw_fd()).map(|fd| {
            let idx = pfds.len();
            pfds.push(pollfd {
                fd,
                events: POLLIN,
                revents: 0,
            });
            idx
        });

        let timeout_ms = timers.next_timeout_ms(now, &ctx, ubus_adapter.is_some());
        let prc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as c_ulong, timeout_ms) };

        if sig_pipe.drain_triggered() {
            break;
        }
        if prc < 0 {
            let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err != ferro_sys::libc_ffi::EINTR {
                ctx.clock.sleep_ms(50);
            }
        }

        if prc > 0 {
            if (pfds[sig_idx].revents & POLLIN) != 0 && sig_pipe.drain_triggered() {
                break;
            }
            if let Some(idx) = omci_idx {
                if (pfds[idx].revents & POLLIN) != 0 {
                    omci::handle_rx(&mut ctx);
                }
            }
            if let Some(idx) = uds_idx {
                if (pfds[idx].revents & POLLIN) != 0 {
                    if let Some(ref srv) = uds_server {
                        srv.accept_and_serve(&mut ctx);
                    }
                }
            }
            if let Some(idx) = ubus_idx {
                if pfds[idx].revents != 0 {
                    let drop_ubus = if let Some(ref mut ad) = ubus_adapter {
                        ad.handle_readable(&mut ctx).is_err()
                    } else {
                        false
                    };
                    if drop_ubus {
                        ubus_adapter = None;
                        timers.ubus_reconnect_due_ms = ctx.mono_ms() + 5000;
                    }
                }
            }
        }

        let now = ctx.mono_ms();

        // 0. Bounded startup hardware-init retry (avoids silent permanent hw_ready=false
        //    if miniolt_power PLL or I2C bus was still settling during cold boot)
        if let Some(due) = timers.hw_retry_due_ms {
            if now >= due {
                hw_init_retries = hw_init_retries.saturating_add(1);
                if !olt_ok {
                    olt_ok = zx201::olt_hw_init(&mut ctx).is_ok();
                }
                if olt_ok && !bosa_ok {
                    bosa_ok = bosa::bosa_init(&mut ctx).is_ok();
                }
                if olt_ok && bosa_ok {
                    timers.hw_retry_due_ms = None;
                    if ctx.cfg.enabled && ctx.bosa.calibrated && !ctx.laser_on {
                        if let Err(rc) = zx201::olt_set_laser(&mut ctx, true) {
                            log_err(&format!(
                                "deferred laser-on failed (-{rc}); scheduling relight retry"
                            ));
                            ctx.schedule_relight(2000);
                        } else {
                            ctx.clock.sleep_us(5000);
                            bosa::poll_ddm_and_lut(&mut ctx);
                            timers.poll_due_ms = ctx.mono_ms() + 500;
                        }
                    }
                } else if hw_init_retries < MAX_HW_INIT_RETRIES {
                    let delay = (2000i64 << (hw_init_retries - 1).min(3)).min(15_000);
                    timers.hw_retry_due_ms = Some(ctx.mono_ms() + delay);
                } else {
                    log_err("hardware init retries exhausted; waiting for reload/restart");
                    timers.hw_retry_due_ms = None;
                }
            }
        }

        // 1. Non-blocking relight completion timer
        if let Some(due) = ctx.relight_due_ms {
            if now >= due {
                zx201::olt_relight_complete(&mut ctx);
                ctx.idle_ticks = 0;
                zx201::sync_datapath_sysfs(&mut ctx, true);
                timers.poll_due_ms = ctx.mono_ms() + 500;
            }
        }

        // 2. Kernel laser lease watchdog feed (1000 ms)
        if now >= timers.lease_due_ms {
            zx201::laser_lease_feed(&mut ctx);
            if ctx.lease_lost {
                zx201::olt_laser_lease_lost(&mut ctx);
                ctx.idle_ticks = 0;
                zx201::sync_datapath_sysfs(&mut ctx, true);
            }
            timers.lease_due_ms = now + FTTR_LASER_LEASE_FEED_MS;
        }

        // 3. OMCI provisioning / control queue / alarm watchdog (250 ms when armed)
        if let Some(due) = timers.prov_due_ms {
            if now >= due {
                if omci::provision_tick(&mut ctx) {
                    timers.prov_due_ms = Some(now + 250);
                } else {
                    timers.prov_due_ms = None;
                }
            }
        }

        // 4. EqD drift control timer (100 ms when active & ONUs online, 1000 ms idle)
        if now >= timers.drift_due_ms {
            let run = ctx.cfg.enabled
                && ctx.laser_on
                && ctx.effective_drift_mode() != DriftMode::Off;
            let any_online = ctx.onus.iter().any(|o| o.present && o.online);
            if run && any_online {
                zx201::olt_drift_tick(&mut ctx);
            }
            let next_drift = if run && any_online {
                ctx.cfg.drift_interval_ms as i64
            } else {
                1000
            };
            timers.drift_due_ms = now + next_drift;
        }

        // 5. Fast LOS / Dying-Gasp scanner (1000 ms)
        if now >= timers.los_due_ms {
            if ctx.cfg.enabled {
                zx201::olt_los_tick(&mut ctx);
            }
            timers.los_due_ms = now + FTTR_LOS_SCAN_MS;
        }

        // 6. Main PLOAM / Ranging / BOSA DDM / BIP watch poll timer
        if now >= timers.poll_due_ms {
            let next_ms = run_poll_step(&mut ctx);
            timers.poll_due_ms = ctx.mono_ms() + next_ms;
        }

        // 7. Deferred ubus reconnect (if ubusd restarted or started after zte-fttrd)
        if ubus_adapter.is_none() && now >= timers.ubus_reconnect_due_ms {
            if let Ok(ad) = UbusFttrAdapter::connect_and_register(&ubus_path) {
                ubus_adapter = Some(ad);
            } else {
                timers.ubus_reconnect_due_ms = now + 5000;
            }
        }
    }

    // Laser Safety Iron Law: guaranteed laser-off + lease disarm + GPIO6=0 + mask=0 on exit
    laser_safety_shutdown(&mut ctx);
    drop(ubus_adapter);
    drop(uds_server);
    0
}

pub fn run_cli(args: &[String]) -> i32 {
    let rest = if args.is_empty() { &[] } else { &args[1..] };
    match rest {
        [] => run_daemon(),
        [a] if a == "-h" || a == "--help" => {
            print!("{USAGE}");
            0
        }
        [a] if a == "--stop-hw" => stop_hw_only(),
        [a] if a == "--diag" => {
            let bus = LinuxSpiBus::open_default();
            let r1 = zx201::olt_diag(&bus);
            let mut ctx = FttrContext::live();
            let r2 = bosa::bosa_diag(&mut ctx);
            if r1 == 0 && r2 == 0 { 0 } else { 1 }
        }
        [a, rest @ ..] if a == "--reg" && (rest.len() == 1 || rest.len() == 2) => {
            run_reg_cmd(rest)
        }
        [a, rest @ ..] if a == "call" && (rest.len() == 1 || rest.len() == 2) => {
            run_call_cmd(rest)
        }
        _ => {
            eprint!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timer_schedule_staggers_initial_1hz_phases() {
        let now = 10_000i64;
        let sched = TimerSchedule::new(now);
        assert_eq!(sched.lease_due_ms - now, 200);
        assert_eq!(sched.drift_due_ms - now, 550);
        assert_eq!(sched.los_due_ms - now, 900);
        assert_eq!(sched.poll_due_ms - now, 1000);
        // Distinct phases prevent whole-second resonance spikes
        assert_ne!(sched.lease_due_ms, sched.drift_due_ms);
        assert_ne!(sched.drift_due_ms, sched.los_due_ms);
        assert_ne!(sched.lease_due_ms, sched.los_due_ms);
        // Earliest initial wake matches lease feed at +200ms
        let ctx = FttrContext::live();
        assert_eq!(sched.next_timeout_ms(now, &ctx, true), 200);
    }
}
