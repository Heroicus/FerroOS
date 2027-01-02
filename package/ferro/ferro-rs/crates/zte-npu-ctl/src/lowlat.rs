// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust Unified Low-Latency Supervisor (`zte-lowlat`).
//!
//! Replaces fragile shell `sleep` hotplug/init subshells with a single procd-managed
//! Rust daemon that owns:
//! - ARM64 GICv3-aware hardware IRQ affinity isolation (`CPU0` = PON / ETH / IDM /
//!   BTTL-SEC IPsec; `CPU1` = MT7993/QCA PCIe Wi-Fi + WOE-TX/RX; 4-core spreads
//!   WOE-TX -> CPU2 and WOE1/IPsec -> CPU3) plus `mt76-tx*` kthread pinning to CPU1
//!   and `dnsmasq` nice recovery (never writing multi-bit `0x3` on GICv3, which
//!   silently pins 100% of IRQs onto CPU0, and never demoting `dnsmasq`);
//! - Dynamic Adaptive AQL (`auto` | `gaming` | `throughput`) with 2s enter / 20s exit
//!   hysteresis driven by kernel `NETLINK_NETFILTER` conntrack events + `inotify`
//!   config/lease watches (zero idle `/proc/net/nf_conntrack` polling).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::net::IpAddr;
#[cfg(target_os = "linux")]
use std::os::raw::c_char;
use std::os::raw::{c_int, c_ulong, c_void};
#[cfg(target_os = "linux")]
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{self, kill, pid_t, signal, SIGHUP, SIGINT, SIGTERM, SIGUSR1};
use ferro_sys::sysfs;

use crate::cpupin::{
    is_numeric_name, parse_strict_int, read_proc_argv0_base, read_proc_comm, run_cpupin,
    LinuxProcessControl, ProcessControl,
};

pub const DEFAULT_STATE_PATH: &str = "/var/run/zte-lowlat.json";
pub const DEFAULT_PID_PATH: &str = "/var/run/zte-lowlat.pid";
pub const DEFAULT_STOPPED_PATH: &str = "/tmp/g100s-lowlat.stopped";
pub const DEFAULT_WIFI_FW4_PENDING: &str = "/var/run/ferro-wifi-fw4.pending";
pub const DEFAULT_AQL_ROOT: &str = "/sys/kernel/debug/ieee80211";
pub const DEFAULT_PROC_ROOT: &str = "/proc";
pub const DEFAULT_PCI_ROOT: &str = "/sys/bus/pci/devices";
pub const DEFAULT_SQM_UCI: &str = "/etc/config/sqm-npu";
pub const DEFAULT_FIREWALL_UCI: &str = "/etc/config/firewall";
pub const DEFAULT_WIRELESS_UCI: &str = "/etc/config/wireless";
pub const DEFAULT_DHCP_LEASES: &str = "/tmp/dhcp.leases";
pub const DEFAULT_WIFI7_BIN: &str = "/usr/sbin/zte-wifi7";

pub const CONTROL_PLANE_COMMS: &str = "uhttpd,rpcd,usteerd,sqm-npu-autorate,sqm-npu-autorat,zte-pond,zte-pon-mgr,zte-lowlat,zte-fttrd,ferro-fttr,zmeshd,zmesh-agent,ferro-ipsec,ferro-npu-proxy,ferro-gate,ferro-apid";
pub const GAMING_BG_CPU0_COMMS: &str =
    "zte-pond,zte-fttrd,sqm-npu-autorate,sqm-npu-autorat,ferro-apid";
pub const WIFI_KTHREAD_COMMS: &str = "mt76-tx*";

pub const ENTER_HYSTERESIS_SEC: u32 = 2;
pub const EXIT_HYSTERESIS_SEC: u32 = 20;
pub const AQL_SCAN_INTERVAL_SEC: u32 = 4;
pub const MIN_GAME_FLOW_PKTS: u64 = 40;
pub const POLL_TIMEOUT_ACTIVE_MS: i32 = 1_000;
pub const POLL_TIMEOUT_CANDIDATE_MS: i32 = 2_000;
pub const POLL_TIMEOUT_IDLE_MS: i32 = 30_000;
pub const POLL_TIMEOUT_FALLBACK_MS: i32 = 4_000;
pub const SCHEDUTIL_UP_RATE_LIMIT_US: u32 = 2_000;
pub const SCHEDUTIL_DOWN_RATE_LIMIT_US: u32 = 200_000;
pub const SCHEDUTIL_RATE_LIMIT_US: u32 = 25_000;
pub const VOW_AIRTIME_WEIGHT_MIN: u16 = 1;
pub const VOW_AIRTIME_WEIGHT_MAX: u16 = 65_535;
pub const VOW_AIRTIME_WEIGHT_DEFAULT: u16 = 256;
pub const VOW_AIRTIME_WEIGHT_VIP: u16 = 1_024;
pub const BE_TXOP_BURST_GAMING: &str = "2.0";
pub const BE_TXOP_BURST_DEFAULT: &str = "6.0";
pub const DENSE_OFDMA_ENTER_STAS: u32 = 4;
pub const DENSE_OFDMA_EXIT_STAS: u32 = 2;
pub const DENSE_OFDMA_ENTER_SAMPLES: u32 = 2;
pub const CSA_DEFAULT_BCN_COUNT: u32 = 5;
const OFDMA_SCAN_INTERVAL_SEC: u32 = 8;
const CANDIDATE_VERIFY_INTERVAL_SEC: u32 = 2;
const CANDIDATE_MAX_PROBES: u8 = 4;
const CANDIDATE_COOLDOWN_SEC: u64 = 20;
const CANDIDATE_COOLDOWN_MAX_ENTRIES: usize = 256;
const ARP_PROCFS_REFRESH_SEC: u32 = 16;
const PIN_SWEEP_INTERVAL_SEC: u32 = 300;
const FW4_DEBOUNCE_SEC: u32 = 4;
const FW4_BRIDGE_RETRY_SEC: u32 = 2;
const FW4_BRIDGE_RETRY_MAX: u32 = 3;
const POST_FW4_REPIN_SEC: u32 = 6;
const COLD_BOOT_WIFI_FW4_DEBOUNCE_MS: u64 = 2_000;
const WIFI_BRIDGE_WAIT_MAX_MS: u64 = 2_500;
const WIFI_BRIDGE_WAIT_STEP_MS: u64 = 100;

const F_SETFD: c_int = 2;
const FD_CLOEXEC: c_int = 1;

// Linux Netlink / Conntrack Netlink / RTNETLINK / Inotify UAPI constants (aarch64 & x86_64).
#[cfg(target_os = "linux")]
const NETLINK_ROUTE: c_int = 0;
#[cfg(target_os = "linux")]
const NETLINK_NETFILTER: c_int = 12;
#[cfg(target_os = "linux")]
const SO_RCVBUFFORCE: c_int = 33;
#[cfg(target_os = "linux")]
const CT_NETLINK_RCVBUF_BYTES: c_int = 256 * 1024;
#[cfg(target_os = "linux")]
const NEIGH_NETLINK_RCVBUF_BYTES: c_int = 64 * 1024;
#[cfg(target_os = "linux")]
const ENOBUFS: c_int = 105;

const NLMSG_OVERRUN: u16 = 4;
const NLA_TYPE_MASK: u16 = 0x3FFF;
const AF_INET_U8: u8 = 2;
const AF_INET6_U8: u8 = 10;
const IPPROTO_UDP_U8: u8 = 17;

pub const NFNL_SUBSYS_CTNETLINK: u8 = 1;
pub const IPCTNL_MSG_CT_NEW: u8 = 0;
pub const IPCTNL_MSG_CT_DELETE: u8 = 2;
#[cfg(target_os = "linux")]
const NFNLGRP_CONNTRACK_MASK: u32 = 1 | 2 | 4; // NEW (1) | UPDATE (2) | DESTROY (4)

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_STATUS: u16 = 3;
const CTA_MARK: u16 = 8;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;
const CTA_ID: u16 = 12;
const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;
const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;
const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

pub const IPS_SEEN_REPLY: u32 = 1 << 1;
pub const IPS_DYING: u32 = 1 << 9;

#[cfg(target_os = "linux")]
const RTMGRP_NEIGH: u32 = 4;
const RTM_NEWNEIGH: u16 = 28;
const RTM_DELNEIGH: u16 = 29;
const NUD_REACHABLE: u16 = 0x02;
const NUD_FAILED: u16 = 0x20;
const NUD_PERMANENT: u16 = 0x80;

// Linux classic BPF (cBPF) opcodes & Netlink ancillary extensions (<linux/bpf_common.h>, <linux/filter.h>).
const BPF_LD: u16 = 0x00;
const BPF_LDX: u16 = 0x01;
const BPF_ST: u16 = 0x02;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_MISC: u16 = 0x07;
const BPF_W: u16 = 0x00;
const BPF_H: u16 = 0x08;
const BPF_B: u16 = 0x10;
const BPF_IMM: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_IND: u16 = 0x40;
const BPF_MEM: u16 = 0x60;
const BPF_JA: u16 = 0x00;
const BPF_JEQ: u16 = 0x10;
const BPF_JGT: u16 = 0x20;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_TAX: u16 = 0x00;
const SKF_AD_OFF: i32 = -0x1000;
const SKF_AD_NLATTR: i32 = 12;
const SKF_AD_NLATTR_NEST: i32 = 16;
const SKF_AD_OFF_NLATTR: u32 = (SKF_AD_OFF + SKF_AD_NLATTR) as u32; // 0xffff_f00c
const SKF_AD_OFF_NLATTR_NEST: u32 = (SKF_AD_OFF + SKF_AD_NLATTR_NEST) as u32; // 0xffff_f010

#[cfg(target_os = "linux")]
const IN_NONBLOCK: c_int = 0o4000;
#[cfg(target_os = "linux")]
const IN_CLOEXEC: c_int = 0o2000000;
const IN_MODIFY: u32 = 0x0000_0002;
const IN_CLOSE_WRITE: u32 = 0x0000_0008;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVE_SELF: u32 = 0x0000_0800;
const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const IN_IGNORED: u32 = 0x0000_8000;

#[cfg(target_os = "linux")]
#[repr(C)]
#[allow(dead_code)]
#[derive(Clone, Copy, Default)]
struct SockAddrNl {
    nl_family: u16,
    nl_pad: u16,
    nl_pid: u32,
    nl_groups: u32,
}

extern "C" {
    fn pipe(fds: *mut c_int) -> c_int;
}

#[cfg(target_os = "linux")]
extern "C" {
    fn inotify_init1(flags: c_int) -> c_int;
    fn inotify_add_watch(fd: c_int, pathname: *const c_char, mask: u32) -> c_int;
    fn inotify_rm_watch(fd: c_int, wd: c_int) -> c_int;
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);
static WIFI_ADD_FLAG: AtomicBool = AtomicBool::new(false);
static SIGNAL_WAKE_WRITE_FD: AtomicI32 = AtomicI32::new(-1);

fn notify_signal_pipe() {
    let wfd = SIGNAL_WAKE_WRITE_FD.load(Ordering::Relaxed);
    if wfd >= 0 {
        let byte: u8 = 1;
        unsafe {
            let _ = libc_ffi::write(wfd, &byte as *const u8 as *const c_void, 1);
        }
    }
}

extern "C" fn on_stop_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

extern "C" fn on_reload_signal(_sig: c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

extern "C" fn on_wifi_add_signal(_sig: c_int) {
    WIFI_ADD_FLAG.store(true, Ordering::SeqCst);
    notify_signal_pipe();
}

fn install_signal(sig: c_int, handler: extern "C" fn(c_int)) {
    unsafe {
        let _ = signal(sig, handler as usize);
    }
}

struct SignalWakePipe {
    rfd: c_int,
    wfd: c_int,
}

impl SignalWakePipe {
    fn open() -> Option<Self> {
        let mut fds = [-1 as c_int; 2];
        if unsafe { pipe(fds.as_mut_ptr()) } != 0 {
            return None;
        }
        for &fd in &fds {
            unsafe {
                let _ = libc_ffi::fcntl(fd, F_SETFD, FD_CLOEXEC);
                let fl = libc_ffi::fcntl(fd, libc_ffi::F_GETFL);
                if fl >= 0 {
                    let _ = libc_ffi::fcntl(fd, libc_ffi::F_SETFL, fl | libc_ffi::O_NONBLOCK);
                }
            }
        }
        SIGNAL_WAKE_WRITE_FD.store(fds[1], Ordering::SeqCst);
        Some(Self {
            rfd: fds[0],
            wfd: fds[1],
        })
    }

    fn raw_fd(&self) -> c_int {
        self.rfd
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

impl Drop for SignalWakePipe {
    fn drop(&mut self) {
        SIGNAL_WAKE_WRITE_FD.store(-1, Ordering::SeqCst);
        unsafe {
            let _ = libc_ffi::close(self.rfd);
            let _ = libc_ffi::close(self.wfd);
        }
    }
}

fn now_unix_sec() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Configured AQL policy stored in `sqm-npu.wan.aql_mode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqlMode {
    Auto,
    Gaming,
    Throughput,
}

impl AqlMode {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "gaming" | "lowlat" => Some(Self::Gaming),
            "throughput" | "default" => Some(Self::Throughput),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Gaming => "gaming",
            Self::Throughput => "throughput",
        }
    }
}

/// Effective AQL hardware profile programmed into `/sys/kernel/debug/ieee80211/phy*`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AqlProfile {
    Gaming,
    Throughput,
}

impl AqlProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gaming => "gaming",
            Self::Throughput => "throughput",
        }
    }

    pub fn txq_limits(self) -> [(u8, u32, u32); 4] {
        match self {
            Self::Gaming => [
                (0, 3000, 8000),
                (1, 3000, 8000),
                (2, 4000, 9000),
                (3, 2500, 6000),
            ],
            Self::Throughput => [
                (0, 5000, 12000),
                (1, 5000, 12000),
                (2, 5000, 12000),
                (3, 5000, 12000),
            ],
        }
    }

    pub fn threshold(self) -> u32 {
        match self {
            Self::Gaming | Self::Throughput => 24000,
        }
    }
}

/// Deterministic hysteresis state machine for Adaptive AQL (`auto` mode).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdaptiveAqlFsm {
    effective: AqlProfile,
    enter_accum: u32,
    exit_accum: u32,
}

impl AdaptiveAqlFsm {
    pub fn new(initial_mode: AqlMode) -> Self {
        let effective = match initial_mode {
            AqlMode::Gaming => AqlProfile::Gaming,
            AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
        };
        Self {
            effective,
            enter_accum: 0,
            exit_accum: 0,
        }
    }

    pub fn effective(&self) -> AqlProfile {
        self.effective
    }

    /// True when `auto` mode is actively accumulating enter (2s) or exit (20s) hysteresis.
    pub fn is_transitioning(&self, mode: AqlMode, active_game_flows: u32) -> bool {
        mode == AqlMode::Auto
            && matches!(
                (self.effective, active_game_flows > 0),
                (AqlProfile::Throughput, true) | (AqlProfile::Gaming, false)
            )
    }

    /// Advance the FSM by `dt_sec` seconds and return `(effective_profile, transitioned)`.
    pub fn step(&mut self, mode: AqlMode, active_game_flows: u32, dt_sec: u32) -> (AqlProfile, bool) {
        let prev = self.effective;
        match mode {
            AqlMode::Gaming => {
                self.effective = AqlProfile::Gaming;
                self.enter_accum = 0;
                self.exit_accum = 0;
            }
            AqlMode::Throughput => {
                self.effective = AqlProfile::Throughput;
                self.enter_accum = 0;
                self.exit_accum = 0;
            }
            AqlMode::Auto => {
                let dt = dt_sec;
                if dt == 0 {
                    return (self.effective, false);
                }
                match self.effective {
                    AqlProfile::Throughput => {
                        if active_game_flows > 0 {
                            self.enter_accum = self.enter_accum.saturating_add(dt);
                            self.exit_accum = 0;
                            if self.enter_accum >= ENTER_HYSTERESIS_SEC {
                                self.effective = AqlProfile::Gaming;
                                self.enter_accum = 0;
                            }
                        } else {
                            self.enter_accum = 0;
                        }
                    }
                    AqlProfile::Gaming => {
                        if active_game_flows == 0 {
                            self.exit_accum = self.exit_accum.saturating_add(dt);
                            self.enter_accum = 0;
                            if self.exit_accum >= EXIT_HYSTERESIS_SEC {
                                self.effective = AqlProfile::Throughput;
                                self.exit_accum = 0;
                            }
                        } else {
                            self.exit_accum = 0;
                        }
                    }
                }
            }
        }
        (self.effective, self.effective != prev)
    }
}

/// Deterministic hysteresis state machine for opt-in Dense-STA DL-OFDMA (W2B).
///
/// - Strictly disabled (`active == false`) when `auto_ofdma_dl == false` or `sta_count < 4`,
///   guaranteeing zero single-user (1–3 STA) peak latency/throughput regression.
/// - Enters DL-OFDMA (`1`) only after `>= 4` active 5 GHz HE/EHT STAs persist for `>= 2`
///   consecutive samples; exits cleanly to SU (`0`) when active STAs drop to `<= 2`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DenseOfdmaState {
    pub auto_ofdma_dl: bool,
    pub active: bool,
    pub enter_samples: u32,
}

impl DenseOfdmaState {
    pub fn new(auto_ofdma_dl: bool) -> Self {
        Self {
            auto_ofdma_dl,
            active: false,
            enter_samples: 0,
        }
    }

    /// Update the opt-in configuration toggle; returns `Some(false)` if disabling forces
    /// an active DL-OFDMA state back to SU (`0`).
    pub fn set_auto(&mut self, enabled: bool) -> Option<bool> {
        self.auto_ofdma_dl = enabled;
        if !enabled {
            self.enter_samples = 0;
            if self.active {
                self.active = false;
                return Some(false);
            }
        }
        None
    }

    /// Advance one sample with `sta_count` active 5 GHz HE/EHT STAs.
    /// Returns `Some(new_state)` ONLY when the target `ofdma_dl_enable` state changes.
    pub fn step(&mut self, sta_count: u32) -> Option<bool> {
        if !self.auto_ofdma_dl {
            self.enter_samples = 0;
            if self.active {
                self.active = false;
                return Some(false);
            }
            return None;
        }
        if !self.active {
            if sta_count >= DENSE_OFDMA_ENTER_STAS {
                self.enter_samples = self.enter_samples.saturating_add(1);
                if self.enter_samples >= DENSE_OFDMA_ENTER_SAMPLES {
                    self.active = true;
                    self.enter_samples = 0;
                    return Some(true);
                }
            } else {
                self.enter_samples = 0;
            }
            None
        } else if sta_count <= DENSE_OFDMA_EXIT_STAS {
            self.active = false;
            self.enter_samples = 0;
            Some(false)
        } else {
            None
        }
    }
}

/// Snapshot persisted to `/var/run/zte-lowlat.json` and printed by `zte-lowlat status`.
#[derive(Clone, Debug)]
pub struct LowlatStatus {
    pub ok: bool,
    pub error: String,
    pub running: bool,
    pub aql_mode: AqlMode,
    pub aql_effective: AqlProfile,
    pub active_game_flows: u32,
    pub cpu_isolated: bool,
    pub irq_isolated: bool,
    pub mlo_heals: u32,
    pub updated_at: u64,
    pub vow_weights: Vec<(String, u16)>,
    pub epcs_stas: Vec<String>,
    pub be_txop_burst: String,
    pub ofdma_dl_active: bool,
}

impl Default for LowlatStatus {
    fn default() -> Self {
        Self {
            ok: true,
            error: String::new(),
            running: false,
            aql_mode: AqlMode::Auto,
            aql_effective: AqlProfile::Throughput,
            active_game_flows: 0,
            cpu_isolated: false,
            irq_isolated: false,
            mlo_heals: 0,
            updated_at: 0,
            vow_weights: Vec::new(),
            epcs_stas: Vec::new(),
            be_txop_burst: BE_TXOP_BURST_DEFAULT.to_string(),
            ofdma_dl_active: false,
        }
    }
}

pub fn render_status_json(st: &LowlatStatus) -> String {
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_bool("ok", st.ok);
    w.kv_str("error", &st.error);
    w.kv_bool("running", st.running);
    w.kv_str("aql_mode", st.aql_mode.as_str());
    w.kv_str("aql_effective", st.aql_effective.as_str());
    w.kv_u64("active_game_flows", st.active_game_flows as u64);
    w.kv_u64("hysteresis_enter_sec", ENTER_HYSTERESIS_SEC as u64);
    w.kv_u64("hysteresis_exit_sec", EXIT_HYSTERESIS_SEC as u64);
    w.kv_bool("cpu_isolated", st.cpu_isolated);
    w.kv_bool("irq_isolated", st.irq_isolated);
    w.kv_u64("mlo_heals", st.mlo_heals as u64);
    w.kv_u64("updated_at", st.updated_at);
    // Additive Wave-1 Air VIP / HW VOW / EPCS / BE TXOP telemetry fields
    w.kv_u64("vow_vip_weight", VOW_AIRTIME_WEIGHT_VIP as u64);
    w.kv_u64("vow_default_weight", VOW_AIRTIME_WEIGHT_DEFAULT as u64);
    w.key_obj("vow_weights");
    for (mac, weight) in &st.vow_weights {
        w.kv_u64(mac, *weight as u64);
    }
    w.end_obj();
    w.key_arr("epcs_stas");
    for mac in &st.epcs_stas {
        w.val_str(mac);
    }
    w.end_arr();
    let burst = if st.be_txop_burst.is_empty() {
        BE_TXOP_BURST_DEFAULT
    } else {
        st.be_txop_burst.as_str()
    };
    w.kv_str("be_txop_burst", burst);
    // Additive Wave-4 W2B dense-STA DL-OFDMA active status
    w.kv_bool("ofdma_dl_active", st.ofdma_dl_active);
    w.end_obj();
    w.into_string()
}

fn write_atomic_0644(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zte-lowlat");
    let tmp = path.with_file_name(format!(".{fname}.{}.tmp", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&tmp)?;
    f.write_all(content.as_bytes())?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o644));
    drop(f);
    fs::rename(&tmp, path)
}

/// Resolve runtime paths honoring `ZTE_SYSROOT` and `LOWLAT_*` test environment overrides.
#[derive(Clone, Debug)]
pub struct LowlatPaths {
    pub proc_root: PathBuf,
    pub pci_root: PathBuf,
    pub aql_root: PathBuf,
    pub state_path: PathBuf,
    pub pid_path: PathBuf,
    pub stopped_path: PathBuf,
    pub sqm_uci_path: PathBuf,
    pub firewall_uci_path: PathBuf,
    pub wireless_uci_path: PathBuf,
    pub dhcp_leases_path: PathBuf,
}

impl LowlatPaths {
    pub fn from_env() -> Self {
        let env_or = |var: &str, default: &str| -> PathBuf {
            if let Ok(v) = env::var(var) {
                if !v.is_empty() {
                    return PathBuf::from(v);
                }
            }
            sysfs::resolve_path(default)
        };
        Self {
            proc_root: env_or("LOWLAT_PROC_ROOT", DEFAULT_PROC_ROOT),
            pci_root: env_or("LOWLAT_PCI_ROOT", DEFAULT_PCI_ROOT),
            aql_root: env_or("LOWLAT_AQL_ROOT", DEFAULT_AQL_ROOT),
            state_path: env_or("LOWLAT_STATE_PATH", DEFAULT_STATE_PATH),
            pid_path: env_or("LOWLAT_PID_PATH", DEFAULT_PID_PATH),
            stopped_path: env_or("LOWLAT_STOPPED", DEFAULT_STOPPED_PATH),
            sqm_uci_path: env_or("LOWLAT_SQM_UCI", DEFAULT_SQM_UCI),
            firewall_uci_path: env_or("LOWLAT_FIREWALL_UCI", DEFAULT_FIREWALL_UCI),
            wireless_uci_path: env_or("LOWLAT_WIRELESS_UCI", DEFAULT_WIRELESS_UCI),
            dhcp_leases_path: env_or("LOWLAT_DHCP_LEASES", DEFAULT_DHCP_LEASES),
        }
    }
}

fn unquote_uci(s: &str) -> &str {
    let t = s.trim();
    if t.len() >= 2
        && ((t.starts_with('\'') && t.ends_with('\''))
            || (t.starts_with('"') && t.ends_with('"')))
    {
        &t[1..t.len() - 1]
    } else {
        t
    }
}

/// Parse `sqm-npu.wan.aql_mode` directly from `/etc/config/sqm-npu` (zero fork).
pub fn parse_aql_mode_from_uci(text: &str) -> AqlMode {
    let mut in_wan = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "aql_mode" {
                    if let Some(m) = AqlMode::parse(val) {
                        return m;
                    }
                }
            }
        }
    }
    AqlMode::Auto
}

/// Parse `sqm-npu.wan.auto_ofdma_dl` directly from `/etc/config/sqm-npu` (default `false`).
pub fn parse_auto_ofdma_dl_from_uci(text: &str) -> bool {
    let mut in_wan = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "auto_ofdma_dl" {
                    return matches!(
                        val.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    );
                }
            }
        }
    }
    false
}

/// Write `0` or `1` to `<aql_root>/phy*/mt76/ofdma_dl_enable` only when value changes.
pub fn apply_ofdma_dl_debugfs(aql_root: &Path, enable: bool) -> u32 {
    let Ok(rd) = fs::read_dir(aql_root) else {
        return 0;
    };
    let target = if enable { "1" } else { "0" };
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("phy") && e.path().is_dir() {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    dirs.sort();
    let mut applied = 0u32;
    for phy in dirs {
        let path = phy.join("mt76/ofdma_dl_enable");
        if !path.exists() {
            continue;
        }
        let cur = fs::read_to_string(&path).unwrap_or_default();
        if cur.trim() == target {
            continue;
        }
        if fs::write(&path, format!("{target}\n")).is_ok() {
            applied += 1;
        }
    }
    applied
}

/// Read current `ofdma_dl_enable` state from `<aql_root>/phy*/mt76/ofdma_dl_enable`.
pub fn read_ofdma_dl_debugfs(aql_root: &Path) -> bool {
    let Ok(rd) = fs::read_dir(aql_root) else {
        return false;
    };
    for ent in rd.flatten() {
        let name = ent.file_name();
        if !name.to_string_lossy().starts_with("phy") {
            continue;
        }
        let path = ent.path().join("mt76/ofdma_dl_enable");
        if let Ok(raw) = fs::read_to_string(&path) {
            if raw.trim() == "1" {
                return true;
            }
        }
    }
    false
}

/// Classified 5 GHz capability of an AP netdev parsed from `iw dev <ifn> info`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Iw5gIfaceInfo {
    Not5g,
    SingleBand5g,
    MldLinks5g(Vec<u8>),
}

fn parse_channel_freq_mhz(line: &str) -> Option<u32> {
    let idx = line.find("channel ")?;
    let rest = &line[idx..];
    let lparen = rest.find('(')?;
    let inside = &rest[lparen + 1..];
    let mhz = inside.split_ascii_whitespace().next()?;
    mhz.parse::<u32>().ok()
}

fn parse_iw_link_id_header(trimmed: &str) -> Option<u8> {
    // Handles:
    //   `iw 6.17` `iw dev <ifn> info`:  `- link ID  1 link addr ...` / `link ID 1 ...`
    //   `iw 6.17` `station dump`:       `Link 1:` / `MLD link 1:` / `link 1:`
    let rest = trimmed
        .strip_prefix("- link ID")
        .or_else(|| trimmed.strip_prefix("link ID"))
        .or_else(|| trimmed.strip_prefix("MLD link "))
        .or_else(|| trimmed.strip_prefix("Link "))
        .or_else(|| trimmed.strip_prefix("link "))?;
    let trimmed_rest = rest.trim_start();
    let digits: &str = trimmed_rest
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap_or("");
    if digits.is_empty() {
        return None;
    }
    let id = digits.parse::<u8>().ok()?;
    if id <= 15 { Some(id) } else { None }
}

/// Parse `iw dev <ifn> info` to determine whether an AP operates on 5 GHz
/// (`freq >= 5000` MHz) and, for MLD APs, which link IDs run on 5 GHz.
pub fn parse_iw_info_5g_links(info: &str) -> Iw5gIfaceInfo {
    let mut is_mld = false;
    let mut cur_link: Option<u8> = None;
    let mut mld_5g_links: Vec<u8> = Vec::new();
    let mut single_5g = false;

    for raw in info.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with("MLD with links") {
            is_mld = true;
            cur_link = None;
            continue;
        }
        if let Some(lid) = parse_iw_link_id_header(trimmed) {
            is_mld = true;
            cur_link = Some(lid);
            continue;
        }
        if let Some(freq) = parse_channel_freq_mhz(trimmed) {
            if freq >= 5000 {
                if let Some(lid) = cur_link {
                    if !mld_5g_links.contains(&lid) {
                        mld_5g_links.push(lid);
                    }
                } else {
                    single_5g = true;
                }
            }
        }
    }

    if is_mld {
        if mld_5g_links.is_empty() {
            Iw5gIfaceInfo::Not5g
        } else {
            mld_5g_links.sort_unstable();
            Iw5gIfaceInfo::MldLinks5g(mld_5g_links)
        }
    } else if single_5g {
        Iw5gIfaceInfo::SingleBand5g
    } else {
        Iw5gIfaceInfo::Not5g
    }
}

/// Count active 5 GHz HE/EHT STAs from `iw dev <iface> station dump` output.
///
/// Supports authentic `iw 6.17` per-link `Link N:` / `MLD link N:` subsections:
/// - When `allowed_5g_links` is `Some(&[...])` (MLD AP), evaluates `HE-MCS`/`EHT-MCS`
///   and `inactive time < 30_000` per allowed 5 GHz link (falling back to station-level
///   `inactive time` only if the link subsection omits it). Idle `Link 0` (2.4 GHz)
///   never poisons active `Link 1` (5 GHz), and 2.4G-only HE IoT STAs are excluded.
/// - When `allowed_5g_links` is `None` (single-band 5 GHz AP verified via `iw info`),
///   evaluates either per-link subsections or station-level HE/EHT + inactive time.
pub fn count_active_5g_he_eht_stas_from_dump(
    dump: &str,
    allowed_5g_links: Option<&[u8]>,
) -> u32 {
    #[derive(Default)]
    struct LinkSample {
        id: u8,
        is_he_eht: bool,
        inactive_ms: Option<u64>,
    }

    let mut count = 0u32;
    let mut in_sta = false;
    let mut authorized = true;
    let mut sta_is_he_eht = false;
    let mut sta_inactive_ms: Option<u64> = None;
    let mut links: Vec<LinkSample> = Vec::new();
    let mut cur_link_idx: Option<usize> = None;

    let parse_inactive = |line: &str| -> Option<u64> {
        let rest = line.strip_prefix("inactive time:")?;
        rest.split_ascii_whitespace().next()?.parse::<u64>().ok()
    };

    let flush = |in_sta: bool,
                 authorized: bool,
                 sta_is_he_eht: bool,
                 sta_inactive_ms: Option<u64>,
                 links: &[LinkSample],
                 count: &mut u32| {
        if !in_sta || !authorized {
            return;
        }
        if !links.is_empty() {
            let matched = links.iter().any(|l| {
                let allowed = allowed_5g_links.map_or(true, |set| set.contains(&l.id));
                let active = l
                    .inactive_ms
                    .or(sta_inactive_ms)
                    .map_or(true, |ms| ms < 30_000);
                allowed && l.is_he_eht && active
            });
            if matched {
                *count = count.saturating_add(1);
            }
        } else if allowed_5g_links.is_none()
            && sta_is_he_eht
            && sta_inactive_ms.map_or(true, |ms| ms < 30_000)
        {
            *count = count.saturating_add(1);
        }
    };

    for raw in dump.lines() {
        let line = raw.trim();
        if line.starts_with("Station ") {
            flush(
                in_sta,
                authorized,
                sta_is_he_eht,
                sta_inactive_ms,
                &links,
                &mut count,
            );
            in_sta = true;
            authorized = true;
            sta_is_he_eht = false;
            sta_inactive_ms = None;
            links.clear();
            cur_link_idx = None;
            continue;
        }
        if !in_sta {
            continue;
        }
        if let Some(lid) = parse_iw_link_id_header(line) {
            if let Some(pos) = links.iter().position(|l| l.id == lid) {
                cur_link_idx = Some(pos);
            } else {
                links.push(LinkSample {
                    id: lid,
                    ..Default::default()
                });
                cur_link_idx = Some(links.len() - 1);
            }
            continue;
        }
        if line.starts_with("authorized:") && line.ends_with("no") {
            authorized = false;
            continue;
        }
        if line.contains("EHT-MCS") || line.contains("HE-MCS") {
            if let Some(idx) = cur_link_idx {
                links[idx].is_he_eht = true;
            } else {
                sta_is_he_eht = true;
            }
        } else if let Some(ms) = parse_inactive(line) {
            if let Some(idx) = cur_link_idx {
                links[idx].inactive_ms = Some(ms);
            } else {
                sta_inactive_ms = Some(ms);
            }
        }
    }
    flush(
        in_sta,
        authorized,
        sta_is_he_eht,
        sta_inactive_ms,
        &links,
        &mut count,
    );
    count
}

fn probe_active_5g_he_eht_sta_count() -> u32 {
    let Some(bin) = resolve_ext_bin("LOWLAT_IW_BIN", &["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw"]) else {
        return 0;
    };
    let ifaces = discover_wifi_ap_ifaces(&lowlat_net_root());
    let mut total = 0u32;
    for ifn in ifaces {
        let info_out = match Command::new(&bin)
            .args(["dev", &ifn, "info"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            Ok(out) if out.status.success() => String::from_utf8_lossy(&out.stdout).into_owned(),
            _ => continue,
        };
        let allowed_links = match parse_iw_info_5g_links(&info_out) {
            Iw5gIfaceInfo::Not5g => continue,
            Iw5gIfaceInfo::SingleBand5g => None,
            Iw5gIfaceInfo::MldLinks5g(links) => Some(links),
        };
        if let Ok(out) = Command::new(&bin)
            .args(["dev", &ifn, "station", "dump"])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                total = total.saturating_add(count_active_5g_he_eht_stas_from_dump(
                    &text,
                    allowed_links.as_deref(),
                ));
            }
        }
    }
    total
}

/// Validate a CSA target identifier: either a bare netdev `ifname` (`<= 15` chars)
/// or an explicit hostapd MLD link target `<ifname>.link<0..15>` (`<= 23` chars).
pub fn is_valid_hostapd_csa_target(name: &str) -> bool {
    if name.len() > 23 {
        return false;
    }
    if let Some((base, link_idx_str)) = name.rsplit_once(".link") {
        if base.contains(".link") || !is_valid_ifname(base) || link_idx_str.is_empty() {
            return false;
        }
        return match link_idx_str.parse::<u8>() {
            Ok(n) if n <= 15 => n.to_string() == link_idx_str,
            _ => false,
        };
    }
    is_valid_ifname(name)
}

fn parse_ubus_status_freq(json_text: &str) -> Option<u32> {
    let idx = json_text.find("\"freq\"")?;
    let after_key = &json_text[idx + 6..];
    let colon = after_key.find(':')?;
    let val = after_key[colon + 1..].trim_start();
    let digits: &str = val
        .split(|c: char| !c.is_ascii_digit())
        .next()
        .unwrap_or("");
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u32>().ok()
}

fn run_ubus_capture_cmd(args: &[String]) -> Option<String> {
    let bin = resolve_ext_bin("LOWLAT_UBUS_BIN", &["/bin/ubus", "/usr/bin/ubus"])?;
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Resolve the target `hostapd.*` ubus object for a 5 GHz CSA command:
/// - Explicit `<iface>.link<0..15>` targets `hostapd.<iface>.link<N>` directly.
/// - Bare `<iface>` probes `ubus list hostapd.<iface>*` and checks each `.linkN`
///   object via `get_status` for `freq >= 5000` (so MLD APs target `hostapd.<iface>.link1`,
///   never 2.4 GHz `link0`), falling back to `hostapd.<iface>.link1` for MLD netdevs
///   when `ubus list` is unavailable, or `hostapd.<iface>` for single-band APs.
pub fn resolve_csa_ubus_object_with<F>(
    target: &str,
    mut run_ubus_capture: F,
) -> Result<String, String>
where
    F: FnMut(&[String]) -> Option<String>,
{
    let target = target.trim();
    if !is_valid_hostapd_csa_target(target) {
        return Err(format!("无效的无线接口/链接目标: {target}"));
    }
    if target.rsplit_once(".link").is_some_and(|(base, idx)| {
        is_valid_ifname(base)
            && idx
                .parse::<u8>()
                .is_ok_and(|n| n <= 15 && n.to_string() == idx)
    }) {
        return Ok(format!("hostapd.{target}"));
    }

    let exact_obj = format!("hostapd.{target}");
    let link_prefix = format!("{exact_obj}.link");
    let list_args = vec!["list".to_string(), format!("{exact_obj}*")];
    if let Some(list_out) = run_ubus_capture(&list_args) {
        let mut link_objs: Vec<String> = Vec::new();
        let mut has_exact = false;
        for raw in list_out.lines() {
            let obj = raw.trim();
            if obj == exact_obj {
                has_exact = true;
            } else if let Some(rest) = obj.strip_prefix(&link_prefix) {
                if rest
                    .parse::<u8>()
                    .is_ok_and(|n| n <= 15 && n.to_string() == rest)
                    && !link_objs.iter().any(|s| s == obj)
                {
                    link_objs.push(obj.to_string());
                }
            }
        }
        link_objs.sort();
        if !link_objs.is_empty() {
            for obj in &link_objs {
                let st_args = vec!["call".to_string(), obj.clone(), "get_status".to_string()];
                if let Some(st_out) = run_ubus_capture(&st_args) {
                    if parse_ubus_status_freq(&st_out).is_some_and(|f| f >= 5000) {
                        return Ok(obj.clone());
                    }
                }
            }
            // Prefer link1 over link0 when MLD link objects exist without freq telemetry.
            let link1 = format!("{link_prefix}1");
            if link_objs.iter().any(|o| o == &link1) {
                return Ok(link1);
            }
            if let Some(non_zero) = link_objs.iter().find(|o| !o.ends_with(".link0")) {
                return Ok(non_zero.clone());
            }
        }
        if has_exact {
            return Ok(exact_obj);
        }
    }

    if target.starts_with("zte-mld") {
        Ok(format!("{link_prefix}1"))
    } else {
        Ok(exact_obj)
    }
}

/// Validate strict CN 5 GHz CSA `(freq, bandwidth)` and return `(center_freq1, sec_channel_offset, is_dfs)`.
pub fn validate_csa_cn_5g_params(freq: u32, bandwidth: u32) -> Result<(u32, i32, bool), String> {
    let ch = match freq {
        5180 => 36,
        5200 => 40,
        5220 => 44,
        5240 => 48,
        5260 => 52,
        5280 => 56,
        5300 => 60,
        5320 => 64,
        5745 => 149,
        5765 => 153,
        5785 => 157,
        5805 => 161,
        5825 => 165,
        _ => {
            return Err(format!(
                "频率 {freq} MHz 不在 CN 5G 合法信道表（5180..5320 / 5745..5825 MHz）"
            ));
        }
    };
    let sec = match ch {
        36 | 44 | 52 | 60 | 149 | 157 => 1,
        40 | 48 | 56 | 64 | 153 | 161 => -1,
        _ => 0,
    };
    let is_dfs_ch = matches!(ch, 52 | 56 | 60 | 64);
    match bandwidth {
        20 => Ok((freq, 0, is_dfs_ch)),
        40 => match ch {
            36 | 40 => Ok((5190, sec, false)),
            44 | 48 => Ok((5230, sec, false)),
            52 | 56 => Ok((5270, sec, true)),
            60 | 64 => Ok((5310, sec, true)),
            149 | 153 => Ok((5755, sec, false)),
            157 | 161 => Ok((5795, sec, false)),
            _ => Err(format!("CN 5G 频率 {freq} MHz（ch {ch}）不支持 40 MHz 频宽")),
        },
        80 => match ch {
            36 | 40 | 44 | 48 => Ok((5210, sec, false)),
            52 | 56 | 60 | 64 => Ok((5290, sec, true)),
            149 | 153 | 157 | 161 => Ok((5775, sec, false)),
            _ => Err(format!("CN 5G 频率 {freq} MHz（ch {ch}）不支持 80 MHz 频宽")),
        },
        160 => match ch {
            36 | 40 | 44 | 48 | 52 | 56 | 60 | 64 => Ok((5250, sec, true)),
            _ => Err(format!(
                "CN 5G 频率 {freq} MHz（ch {ch}）不支持 160 MHz 频宽（仅支持 5180..5320 MHz / center 5250）"
            )),
        },
        other => Err(format!(
            "不支持的 CSA 频宽 {other} MHz（可选 20 / 40 / 80 / 160）"
        )),
    }
}

/// Build validated argument list for `ubus call hostapd.<target> switch_chan <json>` (zero shell).
pub fn build_csa_ubus_args(
    target: &str,
    freq: u32,
    bandwidth: u32,
    center_freq1: u32,
    sec_channel_offset: i32,
) -> Result<Vec<String>, String> {
    if !is_valid_hostapd_csa_target(target) {
        return Err(format!("无效的无线接口名: {target}"));
    }
    build_csa_ubus_args_for_object(
        &format!("hostapd.{target}"),
        freq,
        bandwidth,
        center_freq1,
        sec_channel_offset,
    )
}

pub fn build_csa_ubus_args_for_object(
    ubus_object: &str,
    freq: u32,
    bandwidth: u32,
    center_freq1: u32,
    sec_channel_offset: i32,
) -> Result<Vec<String>, String> {
    let Some(suffix) = ubus_object.strip_prefix("hostapd.") else {
        return Err(format!("无效的 hostapd ubus 对象名: {ubus_object}"));
    };
    if !is_valid_hostapd_csa_target(suffix) {
        return Err(format!("无效的 hostapd ubus 目标: {ubus_object}"));
    }
    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_u64("freq", u64::from(freq));
    w.kv_u64("bandwidth", u64::from(bandwidth));
    w.kv_u64("center_freq1", u64::from(center_freq1));
    w.kv_i64("sec_channel_offset", i64::from(sec_channel_offset));
    w.kv_u64("bcn_count", u64::from(CSA_DEFAULT_BCN_COUNT));
    w.kv_bool("block_tx", false);
    w.end_obj();
    Ok(vec![
        "call".to_string(),
        ubus_object.to_string(),
        "switch_chan".to_string(),
        w.into_string(),
    ])
}

/// Update `option aql_mode '...'` inside `config wan 'wan'` (used directly in offline tests
/// and as fallback when `uci` CLI is unavailable).
pub fn rewrite_aql_mode_in_uci(text: &str, mode: AqlMode) -> String {
    let mut out = String::with_capacity(text.len() + 32);
    let mut in_wan = false;
    let mut seen_wan = false;
    let mut replaced = false;

    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            if in_wan && !replaced {
                out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
                replaced = true;
            }
            let mut toks = rest.split_ascii_whitespace();
            let stype = toks.next().map(unquote_uci).unwrap_or("");
            let sname = toks.next().map(unquote_uci).unwrap_or("");
            in_wan = stype == "wan" && (sname.is_empty() || sname == "wan");
            if in_wan {
                seen_wan = true;
            }
            out.push_str(raw);
            out.push('\n');
            continue;
        }
        if in_wan {
            if let Some(rest) = line.strip_prefix("option ") {
                let key = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
                if key == "aql_mode" {
                    if !replaced {
                        out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
                        replaced = true;
                    }
                    continue;
                }
            }
        }
        out.push_str(raw);
        out.push('\n');
    }

    if in_wan && !replaced {
        out.push_str(&format!("\toption aql_mode '{}'\n", mode.as_str()));
        replaced = true;
    }
    if !seen_wan && !replaced {
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&format!(
            "config wan 'wan'\n\toption aql_mode '{}'\n",
            mode.as_str()
        ));
    }
    out
}

fn persist_aql_mode(paths: &LowlatPaths, mode: AqlMode) -> Result<(), String> {
    let using_custom_root = sysfs::sysroot().is_some()
        || env::var_os("LOWLAT_SQM_UCI").is_some()
        || paths.sqm_uci_path != Path::new(DEFAULT_SQM_UCI);
    if !using_custom_root {
        let set_arg = format!("sqm-npu.wan.aql_mode={}", mode.as_str());
        let ok_set = Command::new("uci")
            .args(["set", &set_arg])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok_set {
            return Err("执行 uci set sqm-npu.wan.aql_mode 失败".to_string());
        }
        let ok_commit = Command::new("uci")
            .args(["commit", "sqm-npu"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok_commit {
            return Err("执行 uci commit sqm-npu 失败".to_string());
        }
        return Ok(());
    }

    // Offline test / sysroot fixture path only: NEVER overwrite on read failure.
    let existing = fs::read_to_string(&paths.sqm_uci_path)
        .map_err(|e| format!("无法读取 {}: {e}", paths.sqm_uci_path.display()))?;
    let updated = rewrite_aql_mode_in_uci(&existing, mode);
    write_atomic_0644(&paths.sqm_uci_path, &updated)
        .map_err(|e| format!("无法写入 sqm-npu.wan.aql_mode: {e}"))
}

fn hostname_matches(lease_host: &str, wanted: &str) -> bool {
    let lh = lease_host.trim();
    let w = wanted.trim();
    if lh.is_empty() || w.is_empty() || lh == "*" {
        return false;
    }
    if lh.eq_ignore_ascii_case(w) {
        return true;
    }
    if lh.len() > w.len() && lh[..w.len()].eq_ignore_ascii_case(w) {
        let sep = lh.as_bytes()[w.len()];
        return matches!(sep, b'-' | b'_' | b' ' | b'.');
    }
    false
}

/// Lightweight `mtime` + size file cache to avoid re-reading/re-parsing unchanged
/// `/tmp/dhcp.leases` and `/proc/net/arp` on every adaptive AQL scan tick.
/// For Linux procfs pseudo-files (`len == 0`), refreshes on a bounded wall-clock
/// cadence (`procfs_refresh_sec`) or explicit force invalidation.
#[derive(Clone, Debug, Default)]
struct MtimeCachedFile {
    stamp: Option<(u64, u32, u64)>,
    content: String,
    reads: u64,
    procfs_elapsed_sec: u32,
}

impl MtimeCachedFile {
    fn refresh(&mut self, path: &Path, dt_sec: u32, procfs_refresh_sec: u32, force: bool) -> bool {
        let Ok(meta) = fs::metadata(path) else {
            let changed = !self.content.is_empty() || self.stamp.is_some();
            self.stamp = None;
            self.content.clear();
            self.procfs_elapsed_sec = 0;
            return changed;
        };
        let len = meta.len();
        if len == 0 {
            self.procfs_elapsed_sec = self.procfs_elapsed_sec.saturating_add(dt_sec);
            if !force && self.reads > 0 && self.procfs_elapsed_sec < procfs_refresh_sec {
                return false;
            }
            self.procfs_elapsed_sec = 0;
            let next = fs::read_to_string(path).unwrap_or_default();
            self.reads = self.reads.saturating_add(1);
            let changed = next != self.content;
            self.content = next;
            self.stamp = None;
            return changed;
        }

        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| (d.as_secs(), d.subsec_nanos()))
            .unwrap_or((0, 0));
        let next_stamp = Some((mtime.0, mtime.1, len));
        if !force && self.stamp == next_stamp {
            return false;
        }
        self.content = fs::read_to_string(path).unwrap_or_default();
        self.stamp = next_stamp;
        self.reads = self.reads.saturating_add(1);
        self.procfs_elapsed_sec = 0;
        true
    }
}

fn sqm_has_mac_policy(sqm_uci: &str) -> bool {
    sqm_uci.lines().any(|raw| {
        raw.trim()
            .strip_prefix("config ")
            .and_then(|rest| rest.split_ascii_whitespace().next())
            .map(unquote_uci)
            == Some("mac_policy")
    })
}

#[derive(Clone, Debug, Default)]
struct VipIpCache {
    leases: MtimeCachedFile,
    arp: MtimeCachedFile,
    vip_ips: Vec<String>,
    initialized: bool,
}

impl VipIpCache {
    fn resolve(
        &mut self,
        sqm_uci: &str,
        dhcp_leases_path: &Path,
        arp_path: &Path,
        dt_sec: u32,
        sqm_dirty: bool,
    ) -> &[String] {
        if !sqm_has_mac_policy(sqm_uci) {
            if !self.vip_ips.is_empty() {
                self.vip_ips.clear();
            }
            self.initialized = true;
            return &self.vip_ips;
        }
        let force = !self.initialized || sqm_dirty;
        let leases_changed =
            self.leases.refresh(dhcp_leases_path, dt_sec, ARP_PROCFS_REFRESH_SEC, force);
        let arp_changed = self.arp.refresh(arp_path, dt_sec, ARP_PROCFS_REFRESH_SEC, force);
        if force || leases_changed || arp_changed {
            self.vip_ips = resolve_vip_ips(sqm_uci, &self.leases.content, &self.arp.content);
            self.initialized = true;
        }
        &self.vip_ips
    }
}

/// Normalize and validate a unicast 6-octet MAC address (`aa:bb:cc:dd:ee:ff`).
pub fn normalize_mac_addr(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let parts: Vec<&str> = trimmed.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut octets = [0u8; 6];
    for (i, part) in parts.iter().enumerate() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        octets[i] = u8::from_str_radix(part, 16).ok()?;
    }
    if octets == [0u8; 6] || octets == [0xFFu8; 6] {
        return None;
    }
    Some(format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        octets[0], octets[1], octets[2], octets[3], octets[4], octets[5]
    ))
}

/// Clamp MT7993 HW VOW airtime weight safely into `1..=65535`.
pub fn clamp_vow_airtime_weight(raw: u32) -> u16 {
    raw.clamp(VOW_AIRTIME_WEIGHT_MIN as u32, VOW_AIRTIME_WEIGHT_MAX as u32) as u16
}

/// Parse user-supplied VOW airtime weight (`vip` -> 1024, `default`/`normal` -> 256,
/// or unsigned integer safely clamped to `1..=65535`).
pub fn parse_vow_airtime_weight(raw: &str) -> Result<u16, String> {
    let t = raw.trim();
    if t.is_empty() {
        return Err("缺少 airtime_weight 参数（有效范围 1..=65535，VIP 默认 1024，普通默认 256）".to_string());
    }
    match t.to_ascii_lowercase().as_str() {
        "vip" | "gaming" | "high" => return Ok(VOW_AIRTIME_WEIGHT_VIP),
        "default" | "normal" | "reset" => return Ok(VOW_AIRTIME_WEIGHT_DEFAULT),
        _ => {}
    }
    let val = t
        .parse::<u32>()
        .map_err(|_| format!("无效的 airtime_weight '{t}'（需为正整数 1..=65535 或 vip/normal）"))?;
    Ok(clamp_vow_airtime_weight(val))
}

/// Format exact `iw` arguments for programming MT7993 HW VOW airtime weight on a STA.
pub fn build_iw_vow_weight_args(iface: &str, mac: &str, weight: u16) -> Vec<String> {
    let safe_w = clamp_vow_airtime_weight(weight as u32);
    vec![
        "dev".to_string(),
        iface.to_string(),
        "station".to_string(),
        "set".to_string(),
        mac.to_string(),
        "airtime_weight".to_string(),
        safe_w.to_string(),
    ]
}

/// Wi-Fi 7 EPCS VIP STA boost action (`ubus call hostapd.<if> epcs_request|epcs_teardown`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EpcsAction {
    Enable,
    Disable,
}

impl EpcsAction {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "enable" | "on" | "start" | "request" | "1" => Some(Self::Enable),
            "disable" | "off" | "stop" | "teardown" | "0" => Some(Self::Disable),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enable => "enable",
            Self::Disable => "disable",
        }
    }

    pub fn ubus_method(self) -> &'static str {
        match self {
            Self::Enable => "epcs_request",
            Self::Disable => "epcs_teardown",
        }
    }
}

/// Format exact `ubus` arguments for Wi-Fi 7 EPCS VIP STA boost/teardown.
pub fn build_epcs_ubus_args(action: EpcsAction, iface: &str, mac: &str) -> Vec<String> {
    vec![
        "call".to_string(),
        format!("hostapd.{iface}"),
        action.ubus_method().to_string(),
        format!(r#"{{"addr":"{mac}"}}"#),
    ]
}

/// True if `name` is a local Wi-Fi AP netdev suitable for STA VOW/EPCS control.
pub fn is_wifi_ap_iface_name(name: &str) -> bool {
    if name.is_empty()
        || name.contains('/')
        || name.contains(".sta")
        || name.contains("-sta")
        || name.contains("wds")
    {
        return false;
    }
    name.starts_with("zte-mld")
        || (name.starts_with("phy") && name.contains("-ap"))
        || name.starts_with("wlan")
        || (name.starts_with("wl") && !name.ends_with("-sta"))
}

/// Discover local Wi-Fi AP interfaces from `/sys/class/net`, prioritizing `zte-mld*`
/// (Wi-Fi 7 AP MLD) first, followed by sorted single-band AP interfaces.
pub fn discover_wifi_ap_ifaces(net_root: &Path) -> Vec<String> {
    let mut mld = Vec::new();
    let mut other = Vec::new();
    let Ok(rd) = fs::read_dir(net_root) else {
        return Vec::new();
    };
    for ent in rd.flatten() {
        let name = ent.file_name().to_string_lossy().into_owned();
        if !is_wifi_ap_iface_name(&name) {
            continue;
        }
        if name.starts_with("zte-mld") {
            mld.push(name);
        } else {
            other.push(name);
        }
    }
    mld.sort();
    other.sort();
    mld.extend(other);
    mld
}

/// Try programming HW VOW airtime weight across candidate AP interfaces,
/// gracefully falling back if the STA is not currently associated on an interface.
pub fn apply_sta_vow_weight_with<F>(
    ifaces: &[String],
    mac: &str,
    weight: u16,
    mut run_iw: F,
) -> Option<String>
where
    F: FnMut(&[String]) -> bool,
{
    let norm = normalize_mac_addr(mac)?;
    let safe_w = clamp_vow_airtime_weight(weight as u32);
    for iface in ifaces {
        let args = build_iw_vow_weight_args(iface, &norm, safe_w);
        if run_iw(&args) {
            return Some(iface.clone());
        }
    }
    None
}

/// Try invoking hostapd EPCS ubus RPC across candidate AP interfaces (preferring AP MLD).
pub fn apply_epcs_with<F>(
    action: EpcsAction,
    ifaces: &[String],
    mac: &str,
    mut run_ubus: F,
) -> Option<String>
where
    F: FnMut(&[String]) -> bool,
{
    let norm = normalize_mac_addr(mac)?;
    for iface in ifaces {
        let args = build_epcs_ubus_args(action, iface, &norm);
        if run_ubus(&args) {
            return Some(iface.clone());
        }
    }
    None
}

fn lowlat_net_root() -> PathBuf {
    if let Ok(v) = env::var("LOWLAT_NET_ROOT") {
        if !v.is_empty() {
            return PathBuf::from(v);
        }
    }
    sysfs::resolve_path("/sys/class/net")
}

fn resolve_ext_bin(env_var: &str, default_paths: &[&str]) -> Option<PathBuf> {
    if let Ok(v) = env::var(env_var) {
        if !v.is_empty() {
            return Some(PathBuf::from(v));
        }
    }
    if sysfs::sysroot().is_some() {
        return None;
    }
    for cand in default_paths {
        let p = Path::new(cand);
        if p.exists() {
            return Some(p.to_path_buf());
        }
    }
    None
}

fn run_iw_cmd(args: &[String]) -> bool {
    let Some(bin) = resolve_ext_bin("LOWLAT_IW_BIN", &["/usr/sbin/iw", "/sbin/iw", "/usr/bin/iw"]) else {
        return false;
    };
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_ubus_cmd(args: &[String]) -> bool {
    let Some(bin) = resolve_ext_bin("LOWLAT_UBUS_BIN", &["/bin/ubus", "/usr/bin/ubus"]) else {
        return false;
    };
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Persisted sidecar state for explicit VOW overrides and opt-in EPCS VIP STAs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct AirVipState {
    vow_overrides: BTreeMap<String, u16>,
    epcs_stas: BTreeSet<String>,
}

fn air_vip_state_path(paths: &LowlatPaths) -> PathBuf {
    paths.state_path.with_file_name("zte-lowlat-air.state")
}

fn load_air_vip_state(paths: &LowlatPaths) -> AirVipState {
    let mut state = AirVipState::default();
    let Ok(raw) = fs::read_to_string(air_vip_state_path(paths)) else {
        return state;
    };
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        match parts.as_slice() {
            ["vow", mac, weight] => {
                if let (Some(norm), Ok(w)) = (normalize_mac_addr(mac), weight.parse::<u32>()) {
                    state.vow_overrides.insert(norm, clamp_vow_airtime_weight(w));
                }
            }
            ["epcs", mac] => {
                if let Some(norm) = normalize_mac_addr(mac) {
                    state.epcs_stas.insert(norm);
                }
            }
            _ => {}
        }
    }
    state
}

fn save_air_vip_state(paths: &LowlatPaths, state: &AirVipState) {
    let mut out = String::new();
    for (mac, weight) in &state.vow_overrides {
        out.push_str(&format!("vow {mac} {weight}\n"));
    }
    for mac in &state.epcs_stas {
        out.push_str(&format!("epcs {mac}\n"));
    }
    let _ = write_atomic_0644(&air_vip_state_path(paths), &out);
}

/// Compute effective per-STA VOW airtime weights by merging configured `sqm-npu`
/// VIP `mac_policy` entries (`1024`) with explicit `set-vow-weight` overrides.
pub fn compute_effective_vow_weights(
    sqm_uci: &str,
    dhcp_leases: &str,
    overrides: &BTreeMap<String, u16>,
) -> BTreeMap<String, u16> {
    let mut weights = BTreeMap::new();
    for mac in resolve_vip_macs(sqm_uci, dhcp_leases) {
        weights.insert(mac, VOW_AIRTIME_WEIGHT_VIP);
    }
    for (mac, &w) in overrides {
        if let Some(norm) = normalize_mac_addr(mac) {
            weights.insert(norm, clamp_vow_airtime_weight(w as u32));
        }
    }
    weights
}

fn sync_vow_weights_with<F>(
    ifaces: &[String],
    desired: &BTreeMap<String, u16>,
    prev_boosted: &mut BTreeSet<String>,
    mut run_iw: F,
) -> Vec<(String, u16)>
where
    F: FnMut(&[String]) -> bool,
{
    let mut removed = Vec::new();
    for old_mac in prev_boosted.iter() {
        if !desired.contains_key(old_mac) {
            removed.push(old_mac.clone());
        }
    }
    for mac in removed {
        let _ = apply_sta_vow_weight_with(ifaces, &mac, VOW_AIRTIME_WEIGHT_DEFAULT, &mut run_iw);
        prev_boosted.remove(&mac);
    }
    for (mac, &weight) in desired {
        let _ = apply_sta_vow_weight_with(ifaces, mac, weight, &mut run_iw);
        if weight != VOW_AIRTIME_WEIGHT_DEFAULT {
            prev_boosted.insert(mac.clone());
        } else {
            prev_boosted.remove(mac);
        }
    }
    desired.iter().map(|(m, &w)| (m.clone(), w)).collect()
}

fn sync_vip_vow_weights_live(
    paths: &LowlatPaths,
    sqm_uci: &str,
    dhcp_leases: &str,
    prev_boosted: &mut BTreeSet<String>,
) -> (Vec<(String, u16)>, Vec<String>) {
    let air = load_air_vip_state(paths);
    let desired = compute_effective_vow_weights(sqm_uci, dhcp_leases, &air.vow_overrides);
    let ifaces = discover_wifi_ap_ifaces(&lowlat_net_root());
    let applied_map = if !ifaces.is_empty() && (!desired.is_empty() || !prev_boosted.is_empty()) {
        sync_vow_weights_with(&ifaces, &desired, prev_boosted, run_iw_cmd)
    } else {
        desired.into_iter().collect()
    };
    let epcs_stas = air.epcs_stas.into_iter().collect();
    (applied_map, epcs_stas)
}

fn restore_boosted_vow_weights(prev_boosted: &mut BTreeSet<String>) {
    if prev_boosted.is_empty() {
        return;
    }
    let ifaces = discover_wifi_ap_ifaces(&lowlat_net_root());
    if !ifaces.is_empty() {
        for mac in prev_boosted.iter() {
            let _ = apply_sta_vow_weight_with(&ifaces, mac, VOW_AIRTIME_WEIGHT_DEFAULT, run_iw_cmd);
        }
    }
    prev_boosted.clear();
}

/// Read effective BE TXOP burst cap (`tx_burst` / `tx_queue_data2_burst`) from `/etc/config/wireless`.
pub fn read_be_txop_burst_from_wireless_uci(text: &str) -> String {
    let mut in_dev = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_dev = stype == "wifi-device";
            continue;
        }
        if in_dev {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if (key == "tx_burst" || key == "tx_queue_data2_burst") && !val.is_empty() {
                    return val.to_string();
                }
            }
        }
    }
    BE_TXOP_BURST_DEFAULT.to_string()
}

/// Tighten BE TXOP burst (`tx_burst '2.0'`, OpenWrt alias for `tx_queue_data2_burst=2.0`)
/// on `wifi-device` sections when user explicitly enables Gaming AQL mode, and restore
/// cleanly on exit without clobbering `wifi_smart` booster (`he_bss_color_enabled '1'`)
/// or explicit user custom values.
pub fn rewrite_gaming_be_txop_in_wireless_uci(text: &str, gaming: bool) -> (String, bool) {
    // Split into per-section blocks preserving comments and non-device sections verbatim.
    let mut sections: Vec<(bool, Vec<String>)> = Vec::new();
    let mut cur_is_dev = false;
    let mut cur_lines: Vec<String> = Vec::new();

    for raw in text.lines() {
        let trimmed = raw.trim();
        if let Some(rest) = trimmed.strip_prefix("config ") {
            if !cur_lines.is_empty() {
                sections.push((cur_is_dev, std::mem::take(&mut cur_lines)));
            }
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            cur_is_dev = stype == "wifi-device";
        }
        cur_lines.push(raw.to_string());
    }
    if !cur_lines.is_empty() {
        sections.push((cur_is_dev, cur_lines));
    }

    let mut changed = false;
    let mut out = String::with_capacity(text.len() + 64);

    for (is_dev, lines) in sections {
        if !is_dev {
            for ln in lines {
                out.push_str(&ln);
                out.push('\n');
            }
            continue;
        }
        let mut existing_burst: Option<String> = None;
        let mut has_txq_burst = false;
        let mut managed_by_lowlat = false;
        let mut booster_active = false;
        for ln in &lines {
            let trimmed = ln.trim();
            if let Some(rest) = trimmed.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                match key {
                    "tx_burst" => existing_burst = Some(val.to_string()),
                    "tx_queue_data2_burst" => {
                        has_txq_burst = true;
                        if existing_burst.is_none() {
                            existing_burst = Some(val.to_string());
                        }
                    }
                    "ferro_lowlat_tx_burst" => managed_by_lowlat = val == "1",
                    "he_bss_color_enabled" => booster_active = val == "1",
                    _ => {}
                }
            }
        }

        if gaming {
            let can_tighten = !has_txq_burst
                && match existing_burst.as_deref() {
                    None | Some("") | Some("6.0") | Some("6") => true,
                    Some("2.0") | Some("2") => managed_by_lowlat,
                    _ => false,
                };
            if can_tighten {
                let mut wrote_burst = false;
                let mut wrote_tag = false;
                for ln in lines {
                    let trimmed = ln.trim();
                    if let Some(rest) = trimmed.strip_prefix("option ") {
                        let key = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
                        if key == "tx_burst" {
                            if !wrote_burst {
                                out.push_str(&format!("\toption tx_burst '{BE_TXOP_BURST_GAMING}'\n"));
                                wrote_burst = true;
                                if existing_burst.as_deref() != Some(BE_TXOP_BURST_GAMING) {
                                    changed = true;
                                }
                            }
                            continue;
                        }
                        if key == "ferro_lowlat_tx_burst" {
                            if !wrote_tag {
                                out.push_str("\toption ferro_lowlat_tx_burst '1'\n");
                                wrote_tag = true;
                            }
                            continue;
                        }
                    }
                    out.push_str(&ln);
                    out.push('\n');
                }
                if !wrote_burst {
                    out.push_str(&format!("\toption tx_burst '{BE_TXOP_BURST_GAMING}'\n"));
                    changed = true;
                }
                if !wrote_tag {
                    out.push_str("\toption ferro_lowlat_tx_burst '1'\n");
                    changed = true;
                }
            } else {
                for ln in lines {
                    out.push_str(&ln);
                    out.push('\n');
                }
            }
        } else if managed_by_lowlat {
            for ln in lines {
                let trimmed = ln.trim();
                if let Some(rest) = trimmed.strip_prefix("option ") {
                    let key = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
                    if key == "ferro_lowlat_tx_burst" {
                        changed = true;
                        continue;
                    }
                    if key == "tx_burst" && !booster_active {
                        changed = true;
                        continue;
                    }
                }
                out.push_str(&ln);
                out.push('\n');
            }
        } else {
            for ln in lines {
                out.push_str(&ln);
                out.push('\n');
            }
        }
    }

    (out, changed)
}

fn sync_gaming_be_txop_burst(paths: &LowlatPaths, mode: AqlMode) -> String {
    let Ok(existing) = fs::read_to_string(&paths.wireless_uci_path) else {
        return match mode {
            AqlMode::Gaming => BE_TXOP_BURST_GAMING.to_string(),
            AqlMode::Auto | AqlMode::Throughput => BE_TXOP_BURST_DEFAULT.to_string(),
        };
    };
    let gaming = mode == AqlMode::Gaming;
    let (updated, changed) = rewrite_gaming_be_txop_in_wireless_uci(&existing, gaming);
    if changed {
        let _ = write_atomic_0644(&paths.wireless_uci_path, &updated);
    }
    read_be_txop_burst_from_wireless_uci(&updated)
}

/// Resolve deduplicated lowercase MAC addresses of enabled `sqm-npu` `mac_policy`
/// VIP sections (supporting both `hostname` auto-VIP via DHCP leases and static `mac`).
pub fn resolve_vip_macs(sqm_uci: &str, dhcp_leases: &str) -> Vec<String> {
    struct LeaseRec {
        expiry: u64,
        mac: String,
        host: String,
    }
    let mut leases: Vec<LeaseRec> = Vec::new();
    for line in dhcp_leases.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let expiry = parts[0].parse::<u64>().unwrap_or(0);
            if let Some(mac) = normalize_mac_addr(parts[1]) {
                leases.push(LeaseRec {
                    expiry,
                    mac,
                    host: parts[3].to_string(),
                });
            }
        }
    }

    let mut vip_macs: Vec<String> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut in_mp = false;
    let mut enabled = true;
    let mut is_vip = false;
    let mut sec_mac = String::new();
    let mut sec_host = String::new();

    let flush_sec = |in_mp: bool,
                     enabled: bool,
                     is_vip: bool,
                     sec_mac: &str,
                     sec_host: &str,
                     leases: &[LeaseRec],
                     seen: &mut BTreeSet<String>,
                     vip_macs: &mut Vec<String>| {
        if !in_mp || !enabled || !is_vip {
            return;
        }
        if !sec_host.is_empty() {
            let mut best: Option<&LeaseRec> = None;
            for l in leases {
                if hostname_matches(&l.host, sec_host) {
                    let take = match best {
                        None => true,
                        Some(b) => {
                            let l_exact = l.host.eq_ignore_ascii_case(sec_host);
                            let b_exact = b.host.eq_ignore_ascii_case(sec_host);
                            (l_exact && !b_exact) || (l_exact == b_exact && l.expiry >= b.expiry)
                        }
                    };
                    if take {
                        best = Some(l);
                    }
                }
            }
            if let Some(b) = best {
                if seen.insert(b.mac.clone()) {
                    vip_macs.push(b.mac.clone());
                }
                return;
            }
        }
        if let Some(norm) = normalize_mac_addr(sec_mac) {
            if seen.insert(norm.clone()) {
                vip_macs.push(norm);
            }
        }
    };

    for raw in sqm_uci.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("config ") {
            flush_sec(
                in_mp,
                enabled,
                is_vip,
                &sec_mac,
                &sec_host,
                &leases,
                &mut seen,
                &mut vip_macs,
            );
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_mp = stype == "mac_policy";
            enabled = true;
            is_vip = false;
            sec_mac.clear();
            sec_host.clear();
            continue;
        }
        if in_mp {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                match key {
                    "enabled" => enabled = !matches!(val, "0" | "false" | "no" | "off"),
                    "mode" => {
                        is_vip = val.eq_ignore_ascii_case("vip")
                            || val.eq_ignore_ascii_case("priority");
                    }
                    "mac" => sec_mac = val.to_string(),
                    "hostname" => sec_host = val.to_string(),
                    _ => {}
                }
            }
        }
    }
    flush_sec(
        in_mp,
        enabled,
        is_vip,
        &sec_mac,
        &sec_host,
        &leases,
        &mut seen,
        &mut vip_macs,
    );
    vip_macs
}

/// Resolve IPv4 addresses of enabled `sqm-npu` `mac_policy` VIP sections from
/// DHCP leases + ARP table (supporting both `hostname` auto-VIP and static `mac`).
pub fn resolve_vip_ips(sqm_uci: &str, dhcp_leases: &str, arp_text: &str) -> Vec<String> {
    let vip_macs = resolve_vip_macs(sqm_uci, dhcp_leases);
    if vip_macs.is_empty() {
        return Vec::new();
    }

    let mut lease_mac_to_ip: Vec<(String, String)> = Vec::new();
    for line in dhcp_leases.lines() {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            lease_mac_to_ip.push((parts[1].to_ascii_lowercase(), parts[2].to_string()));
        }
    }

    let mut arp_mac_to_ip: Vec<(String, String)> = Vec::new();
    for line in arp_text.lines().skip(1) {
        let parts: Vec<&str> = line.split_ascii_whitespace().collect();
        if parts.len() >= 4 {
            let mac = parts[3].to_ascii_lowercase();
            if mac != "00:00:00:00:00:00" {
                arp_mac_to_ip.push((mac, parts[0].to_string()));
            }
        }
    }

    let mut ips = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    for mac in &vip_macs {
        for (lmac, lip) in &lease_mac_to_ip {
            if lmac == mac && seen.insert(lip.clone()) {
                ips.push(lip.clone());
            }
        }
        for (amac, aip) in &arp_mac_to_ip {
            if amac == mac && seen.insert(aip.clone()) {
                ips.push(aip.clone());
            }
        }
    }
    ips
}

const BACKGROUND_UDP_SINGLE_PORTS: [u16; 13] = [
    53, 67, 68, 123, 137, 138, 443, 546, 547, 1900, 5349, 5353, 5355,
];
const BACKGROUND_UDP_PORT_RANGES: [(u16, u16); 2] = [(3478, 3481), (19302, 19309)];

fn is_background_udp_port(port: u16) -> bool {
    BACKGROUND_UDP_SINGLE_PORTS.contains(&port)
        || BACKGROUND_UDP_PORT_RANGES
            .iter()
            .any(|&(lo, hi)| port >= lo && port <= hi)
}

#[derive(Clone, Copy)]
enum BpfFixup {
    CondTrue(usize, usize),
    CondFalse(usize, usize),
    Jump(usize, usize),
}

struct BpfBuilder {
    insns: Vec<libc_ffi::sock_filter>,
    labels: Vec<Option<usize>>,
    fixups: Vec<BpfFixup>,
}

impl BpfBuilder {
    fn new() -> Self {
        Self {
            insns: Vec::with_capacity(112),
            labels: Vec::new(),
            fixups: Vec::new(),
        }
    }

    fn label(&mut self) -> usize {
        let id = self.labels.len();
        self.labels.push(None);
        id
    }

    fn bind(&mut self, lbl: usize) {
        self.labels[lbl] = Some(self.insns.len());
    }

    fn stmt(&mut self, code: u16, k: u32) {
        self.insns.push(libc_ffi::sock_filter {
            code,
            jt: 0,
            jf: 0,
            k,
        });
    }

    fn jtrue(&mut self, code: u16, k: u32, target_lbl: usize) {
        let idx = self.insns.len();
        self.stmt(code, k);
        self.fixups.push(BpfFixup::CondTrue(idx, target_lbl));
    }

    fn jfalse(&mut self, code: u16, k: u32, target_lbl: usize) {
        let idx = self.insns.len();
        self.stmt(code, k);
        self.fixups.push(BpfFixup::CondFalse(idx, target_lbl));
    }

    fn jmp(&mut self, target_lbl: usize) {
        let idx = self.insns.len();
        self.stmt(BPF_JMP | BPF_JA, 0);
        self.fixups.push(BpfFixup::Jump(idx, target_lbl));
    }

    fn finish(mut self) -> Vec<libc_ffi::sock_filter> {
        for fixup in self.fixups {
            match fixup {
                BpfFixup::CondTrue(idx, lbl) => {
                    let target = self.labels[lbl].expect("unbound cBPF label");
                    assert!(target > idx, "cBPF requires forward-only jumps");
                    let delta = target - (idx + 1);
                    assert!(delta <= u8::MAX as usize, "cBPF jt offset overflow");
                    self.insns[idx].jt = delta as u8;
                }
                BpfFixup::CondFalse(idx, lbl) => {
                    let target = self.labels[lbl].expect("unbound cBPF label");
                    assert!(target > idx, "cBPF requires forward-only jumps");
                    let delta = target - (idx + 1);
                    assert!(delta <= u8::MAX as usize, "cBPF jf offset overflow");
                    self.insns[idx].jf = delta as u8;
                }
                BpfFixup::Jump(idx, lbl) => {
                    let target = self.labels[lbl].expect("unbound cBPF label");
                    assert!(target > idx, "cBPF requires forward-only jumps");
                    self.insns[idx].k = (target - (idx + 1)) as u32;
                }
            }
        }
        self.insns
    }
}

fn emit_drop_background_udp_port(b: &mut BpfBuilder, drop_lbl: usize) {
    for &port in &BACKGROUND_UDP_SINGLE_PORTS {
        b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, port as u32, drop_lbl);
    }
    for &(lo, hi) in &BACKGROUND_UDP_PORT_RANGES {
        let next = b.label();
        b.jfalse(BPF_JMP | BPF_JGE | BPF_K, lo as u32, next);
        b.jfalse(BPF_JMP | BPF_JGT | BPF_K, hi as u32, drop_lbl);
        b.bind(next);
    }
}

/// Build a kernel-space classic BPF (`SO_ATTACH_FILTER`) program for `NETLINK_NETFILTER`
/// conntrack multicast sockets that drops non-UDP (TCP/ICMP/ICMPv6), background UDP ports
/// (identical to `is_background_udp_port`), and unreplied/dying `CT_NEW/UPDATE` messages
/// in-kernel while preserving `NLMSG_OVERRUN` and `CTA_ID`-only `CT_DELETE` events.
pub fn build_ctnetlink_udp_bpf() -> Vec<libc_ffi::sock_filter> {
    let mut b = BpfBuilder::new();
    let check_overrun = b.label();
    let check_family = b.label();
    let lookup_tuple = b.label();
    let no_tuple_orig = b.label();
    let check_src_port = b.label();
    let check_status = b.label();
    let accept = b.label();
    let drop_lbl = b.label();

    // 1. Endian-safe nlmsg_type byte checks (aarch64/x86_64 LE u16 at bytes 4..5):
    //    - buf[5] == 0 && buf[4] == 4 => NLMSG_OVERRUN -> ACCEPT (0xFFFF)
    //    - buf[5] == 1 (NFNL_SUBSYS_CTNETLINK) && buf[4] in {0 (NEW), 2 (DELETE)}
    b.stmt(BPF_LD | BPF_B | BPF_ABS, 5);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, check_overrun);
    b.jfalse(BPF_JMP | BPF_JEQ | BPF_K, NFNL_SUBSYS_CTNETLINK as u32, drop_lbl);
    b.stmt(BPF_LD | BPF_B | BPF_ABS, 4);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, IPCTNL_MSG_CT_NEW as u32, check_family);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, IPCTNL_MSG_CT_DELETE as u32, check_family);
    b.jmp(drop_lbl);

    b.bind(check_overrun);
    b.stmt(BPF_LD | BPF_B | BPF_ABS, 4);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, NLMSG_OVERRUN as u32, accept);
    b.jmp(drop_lbl);

    // 2. Require nfgenmsg.nfgen_family (offset 16) in {AF_INET (2), AF_INET6 (10)}.
    b.bind(check_family);
    b.stmt(BPF_LD | BPF_B | BPF_ABS, 16);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, AF_INET_U8 as u32, lookup_tuple);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6_U8 as u32, lookup_tuple);
    b.jmp(drop_lbl);

    // 3. Locate CTA_TUPLE_ORIG (1) -> CTA_TUPLE_PROTO (2) -> CTA_PROTO_NUM (1) == UDP (17).
    //    Linux net/core/filter.c ABI: SKF_AD_NLATTR / SKF_AD_NLATTR_NEST take
    //    A = byte offset into skb->data, X = target nla_type, returning attr offset in A.
    b.bind(lookup_tuple);
    b.stmt(BPF_LD | BPF_W | BPF_IMM, 20);
    b.stmt(BPF_LDX | BPF_W | BPF_IMM, CTA_TUPLE_ORIG as u32);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF_NLATTR);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, no_tuple_orig);

    // A = offset of CTA_TUPLE_ORIG; find nested CTA_TUPLE_PROTO (2) and cache in M[0].
    b.stmt(BPF_LDX | BPF_W | BPF_IMM, CTA_TUPLE_PROTO as u32);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF_NLATTR_NEST);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, drop_lbl);
    b.stmt(BPF_ST, 0);

    // A = offset of CTA_TUPLE_PROTO; find nested CTA_PROTO_NUM (1) and require IPPROTO_UDP (17).
    b.stmt(BPF_LDX | BPF_W | BPF_IMM, CTA_PROTO_NUM as u32);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF_NLATTR_NEST);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, drop_lbl);
    b.stmt(BPF_MISC | BPF_TAX, 0);
    b.stmt(BPF_LD | BPF_B | BPF_IND, 4);
    b.jfalse(BPF_JMP | BPF_JEQ | BPF_K, IPPROTO_UDP_U8 as u32, drop_lbl);

    // 4. Filter background UDP destination and source ports in-kernel.
    b.stmt(BPF_LD | BPF_W | BPF_MEM, 0);
    b.stmt(BPF_LDX | BPF_W | BPF_IMM, CTA_PROTO_DST_PORT as u32);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF_NLATTR_NEST);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, check_src_port);
    b.stmt(BPF_MISC | BPF_TAX, 0);
    b.stmt(BPF_LD | BPF_H | BPF_IND, 4);
    emit_drop_background_udp_port(&mut b, drop_lbl);

    b.bind(check_src_port);
    b.stmt(BPF_LD | BPF_W | BPF_MEM, 0);
    b.stmt(BPF_LDX | BPF_W | BPF_IMM, CTA_PROTO_SRC_PORT as u32);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF_NLATTR_NEST);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, check_status);
    b.stmt(BPF_MISC | BPF_TAX, 0);
    b.stmt(BPF_LD | BPF_H | BPF_IND, 4);
    emit_drop_background_udp_port(&mut b, drop_lbl);

    // 5. On CT_NEW/UPDATE (buf[4] == 0), require IPS_SEEN_REPLY && !IPS_DYING when CTA_STATUS present.
    b.bind(check_status);
    b.stmt(BPF_LD | BPF_B | BPF_ABS, 4);
    b.jfalse(BPF_JMP | BPF_JEQ | BPF_K, IPCTNL_MSG_CT_NEW as u32, accept);
    b.stmt(BPF_LD | BPF_W | BPF_IMM, 20);
    b.stmt(BPF_LDX | BPF_W | BPF_IMM, CTA_STATUS as u32);
    b.stmt(BPF_LD | BPF_W | BPF_ABS, SKF_AD_OFF_NLATTR);
    b.jtrue(BPF_JMP | BPF_JEQ | BPF_K, 0, accept);
    b.stmt(BPF_MISC | BPF_TAX, 0);
    b.stmt(BPF_LD | BPF_W | BPF_IND, 4);
    b.jfalse(BPF_JMP | BPF_JSET | BPF_K, IPS_SEEN_REPLY, drop_lbl);
    b.jtrue(BPF_JMP | BPF_JSET | BPF_K, IPS_DYING, drop_lbl);
    b.jmp(accept);

    // CTA_TUPLE_ORIG missing: accept ONLY CT_DELETE (carrying CTA_ID); drop CT_NEW.
    b.bind(no_tuple_orig);
    b.stmt(BPF_LD | BPF_B | BPF_ABS, 4);
    b.jfalse(BPF_JMP | BPF_JEQ | BPF_K, IPCTNL_MSG_CT_DELETE as u32, drop_lbl);

    b.bind(accept);
    b.stmt(BPF_RET | BPF_K, 0xFFFF);

    b.bind(drop_lbl);
    b.stmt(BPF_RET | BPF_K, 0);

    b.finish()
}

fn is_sqm_interactive_mark(mark: u32) -> bool {
    if (mark & 0xFFFF_FFF8) == 0x5300_4D00 {
        return (mark & 0x07) <= 1;
    }
    (mark & 0xFFFF_0000) == 0x5300_0000 && (mark & 0x80) != 0 && (mark & 0x07) <= 1
}

/// Canonical L3 address used for zero-allocation VIP matching and flow tuple keying.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FlowIp {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl FlowIp {
    pub fn parse_str(s: &str) -> Option<Self> {
        match s.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some(Self::V4(v4.octets())),
            IpAddr::V6(v6) => Some(Self::V6(v6.octets())),
        }
    }
}

/// Original-direction UDP 4-tuple shared identically between `/proc/net/nf_conntrack`
/// snapshots and `NFNL_SUBSYS_CTNETLINK` `CTA_TUPLE_ORIG` TLV messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct UdpFlowTuple {
    pub src_ip: FlowIp,
    pub dst_ip: FlowIp,
    pub sport: u16,
    pub dport: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FlowKey {
    Tuple(UdpFlowTuple),
    Id(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CtEventKind {
    Upsert,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CtUdpEvent {
    pub kind: CtEventKind,
    pub cta_id: Option<u32>,
    pub tuple: Option<UdpFlowTuple>,
    pub status: u32,
    pub mark: u32,
    pub counters: Option<(u64, u64)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtDatagramResult {
    pub events: Vec<CtUdpEvent>,
    pub overrun: bool,
}

#[inline]
const fn nl_align(len: usize) -> usize {
    (len + 3) & !3
}

pub fn vip_ip_set(vip_ips: &[String]) -> HashSet<FlowIp> {
    vip_ips.iter().filter_map(|s| FlowIp::parse_str(s)).collect()
}

fn parse_proc_conntrack_udp_tuple_and_pkts(line: &str) -> Option<(UdpFlowTuple, u32, u64, u64)> {
    let mut toks = line.split_ascii_whitespace();
    let _l3 = toks.next();
    let _l3num = toks.next();
    if toks.next()? != "udp" {
        return None;
    }
    if line.contains("[UNREPLIED]") {
        return None;
    }
    let mut first_src: Option<&str> = None;
    let mut first_dst: Option<&str> = None;
    let mut first_sport: Option<u16> = None;
    let mut first_dport: Option<u16> = None;
    let mut orig_pkts: Option<u64> = None;
    let mut repl_pkts: Option<u64> = None;
    let mut mark_val: u32 = 0;

    for tok in toks {
        if first_src.is_none() {
            if let Some(ip) = tok.strip_prefix("src=") {
                first_src = Some(ip);
                continue;
            }
        }
        if first_dst.is_none() {
            if let Some(ip) = tok.strip_prefix("dst=") {
                first_dst = Some(ip);
                continue;
            }
        }
        if first_sport.is_none() {
            if let Some(p) = tok.strip_prefix("sport=") {
                first_sport = p.parse::<u16>().ok();
                continue;
            }
        }
        if first_dport.is_none() {
            if let Some(p) = tok.strip_prefix("dport=") {
                first_dport = p.parse::<u16>().ok();
                continue;
            }
        }
        if let Some(pkts) = tok.strip_prefix("packets=") {
            if let Ok(n) = pkts.parse::<u64>() {
                if orig_pkts.is_none() {
                    orig_pkts = Some(n);
                } else if repl_pkts.is_none() {
                    repl_pkts = Some(n);
                }
            }
            continue;
        }
        if let Some(m) = tok.strip_prefix("mark=") {
            mark_val = if let Some(hex) = m.strip_prefix("0x").or_else(|| m.strip_prefix("0X")) {
                u32::from_str_radix(hex, 16).unwrap_or(0)
            } else {
                m.parse::<u32>().unwrap_or(0)
            };
        }
    }

    let dport = first_dport?;
    let sport = first_sport.unwrap_or(0);
    if is_background_udp_port(dport) || is_background_udp_port(sport) {
        return None;
    }
    let src_ip = FlowIp::parse_str(first_src?)?;
    let dst_ip = first_dst.and_then(FlowIp::parse_str).unwrap_or(match src_ip {
        FlowIp::V4(_) => FlowIp::V4([0; 4]),
        FlowIp::V6(_) => FlowIp::V6([0; 16]),
    });
    Some((
        UdpFlowTuple {
            src_ip,
            dst_ip,
            sport,
            dport,
        },
        mark_val,
        orig_pkts.unwrap_or(0),
        repl_pkts.unwrap_or(0),
    ))
}

fn parse_proc_conntrack_udp_line(line: &str) -> Option<(UdpFlowTuple, u32)> {
    let (tuple, mark_val, orig_pkts, repl_pkts) = parse_proc_conntrack_udp_tuple_and_pkts(line)?;
    if orig_pkts < MIN_GAME_FLOW_PKTS || repl_pkts < MIN_GAME_FLOW_PKTS {
        return None;
    }
    Some((tuple, mark_val))
}

fn parse_cta_tuple_ip(attrs: &[u8]) -> (Option<FlowIp>, Option<FlowIp>) {
    let mut src: Option<FlowIp> = None;
    let mut dst: Option<FlowIp> = None;
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        match nla_type {
            CTA_IP_V4_SRC if val.len() == 4 => {
                src = Some(FlowIp::V4([val[0], val[1], val[2], val[3]]));
            }
            CTA_IP_V4_DST if val.len() == 4 => {
                dst = Some(FlowIp::V4([val[0], val[1], val[2], val[3]]));
            }
            CTA_IP_V6_SRC if val.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(val);
                src = Some(FlowIp::V6(b));
            }
            CTA_IP_V6_DST if val.len() == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(val);
                dst = Some(FlowIp::V6(b));
            }
            _ => {}
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    (src, dst)
}

fn parse_cta_tuple_proto(attrs: &[u8]) -> (Option<u8>, Option<u16>, Option<u16>) {
    let mut proto: Option<u8> = None;
    let mut sport: Option<u16> = None;
    let mut dport: Option<u16> = None;
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        match nla_type {
            CTA_PROTO_NUM if !val.is_empty() => {
                proto = Some(val[0]);
            }
            CTA_PROTO_SRC_PORT if val.len() == 2 => {
                sport = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            CTA_PROTO_DST_PORT if val.len() == 2 => {
                dport = Some(u16::from_be_bytes([val[0], val[1]]));
            }
            _ => {}
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    (proto, sport, dport)
}

fn parse_cta_tuple_orig(attrs: &[u8]) -> (Option<u8>, Option<UdpFlowTuple>) {
    let mut src: Option<FlowIp> = None;
    let mut dst: Option<FlowIp> = None;
    let mut proto: Option<u8> = None;
    let mut sport: Option<u16> = None;
    let mut dport: Option<u16> = None;

    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        match nla_type {
            CTA_TUPLE_IP => {
                let (s, d) = parse_cta_tuple_ip(val);
                if s.is_some() {
                    src = s;
                }
                if d.is_some() {
                    dst = d;
                }
            }
            CTA_TUPLE_PROTO => {
                let (p, sp, dp) = parse_cta_tuple_proto(val);
                if p.is_some() {
                    proto = p;
                }
                if sp.is_some() {
                    sport = sp;
                }
                if dp.is_some() {
                    dport = dp;
                }
            }
            _ => {}
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }

    let tuple = match (src, dport) {
        (Some(src_ip), Some(dp)) => {
            let dst_ip = dst.unwrap_or(match src_ip {
                FlowIp::V4(_) => FlowIp::V4([0; 4]),
                FlowIp::V6(_) => FlowIp::V6([0; 16]),
            });
            Some(UdpFlowTuple {
                src_ip,
                dst_ip,
                sport: sport.unwrap_or(0),
                dport: dp,
            })
        }
        _ => None,
    };
    (proto, tuple)
}

fn parse_cta_counters_packets(attrs: &[u8]) -> Option<u64> {
    let mut off = 0usize;
    while off + 4 <= attrs.len() {
        let nla_len = u16::from_ne_bytes([attrs[off], attrs[off + 1]]) as usize;
        let nla_type = u16::from_ne_bytes([attrs[off + 2], attrs[off + 3]]) & NLA_TYPE_MASK;
        if nla_len < 4 || off + nla_len > attrs.len() {
            break;
        }
        let val = &attrs[off + 4..off + nla_len];
        if nla_type == CTA_COUNTERS_PACKETS {
            if val.len() == 8 {
                let mut b = [0u8; 8];
                b.copy_from_slice(val);
                return Some(u64::from_be_bytes(b));
            } else if val.len() == 4 {
                return Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]) as u64);
            }
        }
        let step = nl_align(nla_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    None
}

/// Decode one or more `NETLINK_NETFILTER` `NFNL_SUBSYS_CTNETLINK` messages in a raw
/// Netlink datagram into O(1)-filtered UDP conntrack events (zero heap allocation for
/// rejected TCP/non-UDP messages).
pub fn parse_ctnetlink_datagram(buf: &[u8]) -> CtDatagramResult {
    let mut res = CtDatagramResult::default();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if nlmsg_len < 16 || off + nlmsg_len > buf.len() {
            break;
        }
        if nlmsg_type == NLMSG_OVERRUN {
            res.overrun = true;
        } else if nlmsg_len >= 20 {
            let subsys = (nlmsg_type >> 8) as u8;
            let msg_type = (nlmsg_type & 0xFF) as u8;
            let kind = if subsys == NFNL_SUBSYS_CTNETLINK {
                match msg_type {
                    IPCTNL_MSG_CT_NEW => Some(CtEventKind::Upsert),
                    IPCTNL_MSG_CT_DELETE => Some(CtEventKind::Delete),
                    _ => None,
                }
            } else {
                None
            };

            if let Some(kind) = kind {
                let family = buf[off + 16];
                if family == AF_INET_U8 || family == AF_INET6_U8 {
                    let attrs = &buf[off + 20..off + nlmsg_len];
                    let mut proto: Option<u8> = None;
                    let mut tuple: Option<UdpFlowTuple> = None;
                    let mut status: u32 = 0;
                    let mut mark: u32 = 0;
                    let mut cta_id: Option<u32> = None;
                    let mut orig_pkts: Option<u64> = None;
                    let mut repl_pkts: Option<u64> = None;
                    let mut non_udp = false;

                    let mut aoff = 0usize;
                    while aoff + 4 <= attrs.len() {
                        let nla_len =
                            u16::from_ne_bytes([attrs[aoff], attrs[aoff + 1]]) as usize;
                        let nla_type =
                            u16::from_ne_bytes([attrs[aoff + 2], attrs[aoff + 3]]) & NLA_TYPE_MASK;
                        if nla_len < 4 || aoff + nla_len > attrs.len() {
                            break;
                        }
                        let val = &attrs[aoff + 4..aoff + nla_len];
                        match nla_type {
                            CTA_TUPLE_ORIG => {
                                let (p, t) = parse_cta_tuple_orig(val);
                                proto = p;
                                tuple = t;
                                if proto.is_some_and(|pnum| pnum != IPPROTO_UDP_U8) {
                                    non_udp = true;
                                    break;
                                }
                            }
                            CTA_STATUS if val.len() == 4 => {
                                status = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                            }
                            CTA_MARK if val.len() == 4 => {
                                mark = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                            }
                            CTA_COUNTERS_ORIG => {
                                orig_pkts = parse_cta_counters_packets(val);
                            }
                            CTA_COUNTERS_REPLY => {
                                repl_pkts = parse_cta_counters_packets(val);
                            }
                            CTA_ID if val.len() == 4 => {
                                cta_id = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
                            }
                            _ => {}
                        }
                        let step = nl_align(nla_len);
                        aoff = match aoff.checked_add(step) {
                            Some(next) if next > aoff => next,
                            _ => break,
                        };
                    }

                    if !non_udp {
                        let emit = match kind {
                            CtEventKind::Upsert => proto == Some(IPPROTO_UDP_U8) && tuple.is_some(),
                            CtEventKind::Delete => tuple.is_some() || cta_id.is_some(),
                        };
                        if emit {
                            let counters = match (orig_pkts, repl_pkts) {
                                (Some(o), Some(r)) => Some((o, r)),
                                _ => None,
                            };
                            res.events.push(CtUdpEvent {
                                kind,
                                cta_id,
                                tuple,
                                status,
                                mark,
                                counters,
                            });
                        }
                    }
                }
            }
        }
        let step = nl_align(nlmsg_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    res
}

/// Inspect a `NETLINK_ROUTE` datagram for actionable IPv4 neighbor changes
/// (`RTM_NEWNEIGH` / `RTM_DELNEIGH` with `AF_INET` and `NUD_REACHABLE | NUD_FAILED | NUD_PERMANENT`)
/// or `NLMSG_OVERRUN`, ignoring IPv6 NDP and `STALE`/`DELAY`/`PROBE` churn.
pub fn parse_rtnetlink_neigh_datagram(buf: &[u8]) -> bool {
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let nlmsg_len =
            u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[off + 4], buf[off + 5]]);
        if nlmsg_len < 16 || off + nlmsg_len > buf.len() {
            break;
        }
        if nlmsg_type == NLMSG_OVERRUN {
            return true;
        }
        if matches!(nlmsg_type, RTM_NEWNEIGH | RTM_DELNEIGH) && nlmsg_len >= 28 {
            let family = buf[off + 16];
            let ndm_state = u16::from_ne_bytes([buf[off + 24], buf[off + 25]]);
            if family == AF_INET_U8
                && (ndm_state & (NUD_REACHABLE | NUD_FAILED | NUD_PERMANENT)) != 0
            {
                return true;
            }
        }
        let step = nl_align(nlmsg_len);
        off = match off.checked_add(step) {
            Some(next) if next > off => next,
            _ => break,
        };
    }
    false
}

/// Decoded single Linux `struct inotify_event`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InotifyRawEvent {
    pub wd: c_int,
    pub mask: u32,
    pub name: String,
}

/// Bounds-checked pure-Rust parser for a raw `read()` buffer from `inotify_init1`.
pub fn parse_inotify_buffer(buf: &[u8]) -> Vec<InotifyRawEvent> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 16 <= buf.len() {
        let wd = i32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]]);
        let mask = u32::from_ne_bytes([buf[off + 4], buf[off + 5], buf[off + 6], buf[off + 7]]);
        let name_len =
            u32::from_ne_bytes([buf[off + 12], buf[off + 13], buf[off + 14], buf[off + 15]])
                as usize;
        let Some(end) = off.checked_add(16).and_then(|s| s.checked_add(name_len)) else {
            break;
        };
        if end > buf.len() {
            break;
        }
        let name_slice = &buf[off + 16..end];
        let nul = name_slice.iter().position(|&b| b == 0).unwrap_or(name_slice.len());
        let name = String::from_utf8_lossy(&name_slice[..nul]).into_owned();
        out.push(InotifyRawEvent { wd, mask, name });
        off = end;
    }
    out
}

fn monotonic_sec() -> u64 {
    libc_ffi::monotonic_ms() / 1000
}

/// Event-driven active interactive/game UDP flow set.
///
/// Keyed by canonical original 4-tuple (`UdpFlowTuple`) so flows seeded from an initial
/// `/proc/net/nf_conntrack` snapshot match subsequent `IPCTNL_MSG_CT_NEW/DELETE` Netlink
/// messages 1:1 without leaking stale entries, while maintaining a bounded `cta_id` index
/// (`id_index.len() <= active.len()`) for `DELETE` messages carrying only `CTA_ID`, and a
/// bounded negative cooldown map (`<= 256` entries) preventing repeat low-pps `CT_UPDATE`s
/// from re-arming `/proc/net/nf_conntrack` scans.
#[derive(Clone, Debug, Default)]
pub struct GameFlowTracker {
    active: HashSet<FlowKey>,
    candidates: HashMap<UdpFlowTuple, u8>,
    candidate_cooldown: HashMap<UdpFlowTuple, u64>,
    id_index: HashMap<u32, FlowKey>,
}

impl GameFlowTracker {
    pub fn clear(&mut self) {
        self.active.clear();
        self.candidates.clear();
        self.candidate_cooldown.clear();
        self.id_index.clear();
    }

    pub fn active_count(&self) -> u32 {
        self.active.len() as u32
    }

    pub fn has_pending_candidates(&self) -> bool {
        !self.candidates.is_empty()
    }

    fn record_candidate_cooldown(&mut self, tuple: UdpFlowTuple, now_sec: u64) {
        let until = now_sec.saturating_add(CANDIDATE_COOLDOWN_SEC);
        if self.candidate_cooldown.len() >= CANDIDATE_COOLDOWN_MAX_ENTRIES
            && !self.candidate_cooldown.contains_key(&tuple)
        {
            self.candidate_cooldown.retain(|_, exp| *exp > now_sec);
            if self.candidate_cooldown.len() >= CANDIDATE_COOLDOWN_MAX_ENTRIES {
                if let Some(oldest) = self
                    .candidate_cooldown
                    .iter()
                    .min_by_key(|(_, &exp)| exp)
                    .map(|(&k, _)| k)
                {
                    self.candidate_cooldown.remove(&oldest);
                }
            }
        }
        self.candidate_cooldown.insert(tuple, until);
    }

    fn in_candidate_cooldown(&mut self, tuple: &UdpFlowTuple, now_sec: u64) -> bool {
        match self.candidate_cooldown.get(tuple).copied() {
            Some(until) if now_sec < until => true,
            Some(_) => {
                self.candidate_cooldown.remove(tuple);
                false
            }
            None => false,
        }
    }

    pub fn resync_from_proc_conntrack(&mut self, conntrack_text: &str, vip_ips: &HashSet<FlowIp>) {
        self.clear();
        for line in conntrack_text.lines() {
            let Some((tuple, mark_val)) = parse_proc_conntrack_udp_line(line) else {
                continue;
            };
            if is_sqm_interactive_mark(mark_val) || vip_ips.contains(&tuple.src_ip) {
                self.active.insert(FlowKey::Tuple(tuple));
            }
        }
    }

    /// Verify pending candidate flows (whose Netlink `NEW`/`UPDATE` events lacked packet counters
    /// or had `< MIN_GAME_FLOW_PKTS` packets) against `/proc/net/nf_conntrack`.
    /// Promotes sustained bidirectional flows (`orig_pkts >= 40 && repl_pkts >= 40`) into `active`
    /// and ages out short 1-2 packet probes into a bounded negative cooldown so idle polling
    /// returns to zero.
    pub fn verify_candidates_from_proc_conntrack(
        &mut self,
        conntrack_text: &str,
        vip_ips: &HashSet<FlowIp>,
    ) -> bool {
        self.verify_candidates_from_proc_conntrack_at(conntrack_text, vip_ips, monotonic_sec())
    }

    pub fn verify_candidates_from_proc_conntrack_at(
        &mut self,
        conntrack_text: &str,
        vip_ips: &HashSet<FlowIp>,
        now_sec: u64,
    ) -> bool {
        if self.candidates.is_empty() {
            return false;
        }
        let before = self.active.len();
        let mut observed: HashMap<UdpFlowTuple, (u32, u64, u64)> = HashMap::new();
        for line in conntrack_text.lines() {
            let Some((tuple, mark_val, orig_pkts, repl_pkts)) =
                parse_proc_conntrack_udp_tuple_and_pkts(line)
            else {
                continue;
            };
            if self.candidates.contains_key(&tuple) {
                observed.insert(tuple, (mark_val, orig_pkts, repl_pkts));
            }
        }

        let mut evicted_keys: Vec<FlowKey> = Vec::new();
        let mut cooled_tuples: Vec<UdpFlowTuple> = Vec::new();
        self.candidates.retain(|tuple, rem_probes| {
            let Some(&(mark_val, orig_pkts, repl_pkts)) = observed.get(tuple) else {
                evicted_keys.push(FlowKey::Tuple(*tuple));
                return false;
            };
            if !(is_sqm_interactive_mark(mark_val) || vip_ips.contains(&tuple.src_ip)) {
                evicted_keys.push(FlowKey::Tuple(*tuple));
                return false;
            }
            if orig_pkts >= MIN_GAME_FLOW_PKTS && repl_pkts >= MIN_GAME_FLOW_PKTS {
                self.active.insert(FlowKey::Tuple(*tuple));
                return false;
            }
            *rem_probes = rem_probes.saturating_sub(1);
            if *rem_probes == 0 {
                evicted_keys.push(FlowKey::Tuple(*tuple));
                cooled_tuples.push(*tuple);
                false
            } else {
                true
            }
        });

        for tuple in cooled_tuples {
            self.record_candidate_cooldown(tuple, now_sec);
        }
        if !evicted_keys.is_empty() {
            self.id_index
                .retain(|_, k| self.active.contains(k) || !evicted_keys.contains(k));
        }
        self.active.len() != before
    }

    /// Apply a decoded `NETLINK_NETFILTER` UDP event and return `true` if `active_count` changed.
    pub fn apply_event(&mut self, ev: CtUdpEvent, vip_ips: &HashSet<FlowIp>) -> bool {
        self.apply_event_at(ev, vip_ips, monotonic_sec())
    }

    pub fn apply_event_at(
        &mut self,
        ev: CtUdpEvent,
        vip_ips: &HashSet<FlowIp>,
        now_sec: u64,
    ) -> bool {
        let before = self.active.len();
        match ev.kind {
            CtEventKind::Delete => {
                if let Some(tuple) = ev.tuple {
                    let key = FlowKey::Tuple(tuple);
                    self.active.remove(&key);
                    self.candidates.remove(&tuple);
                    self.candidate_cooldown.remove(&tuple);
                    if let Some(id) = ev.cta_id {
                        self.id_index.remove(&id);
                    }
                } else if let Some(id) = ev.cta_id {
                    if let Some(key) = self.id_index.remove(&id) {
                        self.active.remove(&key);
                        if let FlowKey::Tuple(t) = key {
                            self.candidates.remove(&t);
                            self.candidate_cooldown.remove(&t);
                        }
                    }
                    self.active.remove(&FlowKey::Id(id));
                }
            }
            CtEventKind::Upsert => {
                let Some(tuple) = ev.tuple else {
                    return false;
                };
                let key = FlowKey::Tuple(tuple);
                let seen_reply = (ev.status & IPS_SEEN_REPLY) != 0;
                let dying = (ev.status & IPS_DYING) != 0;
                let qualifies = seen_reply
                    && !dying
                    && !is_background_udp_port(tuple.dport)
                    && !is_background_udp_port(tuple.sport)
                    && (is_sqm_interactive_mark(ev.mark) || vip_ips.contains(&tuple.src_ip));
                if qualifies {
                    match ev.counters {
                        Some((orig_pkts, repl_pkts))
                            if orig_pkts >= MIN_GAME_FLOW_PKTS
                                && repl_pkts >= MIN_GAME_FLOW_PKTS =>
                        {
                            self.candidates.remove(&tuple);
                            self.candidate_cooldown.remove(&tuple);
                            self.active.insert(key);
                            if let Some(id) = ev.cta_id {
                                self.id_index.insert(id, key);
                            }
                        }
                        Some(_) => {
                            self.active.remove(&key);
                            if !self.in_candidate_cooldown(&tuple, now_sec) {
                                self.candidates.entry(tuple).or_insert(CANDIDATE_MAX_PROBES);
                                if let Some(id) = ev.cta_id {
                                    self.id_index.insert(id, key);
                                }
                            } else if let Some(id) = ev.cta_id {
                                self.id_index.remove(&id);
                            }
                        }
                        None => {
                            if !self.active.contains(&key) {
                                if !self.in_candidate_cooldown(&tuple, now_sec) {
                                    self.candidates.entry(tuple).or_insert(CANDIDATE_MAX_PROBES);
                                    if let Some(id) = ev.cta_id {
                                        self.id_index.insert(id, key);
                                    }
                                }
                            } else if let Some(id) = ev.cta_id {
                                self.id_index.insert(id, key);
                            }
                        }
                    }
                } else {
                    self.active.remove(&key);
                    self.candidates.remove(&tuple);
                    if let Some(id) = ev.cta_id {
                        self.id_index.remove(&id);
                    }
                }
            }
        }
        self.active.len() != before
    }
}

/// Compute adaptive `poll()` timeout for the unified lowlat supervisor loop.
pub fn compute_poll_timeout_ms(
    fsm: &AdaptiveAqlFsm,
    mode: AqlMode,
    active_game_flows: u32,
    fw4_debounce_countdown: u32,
    post_fw4_repin_countdown: u32,
    _mlo_configured: bool,
    ct_netlink_active: bool,
) -> i32 {
    if fsm.is_transitioning(mode, active_game_flows)
        || fw4_debounce_countdown > 0
        || post_fw4_repin_countdown > 0
    {
        return POLL_TIMEOUT_ACTIVE_MS;
    }
    if mode == AqlMode::Auto && !ct_netlink_active {
        return POLL_TIMEOUT_FALLBACK_MS;
    }
    POLL_TIMEOUT_IDLE_MS
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InotifyChanges {
    pub sqm_changed: bool,
    pub leases_changed: bool,
    pub wireless_changed: bool,
    pub stopped_created: bool,
    pub rearm_leases: bool,
    pub leases_watch_ignored: bool,
}

pub struct InotifyRouteSpec<'a> {
    pub wd_leases_dir: c_int,
    pub wd_leases_file: c_int,
    pub wd_etc_dir: c_int,
    pub leases_name: &'a str,
    pub sqm_name: &'a str,
    pub wireless_name: &'a str,
    pub stopped_name: &'a str,
}

pub fn classify_inotify_events(
    events: &[InotifyRawEvent],
    spec: &InotifyRouteSpec<'_>,
) -> InotifyChanges {
    let mut changes = InotifyChanges::default();
    for ev in events {
        if (ev.mask & IN_Q_OVERFLOW) != 0 {
            changes.sqm_changed = true;
            changes.leases_changed = true;
            changes.wireless_changed = true;
            changes.stopped_created = true;
            changes.rearm_leases = true;
            continue;
        }
        if ev.wd == spec.wd_leases_file && spec.wd_leases_file >= 0 {
            if (ev.mask & (IN_MODIFY | IN_CLOSE_WRITE)) != 0 {
                changes.leases_changed = true;
            }
            if (ev.mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) != 0 {
                if (ev.mask & IN_IGNORED) != 0 {
                    changes.leases_watch_ignored = true;
                }
                changes.leases_changed = true;
                changes.rearm_leases = true;
            }
        }
        if ev.wd == spec.wd_leases_dir && spec.wd_leases_dir >= 0 {
            if ev.name == spec.leases_name {
                changes.leases_changed = true;
                if (ev.mask & (IN_MOVED_TO | IN_CREATE | IN_DELETE)) != 0 {
                    changes.rearm_leases = true;
                }
            } else if ev.name == spec.stopped_name {
                changes.stopped_created = true;
            }
        }
        if ev.wd == spec.wd_etc_dir && spec.wd_etc_dir >= 0 {
            if ev.name == spec.sqm_name {
                changes.sqm_changed = true;
            } else if ev.name == spec.wireless_name {
                changes.wireless_changed = true;
            }
        }
    }
    changes
}

#[cfg(target_os = "linux")]
fn set_netlink_rcvbuf(fd: c_int, bytes: c_int) {
    let rc = unsafe {
        libc_ffi::setsockopt(
            fd,
            libc_ffi::SOL_SOCKET,
            SO_RCVBUFFORCE,
            &bytes as *const c_int as *const c_void,
            std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
        )
    };
    if rc != 0 {
        unsafe {
            let _ = libc_ffi::setsockopt(
                fd,
                libc_ffi::SOL_SOCKET,
                libc_ffi::SO_RCVBUF,
                &bytes as *const c_int as *const c_void,
                std::mem::size_of::<c_int>() as libc_ffi::socklen_t,
            );
        }
    }
}

#[cfg(target_os = "linux")]
fn attach_ctnetlink_udp_bpf(fd: c_int) {
    let prog = build_ctnetlink_udp_bpf();
    let fprog = libc_ffi::sock_fprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    unsafe {
        // Non-fatal fallback: userspace parser still filters identically if kernel declines.
        let _ = libc_ffi::setsockopt(
            fd,
            libc_ffi::SOL_SOCKET,
            libc_ffi::SO_ATTACH_FILTER,
            &fprog as *const libc_ffi::sock_fprog as *const c_void,
            std::mem::size_of::<libc_ffi::sock_fprog>() as libc_ffi::socklen_t,
        );
    }
}

#[cfg(target_os = "linux")]
struct ConntrackNetlink {
    fd: libc_ffi::OwnedFd,
    buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl ConntrackNetlink {
    fn open() -> Option<Self> {
        let fd = unsafe {
            libc_ffi::socket(
                libc_ffi::AF_NETLINK,
                libc_ffi::SOCK_RAW | libc_ffi::SOCK_NONBLOCK | libc_ffi::SOCK_CLOEXEC,
                NETLINK_NETFILTER,
            )
        };
        if fd < 0 {
            return None;
        }
        let owned = libc_ffi::OwnedFd(fd);
        set_netlink_rcvbuf(owned.raw(), CT_NETLINK_RCVBUF_BYTES);
        attach_ctnetlink_udp_bpf(owned.raw());
        let addr = SockAddrNl {
            nl_family: libc_ffi::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: NFNLGRP_CONNTRACK_MASK,
        };
        let rc = unsafe {
            libc_ffi::bind(
                owned.raw(),
                &addr as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as libc_ffi::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(Self {
            fd: owned,
            buf: vec![0u8; 16384],
        })
    }

    fn raw_fd(&self) -> c_int {
        self.fd.raw()
    }

    /// Drain all queued conntrack Netlink datagrams; returns `true` if `ENOBUFS` or
    /// `NLMSG_OVERRUN` requires a one-shot `/proc/net/nf_conntrack` resync.
    fn drain(&mut self, tracker: &mut GameFlowTracker, vip_ips: &HashSet<FlowIp>) -> bool {
        let fd = self.fd.raw();
        let mut need_resync = false;
        let mut enobufs_count = 0u32;
        loop {
            let n = unsafe {
                libc_ffi::recvfrom(
                    fd,
                    self.buf.as_mut_ptr() as *mut c_void,
                    self.buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n > 0 {
                let parsed = parse_ctnetlink_datagram(&self.buf[..n as usize]);
                if parsed.overrun {
                    need_resync = true;
                }
                for ev in parsed.events {
                    tracker.apply_event(ev, vip_ips);
                }
                continue;
            }
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc_ffi::EINTR {
                    continue;
                }
                if err == ENOBUFS {
                    need_resync = true;
                    enobufs_count += 1;
                    if enobufs_count < 16 {
                        continue;
                    }
                    break;
                }
                if err == libc_ffi::EAGAIN || err == libc_ffi::EWOULDBLOCK {
                    break;
                }
            }
            break;
        }
        need_resync
    }
}

#[cfg(not(target_os = "linux"))]
struct ConntrackNetlink;

#[cfg(not(target_os = "linux"))]
impl ConntrackNetlink {
    fn open() -> Option<Self> {
        None
    }

    fn raw_fd(&self) -> c_int {
        -1
    }

    fn drain(&mut self, _tracker: &mut GameFlowTracker, _vip_ips: &HashSet<FlowIp>) -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
struct NeighNetlink {
    fd: libc_ffi::OwnedFd,
    buf: Vec<u8>,
}

#[cfg(target_os = "linux")]
impl NeighNetlink {
    fn open() -> Option<Self> {
        let fd = unsafe {
            libc_ffi::socket(
                libc_ffi::AF_NETLINK,
                libc_ffi::SOCK_RAW | libc_ffi::SOCK_NONBLOCK | libc_ffi::SOCK_CLOEXEC,
                NETLINK_ROUTE,
            )
        };
        if fd < 0 {
            return None;
        }
        let owned = libc_ffi::OwnedFd(fd);
        set_netlink_rcvbuf(owned.raw(), NEIGH_NETLINK_RCVBUF_BYTES);
        let addr = SockAddrNl {
            nl_family: libc_ffi::AF_NETLINK as u16,
            nl_pad: 0,
            nl_pid: 0,
            nl_groups: RTMGRP_NEIGH,
        };
        let rc = unsafe {
            libc_ffi::bind(
                owned.raw(),
                &addr as *const SockAddrNl as *const c_void,
                std::mem::size_of::<SockAddrNl>() as libc_ffi::socklen_t,
            )
        };
        if rc != 0 {
            return None;
        }
        Some(Self {
            fd: owned,
            buf: vec![0u8; 4096],
        })
    }

    fn raw_fd(&self) -> c_int {
        self.fd.raw()
    }

    fn drain(&mut self) -> bool {
        let fd = self.fd.raw();
        let mut changed = false;
        let mut enobufs_count = 0u32;
        loop {
            let n = unsafe {
                libc_ffi::recvfrom(
                    fd,
                    self.buf.as_mut_ptr() as *mut c_void,
                    self.buf.len(),
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                )
            };
            if n > 0 {
                if parse_rtnetlink_neigh_datagram(&self.buf[..n as usize]) {
                    changed = true;
                }
                continue;
            }
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc_ffi::EINTR {
                    continue;
                }
                if err == ENOBUFS {
                    changed = true;
                    enobufs_count += 1;
                    if enobufs_count < 16 {
                        continue;
                    }
                    break;
                }
                if err == libc_ffi::EAGAIN || err == libc_ffi::EWOULDBLOCK {
                    break;
                }
            }
            break;
        }
        changed
    }
}

#[cfg(not(target_os = "linux"))]
struct NeighNetlink;

#[cfg(not(target_os = "linux"))]
impl NeighNetlink {
    fn open() -> Option<Self> {
        None
    }

    fn raw_fd(&self) -> c_int {
        -1
    }

    fn drain(&mut self) -> bool {
        false
    }
}

#[cfg(target_os = "linux")]
struct InotifyWatcher {
    fd: libc_ffi::OwnedFd,
    wd_leases_dir: c_int,
    wd_leases_file: c_int,
    wd_etc_dir: c_int,
    watches_stopped: bool,
    leases_path: PathBuf,
    leases_name: String,
    sqm_name: String,
    wireless_name: String,
    stopped_name: String,
}

#[cfg(target_os = "linux")]
impl InotifyWatcher {
    fn add_watch(fd: c_int, path: &Path, mask: u32) -> c_int {
        let Ok(c) = CString::new(path.as_os_str().as_bytes()) else {
            return -1;
        };
        unsafe { inotify_add_watch(fd, c.as_ptr(), mask) }
    }

    fn open(paths: &LowlatPaths) -> Option<Self> {
        let fd = unsafe { inotify_init1(IN_NONBLOCK | IN_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let owned = libc_ffi::OwnedFd(fd);
        let leases_dir = paths.dhcp_leases_path.parent().unwrap_or_else(|| Path::new("/tmp"));
        let etc_dir = paths.sqm_uci_path.parent().unwrap_or_else(|| Path::new("/etc/config"));
        let stopped_dir = paths.stopped_path.parent().unwrap_or_else(|| Path::new("/tmp"));

        let dir_mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_CREATE | IN_DELETE;
        let etc_mask = dir_mask | IN_MODIFY;
        let same_dir = leases_dir == etc_dir;

        let wd_leases_dir = Self::add_watch(owned.raw(), leases_dir, if same_dir { etc_mask } else { dir_mask });
        let wd_etc_dir = if same_dir {
            wd_leases_dir
        } else {
            Self::add_watch(owned.raw(), etc_dir, etc_mask)
        };
        let wd_leases_file = Self::add_watch(
            owned.raw(),
            &paths.dhcp_leases_path,
            IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF,
        );
        let watches_stopped = wd_leases_dir >= 0 && stopped_dir == leases_dir;

        let fname = |p: &Path, fallback: &str| -> String {
            p.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or(fallback)
                .to_string()
        };

        Some(Self {
            fd: owned,
            wd_leases_dir,
            wd_leases_file,
            wd_etc_dir,
            watches_stopped,
            leases_path: paths.dhcp_leases_path.clone(),
            leases_name: fname(&paths.dhcp_leases_path, "dhcp.leases"),
            sqm_name: fname(&paths.sqm_uci_path, "sqm-npu"),
            wireless_name: fname(&paths.wireless_uci_path, "wireless"),
            stopped_name: fname(&paths.stopped_path, "g100s-lowlat.stopped"),
        })
    }

    fn raw_fd(&self) -> c_int {
        self.fd.raw()
    }

    fn watches_stopped(&self) -> bool {
        self.watches_stopped
    }

    fn rearm_leases_file_watch(&mut self) {
        if self.wd_leases_file >= 0 {
            unsafe {
                let _ = inotify_rm_watch(self.fd.raw(), self.wd_leases_file);
            }
            self.wd_leases_file = -1;
        }
        self.wd_leases_file = Self::add_watch(
            self.fd.raw(),
            &self.leases_path,
            IN_MODIFY | IN_CLOSE_WRITE | IN_DELETE_SELF | IN_MOVE_SELF,
        );
    }

    fn drain(&mut self) -> InotifyChanges {
        let mut buf = [0u8; 4096];
        let mut merged = InotifyChanges::default();
        loop {
            let n = unsafe {
                libc_ffi::read(self.fd.raw(), buf.as_mut_ptr() as *mut c_void, buf.len())
            };
            if n > 0 {
                let raw_events = parse_inotify_buffer(&buf[..n as usize]);
                let spec = InotifyRouteSpec {
                    wd_leases_dir: self.wd_leases_dir,
                    wd_leases_file: self.wd_leases_file,
                    wd_etc_dir: self.wd_etc_dir,
                    leases_name: &self.leases_name,
                    sqm_name: &self.sqm_name,
                    wireless_name: &self.wireless_name,
                    stopped_name: &self.stopped_name,
                };
                let batch = classify_inotify_events(&raw_events, &spec);
                merged.sqm_changed |= batch.sqm_changed;
                merged.leases_changed |= batch.leases_changed;
                merged.wireless_changed |= batch.wireless_changed;
                merged.stopped_created |= batch.stopped_created;
                merged.rearm_leases |= batch.rearm_leases;
                if batch.leases_watch_ignored {
                    self.wd_leases_file = -1;
                }
                continue;
            }
            if n < 0 {
                let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err == libc_ffi::EINTR {
                    continue;
                }
            }
            break;
        }
        if merged.rearm_leases {
            self.rearm_leases_file_watch();
        }
        merged
    }
}

#[cfg(not(target_os = "linux"))]
struct InotifyWatcher;

#[cfg(not(target_os = "linux"))]
impl InotifyWatcher {
    fn open(_paths: &LowlatPaths) -> Option<Self> {
        None
    }

    fn raw_fd(&self) -> c_int {
        -1
    }

    fn watches_stopped(&self) -> bool {
        false
    }

    fn drain(&mut self) -> InotifyChanges {
        InotifyChanges::default()
    }
}

/// Count active bidirectional interactive/game/VIP UDP flows in `/proc/net/nf_conntrack`.
///
/// Matches UDP flows that are not `[UNREPLIED]` and are not standard background/QUIC
/// ports, when EITHER:
/// 1. Carrying a committed ZTE SQM interactive Q0/Q1 ctmark (`0x5300xxxx` with bit 7 set
///    and queue `(mark & 7) <= 1`, e.g. `0x530038d9` VIP Q1), OR
/// 2. Originating from one of `vip_ips` (active VIP host).
pub fn count_active_game_udp_flows(conntrack_text: &str, vip_ips: &[String]) -> u32 {
    let vip_set = vip_ip_set(vip_ips);
    let mut count = 0u32;
    for line in conntrack_text.lines() {
        let Some((tuple, mark_val)) = parse_proc_conntrack_udp_line(line) else {
            continue;
        };
        if is_sqm_interactive_mark(mark_val) || vip_set.contains(&tuple.src_ip) {
            count = count.saturating_add(1);
        }
    }
    count
}

/// Apply MT7993 AQL limits and threshold across every `phy*` directory under `aql_root`.
pub fn apply_aql_profile(aql_root: &Path, profile: AqlProfile) -> u32 {
    let Ok(rd) = fs::read_dir(aql_root) else {
        return 0;
    };
    let mut applied = 0u32;
    let mut dirs: Vec<PathBuf> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name();
            let s = name.to_string_lossy();
            if s.starts_with("phy") && e.path().is_dir() {
                Some(e.path())
            } else {
                None
            }
        })
        .collect();
    dirs.sort();

    for phy in dirs {
        let lim_path = phy.join("aql_txq_limit");
        let thr_path = phy.join("aql_threshold");
        let mut wrote_any = false;
        if lim_path.exists() {
            for (ac, lo, hi) in profile.txq_limits() {
                if fs::write(&lim_path, format!("{ac} {lo} {hi}\n")).is_ok() {
                    wrote_any = true;
                }
            }
        }
        if thr_path.exists() {
            if fs::write(&thr_path, format!("{}\n", profile.threshold())).is_ok() {
                wrote_any = true;
            }
        }
        if wrote_any {
            applied += 1;
        }
    }
    applied
}

/// Compute ARM64 GICv3-aware hardware IRQ affinity plan from `/proc/interrupts` text.
///
/// IMPORTANT: Linux ARM64 GICv3 (`gic_set_affinity`) picks a single target CPU via
/// `cpumask_any_and()`, so multi-bit masks like `0x3` silently pin 100% of interrupts
/// onto CPU0! Always assign explicit single-CPU bitmasks:
/// - **CPU0 (`0x1`) — NPU / Optical / Crypto / Companion Plane**: PON, ETH, IDM,
///   WOE-TX (dual-core), BTTL-SEC IPsec (dual-core), FTTR companion SPI (`14f05000.spi`
///   / `zx279201`), PON/UX3326S I2C (`14f03000.i2c` / `14f04000.i2c`), and USB (`xhci-hcd`
///   / `usb`) so companion polling & USB never preempt MT7993 Wi-Fi 7 on CPU1;
/// - **CPU1 (`0x2`) — Dedicated MT7993 Wi-Fi 7 Plane**: PCIe Wi-Fi (`mt7996e`/`mt7915e`/
///   `ath12k`), `zx-woe0`, `zx-woe-rx`, and `zx-woe1` (dual-core; CPU3 on 4+ cores).
pub fn plan_irq_affinities(interrupts_text: &str, ncpu: i32) -> Vec<(u32, u32)> {
    if ncpu < 2 {
        return Vec::new();
    }
    let mut plan = Vec::new();
    for line in interrupts_text.lines() {
        let Some((lhs, _)) = line.split_once(':') else {
            continue;
        };
        let Ok(irq) = lhs.trim().parse::<u32>() else {
            continue;
        };
        let lower = line.to_ascii_lowercase();
        let mask = if line.contains("zx279133-pon")
            || line.contains("zx279133-eth")
            || line.contains("zx279133-idm")
            || line.contains("idm-local")
            || line.contains("zx279133-rx")
            || line.contains("zx279133-tx")
            || line.contains("zx-idm")
            || line.contains("19000000.ethernet")
            || line.contains("14f05000.spi")
            || lower.contains("zx279201")
            || line.contains("14f03000.i2c")
            || line.contains("14f04000.i2c")
            || lower.contains("xhci-hcd")
            || lower.contains("usb")
        {
            Some(1u32)
        } else if line.contains("zx-woe-tx") {
            Some(if ncpu >= 4 { 4 } else { 1 })
        } else if line.contains("mt7996e")
            || line.contains("mt7915e")
            || line.contains("ath12k")
            || line.contains("zx-woe0")
            || line.contains("zx-woe-rx")
        {
            Some(2u32)
        } else if line.contains("zx-woe1") {
            Some(if ncpu >= 4 { 8 } else { 2 })
        } else if line.contains("zx279133-ipsec") {
            Some(if ncpu >= 4 { 8 } else { 1 })
        } else {
            None
        };
        if let Some(m) = mask {
            plan.push((irq, m));
        }
    }
    plan
}

/// Deterministic Cortex-A53 dual-core RPS + XPS affinity planner (`(rps_cpus, xps_cpus)`).
///
/// - **RPS (`rps_cpus`)**: Always `"0"` on hardware-offloaded wired, optical, FTTR, and
///   Wi-Fi 7 netdevs so Linux never generates cross-core software RPS `IPI1` traffic.
/// - **XPS (`xps_cpus`)**: `"1"` (CPU0) on wired/optical/companion/IPsec netdevs
///   (`eth0`, `lan1..5`, `pon`, `fttr0`, `mini-olt`, `xfrm0`, `zx_sec_udp`); `"2"` (CPU1)
///   on MT7993 Wi-Fi 7 netdevs (`phy*-ap*`, `phy*-sta*`, `wlan*`, `zte-mld*`).
pub fn plan_rps_xps(netdev_name: &str, ncpu: usize) -> Option<(&'static str, &'static str)> {
    if ncpu < 2 {
        return None;
    }
    let is_cpu0_plane = matches!(
        netdev_name,
        "eth0"
            | "lan1"
            | "lan2"
            | "lan3"
            | "lan4"
            | "lan5"
            | "pon"
            | "fttr0"
            | "mini-olt"
            | "xfrm0"
            | "zx_sec_udp"
    );
    if is_cpu0_plane {
        return Some(("0", "1"));
    }
    let is_wifi_plane = (netdev_name.starts_with("phy")
        && (netdev_name.contains("-ap") || netdev_name.contains("-sta")))
        || netdev_name.starts_with("wlan")
        || netdev_name.starts_with("zte-mld");
    if is_wifi_plane {
        return Some(("0", "2"));
    }
    None
}

fn write_sysfs_hex_mask_if_changed(path: &Path, target_hex: &str) -> bool {
    if !path.exists() {
        return false;
    }
    let target_val = u64::from_str_radix(target_hex.trim(), 16).ok();
    let cur_matches = fs::read_to_string(path)
        .ok()
        .and_then(|s| {
            let trimmed = s.trim().trim_start_matches("0x").trim_start_matches("0X");
            if trimmed.is_empty() {
                None
            } else {
                u64::from_str_radix(trimmed, 16).ok()
            }
        })
        .is_some_and(|cur| target_val == Some(cur));
    if cur_matches {
        return false;
    }
    fs::write(path, format!("{target_hex}\n")).is_ok()
}

/// Apply deterministic `rps_cpus` & `xps_cpus` masks across `<net_root>/*/queues/*`.
pub fn apply_rps_xps(net_root: &Path, ncpu: usize) -> u32 {
    if ncpu < 2 {
        return 0;
    }
    let Ok(rd) = fs::read_dir(net_root) else {
        return 0;
    };
    let mut devs: Vec<(String, PathBuf)> = rd
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().to_str()?.to_string();
            let path = e.path();
            path.is_dir().then_some((name, path))
        })
        .collect();
    devs.sort_by(|a, b| a.0.cmp(&b.0));

    let mut wrote = 0u32;
    for (dev_name, dev_path) in devs {
        let Some((rps, xps)) = plan_rps_xps(&dev_name, ncpu) else {
            continue;
        };
        let queues_dir = dev_path.join("queues");
        let Ok(qrd) = fs::read_dir(&queues_dir) else {
            continue;
        };
        let mut qentries: Vec<(String, PathBuf)> = qrd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_str()?.to_string();
                Some((name, e.path()))
            })
            .collect();
        qentries.sort_by(|a, b| a.0.cmp(&b.0));
        for (qname, qpath) in qentries {
            if qname.starts_with("rx-") {
                if write_sysfs_hex_mask_if_changed(&qpath.join("rps_cpus"), rps) {
                    wrote += 1;
                }
            } else if qname.starts_with("tx-") {
                if write_sysfs_hex_mask_if_changed(&qpath.join("xps_cpus"), xps) {
                    wrote += 1;
                }
            }
        }
    }
    wrote
}

fn reset_rps_xps(net_root: &Path, ncpu: usize) {
    if ncpu < 2 {
        return;
    }
    let Ok(rd) = fs::read_dir(net_root) else {
        return;
    };
    for entry in rd.flatten() {
        let fname = entry.file_name();
        let Some(dev_name) = fname.to_str() else {
            continue;
        };
        if plan_rps_xps(dev_name, ncpu).is_none() {
            continue;
        }
        let Ok(qrd) = fs::read_dir(entry.path().join("queues")) else {
            continue;
        };
        for q in qrd.flatten() {
            let qname_os = q.file_name();
            let Some(qname) = qname_os.to_str() else {
                continue;
            };
            if qname.starts_with("rx-") {
                let _ = write_sysfs_hex_mask_if_changed(&q.path().join("rps_cpus"), "0");
            } else if qname.starts_with("tx-") {
                let _ = write_sysfs_hex_mask_if_changed(&q.path().join("xps_cpus"), "0");
            }
        }
    }
}

/// Pin PCIe Wi-Fi vendor (`0x14c3` MediaTek / `0x17cb` Qualcomm) MSI & legacy IRQs
/// to CPU1 (`0x2`) so they never collide with NPU/IDM/PON IRQs on CPU0 under GICv3.
fn apply_pcie_wifi_irqs(proc_root: &Path, pci_root: &Path, ncpu: i32) -> u32 {
    if ncpu < 2 {
        return 0;
    }
    let Ok(rd) = fs::read_dir(pci_root) else {
        return 0;
    };
    let mut wrote = 0u32;
    for entry in rd.flatten() {
        let dev = entry.path();
        let Ok(vendor) = fs::read_to_string(dev.join("vendor")) else {
            continue;
        };
        let v = vendor.trim();
        if !v.eq_ignore_ascii_case("0x14c3") && !v.eq_ignore_ascii_case("0x17cb") {
            continue;
        }
        let mut has_msi = false;
        if let Ok(msi_rd) = fs::read_dir(dev.join("msi_irqs")) {
            for msi in msi_rd.flatten() {
                let name = msi.file_name();
                let s = name.to_string_lossy();
                if let Ok(irq) = s.parse::<u32>() {
                    has_msi = true;
                    let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                    if aff.exists() && fs::write(&aff, "2").is_ok() {
                        wrote += 1;
                    }
                }
            }
        }
        if !has_msi {
            if let Ok(irq_s) = fs::read_to_string(dev.join("irq")) {
                if let Ok(irq) = irq_s.trim().parse::<u32>() {
                    if irq > 0 {
                        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                        if aff.exists() && fs::write(&aff, "2").is_ok() {
                            wrote += 1;
                        }
                    }
                }
            }
        }
    }
    wrote
}

/// Apply GICv3-aware PON / NPU / PCIe Wi-Fi / WOE / BTTL IPsec IRQ affinity masks under `proc_root`.
pub fn apply_irq_affinities(proc_root: &Path, pci_root: &Path, ncpu: i32) -> (u32, bool) {
    let mut wrote = apply_pcie_wifi_irqs(proc_root, pci_root, ncpu);
    let Ok(text) = fs::read_to_string(proc_root.join("interrupts")) else {
        return (wrote, wrote > 0);
    };
    let plan = plan_irq_affinities(&text, ncpu);
    for (irq, mask) in &plan {
        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
        if aff.exists() && fs::write(&aff, format!("{mask:x}")).is_ok() {
            wrote += 1;
        }
    }
    (wrote, wrote > 0)
}

/// Reset planned IRQs & PCIe Wi-Fi IRQs back to full CPU mask when `zte-lowlat stop` is called.
fn reset_irq_affinities_all(proc_root: &Path, pci_root: &Path, ncpu: i32) {
    if ncpu < 2 {
        return;
    }
    let sym_mask: u32 = if ncpu >= 32 {
        u32::MAX
    } else {
        ((1u64 << (ncpu as u32)) - 1) as u32
    };
    let mask_hex = format!("{sym_mask:x}");
    if let Ok(rd) = fs::read_dir(pci_root) {
        for entry in rd.flatten() {
            let dev = entry.path();
            let Ok(vendor) = fs::read_to_string(dev.join("vendor")) else {
                continue;
            };
            let v = vendor.trim();
            if !v.eq_ignore_ascii_case("0x14c3") && !v.eq_ignore_ascii_case("0x17cb") {
                continue;
            }
            if let Ok(msi_rd) = fs::read_dir(dev.join("msi_irqs")) {
                for msi in msi_rd.flatten() {
                    if let Ok(irq) = msi.file_name().to_string_lossy().parse::<u32>() {
                        let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
                        if aff.exists() {
                            let _ = fs::write(&aff, &mask_hex);
                        }
                    }
                }
            }
        }
    }
    if let Ok(text) = fs::read_to_string(proc_root.join("interrupts")) {
        for (irq, _) in plan_irq_affinities(&text, ncpu) {
            let aff = proc_root.join("irq").join(irq.to_string()).join("smp_affinity");
            if aff.exists() {
                let _ = fs::write(&aff, &mask_hex);
            }
        }
    }
}

fn pin_threads_in_process(
    proc_root: &Path,
    cpu: &str,
    nice: Option<i32>,
    comm_list: &str,
    kthread_only: bool,
    ops: &dyn ProcessControl,
) -> bool {
    let mut args = vec![
        "cpupin".to_string(),
        "--proc-root".to_string(),
        proc_root.to_string_lossy().into_owned(),
        "--cpu".to_string(),
        cpu.to_string(),
        "--comm".to_string(),
        comm_list.to_string(),
    ];
    if let Some(n) = nice {
        args.push("--nice".to_string());
        args.push(n.to_string());
    }
    if kthread_only {
        args.push("--kthread-only".to_string());
    }
    let mut sink_out = io::sink();
    let mut sink_err = io::sink();
    run_cpupin(&args, ops, &mut sink_out, &mut sink_err) == 0
}

fn read_nice_from_proc_stat(stat_path: &Path) -> Option<i32> {
    let text = fs::read_to_string(stat_path).ok()?;
    let rparen = text.rfind(')')?;
    let after = text.get(rparen + 1..)?.trim_start();
    // Field 3 (state) is index 0 after ')'; field 19 (nice) is index 16.
    after.split_ascii_whitespace().nth(16)?.parse::<i32>().ok()
}

/// Ensure `dnsmasq` runs across all CPUs (`"all"`) and recover any positive `nice > 0`
/// back to `0` without demoting negative/zero nice values.
pub fn recover_dnsmasq_nice_and_affinity(proc_root: &Path, ops: &dyn ProcessControl) {
    let _ = pin_threads_in_process(proc_root, "all", None, "dnsmasq", false, ops);
    let Ok(rd) = fs::read_dir(proc_root) else {
        return;
    };
    for entry in rd.flatten() {
        let name_os = entry.file_name();
        let Some(pid_str) = name_os.to_str() else {
            continue;
        };
        if !is_numeric_name(pid_str) {
            continue;
        }
        let Some(pid_i) = parse_strict_int(pid_str, 1, i32::MAX as i64) else {
            continue;
        };
        let is_dnsmasq = read_proc_comm(proc_root, pid_str)
            .is_some_and(|c| c == "dnsmasq")
            || read_proc_argv0_base(proc_root, pid_str).is_some_and(|a| a == "dnsmasq");
        if !is_dnsmasq {
            continue;
        }
        let proc_dir = proc_root.join(pid_str);
        let proc_nice = read_nice_from_proc_stat(&proc_dir.join("stat"));
        let task_dir = proc_dir.join("task");
        if let Ok(trd) = fs::read_dir(&task_dir) {
            for tentry in trd.flatten() {
                let tname_os = tentry.file_name();
                let Some(tstr) = tname_os.to_str() else {
                    continue;
                };
                if !is_numeric_name(tstr) {
                    continue;
                }
                let Some(tid_i) = parse_strict_int(tstr, 1, i32::MAX as i64) else {
                    continue;
                };
                let tid_nice = read_nice_from_proc_stat(&tentry.path().join("stat")).or(proc_nice);
                if tid_nice.is_some_and(|n| n > 0) {
                    let _ = ops.set_priority(tid_i, 0);
                }
            }
        } else if proc_nice.is_some_and(|n| n > 0) {
            let _ = ops.set_priority(pid_i, 0);
        }
    }
}

fn write_sysfs_u32_if_changed(path: &Path, val: u32) -> bool {
    if !path.exists() {
        return false;
    }
    let target = val.to_string();
    let cur = fs::read_to_string(path).unwrap_or_default();
    cur.trim() != target && fs::write(path, format!("{target}\n")).is_ok()
}

fn tune_schedutil_dir(su_dir: &Path) -> u32 {
    let up_path = su_dir.join("up_rate_limit_us");
    let down_path = su_dir.join("down_rate_limit_us");
    let mut wrote = 0u32;
    if up_path.exists() || down_path.exists() {
        if write_sysfs_u32_if_changed(&up_path, SCHEDUTIL_UP_RATE_LIMIT_US) {
            wrote += 1;
        }
        if write_sysfs_u32_if_changed(&down_path, SCHEDUTIL_DOWN_RATE_LIMIT_US) {
            wrote += 1;
        }
    } else if write_sysfs_u32_if_changed(&su_dir.join("rate_limit_us"), SCHEDUTIL_RATE_LIMIT_US) {
        wrote += 1;
    }
    wrote
}

/// When the `schedutil` governor is active, configure asymmetric smooth rate limits
/// (`up_rate_limit_us = 2000`, `down_rate_limit_us = 200000`) when available, falling back
/// to legacy `rate_limit_us = 25000` only if asymmetric sysfs knobs are absent.
pub fn tune_schedutil_rate_limit(cpu_root: &Path) -> u32 {
    let mut wrote = 0u32;
    let mut any_schedutil = false;

    let cpufreq_dir = cpu_root.join("cpufreq");
    if let Ok(rd) = fs::read_dir(&cpufreq_dir) {
        let mut policies: Vec<PathBuf> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name();
                name.to_string_lossy()
                    .starts_with("policy")
                    .then(|| e.path())
            })
            .collect();
        policies.sort();
        for pol in policies {
            let is_schedutil = fs::read_to_string(pol.join("scaling_governor"))
                .ok()
                .is_some_and(|g| g.trim() == "schedutil");
            if !is_schedutil {
                continue;
            }
            any_schedutil = true;
            wrote += tune_schedutil_dir(&pol.join("schedutil"));
        }
    }

    if !any_schedutil {
        any_schedutil = fs::read_to_string(cpu_root.join("cpu0/cpufreq/scaling_governor"))
            .ok()
            .is_some_and(|g| g.trim() == "schedutil");
    }

    if any_schedutil {
        wrote += tune_schedutil_dir(&cpufreq_dir.join("schedutil"));
    }

    wrote
}

/// In `Gaming` AQL profile on dual-core hardware, pin background control-plane daemons
/// (`zte-pond`, `zte-fttrd`, `sqm-npu-autorate`, `ferro-apid`) to CPU0 (`nice 0`) so
/// CPU1 remains 100% jitter-free for MT7993 Wi-Fi 7; in `Throughput` profile, restore
/// them across all CPUs.
pub fn apply_gaming_bg_cpupin(
    proc_root: &Path,
    profile: AqlProfile,
    ops: &dyn ProcessControl,
) -> bool {
    if ops.num_cpus_online() != 2 {
        return false;
    }
    let target_cpu = match profile {
        AqlProfile::Gaming => "0",
        AqlProfile::Throughput => "all",
    };
    pin_threads_in_process(
        proc_root,
        target_cpu,
        Some(0),
        GAMING_BG_CPU0_COMMS,
        false,
        ops,
    )
}

/// Apply GICv3-aware IRQ separation (`CPU0` PON/ETH/IDM/BTTL-SEC/SPI/I2C/USB vs `CPU1`
/// PCIe Wi-Fi/WOE-RX), deterministic RPS/XPS masks, co-locate `mt76-tx*` kthreads on
/// CPU1, keep `CONTROL_PLANE_COMMS` unpinned (`nice 0`), and recover `dnsmasq`
/// `nice > 0 -> 0`.
pub fn apply_isolation(paths: &LowlatPaths, ops: &dyn ProcessControl) -> (bool, bool) {
    let ncpu = ops.num_cpus_online();
    let (_, irq_ok) = apply_irq_affinities(&paths.proc_root, &paths.pci_root, ncpu);
    recover_dnsmasq_nice_and_affinity(&paths.proc_root, ops);
    if paths.proc_root == Path::new(DEFAULT_PROC_ROOT) || sysfs::sysroot().is_some() {
        let _ = tune_schedutil_rate_limit(&sysfs::resolve_path("/sys/devices/system/cpu"));
        let _ = apply_rps_xps(
            &sysfs::resolve_path("/sys/class/net"),
            ncpu.max(0) as usize,
        );
    }
    let mut cpu_ok = false;
    if ncpu >= 2 {
        cpu_ok = pin_threads_in_process(
            &paths.proc_root,
            "1",
            None,
            WIFI_KTHREAD_COMMS,
            true,
            ops,
        );
        let _ = pin_threads_in_process(
            &paths.proc_root,
            "all",
            Some(0),
            CONTROL_PLANE_COMMS,
            false,
            ops,
        );
    }
    (cpu_ok, irq_ok)
}

/// Restore default throughput AQL, unpin IRQs & RPS/XPS, and unpin threads to all CPUs (`nice 0`).
pub fn restore_defaults(paths: &LowlatPaths, ops: &dyn ProcessControl) {
    let ncpu = ops.num_cpus_online();
    let _ = apply_aql_profile(&paths.aql_root, AqlProfile::Throughput);
    reset_irq_affinities_all(&paths.proc_root, &paths.pci_root, ncpu);
    if paths.proc_root == Path::new(DEFAULT_PROC_ROOT) || sysfs::sysroot().is_some() {
        reset_rps_xps(&sysfs::resolve_path("/sys/class/net"), ncpu.max(0) as usize);
    }
    recover_dnsmasq_nice_and_affinity(&paths.proc_root, ops);
    let _ = pin_threads_in_process(
        &paths.proc_root,
        "all",
        None,
        WIFI_KTHREAD_COMMS,
        true,
        ops,
    );
    let _ = pin_threads_in_process(
        &paths.proc_root,
        "all",
        Some(0),
        CONTROL_PLANE_COMMS,
        false,
        ops,
    );
}

fn signal_supervisor(paths: &LowlatPaths, sig: c_int) -> bool {
    let Ok(pid_str) = fs::read_to_string(&paths.pid_path) else {
        return false;
    };
    let Ok(pid) = pid_str.trim().parse::<pid_t>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    // Verify PID still belongs to zte-lowlat / zte-core before signaling.
    let comm_path = paths.proc_root.join(pid.to_string()).join("comm");
    if let Ok(comm) = fs::read_to_string(&comm_path) {
        let c = comm.trim();
        if !c.starts_with("zte-") && c != "zwrt-core" && c != "ferro-core" {
            return false;
        }
    }
    unsafe { kill(pid, sig) == 0 }
}

fn supervisor_is_alive(paths: &LowlatPaths) -> bool {
    signal_supervisor(paths, 0)
}

fn firewall_flow_offloading_enabled(paths: &LowlatPaths) -> bool {
    let Ok(text) = fs::read_to_string(&paths.firewall_uci_path) else {
        return false;
    };
    let mut in_defaults = false;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("config ") {
            let stype = rest.split_ascii_whitespace().next().map(unquote_uci).unwrap_or("");
            in_defaults = stype == "defaults";
            continue;
        }
        if in_defaults {
            if let Some(rest) = line.strip_prefix("option ") {
                let mut toks = rest.splitn(2, char::is_whitespace);
                let key = toks.next().map(unquote_uci).unwrap_or("");
                let val = toks.next().map(unquote_uci).unwrap_or("");
                if key == "flow_offloading" {
                    return matches!(val, "1" | "true" | "yes" | "on");
                }
            }
        }
    }
    false
}

fn initial_fw4_debounce_sec(paths: &LowlatPaths) -> u32 {
    if firewall_flow_offloading_enabled(paths) {
        FW4_DEBOUNCE_SEC
    } else {
        0
    }
}

fn is_wifi_bridge_wait_candidate(name: &str) -> bool {
    name.starts_with("zte-mld")
}

fn wifi_netdevs_pending_bridge(net_root: &Path, target_iface: Option<&str>) -> bool {
    if let Some(iface) = target_iface.map(str::trim).filter(|s| !s.is_empty()) {
        // Unbridged client STA interfaces (`phy*-sta*`) do not join `br-lan`; never stall 2.5s on them.
        if !iface.contains("-sta") {
            let dev_dir = net_root.join(iface);
            if dev_dir.is_dir() && !dev_dir.join("master").exists() {
                return true;
            }
        }
    }
    let Ok(entries) = fs::read_dir(net_root) else {
        return false;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if is_wifi_bridge_wait_candidate(name)
            && entry.path().is_dir()
            && !entry.path().join("master").exists()
        {
            return true;
        }
    }
    false
}

fn wait_for_wifi_bridge_master(
    net_root: &Path,
    target_iface: Option<&str>,
    max_wait_ms: u64,
) -> bool {
    if !wifi_netdevs_pending_bridge(net_root, target_iface) {
        return true;
    }
    if max_wait_ms == 0 {
        return false;
    }
    let deadline = Instant::now() + Duration::from_millis(max_wait_ms);
    while Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(WIFI_BRIDGE_WAIT_STEP_MS));
        if !wifi_netdevs_pending_bridge(net_root, target_iface) {
            return true;
        }
    }
    !wifi_netdevs_pending_bridge(net_root, target_iface)
}

fn decide_fw4_debounce_expiry(net_root: &Path, retries_used: u32) -> (bool, u32, u32) {
    if wifi_netdevs_pending_bridge(net_root, None) && retries_used < FW4_BRIDGE_RETRY_MAX {
        (false, FW4_BRIDGE_RETRY_SEC, retries_used + 1)
    } else {
        (true, 0, 0)
    }
}

static FW4_RELOAD_IN_FLIGHT: AtomicBool = AtomicBool::new(false);

fn fw4_reload_bins(paths: &LowlatPaths) -> Option<(PathBuf, PathBuf)> {
    if !firewall_flow_offloading_enabled(paths) {
        return None;
    }
    let fw_init = sysfs::resolve_path("/etc/init.d/firewall");
    let fw4 = sysfs::resolve_path("/sbin/fw4");
    (fw_init.exists() && fw4.exists()).then_some((fw_init, fw4))
}

fn run_fw4_reload(fw_init: &Path, fw4: &Path) {
    let enabled = Command::new(fw_init)
        .arg("enabled")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if enabled {
        let _ = Command::new(fw4)
            .arg("reload")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn trigger_fw4_reload_if_offloading(paths: &LowlatPaths) {
    if let Some((fw_init, fw4)) = fw4_reload_bins(paths) {
        run_fw4_reload(&fw_init, &fw4);
    }
}

fn spawn_fw4_reload_if_offloading(paths: &LowlatPaths) {
    let Some((fw_init, fw4)) = fw4_reload_bins(paths) else {
        return;
    };
    if FW4_RELOAD_IN_FLIGHT.swap(true, Ordering::AcqRel) {
        return;
    }
    if std::thread::Builder::new()
        .name("fw4-reload".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            run_fw4_reload(&fw_init, &fw4);
            FW4_RELOAD_IN_FLIGHT.store(false, Ordering::Release);
        })
        .is_err()
    {
        FW4_RELOAD_IN_FLIGHT.store(false, Ordering::Release);
    }
}

fn cmd_supervise(paths: &LowlatPaths) -> i32 {
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);
    WIFI_ADD_FLAG.store(false, Ordering::SeqCst);
    let sig_pipe = SignalWakePipe::open();
    install_signal(SIGTERM, on_stop_signal);
    install_signal(SIGINT, on_stop_signal);
    install_signal(SIGHUP, on_reload_signal);
    install_signal(SIGUSR1, on_wifi_add_signal);

    let _ = fs::remove_file(&paths.stopped_path);
    let my_pid = unsafe { libc_ffi::getpid() };
    let _ = write_atomic_0644(&paths.pid_path, &format!("{my_pid}\n"));

    let ops = LinuxProcessControl;
    let conntrack_path = paths.proc_root.join("net/nf_conntrack");
    let arp_path = paths.proc_root.join("net/arp");
    let allow_kernel_netlink = cfg!(target_os = "linux")
        && paths.proc_root == Path::new(DEFAULT_PROC_ROOT)
        && sysfs::sysroot().is_none();

    let mut sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mut has_mac_policy = sqm_has_mac_policy(&sqm_text);
    let mut mode = parse_aql_mode_from_uci(&sqm_text);
    let mut fsm = AdaptiveAqlFsm::new(mode);

    let (mut cpu_ok, mut irq_ok) = apply_isolation(paths, &ops);
    let _ = apply_aql_profile(&paths.aql_root, fsm.effective());
    if fsm.effective() == AqlProfile::Gaming {
        let _ = apply_gaming_bg_cpupin(&paths.proc_root, AqlProfile::Gaming, &ops);
    }

    let mut inotify = InotifyWatcher::open(paths);
    let mut neigh_sock = if has_mac_policy && allow_kernel_netlink {
        NeighNetlink::open()
    } else {
        None
    };

    let mut vip_cache = VipIpCache::default();
    let mut vip_set: HashSet<FlowIp> = if has_mac_policy {
        let ips = vip_cache.resolve(&sqm_text, &paths.dhcp_leases_path, &arp_path, 0, true);
        vip_ip_set(ips)
    } else {
        HashSet::new()
    };

    let mut tracker = GameFlowTracker::default();
    let mut ct_sock: Option<ConntrackNetlink> = if mode == AqlMode::Auto && allow_kernel_netlink {
        ConntrackNetlink::open()
    } else {
        None
    };
    if mode == AqlMode::Auto {
        let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
        tracker.resync_from_proc_conntrack(&ct_text, &vip_set);
        if let Some(ref mut sock) = ct_sock {
            if sock.drain(&mut tracker, &vip_set) {
                let ct_retry = fs::read_to_string(&conntrack_path).unwrap_or_default();
                tracker.resync_from_proc_conntrack(&ct_retry, &vip_set);
            }
        }
    }

    let mlo_heals = 0u32;
    // Cold-boot / restart safety net: `hostapd` creates `zte-mld0` before `netifd`
    // enslaves it into `br-lan` and before `g100s-lowlat` (START=99) starts. Arm one
    // debounced `fw4 reload` when flow offloading is enabled so `zte-mld0` enters `@ft`.
    let mut fw4_debounce_countdown = initial_fw4_debounce_sec(paths);
    let mut fw4_bridge_retries = 0u32;
    let mut post_fw4_repin_countdown = 0u32;
    let mut candidate_verify_tick = 0u32;
    let mut pin_tick = 0u32;
    let mut ofdma_tick = 0u32;
    let mut dense_ofdma = DenseOfdmaState::new(parse_auto_ofdma_dl_from_uci(&sqm_text));
    if !dense_ofdma.auto_ofdma_dl {
        let _ = apply_ofdma_dl_debugfs(&paths.aql_root, false);
    }
    let mut fallback_aql_tick = AQL_SCAN_INTERVAL_SEC;
    let mut fallback_sqm_dirty = false;
    let mut wall_ms_accum = 0u64;
    let mut fsm_ms_accum = 0u64;

    let mut prev_boosted_vow: BTreeSet<String> = BTreeSet::new();
    let initial_leases = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let (mut vow_weights, mut epcs_stas) =
        sync_vip_vow_weights_live(paths, &sqm_text, &initial_leases, &mut prev_boosted_vow);
    let mut be_txop_burst = fs::read_to_string(&paths.wireless_uci_path)
        .map(|s| read_be_txop_burst_from_wireless_uci(&s))
        .unwrap_or_else(|_| BE_TXOP_BURST_DEFAULT.to_string());

    let mut status = LowlatStatus {
        ok: true,
        error: String::new(),
        running: true,
        aql_mode: mode,
        aql_effective: fsm.effective(),
        active_game_flows: if mode == AqlMode::Auto {
            tracker.active_count()
        } else {
            0
        },
        cpu_isolated: cpu_ok,
        irq_isolated: irq_ok,
        mlo_heals,
        updated_at: now_unix_sec(),
        vow_weights: vow_weights.clone(),
        epcs_stas: epcs_stas.clone(),
        be_txop_burst: be_txop_burst.clone(),
        ofdma_dl_active: dense_ofdma.active,
    };
    let inotify_watches_stopped = inotify.as_ref().is_some_and(|i| i.watches_stopped());
    // Close the startup TOCTOU window between `remove_file(stopped_path)` and
    // `InotifyWatcher::open(paths)`: one-shot existence check after the watch is
    // armed guarantees zero missed stops and zero steady-state statx in the loop.
    if paths.stopped_path.exists() {
        STOP_FLAG.store(true, Ordering::Relaxed);
    }
    if !STOP_FLAG.load(Ordering::Relaxed) {
        let _ = write_atomic_0644(
            &paths.state_path,
            &format!("{}\n", render_status_json(&status)),
        );
    }

    let mut last_mono = Instant::now();
    while !STOP_FLAG.load(Ordering::Relaxed)
        && (inotify_watches_stopped || !paths.stopped_path.exists())
    {
        let mut timeout_ms = compute_poll_timeout_ms(
            &fsm,
            mode,
            status.active_game_flows,
            fw4_debounce_countdown,
            post_fw4_repin_countdown,
            false,
            ct_sock.is_some(),
        );
        if mode == AqlMode::Auto && ct_sock.is_some() && tracker.has_pending_candidates() {
            timeout_ms = timeout_ms.min(POLL_TIMEOUT_CANDIDATE_MS);
        }
        if dense_ofdma.auto_ofdma_dl {
            timeout_ms = timeout_ms.min((OFDMA_SCAN_INTERVAL_SEC * 1000) as i32);
        }

        let mut pfds = [libc_ffi::pollfd::default(); 4];
        let mut nfds: usize = 0;
        let mut sig_idx: Option<usize> = None;
        let mut ct_idx: Option<usize> = None;
        let mut ino_idx: Option<usize> = None;
        let mut neigh_idx: Option<usize> = None;

        if let Some(ref sp) = sig_pipe {
            sig_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: sp.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref sock) = ct_sock {
            ct_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: sock.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref ino) = inotify {
            ino_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: ino.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }
        if let Some(ref ns) = neigh_sock {
            neigh_idx = Some(nfds);
            pfds[nfds] = libc_ffi::pollfd {
                fd: ns.raw_fd(),
                events: libc_ffi::POLLIN,
                revents: 0,
            };
            nfds += 1;
        }

        let _rc = unsafe {
            let ptr = if nfds == 0 {
                std::ptr::null_mut()
            } else {
                pfds.as_mut_ptr()
            };
            libc_ffi::poll(ptr, nfds as c_ulong, timeout_ms)
        };

        if let (Some(ref sp), Some(idx)) = (&sig_pipe, sig_idx) {
            if (pfds[idx].revents & libc_ffi::POLLIN) != 0 {
                sp.drain();
            }
        }
        if STOP_FLAG.load(Ordering::Relaxed)
            || (!inotify_watches_stopped && paths.stopped_path.exists())
        {
            break;
        }

        let now_mono = Instant::now();
        let raw_ms = now_mono.saturating_duration_since(last_mono).as_millis().min(60_000) as u64;
        last_mono = now_mono;
        wall_ms_accum = wall_ms_accum.saturating_add(raw_ms);
        let dt_sec = (wall_ms_accum / 1000) as u32;
        wall_ms_accum %= 1000;

        let mut state_dirty = false;
        let mut reloaded = RELOAD_FLAG.swap(false, Ordering::SeqCst);
        let wifi_added = WIFI_ADD_FLAG.swap(false, Ordering::SeqCst);

        // Step A: Integrate elapsed time over the state that was active during the poll sleep
        // BEFORE applying newly arrived Netlink events, preserving exact 2s enter / 20s exit.
        if mode == AqlMode::Auto && ct_sock.is_some() {
            if fsm.is_transitioning(mode, status.active_game_flows) {
                fsm_ms_accum = fsm_ms_accum.saturating_add(raw_ms);
                let fsm_dt = (fsm_ms_accum / 1000) as u32;
                fsm_ms_accum %= 1000;
                if fsm_dt > 0 {
                    let (next_eff, transitioned) =
                        fsm.step(mode, status.active_game_flows, fsm_dt);
                    if transitioned {
                        let _ = apply_aql_profile(&paths.aql_root, next_eff);
                        let _ = apply_gaming_bg_cpupin(&paths.proc_root, next_eff, &ops);
                        state_dirty = true;
                        fsm_ms_accum = 0;
                    }
                }
            } else {
                fsm_ms_accum = 0;
            }
        }

        if dt_sec > 0 {
            pin_tick = pin_tick.saturating_add(dt_sec);
            if dense_ofdma.auto_ofdma_dl {
                ofdma_tick = ofdma_tick.saturating_add(dt_sec);
            } else {
                ofdma_tick = 0;
            }
            if tracker.has_pending_candidates() {
                candidate_verify_tick = candidate_verify_tick.saturating_add(dt_sec);
            } else {
                candidate_verify_tick = 0;
            }
        }

        if wifi_added {
            let (c_ok, i_ok) = apply_isolation(paths, &ops);
            if fsm.effective() == AqlProfile::Gaming {
                let _ = apply_gaming_bg_cpupin(&paths.proc_root, AqlProfile::Gaming, &ops);
            }
            cpu_ok = c_ok;
            irq_ok = i_ok;
            fw4_debounce_countdown = FW4_DEBOUNCE_SEC;
            fw4_bridge_retries = 0;
            state_dirty = true;
        } else if dt_sec > 0 && fw4_debounce_countdown > 0 {
            fw4_debounce_countdown = fw4_debounce_countdown.saturating_sub(dt_sec);
            if fw4_debounce_countdown == 0 {
                let net_root = sysfs::resolve_path("/sys/class/net");
                let (do_reload, next_cd, next_retries) =
                    decide_fw4_debounce_expiry(&net_root, fw4_bridge_retries);
                fw4_bridge_retries = next_retries;
                if do_reload {
                    spawn_fw4_reload_if_offloading(paths);
                    reloaded = true;
                    post_fw4_repin_countdown = POST_FW4_REPIN_SEC;
                } else {
                    fw4_debounce_countdown = next_cd;
                }
            }
        } else if dt_sec > 0 && post_fw4_repin_countdown > 0 {
            post_fw4_repin_countdown = post_fw4_repin_countdown.saturating_sub(dt_sec);
            if post_fw4_repin_countdown == 0 {
                reloaded = true;
            }
        }

        // Step B: Drain inotify events for /tmp (dhcp.leases, stopped) and /etc/config (sqm-npu, wireless).
        let mut ino_changes = InotifyChanges::default();
        if let (Some(ref mut ino), Some(idx)) = (&mut inotify, ino_idx) {
            if (pfds[idx].revents & libc_ffi::POLLIN) != 0 {
                ino_changes = ino.drain();
            }
        }
        if ino_changes.stopped_created && paths.stopped_path.exists() {
            break;
        }

        // Step C: Drain RTNETLINK neighbor events (only armed when sqm_has_mac_policy is true).
        let mut arp_changed = false;
        if let (Some(ref mut ns), Some(idx)) = (&mut neigh_sock, neigh_idx) {
            if (pfds[idx].revents & libc_ffi::POLLIN) != 0 {
                arp_changed = ns.drain();
            }
        }

        // Refresh sqm-npu config on inotify, SIGHUP, or periodic pin sweep when inotify is unavailable.
        let need_sqm_check =
            ino_changes.sqm_changed || reloaded || (inotify.is_none() && pin_tick >= PIN_SWEEP_INTERVAL_SEC);
        let mut vip_dirty = (ino_changes.leases_changed || arp_changed) && has_mac_policy;
        let mut ct_need_resync = false;

        if need_sqm_check {
            let next_sqm = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
            if next_sqm != sqm_text || reloaded {
                sqm_text = next_sqm;
                has_mac_policy = sqm_has_mac_policy(&sqm_text);
                fallback_sqm_dirty = true;
                vip_dirty = has_mac_policy;

                if has_mac_policy && allow_kernel_netlink && neigh_sock.is_none() {
                    neigh_sock = NeighNetlink::open();
                } else if !has_mac_policy && neigh_sock.is_some() {
                    neigh_sock = None;
                    if !vip_set.is_empty() {
                        vip_set.clear();
                        if mode == AqlMode::Auto {
                            ct_need_resync = true;
                        }
                    }
                }

                let new_mode = parse_aql_mode_from_uci(&sqm_text);
                if let Some(next_ofdma) = dense_ofdma.set_auto(parse_auto_ofdma_dl_from_uci(&sqm_text)) {
                    let _ = apply_ofdma_dl_debugfs(&paths.aql_root, next_ofdma);
                    state_dirty = true;
                }
                if new_mode != mode {
                    mode = new_mode;
                    fallback_aql_tick = AQL_SCAN_INTERVAL_SEC;
                    fsm_ms_accum = 0;
                    state_dirty = true;
                    if mode == AqlMode::Auto {
                        if allow_kernel_netlink && ct_sock.is_none() {
                            ct_sock = ConntrackNetlink::open();
                        }
                        ct_need_resync = true;
                    } else {
                        // Leaving Auto: close NETLINK_NETFILTER immediately so kernel
                        // nf_conntrack_events=2 drops to zero event overhead.
                        ct_sock = None;
                        tracker.clear();
                        if status.active_game_flows != 0 {
                            status.active_game_flows = 0;
                        }
                    }
                } else if reloaded && mode == AqlMode::Auto {
                    if allow_kernel_netlink && ct_sock.is_none() {
                        ct_sock = ConntrackNetlink::open();
                    }
                    ct_need_resync = true;
                }
            }
        }

        // Step D: Recompute VIP IP set & per-STA HW VOW airtime weights when mac_policy/leases/config change.
        if has_mac_policy && vip_dirty {
            let ips = vip_cache.resolve(&sqm_text, &paths.dhcp_leases_path, &arp_path, 0, true);
            let next_vip_set = vip_ip_set(ips);
            if next_vip_set != vip_set {
                vip_set = next_vip_set;
                if mode == AqlMode::Auto {
                    ct_need_resync = true;
                }
            }
            let (next_vow, next_epcs) = sync_vip_vow_weights_live(
                paths,
                &sqm_text,
                &vip_cache.leases.content,
                &mut prev_boosted_vow,
            );
            if next_vow != vow_weights || next_epcs != epcs_stas {
                vow_weights = next_vow;
                epcs_stas = next_epcs;
                state_dirty = true;
            }
        } else if !has_mac_policy && !vip_set.is_empty() {
            vip_set.clear();
            let (next_vow, next_epcs) =
                sync_vip_vow_weights_live(paths, &sqm_text, "", &mut prev_boosted_vow);
            if next_vow != vow_weights || next_epcs != epcs_stas {
                vow_weights = next_vow;
                epcs_stas = next_epcs;
                state_dirty = true;
            }
        }

        // Step E: Process Conntrack Netlink events (zero idle /proc/net/nf_conntrack reads!)
        // or controlled 4s fallback when NETLINK_NETFILTER is unavailable.
        let eff = if mode == AqlMode::Auto {
            if let Some(ref mut sock) = ct_sock {
                if ct_need_resync {
                    let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                    tracker.resync_from_proc_conntrack(&ct_text, &vip_set);
                }
                let ct_readable = ct_idx.is_some_and(|idx| (pfds[idx].revents & libc_ffi::POLLIN) != 0);
                if ct_readable || ct_need_resync {
                    let overrun = sock.drain(&mut tracker, &vip_set);
                    if overrun {
                        let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                        tracker.resync_from_proc_conntrack(&ct_text, &vip_set);
                        let _ = sock.drain(&mut tracker, &vip_set);
                    }
                }
                if tracker.has_pending_candidates()
                    && candidate_verify_tick >= CANDIDATE_VERIFY_INTERVAL_SEC
                {
                    candidate_verify_tick = 0;
                    let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                    tracker.verify_candidates_from_proc_conntrack(&ct_text, &vip_set);
                }
                let active_flows = tracker.active_count();
                if active_flows != status.active_game_flows {
                    let was_transitioning = fsm.is_transitioning(mode, status.active_game_flows);
                    status.active_game_flows = active_flows;
                    let now_transitioning = fsm.is_transitioning(mode, active_flows);
                    if !was_transitioning && now_transitioning {
                        fsm_ms_accum = 0;
                    }
                    state_dirty = true;
                }
                fsm.effective()
            } else {
                // Controlled fallback when NETLINK_NETFILTER is unavailable (non-Linux / sysroot).
                fallback_aql_tick = fallback_aql_tick.saturating_add(dt_sec);
                if ct_need_resync || fallback_aql_tick >= AQL_SCAN_INTERVAL_SEC {
                    let step_dt = if fallback_aql_tick > 0 {
                        fallback_aql_tick
                    } else {
                        dt_sec
                    };
                    fallback_aql_tick = 0;
                    let ct_text = fs::read_to_string(&conntrack_path).unwrap_or_default();
                    let vip_ips = vip_cache.resolve(
                        &sqm_text,
                        &paths.dhcp_leases_path,
                        &arp_path,
                        step_dt,
                        fallback_sqm_dirty,
                    );
                    fallback_sqm_dirty = false;
                    let active_flows = count_active_game_udp_flows(&ct_text, vip_ips);
                    if active_flows != status.active_game_flows {
                        status.active_game_flows = active_flows;
                        state_dirty = true;
                    }
                    let (next_eff, transitioned) = fsm.step(mode, active_flows, step_dt);
                    if transitioned {
                        let _ = apply_aql_profile(&paths.aql_root, next_eff);
                        let _ = apply_gaming_bg_cpupin(&paths.proc_root, next_eff, &ops);
                        state_dirty = true;
                    }
                    next_eff
                } else {
                    fsm.effective()
                }
            }
        } else {
            fallback_aql_tick = AQL_SCAN_INTERVAL_SEC;
            fsm_ms_accum = 0;
            if status.active_game_flows != 0 {
                status.active_game_flows = 0;
                state_dirty = true;
            }
            let (next_eff, transitioned) = fsm.step(mode, 0, dt_sec);
            if transitioned {
                let _ = apply_aql_profile(&paths.aql_root, next_eff);
                let _ = apply_gaming_bg_cpupin(&paths.proc_root, next_eff, &ops);
                state_dirty = true;
            }
            next_eff
        };

        // Step F: Periodic CPU/IRQ isolation sweep, dense-STA OFDMA hysteresis, & SIGHUP reapply.
        if dense_ofdma.auto_ofdma_dl && ofdma_tick >= OFDMA_SCAN_INTERVAL_SEC {
            ofdma_tick = 0;
            let sta_cnt = probe_active_5g_he_eht_sta_count();
            if let Some(next_ofdma) = dense_ofdma.step(sta_cnt) {
                let _ = apply_ofdma_dl_debugfs(&paths.aql_root, next_ofdma);
                state_dirty = true;
            }
        }
        if reloaded || pin_tick >= PIN_SWEEP_INTERVAL_SEC {
            if paths.stopped_path.exists() {
                break;
            }
            pin_tick = 0;
            let (c_ok, i_ok) = apply_isolation(paths, &ops);
            if fsm.effective() == AqlProfile::Gaming {
                let _ = apply_gaming_bg_cpupin(&paths.proc_root, AqlProfile::Gaming, &ops);
            }
            if c_ok != cpu_ok || i_ok != irq_ok {
                cpu_ok = c_ok;
                irq_ok = i_ok;
                state_dirty = true;
            }
            if reloaded {
                let (re_eff, _) = fsm.step(mode, status.active_game_flows, 0);
                let _ = apply_aql_profile(&paths.aql_root, re_eff);
                let leases_now = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
                let (next_vow, next_epcs) =
                    sync_vip_vow_weights_live(paths, &sqm_text, &leases_now, &mut prev_boosted_vow);
                vow_weights = next_vow;
                epcs_stas = next_epcs;
                be_txop_burst = fs::read_to_string(&paths.wireless_uci_path)
                    .map(|s| read_be_txop_burst_from_wireless_uci(&s))
                    .unwrap_or_else(|_| BE_TXOP_BURST_DEFAULT.to_string());
                state_dirty = true;
            }
        }

        if state_dirty
            || status.aql_mode != mode
            || status.aql_effective != eff
            || status.cpu_isolated != cpu_ok
            || status.irq_isolated != irq_ok
            || status.vow_weights != vow_weights
            || status.epcs_stas != epcs_stas
            || status.be_txop_burst != be_txop_burst
            || status.ofdma_dl_active != dense_ofdma.active
        {
            status.aql_mode = mode;
            status.aql_effective = eff;
            status.cpu_isolated = cpu_ok;
            status.irq_isolated = irq_ok;
            status.mlo_heals = mlo_heals;
            status.vow_weights = vow_weights.clone();
            status.epcs_stas = epcs_stas.clone();
            status.be_txop_burst = be_txop_burst.clone();
            status.ofdma_dl_active = dense_ofdma.active;
            status.updated_at = now_unix_sec();
            let _ = write_atomic_0644(
                &paths.state_path,
                &format!("{}\n", render_status_json(&status)),
            );
        }
    }

    // Clean shutdown: restore defaults and mark stopped.
    let _ = fs::write(&paths.stopped_path, "");
    if dense_ofdma.active {
        let _ = apply_ofdma_dl_debugfs(&paths.aql_root, false);
    }
    restore_boosted_vow_weights(&mut prev_boosted_vow);
    restore_defaults(paths, &ops);
    let _ = fs::remove_file(&paths.pid_path);
    status.running = false;
    status.aql_effective = AqlProfile::Throughput;
    status.cpu_isolated = false;
    status.irq_isolated = false;
    status.vow_weights.clear();
    status.ofdma_dl_active = false;
    status.updated_at = now_unix_sec();
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&status)));
    0
}

fn synthesize_status(paths: &LowlatPaths, running: bool) -> LowlatStatus {
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let air = load_air_vip_state(paths);
    let vow_weights = compute_effective_vow_weights(&sqm_text, &leases_text, &air.vow_overrides)
        .into_iter()
        .collect();
    let epcs_stas = air.epcs_stas.into_iter().collect();
    let be_txop_burst = fs::read_to_string(&paths.wireless_uci_path)
        .map(|s| read_be_txop_burst_from_wireless_uci(&s))
        .unwrap_or_else(|_| BE_TXOP_BURST_DEFAULT.to_string());
    LowlatStatus {
        ok: true,
        error: String::new(),
        running,
        aql_mode: mode,
        aql_effective: match mode {
            AqlMode::Gaming => AqlProfile::Gaming,
            AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
        },
        active_game_flows: 0,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
        vow_weights,
        epcs_stas,
        be_txop_burst,
        ofdma_dl_active: read_ofdma_dl_debugfs(&paths.aql_root),
    }
}

/// Zero-fork, thread-safe status snapshot reader for arbitrary `LowlatPaths`
/// (reads `/var/run/zte-lowlat.json` + verifies supervisor PID liveness via `kill(pid, 0)`).
pub fn status_json_for(paths: &LowlatPaths) -> String {
    if let Ok(raw) = fs::read_to_string(&paths.state_path) {
        let trimmed = raw.trim();
        if trimmed.starts_with('{') && trimmed.ends_with('}') {
            // If supervisor PID died unexpectedly while JSON still claims running:true, fix it.
            if trimmed.contains("\"running\":true") && !supervisor_is_alive(paths) {
                return render_status_json(&synthesize_status(paths, false));
            }
            return trimmed.to_string();
        }
    }
    render_status_json(&synthesize_status(paths, supervisor_is_alive(paths)))
}

/// Zero-fork in-process status JSON API exported for `ferro-apid` and internal callers.
pub fn status_json() -> String {
    status_json_for(&LowlatPaths::from_env())
}

fn cmd_status(paths: &LowlatPaths) -> i32 {
    println!("{}", status_json_for(paths));
    0
}

fn cmd_set_aql(paths: &LowlatPaths, mode_str: &str) -> i32 {
    let Some(mode) = AqlMode::parse(mode_str) else {
        let st = LowlatStatus {
            ok: false,
            error: format!("不支持的 AQL 模式: {mode_str}（可选 auto / gaming / throughput）"),
            ..LowlatStatus::default()
        };
        println!("{}", render_status_json(&st));
        return 1;
    };

    if let Err(err) = persist_aql_mode(paths, mode) {
        let st = LowlatStatus {
            ok: false,
            error: err,
            ..LowlatStatus::default()
        };
        println!("{}", render_status_json(&st));
        return 1;
    }

    // Apply immediately so caller gets instant hardware transition + readback.
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let ct_text =
        fs::read_to_string(paths.proc_root.join("net/nf_conntrack")).unwrap_or_default();
    let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let arp_text = fs::read_to_string(paths.proc_root.join("net/arp")).unwrap_or_default();
    let vip_ips = resolve_vip_ips(&sqm_text, &leases_text, &arp_text);
    let active_flows = count_active_game_udp_flows(&ct_text, &vip_ips);

    let effective = match mode {
        AqlMode::Gaming => AqlProfile::Gaming,
        AqlMode::Throughput => AqlProfile::Throughput,
        AqlMode::Auto => {
            if active_flows > 0 {
                AqlProfile::Gaming
            } else {
                AqlProfile::Throughput
            }
        }
    };
    let _ = apply_aql_profile(&paths.aql_root, effective);
    let be_txop_burst = sync_gaming_be_txop_burst(paths, mode);
    let air = load_air_vip_state(paths);
    let vow_weights = compute_effective_vow_weights(&sqm_text, &leases_text, &air.vow_overrides)
        .into_iter()
        .collect();
    let epcs_stas = air.epcs_stas.into_iter().collect();

    let running = signal_supervisor(paths, SIGHUP);
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running,
        aql_mode: mode,
        aql_effective: effective,
        active_game_flows: active_flows,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
        vow_weights,
        epcs_stas,
        be_txop_burst,
        ofdma_dl_active: read_ofdma_dl_debugfs(&paths.aql_root),
    };
    let rendered = render_status_json(&st);
    let _ = write_atomic_0644(&paths.state_path, &format!("{rendered}\n"));
    println!("{rendered}");
    0
}

fn is_valid_ifname(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn cmd_set_vow_weight(
    paths: &LowlatPaths,
    mac_str: &str,
    weight_str: &str,
    iface_opt: Option<&str>,
) -> i32 {
    let Some(mac) = normalize_mac_addr(mac_str) else {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("error", &format!("无效的终端 MAC 地址: {mac_str}"));
        w.end_obj();
        println!("{}", w.into_string());
        return 1;
    };
    let weight = match parse_vow_airtime_weight(weight_str) {
        Ok(val) => val,
        Err(err) => {
            let mut w = JsonWriter::with_capacity(192);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("error", &err);
            w.end_obj();
            println!("{}", w.into_string());
            return 1;
        }
    };

    let ifaces: Vec<String> = match iface_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ifn) => {
            if !is_valid_ifname(ifn) {
                let mut w = JsonWriter::with_capacity(192);
                w.begin_obj();
                w.kv_bool("ok", false);
                w.kv_str("error", &format!("无效的无线接口名: {ifn}"));
                w.end_obj();
                println!("{}", w.into_string());
                return 1;
            }
            vec![ifn.to_string()]
        }
        None => discover_wifi_ap_ifaces(&lowlat_net_root()),
    };
    let applied_iface = apply_sta_vow_weight_with(&ifaces, &mac, weight, run_iw_cmd);

    let mut air = load_air_vip_state(paths);
    if weight == VOW_AIRTIME_WEIGHT_DEFAULT {
        air.vow_overrides.remove(&mac);
    } else {
        air.vow_overrides.insert(mac.clone(), weight);
    }
    save_air_vip_state(paths, &air);

    let running = signal_supervisor(paths, SIGHUP);
    if !running {
        let st = synthesize_status(paths, false);
        let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    }

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("error", "");
    w.kv_str("mac", &mac);
    w.kv_u64("weight", weight as u64);
    w.kv_bool("applied", applied_iface.is_some());
    match applied_iface.as_deref() {
        Some(ifn) => w.kv_str("iface", ifn),
        None => w.kv_null("iface"),
    }
    w.kv_u64("vow_vip_weight", VOW_AIRTIME_WEIGHT_VIP as u64);
    w.kv_u64("vow_default_weight", VOW_AIRTIME_WEIGHT_DEFAULT as u64);
    w.end_obj();
    println!("{}", w.into_string());
    0
}

fn cmd_epcs(
    paths: &LowlatPaths,
    action_str: &str,
    mac_str: &str,
    iface_opt: Option<&str>,
) -> i32 {
    let Some(action) = EpcsAction::parse(action_str) else {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str(
            "error",
            &format!("不支持的 EPCS 动作: {action_str}（可选 enable / disable）"),
        );
        w.end_obj();
        println!("{}", w.into_string());
        return 1;
    };
    let Some(mac) = normalize_mac_addr(mac_str) else {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("error", &format!("无效的终端 MAC 地址: {mac_str}"));
        w.end_obj();
        println!("{}", w.into_string());
        return 1;
    };

    let ifaces: Vec<String> = match iface_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(ifn) => {
            if !is_valid_ifname(ifn) {
                let mut w = JsonWriter::with_capacity(192);
                w.begin_obj();
                w.kv_bool("ok", false);
                w.kv_str("error", &format!("无效的无线接口名: {ifn}"));
                w.end_obj();
                println!("{}", w.into_string());
                return 1;
            }
            vec![ifn.to_string()]
        }
        None => discover_wifi_ap_ifaces(&lowlat_net_root()),
    };
    let applied_iface = apply_epcs_with(action, &ifaces, &mac, run_ubus_cmd);

    let mut air = load_air_vip_state(paths);
    match action {
        EpcsAction::Enable => {
            if applied_iface.is_some() {
                air.epcs_stas.insert(mac.clone());
            }
        }
        EpcsAction::Disable => {
            air.epcs_stas.remove(&mac);
        }
    }
    save_air_vip_state(paths, &air);

    let running = signal_supervisor(paths, SIGHUP);
    if !running {
        let st = synthesize_status(paths, false);
        let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    }

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("error", "");
    w.kv_str("action", action.as_str());
    w.kv_str("method", action.ubus_method());
    w.kv_str("mac", &mac);
    w.kv_bool("applied", applied_iface.is_some());
    match applied_iface.as_deref() {
        Some(ifn) => w.kv_str("iface", ifn),
        None => w.kv_null("iface"),
    }
    w.end_obj();
    println!("{}", w.into_string());
    0
}

fn cmd_csa(iface: &str, freq_str: &str, bw_opt: Option<&str>) -> i32 {
    let iface = iface.trim();
    if !is_valid_hostapd_csa_target(iface) {
        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("error", &format!("无效的无线接口名: {iface}"));
        w.kv_bool("applied", false);
        w.end_obj();
        println!("{}", w.into_string());
        return 1;
    }
    let freq = match freq_str.trim().parse::<u32>() {
        Ok(f) => f,
        Err(_) => {
            let mut w = JsonWriter::with_capacity(192);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("error", &format!("无效的 CSA 频率（MHz）: {freq_str}"));
            w.kv_bool("applied", false);
            w.end_obj();
            println!("{}", w.into_string());
            return 1;
        }
    };
    let bandwidth = match bw_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match raw.parse::<u32>() {
            Ok(bw) => bw,
            Err(_) => {
                let mut w = JsonWriter::with_capacity(192);
                w.begin_obj();
                w.kv_bool("ok", false);
                w.kv_str("error", &format!("无效的 CSA 频宽（MHz）: {raw}"));
                w.kv_bool("applied", false);
                w.end_obj();
                println!("{}", w.into_string());
                return 1;
            }
        },
        None => if freq == 5825 { 20 } else { 80 },
    };

    let (center_freq1, sec_channel_offset, dfs) = match validate_csa_cn_5g_params(freq, bandwidth) {
        Ok(v) => v,
        Err(err) => {
            let mut w = JsonWriter::with_capacity(224);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("error", &err);
            w.kv_bool("applied", false);
            w.end_obj();
            println!("{}", w.into_string());
            return 1;
        }
    };
    let ubus_object = match resolve_csa_ubus_object_with(iface, run_ubus_capture_cmd) {
        Ok(obj) => obj,
        Err(err) => {
            let mut w = JsonWriter::with_capacity(224);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("error", &err);
            w.kv_bool("applied", false);
            w.end_obj();
            println!("{}", w.into_string());
            return 1;
        }
    };
    let args = match build_csa_ubus_args_for_object(
        &ubus_object,
        freq,
        bandwidth,
        center_freq1,
        sec_channel_offset,
    ) {
        Ok(a) => a,
        Err(err) => {
            let mut w = JsonWriter::with_capacity(224);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("error", &err);
            w.kv_bool("applied", false);
            w.end_obj();
            println!("{}", w.into_string());
            return 1;
        }
    };
    let applied = run_ubus_cmd(&args);

    let mut w = JsonWriter::with_capacity(352);
    w.begin_obj();
    w.kv_bool("ok", applied);
    w.kv_str("error", if applied { "" } else { "执行 ubus switch_chan 失败" });
    w.kv_str("iface", iface);
    w.kv_str("ubus_object", &ubus_object);
    w.kv_u64("freq", u64::from(freq));
    w.kv_u64("bandwidth", u64::from(bandwidth));
    w.kv_u64("center_freq1", u64::from(center_freq1));
    w.kv_i64("sec_channel_offset", i64::from(sec_channel_offset));
    w.kv_u64("bcn_count", u64::from(CSA_DEFAULT_BCN_COUNT));
    w.kv_bool("block_tx", false);
    w.kv_bool("dfs", dfs);
    w.kv_bool("background_radar", false);
    w.kv_bool("applied", applied);
    w.end_obj();
    println!("{}", w.into_string());
    if applied { 0 } else { 1 }
}

fn cmd_apply_once(paths: &LowlatPaths) -> i32 {
    if paths.stopped_path.exists() {
        return 0;
    }
    let ops = LinuxProcessControl;
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let (cpu_ok, irq_ok) = apply_isolation(paths, &ops);
    let eff = match mode {
        AqlMode::Gaming => AqlProfile::Gaming,
        AqlMode::Auto | AqlMode::Throughput => AqlProfile::Throughput,
    };
    let _ = apply_aql_profile(&paths.aql_root, eff);
    if eff == AqlProfile::Gaming {
        let _ = apply_gaming_bg_cpupin(&paths.proc_root, AqlProfile::Gaming, &ops);
    }
    let mut dummy_prev = BTreeSet::new();
    let (vow_weights, epcs_stas) =
        sync_vip_vow_weights_live(paths, &sqm_text, &leases_text, &mut dummy_prev);
    let be_txop_burst = fs::read_to_string(&paths.wireless_uci_path)
        .map(|s| read_be_txop_burst_from_wireless_uci(&s))
        .unwrap_or_else(|_| BE_TXOP_BURST_DEFAULT.to_string());
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: supervisor_is_alive(paths),
        aql_mode: mode,
        aql_effective: eff,
        active_game_flows: 0,
        cpu_isolated: cpu_ok,
        irq_isolated: irq_ok,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
        vow_weights,
        epcs_stas,
        be_txop_burst,
        ofdma_dl_active: read_ofdma_dl_debugfs(&paths.aql_root),
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    0
}

fn cmd_reload(paths: &LowlatPaths) -> i32 {
    if paths.stopped_path.exists() {
        return 0;
    }
    if signal_supervisor(paths, SIGHUP) {
        return 0;
    }
    cmd_apply_once(paths)
}

fn cmd_restore(paths: &LowlatPaths) -> i32 {
    let _ = fs::write(&paths.stopped_path, "");
    let _ = signal_supervisor(paths, SIGTERM);
    let ops = LinuxProcessControl;
    restore_defaults(paths, &ops);
    let _ = apply_ofdma_dl_debugfs(&paths.aql_root, false);
    let sqm_text = fs::read_to_string(&paths.sqm_uci_path).unwrap_or_default();
    let leases_text = fs::read_to_string(&paths.dhcp_leases_path).unwrap_or_default();
    let air = load_air_vip_state(paths);
    let mut to_restore: BTreeSet<String> =
        compute_effective_vow_weights(&sqm_text, &leases_text, &air.vow_overrides)
            .into_keys()
            .collect();
    restore_boosted_vow_weights(&mut to_restore);
    let mode = parse_aql_mode_from_uci(&sqm_text);
    let be_txop_burst = fs::read_to_string(&paths.wireless_uci_path)
        .map(|s| read_be_txop_burst_from_wireless_uci(&s))
        .unwrap_or_else(|_| BE_TXOP_BURST_DEFAULT.to_string());
    let st = LowlatStatus {
        ok: true,
        error: String::new(),
        running: false,
        aql_mode: mode,
        aql_effective: AqlProfile::Throughput,
        active_game_flows: 0,
        cpu_isolated: false,
        irq_isolated: false,
        mlo_heals: 0,
        updated_at: now_unix_sec(),
        vow_weights: Vec::new(),
        epcs_stas: air.epcs_stas.into_iter().collect(),
        be_txop_burst,
        ofdma_dl_active: false,
    };
    let _ = write_atomic_0644(&paths.state_path, &format!("{}\n", render_status_json(&st)));
    0
}

#[allow(clippy::too_many_arguments)]
fn run_notify_wifi_add_coalesced<FSig, FFw4, FApply>(
    pending_path: &Path,
    lock_path: &Path,
    net_root: &Path,
    target_iface: Option<&str>,
    debounce_ms: u64,
    bridge_wait_max_ms: u64,
    fw4_only: bool,
    stopped: bool,
    offloading_enabled: bool,
    mut signal_fn: FSig,
    mut fw4_reload_fn: FFw4,
    mut apply_once_fn: FApply,
) -> i32
where
    FSig: FnMut() -> bool,
    FFw4: FnMut(),
    FApply: FnMut(),
{
    // When daemon is alive, wake it via SIGUSR1 and return immediately WITHOUT
    // running synchronous cmd_apply_once() in hotplug context (prevents concurrent
    // multi-VAP pinning & state-file churn; supervisor handles isolation + debounced fw4).
    if !fw4_only && signal_fn() {
        return 0;
    }

    let apply_lowlat = !fw4_only && !stopped;
    if !offloading_enabled && !apply_lowlat {
        return 0;
    }

    // Cold-boot / daemon-absent path: touch pending flag + non-blocking FileLock::try_lock
    // with 2s debounce, inside-lock pending check, and post-unlock pending re-check loop,
    // collapsing 4-6 cold-boot VAP add events into a single bounded /sbin/fw4 reload with
    // zero lost wakeups.
    if let Some(parent) = pending_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(pending_path, b"1\n");

    let mut lock_guard = match ferro_common::flock::FileLock::try_lock(lock_path) {
        Ok(Some(g)) => Some(g),
        Ok(None) => return 0,
        Err(_) => None,
    };

    loop {
        loop {
            let _ = fs::remove_file(pending_path);
            if debounce_ms > 0 && lock_guard.is_some() {
                std::thread::sleep(Duration::from_millis(debounce_ms));
            }
            let _ = fs::remove_file(pending_path);

            if offloading_enabled {
                if !wait_for_wifi_bridge_master(net_root, target_iface, bridge_wait_max_ms) {
                    eprintln!(
                        "zte-lowlat: timed out waiting for {} bridge master before fw4 reload",
                        target_iface.unwrap_or("zte-mld*")
                    );
                }
                fw4_reload_fn();
            }
            if apply_lowlat {
                apply_once_fn();
            }

            if lock_guard.is_none() || !pending_path.exists() {
                break;
            }
        }

        if lock_guard.is_none() {
            break;
        }
        drop(lock_guard.take());

        // Post-unlock re-check closes the window between `!pending_path.exists()` and unlock.
        if !pending_path.exists() {
            break;
        }
        match ferro_common::flock::FileLock::try_lock(lock_path) {
            Ok(Some(g)) => {
                lock_guard = Some(g);
                continue;
            }
            Ok(None) | Err(_) => break,
        }
    }
    0
}

fn is_live_lowlat_env() -> bool {
    const OVERRIDE_VARS: &[&str] = &[
        "FERRO_SYSROOT",
        "ZTE_SYSROOT",
        "LOWLAT_PROC_ROOT",
        "LOWLAT_PCI_ROOT",
        "LOWLAT_AQL_ROOT",
        "LOWLAT_STATE_PATH",
        "LOWLAT_PID_PATH",
        "LOWLAT_STOPPED",
        "LOWLAT_SQM_UCI",
        "LOWLAT_FIREWALL_UCI",
        "LOWLAT_WIRELESS_UCI",
        "LOWLAT_DHCP_LEASES",
    ];
    !OVERRIDE_VARS
        .iter()
        .any(|k| env::var(k).ok().is_some_and(|v| !v.is_empty()))
}

fn spawn_notify_wifi_add_worker(fw4_only: bool) -> io::Result<()> {
    let exe = if Path::new("/usr/sbin/zte-lowlat").exists() {
        PathBuf::from("/usr/sbin/zte-lowlat")
    } else {
        env::current_exe().unwrap_or_else(|_| PathBuf::from("/usr/sbin/zte-lowlat"))
    };
    let base = exe.file_name().and_then(|s| s.to_str()).unwrap_or("");
    let mut cmd = Command::new(&exe);
    if matches!(base, "ferro-core" | "zte-core" | "zwrt-core") {
        cmd.arg("zte-lowlat");
    }
    cmd.arg("_notify-wifi-add-worker");
    if fw4_only {
        cmd.arg("--fw4-only");
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        extern "C" {
            fn setsid() -> c_int;
        }
        unsafe {
            cmd.pre_exec(|| {
                let _ = setsid();
                Ok(())
            });
        }
    }
    let mut child = cmd.spawn()?;
    let _ = std::thread::Builder::new()
        .name("reap".into())
        .stack_size(64 * 1024)
        .spawn(move || {
            let _ = child.wait();
        });
    Ok(())
}

/// Non-blocking hotplug frontend: marks `pending_path`, returns immediately if a worker
/// already holds `lock_path`, otherwise spawns a detached background worker so `procd`'s
/// serial `hotplug-call net` queue is NEVER stalled across the 2s debounce window.
/// Returns `Ok(true)` if handled asynchronously, `Ok(false)` if caller should run inline.
fn try_dispatch_notify_wifi_add_bg<FSpawn>(
    pending_path: &Path,
    lock_path: &Path,
    mut spawn_fn: FSpawn,
) -> bool
where
    FSpawn: FnMut() -> io::Result<()>,
{
    if let Some(parent) = pending_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(pending_path, b"1\n");

    match ferro_common::flock::FileLock::try_lock(lock_path) {
        Ok(None) => true, // Active detached worker holds lock and will consume pending marker
        Ok(Some(probe_guard)) => {
            drop(probe_guard);
            spawn_fn().is_ok()
        }
        Err(_) => false,
    }
}

fn cmd_notify_wifi_add_impl(
    paths: &LowlatPaths,
    fw4_only: bool,
    background_allowed: bool,
) -> i32 {
    if !fw4_only && signal_supervisor(paths, SIGUSR1) {
        return 0;
    }

    let stopped = paths.stopped_path.exists();
    let apply_lowlat = !fw4_only && !stopped;
    let offloading_enabled = firewall_flow_offloading_enabled(paths);
    if !offloading_enabled && !apply_lowlat {
        return 0;
    }

    let pending_path = sysfs::resolve_path(DEFAULT_WIFI_FW4_PENDING);
    let lock_path = sysfs::resolve_path(ferro_common::locks::FERRO_WIFI_FW4_LOCK);

    if background_allowed
        && paths.state_path == Path::new(DEFAULT_STATE_PATH)
        && try_dispatch_notify_wifi_add_bg(&pending_path, &lock_path, || {
            spawn_notify_wifi_add_worker(fw4_only)
        })
    {
        return 0;
    }

    let net_root = sysfs::resolve_path("/sys/class/net");
    let target_iface = env::var("INTERFACE").ok();

    run_notify_wifi_add_coalesced(
        &pending_path,
        &lock_path,
        &net_root,
        target_iface.as_deref(),
        COLD_BOOT_WIFI_FW4_DEBOUNCE_MS,
        WIFI_BRIDGE_WAIT_MAX_MS,
        fw4_only,
        stopped,
        offloading_enabled,
        || false, // Already checked signal_supervisor above
        || trigger_fw4_reload_if_offloading(paths),
        || {
            let _ = cmd_apply_once(paths);
        },
    )
}

fn cmd_notify_wifi_add(paths: &LowlatPaths, fw4_only: bool) -> i32 {
    cmd_notify_wifi_add_impl(paths, fw4_only, false)
}

/// Entrypoint for `/usr/sbin/zte-lowlat` (C-style `args[0]` = applet name).
pub fn main_zte_lowlat(args: &[String]) -> i32 {
    let paths = LowlatPaths::from_env();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("status");
    match sub {
        "daemon" | "supervise" => cmd_supervise(&paths),
        "status" => cmd_status(&paths),
        "apply-once" | "apply" => {
            let _ = fs::remove_file(&paths.stopped_path);
            cmd_apply_once(&paths)
        }
        "reload" | "signal-reload" => cmd_reload(&paths),
        "notify-wifi-add" => {
            let fw4_only = args.get(2).map(|s| s.as_str()) == Some("--fw4-only");
            cmd_notify_wifi_add_impl(&paths, fw4_only, is_live_lowlat_env())
        }
        "_notify-wifi-add-worker" => {
            let fw4_only = args.get(2).map(|s| s.as_str()) == Some("--fw4-only");
            cmd_notify_wifi_add(&paths, fw4_only)
        }
        "restore" | "stop" => cmd_restore(&paths),
        "set-aql" => {
            let mode = args.get(2).map(|s| s.as_str()).unwrap_or("");
            cmd_set_aql(&paths, mode)
        }
        "set-vow-weight" => {
            let mac = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let weight = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let iface = args.get(4).map(|s| s.as_str());
            cmd_set_vow_weight(&paths, mac, weight, iface)
        }
        "epcs" => {
            let action = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let mac = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let iface = args.get(4).map(|s| s.as_str());
            cmd_epcs(&paths, action, mac, iface)
        }
        "csa" => {
            let iface = args.get(2).map(|s| s.as_str()).unwrap_or("");
            let freq = args.get(3).map(|s| s.as_str()).unwrap_or("");
            let bw = args.get(4).map(|s| s.as_str());
            cmd_csa(iface, freq, bw)
        }
        "-h" | "--help" => {
            println!("Usage: zte-lowlat <daemon|status|apply-once|reload|notify-wifi-add|stop|set-aql <auto|gaming|throughput>|set-vow-weight <mac> <weight> [iface]|epcs <enable|disable> <mac> [iface]|csa <iface> <freq> [bandwidth]>");
            0
        }
        other => {
            eprintln!("zte-lowlat: unknown subcommand: {other}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adaptive_aql_4s_scan_preserves_exact_20s_exit_hysteresis() {
        assert_eq!(AQL_SCAN_INTERVAL_SEC, 4);
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        // Active traffic detected on a 4s scan enters Gaming immediately (4s >= 2s enter threshold).
        assert_eq!(
            fsm.step(AqlMode::Auto, 1, AQL_SCAN_INTERVAL_SEC),
            (AqlProfile::Gaming, true)
        );
        // 4 consecutive idle 4s scans (16s total) MUST stay in Gaming (< 20s exit hysteresis).
        for _ in 0..4 {
            assert_eq!(
                fsm.step(AqlMode::Auto, 0, AQL_SCAN_INTERVAL_SEC),
                (AqlProfile::Gaming, false)
            );
        }
        // 5th consecutive idle 4s scan reaches 20s -> cleanly exits back to Throughput.
        assert_eq!(
            fsm.step(AqlMode::Auto, 0, AQL_SCAN_INTERVAL_SEC),
            (AqlProfile::Throughput, true)
        );
    }

    #[test]
    fn vip_ip_cache_skips_reparse_when_mtime_unchanged_and_reloads_on_change() {
        let tmp = env::temp_dir().join(format!("zte-lowlat-cache-{}", unsafe { libc_ffi::getpid() }));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let leases = tmp.join("dhcp.leases");
        let arp = tmp.join("arp");
        fs::write(&leases, "1765891000 aa:bb:cc:dd:ee:01 192.168.10.50 iPhone *\n").unwrap();
        fs::write(
            &arp,
            "IP address HW type Flags HW address Mask Device\n\
             192.168.10.50 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n",
        )
        .unwrap();

        let sqm_no_vip = "config sqm 'wan'\n\toption aql_mode 'auto'\n";
        let sqm_with_vip =
            "config sqm 'wan'\n\toption aql_mode 'auto'\nconfig mac_policy 'p1'\n\toption mode 'vip'\n\toption hostname 'iPhone'\n";

        let mut cache = VipIpCache::default();
        // Fast-path: no mac_policy -> zero file reads.
        assert!(cache.resolve(sqm_no_vip, &leases, &arp, 4, true).is_empty());
        assert_eq!(cache.leases.reads, 0);
        assert_eq!(cache.arp.reads, 0);

        // First scan with VIP policy reads leases & arp once.
        let ips1 = cache.resolve(sqm_with_vip, &leases, &arp, 4, true).to_vec();
        assert_eq!(ips1, vec!["192.168.10.50"]);
        assert_eq!(cache.leases.reads, 1);
        assert_eq!(cache.arp.reads, 1);

        // Subsequent scans with unchanged files do ZERO additional file reads!
        let ips2 = cache.resolve(sqm_with_vip, &leases, &arp, 4, false).to_vec();
        assert_eq!(ips2, vec!["192.168.10.50"]);
        assert_eq!(cache.leases.reads, 1);
        assert_eq!(cache.arp.reads, 1);

        // Updating leases file (different size/mtime) invalidates cache and picks up new IP.
        fs::write(
            &leases,
            "1765891000 aa:bb:cc:dd:ee:01 192.168.10.50 iPhone *\n\
             1765892000 aa:bb:cc:dd:ee:02 192.168.10.60 iPhone *\n",
        )
        .unwrap();
        let ips3 = cache.resolve(sqm_with_vip, &leases, &arp, 4, false).to_vec();
        assert_eq!(ips3, vec!["192.168.10.60"]);
        assert_eq!(cache.leases.reads, 2);
        assert_eq!(cache.arp.reads, 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn adaptive_aql_hysteresis_2s_enter_20s_exit_no_flapping() {
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        assert_eq!(fsm.effective(), AqlProfile::Throughput);

        // 1s blip must NOT trigger gaming mode.
        assert_eq!(fsm.step(AqlMode::Auto, 1, 1), (AqlProfile::Throughput, false));
        assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Throughput, false));

        // 2 consecutive seconds enters gaming mode cleanly.
        assert_eq!(fsm.step(AqlMode::Auto, 2, 1), (AqlProfile::Throughput, false));
        assert_eq!(fsm.step(AqlMode::Auto, 2, 1), (AqlProfile::Gaming, true));

        // 19s idle followed by 1s active packet resets exit hysteresis (zero flapping).
        for _ in 0..19 {
            assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Gaming, false));
        }
        assert_eq!(fsm.step(AqlMode::Auto, 1, 1), (AqlProfile::Gaming, false));

        // Full 20s idle returns cleanly to throughput mode.
        for _ in 0..19 {
            assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Gaming, false));
        }
        assert_eq!(fsm.step(AqlMode::Auto, 0, 1), (AqlProfile::Throughput, true));

        // Explicit overrides take effect immediately.
        assert_eq!(fsm.step(AqlMode::Gaming, 0, 1), (AqlProfile::Gaming, true));
        assert_eq!(fsm.step(AqlMode::Throughput, 5, 1), (AqlProfile::Throughput, true));
    }

    #[test]
    fn conntrack_game_detector_matches_sqm_mark_and_vip_ignores_dns_quic() {
        let ct = "\
ipv4     2 udp      17 175 src=192.168.1.139 dst=119.29.29.29 sport=51000 dport=53 packets=2 bytes=140 src=119.29.29.29 dst=192.168.1.139 sport=53 dport=51000 packets=2 bytes=220 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.139 dst=14.215.177.38 sport=52000 dport=443 packets=20 bytes=8000 src=14.215.177.38 dst=192.168.1.139 sport=443 dport=52000 packets=20 bytes=9000 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.139 dst=101.32.10.20 sport=53000 dport=10012 packets=120 bytes=9600 src=101.32.10.20 dst=192.168.1.139 sport=10012 dport=53000 packets=120 bytes=14000 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 29 src=192.168.1.139 dst=101.32.10.21 sport=53001 dport=10013 packets=1 bytes=64 [UNREPLIED] src=101.32.10.21 dst=192.168.1.139 sport=10013 dport=53001 packets=0 bytes=0 mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.196 dst=113.96.10.5 sport=55555 dport=17500 packets=90 bytes=7200 src=113.96.10.5 dst=192.168.1.196 sport=17500 dport=55555 packets=90 bytes=8100 [ASSURED] mark=0 use=2\n\
ipv4     2 tcp      6 432000 ESTABLISHED src=192.168.1.139 dst=101.32.10.20 sport=50000 dport=443 packets=10 bytes=1000 mark=0x530038d9 use=2\n";

        let vip_ips = vec!["192.168.1.196".to_string()];
        // Matches 192.168.1.139:10012 (SQM Q1 mark) + 192.168.1.196:17500 (VIP IP).
        // Excludes DNS :53, QUIC :443, UNREPLIED :10013, and TCP.
        assert_eq!(count_active_game_udp_flows(ct, &vip_ips), 2);
    }

    #[test]
    fn sqm_interactive_mark_avoids_tailscale_0x00ff0000_mask() {
        const TAILSCALE_MASK: u32 = 0x00FF_0000;
        let interactive_marks = [
            0x5300_38d9,
            0x5300_28d1,
            0x5300_08d0,
            0x5300_4d00,
            0x5300_4d01,
        ];
        for m in interactive_marks {
            assert_eq!(
                m & TAILSCALE_MASK,
                0,
                "SQM interactive ct mark 0x{m:08x} must keep Tailscale 0x00ff0000 bits zero"
            );
            assert!(is_sqm_interactive_mark(m), "expected 0x{m:08x} to match");
        }
        // Non-interactive Q4, observing (bit 7 clear), and legacy colliding 0x5351 marks MUST NOT match.
        assert!(!is_sqm_interactive_mark(0x5300_4d04));
        assert!(!is_sqm_interactive_mark(0x5300_0001));
        assert!(!is_sqm_interactive_mark(0x5351_38d9));
        assert!(!is_sqm_interactive_mark(0x5351_4d00));
    }

    #[test]
    fn vip_ip_resolution_follows_apple_hostname_mac_rotation() {
        let uci = "\
config wan 'wan'\n\
\toption aql_mode 'auto'\n\
config mac_policy 'ipad_vip'\n\
\toption enabled '1'\n\
\toption mode 'vip'\n\
\toption hostname 'iPad'\n\
\toption mac 'aa:bb:cc:dd:ee:01'\n";
        let leases = "\
1765891000 aa:bb:cc:dd:ee:01 192.168.1.141 iPad *\n\
1765899999 aa:bb:cc:dd:ff:ae 192.168.1.139 iPad *\n";
        let ips = resolve_vip_ips(uci, leases, "");
        assert_eq!(ips, vec!["192.168.1.139".to_string()]);
    }

    #[test]
    fn irq_plan_and_aql_sysfs_apply_and_uci_rewrite() {
        let interrupts = "\
 24: 400 0 GICv3 206 Level zx279133-ipsec-pd0\n\
 37: 100 0 GICv3 69 Level zx279133-pon\n\
 38: 0 500 GICv3 70 Level mt7996e\n\
 41: 50 50 GICv3 73 Level zx279133-idm-local\n\
 44: 10 0 GICv3 76 Level zx-woe-tx\n\
 45: 0 900 GICv3 77 Level zx-woe-rx\n";
        // ARM64 GICv3 regression guard: multi-bit masks like 0x3 route 100% to CPU0.
        // Dual-core MUST keep PON/IDM/IPsec/WOE-TX -> CPU0 (1) and Wi-Fi/WOE-RX -> CPU1 (2)
        // so high-rate mt7996e IRQs on CPU1 never starve WOE-TX completions or MLO PS transitions.
        assert_eq!(
            plan_irq_affinities(interrupts, 2),
            vec![(24, 1), (37, 1), (38, 2), (41, 1), (44, 1), (45, 2)]
        );
        assert_eq!(
            plan_irq_affinities(interrupts, 4),
            vec![(24, 8), (37, 1), (38, 2), (41, 1), (44, 4), (45, 2)]
        );

        let tmp = env::temp_dir().join(format!("zte_lowlat_test_{}", std::process::id()));
        let phy0 = tmp.join("phy0");
        fs::create_dir_all(&phy0).unwrap();
        let lim = phy0.join("aql_txq_limit");
        let thr = phy0.join("aql_threshold");
        fs::File::create(&lim).unwrap();
        fs::File::create(&thr).unwrap();

        assert_eq!(apply_aql_profile(&tmp, AqlProfile::Throughput), 1);
        assert_eq!(fs::read_to_string(&thr).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(&lim).unwrap(), "3 5000 12000\n");

        // Gentle aggregation-preserving gaming profile keeps threshold=24000 and updates per-AC limits.
        assert_eq!(apply_aql_profile(&tmp, AqlProfile::Gaming), 1);
        assert_eq!(fs::read_to_string(&thr).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(&lim).unwrap(), "3 2500 6000\n");

        let rewritten = rewrite_aql_mode_in_uci("config wan 'wan'\n\toption enabled '1'\n", AqlMode::Gaming);
        assert_eq!(parse_aql_mode_from_uci(&rewritten), AqlMode::Gaming);
        let rewritten2 = rewrite_aql_mode_in_uci(&rewritten, AqlMode::Auto);
        assert_eq!(parse_aql_mode_from_uci(&rewritten2), AqlMode::Auto);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stopped_guard_blocks_reload_and_fw4_only_never_clears_stopped() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_stop_guard_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let aql_root = tmp.join("aql");
        let phy0 = aql_root.join("phy0");
        let proc_root = tmp.join("proc");
        fs::create_dir_all(&phy0).unwrap();
        fs::create_dir_all(&proc_root).unwrap();
        fs::write(phy0.join("aql_txq_limit"), "3 2500 6000\n").unwrap();
        fs::write(phy0.join("aql_threshold"), "24000\n").unwrap();
        let sqm_uci = tmp.join("sqm-npu");
        fs::write(&sqm_uci, "config wan 'wan'\n\toption aql_mode 'gaming'\n").unwrap();
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: aql_root.clone(),
            proc_root,
            pci_root: tmp.join("pci"),
            sqm_uci_path: sqm_uci.clone(),
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // 1. stop sets stopped marker and restores throughput AQL.
        assert_eq!(cmd_restore(&paths), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 5000 12000\n");

        // 2. reload while stopped MUST NOT clear stopped marker or re-apply gaming AQL.
        assert_eq!(cmd_reload(&paths), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 5000 12000\n");

        // 3. notify-wifi-add --fw4-only MUST NOT clear stopped marker or re-apply gaming AQL.
        assert_eq!(cmd_notify_wifi_add(&paths, true), 0);
        assert!(paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 5000 12000\n");

        // 4. Clearing stopped marker + apply-once applies gaming AQL (threshold=24000, BK=2500/6000)
        //    and applies GICv3-aware IRQ/kthread isolation cleanly.
        let _ = fs::remove_file(&paths.stopped_path);
        assert_eq!(cmd_apply_once(&paths), 0);
        assert!(!paths.stopped_path.exists());
        assert_eq!(fs::read_to_string(phy0.join("aql_threshold")).unwrap().trim(), "24000");
        assert_eq!(fs::read_to_string(phy0.join("aql_txq_limit")).unwrap(), "3 2500 6000\n");
        let st_apply = fs::read_to_string(&paths.state_path).unwrap();
        assert!(st_apply.contains("\"ok\":true"));
        assert!(st_apply.contains("\"mlo_heals\":0"));

        // 5. set-aql auto persists UCI and updates state JSON atomically.
        assert_eq!(cmd_set_aql(&paths, "auto"), 0);
        let uci_after = fs::read_to_string(&sqm_uci).unwrap();
        assert_eq!(parse_aql_mode_from_uci(&uci_after), AqlMode::Auto);
        let st_json = fs::read_to_string(&paths.state_path).unwrap();
        assert!(st_json.contains("\"ok\":true"));
        assert!(st_json.contains("\"aql_mode\":\"auto\""));

        // 6. Invalid AQL mode returns rc=1 and error JSON.
        assert_eq!(cmd_set_aql(&paths, "turbo"), 1);

        let _ = fs::remove_dir_all(&tmp);
    }

    // ---- Pure-Rust Netlink CTA_* / RTNETLINK / Inotify / Poll / status_json unit tests ----

    fn push_nlattr(dst: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
        let nla_len = (4 + payload.len()) as u16;
        dst.extend_from_slice(&nla_len.to_ne_bytes());
        dst.extend_from_slice(&nla_type.to_ne_bytes());
        dst.extend_from_slice(payload);
        let pad = nl_align(nla_len as usize) - (nla_len as usize);
        dst.extend(std::iter::repeat(0u8).take(pad));
    }

    fn build_nlmsg(nlmsg_type: u16, payload: &[u8]) -> Vec<u8> {
        let nlmsg_len = (16 + payload.len()) as u32;
        let mut out = Vec::with_capacity(nl_align(nlmsg_len as usize));
        out.extend_from_slice(&nlmsg_len.to_ne_bytes());
        out.extend_from_slice(&nlmsg_type.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_flags
        out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_seq
        out.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        out.extend_from_slice(payload);
        let pad = nl_align(nlmsg_len as usize) - (nlmsg_len as usize);
        out.extend(std::iter::repeat(0u8).take(pad));
        out
    }

    fn build_ctnetlink_msg_with_counters(
        msg_type: u8,
        family: u8,
        tuple: Option<(FlowIp, FlowIp, u8, u16, u16)>,
        status: Option<u32>,
        mark: Option<u32>,
        cta_id: Option<u32>,
        counters: Option<(u64, u64)>,
    ) -> Vec<u8> {
        const NLA_F_NESTED: u16 = 1 << 15;
        let mut payload = Vec::new();
        // struct nfgenmsg: family, version=0, res_id=0
        payload.extend_from_slice(&[family, 0, 0, 0]);

        if let Some((src, dst, proto, sport, dport)) = tuple {
            let mut ip_attrs = Vec::new();
            match (src, dst) {
                (FlowIp::V4(s), FlowIp::V4(d)) => {
                    push_nlattr(&mut ip_attrs, CTA_IP_V4_SRC, &s);
                    push_nlattr(&mut ip_attrs, CTA_IP_V4_DST, &d);
                }
                (FlowIp::V6(s), FlowIp::V6(d)) => {
                    push_nlattr(&mut ip_attrs, CTA_IP_V6_SRC, &s);
                    push_nlattr(&mut ip_attrs, CTA_IP_V6_DST, &d);
                }
                _ => panic!("mismatched L3 families in test tuple"),
            }
            let mut proto_attrs = Vec::new();
            push_nlattr(&mut proto_attrs, CTA_PROTO_NUM, &[proto]);
            push_nlattr(&mut proto_attrs, CTA_PROTO_SRC_PORT, &sport.to_be_bytes());
            push_nlattr(&mut proto_attrs, CTA_PROTO_DST_PORT, &dport.to_be_bytes());

            let mut orig_attrs = Vec::new();
            push_nlattr(&mut orig_attrs, CTA_TUPLE_IP | NLA_F_NESTED, &ip_attrs);
            push_nlattr(&mut orig_attrs, CTA_TUPLE_PROTO | NLA_F_NESTED, &proto_attrs);
            push_nlattr(&mut payload, CTA_TUPLE_ORIG | NLA_F_NESTED, &orig_attrs);
        }

        if let Some(st) = status {
            push_nlattr(&mut payload, CTA_STATUS, &st.to_be_bytes());
        }
        if let Some(m) = mark {
            push_nlattr(&mut payload, CTA_MARK, &m.to_be_bytes());
        }
        if let Some((orig_pkts, repl_pkts)) = counters {
            let mut c_orig = Vec::new();
            push_nlattr(&mut c_orig, CTA_COUNTERS_PACKETS, &orig_pkts.to_be_bytes());
            push_nlattr(&mut payload, CTA_COUNTERS_ORIG | NLA_F_NESTED, &c_orig);
            let mut c_repl = Vec::new();
            push_nlattr(&mut c_repl, CTA_COUNTERS_PACKETS, &repl_pkts.to_be_bytes());
            push_nlattr(&mut payload, CTA_COUNTERS_REPLY | NLA_F_NESTED, &c_repl);
        }
        if let Some(id) = cta_id {
            push_nlattr(&mut payload, CTA_ID, &id.to_be_bytes());
        }

        let nlmsg_type = ((NFNL_SUBSYS_CTNETLINK as u16) << 8) | (msg_type as u16);
        build_nlmsg(nlmsg_type, &payload)
    }

    fn build_ctnetlink_msg(
        msg_type: u8,
        family: u8,
        tuple: Option<(FlowIp, FlowIp, u8, u16, u16)>,
        status: Option<u32>,
        mark: Option<u32>,
        cta_id: Option<u32>,
    ) -> Vec<u8> {
        let default_counters = (msg_type == IPCTNL_MSG_CT_NEW).then_some((64, 64));
        build_ctnetlink_msg_with_counters(
            msg_type,
            family,
            tuple,
            status,
            mark,
            cta_id,
            default_counters,
        )
    }

    #[test]
    fn ctnetlink_tlv_new_unreplied_then_update_seen_reply_and_delete() {
        let mut tracker = GameFlowTracker::default();
        let vip_ips = vip_ip_set(&["192.168.10.50".to_string()]);
        let src_v4 = FlowIp::V4([192, 168, 10, 88]);
        let dst_v4 = FlowIp::V4([101, 32, 10, 20]);

        // 1. Initial NEW without IPS_SEEN_REPLY MUST NOT be counted.
        let msg_new = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(0x08), // IPS_CONFIRMED only
            Some(0x5300_38d9),
            Some(1001),
        );
        let parsed_new = parse_ctnetlink_datagram(&msg_new);
        assert!(!parsed_new.overrun);
        assert_eq!(parsed_new.events.len(), 1);
        assert!(!tracker.apply_event(parsed_new.events[0], &vip_ips));
        assert_eq!(tracker.active_count(), 0);

        // 2. Reply arrives -> UPDATE sets IPS_SEEN_REPLY -> immediately counted.
        let msg_upd = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(IPS_SEEN_REPLY | 0x08),
            Some(0x5300_38d9),
            Some(1001),
        );
        let parsed_upd = parse_ctnetlink_datagram(&msg_upd);
        assert_eq!(parsed_upd.events.len(), 1);
        assert!(tracker.apply_event(parsed_upd.events[0], &vip_ips));
        assert_eq!(tracker.active_count(), 1);

        // 3. IPv6 game UDP flow with SQM Q0 mark also tracked, and deleted via CTA_ID-only DELETE.
        let src_v6 = FlowIp::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let dst_v6 = FlowIp::V6([0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
        let msg_v6 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET6_U8,
            Some((src_v6, dst_v6, IPPROTO_UDP_U8, 60000, 27015)),
            Some(IPS_SEEN_REPLY | 0x04),
            Some(0x5300_4d00), // SQM Q0
            Some(2002),
        );
        for ev in parse_ctnetlink_datagram(&msg_v6).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 2);

        // Delete v6 using CTA_ID only (no CTA_TUPLE_ORIG).
        let del_v6 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET6_U8,
            None,
            None,
            None,
            Some(2002),
        );
        for ev in parse_ctnetlink_datagram(&del_v6).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 1);

        // Delete v4 using full CTA_TUPLE_ORIG + CTA_ID.
        let del_v4 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            None,
            None,
            Some(1001),
        );
        for ev in parse_ctnetlink_datagram(&del_v4).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 0);
        assert!(tracker.id_index.is_empty());
    }

    #[test]
    fn ctnetlink_filters_tcp_background_ports_dying_and_mark_downgrade() {
        let mut tracker = GameFlowTracker::default();
        let vip_ips = vip_ip_set(&["192.168.10.50".to_string()]);
        let vip_src = FlowIp::V4([192, 168, 10, 50]);
        let normal_src = FlowIp::V4([192, 168, 10, 99]);
        let dst = FlowIp::V4([113, 96, 10, 5]);

        // Batched datagram: TCP (proto=6), DNS :53, QUIC :443, DYING game UDP, VIP UDP (mark omitted=0), SQM UDP.
        let mut batch = Vec::new();
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, 6, 50000, 10012)), // TCP -> rejected at parser
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(10),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50001, 53)), // DNS -> background port
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(11),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50002, 443)), // QUIC -> background port
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(12),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50003, 17500)), // DYING -> ignored
            Some(IPS_SEEN_REPLY | IPS_DYING),
            Some(0x5300_38d9),
            Some(13),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((vip_src, dst, IPPROTO_UDP_U8, 50004, 17500)), // VIP host with mark=0 omitted
            Some(IPS_SEEN_REPLY),
            None,
            Some(14),
        ));
        batch.extend(build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((normal_src, dst, IPPROTO_UDP_U8, 50005, 18000)), // Non-VIP with SQM Q1 mark
            Some(IPS_SEEN_REPLY),
            Some(0x5300_38d9),
            Some(15),
        ));

        let parsed = parse_ctnetlink_datagram(&batch);
        assert!(!parsed.overrun);
        // TCP message is fast-rejected in parser (5 UDP events remain).
        assert_eq!(parsed.events.len(), 5);
        for ev in parsed.events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 2);

        // UPDATE downgrades non-VIP flow mark to Q4 (0x5300_4d04) -> evicted from active set.
        let downgrade = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((normal_src, dst, IPPROTO_UDP_U8, 50005, 18000)),
            Some(IPS_SEEN_REPLY),
            Some(0x5300_4d04),
            Some(15),
        );
        for ev in parse_ctnetlink_datagram(&downgrade).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 1);
    }

    #[test]
    fn ctnetlink_proc_snapshot_matches_netlink_delete_and_enobufs_resync() {
        let ct_initial = "\
ipv4     2 udp      17 175 src=192.168.1.139 dst=101.32.10.20 sport=53000 dport=10012 packets=120 bytes=9600 src=101.32.10.20 dst=192.168.1.139 sport=10012 dport=53000 packets=120 bytes=14000 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.1.196 dst=113.96.10.5 sport=55555 dport=17500 packets=90 bytes=7200 src=113.96.10.5 dst=192.168.1.196 sport=17500 dport=55555 packets=90 bytes=8100 [ASSURED] mark=0 use=2\n";
        let vip_ips = vip_ip_set(&["192.168.1.196".to_string()]);

        let mut tracker = GameFlowTracker::default();
        tracker.resync_from_proc_conntrack(ct_initial, &vip_ips);
        assert_eq!(tracker.active_count(), 2);

        // Netlink DELETE for flow seeded from /proc/net/nf_conntrack matches by canonical tuple -> ZERO leak!
        let del_seeded = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((
                FlowIp::V4([192, 168, 1, 139]),
                FlowIp::V4([101, 32, 10, 20]),
                IPPROTO_UDP_U8,
                53000,
                10012,
            )),
            None,
            None,
            Some(99999),
        );
        for ev in parse_ctnetlink_datagram(&del_seeded).events {
            tracker.apply_event(ev, &vip_ips);
        }
        assert_eq!(tracker.active_count(), 1);

        // NLMSG_OVERRUN sets overrun flag -> caller resyncs cleanly from /proc/net/nf_conntrack.
        let overrun_msg = build_nlmsg(NLMSG_OVERRUN, &[]);
        let parsed = parse_ctnetlink_datagram(&overrun_msg);
        assert!(parsed.overrun);
        assert!(parsed.events.is_empty());

        tracker.resync_from_proc_conntrack("", &vip_ips);
        assert_eq!(tracker.active_count(), 0);
    }

    #[test]
    fn rtnetlink_neigh_and_inotify_event_classification() {
        let build_ndmsg = |family: u8, state: u16| -> [u8; 12] {
            let mut p = [0u8; 12];
            p[0] = family;
            let st = state.to_ne_bytes();
            p[8] = st[0];
            p[9] = st[1];
            p
        };

        // RTNETLINK: unrelated RTM_NEWLINK (16) -> false.
        let link_only = build_nlmsg(16, &[0u8; 16]);
        assert!(!parse_rtnetlink_neigh_datagram(&link_only));

        // IPv4 actionable states (REACHABLE / FAILED / PERMANENT) -> true.
        let mut neigh_batch = build_nlmsg(16, &[0u8; 16]);
        neigh_batch.extend(build_nlmsg(RTM_NEWNEIGH, &build_ndmsg(AF_INET_U8, NUD_REACHABLE)));
        assert!(parse_rtnetlink_neigh_datagram(&neigh_batch));
        assert!(parse_rtnetlink_neigh_datagram(&build_nlmsg(
            RTM_DELNEIGH,
            &build_ndmsg(AF_INET_U8, NUD_FAILED)
        )));
        assert!(parse_rtnetlink_neigh_datagram(&build_nlmsg(
            RTM_NEWNEIGH,
            &build_ndmsg(AF_INET_U8, NUD_PERMANENT)
        )));
        assert!(parse_rtnetlink_neigh_datagram(&build_nlmsg(NLMSG_OVERRUN, &[])));

        // IPv6 NDP, non-actionable IPv4 states (STALE/DELAY/PROBE/0), and truncated (<28) -> false.
        assert!(!parse_rtnetlink_neigh_datagram(&build_nlmsg(
            RTM_NEWNEIGH,
            &build_ndmsg(AF_INET6_U8, NUD_REACHABLE)
        )));
        for ignored_state in [0x00u16, 0x01, 0x04, 0x08, 0x10] {
            assert!(
                !parse_rtnetlink_neigh_datagram(&build_nlmsg(
                    RTM_NEWNEIGH,
                    &build_ndmsg(AF_INET_U8, ignored_state)
                )),
                "ndm_state 0x{ignored_state:02x} must not trigger ARP refresh"
            );
        }
        assert!(!parse_rtnetlink_neigh_datagram(&build_nlmsg(RTM_NEWNEIGH, &[AF_INET_U8; 8])));

        // Build raw inotify_event stream: atomic rename of dhcp.leases + sqm-npu close_write + trailing truncated bytes.
        let push_ino = |dst: &mut Vec<u8>, wd: i32, mask: u32, name: &[u8]| {
            let aligned_len = if name.is_empty() {
                0usize
            } else {
                nl_align(name.len() + 1)
            };
            dst.extend_from_slice(&wd.to_ne_bytes());
            dst.extend_from_slice(&mask.to_ne_bytes());
            dst.extend_from_slice(&0u32.to_ne_bytes()); // cookie
            dst.extend_from_slice(&(aligned_len as u32).to_ne_bytes());
            if aligned_len > 0 {
                dst.extend_from_slice(name);
                dst.extend(std::iter::repeat(0u8).take(aligned_len - name.len()));
            }
        };

        let mut ibuf = Vec::new();
        push_ino(&mut ibuf, 1, IN_MOVED_TO, b"dhcp.leases");
        push_ino(&mut ibuf, 2, IN_CLOSE_WRITE, b"sqm-npu");
        push_ino(&mut ibuf, 3, IN_MODIFY, b""); // direct file watch on dhcp.leases
        ibuf.extend_from_slice(&[0u8; 8]); // truncated trailing fragment must be safely ignored

        let parsed = parse_inotify_buffer(&ibuf);
        assert_eq!(parsed.len(), 3);
        assert_eq!(parsed[0].name, "dhcp.leases");
        assert_eq!(parsed[1].name, "sqm-npu");
        assert_eq!(parsed[2].name, "");

        let spec = InotifyRouteSpec {
            wd_leases_dir: 1,
            wd_leases_file: 3,
            wd_etc_dir: 2,
            leases_name: "dhcp.leases",
            sqm_name: "sqm-npu",
            wireless_name: "wireless",
            stopped_name: "g100s-lowlat.stopped",
        };
        let changes = classify_inotify_events(&parsed, &spec);
        assert!(changes.leases_changed);
        assert!(changes.rearm_leases);
        assert!(changes.sqm_changed);
        assert!(!changes.wireless_changed);
        assert!(!changes.stopped_created);

        // Queue overflow refreshes all config/lease state, checks stopped marker, and rearms direct watch.
        let mut qbuf = Vec::new();
        push_ino(&mut qbuf, -1, IN_Q_OVERFLOW, b"");
        let qchanges = classify_inotify_events(&parse_inotify_buffer(&qbuf), &spec);
        assert!(
            qchanges.sqm_changed
                && qchanges.leases_changed
                && qchanges.wireless_changed
                && qchanges.stopped_created
                && qchanges.rearm_leases
        );
    }

    #[test]
    fn adaptive_poll_timeout_and_status_json_library_export() {
        let mut fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        assert_eq!(POLL_TIMEOUT_IDLE_MS, 30_000);
        assert_eq!(PIN_SWEEP_INTERVAL_SEC, 300);
        // Steady-state idle Auto with Netlink active sleeps 30000ms regardless of MLO.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, true, true),
            POLL_TIMEOUT_IDLE_MS
        );
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, false, true),
            POLL_TIMEOUT_IDLE_MS
        );
        // Active enter hysteresis (Throughput + flows>0) -> 1000ms.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 1, 0, 0, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        // After entering Gaming with active flow -> steady state (30000ms).
        assert_eq!(fsm.step(AqlMode::Auto, 1, 2), (AqlProfile::Gaming, true));
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 1, 0, 0, false, true),
            POLL_TIMEOUT_IDLE_MS
        );
        // Active exit hysteresis (Gaming + flows==0) -> 1000ms.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        // fw4 / repin countdowns -> 1000ms.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Throughput, 0, 3, 0, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Throughput, 0, 0, 2, false, true),
            POLL_TIMEOUT_ACTIVE_MS
        );
        // Fallback without Netlink in Auto: 4000ms in steady state, 1000ms while transitioning.
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 0, 0, 0, false, false),
            POLL_TIMEOUT_ACTIVE_MS
        );
        assert_eq!(
            compute_poll_timeout_ms(&fsm, AqlMode::Auto, 1, 0, 0, false, false),
            POLL_TIMEOUT_FALLBACK_MS
        );
        let idle_fsm = AdaptiveAqlFsm::new(AqlMode::Auto);
        assert_eq!(
            compute_poll_timeout_ms(&idle_fsm, AqlMode::Auto, 0, 0, 0, false, false),
            POLL_TIMEOUT_FALLBACK_MS
        );

        // Library API `status_json_for` (zero-fork): handles missing file, stale dead PID, and valid running=false JSON.
        let tmp = env::temp_dir().join(format!("zte_lowlat_status_api_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let sqm_uci = tmp.join("sqm-npu");
        fs::write(&sqm_uci, "config wan 'wan'\n\toption aql_mode 'gaming'\n").unwrap();
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: tmp.join("aql"),
            proc_root: tmp.join("proc"),
            pci_root: tmp.join("pci"),
            sqm_uci_path: sqm_uci,
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // 1. Missing state JSON synthesizes valid JSON from UCI.
        let s1 = status_json_for(&paths);
        assert!(s1.contains("\"ok\":true"));
        assert!(s1.contains("\"aql_mode\":\"gaming\""));
        assert!(s1.contains("\"aql_effective\":\"gaming\""));
        assert!(s1.contains("\"running\":false"));

        // 2. Stale state JSON claiming running:true with dead PID is auto-corrected to running:false.
        fs::write(&paths.pid_path, "9999999\n").unwrap();
        fs::write(
            &paths.state_path,
            "{\"ok\":true,\"running\":true,\"aql_mode\":\"auto\",\"aql_effective\":\"gaming\"}\n",
        )
        .unwrap();
        let s2 = status_json_for(&paths);
        assert!(s2.contains("\"running\":false"));
        assert!(s2.contains("\"aql_mode\":\"gaming\""));

        // 3. Valid running:false state JSON is returned verbatim.
        let verbatim = "{\"ok\":true,\"error\":\"\",\"running\":false,\"aql_mode\":\"auto\",\"aql_effective\":\"throughput\",\"active_game_flows\":0}";
        fs::write(&paths.state_path, format!("{verbatim}\n")).unwrap();
        assert_eq!(status_json_for(&paths), verbatim);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cold_boot_fw4_debounce_and_mld_bridge_master_wait() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_mld_fw4_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let fw_uci = tmp.join("firewall");
        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("g100s-lowlat.stopped"),
            aql_root: tmp.join("aql"),
            proc_root: tmp.join("proc"),
            pci_root: tmp.join("pci"),
            sqm_uci_path: tmp.join("sqm-npu"),
            firewall_uci_path: fw_uci.clone(),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };

        // Flow offloading missing / disabled -> no spurious startup fw4 debounce.
        assert_eq!(initial_fw4_debounce_sec(&paths), 0);
        fs::write(&fw_uci, "config defaults\n\toption flow_offloading '0'\n").unwrap();
        assert_eq!(initial_fw4_debounce_sec(&paths), 0);

        // Flow offloading enabled -> startup arms one debounced fw4 reload to catch cold-boot MLD.
        fs::write(
            &fw_uci,
            "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n",
        )
        .unwrap();
        assert_eq!(initial_fw4_debounce_sec(&paths), FW4_DEBOUNCE_SEC);

        // Bridge readiness detection & supervisor retry cap for `zte-mld0` and `INTERFACE`.
        let net_root = tmp.join("sys_net");
        fs::create_dir_all(net_root.join("zte-mld0")).unwrap();
        assert!(wifi_netdevs_pending_bridge(&net_root, Some("zte-mld0")));
        assert!(wifi_netdevs_pending_bridge(&net_root, None));
        assert!(!wait_for_wifi_bridge_master(&net_root, Some("zte-mld0"), 0));
        // Supervisor defers up to FW4_BRIDGE_RETRY_MAX (3 x 2s), then reloads and resets counter.
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 0), (false, FW4_BRIDGE_RETRY_SEC, 1));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 1), (false, FW4_BRIDGE_RETRY_SEC, 2));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 2), (false, FW4_BRIDGE_RETRY_SEC, 3));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 3), (true, 0, 0));

        // Once enslaved into br-lan (`master` exists), wait & supervisor expiry fire immediately.
        fs::create_dir_all(net_root.join("zte-mld0/master")).unwrap();
        assert!(!wifi_netdevs_pending_bridge(&net_root, Some("zte-mld0")));
        assert!(wait_for_wifi_bridge_master(&net_root, Some("zte-mld0"), 0));
        assert_eq!(decide_fw4_debounce_expiry(&net_root, 0), (true, 0, 0));

        // Unbridged target `INTERFACE` (e.g. phy0.1-ap0) is also detected until bridged.
        fs::create_dir_all(net_root.join("phy0.1-ap0")).unwrap();
        assert!(wifi_netdevs_pending_bridge(&net_root, Some("phy0.1-ap0")));
        assert!(!wifi_netdevs_pending_bridge(&net_root, None));
        fs::create_dir_all(net_root.join("phy0.1-ap0/master")).unwrap();
        assert!(!wifi_netdevs_pending_bridge(&net_root, Some("phy0.1-ap0")));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn notify_wifi_add_daemon_alive_skips_apply_once_and_cold_boot_coalesces_storm() {
        use std::sync::{
            atomic::{AtomicUsize, Ordering as AOrd},
            Arc, Barrier,
        };

        let tmp = env::temp_dir().join(format!("zte_lowlat_notify_coalesce_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(tmp.join("sys_net/zte-mld0/master")).unwrap();
        let pending = tmp.join("var/run/ferro-wifi-fw4.pending");
        let lock = tmp.join("var/lock/ferro-wifi-fw4.lock");
        let net_root = tmp.join("sys_net");

        // 1. Daemon alive: SIGUSR1 succeeds -> returns immediately with 0 apply_once & 0 fw4 reloads!
        let sig_hits = AtomicUsize::new(0);
        let fw4_hits = AtomicUsize::new(0);
        let apply_hits = AtomicUsize::new(0);
        let rc = run_notify_wifi_add_coalesced(
            &pending,
            &lock,
            &net_root,
            Some("zte-mld0"),
            50,
            50,
            false,
            false,
            true,
            || {
                sig_hits.fetch_add(1, AOrd::SeqCst);
                true
            },
            || {
                fw4_hits.fetch_add(1, AOrd::SeqCst);
            },
            || {
                apply_hits.fetch_add(1, AOrd::SeqCst);
            },
        );
        assert_eq!(rc, 0);
        assert_eq!(sig_hits.load(AOrd::SeqCst), 1);
        assert_eq!(fw4_hits.load(AOrd::SeqCst), 0);
        assert_eq!(apply_hits.load(AOrd::SeqCst), 0);

        // 2. Cold boot / daemon absent: 6 concurrent VAP add calls collapse into 1 fw4 reload + 1 apply!
        let barrier = Arc::new(Barrier::new(6));
        let cold_fw4 = Arc::new(AtomicUsize::new(0));
        let cold_apply = Arc::new(AtomicUsize::new(0));
        let mut handles = Vec::new();
        for _ in 0..6 {
            let b = Arc::clone(&barrier);
            let p = pending.clone();
            let l = lock.clone();
            let nr = net_root.clone();
            let f = Arc::clone(&cold_fw4);
            let a = Arc::clone(&cold_apply);
            handles.push(std::thread::spawn(move || {
                b.wait();
                run_notify_wifi_add_coalesced(
                    &p,
                    &l,
                    &nr,
                    Some("zte-mld0"),
                    120,
                    50,
                    false,
                    false,
                    true,
                    || false,
                    || {
                        f.fetch_add(1, AOrd::SeqCst);
                    },
                    || {
                        a.fetch_add(1, AOrd::SeqCst);
                    },
                )
            }));
        }
        for h in handles {
            assert_eq!(h.join().unwrap(), 0);
        }
        assert_eq!(
            cold_fw4.load(AOrd::SeqCst),
            1,
            "6 parallel cold-boot VAP adds must coalesce into exactly 1 fw4 reload"
        );
        assert_eq!(cold_apply.load(AOrd::SeqCst), 1);
        assert!(!pending.exists());

        // 3. Late VAP event touching pending DURING fw4 reload triggers one follow-up pass (zero lost wakeup!).
        let late_fw4 = AtomicUsize::new(0);
        let p_for_cb = pending.clone();
        let rc_late = run_notify_wifi_add_coalesced(
            &pending,
            &lock,
            &net_root,
            Some("zte-mld0"),
            20,
            50,
            true,
            false,
            true,
            || false,
            || {
                let n = late_fw4.fetch_add(1, AOrd::SeqCst);
                if n == 0 {
                    let _ = fs::write(&p_for_cb, b"1\n");
                }
            },
            || {},
        );
        assert_eq!(rc_late, 0);
        assert_eq!(late_fw4.load(AOrd::SeqCst), 2);
        assert!(!pending.exists());

        // 4. Detached hotplug frontend: spawns once when free, skips duplicate spawn while
        //    worker holds FERRO_WIFI_FW4_LOCK (so serial procd hotplug-call never stalls 2s*N!).
        let spawn_cnt = AtomicUsize::new(0);
        assert!(try_dispatch_notify_wifi_add_bg(&pending, &lock, || {
            spawn_cnt.fetch_add(1, AOrd::SeqCst);
            Ok(())
        }));
        assert_eq!(spawn_cnt.load(AOrd::SeqCst), 1);
        assert!(pending.exists());

        let active_worker_lock = ferro_common::flock::FileLock::lock(&lock).unwrap();
        let _ = fs::remove_file(&pending);
        for _ in 0..5 {
            assert!(try_dispatch_notify_wifi_add_bg(&pending, &lock, || {
                spawn_cnt.fetch_add(1, AOrd::SeqCst);
                Ok(())
            }));
        }
        assert_eq!(
            spawn_cnt.load(AOrd::SeqCst),
            1,
            "serial VAP arrivals while worker holds lock must touch pending and spawn 0 extra workers"
        );
        assert!(pending.exists());
        drop(active_worker_lock);

        // 5. Unbridged client STA (`phy0-sta0`) MUST NOT trigger a 2.5s bridge-master stall!
        fs::create_dir_all(net_root.join("phy0-sta0")).unwrap();
        assert!(!wifi_netdevs_pending_bridge(&net_root, Some("phy0-sta0")));
        assert!(wait_for_wifi_bridge_master(&net_root, Some("phy0-sta0"), 0));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn stun_probes_never_enter_gaming_and_dnsmasq_nice_recovered_without_cpu_pinning() {
        use std::cell::RefCell;
        use ferro_sys::libc_ffi::cpu_set_t;

        // 1. STUN / WebRTC probe ports (3478..=3481, 5349, 19302..=19309) and <40-pkt flows
        //    MUST NEVER count as active game flows even with Q0 mark or VIP source IP!
        let ct_probes_and_game = "\
ipv4     2 udp      17 175 src=192.168.10.50 dst=74.125.250.129 sport=51001 dport=3478 packets=200 bytes=9600 src=74.125.250.129 dst=192.168.10.50 sport=3478 dport=51001 packets=200 bytes=9600 [ASSURED] mark=0x53004d00 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=74.125.250.129 sport=51002 dport=5349 packets=200 bytes=9600 src=74.125.250.129 dst=192.168.10.50 sport=5349 dport=51002 packets=200 bytes=9600 [ASSURED] mark=0x53004d00 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=74.125.250.129 sport=51003 dport=19302 packets=200 bytes=9600 src=74.125.250.129 dst=192.168.10.50 sport=19302 dport=51003 packets=200 bytes=9600 [ASSURED] mark=0x53004d00 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=101.32.10.20 sport=53010 dport=10012 packets=2 bytes=96 src=101.32.10.20 dst=192.168.10.50 sport=10012 dport=53010 packets=2 bytes=96 [ASSURED] mark=0x530038d9 use=2\n\
ipv4     2 udp      17 175 src=192.168.10.50 dst=101.32.10.20 sport=53011 dport=10012 packets=80 bytes=6400 src=101.32.10.20 dst=192.168.10.50 sport=10012 dport=53011 packets=12 bytes=960 [ASSURED] mark=0x530038d9 use=2\n";
        let vip_vec = vec!["192.168.10.50".to_string()];
        assert_eq!(count_active_game_udp_flows(ct_probes_and_game, &vip_vec), 0);

        // Counterless CTNETLINK UPDATE enters candidates (active=0); repeat CT_UPDATEs during
        // probing must NOT reset remaining probes, and exhaustion enters a 20s negative cooldown
        // so repeat updates cannot keep re-arming /proc/net/nf_conntrack scans.
        let mut tracker = GameFlowTracker::default();
        let vip_set = vip_ip_set(&vip_vec);
        let probe_msg = build_ctnetlink_msg_with_counters(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((
                FlowIp::V4([192, 168, 10, 50]),
                FlowIp::V4([101, 32, 10, 20]),
                IPPROTO_UDP_U8,
                53010,
                10012,
            )),
            Some(IPS_SEEN_REPLY | 0x08),
            Some(0x5300_38d9),
            Some(77),
            None,
        );
        let probe_ev = parse_ctnetlink_datagram(&probe_msg).events[0];
        assert!(!tracker.apply_event_at(probe_ev, &vip_set, 100));
        assert_eq!(tracker.active_count(), 0);
        assert!(tracker.has_pending_candidates());
        for step in 0..CANDIDATE_MAX_PROBES {
            assert!(!tracker.verify_candidates_from_proc_conntrack_at(
                ct_probes_and_game,
                &vip_set,
                100 + step as u64,
            ));
            assert_eq!(tracker.active_count(), 0);
            if step + 1 < CANDIDATE_MAX_PROBES {
                // Repeat CT_UPDATE while probing must NOT reset remaining probes back to CANDIDATE_MAX_PROBES.
                assert!(!tracker.apply_event_at(probe_ev, &vip_set, 100 + step as u64));
                assert!(tracker.has_pending_candidates());
            }
        }
        assert!(!tracker.has_pending_candidates());

        // Within 20s negative cooldown (exhausted at t=103 -> until t=123), repeat CT_UPDATE MUST NOT re-arm!
        assert!(!tracker.apply_event_at(probe_ev, &vip_set, 110));
        assert!(!tracker.has_pending_candidates());
        assert!(!tracker.apply_event_at(probe_ev, &vip_set, 122));
        assert!(!tracker.has_pending_candidates());

        // Once 20s cooldown expires (t=123), sustained bidirectional flow (>=40/40) promotes cleanly.
        assert!(!tracker.apply_event_at(probe_ev, &vip_set, 123));
        assert!(tracker.has_pending_candidates());
        let ct_sustained = "\
ipv4     2 udp      17 175 src=192.168.10.50 dst=101.32.10.20 sport=53010 dport=10012 packets=55 bytes=4400 src=101.32.10.20 dst=192.168.10.50 sport=10012 dport=53010 packets=48 bytes=3840 [ASSURED] mark=0x530038d9 use=2\n";
        assert!(tracker.verify_candidates_from_proc_conntrack_at(ct_sustained, &vip_set, 125));
        assert_eq!(tracker.active_count(), 1);
        assert!(!tracker.has_pending_candidates());

        // Negative cooldown map stays strictly bounded at CANDIDATE_COOLDOWN_MAX_ENTRIES (256).
        let mut bounded = GameFlowTracker::default();
        for i in 0..(CANDIDATE_COOLDOWN_MAX_ENTRIES + 44) {
            let tuple = UdpFlowTuple {
                src_ip: FlowIp::V4([192, 168, 10, 50]),
                dst_ip: FlowIp::V4([101, 32, 10, 20]),
                sport: 40000 + i as u16,
                dport: 10012,
            };
            bounded.record_candidate_cooldown(tuple, 1000 + (i as u64 % 5));
        }
        assert!(bounded.candidate_cooldown.len() <= CANDIDATE_COOLDOWN_MAX_ENTRIES);

        // 2. CONTROL_PLANE_COMMS excludes dnsmasq; apply_isolation recovers dnsmasq nice +5 -> 0
        //    (preserving negative/zero nice) and pins all threads/IRQs symmetrically (0x3).
        assert!(!CONTROL_PLANE_COMMS.split(',').any(|c| c == "dnsmasq"));

        #[derive(Default)]
        struct TestProcOps {
            aff: RefCell<Vec<(pid_t, cpu_set_t)>>,
            prio: RefCell<Vec<(pid_t, i32)>>,
        }
        impl ProcessControl for TestProcOps {
            fn num_cpus_online(&self) -> i32 {
                2
            }
            fn self_pid(&self) -> pid_t {
                99999
            }
            fn set_affinity(&self, tid: pid_t, mask: &cpu_set_t) -> Result<(), i32> {
                self.aff.borrow_mut().push((tid, *mask));
                Ok(())
            }
            fn set_priority(&self, tid: pid_t, nice: i32) -> Result<(), i32> {
                self.prio.borrow_mut().push((tid, nice));
                Ok(())
            }
        }

        let tmp = env::temp_dir().join(format!("zte_lowlat_sym_dns_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let proc_root = tmp.join("proc");
        let pci_root = tmp.join("pci");
        fs::create_dir_all(proc_root.join("400/task/400")).unwrap();
        fs::write(proc_root.join("400/comm"), "dnsmasq\n").unwrap();
        fs::write(proc_root.join("400/cmdline"), b"/usr/sbin/dnsmasq\0").unwrap();
        let stat_nice5 = "400 (dnsmasq) S 1 400 400 0 -1 4194304 10 0 0 0 1 1 0 0 25 5 1 0 100\n";
        fs::write(proc_root.join("400/stat"), stat_nice5).unwrap();
        fs::write(proc_root.join("400/task/400/stat"), stat_nice5).unwrap();

        fs::create_dir_all(proc_root.join("401/task/401")).unwrap();
        fs::write(proc_root.join("401/comm"), "dnsmasq\n").unwrap();
        fs::write(proc_root.join("401/cmdline"), b"/usr/sbin/dnsmasq\0").unwrap();
        let stat_nicem2 = "401 (dnsmasq) S 1 401 401 0 -1 4194304 10 0 0 0 1 1 0 0 18 -2 1 0 100\n";
        fs::write(proc_root.join("401/stat"), stat_nicem2).unwrap();
        fs::write(proc_root.join("401/task/401/stat"), stat_nicem2).unwrap();

        fs::create_dir_all(proc_root.join("irq/38")).unwrap();
        fs::write(proc_root.join("irq/38/smp_affinity"), "3\n").unwrap();
        fs::create_dir_all(pci_root.join("0000:01:00.0/msi_irqs")).unwrap();
        fs::write(pci_root.join("0000:01:00.0/vendor"), "0x14c3\n").unwrap();
        fs::write(pci_root.join("0000:01:00.0/msi_irqs/38"), "").unwrap();

        let paths = LowlatPaths {
            state_path: tmp.join("zte-lowlat.json"),
            pid_path: tmp.join("zte-lowlat.pid"),
            stopped_path: tmp.join("stopped"),
            aql_root: tmp.join("aql"),
            proc_root: proc_root.clone(),
            pci_root,
            sqm_uci_path: tmp.join("sqm-npu"),
            firewall_uci_path: tmp.join("firewall"),
            wireless_uci_path: tmp.join("wireless"),
            dhcp_leases_path: tmp.join("dhcp.leases"),
        };
        let ops = TestProcOps::default();
        // PCIe MediaTek Wi-Fi MSI IRQ MUST be pinned to CPU1 ("2"), never "3" (GICv3 -> CPU0)!
        let (_, irq_ok) = apply_isolation(&paths, &ops);
        assert!(irq_ok);
        assert_eq!(fs::read_to_string(proc_root.join("irq/38/smp_affinity")).unwrap(), "2");
        // PID 400 (nice +5) recovered to 0; PID 401 (nice -2) NOT touched by set_priority!
        let prios = ops.prio.borrow();
        assert!(prios.contains(&(400, 0)), "expected (400, 0) in {prios:?}");
        assert!(!prios.iter().any(|&(tid, _)| tid == 401), "must not demote nice -2: {prios:?}");
        // Both dnsmasq PIDs unpinned to CPU 0+1.
        let affs = ops.aff.borrow();
        for tid in [400, 401] {
            let mask = affs.iter().find(|&&(t, _)| t == tid).map(|&(_, m)| m).unwrap();
            assert!(mask.is_set(0) && mask.is_set(1));
        }

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn schedutil_rate_limit_tunes_only_when_schedutil_active() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_schedutil_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let pol0 = tmp.join("cpufreq/policy0");
        let pol0_su = pol0.join("schedutil");
        let global_su = tmp.join("cpufreq/schedutil");
        fs::create_dir_all(&pol0_su).unwrap();
        fs::create_dir_all(&global_su).unwrap();
        fs::write(pol0.join("scaling_governor"), "performance\n").unwrap();
        fs::write(pol0_su.join("rate_limit_us"), "300\n").unwrap();
        fs::write(global_su.join("rate_limit_us"), "300\n").unwrap();

        // 1. Legacy single-knob layout: under performance governor, rate_limit_us stays untouched.
        assert_eq!(tune_schedutil_rate_limit(&tmp), 0);
        assert_eq!(fs::read_to_string(pol0_su.join("rate_limit_us")).unwrap().trim(), "300");
        assert_eq!(fs::read_to_string(global_su.join("rate_limit_us")).unwrap().trim(), "300");

        // Under schedutil governor with only rate_limit_us present, fall back to 25000.
        fs::write(pol0.join("scaling_governor"), "schedutil\n").unwrap();
        assert_eq!(tune_schedutil_rate_limit(&tmp), 2);
        assert_eq!(fs::read_to_string(pol0_su.join("rate_limit_us")).unwrap().trim(), "25000");
        assert_eq!(fs::read_to_string(global_su.join("rate_limit_us")).unwrap().trim(), "25000");
        assert_eq!(tune_schedutil_rate_limit(&tmp), 0);

        // 2. Asymmetric layout (up_rate_limit_us / down_rate_limit_us): prefers 2000 / 200000
        //    and leaves legacy rate_limit_us untouched.
        fs::write(pol0.join("scaling_governor"), "performance\n").unwrap();
        fs::write(pol0_su.join("up_rate_limit_us"), "500\n").unwrap();
        fs::write(pol0_su.join("down_rate_limit_us"), "500\n").unwrap();
        fs::write(pol0_su.join("rate_limit_us"), "300\n").unwrap();
        fs::write(global_su.join("up_rate_limit_us"), "500\n").unwrap();
        fs::write(global_su.join("down_rate_limit_us"), "500\n").unwrap();
        fs::write(global_su.join("rate_limit_us"), "300\n").unwrap();

        assert_eq!(tune_schedutil_rate_limit(&tmp), 0);
        assert_eq!(fs::read_to_string(pol0_su.join("up_rate_limit_us")).unwrap().trim(), "500");

        fs::write(pol0.join("scaling_governor"), "schedutil\n").unwrap();
        assert_eq!(tune_schedutil_rate_limit(&tmp), 4);
        assert_eq!(fs::read_to_string(pol0_su.join("up_rate_limit_us")).unwrap().trim(), "2000");
        assert_eq!(fs::read_to_string(pol0_su.join("down_rate_limit_us")).unwrap().trim(), "200000");
        assert_eq!(fs::read_to_string(pol0_su.join("rate_limit_us")).unwrap().trim(), "300");
        assert_eq!(fs::read_to_string(global_su.join("up_rate_limit_us")).unwrap().trim(), "2000");
        assert_eq!(fs::read_to_string(global_su.join("down_rate_limit_us")).unwrap().trim(), "200000");
        assert_eq!(fs::read_to_string(global_su.join("rate_limit_us")).unwrap().trim(), "300");

        // Second pass is idempotent (zero redundant writes).
        assert_eq!(tune_schedutil_rate_limit(&tmp), 0);

        let _ = fs::remove_dir_all(&tmp);
    }

    fn sim_nla_find(pkt: &[u8], start: usize, end: usize, attrtype: u32) -> u32 {
        let mut off = start;
        while off + 4 <= end {
            let nla_len = u16::from_ne_bytes([pkt[off], pkt[off + 1]]) as usize;
            let nla_type = u16::from_ne_bytes([pkt[off + 2], pkt[off + 3]]) & NLA_TYPE_MASK;
            if nla_len < 4 || off + nla_len > end {
                break;
            }
            if nla_type as u32 == attrtype {
                return off as u32;
            }
            let step = nl_align(nla_len);
            match off.checked_add(step) {
                Some(next) if next > off => off = next,
                _ => break,
            }
        }
        0
    }

    /// Deterministic Linux classic-BPF interpreter modeling `net/core/filter.c`
    /// (`bpf_check_classic`, `bpf_skb_get_nlattr`, `bpf_skb_get_nlattr_nest`).
    fn exec_cbpf_for_test(prog: &[libc_ffi::sock_filter], pkt: &[u8]) -> u32 {
        let mut reg_a: u32 = 0;
        let mut reg_x: u32 = 0;
        let mut mem: [Option<u32>; 16] = [None; 16];
        let mut pc: usize = 0;
        let mut steps: usize = 0;

        while pc < prog.len() {
            steps += 1;
            assert!(steps <= prog.len() + 1, "cBPF cycle detected at pc={pc}");
            let insn = prog[pc];
            let next = pc + 1;
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_IMM) => {
                    reg_a = insn.k;
                    pc = next;
                }
                c if c == (BPF_LDX | BPF_W | BPF_IMM) => {
                    reg_x = insn.k;
                    pc = next;
                }
                c if c == (BPF_LD | BPF_W | BPF_MEM) => {
                    reg_a = mem[insn.k as usize].expect("cBPF read of uninitialized M[] slot");
                    pc = next;
                }
                c if c == BPF_ST => {
                    mem[insn.k as usize] = Some(reg_a);
                    pc = next;
                }
                c if c == (BPF_MISC | BPF_TAX) => {
                    reg_x = reg_a;
                    pc = next;
                }
                c if c == (BPF_LD | BPF_B | BPF_ABS) => {
                    let off = insn.k as usize;
                    if off >= pkt.len() {
                        return 0;
                    }
                    reg_a = pkt[off] as u32;
                    pc = next;
                }
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    if insn.k == SKF_AD_OFF_NLATTR {
                        let a = reg_a as usize;
                        reg_a = if pkt.len() < 4 || a > pkt.len() - 4 {
                            0
                        } else {
                            sim_nla_find(pkt, a, pkt.len(), reg_x)
                        };
                    } else if insn.k == SKF_AD_OFF_NLATTR_NEST {
                        let a = reg_a as usize;
                        reg_a = if pkt.len() < 4 || a > pkt.len() - 4 {
                            0
                        } else {
                            let nla_len = u16::from_ne_bytes([pkt[a], pkt[a + 1]]) as usize;
                            if nla_len < 4 || nla_len > pkt.len() - a {
                                0
                            } else {
                                sim_nla_find(pkt, a + 4, a + nla_len, reg_x)
                            }
                        };
                    } else {
                        let off = insn.k as usize;
                        if off + 4 > pkt.len() {
                            return 0;
                        }
                        reg_a = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    }
                    pc = next;
                }
                c if c == (BPF_LD | BPF_B | BPF_IND) => {
                    let Some(off) = (reg_x as usize).checked_add(insn.k as usize) else {
                        return 0;
                    };
                    if off >= pkt.len() {
                        return 0;
                    }
                    reg_a = pkt[off] as u32;
                    pc = next;
                }
                c if c == (BPF_LD | BPF_H | BPF_IND) => {
                    let Some(off) = (reg_x as usize).checked_add(insn.k as usize) else {
                        return 0;
                    };
                    if off + 2 > pkt.len() {
                        return 0;
                    }
                    reg_a = u16::from_be_bytes([pkt[off], pkt[off + 1]]) as u32;
                    pc = next;
                }
                c if c == (BPF_LD | BPF_W | BPF_IND) => {
                    let Some(off) = (reg_x as usize).checked_add(insn.k as usize) else {
                        return 0;
                    };
                    if off + 4 > pkt.len() {
                        return 0;
                    }
                    reg_a = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    pc = next;
                }
                c if c == (BPF_JMP | BPF_JA) => {
                    pc = next + insn.k as usize;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc = next + if reg_a == insn.k { insn.jt } else { insn.jf } as usize;
                }
                c if c == (BPF_JMP | BPF_JGT | BPF_K) => {
                    pc = next + if reg_a > insn.k { insn.jt } else { insn.jf } as usize;
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    pc = next + if reg_a >= insn.k { insn.jt } else { insn.jf } as usize;
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    pc = next + if (reg_a & insn.k) != 0 { insn.jt } else { insn.jf } as usize;
                }
                c if c == (BPF_RET | BPF_K) => {
                    return insn.k;
                }
                other => panic!("unexpected cBPF opcode 0x{other:04x} at pc={pc}"),
            }
        }
        panic!("cBPF fell off end of program without RET");
    }

    #[test]
    fn ctnetlink_cbpf_filter_simulator_matches_kernel_nlattr_semantics() {
        let prog = build_ctnetlink_udp_bpf();
        assert!(!prog.is_empty() && prog.len() <= 512, "len={}", prog.len());
        assert_eq!(prog.last().unwrap().code, BPF_RET | BPF_K);

        // Static verifier: every jump target stays strictly in-bounds and forward-only,
        // and every scratch M[] access is within 0..16.
        for (pc, insn) in prog.iter().enumerate() {
            match insn.code {
                c if c == (BPF_JMP | BPF_JA) => {
                    assert!(pc + 1 + (insn.k as usize) < prog.len(), "OOB JA at pc={pc}");
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K)
                    || c == (BPF_JMP | BPF_JGT | BPF_K)
                    || c == (BPF_JMP | BPF_JGE | BPF_K)
                    || c == (BPF_JMP | BPF_JSET | BPF_K) =>
                {
                    assert!(pc + 1 + (insn.jt as usize) < prog.len(), "OOB jt at pc={pc}");
                    assert!(pc + 1 + (insn.jf as usize) < prog.len(), "OOB jf at pc={pc}");
                }
                c if c == BPF_ST || c == (BPF_LD | BPF_W | BPF_MEM) => {
                    assert!(insn.k < 16, "M[] index out of range at pc={pc}");
                }
                _ => {}
            }
        }

        let src_v4 = FlowIp::V4([192, 168, 10, 50]);
        let dst_v4 = FlowIp::V4([101, 32, 10, 20]);
        let src_v6 = FlowIp::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        let dst_v6 = FlowIp::V6([0x24, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);

        // 1. NLMSG_OVERRUN -> ACCEPT (0xFFFF).
        let overrun = build_nlmsg(NLMSG_OVERRUN, &[]);
        assert_eq!(exec_cbpf_for_test(&prog, &overrun), 0xFFFF);

        // 2. Non-CTNETLINK subsys & unsupported message type / address family -> DROP (0).
        assert_eq!(exec_cbpf_for_test(&prog, &build_nlmsg((2u16 << 8) | 0, &[AF_INET_U8, 0, 0, 0])), 0);
        assert_eq!(
            exec_cbpf_for_test(&prog, &build_ctnetlink_msg(1, AF_INET_U8, Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)), Some(IPS_SEEN_REPLY), None, Some(1))),
            0
        );
        assert_eq!(
            exec_cbpf_for_test(&prog, &build_ctnetlink_msg(IPCTNL_MSG_CT_NEW, 7, Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)), Some(IPS_SEEN_REPLY), None, Some(1))),
            0
        );

        // 3. TCP (6), ICMP (1), ICMPv6 (58) -> DROP (0) in-kernel.
        for (fam, s, d, proto) in [
            (AF_INET_U8, src_v4, dst_v4, 6u8),
            (AF_INET_U8, src_v4, dst_v4, 1u8),
            (AF_INET6_U8, src_v6, dst_v6, 58u8),
        ] {
            let msg = build_ctnetlink_msg(
                IPCTNL_MSG_CT_NEW,
                fam,
                Some((s, d, proto, 53000, 10012)),
                Some(IPS_SEEN_REPLY),
                Some(0x5300_38d9),
                Some(10),
            );
            assert_eq!(exec_cbpf_for_test(&prog, &msg), 0, "proto={proto} must be dropped");
        }

        // 4. Background UDP ports (QUIC:443, DNS:53, STUN:3478, and every single port/range + +/-1
        //    boundary neighbor on BOTH dport and sport) must match is_background_udp_port() 100%!
        let mut check_ports: Vec<u16> = vec![443, 53, 3478, 10012, 27015];
        for &p in &BACKGROUND_UDP_SINGLE_PORTS {
            check_ports.extend([p.saturating_sub(1), p, p.saturating_add(1)]);
        }
        for &(lo, hi) in &BACKGROUND_UDP_PORT_RANGES {
            check_ports.push(lo.saturating_sub(1));
            for p in lo..=hi {
                check_ports.push(p);
            }
            check_ports.push(hi.saturating_add(1));
        }
        for port in check_ports {
            let expected = if is_background_udp_port(port) { 0 } else { 0xFFFF };
            let msg_dport = build_ctnetlink_msg(
                IPCTNL_MSG_CT_NEW,
                AF_INET_U8,
                Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, port)),
                Some(IPS_SEEN_REPLY),
                Some(0x5300_38d9),
                Some(20),
            );
            assert_eq!(
                exec_cbpf_for_test(&prog, &msg_dport),
                expected,
                "dport={port} parity mismatch with is_background_udp_port"
            );
            let msg_sport = build_ctnetlink_msg(
                IPCTNL_MSG_CT_NEW,
                AF_INET_U8,
                Some((src_v4, dst_v4, IPPROTO_UDP_U8, port, 10012)),
                Some(IPS_SEEN_REPLY),
                Some(0x5300_38d9),
                Some(21),
            );
            assert_eq!(
                exec_cbpf_for_test(&prog, &msg_sport),
                expected,
                "sport={port} parity mismatch with is_background_udp_port"
            );
        }

        // 5. Game UDP !IPS_SEEN_REPLY -> DROP; IPS_DYING -> DROP; IPS_SEEN_REPLY (v4 & v6) -> ACCEPT.
        let unreplied = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(0x08),
            Some(0x5300_38d9),
            Some(30),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &unreplied), 0);

        let dying = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(IPS_SEEN_REPLY | IPS_DYING),
            Some(0x5300_38d9),
            Some(31),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &dying), 0);

        let game_v4 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(IPS_SEEN_REPLY | 0x08),
            Some(0x5300_38d9),
            Some(32),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &game_v4), 0xFFFF);

        let game_v6 = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET6_U8,
            Some((src_v6, dst_v6, IPPROTO_UDP_U8, 60000, 27015)),
            Some(IPS_SEEN_REPLY),
            Some(0x5300_4d00),
            Some(33),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &game_v6), 0xFFFF);

        // 6. CT_DELETE without tuple (CTA_ID only) -> ACCEPT; CT_NEW without tuple -> DROP.
        let del_id_only = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET6_U8,
            None,
            None,
            None,
            Some(2002),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &del_id_only), 0xFFFF);

        let new_no_tuple = build_ctnetlink_msg(
            IPCTNL_MSG_CT_NEW,
            AF_INET_U8,
            None,
            Some(IPS_SEEN_REPLY),
            None,
            Some(2003),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &new_no_tuple), 0);

        // 7. CT_DELETE with game UDP tuple + IPS_DYING -> ACCEPT; CT_DELETE with DNS:53 or TCP -> DROP.
        let del_game_udp = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 10012)),
            Some(IPS_SEEN_REPLY | IPS_DYING),
            None,
            Some(32),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &del_game_udp), 0xFFFF);

        let del_dns_udp = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((src_v4, dst_v4, IPPROTO_UDP_U8, 53000, 53)),
            Some(IPS_SEEN_REPLY | IPS_DYING),
            None,
            Some(34),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &del_dns_udp), 0);

        let del_tcp = build_ctnetlink_msg(
            IPCTNL_MSG_CT_DELETE,
            AF_INET_U8,
            Some((src_v4, dst_v4, 6, 53000, 10012)),
            Some(IPS_SEEN_REPLY | IPS_DYING),
            None,
            Some(35),
        );
        assert_eq!(exec_cbpf_for_test(&prog, &del_tcp), 0);

        // 8. Truncated frames never panic and return DROP (0).
        for n in [0usize, 4, 16, 20] {
            assert_eq!(exec_cbpf_for_test(&prog, &game_v4[..n]), 0);
        }
    }

    #[test]
    fn lowlat_never_steers_wifi_clients_with_btm() {
        // An 802.11v BTM to an associated MLD makes it run MLD link reconfiguration:
        // the setup link is deleted, firmware keeps a stale MLD record, 12x
        // "did not acknowledge authentication response" and a mac80211 BA WARN follow.
        let src = include_str!("lowlat.rs");
        for needle in [concat!("bss_transition", "_request"), concat!("rrm_nr", "_get_own")] {
            assert!(!src.contains(needle), "lowlat must not drive {needle}");
        }
    }

    #[test]
    fn supervise_closes_stopped_path_startup_toctou_window() {
        // Regression guard (Wave-2 L3 P1 #3): cmd_supervise must perform a one-shot
        // `paths.stopped_path.exists()` check AFTER `InotifyWatcher::open(paths)` and
        // BEFORE publishing `"running": true` / entering the poll loop so a stop
        // issued during startup cannot be missed until the 300s pin sweep.
        let src = include_str!("lowlat.rs");
        let fn_start = src.find("fn cmd_supervise(").expect("cmd_supervise present");
        let fn_body = &src[fn_start..];
        let open_pos = fn_body
            .find("InotifyWatcher::open(paths)")
            .expect("inotify open");
        let post_open = &fn_body[open_pos..];
        let loop_pos = post_open
            .find("while !STOP_FLAG.load(Ordering::Relaxed)")
            .expect("supervise loop");
        let startup_guard = &post_open[..loop_pos];
        assert!(
            startup_guard.contains("if paths.stopped_path.exists()"),
            "cmd_supervise must re-check stopped_path after arming inotify"
        );
        let check_pos = startup_guard.find("if paths.stopped_path.exists()").unwrap();
        let state_pos = startup_guard
            .find("write_atomic_0644(\n            &paths.state_path")
            .expect("guarded state publish");
        assert!(
            check_pos < state_pos,
            "stopped_path TOCTOU check must precede publishing running:true state"
        );
    }

    #[test]
    fn vow_airtime_weight_validation_clamping_and_iw_args() {
        assert_eq!(VOW_AIRTIME_WEIGHT_VIP, 1024);
        assert_eq!(VOW_AIRTIME_WEIGHT_DEFAULT, 256);
        assert_eq!(clamp_vow_airtime_weight(0), 1);
        assert_eq!(clamp_vow_airtime_weight(1), 1);
        assert_eq!(clamp_vow_airtime_weight(1024), 1024);
        assert_eq!(clamp_vow_airtime_weight(65_535), 65_535);
        assert_eq!(clamp_vow_airtime_weight(99_999), 65_535);

        assert_eq!(parse_vow_airtime_weight("vip").unwrap(), 1024);
        assert_eq!(parse_vow_airtime_weight("normal").unwrap(), 256);
        assert_eq!(parse_vow_airtime_weight("0").unwrap(), 1);
        assert_eq!(parse_vow_airtime_weight("70000").unwrap(), 65_535);
        assert_eq!(parse_vow_airtime_weight("512").unwrap(), 512);
        assert!(parse_vow_airtime_weight("").is_err());
        assert!(parse_vow_airtime_weight("-10").is_err());
        assert!(parse_vow_airtime_weight("fast").is_err());

        assert_eq!(
            normalize_mac_addr("AA:BB:CC:DD:EE:01").as_deref(),
            Some("aa:bb:cc:dd:ee:01")
        );
        assert_eq!(normalize_mac_addr("00:00:00:00:00:00"), None);
        assert_eq!(normalize_mac_addr("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(normalize_mac_addr("not-a-mac"), None);

        assert_eq!(
            build_iw_vow_weight_args("zte-mld0", "aa:bb:cc:dd:ee:01", 1024),
            vec![
                "dev",
                "zte-mld0",
                "station",
                "set",
                "aa:bb:cc:dd:ee:01",
                "airtime_weight",
                "1024"
            ]
        );
        assert_eq!(
            build_iw_vow_weight_args("phy0.1-ap0", "aa:bb:cc:dd:ee:01", 0),
            vec![
                "dev",
                "phy0.1-ap0",
                "station",
                "set",
                "aa:bb:cc:dd:ee:01",
                "airtime_weight",
                "1"
            ]
        );
    }

    #[test]
    fn vow_multi_iface_fallback_and_vip_mac_auto_apply() {
        let tmp = env::temp_dir().join(format!("zte_lowlat_vow_if_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for d in ["br-lan", "eth0", "phy0.0-ap0", "phy0.1-ap0", "phy0.1-ap0.sta1", "zte-mld0"] {
            fs::create_dir_all(tmp.join(d)).unwrap();
        }
        let ifaces = discover_wifi_ap_ifaces(&tmp);
        assert_eq!(ifaces, vec!["zte-mld0", "phy0.0-ap0", "phy0.1-ap0"]);

        // Graceful fallback when STA is associated only on phy0.1-ap0 (misses zte-mld0 & phy0.0-ap0).
        let mut calls = Vec::new();
        let applied = apply_sta_vow_weight_with(&ifaces, "AA:BB:CC:DD:EE:02", 1024, |args| {
            calls.push(args.to_vec());
            args[1] == "phy0.1-ap0"
        });
        assert_eq!(applied.as_deref(), Some("phy0.1-ap0"));
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2], vec!["dev", "phy0.1-ap0", "station", "set", "aa:bb:cc:dd:ee:02", "airtime_weight", "1024"]);

        // Unassociated STA returns None gracefully without panicking.
        assert_eq!(
            apply_sta_vow_weight_with(&ifaces, "aa:bb:cc:dd:ee:99", 1024, |_| false),
            None
        );

        // Auto-VIP resolution from sqm-npu + dhcp.leases + removal reset back to 256.
        let sqm = "\
config mac_policy 'gaming_pc'
\toption enabled '1'
\toption mode 'vip'
\toption hostname 'GamingPC'

config mac_policy 'ps5'
\toption enabled '1'
\toption mode 'priority'
\toption mac '11:22:33:44:55:66'

config mac_policy 'disabled_vip'
\toption enabled '0'
\toption mode 'vip'
\toption mac 'aa:aa:aa:aa:aa:aa'
";
        let leases = "1799999999 02:11:22:33:44:55 192.168.100.50 GamingPC *\n";
        let overrides = BTreeMap::from([("11:22:33:44:55:66".to_string(), 2048u16)]);
        let desired = compute_effective_vow_weights(sqm, leases, &overrides);
        assert_eq!(desired.get("02:11:22:33:44:55"), Some(&1024));
        assert_eq!(desired.get("11:22:33:44:55:66"), Some(&2048));
        assert_eq!(desired.get("aa:aa:aa:aa:aa:aa"), None);

        let mut prev_boosted = BTreeSet::new();
        let mut applied_log = Vec::new();
        let synced = sync_vow_weights_with(&ifaces, &desired, &mut prev_boosted, |args| {
            if args[1] == "zte-mld0" {
                applied_log.push((args[4].clone(), args[6].clone()));
                true
            } else {
                false
            }
        });
        assert_eq!(synced.len(), 2);
        assert!(prev_boosted.contains("02:11:22:33:44:55"));
        assert!(prev_boosted.contains("11:22:33:44:55:66"));

        // Removing 02:11:22:33:44:55 resets it cleanly to default weight 256.
        let mut next_desired = desired.clone();
        next_desired.remove("02:11:22:33:44:55");
        applied_log.clear();
        let _ = sync_vow_weights_with(&ifaces, &next_desired, &mut prev_boosted, |args| {
            if args[1] == "zte-mld0" {
                applied_log.push((args[4].clone(), args[6].clone()));
                true
            } else {
                false
            }
        });
        assert!(applied_log.contains(&("02:11:22:33:44:55".into(), "256".into())));
        assert!(!prev_boosted.contains("02:11:22:33:44:55"));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn epcs_action_and_ubus_command_formatting() {
        assert_eq!(EpcsAction::parse("enable"), Some(EpcsAction::Enable));
        assert_eq!(EpcsAction::parse("on"), Some(EpcsAction::Enable));
        assert_eq!(EpcsAction::parse("disable"), Some(EpcsAction::Disable));
        assert_eq!(EpcsAction::parse("teardown"), Some(EpcsAction::Disable));
        assert_eq!(EpcsAction::parse("invalid"), None);

        assert_eq!(
            build_epcs_ubus_args(EpcsAction::Enable, "zte-mld0", "32:5a:17:4a:a1:6a"),
            vec![
                "call",
                "hostapd.zte-mld0",
                "epcs_request",
                r#"{"addr":"32:5a:17:4a:a1:6a"}"#
            ]
        );
        assert_eq!(
            build_epcs_ubus_args(EpcsAction::Disable, "zte-mld0", "32:5a:17:4a:a1:6a"),
            vec![
                "call",
                "hostapd.zte-mld0",
                "epcs_teardown",
                r#"{"addr":"32:5a:17:4a:a1:6a"}"#
            ]
        );

        let ifaces = vec!["zte-mld0".to_string(), "phy0.1-ap0".to_string()];
        let mut seen = Vec::new();
        let ok_if = apply_epcs_with(EpcsAction::Enable, &ifaces, "32:5A:17:4A:A1:6A", |args| {
            seen.push(args.to_vec());
            args[1] == "hostapd.zte-mld0"
        });
        assert_eq!(ok_if.as_deref(), Some("zte-mld0"));
        assert_eq!(seen.len(), 1);
    }

    #[test]
    fn gaming_be_txop_wireless_uci_tighten_and_restore_respects_booster() {
        let base = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption htmode 'EHT160'
";
        let (gaming_uci, ch1) = rewrite_gaming_be_txop_in_wireless_uci(base, true);
        assert!(ch1);
        assert_eq!(read_be_txop_burst_from_wireless_uci(&gaming_uci), "2.0");
        assert!(gaming_uci.contains("\toption tx_burst '2.0'"));
        assert!(gaming_uci.contains("\toption ferro_lowlat_tx_burst '1'"));

        // Leaving gaming mode cleanly removes lowlat-managed tx_burst & tag -> restores 6.0 default.
        let (restored, ch2) = rewrite_gaming_be_txop_in_wireless_uci(&gaming_uci, false);
        assert!(ch2);
        assert_eq!(read_be_txop_burst_from_wireless_uci(&restored), "6.0");
        assert!(!restored.contains("tx_burst"));
        assert!(!restored.contains("ferro_lowlat_tx_burst"));

        // When wifi_smart booster (`he_bss_color_enabled '1'`) is active, leaving gaming preserves `tx_burst '2.0'`!
        let booster_uci = "\
config wifi-device 'radio1'
\toption type 'mac80211'
\toption he_bss_color_enabled '1'
\toption tx_burst '2.0'
\toption ferro_lowlat_tx_burst '1'
";
        let (kept, ch3) = rewrite_gaming_be_txop_in_wireless_uci(booster_uci, false);
        assert!(ch3);
        assert_eq!(read_be_txop_burst_from_wireless_uci(&kept), "2.0");
        assert!(!kept.contains("ferro_lowlat_tx_burst"));

        // Explicit user custom `tx_queue_data2_burst '3.5'` is never clobbered.
        let custom_uci = "\
config wifi-device 'radio1'
\toption type 'mac80211'
\toption tx_queue_data2_burst '3.5'
";
        let (untouched, ch4) = rewrite_gaming_be_txop_in_wireless_uci(custom_uci, true);
        assert!(!ch4);
        assert_eq!(read_be_txop_burst_from_wireless_uci(&untouched), "3.5");
    }

    #[test]
    fn status_json_includes_vow_epcs_and_txop_backwards_compat() {
        let st = LowlatStatus {
            ok: true,
            error: String::new(),
            running: true,
            aql_mode: AqlMode::Gaming,
            aql_effective: AqlProfile::Gaming,
            active_game_flows: 2,
            cpu_isolated: true,
            irq_isolated: true,
            mlo_heals: 0,
            updated_at: 1_700_000_000,
            vow_weights: vec![("32:5a:17:4a:a1:6a".into(), 1024)],
            epcs_stas: vec!["32:5a:17:4a:a1:6a".into()],
            be_txop_burst: "2.0".into(),
            ofdma_dl_active: false,
        };
        let rendered = render_status_json(&st);
        // Backwards-compatible existing fields
        for key in [
            "\"ok\":true",
            "\"error\":\"\"",
            "\"running\":true",
            "\"aql_mode\":\"gaming\"",
            "\"aql_effective\":\"gaming\"",
            "\"active_game_flows\":2",
            "\"hysteresis_enter_sec\":2",
            "\"hysteresis_exit_sec\":20",
            "\"cpu_isolated\":true",
            "\"irq_isolated\":true",
            "\"mlo_heals\":0",
            "\"updated_at\":1700000000",
        ] {
            assert!(rendered.contains(key), "missing legacy field {key} in {rendered}");
        }
        // Strictly additive Wave-1 Air VIP / VOW / EPCS / BE TXOP & Wave-4 W2B fields
        for key in [
            "\"vow_vip_weight\":1024",
            "\"vow_default_weight\":256",
            "\"vow_weights\":{\"32:5a:17:4a:a1:6a\":1024}",
            "\"epcs_stas\":[\"32:5a:17:4a:a1:6a\"]",
            "\"be_txop_burst\":\"2.0\"",
            "\"ofdma_dl_active\":false",
        ] {
            assert!(rendered.contains(key), "missing additive field {key} in {rendered}");
        }
    }

    #[test]
    fn dense_ofdma_hysteresis_respects_opt_in_and_prevents_flapping() {
        // Strictly disabled when auto_ofdma_dl == false (even at 10 STAs).
        let mut off = DenseOfdmaState::new(false);
        assert_eq!(off.step(8), None);
        assert_eq!(off.step(8), None);
        assert!(!off.active);

        // Enabled opt-in: 1-3 STAs never activate; single spike of 4 resets on dip to 3;
        // 2 consecutive samples >= 4 activates; 3 STAs stays active (deadband); <= 2 exits.
        let mut st = DenseOfdmaState::new(true);
        assert_eq!(st.step(1), None);
        assert_eq!(st.step(3), None);
        assert!(!st.active);
        assert_eq!(st.step(4), None); // sample 1 of 2
        assert!(!st.active);
        assert_eq!(st.step(3), None); // dip resets counter
        assert_eq!(st.enter_samples, 0);
        assert_eq!(st.step(4), None); // sample 1 of 2
        assert_eq!(st.step(5), Some(true)); // sample 2 -> ENTER!
        assert!(st.active);
        assert_eq!(st.step(5), None); // deduped while steady
        assert_eq!(st.step(3), None); // deadband at 3 STAs keeps active
        assert!(st.active);
        assert_eq!(st.step(2), Some(false)); // <= 2 STAs -> EXIT!
        assert!(!st.active);
        assert_eq!(st.step(1), None);

        // Turning auto_ofdma_dl off while active forces immediate reversion to 0.
        assert_eq!(st.step(4), None);
        assert_eq!(st.step(4), Some(true));
        assert!(st.active);
        assert_eq!(st.set_auto(false), Some(false));
        assert!(!st.active);
        assert_eq!(st.set_auto(false), None);
    }

    #[test]
    fn dense_ofdma_debugfs_uci_and_station_dump_parsing() {
        let dir = PathBuf::from(format!("/tmp/lowlat_ofdma_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let p = dir.join("phy0/mt76/ofdma_dl_enable");
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "0\n").unwrap();

        assert!(!read_ofdma_dl_debugfs(&dir));
        assert_eq!(apply_ofdma_dl_debugfs(&dir, false), 0); // dedup unchanged 0
        assert_eq!(apply_ofdma_dl_debugfs(&dir, true), 1);
        assert!(read_ofdma_dl_debugfs(&dir));
        assert_eq!(apply_ofdma_dl_debugfs(&dir, true), 0); // dedup unchanged 1
        assert_eq!(apply_ofdma_dl_debugfs(&dir, false), 1);
        assert!(!read_ofdma_dl_debugfs(&dir));
        let _ = fs::remove_dir_all(&dir);

        assert!(!parse_auto_ofdma_dl_from_uci("config wan 'wan'\n\toption aql_mode 'auto'\n"));
        assert!(parse_auto_ofdma_dl_from_uci("config wan 'wan'\n\toption auto_ofdma_dl '1'\n"));
        assert!(!parse_auto_ofdma_dl_from_uci("config wan 'wan'\n\toption auto_ofdma_dl '0'\n"));

        // Single-band 5 GHz AP (`phy0-ap1`, `phy0.1-ap0`) info detection + dump parsing
        let info_5g_single = "\
Interface phy0-ap1
\ttype AP
\tchannel 36 (5180 MHz), width: 160 MHz, center1: 5250 MHz
";
        assert_eq!(parse_iw_info_5g_links(info_5g_single), Iw5gIfaceInfo::SingleBand5g);
        let info_2g_single = "\
Interface phy0-ap0
\ttype AP
\tchannel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
";
        assert_eq!(parse_iw_info_5g_links(info_2g_single), Iw5gIfaceInfo::Not5g);
        let info_mld = "\
Interface zte-mld0
\ttype AP
\tMLD with links:
\t - link ID  0 link addr 02:00:00:00:00:01
\t   channel 1 (2412 MHz), width: 20 MHz, center1: 2412 MHz
\t - link ID  1 link addr 02:00:00:00:00:02
\t   channel 44 (5220 MHz), width: 160 MHz, center1: 5250 MHz
";
        assert_eq!(
            parse_iw_info_5g_links(info_mld),
            Iw5gIfaceInfo::MldLinks5g(vec![1])
        );

        let dump_single = "\
Station 11:22:33:44:55:01 (on phy0-ap1)
\tinactive time:\t120 ms
\ttx bitrate:\t2401.9 MBit/s 160MHz EHT-MCS 11 EHT-NSS 2
\tauthorized:\tyes
Station 11:22:33:44:55:02 (on phy0-ap1)
\tinactive time:\t400 ms
\ttx bitrate:\t1201.0 MBit/s 80MHz HE-MCS 11 HE-NSS 2
\tauthorized:\tyes
Station 11:22:33:44:55:03 (on phy0-ap1)
\tinactive time:\t45000 ms
\ttx bitrate:\t1201.0 MBit/s 80MHz HE-MCS 11 HE-NSS 2
\tauthorized:\tyes
Station 11:22:33:44:55:04 (on phy0-ap1)
\tinactive time:\t80 ms
\ttx bitrate:\t866.7 MBit/s VHT-MCS 9 80MHz VHT-NSS 2
\tauthorized:\tyes
";
        assert_eq!(count_active_5g_he_eht_stas_from_dump(dump_single, None), 2);

        // Authentic `iw 6.17` multi-link dump on `zte-mld0` (Link 0 = 2.4 GHz, Link 1 = 5 GHz):
        // - STA 1: idle Link 0 (45000 ms, 2.4G HE) + active Link 1 (110 ms, 5G EHT) -> COUNTED!
        // - STA 2: active Link 0 ONLY (2.4G HE IoT client, no Link 1) -> NOT counted!
        // - STA 3: active Link 1 (5G HE) omitting per-link inactive time (falls back to sta inactive 250 ms) -> COUNTED!
        // - STA 4: inactive Link 1 (38000 ms) despite active Link 0 (50 ms) -> NOT counted!
        let dump_mld = "\
Station aa:bb:cc:dd:ee:01 (on zte-mld0)
\tinactive time:\t110 ms
\tauthorized:\tyes
\tLink 0:
\t\tinactive time:\t45000 ms
\t\ttx bitrate:\t143.4 MBit/s HE-MCS 7
\tLink 1:
\t\tinactive time:\t110 ms
\t\ttx bitrate:\t2401.9 MBit/s 160MHz EHT-MCS 11 EHT-NSS 2
Station aa:bb:cc:dd:ee:02 (on zte-mld0)
\tinactive time:\t80 ms
\tauthorized:\tyes
\tLink 0:
\t\tinactive time:\t80 ms
\t\ttx bitrate:\t286.8 MBit/s HE-MCS 11
Station aa:bb:cc:dd:ee:03 (on zte-mld0)
\tinactive time:\t250 ms
\tauthorized:\tyes
\tLink 1:
\t\ttx bitrate:\t1201.0 MBit/s 80MHz HE-MCS 11 EHT-NSS 2
Station aa:bb:cc:dd:ee:04 (on zte-mld0)
\tinactive time:\t50 ms
\tauthorized:\tyes
\tLink 0:
\t\tinactive time:\t50 ms
\t\ttx bitrate:\t143.4 MBit/s HE-MCS 7
\tLink 1:
\t\tinactive time:\t38000 ms
\t\ttx bitrate:\t2401.9 MBit/s 160MHz EHT-MCS 11 EHT-NSS 2
";
        assert_eq!(count_active_5g_he_eht_stas_from_dump(dump_mld, Some(&[1])), 2);
    }

    #[test]
    fn csa_validation_and_ubus_args_enforce_cn_regdomain_and_ifname_safety() {
        let (cf1, sec, dfs) = validate_csa_cn_5g_params(5745, 80).expect("ch 149 80MHz");
        assert_eq!((cf1, sec, dfs), (5775, 1, false));
        let (cf1_160, sec_160, dfs_160) = validate_csa_cn_5g_params(5180, 160).expect("ch 36 160MHz");
        assert_eq!((cf1_160, sec_160, dfs_160), (5250, 1, true));
        let (cf1_40, sec_40, dfs_40) = validate_csa_cn_5g_params(5200, 40).expect("ch 40 40MHz");
        assert_eq!((cf1_40, sec_40, dfs_40), (5190, -1, false));

        // Reject UNII-2C (5500), 2.4G (2412), 160 MHz on ch 149 (5745), 80 MHz on ch 165 (5825), bad bw.
        assert!(validate_csa_cn_5g_params(5500, 80).is_err());
        assert!(validate_csa_cn_5g_params(2412, 20).is_err());
        assert!(validate_csa_cn_5g_params(5745, 160).is_err());
        assert!(validate_csa_cn_5g_params(5825, 80).is_err());
        assert!(validate_csa_cn_5g_params(5180, 320).is_err());

        // Hostapd CSA target validation: bare netdev (<=15) OR <netdev>.link<0..15> (<=23)
        assert!(is_valid_hostapd_csa_target("phy0.1-ap0"));
        assert!(is_valid_hostapd_csa_target("zte-mld0"));
        assert!(is_valid_hostapd_csa_target("zte-mld0.link1"));
        assert!(is_valid_hostapd_csa_target("zte-mld0.link15"));
        assert!(!is_valid_hostapd_csa_target("zte-mld0.link16"));
        assert!(!is_valid_hostapd_csa_target("zte-mld0.link01"));
        assert!(!is_valid_hostapd_csa_target("abcdefghijklmnop.link1")); // base > 15

        // Bare MLD target resolves via ubus list + get_status to 5 GHz link1 (never link0 2.4G!)
        let resolved_mld = resolve_csa_ubus_object_with("zte-mld0", |args| {
            match args.first().map(String::as_str) {
                Some("list") => Some("hostapd.zte-mld0.link0\nhostapd.zte-mld0.link1\n".into()),
                Some("call") if args.get(1).map(String::as_str) == Some("hostapd.zte-mld0.link0") => {
                    Some(r#"{"freq":2437,"channel":6}"#.into())
                }
                Some("call") if args.get(1).map(String::as_str) == Some("hostapd.zte-mld0.link1") => {
                    Some(r#"{"freq":5180,"channel":36}"#.into())
                }
                _ => None,
            }
        })
        .expect("resolve MLD 5G link");
        assert_eq!(resolved_mld, "hostapd.zte-mld0.link1");

        // Bare MLD fallback when ubus list is unavailable still picks .link1 (never link0!)
        let resolved_mld_fb = resolve_csa_ubus_object_with("zte-mld0", |_| None).expect("fallback");
        assert_eq!(resolved_mld_fb, "hostapd.zte-mld0.link1");

        // Explicit .link1 bypasses list probing
        let resolved_explicit = resolve_csa_ubus_object_with("zte-mld0.link1", |_| {
            panic!("explicit link target should not probe ubus list");
        })
        .expect("explicit link");
        assert_eq!(resolved_explicit, "hostapd.zte-mld0.link1");

        let args = build_csa_ubus_args("phy0.1-ap0", 5745, 80, 5775, 1).expect("valid args");
        assert_eq!(
            args,
            vec![
                "call",
                "hostapd.phy0.1-ap0",
                "switch_chan",
                r#"{"freq":5745,"bandwidth":80,"center_freq1":5775,"sec_channel_offset":1,"bcn_count":5,"block_tx":false}"#,
            ]
        );
        // Reject shell injection / malformed interface names
        for bad in [
            "",
            "-rf",
            "phy0;id",
            "phy0$(id)",
            "phy0/ap0",
            "phy0 ap0",
            "abcdefghijklmnop",
            "zte-mld0.link1;id",
        ] {
            assert!(
                build_csa_ubus_args(bad, 5745, 80, 5775, 1).is_err(),
                "must reject bad iface '{bad}'"
            );
        }
    }

    #[test]
    fn irq_plan_isolates_fttr_spi_i2c_usb_to_cpu0_and_enforces_single_bit_gicv3_masks() {
        let interrupts = "\
 24: 400 0 GICv3 206 Level zx279133-ipsec-pd0\n\
 30: 12 0 GICv3 55 Level 14f05000.spi\n\
 31: 25 0 GICv3 56 Level zx279201-irq\n\
 32: 18 0 GICv3 57 Level 14f03000.i2c\n\
 33: 19 0 GICv3 58 Level 14f04000.i2c\n\
 34: 80 0 GICv3 59 Level xhci-hcd:usb1\n\
 35: 40 0 GICv3 60 Level 15008000.usb\n\
 37: 100 0 GICv3 69 Level zx279133-pon\n\
 38: 0 500 GICv3 70 Level mt7996e\n\
 41: 50 50 GICv3 73 Level zx279133-idm-local\n\
 44: 10 0 GICv3 76 Level zx-woe-tx\n\
 45: 0 900 GICv3 77 Level zx-woe-rx\n\
 46: 0 300 GICv3 78 Level zx-woe0\n\
 47: 0 300 GICv3 79 Level zx-woe1\n";

        let plan2 = plan_irq_affinities(interrupts, 2);
        assert_eq!(
            plan2,
            vec![
                (24, 1),
                (30, 1),
                (31, 1),
                (32, 1),
                (33, 1),
                (34, 1),
                (35, 1),
                (37, 1),
                (38, 2),
                (41, 1),
                (44, 1),
                (45, 2),
                (46, 2),
                (47, 2),
            ]
        );
        // ARM64 GICv3 single-bit mask invariant: every mask on 2-core MUST be 0x1 or 0x2 (NEVER 0x3!)
        for (irq, mask) in &plan2 {
            assert_eq!(
                mask.count_ones(),
                1,
                "IRQ {irq} mask 0x{mask:x} violates GICv3 single-bit invariant"
            );
            assert!(
                *mask == 1 || *mask == 2,
                "2-core IRQ {irq} mask 0x{mask:x} out of dual-core range"
            );
        }

        let plan4 = plan_irq_affinities(interrupts, 4);
        for (irq, mask) in &plan4 {
            assert_eq!(
                mask.count_ones(),
                1,
                "4-core IRQ {irq} mask 0x{mask:x} violates GICv3 single-bit invariant"
            );
        }
        assert!(plan_irq_affinities(interrupts, 1).is_empty());
    }

    #[test]
    fn plan_and_apply_rps_xps_deterministic_dual_core_isolation() {
        // Single-core returns None for all devices.
        assert_eq!(plan_rps_xps("eth0", 1), None);
        assert_eq!(plan_rps_xps("phy0-ap0", 1), None);

        // CPU0 plane: wired, optical, FTTR companion, IPsec tunnels -> RPS=0, XPS=1.
        for dev in [
            "eth0",
            "lan1",
            "lan2",
            "lan3",
            "lan4",
            "lan5",
            "pon",
            "fttr0",
            "mini-olt",
            "xfrm0",
            "zx_sec_udp",
        ] {
            assert_eq!(plan_rps_xps(dev, 2), Some(("0", "1")), "dev={dev}");
        }

        // CPU1 plane: MT7993 Wi-Fi 7 VAPs/STAs/MLD -> RPS=0, XPS=2.
        for dev in [
            "phy0-ap0",
            "phy0.1-ap0",
            "phy1-sta0",
            "wlan0",
            "wlan1",
            "zte-mld0",
        ] {
            assert_eq!(plan_rps_xps(dev, 2), Some(("0", "2")), "dev={dev}");
        }

        // Non-offloaded / virtual / bridge devices stay untouched.
        for dev in ["lo", "br-lan", "pppoe-wan", "tailscale0", "eth0.10"] {
            assert_eq!(plan_rps_xps(dev, 2), None, "dev={dev}");
        }

        // Apply against fake /sys/class/net tree and verify idempotency + reset.
        let tmp = env::temp_dir().join(format!("zte_lowlat_rps_xps_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for (dev, init_rps, init_xps) in [
            ("eth0", "3\n", "0\n"),
            ("lan1", "3\n", "0\n"),
            ("pon", "2\n", "0\n"),
            ("fttr0", "3\n", "0\n"),
            ("xfrm0", "0\n", "0\n"),
            ("phy0.1-ap0", "3\n", "1\n"),
            ("zte-mld0", "3\n", "0\n"),
            ("br-lan", "3\n", "3\n"),
        ] {
            let rx0 = tmp.join(dev).join("queues/rx-0");
            let tx0 = tmp.join(dev).join("queues/tx-0");
            fs::create_dir_all(&rx0).unwrap();
            fs::create_dir_all(&tx0).unwrap();
            fs::write(rx0.join("rps_cpus"), init_rps).unwrap();
            fs::write(tx0.join("xps_cpus"), init_xps).unwrap();
        }

        let wrote1 = apply_rps_xps(&tmp, 2);
        assert!(wrote1 >= 13, "expected >=13 sysfs updates, got {wrote1}");
        assert_eq!(fs::read_to_string(tmp.join("eth0/queues/rx-0/rps_cpus")).unwrap().trim(), "0");
        assert_eq!(fs::read_to_string(tmp.join("eth0/queues/tx-0/xps_cpus")).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(tmp.join("fttr0/queues/tx-0/xps_cpus")).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(tmp.join("xfrm0/queues/tx-0/xps_cpus")).unwrap().trim(), "1");
        assert_eq!(fs::read_to_string(tmp.join("phy0.1-ap0/queues/rx-0/rps_cpus")).unwrap().trim(), "0");
        assert_eq!(fs::read_to_string(tmp.join("phy0.1-ap0/queues/tx-0/xps_cpus")).unwrap().trim(), "2");
        assert_eq!(fs::read_to_string(tmp.join("zte-mld0/queues/rx-0/rps_cpus")).unwrap().trim(), "0");
        assert_eq!(fs::read_to_string(tmp.join("zte-mld0/queues/tx-0/xps_cpus")).unwrap().trim(), "2");
        // Untouched bridge device keeps original masks.
        assert_eq!(fs::read_to_string(tmp.join("br-lan/queues/rx-0/rps_cpus")).unwrap().trim(), "3");
        assert_eq!(fs::read_to_string(tmp.join("br-lan/queues/tx-0/xps_cpus")).unwrap().trim(), "3");

        // Second pass is strictly idempotent (zero redundant kernel RCU sync writes).
        assert_eq!(apply_rps_xps(&tmp, 2), 0);

        // Reset restores planned devices' xps_cpus back to "0".
        reset_rps_xps(&tmp, 2);
        assert_eq!(fs::read_to_string(tmp.join("eth0/queues/tx-0/xps_cpus")).unwrap().trim(), "0");
        assert_eq!(fs::read_to_string(tmp.join("phy0.1-ap0/queues/tx-0/xps_cpus")).unwrap().trim(), "0");

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn control_plane_comms_and_gaming_cpu0_pinning_keep_cpu1_jitter_free() {
        use std::cell::RefCell;
        use ferro_sys::libc_ffi::cpu_set_t;

        let comms: Vec<&str> = CONTROL_PLANE_COMMS.split(',').collect();
        for required in [
            "zte-fttrd",
            "ferro-fttr",
            "zmeshd",
            "zmesh-agent",
            "usteerd",
            "ferro-ipsec",
            "ferro-npu-proxy",
            "ferro-gate",
            "ferro-apid",
        ] {
            assert!(comms.contains(&required), "CONTROL_PLANE_COMMS missing {required}");
        }
        assert!(!comms.contains(&"dnsmasq"), "dnsmasq must stay excluded from CONTROL_PLANE_COMMS");

        struct PinSpy {
            ncpu: i32,
            aff: RefCell<Vec<(pid_t, cpu_set_t)>>,
            prio: RefCell<Vec<(pid_t, i32)>>,
        }
        impl ProcessControl for PinSpy {
            fn num_cpus_online(&self) -> i32 {
                self.ncpu
            }
            fn self_pid(&self) -> pid_t {
                99999
            }
            fn set_affinity(&self, tid: pid_t, mask: &cpu_set_t) -> Result<(), i32> {
                self.aff.borrow_mut().push((tid, *mask));
                Ok(())
            }
            fn set_priority(&self, tid: pid_t, nice: i32) -> Result<(), i32> {
                self.prio.borrow_mut().push((tid, nice));
                Ok(())
            }
        }

        let tmp = env::temp_dir().join(format!("zte_lowlat_gaming_pin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        for (pid, comm, cmd) in [
            (501, "zte-pond", b"/usr/sbin/zte-pond\0".as_slice()),
            (502, "zte-fttrd", b"/usr/sbin/zte-fttrd\0".as_slice()),
            (503, "sqm-npu-autorat", b"/usr/sbin/sqm-npu-autorate\0".as_slice()),
            (504, "ferro-apid", b"/usr/sbin/ferro-apid\0".as_slice()),
            (505, "dnsmasq", b"/usr/sbin/dnsmasq\0".as_slice()),
        ] {
            let pdir = tmp.join(pid.to_string());
            fs::create_dir_all(pdir.join("task").join(pid.to_string())).unwrap();
            fs::write(pdir.join("comm"), format!("{comm}\n")).unwrap();
            fs::write(pdir.join("cmdline"), cmd).unwrap();
        }

        let spy2 = PinSpy {
            ncpu: 2,
            aff: RefCell::new(Vec::new()),
            prio: RefCell::new(Vec::new()),
        };
        assert!(apply_gaming_bg_cpupin(&tmp, AqlProfile::Gaming, &spy2));
        for pid in [501, 502, 503, 504] {
            let mask = spy2
                .aff
                .borrow()
                .iter()
                .find(|&&(t, _)| t == pid)
                .map(|&(_, m)| m)
                .expect("expected bg daemon pinned");
            assert!(mask.is_set(0) && !mask.is_set(1), "pid {pid} must be pinned strictly to CPU0");
            assert!(spy2.prio.borrow().contains(&(pid, 0)));
        }
        assert!(
            !spy2.aff.borrow().iter().any(|&(t, _)| t == 505),
            "dnsmasq must not be pinned to CPU0 in Gaming"
        );

        // Exiting Gaming restores background daemons to all CPUs (0+1).
        spy2.aff.borrow_mut().clear();
        assert!(apply_gaming_bg_cpupin(&tmp, AqlProfile::Throughput, &spy2));
        for pid in [501, 502, 503, 504] {
            let mask = spy2
                .aff
                .borrow()
                .iter()
                .find(|&&(t, _)| t == pid)
                .map(|&(_, m)| m)
                .unwrap();
            assert!(mask.is_set(0) && mask.is_set(1), "pid {pid} must be restored to CPU0+1");
        }

        // 4-core hardware skips 2-core Gaming CPU0 pinning.
        let spy4 = PinSpy {
            ncpu: 4,
            aff: RefCell::new(Vec::new()),
            prio: RefCell::new(Vec::new()),
        };
        assert!(!apply_gaming_bg_cpupin(&tmp, AqlProfile::Gaming, &spy4));
        assert!(spy4.aff.borrow().is_empty());

        let _ = fs::remove_dir_all(&tmp);
    }
}
