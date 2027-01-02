// SPDX-License-Identifier: GPL-2.0-only
//! Event-driven `ferro-ipsec watch` supervisor (`NETLINK_ROUTE` + `SIGUSR1` self-pipe)
//! and non-blocking `ferro-ipsec event` hotplug trigger.
//!
//! Guarantees:
//! - Runs ONLY when `/etc/ipsec-gw/enabled` exists; exits `0` immediately when disabled.
//! - 750ms trailing-edge debounce coalesces WAN/PPPoE/DHCPv6/DAD flap storms without dropping trailing IPv6.
//! - Never prematurely kills an in-flight `CONNECTING` SA unless WAN IP changed or >15s timeout elapsed.
//! - Bounded exponential backoff (`2 -> 4 -> 8 -> 16 -> 32 -> 60s`), reset on WAN/IP change or `SIGUSR1`.
//! - Edge-triggered logging only on state transitions (zero log spam during backoff).

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv6Addr};
use std::os::raw::{c_int, c_void};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, Ordering};

use ferro_common::atomic_io;
use ferro_sys::libc_ffi::{
    close, fcntl, kill, poll, pollfd, read, signal, write, EINTR, F_GETFL, F_SETFL, O_NONBLOCK,
    POLLIN, SIGINT, SIGTERM, SIGUSR1,
};

use crate::config::load_config;
use crate::dataplane::{
    apply_fw_zone, apply_nft_rules, discover_all_live_global_v6, discover_wan_devs,
    discover_wan_global_v6, ensure_xfrm_flowtable_member, setup_routes, setup_routes_with_policy,
    setup_xfrm_dev_tracked, tunnel_peer_v4, withdraw_bypass_policy_rules,
};
use crate::dns::{apply_dhcp_dns_state, apply_failopen_dns_state};
use crate::lock::{acquire_ipsec_and_proxy_locks, acquire_ipsec_lock};
use crate::status::{
    clear_tunnel_alert, load_tunnel_alert, parse_swanctl_sas_detail, save_tunnel_alert,
    unix_now_sec, TunnelAlertState,
};
use crate::swanctl::{
    active_swanctl_confs, align_all_swanctl_confs, discover_profile_endpoints,
    sync_runtime_strongswan_conf, SwanctlConn,
};
use crate::sys::{
    is_live_root, resolve_root, Clock, CmdRunner, NoopNpuCtl, NpuCtl, OfflineSysrootRunner,
    RealCmdRunner, RealNpuCtl, SystemClock,
};

pub const WATCH_PID_FILE: &str = "/var/run/ferro-ipsec.pid";
pub const DEBOUNCE_MS: u64 = 750;
pub const HANDSHAKE_TIMEOUT_MS: u64 = 15_000;
pub const HEALTH_CHECK_INTERVAL_MS: u64 = 10_000;
pub const BLACKHOLE_CONFIRM_INTERVAL_MS: u64 = 5_000;
pub const BLACKHOLE_ZERO_RX_TX_MIN: u64 = 15;
pub const BLACKHOLE_STALLED_RX_TX_MIN: u64 = 30;
pub const WAITING_WAN_FALLBACK_MS: u64 = 30_000;
pub const BACKOFF_SCHEDULE_MS: [u64; 6] = [2_000, 4_000, 8_000, 16_000, 32_000, 60_000];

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

/// Supervisor state machine states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchState {
    Disabled,
    WaitingWan,
    Handshaking,
    Established,
    Backoff,
    DegradedBypass,
}

impl WatchState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "Disabled",
            Self::WaitingWan => "WaitingWan",
            Self::Handshaking => "Handshaking",
            Self::Established => "Established",
            Self::Backoff => "Backoff",
            Self::DegradedBypass => "DegradedBypass",
        }
    }
}

/// Live strongSwan SA probe state parsed from `swanctl --list-sas`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SaProbe {
    Established {
        local_v6: Option<Ipv6Addr>,
    },
    Connecting {
        local_v6: Option<Ipv6Addr>,
        age_secs: u64,
    },
    Down,
}

/// Snapshot collected during a single supervisor reconcile pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconcileProbe {
    pub enabled: bool,
    pub ipv6_only: bool,
    pub wan_ready: bool,
    pub wan_v6: Option<Ipv6Addr>,
    pub wan_v4_dev: Option<String>,
    pub sa: SaProbe,
    pub dataplane_ok: bool,
    pub encap_mode: &'static str,
    pub in_packets: u64,
    pub out_packets: u64,
}

/// Side-effect interface for `WatchMachine` (implemented by live router ops & host unit test mocks).
pub trait WatchOps {
    fn probe(&mut self) -> ReconcileProbe;
    fn ensure_dataplane(&mut self) -> Result<(), String>;
    fn initiate_tunnel(&mut self, terminate_first: bool) -> Result<SaProbe, String>;
    fn reconcile_affected_conns(&mut self, _now_ms: u64) {}
    fn enter_degraded_bypass(&mut self, alert: &TunnelAlertState) -> Result<(), String>;
    fn exit_degraded_bypass(&mut self, recovered: &TunnelAlertState) -> Result<(), String>;
    fn probe_tunnel_bidirectional(&mut self) -> bool;
    fn wall_now_sec(&self) -> u64 {
        unix_now_sec()
    }
    fn log_transition(&mut self, from: WatchState, to: WatchState, reason: &str);
}

/// Pure, deterministic event-driven IPsec watchdog state machine with seamless fail-open
/// (`DegradedBypass`) and automatic recovery on verified bidirectional tunnel restoration.
pub struct WatchMachine {
    state: WatchState,
    debounce_until_ms: Option<u64>,
    retry_at_ms: Option<u64>,
    handshake_started_ms: Option<u64>,
    health_check_at_ms: Option<u64>,
    outage_since_ms: Option<u64>,
    backoff_step: usize,
    fast_reneg_done: bool,
    pending_blackhole: bool,
    bypass_active: bool,
    bypass_since_ts: u64,
    bypass_last_in: Option<u64>,
    last_sa_in: Option<u64>,
    last_sa_out: Option<u64>,
    tx_without_rx: u64,
    zero_rx_strikes: u8,
    last_wan_v6: Option<Ipv6Addr>,
    last_wan_v4_dev: Option<String>,
    last_probed_wan: (Option<Ipv6Addr>, Option<String>),
    reconcile_count: u64,
}

impl Default for WatchMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl WatchMachine {
    pub fn new() -> Self {
        Self::with_initial_bypass(false, 0)
    }

    pub fn with_initial_bypass(bypass_active: bool, bypass_since_ts: u64) -> Self {
        Self {
            state: if bypass_active {
                WatchState::DegradedBypass
            } else {
                WatchState::WaitingWan
            },
            debounce_until_ms: None,
            retry_at_ms: None,
            handshake_started_ms: None,
            health_check_at_ms: None,
            outage_since_ms: None,
            backoff_step: 0,
            fast_reneg_done: false,
            pending_blackhole: false,
            bypass_active,
            bypass_since_ts,
            bypass_last_in: None,
            last_sa_in: None,
            last_sa_out: None,
            tx_without_rx: 0,
            zero_rx_strikes: 0,
            last_wan_v6: None,
            last_wan_v4_dev: None,
            last_probed_wan: (None, None),
            reconcile_count: 0,
        }
    }

    pub fn state(&self) -> WatchState {
        self.state
    }

    pub fn is_bypass_active(&self) -> bool {
        self.bypass_active
    }

    pub fn reconcile_count(&self) -> u64 {
        self.reconcile_count
    }

    pub fn backoff_step(&self) -> usize {
        self.backoff_step
    }

    pub fn is_disabled(&self) -> bool {
        self.state == WatchState::Disabled
    }

    /// Schedule an immediate initial reconcile at `now_ms`.
    pub fn schedule_immediate(&mut self, now_ms: u64) {
        self.debounce_until_ms = Some(now_ms);
    }

    /// Record a network/hotplug/SIGUSR1 event at `now_ms`.
    /// Resets exponential backoff and extends the 750ms trailing-edge debounce window.
    pub fn on_net_event(&mut self, now_ms: u64) {
        if self.state == WatchState::Disabled {
            return;
        }
        self.backoff_step = 0;
        self.retry_at_ms = None;
        self.debounce_until_ms = Some(now_ms.saturating_add(DEBOUNCE_MS));
    }

    /// Next monotonic millisecond deadline when `step()` must be woken (`None` = wait indefinitely).
    pub fn next_deadline_ms(&self) -> Option<u64> {
        if self.state == WatchState::Disabled {
            return None;
        }
        let hs_deadline = self
            .handshake_started_ms
            .map(|start| start.saturating_add(HANDSHAKE_TIMEOUT_MS));
        let mut best: Option<u64> = None;
        for cand in [
            self.debounce_until_ms,
            self.retry_at_ms,
            hs_deadline,
            self.health_check_at_ms,
        ]
        .into_iter()
        .flatten()
        {
            best = Some(match best {
                Some(cur) => cur.min(cand),
                None => cand,
            });
        }
        best
    }

    /// Advance the state machine at monotonic timestamp `now_ms`.
    /// Returns `true` if a reconcile pass ran on this tick.
    pub fn step(&mut self, now_ms: u64, ops: &mut dyn WatchOps) -> bool {
        if self.state == WatchState::Disabled {
            return false;
        }

        let debounce_due = self.debounce_until_ms.is_some_and(|d| now_ms >= d);
        let retry_due = self.retry_at_ms.is_some_and(|r| now_ms >= r);
        let hs_timeout_due = self
            .handshake_started_ms
            .is_some_and(|s| now_ms.saturating_sub(s) >= HANDSHAKE_TIMEOUT_MS);
        let health_due = self.health_check_at_ms.is_some_and(|h| now_ms >= h);

        if !debounce_due && !retry_due && !hs_timeout_due && !health_due {
            return false;
        }

        if debounce_due {
            self.debounce_until_ms = None;
        }
        if retry_due {
            self.retry_at_ms = None;
        }
        if health_due {
            self.health_check_at_ms = None;
        }

        self.reconcile(now_ms, ops);
        true
    }

    fn reset_blackhole_trackers(&mut self) {
        self.last_sa_in = None;
        self.last_sa_out = None;
        self.tx_without_rx = 0;
        self.zero_rx_strikes = 0;
        self.pending_blackhole = false;
    }

    /// Track CHILD_SA RX/TX progression while `Established`.
    /// Returns `true` ONLY on sustained TX growth with zero RX growth (never on idle tunnels!).
    fn update_blackhole_detector(&mut self, in_pkts: u64, out_pkts: u64) -> bool {
        match (self.last_sa_in, self.last_sa_out) {
            (Some(prev_in), Some(prev_out)) if out_pkts >= prev_out && in_pkts >= prev_in => {
                if in_pkts > prev_in {
                    self.last_sa_in = Some(in_pkts);
                    self.last_sa_out = Some(out_pkts);
                    self.tx_without_rx = 0;
                    self.zero_rx_strikes = 0;
                    self.fast_reneg_done = false;
                    self.pending_blackhole = false;
                    false
                } else {
                    let delta_out = out_pkts.saturating_sub(prev_out);
                    self.last_sa_out = Some(out_pkts);
                    if delta_out == 0 {
                        // Idle tunnel with 0 TX growth must NEVER false-trigger.
                        false
                    } else {
                        self.tx_without_rx = self.tx_without_rx.saturating_add(delta_out);
                        self.zero_rx_strikes = self.zero_rx_strikes.saturating_add(1);
                        let zero_rx = in_pkts == 0
                            && self.zero_rx_strikes >= 2
                            && self.tx_without_rx >= BLACKHOLE_ZERO_RX_TX_MIN;
                        let stalled_rx = self.zero_rx_strikes >= 2
                            && self.tx_without_rx >= BLACKHOLE_STALLED_RX_TX_MIN;
                        zero_rx || stalled_rx
                    }
                }
            }
            _ => {
                self.last_sa_in = Some(in_pkts);
                self.last_sa_out = Some(out_pkts);
                if in_pkts == 0 && out_pkts >= BLACKHOLE_ZERO_RX_TX_MIN {
                    self.tx_without_rx = out_pkts;
                    self.zero_rx_strikes = 1;
                } else {
                    self.tx_without_rx = 0;
                    self.zero_rx_strikes = 0;
                }
                false
            }
        }
    }

    fn transition(&mut self, to: WatchState, reason: &str, ops: &mut dyn WatchOps) {
        if self.state != to {
            let from = self.state;
            self.state = to;
            ops.log_transition(from, to, reason);
        }
    }

    fn schedule_retry(&mut self, now_ms: u64, to: WatchState, reason: &str, ops: &mut dyn WatchOps) {
        let idx = self.backoff_step.min(BACKOFF_SCHEDULE_MS.len() - 1);
        let delay = BACKOFF_SCHEDULE_MS[idx];
        self.backoff_step = (self.backoff_step + 1).min(BACKOFF_SCHEDULE_MS.len() - 1);
        self.handshake_started_ms = None;
        self.health_check_at_ms = None;
        self.retry_at_ms = Some(now_ms.saturating_add(delay));
        self.transition(to, reason, ops);
    }

    fn enter_backoff(&mut self, now_ms: u64, reason: &str, ops: &mut dyn WatchOps) {
        self.schedule_retry(now_ms, WatchState::Backoff, reason, ops);
    }

    fn enter_degraded_bypass(
        &mut self,
        now_ms: u64,
        alert: TunnelAlertState,
        ops: &mut dyn WatchOps,
    ) {
        if !self.bypass_active {
            if let Err(e) = ops.enter_degraded_bypass(&alert) {
                if alert.is_blackhole() {
                    self.pending_blackhole = true;
                }
                self.enter_backoff(now_ms, &format!("enter bypass failed: {e}"), ops);
                return;
            }
            self.bypass_active = true;
            self.pending_blackhole = false;
            self.bypass_since_ts = alert.since_ts;
            self.bypass_last_in = Some(alert.in_packets);
        }
        self.schedule_retry(now_ms, WatchState::DegradedBypass, &alert.reason, ops);
    }

    fn handle_initiate_failure(
        &mut self,
        now_ms: u64,
        probe: &ReconcileProbe,
        can_bypass: bool,
        detail: &str,
        ops: &mut dyn WatchOps,
    ) {
        if self.bypass_active {
            self.schedule_retry(
                now_ms,
                WatchState::DegradedBypass,
                &format!("IKE retry failed in bypass: {detail}"),
                ops,
            );
        } else if can_bypass {
            let alert = TunnelAlertState::degraded_down(
                ops.wall_now_sec(),
                detail,
                probe.encap_mode,
                probe.in_packets,
                probe.out_packets,
            );
            self.enter_degraded_bypass(now_ms, alert, ops);
        } else {
            self.fast_reneg_done = true;
            self.enter_backoff(now_ms, &format!("IKE initiation failed: {detail}"), ops);
        }
    }

    fn restore_from_bypass(
        &mut self,
        now_ms: u64,
        probe: &ReconcileProbe,
        ops: &mut dyn WatchOps,
    ) {
        let recovered = TunnelAlertState::recovered(
            self.bypass_since_ts,
            ops.wall_now_sec(),
            probe.encap_mode,
            probe.in_packets,
            probe.out_packets,
        );
        if let Err(e) = ops.exit_degraded_bypass(&recovered) {
            self.schedule_retry(
                now_ms,
                WatchState::DegradedBypass,
                &format!("bypass restore failed: {e}"),
                ops,
            );
            return;
        }
        self.bypass_active = false;
        self.bypass_last_in = None;
        self.fast_reneg_done = false;
        self.outage_since_ms = None;
        self.backoff_step = 0;
        self.handshake_started_ms = None;
        self.retry_at_ms = None;
        self.last_wan_v6 = probe.wan_v6;
        self.last_wan_v4_dev = probe.wan_v4_dev.clone();
        self.last_sa_in = Some(probe.in_packets);
        self.last_sa_out = Some(probe.out_packets);
        self.tx_without_rx = 0;
        self.zero_rx_strikes = 0;
        self.health_check_at_ms = Some(now_ms.saturating_add(HEALTH_CHECK_INTERVAL_MS));
        self.transition(
            WatchState::Established,
            "IPsec tunnel verified bidirectional; restored from fail-open bypass",
            ops,
        );
    }

    fn reconcile(&mut self, now_ms: u64, ops: &mut dyn WatchOps) {
        self.reconcile_count += 1;
        let probe = ops.probe();

        if !probe.enabled {
            self.debounce_until_ms = None;
            self.retry_at_ms = None;
            self.handshake_started_ms = None;
            self.health_check_at_ms = None;
            self.outage_since_ms = None;
            self.fast_reneg_done = false;
            self.bypass_active = false;
            self.reset_blackhole_trackers();
            self.transition(WatchState::Disabled, "enabled flag removed", ops);
            return;
        }

        let probed_wan = (probe.wan_v6, probe.wan_v4_dev.clone());
        if probed_wan != self.last_probed_wan {
            self.backoff_step = 0;
            self.last_probed_wan = probed_wan;
        }

        let wan_v6_rotated = self.last_wan_v6.is_some() && probe.wan_v6 != self.last_wan_v6;
        let wan_dev_changed = probe.wan_v4_dev != self.last_wan_v4_dev;

        // Wait cleanly if WAN isn't ready yet (e.g. IPv6-only remote without global WAN IPv6).
        if !probe.wan_ready || (probe.ipv6_only && probe.wan_v6.is_none()) {
            self.last_wan_v6 = probe.wan_v6;
            self.last_wan_v4_dev = probe.wan_v4_dev;
            self.handshake_started_ms = None;
            self.health_check_at_ms = None;
            self.outage_since_ms = None;
            self.fast_reneg_done = false;
            self.reset_blackhole_trackers();
            self.retry_at_ms = Some(now_ms.saturating_add(WAITING_WAN_FALLBACK_MS));
            self.transition(WatchState::WaitingWan, "waiting for WAN connectivity", ops);
            return;
        }

        // Check existing ESTABLISHED SA (requires INSTALLED child SA via `parse_sa_probe`).
        if let SaProbe::Established { local_v6 } = probe.sa {
            let v6_ok = !probe.ipv6_only || local_v6 == probe.wan_v6;
            let local_v6_consistent =
                local_v6.is_none() || probe.wan_v6.is_none() || local_v6 == probe.wan_v6;
            if v6_ok && local_v6_consistent && !wan_v6_rotated {
                // In DegradedBypass: keep xfrm0/table42/nft healthy across WAN flaps, and
                // auto-restore only after verified bidirectional traffic/probe.
                if self.bypass_active {
                    if !probe.dataplane_ok || wan_dev_changed {
                        if let Err(e) = ops.ensure_dataplane() {
                            self.schedule_retry(
                                now_ms,
                                WatchState::DegradedBypass,
                                &format!("dataplane reconcile failed in bypass: {e}"),
                                ops,
                            );
                            return;
                        }
                    }
                    let rx_grew = self
                        .bypass_last_in
                        .is_some_and(|prev| probe.in_packets > prev)
                        || (self.bypass_last_in.is_none() && probe.in_packets > 0);
                    if rx_grew || ops.probe_tunnel_bidirectional() {
                        self.restore_from_bypass(now_ms, &probe, ops);
                        return;
                    }
                    self.bypass_last_in = Some(probe.in_packets);
                    self.last_wan_v6 = probe.wan_v6;
                    self.last_wan_v4_dev = probe.wan_v4_dev;
                    self.schedule_retry(
                        now_ms,
                        WatchState::DegradedBypass,
                        "tunnel still blackholed in fail-open bypass",
                        ops,
                    );
                    return;
                }

                if !probe.dataplane_ok || wan_dev_changed {
                    if let Err(e) = ops.ensure_dataplane() {
                        self.enter_backoff(
                            now_ms,
                            &format!("dataplane reconcile failed: {e}"),
                            ops,
                        );
                        return;
                    }
                }

                if self.update_blackhole_detector(probe.in_packets, probe.out_packets)
                    || self.pending_blackhole
                {
                    self.last_wan_v6 = probe.wan_v6;
                    self.last_wan_v4_dev = probe.wan_v4_dev;
                    if !self.fast_reneg_done {
                        // Allow 1 fast SA re-negotiation before failing open.
                        self.fast_reneg_done = true;
                        self.reset_blackhole_trackers();
                        self.health_check_at_ms = None;
                        match ops.initiate_tunnel(true) {
                            Ok(SaProbe::Established { .. }) => {
                                self.backoff_step = 0;
                                self.handshake_started_ms = None;
                                self.retry_at_ms = None;
                                self.last_sa_in = Some(0);
                                self.last_sa_out = Some(0);
                                self.health_check_at_ms =
                                    Some(now_ms.saturating_add(BLACKHOLE_CONFIRM_INTERVAL_MS));
                                self.transition(
                                    WatchState::Established,
                                    "fast SA renegotiation after suspected blackhole",
                                    ops,
                                );
                                return;
                            }
                            Ok(SaProbe::Connecting { .. }) => {
                                self.handshake_started_ms = Some(now_ms);
                                self.retry_at_ms = None;
                                self.transition(
                                    WatchState::Handshaking,
                                    "fast SA renegotiation handshaking",
                                    ops,
                                );
                                return;
                            }
                            Ok(SaProbe::Down) | Err(_) => {}
                        }
                    }
                    let alert = TunnelAlertState::degraded_blackhole(
                        ops.wall_now_sec(),
                        probe.encap_mode,
                        probe.in_packets,
                        probe.out_packets,
                    );
                    self.enter_degraded_bypass(now_ms, alert, ops);
                    return;
                }

                self.last_wan_v6 = probe.wan_v6;
                self.last_wan_v4_dev = probe.wan_v4_dev;
                self.backoff_step = 0;
                self.outage_since_ms = None;
                self.handshake_started_ms = None;
                self.retry_at_ms = None;
                let next_iv = if self.zero_rx_strikes > 0 || self.fast_reneg_done {
                    BLACKHOLE_CONFIRM_INTERVAL_MS
                } else {
                    HEALTH_CHECK_INTERVAL_MS
                };
                self.health_check_at_ms = Some(now_ms.saturating_add(next_iv));
                self.transition(WatchState::Established, "IPsec SA established", ops);
                ops.reconcile_affected_conns(now_ms);
                return;
            }
        }

        // Never prematurely terminate an in-flight CONNECTING SA unless WAN IP changed or >15s timeout!
        let mut was_connecting_timeout = false;
        if let SaProbe::Connecting { local_v6, age_secs } = probe.sa {
            let v6_mismatch = probe.ipv6_only
                && local_v6.is_some()
                && probe.wan_v6.is_some()
                && local_v6 != probe.wan_v6;
            let tracked_elapsed = self
                .handshake_started_ms
                .map(|s| now_ms.saturating_sub(s))
                .unwrap_or(0);
            let timed_out = tracked_elapsed >= HANDSHAKE_TIMEOUT_MS
                || age_secs.saturating_mul(1000) >= HANDSHAKE_TIMEOUT_MS;
            was_connecting_timeout = timed_out;

            if !wan_v6_rotated && !v6_mismatch && !timed_out {
                if !probe.dataplane_ok || wan_dev_changed {
                    if let Err(e) = ops.ensure_dataplane() {
                        if self.bypass_active {
                            self.schedule_retry(
                                now_ms,
                                WatchState::DegradedBypass,
                                &format!("dataplane reconcile failed in bypass: {e}"),
                                ops,
                            );
                        } else {
                            self.enter_backoff(
                                now_ms,
                                &format!("dataplane reconcile failed: {e}"),
                                ops,
                            );
                        }
                        return;
                    }
                }
                if self.handshake_started_ms.is_none() {
                    self.handshake_started_ms = Some(now_ms);
                }
                if self.outage_since_ms.is_none() {
                    self.outage_since_ms = Some(now_ms);
                }
                self.last_wan_v6 = probe.wan_v6;
                self.last_wan_v4_dev = probe.wan_v4_dev;
                self.health_check_at_ms = None;
                if self.bypass_active {
                    self.retry_at_ms = Some(now_ms.saturating_add(HANDSHAKE_TIMEOUT_MS));
                } else {
                    self.transition(WatchState::Handshaking, "IKE handshake in progress", ops);
                }
                ops.reconcile_affected_conns(now_ms);
                return;
            }
        }

        if !self.bypass_active || !probe.dataplane_ok || wan_dev_changed {
            if let Err(e) = ops.ensure_dataplane() {
                if self.bypass_active {
                    self.schedule_retry(
                        now_ms,
                        WatchState::DegradedBypass,
                        &format!("dataplane reconcile failed in bypass: {e}"),
                        ops,
                    );
                } else {
                    self.enter_backoff(now_ms, &format!("dataplane reconcile failed: {e}"), ops);
                }
                return;
            }
        }

        // Record applied WAN state only after dataplane reconciliation succeeded.
        self.last_wan_v6 = probe.wan_v6;
        self.last_wan_v4_dev = probe.wan_v4_dev.clone();
        let outage_start = *self.outage_since_ms.get_or_insert(now_ms);
        let can_bypass = was_connecting_timeout
            || now_ms.saturating_sub(outage_start) >= HANDSHAKE_TIMEOUT_MS
            || self.fast_reneg_done;

        // Attempt 1 (`backoff_step == 0`) with `SaProbe::Down` initiates without terminating so
        // a live childless IKE_SA brings up its child cleanly; retries terminate wedged IKE_SA.
        let need_terminate =
            !matches!(probe.sa, SaProbe::Down) || self.backoff_step > 0 || self.bypass_active;
        match ops.initiate_tunnel(need_terminate) {
            Ok(SaProbe::Established { .. }) => {
                if self.bypass_active {
                    if ops.probe_tunnel_bidirectional() {
                        self.restore_from_bypass(now_ms, &probe, ops);
                    } else {
                        self.schedule_retry(
                            now_ms,
                            WatchState::DegradedBypass,
                            "SA re-established but bidirectional probe failed",
                            ops,
                        );
                    }
                } else {
                    self.backoff_step = 0;
                    self.outage_since_ms = None;
                    self.fast_reneg_done = false;
                    self.handshake_started_ms = None;
                    self.retry_at_ms = None;
                    self.last_sa_in = Some(0);
                    self.last_sa_out = Some(0);
                    self.tx_without_rx = 0;
                    self.zero_rx_strikes = 0;
                    self.health_check_at_ms = Some(now_ms.saturating_add(HEALTH_CHECK_INTERVAL_MS));
                    self.transition(WatchState::Established, "IPsec SA established", ops);
                }
            }
            Ok(SaProbe::Connecting { .. }) => {
                self.handshake_started_ms = Some(now_ms);
                self.retry_at_ms = None;
                self.health_check_at_ms = None;
                if !self.bypass_active {
                    self.transition(WatchState::Handshaking, "IKE handshake initiated", ops);
                }
            }
            Ok(SaProbe::Down) => {
                self.handle_initiate_failure(now_ms, &probe, can_bypass, "SA 未建立", ops);
            }
            Err(e) => {
                self.handle_initiate_failure(now_ms, &probe, can_bypass, &e, ops);
            }
        }
    }
}

/// Parse `swanctl --list-sas` output into `SaProbe`.
///
/// Matches `status::parse_swanctl_sas` semantics: `SaProbe::Established` requires BOTH an
/// `ESTABLISHED` IKEv2 SA and at least one `INSTALLED` child SA (`ESP:` or `TUNNEL`).
pub fn parse_sa_probe(text: &str) -> SaProbe {
    let mut ike_established = false;
    let mut ike_connecting = false;
    let mut child_installed = false;
    let mut child_transitioning = false;
    let mut local_v6: Option<Ipv6Addr> = None;
    let mut age_secs: u64 = 0;

    for raw in text.lines() {
        let line = raw.trim();
        if line.contains("ESTABLISHED") && line.contains("IKEv2") {
            ike_established = true;
        } else if line.contains("CONNECTING") && line.contains("IKEv2") {
            ike_connecting = true;
        } else if line.contains("INSTALLED")
            && (line.contains("ESP:") || line.contains("TUNNEL"))
        {
            child_installed = true;
        } else if line.contains("INSTALLING") || line.contains("REKEYING") {
            child_transitioning = true;
        } else if line.starts_with("local ") {
            if let Some((_, rhs)) = line.rsplit_once(" @ ") {
                let after_at = rhs.trim();
                let before_port = if let Some(rest) = after_at.strip_prefix('[') {
                    rest.split(']').next().unwrap_or("")
                } else {
                    after_at.split('[').next().unwrap_or("")
                };
                let tok = before_port
                    .split('%')
                    .next()
                    .unwrap_or("")
                    .split_ascii_whitespace()
                    .next()
                    .unwrap_or("")
                    .trim();
                if let Ok(ip) = tok.parse::<Ipv6Addr>() {
                    local_v6 = Some(ip);
                }
            }
        } else if line.starts_with("established ") || line.starts_with("connecting ") {
            if let Some(tok) = line.split_ascii_whitespace().nth(1) {
                if let Some(s) = tok.strip_suffix('s') {
                    age_secs = s.parse::<u64>().unwrap_or(0);
                }
            }
        }
    }

    if ike_established && child_installed {
        SaProbe::Established { local_v6 }
    } else if ike_connecting || (ike_established && child_transitioning) {
        SaProbe::Connecting { local_v6, age_secs }
    } else {
        SaProbe::Down
    }
}

/// Check if hotplug interface name should be ignored (loopback, LAN, IPTV, xfrm).
pub fn is_ignored_hotplug_iface(iface: &str) -> bool {
    let i = iface.trim();
    i.is_empty()
        || i == "lo"
        || i == "loopback"
        || i == "lan"
        || i == "br-lan"
        || i.starts_with("lan")
        || i.starts_with("zte_iptv")
        || i.starts_with("xfrm")
}

#[derive(Debug, Clone)]
struct ConnHealth {
    sa: SaProbe,
    in_packets: u64,
    out_packets: u64,
    encap_mode: &'static str,
    healthy: bool,
    retry_step: usize,
    next_retry_ms: Option<u64>,
    connecting_since_ms: Option<u64>,
}

impl Default for ConnHealth {
    fn default() -> Self {
        Self {
            sa: SaProbe::Down,
            in_packets: 0,
            out_packets: 0,
            encap_mode: "unknown",
            healthy: false,
            retry_step: 0,
            next_retry_ms: None,
            connecting_since_ms: None,
        }
    }
}

/// Live router `WatchOps` implementation backed by `CmdRunner` + `NpuCtl` + cross-process locks.
pub(crate) struct LiveWatchOps<'a> {
    root: &'a Path,
    runner: &'a dyn CmdRunner,
    npu: &'a dyn NpuCtl,
    clock: &'a dyn Clock,
    conns: Vec<SwanctlConn>,
    remotes_v4: Vec<std::net::Ipv4Addr>,
    remotes_v6: Vec<Ipv6Addr>,
    bypass_active: bool,
    route_table: u32,
    conn_health: HashMap<String, ConnHealth>,
    affected_conns: Vec<String>,
}

impl<'a> LiveWatchOps<'a> {
    pub(crate) fn new(root: &'a Path, runner: &'a dyn CmdRunner, npu: &'a dyn NpuCtl) -> Self {
        Self::new_with_clock(root, runner, npu, &SystemClock)
    }

    pub(crate) fn new_with_clock(
        root: &'a Path,
        runner: &'a dyn CmdRunner,
        npu: &'a dyn NpuCtl,
        clock: &'a dyn Clock,
    ) -> Self {
        let bypass_active = load_tunnel_alert(root).is_some_and(|a| a.active);
        let route_table = load_config(root)
            .map(|c| c.route_table)
            .unwrap_or(crate::config::DEFAULT_ROUTE_TABLE);
        Self {
            root,
            runner,
            npu,
            clock,
            conns: Vec::new(),
            remotes_v4: Vec::new(),
            remotes_v6: Vec::new(),
            bypass_active,
            route_table,
            conn_health: HashMap::new(),
            affected_conns: Vec::new(),
        }
    }

    pub(crate) fn current_route_table(&self) -> u32 {
        self.route_table
    }

    #[cfg(test)]
    pub(crate) fn conn_retry_step(&self, name: &str) -> Option<usize> {
        self.conn_health.get(name).map(|c| c.retry_step)
    }

    fn has_charon(&self) -> bool {
        self.runner
            .run("pidof", &["charon"], 2_000)
            .is_ok_and(|o| o.code == 0 && !o.stdout.trim().is_empty())
            || self
                .runner
                .run("pidof", &["charon-systemd"], 2_000)
                .is_ok_and(|o| o.code == 0 && !o.stdout.trim().is_empty())
    }

    fn parse_fwmark_val(tok: &str) -> Option<u32> {
        let val_s = tok.split('/').next().unwrap_or(tok);
        if let Some(h) = val_s.strip_prefix("0x").or_else(|| val_s.strip_prefix("0X")) {
            u32::from_str_radix(h, 16).ok()
        } else {
            val_s.parse::<u32>().ok()
        }
    }

    fn rule_has_fwmark(output: &str, fwmark: u8, table_str: &str) -> bool {
        output.lines().any(|line| {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            let has_mark = toks
                .windows(2)
                .any(|w| w[0] == "fwmark" && Self::parse_fwmark_val(w[1]) == Some(fwmark as u32));
            let has_table = toks
                .windows(2)
                .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == table_str);
            has_mark && has_table
        })
    }

    fn rule_has_remote_main(output: &str, remote: IpAddr) -> bool {
        output.lines().any(|line| {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            let has_main = toks
                .windows(2)
                .any(|w| (w[0] == "lookup" || w[0] == "table") && w[1] == "main");
            let has_to = toks.windows(2).any(|w| {
                w[0] == "to"
                    && w[1]
                        .split('/')
                        .next()
                        .and_then(|s| s.parse::<IpAddr>().ok())
                        == Some(remote)
            });
            has_main && has_to
        })
    }

    fn table_has_xfrm_default(output: &str) -> bool {
        output.lines().any(|line| {
            let t = line.trim();
            t.starts_with("default ") && t.contains("dev xfrm0")
        })
    }

    fn check_policy_routes(&self, cfg: &crate::config::IpsecGwConfig) -> bool {
        if cfg.route_table == 0 {
            return false;
        }
        let table_str = cfg.route_table.to_string();
        let r4_ok = self
            .runner
            .run("ip", &["-4", "route", "show", "table", &table_str], 2_000)
            .is_ok_and(|o| o.code == 0 && Self::table_has_xfrm_default(&o.stdout));
        let r6_ok = self
            .runner
            .run("ip", &["-6", "route", "show", "table", &table_str], 2_000)
            .is_ok_and(|o| o.code == 0 && Self::table_has_xfrm_default(&o.stdout));
        if !r4_ok || !r6_ok {
            return false;
        }

        let Ok(rule4) = self.runner.run("ip", &["-4", "rule", "show"], 2_000) else {
            return false;
        };
        let Ok(rule6) = self.runner.run("ip", &["-6", "rule", "show"], 2_000) else {
            return false;
        };
        if rule4.code != 0 || rule6.code != 0 {
            return false;
        }

        if cfg.fwmark != 0 {
            let has_m4 = Self::rule_has_fwmark(&rule4.stdout, cfg.fwmark, &table_str);
            let has_m6 = Self::rule_has_fwmark(&rule6.stdout, cfg.fwmark, &table_str);
            if self.bypass_active {
                if has_m4 || has_m6 {
                    return false;
                }
            } else if !has_m4 || !has_m6 {
                return false;
            }
        }

        for ip4 in &self.remotes_v4 {
            if !Self::rule_has_remote_main(&rule4.stdout, IpAddr::V4(*ip4)) {
                return false;
            }
        }
        for ip6 in &self.remotes_v6 {
            if !Self::rule_has_remote_main(&rule6.stdout, IpAddr::V6(*ip6)) {
                return false;
            }
        }
        true
    }

    fn conn_sa_state(
        sa: &SaProbe,
        conn_v6_only: bool,
        wan_v6: Option<Ipv6Addr>,
        connecting_start_ms: Option<u64>,
        now_ms: u64,
    ) -> (bool, bool) {
        match sa {
            SaProbe::Established { local_v6 } => {
                let v6_ok = !conn_v6_only || *local_v6 == wan_v6;
                let consistent =
                    local_v6.is_none() || wan_v6.is_none() || *local_v6 == wan_v6;
                (v6_ok && consistent, false)
            }
            SaProbe::Connecting { local_v6, age_secs } => {
                let v6_mismatch = conn_v6_only
                    && local_v6.is_some()
                    && wan_v6.is_some()
                    && *local_v6 != wan_v6;
                let tracked_timed_out = connecting_start_ms
                    .is_some_and(|s| now_ms.saturating_sub(s) >= HANDSHAKE_TIMEOUT_MS);
                let timed_out =
                    tracked_timed_out || age_secs.saturating_mul(1000) >= HANDSHAKE_TIMEOUT_MS;
                (false, !v6_mismatch && !timed_out)
            }
            SaProbe::Down => (false, false),
        }
    }

    fn probe_single_conn(&self, conn_name: &str) -> (SaProbe, crate::status::SwanctlSaTelemetry) {
        let sa_out = self
            .runner
            .run("swanctl", &["--list-sas", "--ike", conn_name], 3_000)
            .ok()
            .filter(|o| o.code == 0)
            .map(|o| o.stdout)
            .unwrap_or_default();
        (parse_sa_probe(&sa_out), parse_swanctl_sas_detail(&sa_out))
    }

    fn reconcile_conns_locked(
        &mut self,
        target_names: &[String],
        terminate_first: bool,
        blackhole_reneg: bool,
        advance_per_conn_backoff: bool,
        now_ms: u64,
    ) -> Result<SaProbe, String> {
        let _lock = acquire_ipsec_lock(self.root)?;
        if !resolve_root(self.root, "/etc/ipsec-gw/enabled").exists() {
            return Ok(SaProbe::Down);
        }
        if active_swanctl_confs(self.root).is_empty() {
            return Err("no active swanctl profile".to_string());
        }
        let cfg = load_config(self.root)?;
        let wan_devs = discover_wan_devs(&cfg, self.runner);
        let wan_v6 = discover_wan_global_v6(&wan_devs, self.runner);
        let live_v6s = discover_all_live_global_v6(self.runner);
        let _ = align_all_swanctl_confs(self.root, wan_v6, &live_v6s);
        let _ = sync_runtime_strongswan_conf(self.root);

        if !self.has_charon() {
            let _ = self.runner.run("/etc/init.d/swanctl", &["start"], 10_000);
            std::thread::sleep(std::time::Duration::from_millis(500));
        }

        let target_conns: Vec<SwanctlConn> = self
            .conns
            .iter()
            .filter(|c| target_names.iter().any(|n| n == &c.name))
            .cloned()
            .collect();
        let target_conns = if target_conns.is_empty() {
            vec![SwanctlConn {
                name: target_names
                    .first()
                    .cloned()
                    .unwrap_or_else(|| "ferro_gw".to_string()),
                remote_addrs: Vec::new(),
                local_addrs: Vec::new(),
                children: vec!["xfrm0".to_string()],
            }]
        } else {
            target_conns
        };

        // Re-probe each affected connection UNDER the operation lock BEFORE executing teardown.
        let mut to_teardown: Vec<SwanctlConn> = Vec::new();
        let mut to_initiate_only: Vec<SwanctlConn> = Vec::new();
        let mut aggregate_sa: Option<SaProbe> = None;

        for conn in &target_conns {
            let (fresh_sa, fresh_detail) = self.probe_single_conn(&conn.name);
            let prev = self.conn_health.get(&conn.name).cloned().unwrap_or_default();
            let (is_healthy, is_inflight) = Self::conn_sa_state(
                &fresh_sa,
                conn.is_ipv6_only(),
                wan_v6,
                prev.connecting_since_ms,
                now_ms,
            );

            let still_blackholed =
                blackhole_reneg && prev.healthy && fresh_detail.in_packets <= prev.in_packets;

            if is_healthy && !still_blackholed {
                let entry = self.conn_health.entry(conn.name.clone()).or_default();
                entry.sa = fresh_sa.clone();
                entry.in_packets = fresh_detail.in_packets;
                entry.out_packets = fresh_detail.out_packets;
                entry.encap_mode = fresh_detail.encap_mode;
                entry.healthy = true;
                entry.retry_step = 0;
                entry.next_retry_ms = None;
                entry.connecting_since_ms = None;
                self.affected_conns.retain(|n| n != &conn.name);
                if aggregate_sa.is_none() {
                    aggregate_sa = Some(fresh_sa);
                }
                continue;
            }

            if is_inflight && !blackhole_reneg {
                let entry = self.conn_health.entry(conn.name.clone()).or_default();
                entry.sa = fresh_sa.clone();
                entry.healthy = false;
                if !matches!(aggregate_sa, Some(SaProbe::Established { .. })) {
                    aggregate_sa = Some(fresh_sa);
                }
                continue;
            }

            if terminate_first || still_blackholed || (advance_per_conn_backoff && prev.retry_step > 0)
            {
                to_teardown.push(conn.clone());
            } else {
                to_initiate_only.push(conn.clone());
            }
        }

        if to_teardown.is_empty() && to_initiate_only.is_empty() {
            return Ok(aggregate_sa.unwrap_or(SaProbe::Down));
        }

        // Terminate ONLY affected connections that remained unhealthy under lock.
        for conn in &to_teardown {
            let _ = self
                .runner
                .run("swanctl", &["--terminate", "--ike", &conn.name], 5_000);
        }

        let load = self.runner.run("swanctl", &["--load-all"], 8_000)?;
        if load.code != 0 {
            return Err(format!("swanctl --load-all failed: {}", load.stderr.trim()));
        }

        let mut children: Vec<String> = Vec::new();
        for conn in to_teardown.iter().chain(to_initiate_only.iter()) {
            if conn.children.is_empty() {
                let fallback = "xfrm0".to_string();
                if !children.contains(&fallback) {
                    children.push(fallback);
                }
            } else {
                for ch in &conn.children {
                    if !children.contains(ch) {
                        children.push(ch.clone());
                    }
                }
            }
        }

        for ch in &children {
            let _ = self.runner.run(
                "swanctl",
                &["--initiate", "--child", ch, "--timeout", "8"],
                12_000,
            );
        }

        let mut final_sa = aggregate_sa;
        for conn in to_teardown.iter().chain(to_initiate_only.iter()) {
            let (sa_after, detail_after) = self.probe_single_conn(&conn.name);
            let (is_healthy, _) =
                Self::conn_sa_state(&sa_after, conn.is_ipv6_only(), wan_v6, None, now_ms);
            let entry = self.conn_health.entry(conn.name.clone()).or_default();
            entry.sa = sa_after.clone();
            entry.in_packets = detail_after.in_packets;
            entry.out_packets = detail_after.out_packets;
            entry.encap_mode = detail_after.encap_mode;
            entry.healthy = is_healthy;
            if is_healthy {
                entry.retry_step = 0;
                entry.next_retry_ms = None;
                entry.connecting_since_ms = None;
                self.affected_conns.retain(|n| n != &conn.name);
                if final_sa.is_none() || !matches!(final_sa, Some(SaProbe::Established { .. })) {
                    final_sa = Some(sa_after);
                }
            } else {
                if matches!(sa_after, SaProbe::Connecting { .. }) {
                    entry.connecting_since_ms.get_or_insert(now_ms);
                } else {
                    entry.connecting_since_ms = None;
                }
                if advance_per_conn_backoff {
                    let idx = entry.retry_step.min(BACKOFF_SCHEDULE_MS.len() - 1);
                    let delay = BACKOFF_SCHEDULE_MS[idx];
                    entry.retry_step = (entry.retry_step + 1).min(BACKOFF_SCHEDULE_MS.len() - 1);
                    entry.next_retry_ms = Some(now_ms.saturating_add(delay));
                }
                if final_sa.is_none() {
                    final_sa = Some(sa_after);
                }
            }
        }

        Ok(final_sa.unwrap_or(SaProbe::Down))
    }
}

impl WatchOps for LiveWatchOps<'_> {
    fn probe(&mut self) -> ReconcileProbe {
        let enabled = resolve_root(self.root, "/etc/ipsec-gw/enabled").exists();
        if !enabled {
            if self.has_charon() {
                let _ = self.runner.run("/etc/init.d/swanctl", &["stop"], 8_000);
            }
            return ReconcileProbe {
                enabled: false,
                ipv6_only: false,
                wan_ready: false,
                wan_v6: None,
                wan_v4_dev: None,
                sa: SaProbe::Down,
                dataplane_ok: false,
                encap_mode: "unknown",
                in_packets: 0,
                out_packets: 0,
            };
        }

        // Clean up expired resolved toast alerts silently in background.
        if let Some(alert) = load_tunnel_alert(self.root) {
            if !alert.active && !alert.is_visible_at(unix_now_sec()) {
                clear_tunnel_alert(self.root);
            }
        }

        let cfg = load_config(self.root).unwrap_or_default();
        self.route_table = cfg.route_table;
        let (mut conns, r4, r6) = discover_profile_endpoints(self.root, &cfg);
        let ipv6_only = !conns.is_empty() && conns.iter().all(SwanctlConn::is_ipv6_only);
        if conns.is_empty() {
            conns.push(SwanctlConn {
                name: "ferro_gw".to_string(),
                remote_addrs: Vec::new(),
                local_addrs: Vec::new(),
                children: vec!["xfrm0".to_string()],
            });
        }
        self.conns = conns;
        self.remotes_v4 = r4;
        self.remotes_v6 = r6;

        let wan_devs = discover_wan_devs(&cfg, self.runner);
        let wan_v6 = discover_wan_global_v6(&wan_devs, self.runner);
        let wan_ready = wan_devs.v4_dev.is_some() || wan_devs.v6_dev.is_some() || wan_v6.is_some();

        let now_ms = self.clock.now_ms();
        self.conn_health
            .retain(|name, _| self.conns.iter().any(|c| &c.name == name));
        self.affected_conns.clear();

        let mut healthy_sa: Option<(SaProbe, &'static str)> = None;
        let mut connecting_sa: Option<(SaProbe, &'static str)> = None;
        let mut healthy_in = 0u64;
        let mut healthy_out = 0u64;
        let mut total_in = 0u64;
        let mut total_out = 0u64;
        let mut first_encap = "unknown";

        for i in 0..self.conns.len() {
            let conn_name = self.conns[i].name.clone();
            let conn_v6_only = self.conns[i].is_ipv6_only();
            let (sa_one, detail_one) = self.probe_single_conn(&conn_name);
            if i == 0 {
                first_encap = detail_one.encap_mode;
            }
            total_in = total_in.saturating_add(detail_one.in_packets);
            total_out = total_out.saturating_add(detail_one.out_packets);

            let prev_connecting_start = self
                .conn_health
                .get(&conn_name)
                .and_then(|h| h.connecting_since_ms);
            let mut connecting_start = prev_connecting_start;
            if matches!(sa_one, SaProbe::Connecting { .. }) && connecting_start.is_none() {
                connecting_start = Some(now_ms);
            } else if !matches!(sa_one, SaProbe::Connecting { .. }) {
                connecting_start = None;
            }

            let (is_healthy, is_inflight) =
                Self::conn_sa_state(&sa_one, conn_v6_only, wan_v6, connecting_start, now_ms);

            let entry = self.conn_health.entry(conn_name.clone()).or_default();
            entry.sa = sa_one.clone();
            entry.in_packets = detail_one.in_packets;
            entry.out_packets = detail_one.out_packets;
            entry.encap_mode = detail_one.encap_mode;
            entry.healthy = is_healthy;
            entry.connecting_since_ms = connecting_start;

            if is_healthy {
                entry.retry_step = 0;
                entry.next_retry_ms = None;
                healthy_in = healthy_in.saturating_add(detail_one.in_packets);
                healthy_out = healthy_out.saturating_add(detail_one.out_packets);
                if healthy_sa.is_none() {
                    healthy_sa = Some((sa_one, detail_one.encap_mode));
                }
            } else {
                if !is_inflight {
                    self.affected_conns.push(conn_name);
                }
                if connecting_sa.is_none() && matches!(sa_one, SaProbe::Connecting { .. }) {
                    connecting_sa = Some((sa_one, detail_one.encap_mode));
                }
            }
        }

        let (sa, encap_mode, in_packets, out_packets) = if let Some((sa, encap)) = healthy_sa {
            (sa, encap, healthy_in, healthy_out)
        } else if let Some((sa, encap)) = connecting_sa {
            (sa, encap, total_in, total_out)
        } else {
            (SaProbe::Down, first_encap, total_in, total_out)
        };

        let xfrm_ok = self
            .runner
            .run("ip", &["-d", "link", "show", "dev", "xfrm0"], 2_000)
            .is_ok_and(|o| {
                if o.code != 0 {
                    return false;
                }
                let (parent, cur_if_id) = crate::dataplane::parse_xfrm0_detail(&o.stdout);
                parent.is_none() && cur_if_id.is_none_or(|id| id == cfg.if_id)
            });
        let nft_ok = self
            .runner
            .run("nft", &["-t", "list", "table", "inet", "ipsec_gw"], 2_000)
            .is_ok_and(|o| o.code == 0);
        let routes_ok = self.check_policy_routes(&cfg);

        ReconcileProbe {
            enabled,
            ipv6_only,
            wan_ready,
            wan_v6,
            wan_v4_dev: wan_devs.v4_dev,
            sa,
            dataplane_ok: xfrm_ok && nft_ok && routes_ok,
            encap_mode,
            in_packets,
            out_packets,
        }
    }

    fn ensure_dataplane(&mut self) -> Result<(), String> {
        let _locks = acquire_ipsec_and_proxy_locks(self.root)?;
        if !resolve_root(self.root, "/etc/ipsec-gw/enabled").exists() {
            return Ok(());
        }
        let cfg = load_config(self.root)?;
        self.npu.disarm_tun(self.root)?;
        let wan_devs = discover_wan_devs(&cfg, self.runner);
        let xfrm_created = setup_xfrm_dev_tracked(&cfg, &wan_devs, self.runner)?;
        setup_routes_with_policy(
            self.root,
            &cfg,
            &self.remotes_v4,
            &self.remotes_v6,
            self.runner,
            !self.bypass_active,
        )?;
        let fw_reloaded = apply_fw_zone(self.root, self.runner)?;
        if xfrm_created && !fw_reloaded {
            ensure_xfrm_flowtable_member(self.root, self.runner);
        }
        apply_nft_rules(
            self.root,
            &cfg,
            &self.remotes_v4,
            &self.remotes_v6,
            self.runner,
        )?;
        let _ = sync_runtime_strongswan_conf(self.root);
        if !self.bypass_active {
            let _ = crate::dns::ensure_dhcp_dns_converged(self.root, &cfg, self.runner);
        }
        Ok(())
    }

    fn initiate_tunnel(&mut self, terminate_first: bool) -> Result<SaProbe, String> {
        let now_ms = self.clock.now_ms();
        let blackhole_reneg = self.affected_conns.is_empty() && terminate_first;
        let targets = if !self.affected_conns.is_empty() {
            self.affected_conns.clone()
        } else {
            self.conns.iter().map(|c| c.name.clone()).collect()
        };
        self.reconcile_conns_locked(&targets, terminate_first, blackhole_reneg, false, now_ms)
    }

    fn reconcile_affected_conns(&mut self, now_ms: u64) {
        let due: Vec<String> = self
            .affected_conns
            .iter()
            .filter(|name| {
                self.conn_health
                    .get(*name)
                    .and_then(|h| h.next_retry_ms)
                    .is_none_or(|due_ms| now_ms >= due_ms)
            })
            .cloned()
            .collect();
        if due.is_empty() {
            return;
        }
        let _ = self.reconcile_conns_locked(&due, false, false, true, now_ms);
    }

    fn enter_degraded_bypass(&mut self, alert: &TunnelAlertState) -> Result<(), String> {
        let _lock = acquire_ipsec_lock(self.root)?;
        let cfg = load_config(self.root)?;
        withdraw_bypass_policy_rules(&cfg, self.runner);
        let _ = apply_failopen_dns_state(self.root, &cfg, self.runner);
        save_tunnel_alert(self.root, alert)?;
        self.bypass_active = true;
        Ok(())
    }

    fn exit_degraded_bypass(&mut self, recovered: &TunnelAlertState) -> Result<(), String> {
        let _locks = acquire_ipsec_and_proxy_locks(self.root)?;
        if !resolve_root(self.root, "/etc/ipsec-gw/enabled").exists() {
            self.bypass_active = false;
            return Ok(());
        }
        let cfg = load_config(self.root)?;
        self.npu.disarm_tun(self.root)?;
        let wan_devs = discover_wan_devs(&cfg, self.runner);
        let xfrm_created = setup_xfrm_dev_tracked(&cfg, &wan_devs, self.runner)?;
        setup_routes(
            self.root,
            &cfg,
            &self.remotes_v4,
            &self.remotes_v6,
            self.runner,
        )?;
        let fw_reloaded = apply_fw_zone(self.root, self.runner)?;
        if xfrm_created && !fw_reloaded {
            ensure_xfrm_flowtable_member(self.root, self.runner);
        }
        apply_nft_rules(
            self.root,
            &cfg,
            &self.remotes_v4,
            &self.remotes_v6,
            self.runner,
        )?;
        let _ = sync_runtime_strongswan_conf(self.root);
        apply_dhcp_dns_state(self.root, &cfg, self.runner)?;
        save_tunnel_alert(self.root, recovered)?;
        self.bypass_active = false;
        Ok(())
    }

    fn probe_tunnel_bidirectional(&mut self) -> bool {
        let cfg = load_config(self.root).unwrap_or_default();
        let target = tunnel_peer_v4(&cfg)
            .map(|ip| ip.to_string())
            .unwrap_or_else(|| "1.1.1.1".to_string());
        self.runner
            .run("ping", &["-c", "1", "-W", "2", "-I", "xfrm0", &target], 3_000)
            .is_ok_and(|o| o.code == 0)
    }

    fn log_transition(&mut self, from: WatchState, to: WatchState, reason: &str) {
        let msg = format!("watch state {} -> {}: {}", from.as_str(), to.as_str(), reason);
        let _ = self.runner.run("logger", &["-t", "ferro-ipsec", &msg], 2_000);
    }
}

struct PidFileGuard {
    path: PathBuf,
}

impl PidFileGuard {
    fn create(root: &Path) -> Result<Self, String> {
        let path = resolve_root(root, WATCH_PID_FILE);
        let pid_str = format!("{}\n", std::process::id());
        atomic_io::write_atomic_str(&path, &pid_str, 0o644)
            .map_err(|e| format!("failed writing pidfile {}: {e}", path.display()))?;
        Ok(Self { path })
    }
}

impl Drop for PidFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

/// Signal running `ferro-ipsec watch` daemon with `SIGUSR1` (returns `true` if signal delivered).
pub fn signal_watch_daemon(root: &Path, sig: c_int) -> bool {
    let pid_path = resolve_root(root, WATCH_PID_FILE);
    let Ok(raw) = fs::read_to_string(&pid_path) else {
        return false;
    };
    let Ok(pid) = raw.trim().parse::<c_int>() else {
        return false;
    };
    if pid <= 1 {
        return false;
    }
    unsafe { kill(pid, sig) == 0 }
}

/// Handle `ferro-ipsec event --action <act> --iface <iface>` hotplug trigger.
/// Wakes `ferro-ipsec watch` via `SIGUSR1` when running; falls back to one locked boot reconcile.
pub fn cmd_event(root: &Path, action: &str, iface: &str) -> Result<String, String> {
    if !resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        return Ok("disabled; ignored".to_string());
    }
    if !matches!(action, "" | "ifup" | "ifupdate" | "ifdown") {
        return Ok(format!("ignored action '{action}'"));
    }
    if !iface.is_empty() && is_ignored_hotplug_iface(iface) {
        return Ok(format!("ignored iface '{iface}'"));
    }

    if signal_watch_daemon(root, SIGUSR1) {
        return Ok("signaled watch daemon".to_string());
    }

    // Fallback when watch daemon is not running yet (e.g. early boot before S90ferro-ipsec):
    // run one bounded locked reconcile (blocking on lock so trailing IPv6 events are NEVER lost!).
    cmd_boot_reconcile(root)
}

pub fn stop_orphan_swanctl_if_disabled(root: &Path, runner: &dyn CmdRunner) -> bool {
    if resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        return false;
    }
    let ops = LiveWatchOps::new(root, runner, &NoopNpuCtl);
    if ops.has_charon() {
        let _ = runner.run("/etc/init.d/swanctl", &["stop"], 8_000);
        return true;
    }
    false
}

/// One-shot locked boot reconcile (`ferro-ipsec boot`).
pub fn cmd_boot_reconcile(root: &Path) -> Result<String, String> {
    if !resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        if is_live_root(root) {
            let _ = stop_orphan_swanctl_if_disabled(root, &RealCmdRunner);
        }
        return Ok("disabled".to_string());
    }
    if is_live_root(root) {
        let runner = RealCmdRunner;
        let npu = RealNpuCtl;
        run_single_reconcile(root, &runner, &npu)
    } else {
        let runner = OfflineSysrootRunner::new(root);
        let npu = NoopNpuCtl;
        run_single_reconcile(root, &runner, &npu)
    }
}

pub fn run_single_reconcile(
    root: &Path,
    runner: &dyn CmdRunner,
    npu: &dyn NpuCtl,
) -> Result<String, String> {
    let clock = SystemClock;
    let now = clock.now_ms();
    let mut ops = LiveWatchOps::new(root, runner, npu);
    let mut machine = WatchMachine::new();
    machine.schedule_immediate(now);
    machine.step(now, &mut ops);
    Ok(format!("boot reconcile state={}", machine.state().as_str()))
}

fn set_fd_nonblock_cloexec(fd: c_int) {
    unsafe {
        let fd_flags = fcntl(fd, F_GETFD);
        if fd_flags >= 0 {
            let _ = fcntl(fd, F_SETFD, fd_flags | FD_CLOEXEC);
        }
        let fl_flags = fcntl(fd, F_GETFL);
        if fl_flags >= 0 {
            let _ = fcntl(fd, F_SETFL, fl_flags | O_NONBLOCK);
        }
    }
}

#[cfg(target_os = "linux")]
fn open_rtnetlink_socket() -> Option<c_int> {
    use ferro_sys::libc_ffi::{bind, socklen_t, socket, AF_NETLINK, SOCK_CLOEXEC, SOCK_NONBLOCK, SOCK_RAW};
    const NETLINK_ROUTE: c_int = 0;
    // RTMGRP_LINK (0x1) | RTMGRP_IPV4_IFADDR (0x10) | RTMGRP_IPV4_ROUTE (0x40)
    // | RTMGRP_IPV6_IFADDR (0x100) | RTMGRP_IPV6_ROUTE (0x400)
    const RTMGRP_MASK: u32 = 0x1 | 0x10 | 0x40 | 0x100 | 0x400;

    #[repr(C)]
    struct SockAddrNl {
        nl_family: u16,
        nl_pad: u16,
        nl_pid: u32,
        nl_groups: u32,
    }

    let fd = unsafe { socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_ROUTE) };
    if fd < 0 {
        return None;
    }
    let addr = SockAddrNl {
        nl_family: AF_NETLINK as u16,
        nl_pad: 0,
        nl_pid: 0,
        nl_groups: RTMGRP_MASK,
    };
    let rc = unsafe {
        bind(
            fd,
            &addr as *const SockAddrNl as *const c_void,
            std::mem::size_of::<SockAddrNl>() as socklen_t,
        )
    };
    if rc < 0 {
        unsafe {
            close(fd);
        }
        return None;
    }
    Some(fd)
}

#[cfg(not(target_os = "linux"))]
fn open_rtnetlink_socket() -> Option<c_int> {
    None
}

fn drain_fd(fd: c_int) -> (bool, bool) {
    let mut got_wake = false;
    let mut got_quit = false;
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) };
        if n <= 0 {
            break;
        }
        for &b in &buf[..n as usize] {
            if b == b'Q' {
                got_quit = true;
            } else {
                got_wake = true;
            }
        }
    }
    (got_wake, got_quit)
}

/// Filters out gateway-owned `xfrm0` link/addr/route and gateway policy routing-table netlink
/// events so self-induced changes never reset retry backoff or trigger feedback reconcile loops.
#[derive(Debug, Clone)]
pub struct NetlinkEventFilter {
    route_table: u32,
    xfrm0_ifindex: Option<i32>,
}

impl NetlinkEventFilter {
    pub fn new(route_table: u32, xfrm0_ifindex: Option<i32>) -> Self {
        Self {
            route_table,
            xfrm0_ifindex,
        }
    }

    pub fn from_live_root(root: &Path, route_table: u32) -> Self {
        let xfrm0_ifindex = if is_live_root(root) {
            fs::read_to_string("/sys/class/net/xfrm0/ifindex")
                .ok()
                .and_then(|s| s.trim().parse::<i32>().ok())
                .filter(|&i| i > 0)
        } else {
            None
        };
        Self::new(route_table, xfrm0_ifindex)
    }

    pub fn set_route_table(&mut self, route_table: u32) {
        self.route_table = route_table;
    }

    pub fn xfrm0_ifindex(&self) -> Option<i32> {
        self.xfrm0_ifindex
    }

    fn parse_attrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
        let mut out = Vec::new();
        while buf.len() >= 4 {
            let rta_len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
            let rta_type = u16::from_ne_bytes([buf[2], buf[3]]) & 0x7fff;
            if rta_len < 4 || rta_len > buf.len() {
                break;
            }
            out.push((rta_type, &buf[4..rta_len]));
            let aligned = (rta_len + 3) & !3;
            if aligned >= buf.len() {
                break;
            }
            buf = &buf[aligned..];
        }
        out
    }

    fn parse_cstr(bytes: &[u8]) -> Option<&str> {
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        std::str::from_utf8(&bytes[..end]).ok()
    }

    /// Parse a raw `NETLINK_ROUTE` buffer and return `true` iff it contains at least one external
    /// (non-gateway-owned) link, address, or route event (or `NLMSG_OVERRUN`).
    pub fn batch_has_external_event(&mut self, buf: &[u8]) -> bool {
        const NLMSG_HDRLEN: usize = 16;
        const NLMSG_NOOP: u16 = 1;
        const NLMSG_ERROR: u16 = 2;
        const NLMSG_DONE: u16 = 3;
        const NLMSG_OVERRUN: u16 = 4;
        const RTM_NEWLINK: u16 = 16;
        const RTM_DELLINK: u16 = 17;
        const RTM_NEWADDR: u16 = 20;
        const RTM_DELADDR: u16 = 21;
        const RTM_NEWROUTE: u16 = 24;
        const RTM_DELROUTE: u16 = 25;
        const IFLA_IFNAME: u16 = 3;
        const IFA_LABEL: u16 = 3;
        const RTA_OIF: u16 = 4;
        const RTA_TABLE: u16 = 15;

        let mut external = false;
        let mut off = 0usize;
        while off + NLMSG_HDRLEN <= buf.len() {
            let nlmsg_len =
                u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
            let nlmsg_type = u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
            if nlmsg_len < NLMSG_HDRLEN || off + nlmsg_len > buf.len() {
                break;
            }
            let payload = &buf[off + NLMSG_HDRLEN..off + nlmsg_len];

            match nlmsg_type {
                NLMSG_NOOP | NLMSG_ERROR | NLMSG_DONE => {}
                NLMSG_OVERRUN => {
                    external = true;
                }
                RTM_NEWLINK | RTM_DELLINK => {
                    if payload.len() >= 16 {
                        let ifi_index =
                            i32::from_ne_bytes(payload[4..8].try_into().unwrap());
                        let ifname = Self::parse_attrs(&payload[16..])
                            .into_iter()
                            .find(|(t, _)| *t == IFLA_IFNAME)
                            .and_then(|(_, v)| Self::parse_cstr(v));
                        let is_xfrm0 = ifname == Some("xfrm0")
                            || self.xfrm0_ifindex.is_some_and(|idx| idx == ifi_index);
                        if is_xfrm0 {
                            if ifname == Some("xfrm0") && nlmsg_type == RTM_NEWLINK {
                                self.xfrm0_ifindex = Some(ifi_index);
                            } else if nlmsg_type == RTM_DELLINK
                                && self.xfrm0_ifindex == Some(ifi_index)
                            {
                                self.xfrm0_ifindex = None;
                            }
                        } else {
                            external = true;
                        }
                    }
                }
                RTM_NEWADDR | RTM_DELADDR => {
                    if payload.len() >= 8 {
                        let ifa_index =
                            u32::from_ne_bytes(payload[4..8].try_into().unwrap()) as i32;
                        let label = Self::parse_attrs(&payload[8..])
                            .into_iter()
                            .find(|(t, _)| *t == IFA_LABEL)
                            .and_then(|(_, v)| Self::parse_cstr(v));
                        if label == Some("xfrm0") {
                            self.xfrm0_ifindex = Some(ifa_index);
                        } else if self.xfrm0_ifindex != Some(ifa_index) {
                            external = true;
                        }
                    }
                }
                RTM_NEWROUTE | RTM_DELROUTE => {
                    if payload.len() >= 12 {
                        let rtm_table = payload[4] as u32;
                        let mut rta_table: Option<u32> = None;
                        let mut rta_oif: Option<i32> = None;
                        for (t, v) in Self::parse_attrs(&payload[12..]) {
                            if t == RTA_TABLE && v.len() >= 4 {
                                rta_table = Some(u32::from_ne_bytes(v[..4].try_into().unwrap()));
                            } else if t == RTA_OIF && v.len() >= 4 {
                                rta_oif =
                                    Some(u32::from_ne_bytes(v[..4].try_into().unwrap()) as i32);
                            }
                        }
                        let table = rta_table.unwrap_or(rtm_table);
                        let is_owned = (self.route_table != 0 && table == self.route_table)
                            || rta_oif.is_some_and(|i| self.xfrm0_ifindex == Some(i));
                        if !is_owned {
                            external = true;
                        }
                    }
                }
                _ => {}
            }

            let aligned = (nlmsg_len + 3) & !3;
            match off.checked_add(aligned) {
                Some(next) if next <= buf.len() => off = next,
                _ => break,
            }
        }
        external
    }
}

/// Run the procd-managed event-driven `ferro-ipsec watch` daemon.
/// Exits `0` immediately if `/etc/ipsec-gw/enabled` does not exist (stopping any orphan `swanctl`).
pub fn run_watch_daemon(root: &Path) -> Result<(), String> {
    if !resolve_root(root, "/etc/ipsec-gw/enabled").exists() {
        if is_live_root(root) {
            let _ = stop_orphan_swanctl_if_disabled(root, &RealCmdRunner);
        }
        return Ok(());
    }

    let _pid_guard = PidFileGuard::create(root)?;

    let mut pipe_fds = [-1 as c_int; 2];
    if unsafe { pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return Err("failed creating signal self-pipe".to_string());
    }
    let sig_rd = pipe_fds[0];
    let sig_wr = pipe_fds[1];
    set_fd_nonblock_cloexec(sig_rd);
    set_fd_nonblock_cloexec(sig_wr);
    SIG_PIPE_WR.store(sig_wr, Ordering::Relaxed);

    unsafe {
        signal(SIGUSR1, handle_sigusr1 as *const () as usize);
        signal(SIGTERM, handle_sigterm as *const () as usize);
        signal(SIGINT, handle_sigterm as *const () as usize);
    }

    let nl_fd = open_rtnetlink_socket();

    let clock = SystemClock;
    let runner = RealCmdRunner;
    let npu = RealNpuCtl;
    let mut ops = LiveWatchOps::new_with_clock(root, &runner, &npu, &clock);
    let mut nl_filter = NetlinkEventFilter::from_live_root(root, ops.current_route_table());
    let initial_alert = load_tunnel_alert(root);
    let mut machine = WatchMachine::with_initial_bypass(
        initial_alert.as_ref().is_some_and(|a| a.active),
        initial_alert.as_ref().map_or(0, |a| a.since_ts),
    );
    machine.schedule_immediate(clock.now_ms());

    loop {
        let now = clock.now_ms();
        machine.step(now, &mut ops);
        if machine.is_disabled() {
            break;
        }

        let timeout_ms: c_int = match machine.next_deadline_ms() {
            Some(dl) => {
                let rem = dl.saturating_sub(clock.now_ms());
                rem.min(60_000) as c_int
            }
            None => 60_000,
        };

        let mut pfds = [
            pollfd {
                fd: sig_rd,
                events: POLLIN,
                revents: 0,
            },
            pollfd {
                fd: nl_fd.unwrap_or(-1),
                events: if nl_fd.is_some() { POLLIN } else { 0 },
                revents: 0,
            },
        ];
        let nfds = if nl_fd.is_some() { 2 } else { 1 };
        let rc = unsafe { poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }

        let mut net_event = false;
        if (pfds[0].revents & POLLIN) != 0 {
            let (wake, quit) = drain_fd(sig_rd);
            if quit {
                break;
            }
            if wake {
                net_event = true;
            }
        }
        if let Some(nfd) = nl_fd {
            if (pfds[1].revents & POLLIN) != 0 {
                nl_filter.set_route_table(ops.current_route_table());
                let mut nl_buf = [0u8; 8192];
                loop {
                    let n = unsafe { read(nfd, nl_buf.as_mut_ptr() as *mut c_void, nl_buf.len()) };
                    if n <= 0 {
                        break;
                    }
                    if nl_filter.batch_has_external_event(&nl_buf[..n as usize]) {
                        net_event = true;
                    }
                }
            }
        }

        if net_event {
            machine.on_net_event(clock.now_ms());
        }
    }

    SIG_PIPE_WR.store(-1, Ordering::Relaxed);
    unsafe {
        if let Some(nfd) = nl_fd {
            close(nfd);
        }
        close(sig_rd);
        close(sig_wr);
    }
    Ok(())
}
