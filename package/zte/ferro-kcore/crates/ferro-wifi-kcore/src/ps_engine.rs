// SPDX-License-Identifier: GPL-2.0-only
//! Unified `#![no_std]` Microsecond-Precision Wi-Fi 7 MLO PS / Bounded TCF
//! Micro-Doze / Non-Livelocking Drain / Reactive Dekker `PS_HOLD` Engine.
//!
//! Eradicates live `v6.5.0` and proactive-hold hardware bugs:
//! - Bug 1A: Permanent `shape_blocked` -> recoverable exponential backoff
//!   (`80ms -> 200ms -> 500ms -> 2000ms`) + 5 s clean awake reset.
//! - Bug 1B/C: `sleep_pending` thrash -> strict OEM default routes non-MLO
//!   (2.4G/5G) strictly `Direct <-> IdmFence` on authoritative MCU `PS_SYNC`
//!   (`0 us` grace, never `TcfMicroDoze`); opt-in `FWK_CFG_MLO_TCF_DOZE` keeps
//!   `1000 us` MLO bounce grace and bounded `36 ms` MLO TCF micro-doze
//!   (`fill=4..8, cap=2048..4096`, `tcf_pending < 1536`, `r16 == 0`, up to `8`
//!   concurrent dozing MLO peers).
//! - Bug 1D: 250 ms drain livelock -> `0 us` IDM/TCF wake hold, single
//!   monotonic drain capped at `6_000 us` (`drain_max_us`) with `drain_low_backlog = 16`.
//! - Bug 1E: Unconfirmed `rx_pm == 2` phantom sleep -> strict OEM default is
//!   observe-only (authoritative MCU `PS_SYNC` solely drives sleep/wake);
//!   opt-in `FWK_CFG_RX_PM_SLEEP_FENCE` preserves monotonic `ts_us` ordering,
//!   802.11 clean TX ACK proof (`>= 3 ms`), and `120_000 us` TTL expiry.
//! - Symptom C + TIM safety: Normal `r16 == 0` sleep uses `MT_PS_TX_LIMIT = 8`
//!   only; strict OEM default records `r16` telemetry without arming `PS_HOLD`
//!   (opt-in `FWK_CFG_R16_PS_HOLD` enables adaptive `40/80/160 ms` backoff),
//!   and timeout releases a single-frame TIM probe (`tx_inflight_limit = 1`)
//!   with adaptive `40ms -> 80ms -> 160ms` backoff and Dekker wake barrier.

use core::sync::atomic::{fence, AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};

use super::core_types::{
    elapsed_u64, remaining_u64, time_after_eq_u64, time_before_u64, FwkConfig, FwkHwEpochSnap,
    FwkLinkSnap, FwkPsAction, FwkPsOp, FwkStaSnap, FWK_ACT_ARM_PS_HOLD, FWK_ACT_CLEAR_DEF_RX_PM,
    FWK_ACT_CLEAR_INFLIGHT_LIMIT, FWK_ACT_CLEAR_PS_HOLD, FWK_ACT_CLEAR_RECHECK,
    FWK_ACT_CLEAR_SEC_RX_PM, FWK_ACT_DUAL_SLEEP_DOZE, FWK_ACT_QUEUE_REKEY_WORK,
    FWK_ACT_SCHEDULE_WORK, FWK_ACT_SET_INFLIGHT_LIMIT, FWK_ACT_SET_RECHECK,
    FWK_ACT_SINGLE_5G_HOLD_PACING, FWK_ACT_TXQ_SCHEDULE,
    FWK_CFG_LEGACY_FORCE_SLEEP_PENDING, FWK_CFG_LEGACY_HOST_ONLY_PS_HOLD,
    FWK_CFG_LEGACY_PERMANENT_BREAKER, FWK_CFG_LEGACY_UNORDERED_RX_PM, FWK_CFG_MLO_PS_BYPASS,
    FWK_CFG_MLO_TCF_DOZE, FWK_CFG_R16_PS_HOLD, FWK_CFG_RX_PM_SLEEP_FENCE, FWK_CFG_TCF_ENABLED,
    FWK_EAGAIN, FWK_ENODEV, FWK_EOPNOTSUPP,
    FWK_ESTALE, FWK_LINK_F_MCU_PS, FWK_LINK_F_TWT_ACTIVE, FWK_MAX_PEERS, FWK_OK,
    FWK_PS_HOLD_LEVELS, FWK_PS_VPORT_BASE, FWK_PS_VPORT_END, FWK_R16_BACKOFF_LEVELS, FWK_REASON_CONTROLLED_2G_FALLBACK,
    FWK_REASON_DUAL_SLEEP_TCF_DOZE, FWK_REASON_GRACE_ARMED, FWK_REASON_GRACE_CANCELED,
    FWK_REASON_IDM_ESCALATE_EXPIRE, FWK_REASON_IDM_ESCALATE_PENDING, FWK_REASON_IDM_ESCALATE_R16,
    FWK_REASON_IDM_FENCE_SLEEP, FWK_REASON_NONE, FWK_REASON_PS_HOLD_PROACTIVE,
    FWK_REASON_PS_HOLD_TIMEOUT_CLEAR, FWK_REASON_REVOKED_ESTALE, FWK_REASON_RX_PM_TTL_EXPIRED,
    FWK_REASON_SER_EPOCH_STALE, FWK_REASON_SINGLE_5G_HOLD_PACE, FWK_REASON_STALE_RX_PM_IGNORED,
    FWK_REASON_WAKE_DIRECT_IMMEDIATE, FWK_REASON_WAKE_DRAIN_COMPLETE,
    FWK_REASON_WAKE_DRAIN_TIMEOUT, FWK_REASON_WAKE_DRAIN_WAIT, FWK_REASON_WAKE_HOLD_DEFER,
    FWK_RX_PM_AWAKE, FWK_RX_PM_SLEEP, FWK_RX_PM_UNKNOWN,
};
use super::mlo_fsm::{
    link_effective_asleep, mlo_evaluate_woe_route, MloLinkHysteresis, MloWoeRouteState,
};

/// Minimum elapsed time (us) after an unconfirmed `rx_pm == 2` trap before a clean
/// 802.11 TX ACK may prove the STA is awake and clear phantom sleep (prevents
/// pre-sleep in-flight MPDUs completing < 3 ms after `PM=1` from false-waking).
pub const FWK_CLEAN_TX_ACK_GUARD_US: u64 = 3_000;

// ---------------------------------------------------------------------------
// Lockless Dekker `PS_HOLD` Barrier Latch (Patch 284 + Ferro Adaptive Hold)
// ---------------------------------------------------------------------------

/// Result of attempting to arm `PS_HOLD` under the Dekker barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DekkerArmOutcome {
    /// Hold was armed cleanly (`ps_hold = true`, `tx_inflight_limit > 0`).
    Armed,
    /// Hold was already active (deadline optionally extended).
    AlreadyHeld,
    /// Concurrent wake cleared `tx_inflight_limit` to 0: self-cleared `ps_hold`
    /// so an awake STA is NEVER left stranded in hold.
    AbortedByConcurrentWake { need_txq_schedule: bool },
}

/// Lockless Dekker memory-ordering latch guaranteeing that a concurrent wake
/// (`tx_inflight_limit = 0; smp_mb(); clear(PS_HOLD)`) and hold arm
/// (`ps_hold_until = u; smp_wmb(); set(PS_HOLD); smp_mb(); if tx_inflight_limit == 0 { clear(PS_HOLD) }`)
/// can NEVER leave an awake STA held.
#[repr(C)]
pub struct DekkerPsHoldLatch {
    pub tx_inflight_limit: AtomicU16,
    pub ps_hold: AtomicBool,
    pub ps_hold_until_us: AtomicU64,
    pub hold_on_count: AtomicU32,
    pub hold_wake_count: AtomicU32,
    pub hold_timeout_count: AtomicU32,
}

impl DekkerPsHoldLatch {
    pub const fn new() -> Self {
        Self {
            tx_inflight_limit: AtomicU16::new(0),
            ps_hold: AtomicBool::new(false),
            ps_hold_until_us: AtomicU64::new(0),
            hold_on_count: AtomicU32::new(0),
            hold_wake_count: AtomicU32::new(0),
            hold_timeout_count: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn reset(&self) {
        self.tx_inflight_limit.store(0, Ordering::SeqCst);
        self.ps_hold.store(false, Ordering::SeqCst);
        self.ps_hold_until_us.store(0, Ordering::SeqCst);
    }

    /// Sets a non-zero `tx_inflight_limit` when entering PS.
    #[inline]
    pub fn enter_ps_limit(&self, limit: u16) {
        self.tx_inflight_limit.store(limit, Ordering::Release);
    }

    /// Hold-arm side of the Dekker barrier (`mt76_wcid_ps_hold_set`).
    /// Never leaves `ps_hold == true` if `tx_inflight_limit` is cleared concurrently.
    pub fn try_arm(&self, until_us: u64, extend_if_held: bool) -> DekkerArmOutcome {
        let eff_until = if until_us == 0 { 1 } else { until_us };
        if self.ps_hold.load(Ordering::Acquire) {
            if extend_if_held {
                self.ps_hold_until_us.store(eff_until, Ordering::Release);
            }
            return DekkerArmOutcome::AlreadyHeld;
        }

        // Step 1: Publish deadline before setting PS_HOLD (`smp_wmb()`).
        self.ps_hold_until_us.store(eff_until, Ordering::Relaxed);
        fence(Ordering::Release);

        // Step 2: Atomically set PS_HOLD (`test_and_set_bit`).
        if self.ps_hold.swap(true, Ordering::SeqCst) {
            if extend_if_held {
                self.ps_hold_until_us.store(eff_until, Ordering::Release);
            }
            return DekkerArmOutcome::AlreadyHeld;
        }

        // Step 3: Full barrier (`smp_mb__after_atomic()`) paired with wake's `smp_mb()`.
        self.finish_arm_recheck_after_set()
    }

    /// Second half of `try_arm` (exposed for deterministic single-thread race interleaving proofs).
    pub fn finish_arm_recheck_after_set(&self) -> DekkerArmOutcome {
        fence(Ordering::SeqCst);
        if self.tx_inflight_limit.load(Ordering::Acquire) == 0 {
            let need_txq_schedule = self.ps_hold.swap(false, Ordering::SeqCst);
            return DekkerArmOutcome::AbortedByConcurrentWake { need_txq_schedule };
        }
        self.hold_on_count.fetch_add(1, Ordering::Relaxed);
        DekkerArmOutcome::Armed
    }

    /// First half of `try_arm` (publishes deadline and sets `ps_hold` before recheck).
    pub fn begin_arm_before_recheck(&self, until_us: u64) -> bool {
        let eff_until = if until_us == 0 { 1 } else { until_us };
        self.ps_hold_until_us.store(eff_until, Ordering::Relaxed);
        fence(Ordering::Release);
        !self.ps_hold.swap(true, Ordering::SeqCst)
    }

    /// Wake side of the Dekker barrier (`mt7996_mac_sta_ps_update(!dozing)` + `ps_hold_clear`).
    /// Returns `true` if `ps_hold` was cleared and caller must reschedule TXQ.
    pub fn wake_clear(&self) -> bool {
        self.begin_wake_clear_limit();
        self.finish_wake_clear_hold()
    }

    /// First half of `wake_clear`: clears `tx_inflight_limit = 0` + `smp_mb()`.
    #[inline]
    pub fn begin_wake_clear_limit(&self) {
        self.tx_inflight_limit.store(0, Ordering::Release);
        fence(Ordering::SeqCst);
    }

    /// Second half of `wake_clear`: atomically clears `ps_hold`.
    #[inline]
    pub fn finish_wake_clear_hold(&self) -> bool {
        if self.ps_hold.swap(false, Ordering::SeqCst) {
            self.hold_wake_count.fetch_add(1, Ordering::Relaxed);
            true
        } else {
            false
        }
    }

    /// Checks whether the STA is currently held at `now_us` (clearing on timeout if expired).
    pub fn is_held(&self, now_us: u64) -> bool {
        if !self.ps_hold.load(Ordering::Acquire) {
            return false;
        }
        fence(Ordering::Acquire);
        let until = self.ps_hold_until_us.load(Ordering::Relaxed);
        if until == 0 || time_after_eq_u64(now_us, until) {
            if self.ps_hold.swap(false, Ordering::SeqCst) {
                self.hold_timeout_count.fetch_add(1, Ordering::Relaxed);
            }
            return false;
        }
        true
    }

    /// Verifies the fundamental Dekker safety invariant:
    /// an awake STA (`tx_inflight_limit == 0`) can NEVER remain held (`ps_hold == true`).
    #[inline]
    pub fn invariant_holds(&self) -> bool {
        !(self.tx_inflight_limit.load(Ordering::SeqCst) == 0
            && self.ps_hold.load(Ordering::SeqCst))
    }
}

// ---------------------------------------------------------------------------
// Per-Peer Hardware Mode & Fixed-Size Peer State
// ---------------------------------------------------------------------------

/// Applied NPU hardware forwarding mode for a bound WOE child vport.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerHwMode {
    /// Direct WOE hardware TX (`r36[29] = 0`, full WOESCH rate).
    Direct = 0,
    /// Single-link 5 GHz transient hold TCF pacing (`r36[29] = 0`, `fill=8, cap=4096`).
    TcfPace5gHold = 1,
    /// Dual-sleep TCF micro-doze (`r36[29] = 0`, `fill=4..8, cap=2048..4096`, `36 ms` cap).
    TcfMicroDoze = 2,
    /// Full IDM CPU punt fence (`r36[29] = 1`).
    IdmFence = 3,
}

/// Fixed-size per-vport PS/MLO peer state (31 slots inside [`PsEngineState`]).
#[derive(Clone, Copy, Debug)]
pub struct PeerPsState {
    pub mac: [u8; 6],
    pub wcid: u16,
    pub partner_wcid: u16,
    pub generation: u32,
    pub link_gen: u32,
    pub tcf_cookie: u32,
    pub phy_idx: u8,
    pub bound: bool,
    pub mlo: bool,
    pub revoked: bool,
    pub drained: bool,
    pub wanted_asleep: bool,
    pub pending: bool,
    pub sleep_pending: bool,
    pub grace_active: bool,
    pub doze_mid_checked: bool,
    pub doze_escalate: bool,
    pub woke_from_tcf: bool,
    pub hw_target_set: bool,
    pub dmad_target_set: bool,
    pub mode_applied: PeerHwMode,

    // Monotonic microsecond timestamps & deadlines.
    pub grace_due_us: u64,
    pub due_us: u64,
    pub queued_at_us: u64,
    pub wake_at_us: u64,
    pub doze_started_us: u64,
    pub doze_deadline_us: u64,

    // Bug 1A: Recoverable exponential-backoff r16 breaker.
    pub r16_hits_in_window: u32,
    pub r16_backoff_level: u8,
    pub r16_permanent_blocked: bool,
    pub r16_cooldown_until_us: u64,
    pub clean_awake_since_us: u64,

    // Bug 1D: Bounded monotonic IDM wake drain barriers.
    pub idm_target: u64,
    pub dmad_target: u64,
    pub partner_target: u64,

    // Bug 1E: Monotonic timestamp-ordered RX-PM vs MCU PS_SYNC state.
    pub def_rx_pm: u8,
    pub def_rx_pm_ts_us: u64,
    pub def_mcu_ps: bool,
    pub def_mcu_ps_ts_us: u64,
    pub sec_rx_pm: u8,
    pub sec_rx_pm_ts_us: u64,
    pub sec_mcu_ps: bool,
    pub sec_mcu_ps_ts_us: u64,

    // Bug 2: Primary 5 GHz anti-flap hysteresis state.
    pub mlo_hyst: MloLinkHysteresis,

    // Symptom C: Proactive adaptive PS_HOLD state.
    pub ps_hold_active: bool,
    pub ps_hold_level: u8,
    pub ps_hold_until_us: u64,
    pub tx_inflight_limit: u16,
    pub ps_hold_arm_count: u32,
    pub ps_hold_wake_clear_count: u32,
    pub ps_hold_timeout_count: u32,

    // Diagnostic & proof counters.
    pub ps_changes: u32,
    pub eram_writes: u32,
    pub idm_entries: u32,
    pub tcf_doze_entries: u32,
    pub tcf_doze_wakes: u32,
    pub tcf_5g_hold_entries: u32,
    pub grace_cancels: u32,
    pub grace_expires: u32,
    pub r16_fuse_trips: u32,
    pub r16_recoveries: u32,
    pub r16_loss_events: u32,
    pub rx_pm_stale_ignored: u32,
    pub rx_pm_sleep_observed: u32,
    pub rx_pm_ttl_expired: u32,
    pub drain_completed: u32,
    pub drain_expired: u32,
    pub drain_last_us: u32,
    pub retries: u8,
}

impl PeerPsState {
    pub const fn empty() -> Self {
        Self {
            mac: [0; 6],
            wcid: 0,
            partner_wcid: u16::MAX,
            generation: 0,
            link_gen: 0,
            tcf_cookie: 0,
            phy_idx: 0,
            bound: false,
            mlo: false,
            revoked: false,
            drained: false,
            wanted_asleep: false,
            pending: false,
            sleep_pending: false,
            grace_active: false,
            doze_mid_checked: false,
            doze_escalate: false,
            woke_from_tcf: false,
            hw_target_set: false,
            dmad_target_set: false,
            mode_applied: PeerHwMode::Direct,
            grace_due_us: 0,
            due_us: 0,
            queued_at_us: 0,
            wake_at_us: 0,
            doze_started_us: 0,
            doze_deadline_us: 0,
            r16_hits_in_window: 0,
            r16_backoff_level: 0,
            r16_permanent_blocked: false,
            r16_cooldown_until_us: 0,
            clean_awake_since_us: 0,
            idm_target: 0,
            dmad_target: 0,
            partner_target: 0,
            def_rx_pm: FWK_RX_PM_UNKNOWN,
            def_rx_pm_ts_us: 0,
            def_mcu_ps: false,
            def_mcu_ps_ts_us: 0,
            sec_rx_pm: FWK_RX_PM_UNKNOWN,
            sec_rx_pm_ts_us: 0,
            sec_mcu_ps: false,
            sec_mcu_ps_ts_us: 0,
            mlo_hyst: MloLinkHysteresis::empty(),
            ps_hold_active: false,
            ps_hold_level: 0,
            ps_hold_until_us: 0,
            tx_inflight_limit: 0,
            ps_hold_arm_count: 0,
            ps_hold_wake_clear_count: 0,
            ps_hold_timeout_count: 0,
            ps_changes: 0,
            eram_writes: 0,
            idm_entries: 0,
            tcf_doze_entries: 0,
            tcf_doze_wakes: 0,
            tcf_5g_hold_entries: 0,
            grace_cancels: 0,
            grace_expires: 0,
            r16_fuse_trips: 0,
            r16_recoveries: 0,
            r16_loss_events: 0,
            rx_pm_stale_ignored: 0,
            rx_pm_sleep_observed: 0,
            rx_pm_ttl_expired: 0,
            drain_completed: 0,
            drain_expired: 0,
            drain_last_us: 0,
            retries: 0,
        }
    }

    /// Resets every field in place without creating a temporary struct on the stack.
    pub fn reset(&mut self) {
        self.mac = [0; 6];
        self.wcid = 0;
        self.partner_wcid = u16::MAX;
        self.generation = 0;
        self.link_gen = 0;
        self.tcf_cookie = 0;
        self.phy_idx = 0;
        self.bound = false;
        self.mlo = false;
        self.revoked = false;
        self.drained = false;
        self.wanted_asleep = false;
        self.pending = false;
        self.sleep_pending = false;
        self.grace_active = false;
        self.doze_mid_checked = false;
        self.doze_escalate = false;
        self.woke_from_tcf = false;
        self.hw_target_set = false;
        self.dmad_target_set = false;
        self.mode_applied = PeerHwMode::Direct;
        self.grace_due_us = 0;
        self.due_us = 0;
        self.queued_at_us = 0;
        self.wake_at_us = 0;
        self.doze_started_us = 0;
        self.doze_deadline_us = 0;
        self.r16_hits_in_window = 0;
        self.r16_backoff_level = 0;
        self.r16_permanent_blocked = false;
        self.r16_cooldown_until_us = 0;
        self.clean_awake_since_us = 0;
        self.idm_target = 0;
        self.dmad_target = 0;
        self.partner_target = 0;
        self.def_rx_pm = FWK_RX_PM_UNKNOWN;
        self.def_rx_pm_ts_us = 0;
        self.def_mcu_ps = false;
        self.def_mcu_ps_ts_us = 0;
        self.sec_rx_pm = FWK_RX_PM_UNKNOWN;
        self.sec_rx_pm_ts_us = 0;
        self.sec_mcu_ps = false;
        self.sec_mcu_ps_ts_us = 0;
        self.mlo_hyst.reset();
        self.ps_hold_active = false;
        self.ps_hold_level = 0;
        self.ps_hold_until_us = 0;
        self.tx_inflight_limit = 0;
        self.ps_hold_arm_count = 0;
        self.ps_hold_wake_clear_count = 0;
        self.ps_hold_timeout_count = 0;
        self.ps_changes = 0;
        self.eram_writes = 0;
        self.idm_entries = 0;
        self.tcf_doze_entries = 0;
        self.tcf_doze_wakes = 0;
        self.tcf_5g_hold_entries = 0;
        self.grace_cancels = 0;
        self.grace_expires = 0;
        self.r16_fuse_trips = 0;
        self.r16_recoveries = 0;
        self.r16_loss_events = 0;
        self.rx_pm_stale_ignored = 0;
        self.rx_pm_sleep_observed = 0;
        self.rx_pm_ttl_expired = 0;
        self.drain_completed = 0;
        self.drain_expired = 0;
        self.drain_last_us = 0;
        self.retries = 0;
    }

    #[inline]
    pub const fn is_tcf_paced(&self) -> bool {
        matches!(
            self.mode_applied,
            PeerHwMode::TcfMicroDoze | PeerHwMode::TcfPace5gHold
        )
    }
}

// ---------------------------------------------------------------------------
// Caller-Provided Zero-Alloc Fixed-Size PS Engine State
// ---------------------------------------------------------------------------

/// Caller-owned zero-alloc PS engine holding `[PeerPsState; 31]` (vports `16..47`).
///
/// Kernel callers MUST allocate this in `mt7996_zte_woe_ctx` (heap/devm) and initialize
/// it via [`PsEngineState::init_in_place`] so stack frames stay well below 512 bytes.
pub struct PsEngineState {
    pub cfg: FwkConfig,
    pub ser_epoch: u32,
    pub tcf_generation: u32,
    pub doze_active: u16,
    pub stopped: bool,
    pub stale_epoch_drops: u32,
    pub peers: [PeerPsState; FWK_MAX_PEERS],
}

impl PsEngineState {
    /// Const initializer suitable for `static` storage or test harnesses.
    /// In kernel functions, prefer [`Self::init_in_place`] to avoid large stack frames.
    pub const fn new_const(cfg: FwkConfig) -> Self {
        Self {
            cfg,
            ser_epoch: 1,
            tcf_generation: 0,
            doze_active: 0,
            stopped: false,
            stale_epoch_drops: 0,
            peers: [PeerPsState::empty(); FWK_MAX_PEERS],
        }
    }

    /// Initializes the entire 31-peer engine in place with minimal stack usage (`<= 128 B`).
    pub fn init_in_place(&mut self, cfg: FwkConfig) {
        self.cfg = cfg;
        self.ser_epoch = 1;
        self.tcf_generation = 0;
        self.doze_active = 0;
        self.stopped = false;
        self.stale_epoch_drops = 0;
        let mut i = 0usize;
        while i < FWK_MAX_PEERS {
            if let Some(slot) = self.peers.get_mut(i) {
                slot.reset();
            }
            i += 1;
        }
    }

    #[inline]
    pub const fn vport_to_idx(vport: u8) -> Option<usize> {
        if vport >= FWK_PS_VPORT_BASE && vport < FWK_PS_VPORT_END {
            Some((vport - FWK_PS_VPORT_BASE) as usize)
        } else {
            None
        }
    }

    #[inline]
    pub fn peer(&self, vport: u8) -> Option<&PeerPsState> {
        let idx = Self::vport_to_idx(vport)?;
        self.peers.get(idx)
    }

    #[inline]
    pub fn peer_mut(&mut self, vport: u8) -> Option<&mut PeerPsState> {
        let idx = Self::vport_to_idx(vport)?;
        self.peers.get_mut(idx)
    }

    /// Binds a dedicated child WOE vport (`16..47`) to a station WCID.
    pub fn bind_peer(
        &mut self,
        vport: u8,
        wcid: u16,
        phy_idx: u8,
        mac: [u8; 6],
        mlo: bool,
        generation: u32,
        start_fenced: bool,
        now_us: u64,
    ) -> bool {
        if self.stopped {
            return false;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return false;
        };
        let was_doze = match self.peers.get(idx) {
            Some(p) => p.mode_applied == PeerHwMode::TcfMicroDoze,
            None => return false,
        };
        if was_doze && self.doze_active > 0 {
            self.doze_active -= 1;
        }

        let next_cookie = {
            let c = self.tcf_generation.wrapping_add(1);
            if c == 0 {
                1
            } else {
                c
            }
        };
        self.tcf_generation = next_cookie;

        let Some(peer) = self.peers.get_mut(idx) else {
            return false;
        };
        peer.reset();
        peer.bound = true;
        peer.wcid = wcid;
        peer.phy_idx = phy_idx;
        peer.mac = mac;
        peer.mlo = mlo;
        peer.generation = generation;
        peer.tcf_cookie = next_cookie;
        let fenced = start_fenced && !self.cfg.has_flag(FWK_CFG_MLO_PS_BYPASS);
        peer.mode_applied = if fenced {
            PeerHwMode::IdmFence
        } else {
            PeerHwMode::Direct
        };
        peer.wanted_asleep = fenced;
        peer.clean_awake_since_us = if fenced { 0 } else { now_us };
        true
    }

    /// Unbinds a child WOE vport if WCID and MAC match.
    pub fn unbind_peer(&mut self, vport: u8, wcid: u16, mac: [u8; 6]) -> bool {
        let Some(idx) = Self::vport_to_idx(vport) else {
            return false;
        };
        let Some(peer) = self.peers.get_mut(idx) else {
            return false;
        };
        if peer.wcid != wcid || peer.mac != mac {
            return false;
        }
        if peer.mode_applied == PeerHwMode::TcfMicroDoze && self.doze_active > 0 {
            self.doze_active -= 1;
        }
        peer.reset();
        true
    }

    /// Stops PS processing on SER entry and synchronizes `ser_epoch`.
    pub fn stop_for_ser(&mut self, new_ser_epoch: u32) {
        self.stopped = true;
        self.ser_epoch = new_ser_epoch;
        self.doze_active = 0;
        let mut i = 0usize;
        while i < FWK_MAX_PEERS {
            if let Some(peer) = self.peers.get_mut(i) {
                if peer.is_tcf_paced() {
                    // During TCF doze/pace, NPU r36[29] was 0 and TCF SER restores WOESCH RAM.
                    peer.mode_applied = PeerHwMode::Direct;
                    peer.wanted_asleep = false;
                    peer.sleep_pending = false;
                    peer.pending = false;
                }
                peer.grace_active = false;
                peer.doze_mid_checked = false;
                peer.doze_escalate = false;
                peer.doze_started_us = 0;
                peer.doze_deadline_us = 0;
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.tx_inflight_limit = 0;
                peer.mlo_hyst.reset_timers();
            }
            i += 1;
        }
    }

    /// Resumes PS processing after L1 SER recovery, queueing wake sync for still-fenced peers.
    pub fn resume_after_ser(&mut self, new_ser_epoch: u32, now_us: u64) {
        self.stopped = false;
        self.ser_epoch = new_ser_epoch;
        let mut i = 0usize;
        while i < FWK_MAX_PEERS {
            if let Some(peer) = self.peers.get_mut(i) {
                peer.grace_active = false;
                if !peer.bound {
                    i += 1;
                    continue;
                }
                peer.def_rx_pm = FWK_RX_PM_UNKNOWN;
                peer.sec_rx_pm = FWK_RX_PM_UNKNOWN;
                peer.def_mcu_ps = false;
                peer.sec_mcu_ps = false;
                if peer.wanted_asleep
                    || peer.mode_applied != PeerHwMode::Direct
                    || peer.sleep_pending
                {
                    peer.sleep_pending = false;
                    peer.hw_target_set = false;
                    peer.dmad_target_set = false;
                    peer.wanted_asleep = false;
                    peer.pending = true;
                    peer.due_us = now_us;
                    peer.wake_at_us = now_us;
                    peer.queued_at_us = now_us;
                    peer.retries = 0;
                }
            }
            i += 1;
        }
    }

    /// Merges the peer's timestamp-ordered RX-PM / MCU PS state onto a snapshot copy
    /// so `mlo_evaluate_woe_route` always sees consistent, non-stale per-link state.
    #[inline]
    fn overlay_link_ps(
        src: &FwkLinkSnap,
        rx_pm: u8,
        rx_pm_ts_us: u64,
        mcu_ps: bool,
        mcu_ps_ts_us: u64,
        legacy: bool,
    ) -> FwkLinkSnap {
        let mut l = *src;
        if mcu_ps_ts_us != 0 {
            if mcu_ps {
                l.flags |= FWK_LINK_F_MCU_PS;
            } else {
                l.flags &= !FWK_LINK_F_MCU_PS;
            }
            l.mcu_ps_ts_us = mcu_ps_ts_us;
        }
        if rx_pm_ts_us != 0 || mcu_ps_ts_us != 0 || (legacy && rx_pm != FWK_RX_PM_UNKNOWN) {
            l.rx_pm = rx_pm;
            l.rx_pm_ts_us = rx_pm_ts_us;
        }
        l
    }

    /// Auto-expires unconfirmed `rx_pm == 2` once `rx_pm_ttl_us` (`120_000 us`) has elapsed.
    ///
    /// Returns `(ttl_expired, def_cleared, sec_cleared)`:
    /// - If `def_mcu_ps` (or `sec_mcu_ps`) is already `true`, clears the redundant `rx_pm == 2`
    ///   silently (`def_cleared`/`sec_cleared = true` so C `link->woe_rx_pm` stays in sync)
    ///   WITHOUT incrementing `rx_pm_ttl_expired` and WITHOUT returning `ttl_expired = true`.
    /// - Otherwise, if `rx_pm == 2` is stale vs MCU sync or past `rx_pm_ttl_us`, clears it,
    ///   increments `rx_pm_ttl_expired`, and returns `ttl_expired = true`.
    fn expire_stale_rx_pm(
        cfg: &FwkConfig,
        peer: &mut PeerPsState,
        now_us: u64,
    ) -> (bool, bool, bool) {
        if cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM) || cfg.rx_pm_ttl_us == 0 {
            return (false, false, false);
        }
        let ttl = cfg.rx_pm_ttl_us as u64;
        let mut expired = false;
        let mut def_cleared = false;
        let mut sec_cleared = false;

        if peer.def_rx_pm == FWK_RX_PM_SLEEP {
            if peer.def_mcu_ps {
                peer.def_rx_pm = FWK_RX_PM_UNKNOWN;
                def_cleared = true;
            } else {
                let stale_vs_mcu = peer.def_mcu_ps_ts_us != 0
                    && time_before_u64(peer.def_rx_pm_ts_us, peer.def_mcu_ps_ts_us);
                let ttl_hit = peer.def_rx_pm_ts_us != 0
                    && elapsed_u64(now_us, peer.def_rx_pm_ts_us) >= ttl;
                if stale_vs_mcu || ttl_hit {
                    peer.def_rx_pm = FWK_RX_PM_UNKNOWN;
                    peer.rx_pm_ttl_expired = peer.rx_pm_ttl_expired.saturating_add(1);
                    expired = true;
                    def_cleared = true;
                }
            }
        }
        if peer.sec_rx_pm == FWK_RX_PM_SLEEP {
            if peer.sec_mcu_ps {
                peer.sec_rx_pm = FWK_RX_PM_UNKNOWN;
                sec_cleared = true;
            } else {
                let stale_vs_mcu = peer.sec_mcu_ps_ts_us != 0
                    && time_before_u64(peer.sec_rx_pm_ts_us, peer.sec_mcu_ps_ts_us);
                let ttl_hit = peer.sec_rx_pm_ts_us != 0
                    && elapsed_u64(now_us, peer.sec_rx_pm_ts_us) >= ttl;
                if stale_vs_mcu || ttl_hit {
                    peer.sec_rx_pm = FWK_RX_PM_UNKNOWN;
                    peer.rx_pm_ttl_expired = peer.rx_pm_ttl_expired.saturating_add(1);
                    expired = true;
                    sec_cleared = true;
                }
            }
        }
        (expired, def_cleared, sec_cleared)
    }

    /// Computes whether the peer is currently asleep (combining MLO route evaluation and
    /// non-MLO link PS state).
    fn evaluate_effective_sleep(
        cfg: &FwkConfig,
        peer: &mut PeerPsState,
        sta: &FwkStaSnap,
        setup_sleep_hint: bool,
        now_us: u64,
    ) -> (bool, MloWoeRouteState, bool, u64) {
        let legacy = cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM);
        let mut eff_sta = *sta;
        eff_sta.def = Self::overlay_link_ps(
            &sta.def,
            peer.def_rx_pm,
            peer.def_rx_pm_ts_us,
            peer.def_mcu_ps,
            peer.def_mcu_ps_ts_us,
            legacy,
        );
        if sta.has_sec != 0 {
            eff_sta.sec = Self::overlay_link_ps(
                &sta.sec,
                peer.sec_rx_pm,
                peer.sec_rx_pm_ts_us,
                peer.sec_mcu_ps,
                peer.sec_mcu_ps_ts_us,
                legacy,
            );
        }

        if peer.mlo {
            if cfg.has_flag(FWK_CFG_MLO_PS_BYPASS) {
                return (false, MloWoeRouteState::DirectAwake, false, 0);
            }
            let eval = mlo_evaluate_woe_route(
                &mut peer.mlo_hyst,
                cfg,
                &eff_sta,
                setup_sleep_hint,
                now_us,
            );
            let asleep = match eval.state {
                MloWoeRouteState::DirectAwake | MloWoeRouteState::Controlled2gFallback => false,
                MloWoeRouteState::Hold5gSingleSleepPace
                | MloWoeRouteState::DualSleep
                | MloWoeRouteState::Blocked => true,
            };
            (asleep, eval.state, eval.pace_allowed != 0, eval.hold_5g_deadline_us)
        } else {
            let asleep = setup_sleep_hint || link_effective_asleep(&eff_sta.def, now_us, cfg);
            if asleep {
                (true, MloWoeRouteState::Blocked, false, 0)
            } else {
                (false, MloWoeRouteState::DirectAwake, false, 0)
            }
        }
    }

    /// Clamps `out.next_due_us` to the earlier of its current deadline and `due_us`,
    /// preserving `0` (immediate dispatch) whenever `FWK_ACT_SCHEDULE_WORK` is already set.
    #[inline]
    fn schedule_out_at(out: &mut FwkPsAction, due_us: u64) {
        if !out.has_flag(FWK_ACT_SCHEDULE_WORK) {
            out.next_due_us = due_us;
            out.action_flags |= FWK_ACT_SCHEDULE_WORK;
        } else if out.next_due_us != 0
            && (due_us == 0 || time_before_u64(due_us, out.next_due_us))
        {
            out.next_due_us = due_us;
        }
    }

    /// Clamps `out.next_due_us` (when `FWK_ACT_SCHEDULE_WORK` is set) so an event
    /// never pushes back an earlier active `peer.pending` (`peer.due_us`) or
    /// `peer.ps_hold_active` (`peer.ps_hold_until_us`) deadline on the shared hrtimer.
    #[inline]
    fn clamp_out_due_to_peer(peer: &PeerPsState, out: &mut FwkPsAction) {
        if !out.has_flag(FWK_ACT_SCHEDULE_WORK) {
            return;
        }
        if peer.pending {
            Self::schedule_out_at(out, peer.due_us);
        }
        if peer.ps_hold_active && peer.ps_hold_until_us != 0 {
            Self::schedule_out_at(out, peer.ps_hold_until_us);
        }
    }

    /// Bug 1E: Monotonic-timestamp-ordered RX-PM observation from CPU0 `mt7996_mac_fill_rx`.
    /// Rejects CPU0 traps older than the latest CPU1 MCU `PS_SYNC`, respects TWT exclusion,
    /// and arms the `120_000 us` TTL check against WOE RX bypass phantom sleep.
    pub fn on_rx_pm_observe(
        &mut self,
        vport: u8,
        is_sec_link: bool,
        pm_val: u8,
        obs_ts_us: u64,
        now_us: u64,
        sta: &FwkStaSnap,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || sta.ser_epoch != self.ser_epoch {
            self.stale_epoch_drops = self.stale_epoch_drops.saturating_add(1);
            out.reason_code = FWK_REASON_SER_EPOCH_STALE;
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let cfg = self.cfg;
        let legacy = cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM);

        // TWT sleep exclusion (Patch 281).
        let link_snap = if is_sec_link { &sta.sec } else { &sta.def };
        if pm_val == FWK_RX_PM_SLEEP && link_snap.has_flag(FWK_LINK_F_TWT_ACTIVE) {
            return;
        }

        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        let (cur_rx_pm, cur_rx_ts, cur_mcu_ts) = if is_sec_link {
            (
                &mut peer.sec_rx_pm,
                &mut peer.sec_rx_pm_ts_us,
                peer.sec_mcu_ps_ts_us,
            )
        } else {
            (
                &mut peer.def_rx_pm,
                &mut peer.def_rx_pm_ts_us,
                peer.def_mcu_ps_ts_us,
            )
        };

        if !legacy {
            // Reject stale CPU0 trap older than latest CPU1 MCU PS_SYNC or older RX trap.
            if (cur_mcu_ts != 0 && time_before_u64(obs_ts_us, cur_mcu_ts))
                || (*cur_rx_ts != 0 && time_before_u64(obs_ts_us, *cur_rx_ts))
            {
                peer.rx_pm_stale_ignored = peer.rx_pm_stale_ignored.saturating_add(1);
                out.reason_code = FWK_REASON_STALE_RX_PM_IGNORED;
                return;
            }

            // OEM-aligned default under WOE RRO 3.1 (`FWK_CFG_RX_PM_SLEEP_FENCE` OFF):
            // - `pm_val == 2` is observed/counted only (never sets def/sec rx_pm to sleep,
            //   never triggers IdmFence/TcfMicroDoze/PS_HOLD/tx_inflight_limit/120ms TTL).
            // - `pm_val == 1` may still opportunistically clear stale PS_HOLD if active.
            // - Authoritative MCU PS_SYNC (Tag 2) remains the sole driver of sleep/wake.
            if !cfg.has_flag(FWK_CFG_RX_PM_SLEEP_FENCE) {
                if pm_val == FWK_RX_PM_SLEEP {
                    peer.rx_pm_sleep_observed = peer.rx_pm_sleep_observed.saturating_add(1);
                    return;
                }
                if pm_val == FWK_RX_PM_AWAKE {
                    *cur_rx_pm = FWK_RX_PM_AWAKE;
                    *cur_rx_ts = if obs_ts_us == 0 { 1 } else { obs_ts_us };
                    peer.ps_hold_level = 0;
                    if peer.ps_hold_active {
                        peer.ps_hold_active = false;
                        peer.ps_hold_until_us = 0;
                        peer.ps_hold_wake_clear_count =
                            peer.ps_hold_wake_clear_count.saturating_add(1);
                        out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
                    }
                    Self::clamp_out_due_to_peer(peer, out);
                }
                return;
            }
        }

        *cur_rx_pm = pm_val;
        *cur_rx_ts = if obs_ts_us == 0 { 1 } else { obs_ts_us };

        // Clear PS_HOLD and reset backoff level immediately on observed PM=0 awake frame (Patch 284).
        if pm_val == FWK_RX_PM_AWAKE {
            peer.ps_hold_level = 0;
            if peer.ps_hold_active {
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
                out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
            }
        }

        self.process_ps_edge_idx(idx, false, now_us, sta, out);

        // Ensure TTL timer fires at `obs_ts_us + rx_pm_ttl_us` even under WOE RX bypass,
        // unless redundant `rx_pm == 2` was already cleared because MCU PS is active.
        if !legacy && pm_val == FWK_RX_PM_SLEEP && cfg.rx_pm_ttl_us > 0 {
            let still_sleep = self.peers.get(idx).map_or(false, |p| {
                if is_sec_link {
                    p.sec_rx_pm == FWK_RX_PM_SLEEP
                } else {
                    p.def_rx_pm == FWK_RX_PM_SLEEP
                }
            });
            if still_sleep {
                let ttl_due = obs_ts_us.wrapping_add(cfg.rx_pm_ttl_us as u64);
                if let Some(p) = self.peers.get_mut(idx) {
                    if !p.pending || p.due_us == 0 || time_before_u64(ttl_due, p.due_us) {
                        p.pending = true;
                        p.due_us = ttl_due;
                    }
                    Self::schedule_out_at(out, ttl_due);
                    Self::clamp_out_due_to_peer(p, out);
                }
            }
        }
        if let Some(p) = self.peers.get(idx) {
            Self::clamp_out_due_to_peer(p, out);
        }
    }

    /// Bug 1E: Authoritative CPU1 MCU `PS_SYNC` transition (Tag 2 bitmap / Tag 0/1).
    pub fn on_mcu_ps_sync(
        &mut self,
        vport: u8,
        is_sec_link: bool,
        mcu_asleep: bool,
        sync_ts_us: u64,
        now_us: u64,
        sta: &FwkStaSnap,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || sta.ser_epoch != self.ser_epoch {
            self.stale_epoch_drops = self.stale_epoch_drops.saturating_add(1);
            out.reason_code = FWK_REASON_SER_EPOCH_STALE;
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let legacy = self.cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM);
        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        let (cur_mcu, cur_mcu_ts, cur_rx_pm, cur_rx_ts) = if is_sec_link {
            (
                &mut peer.sec_mcu_ps,
                &mut peer.sec_mcu_ps_ts_us,
                &mut peer.sec_rx_pm,
                &mut peer.sec_rx_pm_ts_us,
            )
        } else {
            (
                &mut peer.def_mcu_ps,
                &mut peer.def_mcu_ps_ts_us,
                &mut peer.def_rx_pm,
                &mut peer.def_rx_pm_ts_us,
            )
        };

        if !legacy && *cur_mcu_ts != 0 && time_before_u64(sync_ts_us, *cur_mcu_ts) {
            return;
        }

        let eff_ts = if sync_ts_us == 0 { 1 } else { sync_ts_us };
        *cur_mcu = mcu_asleep;
        *cur_mcu_ts = eff_ts;

        // MCU PS_SYNC supersedes older RX-PM observations.
        if legacy || *cur_rx_ts == 0 || time_after_eq_u64(eff_ts, *cur_rx_ts) {
            *cur_rx_pm = FWK_RX_PM_UNKNOWN;
        }

        let hint = !is_sec_link && mcu_asleep;
        self.process_ps_edge_idx(idx, hint, now_us, sta, out);
    }

    /// Protocol-pure 802.11 ACK proof clearing unconfirmed `rx_pm == 2` phantom sleep
    /// caused by WOE RX RRO 3.1 bypassing CPU0 `mt7996_mac_fill_rx`.
    ///
    /// Preconditions (all must hold, otherwise instant no-op):
    /// - Peer is bound, `!self.stopped`, matching `ser_epoch`, and `!legacy_unordered_rx_pm`.
    /// - Target link holds unconfirmed `rx_pm == FWK_RX_PM_SLEEP`, `!mcu_ps`, `rx_pm_ts_us != 0`.
    /// - Guard window elapsed: `elapsed_u64(now_us, rx_pm_ts_us) >= FWK_CLEAN_TX_ACK_GUARD_US`
    ///   (3 ms guard so pre-sleep in-flight MPDUs cannot false-wake a truly sleeping STA).
    pub fn on_clean_tx_ack(
        &mut self,
        vport: u8,
        is_sec_link: bool,
        now_us: u64,
        sta: &FwkStaSnap,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || sta.ser_epoch != self.ser_epoch {
            self.stale_epoch_drops = self.stale_epoch_drops.saturating_add(1);
            out.reason_code = FWK_REASON_SER_EPOCH_STALE;
            return;
        }
        let cfg = self.cfg;
        if cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM) {
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        let (link_rx_pm, link_rx_ts, eff_mcu_ps, clr_flag) = if is_sec_link {
            let mcu = if peer.sec_mcu_ps_ts_us != 0 {
                peer.sec_mcu_ps
            } else {
                sta.sec.has_flag(FWK_LINK_F_MCU_PS)
            };
            (
                peer.sec_rx_pm,
                peer.sec_rx_pm_ts_us,
                mcu,
                FWK_ACT_CLEAR_SEC_RX_PM,
            )
        } else {
            let mcu = if peer.def_mcu_ps_ts_us != 0 {
                peer.def_mcu_ps
            } else {
                sta.def.has_flag(FWK_LINK_F_MCU_PS)
            };
            (
                peer.def_rx_pm,
                peer.def_rx_pm_ts_us,
                mcu,
                FWK_ACT_CLEAR_DEF_RX_PM,
            )
        };

        if link_rx_pm != FWK_RX_PM_SLEEP || eff_mcu_ps || link_rx_ts == 0 {
            return;
        }
        if elapsed_u64(now_us, link_rx_ts) < FWK_CLEAN_TX_ACK_GUARD_US {
            return;
        }

        // Clear `rx_pm` before `evaluate_effective_sleep` while keeping `*_rx_pm_ts_us != 0`
        // so `overlay_link_ps` overrides any stale `rx_pm == 2` inside `sta` without a second
        // stack copy of `FwkStaSnap`, then zero `*_rx_pm_ts_us` immediately after.
        if is_sec_link {
            peer.sec_rx_pm = FWK_RX_PM_UNKNOWN;
        } else {
            peer.def_rx_pm = FWK_RX_PM_UNKNOWN;
        }
        out.action_flags |= clr_flag;

        let (live_asleep, _route_state, _pace_ok, _hold_dl) =
            Self::evaluate_effective_sleep(&cfg, peer, sta, false, now_us);

        if is_sec_link {
            peer.sec_rx_pm_ts_us = 0;
        } else {
            peer.def_rx_pm_ts_us = 0;
        }

        if !live_asleep && peer.wanted_asleep {
            if peer.grace_active {
                peer.grace_cancels = peer.grace_cancels.saturating_add(1);
            }
            peer.wanted_asleep = false;
            peer.grace_active = false;
            peer.grace_due_us = 0;
            peer.sleep_pending = false;
            peer.wake_at_us = now_us;
            peer.queued_at_us = now_us;
            peer.woke_from_tcf = peer.is_tcf_paced();
            peer.doze_escalate = false;
            peer.hw_target_set = false;
            peer.dmad_target_set = false;
            peer.retries = 0;
            peer.tx_inflight_limit = 0;
            peer.ps_hold_level = 0;
            if peer.ps_hold_active {
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
            }
            peer.pending = true;
            peer.due_us = now_us;
            out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT
                | FWK_ACT_CLEAR_PS_HOLD
                | FWK_ACT_TXQ_SCHEDULE
                | FWK_ACT_CLEAR_RECHECK;
            out.reason_code = FWK_REASON_WAKE_DIRECT_IMMEDIATE;
            Self::schedule_out_at(out, now_us);
        }

        Self::clamp_out_due_to_peer(peer, out);
    }

    /// General PS edge entry point (syncs from `FwkStaSnap` when direct RX/MCU hooks aren't used).
    pub fn on_ps_event(
        &mut self,
        vport: u8,
        setup_sleep_hint: bool,
        now_us: u64,
        sta: &FwkStaSnap,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || sta.ser_epoch != self.ser_epoch {
            self.stale_epoch_drops = self.stale_epoch_drops.saturating_add(1);
            out.reason_code = FWK_REASON_SER_EPOCH_STALE;
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        self.process_ps_edge_idx(idx, setup_sleep_hint, now_us, sta, out);
    }

    /// Internal PS edge dispatcher shared by `on_rx_pm_observe`, `on_mcu_ps_sync`, and `on_ps_event`.
    fn process_ps_edge_idx(
        &mut self,
        idx: usize,
        setup_sleep_hint: bool,
        now_us: u64,
        sta: &FwkStaSnap,
        out: &mut FwkPsAction,
    ) {
        let cfg = self.cfg;
        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        let (_ttl_expired, def_rx_cleared, sec_rx_cleared) =
            Self::expire_stale_rx_pm(&cfg, peer, now_us);
        if def_rx_cleared {
            out.action_flags |= FWK_ACT_CLEAR_DEF_RX_PM;
        }
        if sec_rx_cleared {
            out.action_flags |= FWK_ACT_CLEAR_SEC_RX_PM;
        }
        let (asleep, route_state, _pace_ok, _hold_deadline) =
            Self::evaluate_effective_sleep(&cfg, peer, sta, setup_sleep_hint, now_us);

        // Bug 1B fix: If a wake arrives during the undispatched MLO grace window,
        // cancel cleanly with ZERO ERAM writes and ZERO forced `sleep_pending`!
        if !asleep && peer.grace_active {
            peer.grace_active = false;
            peer.grace_due_us = 0;
            peer.wanted_asleep = false;
            peer.sleep_pending = false;
            peer.pending = false;
            peer.grace_cancels = peer.grace_cancels.saturating_add(1);
            peer.tx_inflight_limit = 0;
            peer.ps_hold_level = 0;
            if peer.ps_hold_active {
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
                out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
            }
            out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT | FWK_ACT_CLEAR_RECHECK;
            out.reason_code = FWK_REASON_GRACE_CANCELED;
            return;
        }

        // If already in Direct and newly entering sleep on an MLO STA with
        // `ps_grace_us > 0`, arm bounce grace instead of forcing an immediate ERAM write or
        // `sleep_pending`. All non-MLO STAs (2.4G and 5G) bypass grace (`0 us`) and fence straight to IDM.
        if asleep
            && peer.mlo
            && peer.mode_applied == PeerHwMode::Direct
            && !peer.wanted_asleep
            && !peer.grace_active
            && cfg.ps_grace_us > 0
            && !cfg.has_flag(FWK_CFG_LEGACY_FORCE_SLEEP_PENDING)
        {
            let grace_due = now_us.wrapping_add(cfg.ps_grace_us as u64);
            peer.grace_active = true;
            peer.grace_due_us = grace_due;
            peer.wanted_asleep = true;
            peer.pending = true;
            peer.due_us = grace_due;
            peer.queued_at_us = now_us;
            peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
            out.tx_inflight_limit = cfg.ps_tx_inflight_limit;
            out.next_due_us = grace_due;
            out.action_flags |=
                FWK_ACT_SET_INFLIGHT_LIMIT | FWK_ACT_SCHEDULE_WORK | FWK_ACT_SET_RECHECK;
            out.reason_code = FWK_REASON_GRACE_ARMED;
            return;
        }

        if peer.wanted_asleep == asleep {
            // Ensure sleep always bounds MT7993 PLE (e.g. if bound while already asleep),
            // without ever clobbering an active single-frame TIM probe (`tx_inflight_limit == 1`).
            if asleep && peer.tx_inflight_limit == 0 {
                peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
                out.tx_inflight_limit = cfg.ps_tx_inflight_limit;
                out.action_flags |= FWK_ACT_SET_INFLIGHT_LIMIT;
            }
            // Even if wanted didn't flip, escalate immediately if TCF doze lost eligibility.
            if asleep
                && peer.mode_applied == PeerHwMode::TcfMicroDoze
                && (peer.doze_escalate
                    || peer.r16_permanent_blocked
                    || route_state == MloWoeRouteState::Blocked)
            {
                peer.pending = true;
                peer.due_us = now_us;
                Self::schedule_out_at(out, now_us);
            }
            Self::clamp_out_due_to_peer(peer, out);
            return;
        }

        // Edge changed.
        if asleep {
            if cfg.has_flag(FWK_CFG_LEGACY_FORCE_SLEEP_PENDING) {
                // Legacy v6.5.0 Bug 1B: forces ERAM IDM round-trip even if wake races!
                peer.sleep_pending = true;
            }
            // Normal sleep bounds MT7993 PLE via `MT_PS_TX_LIMIT` ONLY — NEVER arm
            // `PS_HOLD` proactively when `r16 == 0`, so MT7993 WM sets 802.11 Beacon TIM.
            if peer.tx_inflight_limit == 0 {
                peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
            }
            out.tx_inflight_limit = peer.tx_inflight_limit;
            out.action_flags |= FWK_ACT_SET_INFLIGHT_LIMIT | FWK_ACT_SET_RECHECK;
        } else {
            // Waking up: enforce Dekker wake ordering (`tx_inflight_limit = 0` -> `CLEAR_PS_HOLD`).
            peer.wake_at_us = now_us;
            peer.doze_escalate = false;
            peer.woke_from_tcf = peer.is_tcf_paced();
            peer.tx_inflight_limit = 0;
            peer.ps_hold_level = 0;
            if peer.ps_hold_active {
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
                out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
            }
            out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT | FWK_ACT_CLEAR_RECHECK;
        }

        peer.hw_target_set = false;
        peer.dmad_target_set = false;
        peer.wanted_asleep = asleep;
        peer.pending = true;
        peer.due_us = now_us;
        peer.queued_at_us = now_us;
        peer.retries = 0;
        Self::schedule_out_at(out, now_us);
        Self::clamp_out_due_to_peer(peer, out);
    }

    /// Bug 1A + Symptom C: Reports `v7 stat=3 reason=16` zero-attempt TX_FREE completions
    /// from BOTH `hw_free` and `host_free` sources.
    pub fn on_r16_loss(
        &mut self,
        vport: u8,
        now_us: u64,
        hw_free_count: u32,
        host_free_count: u32,
        r16_headers: u32,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || r16_headers == 0 {
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let cfg = self.cfg;
        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        peer.r16_loss_events = peer.r16_loss_events.saturating_add(r16_headers);

        // OEM-aligned default (`FWK_CFG_R16_PS_HOLD` OFF): record telemetry counters ONLY —
        // never arm 40/80/160 ms PS_HOLD, never switch to 1-frame TIM probe, and never force
        // IdmFence escalation.
        if !cfg.has_flag(FWK_CFG_R16_PS_HOLD) && !cfg.has_flag(FWK_CFG_LEGACY_HOST_ONLY_PS_HOLD) {
            return;
        }

        peer.clean_awake_since_us = 0;

        // 1. Bug 1A: Recoverable exponential-backoff TCF doze breaker (vs Legacy permanent fuse).
        if peer.is_tcf_paced() && peer.wanted_asleep && !peer.doze_escalate {
            peer.r16_hits_in_window = peer.r16_hits_in_window.saturating_add(r16_headers);
            if peer.r16_hits_in_window >= cfg.tcf_doze_r16_max {
                peer.doze_escalate = true;
                peer.r16_fuse_trips = peer.r16_fuse_trips.saturating_add(1);
                if cfg.has_flag(FWK_CFG_LEGACY_PERMANENT_BREAKER) {
                    // Legacy v6.5.0 Bug 1A: permanent one-shot disable for entire association!
                    peer.r16_permanent_blocked = true;
                    peer.r16_cooldown_until_us =
                        now_us.wrapping_add(cfg.r16_backoff_us[0] as u64);
                } else {
                    // Ferro fix: recoverable exponential backoff 80ms -> 200ms -> 500ms -> 2000ms.
                    let lvl = (peer.r16_backoff_level as usize).min(FWK_R16_BACKOFF_LEVELS - 1);
                    let backoff = cfg.r16_backoff_us[lvl];
                    peer.r16_backoff_level = peer
                        .r16_backoff_level
                        .saturating_add(1)
                        .min((FWK_R16_BACKOFF_LEVELS - 1) as u8);
                    peer.r16_cooldown_until_us = now_us.wrapping_add(backoff as u64);
                }
                peer.pending = true;
                peer.due_us = now_us;
                out.next_due_us = now_us;
                out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                out.reason_code = FWK_REASON_IDM_ESCALATE_R16;
            }
        }

        // 2. Symptom C: Proactive PS_HOLD on BOTH hw_free and host_free r16 bursts.
        if cfg.has_flag(FWK_CFG_LEGACY_HOST_ONLY_PS_HOLD) {
            // Legacy v6.5.0 Symptom C: ignores hw_free r16 and requires host_free + inflight_limit!
            if host_free_count > 0 && peer.tx_inflight_limit > 0 && !peer.ps_hold_active {
                let dur = cfg.ps_hold_backoff_us[0];
                let until = now_us.wrapping_add(dur as u64);
                peer.ps_hold_active = true;
                peer.ps_hold_until_us = until;
                peer.ps_hold_arm_count = peer.ps_hold_arm_count.saturating_add(1);
                out.ps_hold_until_us = until;
                out.action_flags |= FWK_ACT_ARM_PS_HOLD;
                if out.reason_code == FWK_REASON_NONE {
                    out.reason_code = FWK_REASON_PS_HOLD_PROACTIVE;
                }
            }
        } else if hw_free_count > 0 || host_free_count > 0 {
            // Ferro fix: proactively arm/extend PS_HOLD for BOTH hw_free and host_free r16!
            if peer.tx_inflight_limit == 0 && (peer.wanted_asleep || peer.mode_applied != PeerHwMode::Direct) {
                peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
                out.tx_inflight_limit = cfg.ps_tx_inflight_limit;
                out.action_flags |= FWK_ACT_SET_INFLIGHT_LIMIT;
            }
            if peer.tx_inflight_limit > 0 {
                let lvl = (peer.ps_hold_level as usize).min(FWK_PS_HOLD_LEVELS - 1);
                let dur = cfg.ps_hold_backoff_us[lvl];
                let until = now_us.wrapping_add(dur as u64);
                if !peer.ps_hold_active {
                    peer.ps_hold_arm_count = peer.ps_hold_arm_count.saturating_add(1);
                }
                peer.ps_hold_active = true;
                peer.ps_hold_until_us = until;
                out.ps_hold_until_us = until;
                out.action_flags |= FWK_ACT_ARM_PS_HOLD;
                Self::schedule_out_at(out, until);
                Self::clamp_out_due_to_peer(peer, out);
                if out.reason_code == FWK_REASON_NONE {
                    out.reason_code = FWK_REASON_PS_HOLD_PROACTIVE;
                }
            }
        }
    }

    /// Symptom C + TIM safety: Handles `PS_HOLD` timer expiration with a single-frame
    /// TIM probe (`tx_inflight_limit = 1`) and adaptive backoff (`40ms -> 80ms -> 160ms`).
    ///
    /// While the STA remains asleep in Ferro mode, releases `PS_HOLD` capped to 1 frame
    /// so MT7993 WM can set the 802.11 Beacon TIM bit (avoiding permanent TIM starvation)
    /// without leaking an 8-frame storm. Advances `ps_hold_level` so if the single probe
    /// hits `r16`, `on_r16_loss()` immediately re-arms `PS_HOLD` at the next backoff tier.
    pub fn on_ps_hold_timeout(
        &mut self,
        vport: u8,
        now_us: u64,
        sta: &FwkStaSnap,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || sta.ser_epoch != self.ser_epoch {
            self.stale_epoch_drops = self.stale_epoch_drops.saturating_add(1);
            out.reason_code = FWK_REASON_SER_EPOCH_STALE;
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let cfg = self.cfg;
        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound || !peer.ps_hold_active {
            return;
        }
        if peer.ps_hold_until_us != 0 && time_before_u64(now_us, peer.ps_hold_until_us) {
            out.next_due_us = peer.ps_hold_until_us;
            return;
        }

        let (ttl_expired, def_rx_cleared, sec_rx_cleared) =
            Self::expire_stale_rx_pm(&cfg, peer, now_us);
        if def_rx_cleared {
            out.action_flags |= FWK_ACT_CLEAR_DEF_RX_PM;
        }
        if sec_rx_cleared {
            out.action_flags |= FWK_ACT_CLEAR_SEC_RX_PM;
        }
        let (still_asleep, _route_state, _pace_ok, _hold_dl) =
            Self::evaluate_effective_sleep(&cfg, peer, sta, false, now_us);

        // Blocker #2 fix: if RX PM=2 TTL expired on this tick and no other link is asleep,
        // execute the exact same wake transition as `tick_worker()` so the peer is never
        // stranded in `IdmFence` with `wanted_asleep = true` and `tx_inflight_limit = 1`.
        if ttl_expired && !still_asleep && peer.wanted_asleep {
            peer.wanted_asleep = false;
            peer.grace_active = false;
            peer.grace_due_us = 0;
            peer.wake_at_us = now_us;
            peer.queued_at_us = now_us;
            peer.due_us = now_us;
            peer.woke_from_tcf = peer.is_tcf_paced();
            peer.doze_escalate = false;
            peer.hw_target_set = false;
            peer.dmad_target_set = false;
            peer.pending = true;
            out.action_flags |= FWK_ACT_CLEAR_RECHECK;
            Self::schedule_out_at(out, now_us);
        }

        if cfg.has_flag(FWK_CFG_LEGACY_HOST_ONLY_PS_HOLD) {
            // Legacy v6.5.0 Symptom C: unconditionally clears PS_HOLD and schedules TXQ
            // every 100 ms, leaking another 8-frame burst into a still-sleeping STA!
            peer.ps_hold_active = false;
            peer.ps_hold_until_us = 0;
            peer.ps_hold_timeout_count = peer.ps_hold_timeout_count.saturating_add(1);
            out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
            out.reason_code = FWK_REASON_PS_HOLD_TIMEOUT_CLEAR;
            return;
        }

        if still_asleep || peer.wanted_asleep {
            if !cfg.has_flag(FWK_CFG_R16_PS_HOLD) {
                // If `FWK_CFG_R16_PS_HOLD` was toggled OFF while a hold was active, clear
                // PS_HOLD cleanly and restore clean `MT_PS_TX_LIMIT` without 1-frame TIM probe.
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_level = 0;
                peer.ps_hold_timeout_count = peer.ps_hold_timeout_count.saturating_add(1);
                peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
                out.tx_inflight_limit = cfg.ps_tx_inflight_limit;
                out.action_flags |=
                    FWK_ACT_SET_INFLIGHT_LIMIT | FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
                out.reason_code = FWK_REASON_PS_HOLD_TIMEOUT_CLEAR;
            } else {
                // Opt-in diagnostic mode: release PS_HOLD with a single-frame TIM probe
                // (tx_inflight_limit = 1) so WM can set the 802.11 Beacon TIM bit without an
                // 8-frame leak storm, and step adaptive backoff (40ms -> 80ms -> 160ms).
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_level = peer
                    .ps_hold_level
                    .saturating_add(1)
                    .min((FWK_PS_HOLD_LEVELS - 1) as u8);
                peer.ps_hold_timeout_count = peer.ps_hold_timeout_count.saturating_add(1);
                peer.tx_inflight_limit = 1;
                out.tx_inflight_limit = 1;
                out.action_flags |=
                    FWK_ACT_SET_INFLIGHT_LIMIT | FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
                out.reason_code = FWK_REASON_PS_HOLD_TIMEOUT_CLEAR;
            }
        } else {
            // STA is awake: Dekker clear and resume TXQ.
            peer.tx_inflight_limit = 0;
            peer.ps_hold_active = false;
            peer.ps_hold_until_us = 0;
            peer.ps_hold_level = 0;
            peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
            out.action_flags |=
                FWK_ACT_CLEAR_INFLIGHT_LIMIT | FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
            out.reason_code = FWK_REASON_PS_HOLD_TIMEOUT_CLEAR;
        }
        Self::clamp_out_due_to_peer(peer, out);
    }

    /// Core µs-precision PS worker pass for one peer (replaces jiffy-quantized `mt7996_woe_ps_work`).
    pub fn tick_worker(
        &mut self,
        vport: u8,
        now_us: u64,
        sta: &FwkStaSnap,
        hw: &FwkHwEpochSnap,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped || sta.ser_epoch != self.ser_epoch {
            self.stale_epoch_drops = self.stale_epoch_drops.saturating_add(1);
            out.reason_code = FWK_REASON_SER_EPOCH_STALE;
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let cfg = self.cfg;
        let doze_active_global = self.doze_active;

        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        // Step 1: Auto-expire unconfirmed RX PM=2 past 120_000 us TTL (Bug 1E / Bug 2).
        let (ttl_expired, def_rx_cleared, sec_rx_cleared) =
            Self::expire_stale_rx_pm(&cfg, peer, now_us);
        if def_rx_cleared {
            out.action_flags |= FWK_ACT_CLEAR_DEF_RX_PM;
        }
        if sec_rx_cleared {
            out.action_flags |= FWK_ACT_CLEAR_SEC_RX_PM;
        }
        let (live_asleep, route_state, pace_ok, hold_5g_deadline_us) =
            Self::evaluate_effective_sleep(&cfg, peer, sta, false, now_us);

        if ttl_expired && !live_asleep && peer.wanted_asleep {
            peer.wanted_asleep = false;
            peer.grace_active = false;
            peer.grace_due_us = 0;
            peer.wake_at_us = now_us;
            peer.queued_at_us = now_us;
            peer.due_us = now_us;
            peer.woke_from_tcf = peer.is_tcf_paced();
            peer.doze_escalate = false;
            peer.hw_target_set = false;
            peer.dmad_target_set = false;
            peer.pending = true;
            peer.tx_inflight_limit = 0;
            peer.ps_hold_level = 0;
            if peer.ps_hold_active {
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
                out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
            }
            out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT | FWK_ACT_CLEAR_RECHECK;
            out.reason_code = FWK_REASON_RX_PM_TTL_EXPIRED;
        }

        // Step 2: Recoverable r16 breaker clean-awake 5 s reset (Bug 1A).
        if !peer.wanted_asleep
            && peer.mode_applied == PeerHwMode::Direct
            && peer.r16_backoff_level > 0
            && !peer.r16_permanent_blocked
            && cfg.r16_clean_reset_us > 0
        {
            if peer.clean_awake_since_us == 0 {
                peer.clean_awake_since_us = now_us;
            } else if elapsed_u64(now_us, peer.clean_awake_since_us)
                >= cfg.r16_clean_reset_us as u64
            {
                peer.r16_backoff_level = 0;
                peer.r16_cooldown_until_us = 0;
                peer.r16_hits_in_window = 0;
                peer.r16_recoveries = peer.r16_recoveries.saturating_add(1);
            }
        }

        // Step 3: Handle 4000 us undispatched bounce grace window (Bug 1B).
        if peer.grace_active {
            if !live_asleep {
                peer.grace_active = false;
                peer.grace_due_us = 0;
                peer.wanted_asleep = false;
                peer.sleep_pending = false;
                peer.pending = false;
                peer.grace_cancels = peer.grace_cancels.saturating_add(1);
                peer.tx_inflight_limit = 0;
                out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT | FWK_ACT_CLEAR_RECHECK;
                out.reason_code = FWK_REASON_GRACE_CANCELED;
                return;
            }
            if time_before_u64(now_us, peer.grace_due_us) {
                out.next_due_us = peer.grace_due_us;
                out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                out.reason_code = FWK_REASON_GRACE_ARMED;
                return;
            }
            // Grace expired and peer is still asleep: proceed to sleep dispatch.
            peer.grace_active = false;
            peer.grace_due_us = 0;
            peer.grace_expires = peer.grace_expires.saturating_add(1);
        }

        // Step 4: Respect peer defer timer (`due_us`), unless transitioning from 5G hold >= 32 ms.
        if peer.pending && peer.due_us != 0 && time_before_u64(now_us, peer.due_us) {
            out.next_due_us = peer.due_us;
            out.action_flags |= FWK_ACT_SCHEDULE_WORK;
            return;
        }

        // Check if a 5 GHz hold expired into controlled 2.4 GHz fallback.
        if peer.mode_applied == PeerHwMode::TcfPace5gHold
            && route_state == MloWoeRouteState::Controlled2gFallback
        {
            peer.wanted_asleep = false;
            peer.woke_from_tcf = true;
            peer.pending = false;
            peer.tx_inflight_limit = 0;
            peer.ps_hold_level = 0;
            if peer.ps_hold_active {
                peer.ps_hold_active = false;
                peer.ps_hold_until_us = 0;
                peer.ps_hold_wake_clear_count = peer.ps_hold_wake_clear_count.saturating_add(1);
            }
            out.op = FwkPsOp::SetDirect;
            out.eram_write_needed = 1;
            out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT
                | FWK_ACT_CLEAR_PS_HOLD
                | FWK_ACT_TXQ_SCHEDULE
                | FWK_ACT_CLEAR_RECHECK;
            out.reason_code = FWK_REASON_CONTROLLED_2G_FALLBACK;
            return;
        }

        // Check for TCF stale revocation.
        if hw.tcf_pending_valid != 0 && hw.tcf_stale != 0 {
            peer.bound = false;
            peer.revoked = true;
            peer.pending = false;
            out.op = FwkPsOp::Revoke;
            out.action_flags |= FWK_ACT_QUEUE_REKEY_WORK;
            out.reason_code = FWK_REASON_REVOKED_ESTALE;
            return;
        }

        peer.pending = false;

        // Compute effective target state.
        let target_asleep = if cfg.has_flag(FWK_CFG_LEGACY_FORCE_SLEEP_PENDING) {
            peer.wanted_asleep
                || (peer.sleep_pending && peer.mode_applied == PeerHwMode::Direct)
        } else {
            peer.wanted_asleep
        };

        // -------------------------------------------------------------------
        // WAKE PATH (`!target_asleep`)
        // -------------------------------------------------------------------
        if !target_asleep {
            peer.sleep_pending = false;
            if peer.mode_applied == PeerHwMode::Direct {
                peer.tx_inflight_limit = 0;
                peer.ps_hold_level = 0;
                if peer.ps_hold_active {
                    peer.ps_hold_active = false;
                    peer.ps_hold_until_us = 0;
                    out.action_flags |= FWK_ACT_CLEAR_PS_HOLD | FWK_ACT_TXQ_SCHEDULE;
                }
                out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT | FWK_ACT_CLEAR_RECHECK;
                return;
            }

            // Wake hold: 0 us from TCF doze/pacing, 1000 us from IDM (5000 us legacy).
            let hold_us = if peer.woke_from_tcf || peer.is_tcf_paced() {
                cfg.wake_hold_tcf_us
            } else {
                cfg.wake_hold_idm_us
            };
            if hold_us > 0 {
                let held_for = elapsed_u64(now_us, peer.queued_at_us);
                if held_for < hold_us as u64 {
                    let due = peer.queued_at_us.wrapping_add(hold_us as u64);
                    peer.pending = true;
                    peer.due_us = due;
                    out.next_due_us = due;
                    out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                    out.reason_code = FWK_REASON_WAKE_HOLD_DEFER;
                    return;
                }
            }

            // Bug 1D: Monotonic bounded IDM wake drain (only when waking from IdmFence).
            if peer.mode_applied == PeerHwMode::IdmFence {
                let age_us = elapsed_u64(now_us, peer.wake_at_us);
                let deadline = peer.wake_at_us.wrapping_add(cfg.drain_max_us as u64);

                if age_us >= cfg.drain_max_us as u64 {
                    // Hard monotonic cap reached (`6_000 us` Ferro vs `250_000 us` Legacy).
                    peer.drain_expired = peer.drain_expired.saturating_add(1);
                    peer.drain_last_us = if age_us > u32::MAX as u64 {
                        u32::MAX
                    } else {
                        age_us as u32
                    };
                    out.op = FwkPsOp::SetDirect;
                    out.eram_write_needed = 1;
                    out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT
                        | FWK_ACT_CLEAR_PS_HOLD
                        | FWK_ACT_TXQ_SCHEDULE
                        | FWK_ACT_CLEAR_RECHECK;
                    out.reason_code = FWK_REASON_WAKE_DRAIN_TIMEOUT;
                    return;
                }

                // Step delay: 4000 us (jiffy) in Legacy vs 1000 us monotonic in Ferro,
                // strictly clamped to `deadline` so total drain NEVER exceeds `drain_max_us`.
                let step_us: u64 = if cfg.has_flag(FWK_CFG_LEGACY_PERMANENT_BREAKER) {
                    4_000
                } else {
                    1_000
                };
                let next_tick = {
                    let cand = now_us.wrapping_add(step_us);
                    if time_before_u64(deadline, cand) {
                        deadline
                    } else {
                        cand
                    }
                };

                if hw.txq_backlog > cfg.drain_low_backlog {
                    peer.hw_target_set = false;
                    peer.dmad_target_set = false;
                    peer.pending = true;
                    peer.due_us = next_tick;
                    out.next_due_us = next_tick;
                    out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                    out.reason_code = FWK_REASON_WAKE_DRAIN_WAIT;
                    return;
                }

                if cfg.has_flag(FWK_CFG_TCF_ENABLED) || peer.mlo {
                    if hw.valid == 0 {
                        peer.pending = true;
                        peer.due_us = next_tick;
                        out.next_due_us = next_tick;
                        out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                        out.reason_code = FWK_REASON_WAKE_DRAIN_WAIT;
                        return;
                    }
                    if !peer.hw_target_set {
                        peer.idm_target = hw.idm_started.wrapping_add(hw.idm_pending as u64);
                        peer.hw_target_set = true;
                        peer.dmad_target_set = !peer.mlo;
                        peer.dmad_target = hw.dmad_submitted;
                    }
                    if hw.idm_done < peer.idm_target
                        && (hw.idm_pending != 0 || hw.idm_done != hw.idm_started)
                    {
                        peer.pending = true;
                        peer.due_us = next_tick;
                        out.next_due_us = next_tick;
                        out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                        out.reason_code = FWK_REASON_WAKE_DRAIN_WAIT;
                        return;
                    }
                    if !peer.dmad_target_set {
                        peer.dmad_target = hw.dmad_submitted;
                        peer.partner_target = hw.partner_submitted;
                        peer.dmad_target_set = true;
                    }
                    if hw.dmad_consumed < peer.dmad_target
                        || (peer.mlo && hw.partner_consumed < peer.partner_target)
                    {
                        peer.pending = true;
                        peer.due_us = next_tick;
                        out.next_due_us = next_tick;
                        out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                        out.reason_code = FWK_REASON_WAKE_DRAIN_WAIT;
                        return;
                    }
                }

                peer.drain_completed = peer.drain_completed.saturating_add(1);
                peer.drain_last_us = if age_us > u32::MAX as u64 {
                    u32::MAX
                } else {
                    age_us as u32
                };
                out.reason_code = FWK_REASON_WAKE_DRAIN_COMPLETE;
            } else {
                out.reason_code = FWK_REASON_WAKE_DIRECT_IMMEDIATE;
            }

            out.op = FwkPsOp::SetDirect;
            out.eram_write_needed = 1;
            out.action_flags |= FWK_ACT_CLEAR_INFLIGHT_LIMIT
                | FWK_ACT_CLEAR_PS_HOLD
                | FWK_ACT_TXQ_SCHEDULE
                | FWK_ACT_CLEAR_RECHECK;
            return;
        }

        // -------------------------------------------------------------------
        // SLEEP PATH (`target_asleep`)
        // -------------------------------------------------------------------

        // Subcase A: Single-link 5 GHz transient hold (< 32 ms) while 2.4 GHz is awake.
        if route_state == MloWoeRouteState::Hold5gSingleSleepPace
            && cfg.has_flag(FWK_CFG_TCF_ENABLED)
            && cfg.single_5g_pace_fill > 0
            && cfg.single_5g_pace_cap > 0
        {
            if peer.mode_applied == PeerHwMode::TcfPace5gHold {
                peer.pending = true;
                peer.due_us = hold_5g_deadline_us;
                out.next_due_us = hold_5g_deadline_us;
                out.action_flags |= FWK_ACT_SCHEDULE_WORK | FWK_ACT_SINGLE_5G_HOLD_PACING;
                out.reason_code = FWK_REASON_SINGLE_5G_HOLD_PACE;
                return;
            }
            if peer.mode_applied == PeerHwMode::Direct {
                out.op = FwkPsOp::SetTcfPace;
                out.tcf_fill = cfg.single_5g_pace_fill;
                out.tcf_cap = cfg.single_5g_pace_cap;
                out.eram_write_needed = 1;
                out.next_due_us = hold_5g_deadline_us;
                out.action_flags |= FWK_ACT_SINGLE_5G_HOLD_PACING | FWK_ACT_SCHEDULE_WORK;
                out.reason_code = FWK_REASON_SINGLE_5G_HOLD_PACE;
                return;
            }
        }

        // Subcase B: Already inside Dual-Sleep TCF micro-doze -> check fuses & 36 ms deadline.
        if peer.mode_applied == PeerHwMode::TcfMicroDoze {
            let pend_fuse = hw.tcf_pending_valid != 0 && hw.tcf_pending >= cfg.tcf_doze_pending_max;
            let expired = peer.doze_deadline_us == 0
                || time_after_eq_u64(now_us, peer.doze_deadline_us);

            if peer.doze_escalate {
                out.op = FwkPsOp::SetIdmFence;
                out.eram_write_needed = 1;
                out.reason_code = FWK_REASON_IDM_ESCALATE_R16;
                return;
            }
            if pend_fuse {
                peer.doze_escalate = true;
                peer.clean_awake_since_us = 0;
                let lvl = (peer.r16_backoff_level as usize).min(FWK_R16_BACKOFF_LEVELS - 1);
                peer.r16_cooldown_until_us =
                    now_us.wrapping_add(cfg.r16_backoff_us[lvl] as u64);
                out.op = FwkPsOp::SetIdmFence;
                out.eram_write_needed = 1;
                out.reason_code = FWK_REASON_IDM_ESCALATE_PENDING;
                return;
            }
            if expired {
                peer.doze_escalate = true;
                peer.r16_cooldown_until_us =
                    now_us.wrapping_add(cfg.r16_backoff_us[0] as u64);
                out.op = FwkPsOp::SetIdmFence;
                out.eram_write_needed = 1;
                out.reason_code = FWK_REASON_IDM_ESCALATE_EXPIRE;
                return;
            }
            if route_state != MloWoeRouteState::DualSleep || !pace_ok || peer.r16_permanent_blocked
            {
                peer.doze_escalate = true;
                out.op = FwkPsOp::SetIdmFence;
                out.eram_write_needed = 1;
                out.reason_code = FWK_REASON_IDM_FENCE_SLEEP;
                return;
            }
            if hw.tcf_pending_valid == 0 && !peer.doze_mid_checked {
                out.op = FwkPsOp::QueryTcfPending;
                out.eram_write_needed = 0;
                return;
            }

            // Healthy micro-doze (`tcf_pending < 1536 && r16 == 0`): remain paced until deadline.
            peer.doze_mid_checked = true;
            peer.sleep_pending = false;
            peer.pending = true;
            peer.due_us = peer.doze_deadline_us;
            out.next_due_us = peer.doze_deadline_us;
            out.action_flags |= FWK_ACT_SCHEDULE_WORK | FWK_ACT_DUAL_SLEEP_DOZE;
            out.reason_code = FWK_REASON_DUAL_SLEEP_TCF_DOZE;
            return;
        }

        // Subcase C: Already in IDM fence -> nothing to write.
        if peer.mode_applied == PeerHwMode::IdmFence {
            peer.sleep_pending = false;
            return;
        }

        // Subcase D: Entering sleep from `Direct` (or `TcfPace5gHold` -> `DualSleep`).
        let cooldown_clear = peer.r16_cooldown_until_us == 0
            || time_after_eq_u64(now_us, peer.r16_cooldown_until_us);
        if cooldown_clear && peer.r16_cooldown_until_us != 0 {
            peer.r16_cooldown_until_us = 0;
        }

        let can_doze = cfg.has_flag(FWK_CFG_TCF_ENABLED)
            && cfg.has_flag(FWK_CFG_MLO_TCF_DOZE)
            && peer.mlo
            && route_state == MloWoeRouteState::DualSleep
            && pace_ok
            && !peer.r16_permanent_blocked
            && !peer.doze_escalate
            && cooldown_clear
            && doze_active_global < cfg.max_concurrent_doze;

        if can_doze {
            peer.r16_hits_in_window = 0;
            if peer.tx_inflight_limit == 0 {
                peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
            }
            out.tx_inflight_limit = peer.tx_inflight_limit;
            out.op = FwkPsOp::SetTcfPace;
            out.tcf_fill = cfg.effective_doze_fill();
            out.tcf_cap = cfg.effective_doze_cap();
            out.eram_write_needed = 1;
            out.action_flags |=
                FWK_ACT_SET_INFLIGHT_LIMIT | FWK_ACT_DUAL_SLEEP_DOZE | FWK_ACT_SCHEDULE_WORK;
            out.reason_code = FWK_REASON_DUAL_SLEEP_TCF_DOZE;
            return;
        }

        // Fall back to full IDM CPU punt fence (`r36[29] = 1`) with `MT_PS_TX_LIMIT` only
        // (NEVER arm `PS_HOLD` proactively when `r16 == 0`).
        out.op = FwkPsOp::SetIdmFence;
        out.eram_write_needed = 1;
        out.reason_code = FWK_REASON_IDM_FENCE_SLEEP;
        if peer.tx_inflight_limit == 0 {
            peer.tx_inflight_limit = cfg.ps_tx_inflight_limit;
        }
        out.tx_inflight_limit = peer.tx_inflight_limit;
        out.action_flags |= FWK_ACT_SET_INFLIGHT_LIMIT;
    }

    /// Commits the NPU hardware write result returned after executing `op` outside `ps->lock`.
    pub fn commit_op_result(
        &mut self,
        vport: u8,
        op: FwkPsOp,
        is_5g_hold_pace: bool,
        errno: i32,
        now_us: u64,
        out: &mut FwkPsAction,
    ) {
        out.reset_noop(vport);
        if self.stopped {
            return;
        }
        let Some(idx) = Self::vport_to_idx(vport) else {
            return;
        };
        let cfg = self.cfg;
        let Some(peer) = self.peers.get_mut(idx) else {
            return;
        };
        if !peer.bound {
            return;
        }

        if errno == FWK_OK {
            let prev_mode = peer.mode_applied;
            match op {
                FwkPsOp::SetDirect => {
                    if prev_mode == PeerHwMode::TcfMicroDoze {
                        if self.doze_active > 0 {
                            self.doze_active -= 1;
                        }
                        peer.tcf_doze_wakes = peer.tcf_doze_wakes.saturating_add(1);
                    }
                    if prev_mode == PeerHwMode::IdmFence {
                        peer.ps_changes = peer.ps_changes.saturating_add(1);
                    }
                    peer.mode_applied = PeerHwMode::Direct;
                    peer.eram_writes = peer.eram_writes.saturating_add(1);
                    peer.doze_escalate = false;
                    peer.doze_mid_checked = false;
                    peer.doze_started_us = 0;
                    peer.doze_deadline_us = 0;
                    peer.sleep_pending = false;
                    peer.woke_from_tcf = false;
                    peer.tx_inflight_limit = 0;
                    peer.ps_hold_active = false;
                    peer.ps_hold_until_us = 0;
                    peer.ps_hold_level = 0;
                    if peer.clean_awake_since_us == 0 {
                        peer.clean_awake_since_us = now_us;
                    }
                }
                FwkPsOp::SetTcfPace => {
                    peer.eram_writes = peer.eram_writes.saturating_add(1);
                    peer.sleep_pending = false;
                    if is_5g_hold_pace {
                        if prev_mode == PeerHwMode::TcfMicroDoze && self.doze_active > 0 {
                            self.doze_active -= 1;
                        }
                        peer.mode_applied = PeerHwMode::TcfPace5gHold;
                        peer.tcf_5g_hold_entries = peer.tcf_5g_hold_entries.saturating_add(1);
                        let hold_dl = peer
                            .mlo_hyst
                            .primary_5g_sleep_since_us
                            .wrapping_add(cfg.primary_5g_hold_us as u64);
                        peer.pending = true;
                        peer.due_us = hold_dl;
                        out.next_due_us = hold_dl;
                        out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                    } else {
                        if prev_mode != PeerHwMode::TcfMicroDoze {
                            self.doze_active = self.doze_active.saturating_add(1);
                            peer.tcf_doze_entries = peer.tcf_doze_entries.saturating_add(1);
                        }
                        peer.mode_applied = PeerHwMode::TcfMicroDoze;
                        peer.doze_mid_checked = false;
                        peer.doze_started_us = now_us;
                        let max_us = cfg.tcf_doze_max_us as u64;
                        let dl = now_us.wrapping_add(max_us);
                        let mid = now_us.wrapping_add((max_us / 2).max(1_000));
                        peer.doze_deadline_us = dl;
                        if peer.wanted_asleep {
                            peer.pending = true;
                            peer.due_us = mid;
                            out.next_due_us = mid;
                            out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                        }
                    }
                    if !peer.wanted_asleep {
                        peer.pending = true;
                        peer.due_us = now_us;
                        out.next_due_us = now_us;
                        out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                    }
                }
                FwkPsOp::SetIdmFence => {
                    if prev_mode == PeerHwMode::TcfMicroDoze && self.doze_active > 0 {
                        self.doze_active -= 1;
                    }
                    if prev_mode != PeerHwMode::IdmFence {
                        peer.ps_changes = peer.ps_changes.saturating_add(1);
                        peer.idm_entries = peer.idm_entries.saturating_add(1);
                    }
                    peer.mode_applied = PeerHwMode::IdmFence;
                    peer.eram_writes = peer.eram_writes.saturating_add(1);
                    peer.sleep_pending = false;
                    peer.doze_mid_checked = false;
                    peer.doze_started_us = 0;
                    peer.doze_deadline_us = 0;
                    if !peer.wanted_asleep {
                        // A wake raced this IDM write: immediately schedule wake drain.
                        peer.pending = true;
                        peer.due_us = now_us;
                        out.next_due_us = now_us;
                        out.action_flags |= FWK_ACT_SCHEDULE_WORK;
                    }
                }
                FwkPsOp::Noop | FwkPsOp::Revoke | FwkPsOp::QueryTcfPending => {}
            }
            peer.retries = 0;
            return;
        }

        if errno == FWK_EOPNOTSUPP && op == FwkPsOp::SetTcfPace {
            // Hardware declined TCF pacing: fall back directly to IDM fence.
            peer.doze_escalate = true;
            peer.pending = true;
            peer.due_us = now_us;
            out.op = FwkPsOp::SetIdmFence;
            out.eram_write_needed = 1;
            out.next_due_us = now_us;
            out.action_flags |= FWK_ACT_SCHEDULE_WORK;
            return;
        }

        if errno == FWK_ESTALE {
            if peer.mode_applied == PeerHwMode::TcfMicroDoze && self.doze_active > 0 {
                self.doze_active -= 1;
            }
            peer.bound = false;
            peer.revoked = true;
            peer.pending = false;
            peer.mode_applied = PeerHwMode::Direct;
            out.action_flags |= FWK_ACT_QUEUE_REKEY_WORK;
            out.reason_code = FWK_REASON_REVOKED_ESTALE;
            return;
        }

        if errno == FWK_ENODEV {
            if peer.mode_applied == PeerHwMode::TcfMicroDoze && self.doze_active > 0 {
                self.doze_active -= 1;
            }
            peer.bound = false;
            peer.pending = false;
            peer.mode_applied = PeerHwMode::Direct;
            return;
        }

        if errno == FWK_EAGAIN && peer.retries < 4 {
            let delay_us = (5_000u64).wrapping_shl(peer.retries as u32);
            peer.retries = peer.retries.saturating_add(1);
            peer.pending = true;
            let due = now_us.wrapping_add(delay_us);
            peer.due_us = due;
            out.next_due_us = due;
            out.action_flags |= FWK_ACT_SCHEDULE_WORK;
        }
    }

    /// Computes the earliest pending deadline (us) across all 31 peers for shared delayed-work scheduling,
    /// covering `peer.pending` work (`due_us`), active `PS_HOLD` deadlines (`ps_hold_until_us`),
    /// and unconfirmed `rx_pm == 2` TTL deadlines (`rx_pm_ts_us + rx_pm_ttl_us`).
    pub fn earliest_due_us(&self, now_us: u64) -> Option<u64> {
        if self.stopped {
            return None;
        }
        let ttl_enabled = self.cfg.has_flag(FWK_CFG_RX_PM_SLEEP_FENCE)
            && !self.cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM)
            && self.cfg.rx_pm_ttl_us > 0;
        let ttl_us = self.cfg.rx_pm_ttl_us as u64;
        let mut best: Option<u64> = None;
        let mut i = 0usize;
        while i < FWK_MAX_PEERS {
            if let Some(peer) = self.peers.get(i) {
                if peer.bound {
                    if peer.pending {
                        let rem = remaining_u64(peer.due_us, now_us);
                        let cand = now_us.wrapping_add(rem);
                        best = match best {
                            None => Some(cand),
                            Some(cur) => {
                                if time_before_u64(cand, cur) {
                                    Some(cand)
                                } else {
                                    Some(cur)
                                }
                            }
                        };
                    }
                    if peer.ps_hold_active && peer.ps_hold_until_us != 0 {
                        let rem = remaining_u64(peer.ps_hold_until_us, now_us);
                        let cand = now_us.wrapping_add(rem);
                        best = match best {
                            None => Some(cand),
                            Some(cur) => {
                                if time_before_u64(cand, cur) {
                                    Some(cand)
                                } else {
                                    Some(cur)
                                }
                            }
                        };
                    }
                    if ttl_enabled {
                        if peer.def_rx_pm == FWK_RX_PM_SLEEP
                            && !peer.def_mcu_ps
                            && peer.def_rx_pm_ts_us != 0
                        {
                            let ttl_due = peer.def_rx_pm_ts_us.wrapping_add(ttl_us);
                            let rem = remaining_u64(ttl_due, now_us);
                            let cand = now_us.wrapping_add(rem);
                            best = match best {
                                None => Some(cand),
                                Some(cur) => {
                                    if time_before_u64(cand, cur) {
                                        Some(cand)
                                    } else {
                                        Some(cur)
                                    }
                                }
                            };
                        }
                        if peer.sec_rx_pm == FWK_RX_PM_SLEEP
                            && !peer.sec_mcu_ps
                            && peer.sec_rx_pm_ts_us != 0
                        {
                            let ttl_due = peer.sec_rx_pm_ts_us.wrapping_add(ttl_us);
                            let rem = remaining_u64(ttl_due, now_us);
                            let cand = now_us.wrapping_add(rem);
                            best = match best {
                                None => Some(cand),
                                Some(cur) => {
                                    if time_before_u64(cand, cur) {
                                        Some(cand)
                                    } else {
                                        Some(cur)
                                    }
                                }
                            };
                        }
                    }
                }
            }
            i += 1;
        }
        best
    }
}

#[cfg(test)]
mod ps_hold_schedule_tests {
    use super::*;
    use crate::core_engine::{
        FwkLinkSnap, FWK_BAND_2G, FWK_BAND_5G, FWK_LINK_F_BEACON_OK, FWK_LINK_F_BSSID_VALID,
        FWK_LINK_F_CHAN_MATCH, FWK_LINK_F_EHT_CAP, FWK_LINK_F_HE_CAP, FWK_LINK_F_MCU_PS,
        FWK_LINK_F_MLD_SECURE, FWK_LINK_F_PEER_ADDR_VALID, FWK_LINK_F_PTK_READY, FWK_LINK_F_STA,
        FWK_LINK_F_VALID, FWK_PS_TX_LIMIT, FWK_STA_F_AUTHORIZED, FWK_STA_F_DEFLINK_MATCH,
        FWK_STA_F_DISTINCT_LINK_ADDRS, FWK_STA_F_ENCAP_OFFLOAD, FWK_STA_F_HW_READY,
        FWK_STA_F_IS_MT7990, FWK_STA_F_MLO, FWK_STA_F_SETUP_BSSID_MATCH,
        FWK_STA_F_TARGET_ELIGIBLE, FWK_STA_F_VIF_IS_AP, FWK_STA_F_VIF_IS_MLD, FWK_STA_F_WME,
    };

    fn make_asleep_dual_mlo_sta() -> FwkStaSnap {
        let link_flags = FWK_LINK_F_VALID
            | FWK_LINK_F_STA
            | FWK_LINK_F_MCU_PS
            | FWK_LINK_F_PTK_READY
            | FWK_LINK_F_MLD_SECURE
            | FWK_LINK_F_BEACON_OK
            | FWK_LINK_F_HE_CAP
            | FWK_LINK_F_EHT_CAP
            | FWK_LINK_F_CHAN_MATCH
            | FWK_LINK_F_BSSID_VALID
            | FWK_LINK_F_PEER_ADDR_VALID;

        let mut def = FwkLinkSnap::empty();
        def.wcid = 128;
        def.ps_span = 520;
        def.link_id = 0;
        def.band_idx = FWK_BAND_5G;
        def.bss_idx = 1;
        def.flags = link_flags;

        let mut sec = FwkLinkSnap::empty();
        sec.wcid = 2;
        sec.ps_span = 520;
        sec.link_id = 1;
        sec.band_idx = FWK_BAND_2G;
        sec.bss_idx = 0;
        sec.flags = link_flags;

        let mut sta = FwkStaSnap::empty();
        sta.def = def;
        sta.sec = sec;
        sta.flags = FWK_STA_F_MLO
            | FWK_STA_F_VIF_IS_MLD
            | FWK_STA_F_VIF_IS_AP
            | FWK_STA_F_ENCAP_OFFLOAD
            | FWK_STA_F_WME
            | FWK_STA_F_AUTHORIZED
            | FWK_STA_F_HW_READY
            | FWK_STA_F_IS_MT7990
            | FWK_STA_F_TARGET_ELIGIBLE
            | FWK_STA_F_DISTINCT_LINK_ADDRS
            | FWK_STA_F_SETUP_BSSID_MATCH
            | FWK_STA_F_DEFLINK_MATCH;
        sta.ser_epoch = 1;
        sta.sta_valid_links = 0b11;
        sta.vif_valid_links = 0b11;
        sta.vif_active_links = 0b11;
        sta.peer_mld_links = 0b11;
        sta.woe_setup_wcid = 128;
        sta.fw_mld_idx = 128;
        sta.deflink_id = 0;
        sta.seclink_id = 1;
        sta.woe_setup_id = 0;
        sta.fw_mld_link_id = 0;
        sta.fw_sec_link_id = 1;
        sta.has_sec = 1;
        sta
    }

    #[test]
    fn normal_sleep_never_arms_ps_hold_and_reactive_r16_uses_tim_probe_40_80_160ms() {
        // Opt into diagnostic r16 PS_HOLD (without TCF doze) to verify the 40->80->160ms ladder.
        let mut cfg = FwkConfig::default_ferro();
        cfg.flags |= FWK_CFG_R16_PS_HOLD;
        let mut ps = PsEngineState::new_const(cfg);
        let mac = [0xa6u8, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let vport = 16u8;
        assert!(ps.bind_peer(vport, 128, FWK_BAND_5G, mac, true, 1, false, 1_000));

        let mut sta = make_asleep_dual_mlo_sta();
        let hw = FwkHwEpochSnap::empty();
        let mut act = FwkPsAction::noop(vport);

        // Both links report sleep at t = 100_000; wait past 1 ms MLO grace window.
        ps.on_mcu_ps_sync(vport, false, true, 100_000, 100_000, &sta, &mut act);
        assert!(!act.has_flag(FWK_ACT_ARM_PS_HOLD));
        ps.on_mcu_ps_sync(vport, true, true, 100_000, 100_000, &sta, &mut act);
        assert!(!act.has_flag(FWK_ACT_ARM_PS_HOLD));

        let t0 = 101_000u64;
        ps.tick_worker(vport, t0, &sta, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        assert!(
            !act.has_flag(FWK_ACT_ARM_PS_HOLD),
            "normal r16==0 sleep MUST NOT arm PS_HOLD (would starve 802.11 Beacon TIM)"
        );
        assert_eq!(act.tx_inflight_limit, cfg.ps_tx_inflight_limit);

        let mut commit_act = FwkPsAction::noop(vport);
        ps.commit_op_result(vport, FwkPsOp::SetIdmFence, false, FWK_OK, t0, &mut commit_act);

        // Peer is now settled in IdmFence with r16 == 0: PS_HOLD MUST remain disarmed!
        let p = ps.peer(vport).unwrap();
        assert_eq!(p.mode_applied, PeerHwMode::IdmFence);
        assert!(!p.pending);
        assert!(!p.ps_hold_active);
        assert_eq!(p.ps_hold_arm_count, 0);
        assert_eq!(p.tx_inflight_limit, 8);
        assert_eq!(ps.earliest_due_us(t0), None);

        // Reactive Proof 1: Real hw_free r16 while in IdmFence arms 40ms PS_HOLD and schedules wakeup!
        let t_r16_1 = t0 + 2_000;
        ps.on_r16_loss(vport, t_r16_1, 2, 0, 2, &mut act);
        assert!(act.has_flag(FWK_ACT_ARM_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_SCHEDULE_WORK));
        assert_eq!(act.ps_hold_until_us, t_r16_1 + 40_000);
        assert_eq!(act.next_due_us, t_r16_1 + 40_000);

        let due1 = ps
            .earliest_due_us(t_r16_1)
            .expect("earliest_due_us must expose active ps_hold_until_us after reactive r16");
        assert_eq!(due1, t_r16_1 + 40_000);

        // Reactive Proof 2: At 40ms timeout while still asleep, release PS_HOLD with a
        // single-frame TIM probe (tx_inflight_limit = 1) and advance backoff level to 1 (80ms)!
        ps.on_ps_hold_timeout(vport, due1, &sta, &mut act);
        assert_eq!(act.reason_code, FWK_REASON_PS_HOLD_TIMEOUT_CLEAR);
        assert!(act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));
        assert!(act.has_flag(FWK_ACT_TXQ_SCHEDULE));
        assert!(!act.has_flag(FWK_ACT_ARM_PS_HOLD));
        assert_eq!(act.tx_inflight_limit, 1);
        assert!(!ps.peer(vport).unwrap().ps_hold_active);
        assert_eq!(ps.peer(vport).unwrap().tx_inflight_limit, 1);
        assert_eq!(ps.peer(vport).unwrap().ps_hold_level, 1);

        // That 1 TIM probe triggers host_free r16 -> immediately re-arms PS_HOLD at 80ms!
        let t_r16_2 = due1 + 500;
        ps.on_r16_loss(vport, t_r16_2, 0, 1, 1, &mut act);
        assert!(act.has_flag(FWK_ACT_ARM_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_SCHEDULE_WORK));
        assert_eq!(act.ps_hold_until_us, t_r16_2 + 80_000);
        let due2 = ps
            .earliest_due_us(t_r16_2)
            .expect("earliest_due_us must track 80ms PS_HOLD tier");
        assert_eq!(due2, t_r16_2 + 80_000);

        // At 80ms timeout -> single-frame TIM probe again, level advances to 2 (160ms).
        ps.on_ps_hold_timeout(vport, due2, &sta, &mut act);
        assert!(act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));
        assert_eq!(act.tx_inflight_limit, 1);
        assert_eq!(ps.peer(vport).unwrap().ps_hold_level, 2);

        // 1-frame probe hits r16 again -> re-arms PS_HOLD at 160ms cap!
        let t_r16_3 = due2 + 500;
        ps.on_r16_loss(vport, t_r16_3, 1, 0, 1, &mut act);
        assert!(act.has_flag(FWK_ACT_ARM_PS_HOLD));
        assert_eq!(act.ps_hold_until_us, t_r16_3 + 160_000);
        assert_eq!(ps.earliest_due_us(t_r16_3), Some(t_r16_3 + 160_000));

        // Proof 3: When peer.pending has an earlier due_us, earliest_due_us picks the minimum.
        if let Some(pm) = ps.peer_mut(vport) {
            pm.pending = true;
            pm.due_us = t_r16_3 + 5_000;
        }
        assert_eq!(ps.earliest_due_us(t_r16_3), Some(t_r16_3 + 5_000));

        // Proof 4: Clean wake after a TIM probe clears ps_hold_level back to 0!
        let due3 = t_r16_3 + 160_000;
        ps.on_ps_hold_timeout(vport, due3, &sta, &mut act);
        assert!(!ps.peer(vport).unwrap().ps_hold_active);
        assert_eq!(ps.peer(vport).unwrap().ps_hold_level, 2);
        sta.def.flags &= !FWK_LINK_F_MCU_PS;
        sta.sec.flags &= !FWK_LINK_F_MCU_PS;
        ps.on_mcu_ps_sync(vport, false, false, due3 + 1_000, due3 + 1_000, &sta, &mut act);
        ps.on_mcu_ps_sync(vport, true, false, due3 + 1_000, due3 + 1_000, &sta, &mut act);
        assert_eq!(ps.peer(vport).unwrap().ps_hold_level, 0);
        assert_eq!(ps.peer(vport).unwrap().tx_inflight_limit, 0);
    }

    #[test]
    fn blocker1_and_blocker2_deadline_clamping_and_rx_pm_ttl_wake() {
        let mut cfg = FwkConfig::default_ferro();
        cfg.flags |= FWK_CFG_RX_PM_SLEEP_FENCE | FWK_CFG_R16_PS_HOLD;
        let mut ps = PsEngineState::new_const(cfg);
        let mac = [0xa6u8, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let vport = 16u8;
        assert!(ps.bind_peer(vport, 128, FWK_BAND_5G, mac, true, 1, false, 1_000));

        // Awake MLO STA snapshot (neither link in MCU PS).
        let mut sta = make_asleep_dual_mlo_sta();
        sta.def.flags &= !FWK_LINK_F_MCU_PS;
        sta.sec.flags &= !FWK_LINK_F_MCU_PS;
        let hw = FwkHwEpochSnap::empty();
        let mut act = FwkPsAction::noop(vport);

        // Blocker #1A: Dual-link MLO def rx_pm=2 arms 1ms grace; sec rx_pm=2 50us later
        // (+120ms TTL) MUST clamp out.next_due_us to T0 + 1_000 (NOT T0 + 120_050)!
        let t0 = 200_000u64;
        ps.on_rx_pm_observe(vport, false, FWK_RX_PM_SLEEP, t0, t0, &sta, &mut act);
        assert_eq!(act.reason_code, FWK_REASON_GRACE_ARMED);
        assert_eq!(act.next_due_us, t0 + 1_000);
        assert_eq!(act.tx_inflight_limit, 8);
        assert!(act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));

        ps.on_rx_pm_observe(vport, true, FWK_RX_PM_SLEEP, t0 + 50, t0 + 50, &sta, &mut act);
        assert!(act.has_flag(FWK_ACT_SCHEDULE_WORK));
        assert_eq!(
            act.next_due_us,
            t0 + 1_000,
            "sec rx_pm=2 (+120ms TTL) must NOT push out def's 1ms grace deadline"
        );

        // Blocker #1B: hw_free r16 during 1ms grace (+40ms PS_HOLD) MUST clamp out.next_due_us
        // to T0 + 1_000 so ERAM fencing is never livelocked!
        ps.on_r16_loss(vport, t0 + 200, 2, 0, 2, &mut act);
        assert!(act.has_flag(FWK_ACT_ARM_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_SCHEDULE_WORK));
        assert_eq!(act.ps_hold_until_us, t0 + 200 + 40_000);
        assert_eq!(
            act.next_due_us,
            t0 + 1_000,
            "hw_free r16 (+40ms) during 1ms grace must NOT push out 1ms grace deadline"
        );

        // Blocker #2A: 2.4G Non-MLO unconfirmed rx_pm=2 commits SetIdmFence immediately ->
        // peer.pending == false, ps_hold_active == false, yet earliest_due_us() MUST still
        // expose rx_pm_ts_us + 120_000!
        let vport_nm = 17u8;
        let mac_nm = [0xd6u8, 0x43, 0xb2, 0x3b, 0xfb, 0x13];
        assert!(ps.bind_peer(vport_nm, 31, FWK_BAND_2G, mac_nm, false, 1, false, 1_000));
        let mut sta_nm = sta;
        sta_nm.flags &= !FWK_STA_F_MLO;
        sta_nm.has_sec = 0;
        sta_nm.def.wcid = 31;
        sta_nm.def.band_idx = FWK_BAND_2G;

        let t_nm = 300_000u64;
        ps.on_rx_pm_observe(vport_nm, false, FWK_RX_PM_SLEEP, t_nm, t_nm, &sta_nm, &mut act);
        assert_eq!(act.next_due_us, t_nm);
        ps.tick_worker(vport_nm, t_nm, &sta_nm, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        let mut commit_act = FwkPsAction::noop(vport_nm);
        ps.commit_op_result(vport_nm, FwkPsOp::SetIdmFence, false, FWK_OK, t_nm, &mut commit_act);
        let pnm = ps.peer(vport_nm).unwrap();
        assert_eq!(pnm.mode_applied, PeerHwMode::IdmFence);
        assert!(!pnm.pending && !pnm.ps_hold_active);
        // Unbind MLO peer so earliest_due_us reflects strictly vport_nm!
        assert!(ps.unbind_peer(vport, 128, mac));
        assert_eq!(
            ps.earliest_due_us(t_nm + 10_000),
            Some(t_nm + 120_000),
            "earliest_due_us must expose unconfirmed rx_pm=2 120ms TTL after IdmFence commit"
        );

        // Blocker #2B: PS_HOLD armed at t_nm + 80ms (expires at t_nm + 120ms == rx_pm TTL).
        // on_ps_hold_timeout() MUST NOT discard ttl_expired and trap in tx_inflight_limit=1!
        let t_r16 = t_nm + 80_000;
        ps.on_r16_loss(vport_nm, t_r16, 1, 0, 1, &mut act);
        assert!(ps.peer(vport_nm).unwrap().ps_hold_active);
        assert_eq!(ps.peer(vport_nm).unwrap().ps_hold_until_us, t_nm + 120_000);

        ps.on_ps_hold_timeout(vport_nm, t_nm + 120_000, &sta_nm, &mut act);
        assert!(act.has_flag(FWK_ACT_CLEAR_DEF_RX_PM));
        assert!(act.has_flag(FWK_ACT_CLEAR_INFLIGHT_LIMIT));
        assert!(act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_SCHEDULE_WORK));
        assert!(!act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));
        assert_eq!(act.next_due_us, t_nm + 120_000);
        let pnm2 = ps.peer(vport_nm).unwrap();
        assert!(!pnm2.wanted_asleep);
        assert!(!pnm2.ps_hold_active);
        assert_eq!(pnm2.tx_inflight_limit, 0);
        assert_eq!(pnm2.ps_hold_level, 0);
        assert!(pnm2.pending);
    }

    #[test]
    fn blocker3_tim_probe_and_5g_hold_not_clobbered_by_pm1_ul_frames() {
        let mut cfg = FwkConfig::default_ferro();
        cfg.flags |= FWK_CFG_RX_PM_SLEEP_FENCE | FWK_CFG_R16_PS_HOLD;
        let mut ps = PsEngineState::new_const(cfg);
        let mac = [0xa6u8, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let vport = 16u8;
        assert!(ps.bind_peer(vport, 128, FWK_BAND_5G, mac, true, 1, false, 1_000));

        // 1. MLO 5G single-link hold: def MCU PS asleep, sec awake, PS_HOLD armed via r16.
        let mut sta = make_asleep_dual_mlo_sta();
        sta.sec.flags &= !FWK_LINK_F_MCU_PS;
        let mut act = FwkPsAction::noop(vport);
        let t0 = 100_000u64;
        ps.on_mcu_ps_sync(vport, false, true, t0, t0, &sta, &mut act);
        assert!(act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));
        assert_eq!(act.tx_inflight_limit, 8);
        ps.on_r16_loss(vport, t0 + 1_500, 2, 0, 2, &mut act);
        assert!(ps.peer(vport).unwrap().ps_hold_active);

        // PM=1 UL frame on def during 5G hold MUST NOT clear PS_HOLD or tx_inflight_limit!
        ps.on_rx_pm_observe(vport, false, FWK_RX_PM_SLEEP, t0 + 2_000, t0 + 2_000, &sta, &mut act);
        assert!(act.has_flag(FWK_ACT_CLEAR_DEF_RX_PM));
        assert!(!act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
        assert!(!act.has_flag(FWK_ACT_CLEAR_INFLIGHT_LIMIT));
        assert!(ps.peer(vport).unwrap().ps_hold_active);
        assert_eq!(ps.peer(vport).unwrap().tx_inflight_limit, 8);

        // 2. Sleeping STA in TIM probe (tx_inflight_limit == 1) receiving PM=1 UL frame
        // MUST keep tx_inflight_limit == 1 (NOT clobbered back to 8)!
        let due = ps.peer(vport).unwrap().ps_hold_until_us;
        sta.sec.flags |= FWK_LINK_F_MCU_PS;
        ps.on_mcu_ps_sync(vport, true, true, t0 + 3_000, t0 + 3_000, &sta, &mut act);
        ps.on_ps_hold_timeout(vport, due, &sta, &mut act);
        assert_eq!(act.tx_inflight_limit, 1);
        assert_eq!(ps.peer(vport).unwrap().tx_inflight_limit, 1);

        ps.on_rx_pm_observe(vport, false, FWK_RX_PM_SLEEP, due + 500, due + 500, &sta, &mut act);
        assert!(!act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));
        assert_eq!(ps.peer(vport).unwrap().tx_inflight_limit, 1);
    }

    #[test]
    fn non_mlo_5g_and_2g_strictly_use_direct_idm_never_tcf_micro_doze() {
        // Even if MLO TCF micro-doze is explicitly opted in, non-MLO peers (Band 1 5G & Band 0 2G)
        // MUST NEVER enter bounce grace or TcfMicroDoze — they go straight Direct <-> IdmFence!
        let mut cfg = FwkConfig::default_ferro();
        cfg.flags |= FWK_CFG_MLO_TCF_DOZE;
        let mut ps = PsEngineState::new_const(cfg);

        let vp5 = 18u8;
        let mac5 = [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x55];
        assert!(ps.bind_peer(vp5, 129, FWK_BAND_5G, mac5, false, 1, false, 1_000));

        let mut sta5 = make_asleep_dual_mlo_sta();
        sta5.flags &= !FWK_STA_F_MLO;
        sta5.has_sec = 0;
        sta5.def.wcid = 129;
        sta5.def.band_idx = FWK_BAND_5G;
        sta5.def.flags &= !FWK_LINK_F_MCU_PS;

        let mut hw = FwkHwEpochSnap::empty();
        hw.valid = 1;
        hw.tcf_pending_valid = 1;
        let mut act = FwkPsAction::noop(vp5);
        let mut cact = FwkPsAction::noop(vp5);

        // 1. Non-MLO 5G authoritative MCU PS sleep -> 0 us grace, immediate SetIdmFence!
        ps.on_mcu_ps_sync(vp5, false, true, 100_000, 100_000, &sta5, &mut act);
        assert!(!ps.peer(vp5).unwrap().grace_active);
        assert_eq!(act.next_due_us, 100_000);
        assert_eq!(act.tx_inflight_limit, FWK_PS_TX_LIMIT);
        assert!(!act.has_flag(FWK_ACT_ARM_PS_HOLD));
        ps.tick_worker(vp5, 100_000, &sta5, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        ps.commit_op_result(vp5, FwkPsOp::SetIdmFence, false, FWK_OK, 100_000, &mut cact);
        assert_eq!(ps.peer(vp5).unwrap().mode_applied, PeerHwMode::IdmFence);
        assert_eq!(ps.doze_active, 0);

        // 2. Authoritative MCU wake -> 0 us wake hold, immediate SetDirect when backlog <= 16!
        ps.on_mcu_ps_sync(vp5, false, false, 110_000, 110_000, &sta5, &mut act);
        ps.tick_worker(vp5, 110_000, &sta5, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetDirect);
        assert_eq!(act.reason_code, FWK_REASON_WAKE_DRAIN_COMPLETE);
        ps.commit_op_result(vp5, FwkPsOp::SetDirect, false, FWK_OK, 110_000, &mut cact);
        assert_eq!(ps.peer(vp5).unwrap().mode_applied, PeerHwMode::Direct);

        // 3. Band-0 (2.4 GHz) non-MLO peer also uses 0 us grace + immediate SetIdmFence.
        let vp2 = 19u8;
        let mac2 = [0x02u8, 0x11, 0x22, 0x33, 0x44, 0x24];
        assert!(ps.bind_peer(vp2, 12, FWK_BAND_2G, mac2, false, 1, false, 1_000));
        let mut sta2 = sta5;
        sta2.def.wcid = 12;
        sta2.def.band_idx = FWK_BAND_2G;
        ps.on_mcu_ps_sync(vp2, false, true, 200_000, 200_000, &sta2, &mut act);
        assert!(!ps.peer(vp2).unwrap().grace_active);
        assert_eq!(act.next_due_us, 200_000);
        ps.tick_worker(vp2, 200_000, &sta2, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
    }

    #[test]
    fn concurrent_tcf_micro_doze_opt_in_allows_up_to_8_mlo_peers_then_caps() {
        let mut cfg = FwkConfig::default_ferro();
        cfg.flags |= FWK_CFG_MLO_TCF_DOZE;
        assert_eq!(cfg.max_concurrent_doze, 8);
        let mut ps = PsEngineState::new_const(cfg);
        let mut hw = FwkHwEpochSnap::empty();
        hw.valid = 1;
        hw.tcf_pending_valid = 1;

        // Bind 9 MLO Band-1 peers and put all 9 into dual sleep concurrently.
        for i in 0u8..9 {
            let vp = FWK_PS_VPORT_BASE + i;
            let wcid = 128u16 + i as u16;
            let mac = [0x02u8, 0xaa, 0xbb, 0xcc, 0xdd, i + 1];
            assert!(ps.bind_peer(vp, wcid, FWK_BAND_5G, mac, true, 1, false, 1_000));

            let mut sta = make_asleep_dual_mlo_sta();
            sta.def.wcid = wcid;
            sta.sec.wcid = 2 + i as u16;
            sta.woe_setup_wcid = wcid;
            sta.fw_mld_idx = wcid;
            sta.def.flags &= !FWK_LINK_F_MCU_PS;
            sta.sec.flags &= !FWK_LINK_F_MCU_PS;

            let mut act = FwkPsAction::noop(vp);
            let mut cact = FwkPsAction::noop(vp);
            ps.on_mcu_ps_sync(vp, false, true, 100_000, 100_000, &sta, &mut act);
            ps.on_mcu_ps_sync(vp, true, true, 100_000, 100_000, &sta, &mut act);
            ps.tick_worker(vp, 101_000, &sta, &hw, &mut act);
            if i < 8 {
                assert_eq!(
                    act.op,
                    FwkPsOp::SetTcfPace,
                    "MLO peer {} must enter TcfMicroDoze when FWK_CFG_MLO_TCF_DOZE opted in",
                    i
                );
                ps.commit_op_result(vp, FwkPsOp::SetTcfPace, false, FWK_OK, 101_000, &mut cact);
                assert_eq!(ps.peer(vp).unwrap().mode_applied, PeerHwMode::TcfMicroDoze);
            } else {
                assert_eq!(
                    act.op,
                    FwkPsOp::SetIdmFence,
                    "9th concurrent dozing MLO peer must cleanly fall back to SetIdmFence"
                );
                ps.commit_op_result(vp, FwkPsOp::SetIdmFence, false, FWK_OK, 101_000, &mut cact);
                assert_eq!(ps.peer(vp).unwrap().mode_applied, PeerHwMode::IdmFence);
            }
        }
        assert_eq!(ps.doze_active, 8);
    }

    #[test]
    fn clean_tx_ack_respects_3ms_guard_mcu_ps_and_clears_phantom_rx_pm_sleep() {
        let mut cfg = FwkConfig::default_ferro();
        cfg.flags |= FWK_CFG_RX_PM_SLEEP_FENCE;
        let mut ps = PsEngineState::new_const(cfg);
        let mut hw = FwkHwEpochSnap::empty();
        hw.valid = 1;
        hw.tcf_pending_valid = 1;

        // Peer 1: Band-1 non-MLO in IdmFence from opt-in unconfirmed rx_pm=2.
        let vp1 = 16u8;
        let mac1 = [0x02u8, 0x33, 0x44, 0x55, 0x66, 0x01];
        assert!(ps.bind_peer(vp1, 129, FWK_BAND_5G, mac1, false, 1, false, 1_000));
        let mut sta1 = make_asleep_dual_mlo_sta();
        sta1.flags &= !FWK_STA_F_MLO;
        sta1.has_sec = 0;
        sta1.def.wcid = 129;
        sta1.def.band_idx = FWK_BAND_5G;
        sta1.def.flags &= !FWK_LINK_F_MCU_PS;

        let mut act = FwkPsAction::noop(vp1);
        let mut cact = FwkPsAction::noop(vp1);
        let t0 = 100_000u64;
        ps.on_rx_pm_observe(vp1, false, FWK_RX_PM_SLEEP, t0, t0, &sta1, &mut act);
        ps.tick_worker(vp1, t0, &sta1, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        ps.commit_op_result(vp1, FwkPsOp::SetIdmFence, false, FWK_OK, t0, &mut cact);
        assert_eq!(ps.peer(vp1).unwrap().mode_applied, PeerHwMode::IdmFence);
        // Simulate C snapshot carrying live woe_rx_pm == 2 (and never had MCU PS_SYNC).
        sta1.def.rx_pm = FWK_RX_PM_SLEEP;
        sta1.def.rx_pm_ts_us = t0;

        // 1. Clean TX ACK at < 3_000 us (t0 + 2_999 us) MUST be ignored (no false wake)!
        ps.on_clean_tx_ack(vp1, false, t0 + 2_999, &sta1, &mut act);
        assert_eq!(act.action_flags, 0);
        assert_eq!(ps.peer(vp1).unwrap().def_rx_pm, FWK_RX_PM_SLEEP);
        assert!(ps.peer(vp1).unwrap().wanted_asleep);

        // 2. Clean TX ACK at >= 3_000 us (t0 + 3_000 us) MUST immediately clear rx_pm=2 & wake!
        ps.on_clean_tx_ack(vp1, false, t0 + 3_000, &sta1, &mut act);
        assert!(act.has_flag(FWK_ACT_CLEAR_DEF_RX_PM));
        assert!(act.has_flag(FWK_ACT_CLEAR_INFLIGHT_LIMIT));
        assert!(act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_TXQ_SCHEDULE));
        assert!(act.has_flag(FWK_ACT_CLEAR_RECHECK));
        assert!(act.has_flag(FWK_ACT_SCHEDULE_WORK));
        assert_eq!(act.next_due_us, t0 + 3_000);
        let p1 = ps.peer(vp1).unwrap();
        assert_eq!(p1.def_rx_pm, FWK_RX_PM_UNKNOWN);
        assert_eq!(p1.def_rx_pm_ts_us, 0);
        assert!(!p1.wanted_asleep);
        assert_eq!(p1.tx_inflight_limit, 0);
        assert_eq!(p1.rx_pm_ttl_expired, 0);
        // Worker restores Direct immediately with 0 us IDM wake hold!
        sta1.def.rx_pm = FWK_RX_PM_UNKNOWN;
        sta1.def.rx_pm_ts_us = 0;
        ps.tick_worker(vp1, t0 + 3_000, &sta1, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetDirect);
        ps.commit_op_result(vp1, FwkPsOp::SetDirect, false, FWK_OK, t0 + 3_000, &mut cact);
        assert_eq!(ps.peer(vp1).unwrap().mode_applied, PeerHwMode::Direct);

        // 3. Clean TX ACK from Band-0 IdmFence also clears rx_pm=2 & wakes cleanly.
        let vp2 = 17u8;
        let mac2 = [0x02u8, 0x33, 0x44, 0x55, 0x66, 0x02];
        assert!(ps.bind_peer(vp2, 12, FWK_BAND_2G, mac2, false, 1, false, 1_000));
        let mut sta2 = sta1;
        sta2.def.wcid = 12;
        sta2.def.band_idx = FWK_BAND_2G;
        let t2 = 200_000u64;
        ps.on_rx_pm_observe(vp2, false, FWK_RX_PM_SLEEP, t2, t2, &sta2, &mut act);
        ps.tick_worker(vp2, t2, &sta2, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        ps.commit_op_result(vp2, FwkPsOp::SetIdmFence, false, FWK_OK, t2, &mut cact);
        sta2.def.rx_pm = FWK_RX_PM_SLEEP;
        sta2.def.rx_pm_ts_us = t2;

        ps.on_clean_tx_ack(vp2, false, t2 + 4_000, &sta2, &mut act);
        assert!(act.has_flag(FWK_ACT_CLEAR_DEF_RX_PM));
        assert!(act.has_flag(FWK_ACT_CLEAR_INFLIGHT_LIMIT));
        assert!(!ps.peer(vp2).unwrap().wanted_asleep);
        sta2.def.rx_pm = FWK_RX_PM_UNKNOWN;
        sta2.def.rx_pm_ts_us = 0;
        ps.tick_worker(vp2, t2 + 4_000, &sta2, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetDirect);
        ps.commit_op_result(vp2, FwkPsOp::SetDirect, false, FWK_OK, t2 + 4_000, &mut cact);
        assert_eq!(ps.peer(vp2).unwrap().mode_applied, PeerHwMode::Direct);

        // 4. Clean TX ACK MUST be ignored when MCU PS is active (`mcu_ps == true`).
        let t3 = 300_000u64;
        sta1.def.flags |= FWK_LINK_F_MCU_PS;
        ps.on_mcu_ps_sync(vp1, false, true, t3, t3, &sta1, &mut act);
        if let Some(p) = ps.peer_mut(vp1) {
            p.def_rx_pm = FWK_RX_PM_SLEEP;
            p.def_rx_pm_ts_us = t3;
        }
        ps.on_clean_tx_ack(vp1, false, t3 + 10_000, &sta1, &mut act);
        assert_eq!(act.action_flags, 0);
        assert!(ps.peer(vp1).unwrap().wanted_asleep);
    }

    #[test]
    fn strict_oem_default_disables_tcf_doze_rx_pm_fence_r16_hold_and_tightens_drain() {
        let cfg = FwkConfig::default_ferro();
        // Verify strict OEM defaults.
        assert!(!cfg.has_flag(FWK_CFG_MLO_TCF_DOZE));
        assert!(!cfg.has_flag(FWK_CFG_RX_PM_SLEEP_FENCE));
        assert!(!cfg.has_flag(FWK_CFG_R16_PS_HOLD));
        assert_eq!(cfg.wake_hold_idm_us, 0);
        assert!(cfg.drain_max_us <= 6_000);
        assert_eq!(cfg.drain_max_us, 6_000);

        let mut ps = PsEngineState::new_const(cfg);
        let mut hw = FwkHwEpochSnap::empty();
        hw.valid = 1;
        hw.tcf_pending_valid = 1;

        // 1. Bind both an MLO peer and a non-MLO 5G peer.
        let vp_mlo = 16u8;
        let vp_5g = 17u8;
        assert!(ps.bind_peer(
            vp_mlo,
            128,
            FWK_BAND_5G,
            [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0],
            true,
            1,
            false,
            1_000,
        ));
        assert!(ps.bind_peer(
            vp_5g,
            129,
            FWK_BAND_5G,
            [0x02, 0x55, 0x66, 0x77, 0x88, 0x99],
            false,
            1,
            false,
            1_000,
        ));

        let mut sta_mlo = make_asleep_dual_mlo_sta();
        sta_mlo.def.flags &= !FWK_LINK_F_MCU_PS;
        sta_mlo.sec.flags &= !FWK_LINK_F_MCU_PS;

        let mut sta_5g = sta_mlo;
        sta_5g.flags &= !FWK_STA_F_MLO;
        sta_5g.has_sec = 0;
        sta_5g.def.wcid = 129;

        let mut act = FwkPsAction::noop(vp_mlo);
        let mut cact = FwkPsAction::noop(vp_mlo);

        // 2. Unconfirmed rx_pm=2 on BOTH MLO and non-MLO 5G MUST be observe-only:
        //    never sets def_rx_pm/sec_rx_pm, never sets wanted_asleep/tx_inflight_limit/PS_HOLD,
        //    never arms 120ms TTL, never enters IdmFence or TcfMicroDoze!
        ps.on_rx_pm_observe(vp_mlo, false, FWK_RX_PM_SLEEP, 100_000, 100_000, &sta_mlo, &mut act);
        assert_eq!(act.op, FwkPsOp::Noop);
        assert_eq!(act.action_flags, 0);
        ps.on_rx_pm_observe(vp_mlo, true, FWK_RX_PM_SLEEP, 100_000, 100_000, &sta_mlo, &mut act);
        assert_eq!(act.op, FwkPsOp::Noop);
        assert_eq!(act.action_flags, 0);
        ps.on_rx_pm_observe(vp_5g, false, FWK_RX_PM_SLEEP, 100_000, 100_000, &sta_5g, &mut act);
        assert_eq!(act.op, FwkPsOp::Noop);
        assert_eq!(act.action_flags, 0);

        let pm = ps.peer(vp_mlo).unwrap();
        assert_eq!(pm.rx_pm_sleep_observed, 2);
        assert_eq!(pm.def_rx_pm, FWK_RX_PM_UNKNOWN);
        assert_eq!(pm.sec_rx_pm, FWK_RX_PM_UNKNOWN);
        assert!(!pm.wanted_asleep && !pm.ps_hold_active && pm.tx_inflight_limit == 0);
        let p5 = ps.peer(vp_5g).unwrap();
        assert_eq!(p5.rx_pm_sleep_observed, 1);
        assert_eq!(p5.def_rx_pm, FWK_RX_PM_UNKNOWN);
        assert!(!p5.wanted_asleep && !p5.ps_hold_active && p5.tx_inflight_limit == 0);
        assert_eq!(ps.earliest_due_us(100_000), None);

        // Even if a C snapshot passed rx_pm == 2, link_effective_asleep must ignore it!
        let mut phantom_link = sta_5g.def;
        phantom_link.rx_pm = FWK_RX_PM_SLEEP;
        phantom_link.rx_pm_ts_us = 100_000;
        assert!(!link_effective_asleep(&phantom_link, 101_000, &cfg));

        // 3. Authoritative MCU PS_SYNC sleep routes BOTH MLO and non-MLO 5G to IdmFence
        //    (NEVER TcfMicroDoze) with clean MT_PS_TX_LIMIT = 8 and ZERO PS_HOLD.
        ps.on_mcu_ps_sync(vp_mlo, false, true, 200_000, 200_000, &sta_mlo, &mut act);
        ps.on_mcu_ps_sync(vp_mlo, true, true, 200_000, 200_000, &sta_mlo, &mut act);
        ps.tick_worker(vp_mlo, 201_000, &sta_mlo, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        ps.commit_op_result(vp_mlo, FwkPsOp::SetIdmFence, false, FWK_OK, 201_000, &mut cact);
        assert_eq!(ps.peer(vp_mlo).unwrap().mode_applied, PeerHwMode::IdmFence);
        assert_eq!(ps.doze_active, 0);

        ps.on_mcu_ps_sync(vp_5g, false, true, 200_000, 200_000, &sta_5g, &mut act);
        assert_eq!(act.next_due_us, 200_000);
        ps.tick_worker(vp_5g, 200_000, &sta_5g, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        ps.commit_op_result(vp_5g, FwkPsOp::SetIdmFence, false, FWK_OK, 200_000, &mut cact);
        assert_eq!(ps.peer(vp_5g).unwrap().mode_applied, PeerHwMode::IdmFence);
        assert_eq!(ps.peer(vp_5g).unwrap().tx_inflight_limit, FWK_PS_TX_LIMIT);

        // 4. r16 loss under default config records telemetry ONLY: NEVER arms PS_HOLD,
        //    NEVER switches to 1-frame TIM probe, NEVER schedules escalation.
        ps.on_r16_loss(vp_5g, 202_000, 16, 8, 24, &mut act);
        assert_eq!(act.op, FwkPsOp::Noop);
        assert_eq!(act.action_flags, 0);
        assert_eq!(act.reason_code, FWK_REASON_NONE);
        let p5 = ps.peer(vp_5g).unwrap();
        assert_eq!(p5.r16_loss_events, 24);
        assert!(!p5.ps_hold_active);
        assert_eq!(p5.ps_hold_arm_count, 0);
        assert_eq!(p5.tx_inflight_limit, FWK_PS_TX_LIMIT);

        // 5. RX PM=0 (awake) may STILL opportunistically clear a stale PS_HOLD if ever active.
        if let Some(p) = ps.peer_mut(vp_5g) {
            p.ps_hold_active = true;
            p.ps_hold_until_us = 250_000;
        }
        ps.on_rx_pm_observe(vp_5g, false, FWK_RX_PM_AWAKE, 203_000, 203_000, &sta_5g, &mut act);
        assert!(act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
        assert!(act.has_flag(FWK_ACT_TXQ_SCHEDULE));
        assert!(!ps.peer(vp_5g).unwrap().ps_hold_active);

        // 6. Wake drain from IdmFence completes immediately (0 us wake hold) when clear,
        //    and caps strictly at 6_000 us under saturated TXQ backlog.
        ps.on_mcu_ps_sync(vp_5g, false, false, 300_000, 300_000, &sta_5g, &mut act);
        ps.tick_worker(vp_5g, 300_000, &sta_5g, &hw, &mut act);
        assert_eq!(act.op, FwkPsOp::SetDirect);
        assert_eq!(act.reason_code, FWK_REASON_WAKE_DRAIN_COMPLETE);
        ps.commit_op_result(vp_5g, FwkPsOp::SetDirect, false, FWK_OK, 300_000, &mut cact);
        assert_eq!(ps.peer(vp_5g).unwrap().mode_applied, PeerHwMode::Direct);

        // Saturated backlog on MLO wake caps strictly at 6_000 us!
        hw.txq_backlog = 64;
        ps.on_mcu_ps_sync(vp_mlo, false, false, 300_000, 300_000, &sta_mlo, &mut act);
        ps.on_mcu_ps_sync(vp_mlo, true, false, 300_000, 300_000, &sta_mlo, &mut act);
        let mut t = 300_000u64;
        for _ in 0..20 {
            ps.tick_worker(vp_mlo, t, &sta_mlo, &hw, &mut act);
            if act.op == FwkPsOp::SetDirect {
                ps.commit_op_result(vp_mlo, FwkPsOp::SetDirect, false, FWK_OK, t, &mut cact);
                break;
            }
            assert!(act.next_due_us > t);
            t = act.next_due_us;
        }
        assert_eq!(ps.peer(vp_mlo).unwrap().mode_applied, PeerHwMode::Direct);
        assert_eq!(ps.peer(vp_mlo).unwrap().drain_last_us, 6_000);
    }
}
