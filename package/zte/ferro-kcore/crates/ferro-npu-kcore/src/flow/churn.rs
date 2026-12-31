// SPDX-License-Identifier: GPL-2.0-only
//! Lockless flow-churn CPS soft-park FSM, mice-flow admission gate with 3-pkt
//! SQM fast-track exemption, lockless empty-bucket precheck (Patch 784), and
//! tiered HW retry backoff / WANT_STATS scheduling (Patch 987).
//!
//! Uses ONLY `core::sync::atomic` (`Acquire`/`Release`/`AcqRel`/`Relaxed`) —
//! zero locks, zero heap, safe across dual ARM Cortex-A53 cores.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

use super::errno::{EAGAIN, ENOSPC};

/// Default minimum post-handshake packets before flowtable offload (Patch 784).
pub const DEFAULT_ADMIT_PKTS: u8 = 6;

/// SQM-marked priority flows bypass the 6-pkt mice gate after 3 packets (Patch 318 / 784).
pub const SQM_FAST_TRACK_PKTS: u8 = 3;

/// Bit 7 of `ct->ft_admit_pkts`: ensures each flow increments the CPS window at most once.
pub const ADMIT_COUNTED_BIT: u8 = 0x80;
pub const ADMIT_PKTS_MASK: u8 = 0x7f;

/// Default CPS hysteresis thresholds (Patch 784).
pub const DEFAULT_ENTER_CPS: u32 = 12_000;
pub const DEFAULT_EXIT_CPS: u32 = 6_000;

/// Maximum exponential shift for generic HW retry backoff (`NF_FLOW_HW_RETRY_MAX_SHIFT`).
pub const RETRY_GENERIC_MAX_SHIFT: u32 = 5;

/// `hw_sync_pending` flag bits (Patch 987).
pub const HW_SYNC_FORCE_STATS: u32 = 1 << 0;
pub const HW_SYNC_HW_RESYNC: u32 = 1 << 1;

/// Per-flow offload scheduling flag bits (Patch 987).
pub const FLOW_F_PENDING: u32 = 1 << 0;
pub const FLOW_F_WANT_DEL: u32 = 1 << 1;
pub const FLOW_F_WANT_STATS: u32 = 1 << 2;
pub const FLOW_F_HW_DYING: u32 = 1 << 3;
pub const FLOW_F_HW_DEAD: u32 = 1 << 4;

/// Output of the mice-flow admission gate ([`admit_gate`]).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AdmitDecision {
    pub admitted: bool,
    /// `true` on the first time this flow crosses the admission gate (at most once).
    pub count_new: bool,
    pub sqm_fast: bool,
    pub _pad: u8,
}

/// Combined outcome of mice gate + CPS soft-park evaluation.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ChurnAction {
    /// Flow has not yet accumulated enough packets (`< admit_pkts`, or `< 3` for SQM fast-track).
    HoldMice = 0,
    /// CPS soft-park is active and this non-SQM flow is skipped without workqueue allocation.
    SoftParked = 1,
    /// Admit flow to hardware offload workqueue.
    AdmitOffload = 2,
}

/// Mice-flow admission gate mirroring `nft_flow_admit_gate()` (Patch 784).
///
/// Updates `ft_admit_pkts` in place using bit 7 (`ADMIT_COUNTED_BIT`) so every
/// connection increments the 1-second CPS window at most once even across
/// retries or soft-park skips.
pub fn admit_gate(ft_admit_pkts: &mut u8, admit_min: u8, sqm_fast: bool) -> AdmitDecision {
    let raw = *ft_admit_pkts;
    let mut pkts = raw & ADMIT_PKTS_MASK;
    let min_pkts = if admit_min > ADMIT_PKTS_MASK {
        ADMIT_PKTS_MASK
    } else {
        admit_min
    };
    let counted = (raw & ADMIT_COUNTED_BIT) != 0;

    if pkts < min_pkts {
        pkts = pkts.saturating_add(1);
        *ft_admit_pkts = (raw & ADMIT_COUNTED_BIT) | pkts;
    }

    if pkts < min_pkts {
        if pkts >= SQM_FAST_TRACK_PKTS && sqm_fast {
            *ft_admit_pkts = (raw & ADMIT_COUNTED_BIT) | min_pkts;
        } else {
            return AdmitDecision {
                admitted: false,
                count_new: false,
                sqm_fast,
                _pad: 0,
            };
        }
    }

    if !counted {
        *ft_admit_pkts = ADMIT_COUNTED_BIT | min_pkts;
    }

    AdmitDecision {
        admitted: true,
        count_new: !counted,
        sqm_fast,
        _pad: 0,
    }
}

/// Lockless 1-second rolling-window CPS hysteresis soft-park FSM (Patch 784).
///
/// All state transitions use atomic CAS / fetch-add with `Acquire`/`Release`
/// memory ordering so multiple packet-processing CPUs can call [`Self::eval`]
/// concurrently without locks.
pub struct SoftParkFsm {
    win_start_ticks: AtomicU64,
    win_cnt: AtomicU32,
    active: AtomicBool,
    skips: AtomicU64,
    last_window_cps: AtomicU32,
    enter_cps: AtomicU32,
    exit_cps: AtomicU32,
    admit_pkts: AtomicU32,
}

impl SoftParkFsm {
    /// Creates a new FSM initialized at `initial_ticks` with Patch 784 defaults
    /// (`admit_pkts = 6`, `enter_cps = 12000`, `exit_cps = 6000`).
    pub const fn new(initial_ticks: u64) -> Self {
        Self {
            win_start_ticks: AtomicU64::new(initial_ticks),
            win_cnt: AtomicU32::new(0),
            active: AtomicBool::new(false),
            skips: AtomicU64::new(0),
            last_window_cps: AtomicU32::new(0),
            enter_cps: AtomicU32::new(DEFAULT_ENTER_CPS),
            exit_cps: AtomicU32::new(DEFAULT_EXIT_CPS),
            admit_pkts: AtomicU32::new(DEFAULT_ADMIT_PKTS as u32),
        }
    }

    /// Updates runtime-tunable parameters (`enter_cps == 0` disables soft-park).
    pub fn configure(&self, admit_pkts: u8, enter_cps: u32, exit_cps: u32) {
        self.admit_pkts
            .store((admit_pkts & ADMIT_PKTS_MASK) as u32, Ordering::Release);
        self.enter_cps.store(enter_cps, Ordering::Release);
        self.exit_cps.store(exit_cps, Ordering::Release);
    }

    #[inline]
    pub fn is_parked(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn skips(&self) -> u64 {
        self.skips.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn last_window_cps(&self) -> u32 {
        self.last_window_cps.load(Ordering::Relaxed)
    }

    #[inline]
    pub fn current_window_count(&self) -> u32 {
        self.win_cnt.load(Ordering::Relaxed)
    }

    /// Lockless evaluation mirroring `nft_flow_soft_park_eval()` (Patch 784).
    ///
    /// Returns `true` when offload MUST be skipped (soft-parked non-SQM flow),
    /// or `false` when offload may proceed (not parked, or SQM fast-track exempt).
    pub fn eval(
        &self,
        now_ticks: u64,
        hz: u64,
        count_new: bool,
        sqm_fast: bool,
    ) -> bool {
        let enter_cps = self.enter_cps.load(Ordering::Acquire);
        if enter_cps == 0 || hz == 0 {
            if self.active.load(Ordering::Acquire) {
                self.active.store(false, Ordering::Release);
            }
            return false;
        }
        let raw_exit = self.exit_cps.load(Ordering::Acquire);
        let exit_cps = if raw_exit > enter_cps {
            enter_cps
        } else {
            raw_exit
        };

        let win = self.win_start_ticks.load(Ordering::Acquire);
        let elapsed = now_ticks.wrapping_sub(win) as i64;
        if elapsed >= (hz as i64) {
            if self
                .win_start_ticks
                .compare_exchange(win, now_ticks, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                let prev_cnt = self.win_cnt.swap(0, Ordering::AcqRel);
                let prev_cps = if elapsed >= (hz.saturating_mul(2) as i64) {
                    0u32
                } else {
                    let denom = (elapsed as u64).max(1);
                    let scaled = (prev_cnt as u64).saturating_mul(hz) / denom;
                    if scaled > (u32::MAX as u64) {
                        u32::MAX
                    } else {
                        scaled as u32
                    }
                };
                self.last_window_cps.store(prev_cps, Ordering::Relaxed);
                if self.active.load(Ordering::Acquire) && prev_cps <= exit_cps {
                    self.active.store(false, Ordering::Release);
                }
            }
        }

        let mut parked = self.active.load(Ordering::Acquire);
        if count_new {
            let cnt = self.win_cnt.fetch_add(1, Ordering::AcqRel).wrapping_add(1);
            if !parked && cnt >= enter_cps {
                self.active.store(true, Ordering::Release);
                parked = true;
            }
        }

        if parked && !sqm_fast {
            self.skips.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Convenience millisecond wrapper (`hz = 1000`).
    #[inline]
    pub fn eval_ms(&self, now_ms: u64, count_new: bool, sqm_fast: bool) -> bool {
        self.eval(now_ms, 1_000, count_new, sqm_fast)
    }

    /// Full two-stage admission pipeline: runs [`admit_gate`] followed by
    /// lockless [`Self::eval`].
    pub fn evaluate_flow(
        &self,
        ft_admit_pkts: &mut u8,
        now_ticks: u64,
        hz: u64,
        sqm_fast: bool,
    ) -> ChurnAction {
        let admit_min = self.admit_pkts.load(Ordering::Acquire) as u8;
        let gate = admit_gate(ft_admit_pkts, admit_min, sqm_fast);
        if !gate.admitted {
            return ChurnAction::HoldMice;
        }
        if self.eval(now_ticks, hz, gate.count_new, gate.sqm_fast) {
            ChurnAction::SoftParked
        } else {
            ChurnAction::AdmitOffload
        }
    }
}

// ==================== Lockless Empty-Bucket Precheck (Patch 784) ====================

/// Computes a 64-bit golden-ratio hash bucket index matching Linux `hash_long()`.
#[inline]
pub const fn cookie_bucket_index(cookie: u64, bits: u32) -> usize {
    if bits == 0 || bits > 30 {
        return 0;
    }
    const GOLDEN_RATIO_64: u64 = 0x61C8_8646_80B5_83EB;
    (cookie.wrapping_mul(GOLDEN_RATIO_64) >> (64 - bits)) as usize
}

/// Lockless empty-bucket precheck mirroring `zx279133_flows_bucket_empty()` (Patch 784).
///
/// Allows negative lookup paths (parse rejection or secondary `FLOW_CLS_DESTROY`)
/// to bail out immediately without acquiring `offload->lock` when the target
/// bucket head pointer (`AtomicUsize`) is null (`0`).
#[inline]
pub fn is_cookie_bucket_empty(bucket_heads: &[AtomicUsize], cookie: u64, bits: u32) -> bool {
    if bucket_heads.is_empty() || bits == 0 || bits > 30 {
        return true;
    }
    let idx = cookie_bucket_index(cookie, bits);
    match bucket_heads.get(idx) {
        Some(head) => head.load(Ordering::Acquire) == 0,
        None => true,
    }
}

// ==================== Tiered HW Retry Backoff & Scheduling (Patch 987) ====================

/// Computes tiered hardware retry delay in milliseconds, mirroring
/// `nf_flow_hw_retry_delay()` (Patch 987):
/// - `-ENOSPC`: `16s << min(failures - 1, 2)` -> `16s`, `32s`, `64s`
/// - `-EAGAIN`: `250ms << min(failures - 1, 5)` -> `250ms .. 8s`
/// - Other errors: `1s << min(failures - 1, 5)` -> `1s .. 32s`
#[inline]
pub const fn hw_retry_delay_ms(error: i32, failures: u8) -> u32 {
    let shift = if failures > 1 {
        (failures - 1) as u32
    } else {
        0
    };
    if error == ENOSPC {
        let s = if shift > 2 { 2 } else { shift };
        16_000u32 << s
    } else if error == EAGAIN {
        let s = if shift > 5 { 5 } else { shift };
        250u32 << s
    } else {
        let s = if shift > RETRY_GENERIC_MAX_SHIFT {
            RETRY_GENERIC_MAX_SHIFT
        } else {
            shift
        };
        1_000u32 << s
    }
}

/// Returns `true` if `nf_flow_offload_expedite_retry()` (Patch 987) should
/// reset retry backoff immediately on `HW_RESYNC`.
///
/// Explicitly returns `false` for `-ENOSPC` so full-table spillover keeps its
/// `16s..64s` backoff and never thrashes the 4,096-slot `FAST_IKEY` table.
#[inline]
pub const fn should_expedite_retry(
    error: i32,
    in_retry_state: bool,
    teardown_or_dying: bool,
) -> bool {
    in_retry_state && !teardown_or_dying && error != ENOSPC
}

/// Computes adaptive flowtable offload workqueue shard count from online CPU
/// count (`nf_flow_offload_calc_shards()`, Patch 987: 2 on dual-core ZX279133).
#[inline]
pub const fn calc_offload_shards(cpus: u32) -> u32 {
    if cpus >= 4 {
        4
    } else if cpus >= 2 {
        2
    } else {
        1
    }
}

/// Lockless split `hw_sync_pending` accumulator (Patch 987) distinguishing
/// `HW_SYNC_FORCE_STATS` vs `HW_SYNC_HW_RESYNC`.
pub struct HwSyncLatch {
    bits: AtomicU32,
}

impl HwSyncLatch {
    pub const fn new() -> Self {
        Self {
            bits: AtomicU32::new(0),
        }
    }

    #[inline]
    pub fn request(&self, flags: u32) {
        self.bits.fetch_or(flags, Ordering::Release);
    }

    #[inline]
    pub fn take_all(&self) -> u32 {
        self.bits.swap(0, Ordering::AcqRel)
    }
}

/// Drains `FLOW_F_WANT_STATS` and `FLOW_F_WANT_DEL` transitions locklessly
/// (Patch 987) so `nf_flow_offload_stats_force()` is never silently dropped
/// while `FLOW_F_PENDING` is set, and `FLOW_F_WANT_DEL` cancels pending stats.
#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PendingDrainAction {
    Done = 0,
    RunDelete = 1,
    RunStats = 2,
}

/// Evaluates the next pending work action before clearing `FLOW_F_PENDING`.
pub fn drain_pending_work_flags(flags: &AtomicU32, is_destroy_cmd: bool) -> PendingDrainAction {
    let cur = flags.load(Ordering::Acquire);
    if (cur & FLOW_F_HW_DEAD) != 0 {
        flags.fetch_and(!FLOW_F_PENDING, Ordering::Release);
        return PendingDrainAction::Done;
    }
    if !is_destroy_cmd && (cur & FLOW_F_HW_DYING) == 0 && (cur & FLOW_F_WANT_DEL) != 0 {
        let prev = flags.fetch_and(!(FLOW_F_WANT_DEL | FLOW_F_WANT_STATS), Ordering::AcqRel);
        if (prev & FLOW_F_WANT_DEL) != 0 {
            flags.fetch_or(FLOW_F_HW_DYING, Ordering::Release);
            return PendingDrainAction::RunDelete;
        }
    }
    if !is_destroy_cmd
        && (cur & (FLOW_F_HW_DYING | FLOW_F_WANT_DEL)) == 0
        && (cur & FLOW_F_WANT_STATS) != 0
    {
        let prev = flags.fetch_and(!FLOW_F_WANT_STATS, Ordering::AcqRel);
        if (prev & FLOW_F_WANT_STATS) != 0 {
            return PendingDrainAction::RunStats;
        }
    }
    flags.fetch_and(!FLOW_F_PENDING, Ordering::AcqRel);
    PendingDrainAction::Done
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[test]
    fn cps_spike_0_to_15k_to_5k_hysteresis_and_sqm_3pkt_exemption() {
        let fsm = SoftParkFsm::new(10_000); // start at t = 10s
        assert!(!fsm.is_parked());

        // 1. Mice gate: non-SQM requires 6 pkts; SQM fast-track admits on pkt 3!
        let mut norm_ct = 0u8;
        for _ in 0..5 {
            assert_eq!(
                fsm.evaluate_flow(&mut norm_ct, 10_050, 1_000, false),
                ChurnAction::HoldMice
            );
        }
        assert_eq!(
            fsm.evaluate_flow(&mut norm_ct, 10_060, 1_000, false),
            ChurnAction::AdmitOffload
        );
        assert_eq!(norm_ct & ADMIT_COUNTED_BIT, ADMIT_COUNTED_BIT);

        let mut sqm_ct = 0u8;
        assert_eq!(
            fsm.evaluate_flow(&mut sqm_ct, 10_070, 1_000, true),
            ChurnAction::HoldMice
        );
        assert_eq!(
            fsm.evaluate_flow(&mut sqm_ct, 10_075, 1_000, true),
            ChurnAction::HoldMice
        );
        // 3rd packet for SQM fast-track admits immediately!
        assert_eq!(
            fsm.evaluate_flow(&mut sqm_ct, 10_080, 1_000, true),
            ChurnAction::AdmitOffload
        );

        // 2. Spike to 15,000 CPS in window [10s..11s): enters soft-park at 12,000
        // (already counted 2 flows above)
        for i in 2..15_000u32 {
            let skipped = fsm.eval_ms(10_500, true, false);
            if i + 1 < DEFAULT_ENTER_CPS {
                assert!(!skipped, "should not park before 12k CPS (i={i})");
            } else {
                assert!(skipped, "should park at >=12k CPS (i={i})");
            }
        }
        assert!(fsm.is_parked());
        assert_eq!(fsm.skips(), 3_001); // flows 12000..=15000 inclusive

        // 3. While parked, SQM 3-pkt fast-track flow MUST still bypass soft-park!
        let mut sqm_during_storm = 0u8;
        assert_eq!(
            fsm.evaluate_flow(&mut sqm_during_storm, 10_900, 1_000, true),
            ChurnAction::HoldMice
        );
        assert_eq!(
            fsm.evaluate_flow(&mut sqm_during_storm, 10_910, 1_000, true),
            ChurnAction::HoldMice
        );
        assert_eq!(
            fsm.evaluate_flow(&mut sqm_during_storm, 10_920, 1_000, true),
            ChurnAction::AdmitOffload
        );

        // 4. Window rollover at t = 11s: previous window was ~15k CPS (> 6k) -> stays parked!
        assert!(fsm.eval_ms(11_000, true, false));
        assert!(fsm.is_parked());
        assert!(fsm.last_window_cps() >= 15_000);

        // 5. Window [11s..12s) gets 8,000 CPS (between exit=6k and enter=12k) -> hysteresis keeps parked!
        for _ in 1..8_000u32 {
            assert!(fsm.eval_ms(11_500, true, false));
        }
        // Rollover at t = 12s: prev_cps = 8,000 > 6,000 -> STILL parked!
        assert!(fsm.eval_ms(12_000, true, false));
        assert!(fsm.is_parked());
        assert_eq!(fsm.last_window_cps(), 8_000);

        // 6. Window [12s..13s) drops to 5,000 CPS (<= 6,000 exit_cps)
        for _ in 1..5_000u32 {
            assert!(fsm.eval_ms(12_500, true, false));
        }
        // Rollover at t = 13s: prev_cps = 5,000 <= 6,000 -> EXITS soft-park!
        assert!(!fsm.eval_ms(13_000, true, false));
        assert!(!fsm.is_parked());
        assert_eq!(fsm.last_window_cps(), 5_000);
    }

    #[test]
    fn empty_bucket_precheck_and_patch987_tiered_backoff() {
        let mut buckets = Vec::with_capacity(64);
        for _ in 0..64 {
            buckets.push(AtomicUsize::new(0));
        }
        let cookie = 0xffff_8000_1234_5678u64;
        assert!(is_cookie_bucket_empty(&buckets, cookie, 6));
        let idx = cookie_bucket_index(cookie, 6);
        buckets[idx].store(0xdead_beef, Ordering::Release);
        assert!(!is_cookie_bucket_empty(&buckets, cookie, 6));
        buckets[idx].store(0, Ordering::Release);
        assert!(is_cookie_bucket_empty(&buckets, cookie, 6));

        // Patch 987 tiered retry delays
        assert_eq!(hw_retry_delay_ms(EAGAIN, 1), 250);
        assert_eq!(hw_retry_delay_ms(EAGAIN, 2), 500);
        assert_eq!(hw_retry_delay_ms(EAGAIN, 6), 8_000);
        assert_eq!(hw_retry_delay_ms(EAGAIN, 10), 8_000); // capped at shift 5

        assert_eq!(hw_retry_delay_ms(ENOSPC, 1), 16_000);
        assert_eq!(hw_retry_delay_ms(ENOSPC, 2), 32_000);
        assert_eq!(hw_retry_delay_ms(ENOSPC, 3), 64_000);
        assert_eq!(hw_retry_delay_ms(ENOSPC, 9), 64_000); // capped at shift 2

        assert_eq!(hw_retry_delay_ms(-5, 1), 1_000);
        assert_eq!(hw_retry_delay_ms(-5, 4), 8_000);

        // -ENOSPC never expedited on HW_RESYNC
        assert!(!should_expedite_retry(ENOSPC, true, false));
        assert!(should_expedite_retry(EAGAIN, true, false));
        assert!(!should_expedite_retry(EAGAIN, true, true));

        // Dual-core ZX279133 -> 2 shards
        assert_eq!(calc_offload_shards(1), 1);
        assert_eq!(calc_offload_shards(2), 2);
        assert_eq!(calc_offload_shards(4), 4);

        // WANT_STATS drain before clearing PENDING, cancelled by WANT_DEL
        let f = AtomicU32::new(FLOW_F_PENDING | FLOW_F_WANT_STATS);
        assert_eq!(drain_pending_work_flags(&f, false), PendingDrainAction::RunStats);
        assert_eq!(drain_pending_work_flags(&f, false), PendingDrainAction::Done);
        assert_eq!(f.load(Ordering::Acquire) & FLOW_F_PENDING, 0);

        let f2 = AtomicU32::new(FLOW_F_PENDING | FLOW_F_WANT_STATS | FLOW_F_WANT_DEL);
        assert_eq!(drain_pending_work_flags(&f2, false), PendingDrainAction::RunDelete);
        assert_eq!(f2.load(Ordering::Acquire) & FLOW_F_WANT_STATS, 0);
        assert_ne!(f2.load(Ordering::Acquire) & FLOW_F_HW_DYING, 0);
    }
}
