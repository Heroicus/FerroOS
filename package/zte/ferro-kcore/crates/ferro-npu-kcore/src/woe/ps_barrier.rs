// SPDX-License-Identifier: GPL-2.0-only
//! Power-save barrier, RX-PM vs MCU Tag 2 timestamp ordering, per-vport IDM
//! Q11 punt epoch isolation, kicked-vs-allocated CPU DMAD epoch separation,
//! and Dekker `PS_HOLD` verifier.
//!
//! Eradicates NPU/Wi-Fi Races 2, 3, 4, and 5:
//! - **Race 2**: Separates `ps_span_valid` from RX-PM debounce
//!   (`pm_rx_debounce_us`), preventing single-link 5 GHz `PM=1` from
//!   prematurely slamming ERAM `r36[29]=1` or spilling onto 2.4 GHz.
//! - **Race 3**: Monotonic timestamp ordering prevents delayed MCU Tag 2
//!   bitmaps from clobbering newer RX `PM=0` wakes, with bounded RX-PM TTL.
//! - **Race 4**: Tracks per-vport `punt_enqueued` vs `punt_xmitted` counters
//!   strictly isolated from continuous `0x62` WOE RX traps on Q11.
//! - **Race 5**: Separates `cpu_dmad_kicked` (advanced ONLY on `WR` register
//!   kick) from `cpu_dmad_alloc`, eliminating false drain stalls on unkicked
//!   or aborted DMAD allocations.
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing,
//! and caller-owned in-place initialization (`<= 512 B` stack frames).

use ferro_kcore_abi::errno::{EINVAL, EIO};
use ferro_kcore_abi::ring::{ring_dist, ring_next};
use ferro_kcore_abi::time::{elapsed_u64, expired_u64, time_after_eq_u64, time_before_u64};

/// Hardware Wi-Fi logical vport bounds (`16..=47`).
pub const PS_VPORT_BASE: u8 = 16;
pub const PS_VPORT_MAX: u8 = 47;
pub const PS_VPORT_COUNT: usize = 32;
/// Number of WOE radio bands (`0` = 2.4 GHz, `1` = 5 GHz).
pub const PS_BAND_COUNT: usize = 2;

/// Default RX-PM debounce window (`4 ms` = `4_000 us`), matching SPEC §2.1.
pub const DEFAULT_PM_RX_DEBOUNCE_US: u32 = 4_000;
/// Maximum allowed RX-PM debounce window (`20 ms`).
pub const MAX_PM_RX_DEBOUNCE_US: u32 = 20_000;
/// Default RX-PM TTL expiry (`15 ms` = `15_000 us`) preventing stranded `rx_pm=2`.
pub const DEFAULT_RX_PM_TTL_US: u32 = 15_000;

/// Single-link 5 GHz micro-doze pacing profile (`fill=8, cap=4096`).
pub const SINGLE_LINK_5G_DOZE_FILL: u32 = 8;
pub const SINGLE_LINK_5G_DOZE_CAP: u32 = 4096;

/// RX-PM observation states (`0` unknown, `1` awake `PM=0`, `2` asleep `PM=1`).
pub const RX_PM_UNKNOWN: u8 = 0;
pub const RX_PM_AWAKE: u8 = 1;
pub const RX_PM_ASLEEP: u8 = 2;

/// Band bitmask flags for MLO peer link membership.
pub const BAND_MASK_2G: u8 = 1 << 0;
pub const BAND_MASK_5G: u8 = 1 << 1;
pub const BAND_MASK_DUAL: u8 = BAND_MASK_2G | BAND_MASK_5G;

/// Action emitted by [`FnkPsLinkBarrier`] on RX-PM, MCU Tag 2, or timer tick.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkPsBarrierAction {
    /// No NPU hardware change (debouncing, already settled, or stale event ignored).
    HoldNoChange = 0,
    /// Single-link 5 GHz sleep while 2.4 GHz stays awake: pace 5 GHz via TCF
    /// micro-doze WITHOUT slamming ERAM `r36[29]=1` or spilling onto 2.4 GHz!
    PaceTcfSingleLink5g = 1,
    /// Confirmed dual-link (or single-band) sleep after debounce -> bounded TCF micro-doze.
    EnterTcfDualSleep = 2,
    /// Confirmed sleep requiring full ERAM `r36[29]=1` IDM fence.
    EscalateIdmFence = 3,
    /// Confirmed wake (newer RX `PM=0` or MCU wake) -> cancel pending sleep & clear PS.
    FastWakeClear = 4,
}

/// Per-vport PS barrier & isolated Q11 punt epoch tracker (Fixes Races 2, 3, 4).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkVportPsBarrier {
    /// Isolated per-vport Q11 PS punt enqueued count (excludes `0x62` RX traps!).
    pub punt_enqueued: u64,
    /// Isolated per-vport Q11 PS punt completed/dropped count.
    pub punt_xmitted: u64,
    /// Monotonic µs timestamp of latest RX-PM observation.
    pub rx_pm_ts_us: u64,
    /// Monotonic µs timestamp of latest MCU Tag 2 / PS_SYNC report.
    pub mcu_ps_ts_us: u64,
    /// Monotonic µs timestamp when current RX `PM=1` debounce began (`0` = idle).
    pub pending_sleep_since_us: u64,
    /// Configured RX-PM debounce duration in microseconds (default `4_000`).
    pub pm_rx_debounce_us: u32,
    /// Configured RX-PM TTL expiry in microseconds (default `15_000`).
    pub rx_pm_ttl_us: u32,
    /// Number of delayed/stale MCU Tag 2 reports rejected by timestamp ordering.
    pub stale_mcu_ignored: u32,
    /// Number of stranded `rx_pm=2` entries expired by TTL.
    pub rx_pm_ttl_expired: u32,
    /// WCID span covered by last full MCU Tag 2 bitmap (`0` if invalid).
    pub ps_span_wcids: u16,
    /// `1` ONLY when last MCU Tag 2 bitmap attested all peer WCIDs; strictly
    /// independent from RX-PM debounce (`pm_rx_debounce_us`).
    pub ps_span_valid: u8,
    /// `RX_PM_UNKNOWN` (0), `RX_PM_AWAKE` (1), or `RX_PM_ASLEEP` (2).
    pub rx_pm_state: u8,
    /// Latest accepted MCU PS state (`0` awake, `1` asleep).
    pub mcu_ps_state: u8,
    /// Active peer band mask (`BAND_MASK_2G`, `BAND_MASK_5G`, or `BAND_MASK_DUAL`).
    pub peer_band_mask: u8,
    /// Bands currently confirmed asleep (`bit 0` = 2.4 GHz, `bit 1` = 5 GHz).
    pub asleep_band_mask: u8,
    /// Primary link band of this vport (`0` = 2.4 GHz, `1` = 5 GHz).
    pub band_idx: u8,
}

impl FnkVportPsBarrier {
    /// Resets per-vport barrier and punt counters in place.
    #[inline]
    pub fn reset(&mut self) {
        self.punt_enqueued = 0;
        self.punt_xmitted = 0;
        self.rx_pm_ts_us = 0;
        self.mcu_ps_ts_us = 0;
        self.pending_sleep_since_us = 0;
        self.pm_rx_debounce_us = DEFAULT_PM_RX_DEBOUNCE_US;
        self.rx_pm_ttl_us = DEFAULT_RX_PM_TTL_US;
        self.stale_mcu_ignored = 0;
        self.rx_pm_ttl_expired = 0;
        self.ps_span_wcids = 0;
        self.ps_span_valid = 0;
        self.rx_pm_state = RX_PM_UNKNOWN;
        self.mcu_ps_state = 0;
        self.peer_band_mask = 0;
        self.asleep_band_mask = 0;
        self.band_idx = 0;
    }

    /// Configures peer band topology and debounce parameters for this vport.
    #[inline]
    pub fn configure(
        &mut self,
        band_idx: u8,
        peer_band_mask: u8,
        pm_rx_debounce_us: u32,
        rx_pm_ttl_us: u32,
    ) {
        self.band_idx = band_idx & 1;
        self.peer_band_mask = peer_band_mask & BAND_MASK_DUAL;
        self.pm_rx_debounce_us = if pm_rx_debounce_us > MAX_PM_RX_DEBOUNCE_US {
            MAX_PM_RX_DEBOUNCE_US
        } else {
            pm_rx_debounce_us
        };
        self.rx_pm_ttl_us = if rx_pm_ttl_us == 0 {
            DEFAULT_RX_PM_TTL_US
        } else {
            rx_pm_ttl_us
        };
    }

    /// Invalidates `ps_span_valid` (e.g., on single-WCID report, link change, or SER).
    #[inline]
    pub fn invalidate_ps_span(&mut self) {
        self.ps_span_valid = 0;
        self.ps_span_wcids = 0;
    }

    /// Processes an RX frame PM-bit observation on `link_band` (`0` = 2.4G, `1` = 5G)
    /// at monotonic timestamp `ts_us`.
    ///
    /// - `pm_asleep == false` (`PM=0`): immediately wakes, cancels debounce,
    ///   and records `rx_pm_ts_us` so delayed MCU Tag 2 bitmaps cannot clobber it.
    /// - `pm_asleep == true` (`PM=1`): arms `pm_rx_debounce_us` (NEVER mutating
    ///   `ps_span_valid`!), and once debounced classifies single-link 5 GHz sleep
    ///   as `PaceTcfSingleLink5g` instead of slamming `r36[29]=1` or spilling to 2.4G!
    pub fn on_rx_pm(
        &mut self,
        link_band: u8,
        pm_asleep: bool,
        ts_us: u64,
        tcf_available: bool,
    ) -> FnkPsBarrierAction {
        let bbit = 1u8 << (link_band & 1);
        // Ignore out-of-order older RX observations.
        if self.rx_pm_ts_us != 0 && time_before_u64(ts_us, self.rx_pm_ts_us) {
            return FnkPsBarrierAction::HoldNoChange;
        }
        self.rx_pm_ts_us = ts_us;

        if !pm_asleep {
            self.rx_pm_state = RX_PM_AWAKE;
            self.asleep_band_mask &= !bbit;
            self.pending_sleep_since_us = 0;
            // A newer RX PM=0 wake overrides older MCU sleep state (Race 3 fix).
            if self.mcu_ps_state != 0 && time_after_eq_u64(ts_us, self.mcu_ps_ts_us) {
                self.mcu_ps_state = 0;
            }
            return FnkPsBarrierAction::FastWakeClear;
        }

        // PM=1 received on link_band.
        self.rx_pm_state = RX_PM_ASLEEP;
        self.asleep_band_mask |= bbit;
        if self.pending_sleep_since_us == 0 {
            self.pending_sleep_since_us = if ts_us == 0 { 1 } else { ts_us };
        }
        self.evaluate_sleep_action(ts_us, tcf_available)
    }

    /// Processes an MCU Tag 2 bitmap / `PS_SYNC` event timestamped at `event_ts_us`.
    ///
    /// **Fixes Race 3**: if `rx_pm_state == RX_PM_AWAKE` and `event_ts_us` is
    /// strictly older than `rx_pm_ts_us`, the delayed bitmap is ignored so it
    /// can NEVER clobber a newer RX `PM=0` wake!
    /// **Fixes Race 2**: updates `ps_span_valid` ONLY when `span_wcids > 0`
    /// covers the peer's WCID range; single-WCID reports (`span_wcids == 0`)
    /// clear `ps_span_valid` without touching RX-PM debounce.
    pub fn on_mcu_ps_sync(
        &mut self,
        link_band: u8,
        asleep: bool,
        span_wcids: u16,
        peer_max_wcid: u16,
        event_ts_us: u64,
        now_us: u64,
        tcf_available: bool,
    ) -> FnkPsBarrierAction {
        let bbit = 1u8 << (link_band & 1);

        // Reject out-of-order older MCU event relative to last accepted MCU event.
        if self.mcu_ps_ts_us != 0 && time_before_u64(event_ts_us, self.mcu_ps_ts_us) {
            self.stale_mcu_ignored = self.stale_mcu_ignored.saturating_add(1);
            return FnkPsBarrierAction::HoldNoChange;
        }

        // Race 3 Fix: delayed Tag 2 sleep bitmap MUST NOT clobber newer RX PM=0 wake!
        if asleep
            && self.rx_pm_state == RX_PM_AWAKE
            && self.rx_pm_ts_us != 0
            && time_before_u64(event_ts_us, self.rx_pm_ts_us)
        {
            self.stale_mcu_ignored = self.stale_mcu_ignored.saturating_add(1);
            return FnkPsBarrierAction::HoldNoChange;
        }

        self.mcu_ps_ts_us = event_ts_us;
        if span_wcids > 0 && span_wcids > peer_max_wcid {
            self.ps_span_wcids = span_wcids;
            self.ps_span_valid = 1;
        } else {
            self.ps_span_wcids = 0;
            self.ps_span_valid = 0;
        }

        if !asleep {
            self.mcu_ps_state = 0;
            self.asleep_band_mask &= !bbit;
            self.pending_sleep_since_us = 0;
            if self.rx_pm_state == RX_PM_ASLEEP && time_after_eq_u64(event_ts_us, self.rx_pm_ts_us) {
                self.rx_pm_state = RX_PM_AWAKE;
            }
            return FnkPsBarrierAction::FastWakeClear;
        }

        self.mcu_ps_state = 1;
        self.asleep_band_mask |= bbit;
        if self.pending_sleep_since_us == 0 {
            self.pending_sleep_since_us = if now_us == 0 { 1 } else { now_us };
        }
        self.evaluate_sleep_action(now_us, tcf_available)
    }

    /// Periodic tick (`now_us`) driving both debounce completion and RX-PM TTL
    /// expiry (preventing WOE RX bypass from stranding `rx_pm_state == 2`).
    pub fn on_tick(&mut self, now_us: u64, tcf_available: bool) -> FnkPsBarrierAction {
        // Expire unconfirmed RX PM=1 after rx_pm_ttl_us.
        if self.rx_pm_state == RX_PM_ASLEEP
            && self.mcu_ps_state == 0
            && self.rx_pm_ts_us != 0
            && expired_u64(now_us, self.rx_pm_ts_us, self.rx_pm_ttl_us as u64)
        {
            self.rx_pm_state = RX_PM_UNKNOWN;
            self.asleep_band_mask = 0;
            self.pending_sleep_since_us = 0;
            self.rx_pm_ttl_expired = self.rx_pm_ttl_expired.saturating_add(1);
            return FnkPsBarrierAction::FastWakeClear;
        }

        if self.pending_sleep_since_us != 0 {
            return self.evaluate_sleep_action(now_us, tcf_available);
        }
        FnkPsBarrierAction::HoldNoChange
    }

    fn evaluate_sleep_action(&self, now_us: u64, tcf_available: bool) -> FnkPsBarrierAction {
        let elapsed = elapsed_u64(now_us, self.pending_sleep_since_us);
        if elapsed < (self.pm_rx_debounce_us as u64) {
            return FnkPsBarrierAction::HoldNoChange;
        }

        let is_dual_mlo = self.peer_band_mask == BAND_MASK_DUAL;
        let only_5g_asleep = is_dual_mlo
            && (self.asleep_band_mask & BAND_MASK_5G) != 0
            && (self.asleep_band_mask & BAND_MASK_2G) == 0;

        // Race 2 Fix: single-link 5 GHz PM=1 while 2.4 GHz is awake MUST NEVER
        // slam ERAM r36[29]=1 or spill onto 2.4 GHz! Pace 5 GHz via TCF only.
        if only_5g_asleep {
            return if tcf_available {
                FnkPsBarrierAction::PaceTcfSingleLink5g
            } else {
                FnkPsBarrierAction::HoldNoChange
            };
        }

        // Confirmed all-active-link sleep (or single-band peer sleep).
        let all_links_asleep = if self.peer_band_mask != 0 {
            (self.asleep_band_mask & self.peer_band_mask) == self.peer_band_mask
        } else {
            self.asleep_band_mask != 0
        };

        if !all_links_asleep {
            return FnkPsBarrierAction::HoldNoChange;
        }

        // Full dual-link IDM escalation when TCF is unavailable requires a
        // valid full-WCID MCU Tag 2 span (`ps_span_valid == 1`).
        if tcf_available {
            FnkPsBarrierAction::EnterTcfDualSleep
        } else if is_dual_mlo && self.ps_span_valid == 0 {
            FnkPsBarrierAction::HoldNoChange
        } else {
            FnkPsBarrierAction::EscalateIdmFence
        }
    }
}

/// Snapshot of per-vport isolated Q11 punt epoch (Fixes Race 4).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkVportPuntEpoch {
    pub vport: u8,
    pub _pad: [u8; 7],
    pub enqueued: u64,
    pub xmitted: u64,
    pub inflight: u64,
}

/// Per-band CPU DMAD ring epoch tracker separating `alloc` from `kicked` (Fixes Race 5).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkCpuDmadEpoch {
    /// Monotonic count of allocated CPU DMAD slots (rolled back on cancel).
    pub cpu_dmad_alloc: u64,
    /// Monotonic count of CPU DMAD slots actually published via `WR` register kick!
    pub cpu_dmad_kicked: u64,
    /// Monotonic count of CPU DMAD slots consumed by WOE hardware (`hw_rd`).
    pub cpu_dmad_consumed: u64,
    /// Software allocation write cursor (`0..ring_depth`).
    pub wr_alloc: u32,
    /// Last `WR` cursor kicked to hardware MMIO (`0..ring_depth`).
    pub wr_kicked: u32,
    /// Last validated hardware read cursor (`0..ring_depth`).
    pub hw_rd: u32,
    /// Configured ring depth (`1024` legacy / `2048` 48M OEM).
    pub ring_depth: u32,
}

/// Snapshot emitted by [`FnkCpuDmadEpoch::snapshot`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkCpuDmadSnap {
    pub alloc: u64,
    pub kicked: u64,
    pub consumed: u64,
    pub alloc_unkicked: u64,
    pub inflight_kicked: u64,
}

impl FnkCpuDmadEpoch {
    #[inline]
    pub fn reset(&mut self, ring_depth: u32) {
        self.cpu_dmad_alloc = 0;
        self.cpu_dmad_kicked = 0;
        self.cpu_dmad_consumed = 0;
        self.wr_alloc = 0;
        self.wr_kicked = 0;
        self.hw_rd = 0;
        self.ring_depth = ring_depth;
    }

    /// Resets hardware pointers on SER / reinit while keeping monotonic counters
    /// coherent (`consumed` catches up to `kicked`, `alloc` synced to `kicked`).
    #[inline]
    pub fn reset_pointers_preserve_epoch(&mut self) {
        self.wr_alloc = 0;
        self.wr_kicked = 0;
        self.hw_rd = 0;
        self.cpu_dmad_consumed = self.cpu_dmad_kicked;
        self.cpu_dmad_alloc = self.cpu_dmad_kicked;
    }

    /// Allocates 1 CPU DMAD slot WITHOUT advancing `cpu_dmad_kicked` (Race 5 fix!).
    /// Returns the slot index on success, or `None` if ring is full.
    pub fn alloc_one(&mut self, hw_rd: u32) -> Result<u32, i32> {
        if self.ring_depth <= 1 || hw_rd >= self.ring_depth {
            return Err(EIO);
        }
        self.advance_consumed(hw_rd)?;
        let cur = self.wr_alloc;
        let next = ring_next(cur, self.ring_depth);
        if next == self.hw_rd {
            return Err(ferro_kcore_abi::errno::EBUSY);
        }
        self.wr_alloc = next;
        self.cpu_dmad_alloc = self.cpu_dmad_alloc.saturating_add(1);
        Ok(cur)
    }

    /// Rolls back `count` allocated-but-unkicked CPU DMAD slots on TX abort.
    pub fn rollback_unkicked(&mut self, count: u32) -> Result<(), i32> {
        let unkicked = self.cpu_dmad_alloc.saturating_sub(self.cpu_dmad_kicked);
        if self.ring_depth <= 1 || (count as u64) > unkicked {
            return Err(EINVAL);
        }
        let d = self.ring_depth;
        self.wr_alloc = (self.wr_alloc + d - (count % d)) % d;
        self.cpu_dmad_alloc -= count as u64;
        Ok(())
    }

    /// Advances `cpu_dmad_kicked` **ONLY** when `TX_CPU_DMAD_WR` is actually
    /// kicked to hardware (Race 5 fix!).
    pub fn on_wr_kick(&mut self, new_wr: u32) -> Result<u32, i32> {
        if self.ring_depth <= 1 || new_wr >= self.ring_depth {
            return Err(EINVAL);
        }
        let delta = ring_dist(self.wr_kicked, new_wr, self.ring_depth);
        let unkicked = self.cpu_dmad_alloc.saturating_sub(self.cpu_dmad_kicked);
        if (delta as u64) > unkicked {
            return Err(EINVAL);
        }
        self.wr_kicked = new_wr;
        self.cpu_dmad_kicked = self.cpu_dmad_kicked.saturating_add(delta as u64);
        Ok(delta)
    }

    /// Validates `hw_rd < ring_depth` (`769` corrupt-ring rejection) and advances
    /// `cpu_dmad_consumed`.
    pub fn advance_consumed(&mut self, hw_rd: u32) -> Result<u32, i32> {
        if self.ring_depth <= 1 || hw_rd >= self.ring_depth {
            return Err(EIO);
        }
        let delta = ring_dist(self.hw_rd, hw_rd, self.ring_depth);
        let max_consumable = self.cpu_dmad_kicked.saturating_sub(self.cpu_dmad_consumed);
        let clamped = if (delta as u64) > max_consumable {
            max_consumable as u32
        } else {
            delta
        };
        self.cpu_dmad_consumed = self.cpu_dmad_consumed.saturating_add(clamped as u64);
        self.hw_rd = hw_rd;
        Ok(clamped)
    }

    /// Takes a validated epoch snapshot (`769` + Race 5 fix).
    pub fn snapshot(&mut self, hw_rd: u32) -> Result<FnkCpuDmadSnap, i32> {
        self.advance_consumed(hw_rd)?;
        Ok(FnkCpuDmadSnap {
            alloc: self.cpu_dmad_alloc,
            kicked: self.cpu_dmad_kicked,
            consumed: self.cpu_dmad_consumed,
            alloc_unkicked: self.cpu_dmad_alloc.saturating_sub(self.cpu_dmad_kicked),
            inflight_kicked: self.cpu_dmad_kicked.saturating_sub(self.cpu_dmad_consumed),
        })
    }

    /// Returns `true` when all kicked descriptors up to `target_kicked` have
    /// been consumed by HW — allocated-but-unkicked descriptors NEVER stall drain!
    #[inline]
    pub const fn is_kicked_drained(&self, target_kicked: u64) -> bool {
        time_after_eq_u64(self.cpu_dmad_consumed, target_kicked)
    }
}

/// Dekker `PS_HOLD` state verification model (`284`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkDekkerPsHoldState {
    /// `tx_inflight_limit` (`0` while awake, `MT_PS_TX_LIMIT` while dozing).
    pub tx_inflight_limit: u16,
    /// `1` if `MT_WCID_FLAG_PS_HOLD` bit is currently set.
    pub ps_hold_flag: u8,
    /// `1` if producer has published `ps_hold_until` + `smp_wmb()` before bit set.
    pub deadline_published: u8,
    /// `1` if producer has NOT yet completed its post-`smp_mb()` re-read of
    /// `tx_inflight_limit` (transient Dekker overlap window).
    pub recheck_pending: u8,
    pub _pad: [u8; 3],
    /// Monotonic µs deadline for bounded PS host-TX hold (`0` while inactive).
    pub ps_hold_until_us: u64,
}

/// Verification verdict for Dekker `PS_HOLD` protocol.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkDekkerVerdict {
    /// `PS_HOLD` is clear (normal awake or unheld state).
    Clear = 0,
    /// `PS_HOLD` is actively holding a dozing STA within its bounded deadline.
    HeldValid = 1,
    /// Deadline expired: caller must clear `PS_HOLD` and reschedule TXQs.
    ExpiredNeedClear = 2,
    /// Dekker concurrent-wake race caught (`tx_inflight_limit == 0` while held):
    /// caller MUST immediately clear `PS_HOLD` and reschedule TXQs!
    WakeRaceNeedClear = 3,
    /// Protocol violation: `PS_HOLD` was set without publishing deadline or left
    /// stranded on an awake STA after recheck completed.
    ProtocolViolation = 4,
}

/// Verifies Dekker `PS_HOLD` state invariants at monotonic time `now_us`.
#[inline]
pub const fn fnk_dekker_ps_hold_verify(
    st: &FnkDekkerPsHoldState,
    now_us: u64,
) -> FnkDekkerVerdict {
    if st.ps_hold_flag == 0 {
        return FnkDekkerVerdict::Clear;
    }
    if st.deadline_published == 0 {
        return FnkDekkerVerdict::ProtocolViolation;
    }
    if st.tx_inflight_limit == 0 {
        if st.recheck_pending != 0 {
            return FnkDekkerVerdict::WakeRaceNeedClear;
        }
        return FnkDekkerVerdict::ProtocolViolation;
    }
    if st.ps_hold_until_us == 0 || time_after_eq_u64(now_us, st.ps_hold_until_us) {
        return FnkDekkerVerdict::ExpiredNeedClear;
    }
    FnkDekkerVerdict::HeldValid
}

/// Executes the Dekker producer entry sequence (`mt76_wcid_ps_hold_set`):
/// 1. Publish `ps_hold_until_us` (`smp_wmb()`)
/// 2. Set `ps_hold_flag = 1` (`smp_mb__after_atomic()`)
/// 3. Re-read `tx_inflight_limit`: if `0`, immediately clear `ps_hold_flag` so
///    a concurrent wake can NEVER leave an awake STA held!
///
/// Returns `true` if hold remains active, `false` if aborted by concurrent wake.
#[inline]
pub fn fnk_dekker_enter_hold(
    st: &mut FnkDekkerPsHoldState,
    now_us: u64,
    hold_duration_us: u64,
) -> bool {
    if st.ps_hold_flag != 0 {
        return true;
    }
    let until = now_us.wrapping_add(if hold_duration_us == 0 {
        1
    } else {
        hold_duration_us
    });
    st.ps_hold_until_us = if until == 0 { 1 } else { until };
    st.deadline_published = 1;
    st.ps_hold_flag = 1;
    st.recheck_pending = 1;

    // Post-smp_mb() Dekker re-read of tx_inflight_limit.
    st.recheck_pending = 0;
    if st.tx_inflight_limit == 0 {
        st.ps_hold_flag = 0;
        st.ps_hold_until_us = 0;
        st.deadline_published = 0;
        return false;
    }
    true
}

/// Executes the Dekker consumer/waker sequence (`mt7996_mac_sta_ps_update` wake):
/// 1. Clear `tx_inflight_limit = 0` (`smp_mb()`)
/// 2. Clear `ps_hold_flag = 0` and return `true` if a hold was cleared (caller
///    must reschedule STA TXQs).
#[inline]
pub fn fnk_dekker_wake_clear(st: &mut FnkDekkerPsHoldState) -> bool {
    st.tx_inflight_limit = 0;
    let was_held = st.ps_hold_flag != 0;
    st.ps_hold_flag = 0;
    st.ps_hold_until_us = 0;
    st.deadline_published = 0;
    st.recheck_pending = 0;
    was_held
}

/// Caller-owned PS barrier & epoch arena (embedded in `FnkWoeArena`).
#[repr(C)]
pub struct FnkPsBarrierTable {
    pub vports: [FnkVportPsBarrier; PS_VPORT_COUNT],
    pub cpu_dmad: [FnkCpuDmadEpoch; PS_BAND_COUNT],
    /// Global diagnostic counter of Q11 `0x62` WOE RX traps (strictly isolated
    /// from per-vport `punt_enqueued`/`punt_xmitted`!).
    pub q11_rx_trap62_seen: u64,
}

impl FnkPsBarrierTable {
    /// Initializes all 32 per-vport barriers and 2 band DMAD trackers in place.
    pub fn init(&mut self, cpu_ring_depth: u32) {
        for vp in self.vports.iter_mut() {
            vp.reset();
        }
        for band in self.cpu_dmad.iter_mut() {
            band.reset(cpu_ring_depth);
        }
        self.q11_rx_trap62_seen = 0;
    }

    #[inline]
    fn vport_idx(vport: u8) -> Option<usize> {
        if (PS_VPORT_BASE..=PS_VPORT_MAX).contains(&vport) {
            Some((vport - PS_VPORT_BASE) as usize)
        } else {
            None
        }
    }

    #[inline]
    pub fn vport(&self, vport: u8) -> Option<&FnkVportPsBarrier> {
        let idx = Self::vport_idx(vport)?;
        self.vports.get(idx)
    }

    #[inline]
    pub fn vport_mut(&mut self, vport: u8) -> Option<&mut FnkVportPsBarrier> {
        let idx = Self::vport_idx(vport)?;
        self.vports.get_mut(idx)
    }

    /// Notes a `0x62` WOE RX trap arriving on Q11. Explicitly does NOT touch any
    /// vport's `punt_enqueued` or `punt_xmitted` counter (Race 4 fix!).
    #[inline]
    pub fn note_q11_rx_trap62(&mut self, count: u64) {
        self.q11_rx_trap62_seen = self.q11_rx_trap62_seen.saturating_add(count);
    }

    /// Notes a PS punt (`0x64` / `'WF'`) enqueued on Q11 for `vport`.
    #[inline]
    pub fn note_vport_punt_enqueued(&mut self, vport: u8) -> Result<(), i32> {
        let vp = self.vport_mut(vport).ok_or(EINVAL)?;
        vp.punt_enqueued = vp.punt_enqueued.saturating_add(1);
        Ok(())
    }

    /// Notes completion (TX or drop) of a PS punt on `vport`.
    #[inline]
    pub fn note_vport_punt_xmitted(&mut self, vport: u8) -> Result<(), i32> {
        let vp = self.vport_mut(vport).ok_or(EINVAL)?;
        if vp.punt_xmitted < vp.punt_enqueued {
            vp.punt_xmitted = vp.punt_xmitted.saturating_add(1);
        }
        Ok(())
    }

    /// Snapshots isolated per-vport Q11 punt epoch (Race 4 fix!).
    #[inline]
    pub fn snapshot_vport_punt_epoch(&self, vport: u8) -> Result<FnkVportPuntEpoch, i32> {
        let vp = self.vport(vport).ok_or(EINVAL)?;
        Ok(FnkVportPuntEpoch {
            vport,
            _pad: [0; 7],
            enqueued: vp.punt_enqueued,
            xmitted: vp.punt_xmitted,
            inflight: vp.punt_enqueued.saturating_sub(vp.punt_xmitted),
        })
    }

    /// Returns `true` when all punts on `vport` up to `target_enqueued` have
    /// been transmitted/dropped, regardless of continuous `0x62` traps on Q11!
    #[inline]
    pub fn is_vport_punt_drained(&self, vport: u8, target_enqueued: u64) -> bool {
        match self.vport(vport) {
            Some(vp) => time_after_eq_u64(vp.punt_xmitted, target_enqueued),
            None => true,
        }
    }

    /// Returns mutable reference to band `0..2` CPU DMAD epoch tracker.
    #[inline]
    pub fn band_dmad_mut(&mut self, band: u8) -> Option<&mut FnkCpuDmadEpoch> {
        self.cpu_dmad.get_mut(band as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    fn make_table() -> Box<FnkPsBarrierTable> {
        let mut tbl: Box<FnkPsBarrierTable> = unsafe { Box::new_zeroed().assume_init() };
        tbl.init(2048);
        tbl
    }

    /// Races 2 & 3 Proof:
    /// - Single-link 5 GHz PM=1 does NOT slam IDM r36[29]=1 or spill onto 2.4 GHz;
    ///   it debounces for `pm_rx_debounce_us` then paces 5 GHz via TCF only.
    /// - Delayed MCU Tag 2 sleep bitmap older than newer RX PM=0 wake is rejected!
    #[test]
    fn races_2_and_3_single_link_5g_isolation_and_timestamp_ordered_rx_pm() {
        let mut tbl = make_table();
        let vp = tbl.vport_mut(20).expect("vport 20");
        vp.configure(1, BAND_MASK_DUAL, 4_000, 15_000);

        // Single-link 5G PM=1 at t=10_000us: debouncing -> HoldNoChange, ps_span_valid still 0
        assert_eq!(
            vp.on_rx_pm(1, true, 10_000, true),
            FnkPsBarrierAction::HoldNoChange
        );
        assert_eq!(vp.ps_span_valid, 0);

        // Still inside 4ms debounce window at t=13_999us -> HoldNoChange
        assert_eq!(vp.on_tick(13_999, true), FnkPsBarrierAction::HoldNoChange);

        // At t=14_000us (4ms elapsed): single-link 5G paces via TCF ONLY (NOT EscalateIdmFence!)
        assert_eq!(
            vp.on_tick(14_000, true),
            FnkPsBarrierAction::PaceTcfSingleLink5g
        );

        // Newer RX PM=0 wake arrives at t=15_000us -> FastWakeClear!
        assert_eq!(
            vp.on_rx_pm(1, false, 15_000, true),
            FnkPsBarrierAction::FastWakeClear
        );
        assert_eq!(vp.rx_pm_state, RX_PM_AWAKE);

        // Race 3: Delayed MCU Tag 2 sleep bitmap timestamped t=14_500us arrives late at t=15_500us!
        // MUST be ignored so it cannot clobber the newer t=15_000us RX PM=0 wake!
        assert_eq!(
            vp.on_mcu_ps_sync(1, true, 256, 3, 14_500, 15_500, true),
            FnkPsBarrierAction::HoldNoChange
        );
        assert_eq!(vp.stale_mcu_ignored, 1);
        assert_eq!(vp.rx_pm_state, RX_PM_AWAKE);
        assert_eq!(vp.mcu_ps_state, 0);

        // Unconfirmed stranded rx_pm=2 expires cleanly after rx_pm_ttl_us (15ms)
        assert_eq!(
            vp.on_rx_pm(1, true, 20_000, true),
            FnkPsBarrierAction::HoldNoChange
        );
        assert_eq!(vp.on_tick(35_000, true), FnkPsBarrierAction::FastWakeClear);
        assert_eq!(vp.rx_pm_ttl_expired, 1);
        assert_eq!(vp.rx_pm_state, RX_PM_UNKNOWN);
    }

    /// Races 4 & 5 Proof:
    /// - Continuous `0x62` WOE RX traps on Q11 NEVER stall a vport's punt epoch!
    /// - Allocated-but-unkicked `cpu_dmad` descriptors NEVER cause a false drain stall!
    #[test]
    fn races_4_and_5_q11_trap62_and_unkicked_cpu_dmad_never_stall_drain() {
        let mut tbl = make_table();

        // Enqueue 3 punts on vport 22 and 5 punts on unrelated vport 23.
        for _ in 0..3 {
            tbl.note_vport_punt_enqueued(22).unwrap();
        }
        for _ in 0..5 {
            tbl.note_vport_punt_enqueued(23).unwrap();
        }
        // Snapshot target epoch for vport 22 at wake time.
        let epoch22 = tbl.snapshot_vport_punt_epoch(22).unwrap();
        assert_eq!(epoch22.enqueued, 3);
        assert_eq!(epoch22.inflight, 3);
        assert!(!tbl.is_vport_punt_drained(22, epoch22.enqueued));

        // Blast 50,000 continuous 0x62 WOE RX traps on Q11 AND leave vport 23 undrained!
        tbl.note_q11_rx_trap62(50_000);
        assert_eq!(tbl.q11_rx_trap62_seen, 50_000);

        // Drain ONLY vport 22's 3 punts -> vport 22 epoch MUST complete cleanly!
        for _ in 0..3 {
            tbl.note_vport_punt_xmitted(22).unwrap();
        }
        assert!(tbl.is_vport_punt_drained(22, epoch22.enqueued));
        assert!(!tbl.is_vport_punt_drained(23, 5));

        // Race 5: Band 1 CPU DMAD allocates 10 descriptors, kicks only 4, leaves 6 unkicked!
        let dmad = tbl.band_dmad_mut(1).unwrap();
        for i in 0..10u32 {
            let slot = dmad.alloc_one(0).unwrap();
            assert_eq!(slot, i);
        }
        // Kick only the first 4 descriptors (WR = 4); slots 4..10 remain allocated-but-unkicked.
        assert_eq!(dmad.on_wr_kick(4), Ok(4));
        let snap1 = dmad.snapshot(0).unwrap();
        assert_eq!(snap1.alloc, 10);
        assert_eq!(snap1.kicked, 4);
        assert_eq!(snap1.alloc_unkicked, 6);
        assert_eq!(snap1.inflight_kicked, 4);
        assert!(!dmad.is_kicked_drained(snap1.kicked));

        // HW consumes those 4 kicked descriptors (hw_rd = 4). Even though 6 remain
        // allocated-but-unkicked, kicked epoch drain MUST succeed without false stall!
        let snap2 = dmad.snapshot(4).unwrap();
        assert_eq!(snap2.consumed, 4);
        assert_eq!(snap2.inflight_kicked, 0);
        assert_eq!(snap2.alloc_unkicked, 6);
        assert!(dmad.is_kicked_drained(snap1.kicked));

        // Corrupt/out-of-range hw_rd must still fail closed with EIO (Patch 769).
        assert_eq!(dmad.snapshot(2048), Err(EIO));

        // Rollback the 6 unkicked allocations cleanly.
        assert_eq!(dmad.rollback_unkicked(6), Ok(()));
        assert_eq!(dmad.cpu_dmad_alloc, 4);
        assert_eq!(dmad.wr_alloc, 4);
    }

    #[test]
    fn dekker_ps_hold_prevents_awake_sta_held() {
        let mut st = FnkDekkerPsHoldState {
            tx_inflight_limit: 8,
            ps_hold_flag: 0,
            deadline_published: 0,
            recheck_pending: 0,
            _pad: [0; 3],
            ps_hold_until_us: 0,
        };
        assert_eq!(fnk_dekker_ps_hold_verify(&st, 1_000), FnkDekkerVerdict::Clear);

        assert!(fnk_dekker_enter_hold(&mut st, 1_000, 100_000));
        assert_eq!(
            fnk_dekker_ps_hold_verify(&st, 50_000),
            FnkDekkerVerdict::HeldValid
        );
        assert_eq!(
            fnk_dekker_ps_hold_verify(&st, 101_000),
            FnkDekkerVerdict::ExpiredNeedClear
        );

        // Concurrent wake clears hold
        assert!(fnk_dekker_wake_clear(&mut st));
        assert_eq!(fnk_dekker_ps_hold_verify(&st, 101_000), FnkDekkerVerdict::Clear);

        // Attempting to enter hold when tx_inflight_limit == 0 aborts immediately!
        assert!(!fnk_dekker_enter_hold(&mut st, 102_000, 100_000));
        assert_eq!(st.ps_hold_flag, 0);

        // Detect an illegal protocol state where an awake STA is left held post-recheck.
        let illegal = FnkDekkerPsHoldState {
            tx_inflight_limit: 0,
            ps_hold_flag: 1,
            deadline_published: 1,
            recheck_pending: 0,
            _pad: [0; 3],
            ps_hold_until_us: 200_000,
        };
        assert_eq!(
            fnk_dekker_ps_hold_verify(&illegal, 105_000),
            FnkDekkerVerdict::ProtocolViolation
        );
    }
}
