// SPDX-License-Identifier: GPL-2.0-only
//! Per-link / per-vport monotonic WOE statistics accumulator and EQ2 token
//! conservation verifier for ZX279133 NPU Wi-Fi offload.
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing,
//! and caller-owned in-place initialization (`<= 512 B` stack frames).

/// Number of hardware Wi-Fi logical vports (`16..=47`).
pub const WOE_VPORT_COUNT: usize = 32;
/// First hardware Wi-Fi logical vport.
pub const WOE_VPORT_BASE: u8 = 16;
/// Last hardware Wi-Fi logical vport (`47` is reserved for USB WAN).
pub const WOE_VPORT_MAX: u8 = 47;
/// Number of WOE radio bands (`0` = 2.4 GHz, `1` = 5 GHz).
pub const WOE_BAND_COUNT: usize = 2;
/// Number of tracked `trap62` reason buckets (`0x00..=0x3f`).
pub const WOE_TRAP62_REASON_BUCKETS: usize = 64;

/// First-cause MLD child vport retirement stage (mirrors `zx279133-wifi.c`
/// `zx279133_mld_retire.stage` without raw string pointer lifetime hazards).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkRetireStage {
    None = 0,
    Withdraw = 1,
    Unlink = 2,
    Policy = 3,
    Ps = 4,
    Program = 5,
    ZcamAlloc = 6,
    ZcamWrite = 7,
    Tcf = 8,
    Tid = 9,
    Owner = 10,
    RoamFlush = 11,
    Quarantine = 12,
}

impl FnkRetireStage {
    /// Returns a static diagnostic name matching `zx279133_wifi` debugfs.
    #[inline]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Withdraw => "withdraw",
            Self::Unlink => "unlink",
            Self::Policy => "policy",
            Self::Ps => "ps",
            Self::Program => "program",
            Self::ZcamAlloc => "zcam_alloc",
            Self::ZcamWrite => "zcam_write",
            Self::Tcf => "tcf",
            Self::Tid => "tid",
            Self::Owner => "owner",
            Self::RoamFlush => "roam_flush",
            Self::Quarantine => "quarantine",
        }
    }
}

/// Per-vport (`16..=47`) monotonic telemetry accumulator (`746`/`769`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkVportStats {
    pub punt_tx: u64,
    pub punt_bytes: u64,
    pub punt_drops: u64,
    pub up_ppu_pkts: u64,
    pub up_ppu_bytes: u64,
    pub up_punt_pkts: u64,
    pub hw_cross_band: u64,
    pub ps_changes: u32,
    pub ps_errors: u32,
    pub ps_errno: i32,
    pub retire_errno: i32,
    pub retire_gen: u32,
    pub retire_wcid: u16,
    pub retire_stage: FnkRetireStage,
    pub band_idx: u8,
}

impl FnkVportStats {
    /// Zeroed initial value.
    pub const ZERO: Self = Self {
        punt_tx: 0,
        punt_bytes: 0,
        punt_drops: 0,
        up_ppu_pkts: 0,
        up_ppu_bytes: 0,
        up_punt_pkts: 0,
        hw_cross_band: 0,
        ps_changes: 0,
        ps_errors: 0,
        ps_errno: 0,
        retire_errno: 0,
        retire_gen: 0,
        retire_wcid: 0,
        retire_stage: FnkRetireStage::None,
        band_idx: 0,
    };

    /// Resets all counters and retirement cause fields in place.
    #[inline]
    pub fn reset(&mut self) {
        *self = Self::ZERO;
    }
}

/// Per-band (`0..2`) link & SER monotonic counters (`771`/`777`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkBandLinkStats {
    pub tx_free_batches: u64,
    pub tx_tok_rsv_holds: u64,
    pub tx_tkpla_deferred: u64,
    pub tx_dup_free: u64,
    pub hw_cross_band: u64,
    pub ser_recover_ok: u64,
    pub ser_recover_abort: u64,
    pub ser_idm_drained: u64,
}

impl FnkBandLinkStats {
    pub const ZERO: Self = Self {
        tx_free_batches: 0,
        tx_tok_rsv_holds: 0,
        tx_tkpla_deferred: 0,
        tx_dup_free: 0,
        hw_cross_band: 0,
        ser_recover_ok: 0,
        ser_recover_abort: 0,
        ser_idm_drained: 0,
    };

    #[inline]
    pub fn reset(&mut self) {
        *self = Self::ZERO;
    }
}

/// Global IDM RX trap & free-ring recycle telemetry (`772`/`777`/`781`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkRxTrapStats {
    pub trap62_pkts: u64,
    pub trap62_raw_pkts: u64,
    pub trap62_p49: u64,
    pub trap62_p51: u64,
    pub trap62_r14: u64,
    pub trap63_pkts: u64,
    pub trap64_tx_pkts: u64,
    pub meta3_wf_pkts: u64,
    pub short_trap_pkts: u64,
    pub short_trap_drops: u64,
    pub low_power_q15_pkts: u64,
    pub q16_23_pkts: u64,
    pub rls_recycled_pkts: u64,
    pub wifi_rls_zero_skips: u64,
    pub trap62_reason: [u64; WOE_TRAP62_REASON_BUCKETS],
    pub trap62_last_info: u32,
    pub _pad: u32,
}

impl FnkRxTrapStats {
    /// Resets all trap counters in place without stack temporaries.
    pub fn reset(&mut self) {
        self.trap62_pkts = 0;
        self.trap62_raw_pkts = 0;
        self.trap62_p49 = 0;
        self.trap62_p51 = 0;
        self.trap62_r14 = 0;
        self.trap63_pkts = 0;
        self.trap64_tx_pkts = 0;
        self.meta3_wf_pkts = 0;
        self.short_trap_pkts = 0;
        self.short_trap_drops = 0;
        self.low_power_q15_pkts = 0;
        self.q16_23_pkts = 0;
        self.rls_recycled_pkts = 0;
        self.wifi_rls_zero_skips = 0;
        for slot in self.trap62_reason.iter_mut() {
            *slot = 0;
        }
        self.trap62_last_info = 0;
        self._pad = 0;
    }
}

/// EQ2 token conservation invariant report (`777`):
/// `free + inflight + deferred + rsv == token_count`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkEq2Report {
    pub free: u32,
    pub inflight: u32,
    pub deferred: u32,
    pub rsv: u32,
    pub sum: u32,
    pub token_count: u32,
    pub ok: u8,
    pub underflow: u8,
    pub deferred_mismatch: u8,
    pub _pad: u8,
}

impl FnkEq2Report {
    /// Returns `true` if all EQ2 invariants hold.
    #[inline]
    pub const fn is_ok(&self) -> bool {
        self.ok != 0
    }
}

/// Pure EQ2 token conservation verifier (`777`):
/// Verifies:
/// 1. `raw_in_flight >= deferred_cnt` (every deferred token is also marked in-flight)
/// 2. `deferred_cnt == deferred_bitmap_weight` (FIFO depth matches bitmap weight)
/// 3. `free + (raw_in_flight - deferred_cnt) + deferred_cnt + rsv == token_count`
#[inline]
pub const fn fnk_eq2_verify(
    free: u32,
    raw_in_flight: u32,
    deferred_cnt: u32,
    deferred_bitmap_weight: u32,
    has_rsv: bool,
    token_count: u32,
) -> FnkEq2Report {
    let rsv = if has_rsv { 1u32 } else { 0u32 };
    let underflow = raw_in_flight < deferred_cnt;
    let inflight = if underflow {
        0
    } else {
        raw_in_flight - deferred_cnt
    };
    let sum = free
        .saturating_add(inflight)
        .saturating_add(deferred_cnt)
        .saturating_add(rsv);
    let deferred_mismatch = deferred_cnt != deferred_bitmap_weight;
    let ok = !underflow && !deferred_mismatch && sum == token_count;

    FnkEq2Report {
        free,
        inflight,
        deferred: deferred_cnt,
        rsv,
        sum,
        token_count,
        ok: if ok { 1 } else { 0 },
        underflow: if underflow { 1 } else { 0 },
        deferred_mismatch: if deferred_mismatch { 1 } else { 0 },
        _pad: 0,
    }
}

/// Caller-owned WOE telemetry arena (embedded in `FnkWoeArena`).
#[repr(C)]
pub struct FnkWoeStatsArena {
    pub vports: [FnkVportStats; WOE_VPORT_COUNT],
    pub bands: [FnkBandLinkStats; WOE_BAND_COUNT],
    pub rx_traps: FnkRxTrapStats,
    pub tkpla_err_count: u64,
}

impl FnkWoeStatsArena {
    /// Initializes all counters in place (`<= 64 B` stack frame).
    pub fn init(&mut self) {
        for vp in self.vports.iter_mut() {
            vp.reset();
        }
        for b in self.bands.iter_mut() {
            b.reset();
        }
        self.rx_traps.reset();
        self.tkpla_err_count = 0;
    }

    #[inline]
    fn vport_idx(vport: u8) -> Option<usize> {
        if (WOE_VPORT_BASE..=WOE_VPORT_MAX).contains(&vport) {
            Some((vport - WOE_VPORT_BASE) as usize)
        } else {
            None
        }
    }

    /// Returns an immutable reference to a vport's stats slot.
    #[inline]
    pub fn vport(&self, vport: u8) -> Option<&FnkVportStats> {
        let idx = Self::vport_idx(vport)?;
        self.vports.get(idx)
    }

    /// Returns a mutable reference to a vport's stats slot.
    #[inline]
    pub fn vport_mut(&mut self, vport: u8) -> Option<&mut FnkVportStats> {
        let idx = Self::vport_idx(vport)?;
        self.vports.get_mut(idx)
    }

    /// Records a successful downlink PS punt (`punt_tx += 1`, `punt_bytes += len`).
    #[inline]
    pub fn record_punt_tx(&mut self, vport: u8, bytes: u32) {
        if let Some(st) = self.vport_mut(vport) {
            st.punt_tx = st.punt_tx.saturating_add(1);
            st.punt_bytes = st.punt_bytes.saturating_add(bytes as u64);
        }
    }

    /// Records a dropped downlink punt on `vport`.
    #[inline]
    pub fn record_punt_drop(&mut self, vport: u8) {
        if let Some(st) = self.vport_mut(vport) {
            st.punt_drops = st.punt_drops.saturating_add(1);
        }
    }

    /// Records a monotonic PS state change on `vport`.
    #[inline]
    pub fn record_ps_change(&mut self, vport: u8) {
        if let Some(st) = self.vport_mut(vport) {
            st.ps_changes = st.ps_changes.saturating_add(1);
            st.ps_errno = 0;
        }
    }

    /// Records a PS programming error on `vport`.
    #[inline]
    pub fn record_ps_error(&mut self, vport: u8, errno: i32) {
        if let Some(st) = self.vport_mut(vport) {
            st.ps_errors = st.ps_errors.saturating_add(1);
            st.ps_errno = errno;
        }
    }

    /// Records hardware cross-band spill packets on both `vport` and `band_idx`.
    #[inline]
    pub fn record_hw_cross_band(&mut self, vport: u8, band_idx: u8, pkts: u64) {
        if let Some(st) = self.vport_mut(vport) {
            st.hw_cross_band = st.hw_cross_band.saturating_add(pkts);
            st.band_idx = band_idx & 1;
        }
        if let Some(band) = self.bands.get_mut((band_idx & 1) as usize) {
            band.hw_cross_band = band.hw_cross_band.saturating_add(pkts);
        }
    }

    /// Records first-cause retirement metadata for a generation. A later
    /// withdrawal for the same `gen` does NOT overwrite an earlier non-`None`
    /// cause (matching `746`).
    #[inline]
    pub fn record_retire(
        &mut self,
        vport: u8,
        stage: FnkRetireStage,
        errno: i32,
        gen: u32,
        wcid: u16,
        band_idx: u8,
    ) {
        if let Some(st) = self.vport_mut(vport) {
            if st.retire_gen == gen && st.retire_stage != FnkRetireStage::None {
                return;
            }
            st.retire_stage = stage;
            st.retire_errno = errno;
            st.retire_gen = gen;
            st.retire_wcid = wcid;
            st.band_idx = band_idx & 1;
        }
    }

    /// Records a `trap62` packet (both raw fastpath and SKB path share identical
    /// `rx_rro_diag` accounting per `781`).
    #[inline]
    pub fn record_trap62(
        &mut self,
        source_port: u8,
        trap_reason: u8,
        is_raw: bool,
        is_short: bool,
    ) {
        self.rx_traps.trap62_pkts = self.rx_traps.trap62_pkts.saturating_add(1);
        if is_raw {
            self.rx_traps.trap62_raw_pkts = self.rx_traps.trap62_raw_pkts.saturating_add(1);
        }
        if is_short {
            self.rx_traps.short_trap_pkts = self.rx_traps.short_trap_pkts.saturating_add(1);
        }
        if source_port == 49 {
            self.rx_traps.trap62_p49 = self.rx_traps.trap62_p49.saturating_add(1);
        } else if source_port == 51 {
            self.rx_traps.trap62_p51 = self.rx_traps.trap62_p51.saturating_add(1);
        }
        if trap_reason == 0x14 {
            self.rx_traps.trap62_r14 = self.rx_traps.trap62_r14.saturating_add(1);
        }
        if let Some(bucket) = self.rx_traps.trap62_reason.get_mut(trap_reason as usize) {
            *bucket = bucket.saturating_add(1);
        }
        self.rx_traps.trap62_last_info =
            ((source_port as u32) << 16) | ((trap_reason as u32) << 8) | 0x62u32;
    }

    /// Records an IDM free-ring zero-PA DMA lag skip (`777`).
    #[inline]
    pub fn record_rls_zero_skip(&mut self) {
        self.rx_traps.wifi_rls_zero_skips = self.rx_traps.wifi_rls_zero_skips.saturating_add(1);
    }

    /// Records recycled RX free-ring packets.
    #[inline]
    pub fn record_rls_recycled(&mut self, count: u64) {
        self.rx_traps.rls_recycled_pkts = self.rx_traps.rls_recycled_pkts.saturating_add(count);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    #[test]
    fn eq2_verifier_detects_exact_conservation_and_violations() {
        let ok = fnk_eq2_verify(7000, 167, 10, 10, true, 7168);
        assert!(ok.is_ok());
        assert_eq!(ok.inflight, 157);
        assert_eq!(ok.deferred, 10);
        assert_eq!(ok.rsv, 1);
        assert_eq!(ok.sum, 7168);

        let leak = fnk_eq2_verify(6999, 167, 10, 10, true, 7168);
        assert!(!leak.is_ok());
        assert_eq!(leak.sum, 7167);

        let underflow = fnk_eq2_verify(7160, 4, 8, 8, false, 7168);
        assert!(!underflow.is_ok());
        assert_eq!(underflow.underflow, 1);

        let mismatch = fnk_eq2_verify(7000, 168, 10, 9, false, 7168);
        assert!(!mismatch.is_ok());
        assert_eq!(mismatch.deferred_mismatch, 1);
    }

    #[test]
    fn vport_stats_monotonic_and_first_cause_retire() {
        let mut arena: Box<FnkWoeStatsArena> =
            unsafe { Box::new_zeroed().assume_init() };
        arena.init();

        arena.record_punt_tx(18, 1500);
        arena.record_punt_tx(18, 500);
        arena.record_ps_change(18);
        arena.record_hw_cross_band(18, 0, 3);
        arena.record_retire(18, FnkRetireStage::Ps, -117, 7, 3, 1);
        // Second retirement for same generation must not overwrite first cause.
        arena.record_retire(18, FnkRetireStage::Withdraw, -125, 7, 3, 1);

        let st = arena.vport(18).expect("valid vport");
        assert_eq!(st.punt_tx, 2);
        assert_eq!(st.punt_bytes, 2000);
        assert_eq!(st.ps_changes, 1);
        assert_eq!(st.hw_cross_band, 3);
        assert_eq!(st.retire_stage, FnkRetireStage::Ps);
        assert_eq!(st.retire_errno, -117);
        assert_eq!(st.retire_gen, 7);
        assert_eq!(st.retire_stage.as_str(), "ps");
        assert!(arena.vport(15).is_none());
        assert!(arena.vport(48).is_none());
    }
}
