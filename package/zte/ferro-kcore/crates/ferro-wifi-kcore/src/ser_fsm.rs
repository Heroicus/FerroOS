// SPDX-License-Identifier: GPL-2.0-only
//! Explicit MT7993 WOE L1 SER Recovery State Machine with Monotonic `ser_epoch`
//! Fencing and Deterministic Native-TX Rollback.

use core::sync::atomic::{AtomicU32, Ordering};

use super::core_types::{
    FwkSerAction, FwkSerPhase, FWK_EIO, FWK_OK, FWK_SER_STEP_ABORT_CLEANUP,
    FWK_SER_STEP_CLEAR_PCPU_BATCH, FWK_SER_STEP_ENABLE_WOE, FWK_SER_STEP_FENCE_TX_BANDS,
    FWK_SER_STEP_QUIESCE_RX, FWK_SER_STEP_REBIND_WIFI_OPS, FWK_SER_STEP_RESET_TCF_PAIR,
    FWK_SER_STEP_RESET_TX_RINGS, FWK_SER_STEP_RESUME_PS, FWK_SER_STEP_ROLLBACK_NATIVE_TX,
    FWK_SER_STEP_STOP_PS,
};

/// Alias for [`FwkSerPhase`] for ergonomic Rust callers.
pub type SerPhase = FwkSerPhase;

/// Explicit WOE L1 SER state machine.
///
/// Key invariants:
/// 1. Every SER entry, commit, or rollback advances monotonic `ser_epoch` (skipping `0`),
///    so any pre-SER PS event, RX-PM observation, or queued work item is deterministically rejected.
/// 2. When WOE RX RRO is bound, `DrainingRx` (`FWK_SER_STEP_QUIESCE_RX`) ALWAYS executes
///    before `Quiesced` (`FWK_SER_STEP_FENCE_TX_BANDS` / `woe_enable(i, 0)`).
/// 3. Any hardware error during fencing, TX/TCF reset, ops rebind, or firmware resume
///    deterministically rolls back to `FwkSerPhase::Detached` (native TX).
/// 4. `phase` and `ser_epoch` are `AtomicU32` (`Acquire` loads / `Release` stores) so
///    cross-CPU lockless readers are strictly data-race-free under Rust/C11 memory models.
#[repr(C)]
#[derive(Debug)]
pub struct SerFsmState {
    pub phase: AtomicU32,
    pub ser_epoch: AtomicU32,
    pub ser_count: u32,
    pub rollback_count: u32,
    pub stale_events_rejected: u32,
    pub l1_recover: u8,
    pub tcf_enabled: u8,
    pub rx_bound: u8,
    pub rx_part1_ok: u8,
    pub band_reset_ready: [u8; 2],
    pub bands_rebound: [u8; 2],
}

impl SerFsmState {
    /// Creates an initialized SER FSM in `Running` phase at `ser_epoch = 1`.
    pub const fn new() -> Self {
        Self {
            phase: AtomicU32::new(FwkSerPhase::Running as u32),
            ser_epoch: AtomicU32::new(1),
            ser_count: 0,
            rollback_count: 0,
            stale_events_rejected: 0,
            l1_recover: 0,
            tcf_enabled: 0,
            rx_bound: 0,
            rx_part1_ok: 0,
            band_reset_ready: [0; 2],
            bands_rebound: [0; 2],
        }
    }

    /// Initializes the SER FSM in place (zero large stack copies).
    #[inline]
    pub fn init_in_place(&mut self) {
        self.phase
            .store(FwkSerPhase::Running as u32, Ordering::Release);
        self.ser_epoch.store(1, Ordering::Release);
        self.ser_count = 0;
        self.rollback_count = 0;
        self.stale_events_rejected = 0;
        self.l1_recover = 0;
        self.tcf_enabled = 0;
        self.rx_bound = 0;
        self.rx_part1_ok = 0;
        self.band_reset_ready = [0; 2];
        self.bands_rebound = [0; 2];
    }

    /// Atomically loads the raw `FwkSerPhase` discriminant (`Ordering::Acquire`).
    #[inline]
    pub fn phase_raw(&self) -> u32 {
        self.phase.load(Ordering::Acquire)
    }

    /// Atomically loads the current `FwkSerPhase` (`Ordering::Acquire`).
    #[inline]
    pub fn phase(&self) -> FwkSerPhase {
        match self.phase.load(Ordering::Acquire) {
            0 => FwkSerPhase::Running,
            1 => FwkSerPhase::Entering,
            2 => FwkSerPhase::Quiesced,
            3 => FwkSerPhase::DrainingRx,
            4 => FwkSerPhase::ResettingTx,
            5 => FwkSerPhase::Rebinding,
            6 => FwkSerPhase::Resuming,
            _ => FwkSerPhase::Detached,
        }
    }

    /// Atomically loads the monotonic `ser_epoch` (`Ordering::Acquire`).
    #[inline]
    pub fn ser_epoch(&self) -> u32 {
        self.ser_epoch.load(Ordering::Acquire)
    }

    #[inline]
    fn set_phase(&self, phase: FwkSerPhase) {
        self.phase.store(phase as u32, Ordering::Release);
    }

    #[inline]
    fn bump_epoch(&self) -> u32 {
        let next = self.ser_epoch.load(Ordering::Acquire).wrapping_add(1);
        let next = if next == 0 { 1 } else { next };
        self.ser_epoch.store(next, Ordering::Release);
        next
    }

    /// Returns `true` iff WOE is actively running and `event_epoch` matches the live `ser_epoch`.
    #[inline]
    pub fn is_epoch_current(&self, event_epoch: u32) -> bool {
        matches!(self.phase(), FwkSerPhase::Running)
            && event_epoch != 0
            && event_epoch == self.ser_epoch()
    }

    /// Validates an incoming work/PS/RX-PM event against the live `ser_epoch`.
    /// Increments `stale_events_rejected` and returns `false` if stale or SER is active.
    #[inline]
    pub fn accept_event(&mut self, event_epoch: u32) -> bool {
        if self.is_epoch_current(event_epoch) {
            true
        } else {
            self.stale_events_rejected = self.stale_events_rejected.saturating_add(1);
            false
        }
    }

    /// Begins an in-place L1 SER sequence (`Running -> Entering`), immediately bumping `ser_epoch`
    /// to fence all pre-SER work and PS events.
    pub fn begin(&mut self, rx_bound: bool, tcf_enabled: bool) -> FwkSerAction {
        let cur_phase = self.phase();
        if !matches!(cur_phase, FwkSerPhase::Running) {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: self.ser_epoch(),
                step_flags: 0,
                err_code: FWK_EIO,
            };
        }
        let epoch = self.bump_epoch();
        self.set_phase(FwkSerPhase::Entering);
        self.l1_recover = 1;
        self.rx_bound = u8::from(rx_bound);
        self.tcf_enabled = u8::from(tcf_enabled);
        self.rx_part1_ok = 0;
        self.band_reset_ready = [0; 2];
        self.bands_rebound = [0; 2];
        self.ser_count = self.ser_count.saturating_add(1);
        FwkSerAction {
            phase: FwkSerPhase::Entering,
            ser_epoch: epoch,
            step_flags: FWK_SER_STEP_STOP_PS,
            err_code: FWK_OK,
        }
    }

    /// Enters hardware quiesce. Enforces the ordering invariant: when `rx_bound`,
    /// transitions to `DrainingRx` (`FWK_SER_STEP_QUIESCE_RX`) BEFORE fencing TX bands.
    pub fn enter_quiesce(&mut self, rx_bound: bool, tcf_enabled: bool) -> FwkSerAction {
        let cur_phase = self.phase();
        let epoch = if matches!(cur_phase, FwkSerPhase::Running) {
            // Non-L1 detach/teardown path entered directly from Running.
            let next_epoch = self.bump_epoch();
            self.l1_recover = 0;
            self.rx_bound = u8::from(rx_bound);
            self.tcf_enabled = u8::from(tcf_enabled);
            self.rx_part1_ok = 0;
            self.band_reset_ready = [0; 2];
            self.bands_rebound = [0; 2];
            next_epoch
        } else if matches!(cur_phase, FwkSerPhase::Entering) {
            self.ser_epoch()
        } else {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: self.ser_epoch(),
                step_flags: 0,
                err_code: FWK_EIO,
            };
        };

        if self.rx_bound != 0 {
            self.set_phase(FwkSerPhase::DrainingRx);
            FwkSerAction {
                phase: FwkSerPhase::DrainingRx,
                ser_epoch: epoch,
                step_flags: FWK_SER_STEP_STOP_PS | FWK_SER_STEP_QUIESCE_RX,
                err_code: FWK_OK,
            }
        } else {
            self.set_phase(FwkSerPhase::Quiesced);
            FwkSerAction {
                phase: FwkSerPhase::Quiesced,
                ser_epoch: epoch,
                step_flags: FWK_SER_STEP_STOP_PS | FWK_SER_STEP_FENCE_TX_BANDS,
                err_code: FWK_OK,
            }
        }
    }

    /// Completes `DrainingRx` (`zte_woe_rx_rro_ser_part1`) and advances to `Quiesced`
    /// to fence WOE TX bands.
    pub fn on_rx_quiesced(&mut self, rx_part1_err: i32) -> FwkSerAction {
        let cur_phase = self.phase();
        let epoch = self.ser_epoch();
        if !matches!(cur_phase, FwkSerPhase::DrainingRx) {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: epoch,
                step_flags: 0,
                err_code: FWK_EIO,
            };
        }
        self.rx_part1_ok = u8::from(rx_part1_err == 0);
        self.set_phase(FwkSerPhase::Quiesced);
        FwkSerAction {
            phase: FwkSerPhase::Quiesced,
            ser_epoch: epoch,
            step_flags: FWK_SER_STEP_FENCE_TX_BANDS,
            err_code: rx_part1_err,
        }
    }

    /// Records whether both WOE TX ports reached idle after `woe_set_ser_mode(i, 1)`.
    /// Any unready port during L1 SER deterministically rolls back to native TX.
    pub fn on_tx_fenced(&mut self, band0_ready: bool, band1_ready: bool) -> FwkSerAction {
        let cur_phase = self.phase();
        let epoch = self.ser_epoch();
        if !matches!(cur_phase, FwkSerPhase::Quiesced) {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: epoch,
                step_flags: 0,
                err_code: FWK_EIO,
            };
        }
        self.band_reset_ready = [u8::from(band0_ready), u8::from(band1_ready)];

        if self.l1_recover == 0 {
            return self.rollback_to_native_tx(FWK_OK);
        }

        if !band0_ready || !band1_ready {
            return self.rollback_to_native_tx(FWK_EIO);
        }

        self.set_phase(FwkSerPhase::ResettingTx);
        let reset_step = if self.tcf_enabled != 0 {
            FWK_SER_STEP_RESET_TCF_PAIR | FWK_SER_STEP_CLEAR_PCPU_BATCH
        } else {
            FWK_SER_STEP_RESET_TX_RINGS | FWK_SER_STEP_CLEAR_PCPU_BATCH
        };
        FwkSerAction {
            phase: FwkSerPhase::ResettingTx,
            ser_epoch: epoch,
            step_flags: reset_step,
            err_code: FWK_OK,
        }
    }

    /// Completes TX/TCF ring reset (`ResettingTx -> Rebinding`) or rolls back on error.
    pub fn on_tx_reset_done(&mut self, reset_err: i32) -> FwkSerAction {
        let cur_phase = self.phase();
        let epoch = self.ser_epoch();
        if !matches!(cur_phase, FwkSerPhase::ResettingTx) {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: epoch,
                step_flags: 0,
                err_code: FWK_EIO,
            };
        }
        if reset_err != 0 {
            self.band_reset_ready = [0; 2];
            return self.rollback_to_native_tx(reset_err);
        }
        self.set_phase(FwkSerPhase::Rebinding);
        FwkSerAction {
            phase: FwkSerPhase::Rebinding,
            ser_epoch: epoch,
            step_flags: FWK_SER_STEP_REBIND_WIFI_OPS,
            err_code: FWK_OK,
        }
    }

    /// Completes `zte_woe_register_wifi_ops` (`Rebinding -> Resuming`) or rolls back on error.
    pub fn on_rebind_done(&mut self, band0_ok: bool, band1_ok: bool) -> FwkSerAction {
        let cur_phase = self.phase();
        let epoch = self.ser_epoch();
        if !matches!(cur_phase, FwkSerPhase::Rebinding) {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: epoch,
                step_flags: 0,
                err_code: FWK_EIO,
            };
        }
        self.bands_rebound = [u8::from(band0_ok), u8::from(band1_ok)];
        if !band0_ok || !band1_ok {
            return self.rollback_to_native_tx(FWK_EIO);
        }
        self.set_phase(FwkSerPhase::Resuming);
        FwkSerAction {
            phase: FwkSerPhase::Resuming,
            ser_epoch: epoch,
            step_flags: FWK_SER_STEP_ENABLE_WOE,
            err_code: FWK_OK,
        }
    }

    /// Completes L1 SER resume (`Resuming -> Running`) after `mt7996_dma_start()`.
    /// Any firmware recovery failure or WOE re-enable error triggers deterministic
    /// rollback to native TX (`FwkSerPhase::Detached`).
    pub fn on_resume_done(&mut self, fw_recovered: bool, enable_err: i32) -> FwkSerAction {
        let cur_phase = self.phase();
        if !matches!(cur_phase, FwkSerPhase::Resuming) {
            return FwkSerAction {
                phase: cur_phase,
                ser_epoch: self.ser_epoch(),
                step_flags: 0,
                err_code: FWK_EIO,
            };
        }
        if !fw_recovered
            || enable_err != 0
            || self.bands_rebound[0] == 0
            || self.bands_rebound[1] == 0
        {
            let err = if enable_err != 0 { enable_err } else { FWK_EIO };
            return self.rollback_to_native_tx(err);
        }

        self.l1_recover = 0;
        let epoch = self.bump_epoch();
        self.set_phase(FwkSerPhase::Running);
        FwkSerAction {
            phase: FwkSerPhase::Running,
            ser_epoch: epoch,
            step_flags: FWK_SER_STEP_RESUME_PS,
            err_code: FWK_OK,
        }
    }

    /// Deterministic fallback from any active state to `Detached` (native TX).
    pub fn rollback_to_native_tx(&mut self, err_code: i32) -> FwkSerAction {
        self.l1_recover = 0;
        self.band_reset_ready = [0; 2];
        self.bands_rebound = [0; 2];
        let epoch = self.bump_epoch();
        self.set_phase(FwkSerPhase::Detached);
        self.rollback_count = self.rollback_count.saturating_add(1);
        FwkSerAction {
            phase: FwkSerPhase::Detached,
            ser_epoch: epoch,
            step_flags: FWK_SER_STEP_FENCE_TX_BANDS
                | FWK_SER_STEP_ROLLBACK_NATIVE_TX
                | FWK_SER_STEP_ABORT_CLEANUP,
            err_code,
        }
    }
}
