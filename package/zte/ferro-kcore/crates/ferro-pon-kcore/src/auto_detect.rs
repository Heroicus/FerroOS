// SPDX-License-Identifier: GPL-2.0-only
//! Plug-in Optical Auto-Detect FSM for XG-PON / 10G-EPON / GPON / EPON.
//!
//! Guarantees:
//! - Deterministic hardware-probe sequence (`Xgpon -> TenGEpon -> Gpon -> Epon`),
//!   promoting `last_known_good` to slot 0 for fast warm reconnect after fiber
//!   unplug/replug.
//! - Monitors RX signal-detect (`rx_los == 0` AND RX optical power within
//!   `[-30.00 dBm .. -4.00 dBm]` in integer `0.01 dBm` units).
//! - Bounded per-mode SerDes/sync/frame-lock dwell timer (`dwell_ms`),
//!   anti-flap lock hysteresis (`lock_hysteresis_ms`), and sustained LOS unlock
//!   debounce (`unlock_los_debounce_ms`).
//! - TX laser is STRICTLY DISABLED during `NO_SIGNAL`, `SWITCHING`, `PROBING`,
//!   and `VERIFYING` so wrong-mode probing NEVER emits rogue bursts!

use crate::ploam_fsm::{
    is_valid_concrete_mode, FPK_MODE_10GEPON_ASYM, FPK_MODE_10GEPON_SYM, FPK_MODE_AUTO,
    FPK_MODE_EPON, FPK_MODE_GPON, FPK_MODE_XGPON, FPK_MODE_XGSPON,
};
use crate::{EINVAL, OK};

// ---------------------------------------------------------------------------
// Optical Auto-Detect Constants & Flags
// ---------------------------------------------------------------------------

pub const FPK_DETECT_NO_SIGNAL: u8 = 0;
pub const FPK_DETECT_SWITCHING: u8 = 1;
pub const FPK_DETECT_PROBING: u8 = 2;
pub const FPK_DETECT_VERIFYING: u8 = 3;
pub const FPK_DETECT_LOCKED: u8 = 4;

/// Default RX optical power valid window in integer `0.01 dBm` units (`-30.00 .. -4.00 dBm`).
pub const FPK_RX_POWER_MIN_001DBM: i32 = -3000;
pub const FPK_RX_POWER_MAX_001DBM: i32 = -400;
pub const FPK_DBM_INVALID: i32 = -32768;

pub const FPK_DETECT_DEFAULT_DWELL_MS: u32 = 1500;
pub const FPK_DETECT_DEFAULT_SETTLE_MS: u32 = 50;
pub const FPK_DETECT_DEFAULT_LOCK_HYST_MS: u32 = 300;
pub const FPK_DETECT_DEFAULT_UNLOCK_LOS_MS: u32 = 500;
pub const FPK_DETECT_DEFAULT_SIGNAL_DEBOUNCE_MS: u32 = 100;

// Action Bitmask (`FpkDetectAction::action_flags`)
pub const FPK_DETECT_ACT_NONE: u32 = 0;
pub const FPK_DETECT_ACT_DISABLE_TX: u32 = 1 << 0;
pub const FPK_DETECT_ACT_RESET_MAC_SERDES: u32 = 1 << 1;
pub const FPK_DETECT_ACT_SWITCH_MODE: u32 = 1 << 2;
pub const FPK_DETECT_ACT_DECLARE_LOCKED: u32 = 1 << 3;
pub const FPK_DETECT_ACT_UNLOCKED: u32 = 1 << 4;
pub const FPK_DETECT_ACT_SELECT_AUX_BOB: u32 = 1 << 5;
pub const FPK_DETECT_ACT_SELECT_PRI_BOB: u32 = 1 << 6;

const CANONICAL_PROBE_ORDER: [u8; 4] = [
    FPK_MODE_XGPON,
    FPK_MODE_10GEPON_ASYM,
    FPK_MODE_GPON,
    FPK_MODE_EPON,
];

/// Configuration for the Plug-in Optical Auto-Detect FSM.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkDetectConfig {
    pub rx_min_001dbm: i32,
    pub rx_max_001dbm: i32,
    pub dwell_ms: u32,
    pub settle_ms: u32,
    pub lock_hysteresis_ms: u32,
    pub unlock_los_debounce_ms: u32,
    pub signal_debounce_ms: u32,
    pub configured_mode: u8,
    pub last_known_good: u8,
    pub has_aux_gpon_bob: u8,
    pub _pad: u8,
}

impl FpkDetectConfig {
    pub const fn defaults() -> Self {
        Self {
            rx_min_001dbm: FPK_RX_POWER_MIN_001DBM,
            rx_max_001dbm: FPK_RX_POWER_MAX_001DBM,
            dwell_ms: FPK_DETECT_DEFAULT_DWELL_MS,
            settle_ms: FPK_DETECT_DEFAULT_SETTLE_MS,
            lock_hysteresis_ms: FPK_DETECT_DEFAULT_LOCK_HYST_MS,
            unlock_los_debounce_ms: FPK_DETECT_DEFAULT_UNLOCK_LOS_MS,
            signal_debounce_ms: FPK_DETECT_DEFAULT_SIGNAL_DEBOUNCE_MS,
            configured_mode: FPK_MODE_AUTO,
            last_known_good: FPK_MODE_AUTO,
            has_aux_gpon_bob: 0,
            _pad: 0,
        }
    }
}

/// Persistent context for the Plug-in Optical Auto-Detect FSM.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkDetectCtx {
    pub cfg: FpkDetectConfig,
    pub dwell_elapsed_ms: u32,
    pub settle_elapsed_ms: u32,
    pub sync_hold_ms: u32,
    pub los_debounce_ms: u32,
    pub signal_stable_ms: u32,
    pub mode_switch_cnt: u32,
    pub lock_cnt: u32,
    pub unlock_cnt: u32,
    pub probe_cycle_cnt: u32,
    pub state: u8,
    pub current_mode: u8,
    pub locked_mode: u8,
    pub probe_idx: u8,
    pub probe_len: u8,
    pub probe_order: [u8; 4],
    pub tx_enable_allowed: u8,
    pub warm_reconnect_used: u8,
    pub _pad: u8,
}

/// Per-step hardware observation fed to [`autodetect_step`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkDetectInput {
    pub dt_ms: u32,
    pub rx_power_001dbm: i32,
    pub rx_los: u8,
    pub pll_locked: u8,
    pub cdr_locked: u8,
    pub ds_frame_sync: u8,
    pub rx_power_valid: u8,
    pub emergency_stop: u8,
    pub _pad: [u8; 2],
}

/// Explicit TX-safe transition actions emitted by [`autodetect_step`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkDetectAction {
    pub action_flags: u32,
    pub new_state: u8,
    pub state_changed: u8,
    pub target_mode: u8,
    pub switch_mode: u8,
    pub hw_reset_required: u8,
    pub tx_disable_required: u8,
    pub tx_enable_allowed: u8,
    pub use_aux_gpon_bob: u8,
    pub locked_mode: u8,
    pub warm_reconnect: u8,
    pub _pad: [u8; 2],
}

/// Maps concrete modes to their probe family slot so XGS-PON doesn't duplicate XG-PON
/// and 10G-EPON Sym doesn't duplicate 10G-EPON Asym in the 4-entry probe table.
#[inline]
const fn mode_family_key(mode: u8) -> u8 {
    match mode {
        FPK_MODE_XGPON | FPK_MODE_XGSPON => FPK_MODE_XGPON,
        FPK_MODE_10GEPON_ASYM | FPK_MODE_10GEPON_SYM => FPK_MODE_10GEPON_ASYM,
        FPK_MODE_GPON => FPK_MODE_GPON,
        FPK_MODE_EPON => FPK_MODE_EPON,
        _ => FPK_MODE_AUTO,
    }
}

/// Checks whether RX optical signal is valid (`rx_los == 0` AND power within `[min, max]`).
#[inline]
pub const fn rx_power_in_window(
    rx_los: u8,
    rx_power_001dbm: i32,
    min_001dbm: i32,
    max_001dbm: i32,
) -> bool {
    rx_los == 0
        && rx_power_001dbm != FPK_DBM_INVALID
        && rx_power_001dbm >= min_001dbm
        && rx_power_001dbm <= max_001dbm
}

/// Builds the deterministic probe schedule (warm `last_known_good` first, then
/// `Xgpon -> TenGEpon -> Gpon -> Epon` without duplicates).
fn rebuild_probe_order(ctx: &mut FpkDetectCtx) {
    if ctx.cfg.configured_mode != FPK_MODE_AUTO {
        ctx.probe_order = [
            ctx.cfg.configured_mode,
            ctx.cfg.configured_mode,
            ctx.cfg.configured_mode,
            ctx.cfg.configured_mode,
        ];
        ctx.probe_len = 1;
        ctx.probe_idx = 0;
        return;
    }

    let mut out = [FPK_MODE_XGPON; 4];
    let mut len = 0usize;

    if is_valid_concrete_mode(ctx.cfg.last_known_good) {
        out[0] = ctx.cfg.last_known_good;
        len = 1;
    }

    let lkg_fam = mode_family_key(ctx.cfg.last_known_good);
    let mut i = 0usize;
    while i < 4 && len < 4 {
        let cand = CANONICAL_PROBE_ORDER[i];
        if len == 0 || mode_family_key(cand) != lkg_fam {
            out[len] = cand;
            len += 1;
        }
        i += 1;
    }

    ctx.probe_order = out;
    ctx.probe_len = len as u8;
    ctx.probe_idx = 0;
}

#[inline]
const fn use_aux_bob(cfg: &FpkDetectConfig, mode: u8) -> u8 {
    if cfg.has_aux_gpon_bob != 0 && mode == FPK_MODE_GPON {
        1
    } else {
        0
    }
}

#[inline]
fn begin_mode_switch(ctx: &mut FpkDetectCtx, target: u8, warm: bool, out: &mut FpkDetectAction) {
    let prev_state = ctx.state;
    ctx.state = FPK_DETECT_SWITCHING;
    ctx.current_mode = target;
    ctx.locked_mode = FPK_MODE_AUTO;
    ctx.tx_enable_allowed = 0;
    ctx.settle_elapsed_ms = 0;
    ctx.dwell_elapsed_ms = 0;
    ctx.sync_hold_ms = 0;
    ctx.los_debounce_ms = 0;
    ctx.mode_switch_cnt = ctx.mode_switch_cnt.wrapping_add(1);
    if warm {
        ctx.warm_reconnect_used = 1;
    }

    let aux = use_aux_bob(&ctx.cfg, target);
    out.action_flags |= FPK_DETECT_ACT_DISABLE_TX
        | FPK_DETECT_ACT_RESET_MAC_SERDES
        | FPK_DETECT_ACT_SWITCH_MODE
        | if aux != 0 {
            FPK_DETECT_ACT_SELECT_AUX_BOB
        } else {
            FPK_DETECT_ACT_SELECT_PRI_BOB
        };
    out.new_state = FPK_DETECT_SWITCHING;
    out.state_changed = if prev_state != FPK_DETECT_SWITCHING { 1 } else { 0 };
    out.target_mode = target;
    out.switch_mode = 1;
    out.hw_reset_required = 1;
    out.tx_disable_required = 1;
    out.tx_enable_allowed = 0;
    out.use_aux_gpon_bob = aux;
    out.locked_mode = FPK_MODE_AUTO;
    out.warm_reconnect = if warm { 1 } else { 0 };
}

fn validate_config(cfg: &FpkDetectConfig) -> bool {
    if cfg.rx_min_001dbm > cfg.rx_max_001dbm {
        return false;
    }
    if cfg.dwell_ms == 0 {
        return false;
    }
    if cfg.configured_mode != FPK_MODE_AUTO && !is_valid_concrete_mode(cfg.configured_mode) {
        return false;
    }
    if cfg.last_known_good != FPK_MODE_AUTO && !is_valid_concrete_mode(cfg.last_known_good) {
        return false;
    }
    true
}

/// Initializes a caller-allocated [`FpkDetectCtx`] in-place.
pub fn autodetect_init(ctx: &mut FpkDetectCtx, cfg: Option<&FpkDetectConfig>) -> i32 {
    let c = match cfg {
        Some(v) => *v,
        None => FpkDetectConfig::defaults(),
    };
    if !validate_config(&c) {
        return EINVAL;
    }
    ctx.cfg = c;
    ctx.dwell_elapsed_ms = 0;
    ctx.settle_elapsed_ms = 0;
    ctx.sync_hold_ms = 0;
    ctx.los_debounce_ms = 0;
    ctx.signal_stable_ms = 0;
    ctx.mode_switch_cnt = 0;
    ctx.lock_cnt = 0;
    ctx.unlock_cnt = 0;
    ctx.probe_cycle_cnt = 0;
    ctx.state = FPK_DETECT_NO_SIGNAL;
    ctx.locked_mode = FPK_MODE_AUTO;
    ctx.tx_enable_allowed = 0;
    ctx.warm_reconnect_used = 0;
    ctx._pad = 0;
    rebuild_probe_order(ctx);
    ctx.current_mode = ctx.probe_order[0];
    OK
}

/// Updates configured mode (`FPK_MODE_AUTO` or pinned concrete mode) and optional warm hint.
pub fn autodetect_set_mode(ctx: &mut FpkDetectCtx, mode: u8, last_good_mode: u8) -> i32 {
    if mode != FPK_MODE_AUTO && !is_valid_concrete_mode(mode) {
        return EINVAL;
    }
    if last_good_mode != FPK_MODE_AUTO && !is_valid_concrete_mode(last_good_mode) {
        return EINVAL;
    }
    ctx.cfg.configured_mode = mode;
    ctx.cfg.last_known_good = last_good_mode;
    ctx.state = FPK_DETECT_NO_SIGNAL;
    ctx.locked_mode = FPK_MODE_AUTO;
    ctx.tx_enable_allowed = 0;
    ctx.dwell_elapsed_ms = 0;
    ctx.settle_elapsed_ms = 0;
    ctx.sync_hold_ms = 0;
    ctx.los_debounce_ms = 0;
    ctx.signal_stable_ms = 0;
    rebuild_probe_order(ctx);
    ctx.current_mode = ctx.probe_order[0];
    OK
}

/// Steps the deterministic optical plug-in auto-detect state machine.
///
/// Guarantees TX laser is NEVER permitted (`tx_enable_allowed == 0`,
/// `tx_disable_required == 1`) until sustained frame lock is verified and
/// `FPK_DETECT_LOCKED` is reached without emergency stop.
pub fn autodetect_step(
    ctx: &mut FpkDetectCtx,
    inp: &FpkDetectInput,
    out: &mut FpkDetectAction,
) -> i32 {
    if !validate_config(&ctx.cfg) || ctx.probe_len == 0 || ctx.probe_len > 4 {
        return EINVAL;
    }

    let prev_state = ctx.state;
    *out = FpkDetectAction {
        action_flags: FPK_DETECT_ACT_NONE,
        new_state: ctx.state,
        state_changed: 0,
        target_mode: ctx.current_mode,
        switch_mode: 0,
        hw_reset_required: 0,
        tx_disable_required: if ctx.tx_enable_allowed == 0 { 1 } else { 0 },
        tx_enable_allowed: ctx.tx_enable_allowed,
        use_aux_gpon_bob: use_aux_bob(&ctx.cfg, ctx.current_mode),
        locked_mode: ctx.locked_mode,
        warm_reconnect: 0,
        _pad: [0; 2],
    };

    // Fail-closed override: O7 / emergency stop ALWAYS forces TX disable
    if inp.emergency_stop != 0 {
        ctx.tx_enable_allowed = 0;
        out.tx_enable_allowed = 0;
        out.tx_disable_required = 1;
        out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;
    }

    let optical_ok = inp.rx_power_valid != 0
        && rx_power_in_window(
            inp.rx_los,
            inp.rx_power_001dbm,
            ctx.cfg.rx_min_001dbm,
            ctx.cfg.rx_max_001dbm,
        );
    let ds_locked =
        optical_ok && inp.pll_locked != 0 && inp.cdr_locked != 0 && inp.ds_frame_sync != 0;

    match ctx.state {
        FPK_DETECT_NO_SIGNAL => {
            ctx.tx_enable_allowed = 0;
            ctx.locked_mode = FPK_MODE_AUTO;
            out.tx_disable_required = 1;
            out.tx_enable_allowed = 0;
            out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;

            if optical_ok {
                ctx.signal_stable_ms = ctx.signal_stable_ms.saturating_add(inp.dt_ms);
                if ctx.signal_stable_ms >= ctx.cfg.signal_debounce_ms {
                    // Rebuild order so last_known_good is always tried first on fiber replug!
                    rebuild_probe_order(ctx);
                    let target = ctx.probe_order[0];
                    let warm = ctx.cfg.configured_mode == FPK_MODE_AUTO
                        && is_valid_concrete_mode(ctx.cfg.last_known_good)
                        && target == ctx.cfg.last_known_good;
                    ctx.signal_stable_ms = 0;
                    begin_mode_switch(ctx, target, warm, out);
                    return OK;
                }
            } else {
                ctx.signal_stable_ms = 0;
            }
        }

        FPK_DETECT_SWITCHING => {
            // Safe hardware reset/TX-disable guard band before probing
            ctx.tx_enable_allowed = 0;
            out.tx_disable_required = 1;
            out.tx_enable_allowed = 0;
            out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;

            if !optical_ok {
                ctx.los_debounce_ms = ctx.los_debounce_ms.saturating_add(inp.dt_ms);
                if ctx.los_debounce_ms >= ctx.cfg.unlock_los_debounce_ms {
                    ctx.state = FPK_DETECT_NO_SIGNAL;
                    ctx.settle_elapsed_ms = 0;
                    ctx.los_debounce_ms = 0;
                }
            } else {
                ctx.los_debounce_ms = 0;
                ctx.settle_elapsed_ms = ctx.settle_elapsed_ms.saturating_add(inp.dt_ms);
                if ctx.settle_elapsed_ms >= ctx.cfg.settle_ms {
                    ctx.state = FPK_DETECT_PROBING;
                    ctx.dwell_elapsed_ms = 0;
                    ctx.sync_hold_ms = 0;
                }
            }
        }

        FPK_DETECT_PROBING => {
            // RX-only listen: TX laser strictly disabled during probing
            ctx.tx_enable_allowed = 0;
            out.tx_disable_required = 1;
            out.tx_enable_allowed = 0;
            out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;

            if !optical_ok {
                ctx.sync_hold_ms = 0;
                ctx.los_debounce_ms = ctx.los_debounce_ms.saturating_add(inp.dt_ms);
                if ctx.los_debounce_ms >= ctx.cfg.unlock_los_debounce_ms {
                    ctx.state = FPK_DETECT_NO_SIGNAL;
                    ctx.dwell_elapsed_ms = 0;
                    ctx.los_debounce_ms = 0;
                    ctx.signal_stable_ms = 0;
                }
            } else {
                ctx.los_debounce_ms = 0;
                if ds_locked {
                    ctx.state = FPK_DETECT_VERIFYING;
                    ctx.sync_hold_ms = inp.dt_ms;
                    if ctx.sync_hold_ms >= ctx.cfg.lock_hysteresis_ms {
                        // Zero-hysteresis fast-path when lock_hysteresis_ms == 0 or dt >= hyst
                        ctx.state = FPK_DETECT_LOCKED;
                        ctx.locked_mode = ctx.current_mode;
                        ctx.cfg.last_known_good = ctx.current_mode;
                        ctx.lock_cnt = ctx.lock_cnt.wrapping_add(1);
                        ctx.tx_enable_allowed = if inp.emergency_stop == 0 { 1 } else { 0 };
                        out.action_flags &= !FPK_DETECT_ACT_DISABLE_TX;
                        out.action_flags |= FPK_DETECT_ACT_DECLARE_LOCKED;
                        if inp.emergency_stop != 0 {
                            out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;
                        }
                    }
                } else {
                    ctx.sync_hold_ms = 0;
                    ctx.dwell_elapsed_ms = ctx.dwell_elapsed_ms.saturating_add(inp.dt_ms);
                    if ctx.dwell_elapsed_ms >= ctx.cfg.dwell_ms {
                        if ctx.cfg.configured_mode == FPK_MODE_AUTO && ctx.probe_len > 1 {
                            let next = (ctx.probe_idx as usize).wrapping_add(1);
                            let len = ctx.probe_len as usize;
                            let next_idx = if next < len && next < 4 { next } else { 0 };
                            if next_idx == 0 {
                                ctx.probe_cycle_cnt = ctx.probe_cycle_cnt.wrapping_add(1);
                            }
                            ctx.probe_idx = next_idx as u8;
                            let target = ctx.probe_order[next_idx];
                            begin_mode_switch(ctx, target, false, out);
                            return OK;
                        } else {
                            // Pinned mode: never switch mode, safely reset dwell counter
                            ctx.dwell_elapsed_ms = 0;
                            ctx.probe_cycle_cnt = ctx.probe_cycle_cnt.wrapping_add(1);
                        }
                    }
                }
            }
        }

        FPK_DETECT_VERIFYING => {
            // Anti-flap hysteresis window: STILL keep TX disabled until sustained lock!
            ctx.tx_enable_allowed = 0;
            out.tx_disable_required = 1;
            out.tx_enable_allowed = 0;
            out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;

            if !optical_ok {
                ctx.sync_hold_ms = 0;
                ctx.state = FPK_DETECT_PROBING;
                ctx.los_debounce_ms = ctx.los_debounce_ms.saturating_add(inp.dt_ms);
                if ctx.los_debounce_ms >= ctx.cfg.unlock_los_debounce_ms {
                    ctx.state = FPK_DETECT_NO_SIGNAL;
                    ctx.los_debounce_ms = 0;
                }
            } else if !ds_locked {
                // Sync flapped before lock hysteresis elapsed -> back to PROBING
                ctx.sync_hold_ms = 0;
                ctx.state = FPK_DETECT_PROBING;
                ctx.dwell_elapsed_ms = ctx.dwell_elapsed_ms.saturating_add(inp.dt_ms);
            } else {
                ctx.los_debounce_ms = 0;
                ctx.sync_hold_ms = ctx.sync_hold_ms.saturating_add(inp.dt_ms);
                if ctx.sync_hold_ms >= ctx.cfg.lock_hysteresis_ms {
                    ctx.state = FPK_DETECT_LOCKED;
                    ctx.locked_mode = ctx.current_mode;
                    ctx.cfg.last_known_good = ctx.current_mode;
                    ctx.lock_cnt = ctx.lock_cnt.wrapping_add(1);
                    ctx.tx_enable_allowed = if inp.emergency_stop == 0 { 1 } else { 0 };
                    out.action_flags &= !FPK_DETECT_ACT_DISABLE_TX;
                    out.action_flags |= FPK_DETECT_ACT_DECLARE_LOCKED;
                    if inp.emergency_stop != 0 {
                        out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;
                    }
                }
            }
        }

        FPK_DETECT_LOCKED => {
            if ds_locked {
                ctx.los_debounce_ms = 0;
                ctx.tx_enable_allowed = if inp.emergency_stop == 0 { 1 } else { 0 };
            } else {
                // Sustained LOS / sync-loss debounce before tearing down lock
                ctx.los_debounce_ms = ctx.los_debounce_ms.saturating_add(inp.dt_ms);
                if ctx.los_debounce_ms >= ctx.cfg.unlock_los_debounce_ms {
                    ctx.unlock_cnt = ctx.unlock_cnt.wrapping_add(1);
                    ctx.tx_enable_allowed = 0;
                    ctx.locked_mode = FPK_MODE_AUTO;
                    ctx.los_debounce_ms = 0;
                    ctx.signal_stable_ms = 0;
                    out.action_flags |= FPK_DETECT_ACT_UNLOCKED | FPK_DETECT_ACT_DISABLE_TX;

                    if !optical_ok {
                        // Fiber unplugged / dark: park in NO_SIGNAL with TX disabled
                        ctx.state = FPK_DETECT_NO_SIGNAL;
                    } else if ctx.cfg.configured_mode == FPK_MODE_AUTO && ctx.probe_len > 1 {
                        // Optical power still present, but framing lost (live OLT mode swap):
                        // advance past current mode safely with TX disabled.
                        rebuild_probe_order(ctx);
                        let next_idx = if ctx.probe_order[0] == ctx.current_mode && ctx.probe_len > 1 {
                            1usize
                        } else {
                            0usize
                        };
                        ctx.probe_idx = next_idx as u8;
                        let target = ctx.probe_order[next_idx];
                        begin_mode_switch(ctx, target, false, out);
                        out.action_flags |= FPK_DETECT_ACT_UNLOCKED;
                        return OK;
                    } else {
                        // Pinned mode lost sync with optical power still present -> re-probe same mode
                        begin_mode_switch(ctx, ctx.current_mode, false, out);
                        out.action_flags |= FPK_DETECT_ACT_UNLOCKED;
                        return OK;
                    }
                }
            }
        }

        _ => {
            ctx.state = FPK_DETECT_NO_SIGNAL;
            ctx.tx_enable_allowed = 0;
            ctx.locked_mode = FPK_MODE_AUTO;
            out.action_flags |= FPK_DETECT_ACT_DISABLE_TX;
        }
    }

    out.new_state = ctx.state;
    out.state_changed = if ctx.state != prev_state { 1 } else { 0 };
    out.target_mode = ctx.current_mode;
    out.tx_enable_allowed = ctx.tx_enable_allowed;
    out.tx_disable_required = if ctx.tx_enable_allowed == 0 { 1 } else { 0 };
    out.use_aux_gpon_bob = use_aux_bob(&ctx.cfg, ctx.current_mode);
    out.locked_mode = ctx.locked_mode;
    OK
}
