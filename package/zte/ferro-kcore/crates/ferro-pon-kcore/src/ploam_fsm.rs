// SPDX-License-Identifier: GPL-2.0-only
//! ITU-T G.984 / G.987 / G.9807 PLOAM ONU Activation FSM (O1..O7) and
//! IEEE 802.3ah / 802.3av EPON / 10G-EPON MPCP Discovery / Gate / Register FSM.
//!
//! Pure `core`-only, zero heap, zero floating-point, zero panicking indexing,
//! matching ZX279133 silicon semantics (`420-net-zx279133-pon.patch` and
//! `738-net-zx279133-gpon-dual-bob-and-omci-crc.patch`).

use crate::{EPERM, EINVAL, OK};

// ---------------------------------------------------------------------------
// Concrete PON Modes (exact match to `enum zte_pon_mode` in uapi/linux/zte_pon.h)
// ---------------------------------------------------------------------------

pub const FPK_MODE_EPON: u8 = 0;
pub const FPK_MODE_10GEPON_ASYM: u8 = 1;
pub const FPK_MODE_10GEPON_SYM: u8 = 4;
pub const FPK_MODE_GPON: u8 = 6;
pub const FPK_MODE_XGPON: u8 = 7;
pub const FPK_MODE_XGSPON: u8 = 8;
pub const FPK_MODE_AUTO: u8 = 0xff;

/// Returns `true` if `mode` is one of the 6 concrete ZX279133 optical modes.
#[inline]
pub const fn is_valid_concrete_mode(mode: u8) -> bool {
    matches!(
        mode,
        FPK_MODE_EPON
            | FPK_MODE_10GEPON_ASYM
            | FPK_MODE_10GEPON_SYM
            | FPK_MODE_GPON
            | FPK_MODE_XGPON
            | FPK_MODE_XGSPON
    )
}

/// Returns `true` if `mode` is EPON or 10G-EPON (IEEE 802.3ah / 802.3av).
#[inline]
pub const fn is_epon_mode(mode: u8) -> bool {
    matches!(
        mode,
        FPK_MODE_EPON | FPK_MODE_10GEPON_ASYM | FPK_MODE_10GEPON_SYM
    )
}

/// Returns `true` if `mode` is GPON (ITU-T G.984).
#[inline]
pub const fn is_gpon_mode(mode: u8) -> bool {
    mode == FPK_MODE_GPON
}

/// Returns `true` if `mode` is XG-PON1 or XGS-PON (ITU-T G.987 / G.9807).
#[inline]
pub const fn is_xgpon_mode(mode: u8) -> bool {
    matches!(mode, FPK_MODE_XGPON | FPK_MODE_XGSPON)
}

/// Returns `true` if `mode` uses ITU-T PLOAM (GPON / XG-PON / XGS-PON).
#[inline]
pub const fn is_ploam_mode(mode: u8) -> bool {
    is_gpon_mode(mode) || is_xgpon_mode(mode)
}

// ---------------------------------------------------------------------------
// ITU-T G.984 / G.987 / G.9807 PLOAM Activation States & Messages
// ---------------------------------------------------------------------------

pub const FPK_ONU_O1_INITIAL: u8 = 1;
pub const FPK_ONU_O2_STANDBY: u8 = 2;
/// GPON O3 Serial Number / XG-PON & XGS-PON unified O2-3 Standby.
pub const FPK_ONU_O2_3_STANDBY: u8 = 3;
pub const FPK_ONU_O3_SERIAL_NUM: u8 = 3;
pub const FPK_ONU_O4_RANGING: u8 = 4;
pub const FPK_ONU_O5_OPERATION: u8 = 5;
pub const FPK_ONU_O6_POPUP: u8 = 6;
pub const FPK_ONU_O7_EMERGENCY_STOP: u8 = 7;

pub const FPK_ONU_ID_UNASSIGNED: u16 = 0x03ff;
pub const FPK_ONU_ID_GPON_BCAST: u16 = 0x00ff;
pub const FPK_ONU_ID_XGPON_BCAST: u16 = 0x03ff;
pub const FPK_ONU_ID_XGPON_ALT_BCAST: u16 = 0x03fe;
pub const FPK_OMCC_GEM_UNASSIGNED: u16 = 0xffff;

// Downstream PLOAM Message IDs (G.984.3 / G.987.3 / G.9807.1)
pub const FPK_PLOAM_DS_UPSTREAM_OVERHEAD: u8 = 0x01; // GPON Upstream_Overhead / XG-PON Burst_Profile
pub const FPK_PLOAM_DS_ASSIGN_ONU_ID: u8 = 0x03;
pub const FPK_PLOAM_DS_RANGING_TIME: u8 = 0x04;
pub const FPK_PLOAM_DS_DEACTIVATE_ONU_ID: u8 = 0x05;
pub const FPK_PLOAM_DS_DISABLE_SN: u8 = 0x06;
pub const FPK_PLOAM_DS_GPON_POPUP: u8 = 0x0c; // ITU-T G.984.3 §9.2.3.12
pub const FPK_PLOAM_DS_CONFIGURE_PORT_ID: u8 = 0x0e; // GPON OMCC Port-ID
pub const FPK_PLOAM_DS_XGPON_POPUP: u8 = 0x12; // ITU-T G.987.3 / G.9807.1 POPUP
pub const FPK_PLOAM_DS_RANGING_ADJUST: u8 = 0x15; // GPON Ranging_Adjust

// Upstream PLOAM Message IDs
pub const FPK_PLOAM_US_NONE: u8 = 0x00;
pub const FPK_PLOAM_US_GPON_DYING_GASP: u8 = 0x06; // ITU-T G.984.3 §9.2.4.6
pub const FPK_PLOAM_US_GPON_ACK: u8 = 0x09; // ITU-T G.984.3 §9.2.4.9
pub const FPK_PLOAM_US_XGPON_ACK: u8 = 0x09; // ITU-T G.987.3 Acknowledgement
pub const FPK_PLOAM_US_XGPON_DYING_GASP: u8 = 0x0a; // ITU-T G.987.3 / G.9807.1 Sleep_Request / Dying_Gasp (DG code)

// PLOAM Action Bitmask (`FpkPloamAction::action_flags`)
pub const FPK_PLOAM_ACT_NONE: u32 = 0;
pub const FPK_PLOAM_ACT_ENABLE_TX: u32 = 1 << 0;
pub const FPK_PLOAM_ACT_DISABLE_TX: u32 = 1 << 1;
pub const FPK_PLOAM_ACT_FORCE_TX_DISABLE: u32 = 1 << 2;
pub const FPK_PLOAM_ACT_ENABLE_SN_GRANT: u32 = 1 << 3;
pub const FPK_PLOAM_ACT_DISABLE_SN_GRANT: u32 = 1 << 4;
pub const FPK_PLOAM_ACT_PROGRAM_ONU_ID: u32 = 1 << 5;
pub const FPK_PLOAM_ACT_PROGRAM_EQD: u32 = 1 << 6;
pub const FPK_PLOAM_ACT_INIT_OMCI_FIFO: u32 = 1 << 7;
pub const FPK_PLOAM_ACT_RESET_HW: u32 = 1 << 8;
pub const FPK_PLOAM_ACT_SEND_ACK: u32 = 1 << 9;
pub const FPK_PLOAM_ACT_ENTER_POPUP: u32 = 1 << 10;
pub const FPK_PLOAM_ACT_SEND_DYING_GASP: u32 = 1 << 11;
pub const FPK_PLOAM_ACT_UPDATE_OMCC_GEM: u32 = 1 << 12;

// Default ITU-T Debounce & Activation Timers
pub const FPK_DEFAULT_LOS_ASSERT_US: u32 = 100;
pub const FPK_DEFAULT_LOS_CLEAR_US: u32 = 500;
pub const FPK_DEFAULT_LOF_ASSERT_US: u32 = 500; // 4 x 125 us frames
pub const FPK_DEFAULT_LOF_CLEAR_US: u32 = 250; // 2 x 125 us frames
pub const FPK_DEFAULT_LODS_ASSERT_US: u32 = 500; // 4 x 125 us frames
pub const FPK_DEFAULT_TO1_RANGING_MS: u32 = 10_000;
pub const FPK_DEFAULT_TO2_POPUP_MS: u32 = 100;
pub const FPK_DEFAULT_DYING_GASP_REPEAT: u8 = 3;

/// Configurable ITU-T G.984/G.987/G.9807 debounce & activation timers.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkPloamTimers {
    pub los_assert_us: u32,
    pub los_clear_us: u32,
    pub lof_assert_us: u32,
    pub lof_clear_us: u32,
    pub lods_assert_us: u32,
    pub to1_ranging_ms: u32,
    pub to2_popup_ms: u32,
    pub dying_gasp_repeat: u8,
    pub _pad: [u8; 3],
}

impl FpkPloamTimers {
    pub const fn defaults() -> Self {
        Self {
            los_assert_us: FPK_DEFAULT_LOS_ASSERT_US,
            los_clear_us: FPK_DEFAULT_LOS_CLEAR_US,
            lof_assert_us: FPK_DEFAULT_LOF_ASSERT_US,
            lof_clear_us: FPK_DEFAULT_LOF_CLEAR_US,
            lods_assert_us: FPK_DEFAULT_LODS_ASSERT_US,
            to1_ranging_ms: FPK_DEFAULT_TO1_RANGING_MS,
            to2_popup_ms: FPK_DEFAULT_TO2_POPUP_MS,
            dying_gasp_repeat: FPK_DEFAULT_DYING_GASP_REPEAT,
            _pad: [0; 3],
        }
    }
}

/// Complete ITU-T G.984 / G.987 / G.9807 ONU Activation FSM state context.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkPloamCtx {
    pub timers: FpkPloamTimers,
    pub eqd: u32,
    pub state_seq: u32,
    pub ploam_rx_cnt: u32,
    pub ploam_tx_cnt: u32,
    pub deactivate_cnt: u32,
    pub disable_sn_cnt: u32,
    pub ranging_timeout_cnt: u32,
    pub popup_recovery_cnt: u32,
    pub los_debounce_us: u32,
    pub los_clear_acc_us: u32,
    pub lof_debounce_us: u32,
    pub lof_clear_acc_us: u32,
    pub lods_debounce_us: u32,
    pub to1_elapsed_ms: u32,
    pub to2_elapsed_ms: u32,
    pub onu_id: u16,
    pub omcc_gem_id: u16,
    pub tick_us_rem: u16,
    pub pon_mode: u8,
    pub state: u8,
    pub prev_state: u8,
    pub emergency_stop: u8,
    pub dying_gasp_sent: u8,
    pub los_active: u8,
    pub lof_active: u8,
    pub lods_active: u8,
    pub tx_enabled: u8,
    pub sn_grant_enabled: u8,
    pub omcc_ready: u8,
    pub eqd_valid: u8,
    pub sn_valid: u8,
    pub last_msg_id: u8,
    pub last_seq_no: u8,
    pub _pad: [u8; 3],
    pub sn: [u8; 8],
}

/// Optical defect / tick input for [`ploam_tick`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkPloamTickInput {
    pub dt_us: u32,
    pub rx_los_raw: u8,
    pub rx_lof_raw: u8,
    pub rx_lods_raw: u8,
    pub ds_synced: u8,
}

/// Decoded downstream PLOAM message envelope for [`ploam_rx_msg`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkPloamMsg {
    pub dst_onu_id: u16,
    pub msg_id: u8,
    pub seq_no: u8,
    pub mic_ok: u8,
    pub payload_len: u8,
    pub _pad: [u8; 2],
    pub payload: [u8; 16],
}

/// Hardware transition & TX action plan emitted by the PLOAM FSM.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkPloamAction {
    pub action_flags: u32,
    pub new_eqd: u32,
    pub new_onu_id: u16,
    pub new_omcc_gem_id: u16,
    pub new_state: u8,
    pub state_changed: u8,
    pub tx_msg_id: u8,
    pub tx_repeat: u8,
    pub ack_seq_no: u8,
    pub tx_enable: u8,
    pub sn_grant_enable: u8,
    pub emergency_stop: u8,
}

#[inline]
const fn blank_ploam_action(ctx: &FpkPloamCtx) -> FpkPloamAction {
    FpkPloamAction {
        action_flags: FPK_PLOAM_ACT_NONE,
        new_eqd: ctx.eqd,
        new_onu_id: ctx.onu_id,
        new_omcc_gem_id: ctx.omcc_gem_id,
        new_state: ctx.state,
        state_changed: 0,
        tx_msg_id: FPK_PLOAM_US_NONE,
        tx_repeat: 0,
        ack_seq_no: 0,
        tx_enable: ctx.tx_enabled,
        sn_grant_enable: ctx.sn_grant_enabled,
        emergency_stop: ctx.emergency_stop,
    }
}

#[inline]
fn is_valid_sn(sn: &[u8; 8]) -> bool {
    let mut all_zero = true;
    let mut all_ff = true;
    let mut i = 0usize;
    while i < 8 {
        let b = sn[i];
        if b != 0x00 {
            all_zero = false;
        }
        if b != 0xff {
            all_ff = false;
        }
        i += 1;
    }
    !all_zero && !all_ff
}

#[inline]
fn eq_bytes8(a: &[u8; 8], b: &[u8], off: usize) -> bool {
    if off.saturating_add(8) > b.len() {
        return false;
    }
    let mut i = 0usize;
    while i < 8 {
        let bv = match b.get(off + i) {
            Some(&v) => v,
            None => return false,
        };
        if a[i] != bv {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
fn read_be16(buf: &[u8], off: usize) -> u16 {
    let b0 = buf.get(off).copied().unwrap_or(0) as u16;
    let b1 = buf.get(off + 1).copied().unwrap_or(0) as u16;
    (b0 << 8) | b1
}

#[inline]
fn read_be32(buf: &[u8], off: usize) -> u32 {
    let b0 = buf.get(off).copied().unwrap_or(0) as u32;
    let b1 = buf.get(off + 1).copied().unwrap_or(0) as u32;
    let b2 = buf.get(off + 2).copied().unwrap_or(0) as u32;
    let b3 = buf.get(off + 3).copied().unwrap_or(0) as u32;
    (b0 << 24) | (b1 << 16) | (b2 << 8) | b3
}

#[inline]
fn transition_state(ctx: &mut FpkPloamCtx, next_state: u8, out: &mut FpkPloamAction) {
    if ctx.state != next_state {
        ctx.prev_state = ctx.state;
        ctx.state = next_state;
        ctx.state_seq = ctx.state_seq.wrapping_add(1);
        out.state_changed = 1;
    }
    out.new_state = ctx.state;
}

#[inline]
fn reset_activation_inner(ctx: &mut FpkPloamCtx, out: &mut FpkPloamAction) {
    let target = if ctx.emergency_stop != 0 {
        FPK_ONU_O7_EMERGENCY_STOP
    } else {
        FPK_ONU_O1_INITIAL
    };
    ctx.onu_id = FPK_ONU_ID_UNASSIGNED;
    ctx.omcc_gem_id = FPK_OMCC_GEM_UNASSIGNED;
    ctx.eqd = 0;
    ctx.eqd_valid = 0;
    ctx.tx_enabled = 0;
    ctx.sn_grant_enabled = 0;
    ctx.omcc_ready = 0;
    ctx.to1_elapsed_ms = 0;
    ctx.to2_elapsed_ms = 0;
    ctx.tick_us_rem = 0;
    ctx.dying_gasp_sent = 0;
    transition_state(ctx, target, out);
    out.action_flags |= FPK_PLOAM_ACT_RESET_HW | FPK_PLOAM_ACT_DISABLE_TX;
    if ctx.emergency_stop != 0 {
        out.action_flags |= FPK_PLOAM_ACT_FORCE_TX_DISABLE;
    }
    out.new_onu_id = ctx.onu_id;
    out.new_omcc_gem_id = ctx.omcc_gem_id;
    out.new_eqd = 0;
    out.tx_enable = 0;
    out.sn_grant_enable = 0;
    out.emergency_stop = ctx.emergency_stop;
}

/// Initializes a caller-allocated [`FpkPloamCtx`] in-place.
pub fn ploam_init(
    ctx: &mut FpkPloamCtx,
    pon_mode: u8,
    sn: Option<&[u8; 8]>,
    timers: Option<&FpkPloamTimers>,
) -> i32 {
    if !is_ploam_mode(pon_mode) {
        return EINVAL;
    }
    let t = match timers {
        Some(cfg) => *cfg,
        None => FpkPloamTimers::defaults(),
    };
    let mut sn_buf = [0u8; 8];
    let sn_ok = match sn {
        Some(s) => {
            sn_buf = *s;
            if is_valid_sn(&sn_buf) { 1u8 } else { 0u8 }
        }
        None => 0u8,
    };

    ctx.timers = t;
    if ctx.timers.dying_gasp_repeat == 0 {
        ctx.timers.dying_gasp_repeat = FPK_DEFAULT_DYING_GASP_REPEAT;
    }
    ctx.eqd = 0;
    ctx.state_seq = 1;
    ctx.ploam_rx_cnt = 0;
    ctx.ploam_tx_cnt = 0;
    ctx.deactivate_cnt = 0;
    ctx.disable_sn_cnt = 0;
    ctx.ranging_timeout_cnt = 0;
    ctx.popup_recovery_cnt = 0;
    ctx.los_debounce_us = 0;
    ctx.los_clear_acc_us = 0;
    ctx.lof_debounce_us = 0;
    ctx.lof_clear_acc_us = 0;
    ctx.lods_debounce_us = 0;
    ctx.to1_elapsed_ms = 0;
    ctx.to2_elapsed_ms = 0;
    ctx.onu_id = FPK_ONU_ID_UNASSIGNED;
    ctx.omcc_gem_id = FPK_OMCC_GEM_UNASSIGNED;
    ctx.tick_us_rem = 0;
    ctx.pon_mode = pon_mode;
    ctx.state = FPK_ONU_O1_INITIAL;
    ctx.prev_state = FPK_ONU_O1_INITIAL;
    ctx.emergency_stop = 0;
    ctx.dying_gasp_sent = 0;
    ctx.los_active = 1; // Fail-closed until optical sync clears LOS
    ctx.lof_active = 1;
    ctx.lods_active = 0;
    ctx.tx_enabled = 0;
    ctx.sn_grant_enabled = 0;
    ctx.omcc_ready = 0;
    ctx.eqd_valid = 0;
    ctx.sn_valid = sn_ok;
    ctx.last_msg_id = 0;
    ctx.last_seq_no = 0;
    ctx._pad = [0; 3];
    ctx.sn = sn_buf;
    OK
}

/// Resets activation state, optionally preserving O7 emergency stop lock.
pub fn ploam_reset(ctx: &mut FpkPloamCtx, preserve_emergency: bool) -> i32 {
    if !is_ploam_mode(ctx.pon_mode) {
        return EINVAL;
    }
    if !preserve_emergency {
        ctx.emergency_stop = 0;
    }
    let mut dummy = blank_ploam_action(ctx);
    reset_activation_inner(ctx, &mut dummy);
    OK
}

/// Advances LOS/LOF/LODS debounce timers and TO1/TO2 activation timers.
pub fn ploam_tick(ctx: &mut FpkPloamCtx, inp: &FpkPloamTickInput, out: &mut FpkPloamAction) -> i32 {
    if !is_ploam_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_ploam_action(ctx);

    let dt = inp.dt_us;
    // LOS debounce with asymmetric assert/clear hysteresis
    if inp.rx_los_raw != 0 {
        ctx.los_clear_acc_us = 0;
        ctx.los_debounce_us = ctx.los_debounce_us.saturating_add(dt);
        if ctx.los_debounce_us >= ctx.timers.los_assert_us {
            ctx.los_active = 1;
        }
    } else {
        ctx.los_debounce_us = 0;
        ctx.los_clear_acc_us = ctx.los_clear_acc_us.saturating_add(dt);
        if ctx.los_clear_acc_us >= ctx.timers.los_clear_us {
            ctx.los_active = 0;
        }
    }

    // LOF debounce (4 frames = 500 us assert, 2 frames = 250 us clear)
    if inp.rx_lof_raw != 0 || inp.rx_los_raw != 0 {
        ctx.lof_clear_acc_us = 0;
        ctx.lof_debounce_us = ctx.lof_debounce_us.saturating_add(dt);
        if ctx.lof_debounce_us >= ctx.timers.lof_assert_us {
            ctx.lof_active = 1;
        }
    } else {
        ctx.lof_debounce_us = 0;
        ctx.lof_clear_acc_us = ctx.lof_clear_acc_us.saturating_add(dt);
        if ctx.lof_clear_acc_us >= ctx.timers.lof_clear_us {
            ctx.lof_active = 0;
        }
    }

    // LODS debounce (loss of downstream sync in O5 -> O6 POPUP)
    if inp.rx_lods_raw != 0 || inp.ds_synced == 0 || inp.rx_los_raw != 0 {
        ctx.lods_debounce_us = ctx.lods_debounce_us.saturating_add(dt);
        if ctx.lods_debounce_us >= ctx.timers.lods_assert_us {
            ctx.lods_active = 1;
        }
    } else {
        ctx.lods_debounce_us = 0;
        ctx.lods_active = 0;
    }

    // O7 Emergency Stop: never exit on tick; keep TX forcibly disabled.
    if ctx.emergency_stop != 0 || ctx.state == FPK_ONU_O7_EMERGENCY_STOP {
        ctx.state = FPK_ONU_O7_EMERGENCY_STOP;
        ctx.emergency_stop = 1;
        ctx.tx_enabled = 0;
        ctx.sn_grant_enabled = 0;
        ctx.omcc_ready = 0;
        out.action_flags |= FPK_PLOAM_ACT_FORCE_TX_DISABLE | FPK_PLOAM_ACT_DISABLE_TX;
        out.new_state = FPK_ONU_O7_EMERGENCY_STOP;
        out.tx_enable = 0;
        out.sn_grant_enable = 0;
        out.emergency_stop = 1;
        return OK;
    }

    // Convert microseconds to whole milliseconds without losing sub-ms ticks.
    let total_us = (ctx.tick_us_rem as u64).saturating_add(dt as u64);
    let dt_ms = (total_us / 1000) as u32;
    ctx.tick_us_rem = (total_us % 1000) as u16;

    let optical_fault =
        ctx.los_active != 0 || ctx.lof_active != 0 || ctx.lods_active != 0 || inp.ds_synced == 0;

    match ctx.state {
        FPK_ONU_O1_INITIAL => {
            if !optical_fault {
                if is_gpon_mode(ctx.pon_mode) {
                    // GPON O1 -> O2 Standby (TX stays off until Upstream_Overhead)
                    ctx.tx_enabled = 0;
                    ctx.sn_grant_enabled = 0;
                    transition_state(ctx, FPK_ONU_O2_STANDBY, out);
                } else {
                    // XG-PON / XGS-PON O1 -> O2-3 Standby (arm SN burst if SN configured)
                    transition_state(ctx, FPK_ONU_O2_3_STANDBY, out);
                    if ctx.sn_valid != 0 {
                        ctx.tx_enabled = 1;
                        ctx.sn_grant_enabled = 1;
                        out.action_flags |= FPK_PLOAM_ACT_ENABLE_TX | FPK_PLOAM_ACT_ENABLE_SN_GRANT;
                    }
                }
            }
        }
        FPK_ONU_O2_STANDBY | FPK_ONU_O3_SERIAL_NUM => {
            if optical_fault {
                reset_activation_inner(ctx, out);
            }
        }
        FPK_ONU_O4_RANGING => {
            if optical_fault {
                reset_activation_inner(ctx, out);
            } else {
                ctx.to1_elapsed_ms = ctx.to1_elapsed_ms.saturating_add(dt_ms);
                if ctx.to1_elapsed_ms >= ctx.timers.to1_ranging_ms {
                    ctx.ranging_timeout_cnt = ctx.ranging_timeout_cnt.saturating_add(1);
                    reset_activation_inner(ctx, out);
                }
            }
        }
        FPK_ONU_O5_OPERATION => {
            if optical_fault {
                // ITU-T O5 -> O6 POPUP (preserve ONU-ID & EqD, start TO2 timer, mute TX)
                ctx.to2_elapsed_ms = 0;
                ctx.tx_enabled = 0;
                ctx.omcc_ready = 0;
                transition_state(ctx, FPK_ONU_O6_POPUP, out);
                out.action_flags |= FPK_PLOAM_ACT_ENTER_POPUP | FPK_PLOAM_ACT_DISABLE_TX;
            }
        }
        FPK_ONU_O6_POPUP => {
            ctx.to2_elapsed_ms = ctx.to2_elapsed_ms.saturating_add(dt_ms);
            if ctx.to2_elapsed_ms >= ctx.timers.to2_popup_ms {
                // TO2 expired -> full reset back to O1
                reset_activation_inner(ctx, out);
            }
        }
        _ => {
            reset_activation_inner(ctx, out);
        }
    }

    out.new_state = ctx.state;
    out.new_onu_id = ctx.onu_id;
    out.new_omcc_gem_id = ctx.omcc_gem_id;
    out.new_eqd = ctx.eqd;
    out.tx_enable = ctx.tx_enabled;
    out.sn_grant_enable = ctx.sn_grant_enabled;
    out.emergency_stop = ctx.emergency_stop;
    OK
}

/// Processes a downstream GPON / XG-PON / XGS-PON PLOAM message.
pub fn ploam_rx_msg(ctx: &mut FpkPloamCtx, msg: &FpkPloamMsg, out: &mut FpkPloamAction) -> i32 {
    if !is_ploam_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_ploam_action(ctx);
    ctx.ploam_rx_cnt = ctx.ploam_rx_cnt.wrapping_add(1);
    ctx.last_msg_id = msg.msg_id;
    ctx.last_seq_no = msg.seq_no;

    let is_gpon = is_gpon_mode(ctx.pon_mode);
    let bcast_id = if is_gpon {
        FPK_ONU_ID_GPON_BCAST
    } else {
        FPK_ONU_ID_XGPON_BCAST
    };
    let is_bcast = msg.dst_onu_id == bcast_id
        || (!is_gpon && msg.dst_onu_id == FPK_ONU_ID_XGPON_ALT_BCAST);
    let max_valid_onu_id = if is_gpon { 0x00fe } else { 0x03fe };
    let is_directed = ctx.onu_id < max_valid_onu_id && msg.dst_onu_id == ctx.onu_id;

    // Ignore foreign unicast messages
    if !is_bcast && !is_directed {
        return OK;
    }

    // In O7 Emergency Stop, ONLY Disable_Serial_Number (0x06) is accepted.
    if (ctx.emergency_stop != 0 || ctx.state == FPK_ONU_O7_EMERGENCY_STOP)
        && msg.msg_id != FPK_PLOAM_DS_DISABLE_SN
    {
        out.action_flags |= FPK_PLOAM_ACT_FORCE_TX_DISABLE;
        out.tx_enable = 0;
        out.emergency_stop = 1;
        return OK;
    }

    match msg.msg_id {
        FPK_PLOAM_DS_UPSTREAM_OVERHEAD => {
            if is_gpon {
                // GPON Upstream_Overhead (0x01): valid in O2 Standby only (738)
                if ctx.state == FPK_ONU_O2_STANDBY {
                    transition_state(ctx, FPK_ONU_O3_SERIAL_NUM, out);
                    if ctx.sn_valid != 0 {
                        ctx.tx_enabled = 1;
                        ctx.sn_grant_enabled = 1;
                        out.action_flags |=
                            FPK_PLOAM_ACT_ENABLE_TX | FPK_PLOAM_ACT_ENABLE_SN_GRANT;
                    }
                }
            } else {
                // XG-PON / XGS-PON Burst_Profile (0x01)
                if ctx.state < FPK_ONU_O2_3_STANDBY && ctx.los_active == 0 && ctx.lof_active == 0 {
                    transition_state(ctx, FPK_ONU_O2_3_STANDBY, out);
                    if ctx.sn_valid != 0 {
                        ctx.tx_enabled = 1;
                        ctx.sn_grant_enabled = 1;
                        out.action_flags |=
                            FPK_PLOAM_ACT_ENABLE_TX | FPK_PLOAM_ACT_ENABLE_SN_GRANT;
                    }
                } else if ctx.state == FPK_ONU_O5_OPERATION && is_directed {
                    ctx.ploam_tx_cnt = ctx.ploam_tx_cnt.wrapping_add(1);
                    out.action_flags |= FPK_PLOAM_ACT_SEND_ACK;
                    out.tx_msg_id = FPK_PLOAM_US_XGPON_ACK;
                    out.tx_repeat = 1;
                    out.ack_seq_no = msg.seq_no;
                }
            }
        }

        FPK_PLOAM_DS_ASSIGN_ONU_ID => {
            // Assign_ONU-ID (0x03): broadcast in O3, SN must match
            if ctx.state == FPK_ONU_O3_SERIAL_NUM && is_bcast && ctx.sn_valid != 0 {
                let (new_id, sn_off) = if is_gpon {
                    (msg.payload[0] as u16, 1usize)
                } else {
                    (read_be16(&msg.payload, 0) & 0x03ff, 2usize)
                };
                if new_id < max_valid_onu_id && eq_bytes8(&ctx.sn, &msg.payload, sn_off) {
                    ctx.onu_id = new_id;
                    ctx.omcc_gem_id = new_id;
                    ctx.sn_grant_enabled = 0;
                    ctx.to1_elapsed_ms = 0;
                    ctx.tx_enabled = 1;
                    transition_state(ctx, FPK_ONU_O4_RANGING, out);
                    out.action_flags |=
                        FPK_PLOAM_ACT_PROGRAM_ONU_ID | FPK_PLOAM_ACT_DISABLE_SN_GRANT;
                }
            }
        }

        FPK_PLOAM_DS_RANGING_TIME => {
            if !is_directed {
                return OK;
            }
            if is_gpon {
                // ITU-T G.984.3 §9.2.3.4 (738): payload[0] bit 0 == 0 is Main Path
                let path_flags = msg.payload[0];
                if (path_flags & 0x01) == 0
                    && (ctx.state == FPK_ONU_O4_RANGING || ctx.state == FPK_ONU_O5_OPERATION)
                {
                    let eqd = read_be32(&msg.payload, 1);
                    ctx.eqd = eqd;
                    ctx.eqd_valid = 1;
                    out.action_flags |= FPK_PLOAM_ACT_PROGRAM_EQD;
                    if ctx.state == FPK_ONU_O4_RANGING {
                        ctx.omcc_ready = 1;
                        transition_state(ctx, FPK_ONU_O5_OPERATION, out);
                        out.action_flags |= FPK_PLOAM_ACT_INIT_OMCI_FIFO;
                    }
                }
            } else {
                // ITU-T G.987.3 / G.9807.1 (420): payload[0] bit 0 = absolute(1)/relative(0), bit 1 = sign(1=neg)
                let ctrl = msg.payload[0];
                let is_abs = (ctrl & 0x01) != 0;
                let can_apply = ctx.state == FPK_ONU_O5_OPERATION
                    || (ctx.state == FPK_ONU_O4_RANGING && is_abs);
                if can_apply {
                    let val = read_be32(&msg.payload, 1);
                    if is_abs {
                        ctx.eqd = val;
                    } else if (ctrl & 0x02) != 0 {
                        ctx.eqd = ctx.eqd.saturating_sub(val);
                    } else {
                        ctx.eqd = ctx.eqd.saturating_add(val);
                    }
                    ctx.eqd_valid = 1;
                    ctx.ploam_tx_cnt = ctx.ploam_tx_cnt.wrapping_add(1);
                    out.action_flags |= FPK_PLOAM_ACT_PROGRAM_EQD | FPK_PLOAM_ACT_SEND_ACK;
                    out.tx_msg_id = FPK_PLOAM_US_XGPON_ACK;
                    out.tx_repeat = 1;
                    out.ack_seq_no = msg.seq_no;
                    if ctx.state == FPK_ONU_O4_RANGING {
                        ctx.omcc_ready = 1;
                        transition_state(ctx, FPK_ONU_O5_OPERATION, out);
                        out.action_flags |= FPK_PLOAM_ACT_INIT_OMCI_FIFO;
                    }
                }
            }
        }

        FPK_PLOAM_DS_DEACTIVATE_ONU_ID => {
            ctx.deactivate_cnt = ctx.deactivate_cnt.wrapping_add(1);
            reset_activation_inner(ctx, out);
        }

        FPK_PLOAM_DS_DISABLE_SN => {
            if !is_bcast || ctx.sn_valid == 0 {
                return OK;
            }
            // XG-PON / XGS-PON requires verified broadcast PLOAM MIC (`420` line 2418)
            if !is_gpon && msg.mic_ok == 0 {
                return OK;
            }
            let ctrl = msg.payload[0];
            let own_sn = eq_bytes8(&ctx.sn, &msg.payload, 1);
            let do_disable = if is_gpon {
                ctrl == 0xff && own_sn
            } else {
                ctrl == 0x0f || (ctrl == 0xff && own_sn)
            };
            let do_enable = if is_gpon {
                ctrl == 0x0f || (ctrl == 0x00 && own_sn)
            } else {
                ctrl == 0xf0 || (ctrl == 0x00 && own_sn)
            };

            if do_disable {
                ctx.disable_sn_cnt = ctx.disable_sn_cnt.wrapping_add(1);
                ctx.emergency_stop = 1;
                reset_activation_inner(ctx, out);
            } else if ctx.emergency_stop != 0 && do_enable {
                ctx.emergency_stop = 0;
                reset_activation_inner(ctx, out);
            }
        }

        FPK_PLOAM_DS_GPON_POPUP | FPK_PLOAM_DS_XGPON_POPUP => {
            let expected_id = if is_gpon {
                FPK_PLOAM_DS_GPON_POPUP
            } else {
                FPK_PLOAM_DS_XGPON_POPUP
            };
            if msg.msg_id == expected_id
                && ctx.state == FPK_ONU_O6_POPUP
                && ctx.onu_id < max_valid_onu_id
                && ctx.los_active == 0
                && ctx.lof_active == 0
            {
                ctx.to2_elapsed_ms = 0;
                ctx.tx_enabled = 1;
                ctx.popup_recovery_cnt = ctx.popup_recovery_cnt.wrapping_add(1);
                if is_directed {
                    // Directed POPUP: O6 -> O5 directly (keeps EqD & ONU-ID)
                    ctx.omcc_ready = 1;
                    transition_state(ctx, FPK_ONU_O5_OPERATION, out);
                    out.action_flags |= FPK_PLOAM_ACT_ENABLE_TX | FPK_PLOAM_ACT_INIT_OMCI_FIFO;
                    if !is_gpon {
                        ctx.ploam_tx_cnt = ctx.ploam_tx_cnt.wrapping_add(1);
                        out.action_flags |= FPK_PLOAM_ACT_SEND_ACK;
                        out.tx_msg_id = FPK_PLOAM_US_XGPON_ACK;
                        out.tx_repeat = 1;
                        out.ack_seq_no = msg.seq_no;
                    }
                } else {
                    // Broadcast POPUP: O6 -> O4 re-ranging
                    ctx.to1_elapsed_ms = 0;
                    transition_state(ctx, FPK_ONU_O4_RANGING, out);
                    out.action_flags |= FPK_PLOAM_ACT_ENABLE_TX;
                }
            }
        }

        FPK_PLOAM_DS_CONFIGURE_PORT_ID => {
            // GPON Configure_Port-ID (0x0e): OMCC GEM Port update (`738`)
            if is_gpon && is_directed && ctx.state == FPK_ONU_O5_OPERATION {
                let act = (msg.payload[0] & 0x01) != 0;
                let port_id = ((msg.payload[1] as u16) << 4) | ((msg.payload[2] as u16) >> 4);
                ctx.ploam_tx_cnt = ctx.ploam_tx_cnt.wrapping_add(1);
                out.action_flags |= FPK_PLOAM_ACT_SEND_ACK | FPK_PLOAM_ACT_UPDATE_OMCC_GEM;
                out.tx_msg_id = FPK_PLOAM_US_GPON_ACK;
                out.tx_repeat = 1;
                if act {
                    if ctx.omcc_gem_id != port_id {
                        ctx.omcc_gem_id = port_id;
                        ctx.state_seq = ctx.state_seq.wrapping_add(1);
                        out.action_flags |= FPK_PLOAM_ACT_INIT_OMCI_FIFO;
                    }
                } else {
                    ctx.omcc_gem_id = FPK_OMCC_GEM_UNASSIGNED;
                    ctx.omcc_ready = 0;
                }
            }
        }

        FPK_PLOAM_DS_RANGING_ADJUST => {
            if is_gpon && is_directed && ctx.state == FPK_ONU_O5_OPERATION {
                let delta = read_be32(&msg.payload, 1);
                if (msg.payload[0] & 0x02) != 0 {
                    ctx.eqd = ctx.eqd.saturating_sub(delta);
                } else {
                    ctx.eqd = ctx.eqd.saturating_add(delta);
                }
                ctx.ploam_tx_cnt = ctx.ploam_tx_cnt.wrapping_add(1);
                out.action_flags |= FPK_PLOAM_ACT_PROGRAM_EQD | FPK_PLOAM_ACT_SEND_ACK;
                out.tx_msg_id = FPK_PLOAM_US_GPON_ACK;
                out.tx_repeat = 1;
            }
        }

        _ => {}
    }

    out.new_state = ctx.state;
    out.new_onu_id = ctx.onu_id;
    out.new_omcc_gem_id = ctx.omcc_gem_id;
    out.new_eqd = ctx.eqd;
    out.tx_enable = ctx.tx_enabled;
    out.sn_grant_enable = ctx.sn_grant_enabled;
    out.emergency_stop = ctx.emergency_stop;
    OK
}

/// Triggers an ITU-T Dying_Gasp PLOAM burst on local power failure.
///
/// Strictly blocked in `O7_EmergencyStop` so laser safety always wins.
pub fn ploam_trigger_dying_gasp(ctx: &mut FpkPloamCtx, out: &mut FpkPloamAction) -> i32 {
    if !is_ploam_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_ploam_action(ctx);

    if ctx.emergency_stop != 0 || ctx.state == FPK_ONU_O7_EMERGENCY_STOP {
        out.action_flags |= FPK_PLOAM_ACT_FORCE_TX_DISABLE;
        out.tx_enable = 0;
        out.emergency_stop = 1;
        return EPERM;
    }

    let max_valid_onu_id = if is_gpon_mode(ctx.pon_mode) {
        0x00fe
    } else {
        0x03fe
    };
    if (ctx.state == FPK_ONU_O5_OPERATION || ctx.state == FPK_ONU_O4_RANGING)
        && ctx.onu_id < max_valid_onu_id
        && ctx.tx_enabled != 0
    {
        let rep = if ctx.timers.dying_gasp_repeat == 0 {
            FPK_DEFAULT_DYING_GASP_REPEAT
        } else {
            ctx.timers.dying_gasp_repeat
        };
        ctx.dying_gasp_sent = 1;
        ctx.ploam_tx_cnt = ctx.ploam_tx_cnt.wrapping_add(rep as u32);
        out.action_flags |= FPK_PLOAM_ACT_SEND_DYING_GASP;
        out.tx_msg_id = if is_gpon_mode(ctx.pon_mode) {
            FPK_PLOAM_US_GPON_DYING_GASP
        } else {
            FPK_PLOAM_US_XGPON_DYING_GASP
        };
        out.tx_repeat = rep;
    }
    OK
}

// ---------------------------------------------------------------------------
// IEEE 802.3ah / 802.3av EPON / 10G-EPON MPCP Discovery / Gate / Register FSM
// ---------------------------------------------------------------------------

pub const FPK_MPCP_UNREGISTERED: u8 = 0;
pub const FPK_MPCP_WAIT_DISCOVERY: u8 = 1;
pub const FPK_MPCP_REGISTERING: u8 = 2;
pub const FPK_MPCP_PENDING_ACK: u8 = 3;
pub const FPK_MPCP_REGISTERED: u8 = 4;
pub const FPK_MPCP_SILENCED: u8 = 5;
pub const FPK_MPCP_EMERGENCY_STOP: u8 = 6;

pub const FPK_LLID_UNASSIGNED: u16 = 0xffff;
pub const FPK_LLID_MAX_UNICAST: u16 = 0x7ffe;

// IEEE 802.3 Clause 64 / 77 MPCP Opcodes
pub const FPK_MPCP_OP_GATE: u16 = 0x0002;
pub const FPK_MPCP_OP_REPORT: u16 = 0x0003;
pub const FPK_MPCP_OP_REGISTER_REQ: u16 = 0x0004;
pub const FPK_MPCP_OP_REGISTER: u16 = 0x0005;
pub const FPK_MPCP_OP_REGISTER_ACK: u16 = 0x0006;

// GATE Flags (IEEE 802.3 Clause 64.3.3.1)
pub const FPK_MPCP_GATE_F_DISCOVERY: u8 = 1 << 3;

// REGISTER Flags (IEEE 802.3 Clause 64.3.3.3)
pub const FPK_MPCP_REG_F_REREGISTER: u8 = 1;
pub const FPK_MPCP_REG_F_DEREGISTER: u8 = 2;
pub const FPK_MPCP_REG_F_ACK: u8 = 3;
pub const FPK_MPCP_REG_F_NACK: u8 = 4;

// MPCP Action Bitmask (`FpkMpcpAction::action_flags`)
pub const FPK_MPCP_ACT_NONE: u32 = 0;
pub const FPK_MPCP_ACT_TX_REG_REQ: u32 = 1 << 0;
pub const FPK_MPCP_ACT_TX_REG_ACK: u32 = 1 << 1;
pub const FPK_MPCP_ACT_TX_REPORT: u32 = 1 << 2;
pub const FPK_MPCP_ACT_ENABLE_DATAPATH: u32 = 1 << 3;
pub const FPK_MPCP_ACT_QUIESCE_USCH: u32 = 1 << 4;
pub const FPK_MPCP_ACT_FLUSH_FLOWS: u32 = 1 << 5;
pub const FPK_MPCP_ACT_DISABLE_TX: u32 = 1 << 6;
pub const FPK_MPCP_ACT_SOFT_RESET_EMAC: u32 = 1 << 7;
pub const FPK_MPCP_ACT_TX_DYING_GASP: u32 = 1 << 8;

pub const FPK_MPCP_DEFAULT_GATE_TIMEOUT_MS: u32 = 1_000;
pub const FPK_MPCP_DEFAULT_REG_TIMEOUT_MS: u32 = 3_000;
pub const FPK_MPCP_DEFAULT_SILENCE_MS: u32 = 60_000;

/// IEEE 802.3ah / 802.3av MPCP state context.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkMpcpCtx {
    pub olt_timestamp: u32,
    pub grant_start: u32,
    pub grant_len: u32,
    pub rx_disgate_cnt: u32,
    pub rx_norgate_cnt: u32,
    pub rx_register_cnt: u32,
    pub tx_reg_req_cnt: u32,
    pub tx_reg_ack_cnt: u32,
    pub tx_report_cnt: u32,
    pub nack_cnt: u32,
    pub dereg_cnt: u32,
    pub eop_err_cnt: u32,
    pub gate_idle_ms: u32,
    pub reg_wait_ms: u32,
    pub silence_rem_ms: u32,
    pub gate_timeout_ms: u32,
    pub reg_timeout_ms: u32,
    pub silence_duration_ms: u32,
    pub assigned_llid: u16,
    pub sync_time_tq: u16,
    pub pon_mode: u8,
    pub state: u8,
    pub emergency_stop: u8,
    pub eop_wedged: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkMpcpTickInput {
    pub dt_ms: u32,
    pub rx_los: u8,
    pub ds_sync: u8,
    pub eop_err: u8,
    pub emergency_stop: u8,
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkMpcpPdu {
    pub timestamp: u32,
    pub grant_start: u32,
    pub grant_len: u32,
    pub opcode: u16,
    pub assigned_port: u16,
    pub sync_time_tq: u16,
    pub flags: u8,
    pub reg_flag: u8,
    pub echoed_grants: u8,
    pub _pad: [u8; 3],
}

#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkMpcpAction {
    pub action_flags: u32,
    pub assigned_llid: u16,
    pub sync_time_tq: u16,
    pub new_state: u8,
    pub state_changed: u8,
    pub tx_enable: u8,
    pub datapath_ready: u8,
    pub dying_gasp_oam: u8,
    pub _pad: [u8; 3],
}

#[inline]
const fn blank_mpcp_action(ctx: &FpkMpcpCtx) -> FpkMpcpAction {
    let tx_en = if ctx.emergency_stop == 0
        && (ctx.state == FPK_MPCP_REGISTERING
            || ctx.state == FPK_MPCP_PENDING_ACK
            || ctx.state == FPK_MPCP_REGISTERED)
    {
        1
    } else {
        0
    };
    let dp_ok = if ctx.emergency_stop == 0 && ctx.state == FPK_MPCP_REGISTERED {
        1
    } else {
        0
    };
    FpkMpcpAction {
        action_flags: FPK_MPCP_ACT_NONE,
        assigned_llid: ctx.assigned_llid,
        sync_time_tq: ctx.sync_time_tq,
        new_state: ctx.state,
        state_changed: 0,
        tx_enable: tx_en,
        datapath_ready: dp_ok,
        dying_gasp_oam: 0,
        _pad: [0; 3],
    }
}

#[inline]
fn mpcp_set_state(ctx: &mut FpkMpcpCtx, next: u8, out: &mut FpkMpcpAction) {
    if ctx.state != next {
        ctx.state = next;
        out.state_changed = 1;
    }
    out.new_state = ctx.state;
}

#[inline]
fn mpcp_drop_link(ctx: &mut FpkMpcpCtx, next: u8, out: &mut FpkMpcpAction) {
    let was_online = ctx.state == FPK_MPCP_REGISTERED || ctx.state == FPK_MPCP_PENDING_ACK;
    ctx.assigned_llid = FPK_LLID_UNASSIGNED;
    ctx.gate_idle_ms = 0;
    ctx.reg_wait_ms = 0;
    mpcp_set_state(ctx, next, out);
    if was_online {
        out.action_flags |= FPK_MPCP_ACT_QUIESCE_USCH | FPK_MPCP_ACT_FLUSH_FLOWS;
    }
    out.assigned_llid = FPK_LLID_UNASSIGNED;
    out.datapath_ready = 0;
    out.tx_enable = 0;
}

/// Initializes an IEEE 802.3ah / 802.3av MPCP context in-place.
pub fn mpcp_init(ctx: &mut FpkMpcpCtx, pon_mode: u8) -> i32 {
    if !is_epon_mode(pon_mode) {
        return EINVAL;
    }
    ctx.olt_timestamp = 0;
    ctx.grant_start = 0;
    ctx.grant_len = 0;
    ctx.rx_disgate_cnt = 0;
    ctx.rx_norgate_cnt = 0;
    ctx.rx_register_cnt = 0;
    ctx.tx_reg_req_cnt = 0;
    ctx.tx_reg_ack_cnt = 0;
    ctx.tx_report_cnt = 0;
    ctx.nack_cnt = 0;
    ctx.dereg_cnt = 0;
    ctx.eop_err_cnt = 0;
    ctx.gate_idle_ms = 0;
    ctx.reg_wait_ms = 0;
    ctx.silence_rem_ms = 0;
    ctx.gate_timeout_ms = FPK_MPCP_DEFAULT_GATE_TIMEOUT_MS;
    ctx.reg_timeout_ms = FPK_MPCP_DEFAULT_REG_TIMEOUT_MS;
    ctx.silence_duration_ms = FPK_MPCP_DEFAULT_SILENCE_MS;
    ctx.assigned_llid = FPK_LLID_UNASSIGNED;
    ctx.sync_time_tq = 0;
    ctx.pon_mode = pon_mode;
    ctx.state = FPK_MPCP_UNREGISTERED;
    ctx.emergency_stop = 0;
    ctx.eop_wedged = 0;
    OK
}

/// Steps MPCP timers (MPCP GATE timeout, registration stall, 60s NACK silence, EOP ERR recovery).
pub fn mpcp_tick(ctx: &mut FpkMpcpCtx, inp: &FpkMpcpTickInput, out: &mut FpkMpcpAction) -> i32 {
    if !is_epon_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_mpcp_action(ctx);

    if inp.emergency_stop != 0 {
        ctx.emergency_stop = 1;
        mpcp_drop_link(ctx, FPK_MPCP_EMERGENCY_STOP, out);
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        return OK;
    } else if ctx.emergency_stop != 0 {
        // Emergency stop cleared externally -> return safely to UNREGISTERED
        ctx.emergency_stop = 0;
        mpcp_set_state(ctx, FPK_MPCP_UNREGISTERED, out);
    }

    if inp.eop_err != 0 {
        ctx.eop_err_cnt = ctx.eop_err_cnt.wrapping_add(1);
        ctx.eop_wedged = 1;
    }

    // Handle 60s NACK silence timer
    if ctx.state == FPK_MPCP_SILENCED {
        ctx.silence_rem_ms = ctx.silence_rem_ms.saturating_sub(inp.dt_ms);
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        out.tx_enable = 0;
        out.datapath_ready = 0;
        if ctx.silence_rem_ms == 0 {
            ctx.eop_wedged = 0;
            let next = if inp.rx_los == 0 && inp.ds_sync != 0 {
                FPK_MPCP_WAIT_DISCOVERY
            } else {
                FPK_MPCP_UNREGISTERED
            };
            mpcp_set_state(ctx, next, out);
            out.action_flags |= FPK_MPCP_ACT_SOFT_RESET_EMAC;
        }
        return OK;
    }

    // Optical loss drops registration immediately
    if inp.rx_los != 0 || inp.ds_sync == 0 {
        mpcp_drop_link(ctx, FPK_MPCP_UNREGISTERED, out);
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        return OK;
    }

    match ctx.state {
        FPK_MPCP_UNREGISTERED => {
            mpcp_set_state(ctx, FPK_MPCP_WAIT_DISCOVERY, out);
        }
        FPK_MPCP_WAIT_DISCOVERY => {
            if ctx.eop_wedged != 0 {
                ctx.eop_wedged = 0;
                out.action_flags |= FPK_MPCP_ACT_SOFT_RESET_EMAC;
            }
        }
        FPK_MPCP_REGISTERING | FPK_MPCP_PENDING_ACK => {
            ctx.reg_wait_ms = ctx.reg_wait_ms.saturating_add(inp.dt_ms);
            if ctx.reg_wait_ms >= ctx.reg_timeout_ms {
                mpcp_drop_link(ctx, FPK_MPCP_WAIT_DISCOVERY, out);
                if ctx.eop_wedged != 0 {
                    ctx.eop_wedged = 0;
                    out.action_flags |= FPK_MPCP_ACT_SOFT_RESET_EMAC;
                }
            }
        }
        FPK_MPCP_REGISTERED => {
            ctx.gate_idle_ms = ctx.gate_idle_ms.saturating_add(inp.dt_ms);
            if ctx.gate_idle_ms >= ctx.gate_timeout_ms {
                // IEEE 802.3 mpcp_timeout -> deregister & quiesce USCH
                ctx.dereg_cnt = ctx.dereg_cnt.wrapping_add(1);
                mpcp_drop_link(ctx, FPK_MPCP_WAIT_DISCOVERY, out);
            }
        }
        _ => {
            mpcp_drop_link(ctx, FPK_MPCP_UNREGISTERED, out);
        }
    }

    out.assigned_llid = ctx.assigned_llid;
    out.sync_time_tq = ctx.sync_time_tq;
    out.new_state = ctx.state;
    out.tx_enable = if ctx.state == FPK_MPCP_REGISTERING
        || ctx.state == FPK_MPCP_PENDING_ACK
        || ctx.state == FPK_MPCP_REGISTERED
    {
        1
    } else {
        0
    };
    out.datapath_ready = if ctx.state == FPK_MPCP_REGISTERED { 1 } else { 0 };
    OK
}

/// Processes a downstream IEEE 802.3ah / 802.3av MPCP GATE or REGISTER PDU.
pub fn mpcp_rx_pdu(ctx: &mut FpkMpcpCtx, pdu: &FpkMpcpPdu, out: &mut FpkMpcpAction) -> i32 {
    if !is_epon_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_mpcp_action(ctx);

    if ctx.emergency_stop != 0 || ctx.state == FPK_MPCP_EMERGENCY_STOP {
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        out.tx_enable = 0;
        out.datapath_ready = 0;
        return OK;
    }
    if ctx.state == FPK_MPCP_SILENCED {
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        out.tx_enable = 0;
        out.datapath_ready = 0;
        return OK;
    }

    ctx.olt_timestamp = pdu.timestamp;

    match pdu.opcode {
        FPK_MPCP_OP_GATE => {
            let is_discovery = (pdu.flags & FPK_MPCP_GATE_F_DISCOVERY) != 0;
            if is_discovery {
                ctx.rx_disgate_cnt = ctx.rx_disgate_cnt.wrapping_add(1);
                if ctx.state == FPK_MPCP_WAIT_DISCOVERY || ctx.state == FPK_MPCP_UNREGISTERED {
                    ctx.grant_start = pdu.grant_start;
                    ctx.grant_len = pdu.grant_len;
                    ctx.reg_wait_ms = 0;
                    ctx.tx_reg_req_cnt = ctx.tx_reg_req_cnt.wrapping_add(1);
                    mpcp_set_state(ctx, FPK_MPCP_REGISTERING, out);
                    out.action_flags |= FPK_MPCP_ACT_TX_REG_REQ;
                }
            } else {
                // Normal GATE
                if ctx.state == FPK_MPCP_REGISTERED {
                    ctx.rx_norgate_cnt = ctx.rx_norgate_cnt.wrapping_add(1);
                    ctx.gate_idle_ms = 0;
                    ctx.grant_start = pdu.grant_start;
                    ctx.grant_len = pdu.grant_len;
                    ctx.tx_report_cnt = ctx.tx_report_cnt.wrapping_add(1);
                    out.action_flags |= FPK_MPCP_ACT_TX_REPORT;
                }
            }
        }

        FPK_MPCP_OP_REGISTER => {
            ctx.rx_register_cnt = ctx.rx_register_cnt.wrapping_add(1);
            match pdu.reg_flag {
                FPK_MPCP_REG_F_REREGISTER => {
                    if pdu.assigned_port > FPK_LLID_MAX_UNICAST {
                        return EINVAL;
                    }
                    if ctx.state == FPK_MPCP_REGISTERING
                        || ctx.state == FPK_MPCP_WAIT_DISCOVERY
                        || ctx.state == FPK_MPCP_REGISTERED
                    {
                        let rereg = ctx.state == FPK_MPCP_REGISTERED;
                        ctx.assigned_llid = pdu.assigned_port;
                        ctx.sync_time_tq = pdu.sync_time_tq;
                        ctx.reg_wait_ms = 0;
                        ctx.gate_idle_ms = 0;
                        ctx.tx_reg_ack_cnt = ctx.tx_reg_ack_cnt.wrapping_add(1);
                        mpcp_set_state(ctx, FPK_MPCP_PENDING_ACK, out);
                        if rereg {
                            out.action_flags |=
                                FPK_MPCP_ACT_QUIESCE_USCH | FPK_MPCP_ACT_FLUSH_FLOWS;
                        }
                        out.action_flags |= FPK_MPCP_ACT_TX_REG_ACK;
                    }
                }
                FPK_MPCP_REG_F_DEREGISTER => {
                    ctx.dereg_cnt = ctx.dereg_cnt.wrapping_add(1);
                    mpcp_drop_link(ctx, FPK_MPCP_WAIT_DISCOVERY, out);
                }
                FPK_MPCP_REG_F_NACK => {
                    // OLT NACK -> 60s silence holdoff (`420` line 6190)
                    ctx.nack_cnt = ctx.nack_cnt.wrapping_add(1);
                    ctx.silence_rem_ms = ctx.silence_duration_ms;
                    mpcp_drop_link(ctx, FPK_MPCP_SILENCED, out);
                    out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
                }
                _ => {}
            }
        }

        _ => {}
    }

    out.assigned_llid = ctx.assigned_llid;
    out.sync_time_tq = ctx.sync_time_tq;
    out.new_state = ctx.state;
    out.tx_enable = if ctx.state == FPK_MPCP_REGISTERING
        || ctx.state == FPK_MPCP_PENDING_ACK
        || ctx.state == FPK_MPCP_REGISTERED
    {
        1
    } else {
        0
    };
    out.datapath_ready = if ctx.state == FPK_MPCP_REGISTERED { 1 } else { 0 };
    OK
}

/// Confirms transmission of `REGISTER_ACK`, transitioning `PENDING_ACK -> REGISTERED`.
pub fn mpcp_confirm_ack(ctx: &mut FpkMpcpCtx, out: &mut FpkMpcpAction) -> i32 {
    if !is_epon_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_mpcp_action(ctx);
    if ctx.emergency_stop != 0 || ctx.state == FPK_MPCP_EMERGENCY_STOP {
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        return EPERM;
    }
    if ctx.state != FPK_MPCP_PENDING_ACK || ctx.assigned_llid > FPK_LLID_MAX_UNICAST {
        return EINVAL;
    }
    ctx.gate_idle_ms = 0;
    ctx.eop_wedged = 0;
    mpcp_set_state(ctx, FPK_MPCP_REGISTERED, out);
    out.action_flags |= FPK_MPCP_ACT_ENABLE_DATAPATH;
    out.tx_enable = 1;
    out.datapath_ready = 1;
    out.assigned_llid = ctx.assigned_llid;
    out.sync_time_tq = ctx.sync_time_tq;
    OK
}

/// Triggers an IEEE 802.3ah OAM Dying_Gasp critical event when registered.
pub fn mpcp_trigger_dying_gasp(ctx: &mut FpkMpcpCtx, out: &mut FpkMpcpAction) -> i32 {
    if !is_epon_mode(ctx.pon_mode) {
        return EINVAL;
    }
    *out = blank_mpcp_action(ctx);
    if ctx.emergency_stop != 0 || ctx.state == FPK_MPCP_EMERGENCY_STOP {
        out.action_flags |= FPK_MPCP_ACT_DISABLE_TX;
        return EPERM;
    }
    if ctx.state == FPK_MPCP_REGISTERED && ctx.assigned_llid <= FPK_LLID_MAX_UNICAST {
        out.action_flags |= FPK_MPCP_ACT_TX_DYING_GASP;
        out.dying_gasp_oam = 1;
    }
    OK
}
