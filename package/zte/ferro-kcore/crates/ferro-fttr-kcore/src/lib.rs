// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `#![no_std]` FTTR UNI56 datapath & ZX279201 companion
//! laser-lease, SFP-mux, and L4-GEM recovery engine.
//!
//! Exports the `ferro_fttr_*` C-ABI surface declared in
//! `include/ferro_fttr_kcore.h`.
//!
//! Invariants:
//! - Strictly `#![no_std]`, zero external crates, zero `alloc`/heap, zero
//!   floating-point (`f32`/`f64`), zero panicking indexing, and `<= 512 B`
//!   arm64 stack frames.
//! - Every `#[no_mangle] pub extern "C" fn` carries the `ferro_fttr_` prefix.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod laser_lease;
pub mod sfp_mux;
pub mod uni56_gem;

use core::mem::{align_of, size_of};
use core::slice;

/// Exported ABI version handshake constant.
pub const FERRO_FTTR_KCORE_ABI_VERSION: u32 = 1;

/// Linux negative `-errno` status codes (`asm-generic/errno*.h`).
pub mod errno {
    pub const OK: i32 = 0;
    pub const EPERM: i32 = -1;
    pub const EIO: i32 = -5;
    pub const E2BIG: i32 = -7;
    pub const EACCES: i32 = -13;
    pub const EBUSY: i32 = -16;
    pub const ENODEV: i32 = -19;
    pub const EINVAL: i32 = -22;
    pub const ENOSPC: i32 = -28;
    pub const EOPNOTSUPP: i32 = -95;
    pub const ENETDOWN: i32 = -100;
    pub const ETIMEDOUT: i32 = -110;
    pub const EUCLEAN: i32 = -117;
}

/// Wrap-safe monotonic 64-bit timestamp arithmetic mirroring Linux `time_before64()`.
pub mod time {
    #[inline]
    pub const fn time_after_u64(a: u64, b: u64) -> bool {
        (b.wrapping_sub(a) as i64) < 0
    }

    #[inline]
    pub const fn time_before_u64(a: u64, b: u64) -> bool {
        time_after_u64(b, a)
    }

    #[inline]
    pub const fn elapsed_u64(now: u64, since: u64) -> u64 {
        let diff = now.wrapping_sub(since) as i64;
        if diff <= 0 {
            0
        } else {
            diff as u64
        }
    }
}

#[cfg(all(target_os = "none", not(test)))]
extern "C" {
    fn ferro_fttr_kcore_panic(line: u32) -> !;
}

#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let line = info.location().map_or(0, |loc| loc.line());
    unsafe { ferro_fttr_kcore_panic(line) }
}

use errno::{EINVAL, OK};
use laser_lease::{
    FerroFttrIoctlPlan, FerroFttrIoctlReq, FerroFttrLaserEvent, FerroFttrLaserLease,
};
use sfp_mux::{
    FerroFttrBoardMuxProfile, FerroFttrGpioRegPlan, FerroFttrHostModePlan, FerroFttrMuxRmwPlan,
    FerroFttrPollPlan, FerroFttrSfpMuxState, FerroFttrSfpStepAction, FerroFttrSfpStepInput,
};
use uni56_gem::{
    FerroFttrL4GemDecision, FerroFttrL4GemFsm, FerroFttrL4GemInput, FerroFttrOnuTable,
    FerroFttrRxIsolateDecision, FerroFttrRxIsolateInput, FerroFttrRxTagInput, FerroFttrRxTagResult,
    FerroFttrTxPolicyDecision, FerroFttrTxPolicyInput, ZX279133_FTTR_ZCAM_WORDS,
};

// Compile-time ABI layout contract mirrored by `_Static_assert` in `include/ferro_fttr_kcore.h`.
const _: () = {
    assert!(size_of::<FerroFttrLaserLease>() == 40);
    assert!(align_of::<FerroFttrLaserLease>() == 8);
    assert!(size_of::<FerroFttrLaserEvent>() == 24);
    assert!(align_of::<FerroFttrLaserEvent>() == 8);
    assert!(size_of::<FerroFttrIoctlReq>() == 20);
    assert!(align_of::<FerroFttrIoctlReq>() == 4);
    assert!(size_of::<FerroFttrIoctlPlan>() == 16);
    assert!(align_of::<FerroFttrIoctlPlan>() == 4);

    assert!(size_of::<FerroFttrBoardMuxProfile>() == 20);
    assert!(align_of::<FerroFttrBoardMuxProfile>() == 4);
    assert!(size_of::<FerroFttrMuxRmwPlan>() == 8);
    assert!(align_of::<FerroFttrMuxRmwPlan>() == 2);
    assert!(size_of::<FerroFttrGpioRegPlan>() == 12);
    assert!(align_of::<FerroFttrGpioRegPlan>() == 4);
    assert!(size_of::<FerroFttrHostModePlan>() == 8);
    assert!(align_of::<FerroFttrHostModePlan>() == 2);
    assert!(size_of::<FerroFttrSfpMuxState>() == 48);
    assert!(align_of::<FerroFttrSfpMuxState>() == 8);
    assert!(size_of::<FerroFttrSfpStepInput>() == 24);
    assert!(align_of::<FerroFttrSfpStepInput>() == 8);
    assert!(size_of::<FerroFttrSfpStepAction>() == 28);
    assert!(align_of::<FerroFttrSfpStepAction>() == 4);
    assert!(size_of::<FerroFttrPollPlan>() == 16);
    assert!(align_of::<FerroFttrPollPlan>() == 4);

    assert!(size_of::<FerroFttrOnuTable>() == 276);
    assert!(align_of::<FerroFttrOnuTable>() == 4);
    assert!(size_of::<FerroFttrRxTagInput>() == 36);
    assert!(align_of::<FerroFttrRxTagInput>() == 4);
    assert!(size_of::<FerroFttrRxTagResult>() == 12);
    assert!(align_of::<FerroFttrRxTagResult>() == 2);
    assert!(size_of::<FerroFttrRxIsolateInput>() == 20);
    assert!(align_of::<FerroFttrRxIsolateInput>() == 2);
    assert!(size_of::<FerroFttrRxIsolateDecision>() == 4);
    assert!(align_of::<FerroFttrRxIsolateDecision>() == 1);
    assert!(size_of::<FerroFttrTxPolicyInput>() == 24);
    assert!(align_of::<FerroFttrTxPolicyInput>() == 2);
    assert!(size_of::<FerroFttrTxPolicyDecision>() == 12);
    assert!(align_of::<FerroFttrTxPolicyDecision>() == 4);
    assert!(size_of::<FerroFttrL4GemFsm>() == 88);
    assert!(align_of::<FerroFttrL4GemFsm>() == 8);
    assert!(size_of::<FerroFttrL4GemInput>() == 24);
    assert!(align_of::<FerroFttrL4GemInput>() == 8);
    assert!(size_of::<FerroFttrL4GemDecision>() == 16);
    assert!(align_of::<FerroFttrL4GemDecision>() == 4);
};

// ============================================================================
// 1. Handshake
// ============================================================================

/// Exported ABI version handshake for `zx279201.ko` & `npu.ko`.
#[no_mangle]
pub extern "C" fn ferro_fttr_kcore_abi_version() -> u32 {
    FERRO_FTTR_KCORE_ABI_VERSION
}

// ============================================================================
// 2. Laser-Lease Watchdog & ZX279201 SPI Ioctl Allowlist (`laser_lease.rs`)
// ============================================================================

/// Initializes a caller-allocated [`FerroFttrLaserLease`] in-place.
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_init(st: *mut FerroFttrLaserLease) -> i32 {
    if st.is_null() {
        return EINVAL;
    }
    unsafe { (*st).init_in_place() };
    OK
}

/// Clamps `req_ms` (`0` = disarm, non-zero clamped to `500..=30_000 ms`).
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_clamp_ms(req_ms: u32) -> u32 {
    laser_lease::clamp_lease_ms(req_ms)
}

/// Arms, renews, or disarms (`req_ms == 0`) the laser lease in monotonic ms.
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_arm_ms(
    st: *mut FerroFttrLaserLease,
    owner_id: u64,
    req_ms: u32,
    now_ms: u64,
    out: *mut FerroFttrLaserEvent,
) -> i32 {
    if st.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*st).arm(owner_id, req_ms, now_ms, false, &mut *out) }
}

/// Arms, renews, or disarms (`req_ms == 0`) the laser lease in monotonic µs.
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_arm_us(
    st: *mut FerroFttrLaserLease,
    owner_id: u64,
    req_ms: u32,
    now_us: u64,
    out: *mut FerroFttrLaserEvent,
) -> i32 {
    if st.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*st).arm(owner_id, req_ms, now_us, true, &mut *out) }
}

/// Evaluates wrap-safe monotonic ms lease expiration.
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_poll_ms(
    st: *mut FerroFttrLaserLease,
    now_ms: u64,
    hw_laser_lit: u8,
    out: *mut FerroFttrLaserEvent,
) -> i32 {
    if st.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*st).poll(now_ms, false, hw_laser_lit != 0, &mut *out) }
}

/// Evaluates wrap-safe monotonic µs lease expiration.
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_poll_us(
    st: *mut FerroFttrLaserLease,
    now_us: u64,
    hw_laser_lit: u8,
    out: *mut FerroFttrLaserEvent,
) -> i32 {
    if st.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*st).poll(now_us, true, hw_laser_lit != 0, &mut *out) }
}

/// Handles owner fd close/release, forcing 1490nm laser off if owned.
#[no_mangle]
pub extern "C" fn ferro_fttr_lease_release(
    st: *mut FerroFttrLaserLease,
    owner_id: u64,
    hw_laser_lit: u8,
    out: *mut FerroFttrLaserEvent,
) -> i32 {
    if st.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*st).on_owner_release(owner_id, hw_laser_lit != 0, &mut *out) }
}

/// Checks whether ZX279201 SPI register `reg` is permitted (`0`, `-EPERM`, or `-ENETDOWN`).
#[no_mangle]
pub extern "C" fn ferro_fttr_ioctl_allowed(reg: u32, write: u8, pon_serdes_on: u8) -> i32 {
    laser_lease::check_reg_access(reg, write != 0, pon_serdes_on != 0)
}

/// Validates a full userspace ZX279201 SPI ioctl request and produces a
/// sanitized register transaction plan (`743`).
#[no_mangle]
pub extern "C" fn ferro_fttr_ioctl_validate(
    req: *const FerroFttrIoctlReq,
    out: *mut FerroFttrIoctlPlan,
) -> i32 {
    if req.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { laser_lease::validate_ioctl(&*req, &mut *out) }
}

// ============================================================================
// 3. Board-Aware SFP Combo Mux, GPIO Dir & PVT/SFP Throttle (`sfp_mux.rs`)
// ============================================================================

/// Resolves effective board ID with live bootargs VID precedence over DT (`756`).
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_resolve_board(dt_board: u8, vid_mask: u32) -> u8 {
    sfp_mux::resolve_board(dt_board, vid_mask)
}

/// Populates the board-specific PCA9535 SFP mux & ZX279201 GPIO profile (`756`/`783`).
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_board_profile(
    board: u8,
    out: *mut FerroFttrBoardMuxProfile,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    match sfp_mux::board_profile(board) {
        Ok(p) => {
            unsafe { *out = p };
            OK
        }
        Err(rc) => rc,
    }
}

/// Computes the exact PCA9535 Port 1 RMW latch update (`755`/`756`),
/// protecting `P1_0` (MT7993 Wi-Fi power) and comparing against the original latch.
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_mux_rmw(
    profile: *const FerroFttrBoardMuxProfile,
    orig_latch: u8,
    enable_sfp: u8,
    out: *mut FerroFttrMuxRmwPlan,
) -> i32 {
    if profile.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { sfp_mux::compute_mux_rmw(&*profile, orig_latch, enable_sfp != 0, &mut *out) }
}

/// Computes stock FTTR GPIO init (`0xffa7_0018`, preserving GPIO6) for `board` (`743`/`783`).
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_gpio_init_plan(
    board: u8,
    out: *mut FerroFttrGpioRegPlan,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe { sfp_mux::gpio_fttr_init_plan(board, &mut *out) }
}

/// Encodes a ZX279201 GPIO direction/output register update (`783`: dir bit `1=in`, `0=out`).
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_gpio_dir_plan(
    pin: u8,
    is_output: u8,
    value: u8,
    out: *mut FerroFttrGpioRegPlan,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe { sfp_mux::gpio_dir_plan(pin, is_output != 0, value != 0, &mut *out) }
}

/// Samples a ZX279201 GPIO pin level and direction (`743`/`783`).
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_gpio_sample(
    dir_out_reg: u32,
    in_reg: u32,
    pin: u8,
    out_level: *mut u8,
    out_is_input: *mut u8,
) -> i32 {
    if out_level.is_null() || out_is_input.is_null() {
        return EINVAL;
    }
    match sfp_mux::gpio_sample(dir_out_reg, in_reg, pin) {
        Ok((lvl, is_in)) => {
            unsafe {
                *out_level = lvl;
                *out_is_input = is_in;
            }
            OK
        }
        Err(rc) => rc,
    }
}

/// Resolves an SFP combo host mode (`750`/`752`) to target PHY interface & speed.
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_host_mode_resolve(
    mode: u8,
    sfp_present: u8,
    out: *mut FerroFttrHostModePlan,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe { sfp_mux::resolve_host_mode(mode, sfp_present != 0, &mut *out) }
}

/// Initializes a caller-allocated [`FerroFttrSfpMuxState`] in-place.
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_seq_init(
    st: *mut FerroFttrSfpMuxState,
    board: u8,
    mode: u8,
) -> i32 {
    if st.is_null() {
        return EINVAL;
    }
    unsafe { (*st).init_in_place(board, mode) }
}

/// Advances one step of presence debounce + safe mux-switch sequencing FSM
/// (`TX-disable -> wait -> switch -> verify`) and adaptive poll scheduling.
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_seq_step(
    st: *mut FerroFttrSfpMuxState,
    inp: *const FerroFttrSfpStepInput,
    out: *mut FerroFttrSfpStepAction,
) -> i32 {
    if st.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*st).step(&*inp, &mut *out) }
}

/// Computes `780` adaptive SFP (`250 ms` / `1500 ms`) & PVT (`50 us` / `500 ms`) poll plan.
#[no_mangle]
pub extern "C" fn ferro_fttr_sfp_pvt_poll_plan(
    debouncing: u8,
    mux_busy: u8,
    elapsed_pvt_us: u32,
    out: *mut FerroFttrPollPlan,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe {
        *out = sfp_mux::compute_poll_plan(debouncing != 0, mux_busy != 0, elapsed_pvt_us);
    }
    OK
}

// ============================================================================
// 4. FTTR UNI56 Datapath, 32-ONU Mask, 0x0702 Framing & Isolation (`uni56_gem.rs`)
// ============================================================================

/// Initializes a caller-allocated [`FerroFttrOnuTable`] in-place.
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_onu_table_init(tbl: *mut FerroFttrOnuTable) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    unsafe { (*tbl).init_in_place() };
    OK
}

/// Sets the control-plane registered 32-ONU bitmask (`fttr_onu_mask`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_onu_set_reg_mask(
    tbl: *mut FerroFttrOnuTable,
    reg_mask: u32,
) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    unsafe { (*tbl).reg_mask = reg_mask };
    OK
}

/// Records a learned subscriber GEM (`0x0100..=0x0ffc`) into `fdb_mask` & `onu_gem[]`.
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_onu_learn_gem(
    tbl: *mut FerroFttrOnuTable,
    gemport: u16,
) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    unsafe { (*tbl).learn_gem(gemport) }
}

/// Targeted per-ONU FDB flush (`0..31` single ONU, `0xff` all ONUs; `#136`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_onu_flush(tbl: *mut FerroFttrOnuTable, onu_id: u8) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    unsafe { (*tbl).flush_onu(onu_id) }
}

/// Atomically replaces the active `fttr_gem_list` admission filter (`744`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_gem_list_set(
    tbl: *mut FerroFttrOnuTable,
    gems: *const u16,
    count: u16,
) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    if count == 0 {
        return unsafe { (*tbl).set_allowed_gem_list(&[]) };
    }
    if gems.is_null() {
        return EINVAL;
    }
    let slice_gems = unsafe { slice::from_raw_parts(gems, count as usize) };
    unsafe { (*tbl).set_allowed_gem_list(slice_gems) }
}

/// Returns `1` if `gemport` is admitted by `fttr_gem_list` (`744`), `0` otherwise.
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_gem_allowed(
    tbl: *const FerroFttrOnuTable,
    gemport: u16,
) -> u8 {
    if tbl.is_null() {
        return 0;
    }
    if unsafe { (*tbl).gem_allowed(gemport) } {
        1
    } else {
        0
    }
}

/// Parses and validates companion `0x0702` / UNI56 RX framing (`739`/`751`/`757`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_parse_rx_tag(
    inp: *const FerroFttrRxTagInput,
    out: *mut FerroFttrRxTagResult,
) -> i32 {
    if inp.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { uni56_gem::parse_rx_tag(&*inp, &mut *out) }
}

/// Evaluates RX bidirectional client isolation & `fttr_gem_list` admission
/// (`test_fttr_isolate.py`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_eval_rx_isolate(
    tbl: *const FerroFttrOnuTable,
    inp: *const FerroFttrRxIsolateInput,
    out: *mut FerroFttrRxIsolateDecision,
) -> i32 {
    if tbl.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { uni56_gem::eval_rx_isolate(&*tbl, &*inp, &mut *out) };
    OK
}

/// Evaluates TX client isolation, hairpin forwarding & split-horizon BC/MC
/// replication (`739`/`test_fttr_isolate.py`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_eval_tx_policy(
    tbl: *const FerroFttrOnuTable,
    inp: *const FerroFttrTxPolicyInput,
    out: *mut FerroFttrTxPolicyDecision,
) -> i32 {
    if tbl.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { uni56_gem::eval_tx_policy(&*tbl, &*inp, &mut *out) };
    OK
}

/// Encodes a 4-word Width-1 SDT `0x0c` ZCAM row (`739`/`757`/`test_fttr_isolate.py`).
#[no_mangle]
pub extern "C" fn ferro_fttr_uni56_zcam_encode(
    mac6: *const u8,
    vid: u16,
    gemport: u16,
    primary_hw_port: u8,
    table_id: u8,
    out_words4: *mut u32,
) -> i32 {
    if mac6.is_null() || out_words4.is_null() {
        return EINVAL;
    }
    let mac = unsafe { &*(mac6 as *const [u8; 6]) };
    let words = unsafe { &mut *(out_words4 as *mut [u32; ZX279133_FTTR_ZCAM_WORDS]) };
    uni56_gem::encode_zcam_row(mac, vid, gemport, primary_hw_port, table_id, words)
}

// ============================================================================
// 5. `751` L4 GEM RX Fault Detection & Bounded Recovery FSM (`uni56_gem.rs`)
// ============================================================================

/// Initializes a caller-allocated [`FerroFttrL4GemFsm`] in-place.
#[no_mangle]
pub extern "C" fn ferro_fttr_l4_gem_init(
    fsm: *mut FerroFttrL4GemFsm,
    fault_burst_threshold: u32,
    cooldown_ms: u32,
    max_escalations: u32,
) -> i32 {
    if fsm.is_null() {
        return EINVAL;
    }
    unsafe { (*fsm).init_in_place(fault_burst_threshold, cooldown_ms, max_escalations) };
    OK
}

/// Runs one `751` L4 GEM RX fault-recovery & bounded escalation FSM step.
#[no_mangle]
pub extern "C" fn ferro_fttr_l4_gem_step(
    fsm: *mut FerroFttrL4GemFsm,
    tbl: *const FerroFttrOnuTable,
    inp: *const FerroFttrL4GemInput,
    out: *mut FerroFttrL4GemDecision,
) -> i32 {
    if fsm.is_null() || tbl.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    unsafe { (*fsm).step(&*tbl, &*inp, &mut *out) };
    OK
}

/// Resets transient `751` L4 GEM recovery FSM escalation & cooldown counters.
#[no_mangle]
pub extern "C" fn ferro_fttr_l4_gem_reset(fsm: *mut FerroFttrL4GemFsm) -> i32 {
    if fsm.is_null() {
        return EINVAL;
    }
    unsafe { (*fsm).reset() };
    OK
}

// ============================================================================
// Comprehensive Unit & Fault-Injection Tests (`rustc --test`)
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::errno::{E2BIG, EBUSY, EINVAL, EIO, ENETDOWN, EPERM, ETIMEDOUT, OK};
    use crate::laser_lease::*;
    use crate::sfp_mux::*;
    use crate::uni56_gem::*;

    fn mk_ioctl_addr(reg: u32, write: bool) -> [u8; 4] {
        let mut raw = reg << 7;
        if write {
            raw |= 1 << 6;
        }
        raw.to_be_bytes()
    }

    #[test]
    fn test_abi_handshake_and_null_guards() {
        assert_eq!(ferro_fttr_kcore_abi_version(), 1);
        assert_eq!(ferro_fttr_lease_init(core::ptr::null_mut()), EINVAL);
        assert_eq!(ferro_fttr_sfp_board_profile(1, core::ptr::null_mut()), EINVAL);
        assert_eq!(ferro_fttr_uni56_onu_table_init(core::ptr::null_mut()), EINVAL);
        assert_eq!(ferro_fttr_l4_gem_init(core::ptr::null_mut(), 0, 0, 0), EINVAL);
    }

    #[test]
    fn test_laser_lease_clamp_disarm_and_wrap_safe_expiry() {
        assert_eq!(ferro_fttr_lease_clamp_ms(0), 0);
        assert_eq!(ferro_fttr_lease_clamp_ms(1), 500);
        assert_eq!(ferro_fttr_lease_clamp_ms(499), 500);
        assert_eq!(ferro_fttr_lease_clamp_ms(500), 500);
        assert_eq!(ferro_fttr_lease_clamp_ms(5_000), 5_000);
        assert_eq!(ferro_fttr_lease_clamp_ms(30_000), 30_000);
        assert_eq!(ferro_fttr_lease_clamp_ms(99_999), 30_000);

        let mut st = core::mem::MaybeUninit::<FerroFttrLaserLease>::uninit();
        assert_eq!(ferro_fttr_lease_init(st.as_mut_ptr()), OK);
        let mut st = unsafe { st.assume_init() };
        let mut ev = FerroFttrLaserEvent {
            deadline_ticks: 0,
            effective_lease_ms: 0,
            forced_off_count: 0,
            action: 0,
            forced_off_latched: 0,
            armed: 0,
            _pad: [0; 5],
        };

        // Arm near u64::MAX in µs to prove wrap-safe monotonic expiration.
        let t0: u64 = u64::MAX - 200_000; // 200 ms before wrap
        assert_eq!(ferro_fttr_lease_arm_us(&mut st, 0x1001, 100, t0, &mut ev), OK);
        assert_eq!(ev.effective_lease_ms, 500); // clamped from 100 -> 500 ms
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_ARM_TIMER);
        assert_eq!(ev.armed, 1);

        // Competing owner gets -EBUSY.
        assert_eq!(ferro_fttr_lease_arm_us(&mut st, 0x2002, 1000, t0, &mut ev), EBUSY);

        // Mixing ms poll on us-armed lease fails closed with -EINVAL.
        assert_eq!(ferro_fttr_lease_poll_ms(&mut st, 1000, 1, &mut ev), EINVAL);

        // Still before deadline after wrapping past 0 (t0 + 499_999 us).
        let before_wrap_end = t0.wrapping_add(499_999);
        assert_eq!(ferro_fttr_lease_poll_us(&mut st, before_wrap_end, 1, &mut ev), OK);
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_NOOP);
        assert_eq!(st.forced_off_count, 0);

        // Exact deadline reached after wrap -> ForceLaserOff + forced_off_count++.
        let at_deadline = t0.wrapping_add(500_000);
        assert_eq!(ferro_fttr_lease_poll_us(&mut st, at_deadline, 1, &mut ev), OK);
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF);
        assert_eq!(ev.forced_off_count, 1);
        assert_eq!(ev.forced_off_latched, 1);
        assert_eq!(st.armed, 0);
        assert_eq!(st.expiries, 1);

        // Next arm attempt tells owner -ETIMEDOUT until explicitly disarmed/cleared.
        assert_eq!(
            ferro_fttr_lease_arm_us(&mut st, 0x1001, 2000, at_deadline, &mut ev),
            ETIMEDOUT
        );

        // Disarm with req_ms == 0 commands immediate ForceLaserOff and clears latch.
        assert_eq!(
            ferro_fttr_lease_arm_us(&mut st, 0x1001, 0, at_deadline, &mut ev),
            OK
        );
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF);
        assert_eq!(ev.effective_lease_ms, 0);
        assert_eq!(st.forced_off_latched, 0);

        // Re-arm in ms domain near u64::MAX and test wrap-safe ms expiry + owner fd release.
        let m0 = u64::MAX - 1_000;
        assert_eq!(ferro_fttr_lease_arm_ms(&mut st, 0x1001, 60_000, m0, &mut ev), OK);
        assert_eq!(ev.effective_lease_ms, 30_000); // clamped from 60_000 -> 30_000 ms
        assert_eq!(
            ferro_fttr_lease_poll_ms(&mut st, m0.wrapping_add(29_999), 1, &mut ev),
            OK
        );
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_NOOP);
        assert_eq!(ferro_fttr_lease_release(&mut st, 0x1001, 1, &mut ev), OK);
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF);
        assert_eq!(st.forced_off_count, 2);
        assert_eq!(st.forced_off_latched, 1);

        // Fault injection: shutdown_failed forces fail-closed -EIO + ForceLaserOff.
        assert_eq!(ferro_fttr_lease_arm_ms(&mut st, 0x1001, 0, 0, &mut ev), OK);
        st.shutdown_failed = 1;
        assert_eq!(ferro_fttr_lease_arm_ms(&mut st, 0x1001, 1_000, 100, &mut ev), EIO);
        assert_eq!(ev.action, FERRO_FTTR_LASER_ACT_FORCE_LASER_OFF);
    }

    #[test]
    fn test_zx279201_spi_ioctl_allowlist_and_sanitization() {
        // Patch 743: TOP 0x000000..=0x00000a and legacy 0x004400 are strictly RO!
        assert_eq!(ferro_fttr_ioctl_allowed(0x000000, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x000003, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x000003, 1, 1), EPERM); // 0x03 aliases 0x00 -> hangs chip!
        assert_eq!(ferro_fttr_ioctl_allowed(0x004400, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x004400, 1, 1), EPERM); // 0x4400 aliases TOP CRM on 0x201d!
        assert_eq!(ferro_fttr_ioctl_allowed(0x00004c, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x00004c, 1, 1), EPERM);
        assert_eq!(ferro_fttr_ioctl_allowed(0x060054, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x060054, 1, 1), EPERM); // SerDes RO
        assert_eq!(ferro_fttr_ioctl_allowed(0x070000, 1, 1), EPERM); // Arbitrary UNI MMIO blocked
        assert_eq!(ferro_fttr_ioctl_allowed(0x09081c, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x09081c, 1, 1), EPERM);
        assert_eq!(ferro_fttr_ioctl_allowed(0x0a09a0, 0, 0), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x0b0035, 1, 0), OK); // XMAC0 err RW without PON SerDes
        assert_eq!(ferro_fttr_ioctl_allowed(0x0b0036, 1, 1), EPERM); // XMAC1 err RO

        // GPON/URSM/4-TPID require PON SerDes ON.
        assert_eq!(ferro_fttr_ioctl_allowed(0x030400, 1, 0), ENETDOWN);
        assert_eq!(ferro_fttr_ioctl_allowed(0x030400, 1, 1), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x040000, 1, 0), ENETDOWN);
        assert_eq!(ferro_fttr_ioctl_allowed(0x441fff, 1, 1), OK);
        assert_eq!(ferro_fttr_ioctl_allowed(0x050100, 0, 0), ENETDOWN);

        // Full validator: missing CAP_SYS_RAWIO -> -EPERM.
        let mut plan = FerroFttrIoctlPlan {
            reg: 0,
            write_mask: 0,
            sanitized_val: 0,
            op_kind: 0,
            needs_pon_serdes: 0,
            laser_claim: 0,
            laser_release: 0,
        };
        let mut req = FerroFttrIoctlReq {
            cmd: ZX201_IOC_WRITE,
            bus: 0,
            mode: 0,
            reserved: [0, 0],
            address: mk_ioctl_addr(ZX201_REG_GPIO_DIR_OUT, true),
            data: 0xffff_ffffu32.to_be_bytes(),
            has_cap_sys_rawio: 0,
            pon_serdes_on: 1,
            laser_allowed: 0,
            shutdown_failed: 0,
        };
        assert_eq!(ferro_fttr_ioctl_validate(&req, &mut plan), EPERM);

        // Bad write flag bit in address[3] -> -EINVAL.
        req.has_cap_sys_rawio = 1;
        req.address = mk_ioctl_addr(ZX201_REG_GPIO_DIR_OUT, false);
        assert_eq!(ferro_fttr_ioctl_validate(&req, &mut plan), EINVAL);

        // GPIO_DIR_OUT write is strictly masked to GPIO6 (BIT(22) dir=0 | BIT(6) data).
        req.address = mk_ioctl_addr(ZX201_REG_GPIO_DIR_OUT, true);
        assert_eq!(ferro_fttr_ioctl_validate(&req, &mut plan), OK);
        assert_eq!(plan.op_kind, FERRO_FTTR_IOCTL_OP_WRITE_MASKED);
        assert_eq!(plan.write_mask, ZX201_GPIO6_WRITE_MASK);
        assert_eq!(plan.sanitized_val, ZX201_GPIO6_DATA_BIT);

        // GPON DTX_TX_CFG write trying to clear pondis_soft while laser_allowed=0 is forced dark!
        req.address = mk_ioctl_addr(ZX201_REG_GPON_DTX_TX_CFG, true);
        req.data = 0x0000_0036u32.to_be_bytes(); // bit 0 = 0 (laser ON attempt)
        req.laser_allowed = 0;
        assert_eq!(ferro_fttr_ioctl_validate(&req, &mut plan), OK);
        assert_eq!(plan.sanitized_val, 0x0000_0037); // pondis_soft BIT(0) forced ON!
        assert_eq!(plan.laser_claim, 0);
        assert_eq!(plan.laser_release, 1);

        // When laser_allowed=1 and shutdown_failed=0, clearing pondis_soft claims laser.
        req.laser_allowed = 1;
        assert_eq!(ferro_fttr_ioctl_validate(&req, &mut plan), OK);
        assert_eq!(plan.sanitized_val, 0x0000_0036);
        assert_eq!(plan.laser_claim, 1);
        assert_eq!(plan.laser_release, 0);
    }

    #[test]
    fn test_sfp_mux_17n3_vs_17n6_polarity_dir_and_wifi_power_protection() {
        // Live VID precedence (`756`): VID 10/13/14 override duplicate VID 11.
        assert_eq!(
            ferro_fttr_sfp_resolve_board(
                FERRO_FTTR_BOARD_G100P_17N6,
                FERRO_FTTR_VID_BIT_10 | FERRO_FTTR_VID_BIT_11
            ),
            FERRO_FTTR_BOARD_G100P_17N3_256M
        );
        assert_eq!(
            ferro_fttr_sfp_resolve_board(FERRO_FTTR_BOARD_G100S_17N3, FERRO_FTTR_VID_BIT_11),
            FERRO_FTTR_BOARD_G100P_17N6
        );

        let mut p17n3 = FerroFttrBoardMuxProfile {
            mux_addr: 0,
            mux_reg: 0,
            sel_bit: 0,
            sel_active_low: 0,
            has_serdes_en: 0,
            serdes_en_bit: 0,
            serdes_en_active_low: 0,
            protected_mask: 0,
            fttr_gpio_init_supported: 0,
            board: 0,
            _pad: 0,
            gpio_stock_init: 0,
            gpio_stock_mask: 0,
        };
        let mut p17n6 = p17n3;
        assert_eq!(ferro_fttr_sfp_board_profile(FERRO_FTTR_BOARD_G100P_17N3_256M, &mut p17n3), OK);
        assert_eq!(ferro_fttr_sfp_board_profile(FERRO_FTTR_BOARD_G100P_17N6, &mut p17n6), OK);

        // 17N3 uses P1_2 SEL + active-low P1_1 SERDES_EN: 0xff -> 0xfd (SFP) and 0xf9 (RJ45) (`756`)!
        assert_eq!(p17n3.sel_bit, 2);
        assert_eq!(p17n3.has_serdes_en, 1);
        assert_eq!(p17n3.serdes_en_bit, 1);
        let mut rmw = FerroFttrMuxRmwPlan {
            mux_addr: 0,
            mux_reg: 0,
            orig_latch: 0,
            new_latch: 0,
            verify_mask: 0,
            protected_mask: 0,
            need_write: 0,
        };
        assert_eq!(ferro_fttr_sfp_mux_rmw(&p17n3, 0xff, 1, &mut rmw), OK);
        assert_eq!(rmw.new_latch, 0xfd); // P1_2=1, P1_1=0, P1_0=1 preserved!
        assert_eq!(rmw.need_write, 1); // compared against unmodified 0xff!
        assert_eq!(ferro_fttr_sfp_mux_rmw(&p17n3, 0xfe, 0, &mut rmw), OK);
        assert_eq!(rmw.new_latch, 0xf8); // P1_2=0, P1_1=0, P1_0=0 preserved!

        // G100P-17N6 uses P1_1 SEL (high = SFP, low = RJ45) and MUST NOT force-clear P1_1!
        assert_eq!(p17n6.sel_bit, 1);
        assert_eq!(p17n6.has_serdes_en, 0);
        assert_eq!(ferro_fttr_sfp_mux_rmw(&p17n6, 0xfd, 1, &mut rmw), OK);
        assert_eq!(rmw.new_latch, 0xff); // P1_1 set HIGH for SFP, P1_0=1 preserved!
        assert_eq!(ferro_fttr_sfp_mux_rmw(&p17n6, 0xfe, 0, &mut rmw), OK);
        assert_eq!(rmw.new_latch, 0xfc); // P1_1 set LOW for RJ45, P1_0=0 preserved!

        // Reject attempts to touch Port 0 (reg 0x02) or P1_0 Wi-Fi power!
        let mut bad = p17n3;
        bad.mux_reg = 0x02;
        assert_eq!(ferro_fttr_sfp_mux_rmw(&bad, 0xff, 1, &mut rmw), EINVAL);
        bad.mux_reg = 0x03;
        bad.sel_bit = 0;
        assert_eq!(ferro_fttr_sfp_mux_rmw(&bad, 0xff, 1, &mut rmw), EINVAL);

        // Patch 783: FTTR GPIO stock init applies to ALL THREE: G100S-17N3, G100P-17N3-256M, G100P-17N6!
        let mut gplan = FerroFttrGpioRegPlan { reg: 0, mask: 0, value: 0 };
        for board in [
            FERRO_FTTR_BOARD_G100S_17N3,
            FERRO_FTTR_BOARD_G100P_17N3_256M,
            FERRO_FTTR_BOARD_G100P_17N6,
        ] {
            assert_eq!(ferro_fttr_sfp_gpio_init_plan(board, &mut gplan), OK);
            assert_eq!(gplan.reg, ZX201_REG_GPIO_DIR_OUT);
            assert_eq!(gplan.mask, !ZX201_GPIO6_DATA_BIT);
            assert_eq!(gplan.value, ZX201_GPIO_G100_STOCK_INIT);
        }

        // Patch 783 GPIO direction fix: dir bit [16+pin]: 0=output, 1=input.
        assert_eq!(ferro_fttr_sfp_gpio_dir_plan(3, 1, 1, &mut gplan), OK);
        assert_eq!(gplan.mask, (1 << 19) | (1 << 3));
        assert_eq!(gplan.value, 1 << 3); // dir bit 19 cleared -> output HIGH!
        assert_eq!(ferro_fttr_sfp_gpio_dir_plan(2, 0, 0, &mut gplan), OK);
        assert_eq!(gplan.mask, 1 << 18);
        assert_eq!(gplan.value, 1 << 18); // dir bit 18 set -> input!
        assert_eq!(ferro_fttr_sfp_gpio_dir_plan(8, 1, 1, &mut gplan), EINVAL);

        let (mut lvl, mut is_in) = (0u8, 0u8);
        assert_eq!(
            ferro_fttr_sfp_gpio_sample(ZX201_GPIO_G100_STOCK_INIT, 0x00, 2, &mut lvl, &mut is_in),
            OK
        );
        assert_eq!((lvl, is_in), (0, 1)); // pin 2 input, low (SFP inserted)
        assert_eq!(
            ferro_fttr_sfp_gpio_sample(ZX201_GPIO_G100_STOCK_INIT, 0x00, 3, &mut lvl, &mut is_in),
            OK
        );
        assert_eq!((lvl, is_in), (1, 0)); // pin 3 output HIGH
    }

    #[test]
    fn test_sfp_safe_mux_sequencing_and_780_poll_throttle() {
        let mut st = core::mem::MaybeUninit::<FerroFttrSfpMuxState>::uninit();
        assert_eq!(
            ferro_fttr_sfp_seq_init(
                st.as_mut_ptr(),
                FERRO_FTTR_BOARD_G100S_17N3,
                FERRO_FTTR_SFP_MODE_AUTO
            ),
            OK
        );
        let mut st = unsafe { st.assume_init() };
        let mut act = FerroFttrSfpStepAction {
            next_poll_ms: 0,
            wait_us: 0,
            mux_addr: 0,
            target_speed_mbps: 0,
            cmd: 0,
            seq_phase: 0,
            mux_reg: 0,
            mux_new_latch: 0,
            mux_verify_mask: 0,
            target_iface: 0,
            target_an: 0,
            present_changed: 0,
            need_xmac_rearm: 0,
            invalidate_rj45_cache: 0,
            notify_netdev: 0,
            notify_sfp_active: 0,
            notify_link_up: 0,
            debouncing: 0,
            _pad: [0; 2],
        };

        // Steady state without module -> 1500 ms backoff (`780`).
        let mut inp = FerroFttrSfpStepInput {
            now_us: 1_000_000,
            gpio_in_reg: 1 << ZX201_GPIO_PON_ABS_SFP, // absent (high)
            innerport_status: 0,
            mux_latch_read: 0xf9,
            mux_io_ok: 1,
            tx_disable_ack: 0,
            reconfig_ok: 0,
            has_gpio_in: 1,
            has_innerport: 1,
            _pad: [0; 2],
        };
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.debouncing, 0);
        assert_eq!(act.next_poll_ms, 1_500);

        // Module inserted (PON_ABS_SFP low): debounce tick 0 & 1 keep fast 250 ms (`780`).
        inp.gpio_in_reg = 0;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.debouncing, 1);
        assert_eq!(act.next_poll_ms, 250);
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.debouncing, 1);
        assert_eq!(act.next_poll_ms, 250);

        // Debounce commits on 2nd consecutive match -> starts safe sequence: TX_DISABLE!
        inp.now_us = 2_000_000;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.present_changed, 1);
        assert_eq!(act.seq_phase, FERRO_FTTR_MUX_PHASE_TX_DISABLE);
        assert_eq!(act.cmd, FERRO_FTTR_MUX_CMD_ASSERT_TX_DISABLE);
        assert_eq!(st.sfp_active, 0);

        // TX-disable acknowledged -> WAIT_SETTLE (2000 us).
        inp.tx_disable_ack = 1;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.seq_phase, FERRO_FTTR_MUX_PHASE_WAIT_SETTLE);
        assert_eq!(act.cmd, FERRO_FTTR_MUX_CMD_WAIT_US);
        assert_eq!(act.wait_us, 2_000);

        // After 1000 us -> still waiting 1000 us.
        inp.now_us = 2_001_000;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.cmd, FERRO_FTTR_MUX_CMD_WAIT_US);
        assert_eq!(act.wait_us, 1_000);

        // After 2000 us -> SWITCH_MUX with exact RMW latch (0xf9 -> 0xfd).
        inp.now_us = 2_002_000;
        inp.mux_latch_read = 0xf9;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.seq_phase, FERRO_FTTR_MUX_PHASE_SWITCH_MUX);
        assert_eq!(act.cmd, FERRO_FTTR_MUX_CMD_WRITE_MUX_RMW);
        assert_eq!(act.mux_new_latch, 0xfd);

        // Inject transient I2C write failure -> MUST NOT flip sfp_active!
        inp.mux_io_ok = 0;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(st.sfp_active, 0);
        assert_eq!(act.seq_phase, FERRO_FTTR_MUX_PHASE_SWITCH_MUX);

        // Write succeeds -> VERIFY_MUX.
        inp.mux_io_ok = 1;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.seq_phase, FERRO_FTTR_MUX_PHASE_VERIFY_MUX);
        assert_eq!(act.cmd, FERRO_FTTR_MUX_CMD_READ_VERIFY_MUX);

        // Readback matches 0xfd -> COMMIT & invalidate RJ45 cache!
        inp.mux_latch_read = 0xfd;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK);
        assert_eq!(act.cmd, FERRO_FTTR_MUX_CMD_COMMIT_RECONFIG);
        assert_eq!(act.invalidate_rj45_cache, 1);
        assert_eq!(st.sfp_active, 1);
        assert_eq!(st.seq_phase, FERRO_FTTR_MUX_PHASE_IDLE);

        // Patch 780 PVT throttle verification.
        let mut pplan = FerroFttrPollPlan {
            sfp_poll_ms: 0,
            pvt_poll_us: 0,
            pvt_timeout_us: 0,
            pvt_timed_out: 0,
            sfp_fast_mode: 0,
            _pad: [0; 2],
        };
        assert_eq!(ferro_fttr_sfp_pvt_poll_plan(0, 0, 100, &mut pplan), OK);
        assert_eq!(pplan.sfp_poll_ms, 1_500);
        assert_eq!(pplan.pvt_poll_us, 50);
        assert_eq!(pplan.pvt_timeout_us, 500_000);
        assert_eq!(pplan.pvt_timed_out, 0);
        assert_eq!(ferro_fttr_sfp_pvt_poll_plan(1, 0, 500_000, &mut pplan), OK);
        assert_eq!(pplan.sfp_poll_ms, 250);
        assert_eq!(pplan.pvt_timed_out, 1);
    }

    #[test]
    fn test_uni56_isolation_32_onu_mask_0702_and_zcam() {
        let router = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
        let host = [0x02, 0x00, 0x00, 0x00, 0x00, 0x02];
        let peer = [0x02, 0x00, 0x00, 0x00, 0x00, 0x03];
        let bcast = [0xff; 6];

        let mut tbl = core::mem::MaybeUninit::<FerroFttrOnuTable>::uninit();
        assert_eq!(ferro_fttr_uni56_onu_table_init(tbl.as_mut_ptr()), OK);
        let mut tbl = unsafe { tbl.assume_init() };

        // Patch 744 gem_list admission + deduplication + atomic reject on invalid GEM.
        let good_gems = [257u16, 257, 258];
        assert_eq!(
            ferro_fttr_uni56_gem_list_set(&mut tbl, good_gems.as_ptr(), good_gems.len() as u16),
            OK
        );
        assert_eq!(tbl.allowed_gem_count, 2);
        assert_eq!(ferro_fttr_uni56_gem_allowed(&tbl, 257), 1);
        assert_eq!(ferro_fttr_uni56_gem_allowed(&tbl, 259), 0);
        assert_eq!(ferro_fttr_uni56_gem_allowed(&tbl, 0x0ffd), 1); // MC always allowed
        assert_eq!(ferro_fttr_uni56_gem_allowed(&tbl, 0x0ffe), 1); // BC always allowed

        let bad_gems = [257u16, 4096];
        assert_eq!(
            ferro_fttr_uni56_gem_list_set(&mut tbl, bad_gems.as_ptr(), bad_gems.len() as u16),
            EINVAL
        );
        // Prior valid list preserved atomically!
        assert_eq!(tbl.allowed_gem_count, 2);
        assert_eq!(ferro_fttr_uni56_gem_allowed(&tbl, 257), 1);

        // Overflow (> 100 unique GEMs) -> -E2BIG.
        let mut too_many = [0u16; 101];
        for (i, slot) in too_many.iter_mut().enumerate() {
            *slot = 256 + i as u16;
        }
        assert_eq!(
            ferro_fttr_uni56_gem_list_set(&mut tbl, too_many.as_ptr(), too_many.len() as u16),
            E2BIG
        );

        // Clear gem_list -> allow all; verify 32-ONU mask + split-horizon replication + targeted flush.
        assert_eq!(ferro_fttr_uni56_gem_list_set(&mut tbl, core::ptr::null(), 0), OK);
        assert_eq!(ferro_fttr_uni56_onu_learn_gem(&mut tbl, 0x0101), OK); // ONU 1
        assert_eq!(ferro_fttr_uni56_onu_learn_gem(&mut tbl, 0x0102), OK); // ONU 2
        assert_eq!(ferro_fttr_uni56_onu_set_reg_mask(&mut tbl, 1 << 5), OK); // ONU 5 registered
        assert_eq!(tbl.effective_mask(), (1 << 1) | (1 << 2) | (1 << 5));
        assert_eq!(tbl.split_horizon_peer_mask(0x0101), (1 << 2) | (1 << 5));

        // Targeted flush of ONU 2 leaves ONU 1 and ONU 5 untouched (#136).
        assert_eq!(ferro_fttr_uni56_onu_flush(&mut tbl, 2), OK);
        assert_eq!(tbl.effective_mask(), (1 << 1) | (1 << 5));

        // RX isolation invariants matching `tests/dataplane/tools/fttr_native.c`:
        let mut rdec = FerroFttrRxIsolateDecision {
            action: 0,
            drop: 0,
            count_isolate_rx_drop: 0,
            allow_learn: 0,
        };
        // Lateral ONU-to-ONU unicast dropped on RX.
        let mut rinp = FerroFttrRxIsolateInput {
            da: peer,
            sa: host,
            pkt_len: 64,
            in_gem: 257,
            client_isolate: 1,
            sa_is_local_mac: 0,
            da_is_local_mac: 0,
            da_in_fttr_fdb: 1,
        };
        assert_eq!(ferro_fttr_uni56_eval_rx_isolate(&tbl, &rinp, &mut rdec), OK);
        assert_eq!(rdec.action, FERRO_FTTR_RX_ISO_DROP_LATERAL_UNICAST);
        assert_eq!(rdec.drop, 1);
        assert_eq!(rdec.allow_learn, 0);

        // Unicast to local router MAC allowed.
        rinp.da = router;
        rinp.da_is_local_mac = 1;
        rinp.da_in_fttr_fdb = 0;
        assert_eq!(ferro_fttr_uni56_eval_rx_isolate(&tbl, &rinp, &mut rdec), OK);
        assert_eq!(rdec.drop, 0);
        assert_eq!(rdec.allow_learn, 1);

        // Broadcast allowed on RX unless SA spoofs router MAC.
        rinp.da = bcast;
        rinp.da_is_local_mac = 0;
        assert_eq!(ferro_fttr_uni56_eval_rx_isolate(&tbl, &rinp, &mut rdec), OK);
        assert_eq!(rdec.drop, 0);
        rinp.sa = router;
        rinp.sa_is_local_mac = 1;
        assert_eq!(ferro_fttr_uni56_eval_rx_isolate(&tbl, &rinp, &mut rdec), OK);
        assert_eq!(rdec.action, FERRO_FTTR_RX_ISO_DROP_SPOOFED_LOCAL_SA);
        assert_eq!(rdec.allow_learn, 0);

        // TX isolation overrides hairpin_en=1 and blocks both in_gem!=0 and sa_in_fttr_fdb!=0.
        let mut tdec = FerroFttrTxPolicyDecision {
            replicate_onu_mask: 0,
            dst_gem: 0,
            min_tagged_len: 0,
            action: 0,
            drop: 0,
            count_isolate_tx_drop: 0,
            need_pad: 0,
        };
        let mut tinp = FerroFttrTxPolicyInput {
            da: peer,
            sa: host,
            pkt_len: 60,
            in_gem: 257,
            fdb_dst_gem: 258,
            fttr_enabled: 1,
            conduit_running: 1,
            client_isolate: 1,
            hairpin_en: 1,
            sa_in_fttr_fdb: 0,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_uni56_eval_tx_policy(&tbl, &tinp, &mut tdec), OK);
        assert_eq!(tdec.action, FERRO_FTTR_TX_DROP_ISOLATED);
        assert_eq!(tdec.count_isolate_tx_drop, 1);

        // With isolate=0 and hairpin=1, BC frame replicates split-horizon excluding src ONU 1.
        tinp.client_isolate = 0;
        tinp.da = bcast;
        assert_eq!(ferro_fttr_uni56_eval_tx_policy(&tbl, &tinp, &mut tdec), OK);
        assert_eq!(tdec.action, FERRO_FTTR_TX_REPLICATE_SPLIT_HORIZON);
        assert_eq!(tdec.replicate_onu_mask, 1 << 5); // only ONU 5 (ONU 1 excluded!)

        // Companion 0x0702 tag parser + OMCI/RJ45 non-steal + 751 L4 recovery flag.
        let mut tag_inp = FerroFttrRxTagInput {
            meta0: (0x0105u32) << 16,
            pkt_len: 64,
            hdr_len: 18,
            source_port: ZX279133_ZX201_FTTR_UNI_PORT,
            primary_hw_port: 3,
            zx201_tagging: 1,
            companion_fttr: 1,
            _pad0: 0,
            hdr: [0u8; 22],
            _pad1: [0; 2],
        };
        tag_inp.hdr[12] = 0x08;
        tag_inp.hdr[13] = 0x00; // IPv4
        let mut tag_out = FerroFttrRxTagResult {
            in_gem: 0,
            vlan_id: 0,
            inner_eth_proto: 0,
            frame_kind: 0,
            strip_len: 0,
            l4_recovery_candidate: 0,
            has_vlan: 0,
            gem_valid_unicast: 0,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_uni56_parse_rx_tag(&tag_inp, &mut tag_out), OK);
        assert_eq!(tag_out.frame_kind, FERRO_FTTR_RX_KIND_HW_STRIPPED_UNI56);
        assert_eq!(tag_out.in_gem, 0x0105);
        assert_eq!(tag_out.l4_recovery_candidate, 0);

        // Overwritten meta0 on IPv4 triggers 751 L4 recovery candidate!
        tag_inp.meta0 = 0x0000_1234;
        assert_eq!(ferro_fttr_uni56_parse_rx_tag(&tag_inp, &mut tag_out), OK);
        assert_eq!(tag_out.in_gem, 0);
        assert_eq!(tag_out.l4_recovery_candidate, 1);

        // OMCI 0x0701 must NEVER be stolen by fttr0.
        tag_inp.hdr[12] = 0x07;
        tag_inp.hdr[13] = 0x01;
        assert_eq!(ferro_fttr_uni56_parse_rx_tag(&tag_inp, &mut tag_out), OK);
        assert_eq!(tag_out.frame_kind, FERRO_FTTR_RX_KIND_OMCI_0701);

        // Width-1 SDT 0x0c 4-word ZCAM row layout verification (`739`/`757`).
        let mut zwords = [0u32; 4];
        assert_eq!(
            ferro_fttr_uni56_zcam_encode(peer.as_ptr(), 1, 0x0102, 3, 5, zwords.as_mut_ptr()),
            EINVAL // VID != 0 rejected!
        );
        assert_eq!(
            ferro_fttr_uni56_zcam_encode(peer.as_ptr(), 0, 0x0102, 3, 5, zwords.as_mut_ptr()),
            OK
        );
        let zbytes: [u8; 16] = unsafe { core::mem::transmute(zwords) };
        assert_eq!(zbytes[0], (56u8 & 0x3f) << 2);
        assert_eq!(u16::from_le_bytes([zbytes[1], zbytes[2]]), 0x0102);
        let r56 = u32::from_le_bytes([zbytes[3], zbytes[4], zbytes[5], zbytes[6]]);
        assert_eq!(r56 & (1 << 31), 0); // HIT bit MUST be 0!
        assert_eq!(r56 & 0xffff, 0x0702);
        assert_eq!((r56 >> 16) & 0x3f, 3);
        assert_eq!((r56 >> 22) & 0x7, 4);
        assert_eq!(zbytes[15], 0x80 | (1 << 5) | 5);
    }

    #[test]
    fn test_751_l4_gem_recovery_fsm_cooldown_escalation_and_healthy_onu_preservation() {
        let sa_onu1 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x01];
        let sa_onu2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x02];

        let mut tbl = core::mem::MaybeUninit::<FerroFttrOnuTable>::uninit();
        assert_eq!(ferro_fttr_uni56_onu_table_init(tbl.as_mut_ptr()), OK);
        let mut tbl = unsafe { tbl.assume_init() };
        assert_eq!(ferro_fttr_uni56_onu_learn_gem(&mut tbl, 0x0101), OK); // ONU 1 only initially

        let mut fsm = core::mem::MaybeUninit::<FerroFttrL4GemFsm>::uninit();
        // burst_threshold=3, cooldown=2000ms, max_escalations=2
        assert_eq!(ferro_fttr_l4_gem_init(fsm.as_mut_ptr(), 3, 2_000, 2), OK);
        let mut fsm = unsafe { fsm.assume_init() };
        let mut dec = FerroFttrL4GemDecision {
            resolved_gem: 0,
            action: 0,
            fsm_state: 0,
            request_hook_resync: 0,
            cooldown_active: 0,
            drop_healthy_onus: 0,
            _pad: 0,
            escalation_count: 0,
            affected_onu_mask: 0,
        };

        // Unlearned SA addressed to fttr0 with sole active ONU 1 -> single-ONU recovery!
        let mut inp = FerroFttrL4GemInput {
            now_ms: 10_000,
            sa: sa_onu1,
            eth_proto: ETH_P_IP,
            hw_gem: 0,
            sa_fdb_gem: 0,
            sa_fdb_fresh: 0,
            da_is_fttr_or_bridge_local: 1,
            da_is_unicast: 1,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
        assert_eq!(dec.action, FERRO_FTTR_L4_ACT_RECOVERED_SINGLE_ONU);
        assert_eq!(dec.resolved_gem, 0x0101);
        assert_eq!(dec.fsm_state, FERRO_FTTR_L4_STATE_RECOVERING);
        assert_eq!(dec.drop_healthy_onus, 0);

        // Add ONU 2; now SA-FDB recovery recovers ONU 1 without dropping healthy ONU 2!
        assert_eq!(ferro_fttr_uni56_onu_learn_gem(&mut tbl, 0x0102), OK);
        inp.sa_fdb_gem = 0x0101;
        inp.sa_fdb_fresh = 1;
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
        assert_eq!(dec.action, FERRO_FTTR_L4_ACT_RECOVERED_SA_FDB);
        assert_eq!(dec.request_hook_resync, 0);

        // 3rd consecutive fault crosses threshold -> escalation #1 + cooldown!
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
        assert_eq!(dec.request_hook_resync, 1);
        assert_eq!(dec.escalation_count, 1);
        assert_eq!(dec.cooldown_active, 1);
        assert_eq!(dec.fsm_state, FERRO_FTTR_L4_STATE_COOLDOWN);
        assert_eq!(dec.affected_onu_mask, 1 << 1); // ONLY ONU 1 marked affected!

        // Healthy ONU 2 arriving during COOLDOWN is delivered directly without drop!
        let healthy_inp = FerroFttrL4GemInput {
            now_ms: 10_500,
            sa: sa_onu2,
            eth_proto: ETH_P_IPV6,
            hw_gem: 0x0102,
            sa_fdb_gem: 0x0102,
            sa_fdb_fresh: 1,
            da_is_fttr_or_bridge_local: 1,
            da_is_unicast: 1,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &healthy_inp, &mut dec), OK);
        assert_eq!(dec.action, FERRO_FTTR_L4_ACT_DELIVER_DIRECT);
        assert_eq!(dec.resolved_gem, 0x0102);
        assert_eq!(dec.drop_healthy_onus, 0);

        // Another burst during cooldown (< 2000 ms) MUST NOT re-escalate!
        inp.now_ms = 11_000;
        for _ in 0..4 {
            assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
            assert_eq!(dec.request_hook_resync, 0);
        }
        assert_eq!(fsm.escalation_count, 1);

        // After cooldown elapses (>= 2000 ms), bounded escalation #2 hits max_escalations=2.
        inp.now_ms = 12_500;
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
        assert_eq!(dec.request_hook_resync, 1);
        assert_eq!(dec.escalation_count, 2);
        assert_eq!(dec.fsm_state, FERRO_FTTR_L4_STATE_ESCALATED);

        // Even after another cooldown, escalation stays strictly bounded at max_escalations=2!
        inp.now_ms = 20_000;
        for _ in 0..5 {
            assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
            assert_eq!(dec.request_hook_resync, 0);
        }
        assert_eq!(fsm.escalation_count, 2);

        // Normal WAN traffic (unknown SA, non-local DA) safely falls back to eth0.
        let wan_inp = FerroFttrL4GemInput {
            now_ms: 20_100,
            sa: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            eth_proto: ETH_P_IP,
            hw_gem: 0,
            sa_fdb_gem: 0,
            sa_fdb_fresh: 0,
            da_is_fttr_or_bridge_local: 0,
            da_is_unicast: 1,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &wan_inp, &mut dec), OK);
        assert_eq!(dec.action, FERRO_FTTR_L4_ACT_FALLBACK_ETH0);

        // Sustained clean HW GEM stream heals FSM back to Healthy!
        for i in 0..FERRO_FTTR_L4_DEFAULT_HEALTHY_STREAK {
            let mut h = healthy_inp;
            h.now_ms = 21_000 + i as u64;
            assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &h, &mut dec), OK);
        }
        assert_eq!(dec.fsm_state, FERRO_FTTR_L4_STATE_HEALTHY);
        assert_eq!(dec.affected_onu_mask, 0);

        // Disallowed GEM in fttr_gem_list blocks L4 recovered frame cleanly.
        let allow_only_258 = [0x0102u16];
        assert_eq!(
            ferro_fttr_uni56_gem_list_set(&mut tbl, allow_only_258.as_ptr(), 1),
            OK
        );
        inp.now_ms = 25_000;
        assert_eq!(ferro_fttr_l4_gem_step(&mut fsm, &tbl, &inp, &mut dec), OK);
        assert_eq!(dec.action, FERRO_FTTR_L4_ACT_DROP_DISALLOWED_GEM);
        assert_eq!(dec.drop_healthy_onus, 0);

        // Reset clears escalation counter.
        assert_eq!(ferro_fttr_l4_gem_reset(&mut fsm), OK);
        assert_eq!(fsm.escalation_count, 0);
        assert_eq!(fsm.state, FERRO_FTTR_L4_STATE_HEALTHY);
    }

    #[test]
    fn test_sfp_mux_verify_mismatch_fault_injection_and_host_modes() {
        // Test all 12 SFP host modes (750/752) + invalid mode rejection.
        let mut hplan = FerroFttrHostModePlan {
            target_speed_mbps: 0,
            target_iface: 0,
            target_an: 0,
            want_sfp: 0,
            use_usxgmii_profile: 0,
            is_hsgmii: 0,
            mode: 0,
        };
        assert_eq!(ferro_fttr_sfp_host_mode_resolve(FERRO_FTTR_SFP_MODE_HSGMII, 0, &mut hplan), OK);
        assert_eq!((hplan.target_iface, hplan.target_speed_mbps, hplan.is_hsgmii, hplan.target_an), (FERRO_FTTR_IFACE_SGMII, 2500, 1, 0));
        assert_eq!(ferro_fttr_sfp_host_mode_resolve(FERRO_FTTR_SFP_MODE_USXGMII, 0, &mut hplan), OK);
        assert_eq!((hplan.target_iface, hplan.use_usxgmii_profile, hplan.target_an), (FERRO_FTTR_IFACE_USXGMII, 1, 1));
        assert_eq!(ferro_fttr_sfp_host_mode_resolve(FERRO_FTTR_SFP_MODE_SFP_1G, 0, &mut hplan), OK);
        assert_eq!((hplan.target_iface, hplan.target_speed_mbps, hplan.target_an), (FERRO_FTTR_IFACE_1000BASEX, 1000, 0));
        assert_eq!(ferro_fttr_sfp_host_mode_resolve(99, 1, &mut hplan), EINVAL);

        // Fault injection on G100P-17N6: verify mismatch retries then returns -EIO without flipping sfp_active!
        let mut st = core::mem::MaybeUninit::<FerroFttrSfpMuxState>::uninit();
        assert_eq!(
            ferro_fttr_sfp_seq_init(
                st.as_mut_ptr(),
                FERRO_FTTR_BOARD_G100P_17N6,
                FERRO_FTTR_SFP_MODE_SFP_2500X
            ),
            OK
        );
        let mut st = unsafe { st.assume_init() };
        let mut act = FerroFttrSfpStepAction {
            next_poll_ms: 0,
            wait_us: 0,
            mux_addr: 0,
            target_speed_mbps: 0,
            cmd: 0,
            seq_phase: 0,
            mux_reg: 0,
            mux_new_latch: 0,
            mux_verify_mask: 0,
            target_iface: 0,
            target_an: 0,
            present_changed: 0,
            need_xmac_rearm: 0,
            invalidate_rj45_cache: 0,
            notify_netdev: 0,
            notify_sfp_active: 0,
            notify_link_up: 0,
            debouncing: 0,
            _pad: [0; 2],
        };
        let mut inp = FerroFttrSfpStepInput {
            now_us: 100,
            gpio_in_reg: 0,
            innerport_status: 0,
            mux_latch_read: 0xfd, // P1_1=0 (RJ45), P1_0=1 (Wi-Fi power ON)
            mux_io_ok: 1,
            tx_disable_ack: 1,
            reconfig_ok: 0,
            has_gpio_in: 0,
            has_innerport: 0,
            _pad: [0; 2],
        };
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // -> TX_DISABLE
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // -> WAIT_SETTLE
        inp.now_us = 2_200;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // -> SWITCH_MUX (expect 0xff)
        assert_eq!(act.mux_new_latch, 0xff); // G100P-17N6 drives P1_1 HIGH, preserving P1_0!
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // -> VERIFY_MUX

        // Readback stuck at 0xfd (mismatch) 3 times -> -EIO & FAULTED, sfp_active remains 0!
        inp.mux_latch_read = 0xfd;
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // mismatch #1 -> retry SWITCH
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // -> VERIFY
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // mismatch #2 -> retry SWITCH
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), OK); // -> VERIFY
        assert_eq!(ferro_fttr_sfp_seq_step(&mut st, &inp, &mut act), EIO); // mismatch #3 -> FAULTED (-EIO)
        assert_eq!(st.seq_phase, FERRO_FTTR_MUX_PHASE_FAULTED);
        assert_eq!(st.sfp_active, 0);
    }

    #[test]
    fn test_0702_inline_vlan_cb_magic_and_hairpin_edge_cases() {
        // skb->cb ingress magic guard (739).
        let w = encode_cb_ingress_mark(0x0105);
        assert_eq!(decode_cb_ingress_mark(w), 0x0105);
        assert_eq!(decode_cb_ingress_mark(w ^ 0x1000_0000), 0); // bad magic
        assert_eq!(encode_cb_ingress_mark(0x0ffe), 0); // BC GEM not valid unicast

        // Inline 0x0702 + inner 802.1Q VLAN 41 + IPv6 parsing on primary_hw_port.
        let mut hdr = [0u8; 22];
        hdr[12] = 0x07;
        hdr[13] = 0x02; // 0x0702 FTTR TPID
        hdr[14] = 0x01;
        hdr[15] = 0x03; // GEM 0x0103
        hdr[16] = 0x81;
        hdr[17] = 0x00; // 802.1Q
        hdr[18] = 0x00;
        hdr[19] = 41; // VID 41
        hdr[20] = 0x86;
        hdr[21] = 0xdd; // IPv6
        let tinp = FerroFttrRxTagInput {
            meta0: 0,
            pkt_len: 70,
            hdr_len: 22,
            source_port: 3,
            primary_hw_port: 3,
            zx201_tagging: 1,
            companion_fttr: 1,
            _pad0: 0,
            hdr,
            _pad1: [0; 2],
        };
        let mut tout = FerroFttrRxTagResult {
            in_gem: 0,
            vlan_id: 0,
            inner_eth_proto: 0,
            frame_kind: 0,
            strip_len: 0,
            l4_recovery_candidate: 0,
            has_vlan: 0,
            gem_valid_unicast: 0,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_uni56_parse_rx_tag(&tinp, &mut tout), OK);
        assert_eq!(tout.frame_kind, FERRO_FTTR_RX_KIND_TAGGED_0702);
        assert_eq!(tout.in_gem, 0x0103);
        assert_eq!(tout.strip_len, 4);
        assert_eq!(tout.has_vlan, 1);
        assert_eq!(tout.vlan_id, 41);
        assert_eq!(tout.inner_eth_proto, ETH_P_IPV6);
        assert_eq!(tout.l4_recovery_candidate, 0);

        // Same-GEM reflection & hairpin_en=0 drop tests.
        let mut tbl = core::mem::MaybeUninit::<FerroFttrOnuTable>::uninit();
        assert_eq!(ferro_fttr_uni56_onu_table_init(tbl.as_mut_ptr()), OK);
        let tbl = unsafe { tbl.assume_init() };
        let mut tdec = FerroFttrTxPolicyDecision {
            replicate_onu_mask: 0,
            dst_gem: 0,
            min_tagged_len: 0,
            action: 0,
            drop: 0,
            count_isolate_tx_drop: 0,
            need_pad: 0,
        };
        let mut tx = FerroFttrTxPolicyInput {
            da: [0x02, 0, 0, 0, 0, 3],
            sa: [0x02, 0, 0, 0, 0, 2],
            pkt_len: 50,
            in_gem: 0x0101,
            fdb_dst_gem: 0x0101,
            fttr_enabled: 1,
            conduit_running: 1,
            client_isolate: 0,
            hairpin_en: 1,
            sa_in_fttr_fdb: 0,
            _pad: 0,
        };
        assert_eq!(ferro_fttr_uni56_eval_tx_policy(&tbl, &tx, &mut tdec), OK);
        assert_eq!(tdec.action, FERRO_FTTR_TX_DROP_SAME_GEM_REFLECT);
        assert_eq!(tdec.need_pad, 1); // 50 + 4 = 54 < 64 B

        tx.fdb_dst_gem = 0x0102;
        tx.hairpin_en = 0;
        assert_eq!(ferro_fttr_uni56_eval_tx_policy(&tbl, &tx, &mut tdec), OK);
        assert_eq!(tdec.action, FERRO_FTTR_TX_DROP_HAIRPIN_DISABLED);
    }
}
