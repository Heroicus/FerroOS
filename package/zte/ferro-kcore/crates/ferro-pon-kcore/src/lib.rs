// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `#![no_std]` ZX279133 Optical PON Protocol, Dual-BoB Laser Safety,
//! Plug-in Auto-Detect, OMCI CRC-32 & GEM/VLAN Validation Core (`ferro-pon-kcore`).
//!
//! Exports the unified `ferro_pon_*` C-ABI surface declared in
//! `include/ferro_pon_kcore.h`. Strictly `core`-only in kernel builds:
//! zero external crates, zero `alloc`, zero floating-point, zero panicking
//! indexing, and `<= 512 B` stack frames.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod auto_detect;
pub mod laser_bob;
pub mod omci_gem;
pub mod ploam_fsm;

use core::mem::{align_of, size_of};
use core::slice;

/// Kernel-core PON ABI contract version.
pub const FERRO_PON_KCORE_ABI_VERSION: u32 = 1;

// Standard Linux negative `-errno` values (`asm-generic/errno*.h`)
pub const OK: i32 = 0;
pub const EPERM: i32 = -1;
pub const ENOENT: i32 = -2;
pub const EAGAIN: i32 = -11;
pub const EBUSY: i32 = -16;
pub const EEXIST: i32 = -17;
pub const EINVAL: i32 = -22;
pub const ENOSPC: i32 = -28;
pub const EBADMSG: i32 = -74;
pub const EOPNOTSUPP: i32 = -95;

#[cfg(all(target_os = "none", not(test)))]
extern "C" {
    fn ferro_pon_kcore_panic(line: u32) -> !;
}

#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let line = info.location().map_or(0, |loc| loc.line());
    unsafe { ferro_pon_kcore_panic(line) }
}

// Compile-time ABI contract assertions mirrored by `_Static_assert` in `include/ferro_pon_kcore.h`.
const _: () = {
    assert!(size_of::<ploam_fsm::FpkPloamTimers>() == 32);
    assert!(align_of::<ploam_fsm::FpkPloamTimers>() == 4);
    assert!(size_of::<ploam_fsm::FpkPloamCtx>() == 124);
    assert!(align_of::<ploam_fsm::FpkPloamCtx>() == 4);
    assert!(size_of::<ploam_fsm::FpkPloamTickInput>() == 8);
    assert!(align_of::<ploam_fsm::FpkPloamTickInput>() == 4);
    assert!(size_of::<ploam_fsm::FpkPloamMsg>() == 24);
    assert!(align_of::<ploam_fsm::FpkPloamMsg>() == 2);
    assert!(size_of::<ploam_fsm::FpkPloamAction>() == 20);
    assert!(align_of::<ploam_fsm::FpkPloamAction>() == 4);

    assert!(size_of::<ploam_fsm::FpkMpcpCtx>() == 80);
    assert!(align_of::<ploam_fsm::FpkMpcpCtx>() == 4);
    assert!(size_of::<ploam_fsm::FpkMpcpTickInput>() == 8);
    assert!(align_of::<ploam_fsm::FpkMpcpTickInput>() == 4);
    assert!(size_of::<ploam_fsm::FpkMpcpPdu>() == 24);
    assert!(align_of::<ploam_fsm::FpkMpcpPdu>() == 4);
    assert!(size_of::<ploam_fsm::FpkMpcpAction>() == 16);
    assert!(align_of::<ploam_fsm::FpkMpcpAction>() == 4);

    assert!(size_of::<auto_detect::FpkDetectConfig>() == 32);
    assert!(align_of::<auto_detect::FpkDetectConfig>() == 4);
    assert!(size_of::<auto_detect::FpkDetectCtx>() == 80);
    assert!(align_of::<auto_detect::FpkDetectCtx>() == 4);
    assert!(size_of::<auto_detect::FpkDetectInput>() == 16);
    assert!(align_of::<auto_detect::FpkDetectInput>() == 4);
    assert!(size_of::<auto_detect::FpkDetectAction>() == 16);
    assert!(align_of::<auto_detect::FpkDetectAction>() == 4);

    assert!(size_of::<laser_bob::FpkBobCalibHeader>() == 32);
    assert!(align_of::<laser_bob::FpkBobCalibHeader>() == 4);
    assert!(size_of::<laser_bob::FpkDdmSample>() == 24);
    assert!(align_of::<laser_bob::FpkDdmSample>() == 4);
    assert!(size_of::<laser_bob::FpkDdmThresholds>() == 80);
    assert!(align_of::<laser_bob::FpkDdmThresholds>() == 4);
    assert!(size_of::<laser_bob::FpkLaserSafetyCtx>() == 32);
    assert!(align_of::<laser_bob::FpkLaserSafetyCtx>() == 4);
    assert!(size_of::<laser_bob::FpkLaserSafetyInput>() == 40);
    assert!(align_of::<laser_bob::FpkLaserSafetyInput>() == 4);
    assert!(size_of::<laser_bob::FpkLaserSafetyDecision>() == 20);
    assert!(align_of::<laser_bob::FpkLaserSafetyDecision>() == 4);

    assert!(size_of::<omci_gem::FpkTcontEntry>() == 4);
    assert!(align_of::<omci_gem::FpkTcontEntry>() == 2);
    assert!(size_of::<omci_gem::FpkGemEntry>() == 16);
    assert!(align_of::<omci_gem::FpkGemEntry>() == 2);
    assert!(size_of::<omci_gem::FpkGemTable>() == 1284);
    assert!(align_of::<omci_gem::FpkGemTable>() == 2);
    assert!(size_of::<omci_gem::FpkVlanIngressInput>() == 16);
    assert!(align_of::<omci_gem::FpkVlanIngressInput>() == 2);
    assert!(size_of::<omci_gem::FpkVlanIngressDecision>() == 16);
    assert!(align_of::<omci_gem::FpkVlanIngressDecision>() == 4);
};

// ============================================================================
// 1. Handshake
// ============================================================================

/// Returns the `ferro-pon-kcore` C-ABI contract version (`1`).
#[no_mangle]
pub extern "C" fn ferro_pon_kcore_abi_version() -> u32 {
    FERRO_PON_KCORE_ABI_VERSION
}

// ============================================================================
// 2. ITU-T G.984/G.987/G.9807 PLOAM & IEEE 802.3ah/802.3av EPON MPCP FSM
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_pon_ploam_timers_default(out: *mut ploam_fsm::FpkPloamTimers) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe {
        *out = ploam_fsm::FpkPloamTimers::defaults();
    }
    OK
}

#[no_mangle]
pub extern "C" fn ferro_pon_ploam_init(
    ctx: *mut ploam_fsm::FpkPloamCtx,
    pon_mode: u8,
    sn8: *const u8,
    timers: *const ploam_fsm::FpkPloamTimers,
) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    let sn_ref = if sn8.is_null() {
        None
    } else {
        Some(unsafe { &*(sn8 as *const [u8; 8]) })
    };
    let timers_ref = if timers.is_null() {
        None
    } else {
        Some(unsafe { &*timers })
    };
    ploam_fsm::ploam_init(unsafe { &mut *ctx }, pon_mode, sn_ref, timers_ref)
}

#[no_mangle]
pub extern "C" fn ferro_pon_ploam_reset(
    ctx: *mut ploam_fsm::FpkPloamCtx,
    preserve_emergency: u8,
) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    ploam_fsm::ploam_reset(unsafe { &mut *ctx }, preserve_emergency != 0)
}

#[no_mangle]
pub extern "C" fn ferro_pon_ploam_tick(
    ctx: *mut ploam_fsm::FpkPloamCtx,
    inp: *const ploam_fsm::FpkPloamTickInput,
    out: *mut ploam_fsm::FpkPloamAction,
) -> i32 {
    if ctx.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::ploam_tick(unsafe { &mut *ctx }, unsafe { &*inp }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_ploam_rx_msg(
    ctx: *mut ploam_fsm::FpkPloamCtx,
    msg: *const ploam_fsm::FpkPloamMsg,
    out: *mut ploam_fsm::FpkPloamAction,
) -> i32 {
    if ctx.is_null() || msg.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::ploam_rx_msg(unsafe { &mut *ctx }, unsafe { &*msg }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_ploam_trigger_dying_gasp(
    ctx: *mut ploam_fsm::FpkPloamCtx,
    out: *mut ploam_fsm::FpkPloamAction,
) -> i32 {
    if ctx.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::ploam_trigger_dying_gasp(unsafe { &mut *ctx }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_mpcp_init(ctx: *mut ploam_fsm::FpkMpcpCtx, pon_mode: u8) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    ploam_fsm::mpcp_init(unsafe { &mut *ctx }, pon_mode)
}

#[no_mangle]
pub extern "C" fn ferro_pon_mpcp_tick(
    ctx: *mut ploam_fsm::FpkMpcpCtx,
    inp: *const ploam_fsm::FpkMpcpTickInput,
    out: *mut ploam_fsm::FpkMpcpAction,
) -> i32 {
    if ctx.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::mpcp_tick(unsafe { &mut *ctx }, unsafe { &*inp }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_mpcp_rx_pdu(
    ctx: *mut ploam_fsm::FpkMpcpCtx,
    pdu: *const ploam_fsm::FpkMpcpPdu,
    out: *mut ploam_fsm::FpkMpcpAction,
) -> i32 {
    if ctx.is_null() || pdu.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::mpcp_rx_pdu(unsafe { &mut *ctx }, unsafe { &*pdu }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_mpcp_confirm_ack(
    ctx: *mut ploam_fsm::FpkMpcpCtx,
    out: *mut ploam_fsm::FpkMpcpAction,
) -> i32 {
    if ctx.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::mpcp_confirm_ack(unsafe { &mut *ctx }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_mpcp_trigger_dying_gasp(
    ctx: *mut ploam_fsm::FpkMpcpCtx,
    out: *mut ploam_fsm::FpkMpcpAction,
) -> i32 {
    if ctx.is_null() || out.is_null() {
        return EINVAL;
    }
    ploam_fsm::mpcp_trigger_dying_gasp(unsafe { &mut *ctx }, unsafe { &mut *out })
}

// ============================================================================
// 3. Plug-in Optical Auto-Detect (`auto_detect.rs`)
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_pon_autodetect_config_default(
    out: *mut auto_detect::FpkDetectConfig,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe {
        *out = auto_detect::FpkDetectConfig::defaults();
    }
    OK
}

#[no_mangle]
pub extern "C" fn ferro_pon_autodetect_init(
    ctx: *mut auto_detect::FpkDetectCtx,
    cfg: *const auto_detect::FpkDetectConfig,
) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    let cfg_ref = if cfg.is_null() {
        None
    } else {
        Some(unsafe { &*cfg })
    };
    auto_detect::autodetect_init(unsafe { &mut *ctx }, cfg_ref)
}

#[no_mangle]
pub extern "C" fn ferro_pon_autodetect_set_mode(
    ctx: *mut auto_detect::FpkDetectCtx,
    mode: u8,
    last_good_mode: u8,
) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    auto_detect::autodetect_set_mode(unsafe { &mut *ctx }, mode, last_good_mode)
}

#[no_mangle]
pub extern "C" fn ferro_pon_autodetect_step(
    ctx: *mut auto_detect::FpkDetectCtx,
    inp: *const auto_detect::FpkDetectInput,
    out: *mut auto_detect::FpkDetectAction,
) -> i32 {
    if ctx.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    auto_detect::autodetect_step(unsafe { &mut *ctx }, unsafe { &*inp }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_autodetect_rx_power_ok(
    rx_los: u8,
    rx_power_001dbm: i32,
    min_001dbm: i32,
    max_001dbm: i32,
) -> u8 {
    if auto_detect::rx_power_in_window(rx_los, rx_power_001dbm, min_001dbm, max_001dbm) {
        1
    } else {
        0
    }
}

// ============================================================================
// 4. Dual-BoB Calibration, SFF-8472 DDM & Laser Safety Latch (`laser_bob.rs`)
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_pon_bob_ddm_thresholds_default(
    out: *mut laser_bob::FpkDdmThresholds,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    unsafe {
        *out = laser_bob::FpkDdmThresholds::defaults();
    }
    OK
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_uw10_to_001dbm(raw_01uw: u16) -> i32 {
    laser_bob::uw10_to_001dbm(raw_01uw)
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_decode_ddm(
    raw_a2_60: *const u8,
    calibrated: u8,
    out: *mut laser_bob::FpkDdmSample,
) -> i32 {
    if raw_a2_60.is_null() || out.is_null() {
        return EINVAL;
    }
    let raw = unsafe { &*(raw_a2_60 as *const [u8; 10]) };
    laser_bob::decode_ddm(raw, calibrated != 0, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_eval_ddm_alarms(
    sample: *const laser_bob::FpkDdmSample,
    thr: *const laser_bob::FpkDdmThresholds,
    out_alarms: *mut u32,
    out_warns: *mut u32,
) -> i32 {
    if sample.is_null() || thr.is_null() || out_alarms.is_null() || out_warns.is_null() {
        return EINVAL;
    }
    laser_bob::eval_ddm_alarms(
        unsafe { &*sample },
        unsafe { &*thr },
        unsafe { &mut *out_alarms },
        unsafe { &mut *out_warns },
    )
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_verify_sff_a0(a0_96: *const u8, len: usize) -> i32 {
    if a0_96.is_null() || len < laser_bob::FPK_SFF_A0_MIN_LEN {
        return EINVAL;
    }
    let bytes = unsafe { slice::from_raw_parts(a0_96, len) };
    laser_bob::verify_sff_a0(bytes)
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_verify_calib_hdr(
    hdr: *const laser_bob::FpkBobCalibHeader,
    payload: *const u8,
    payload_len: usize,
) -> i32 {
    if hdr.is_null() || payload.is_null() || payload_len == 0 {
        return EINVAL;
    }
    let bytes = unsafe { slice::from_raw_parts(payload, payload_len) };
    laser_bob::verify_calib_header(unsafe { &*hdr }, bytes)
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_verify_raw_blob(
    blob: *const u8,
    blob_len: usize,
    out_crc32: *mut u32,
) -> i32 {
    if blob.is_null() || blob_len < 4 {
        return EINVAL;
    }
    let bytes = unsafe { slice::from_raw_parts(blob, blob_len) };
    let crc_opt = if out_crc32.is_null() {
        None
    } else {
        Some(unsafe { &mut *out_crc32 })
    };
    laser_bob::verify_raw_bob_blob(bytes, crc_opt)
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_is_rx_dark(rx_hi: u8, rx_lo: u8, reg6e: u8) -> u8 {
    if laser_bob::bob_is_rx_dark(rx_hi, rx_lo, reg6e) {
        1
    } else {
        0
    }
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_safety_init(
    ctx: *mut laser_bob::FpkLaserSafetyCtx,
    has_aux_gpon_bob: u8,
) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    laser_bob::safety_init(unsafe { &mut *ctx }, has_aux_gpon_bob != 0)
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_safety_set_calib(
    ctx: *mut laser_bob::FpkLaserSafetyCtx,
    bob_slot: u8,
    verified: u8,
) -> i32 {
    if ctx.is_null() {
        return EINVAL;
    }
    laser_bob::safety_set_calib(unsafe { &mut *ctx }, bob_slot, verified != 0)
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_safety_eval(
    ctx: *mut laser_bob::FpkLaserSafetyCtx,
    inp: *const laser_bob::FpkLaserSafetyInput,
    out: *mut laser_bob::FpkLaserSafetyDecision,
) -> i32 {
    if ctx.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    laser_bob::safety_eval(unsafe { &mut *ctx }, unsafe { &*inp }, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_bob_safety_clear(
    ctx: *mut laser_bob::FpkLaserSafetyCtx,
    inp: *const laser_bob::FpkLaserSafetyInput,
) -> i32 {
    if ctx.is_null() || inp.is_null() {
        return EINVAL;
    }
    laser_bob::safety_clear(unsafe { &mut *ctx }, unsafe { &*inp })
}

// ============================================================================
// 5. ITU-T G.988 OMCI CRC-32, GEM/T-CONT/Alloc-ID & `986` VLAN (`omci_gem.rs`)
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_pon_omci_crc32(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len == 0 {
        return 0;
    }
    let bytes = unsafe { slice::from_raw_parts(data, len) };
    omci_gem::omci_crc32(bytes)
}

#[no_mangle]
pub extern "C" fn ferro_pon_omci_crc32_verify(
    pdu: *const u8,
    pdu_len: usize,
    expected_crc: u32,
) -> i32 {
    if pdu.is_null() || pdu_len == 0 {
        return EINVAL;
    }
    let bytes = unsafe { slice::from_raw_parts(pdu, pdu_len) };
    if omci_gem::omci_crc32(bytes) == expected_crc {
        OK
    } else {
        EBADMSG
    }
}

#[no_mangle]
pub extern "C" fn ferro_pon_omci_frame_sign(frame: *mut u8, frame_len: usize) -> i32 {
    if frame.is_null() || frame_len == 0 {
        return EINVAL;
    }
    let bytes = unsafe { slice::from_raw_parts_mut(frame, frame_len) };
    omci_gem::omci_frame_sign(bytes)
}

#[no_mangle]
pub extern "C" fn ferro_pon_omci_frame_verify(frame: *const u8, frame_len: usize) -> i32 {
    if frame.is_null() || frame_len == 0 {
        return EINVAL;
    }
    let bytes = unsafe { slice::from_raw_parts(frame, frame_len) };
    omci_gem::omci_frame_verify(bytes)
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_table_init(tbl: *mut omci_gem::FpkGemTable) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    omci_gem::gem_table_init(unsafe { &mut *tbl })
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_bind_tcont(
    tbl: *mut omci_gem::FpkGemTable,
    tcont_idx: u8,
    alloc_id: u16,
    is_omcc: u8,
    is_gpon: u8,
) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    omci_gem::gem_bind_tcont(
        unsafe { &mut *tbl },
        tcont_idx,
        alloc_id,
        is_omcc != 0,
        is_gpon != 0,
    )
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_unbind_tcont(
    tbl: *mut omci_gem::FpkGemTable,
    tcont_idx: u8,
    force: u8,
) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    omci_gem::gem_unbind_tcont(unsafe { &mut *tbl }, tcont_idx, force != 0)
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_add(
    tbl: *mut omci_gem::FpkGemTable,
    entry: *const omci_gem::FpkGemEntry,
) -> i32 {
    if tbl.is_null() || entry.is_null() {
        return EINVAL;
    }
    omci_gem::gem_add(unsafe { &mut *tbl }, unsafe { &*entry })
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_remove(tbl: *mut omci_gem::FpkGemTable, gem_id: u16) -> i32 {
    if tbl.is_null() {
        return EINVAL;
    }
    omci_gem::gem_remove(unsafe { &mut *tbl }, gem_id)
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_lookup(
    tbl: *const omci_gem::FpkGemTable,
    gem_id: u16,
    out: *mut omci_gem::FpkGemEntry,
) -> i32 {
    if tbl.is_null() || out.is_null() {
        return EINVAL;
    }
    omci_gem::gem_lookup(unsafe { &*tbl }, gem_id, unsafe { &mut *out })
}

#[no_mangle]
pub extern "C" fn ferro_pon_gem_validate_ingress_vlan(
    tbl: *const omci_gem::FpkGemTable,
    inp: *const omci_gem::FpkVlanIngressInput,
    out: *mut omci_gem::FpkVlanIngressDecision,
) -> i32 {
    if tbl.is_null() || inp.is_null() || out.is_null() {
        return EINVAL;
    }
    omci_gem::validate_ingress_vlan(unsafe { &*tbl }, unsafe { &*inp }, unsafe { &mut *out })
}

// ============================================================================
// Comprehensive Unit & State-Machine Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::auto_detect::*;
    use super::laser_bob::*;
    use super::omci_gem::*;
    use super::ploam_fsm::*;
    use super::*;
    use core::mem::MaybeUninit;

    const TEST_SN: [u8; 8] = [b'Z', b'T', b'E', b'G', 0x12, 0x34, 0x56, 0x78];

    fn zero_ploam_ctx() -> FpkPloamCtx {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_ploam_action() -> FpkPloamAction {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_mpcp_ctx() -> FpkMpcpCtx {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_mpcp_action() -> FpkMpcpAction {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_detect_ctx() -> FpkDetectCtx {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_detect_action() -> FpkDetectAction {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_safety_ctx() -> FpkLaserSafetyCtx {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_safety_dec() -> FpkLaserSafetyDecision {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    fn zero_gem_table() -> FpkGemTable {
        unsafe { MaybeUninit::zeroed().assume_init() }
    }

    #[test]
    fn test_gpon_ploam_full_o1_to_o5_o6_popup_and_o7_lock() {
        let mut ctx = zero_ploam_ctx();
        let mut act = zero_ploam_action();
        assert_eq!(ferro_pon_kcore_abi_version(), 1);
        assert_eq!(
            ferro_pon_ploam_init(&mut ctx, FPK_MODE_GPON, TEST_SN.as_ptr(), core::ptr::null()),
            OK
        );
        assert_eq!(ctx.state, FPK_ONU_O1_INITIAL);
        assert_eq!(ctx.tx_enabled, 0);

        // Short optical sync pulse (< 500 us LOS clear hysteresis) stays in O1
        let sync_short = FpkPloamTickInput {
            dt_us: 250,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &sync_short, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O1_INITIAL);

        // Completing 500 us clears LOS & LOF -> GPON enters O2 Standby (TX still OFF!)
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &sync_short, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O2_STANDBY);
        assert_eq!(ctx.tx_enabled, 0);

        // Upstream_Overhead (0x01) -> O3 Serial Number + TX/SN grant armed
        let uo = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_UPSTREAM_OVERHEAD,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: [0; 16],
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &uo, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O3_SERIAL_NUM);
        assert_eq!(ctx.tx_enabled, 1);
        assert_ne!(act.action_flags & FPK_PLOAM_ACT_ENABLE_SN_GRANT, 0);

        // Assign_ONU-ID (0x03) with matching SN -> O4 Ranging, ONU-ID=42
        let mut assign_payload = [0u8; 16];
        assign_payload[0] = 42;
        assign_payload[1..9].copy_from_slice(&TEST_SN);
        let assign = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_ASSIGN_ONU_ID,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: assign_payload,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &assign, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O4_RANGING);
        assert_eq!(ctx.onu_id, 42);
        assert_eq!(ctx.omcc_gem_id, 42);
        assert_eq!(ctx.sn_grant_enabled, 0);

        // Ranging_Time protection path (bit 0 == 1) MUST be ignored (G.984.3 §9.2.3.4 / 738)
        let mut rt_prot = [0u8; 16];
        rt_prot[0] = 0x01;
        rt_prot[1..5].copy_from_slice(&0x0001_2345u32.to_be_bytes());
        let rt_prot_msg = FpkPloamMsg {
            dst_onu_id: 42,
            msg_id: FPK_PLOAM_DS_RANGING_TIME,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: rt_prot,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &rt_prot_msg, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O4_RANGING);

        // Main-path Ranging_Time (bit 0 == 0) -> O5 Operation, EqD programmed, OMCI FIFO init
        let mut rt_main = [0u8; 16];
        rt_main[0] = 0x00;
        rt_main[1..5].copy_from_slice(&0x0004_5678u32.to_be_bytes());
        let rt_main_msg = FpkPloamMsg {
            dst_onu_id: 42,
            msg_id: FPK_PLOAM_DS_RANGING_TIME,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: rt_main,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &rt_main_msg, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O5_OPERATION);
        assert_eq!(ctx.eqd, 0x0004_5678);
        assert_eq!(ctx.omcc_ready, 1);
        assert_ne!(act.action_flags & FPK_PLOAM_ACT_INIT_OMCI_FIFO, 0);

        // Configure_Port-ID (0x0e) updates OMCC GEM ID to 0x123 (291)
        let mut cfg_port = [0u8; 16];
        cfg_port[0] = 0x01; // activate
        cfg_port[1] = (291u16 >> 4) as u8;
        cfg_port[2] = ((291u16 & 0x0f) << 4) as u8;
        let cfg_port_msg = FpkPloamMsg {
            dst_onu_id: 42,
            msg_id: FPK_PLOAM_DS_CONFIGURE_PORT_ID,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: cfg_port,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &cfg_port_msg, &mut act), OK);
        assert_eq!(ctx.omcc_gem_id, 291);
        assert_ne!(act.action_flags & FPK_PLOAM_ACT_INIT_OMCI_FIFO, 0);

        // Dying_Gasp in O5 sends 3 bursts
        assert_eq!(ferro_pon_ploam_trigger_dying_gasp(&mut ctx, &mut act), OK);
        assert_ne!(act.action_flags & FPK_PLOAM_ACT_SEND_DYING_GASP, 0);
        assert_eq!(act.tx_msg_id, FPK_PLOAM_US_GPON_DYING_GASP);
        assert_eq!(act.tx_repeat, 3);

        // Brief LOS glitch (50 us < 100 us LOS assert) does NOT drop O5
        let los_glitch = FpkPloamTickInput {
            dt_us: 50,
            rx_los_raw: 1,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &los_glitch, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O5_OPERATION);

        // Sustained LOS (100 us) enters O6 POPUP while preserving ONU-ID & EqD
        let los_sustained = FpkPloamTickInput {
            dt_us: 100,
            rx_los_raw: 1,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 0,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &los_sustained, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O6_POPUP);
        assert_eq!(ctx.onu_id, 42);
        assert_eq!(ctx.eqd, 0x0004_5678);
        assert_eq!(ctx.tx_enabled, 0);

        // Optical recovers within TO2 (< 100 ms), directed POPUP (0x0c) returns O6 -> O5!
        let recover = FpkPloamTickInput {
            dt_us: 1_000,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &recover, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O6_POPUP);
        let dir_popup = FpkPloamMsg {
            dst_onu_id: 42,
            msg_id: FPK_PLOAM_DS_GPON_POPUP,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: [0; 16],
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &dir_popup, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O5_OPERATION);
        assert_eq!(ctx.tx_enabled, 1);
        assert_eq!(ctx.popup_recovery_cnt, 1);

        // O7 Emergency Stop via Disable_Serial_Number (0x06, ctrl=0xff + own SN)
        let mut dis_payload = [0u8; 16];
        dis_payload[0] = 0xff;
        dis_payload[1..9].copy_from_slice(&TEST_SN);
        let dis_msg = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_DISABLE_SN,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: dis_payload,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &dis_msg, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O7_EMERGENCY_STOP);
        assert_eq!(ctx.emergency_stop, 1);
        assert_eq!(ctx.tx_enabled, 0);
        assert_ne!(act.action_flags & FPK_PLOAM_ACT_FORCE_TX_DISABLE, 0);

        // In O7: ticks, Upstream_Overhead, and Dying_Gasp MUST remain locked with TX disabled!
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &recover, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O7_EMERGENCY_STOP);
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &uo, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O7_EMERGENCY_STOP);
        assert_eq!(ferro_pon_ploam_trigger_dying_gasp(&mut ctx, &mut act), EPERM);
        assert_eq!(act.tx_repeat, 0);

        // Re-enable own SN (0x00) exits O7 -> O1
        dis_payload[0] = 0x00;
        let en_msg = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_DISABLE_SN,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: dis_payload,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &en_msg, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O1_INITIAL);
        assert_eq!(ctx.emergency_stop, 0);
    }

    #[test]
    fn test_xgpon_ploam_o1_o23_o4_o5_to1_to2_and_mic_gate() {
        let mut ctx = zero_ploam_ctx();
        let mut act = zero_ploam_action();
        assert_eq!(
            ferro_pon_ploam_init(&mut ctx, FPK_MODE_XGPON, TEST_SN.as_ptr(), core::ptr::null()),
            OK
        );

        // Sync directly moves XG-PON O1 -> O2-3 Standby (state 3)
        let sync = FpkPloamTickInput {
            dt_us: 1_000,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &sync, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O2_3_STANDBY);
        assert_eq!(ctx.tx_enabled, 1);

        // Assign_ONU-ID (2-byte ID=512 + 8-byte SN) -> O4
        let mut ap = [0u8; 16];
        ap[0..2].copy_from_slice(&512u16.to_be_bytes());
        ap[2..10].copy_from_slice(&TEST_SN);
        let assign = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_XGPON_BCAST,
            msg_id: FPK_PLOAM_DS_ASSIGN_ONU_ID,
            seq_no: 7,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: ap,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &assign, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O4_RANGING);
        assert_eq!(ctx.onu_id, 512);

        // TO1 timeout (10,000 ms) drops O4 -> O1
        let to1_tick = FpkPloamTickInput {
            dt_us: 10_000_000,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &to1_tick, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O1_INITIAL);
        assert_eq!(ctx.ranging_timeout_cnt, 1);

        // Re-sync -> O2-3 -> Assign -> Ranging_Time(abs) -> O5 -> Ranging_Time(rel -100)
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &sync, &mut act), OK);
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &assign, &mut act), OK);
        let mut rt = [0u8; 16];
        rt[0] = 0x01; // absolute EqD
        rt[1..5].copy_from_slice(&50_000u32.to_be_bytes());
        let rt_msg = FpkPloamMsg {
            dst_onu_id: 512,
            msg_id: FPK_PLOAM_DS_RANGING_TIME,
            seq_no: 9,
            mic_ok: 1,
            payload_len: 5,
            _pad: [0; 2],
            payload: rt,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &rt_msg, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O5_OPERATION);
        assert_eq!(ctx.eqd, 50_000);
        assert_eq!(act.ack_seq_no, 9);

        // Relative -100 adjustment in O5
        rt[0] = 0x02; // relative, negative
        rt[1..5].copy_from_slice(&100u32.to_be_bytes());
        let rt_adj = FpkPloamMsg {
            payload: rt,
            seq_no: 10,
            ..rt_msg
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &rt_adj, &mut act), OK);
        assert_eq!(ctx.eqd, 49_900);

        // Disable_Serial_Number with bad MIC MUST be ignored in XG-PON
        let mut dp = [0u8; 16];
        dp[0] = 0x0f; // disable all
        let bad_mic_dis = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_XGPON_BCAST,
            msg_id: FPK_PLOAM_DS_DISABLE_SN,
            seq_no: 11,
            mic_ok: 0,
            payload_len: 9,
            _pad: [0; 2],
            payload: dp,
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut ctx, &bad_mic_dis, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O5_OPERATION);

        // O6 TO2 expiry (100 ms) drops back to O1
        let lods = FpkPloamTickInput {
            dt_us: 1_000,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 1,
            ds_synced: 0,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &lods, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O6_POPUP);
        let to2_exp = FpkPloamTickInput {
            dt_us: 100_000,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 1,
            ds_synced: 0,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut ctx, &to2_exp, &mut act), OK);
        assert_eq!(ctx.state, FPK_ONU_O1_INITIAL);
    }

    #[test]
    fn test_epon_mpcp_discovery_gate_register_nack_and_timeout() {
        let mut ctx = zero_mpcp_ctx();
        let mut act = zero_mpcp_action();
        assert_eq!(ferro_pon_mpcp_init(&mut ctx, FPK_MODE_10GEPON_ASYM), OK);
        assert_eq!(ctx.state, FPK_MPCP_UNREGISTERED);

        // Optical + PCS sync -> WAIT_DISCOVERY
        let ok_tick = FpkMpcpTickInput {
            dt_ms: 100,
            rx_los: 0,
            ds_sync: 1,
            eop_err: 0,
            emergency_stop: 0,
        };
        assert_eq!(ferro_pon_mpcp_tick(&mut ctx, &ok_tick, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_WAIT_DISCOVERY);

        // Discovery GATE -> REGISTERING + TX_REG_REQ
        let dis_gate = FpkMpcpPdu {
            timestamp: 1000,
            grant_start: 1200,
            grant_len: 64,
            opcode: FPK_MPCP_OP_GATE,
            assigned_port: 0,
            sync_time_tq: 32,
            flags: FPK_MPCP_GATE_F_DISCOVERY,
            reg_flag: 0,
            echoed_grants: 0,
            _pad: [0; 3],
        };
        assert_eq!(ferro_pon_mpcp_rx_pdu(&mut ctx, &dis_gate, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_REGISTERING);
        assert_ne!(act.action_flags & FPK_MPCP_ACT_TX_REG_REQ, 0);

        // REGISTER (LLID=0x1001) -> PENDING_ACK + TX_REG_ACK
        let reg_pdu = FpkMpcpPdu {
            timestamp: 2000,
            grant_start: 0,
            grant_len: 0,
            opcode: FPK_MPCP_OP_REGISTER,
            assigned_port: 0x1001,
            sync_time_tq: 64,
            flags: 0,
            reg_flag: FPK_MPCP_REG_F_REREGISTER,
            echoed_grants: 1,
            _pad: [0; 3],
        };
        assert_eq!(ferro_pon_mpcp_rx_pdu(&mut ctx, &reg_pdu, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_PENDING_ACK);
        assert_eq!(ctx.assigned_llid, 0x1001);
        assert_ne!(act.action_flags & FPK_MPCP_ACT_TX_REG_ACK, 0);

        // Confirm ACK -> REGISTERED + datapath enabled
        assert_eq!(ferro_pon_mpcp_confirm_ack(&mut ctx, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_REGISTERED);
        assert_eq!(act.datapath_ready, 1);

        // Normal GATE -> TX_REPORT + resets idle watchdog
        let nor_gate = FpkMpcpPdu {
            flags: 0,
            timestamp: 3000,
            ..dis_gate
        };
        assert_eq!(ferro_pon_mpcp_rx_pdu(&mut ctx, &nor_gate, &mut act), OK);
        assert_ne!(act.action_flags & FPK_MPCP_ACT_TX_REPORT, 0);
        assert_eq!(ctx.rx_norgate_cnt, 1);

        // Dying_Gasp in REGISTERED emits OAM Dying Gasp
        assert_eq!(ferro_pon_mpcp_trigger_dying_gasp(&mut ctx, &mut act), OK);
        assert_eq!(act.dying_gasp_oam, 1);

        // MPCP GATE watchdog timeout (1000 ms) -> WAIT_DISCOVERY + QUIESCE_USCH
        let timeout_tick = FpkMpcpTickInput {
            dt_ms: 1000,
            ..ok_tick
        };
        assert_eq!(ferro_pon_mpcp_tick(&mut ctx, &timeout_tick, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_WAIT_DISCOVERY);
        assert_ne!(act.action_flags & FPK_MPCP_ACT_QUIESCE_USCH, 0);

        // OLT NACK -> SILENCED for 60,000 ms, then SOFT_RESET_EMAC on expiry
        let nack_pdu = FpkMpcpPdu {
            reg_flag: FPK_MPCP_REG_F_NACK,
            ..reg_pdu
        };
        assert_eq!(ferro_pon_mpcp_rx_pdu(&mut ctx, &nack_pdu, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_SILENCED);
        assert_eq!(ctx.silence_rem_ms, 60_000);
        let half_sil = FpkMpcpTickInput {
            dt_ms: 30_000,
            ..ok_tick
        };
        assert_eq!(ferro_pon_mpcp_tick(&mut ctx, &half_sil, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_SILENCED);
        assert_eq!(ferro_pon_mpcp_tick(&mut ctx, &half_sil, &mut act), OK);
        assert_eq!(ctx.state, FPK_MPCP_WAIT_DISCOVERY);
        assert_ne!(act.action_flags & FPK_MPCP_ACT_SOFT_RESET_EMAC, 0);
    }

    #[test]
    fn test_autodetect_cycling_tx_safe_and_warm_reconnect() {
        let mut cfg = FpkDetectConfig::defaults();
        cfg.has_aux_gpon_bob = 1;
        cfg.dwell_ms = 1000;
        cfg.settle_ms = 50;
        cfg.lock_hysteresis_ms = 300;
        cfg.unlock_los_debounce_ms = 500;
        cfg.signal_debounce_ms = 100;

        let mut ctx = zero_detect_ctx();
        let mut act = zero_detect_action();
        assert_eq!(ferro_pon_autodetect_init(&mut ctx, &cfg), OK);
        assert_eq!(ctx.state, FPK_DETECT_NO_SIGNAL);

        // Power window boundary checks (-30.00 .. -4.00 dBm)
        assert_eq!(ferro_pon_autodetect_rx_power_ok(0, -3000, -3000, -400), 1);
        assert_eq!(ferro_pon_autodetect_rx_power_ok(0, -400, -3000, -400), 1);
        assert_eq!(ferro_pon_autodetect_rx_power_ok(0, -3001, -3000, -400), 0);
        assert_eq!(ferro_pon_autodetect_rx_power_ok(0, -399, -3000, -400), 0);
        assert_eq!(ferro_pon_autodetect_rx_power_ok(1, -1800, -3000, -400), 0);

        // Plug in a GPON fiber (-18.50 dBm): deterministic probe order is
        // Xgpon -> TenGEpon -> Gpon -> Epon.
        // TX MUST remain strictly disabled on every single step until GPON locks!
        let gpon_dark_mode = FpkDetectInput {
            dt_ms: 100,
            rx_power_001dbm: -1850,
            rx_los: 0,
            pll_locked: 1,
            cdr_locked: 0,
            ds_frame_sync: 0,
            rx_power_valid: 1,
            emergency_stop: 0,
            _pad: [0; 2],
        };

        // 1. Signal debounce completes -> switches to XGPON (TX disabled + HW reset)
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_dark_mode, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_SWITCHING);
        assert_eq!(act.target_mode, FPK_MODE_XGPON);
        assert_eq!(act.switch_mode, 1);
        assert_eq!(act.hw_reset_required, 1);
        assert_eq!(act.tx_disable_required, 1);
        assert_eq!(act.tx_enable_allowed, 0);
        assert_eq!(act.use_aux_gpon_bob, 0);

        // Settle XGPON -> PROBING, dwell 1000 ms -> switches to 10G-EPON
        let step50 = FpkDetectInput { dt_ms: 50, ..gpon_dark_mode };
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &step50, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_PROBING);
        assert_eq!(act.tx_enable_allowed, 0);

        for _ in 0..10 {
            assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_dark_mode, &mut act), OK);
            assert_eq!(act.tx_enable_allowed, 0);
            assert_eq!(act.tx_disable_required, 1);
        }
        assert_eq!(act.new_state, FPK_DETECT_SWITCHING);
        assert_eq!(act.target_mode, FPK_MODE_10GEPON_ASYM);
        assert_eq!(act.hw_reset_required, 1);

        // Settle 10G-EPON -> PROBING, dwell 1000 ms -> switches to GPON (+ AUX BoB!)
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &step50, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_PROBING);
        for _ in 0..10 {
            assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_dark_mode, &mut act), OK);
            assert_eq!(act.tx_enable_allowed, 0);
        }
        assert_eq!(act.new_state, FPK_DETECT_SWITCHING);
        assert_eq!(act.target_mode, FPK_MODE_GPON);
        assert_eq!(act.use_aux_gpon_bob, 1);
        assert_ne!(act.action_flags & FPK_DETECT_ACT_SELECT_AUX_BOB, 0);

        // Settle GPON -> PROBING
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &step50, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_PROBING);

        // GPON achieves sync, but flaps after 100 ms (anti-flap rejects early lock!)
        let gpon_sync_100 = FpkDetectInput {
            dt_ms: 100,
            cdr_locked: 1,
            ds_frame_sync: 1,
            ..gpon_dark_mode
        };
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_sync_100, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_VERIFYING);
        assert_eq!(act.tx_enable_allowed, 0); // STILL disabled during hysteresis!

        // Flap drops back to PROBING
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_dark_mode, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_PROBING);
        assert_eq!(act.tx_enable_allowed, 0);

        // Sustained GPON sync for 300 ms -> LOCKED + TX enabled!
        for step in 0..3 {
            assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_sync_100, &mut act), OK);
            if step < 2 {
                assert_eq!(act.new_state, FPK_DETECT_VERIFYING);
                assert_eq!(act.tx_enable_allowed, 0);
            }
        }
        assert_eq!(act.new_state, FPK_DETECT_LOCKED);
        assert_eq!(act.locked_mode, FPK_MODE_GPON);
        assert_eq!(act.tx_enable_allowed, 1);
        assert_eq!(ctx.cfg.last_known_good, FPK_MODE_GPON);

        // Short optical glitch (200 ms < 500 ms) stays LOCKED (anti-flap)
        let fiber_dark = FpkDetectInput {
            dt_ms: 200,
            rx_power_001dbm: FPK_DDM_FLOOR_001DBM,
            rx_los: 1,
            pll_locked: 0,
            cdr_locked: 0,
            ds_frame_sync: 0,
            rx_power_valid: 1,
            emergency_stop: 0,
            _pad: [0; 2],
        };
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &fiber_dark, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_LOCKED);

        // Sustained fiber unplug (>= 500 ms total LOS) unlocks -> NO_SIGNAL, TX disabled
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &fiber_dark, &mut act), OK);
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &fiber_dark, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_NO_SIGNAL);
        assert_eq!(act.tx_enable_allowed, 0);
        assert_eq!(act.tx_disable_required, 1);
        assert_ne!(act.action_flags & FPK_DETECT_ACT_UNLOCKED, 0);

        // Replug GPON fiber -> WARM RECONNECT tries GPON FIRST!
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_sync_100, &mut act), OK);
        assert_eq!(act.new_state, FPK_DETECT_SWITCHING);
        assert_eq!(act.target_mode, FPK_MODE_GPON);
        assert_eq!(act.warm_reconnect, 1);
        assert_eq!(act.tx_enable_allowed, 0);

        // Settle + 300 ms sustained sync -> fast LOCKED on GPON again!
        let sync50 = FpkDetectInput { dt_ms: 50, ..gpon_sync_100 };
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &sync50, &mut act), OK);
        for _ in 0..3 {
            assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_sync_100, &mut act), OK);
        }
        assert_eq!(act.new_state, FPK_DETECT_LOCKED);
        assert_eq!(act.locked_mode, FPK_MODE_GPON);
        assert_eq!(ctx.lock_cnt, 2);

        // Pinned mode never switches away even after dwell expires
        assert_eq!(ferro_pon_autodetect_set_mode(&mut ctx, FPK_MODE_EPON, FPK_MODE_AUTO), OK);
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_dark_mode, &mut act), OK);
        assert_eq!(act.target_mode, FPK_MODE_EPON);
        assert_eq!(ferro_pon_autodetect_step(&mut ctx, &step50, &mut act), OK);
        for _ in 0..15 {
            assert_eq!(ferro_pon_autodetect_step(&mut ctx, &gpon_dark_mode, &mut act), OK);
            assert_eq!(act.target_mode, FPK_MODE_EPON);
            assert_eq!(act.tx_enable_allowed, 0);
        }
    }

    #[test]
    fn test_sff8472_integer_log10_exhaustive_accuracy_and_bob_safety_latch() {
        // Exhaustively verify pure-integer 0.1 uW -> 0.01 dBm against f64::log10 across ALL 65,536 inputs!
        assert_eq!(ferro_pon_bob_uw10_to_001dbm(0), -4000);
        let mut max_err = 0i32;
        for raw in 1u16..=u16::MAX {
            let got = ferro_pon_bob_uw10_to_001dbm(raw);
            let exact = (1000.0 * ((raw as f64) * 1e-4).log10()).round() as i32;
            let err = (got - exact).abs();
            if err > max_err {
                max_err = err;
            }
        }
        assert!(max_err <= 1, "integer log10 error exceeded 0.01 dBm: {}", max_err);

        // SFF-8472 raw DDM decode: 45.0 C, 3.300 V, 20.000 mA, +2.00 dBm TX, -18.00 dBm RX
        let mut raw_ddm = [0u8; 10];
        raw_ddm[0..2].copy_from_slice(&(45i16 * 256).to_be_bytes());
        raw_ddm[2..4].copy_from_slice(&33_000u16.to_be_bytes());
        raw_ddm[4..6].copy_from_slice(&10_000u16.to_be_bytes()); // 20,000 uA
        raw_ddm[6..8].copy_from_slice(&15_849u16.to_be_bytes()); // ~+2.00 dBm
        raw_ddm[8..10].copy_from_slice(&158u16.to_be_bytes()); // ~-18.01 dBm
        let mut sample = FpkDdmSample {
            temp_milli_c: 0,
            vcc_mv: 0,
            bias_ua: 0,
            tx_power_001dbm: 0,
            rx_power_001dbm: 0,
            valid: 0,
            tx_dark: 0,
            rx_dark: 0,
            _pad: 0,
        };
        assert_eq!(ferro_pon_bob_decode_ddm(raw_ddm.as_ptr(), 1, &mut sample), OK);
        assert_eq!(sample.valid, 1);
        assert_eq!(sample.temp_milli_c, 45_000);
        assert_eq!(sample.vcc_mv, 3300);
        assert_eq!(sample.bias_ua, 20_000);
        assert!((sample.tx_power_001dbm - 200).abs() <= 1);
        assert!((sample.rx_power_001dbm - (-1801)).abs() <= 1);

        let mut thr = FpkDdmThresholds::defaults();
        assert_eq!(ferro_pon_bob_ddm_thresholds_default(&mut thr), OK);
        let (mut al, mut wn) = (0u32, 0u32);
        assert_eq!(ferro_pon_bob_eval_ddm_alarms(&sample, &thr, &mut al, &mut wn), OK);
        assert_eq!(al, 0);
        assert_eq!(wn, 0);

        // SFF-8472 A0h checksum verification
        let mut a0 = [0u8; 96];
        a0[0] = 0x03; // SFP/BOSA
        a0[20] = b'Z';
        a0[21] = b'T';
        a0[22] = b'E';
        let mut sum_base = 0u8;
        for b in &a0[0..63] {
            sum_base = sum_base.wrapping_add(*b);
        }
        a0[63] = sum_base;
        a0[64] = 0x68;
        let mut sum_ext = 0u8;
        for b in &a0[64..95] {
            sum_ext = sum_ext.wrapping_add(*b);
        }
        a0[95] = sum_ext;
        assert_eq!(ferro_pon_bob_verify_sff_a0(a0.as_ptr(), a0.len()), OK);
        a0[22] ^= 0x01;
        assert_eq!(ferro_pon_bob_verify_sff_a0(a0.as_ptr(), a0.len()), EBADMSG);

        // Dual-BoB Calibration Header + Payload CRC32 verification
        let payload = [0x5au8; 128];
        let mut hdr = FpkBobCalibHeader {
            magic: FPK_BOB_CALIB_MAGIC,
            payload_len: payload.len() as u32,
            payload_crc32: crc32_ieee(&payload),
            flags: 0,
            version: FPK_BOB_CALIB_VERSION,
            min_temp_c: -40,
            max_temp_c: 85,
            max_bias_ma: 90,
            bob_slot: FPK_BOB_SLOT_AUX_GPON,
            chip_type: FPK_BOB_CHIP_GN25L95,
            _pad: [0; 2],
            header_crc32: 0,
        };
        hdr.header_crc32 = calib_header_crc32(&hdr);
        assert_eq!(
            ferro_pon_bob_verify_calib_hdr(&hdr, payload.as_ptr(), payload.len()),
            OK
        );
        let mut bad_payload = payload;
        bad_payload[17] ^= 0x80;
        assert_eq!(
            ferro_pon_bob_verify_calib_hdr(&hdr, bad_payload.as_ptr(), bad_payload.len()),
            EBADMSG
        );

        // Raw 1028B GN28L95/GN25L95 blob verification
        let mut raw_blob = [0xa5u8; FPK_BOB_RAW_GN28_LEN];
        let blob_crc = crc32_ieee(&raw_blob[..1024]);
        raw_blob[1024..1028].copy_from_slice(&blob_crc.to_le_bytes());
        let mut out_crc = 0u32;
        assert_eq!(
            ferro_pon_bob_verify_raw_blob(raw_blob.as_ptr(), raw_blob.len(), &mut out_crc),
            OK
        );
        assert_eq!(out_crc, blob_crc);
        raw_blob[10] ^= 0x01;
        assert_eq!(
            ferro_pon_bob_verify_raw_blob(raw_blob.as_ptr(), raw_blob.len(), &mut out_crc),
            EBADMSG
        );

        // Fail-closed Dual-BoB Laser Safety Latch
        let mut sctx = zero_safety_ctx();
        let mut sdec = zero_safety_dec();
        assert_eq!(ferro_pon_bob_safety_init(&mut sctx, 1), OK);

        let base_inp = FpkLaserSafetyInput {
            ddm: sample,
            tx_burst_stuck_ms: 0,
            pon_mode: FPK_MODE_GPON,
            onu_state: FPK_ONU_O5_OPERATION,
            tx_requested: 1,
            detect_tx_allowed: 1,
            rogue_tx_pin: 0,
            tx_fault_pin: 0,
            ben_expected_off: 0,
            cur_aux_reg6e: 0x40, // Soft TX_DIS initially set
            calib_corrupt_event: 0,
            _pad: [0; 3],
        };

        // Uncalibrated BoB MUST fail closed and keep aux reg 0x6e BIT(6) SET!
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &base_inp, &mut sdec), OK);
        assert_eq!(sdec.tx_allowed, 0);
        assert_eq!(sdec.force_tx_disable, 1);
        assert_ne!(sdec.latched_faults & FPK_SAFETY_F_CALIB_CORRUPT, 0);
        assert_ne!(sdec.aux_reg6e_next & FPK_A2_REG6E_SOFT_TX_DIS_BIT, 0);

        // Verify aux calibration + clear latch -> GPON AUX BoB TX allowed!
        assert_eq!(ferro_pon_bob_safety_set_calib(&mut sctx, FPK_BOB_SLOT_AUX_GPON, 1), OK);
        assert_eq!(ferro_pon_bob_safety_clear(&mut sctx, &base_inp), OK);
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &base_inp, &mut sdec), OK);
        assert_eq!(sdec.tx_allowed, 1);
        assert_eq!(sdec.use_aux_gpon_bob, 1);
        assert_eq!(sdec.aux_tx_enable, 1);
        assert_eq!(sdec.pri_tx_enable, 0);
        assert_eq!(sdec.aux_reg6e_next & FPK_A2_REG6E_SOFT_TX_DIS_BIT, 0);

        // Over-temp (> 85.0 C) trips & latches!
        let mut hot = base_inp;
        hot.ddm.temp_milli_c = 86_000;
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &hot, &mut sdec), OK);
        assert_eq!(sdec.tx_allowed, 0);
        assert_eq!(sdec.aux_tx_enable, 0);
        assert_ne!(sdec.latched_faults & FPK_SAFETY_F_OVER_TEMP, 0);
        assert_ne!(sdec.aux_reg6e_next & FPK_A2_REG6E_SOFT_TX_DIS_BIT, 0);

        // Cooling only to 83.0 C (> 80.0 C hysteresis) MUST stay latched & refuse clear!
        let mut warm83 = base_inp;
        warm83.ddm.temp_milli_c = 83_000;
        assert_eq!(ferro_pon_bob_safety_clear(&mut sctx, &warm83), EBUSY);
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &warm83, &mut sdec), OK);
        assert_eq!(sdec.tx_allowed, 0);

        // Cooling to 79.0 C allows explicit clear
        let mut cool79 = base_inp;
        cool79.ddm.temp_milli_c = 79_000;
        assert_eq!(ferro_pon_bob_safety_clear(&mut sctx, &cool79), OK);
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &cool79, &mut sdec), OK);
        assert_eq!(sdec.tx_allowed, 1);

        // Rogue TX (laser emitting while BEN expected OFF) trips & latches!
        let mut rogue = base_inp;
        rogue.ben_expected_off = 1;
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &rogue, &mut sdec), OK);
        assert_eq!(sdec.tx_allowed, 0);
        assert_ne!(sdec.latched_faults & FPK_SAFETY_F_ROGUE_TX, 0);

        // O7 Emergency Stop trips & refuses clear while in O7
        let mut o7 = base_inp;
        o7.onu_state = FPK_ONU_O7_EMERGENCY_STOP;
        assert_eq!(ferro_pon_bob_safety_eval(&mut sctx, &o7, &mut sdec), OK);
        assert_ne!(sdec.latched_faults & FPK_SAFETY_F_O7_EMERGENCY, 0);
        assert_eq!(ferro_pon_bob_safety_clear(&mut sctx, &o7), EPERM);

        // Dual-BoB RX-dark helper (`738`)
        assert_eq!(ferro_pon_bob_is_rx_dark(0, 0, FPK_A2_REG6E_RX_LOS_BIT), 1);
        assert_eq!(ferro_pon_bob_is_rx_dark(0, 1, FPK_A2_REG6E_RX_LOS_BIT), 0);
    }

    #[test]
    fn test_omci_crc32_golden_vectors_gem_collisions_and_986_vlan_rewrite() {
        // Golden ITU-T G.988 OMCI CRC-32 vector (`738`: ~crc32_be(~0, "123456789"))
        assert_eq!(ferro_pon_omci_crc32(b"123456789".as_ptr(), 9), 0xFC89_1918);
        assert_eq!(
            ferro_pon_omci_crc32_verify(b"123456789".as_ptr(), 9, 0xFC89_1918),
            OK
        );
        assert_eq!(
            ferro_pon_omci_crc32_verify(b"123456789".as_ptr(), 9, 0xFC89_1919),
            EBADMSG
        );

        // Baseline 48B OMCI frame sign & verify + single-bit corruption rejection
        let mut base_frame = [0u8; 48];
        base_frame[0] = 0x00;
        base_frame[1] = 0x01; // TransCorrId
        base_frame[2] = 0x49; // Get request
        base_frame[3] = FPK_OMCI_DEV_BASELINE;
        base_frame[4] = 0x01;
        base_frame[5] = 0x00;
        assert_eq!(ferro_pon_omci_frame_sign(base_frame.as_mut_ptr(), 48), OK);
        assert_eq!(ferro_pon_omci_frame_verify(base_frame.as_ptr(), 48), OK);
        base_frame[12] ^= 0x04;
        assert_eq!(ferro_pon_omci_frame_verify(base_frame.as_ptr(), 48), EBADMSG);

        // Extended 0x0B OMCI frame sign & verify
        let mut ext_frame = [0u8; 34]; // 10 B hdr + 20 B content + 4 B CRC
        ext_frame[3] = FPK_OMCI_DEV_EXTENDED;
        ext_frame[8] = 0x00;
        ext_frame[9] = 20;
        ext_frame[10] = 0xde;
        ext_frame[29] = 0xad;
        assert_eq!(ferro_pon_omci_frame_sign(ext_frame.as_mut_ptr(), 34), OK);
        assert_eq!(ferro_pon_omci_frame_verify(ext_frame.as_ptr(), 34), OK);

        // GEM <-> T-CONT <-> Alloc-ID collision detection
        let mut tbl = zero_gem_table();
        assert_eq!(ferro_pon_gem_table_init(&mut tbl), OK);

        // Bind T-CONT 0 (OMCC) and T-CONT 1 (Alloc-ID 1025)
        assert_eq!(ferro_pon_gem_bind_tcont(&mut tbl, 0, 42, 1, 1), OK);
        assert_eq!(ferro_pon_gem_bind_tcont(&mut tbl, 1, 1025, 0, 1), OK);
        // Duplicate Alloc-ID on different T-CONT -> -EEXIST
        assert_eq!(ferro_pon_gem_bind_tcont(&mut tbl, 2, 1025, 0, 1), EEXIST);
        // Different Alloc-ID on occupied T-CONT -> -EBUSY
        assert_eq!(ferro_pon_gem_bind_tcont(&mut tbl, 1, 1026, 0, 1), EBUSY);
        // Out-of-range T-CONT 64 -> -EINVAL
        assert_eq!(ferro_pon_gem_bind_tcont(&mut tbl, 64, 1027, 0, 1), EINVAL);

        // Add PUSH_ANI flow (untagged -> ANI VID 41) and TRANSLATE flow (UNI 100 -> ANI 200)
        let push_gem = FpkGemEntry {
            gem_id: 256,
            alloc_id: 1025,
            uni_vid: FPK_VLAN_UNTAGGED,
            ani_vid: 41,
            tcont_idx: 1,
            vlan_act: FPK_VLAN_PUSH_ANI,
            pbit_mask: 0xff,
            multicast: 0,
            aes_enable: 1,
            active: 1,
            _pad: [0; 2],
        };
        assert_eq!(ferro_pon_gem_add(&mut tbl, &push_gem), OK);

        // Duplicate GEM ID with different VID -> -EEXIST
        let dup_gem = FpkGemEntry { ani_vid: 42, ..push_gem };
        assert_eq!(ferro_pon_gem_add(&mut tbl, &dup_gem), EEXIST);

        // Conflicting PUSH_ANI wire VID on another GEM -> -EEXIST
        let conflict_push = FpkGemEntry { gem_id: 257, ani_vid: 42, ..push_gem };
        assert_eq!(ferro_pon_gem_add(&mut tbl, &conflict_push), EEXIST);

        // GEM ID > 4095 rejected
        let bad_gem = FpkGemEntry { gem_id: 4096, ..push_gem };
        assert_eq!(ferro_pon_gem_add(&mut tbl, &bad_gem), EINVAL);

        // Add TRANSLATE flow (UNI 100 -> ANI 200) on GEM 258
        let xlate_gem = FpkGemEntry {
            gem_id: 258,
            alloc_id: 1025,
            uni_vid: 100,
            ani_vid: 200,
            tcont_idx: 1,
            vlan_act: FPK_VLAN_TRANSLATE,
            pbit_mask: 0xff,
            multicast: 0,
            aes_enable: 0,
            active: 1,
            _pad: [0; 2],
        };
        assert_eq!(ferro_pon_gem_add(&mut tbl, &xlate_gem), OK);

        // Cannot unbind T-CONT 1 while GEMs reference it (without force)
        assert_eq!(ferro_pon_gem_unbind_tcont(&mut tbl, 1, 0), EBUSY);

        // `986` PON ingress VLAN rewrite validation
        let mut dec = FpkVlanIngressDecision {
            reason_rc: 0,
            gem_id: 0,
            alloc_id: 0,
            wire_vid: 0,
            allowed: 0,
            vlan_act: 0,
            tcont_idx: 0,
            need_reply_rewrite: 0,
            _pad: [0; 2],
        };
        // 1. Not in O5 -> -EAGAIN
        let not_ready = FpkVlanIngressInput {
            ingress_vid: 0,
            epon_llid: 0,
            ingress_tagged: 0,
            pcp: 0,
            onu_state: FPK_ONU_O4_RANGING,
            service_ready: 1,
            is_epon: 0,
            epon_tx_ready: 0,
            np_vlan_enabled: 1,
            np_wan_vlan_enabled: 1,
            is_ipv6: 0,
            v6_vlan_ok: 1,
            host_consumes_wire_vid: 0,
            _pad: 0,
        };
        assert_eq!(
            ferro_pon_gem_validate_ingress_vlan(&tbl, &not_ready, &mut dec),
            EAGAIN
        );

        // 2. Untagged PUSH_ANI with active VID keys -> allowed, wire_vid = 41
        let push_ok = FpkVlanIngressInput {
            onu_state: FPK_ONU_O5_OPERATION,
            ..not_ready
        };
        assert_eq!(
            ferro_pon_gem_validate_ingress_vlan(&tbl, &push_ok, &mut dec),
            OK
        );
        assert_eq!(dec.allowed, 1);
        assert_eq!(dec.gem_id, 256);
        assert_eq!(dec.wire_vid, 41);
        assert_eq!(dec.vlan_act, FPK_VLAN_PUSH_ANI);
        assert_eq!(dec.need_reply_rewrite, 1);

        // 3. PUSH_ANI with IPv6 when !v6_vlan_ok -> -EOPNOTSUPP (`986` gate!)
        let push_v6_denied = FpkVlanIngressInput {
            is_ipv6: 1,
            v6_vlan_ok: 0,
            ..push_ok
        };
        assert_eq!(
            ferro_pon_gem_validate_ingress_vlan(&tbl, &push_v6_denied, &mut dec),
            EOPNOTSUPP
        );

        // 4. TRANSLATE (UNI 100 -> wire_vid 200)
        let xlate_in = FpkVlanIngressInput {
            ingress_tagged: 1,
            ingress_vid: 100,
            ..push_ok
        };
        assert_eq!(
            ferro_pon_gem_validate_ingress_vlan(&tbl, &xlate_in, &mut dec),
            OK
        );
        assert_eq!(dec.gem_id, 258);
        assert_eq!(dec.wire_vid, 200);
        assert_eq!(dec.vlan_act, FPK_VLAN_TRANSLATE);

        // 5. Wire-exact pon.<ani_vid> (VID 200) -> PASS, wire_vid = 0 even with VID keys OFF!
        let wire_exact = FpkVlanIngressInput {
            ingress_tagged: 1,
            ingress_vid: 200,
            np_vlan_enabled: 0,
            np_wan_vlan_enabled: 0,
            ..push_ok
        };
        assert_eq!(
            ferro_pon_gem_validate_ingress_vlan(&tbl, &wire_exact, &mut dec),
            OK
        );
        assert_eq!(dec.allowed, 1);
        assert_eq!(dec.wire_vid, 0);
        assert_eq!(dec.vlan_act, FPK_VLAN_PASS);
        assert_eq!(dec.need_reply_rewrite, 0);

        // Force-unbind T-CONT 1 cascades dependent GEM cleanup
        assert_eq!(ferro_pon_gem_unbind_tcont(&mut tbl, 1, 1), OK);
        assert_eq!(tbl.gem_count, 0);
    }

    #[test]
    fn test_edge_cases_null_ptrs_bcast_popup_epon_vlan_and_full_probe_cycle() {
        // 1. Null-pointer FFI guards return -EINVAL safely
        assert_eq!(ferro_pon_ploam_timers_default(core::ptr::null_mut()), EINVAL);
        assert_eq!(
            ferro_pon_ploam_init(core::ptr::null_mut(), FPK_MODE_GPON, core::ptr::null(), core::ptr::null()),
            EINVAL
        );
        assert_eq!(ferro_pon_mpcp_init(core::ptr::null_mut(), FPK_MODE_EPON), EINVAL);
        assert_eq!(ferro_pon_autodetect_init(core::ptr::null_mut(), core::ptr::null()), EINVAL);
        assert_eq!(ferro_pon_bob_safety_init(core::ptr::null_mut(), 0), EINVAL);
        assert_eq!(ferro_pon_omci_crc32(core::ptr::null(), 10), 0);
        assert_eq!(ferro_pon_gem_table_init(core::ptr::null_mut()), EINVAL);

        // 2. GPON broadcast POPUP (O6 -> O4), Ranging_Adjust, Deactivate, and O5 0x0f no-op
        let mut pctx = zero_ploam_ctx();
        let mut pact = zero_ploam_action();
        assert_eq!(
            ferro_pon_ploam_init(&mut pctx, FPK_MODE_GPON, TEST_SN.as_ptr(), core::ptr::null()),
            OK
        );
        let sync = FpkPloamTickInput {
            dt_us: 600,
            rx_los_raw: 0,
            rx_lof_raw: 0,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut pctx, &sync, &mut pact), OK); // O2
        let uo = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_UPSTREAM_OVERHEAD,
            seq_no: 0,
            mic_ok: 1,
            payload_len: 10,
            _pad: [0; 2],
            payload: [0; 16],
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &uo, &mut pact), OK); // O3
        let mut ap = [0u8; 16];
        ap[0] = 7;
        ap[1..9].copy_from_slice(&TEST_SN);
        let assign = FpkPloamMsg {
            msg_id: FPK_PLOAM_DS_ASSIGN_ONU_ID,
            payload: ap,
            ..uo
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &assign, &mut pact), OK); // O4
        let mut rtp = [0u8; 16];
        rtp[1..5].copy_from_slice(&1000u32.to_be_bytes());
        let rt = FpkPloamMsg {
            dst_onu_id: 7,
            msg_id: FPK_PLOAM_DS_RANGING_TIME,
            payload: rtp,
            ..uo
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &rt, &mut pact), OK); // O5

        // Disable_Serial_Number enable-all (0x0f) in O5 MUST be ignored (`738`)
        let mut en_all = [0u8; 16];
        en_all[0] = 0x0f;
        let en_all_msg = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_DISABLE_SN,
            payload: en_all,
            ..uo
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &en_all_msg, &mut pact), OK);
        assert_eq!(pctx.state, FPK_ONU_O5_OPERATION);

        // Ranging_Adjust (+50 then -20)
        let mut radj = [0u8; 16];
        radj[0] = 0x00;
        radj[1..5].copy_from_slice(&50u32.to_be_bytes());
        let radj_msg = FpkPloamMsg {
            dst_onu_id: 7,
            msg_id: FPK_PLOAM_DS_RANGING_ADJUST,
            payload: radj,
            ..uo
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &radj_msg, &mut pact), OK);
        assert_eq!(pctx.eqd, 1050);
        radj[0] = 0x02;
        radj[1..5].copy_from_slice(&20u32.to_be_bytes());
        assert_eq!(
            ferro_pon_ploam_rx_msg(&mut pctx, &FpkPloamMsg { payload: radj, ..radj_msg }, &mut pact),
            OK
        );
        assert_eq!(pctx.eqd, 1030);

        // LOF debounce (400 us < 500 us stays O5; +100 us enters O6)
        let lof400 = FpkPloamTickInput {
            dt_us: 400,
            rx_los_raw: 0,
            rx_lof_raw: 1,
            rx_lods_raw: 0,
            ds_synced: 1,
        };
        assert_eq!(ferro_pon_ploam_tick(&mut pctx, &lof400, &mut pact), OK);
        assert_eq!(pctx.state, FPK_ONU_O5_OPERATION);
        let lof100 = FpkPloamTickInput { dt_us: 100, ..lof400 };
        assert_eq!(ferro_pon_ploam_tick(&mut pctx, &lof100, &mut pact), OK);
        assert_eq!(pctx.state, FPK_ONU_O6_POPUP);

        // Recover optical + Broadcast POPUP -> O4 Ranging
        assert_eq!(ferro_pon_ploam_tick(&mut pctx, &sync, &mut pact), OK);
        let bcast_popup = FpkPloamMsg {
            dst_onu_id: FPK_ONU_ID_GPON_BCAST,
            msg_id: FPK_PLOAM_DS_GPON_POPUP,
            ..uo
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &bcast_popup, &mut pact), OK);
        assert_eq!(pctx.state, FPK_ONU_O4_RANGING);

        // Deactivate_ONU-ID (0x05) -> O1
        let deact = FpkPloamMsg {
            dst_onu_id: 7,
            msg_id: FPK_PLOAM_DS_DEACTIVATE_ONU_ID,
            ..uo
        };
        assert_eq!(ferro_pon_ploam_rx_msg(&mut pctx, &deact, &mut pact), OK);
        assert_eq!(pctx.state, FPK_ONU_O1_INITIAL);
        assert_eq!(pctx.deactivate_cnt, 1);

        // 3. Full 4-mode auto-detect cycle (Xgpon -> TenGEpon -> Gpon -> Epon -> Xgpon)
        let mut cfg = FpkDetectConfig::defaults();
        cfg.dwell_ms = 200;
        cfg.settle_ms = 20;
        cfg.signal_debounce_ms = 20;
        let mut dctx = zero_detect_ctx();
        let mut dact = zero_detect_action();
        assert_eq!(ferro_pon_autodetect_init(&mut dctx, &cfg), OK);
        let nosync = FpkDetectInput {
            dt_ms: 200,
            rx_power_001dbm: -1500,
            rx_los: 0,
            pll_locked: 1,
            cdr_locked: 0,
            ds_frame_sync: 0,
            rx_power_valid: 1,
            emergency_stop: 0,
            _pad: [0; 2],
        };
        let mut seen = [0u8; 5];
        let mut k = 0usize;
        // Signal debounce triggers first switch -> XGPON
        assert_eq!(ferro_pon_autodetect_step(&mut dctx, &nosync, &mut dact), OK);
        assert_eq!(dact.switch_mode, 1);
        seen[k] = dact.target_mode;
        k += 1;
        while k < 5 {
            // Settle -> PROBING
            assert_eq!(ferro_pon_autodetect_step(&mut dctx, &nosync, &mut dact), OK);
            assert_eq!(dact.new_state, FPK_DETECT_PROBING);
            assert_eq!(dact.tx_enable_allowed, 0);
            // Dwell expires -> SWITCHING to next mode
            assert_eq!(ferro_pon_autodetect_step(&mut dctx, &nosync, &mut dact), OK);
            assert_eq!(dact.new_state, FPK_DETECT_SWITCHING);
            assert_eq!(dact.tx_enable_allowed, 0);
            assert_eq!(dact.hw_reset_required, 1);
            seen[k] = dact.target_mode;
            k += 1;
        }
        assert_eq!(
            seen,
            [
                FPK_MODE_XGPON,
                FPK_MODE_10GEPON_ASYM,
                FPK_MODE_GPON,
                FPK_MODE_EPON,
                FPK_MODE_XGPON
            ]
        );
        assert_eq!(dctx.probe_cycle_cnt, 1);

        // 4. UX3326S 5744B blob + erased 0xff flash rejection
        let mut ux_blob = [0x3cu8; FPK_BOB_RAW_UX3326_LEN];
        let ux_crc = crc32_ieee(&ux_blob[..5740]);
        ux_blob[5740..5744].copy_from_slice(&ux_crc.to_le_bytes());
        assert_eq!(
            ferro_pon_bob_verify_raw_blob(ux_blob.as_ptr(), ux_blob.len(), core::ptr::null_mut()),
            OK
        );
        let blank_blob = [0xffu8; FPK_BOB_RAW_GN28_LEN];
        assert_eq!(
            ferro_pon_bob_verify_raw_blob(blank_blob.as_ptr(), blank_blob.len(), core::ptr::null_mut()),
            EBADMSG
        );

        // 5. EPON VLAN ingress validation + host_consumes_wire_vid rejection
        let mut tbl = zero_gem_table();
        assert_eq!(ferro_pon_gem_table_init(&mut tbl), OK);
        let mut vdec = FpkVlanIngressDecision {
            reason_rc: 0,
            gem_id: 0,
            alloc_id: 0,
            wire_vid: 0,
            allowed: 0,
            vlan_act: 0,
            tcont_idx: 0,
            need_reply_rewrite: 0,
            _pad: [0; 2],
        };
        let epon_in = FpkVlanIngressInput {
            ingress_vid: 100,
            epon_llid: 2,
            ingress_tagged: 1,
            pcp: 0,
            onu_state: FPK_ONU_O5_OPERATION,
            service_ready: 1,
            is_epon: 1,
            epon_tx_ready: 1,
            np_vlan_enabled: 1,
            np_wan_vlan_enabled: 1,
            is_ipv6: 0,
            v6_vlan_ok: 1,
            host_consumes_wire_vid: 0,
            _pad: 0,
        };
        assert_eq!(ferro_pon_gem_validate_ingress_vlan(&tbl, &epon_in, &mut vdec), OK);
        assert_eq!(vdec.gem_id, 2);
        assert_eq!(vdec.tcont_idx, 4);

        // host_consumes_wire_vid == 1 rejects PUSH_ANI with -EOPNOTSUPP
        assert_eq!(ferro_pon_gem_bind_tcont(&mut tbl, 1, 1025, 0, 1), OK);
        let push = FpkGemEntry {
            gem_id: 300,
            alloc_id: 1025,
            uni_vid: FPK_VLAN_UNTAGGED,
            ani_vid: 41,
            tcont_idx: 1,
            vlan_act: FPK_VLAN_PUSH_ANI,
            pbit_mask: 0xff,
            multicast: 0,
            aes_enable: 0,
            active: 1,
            _pad: [0; 2],
        };
        assert_eq!(ferro_pon_gem_add(&mut tbl, &push), OK);
        let host_conflict = FpkVlanIngressInput {
            ingress_vid: 0,
            ingress_tagged: 0,
            is_epon: 0,
            host_consumes_wire_vid: 1,
            ..epon_in
        };
        assert_eq!(
            ferro_pon_gem_validate_ingress_vlan(&tbl, &host_conflict, &mut vdec),
            EOPNOTSUPP
        );
    }
}
