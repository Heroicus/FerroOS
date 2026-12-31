// SPDX-License-Identifier: GPL-2.0-only
//! Kernel-space `#![no_std]` ZX279133 NPU SQM downlink shaper, BDP-tightened
//! ECN PLCR math, sustained elephant classifier, offload binding policy, and
//! optional hardware egress TM planner (`SSCH` + `WOE_SCH`).
//!
//! Strictly `core`-only: zero `std`, zero `alloc`, zero floating-point, zero
//! panicking indexing, and zero 128-bit division libcalls (`__udivti3`).

pub mod egress_tm;
pub mod elephant;
pub mod offload_policy;
pub mod plcr_math;

pub use egress_tm::{
    fnk_sqm_egress_tm_eval_policy, fnk_sqm_egress_tm_resolve_mode, fnk_sqm_ssch_plan_port,
    fnk_sqm_ssch_plan_red_port, fnk_sqm_ssch_plan_red_queue, fnk_sqm_ssch_red_in_max,
    fnk_sqm_woesch_plan_sta, fnk_tcf_is_private_qid, fnk_woesch_write_tighten_first,
    FnkEgressTmPolicy, FnkRedQueueOrig, FnkRedQueuePlan, FnkSschPortPlan, FnkWoeSchStaPlan,
    FNK_RED_HARD_MS, FNK_RED_TARGET_MS, FNK_SSCH_CAP_MASK, FNK_SSCH_CFG_REG, FNK_SSCH_CMD_REG,
    FNK_SSCH_DATA_REG, FNK_SSCH_DONE_REG, FNK_SSCH_FILL_MASK, FNK_SSCH_FILL_TIME_REG,
    FNK_SSCH_PORTS, FNK_SSCH_RATE_CLOCK_DEN, FNK_SSCH_RATE_CLOCK_NUM, FNK_SSCH_RED_BASE_QID,
    FNK_WOE1_WCLK_DEFAULT_HZ, FNK_WOESCH_CAP_MAX, FNK_WOESCH_CAP_MIN, FNK_WOESCH_CFG_REG,
    FNK_WOESCH_CMD_REG, FNK_WOESCH_DATA_REG, FNK_WOESCH_DONE_REG, FNK_WOESCH_FILL_MAX,
    FNK_WOESCH_FILL_MIN, FNK_WOESCH_FILL_TIME_EXPECTED, FNK_WOESCH_FILL_TIME_REG,
};
pub use elephant::{
    fnk_sqm_eval_elephant, fnk_sqm_hi_eval_stage, fnk_sqm_hi_sample_filter,
    fnk_sqm_secondary_mac_contended, FnkElephantAction, FnkElephantDecision, FnkElephantInput,
    FnkHiSampleInput, FnkHiSampleResult, FnkHiStage, FnkHiWindowInput, FNK_ELEPHANT_COOLDOWN_MS,
    FNK_ELEPHANT_DEFAULT_MB, FNK_ELEPHANT_DEFAULT_MIN_DURATION_MS, FNK_ELEPHANT_MAX_MB,
    FNK_ELEPHANT_SECONDARY_MAC_PCT, FNK_HI_HEAVY_MIN_BPS, FNK_HI_HEAVY_RT_PPS, FNK_HI_HOLD_MS,
    FNK_HI_LIGHT_MIN_BPS, FNK_HI_LIGHT_PPS, FNK_HI_LIGHT_RT_PPS, FNK_HI_RT_MAX_PKT_BYTES,
    FNK_PCDN_UL_MIN_BYTES,
};
pub use offload_policy::{
    fnk_sqm_leaf_bt_plcr_calc, fnk_sqm_offload_bind, fnk_sqm_plcr_flow_to_bucket,
    fnk_sqm_reject_cascaded_leaf, fnk_sqm_wifi_wmm_map, FnkDsBtMode, FnkLeafPlcrKind,
    FnkOffloadBindDecision, FnkOffloadBindInput, FnkWifiWmmAc, FNK_FAST23_SQM_CASCADE_4095,
    FNK_FAST23_SQM_PRE_YELLOW, FNK_FAST23_SQM_YELLOW_ECN, FNK_SQM_LEAF_DS_BT_BUCKET,
    FNK_SQM_LEAF_DS_BULK_BUCKET, FNK_SQM_LEAF_PLCR_MAGIC, FNK_WMM_DSCP_AC_BE, FNK_WMM_DSCP_AC_BK,
    FNK_WMM_DSCP_AC_VI, FNK_WMM_DSCP_AC_VO,
};
pub use plcr_math::{
    fnk_sqm_meter_unit_bps, fnk_sqm_plcr4095_calc, fnk_sqm_plcr4095_plan_update, fnk_sqm_plcr_pack,
    fnk_sqm_plcr_unpack, FnkPlcr4095Input, FnkPlcr4095Profile, FnkPlcrLiveState, FnkPlcrRawFields,
    FnkPlcrUpdateAction, FnkPlcrUpdatePlan, FnkWanEncap, FNK_P1376_STOCK_HZ,
    FNK_PLCR_BURST_MAX_RAW, FNK_PLCR_CBS_MAX_BYTES, FNK_PLCR_CBS_MIN_BYTES, FNK_PLCR_CBS_STABLE_PCT,
    FNK_PLCR_CD_MODE_TRTCM, FNK_PLCR_DEADBAND_PCT, FNK_PLCR_DEFAULT_ECN_CIR_PCT,
    FNK_PLCR_DEFAULT_UNIT_BPS, FNK_PLCR_EBS_MAX_BYTES, FNK_PLCR_EBS_MIN_BYTES,
    FNK_PLCR_ECN_CBS_MS, FNK_PLCR_ECN_CIR_PCT_MAX, FNK_PLCR_ECN_CIR_PCT_MIN, FNK_PLCR_ECN_EBS_MS,
    FNK_PLCR_NO_ECN_CBS_MS, FNK_PLCR_TOK_MAX, FNK_SQM_MAX_RATE_KBPS, FNK_WAN_DL_PLCR_ALT_ID,
    FNK_WAN_DL_PLCR_PRIMARY_ID,
};

/// Linux `-errno` status codes (`asm-generic/errno-base.h`, matching `ferro-kcore-abi`).
pub const ERR_OK: i32 = 0;
pub const ERR_EINVAL: i32 = -22;
pub const ERR_ERANGE: i32 = -34;
pub const ERR_EOPNOTSUPP: i32 = -95;

/// Downlink hardware SQM shaping mode (`sqm-npu` `dl_shaper_mode`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkDlShaperMode {
    /// Default: dual-bucket ECN PLCR 4095 with Q0-Q2 hard bypass + autorate v2.
    HybridEcn = 0,
    /// True hardware-queuing egress TM: SSCH (wired LAN) + WOE_SCH (G100S 512M Wi-Fi).
    EgressTm = 1,
    /// PLCR 4095 policing without ECN CE marking (BDP-tightened 15 ms CBS, Q0-Q2 bypass).
    PlcrOnly = 2,
}

impl FnkDlShaperMode {
    /// Converts a raw ABI byte into `FnkDlShaperMode`, returning `None` on invalid values.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::HybridEcn),
            1 => Some(Self::EgressTm),
            2 => Some(Self::PlcrOnly),
            _ => None,
        }
    }
}

/// Clamps `val` into `[lo, hi]` (if `lo > hi`, returns `lo`).
#[inline]
pub(crate) const fn clamp_u32(val: u32, lo: u32, hi: u32) -> u32 {
    if val < lo {
        lo
    } else if val > hi {
        hi
    } else {
        val
    }
}

/// Clamps `val` into `[lo, hi]` (if `lo > hi`, returns `lo`).
#[inline]
pub(crate) const fn clamp_u64(val: u64, lo: u64, hi: u64) -> u64 {
    if val < lo {
        lo
    } else if val > hi {
        hi
    } else {
        val
    }
}

/// Returns `min(a, b)` for `u32`.
#[inline]
pub(crate) const fn min_u32(a: u32, b: u32) -> u32 {
    if a < b {
        a
    } else {
        b
    }
}

/// Returns `max(a, b)` for `u32`.
#[inline]
pub(crate) const fn max_u32(a: u32, b: u32) -> u32 {
    if a > b {
        a
    } else {
        b
    }
}

/// Returns `max(a, b)` for `u64`.
#[inline]
pub(crate) const fn max_u64(a: u64, b: u64) -> u64 {
    if a > b {
        a
    } else {
        b
    }
}

/// Exact integer `floor((a * b) / d)` with full 128-bit intermediate precision
/// and ZERO 128-bit division libcalls (`__udivti3` is never emitted on aarch64).
///
/// Returns `None` if `d == 0` or the quotient exceeds `u64::MAX`.
#[inline]
pub(crate) const fn mul_div_u64(a: u64, b: u64, d: u64) -> Option<u64> {
    if d == 0 {
        return None;
    }
    if let Some(prod) = a.checked_mul(b) {
        return Some(prod / d);
    }
    let prod = (a as u128) * (b as u128);
    let hi = (prod >> 64) as u64;
    let lo = prod as u64;
    if hi >= d {
        return None;
    }
    let mut rem = hi;
    let mut quot = 0u64;
    let mut i = 0u32;
    while i < 64 {
        let carry = rem >> 63;
        rem = (rem << 1) | ((lo >> (63 - i)) & 1);
        quot <<= 1;
        if carry != 0 || rem >= d {
            rem = rem.wrapping_sub(d);
            quot |= 1;
        }
        i += 1;
    }
    Some(quot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mul_div_u64_exact_without_overflow_or_libcall() {
        assert_eq!(mul_div_u64(10, 20, 0), None);
        assert_eq!(mul_div_u64(360_000, 1_058_000, 1_000), Some(380_880_000));
        // Exceeds u64::MAX in intermediate product, fits in u64 quotient.
        let a = u64::MAX - 17;
        let b = 1_000_000_007u64;
        let d = 2_000_000_011u64;
        let expected = ((a as u128 * b as u128) / (d as u128)) as u64;
        assert_eq!(mul_div_u64(a, b, d), Some(expected));
        // Maximum boundary: (u64::MAX * (d - 1)) / d
        assert_eq!(mul_div_u64(u64::MAX, u64::MAX - 1, u64::MAX), Some(u64::MAX - 1));
        // Overflow quotient (> u64::MAX) returns None.
        assert_eq!(mul_div_u64(u64::MAX, 2, 1), None);
    }

    #[test]
    fn dl_shaper_mode_roundtrip() {
        assert_eq!(FnkDlShaperMode::from_u8(0), Some(FnkDlShaperMode::HybridEcn));
        assert_eq!(FnkDlShaperMode::from_u8(1), Some(FnkDlShaperMode::EgressTm));
        assert_eq!(FnkDlShaperMode::from_u8(2), Some(FnkDlShaperMode::PlcrOnly));
        assert_eq!(FnkDlShaperMode::from_u8(3), None);
    }

    #[test]
    fn c_abi_wrappers_validate_null_pointers_and_compute_results() {
        use core::ptr;
        assert_eq!(
            plcr_math::ferro_npu_sqm_plcr4095_calc(ptr::null(), ptr::null_mut()),
            ERR_EINVAL
        );
        assert_eq!(
            plcr_math::ferro_npu_sqm_plcr4095_plan_update(
                ptr::null(),
                ptr::null(),
                1,
                ptr::null_mut()
            ),
            ERR_EINVAL
        );
        assert_eq!(
            offload_policy::ferro_npu_sqm_offload_bind(ptr::null(), ptr::null_mut()),
            ERR_EINVAL
        );
        assert_eq!(
            elephant::ferro_npu_sqm_eval_elephant(ptr::null(), ptr::null_mut()),
            ERR_EINVAL
        );
        assert_eq!(
            elephant::ferro_npu_sqm_hi_sample_filter(ptr::null(), ptr::null_mut()),
            ERR_EINVAL
        );
        assert_eq!(
            egress_tm::ferro_npu_sqm_ssch_plan_port(4, 360_000, 0, 0x400, 0, ptr::null_mut()),
            ERR_EINVAL
        );
        assert_eq!(
            egress_tm::ferro_npu_sqm_ssch_plan_red_queue(
                0,
                0,
                40_000,
                ptr::null(),
                ptr::null_mut()
            ),
            ERR_EINVAL
        );
        assert_eq!(
            egress_tm::ferro_npu_sqm_woesch_plan_sta(25, 360_000, 0, 0x400, 1, ptr::null_mut()),
            ERR_EINVAL
        );

        // Non-null FFI roundtrip for 360M PPPoE, WMM DSCP, and 256M mode fallback.
        let inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        let mut prof = FnkPlcr4095Profile {
            effective_rate_kbps: 0,
            unit_bps: 0,
            pir_wire_bps: 0,
            cir_wire_bps: 0,
            eir_wire_bps: 0,
            cir_tok: 0,
            eir_tok: 0,
            cbs: 0,
            ideal_cbs: 0,
            ebs: 0,
            cd_mode: 0,
            cf_flag: 0,
            cm_flag: 0,
            pkt_sign: 0,
            yellow_ecn: 0,
            cbs_preserved: 0,
            _pad: [0; 2],
            words: [0; 3],
        };
        assert_eq!(plcr_math::ferro_npu_sqm_plcr4095_calc(&inp, &mut prof), ERR_OK);
        assert_eq!(prof.cir_tok, 8_475);
        assert_eq!(prof.eir_tok, 353);
        assert_eq!(prof.cf_flag, 1);
        assert_eq!(prof.cbs, 4_665_600);
        assert_eq!(prof.ebs, 4_860_000);
        assert_eq!(offload_policy::ferro_npu_sqm_wifi_wmm_dscp(6), FNK_WMM_DSCP_AC_BE);
        assert_eq!(offload_policy::ferro_npu_sqm_wifi_wmm_dscp(7), FNK_WMM_DSCP_AC_BK);
        assert_eq!(
            offload_policy::ferro_npu_sqm_reject_cascaded_leaf(0x5351_0002, 6, 1, 1),
            1
        );
        assert_eq!(
            egress_tm::ferro_npu_sqm_egress_tm_resolve_mode(FnkDlShaperMode::EgressTm as u8, 0),
            FnkDlShaperMode::HybridEcn as u8
        );
    }
}
