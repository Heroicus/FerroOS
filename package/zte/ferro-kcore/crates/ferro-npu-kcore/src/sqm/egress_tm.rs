// SPDX-License-Identifier: GPL-2.0-only
//! Optional true hardware-queuing downlink shaper planner (`dl_shaper_mode == EgressTm`):
//! - Wired LAN `SSCH (0x2c000)` per-port shaper (`0..=5`, NEVER Port 8 CPU/OMCI) +
//!   BDP-RED (`hard_ms[8] = [8, 10, 12, 16, 16, 18, 25, 30]`, matching `732` USCH
//!   physics!) for RED queues `320..=367`.
//! - G100S 512M Wi-Fi `WOE_SCH (0x2c800)` per-STA private TCF queue shaper
//!   (`FILL_TIME = 0x400`, RAM 2 `fill[12:0] >= 1` NEVER `0`, RAM 3 `cap[21:0]` =
//!   12 ms BDP), automatically falling back to `HybridEcn` on 256M boards
//!   (`!tcf_available`).

use super::plcr_math::FNK_SQM_MAX_RATE_KBPS;
use super::{
    clamp_u32, clamp_u64, max_u32, min_u32, mul_div_u64, FnkDlShaperMode, ERR_EINVAL,
    ERR_EOPNOTSUPP, ERR_ERANGE, ERR_OK,
};

/// Wired LAN SSCH MMIO register offsets (`340` / `406`).
pub const FNK_SSCH_CFG_REG: u32 = 0x2c000;
pub const FNK_SSCH_CMD_REG: u32 = 0x2c014;
pub const FNK_SSCH_DONE_REG: u32 = 0x2c018;
pub const FNK_SSCH_DATA_REG: u32 = 0x2c01c;
pub const FNK_SSCH_FILL_TIME_REG: u32 = 0x2c028;

/// Physical Ethernet SSCH port slots (`0..=5`: SMAC0..3, XMAC0..1; NEVER Port 8 CPU/OMCI).
pub const FNK_SSCH_PORTS: u8 = 6;
/// First RED queue ID for SSCH ports (`320 + port * 8 + q`, spanning `320..=367`).
pub const FNK_SSCH_RED_BASE_QID: u16 = 320;
/// SSCH register masks and empirical SR1010 clock calibration (`0.768 * woe1-wclk`).
pub const FNK_SSCH_FILL_TIME_MASK: u32 = 0x3_ffff;
pub const FNK_SSCH_FILL_TIME_DEFAULT: u32 = 0x400;
pub const FNK_SSCH_FILL_MASK: u32 = 0x1fff_ffff;
pub const FNK_SSCH_CAP_MASK: u32 = 0x001f_ffff;
pub const FNK_SSCH_RATE_CLOCK_NUM: u64 = 768;
pub const FNK_SSCH_RATE_CLOCK_DEN: u64 = 1_000;

/// Default stock NPPT `woe1-wclk` frequency (`416.667 MHz`).
pub const FNK_WOE1_WCLK_DEFAULT_HZ: u64 = 416_666_667;

/// Wi-Fi `WOE_SCH (0x2c800)` MMIO register offsets & masks (`zx279133-tcf.h` / `778`).
pub const FNK_WOESCH_CFG_REG: u32 = 0x2c800;
pub const FNK_WOESCH_CMD_REG: u32 = 0x2c814;
pub const FNK_WOESCH_DONE_REG: u32 = 0x2c818;
pub const FNK_WOESCH_DATA_REG: u32 = 0x2c81c;
pub const FNK_WOESCH_FILL_TIME_REG: u32 = 0x2c828;
pub const FNK_WOESCH_FILL_TIME_EXPECTED: u32 = 0x400;
/// RAM 2 `fill[12:0]` bounds — `0` is NOT pause in `WOE_SCH`, so `fill >= 1` is an iron invariant.
pub const FNK_WOESCH_FILL_MIN: u32 = 1;
pub const FNK_WOESCH_FILL_MAX: u32 = 0x1fff;
/// RAM 3 `cap[21:0]` bounds (`64 KiB` A-MPDU floor up to 22-bit `0x3f_ffff` hardware ceiling).
pub const FNK_WOESCH_CAP_MIN: u32 = 65_536;
pub const FNK_WOESCH_CAP_MAX: u32 = 0x3f_ffff;
/// Target burst depth for `WOE_SCH` per-STA cap (`12 ms` BDP).
pub const FNK_WOESCH_CAP_BDP_MS: u64 = 12;

/// Per-queue WRED target delay (ms) matching `zx279133-qos.c` (`732`).
pub const FNK_RED_TARGET_MS: [u32; 8] = [4, 5, 6, 12, 12, 15, 25, 25];

/// Per-queue hard admission ceiling delay (ms) matching `732` USCH physics!
pub const FNK_RED_HARD_MS: [u32; 8] = [8, 10, 12, 16, 16, 18, 25, 30];

/// Computed wired LAN `SSCH (0x2c000)` port shaper register plan.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkSschPortPlan {
    pub port: u8,
    pub _pad: u8,
    /// First RED queue ID for this port (`320 + port * 8`, within `320..=360`).
    pub red_base_qid: u16,
    /// Effective calibrated SSCH clock in Hz (`0.768 * woe1-wclk`).
    pub eff_clock_hz: u32,
    /// Programmed `SSCH_FILL_TIME` (`0x2c028`).
    pub fill_time: u32,
    /// Programmed RAM 1 `fill[28:0]`.
    pub fill: u32,
    /// Programmed RAM 2 `cap[20:0]`.
    pub cap: u32,
    /// Achieved nominal shaping rate in kbps.
    pub nominal_kbps: u32,
    /// Per-port shaper enable bit in `SSCH_CFG` (`0x2c000`, `BIT(port + 2)`).
    pub cfg_enable_bit: u32,
}

/// Original OEM RED baseline for one queue (saved prior to applying BDP-RED).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkRedQueueOrig {
    /// Original RAM 4 `max_space` (`0` defaults to `0x0e00`).
    pub max_space: u16,
    pub _pad: u16,
    /// Original RAM 0 output ceiling word (`out_guard[11:0] | out_max[27:12]`).
    pub out_word: u32,
    /// Original RAM 2 input ceiling word (`in_guard[13:0] | in_max[27:14]`).
    pub in_word: u32,
}

/// Computed BDP-RED watermarks and hard admission limits for one SSCH queue (`Q320..=367`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkRedQueuePlan {
    /// Hardware RED queue ID (`320..=367`).
    pub rqid: u16,
    pub green_th0: u16,
    pub green_th1: u16,
    pub yellow_th0: u16,
    pub yellow_th1: u16,
    /// Computed DDR packet ceiling (`q_out_max` in RAM 0 `[27:12]`).
    pub ddr_out_max: u16,
    /// Computed 256 B SRAM cell ceiling (`q_in_max` in RAM 2 `[27:14]`).
    pub sram_in_max: u16,
    pub _pad: u16,
    /// Packed RAM 0 word (`orig_out[31:28] | q_out_max[27:12] | q_out_guard[11:0]`).
    pub out_word: u32,
    /// Packed RAM 2 word (`orig_in[31:28] | q_in_max[27:14] | q_in_guard[13:0]`).
    pub in_word: u32,
}

/// Computed G100S 512M Wi-Fi `WOE_SCH (0x2c800)` per-STA private queue shaper plan.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkWoeSchStaPlan {
    /// Private TCF queue ID (`25..=63` or `65..=191`).
    pub qid: u16,
    pub _pad: u16,
    /// Expected `WOE_SCH_FILL_TIME` (`0x400`).
    pub fill_time: u32,
    /// RAM 2 `fill[12:0]` (strictly `1..=0x1fff`, NEVER `0`!).
    pub fill: u32,
    /// RAM 3 `cap[21:0]` (`12 ms` BDP clamped `[65_536, 0x3f_ffff]`).
    pub cap: u32,
    /// Achieved nominal rate in kbps for `(fill, fill_time, wclk_hz)`.
    pub nominal_kbps: u32,
    /// Indirect command word for RAM 2 write (`qid | (2 << 22)`).
    pub cmd_write_fill: u32,
    /// Indirect command word for RAM 3 write (`qid | (3 << 22)`).
    pub cmd_write_cap: u32,
}

/// High-level egress TM policy evaluation (including 256M `!tcf_available` fallback).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkEgressTmPolicy {
    pub requested_mode: FnkDlShaperMode,
    pub effective_mode: FnkDlShaperMode,
    pub fallback_to_hybrid_ecn: bool,
    pub use_wired_ssch: bool,
    pub use_wifi_woesch: bool,
    pub _pad: [u8; 3],
}

/// Returns `true` iff `qid` is a valid private per-STA TCF queue (`zx133_tcf_private_qid`).
/// Excludes multicast QIDs `24` and `64` and out-of-range queues.
#[inline]
pub const fn fnk_tcf_is_private_qid(qid: u16) -> bool {
    (qid >= 25 && qid <= 63) || (qid >= 65 && qid <= 191)
}

/// Resolves the effective downlink shaping mode; on 256M boards (`!tcf_available`),
/// `EgressTm` automatically falls back to `HybridEcn`.
#[inline]
pub const fn fnk_sqm_egress_tm_resolve_mode(
    requested: FnkDlShaperMode,
    tcf_available: bool,
) -> FnkDlShaperMode {
    if matches!(requested, FnkDlShaperMode::EgressTm) && !tcf_available {
        FnkDlShaperMode::HybridEcn
    } else {
        requested
    }
}

/// Evaluates whether wired SSCH and/or Wi-Fi WOE_SCH should be programmed for
/// the requested mode and board capabilities.
#[inline]
pub const fn fnk_sqm_egress_tm_eval_policy(
    requested: FnkDlShaperMode,
    tcf_available: bool,
    has_wifi_clients: bool,
) -> FnkEgressTmPolicy {
    // When Wi-Fi clients exist (or globally on 256M boards without TCF), EgressTm
    // cannot queue-shape Wi-Fi via WOE_SCH, so it auto-falls back to HybridEcn.
    let need_fallback = matches!(requested, FnkDlShaperMode::EgressTm) && !tcf_available;
    let effective_mode = if need_fallback {
        FnkDlShaperMode::HybridEcn
    } else {
        requested
    };
    let egress_active = matches!(effective_mode, FnkDlShaperMode::EgressTm);
    FnkEgressTmPolicy {
        requested_mode: requested,
        effective_mode,
        fallback_to_hybrid_ecn: need_fallback,
        use_wired_ssch: egress_active,
        use_wifi_woesch: egress_active && tcf_available && has_wifi_clients,
        _pad: [0; 3],
    }
}

/// Returns per-port RAM 2 SRAM `in_max` ceiling (`zx279133_qos_red_in_max` in patch `425`).
#[inline]
pub const fn fnk_sqm_ssch_red_in_max(port: u8) -> u32 {
    if port < 5 {
        0x0200
    } else if port == 5 {
        0x0400
    } else {
        0x0834
    }
}

/// Computes default SSCH burst cap from `fill` (`zx279133_qos_cap` in patch `360`).
#[inline]
const fn ssch_default_cap(fill: u32) -> u32 {
    if fill <= 128 {
        16_000
    } else if fill <= 256 {
        32_000
    } else if fill <= 512 {
        64_000
    } else if fill <= 1_024 {
        128_000
    } else if fill <= 2_048 {
        200_000
    } else {
        clamp_u32(fill >> 8, 200_000, FNK_SSCH_CAP_MASK)
    }
}

/// Plans wired LAN `SSCH (0x2c000)` per-port shaper parameters (`port in 0..=5`).
///
/// Strictly rejects `port >= 6` (protecting SSCH Port 8 CPU/OMCI queues).
pub fn fnk_sqm_ssch_plan_port(
    port: u8,
    rate_kbps: u32,
    wclk_hz: u64,
    fill_time: u32,
    cap_override: u32,
) -> Result<FnkSschPortPlan, i32> {
    if port >= FNK_SSCH_PORTS
        || rate_kbps == 0
        || rate_kbps > FNK_SQM_MAX_RATE_KBPS
        || fill_time > FNK_SSCH_FILL_TIME_MASK
        || cap_override > FNK_SSCH_CAP_MASK
    {
        return Err(ERR_EINVAL);
    }

    let raw_wclk = if wclk_hz == 0 {
        FNK_WOE1_WCLK_DEFAULT_HZ
    } else {
        wclk_hz
    };
    let eff_clock = match mul_div_u64(raw_wclk, FNK_SSCH_RATE_CLOCK_NUM, FNK_SSCH_RATE_CLOCK_DEN) {
        Some(c) if c > 0 && c <= u32::MAX as u64 => c,
        _ => return Err(ERR_ERANGE),
    };

    let ft = if fill_time == 0 {
        FNK_SSCH_FILL_TIME_DEFAULT
    } else {
        fill_time
    };
    let interval = 32_000u64 * ((ft as u64) + 1);
    let fill_u64 = match mul_div_u64(interval, rate_kbps as u64, eff_clock) {
        Some(v) if v >= 1 && v <= FNK_SSCH_FILL_MASK as u64 => v,
        _ => return Err(ERR_ERANGE),
    };
    let fill = fill_u64 as u32;
    let nominal_kbps = match mul_div_u64(fill_u64, eff_clock, interval) {
        Some(v) if v <= u32::MAX as u64 => v as u32,
        _ => return Err(ERR_ERANGE),
    };
    let cap = if cap_override != 0 {
        cap_override
    } else {
        ssch_default_cap(fill)
    };

    Ok(FnkSschPortPlan {
        port,
        _pad: 0,
        red_base_qid: FNK_SSCH_RED_BASE_QID + (port as u16) * 8,
        eff_clock_hz: eff_clock as u32,
        fill_time: ft,
        fill,
        cap,
        nominal_kbps,
        cfg_enable_bit: 1u32 << ((port as u32) + 2),
    })
}

/// Plans BDP-RED watermarks (RAM 4) and hard admission limits (RAM 0 DDR pkts +
/// RAM 2 256 B SRAM cells) for one wired LAN SSCH queue (`rqid` in `320..=367`).
///
/// Exact match to `zx279133_qos_red_apply()` in `732-net-zx279133-sqm-pon-shaper-red-ctrl-q0.patch`
/// using `hard_ms[8] = [8, 10, 12, 16, 16, 18, 25, 30]`.
pub fn fnk_sqm_ssch_plan_red_queue(
    port: u8,
    queue: u8,
    rate_kbps: u32,
    orig: &FnkRedQueueOrig,
) -> Result<FnkRedQueuePlan, i32> {
    if port >= FNK_SSCH_PORTS || queue >= 8 || rate_kbps == 0 || rate_kbps > FNK_SQM_MAX_RATE_KBPS {
        return Err(ERR_EINVAL);
    }

    let q_idx = queue as usize;
    let target_ms = match FNK_RED_TARGET_MS.get(q_idx) {
        Some(&v) => v as u64,
        None => return Err(ERR_EINVAL),
    };
    let hard_ms = match FNK_RED_HARD_MS.get(q_idx) {
        Some(&v) => v as u64,
        None => return Err(ERR_EINVAL),
    };

    let rqid = FNK_SSCH_RED_BASE_QID + (port as u16) * 8 + (queue as u16);
    let in_max_cap = fnk_sqm_ssch_red_in_max(port);

    // RAM 4 WRED green/yellow thresholds (256-byte cell blocks).
    let bdp_bytes = ((rate_kbps as u64) * target_ms) / 8;
    let raw_blocks = (bdp_bytes + 255) / 256;
    let orig_space = if orig.max_space != 0 {
        orig.max_space as u32
    } else {
        0x0e00
    };
    let max_blocks = min_u32(orig_space, in_max_cap);
    let min_blocks = min_u32(64, max_blocks);
    let blocks = clamp_u64(raw_blocks, min_blocks as u64, max_blocks as u64) as u32;
    let green_th0 = clamp_u32((blocks * 3) / 4, min_u32(32, blocks), blocks) as u16;
    let green_th1 = blocks as u16;

    // RAM 0 (DDR BMU 1-pkt buffers) + RAM 2 (256 B SRAM cells) hard BDP ceilings.
    let orig_out_guard = orig.out_word & 0x0000_0fff;
    let orig_out_max = (orig.out_word >> 12) & 0x0000_ffff;
    let orig_in_guard = orig.in_word & 0x0000_3fff;
    let orig_in_max = (orig.in_word >> 14) & 0x0000_3fff;

    let hard_bytes = ((rate_kbps as u64) * hard_ms) / 8;
    let mut q_in_max = orig_in_max;
    let mut q_in_guard = orig_in_guard;
    let mut q_out_max = orig_out_max;
    let mut q_out_guard = orig_out_guard;

    if orig_in_max != 0 {
        let sram_cells = ((hard_bytes / 4) + 255) / 256;
        let min_in = min_u32(16, orig_in_max);
        q_in_max = clamp_u64(sram_cells, min_in as u64, orig_in_max as u64) as u32;
        q_in_guard = min_u32(orig_in_guard, max_u32(q_in_max / 2, 1));
    }
    if orig_out_max != 0 {
        let sram_used = (q_in_max as u64) * 256;
        let ddr_bytes = hard_bytes.saturating_sub(sram_used);
        let ddr_pkts = (ddr_bytes + 1_499) / 1_500;
        let min_out = min_u32(12, orig_out_max);
        q_out_max = clamp_u64(ddr_pkts, min_out as u64, orig_out_max as u64) as u32;
        q_out_guard = min_u32(orig_out_guard, max_u32(q_out_max / 2, 1));
    }

    let out_word =
        (orig.out_word & !0x0fff_ffff) | (q_out_guard & 0x0fff) | ((q_out_max & 0xffff) << 12);
    let in_word =
        (orig.in_word & !0x0fff_ffff) | (q_in_guard & 0x3fff) | ((q_in_max & 0x3fff) << 14);

    Ok(FnkRedQueuePlan {
        rqid,
        green_th0,
        green_th1,
        yellow_th0: green_th0,
        yellow_th1: green_th1,
        ddr_out_max: q_out_max as u16,
        sram_in_max: q_in_max as u16,
        _pad: 0,
        out_word,
        in_word,
    })
}

/// Plans all 8 BDP-RED queues (`Q0..=Q7`, `rqid = 320 + port * 8 + q`) for a
/// wired LAN SSCH port directly into caller-owned storage (small stack frame!).
pub fn fnk_sqm_ssch_plan_red_port(
    port: u8,
    rate_kbps: u32,
    orig: &[FnkRedQueueOrig; 8],
    out: &mut [FnkRedQueuePlan; 8],
) -> i32 {
    let mut q = 0usize;
    while q < 8 {
        let orig_q = match orig.get(q) {
            Some(v) => v,
            None => return ERR_EINVAL,
        };
        let plan_q = match fnk_sqm_ssch_plan_red_queue(port, q as u8, rate_kbps, orig_q) {
            Ok(p) => p,
            Err(rc) => return rc,
        };
        if let Some(dst) = out.get_mut(q) {
            *dst = plan_q;
        } else {
            return ERR_EINVAL;
        }
        q += 1;
    }
    ERR_OK
}

/// Plans G100S 512M Wi-Fi `WOE_SCH (0x2c800)` per-STA private queue shaper parameters.
///
/// - Auto-rejects with `-EOPNOTSUPP` when `!tcf_available` (256M boards -> fall back to `HybridEcn`).
/// - Validates private STA TCF queue ID (`25..=63` or `65..=191`) and `FILL_TIME == 0x400`.
/// - Guarantees RAM 2 `fill[12:0]` is strictly in `1..=0x1fff` (NEVER `0`!).
/// - Sizes RAM 3 `cap[21:0]` to `12 ms` BDP clamped `[65_536, 0x3f_ffff]`.
pub fn fnk_sqm_woesch_plan_sta(
    qid: u16,
    rate_kbps: u32,
    wclk_hz: u64,
    fill_time: u32,
    tcf_available: bool,
) -> Result<FnkWoeSchStaPlan, i32> {
    if !tcf_available {
        return Err(ERR_EOPNOTSUPP);
    }
    if !fnk_tcf_is_private_qid(qid) || rate_kbps == 0 || rate_kbps > FNK_SQM_MAX_RATE_KBPS {
        return Err(ERR_EINVAL);
    }
    let ft = if fill_time == 0 {
        FNK_WOESCH_FILL_TIME_EXPECTED
    } else if fill_time == FNK_WOESCH_FILL_TIME_EXPECTED {
        fill_time
    } else {
        return Err(ERR_EOPNOTSUPP);
    };

    let raw_wclk = if wclk_hz == 0 {
        FNK_WOE1_WCLK_DEFAULT_HZ
    } else {
        wclk_hz
    };
    if raw_wclk == 0 {
        return Err(ERR_EINVAL);
    }

    // WOE_SCH RAM 2 fill[12:0] is whole bytes per (FILL_TIME + 1) wclk tick:
    // bytes_per_sec = rate_kbps * 125; ticks_per_sec = raw_wclk / (ft + 1).
    let interval_bytes = 125u64 * ((ft as u64) + 1);
    let fill_raw = match mul_div_u64(interval_bytes, rate_kbps as u64, raw_wclk) {
        Some(v) => v,
        None => return Err(ERR_ERANGE),
    };
    let fill = clamp_u64(
        fill_raw,
        FNK_WOESCH_FILL_MIN as u64,
        FNK_WOESCH_FILL_MAX as u64,
    ) as u32;

    let nominal_kbps = match mul_div_u64(fill as u64, raw_wclk, interval_bytes) {
        Some(v) if v <= u32::MAX as u64 => v as u32,
        _ => return Err(ERR_ERANGE),
    };

    // RAM 3 cap[21:0] = 12 ms BDP clamped [65_536, 0x3f_ffff].
    let cap_12ms = ((rate_kbps as u64) * FNK_WOESCH_CAP_BDP_MS) / 8;
    let cap = clamp_u64(
        cap_12ms,
        FNK_WOESCH_CAP_MIN as u64,
        FNK_WOESCH_CAP_MAX as u64,
    ) as u32;

    Ok(FnkWoeSchStaPlan {
        qid,
        _pad: 0,
        fill_time: ft,
        fill,
        cap,
        nominal_kbps,
        cmd_write_fill: (qid as u32) | (2u32 << 22),
        cmd_write_cap: (qid as u32) | (3u32 << 22),
    })
}

/// Returns `true` when RAM 2 (`fill`) must be written BEFORE RAM 3 (`cap`)
/// (`tighten` order from `zx133_tcf_shape_write` in `zx279133-tcf.h`).
#[inline]
pub const fn fnk_woesch_write_tighten_first(old_fill: u32, new_fill: u32) -> bool {
    new_fill <= old_fill
}

/// C-ABI export: resolve effective downlink shaper mode (256M `!tcf_available` -> `HybridEcn`).
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_egress_tm_resolve_mode(requested: u8, tcf_available: u8) -> u8 {
    let req = match FnkDlShaperMode::from_u8(requested) {
        Some(m) => m,
        None => FnkDlShaperMode::HybridEcn,
    };
    fnk_sqm_egress_tm_resolve_mode(req, tcf_available != 0) as u8
}

/// C-ABI export: plan wired LAN `SSCH (0x2c000)` port shaper.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_ssch_plan_port(
    port: u8,
    rate_kbps: u32,
    wclk_hz: u64,
    fill_time: u32,
    cap_override: u32,
    out: *mut FnkSschPortPlan,
) -> i32 {
    if out.is_null() {
        return ERR_EINVAL;
    }
    match fnk_sqm_ssch_plan_port(port, rate_kbps, wclk_hz, fill_time, cap_override) {
        Ok(plan) => {
            unsafe {
                *out = plan;
            }
            ERR_OK
        }
        Err(rc) => rc,
    }
}

/// C-ABI export: plan BDP-RED watermarks and hard limits for one SSCH queue (`Q320..=367`).
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_ssch_plan_red_queue(
    port: u8,
    queue: u8,
    rate_kbps: u32,
    orig: *const FnkRedQueueOrig,
    out: *mut FnkRedQueuePlan,
) -> i32 {
    if orig.is_null() || out.is_null() {
        return ERR_EINVAL;
    }
    let orig_ref = unsafe { &*orig };
    match fnk_sqm_ssch_plan_red_queue(port, queue, rate_kbps, orig_ref) {
        Ok(plan) => {
            unsafe {
                *out = plan;
            }
            ERR_OK
        }
        Err(rc) => rc,
    }
}

/// C-ABI export: plan G100S 512M Wi-Fi `WOE_SCH (0x2c800)` per-STA queue shaper.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_woesch_plan_sta(
    qid: u16,
    rate_kbps: u32,
    wclk_hz: u64,
    fill_time: u32,
    tcf_available: u8,
    out: *mut FnkWoeSchStaPlan,
) -> i32 {
    if out.is_null() {
        return ERR_EINVAL;
    }
    match fnk_sqm_woesch_plan_sta(qid, rate_kbps, wclk_hz, fill_time, tcf_available != 0) {
        Ok(plan) => {
            unsafe {
                *out = plan;
            }
            ERR_OK
        }
        Err(rc) => rc,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssch_wired_lan_port_plan_and_port8_protection() {
        // Port 4 (XMAC0) at 360 Mbps, stock 416.667 MHz wclk, FILL_TIME = 0x400.
        let p = fnk_sqm_ssch_plan_port(4, 360_000, 0, 0x400, 0).unwrap();
        assert_eq!(p.port, 4);
        assert_eq!(p.red_base_qid, 352);
        assert_eq!(p.eff_clock_hz, 320_000_000);
        assert_eq!(p.fill, 36_900);
        assert_eq!(p.nominal_kbps, 360_000);
        assert_eq!(p.cap, 200_000);
        assert_eq!(p.cfg_enable_bit, 1 << 6);

        // 10 Gbps overflow safety on SSCH port 5 (XMAC1).
        let p10 = fnk_sqm_ssch_plan_port(5, 10_000_000, 0, 0x400, 0).unwrap();
        assert_eq!(p10.red_base_qid, 360);
        assert_eq!(p10.fill, 1_025_000);
        assert!(p10.fill <= FNK_SSCH_FILL_MASK);
        assert_eq!(p10.nominal_kbps, 10_000_000);

        // Strictly forbid touching Port 6 (PON) or Port 8 (CPU/OMCI)!
        assert_eq!(fnk_sqm_ssch_plan_port(6, 360_000, 0, 0x400, 0), Err(ERR_EINVAL));
        assert_eq!(fnk_sqm_ssch_plan_port(8, 360_000, 0, 0x400, 0), Err(ERR_EINVAL));
    }

    #[test]
    fn ssch_bdp_red_q320_to_367_matches_patch_732_hard_ms_physics() {
        assert_eq!(FNK_RED_HARD_MS, [8, 10, 12, 16, 16, 18, 25, 30]);

        // OEM baseline for wired LAN port (out_max=3072 pkts, out_guard=1024, in_max=512, in_guard=256).
        let oem_orig = FnkRedQueueOrig {
            max_space: 0x0e00,
            _pad: 0,
            out_word: (0xa000_0000) | (3072 << 12) | 1024,
            in_word: (0x5000_0000) | (512 << 14) | 256,
        };

        // Port 0 covers Q320..=327; Port 5 covers Q360..=367.
        let orig_all = [oem_orig; 8];
        let mut out0 = [FnkRedQueuePlan {
            rqid: 0,
            green_th0: 0,
            green_th1: 0,
            yellow_th0: 0,
            yellow_th1: 0,
            ddr_out_max: 0,
            sram_in_max: 0,
            _pad: 0,
            out_word: 0,
            in_word: 0,
        }; 8];
        assert_eq!(fnk_sqm_ssch_plan_red_port(0, 40_000, &orig_all, &mut out0), ERR_OK);
        assert_eq!(out0[0].rqid, 320);
        assert_eq!(out0[7].rqid, 327);

        // At 40 Mbps:
        // Q0 (hard_ms = 8): hard_bytes = 40_000 * 8 / 8 = 40_000 B
        //   sram_cells = (10_000 + 255) / 256 = 40 -> sram_used = 10_240 B
        //   ddr_bytes = 29_760 -> ddr_pkts = (29_760 + 1499) / 1500 = 20
        assert_eq!(out0[0].sram_in_max, 40);
        assert_eq!(out0[0].ddr_out_max, 20);
        // Preserve upper 4 OEM bits [31:28].
        assert_eq!(out0[0].out_word & 0xf000_0000, 0xa000_0000);
        assert_eq!(out0[0].in_word & 0xf000_0000, 0x5000_0000);

        // Q3 (hard_ms = 16): hard_bytes = 80_000 B
        //   sram_cells = (20_000 + 255) / 256 = 79 -> sram_used = 20_224 B
        //   ddr_bytes = 59_776 -> ddr_pkts = (59_776 + 1499) / 1500 = 40
        assert_eq!(out0[3].sram_in_max, 79);
        assert_eq!(out0[3].ddr_out_max, 40);
        // Monotonic hard ceiling across Q0..Q7.
        assert!(out0[0].ddr_out_max < out0[3].ddr_out_max);
        assert!(out0[3].ddr_out_max < out0[7].ddr_out_max);

        // Port 5 last queue is Q367.
        let q367 = fnk_sqm_ssch_plan_red_queue(5, 7, 360_000, &oem_orig).unwrap();
        assert_eq!(q367.rqid, 367);
    }

    #[test]
    fn woesch_wifi_sta_fill_ge_1_12ms_cap_and_256m_fallback() {
        // 256M board (`!tcf_available`) auto-falls back from EgressTm to HybridEcn!
        assert_eq!(
            fnk_sqm_egress_tm_resolve_mode(FnkDlShaperMode::EgressTm, false),
            FnkDlShaperMode::HybridEcn
        );
        let pol_256m = fnk_sqm_egress_tm_eval_policy(FnkDlShaperMode::EgressTm, false, true);
        assert_eq!(pol_256m.effective_mode, FnkDlShaperMode::HybridEcn);
        assert!(pol_256m.fallback_to_hybrid_ecn);
        assert!(!pol_256m.use_wifi_woesch);
        assert_eq!(
            fnk_sqm_woesch_plan_sta(25, 360_000, 0, 0x400, false),
            Err(ERR_EOPNOTSUPP)
        );

        // G100S 512M (`tcf_available == true`) stays in EgressTm.
        let pol_512m = fnk_sqm_egress_tm_eval_policy(FnkDlShaperMode::EgressTm, true, true);
        assert_eq!(pol_512m.effective_mode, FnkDlShaperMode::EgressTm);
        assert!(!pol_512m.fallback_to_hybrid_ecn);
        assert!(pol_512m.use_wired_ssch);
        assert!(pol_512m.use_wifi_woesch);

        // 360 Mbps on private STA QID 25: fill = 110 (>= 1, <= 0x1fff), cap = 12 ms = 540_000 B.
        let sta = fnk_sqm_woesch_plan_sta(25, 360_000, 0, 0x400, true).unwrap();
        assert_eq!(sta.qid, 25);
        assert_eq!(sta.fill_time, 0x400);
        assert_eq!(sta.fill, 110);
        assert_eq!(sta.cap, 540_000);
        assert!(sta.fill >= FNK_WOESCH_FILL_MIN && sta.fill <= FNK_WOESCH_FILL_MAX);
        assert!(sta.cap <= FNK_WOESCH_CAP_MAX);
        assert_eq!(sta.cmd_write_fill, 25 | (2 << 22));
        assert_eq!(sta.cmd_write_cap, 25 | (3 << 22));

        // Ultra-low rate (100 kbps) MUST NEVER emit fill = 0 (iron invariant: fill >= 1!).
        let low = fnk_sqm_woesch_plan_sta(65, 100, 0, 0x400, true).unwrap();
        assert_eq!(low.fill, 1);
        assert_eq!(low.cap, FNK_WOESCH_CAP_MIN);

        // 10 Gbps clamps cap cleanly inside 22-bit RAM 3 cap[21:0] without overflow.
        let hi = fnk_sqm_woesch_plan_sta(191, 10_000_000, 0, 0x400, true).unwrap();
        assert_eq!(hi.fill, 3_074);
        assert!(hi.fill <= FNK_WOESCH_FILL_MAX);
        assert_eq!(hi.cap, FNK_WOESCH_CAP_MAX);

        // Multicast QIDs (24, 64) and wrong FILL_TIME are rejected.
        assert_eq!(fnk_sqm_woesch_plan_sta(24, 360_000, 0, 0x400, true), Err(ERR_EINVAL));
        assert_eq!(fnk_sqm_woesch_plan_sta(64, 360_000, 0, 0x400, true), Err(ERR_EINVAL));
        assert_eq!(fnk_sqm_woesch_plan_sta(25, 360_000, 0, 0x200, true), Err(ERR_EOPNOTSUPP));
        assert!(fnk_woesch_write_tighten_first(200, 110));
        assert!(!fnk_woesch_write_tighten_first(110, 200));
    }
}
