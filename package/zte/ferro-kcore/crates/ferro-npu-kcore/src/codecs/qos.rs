// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact ZX279133 / ZX279132 QoS hardware register & table codecs:
//! - PLCR 3-word profile encoder/decoder (`340`) with cross-word `cbs`/`ebs` split
//!   awareness & OC VCO `688..1200 MHz` `unit_bps` recalibration (`761`)
//! - RED 4-word buffer encoder/decoder (`340`) + BDP `hard_ms[8] = {8,10,12,16,16,18,25,30}`
//!   and RAM 0/2 hard-ceiling scaling (`732`)
//! - SSCH (`0x2c000`) & USCH (`0x28000`) shaper, DWRR, and indirect command encoders (`340`, `360`, `732`, `761`)

pub const EINVAL: i32 = -22;
pub const ERANGE: i32 = -34;
pub const EOPNOTSUPP: i32 = -95;

// ==================== PLCR Constants & OC VCO Recalibration ====================

pub const PLCR_PROFILES: u8 = 128;
pub const PLCR_FLOWS: u16 = 4096;
pub const PLCR_PROFILE_BASE: u32 = 0x40000;
pub const PLCR_MODE_ADDR: u32 = 0x28_0016;
pub const PLCR_BASE_ADDR: u32 = 0x28_0017;
pub const PLCR_CONFIGURED_BASE_133: u32 = 40960;
pub const PLCR_CONFIGURED_BASE_132: u32 = 45056;
pub const PLCR_WAN_DL_ID: u16 = 4095;

pub const PLCR_RATE_MAX: u32 = 0x3_ffff; // 18-bit CIR / EIR
pub const PLCR_BURST_MAX: u32 = 0x7ff_ffff; // 27-bit CBS / EBS

pub const METER_FAST_BUCKETS: u16 = 32;
pub const METER_MAC_CLIENTS: u16 = 32;
pub const METER_BASE_BUCKETS: u16 = METER_FAST_BUCKETS + 2 * METER_MAC_CLIENTS;
pub const METER_EXT_FLOW_BASE: u16 = 2100;
pub const METER_FLOW_BASE: u16 = 192;
pub const METER_MAC_CBS_PER_CIR: u64 = 64 * 26;

/// Stock `pll_1376m` VCO frequency (`688 MHz` PPU) and calibrated wire bps/token (`761`).
pub const P1376_STOCK_HZ: u64 = 1_376_256_000;
pub const NPPT_STOCK_HZ: u64 = 416_666_666;
pub const METER_DEFAULT_UNIT_BPS: u32 = 44_041;

/// Validated `pll_1376m` OC operating points (`688..1200 MHz` PPU, `761`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct OcP1376Point {
    pub ppu_mhz: u32,
    pub vco_hz: u64,
}

pub const P1376_OC_TABLE: [OcP1376Point; 7] = [
    OcP1376Point { ppu_mhz: 688, vco_hz: 1_376_256_000 },
    OcP1376Point { ppu_mhz: 750, vco_hz: 1_500_000_000 },
    OcP1376Point { ppu_mhz: 800, vco_hz: 1_600_000_000 },
    OcP1376Point { ppu_mhz: 900, vco_hz: 1_800_000_000 },
    OcP1376Point { ppu_mhz: 1000, vco_hz: 2_000_000_000 },
    OcP1376Point { ppu_mhz: 1100, vco_hz: 2_200_000_000 },
    OcP1376Point { ppu_mhz: 1200, vco_hz: 2_400_000_000 },
];

/// Computes the hardware PLCR wire `unit_bps` per CIR/EIR token for `vco_hz`
/// (`zx279133_meter_unit_bps` in `761`).
#[inline]
pub const fn plcr_unit_bps_for_vco(vco_hz: u64, is_zx279132: bool) -> u32 {
    if is_zx279132 || vco_hz == 0 || vco_hz == P1376_STOCK_HZ {
        return METER_DEFAULT_UNIT_BPS;
    }
    let val = ((vco_hz / 4) * 8 + 62_499) / 62_500;
    if val == 0 {
        1
    } else if val > (u32::MAX as u64) {
        u32::MAX
    } else {
        val as u32
    }
}

/// Looks up `vco_hz` from `P1376_OC_TABLE` (`688..1200 MHz`) and computes `unit_bps`.
pub const fn plcr_unit_bps_for_ppu_mhz(ppu_mhz: u32, is_zx279132: bool) -> Option<u32> {
    let mut i = 0;
    while i < P1376_OC_TABLE.len() {
        if P1376_OC_TABLE[i].ppu_mhz == ppu_mhz {
            return Some(plcr_unit_bps_for_vco(P1376_OC_TABLE[i].vco_hz, is_zx279132));
        }
        i += 1;
    }
    None
}

/// Hardware PLCR 3-word profile fields (`struct zte_nppt_plcr_profile`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PlcrProfile {
    pub cir: u32,
    pub cbs: u32,
    pub eir: u32,
    pub ebs: u32,
    pub cd_mode: u8,
    pub cf_flag: u8,
    pub cm_flag: u8,
    pub pkt_sign: u8,
}

/// Cross-word mutation analysis for a live PLCR 3-word profile transition.
///
/// Hardware splits `cbs` (`27b`) across `w[0][31:18]` (low 14 bits) and
/// `w[1][12:0]` (high 13 bits), and `ebs` (`27b`) across `w[1][31]` (bit 0)
/// and `w[2][25:0]` (bits `26:1`). Mutating both halves in-place via
/// non-atomic sequential MMIO causes a transient `cbs`/`ebs` tear; callers
/// should use ping-pong profile swap whenever `requires_ping_pong` is `true`.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct PlcrUpdatePlan {
    pub changed_word_mask: u8,
    pub cbs_cross_word: bool,
    pub ebs_cross_word: bool,
    pub requires_ping_pong: bool,
}

/// Packs a `PlcrProfile` into its 3 hardware profile words (`zx279133_plcr_pack` in `340`).
pub const fn plcr_pack(p: &PlcrProfile) -> Result<[u32; 3], i32> {
    if p.cir > PLCR_RATE_MAX
        || p.eir > PLCR_RATE_MAX
        || p.cbs > PLCR_BURST_MAX
        || p.ebs > PLCR_BURST_MAX
        || p.cd_mode != 2
        || p.cf_flag > 1
        || p.cm_flag > 1
        || p.pkt_sign > 1
    {
        return Err(EINVAL);
    }
    let w0 = p.cir | (p.cbs << 18);
    let w1 = (p.cbs >> 14) | (p.eir << 13) | (p.ebs << 31);
    let w2 = (p.ebs >> 1)
        | ((p.cd_mode as u32) << 26)
        | ((p.cf_flag as u32) << 28)
        | ((p.cm_flag as u32) << 29)
        | ((p.pkt_sign as u32) << 30);
    Ok([w0, w1, w2])
}

/// Unpacks 3 hardware PLCR profile words (`zx279133_plcr_unpack` in `340`).
#[inline]
pub const fn plcr_unpack(w: [u32; 3]) -> PlcrProfile {
    PlcrProfile {
        cir: w[0] & PLCR_RATE_MAX,
        cbs: (w[0] >> 18) | ((w[1] & 0x1fff) << 14),
        eir: (w[1] >> 13) & PLCR_RATE_MAX,
        ebs: (w[1] >> 31) | ((w[2] & 0x03ff_ffff) << 1),
        cd_mode: ((w[2] >> 26) & 0x3) as u8,
        cf_flag: ((w[2] >> 28) & 0x1) as u8,
        cm_flag: ((w[2] >> 29) & 0x1) as u8,
        pkt_sign: ((w[2] >> 30) & 0x1) as u8,
    }
}

/// Inspects a transition `old_w -> new_w` for cross-word `cbs` / `ebs` tearing
/// and multi-word atomicity requirements.
#[inline]
pub const fn plcr_analyze_update(old_w: [u32; 3], new_w: [u32; 3]) -> PlcrUpdatePlan {
    let d0 = old_w[0] ^ new_w[0];
    let d1 = old_w[1] ^ new_w[1];
    let d2 = old_w[2] ^ new_w[2];
    let mut mask = 0u8;
    if d0 != 0 {
        mask |= 1 << 0;
    }
    if d1 != 0 {
        mask |= 1 << 1;
    }
    if d2 != 0 {
        mask |= 1 << 2;
    }
    let cbs_lo_changed = (d0 & 0xfffc_0000) != 0;
    let cbs_hi_changed = (d1 & 0x0000_1fff) != 0;
    let cbs_cross_word = cbs_lo_changed && cbs_hi_changed;

    let ebs_lo_changed = (d1 & 0x8000_0000) != 0;
    let ebs_hi_changed = (d2 & 0x03ff_ffff) != 0;
    let ebs_cross_word = ebs_lo_changed && ebs_hi_changed;

    let changed_cnt = (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1);
    PlcrUpdatePlan {
        changed_word_mask: mask,
        cbs_cross_word,
        ebs_cross_word,
        requires_ping_pong: changed_cnt > 1 || cbs_cross_word || ebs_cross_word,
    }
}

/// Encodes PLCR flow binding word 3 (`words[3]`: `profile[21:15] | enabled[22]`, `340`).
#[inline]
pub const fn plcr_binding_word_encode(profile: u8, enabled: bool) -> Result<u32, i32> {
    if profile >= PLCR_PROFILES {
        return Err(EINVAL);
    }
    Ok(((profile as u32) << 15) | ((enabled as u32) << 22))
}

/// Decodes PLCR flow binding word 3 into `(profile, enabled)`.
#[inline]
pub const fn plcr_binding_word_decode(word3: u32) -> (u8, bool) {
    (((word3 >> 15) & 0x7f) as u8, (word3 & (1u32 << 22)) != 0)
}

/// Maps a managed meter bucket index (`0..2092`) to its hardware PLCR flow ID (`340`).
#[inline]
pub const fn meter_flow_id(bucket: u16) -> Option<u16> {
    if bucket < METER_FAST_BUCKETS {
        return Some(METER_FLOW_BASE + bucket);
    }
    if bucket < METER_BASE_BUCKETS {
        let mac = bucket - METER_FAST_BUCKETS;
        let base = if (mac & 1) != 0 { 0x814 } else { 0x414 };
        return Some(base + mac / 2);
    }
    let ext = bucket - METER_BASE_BUCKETS;
    if METER_EXT_FLOW_BASE + ext < PLCR_FLOWS {
        Some(METER_EXT_FLOW_BASE + ext)
    } else {
        None
    }
}

/// Maps a hardware PLCR flow ID back to its managed meter bucket slot (`340`).
#[inline]
pub const fn meter_flow_id_to_bucket(id: u16) -> Option<u16> {
    if id >= METER_FLOW_BASE && id < METER_FLOW_BASE + METER_FAST_BUCKETS {
        return Some(id - METER_FLOW_BASE);
    }
    if id >= 0x414 && id < 0x414 + METER_MAC_CLIENTS {
        return Some(METER_FAST_BUCKETS + (id - 0x414) * 2);
    }
    if id >= 0x814 && id < 0x814 + METER_MAC_CLIENTS {
        return Some(METER_FAST_BUCKETS + (id - 0x814) * 2 + 1);
    }
    if id >= METER_EXT_FLOW_BASE && id < PLCR_FLOWS {
        return Some(METER_BASE_BUCKETS + (id - METER_EXT_FLOW_BASE));
    }
    None
}

// ==================== RED 4-Word + BDP Hard-Ceiling Codec ====================

pub const RED_QUEUES: u16 = 401;
pub const RED_IND_CMD: u32 = 0x20014;
pub const RED_IND_DONE: u32 = 0x20018;
pub const RED_IND_DATA: u32 = 0x2001c;

/// Target BDP watermarks in ms per queue `0..7` (`360`/`732`).
pub const RED_TARGET_MS: [u32; 8] = [4, 5, 6, 12, 12, 15, 25, 25];
/// Hard RAM 0/2 ceiling watermarks in ms per queue `0..7` (`732`).
pub const RED_HARD_MS: [u32; 8] = [8, 10, 12, 16, 16, 18, 25, 30];

/// Hardware RED RAM 4 buffer threshold parameters (`struct zte_nppt_red_buffer`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RedBuffer {
    pub max_space: u16,
    pub yellow_p0: u8,
    pub yellow_p1: u8,
    pub green_p0: u8,
    pub green_p1: u8,
    pub yellow_th0: u16,
    pub yellow_th1: u16,
    pub green_th0: u16,
    pub green_th1: u16,
}

/// Packs a `RedBuffer` into its 4 hardware words (`zx279133_red_pack` in `340`),
/// preserving the upper 16 bits of `prev_w3`.
#[inline]
pub const fn red_buffer_pack(c: &RedBuffer, prev_w3: u32) -> [u32; 4] {
    let w0 = (c.max_space as u32) | ((c.yellow_p0 as u32) << 16) | ((c.yellow_p1 as u32) << 24);
    let w1 = (c.green_p0 as u32) | ((c.green_p1 as u32) << 8) | ((c.yellow_th0 as u32) << 16);
    let w2 = (c.yellow_th1 as u32) | ((c.green_th0 as u32) << 16);
    let w3 = (c.green_th1 as u32) | (prev_w3 & 0xffff_0000);
    [w0, w1, w2, w3]
}

/// Unpacks 4 hardware RED RAM 4 words (`zx279133_red_unpack` in `340`).
#[inline]
pub const fn red_buffer_unpack(w: [u32; 4]) -> RedBuffer {
    RedBuffer {
        max_space: (w[0] & 0xffff) as u16,
        yellow_p0: ((w[0] >> 16) & 0xff) as u8,
        yellow_p1: (w[0] >> 24) as u8,
        green_p0: (w[1] & 0xff) as u8,
        green_p1: ((w[1] >> 8) & 0xff) as u8,
        yellow_th0: (w[1] >> 16) as u16,
        yellow_th1: (w[2] & 0xffff) as u16,
        green_th0: (w[2] >> 16) as u16,
        green_th1: (w[3] & 0xffff) as u16,
    }
}

/// Encodes a RED indirect command word (`ZX279133_RED_IND_CMD`, `340`/`732`).
#[inline]
pub const fn red_ind_cmd(ram: u8, queue: u16, write: bool) -> Result<u32, i32> {
    if ram > 7 || queue >= RED_QUEUES {
        return Err(EINVAL);
    }
    Ok((((ram & 7) as u32) << 22) | (queue as u32) | if write { 0 } else { 1u32 << 27 })
}

/// Decodes RED RAM 1 live output queue length (`zx279133_native_red_output_qlen_get` in `732`):
/// `output_self[11:0] + output_shared[27:12]`.
#[inline]
pub const fn red_output_qlen_decode(word: u32) -> u32 {
    (word & 0x0fff) + ((word >> 12) & 0xffff)
}

/// Computed BDP-scaled RED configuration for one queue (`732`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct RedBdpQueuePlan {
    pub buf: RedBuffer,
    /// RAM 0 DDR BMU 1-pkt hard limit word (`[27:12]` max, `[11:0]` guard).
    pub out_limit_word: u32,
    /// RAM 2 256B SRAM cell hard limit word (`[27:14]` max, `[13:0]` guard).
    pub in_limit_word: u32,
}

/// Computes the exact BDP-proportional RED RAM 4 + RAM 0 + RAM 2 configuration
/// for `queue` (`0..7`) at `rate_kbps` (`zx279133_qos_red_apply` in `732`).
pub const fn red_bdp_plan_queue(
    orig_buf: RedBuffer,
    orig_out_word: u32,
    orig_in_word: u32,
    in_max_cap: u32,
    rate_kbps: u32,
    queue: u8,
) -> Result<RedBdpQueuePlan, i32> {
    if queue >= 8 {
        return Err(EINVAL);
    }
    let q = queue as usize;

    // 1. RAM 4 probabilistic thresholds scaled by RED_TARGET_MS[q].
    let bdp_bytes = ((rate_kbps as u64) * (RED_TARGET_MS[q] as u64)) / 8;
    let raw_blocks = (bdp_bytes + 255) / 256;
    let orig_max = if orig_buf.max_space != 0 {
        orig_buf.max_space as u32
    } else {
        0x0e00
    };
    let max_blocks = min_u32(orig_max, in_max_cap);
    let min_blocks = min_u32(64, max_blocks);
    let blocks = clamp_u64(raw_blocks, min_blocks as u64, max_blocks as u64) as u32;

    let mut cfg = orig_buf;
    let th0 = clamp_u32((blocks * 3) / 4, min_u32(32, blocks), blocks);
    cfg.green_th0 = th0 as u16;
    cfg.green_th1 = blocks as u16;
    cfg.yellow_th0 = cfg.green_th0;
    cfg.yellow_th1 = cfg.green_th1;

    // 2. RAM 2 (256B SRAM cells) + RAM 0 (DDR BMU 1-pkt buffers) scaled by RED_HARD_MS[q].
    let orig_out_guard = orig_out_word & 0x0fff;
    let orig_out_max = (orig_out_word >> 12) & 0xffff;
    let orig_in_guard = orig_in_word & 0x3fff;
    let orig_in_max = (orig_in_word >> 14) & 0x3fff;
    let hard_bytes = ((rate_kbps as u64) * (RED_HARD_MS[q] as u64)) / 8;

    let (q_in_max, q_in_guard) = if orig_in_max != 0 {
        let sram_cells = ((hard_bytes / 4) + 255) / 256;
        let min_in = min_u32(16, orig_in_max);
        let imax = clamp_u64(sram_cells, min_in as u64, orig_in_max as u64) as u32;
        let iguard = min_u32(orig_in_guard, max_u32(imax / 2, 1));
        (imax, iguard)
    } else {
        (orig_in_max, orig_in_guard)
    };

    let (q_out_max, q_out_guard) = if orig_out_max != 0 {
        let sram_used = (q_in_max as u64) * 256;
        let ddr_bytes = hard_bytes.saturating_sub(sram_used);
        let ddr_pkts = (ddr_bytes + 1499) / 1500;
        let min_out = min_u32(12, orig_out_max);
        let omax = clamp_u64(ddr_pkts, min_out as u64, orig_out_max as u64) as u32;
        let oguard = min_u32(orig_out_guard, max_u32(omax / 2, 1));
        (omax, oguard)
    } else {
        (orig_out_max, orig_out_guard)
    };

    let out_limit_word = (orig_out_word & !0x0fff_ffff)
        | (q_out_guard & 0x0fff)
        | ((q_out_max & 0xffff) << 12);
    let in_limit_word = (orig_in_word & !0x0fff_ffff)
        | (q_in_guard & 0x3fff)
        | ((q_in_max & 0x3fff) << 14);

    Ok(RedBdpQueuePlan {
        buf: cfg,
        out_limit_word,
        in_limit_word,
    })
}

// ==================== SSCH & USCH Shaper / DWRR Codecs ====================

pub const SSCH_CFG: u32 = 0x2c000;
pub const SSCH_IND_CMD: u32 = 0x2c014;
pub const SSCH_IND_DONE: u32 = 0x2c018;
pub const SSCH_IND_DATA: u32 = 0x2c01c;
pub const SSCH_FILL_TIME: u32 = 0x2c028;
pub const SSCH_MODE0: u32 = 0x2c02c;
pub const SSCH_MODE1: u32 = 0x2c030;
pub const SSCH_QUEUE_ENABLE0: u32 = 0x2c060;
pub const SSCH_QUEUE_ENABLE1: u32 = 0x2c064;
pub const SSCH_COMMAND_MASK: u32 = 0xffc0_007f;
pub const SSCH_FILL_TIME_MASK: u32 = 0x3_ffff;
pub const SSCH_FILL_MASK: u32 = 0x1fff_ffff; // 29-bit
pub const SSCH_CAP_MASK: u32 = 0x001f_ffff; // 21-bit
pub const SSCH_WEIGHT_MAX: u32 = 0x3_ffff; // 18-bit
pub const SSCH_RATE_CLOCK_NUM: u64 = 768;
pub const SSCH_RATE_CLOCK_DEN: u64 = 1000;

pub const USCH_CFG: u32 = 0x28000;
pub const USCH_IND_CMD: u32 = 0x28014;
pub const USCH_IND_DONE: u32 = 0x28018;
pub const USCH_IND_DATA: u32 = 0x2801c;
pub const USCH_FILL_TIME: u32 = 0x28028;
pub const USCH_IND_CMD_MASK: u32 = 0xffc0_01ff;
pub const USCH_FILL_TIME_MASK: u32 = 0x3_ffff;
pub const USCH_SHARP_FILL_MASK: u32 = 0x001f_ffff; // 21-bit
pub const USCH_SHARP_MAX_MASK: u32 = 0x003f_ffff; // 22-bit
pub const USCH_TCONT_COUNT: u16 = 40;
pub const USCH_PQ_SHARP_TCONTS: u16 = 16;

pub const USCH_PQ_SHARP_EN: u32 = 1 << 0;
pub const USCH_DWRR_EN: u32 = 1 << 1;
pub const USCH_QUEUE_AGE_EN: u32 = 1 << 2;
pub const USCH_QUEUE_AGE_MODE: u32 = 1 << 3;
pub const USCH_TCONT_SHARP_EN: u32 = 1 << 4;
pub const USCH_QUESCH_SHARP_EN: u32 = 1 << 5;
pub const USCH_SECSCH_DWRR_EN: u32 = 1 << 6;
pub const USCH_PON_SHARP_EN: u32 = 1 << 7;
pub const USCH_FLAT_CFG_MASK: u32 =
    USCH_SECSCH_DWRR_EN | USCH_QUEUE_AGE_MODE | USCH_QUEUE_AGE_EN | USCH_DWRR_EN;

/// Computes the effective shaper clock in Hz (`732` + `761`):
/// - Ethernet SSCH: `raw_wclk * 768 / 1000`, scaled by `p1376_hz / P1376_STOCK_HZ` when OC'd.
/// - PON USCH: raw `nppt_hz` (or `raw_wclk` if `nppt_hz == 0`) with NO `768/1000` factor.
pub const fn qos_effective_clock_hz(
    is_pon: bool,
    is_zx279132: bool,
    raw_wclk_hz: u64,
    p1376_hz: u64,
    nppt_hz: u64,
) -> Result<u64, i32> {
    if raw_wclk_hz == 0 || raw_wclk_hz > (u32::MAX as u64) {
        return Err(ERANGE);
    }
    if !is_pon {
        let mut clk = (raw_wclk_hz * SSCH_RATE_CLOCK_NUM) / SSCH_RATE_CLOCK_DEN;
        if !is_zx279132 && p1376_hz != 0 && p1376_hz != P1376_STOCK_HZ {
            clk = (clk * p1376_hz) / P1376_STOCK_HZ;
        }
        if clk == 0 {
            return Err(ERANGE);
        }
        Ok(clk)
    } else if !is_zx279132 && nppt_hz != 0 {
        Ok(nppt_hz)
    } else {
        Ok(raw_wclk_hz)
    }
}

/// Default burst cap table for a given token fill (`zx279133_qos_cap` in `360`).
#[inline]
pub const fn qos_default_cap(fill: u32) -> u32 {
    if fill <= 128 {
        16_000
    } else if fill <= 256 {
        32_000
    } else if fill <= 512 {
        64_000
    } else if fill <= 1024 {
        128_000
    } else if fill <= 2048 {
        200_000
    } else {
        clamp_u32(fill >> 8, 200_000, SSCH_CAP_MASK)
    }
}

/// Planned SSCH / USCH hardware shaper words.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, Eq, PartialEq)]
pub struct ShaperPlan {
    pub clock_hz: u64,
    pub fill_time: u32,
    pub fill: u32,
    pub cap: u32,
    pub nominal_kbps: u32,
}

/// Computes exact hardware `(fill, cap, nominal_kbps)` for SSCH or USCH (`zx279133_qos_plan`).
pub const fn qos_plan_shaper(
    is_pon: bool,
    rate_kbps: u32,
    cap_raw: u32,
    clock_hz: u64,
    fill_time: u32,
) -> Result<ShaperPlan, i32> {
    let max_fill = if is_pon {
        USCH_SHARP_FILL_MASK
    } else {
        SSCH_FILL_MASK
    };
    let max_cap = if is_pon {
        USCH_SHARP_MAX_MASK
    } else {
        SSCH_CAP_MASK
    };
    if rate_kbps == 0 || rate_kbps > 10_000_000 || cap_raw > max_cap || fill_time > SSCH_FILL_TIME_MASK {
        return Err(EINVAL);
    }
    if clock_hz == 0 {
        return Err(ERANGE);
    }
    let interval = 32_000u64 * ((fill_time as u64) + 1);
    let fill = (interval * (rate_kbps as u64)) / clock_hz;
    if fill == 0 || fill > (max_fill as u64) {
        return Err(ERANGE);
    }
    let nominal_kbps = ((fill * clock_hz) / interval) as u32;
    let cap = if cap_raw != 0 {
        cap_raw
    } else {
        min_u32(qos_default_cap(fill as u32), max_cap)
    };
    Ok(ShaperPlan {
        clock_hz,
        fill_time,
        fill: fill as u32,
        cap,
        nominal_kbps,
    })
}

/// Encodes an SSCH indirect command word (`zx279133_ssch_ind` in `340`).
///
/// RAM 0: DWRR weight (`port*8 + q`), RAM 1/2: port fill/cap (`port`),
/// RAM 3/4: per-queue fill/cap (`port*8 + q`).
#[inline]
pub const fn ssch_ind_cmd(prev_cmd: u32, ram: u8, index: u8, write: bool) -> Result<u32, i32> {
    if ram > 15 || index >= 64 {
        return Err(EINVAL);
    }
    let base = prev_cmd & !SSCH_COMMAND_MASK;
    Ok(base | ((ram as u32) << 22) | (index as u32) | if write { 0 } else { 1u32 << 27 })
}

/// Computes `(reg_offset, bit_mask)` for SSCH DWRR/SP mode bit (`340`).
#[inline]
pub const fn ssch_mode_reg_bit(port: u8, queue: u8) -> Result<(u32, u32), i32> {
    if port > 7 || queue > 7 {
        return Err(EINVAL);
    }
    let reg = if port < 4 { SSCH_MODE0 } else { SSCH_MODE1 };
    let bit = 1u32 << (((port % 4) * 8 + queue) as u32);
    Ok((reg, bit))
}

/// Computes `(reg_offset, bit_mask)` for SSCH port or queue shaper enable (`340`).
#[inline]
pub const fn ssch_enable_reg_bit(port: u8, queue: Option<u8>) -> Result<(u32, u32), i32> {
    if port > 7 {
        return Err(EINVAL);
    }
    match queue {
        None => Ok((SSCH_CFG, 1u32 << ((port as u32) + 2))),
        Some(q) => {
            if q > 7 {
                return Err(EINVAL);
            }
            let idx = (port as u32) * 8 + (q as u32);
            let reg = if idx < 32 {
                SSCH_QUEUE_ENABLE0
            } else {
                SSCH_QUEUE_ENABLE1
            };
            Ok((reg, 1u32 << (idx % 32)))
        }
    }
}

/// Encodes a USCH indirect command word (`zx279133_native_usch_ind_io` in `340`).
///
/// RAM 0: T-CONT mode mask, RAM 1: weight (`tcont*8+q`),
/// RAM 2/3: PQ shaper fill/cap (`tcont*8+q`), RAM 5/6: T-CONT shaper fill/cap (`tcont`).
#[inline]
pub const fn usch_ind_cmd(prev_cmd: u32, ram: u8, index: u16, write: bool) -> Result<u32, i32> {
    if ram > 15 || index > 0x1ff {
        return Err(EINVAL);
    }
    let base = prev_cmd & !USCH_IND_CMD_MASK;
    Ok(base | (((ram & 0x0f) as u32) << 22) | ((index & 0x1ff) as u32) | if write { 0 } else { 1u32 << 27 })
}

/// Computes the next `USCH_CFG` word when updating T-CONT or PQ shaping (`340`/`732`),
/// guaranteeing `PON_SHARP_EN` and `QUESCH_SHARP_EN` remain 0 (OMCI T-CONT 0 safe)
/// and `USCH_FLAT_CFG_MASK` remains set.
#[inline]
pub const fn usch_cfg_update(prev_cfg: u32, tcont_sharp_en: Option<bool>, pq_sharp_en: Option<bool>) -> u32 {
    let mut cfg = (prev_cfg & !(USCH_PON_SHARP_EN | USCH_QUESCH_SHARP_EN)) | USCH_FLAT_CFG_MASK;
    if let Some(en) = tcont_sharp_en {
        if en {
            cfg |= USCH_TCONT_SHARP_EN;
        } else {
            cfg &= !USCH_TCONT_SHARP_EN;
        }
    }
    if let Some(en) = pq_sharp_en {
        if en {
            cfg |= USCH_PQ_SHARP_EN;
        } else {
            cfg &= !USCH_PQ_SHARP_EN;
        }
    }
    cfg
}

/// Returns `true` if `tcont` carries user data (vs OMCI/OAM control) (`340`/`732`).
#[inline]
pub const fn usch_tcont_is_data(is_epon: bool, tcont: u16) -> bool {
    if is_epon {
        (tcont & 1) == 0
    } else {
        tcont >= 1
    }
}

#[inline]
const fn min_u32(a: u32, b: u32) -> u32 {
    if a < b { a } else { b }
}

#[inline]
const fn max_u32(a: u32, b: u32) -> u32 {
    if a > b { a } else { b }
}

#[inline]
const fn clamp_u32(v: u32, lo: u32, hi: u32) -> u32 {
    if v < lo { lo } else if v > hi { hi } else { v }
}

#[inline]
const fn clamp_u64(v: u64, lo: u64, hi: u64) -> u64 {
    if v < lo { lo } else if v > hi { hi } else { v }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plcr_3word_pack_unpack_cross_word_and_oc_recalibration() {
        let p = PlcrProfile {
            cir: 8174,
            cbs: 540_000, // 0x8_3d60 -> crosses bit 14 boundary (w[0][31:18] + w[1][12:0])
            eir: 500,
            ebs: 360_001, // odd -> bit 0 in w[1][31], upper bits in w[2][25:0]
            cd_mode: 2,
            cf_flag: 1,
            cm_flag: 0,
            pkt_sign: 0,
        };
        let w = plcr_pack(&p).unwrap();
        assert_eq!(plcr_unpack(w), p);
        assert_eq!(w[1] >> 31, 1);

        // Changing only CIR (within w[0][17:0]) -> single word, no ping-pong needed.
        let mut p_cir = p;
        p_cir.cir = 9000;
        let w_cir = plcr_pack(&p_cir).unwrap();
        let diff_cir = plcr_analyze_update(w, w_cir);
        assert_eq!(diff_cir.changed_word_mask, 0b001);
        assert!(!diff_cir.cbs_cross_word);
        assert!(!diff_cir.requires_ping_pong);

        // Changing CBS across bit 14 (e.g. 0x03fff -> 0x04000) sets cbs_cross_word + ping-pong.
        let mut p_a = p;
        p_a.cbs = 0x03fff;
        let mut p_b = p;
        p_b.cbs = 0x04000;
        let diff_cbs = plcr_analyze_update(plcr_pack(&p_a).unwrap(), plcr_pack(&p_b).unwrap());
        assert!(diff_cbs.cbs_cross_word);
        assert!(diff_cbs.requires_ping_pong);

        // Invalid cd_mode rejected.
        let mut bad = p;
        bad.cd_mode = 1;
        assert_eq!(plcr_pack(&bad), Err(EINVAL));

        // OC VCO 688..1200 MHz unit_bps recalibration (761).
        assert_eq!(plcr_unit_bps_for_ppu_mhz(688, false), Some(44_041));
        assert_eq!(plcr_unit_bps_for_ppu_mhz(800, false), Some(51_200));
        assert_eq!(plcr_unit_bps_for_ppu_mhz(1000, false), Some(64_000));
        assert_eq!(plcr_unit_bps_for_ppu_mhz(1200, false), Some(76_800));
        // ZX279132 stays stock 44041 regardless of VCO.
        assert_eq!(plcr_unit_bps_for_ppu_mhz(1200, true), Some(44_041));

        // Binding word & WAN-DL PLCR 4095 bucket mapping.
        let bw = plcr_binding_word_encode(42, true).unwrap();
        assert_eq!(plcr_binding_word_decode(bw), (42, true));
        assert_eq!(meter_flow_id_to_bucket(PLCR_WAN_DL_ID), Some(32 + 64 + (4095 - 2100)));
        assert_eq!(meter_flow_id(32 + 64 + (4095 - 2100)), Some(PLCR_WAN_DL_ID));
    }

    #[test]
    fn red_4word_and_bdp_hard_ms_scaling() {
        let orig = RedBuffer {
            max_space: 0x0e00,
            yellow_p0: 10,
            yellow_p1: 20,
            green_p0: 5,
            green_p1: 15,
            yellow_th0: 500,
            yellow_th1: 1000,
            green_th0: 600,
            green_th1: 1200,
        };
        let packed = red_buffer_pack(&orig, 0xabcd_0000);
        assert_eq!(packed[3] >> 16, 0xabcd);
        assert_eq!(red_buffer_unpack(packed), orig);

        // Verify RED_HARD_MS exact table from 732.
        assert_eq!(RED_HARD_MS, [8, 10, 12, 16, 16, 18, 25, 30]);

        // 40 Mbps uplink on queue 4 (hard_ms=16 -> hard_bytes=80_000B):
        // SRAM cells = ceil((80000/4)/256) = ceil(20000/256) = 79 cells = 20224 B.
        // DDR bytes = 80000 - 20224 = 59776 B -> ceil(59776/1500) = 40 pkts.
        let orig_out = (3072u32 << 12) | 512;
        let orig_in = (2100u32 << 14) | 512;
        let plan = red_bdp_plan_queue(orig, orig_out, orig_in, 0x0e00, 40_000, 4).unwrap();
        assert_eq!((plan.in_limit_word >> 14) & 0x3fff, 79);
        assert_eq!(plan.in_limit_word & 0x3fff, 39);
        assert_eq!((plan.out_limit_word >> 12) & 0xffff, 40);
        assert_eq!(plan.out_limit_word & 0x0fff, 20);
        // target_ms[4]=12 -> bdp_bytes=60000 -> ceil(60000/256)=235 blocks; th0 = 235*3/4 = 176.
        assert_eq!(plan.buf.green_th1, 235);
        assert_eq!(plan.buf.green_th0, 176);

        assert_eq!(red_output_qlen_decode((40u32 << 12) | 12), 52);
        assert_eq!(red_ind_cmd(4, 352, true), Ok((4u32 << 22) | 352));
        assert_eq!(red_ind_cmd(4, 401, true), Err(EINVAL));
    }

    #[test]
    fn ssch_usch_shaper_and_dwrr_encoders() {
        // Ethernet SSCH scales 416.666666 MHz by 768/1000 = 319_999_999 Hz (integer div);
        // PON USCH uses raw 416.666666 MHz.
        let ssch_clk =
            qos_effective_clock_hz(false, false, NPPT_STOCK_HZ, P1376_STOCK_HZ, NPPT_STOCK_HZ)
                .unwrap();
        assert_eq!(ssch_clk, 319_999_999);
        let usch_clk =
            qos_effective_clock_hz(true, false, NPPT_STOCK_HZ, P1376_STOCK_HZ, NPPT_STOCK_HZ)
                .unwrap();
        assert_eq!(usch_clk, NPPT_STOCK_HZ);

        // OC 1000 MHz (VCO 2.0 GHz) scales SSCH clock proportionally.
        let oc_clk = qos_effective_clock_hz(
            false,
            false,
            NPPT_STOCK_HZ,
            2_000_000_000,
            NPPT_STOCK_HZ,
        )
        .unwrap();
        assert!(oc_clk > ssch_clk);

        let sp = qos_plan_shaper(true, 40_000, 0, usch_clk, 0x400).unwrap();
        assert!(sp.fill > 0 && sp.fill <= USCH_SHARP_FILL_MASK);
        assert!(sp.nominal_kbps >= 39_500 && sp.nominal_kbps <= 40_000);

        assert_eq!(ssch_mode_reg_bit(4, 3), Ok((SSCH_MODE1, 1u32 << 3)));
        assert_eq!(ssch_enable_reg_bit(5, None), Ok((SSCH_CFG, 1u32 << 7)));
        assert_eq!(ssch_enable_reg_bit(4, Some(1)), Ok((SSCH_QUEUE_ENABLE1, 1u32 << 1)));

        // USCH_CFG keeps PON_SHARP_EN/QUESCH_SHARP_EN 0 so OMCI T-CONT 0 is protected.
        let cfg = usch_cfg_update(USCH_PON_SHARP_EN | USCH_QUESCH_SHARP_EN, Some(true), Some(false));
        assert_eq!(cfg & (USCH_PON_SHARP_EN | USCH_QUESCH_SHARP_EN), 0);
        assert_ne!(cfg & USCH_TCONT_SHARP_EN, 0);
        assert_eq!(cfg & USCH_PQ_SHARP_EN, 0);
        assert_eq!(cfg & USCH_FLAT_CFG_MASK, USCH_FLAT_CFG_MASK);

        assert!(!usch_tcont_is_data(false, 0));
        assert!(usch_tcont_is_data(false, 1));
        assert!(usch_tcont_is_data(true, 0));
        assert!(!usch_tcont_is_data(true, 1));
    }
}
