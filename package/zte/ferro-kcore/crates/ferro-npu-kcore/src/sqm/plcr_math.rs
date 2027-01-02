// SPDX-License-Identifier: GPL-2.0-only
//! Live-calibrated RFC 4115 coupled dual-bucket ECN PLCR 4095 math, exact
//! 3-word ZX279133 PLCR hardware profile codec (`w[0..3]`), and tear-free live
//! update planner.
//!
//! Aligns `PLCR 4095` math with live-calibrated ZX279133 XGPON + Wi-Fi 7
//! hardware physics (matching patch `782` and PPU microcode `PC 11358`):
//! 1. Empirically calibrated wire overhead (`1.070` IPoE / `1.080` PPPoE)
//!    covering hardware PLCR L2 + PPPoE/VLAN + `packet_offset=24` accounting
//!    (`+6.34%` IPv4 / `+7.86%` IPv6 over TCP payload goodput).
//! 2. RFC 4115 coupled mode (`cf_flag = 1` whenever `eir_tok > 0`, `0` when
//!    `eir_tok == 0`) so unused Bucket C tokens overflow into Bucket E instead
//!    of starving Bucket E at `4-6%` PIR.
//! 3. Live-calibrated `100 ms` CBS/EBS burst cushion (`clamp(rate_wire / 80,
//!    128 KiB, 16 MiB)`): `PLCR 4095` is a stateless hardware token-bucket
//!    policer (not a FIFO queue), so a `100 ms` burst absorbs XGPON + Wi-Fi 7
//!    A-MPDU micro-bursts without slamming Apple ECN flows into PPU `PC 11358`'s
//!    binary 100% Yellow-CE wall or tripping spurious Red drops.
//! 4. Deadband (`< 3%` -> `Skip`) + tear-free live update planner (ping-pong
//!    `4094`/`4095` atomic flip OR single-word `w[0]`/`w[1]` token-only writes
//!    keeping `cbs` stable across the `w[0][31:18]` / `w[1][12:0]` boundary when
//!    `|new_cbs - prev_cbs| < 25%`).

use super::{clamp_u32, clamp_u64, mul_div_u64, ERR_EINVAL, ERR_OK};

/// Maximum supported nominal shaping rate (`10 Gbps`).
pub const FNK_SQM_MAX_RATE_KBPS: u32 = 10_000_000;

/// Stock ZX279133 P1376 PLL VCO frequency in Hz (`761-zx279133-oc-sysfs-recalibration.patch`).
pub const FNK_P1376_STOCK_HZ: u64 = 1_376_256_000;

/// Stock ZX279133 PLCR token granularity in bits/sec (`METER_DEFAULT_UNIT_BPS`).
pub const FNK_PLCR_DEFAULT_UNIT_BPS: u32 = 44_041;

/// Hardware 18-bit CIR / EIR token maximum (`GENMASK(17, 0)`).
pub const FNK_PLCR_TOK_MAX: u32 = 0x3_ffff;

/// Hardware 27-bit CBS / EBS byte maximum (`GENMASK(26, 0)`).
pub const FNK_PLCR_BURST_MAX_RAW: u32 = 0x7ff_ffff;

/// Hardware trTCM color-decoding mode required by `zx279133_plcr_pack()`.
pub const FNK_PLCR_CD_MODE_TRTCM: u8 = 2;

/// Primary and ping-pong alternate WAN-DL shared PLCR flow IDs.
pub const FNK_WAN_DL_PLCR_PRIMARY_ID: u16 = 4095;
pub const FNK_WAN_DL_PLCR_ALT_ID: u16 = 4094;

/// Live-calibrated dual-bucket burst bounds (1-byte raw hardware units,
/// matching patch `782`: `128 KiB..=16 MiB`, well within 27-bit `0x7ff_ffff`).
pub const FNK_PLCR_CBS_MIN_BYTES: u32 = 131_072;
pub const FNK_PLCR_CBS_MAX_BYTES: u32 = 16_777_216;
pub const FNK_PLCR_EBS_MIN_BYTES: u32 = 131_072;
pub const FNK_PLCR_EBS_MAX_BYTES: u32 = 16_777_216;

/// Live-calibrated burst cushion in milliseconds (`100 ms = rate_wire / 80`, matching `782`).
pub const FNK_PLCR_ECN_CBS_MS: u64 = 100;
pub const FNK_PLCR_ECN_EBS_MS: u64 = 100;
pub const FNK_PLCR_NO_ECN_CBS_MS: u64 = 100;

/// Default and clamp bounds for ECN CIR percentage (`cir_wire = pir_wire * pct / 100`).
/// Fallback default matches patch `782` (`96%`) when caller passes `ecn_cir_pct == 0`;
/// explicit non-zero values (e.g. UCI `94%`) are honored within `75..=98`.
pub const FNK_PLCR_DEFAULT_ECN_CIR_PCT: u32 = 96;
pub const FNK_PLCR_ECN_CIR_PCT_MIN: u32 = 75;
pub const FNK_PLCR_ECN_CIR_PCT_MAX: u32 = 98;

/// Live-update deadband (`< 3%` rate delta -> `Skip`) and CBS stability window (`< 25%`).
pub const FNK_PLCR_DEADBAND_PCT: u32 = 3;
pub const FNK_PLCR_CBS_STABLE_PCT: u32 = 25;

/// WAN encapsulation overhead selector (empirically calibrated against ZX279133
/// hardware PLCR L2 + PPPoE/VLAN + `packet_offset=24`: `+6.34%` IPv4 / `+7.86%` IPv6).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkWanEncap {
    /// IPoE / DHCP / Static Ethernet (`1070 / 1000` = `+7.0%` wire overhead).
    Ipoe = 0,
    /// PPPoE over Ethernet/VLAN (`1080 / 1000` = `+8.0%` wire overhead, matching `782`).
    Pppoe = 1,
}

impl FnkWanEncap {
    /// Returns the numerator over `1000` for L2+encap+`packet_offset=24` wire compensation.
    #[inline]
    pub const fn overhead_num(self) -> u64 {
        match self {
            Self::Ipoe => 1_070,
            Self::Pppoe => 1_080,
        }
    }

    /// Converts a raw ABI byte into `FnkWanEncap`.
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Ipoe),
            1 => Some(Self::Pppoe),
            _ => None,
        }
    }
}

/// Input parameters for `fnk_sqm_plcr4095_calc()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkPlcr4095Input {
    /// Nominal downlink shaping rate in kbps (clamped `<= 10_000_000`; `0` -> `-EINVAL`).
    pub rate_kbps: u32,
    /// Recalibrated PLCR token unit in bps (`0` -> defaults to `44_041`).
    pub unit_bps: u32,
    /// ECN CIR percentage (`0` -> defaults to `96`; otherwise clamped to `75..=98`).
    pub ecn_cir_pct: u32,
    /// Previous live hardware `cbs` in bytes (`0` on cold init; used for `< 25%` tear-free hold).
    pub prev_cbs: u32,
    /// WAN encapsulation (`0 = Ipoe`, `1 = Pppoe`).
    pub encap: u8,
    /// ECN CE yellow-marking enable (`1` = default enabled, `0` = drop-only).
    pub ecn_ce_mark: u8,
    pub _pad: [u8; 2],
}

impl FnkPlcr4095Input {
    /// Constructs default ECN-enabled input (`unit_bps = 44041`, `ecn_ce_mark = 1`,
    /// `ecn_cir_pct = 96`, `prev_cbs = 0`).
    #[inline]
    pub const fn new_ecn(rate_kbps: u32, encap: FnkWanEncap) -> Self {
        Self {
            rate_kbps,
            unit_bps: FNK_PLCR_DEFAULT_UNIT_BPS,
            ecn_cir_pct: FNK_PLCR_DEFAULT_ECN_CIR_PCT,
            prev_cbs: 0,
            encap: encap as u8,
            ecn_ce_mark: 1,
            _pad: [0; 2],
        }
    }
}

/// Unpacked fields matching `struct zte_nppt_plcr_profile` in `zx279133-native.c`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkPlcrRawFields {
    pub cir: u32,
    pub cbs: u32,
    pub eir: u32,
    pub ebs: u32,
    pub cd_mode: u8,
    pub cf_flag: u8,
    pub cm_flag: u8,
    pub pkt_sign: u8,
}

/// Computed PLCR 4095 hardware profile plus exact wire rates and packed 3-word image.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkPlcr4095Profile {
    /// Effective clamped nominal rate in kbps (`1..=10_000_000`).
    pub effective_rate_kbps: u32,
    /// Effective token unit in bps (`>= 1`).
    pub unit_bps: u32,
    /// Wire-compensated PIR in bits/sec (`rate_kbps * 1000 * encap_num / 1000`).
    pub pir_wire_bps: u64,
    /// Wire-compensated CIR in bits/sec.
    pub cir_wire_bps: u64,
    /// Wire-compensated EIR in bits/sec (`pir_wire_bps - cir_wire_bps`).
    pub eir_wire_bps: u64,
    /// 18-bit hardware CIR token count (`1..=0x3ffff`).
    pub cir_tok: u32,
    /// 18-bit hardware EIR token count (`0` when non-ECN, `1..=0x3ffff` when ECN).
    pub eir_tok: u32,
    /// Effective 27-bit CBS in raw bytes (may preserve `prev_cbs` when `< 25%` delta).
    pub cbs: u32,
    /// Freshly calculated BDP CBS before `prev_cbs` stability hold.
    pub ideal_cbs: u32,
    /// Effective 27-bit EBS in raw bytes (`0` when non-ECN).
    pub ebs: u32,
    /// Hardware `cd_mode` (`2` = trTCM).
    pub cd_mode: u8,
    /// Hardware `cf_flag` (`1` = RFC 4115 coupled when `eir_tok > 0`, `0` when single-rate).
    pub cf_flag: u8,
    /// Hardware `cm_flag` (`1` = color-aware).
    pub cm_flag: u8,
    /// Hardware `pkt_sign` (`0` = byte-rate mode).
    pub pkt_sign: u8,
    /// Whether `fast[23]` `YELLOW_ECN` bit (`0x80`) should be armed (`1` or `0`).
    pub yellow_ecn: u8,
    /// `1` if `cbs` was held at `prev_cbs` for tear-free single-word update.
    pub cbs_preserved: u8,
    pub _pad: [u8; 2],
    /// Exact 3-word PLCR profile registers (`w[0..3]`) for `PLCR_PROFILE_BASE + id * 4 + i`.
    pub words: [u32; 3],
}

/// Action chosen by the tear-free live PLCR update planner.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkPlcrUpdateAction {
    /// Change is inside `< 3%` deadband (or identical quantized words) -> 0 MMIO writes.
    Skip = 0,
    /// Tear-free in-place single-word token update (`w[0]` and/or `w[1]`, keeping `cbs`/`ebs` fixed).
    SingleWordTokens = 1,
    /// Full 3-word write to inactive ping-pong PLCR bucket (`4094`/`4095`) + atomic active flip.
    PingPongFlip = 2,
    /// Cold init or non-ping-pong large burst shift: full 3-word write to `target_plcr_id`.
    FullWrite = 3,
}

/// Currently programmed hardware state tracked for tear-free live PLCR updates.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkPlcrLiveState {
    /// Currently active nominal rate in kbps (`0` = inactive / cold init).
    pub active_rate_kbps: u32,
    /// Currently active hardware CBS in bytes.
    pub active_cbs: u32,
    /// Currently active hardware EBS in bytes.
    pub active_ebs: u32,
    /// Currently active 3-word hardware profile.
    pub active_words: [u32; 3],
    /// Currently active PLCR flow ID (`4095` or `4094`; `0` treated as `4095`).
    pub active_plcr_id: u16,
    /// Active encapsulation mode (`0 = Ipoe`, `1 = Pppoe`).
    pub active_encap: u8,
    /// Active ECN CE mark flag (`0` or `1`).
    pub active_ecn_ce_mark: u8,
    /// Active effective ECN CIR pct.
    pub active_ecn_cir_pct: u8,
    pub _pad: [u8; 3],
}

impl FnkPlcrLiveState {
    /// Empty cold-start live state (`active_rate_kbps = 0`, `active_plcr_id = 4095`).
    #[inline]
    pub const fn cold() -> Self {
        Self {
            active_rate_kbps: 0,
            active_cbs: 0,
            active_ebs: 0,
            active_words: [0; 3],
            active_plcr_id: FNK_WAN_DL_PLCR_PRIMARY_ID,
            active_encap: FnkWanEncap::Pppoe as u8,
            active_ecn_ce_mark: 0,
            active_ecn_cir_pct: 0,
            _pad: [0; 3],
        }
    }

    /// Creates live state snapshot from a programmed profile on `plcr_id`.
    #[inline]
    pub const fn from_profile(
        profile: &FnkPlcr4095Profile,
        encap: FnkWanEncap,
        ecn_cir_pct: u8,
        plcr_id: u16,
    ) -> Self {
        Self {
            active_rate_kbps: profile.effective_rate_kbps,
            active_cbs: profile.cbs,
            active_ebs: profile.ebs,
            active_words: profile.words,
            active_plcr_id: plcr_id,
            active_encap: encap as u8,
            active_ecn_ce_mark: profile.yellow_ecn,
            active_ecn_cir_pct: ecn_cir_pct,
            _pad: [0; 3],
        }
    }
}

/// Tear-free MMIO programming plan emitted by `fnk_sqm_plcr4095_plan_update()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkPlcrUpdatePlan {
    pub action: FnkPlcrUpdateAction,
    /// Bitmask of profile words `w[0..3]` to write (`bit 0 = w[0]`, `bit 1 = w[1]`, `bit 2 = w[2]`).
    pub word_mask: u8,
    /// PLCR flow ID whose profile RAM receives the write (`4094` or `4095`).
    pub target_plcr_id: u16,
    /// Next active PLCR flow ID after completing the plan (equals `target_plcr_id` on flip).
    pub next_active_plcr_id: u16,
    pub _pad: [u8; 2],
    /// Final profile (with `cbs`/`ebs` and `words` aligned to the chosen update strategy).
    pub profile: FnkPlcr4095Profile,
}

/// OC-recalibrated PLCR token unit in bps (`zx279133_meter_unit_bps` from patch `761`).
#[inline]
pub const fn fnk_sqm_meter_unit_bps(p1376_vco_hz: u64, is_zx279132: bool) -> u32 {
    if is_zx279132 || p1376_vco_hz == 0 || p1376_vco_hz == FNK_P1376_STOCK_HZ {
        return FNK_PLCR_DEFAULT_UNIT_BPS;
    }
    let quarter = p1376_vco_hz / 4;
    let num = quarter.saturating_mul(8).saturating_add(62_499);
    let unit = num / 62_500;
    if unit == 0 {
        1
    } else if unit > u32::MAX as u64 {
        u32::MAX
    } else {
        unit as u32
    }
}

/// Packs PLCR profile fields into the exact 3-word ZX279133 hardware layout
/// (`zx279133_plcr_pack` in `340-net-zx279133-npu-tables.patch`).
///
/// Layout:
/// - `w[0] = cir[17:0] | (cbs[13:0] << 18)`
/// - `w[1] = cbs[26:14] | (eir[17:0] << 13) | (ebs[0] << 31)`
/// - `w[2] = ebs[26:1] | (cd_mode << 26) | (cf_flag << 28) | (cm_flag << 29) | (pkt_sign << 30)`
#[inline]
pub const fn fnk_sqm_plcr_pack(
    cir: u32,
    cbs: u32,
    eir: u32,
    ebs: u32,
    cd_mode: u8,
    cf_flag: u8,
    cm_flag: u8,
    pkt_sign: u8,
) -> Result<[u32; 3], i32> {
    if cir > FNK_PLCR_TOK_MAX
        || eir > FNK_PLCR_TOK_MAX
        || cbs > FNK_PLCR_BURST_MAX_RAW
        || ebs > FNK_PLCR_BURST_MAX_RAW
        || cd_mode != FNK_PLCR_CD_MODE_TRTCM
        || cf_flag > 1
        || cm_flag > 1
        || pkt_sign > 1
    {
        return Err(ERR_EINVAL);
    }
    let w0 = cir | (cbs << 18);
    let w1 = (cbs >> 14) | (eir << 13) | (ebs << 31);
    let w2 = (ebs >> 1)
        | ((cd_mode as u32) << 26)
        | ((cf_flag as u32) << 28)
        | ((cm_flag as u32) << 29)
        | ((pkt_sign as u32) << 30);
    Ok([w0, w1, w2])
}

/// Unpacks 3 hardware PLCR profile words (`zx279133_plcr_unpack` in `340`).
#[inline]
pub const fn fnk_sqm_plcr_unpack(words: [u32; 3]) -> FnkPlcrRawFields {
    let w0 = words[0];
    let w1 = words[1];
    let w2 = words[2];
    FnkPlcrRawFields {
        cir: w0 & FNK_PLCR_TOK_MAX,
        cbs: (w0 >> 18) | ((w1 & 0x1fff) << 14),
        eir: (w1 >> 13) & FNK_PLCR_TOK_MAX,
        ebs: (w1 >> 31) | ((w2 & 0x03ff_ffff) << 1),
        cd_mode: ((w2 >> 26) & 0x3) as u8,
        cf_flag: ((w2 >> 28) & 0x1) as u8,
        cm_flag: ((w2 >> 29) & 0x1) as u8,
        pkt_sign: ((w2 >> 30) & 0x1) as u8,
    }
}

/// Returns `true` when `|new_val - prev_val| < pct%` of `prev_val` (`prev_val > 0`).
#[inline]
const fn within_pct_strict(new_val: u64, prev_val: u64, pct: u64) -> bool {
    if prev_val == 0 {
        return false;
    }
    let diff = new_val.abs_diff(prev_val);
    // diff * 100 < prev_val * pct (safe in u64 for all rates <= 10 Gbps and bursts <= 2^27)
    diff.saturating_mul(100) < prev_val.saturating_mul(pct)
}

/// Normalizes `ecn_cir_pct`: `0` -> default `96`, otherwise clamped to `75..=98`.
#[inline]
const fn normalize_ecn_cir_pct(raw: u32) -> u32 {
    if raw == 0 {
        FNK_PLCR_DEFAULT_ECN_CIR_PCT
    } else {
        clamp_u32(raw, FNK_PLCR_ECN_CIR_PCT_MIN, FNK_PLCR_ECN_CIR_PCT_MAX)
    }
}

/// Calculates live-calibrated RFC 4115 dual-bucket PLCR 4095 parameters and packed 3-word profile.
///
/// Exact integer math (`u64` / `div_u64` semantics, zero overflow up to `10_000_000 kbps`):
/// - `pir_wire = rate_kbps * 1000 * encap_num / 1000` (`1070` IPoE / `1080` PPPoE)
/// - When `ecn_ce_mark != 0`:
///   - `cir_wire = pir_wire * ecn_cir_pct / 100`, `eir_wire = pir_wire - cir_wire`
///   - `cbs = clamp(cir_wire * 100 / 8000, 131_072, 16_777_216)` (`100 ms` = `cir_wire / 80`)
///   - `ebs = clamp(pir_wire * 100 / 8000, 131_072, 16_777_216)` (`100 ms` = `pir_wire / 80`)
///   - `cir_tok = clamp(cir_wire / unit_bps, 1, 0x3ffff)`
///   - `pir_tok = pir_wire / unit_bps`
///   - `eir_tok = clamp(pir_tok.saturating_sub(cir_raw), 1, 0x3ffff)` (zero rounding loss on PIR!)
///   - `cf_flag = 1` (RFC 4115 coupled), `cm_flag = 1, cd_mode = 2, yellow_ecn = 1`
/// - When `ecn_ce_mark == 0`:
///   - `cir_wire = pir_wire`, `eir_wire = 0`, `eir_tok = 0`, `ebs = 0`
///   - `cbs = clamp(pir_wire * 100 / 8000, 131_072, 16_777_216)` (`100 ms` = `pir_wire / 80`)
///   - `cf_flag = 0, cm_flag = 1, cd_mode = 2, yellow_ecn = 0`
/// - If `prev_cbs` is within `[131_072, 16_777_216]` and `|ideal_cbs - prev_cbs| < 25%`,
///   `cbs` holds at `prev_cbs` (`cbs_preserved = 1`) so live `w[0]`/`w[1]` writes never
///   cause cross-word `cbs` tear.
pub fn fnk_sqm_plcr4095_calc(input: &FnkPlcr4095Input) -> Result<FnkPlcr4095Profile, i32> {
    if input.rate_kbps == 0 {
        return Err(ERR_EINVAL);
    }
    let encap = match FnkWanEncap::from_u8(input.encap) {
        Some(e) => e,
        None => return Err(ERR_EINVAL),
    };

    let rate_kbps = clamp_u32(input.rate_kbps, 1, FNK_SQM_MAX_RATE_KBPS);
    let unit_bps = if input.unit_bps == 0 {
        FNK_PLCR_DEFAULT_UNIT_BPS
    } else {
        input.unit_bps
    };
    let unit_u64 = unit_bps as u64;
    let encap_num = encap.overhead_num();
    let ecn_on = input.ecn_ce_mark != 0;

    // rate_kbps <= 10_000_000 => rate_kbps * 1000 * 1080 = 1.08e13 << u64::MAX
    let rate_bps = (rate_kbps as u64) * 1_000;
    let pir_wire = match mul_div_u64(rate_bps, encap_num, 1_000) {
        Some(v) => v,
        None => return Err(ERR_EINVAL),
    };

    let (cir_wire, eir_wire, cir_tok, eir_tok, ideal_cbs, ebs, yellow_ecn) = if ecn_on {
        let pct = normalize_ecn_cir_pct(input.ecn_cir_pct) as u64;
        let cir_w = (pir_wire * pct) / 100;
        let eir_w = pir_wire.saturating_sub(cir_w);

        let cir_raw = cir_w / unit_u64;
        let pir_raw = pir_wire / unit_u64;
        let cir_t = clamp_u64(cir_raw, 1, FNK_PLCR_TOK_MAX as u64) as u32;
        let eir_raw = pir_raw.saturating_sub(cir_raw);
        let eir_t = clamp_u64(eir_raw, 1, FNK_PLCR_TOK_MAX as u64) as u32;

        let cbs_raw = (cir_w * FNK_PLCR_ECN_CBS_MS) / 8_000;
        let ebs_raw = (pir_wire * FNK_PLCR_ECN_EBS_MS) / 8_000;
        let cbs_b = clamp_u64(
            cbs_raw,
            FNK_PLCR_CBS_MIN_BYTES as u64,
            FNK_PLCR_CBS_MAX_BYTES as u64,
        ) as u32;
        let ebs_b = clamp_u64(
            ebs_raw,
            FNK_PLCR_EBS_MIN_BYTES as u64,
            FNK_PLCR_EBS_MAX_BYTES as u64,
        ) as u32;
        (cir_w, eir_w, cir_t, eir_t, cbs_b, ebs_b, 1u8)
    } else {
        let cir_raw = pir_wire / unit_u64;
        let cir_t = clamp_u64(cir_raw, 1, FNK_PLCR_TOK_MAX as u64) as u32;
        let cbs_raw = (pir_wire * FNK_PLCR_NO_ECN_CBS_MS) / 8_000;
        let cbs_b = clamp_u64(
            cbs_raw,
            FNK_PLCR_CBS_MIN_BYTES as u64,
            FNK_PLCR_CBS_MAX_BYTES as u64,
        ) as u32;
        (pir_wire, 0u64, cir_t, 0u32, cbs_b, 0u32, 0u8)
    };

    let prev_cbs_valid =
        input.prev_cbs >= FNK_PLCR_CBS_MIN_BYTES && input.prev_cbs <= FNK_PLCR_CBS_MAX_BYTES;
    let (cbs, cbs_preserved) = if prev_cbs_valid
        && within_pct_strict(
            ideal_cbs as u64,
            input.prev_cbs as u64,
            FNK_PLCR_CBS_STABLE_PCT as u64,
        ) {
        (input.prev_cbs, 1u8)
    } else {
        (ideal_cbs, 0u8)
    };

    // RFC 4115 coupled mode (matching 737/782): Bucket C overflow feeds Bucket E when eir_tok > 0.
    let cf_flag = if eir_tok > 0 { 1u8 } else { 0u8 };
    let cm_flag = 1u8;
    let cd_mode = FNK_PLCR_CD_MODE_TRTCM;
    let pkt_sign = 0u8;
    let words = fnk_sqm_plcr_pack(cir_tok, cbs, eir_tok, ebs, cd_mode, cf_flag, cm_flag, pkt_sign)?;

    Ok(FnkPlcr4095Profile {
        effective_rate_kbps: rate_kbps,
        unit_bps,
        pir_wire_bps: pir_wire,
        cir_wire_bps: cir_wire,
        eir_wire_bps: eir_wire,
        cir_tok,
        eir_tok,
        cbs,
        ideal_cbs,
        ebs,
        cd_mode,
        cf_flag,
        cm_flag,
        pkt_sign,
        yellow_ecn,
        cbs_preserved,
        _pad: [0; 2],
        words,
    })
}

/// Plans a tear-free live PLCR 4095/4094 update from `prev` to `input`.
///
/// Strategy:
/// 1. Deadband (`< 3%` rate delta with unchanged encap/ECN mode/CIR%) -> `Skip` (`word_mask = 0`).
/// 2. Live steady-state update where `cbs` (and `ebs` if ECN) stay within `< 25%` of `prev`:
///    holds `prev.active_cbs` and `prev.active_ebs` so `w[2]` is bit-identical and ONLY
///    `w[0]` (new `cir`) and/or `w[1]` (new `eir`) are written (`SingleWordTokens`, zero cross-word tear!).
/// 3. Cold init, mode/ECN toggle, or `>= 25%` burst shift:
///    - `ping_pong_enabled == true`: writes full 3 words (`word_mask = 0b111`) to the inactive
///      PLCR bucket (`4094` <-> `4095`) and signals atomic active-bucket flip (`PingPongFlip`).
///    - `ping_pong_enabled == false`: writes full 3 words (`word_mask = 0b111`) to `active_id` (`FullWrite`).
pub fn fnk_sqm_plcr4095_plan_update(
    prev: &FnkPlcrLiveState,
    input: &FnkPlcr4095Input,
    ping_pong_enabled: bool,
) -> Result<FnkPlcrUpdatePlan, i32> {
    if input.rate_kbps == 0 {
        return Err(ERR_EINVAL);
    }
    let input_encap = match FnkWanEncap::from_u8(input.encap) {
        Some(e) => e,
        None => return Err(ERR_EINVAL),
    };
    let prev_encap = match FnkWanEncap::from_u8(prev.active_encap) {
        Some(e) => e,
        None => return Err(ERR_EINVAL),
    };

    let active_id = if prev.active_plcr_id == FNK_WAN_DL_PLCR_ALT_ID {
        FNK_WAN_DL_PLCR_ALT_ID
    } else {
        FNK_WAN_DL_PLCR_PRIMARY_ID
    };
    let inactive_id = if active_id == FNK_WAN_DL_PLCR_PRIMARY_ID {
        FNK_WAN_DL_PLCR_ALT_ID
    } else {
        FNK_WAN_DL_PLCR_PRIMARY_ID
    };

    let want_ecn: u8 = if input.ecn_ce_mark != 0 { 1 } else { 0 };
    let want_cir_pct = if want_ecn != 0 {
        normalize_ecn_cir_pct(input.ecn_cir_pct) as u8
    } else {
        100
    };
    let clamped_rate = clamp_u32(input.rate_kbps, 1, FNK_SQM_MAX_RATE_KBPS);

    let same_mode = prev.active_rate_kbps > 0
        && prev_encap == input_encap
        && prev.active_ecn_ce_mark == want_ecn
        && (want_ecn == 0
            || normalize_ecn_cir_pct(prev.active_ecn_cir_pct as u32) as u8 == want_cir_pct);

    // 1. Deadband check (< 3% change in steady state -> Skip, zero MMIO churn),
    //    unless token_unit (clock recalibration) shifted quantized hardware tokens.
    let same_token_unit = if same_mode {
        let recalc_prev_inp = FnkPlcr4095Input {
            rate_kbps: prev.active_rate_kbps,
            unit_bps: input.unit_bps,
            ecn_cir_pct: want_cir_pct as u32,
            prev_cbs: prev.active_cbs,
            encap: prev_encap as u8,
            ecn_ce_mark: want_ecn,
            _pad: [0; 2],
        };
        let prev_raw = fnk_sqm_plcr_unpack(prev.active_words);
        let recalc_prev = fnk_sqm_plcr4095_calc(&recalc_prev_inp)?;
        recalc_prev.cir_tok == prev_raw.cir && recalc_prev.eir_tok == prev_raw.eir
    } else {
        false
    };

    if same_mode
        && same_token_unit
        && within_pct_strict(
            clamped_rate as u64,
            prev.active_rate_kbps as u64,
            FNK_PLCR_DEADBAND_PCT as u64,
        )
    {
        let mut hold_input = *input;
        hold_input.prev_cbs = prev.active_cbs;
        let profile = fnk_sqm_plcr4095_calc(&hold_input)?;
        return Ok(FnkPlcrUpdatePlan {
            action: FnkPlcrUpdateAction::Skip,
            word_mask: 0,
            target_plcr_id: active_id,
            next_active_plcr_id: active_id,
            _pad: [0; 2],
            profile,
        });
    }

    // Compute fresh ideal profile first (`prev_cbs = 0`) to inspect true BDP burst delta.
    let mut fresh_input = *input;
    fresh_input.prev_cbs = 0;
    let fresh = fnk_sqm_plcr4095_calc(&fresh_input)?;

    // 2. Tear-free single-word token-only update when mode matches and bursts are within < 25%.
    let prev_cbs_in_range =
        prev.active_cbs >= FNK_PLCR_CBS_MIN_BYTES && prev.active_cbs <= FNK_PLCR_CBS_MAX_BYTES;
    let prev_ebs_ok = if want_ecn != 0 {
        prev.active_ebs >= FNK_PLCR_EBS_MIN_BYTES
            && prev.active_ebs <= FNK_PLCR_EBS_MAX_BYTES
            && within_pct_strict(
                fresh.ebs as u64,
                prev.active_ebs as u64,
                FNK_PLCR_CBS_STABLE_PCT as u64,
            )
    } else {
        prev.active_ebs == 0
    };

    if same_mode
        && prev_cbs_in_range
        && prev_ebs_ok
        && within_pct_strict(
            fresh.ideal_cbs as u64,
            prev.active_cbs as u64,
            FNK_PLCR_CBS_STABLE_PCT as u64,
        )
    {
        let held_words = fnk_sqm_plcr_pack(
            fresh.cir_tok,
            prev.active_cbs,
            fresh.eir_tok,
            prev.active_ebs,
            fresh.cd_mode,
            fresh.cf_flag,
            fresh.cm_flag,
            fresh.pkt_sign,
        )?;
        // Verify w[2] did not change at all before issuing single-word token-only update.
        if held_words[2] == prev.active_words[2] {
            let mut mask = 0u8;
            if held_words[0] != prev.active_words[0] {
                mask |= 0b001;
            }
            if held_words[1] != prev.active_words[1] {
                mask |= 0b010;
            }
            let mut held_profile = fresh;
            held_profile.cbs = prev.active_cbs;
            held_profile.ebs = prev.active_ebs;
            held_profile.cbs_preserved = 1;
            held_profile.words = held_words;
            let action = if mask == 0 {
                FnkPlcrUpdateAction::Skip
            } else {
                FnkPlcrUpdateAction::SingleWordTokens
            };
            return Ok(FnkPlcrUpdatePlan {
                action,
                word_mask: mask,
                target_plcr_id: active_id,
                next_active_plcr_id: active_id,
                _pad: [0; 2],
                profile: held_profile,
            });
        }
    }

    // 3. Full 3-word profile write (ping-pong inactive bucket + flip, or in-place fallback).
    if ping_pong_enabled {
        Ok(FnkPlcrUpdatePlan {
            action: FnkPlcrUpdateAction::PingPongFlip,
            word_mask: 0b111,
            target_plcr_id: inactive_id,
            next_active_plcr_id: inactive_id,
            _pad: [0; 2],
            profile: fresh,
        })
    } else {
        Ok(FnkPlcrUpdatePlan {
            action: FnkPlcrUpdateAction::FullWrite,
            word_mask: 0b111,
            target_plcr_id: active_id,
            next_active_plcr_id: active_id,
            _pad: [0; 2],
            profile: fresh,
        })
    }
}

/// C-ABI export: OC-recalibrated PLCR token unit in bps.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_meter_unit_bps(p1376_vco_hz: u64, is_zx279132: u8) -> u32 {
    fnk_sqm_meter_unit_bps(p1376_vco_hz, is_zx279132 != 0)
}

/// C-ABI export: compute BDP-tightened PLCR 4095 profile and packed 3-word image.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_plcr4095_calc(
    input: *const FnkPlcr4095Input,
    out: *mut FnkPlcr4095Profile,
) -> i32 {
    if input.is_null() || out.is_null() {
        return ERR_EINVAL;
    }
    let inp = unsafe { &*input };
    match fnk_sqm_plcr4095_calc(inp) {
        Ok(prof) => {
            unsafe {
                *out = prof;
            }
            ERR_OK
        }
        Err(rc) => rc,
    }
}

/// C-ABI export: plan a tear-free live PLCR 4095/4094 update.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_plcr4095_plan_update(
    prev: *const FnkPlcrLiveState,
    input: *const FnkPlcr4095Input,
    ping_pong_enabled: u8,
    out: *mut FnkPlcrUpdatePlan,
) -> i32 {
    if prev.is_null() || input.is_null() || out.is_null() {
        return ERR_EINVAL;
    }
    let prev_ref = unsafe { &*prev };
    let inp_ref = unsafe { &*input };
    match fnk_sqm_plcr4095_plan_update(prev_ref, inp_ref, ping_pong_enabled != 0) {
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
    fn exact_360m_pppoe_ecn_values_and_3word_roundtrip() {
        let inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        let p = fnk_sqm_plcr4095_calc(&inp).expect("360M PPPoE must succeed");

        assert_eq!(p.effective_rate_kbps, 360_000);
        assert_eq!(p.unit_bps, 44_041);
        assert_eq!(p.pir_wire_bps, 388_800_000);
        assert_eq!(p.cir_wire_bps, 373_248_000);
        assert_eq!(p.eir_wire_bps, 15_552_000);
        assert_eq!(p.cbs, 4_665_600);
        assert_eq!(p.ebs, 4_860_000);
        assert_eq!(p.cir_tok, 8_475);
        assert_eq!(p.eir_tok, 353);
        assert_eq!(p.cf_flag, 1);
        assert_eq!(p.cm_flag, 1);
        assert_eq!(p.cd_mode, 2);
        assert_eq!(p.yellow_ecn, 1);
        assert_eq!(p.cbs_preserved, 0);

        // Verify bit-exact pack/unpack against zx279133-native.c layout.
        let unpacked = fnk_sqm_plcr_unpack(p.words);
        assert_eq!(unpacked.cir, 8_475);
        assert_eq!(unpacked.cbs, 4_665_600);
        assert_eq!(unpacked.eir, 353);
        assert_eq!(unpacked.ebs, 4_860_000);
        assert_eq!(unpacked.cd_mode, 2);
        assert_eq!(unpacked.cf_flag, 1);
        assert_eq!(unpacked.cm_flag, 1);
        assert_eq!(unpacked.pkt_sign, 0);
    }

    #[test]
    fn ipoe_overhead_and_non_ecn_100ms_cbs() {
        let mut inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Ipoe);
        inp.ecn_ce_mark = 0;
        let p = fnk_sqm_plcr4095_calc(&inp).expect("360M IPoE non-ECN must succeed");

        // 360_000 * 1070 = 385_200_000 bps (+7.0% IPoE L2+VLAN+24B wire compensation)
        assert_eq!(p.pir_wire_bps, 385_200_000);
        assert_eq!(p.cir_wire_bps, 385_200_000);
        assert_eq!(p.eir_wire_bps, 0);
        assert_eq!(p.eir_tok, 0);
        assert_eq!(p.ebs, 0);
        assert_eq!(p.cf_flag, 0);
        assert_eq!(p.yellow_ecn, 0);
        // 100 ms = 385_200_000 * 100 / 8000 = 4_815_000 bytes
        assert_eq!(p.cbs, 4_815_000);
        assert!(p.cbs <= FNK_PLCR_CBS_MAX_BYTES);
        assert_eq!(p.cir_tok, 8_746);
    }

    #[test]
    fn ten_gbps_overflow_safety_and_18bit_token_saturation() {
        // 10 Gbps (10_000_000 kbps) + input above 10G clamps safely without overflow.
        let inp_10g = FnkPlcr4095Input::new_ecn(15_000_000, FnkWanEncap::Pppoe);
        let p = fnk_sqm_plcr4095_calc(&inp_10g).expect("10G clamp must succeed");
        assert_eq!(p.effective_rate_kbps, FNK_SQM_MAX_RATE_KBPS);
        assert_eq!(p.pir_wire_bps, 10_800_000_000);
        assert_eq!(p.cir_wire_bps, 10_368_000_000);
        assert_eq!(p.cbs, FNK_PLCR_CBS_MAX_BYTES);
        assert_eq!(p.ebs, FNK_PLCR_EBS_MAX_BYTES);
        assert_eq!(p.cir_tok, 235_416);
        assert_eq!(p.eir_tok, 9_810);
        assert_eq!(p.cf_flag, 1);
        assert!(p.cir_tok <= FNK_PLCR_TOK_MAX);
        assert!(p.eir_tok <= FNK_PLCR_TOK_MAX);

        // Force 18-bit token saturation with an artificially small unit_bps.
        let mut sat = FnkPlcr4095Input::new_ecn(FNK_SQM_MAX_RATE_KBPS, FnkWanEncap::Pppoe);
        sat.unit_bps = 1_000;
        let ps = fnk_sqm_plcr4095_calc(&sat).expect("saturation must clamp, not fail");
        assert_eq!(ps.cir_tok, FNK_PLCR_TOK_MAX);
        assert_eq!(ps.eir_tok, FNK_PLCR_TOK_MAX);
        let unpacked = fnk_sqm_plcr_unpack(ps.words);
        assert_eq!(unpacked.cir, FNK_PLCR_TOK_MAX);
        assert_eq!(unpacked.eir, FNK_PLCR_TOK_MAX);

        // Zero rate returns -EINVAL.
        let zero = FnkPlcr4095Input::new_ecn(0, FnkWanEncap::Pppoe);
        assert_eq!(fnk_sqm_plcr4095_calc(&zero), Err(ERR_EINVAL));
    }

    #[test]
    fn ecn_cir_pct_clamps_75_to_98_and_defaults_to_96() {
        let mut lo = FnkPlcr4095Input::new_ecn(100_000, FnkWanEncap::Ipoe);
        lo.ecn_cir_pct = 50;
        let plo = fnk_sqm_plcr4095_calc(&lo).unwrap();
        assert_eq!(plo.cir_wire_bps, (plo.pir_wire_bps * 75) / 100);

        let mut hi = FnkPlcr4095Input::new_ecn(100_000, FnkWanEncap::Ipoe);
        hi.ecn_cir_pct = 100;
        let phi = fnk_sqm_plcr4095_calc(&hi).unwrap();
        assert_eq!(phi.cir_wire_bps, (phi.pir_wire_bps * 98) / 100);

        let mut def = FnkPlcr4095Input::new_ecn(100_000, FnkWanEncap::Ipoe);
        def.ecn_cir_pct = 0;
        let pdef = fnk_sqm_plcr4095_calc(&def).unwrap();
        assert_eq!(pdef.cir_wire_bps, (pdef.pir_wire_bps * 96) / 100);

        let mut explicit = FnkPlcr4095Input::new_ecn(100_000, FnkWanEncap::Ipoe);
        explicit.ecn_cir_pct = 94;
        let pexp = fnk_sqm_plcr4095_calc(&explicit).unwrap();
        assert_eq!(pexp.cir_wire_bps, (pexp.pir_wire_bps * 94) / 100);
    }

    #[test]
    fn tear_free_live_update_deadband_single_word_and_ping_pong() {
        let init_inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        let cold = FnkPlcrLiveState::cold();

        // Cold init with ping-pong enabled programs inactive bucket 4094 and flips.
        let plan0 = fnk_sqm_plcr4095_plan_update(&cold, &init_inp, true).unwrap();
        assert_eq!(plan0.action, FnkPlcrUpdateAction::PingPongFlip);
        assert_eq!(plan0.word_mask, 0b111);
        assert_eq!(plan0.target_plcr_id, FNK_WAN_DL_PLCR_ALT_ID);
        assert_eq!(plan0.next_active_plcr_id, FNK_WAN_DL_PLCR_ALT_ID);
        assert_eq!(plan0.profile.cf_flag, 1);

        let live = FnkPlcrLiveState::from_profile(
            &plan0.profile,
            FnkWanEncap::Pppoe,
            FNK_PLCR_DEFAULT_ECN_CIR_PCT as u8,
            plan0.next_active_plcr_id,
        );

        // < 3% delta (360M -> 352M = -2.22%) => Skip (0 MMIO writes).
        let tiny_inp = FnkPlcr4095Input::new_ecn(352_000, FnkWanEncap::Pppoe);
        let plan_skip = fnk_sqm_plcr4095_plan_update(&live, &tiny_inp, true).unwrap();
        assert_eq!(plan_skip.action, FnkPlcrUpdateAction::Skip);
        assert_eq!(plan_skip.word_mask, 0);

        // -8% delta (360M -> 331.2M): outside 3% deadband, < 25% CBS delta =>
        // single-word token-only update keeping CBS & EBS fixed (ZERO cross-word tear!).
        let step8_inp = FnkPlcr4095Input::new_ecn(331_200, FnkWanEncap::Pppoe);
        let plan_sw = fnk_sqm_plcr4095_plan_update(&live, &step8_inp, true).unwrap();
        assert_eq!(plan_sw.action, FnkPlcrUpdateAction::SingleWordTokens);
        assert_eq!(plan_sw.word_mask, 0b011); // w[0] & w[1] only; w[2] untouched!
        assert_eq!(plan_sw.profile.cbs, live.active_cbs);
        assert_eq!(plan_sw.profile.ebs, live.active_ebs);
        assert_eq!(plan_sw.profile.words[2], live.active_words[2]);
        // Cross-word CBS bits in w[0][31:18] and w[1][12:0] MUST remain bit-identical!
        assert_eq!(plan_sw.profile.words[0] >> 18, live.active_words[0] >> 18);
        assert_eq!(plan_sw.profile.words[1] & 0x1fff, live.active_words[1] & 0x1fff);
        assert_eq!(plan_sw.profile.words[1] >> 31, live.active_words[1] >> 31);

        // -35% delta (360M -> 234M): >= 25% CBS shift => ping-pong full write to 4095 + flip.
        let step35_inp = FnkPlcr4095Input::new_ecn(234_000, FnkWanEncap::Pppoe);
        let plan_pp = fnk_sqm_plcr4095_plan_update(&live, &step35_inp, true).unwrap();
        assert_eq!(plan_pp.action, FnkPlcrUpdateAction::PingPongFlip);
        assert_eq!(plan_pp.word_mask, 0b111);
        assert_eq!(plan_pp.target_plcr_id, FNK_WAN_DL_PLCR_PRIMARY_ID);
        assert_eq!(plan_pp.next_active_plcr_id, FNK_WAN_DL_PLCR_PRIMARY_ID);
        assert_eq!(plan_pp.profile.cbs_preserved, 0);

        // Same -35% delta without ping-pong falls back to FullWrite on active bucket.
        let plan_fw = fnk_sqm_plcr4095_plan_update(&live, &step35_inp, false).unwrap();
        assert_eq!(plan_fw.action, FnkPlcrUpdateAction::FullWrite);
        assert_eq!(plan_fw.word_mask, 0b111);
        assert_eq!(plan_fw.target_plcr_id, live.active_plcr_id);
    }

    #[test]
    fn oc_meter_unit_recalibration_matches_patch_761() {
        assert_eq!(fnk_sqm_meter_unit_bps(FNK_P1376_STOCK_HZ, false), 44_041);
        assert_eq!(fnk_sqm_meter_unit_bps(0, false), 44_041);
        assert_eq!(fnk_sqm_meter_unit_bps(1_500_000_000, true), 44_041);
        // 1.5 GHz OC VCO: (1_500_000_000 / 4 * 8 + 62_499) / 62_500 = 48_000
        assert_eq!(fnk_sqm_meter_unit_bps(1_500_000_000, false), 48_000);
    }

    #[test]
    fn hybrid_ecn_360m_1000m_2500m_pppoe_coupled_100ms_burst_and_wire_overhead() {
        // 360 Mbps PPPoE hybrid_ecn with explicit user ecn_cir_pct = 94.
        let mut inp_94 = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        inp_94.ecn_cir_pct = 94;
        let p94 = fnk_sqm_plcr4095_calc(&inp_94).expect("360M PPPoE 94% must succeed");
        assert_eq!(p94.cf_flag, 1, "RFC 4115 coupled mode required when eir_tok > 0");
        assert_eq!(p94.pir_wire_bps, 388_800_000); // +8.0% covers IPv4 +6.34% & IPv6 +7.86%
        assert_eq!(p94.cir_wire_bps, 365_472_000); // 94% of wire PIR (> 360M nominal)
        assert_eq!(p94.eir_wire_bps, 23_328_000);
        assert_eq!(p94.cir_tok, 8_298);
        assert_eq!(p94.eir_tok, 530);
        assert_eq!(p94.cbs, 4_568_400); // 100 ms at CIR (>= 4.5 MB, not 537 KB)
        assert_eq!(p94.ebs, 4_860_000); // 100 ms at PIR (>= 4.5 MB, not 380 KB)
        assert!(p94.cbs >= 4_500_000 && p94.ebs >= 4_500_000);
        let u94 = fnk_sqm_plcr_unpack(p94.words);
        assert_eq!(u94.cf_flag, 1);
        assert_eq!(u94.cbs, 4_568_400);
        assert_eq!(u94.ebs, 4_860_000);

        // 360 Mbps PPPoE hybrid_ecn with default fallback ecn_cir_pct = 0 -> 96% (matches 782).
        let mut inp_def = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        inp_def.ecn_cir_pct = 0;
        let pdef = fnk_sqm_plcr4095_calc(&inp_def).expect("360M PPPoE default must succeed");
        assert_eq!(pdef.cf_flag, 1);
        assert_eq!(pdef.pir_wire_bps, 388_800_000);
        assert_eq!(pdef.cir_wire_bps, 373_248_000); // 96% of wire PIR
        assert_eq!(pdef.eir_wire_bps, 15_552_000);
        assert_eq!(pdef.cir_tok, 8_475);
        assert_eq!(pdef.eir_tok, 353);
        assert_eq!(pdef.cbs, 4_665_600);
        assert_eq!(pdef.ebs, 4_860_000);
        assert_eq!(fnk_sqm_plcr_unpack(pdef.words).cf_flag, 1);

        // 1000 Mbps PPPoE scales cleanly past 1 MiB / 512 KiB up to 16 MiB cap.
        let mut inp_1g = FnkPlcr4095Input::new_ecn(1_000_000, FnkWanEncap::Pppoe);
        inp_1g.ecn_cir_pct = 94;
        let p1g = fnk_sqm_plcr4095_calc(&inp_1g).expect("1000M PPPoE must succeed");
        assert_eq!(p1g.cf_flag, 1);
        assert_eq!(p1g.pir_wire_bps, 1_080_000_000);
        assert_eq!(p1g.cir_wire_bps, 1_015_200_000);
        assert_eq!(p1g.cir_tok, 23_051);
        assert_eq!(p1g.eir_tok, 1_471);
        assert_eq!(p1g.cbs, 12_690_000);
        assert_eq!(p1g.ebs, 13_500_000);

        // 2500 Mbps PPPoE clamps cleanly to 16 MiB (16_777_216 <= 27-bit max 0x7ff_ffff).
        let inp_2g5 = FnkPlcr4095Input::new_ecn(2_500_000, FnkWanEncap::Pppoe);
        let p2g5 = fnk_sqm_plcr4095_calc(&inp_2g5).expect("2500M PPPoE must succeed");
        assert_eq!(p2g5.cf_flag, 1);
        assert_eq!(p2g5.cbs, 16_777_216);
        assert_eq!(p2g5.ebs, 16_777_216);
        assert!(p2g5.cbs <= FNK_PLCR_BURST_MAX_RAW && p2g5.ebs <= FNK_PLCR_BURST_MAX_RAW);
        let u2g5 = fnk_sqm_plcr_unpack(p2g5.words);
        assert_eq!(u2g5.cbs, 16_777_216);
        assert_eq!(u2g5.ebs, 16_777_216);
        assert_eq!(u2g5.cf_flag, 1);

        // Low-rate link clamps CBS/EBS to 128 KiB floor.
        let inp_5m = FnkPlcr4095Input::new_ecn(5_000, FnkWanEncap::Pppoe);
        let p5m = fnk_sqm_plcr4095_calc(&inp_5m).expect("5M PPPoE must succeed");
        assert_eq!(p5m.cbs, 131_072);
        assert_eq!(p5m.ebs, 131_072);
        assert_eq!(p5m.cf_flag, 1);
    }

    #[test]
    fn plcr_only_mode_uses_uncoupled_cf_flag_zero_and_100ms_cbs() {
        let mut inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        inp.ecn_ce_mark = 0;
        let p = fnk_sqm_plcr4095_calc(&inp).expect("360M PPPoE plcr_only must succeed");
        assert_eq!(p.pir_wire_bps, 388_800_000);
        assert_eq!(p.cir_wire_bps, 388_800_000);
        assert_eq!(p.eir_wire_bps, 0);
        assert_eq!(p.cir_tok, 8_828);
        assert_eq!(p.eir_tok, 0);
        assert_eq!(p.cbs, 4_860_000);
        assert_eq!(p.ebs, 0);
        assert_eq!(p.cf_flag, 0, "single-rate plcr_only (eir_tok == 0) must keep cf_flag == 0");
        assert_eq!(p.yellow_ecn, 0);
        let unpacked = fnk_sqm_plcr_unpack(p.words);
        assert_eq!(unpacked.cf_flag, 0);
        assert_eq!(unpacked.eir, 0);
        assert_eq!(unpacked.ebs, 0);
        assert_eq!(unpacked.cbs, 4_860_000);

        // Live updates in plcr_only mode stay tear-free even when caller stored non-100 active_ecn_cir_pct.
        let live = FnkPlcrLiveState::from_profile(&p, FnkWanEncap::Pppoe, 94, FNK_WAN_DL_PLCR_PRIMARY_ID);
        let mut tiny = inp;
        tiny.rate_kbps = 352_000;
        let plan_skip = fnk_sqm_plcr4095_plan_update(&live, &tiny, false).unwrap();
        assert_eq!(plan_skip.action, FnkPlcrUpdateAction::Skip);

        let mut step8 = inp;
        step8.rate_kbps = 331_200;
        let plan_sw = fnk_sqm_plcr4095_plan_update(&live, &step8, false).unwrap();
        assert_eq!(plan_sw.action, FnkPlcrUpdateAction::SingleWordTokens);
        assert_eq!(plan_sw.word_mask, 0b001); // only w[0] (cir) changed; w[1] & w[2] untouched
        assert_eq!(plan_sw.profile.cf_flag, 0);
        assert_eq!(plan_sw.profile.cbs, live.active_cbs);
    }

    #[test]
    fn invalid_encap_discriminant_returns_einval() {
        let mut bad_inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        bad_inp.encap = 2;
        assert_eq!(fnk_sqm_plcr4095_calc(&bad_inp), Err(ERR_EINVAL));

        let mut prof = fnk_sqm_plcr4095_calc(&FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe)).unwrap();
        assert_eq!(ferro_npu_sqm_plcr4095_calc(&bad_inp, &mut prof), ERR_EINVAL);

        let cold = FnkPlcrLiveState::cold();
        assert_eq!(fnk_sqm_plcr4095_plan_update(&cold, &bad_inp, true), Err(ERR_EINVAL));

        let mut bad_prev = cold;
        bad_prev.active_encap = 99;
        let good_inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        assert_eq!(fnk_sqm_plcr4095_plan_update(&bad_prev, &good_inp, true), Err(ERR_EINVAL));

        let mut plan = fnk_sqm_plcr4095_plan_update(&cold, &good_inp, true).unwrap();
        assert_eq!(ferro_npu_sqm_plcr4095_plan_update(&bad_prev, &good_inp, 1, &mut plan), ERR_EINVAL);
        assert_eq!(ferro_npu_sqm_plcr4095_plan_update(&cold, &bad_inp, 1, &mut plan), ERR_EINVAL);
    }

    #[test]
    fn token_unit_recalibration_bypasses_deadband() {
        let init_inp = FnkPlcr4095Input::new_ecn(360_000, FnkWanEncap::Pppoe);
        let plan0 = fnk_sqm_plcr4095_plan_update(&FnkPlcrLiveState::cold(), &init_inp, false).unwrap();
        let live = FnkPlcrLiveState::from_profile(
            &plan0.profile,
            FnkWanEncap::Pppoe,
            FNK_PLCR_DEFAULT_ECN_CIR_PCT as u8,
            FNK_WAN_DL_PLCR_PRIMARY_ID,
        );

        // Recalibrated token unit (e.g. OC VCO 1.5 GHz -> 48_000 bps) with unchanged
        // or < 3% rate delta MUST NOT be skipped by the rate deadband.
        for rate in [360_000u32, 355_000u32] {
            let mut recal_inp = FnkPlcr4095Input::new_ecn(rate, FnkWanEncap::Pppoe);
            recal_inp.unit_bps = 48_000;
            let plan = fnk_sqm_plcr4095_plan_update(&live, &recal_inp, false).unwrap();
            assert_eq!(plan.action, FnkPlcrUpdateAction::SingleWordTokens);
            assert_eq!(plan.word_mask, 0b011);
            assert_eq!(plan.profile.unit_bps, 48_000);
            let expected = fnk_sqm_plcr4095_calc(&recal_inp).unwrap();
            assert_eq!(plan.profile.cir_tok, expected.cir_tok);
            assert_eq!(plan.profile.eir_tok, expected.eir_tok);
            assert_ne!(plan.profile.cir_tok, plan0.profile.cir_tok);
        }
    }
}
