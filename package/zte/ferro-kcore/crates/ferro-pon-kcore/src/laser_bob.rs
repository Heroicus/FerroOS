// SPDX-License-Identifier: GPL-2.0-only
//! Dual-BoB (`738`) EEPROM/Calibration Verifier, SFF-8472 Pure-Integer DDM
//! Evaluator, and Fail-Closed Optical Laser Safety Latch.
//!
//! Pure `core`-only, ZERO floating-point (`f32`/`f64`), ZERO heap, ZERO panic.

use crate::ploam_fsm::{FPK_MODE_GPON, FPK_ONU_O7_EMERGENCY_STOP};
use crate::{EBADMSG, EBUSY, EINVAL, EPERM, OK};

// ---------------------------------------------------------------------------
// Dual-BoB Calibration Header & Format Constants
// ---------------------------------------------------------------------------

pub const FPK_BOB_CALIB_MAGIC: u32 = 0x424f_4231; // "BOB1"
pub const FPK_BOB_CALIB_VERSION: u16 = 1;

pub const FPK_BOB_SLOT_PRIMARY: u8 = 0;
pub const FPK_BOB_SLOT_AUX_GPON: u8 = 1;

pub const FPK_BOB_CHIP_GN25L95: u8 = 1;
pub const FPK_BOB_CHIP_GN28L95: u8 = 2;
pub const FPK_BOB_CHIP_GN28L96: u8 = 3;
pub const FPK_BOB_CHIP_UX3326S: u8 = 4;

pub const FPK_BOB_RAW_GN28_LEN: usize = 1028; // 1024 B LUT + 4 B LE IEEE CRC32
pub const FPK_BOB_RAW_UX3326_LEN: usize = 5744; // 5740 B LUT + 4 B LE IEEE CRC32
pub const FPK_SFF_A0_MIN_LEN: usize = 96;

/// SFF-8472 A2h `0x6e` Status/Control register bits (`738` Dual-BoB).
pub const FPK_A2_REG6E_RX_LOS_BIT: u8 = 1 << 1;
pub const FPK_A2_REG6E_TX_FAULT_BIT: u8 = 1 << 2;
pub const FPK_A2_REG6E_SOFT_TX_DIS_BIT: u8 = 1 << 6;

/// Dark optical floor in `0.01 dBm` units (`-40.00 dBm`).
pub const FPK_DDM_FLOOR_001DBM: i32 = -4000;

// SFF-8472 Alarm / Warning Bitmask Flags
pub const FPK_DDM_F_TEMP_HIGH: u32 = 1 << 0;
pub const FPK_DDM_F_TEMP_LOW: u32 = 1 << 1;
pub const FPK_DDM_F_VCC_HIGH: u32 = 1 << 2;
pub const FPK_DDM_F_VCC_LOW: u32 = 1 << 3;
pub const FPK_DDM_F_BIAS_HIGH: u32 = 1 << 4;
pub const FPK_DDM_F_BIAS_LOW: u32 = 1 << 5;
pub const FPK_DDM_F_TX_PWR_HIGH: u32 = 1 << 6;
pub const FPK_DDM_F_TX_PWR_LOW: u32 = 1 << 7;
pub const FPK_DDM_F_RX_PWR_HIGH: u32 = 1 << 8;
pub const FPK_DDM_F_RX_PWR_LOW: u32 = 1 << 9;

// Fail-Closed Laser Safety Latch Fault Bits
pub const FPK_SAFETY_F_O7_EMERGENCY: u32 = 1 << 0;
pub const FPK_SAFETY_F_ROGUE_TX: u32 = 1 << 1;
pub const FPK_SAFETY_F_OVER_TEMP: u32 = 1 << 2;
pub const FPK_SAFETY_F_TX_FAULT: u32 = 1 << 3;
pub const FPK_SAFETY_F_CALIB_CORRUPT: u32 = 1 << 4;
pub const FPK_SAFETY_F_OVER_BIAS: u32 = 1 << 5;
pub const FPK_SAFETY_F_OVER_TX_POWER: u32 = 1 << 6;

/// Hard thermal trip ceiling (`> 85.000 C`) and safe release hysteresis (`<= 80.000 C`).
pub const FPK_SAFETY_MAX_TEMP_MILLI_C: i32 = 85_000;
pub const FPK_SAFETY_COOL_TEMP_MILLI_C: i32 = 80_000;
pub const FPK_SAFETY_MAX_BIAS_UA: u32 = 90_000; // 90 mA
pub const FPK_SAFETY_MAX_TX_001DBM: i32 = 700; // +7.00 dBm
pub const FPK_SAFETY_ROGUE_TX_001DBM: i32 = -2000; // > -20.00 dBm while BEN off = rogue shine
pub const FPK_SAFETY_MAX_STUCK_TX_MS: u32 = 50; // Continuous burst > 50 ms = rogue TX

pub const FPK_ALARM_LEVEL_OK: u8 = 0;
pub const FPK_ALARM_LEVEL_WARN: u8 = 1;
pub const FPK_ALARM_LEVEL_CRITICAL: u8 = 2;

/// Dual-BoB Calibration Header (`#[repr(C)]`, 32 bytes).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkBobCalibHeader {
    pub magic: u32,
    pub payload_len: u32,
    pub payload_crc32: u32,
    pub flags: u32,
    pub version: u16,
    pub min_temp_c: i16,
    pub max_temp_c: i16,
    pub max_bias_ma: u16,
    pub bob_slot: u8,
    pub chip_type: u8,
    pub _pad: [u8; 2],
    pub header_crc32: u32,
}

/// Pure-integer decoded SFF-8472 DDM telemetry sample.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkDdmSample {
    pub temp_milli_c: i32,
    pub vcc_mv: u32,
    pub bias_ua: u32,
    pub tx_power_001dbm: i32,
    pub rx_power_001dbm: i32,
    pub valid: u8,
    pub tx_dark: u8,
    pub rx_dark: u8,
    pub _pad: u8,
}

/// SFF-8472 integer alarm and warning thresholds.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkDdmThresholds {
    pub temp_high_alarm_mc: i32,
    pub temp_high_warn_mc: i32,
    pub temp_low_warn_mc: i32,
    pub temp_low_alarm_mc: i32,
    pub vcc_high_alarm_mv: u32,
    pub vcc_high_warn_mv: u32,
    pub vcc_low_warn_mv: u32,
    pub vcc_low_alarm_mv: u32,
    pub bias_high_alarm_ua: u32,
    pub bias_high_warn_ua: u32,
    pub bias_low_warn_ua: u32,
    pub bias_low_alarm_ua: u32,
    pub tx_high_alarm_001dbm: i32,
    pub tx_high_warn_001dbm: i32,
    pub tx_low_warn_001dbm: i32,
    pub tx_low_alarm_001dbm: i32,
    pub rx_high_alarm_001dbm: i32,
    pub rx_high_warn_001dbm: i32,
    pub rx_low_warn_001dbm: i32,
    pub rx_low_alarm_001dbm: i32,
}

impl FpkDdmThresholds {
    pub const fn defaults() -> Self {
        Self {
            temp_high_alarm_mc: FPK_SAFETY_MAX_TEMP_MILLI_C,
            temp_high_warn_mc: 75_000,
            temp_low_warn_mc: -10_000,
            temp_low_alarm_mc: -20_000,
            vcc_high_alarm_mv: 3630,
            vcc_high_warn_mv: 3500,
            vcc_low_warn_mv: 3100,
            vcc_low_alarm_mv: 2970,
            bias_high_alarm_ua: FPK_SAFETY_MAX_BIAS_UA,
            bias_high_warn_ua: 75_000,
            bias_low_warn_ua: 2_000,
            bias_low_alarm_ua: 500,
            tx_high_alarm_001dbm: FPK_SAFETY_MAX_TX_001DBM,
            tx_high_warn_001dbm: 500,
            tx_low_warn_001dbm: 0,
            tx_low_alarm_001dbm: -100,
            rx_high_alarm_001dbm: -400,
            rx_high_warn_001dbm: -600,
            rx_low_warn_001dbm: -2800,
            rx_low_alarm_001dbm: -3000,
        }
    }
}

/// Fail-closed Dual-BoB laser safety latch context.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkLaserSafetyCtx {
    pub latched_faults: u32,
    pub active_faults: u32,
    pub trip_count: u32,
    pub max_temp_milli_c: i32,
    pub cool_temp_milli_c: i32,
    pub max_bias_ua: u32,
    pub has_aux_gpon_bob: u8,
    pub pri_calib_ok: u8,
    pub aux_calib_ok: u8,
    pub tx_allowed: u8,
    pub last_pon_mode: u8,
    pub _pad: [u8; 3],
}

/// Per-cycle laser safety evaluation inputs.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkLaserSafetyInput {
    pub ddm: FpkDdmSample,
    pub tx_burst_stuck_ms: u32,
    pub pon_mode: u8,
    pub onu_state: u8,
    pub tx_requested: u8,
    pub detect_tx_allowed: u8,
    pub rogue_tx_pin: u8,
    pub tx_fault_pin: u8,
    pub ben_expected_off: u8,
    pub cur_aux_reg6e: u8,
    pub calib_corrupt_event: u8,
    pub _pad: [u8; 3],
}

/// Dual-BoB TX control and laser safety decision.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FpkLaserSafetyDecision {
    pub latched_faults: u32,
    pub active_faults: u32,
    pub tx_allowed: u8,
    pub force_tx_disable: u8,
    pub use_aux_gpon_bob: u8,
    pub pri_tx_enable: u8,
    pub aux_tx_enable: u8,
    pub aux_mux_select: u8,
    pub aux_reg6e_next: u8,
    pub newly_tripped: u8,
    pub alarm_level: u8,
    pub _pad: [u8; 3],
}

// ---------------------------------------------------------------------------
// Compile-Time IEEE 802.3 CRC-32 (0xedb88320) for BoB Calibration Blobs
// ---------------------------------------------------------------------------

const IEEE_CRC32_POLY_REV: u32 = 0xedb8_8320;

const fn make_ieee_crc32_table() -> [u32; 256] {
    let mut tbl = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut b = 0;
        while b < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ IEEE_CRC32_POLY_REV;
            } else {
                c >>= 1;
            }
            b += 1;
        }
        tbl[i] = c;
        i += 1;
    }
    tbl
}

static IEEE_CRC32_TABLE: [u32; 256] = make_ieee_crc32_table();

/// Reflected IEEE 802.3 CRC-32 (`0xedb88320`, `"123456789"` -> `0xcbf43926`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        let idx = ((crc as u8) ^ b) as usize;
        crc = (crc >> 8) ^ IEEE_CRC32_TABLE[idx];
    }
    !crc
}

// ---------------------------------------------------------------------------
// Pure-Integer 0.1 uW -> 0.01 dBm Converter (exact to +/-0.01 dBm, zero FP!)
// ---------------------------------------------------------------------------

/// Precomputed `round(1000 * 1000 * log10(1 + i/128))` for `i in 0..=128`
/// (units: `1e-5 dBm`, i.e., `0.001` of a `0.01 dBm` tick).
/// Generated purely from integer Taylor/rational log series or exact table.
/// Table size: 129 * 4 = 516 bytes in `.rodata` (0 stack bytes).
static LOG10_MANT_LUT: [u32; 129] = [
    0, 3380, 6733, 10061, 13364, 16642, 19895, 23124, 26329, 29511, 32669, 35805, 38918, 42009,
    45078, 48126, 51153, 54158, 57143, 60107, 63052, 65976, 68881, 71767, 74634, 77481, 80311,
    83122, 85915, 88690, 91447, 94187, 96910, 99616, 102305, 104978, 107634, 110274, 112898,
    115507, 118099, 120677, 123239, 125786, 128318, 130836, 133339, 135828, 138303, 140763, 143210,
    145643, 148063, 150469, 152861, 155241, 157608, 159962, 162303, 164632, 166948, 169252, 171544,
    173823, 176091, 178347, 180592, 182825, 185046, 187256, 189455, 191643, 193820, 195986, 198141,
    200286, 202420, 204544, 206657, 208760, 210853, 212936, 215009, 217072, 219126, 221170, 223204,
    225228, 227244, 229250, 231247, 233234, 235213, 237182, 239143, 241095, 243038, 244973, 246898,
    248816, 250725, 252626, 254518, 256402, 258278, 260146, 262006, 263858, 265702, 267538, 269367,
    271188, 273001, 274807, 276605, 278396, 280180, 281956, 283725, 285487, 287242, 288989, 290730,
    292464, 294191, 295911, 297624, 299330, 301030,
];

/// Converts SFF-8472 optical power (`0.1 uW` LSB, `u16`) into signed `0.01 dBm`
/// using pure integer arithmetic (`<= 0.01 dBm` accuracy across `1..=65535`).
///
/// `0` returns `-4000` (`-40.00 dBm` dark floor).
#[inline]
pub fn uw10_to_001dbm(raw_01uw: u16) -> i32 {
    if raw_01uw == 0 {
        return FPK_DDM_FLOOR_001DBM;
    }
    let lz = raw_01uw.leading_zeros(); // 0..=15
    let exp = 15u32 - lz; // floor(log2(raw)) in 0..=15
    let norm = (raw_01uw as u32) << lz; // 32768..=65535 (1.0 .. <2.0 in Q15)
    let rem = norm - 32768u32; // 0..=32767
    let idx = ((rem >> 8) & 0x7f) as usize; // 0..=127
    let frac = rem & 0xff; // 0..=255

    let y0 = LOG10_MANT_LUT[idx];
    let y1 = LOG10_MANT_LUT[idx + 1];
    // Exact linear interpolation over 256 substeps
    let mant_scaled = y0 + (((y1 - y0) * frac + 128) >> 8);
    // 1000 * 1000 * log10(2) = 301_029.995664 -> use 301_030 per octave
    let total_micro_dbm = exp * 301_030u32 + mant_scaled;
    let rounded_001dbm = ((total_micro_dbm + 500) / 1000) as i32;
    rounded_001dbm - 4000
}

/// Decodes SFF-8472 A2h `0x60..0x69` (10 bytes) into pure-integer physical units.
pub fn decode_ddm(raw_a2_60: &[u8; 10], calibrated: bool, out: &mut FpkDdmSample) -> i32 {
    if !calibrated {
        *out = FpkDdmSample {
            temp_milli_c: 0,
            vcc_mv: 0,
            bias_ua: 0,
            tx_power_001dbm: FPK_DDM_FLOOR_001DBM,
            rx_power_001dbm: FPK_DDM_FLOOR_001DBM,
            valid: 0,
            tx_dark: 1,
            rx_dark: 1,
            _pad: 0,
        };
        return OK;
    }

    let temp_raw = i16::from_be_bytes([raw_a2_60[0], raw_a2_60[1]]) as i32;
    let vcc_raw = u16::from_be_bytes([raw_a2_60[2], raw_a2_60[3]]) as u32;
    let bias_raw = u16::from_be_bytes([raw_a2_60[4], raw_a2_60[5]]) as u32;
    let tx_raw = u16::from_be_bytes([raw_a2_60[6], raw_a2_60[7]]);
    let rx_raw = u16::from_be_bytes([raw_a2_60[8], raw_a2_60[9]]);

    // Signed 1/256 degC -> rounded milli-degC
    let t_scaled = temp_raw * 1000;
    let temp_milli_c = if t_scaled >= 0 {
        (t_scaled + 128) / 256
    } else {
        (t_scaled - 128) / 256
    };
    let vcc_mv = (vcc_raw + 5) / 10;
    let bias_ua = bias_raw * 2;
    let tx_power_001dbm = uw10_to_001dbm(tx_raw);
    let rx_power_001dbm = uw10_to_001dbm(rx_raw);

    *out = FpkDdmSample {
        temp_milli_c,
        vcc_mv,
        bias_ua,
        tx_power_001dbm,
        rx_power_001dbm,
        valid: 1,
        tx_dark: if tx_raw == 0 { 1 } else { 0 },
        rx_dark: if rx_raw == 0 { 1 } else { 0 },
        _pad: 0,
    };
    OK
}

/// Evaluates SFF-8472 alarm and warning bitmasks from an integer [`FpkDdmSample`].
pub fn eval_ddm_alarms(
    sample: &FpkDdmSample,
    thr: &FpkDdmThresholds,
    out_alarms: &mut u32,
    out_warns: &mut u32,
) -> i32 {
    if sample.valid == 0 {
        *out_alarms = 0;
        *out_warns = 0;
        return EINVAL;
    }

    let mut al = 0u32;
    let mut wn = 0u32;

    if sample.temp_milli_c > thr.temp_high_alarm_mc {
        al |= FPK_DDM_F_TEMP_HIGH;
    } else if sample.temp_milli_c > thr.temp_high_warn_mc {
        wn |= FPK_DDM_F_TEMP_HIGH;
    }
    if sample.temp_milli_c < thr.temp_low_alarm_mc {
        al |= FPK_DDM_F_TEMP_LOW;
    } else if sample.temp_milli_c < thr.temp_low_warn_mc {
        wn |= FPK_DDM_F_TEMP_LOW;
    }

    if sample.vcc_mv > thr.vcc_high_alarm_mv {
        al |= FPK_DDM_F_VCC_HIGH;
    } else if sample.vcc_mv > thr.vcc_high_warn_mv {
        wn |= FPK_DDM_F_VCC_HIGH;
    }
    if sample.vcc_mv < thr.vcc_low_alarm_mv {
        al |= FPK_DDM_F_VCC_LOW;
    } else if sample.vcc_mv < thr.vcc_low_warn_mv {
        wn |= FPK_DDM_F_VCC_LOW;
    }

    if sample.bias_ua > thr.bias_high_alarm_ua {
        al |= FPK_DDM_F_BIAS_HIGH;
    } else if sample.bias_ua > thr.bias_high_warn_ua {
        wn |= FPK_DDM_F_BIAS_HIGH;
    }
    if sample.bias_ua < thr.bias_low_alarm_ua {
        al |= FPK_DDM_F_BIAS_LOW;
    } else if sample.bias_ua < thr.bias_low_warn_ua {
        wn |= FPK_DDM_F_BIAS_LOW;
    }

    if sample.tx_power_001dbm > thr.tx_high_alarm_001dbm {
        al |= FPK_DDM_F_TX_PWR_HIGH;
    } else if sample.tx_power_001dbm > thr.tx_high_warn_001dbm {
        wn |= FPK_DDM_F_TX_PWR_HIGH;
    }
    if sample.tx_power_001dbm < thr.tx_low_alarm_001dbm {
        al |= FPK_DDM_F_TX_PWR_LOW;
    } else if sample.tx_power_001dbm < thr.tx_low_warn_001dbm {
        wn |= FPK_DDM_F_TX_PWR_LOW;
    }

    if sample.rx_power_001dbm > thr.rx_high_alarm_001dbm {
        al |= FPK_DDM_F_RX_PWR_HIGH;
    } else if sample.rx_power_001dbm > thr.rx_high_warn_001dbm {
        wn |= FPK_DDM_F_RX_PWR_HIGH;
    }
    if sample.rx_power_001dbm < thr.rx_low_alarm_001dbm {
        al |= FPK_DDM_F_RX_PWR_LOW;
    } else if sample.rx_power_001dbm < thr.rx_low_warn_001dbm {
        wn |= FPK_DDM_F_RX_PWR_LOW;
    }

    *out_alarms = al;
    *out_warns = wn;
    OK
}

// ---------------------------------------------------------------------------
// Dual-BoB EEPROM & Calibration Header / Checksum Verifiers
// ---------------------------------------------------------------------------

/// Verifies SFF-8472 A0h EEPROM `CC_BASE` (byte 63) and `CC_EXT` (byte 95).
pub fn verify_sff_a0(a0: &[u8]) -> i32 {
    if a0.len() < FPK_SFF_A0_MIN_LEN {
        return EINVAL;
    }
    let id = match a0.first() {
        Some(&v) => v,
        None => return EINVAL,
    };
    if id == 0x00 || id == 0xff {
        return EBADMSG;
    }

    let mut sum_base = 0u8;
    let mut i = 0usize;
    while i < 63 {
        if let Some(&b) = a0.get(i) {
            sum_base = sum_base.wrapping_add(b);
        }
        i += 1;
    }
    let cc_base = match a0.get(63) {
        Some(&v) => v,
        None => return EINVAL,
    };
    if sum_base != cc_base {
        return EBADMSG;
    }

    let mut sum_ext = 0u8;
    let mut j = 64usize;
    while j < 95 {
        if let Some(&b) = a0.get(j) {
            sum_ext = sum_ext.wrapping_add(b);
        }
        j += 1;
    }
    let cc_ext = match a0.get(95) {
        Some(&v) => v,
        None => return EINVAL,
    };
    if sum_ext != cc_ext {
        return EBADMSG;
    }
    OK
}

/// Computes the canonical little-endian IEEE CRC-32 over the first 28 bytes of [`FpkBobCalibHeader`].
pub fn calib_header_crc32(hdr: &FpkBobCalibHeader) -> u32 {
    let mut buf = [0u8; 28];
    let m = hdr.magic.to_le_bytes();
    let pl = hdr.payload_len.to_le_bytes();
    let pc = hdr.payload_crc32.to_le_bytes();
    let fl = hdr.flags.to_le_bytes();
    let ver = hdr.version.to_le_bytes();
    let tmin = hdr.min_temp_c.to_le_bytes();
    let tmax = hdr.max_temp_c.to_le_bytes();
    let bmax = hdr.max_bias_ma.to_le_bytes();

    buf[0] = m[0];
    buf[1] = m[1];
    buf[2] = m[2];
    buf[3] = m[3];
    buf[4] = pl[0];
    buf[5] = pl[1];
    buf[6] = pl[2];
    buf[7] = pl[3];
    buf[8] = pc[0];
    buf[9] = pc[1];
    buf[10] = pc[2];
    buf[11] = pc[3];
    buf[12] = fl[0];
    buf[13] = fl[1];
    buf[14] = fl[2];
    buf[15] = fl[3];
    buf[16] = ver[0];
    buf[17] = ver[1];
    buf[18] = tmin[0];
    buf[19] = tmin[1];
    buf[20] = tmax[0];
    buf[21] = tmax[1];
    buf[22] = bmax[0];
    buf[23] = bmax[1];
    buf[24] = hdr.bob_slot;
    buf[25] = hdr.chip_type;
    buf[26] = hdr._pad[0];
    buf[27] = hdr._pad[1];

    crc32_ieee(&buf)
}

/// Verifies a Dual-BoB calibration header and its associated payload CRC-32.
pub fn verify_calib_header(hdr: &FpkBobCalibHeader, payload: &[u8]) -> i32 {
    if hdr.magic != FPK_BOB_CALIB_MAGIC || hdr.version != FPK_BOB_CALIB_VERSION {
        return EBADMSG;
    }
    if hdr.bob_slot > FPK_BOB_SLOT_AUX_GPON {
        return EINVAL;
    }
    if hdr.chip_type == 0 || hdr.chip_type > FPK_BOB_CHIP_UX3326S {
        return EINVAL;
    }
    if hdr.min_temp_c >= hdr.max_temp_c || hdr.max_bias_ma == 0 || hdr.max_bias_ma > 150 {
        return EINVAL;
    }
    if hdr.payload_len == 0 || (hdr.payload_len as usize) != payload.len() || payload.len() > 8192 {
        return EINVAL;
    }
    if calib_header_crc32(hdr) != hdr.header_crc32 {
        return EBADMSG;
    }
    if crc32_ieee(payload) != hdr.payload_crc32 {
        return EBADMSG;
    }
    OK
}

/// Verifies raw ZTE Dual-BoB calibration blobs (1028B GN25L95/GN28L95/GN28L96
/// or 5744B UX3326S) with trailing little-endian IEEE CRC-32.
pub fn verify_raw_bob_blob(blob: &[u8], out_crc32: Option<&mut u32>) -> i32 {
    if blob.len() != FPK_BOB_RAW_GN28_LEN && blob.len() != FPK_BOB_RAW_UX3326_LEN {
        return EINVAL;
    }
    let payload_len = blob.len() - 4;
    let payload = match blob.get(..payload_len) {
        Some(s) => s,
        None => return EINVAL,
    };

    // Reject erased/blank flash (all 0x00 or all 0xff)
    let mut all_zero = true;
    let mut all_ff = true;
    for &b in payload {
        if b != 0x00 {
            all_zero = false;
        }
        if b != 0xff {
            all_ff = false;
        }
    }
    if all_zero || all_ff {
        return EBADMSG;
    }

    let c0 = blob.get(payload_len).copied().unwrap_or(0);
    let c1 = blob.get(payload_len + 1).copied().unwrap_or(0);
    let c2 = blob.get(payload_len + 2).copied().unwrap_or(0);
    let c3 = blob.get(payload_len + 3).copied().unwrap_or(0);
    let stored = u32::from_le_bytes([c0, c1, c2, c3]);
    let calc = crc32_ieee(payload);
    if let Some(slot) = out_crc32 {
        *slot = calc;
    }
    if stored != calc {
        return EBADMSG;
    }
    OK
}

/// Checks whether Dual-BoB A2h lower RX registers report completely dark RX (`738`).
#[inline]
pub const fn bob_is_rx_dark(rx_hi: u8, rx_lo: u8, reg6e: u8) -> bool {
    rx_hi == 0 && rx_lo == 0 && (reg6e & FPK_A2_REG6E_RX_LOS_BIT) != 0
}

// ---------------------------------------------------------------------------
// Fail-Closed Dual-BoB Laser Safety Latch
// ---------------------------------------------------------------------------

/// Initializes [`FpkLaserSafetyCtx`] fail-closed (TX disabled until calibration verified).
pub fn safety_init(ctx: &mut FpkLaserSafetyCtx, has_aux_gpon_bob: bool) -> i32 {
    ctx.latched_faults = 0;
    ctx.active_faults = 0;
    ctx.trip_count = 0;
    ctx.max_temp_milli_c = FPK_SAFETY_MAX_TEMP_MILLI_C;
    ctx.cool_temp_milli_c = FPK_SAFETY_COOL_TEMP_MILLI_C;
    ctx.max_bias_ua = FPK_SAFETY_MAX_BIAS_UA;
    ctx.has_aux_gpon_bob = if has_aux_gpon_bob { 1 } else { 0 };
    ctx.pri_calib_ok = 0; // Fail-closed!
    ctx.aux_calib_ok = 0; // Fail-closed!
    ctx.tx_allowed = 0;
    ctx.last_pon_mode = 0xff;
    ctx._pad = [0; 3];
    OK
}

/// Records EEPROM/calibration verification state for primary or auxiliary GPON BoB.
/// Marking a slot unverified immediately trips `FPK_SAFETY_F_CALIB_CORRUPT`.
pub fn safety_set_calib(ctx: &mut FpkLaserSafetyCtx, bob_slot: u8, verified: bool) -> i32 {
    match bob_slot {
        FPK_BOB_SLOT_PRIMARY => {
            ctx.pri_calib_ok = if verified { 1 } else { 0 };
        }
        FPK_BOB_SLOT_AUX_GPON => {
            ctx.aux_calib_ok = if verified { 1 } else { 0 };
        }
        _ => return EINVAL,
    }
    if !verified {
        ctx.latched_faults |= FPK_SAFETY_F_CALIB_CORRUPT;
        ctx.tx_allowed = 0;
        ctx.trip_count = ctx.trip_count.wrapping_add(1);
    }
    OK
}

#[inline]
fn compute_live_faults(ctx: &FpkLaserSafetyCtx, inp: &FpkLaserSafetyInput) -> (u32, bool) {
    let use_aux = ctx.has_aux_gpon_bob != 0 && inp.pon_mode == FPK_MODE_GPON;
    let active_calib_ok = if use_aux {
        ctx.aux_calib_ok != 0
    } else {
        ctx.pri_calib_ok != 0
    };

    let mut faults = 0u32;
    if inp.onu_state == FPK_ONU_O7_EMERGENCY_STOP {
        faults |= FPK_SAFETY_F_O7_EMERGENCY;
    }
    if inp.calib_corrupt_event != 0 || !active_calib_ok {
        faults |= FPK_SAFETY_F_CALIB_CORRUPT;
    }
    if inp.tx_fault_pin != 0 || (inp.cur_aux_reg6e & FPK_A2_REG6E_TX_FAULT_BIT) != 0 {
        faults |= FPK_SAFETY_F_TX_FAULT;
    }
    if inp.rogue_tx_pin != 0 || inp.tx_burst_stuck_ms >= FPK_SAFETY_MAX_STUCK_TX_MS {
        faults |= FPK_SAFETY_F_ROGUE_TX;
    }
    if inp.ddm.valid != 0 {
        if inp.ddm.temp_milli_c > ctx.max_temp_milli_c {
            faults |= FPK_SAFETY_F_OVER_TEMP;
        }
        if inp.ddm.bias_ua > ctx.max_bias_ua {
            faults |= FPK_SAFETY_F_OVER_BIAS;
        }
        if inp.ddm.tx_power_001dbm > FPK_SAFETY_MAX_TX_001DBM {
            faults |= FPK_SAFETY_F_OVER_TX_POWER;
        }
        if inp.ben_expected_off != 0
            && inp.ddm.tx_dark == 0
            && inp.ddm.tx_power_001dbm > FPK_SAFETY_ROGUE_TX_001DBM
        {
            faults |= FPK_SAFETY_F_ROGUE_TX;
        }
    }
    (faults, use_aux)
}

/// Evaluates all laser safety interlocks and computes Dual-BoB TX control outputs.
///
/// Any safety fault latches permanently until explicitly cleared via [`safety_clear`]
/// once all live conditions have returned to safe operating margins.
pub fn safety_eval(
    ctx: &mut FpkLaserSafetyCtx,
    inp: &FpkLaserSafetyInput,
    out: &mut FpkLaserSafetyDecision,
) -> i32 {
    let (live_faults, use_aux) = compute_live_faults(ctx, inp);
    let prev_latched = ctx.latched_faults;

    ctx.active_faults = live_faults;
    ctx.last_pon_mode = inp.pon_mode;

    let newly_tripped = if (live_faults & !prev_latched) != 0 {
        ctx.latched_faults |= live_faults;
        ctx.trip_count = ctx.trip_count.wrapping_add(1);
        1u8
    } else {
        ctx.latched_faults |= live_faults;
        0u8
    };

    let safe_to_enable = ctx.latched_faults == 0
        && live_faults == 0
        && inp.tx_requested != 0
        && inp.detect_tx_allowed != 0;

    ctx.tx_allowed = if safe_to_enable { 1 } else { 0 };

    let pri_tx = safe_to_enable && !use_aux;
    let aux_tx = safe_to_enable && use_aux;

    // 738: A2h 0x51:0x6e BIT(6) Soft TX Disable (0 = enabled, 1 = disabled)
    let aux_reg6e_next = if aux_tx {
        inp.cur_aux_reg6e & !FPK_A2_REG6E_SOFT_TX_DIS_BIT
    } else {
        inp.cur_aux_reg6e | FPK_A2_REG6E_SOFT_TX_DIS_BIT
    };

    let alarm_level = if ctx.latched_faults != 0 || live_faults != 0 {
        FPK_ALARM_LEVEL_CRITICAL
    } else if inp.ddm.valid != 0 && inp.ddm.temp_milli_c > ctx.cool_temp_milli_c {
        FPK_ALARM_LEVEL_WARN
    } else {
        FPK_ALARM_LEVEL_OK
    };

    *out = FpkLaserSafetyDecision {
        latched_faults: ctx.latched_faults,
        active_faults: live_faults,
        tx_allowed: ctx.tx_allowed,
        force_tx_disable: if safe_to_enable { 0 } else { 1 },
        use_aux_gpon_bob: if use_aux { 1 } else { 0 },
        pri_tx_enable: if pri_tx { 1 } else { 0 },
        aux_tx_enable: if aux_tx { 1 } else { 0 },
        aux_mux_select: if use_aux { 1 } else { 0 },
        aux_reg6e_next,
        newly_tripped,
        alarm_level,
        _pad: [0; 3],
    };
    OK
}

/// Attempts to clear a tripped laser safety latch.
///
/// Fails closed (`-EPERM` / `-EBUSY`) if ANY live fault remains active OR if
/// temperature has not cooled below `cool_temp_milli_c` (5 C thermal hysteresis).
pub fn safety_clear(ctx: &mut FpkLaserSafetyCtx, inp: &FpkLaserSafetyInput) -> i32 {
    let (live_faults, _use_aux) = compute_live_faults(ctx, inp);
    ctx.active_faults = live_faults;

    if (live_faults & FPK_SAFETY_F_O7_EMERGENCY) != 0
        || (live_faults & FPK_SAFETY_F_CALIB_CORRUPT) != 0
    {
        return EPERM;
    }
    if live_faults != 0 {
        return EBUSY;
    }
    // Enforce thermal cooldown hysteresis if over-temp was latched
    if (ctx.latched_faults & FPK_SAFETY_F_OVER_TEMP) != 0
        && inp.ddm.valid != 0
        && inp.ddm.temp_milli_c > ctx.cool_temp_milli_c
    {
        return EBUSY;
    }

    ctx.latched_faults = 0;
    OK
}
