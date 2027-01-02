// SPDX-License-Identifier: GPL-2.0-only
//! Dual UX3326S & UX3326 BOSA Optical Transceiver Driver (Pure Rust, Zero `libm`).
//!
//! Features 100% parity with `ux3326s.c` + `ux3326.c`:
//! - Dynamic DT `zte,fttr-i2c` / `i2c1` bus discovery via `zwrt_olt::bus`
//! - GPIO6 (`0x000038 BIT6`) hardware reset pulse (`200ms/50ms` UX3326S, `11ms/10ms` UX3326)
//! - Root-private `0700` calibration cache with `O_NOFOLLOW | O_NONBLOCK` safety checks
//! - UX3326S: `5744 B` `bob_ux3326s.bin` IEEE CRC32 LE, `{0x66,0x99,0x55,0xaa}` unlock,
//!   page `0x80` `0xc4` `"UX3326S"` chip ID, LUT `0x81..=0x85` + page `0x80` + Lower A2
//!   programming & readback verify, `0x90` BIT3 latch, SFF-8472 DDM (`0x6d..0x76`),
//!   2-poll brownout POR calibration auto-reload (cap 3), and 3-poll I2C fault laser-off latch!
//! - UX3326: `1344 B` `bob_ux3326.bin` CRC32 LE OR `/etc/zte/UX3326.ini` parser,
//!   4-table temperature LUT validation & compensation, periodic brownout sentinel recovery.

use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use zwrt_olt::bus::{discover_ux3326_i2c_bus, LinuxUx3326I2c, Ux3326I2cBus};
use zwrt_olt::ux3326::{crc32_le, raw01uw_to_dbm, Ux3326Calibration};

use crate::types::{
    err, log_err, log_info, reg, BosaState, FttrContext, UX3326S_CAL_SIZE, UX3326_CAL_SIZE,
    UX3326_I2C_ADDR,
};
use crate::zx201;

// ============================================================================
// UX3326S Constants
// ============================================================================

const S_BLOB_CRC_LEN: usize = UX3326S_CAL_SIZE - 4;
const S_REG_COEFF: u8 = 0x2c;
const S_COEFF_LEN: usize = 40;
const S_REG_DDM: u8 = 0x6d;
const S_DDM_LEN: usize = 10;
const S_REG_PASSWD0: u8 = 0x7b;
const S_REG_PAGE_SEL: u8 = 0x7f;
const S_PAGE_MAIN: u8 = 0x80;
const S_REG_P80_LATCH: u8 = 0x90;
const S_LATCH_BIT: u8 = 0x08;
const S_REG_P80_CHIP_ID: u8 = 0xc4;
const S_CHIP_ID: &[u8; 7] = b"UX3326S";

const S_OFF_LOWER_A2: usize = 0x0100;
const S_LEN_LOWER_A2: usize = 108;
const S_OFF_PAGE80: usize = 0x0200;
const S_LEN_PAGE80: usize = 44;
const S_OFF_MOD_LUT: usize = 0x0b00;
const S_MOD_LUT_LEN: usize = 84;

const S_BYTE_MS: u64 = 1;
const S_PAGE_MS: u64 = 5;
const S_RESET_LOW_MS: u64 = 200;
const S_RESET_HIGH_MS: u64 = 50;
pub const S_MAX_RELOADS: u8 = 3;
pub const S_I2C_FAULT_POLLS: u8 = 3;

const S_UNLOCK_PASSWD: [u8; 4] = [0x66, 0x99, 0x55, 0xaa];

struct SPageLut {
    page: u8,
    off: usize,
    count: usize,
    bits: usize,
}

const S_LUTS: &[SPageLut] = &[
    SPageLut { page: 0x81, off: 0x0a00, count: 84, bits: 10 },
    SPageLut { page: 0x82, off: 0x0b00, count: 84, bits: 10 },
    SPageLut { page: 0x83, off: 0x0d00, count: 42, bits: 10 },
    SPageLut { page: 0x84, off: 0x0c00, count: 42, bits: 10 },
    SPageLut { page: 0x85, off: 0x0f00, count: 42, bits: 6 },
];

// ============================================================================
// UX3326 Legacy Constants
// ============================================================================

const UX3326_RESET_LOW_MS: u64 = 11;
const UX3326_RESET_HIGH_MS: u64 = 10;
const UX3326_LUT_LEN: usize = 84;
const UX3326_LUT_PERIOD_MS: i64 = 5000;

struct Ux3326LutDef {
    name: &'static str,
    off: usize,
    flag: usize,
    reg: u8,
    max_eighths: u32,
}

const UX3326_LUTS: &[Ux3326LutDef] = &[
    Ux3326LutDef { name: "bias", off: 0x038, flag: 0x538, reg: 0x04, max_eighths: 13 },
    Ux3326LutDef { name: "modulation", off: 0x0e0, flag: 0x539, reg: 0x06, max_eighths: 13 },
    Ux3326LutDef { name: "APD", off: 0x188, flag: 0x53b, reg: 0x1e, max_eighths: 10 },
    Ux3326LutDef { name: "APC", off: 0x230, flag: 0x53a, reg: 0x08, max_eighths: 10 },
];

// ============================================================================
// Root-Private 0700 Cache & Safe `O_NOFOLLOW | O_NONBLOCK` File Helpers
// ============================================================================

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const O_NOFOLLOW: i32 = 0o400000;
#[cfg(target_os = "macos")]
const O_NOFOLLOW: i32 = 0x0100;

#[cfg(unix)]
fn current_euid() -> u32 {
    extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

pub fn cal_dir_ok(cal_dir: &Path) -> bool {
    if let Err(e) = fs::create_dir_all(cal_dir) {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            return false;
        }
    }
    let Ok(meta) = fs::symlink_metadata(cal_dir) else {
        return false;
    };
    if !meta.file_type().is_dir() || meta.uid() != current_euid() {
        return false;
    }
    if (meta.mode() & 0o077) != 0 {
        let perm = fs::Permissions::from_mode(0o700);
        if fs::set_permissions(cal_dir, perm).is_err() {
            return false;
        }
    }
    true
}

pub fn open_cal_file(path: &Path, own_cache: bool) -> Option<File> {
    let mut flags = ferro_sys::libc_ffi::O_NONBLOCK;
    if own_cache {
        flags |= O_NOFOLLOW;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    if own_cache && (meta.uid() != current_euid() || (meta.mode() & 0o022) != 0) {
        return None;
    }
    Some(file)
}

pub fn cache_cal_buf(cal_dir: &Path, filename: &str, buf: &[u8]) {
    if !cal_dir_ok(cal_dir) {
        return;
    }
    let cache_path = cal_dir.join(filename);
    let tmp_path = cal_dir.join(format!("{filename}.tmp"));
    let _ = fs::remove_file(&tmp_path);

    let open_res = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp_path);
    let Ok(mut f) = open_res else {
        return;
    };
    use std::io::Write;
    if f.write_all(buf).is_ok() {
        drop(f);
        if fs::rename(&tmp_path, &cache_path).is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
    } else {
        drop(f);
        let _ = fs::remove_file(&tmp_path);
    }
}

// ============================================================================
// Pure UX3326S Packing, CRC32 & DDM Helpers
// ============================================================================

pub fn ux3326s_pack(src: &[u8], count: usize, bits: usize) -> Vec<u8> {
    let mut acc = 0u32;
    let mut have = 0usize;
    let mut dst = Vec::with_capacity((count * bits + 7) / 8);
    let mask = (1u32 << bits) - 1;
    for i in 0..count {
        let v = ((src[2 * i] as u32) << 8) | (src[2 * i + 1] as u32);
        acc = (acc << bits) | (v & mask);
        have += bits;
        while have >= 8 {
            have -= 8;
            dst.push((acc >> have) as u8);
            acc = if have == 0 {
                0
            } else {
                acc & ((1u32 << have) - 1)
            };
        }
    }
    if have > 0 {
        dst.push(((acc << (8 - have)) & 0xff) as u8);
    }
    dst
}

pub fn ux3326s_blob_valid(blob: &[u8]) -> Option<u32> {
    if blob.len() != UX3326S_CAL_SIZE {
        return None;
    }
    let stored = u32::from_le_bytes([
        blob[S_BLOB_CRC_LEN],
        blob[S_BLOB_CRC_LEN + 1],
        blob[S_BLOB_CRC_LEN + 2],
        blob[S_BLOB_CRC_LEN + 3],
    ]);
    (crc32_le(&blob[..S_BLOB_CRC_LEN]) == stored).then_some(stored)
}

pub fn ux3326s_cal_problem(b: &BosaState) -> Option<&'static str> {
    if !b.cal_loaded || b.cal_buf.len() < UX3326S_CAL_SIZE {
        return Some("not loaded");
    }
    let coeff_start = S_OFF_LOWER_A2 + (S_REG_COEFF as usize);
    if b.cal_buf[coeff_start..coeff_start + S_COEFF_LEN]
        .iter()
        .all(|&v| v == 0)
    {
        return Some("no calibration coefficients");
    }
    let last_off = S_OFF_MOD_LUT + 2 * (S_MOD_LUT_LEN - 1);
    if b.cal_buf[last_off] == 0 && b.cal_buf[last_off + 1] == 0 {
        return Some("modulation LUT incomplete (stock ux3326s_proc would extrapolate it)");
    }
    None
}

pub fn ux3326s_decode_ddm(raw: &[u8; S_DDM_LEN], b: &mut BosaState) -> bool {
    if raw.iter().all(|&v| v == 0xff) {
        return false;
    }
    let temp_raw = i16::from_be_bytes([raw[0], raw[1]]);
    let vcc_raw = u16::from_be_bytes([raw[2], raw[3]]);
    let bias_raw = u16::from_be_bytes([raw[4], raw[5]]);
    let tx_raw = u16::from_be_bytes([raw[6], raw[7]]);
    let rx_raw = u16::from_be_bytes([raw[8], raw[9]]);

    b.temp_c = (temp_raw as f64) / 256.0;
    b.vcc_v = (vcc_raw as f64) * 0.0001;
    b.bias_ma = (bias_raw as f64) / 500.0;
    b.tx_power_dbm = raw01uw_to_dbm(tx_raw);
    b.rx_power_dbm = raw01uw_to_dbm(rx_raw);
    true
}

// ============================================================================
// UX3326S I2C Programming, POR Auto-Reload & 3-Poll I2C Fault Laser-Off Latch
// ============================================================================

fn s_write_reg(
    ctx: &FttrContext,
    i2c: &dyn Ux3326I2cBus,
    reg: u8,
    val: u8,
    ms: u64,
) -> Result<(), i32> {
    i2c.write_reg(UX3326_I2C_ADDR, reg, val).map_err(|_| err::EIO)?;
    if ms > 0 {
        ctx.clock.sleep_ms(ms);
    }
    Ok(())
}

fn s_select_page(ctx: &FttrContext, i2c: &dyn Ux3326I2cBus, page: u8) -> Result<(), i32> {
    s_write_reg(ctx, i2c, S_REG_PAGE_SEL, page, S_PAGE_MS)
}

fn s_write_seq(
    ctx: &FttrContext,
    i2c: &dyn Ux3326I2cBus,
    start: u8,
    buf: &[u8],
) -> Result<(), i32> {
    for (i, &b) in buf.iter().enumerate() {
        s_write_reg(ctx, i2c, start.wrapping_add(i as u8), b, S_BYTE_MS)?;
    }
    Ok(())
}

fn s_hw_reset(ctx: &FttrContext) {
    if ctx.bus.is_none() {
        return;
    }
    let _ = zx201::reg_write(ctx, reg::GPIO_OUT, 0);
    ctx.clock.sleep_ms(S_RESET_LOW_MS);
    let _ = zx201::reg_write(ctx, reg::GPIO_OUT, reg::UX3326_RST_N_BIT);
    ctx.clock.sleep_ms(S_RESET_HIGH_MS);
}

fn s_unlock(ctx: &mut FttrContext, i2c: &dyn Ux3326I2cBus) -> Result<(), i32> {
    ctx.bosa.id_ok = false;
    for (i, &pw) in S_UNLOCK_PASSWD.iter().enumerate() {
        s_write_reg(ctx, i2c, S_REG_PASSWD0 + (i as u8), pw, S_BYTE_MS)?;
    }
    s_select_page(ctx, i2c, S_PAGE_MAIN)?;
    let mut id = [0u8; 7];
    i2c.read_block(UX3326_I2C_ADDR, S_REG_P80_CHIP_ID, &mut id)
        .map_err(|_| err::EIO)?;
    if &id != S_CHIP_ID {
        let shown: String = id
            .iter()
            .map(|&c| {
                if (0x20..0x7f).contains(&c) {
                    c as char
                } else {
                    '.'
                }
            })
            .collect();
        log_info(&format!(
            "ux3326s: page 0x80 0xc4 reads \"{shown}\", not \"UX3326S\""
        ));
        return Err(err::ENODEV);
    }
    ctx.bosa.id_ok = true;
    Ok(())
}

fn s_verify(
    b: &mut BosaState,
    i2c: &dyn Ux3326I2cBus,
    page: u8,
    start_reg: u8,
    want: &[u8],
    last_mask: u8,
) -> Result<u32, i32> {
    let mut got = vec![0u8; want.len()];
    i2c.read_block(UX3326_I2C_ADDR, start_reg, &mut got)
        .map_err(|_| err::EIO)?;
    let mut bad = 0u32;
    for i in 0..want.len() {
        let m = if i + 1 == want.len() { last_mask } else { 0xff };
        if (got[i] & m) == (want[i] & m) {
            continue;
        }
        if bad < 4 {
            log_err(&format!(
                "ux3326s: page 0x{page:02x} reg 0x{:02x} reads 0x{:02x}, wrote 0x{:02x}",
                start_reg.wrapping_add(i as u8),
                got[i],
                want[i]
            ));
        }
        bad += 1;
    }
    b.verify_errors = b.verify_errors.saturating_add(bad);
    Ok(bad)
}

pub fn ux3326s_program(ctx: &mut FttrContext, i2c: &dyn Ux3326I2cBus) -> Result<(), i32> {
    ctx.bosa.calibrated = false;
    ctx.bosa.verify_errors = 0;
    if !ctx.bosa.cal_loaded || ctx.bosa.cal_rejected || ctx.bosa.cal_buf.len() < UX3326S_CAL_SIZE {
        return Err(err::EINVAL);
    }

    // Never upload LUTs while the 1490nm laser can still be on
    if zx201::olt_set_laser(ctx, false).is_err() {
        log_err("ux3326s laser-off guard failed");
        return Err(err::EIO);
    }

    let mut packed_tables: Vec<Vec<u8>> = Vec::with_capacity(S_LUTS.len());
    for lut in S_LUTS {
        let want_len = (lut.count * lut.bits + 7) / 8;
        let packed = ux3326s_pack(&ctx.bosa.cal_buf[lut.off..], lut.count, lut.bits);
        if packed.len() != want_len {
            return Err(err::EINVAL);
        }
        packed_tables.push(packed);
    }

    s_unlock(ctx, i2c)?;

    for (t, lut) in S_LUTS.iter().enumerate() {
        let used = (lut.count * lut.bits) % 8;
        let mask = if used != 0 {
            (0xffu16 << (8 - used)) as u8
        } else {
            0xff
        };
        s_select_page(ctx, i2c, lut.page)?;
        if let Err(rc) = s_write_seq(ctx, i2c, 0x80, &packed_tables[t]) {
            log_err(&format!(
                "ux3326s LUT page 0x{:02x} write failed (-{rc})",
                lut.page
            ));
            return Err(rc);
        }
        if lut.page >= 0x84 {
            ctx.clock.sleep_ms(S_PAGE_MS);
        }
        let bad = s_verify(&mut ctx.bosa, i2c, lut.page, 0x80, &packed_tables[t], mask)?;
        if bad != 0 {
            log_err(&format!(
                "ux3326s: LUT page 0x{:02x} readback mismatch ({bad})",
                lut.page
            ));
            return Err(err::EIO);
        }
    }

    let page80_data = ctx.bosa.cal_buf[S_OFF_PAGE80..S_OFF_PAGE80 + S_LEN_PAGE80].to_vec();
    s_select_page(ctx, i2c, S_PAGE_MAIN)?;
    s_write_seq(ctx, i2c, 0x80, &page80_data)?;
    let _ = s_verify(&mut ctx.bosa, i2c, S_PAGE_MAIN, 0x80, &page80_data, 0xff)?;

    let lower_a2 = ctx.bosa.cal_buf[S_OFF_LOWER_A2..S_OFF_LOWER_A2 + S_LEN_LOWER_A2].to_vec();
    s_select_page(ctx, i2c, S_PAGE_MAIN)?;
    s_write_seq(ctx, i2c, 0x00, &lower_a2)?;
    let _ = s_verify(&mut ctx.bosa, i2c, 0x00, 0x00, &lower_a2, 0xff)?;

    // 5ms pre-latch wait, page 0x80, pulse 0x90 BIT3
    ctx.clock.sleep_ms(S_PAGE_MS);
    s_select_page(ctx, i2c, S_PAGE_MAIN)?;
    let reg90 = i2c
        .read_reg(UX3326_I2C_ADDR, S_REG_P80_LATCH)
        .map_err(|_| err::EIO)?;
    ctx.clock.sleep_ms(S_PAGE_MS);
    s_write_reg(ctx, i2c, S_REG_P80_LATCH, reg90 | S_LATCH_BIT, S_PAGE_MS)?;
    s_write_reg(ctx, i2c, S_REG_P80_LATCH, reg90 & !S_LATCH_BIT, S_PAGE_MS)?;

    let mut coeff = [0u8; S_COEFF_LEN];
    i2c.read_block(UX3326_I2C_ADDR, S_REG_COEFF, &mut coeff)
        .map_err(|_| err::EIO)?;
    if coeff.iter().all(|&v| v == 0) {
        log_err("ux3326s: coefficients at 0x2c read 0 after load");
        return Err(err::EIO);
    }

    ctx.bosa.last_lut_idx = -1;
    ctx.bosa.calibrated = true;
    Ok(())
}

fn s_sample_ddm(ctx: &mut FttrContext) {
    let Some(i2c) = ctx.i2c.clone() else {
        return;
    };
    if !ctx.bosa.calibrated {
        return;
    }
    let mut raw = [0u8; S_DDM_LEN];
    if i2c
        .read_block(UX3326_I2C_ADDR, S_REG_DDM, &mut raw)
        .is_ok()
    {
        let _ = ux3326s_decode_ddm(&raw, &mut ctx.bosa);
    }
}

fn s_reload(ctx: &mut FttrContext, relight: bool, why: &str) -> bool {
    ctx.bosa.por_hits = 0;
    if zx201::olt_set_laser(ctx, false).is_err() {
        ctx.bosa.calibrated = false;
        zx201::olt_drop_onus(ctx);
        zx201::sync_datapath_sysfs(ctx, true);
        log_err(&format!(
            "ux3326s {why}: laser-off guard failed; refusing reset"
        ));
        return false;
    }
    zx201::olt_drop_onus(ctx);
    zx201::sync_datapath_sysfs(ctx, true);
    ctx.bosa.reloads = ctx.bosa.reloads.saturating_add(1);
    if ctx.bosa.reloads > S_MAX_RELOADS {
        ctx.bosa.calibrated = false;
        ctx.bosa.i2c_fault = false;
        ctx.bosa.i2c_fault_lit = false;
        log_err(&format!(
            "ux3326s {why} again; laser stays off until restart"
        ));
        return false;
    }
    log_err(&format!(
        "ux3326s {why}; reloading with the laser off ({})",
        ctx.bosa.reloads
    ));
    s_hw_reset(ctx);
    let Some(i2c) = ctx.i2c.clone() else {
        ctx.bosa.calibrated = false;
        return false;
    };
    if ux3326s_program(ctx, i2c.as_ref()).is_err() {
        ctx.bosa.calibrated = false;
        log_err("ux3326s reload failed; laser stays off");
        return false;
    }
    ctx.bosa.calibrated = true;
    ctx.bosa.i2c_fault_lit = false;
    if relight {
        zx201::olt_relock_reset(ctx);
        let _ = zx201::olt_set_laser(ctx, true);
    }
    true
}

fn s_i2c_fault(ctx: &mut FttrContext) {
    ctx.bosa.i2c_fault = true;
    ctx.bosa.i2c_fault_lit = ctx.laser_on;
    ctx.bosa.calibrated = false;
    ctx.bosa.por_hits = 0;
    zx201::olt_drop_onus(ctx);
    zx201::sync_datapath_sysfs(ctx, true);
    if zx201::olt_set_laser(ctx, false).is_ok() {
        log_err(&format!(
            "ux3326s: no I2C answer in {} polls in a row; BoB fault, laser off until it answers and is loaded again",
            ctx.bosa.i2c_fails
        ));
        s_hw_reset(ctx);
    } else {
        log_err(&format!(
            "ux3326s: no I2C answer in {} polls in a row; laser-off guard failed, skipping reset",
            ctx.bosa.i2c_fails
        ));
    }
}

pub fn ux3326s_poll_ddm(ctx: &mut FttrContext) {
    let Some(i2c) = ctx.i2c.clone() else {
        return;
    };
    s_sample_ddm(ctx);
    if !ctx.bosa.calibrated && !ctx.bosa.i2c_fault {
        return;
    }
    let mut coeff = [0u8; S_COEFF_LEN];
    if i2c
        .read_block(UX3326_I2C_ADDR, S_REG_COEFF, &mut coeff)
        .is_err()
    {
        if ctx.bosa.i2c_fault {
            return;
        }
        ctx.bosa.i2c_fails = ctx.bosa.i2c_fails.saturating_add(1);
        if ctx.bosa.i2c_fails >= S_I2C_FAULT_POLLS {
            s_i2c_fault(ctx);
        }
        return;
    }
    ctx.bosa.i2c_fails = 0;
    if ctx.bosa.i2c_fault {
        ctx.bosa.i2c_fault = false;
        log_info("ux3326s answers on I2C again");
        let want_relight = ctx.bosa.i2c_fault_lit && ctx.hw_ready && ctx.cfg.enabled;
        if !s_reload(ctx, want_relight, "came back from an I2C fault")
            && ctx.bosa.reloads <= S_MAX_RELOADS
        {
            ctx.bosa.i2c_fault = true;
        }
        return;
    }
    if coeff.iter().any(|&v| v != 0) {
        ctx.bosa.por_hits = 0;
        return;
    }
    ctx.bosa.por_hits = ctx.bosa.por_hits.saturating_add(1);
    if ctx.bosa.por_hits < 2 {
        return;
    }
    let was_lit = ctx.laser_on;
    let _ = s_reload(ctx, was_lit, "lost its calibration");
}

fn s_try_read_file(path: &Path, cal_dir: &Path, cache_tmp: bool) -> Option<Vec<u8>> {
    let cache_path = cal_dir.join("bob_ux3326s.bin");
    let own_cache = path == cache_path;
    let mut f = open_cal_file(path, own_cache)?;
    let mut buf = vec![0u8; UX3326S_CAL_SIZE];
    f.read_exact(&mut buf).ok()?;
    ux3326s_blob_valid(&buf)?;
    if cache_tmp {
        cache_cal_buf(cal_dir, "bob_ux3326s.bin", &buf);
    }
    Some(buf)
}

fn unpack_msb_bits(packed: &[u8], count: usize, bits: usize) -> Vec<u16> {
    let mut out = Vec::with_capacity(count);
    let mut bit_pos = 0usize;
    for _ in 0..count {
        let mut val = 0u16;
        for _ in 0..bits {
            let byte_idx = bit_pos / 8;
            let bit_in_byte = 7 - (bit_pos % 8);
            let bit = if byte_idx < packed.len() {
                ((packed[byte_idx] >> bit_in_byte) & 1) as u16
            } else {
                0
            };
            val = (val << 1) | bit;
            bit_pos += 1;
        }
        out.push(val);
    }
    out
}

fn reconstruct_5744_from_v2(v2: &zwrt_olt::ux3326::Ux3326CalV2) -> Vec<u8> {
    let p81_v = unpack_msb_bits(&v2.page81, 84, 10);
    let p82_v = unpack_msb_bits(&v2.page82, 84, 10);
    let p83_v = unpack_msb_bits(&v2.page83, 42, 10);
    let p84_v = unpack_msb_bits(&v2.page84, 42, 10);
    let p85_v = unpack_msb_bits(&v2.page85, 42, 6);
    let mut p81 = [0u16; 84];
    let mut p82 = [0u16; 84];
    let mut p83 = [0u16; 42];
    let mut p84 = [0u16; 42];
    let mut p85 = [0u8; 42];
    p81.copy_from_slice(&p81_v);
    p82.copy_from_slice(&p82_v);
    p83.copy_from_slice(&p83_v);
    p84.copy_from_slice(&p84_v);
    for (dst, &v) in p85.iter_mut().zip(p85_v.iter()) {
        *dst = v as u8;
    }
    Ux3326Calibration::build_5744_blob(&v2.lower_a2, &v2.page80, &p81, &p82, &p83, &p84, &p85)
}

#[cfg(target_os = "linux")]
fn try_read_from_mounted_jffs2_mtd<T, F>(
    cal_dir: &Path,
    mtd_parts: &[&str],
    rel_names: &[&str],
    mut loader: F,
) -> Option<T>
where
    F: FnMut(&Path) -> Option<T>,
{
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong, c_void};
    use std::path::PathBuf;

    const MS_RDONLY: c_ulong = 1;
    extern "C" {
        fn mount(
            source: *const c_char,
            target: *const c_char,
            filesystemtype: *const c_char,
            mountflags: c_ulong,
            data: *const c_void,
        ) -> c_int;
        fn umount(target: *const c_char) -> c_int;
    }

    let proc_mtd = fs::read_to_string("/proc/mtd").ok()?;
    let matches = zwrt_olt::ux3326::find_mtd_partitions_in_proc(&proc_mtd, mtd_parts);
    let fs_type = CString::new("jffs2").ok()?;

    for (idx, part_name) in matches {
        let mnt_base = if cal_dir_ok(cal_dir) {
            cal_dir.to_path_buf()
        } else {
            PathBuf::from("/tmp")
        };
        let mnt_dir = mnt_base.join(format!("cal-mnt-{}-{idx}", std::process::id()));
        if fs::create_dir_all(&mnt_dir).is_err() {
            continue;
        }
        let Ok(c_mnt) = CString::new(mnt_dir.to_string_lossy().as_bytes()) else {
            let _ = fs::remove_dir(&mnt_dir);
            continue;
        };
        let blk = format!("/dev/mtdblock{idx}");
        let src = format!("mtd:{part_name}");
        let c_blk = CString::new(blk.as_bytes()).ok();
        let c_src = CString::new(src.as_bytes()).ok();
        let mounted = c_blk.as_ref().is_some_and(|b| unsafe {
            mount(
                b.as_ptr(),
                c_mnt.as_ptr(),
                fs_type.as_ptr(),
                MS_RDONLY,
                std::ptr::null(),
            ) == 0
        }) || c_src.as_ref().is_some_and(|s| unsafe {
            mount(
                s.as_ptr(),
                c_mnt.as_ptr(),
                fs_type.as_ptr(),
                MS_RDONLY,
                std::ptr::null(),
            ) == 0
        });
        if !mounted {
            let _ = fs::remove_dir(&mnt_dir);
            continue;
        }
        let mut found = None;
        for rel in rel_names {
            let fp = mnt_dir.join(rel);
            if let Some(res) = loader(&fp) {
                found = Some(res);
                break;
            }
        }
        unsafe {
            let _ = umount(c_mnt.as_ptr());
        }
        let _ = fs::remove_dir(&mnt_dir);
        if found.is_some() {
            return found;
        }
    }
    None
}

fn s_load_blob(ctx: &FttrContext) -> Option<Vec<u8>> {
    let cache_path = ctx.bosa.cal_dir.join("bob_ux3326s.bin");
    if let Some(b) = s_try_read_file(&cache_path, &ctx.bosa.cal_dir, false) {
        return Some(b);
    }
    const DIRECT: &[&str] = &[
        "/etc/zte/bob_ux3326s.bin",
        "/lib/firmware/zte/bob_ux3326s.bin",
        "/tagparam/bob_ux3326s.bin",
        "/tagparam/BOB_UX3326S.bin",
        "/tagparam/bob/bob_ux3326s.bin",
        "/userconfig/bob_ux3326s.bin",
    ];
    for p in DIRECT {
        let resolved = ctx.resolve_path(p);
        if let Some(b) = s_try_read_file(&resolved, &ctx.bosa.cal_dir, true) {
            return Some(b);
        }
    }
    #[cfg(target_os = "linux")]
    if ctx.sysfs.sysroot() == Path::new("/") {
        const MTD_PARTS: &[&str] = &["parameter tags", "parameter_tags", "tagparam", "usercfg"];
        const REL: &[&str] = &[
            "bob_ux3326s.bin",
            "BOB_UX3326S.bin",
            "bob/bob_ux3326s.bin",
            "bob/BOB_UX3326S.bin",
        ];
        if let Some(b) = try_read_from_mounted_jffs2_mtd(&ctx.bosa.cal_dir, MTD_PARTS, REL, |fp| {
            s_try_read_file(fp, &ctx.bosa.cal_dir, true)
        }) {
            return Some(b);
        }
    }
    // Pure-Rust read-only JFFS2 MTD scan via zwrt_olt::ux3326 (works offline & in sysroot tests)
    let proc_mtd = ctx.resolve_path("/proc/mtd");
    let dev_dir = ctx.resolve_path("/dev");
    if let Some(cal) = Ux3326Calibration::load_from_mtd_proc_in(&proc_mtd, &dev_dir) {
        if let Some(v2) = cal.v2() {
            let blob = reconstruct_5744_from_v2(v2);
            cache_cal_buf(&ctx.bosa.cal_dir, "bob_ux3326s.bin", &blob);
            return Some(blob);
        }
    }
    None
}

/// Returns `Ok(true)` if UX3326S handled init, `Ok(false)` to fall back to legacy UX3326,
/// `Err(errno)` on hard failure after UX3326S was identified.
pub fn ux3326s_try_init(ctx: &mut FttrContext) -> Result<bool, i32> {
    if ctx.bosa.i2c_bus < 0 && ctx.i2c.is_none() {
        return Ok(false);
    }
    let Some(blob) = s_load_blob(ctx) else {
        log_info("ux3326s stock 5744B blob not found");
        return Ok(false);
    };
    let Some(crc) = ux3326s_blob_valid(&blob) else {
        return Ok(false);
    };
    ctx.bosa.cal_buf = blob;
    ctx.bosa.cal_loaded = true;
    ctx.bosa.cal_crc32 = crc;
    ctx.bosa.calibrated = false;
    ctx.bosa.id_ok = false;
    ctx.bosa.cal_rejected = false;
    ctx.bosa.por_hits = 0;
    ctx.bosa.i2c_fails = 0;
    ctx.bosa.i2c_fault = false;
    ctx.bosa.i2c_fault_lit = false;
    ctx.bosa.reloads = 0;
    ctx.bosa.verify_errors = 0;
    ctx.bosa.rx_power_dbm = -40.0;
    log_info(&format!("ux3326s blob loaded, crc32=0x{crc:08x}"));

    if let Some(problem) = ux3326s_cal_problem(&ctx.bosa) {
        ctx.bosa.cal_rejected = true;
        ctx.bosa.is_ux3326s = true;
        log_err(&format!(
            "ux3326s: bob_ux3326s.bin is not usable: {problem}; laser stays off"
        ));
        return Ok(true);
    }

    if zx201::olt_set_laser(ctx, false).is_err() {
        log_err("ux3326s: laser-off guard failed before reset; BOSA left alone");
        return Err(err::EIO);
    }
    s_hw_reset(ctx);

    let i2c: Arc<dyn Ux3326I2cBus> = match ctx.i2c.clone() {
        Some(existing) => existing,
        None => Arc::new(LinuxUx3326I2c::from_bus_num(ctx.bosa.i2c_bus as u32)),
    };

    match s_unlock(ctx, i2c.as_ref()) {
        Ok(()) => {}
        Err(e) if e == err::ENODEV => {
            ctx.bosa.cal_loaded = false;
            ctx.bosa.cal_crc32 = 0;
            return Ok(false);
        }
        Err(e) => {
            log_err(&format!(
                "ux3326s unlock on {} failed (-{e}); laser stays off",
                i2c.bus_label()
            ));
            return Err(e);
        }
    }

    ux3326s_program(ctx, i2c.as_ref())?;
    ctx.i2c = Some(i2c.clone());
    ctx.bosa.is_ux3326s = true;
    ctx.bosa.olt_rx_supported = false;
    ctx.bosa.tx_power_dbm = -40.0;
    ctx.bosa.rx_power_dbm = -40.0;
    s_sample_ddm(ctx);
    log_info(&format!(
        "ux3326s calibrated from 5744B stock blob on {} (crc32=0x{:08x}, verify_errors={})",
        i2c.bus_label(),
        ctx.bosa.cal_crc32,
        ctx.bosa.verify_errors
    ));
    Ok(true)
}

// ============================================================================
// Legacy UX3326 Calibration (1344 B Blob + UX3326.ini), DDM & Temperature LUT
// ============================================================================

fn put_le_double(dst: &mut [u8], off: usize, v: f64) {
    dst[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn read_le_double(src: &[u8], off: usize) -> f64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&src[off..off + 8]);
    f64::from_le_bytes(b)
}

pub fn ux3326_try_read_blob(path: &Path, b: &mut BosaState, cache_tmp: bool) -> bool {
    let cache_path = b.cal_dir.join("bob_ux3326.bin");
    let own_cache = path == cache_path;
    let Some(mut f) = open_cal_file(path, own_cache) else {
        return false;
    };
    let mut buf = vec![0u8; UX3326_CAL_SIZE];
    if f.read_exact(&mut buf).is_err() {
        return false;
    }
    let calc = crc32_le(&buf[..0x53c]);
    let stored = u32::from_le_bytes([buf[0x53c], buf[0x53d], buf[0x53e], buf[0x53f]]);
    if calc != stored {
        return false;
    }
    if b.cal_buf.len() < UX3326_CAL_SIZE {
        b.cal_buf.resize(UX3326S_CAL_SIZE, 0);
    }
    b.cal_buf[..UX3326_CAL_SIZE].copy_from_slice(&buf);
    b.cal_crc32 = stored;
    b.cal_loaded = true;
    if cache_tmp {
        cache_cal_buf(&b.cal_dir, "bob_ux3326.bin", &buf);
    }
    true
}

pub fn ux3326_parse_ini_text(text: &str, b: &mut BosaState) -> bool {
    if b.cal_buf.len() < UX3326_CAL_SIZE {
        b.cal_buf.resize(UX3326S_CAL_SIZE, 0);
    }
    b.cal_buf[..UX3326_CAL_SIZE].fill(0);
    let mut seen = 0u64;

    for line in text.lines() {
        let key = line.trim_start_matches([' ', '\t']);
        if !key.starts_with("UX3326") {
            continue;
        }
        let Some(p_idx) = key.find("__") else {
            continue;
        };
        let rest = &key[p_idx + 2..];
        let Some(eq_idx) = rest.find('=') else {
            continue;
        };
        let reg_part = &rest[..eq_idx];
        let reg_hex: String = reg_part
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if reg_hex.is_empty() {
            continue;
        }
        let after_reg = &reg_part[reg_hex.len()..];
        if !after_reg.is_empty()
            && !after_reg.starts_with('_')
            && !after_reg.starts_with([' ', '\t'])
        {
            continue;
        }
        let Ok(reg_num) = u32::from_str_radix(&reg_hex, 16) else {
            continue;
        };
        if reg_num >= 0x28 {
            continue;
        }
        let val_part = rest[eq_idx + 1..].trim_start();
        let val_hex: String = val_part
            .chars()
            .take_while(|c| c.is_ascii_hexdigit())
            .collect();
        if val_hex.is_empty() {
            continue;
        }
        let after_val = &val_part[val_hex.len()..];
        if !after_val.is_empty()
            && !after_val.starts_with([' ', '\t', '\r', '#', ';'])
        {
            continue;
        }
        let Ok(val) = u32::from_str_radix(&val_hex, 16) else {
            continue;
        };
        if val > 0xff {
            continue;
        }
        b.cal_buf[reg_num as usize] = val as u8;
        seen |= 1u64 << reg_num;
    }

    if seen != ((1u64 << 0x28) - 1) {
        return false;
    }

    put_le_double(&mut b.cal_buf, 0x4d8, 1.278);
    put_le_double(&mut b.cal_buf, 0x4e0, 0.0);
    put_le_double(&mut b.cal_buf, 0x4e8, 1.906_392_536);
    put_le_double(&mut b.cal_buf, 0x4f0, -28_981.266);
    put_le_double(&mut b.cal_buf, 0x4f8, 0.917);
    put_le_double(&mut b.cal_buf, 0x500, 168.0);
    put_le_double(&mut b.cal_buf, 0x508, 5.591);
    put_le_double(&mut b.cal_buf, 0x510, 0.0);
    b.cal_buf[0x539] = 0;

    let crc = crc32_le(&b.cal_buf[..0x53c]);
    b.cal_buf[0x53c..0x540].copy_from_slice(&crc.to_le_bytes());
    b.cal_crc32 = crc;
    b.cal_loaded = true;
    true
}

pub fn ux3326_try_read_ini(path: &Path, b: &mut BosaState, cache_tmp: bool) -> bool {
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    if !ux3326_parse_ini_text(&text, b) {
        return false;
    }
    if cache_tmp {
        cache_cal_buf(&b.cal_dir, "bob_ux3326.bin", &b.cal_buf[..UX3326_CAL_SIZE]);
    }
    log_info(&format!(
        "ux3326 loaded static init from {} (ini, crc32=0x{:08x})",
        path.display(),
        b.cal_crc32
    ));
    true
}

fn ux3326_load_cal_file(ctx: &mut FttrContext) -> Result<(), i32> {
    if ctx.bosa.cal_loaded {
        return Ok(());
    }
    let cache_path = ctx.bosa.cal_dir.join("bob_ux3326.bin");
    if ux3326_try_read_blob(&cache_path, &mut ctx.bosa, false) {
        return Ok(());
    }
    const LOCAL_BLOBS: &[&str] = &[
        "/etc/zte/bob_ux3326.bin",
        "/lib/firmware/zte/bob_ux3326.bin",
        "/tagparam/bob_ux3326.bin",
        "/tagparam/BOB_UX3326.bin",
        "/tagparam/bob/bob_ux3326.bin",
    ];
    for p in LOCAL_BLOBS {
        let resolved = ctx.resolve_path(p);
        if ux3326_try_read_blob(&resolved, &mut ctx.bosa, true) {
            return Ok(());
        }
    }
    #[cfg(target_os = "linux")]
    if ctx.sysfs.sysroot() == Path::new("/") {
        const MTD_PARTS: &[&str] = &[
            "parameter tags",
            "parameter_tags",
            "tagparam",
            "GN25L95_datas",
            "usercfg",
        ];
        const REL_BLOBS: &[&str] = &[
            "bob_ux3326.bin",
            "BOB_UX3326.bin",
            "bob/bob_ux3326.bin",
            "bob/BOB_UX3326.bin",
            "BOB_UX3326_GPON_ZX279133_104.bin",
        ];
        const REL_INIS: &[&str] = &[
            "GN28L95_datas_backup/UX3326.ini",
            "GN28L95_datas/UX3326.ini",
            "bob_datas/GN28L95_datas/UX3326.ini",
            "GN25L95_datas/GN28L95_datas/UX3326.ini",
            "bob/UX3326.ini",
            "UX3326.ini",
        ];
        let cal_dir = ctx.bosa.cal_dir.clone();
        if try_read_from_mounted_jffs2_mtd(&cal_dir, MTD_PARTS, REL_BLOBS, |fp| {
            ux3326_try_read_blob(fp, &mut ctx.bosa, true).then_some(())
        })
        .is_some()
        {
            return Ok(());
        }
        if try_read_from_mounted_jffs2_mtd(&cal_dir, MTD_PARTS, REL_INIS, |fp| {
            ux3326_try_read_ini(fp, &mut ctx.bosa, true).then_some(())
        })
        .is_some()
        {
            return Ok(());
        }
    }
    const LOCAL_INIS: &[&str] = &[
        "/tagparam/UX3326.ini",
        "/tagparam/GN28L95_datas_backup/UX3326.ini",
        "/lib/firmware/zte/UX3326.ini",
        "/etc/zte/UX3326.ini",
    ];
    for p in LOCAL_INIS {
        let resolved = ctx.resolve_path(p);
        if ux3326_try_read_ini(&resolved, &mut ctx.bosa, true) {
            return Ok(());
        }
    }
    log_err("ux3326 calibration file not found");
    Err(err::ENOENT)
}

#[inline]
fn ux3326_lut_entry(b: &BosaState, l: &Ux3326LutDef, idx: usize) -> u32 {
    let off = l.off + 2 * idx;
    (b.cal_buf[off] as u32) | ((b.cal_buf[off + 1] as u32) << 8)
}

fn ux3326_lut_ok(b: &BosaState, l: &Ux3326LutDef) -> bool {
    let fixed =
        ((b.cal_buf[l.reg as usize] as u32) << 2) | ((b.cal_buf[(l.reg + 1) as usize] as u32) & 3);
    let mut prev = 0u32;
    for i in 0..UX3326_LUT_LEN {
        let v = ux3326_lut_entry(b, l, i);
        let step = v.abs_diff(prev);
        if v == 0
            || v > 0x3ff
            || v * 2 < fixed
            || v * 8 > fixed * l.max_eighths
            || (i > 0 && step * 8 > fixed)
        {
            return false;
        }
        prev = v;
    }
    true
}

pub fn ux3326_lut_setup(b: &mut BosaState) {
    b.lut_mask = 0;
    b.lut_ms = 0;
    b.lut_logged = false;
    if !b.cal_loaded || b.is_ux3326s {
        return;
    }
    for (i, l) in UX3326_LUTS.iter().enumerate() {
        if b.cal_buf[l.flag] == 0 {
            continue;
        }
        if ux3326_lut_ok(b, l) {
            b.lut_mask |= 1u8 << i;
        } else {
            log_err(&format!(
                "ux3326 {} table is out of range, not used: the value stays fixed",
                l.name
            ));
        }
    }
}

fn ux3326_lut_reg(b: &BosaState, r: u8) -> bool {
    for (i, l) in UX3326_LUTS.iter().enumerate() {
        if (b.lut_mask & (1u8 << i)) != 0 && (r == l.reg || r == l.reg + 1) {
            return true;
        }
    }
    false
}

/// Stock `sub_2C400`: `temp` is truncated towards zero before indexing.
pub const fn ux3326_lut_index(temp: i32) -> i32 {
    if temp < -38 {
        return 0;
    }
    if temp > 126 {
        return (UX3326_LUT_LEN as i32) - 1;
    }
    ((temp + 38) >> 1) + 1
}

fn ux3326_sample_ddm(ctx: &mut FttrContext) -> bool {
    let Some(i2c) = ctx.i2c.clone() else {
        return false;
    };
    let b = &mut ctx.bosa;
    let (bias_slope, bias_off, temp_slope, temp_off, volt_slope, volt_off, txp_slope, txp_off) =
        if b.cal_loaded && b.cal_buf.len() >= UX3326_CAL_SIZE {
            (
                read_le_double(&b.cal_buf, 0x4d8),
                read_le_double(&b.cal_buf, 0x4e0),
                read_le_double(&b.cal_buf, 0x4e8),
                read_le_double(&b.cal_buf, 0x4f0),
                read_le_double(&b.cal_buf, 0x4f8),
                read_le_double(&b.cal_buf, 0x500),
                read_le_double(&b.cal_buf, 0x508),
                read_le_double(&b.cal_buf, 0x510),
            )
        } else {
            (1.278, 0.0, 1.906_392_536, -28_981.266, 0.917, 168.0, 5.591, 0.0)
        };

    let mut temp_ok = false;
    if let Ok(raw_t) = i2c.read_be16(UX3326_I2C_ADDR, 0x2e) {
        b.temp_c = ((raw_t as f64) * temp_slope + temp_off) / 256.0;
        temp_ok = raw_t != 0 && raw_t != 0xffff && b.temp_c > -128.0 && b.temp_c < 128.0;
    }
    if let Ok(raw_v) = i2c.read_be16(UX3326_I2C_ADDR, 0x30) {
        let v = ((raw_v as f64) * volt_slope + volt_off) / 10000.0;
        b.vcc_v = if v > 0.0 { v } else { 0.0 };
    }
    if let Ok(raw_b) = i2c.read_be16(UX3326_I2C_ADDR, 0x32) {
        let ma = ((raw_b as f64) * bias_slope + bias_off) / 500.0;
        b.bias_ma = if ma > 0.0 { ma } else { 0.0 };
    }
    if let Ok(raw_p) = i2c.read_be16(UX3326_I2C_ADDR, 0x34) {
        let p01uw = (raw_p as f64) * txp_slope + txp_off;
        b.tx_power_dbm = if p01uw <= 0.5 {
            -40.0
        } else if p01uw >= 65535.0 {
            raw01uw_to_dbm(65535)
        } else {
            raw01uw_to_dbm((p01uw + 0.5) as u16)
        };
    }
    temp_ok
}

fn ux3326_lut_apply(ctx: &mut FttrContext) {
    let Some(i2c) = ctx.i2c.clone() else {
        return;
    };
    let now = ctx.mono_ms();
    let idx = ux3326_lut_index(ctx.bosa.temp_c as i32);
    if idx == ctx.bosa.last_lut_idx
        || (ctx.bosa.last_lut_idx >= 0 && now.saturating_sub(ctx.bosa.lut_ms) < UX3326_LUT_PERIOD_MS)
    {
        return;
    }
    ctx.bosa.lut_ms = now;
    for (i, l) in UX3326_LUTS.iter().enumerate() {
        if (ctx.bosa.lut_mask & (1u8 << i)) == 0 {
            continue;
        }
        let v = ux3326_lut_entry(&ctx.bosa, l, idx as usize);
        if i2c
            .write_reg(UX3326_I2C_ADDR, l.reg, (v >> 2) as u8)
            .is_err()
            || i2c
                .write_reg(UX3326_I2C_ADDR, l.reg + 1, (v & 3) as u8)
                .is_err()
        {
            ctx.bosa.last_lut_idx = -1;
            return;
        }
    }
    ctx.bosa.last_lut_idx = idx;
    if !ctx.bosa.lut_logged {
        ctx.bosa.lut_logged = true;
        log_info(&format!(
            "ux3326 temperature compensation on ({:.0} C, entry {idx})",
            ctx.bosa.temp_c
        ));
    }
}

pub fn ux3326_init_block_matches(b: &BosaState, i2c: &dyn Ux3326I2cBus, all: bool) -> bool {
    for r in 0..0x28u8 {
        if !all && ux3326_lut_reg(b, r) {
            continue;
        }
        match i2c.read_reg(UX3326_I2C_ADDR, r) {
            Ok(cur) if cur == b.cal_buf[r as usize] => {}
            _ => return false,
        }
    }
    true
}

pub fn ux3326_program_static_init(ctx: &mut FttrContext) -> Result<(), i32> {
    let Some(i2c) = ctx.i2c.clone() else {
        return Err(err::EBADF);
    };
    for attempt in 0..2 {
        for r in 0..0x28u8 {
            i2c.write_reg(UX3326_I2C_ADDR, r, ctx.bosa.cal_buf[r as usize])
                .map_err(|_| err::EIO)?;
            ctx.clock.sleep_ms(1);
        }
        if ux3326_init_block_matches(&ctx.bosa, i2c.as_ref(), true) {
            break;
        }
        log_err(&format!(
            "ux3326 registers did not read back as written{}",
            if attempt == 0 {
                ", writing them again"
            } else {
                ""
            }
        ));
    }
    ctx.bosa.last_lut_idx = -1;
    ctx.bosa.calibrated = true;
    Ok(())
}

fn ux3326_hw_reset(ctx: &FttrContext) {
    if ctx.bus.is_some() && zx201::reg_write(ctx, reg::GPIO_OUT, 0).is_ok() {
        ctx.clock.sleep_ms(UX3326_RESET_LOW_MS);
        let _ = zx201::reg_write(ctx, reg::GPIO_OUT, reg::UX3326_RST_N_BIT);
        ctx.clock.sleep_ms(UX3326_RESET_HIGH_MS);
    }
}

pub fn bosa_init(ctx: &mut FttrContext) -> Result<(), i32> {
    ctx.bosa.last_lut_idx = -1;
    ctx.bosa.tx_power_dbm = -40.0;
    ctx.bosa.is_ux3326s = false;
    ctx.bosa.olt_rx_supported = false;

    if ctx.i2c.is_none() {
        match discover_ux3326_i2c_bus() {
            Some(bus_num) => ctx.bosa.i2c_bus = bus_num as i32,
            None => {
                ctx.bosa.i2c_bus = -1;
                log_err("ux3326_find_i2c_bus failed (-2)");
                return Err(err::ENOENT);
            }
        }
    }

    // Try UX3326S backend first
    match ux3326s_try_init(ctx) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(rc) => {
            log_err(&format!("ux3326s init failed (-{rc})"));
            return Err(rc);
        }
    }

    // Legacy UX3326 path
    let _ = ux3326_load_cal_file(ctx);
    ux3326_lut_setup(&mut ctx.bosa);

    // Release GPIO6 HIGH if currently LOW (avoid unnecessary reset pulse on live restart)
    if ctx.bus.is_some() {
        if let Ok(gpio_cur) = zx201::reg_read(ctx, reg::GPIO_OUT) {
            if (gpio_cur & reg::UX3326_RST_N_BIT) == 0 {
                let _ = zx201::reg_write(ctx, reg::GPIO_OUT, reg::UX3326_RST_N_BIT);
                ctx.clock.sleep_ms(UX3326_RESET_HIGH_MS);
            }
        }
    }

    let i2c: Arc<dyn Ux3326I2cBus> = match ctx.i2c.clone() {
        Some(existing) => existing,
        None => Arc::new(LinuxUx3326I2c::from_bus_num(ctx.bosa.i2c_bus as u32)),
    };
    ctx.i2c = Some(i2c.clone());

    if ctx.bosa.cal_loaded {
        if let Ok(id0) = i2c.read_reg(UX3326_I2C_ADDR, 0x00) {
            if id0 != 0xff {
                if ux3326_init_block_matches(&ctx.bosa, i2c.as_ref(), false) {
                    ctx.bosa.calibrated = true;
                    poll_ddm_and_lut(ctx);
                    log_info(&format!(
                        "ux3326 already calibrated on {} (crc32=0x{:08x})",
                        i2c.bus_label(),
                        ctx.bosa.cal_crc32
                    ));
                    return Ok(());
                }
                if ux3326_program_static_init(ctx).is_ok() {
                    poll_ddm_and_lut(ctx);
                    log_info(&format!(
                        "ux3326 programmed 0x00..0x27 on {} (crc32=0x{:08x})",
                        i2c.bus_label(),
                        ctx.bosa.cal_crc32
                    ));
                    return Ok(());
                }
            }
        }
    }

    ux3326_hw_reset(ctx);
    let id0 = i2c.read_reg(UX3326_I2C_ADDR, 0x00).unwrap_or(0xff);
    if id0 == 0xff {
        log_err(&format!(
            "ux3326 not responding on {} (id0=0x{id0:02x})",
            i2c.bus_label()
        ));
        ctx.i2c = None;
        return Err(err::ENODEV);
    }

    if ctx.bosa.cal_loaded && ux3326_program_static_init(ctx).is_err() {
        log_err(&format!(
            "ux3326_program_static_init failed on {}",
            i2c.bus_label()
        ));
        ctx.i2c = None;
        return Err(err::EIO);
    }
    poll_ddm_and_lut(ctx);
    log_info(&format!(
        "ux3326 init OK on {} (cal={} crc32=0x{:08x})",
        i2c.bus_label(),
        if ctx.bosa.calibrated { 1 } else { 0 },
        ctx.bosa.cal_crc32
    ));
    Ok(())
}

pub fn poll_ddm_and_lut(ctx: &mut FttrContext) {
    if ctx.i2c.is_none() {
        return;
    }
    if ctx.bosa.is_ux3326s {
        ux3326s_poll_ddm(ctx);
        return;
    }
    let temp_ok = ux3326_sample_ddm(ctx);

    if ctx.bosa.calibrated && ctx.bosa.cal_loaded {
        ctx.bosa.poll_seq = ctx.bosa.poll_seq.wrapping_add(1);
        if (ctx.bosa.poll_seq & 0x0f) == 0 {
            if let Some(i2c) = ctx.i2c.clone() {
                let s2_bad = i2c
                    .read_reg(UX3326_I2C_ADDR, 0x02)
                    .ok()
                    .is_some_and(|v| v != ctx.bosa.cal_buf[0x02] && v != 0xff);
                let s8_bad = !ux3326_lut_reg(&ctx.bosa, 0x08)
                    && i2c
                        .read_reg(UX3326_I2C_ADDR, 0x08)
                        .ok()
                        .is_some_and(|v| v != ctx.bosa.cal_buf[0x08] && v != 0xff);
                if s2_bad || s8_bad {
                    let _ = ux3326_program_static_init(ctx);
                }
            }
        }
    }

    if temp_ok && ctx.bosa.calibrated && ctx.bosa.cal_loaded && ctx.bosa.lut_mask != 0 {
        ux3326_lut_apply(ctx);
    }
}

/// Burst-mode OLT RSSI sampling is honestly reported unsupported until calibrated HW sampling exists.
pub fn sample_burst_rssi_dbm(ctx: &mut FttrContext) -> Option<f64> {
    ctx.bosa.olt_rx_supported = false;
    None
}

pub fn bosa_diag(ctx: &mut FttrContext) -> i32 {
    let bus_num = discover_ux3326_i2c_bus().map(|n| n as i32).unwrap_or(-1);
    ctx.bosa.i2c_bus = bus_num;
    println!("=== UX3326 Read-Only Diagnostic ===");
    println!("  i2c_bus     = {bus_num}");
    if ux3326_load_cal_file(ctx).is_ok() {
        println!(
            "  cal_loaded  = true (crc32=0x{:08x} lut_en={})",
            ctx.bosa.cal_crc32, ctx.bosa.cal_buf[0x539]
        );
    } else {
        println!("  cal_loaded  = false");
    }
    if bus_num >= 0 {
        let i2c = Arc::new(LinuxUx3326I2c::from_bus_num(bus_num as u32));
        ctx.i2c = Some(i2c.clone());
        let mut row = 0u8;
        while row < 0x38 {
            let end = (row + 15).min(0x37);
            print!("  reg 0x{row:02x}..0x{end:02x}:");
            for r in row..=end {
                let v = i2c.read_reg(UX3326_I2C_ADDR, r).unwrap_or(0xff);
                print!(" {v:02x}");
            }
            println!();
            row += 16;
        }
        let _ = ux3326_sample_ddm(ctx);
        println!(
            "  ddm         = temp={:.2} C vcc={:.3} V bias={:.2} mA tx={:.2} dBm",
            ctx.bosa.temp_c, ctx.bosa.vcc_v, ctx.bosa.bias_ma, ctx.bosa.tx_power_dbm
        );
        ctx.i2c = None;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn o_nofollow_constant_and_symlink_refusal() {
        #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
        assert_eq!(O_NOFOLLOW, 0o100000);
        #[cfg(all(
            target_os = "linux",
            not(any(target_arch = "aarch64", target_arch = "arm"))
        ))]
        assert_eq!(O_NOFOLLOW, 0o400000);
        #[cfg(target_os = "macos")]
        assert_eq!(O_NOFOLLOW, 0x0100);

        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "ferro-fttr-bosa-nofollow-{}-{nonce}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let payload = b"ux3326s-cal-test";
        cache_cal_buf(&dir, "real.bin", payload);
        let real_path = dir.join("real.bin");

        let mut got = Vec::new();
        let mut f = open_cal_file(&real_path, true).expect("cached regular file must open");
        f.read_to_end(&mut got).unwrap();
        assert_eq!(got, payload);

        let link_path = dir.join("link.bin");
        symlink(&real_path, &link_path).unwrap();
        assert!(
            open_cal_file(&link_path, true).is_none(),
            "own_cache=true must refuse symlinks via O_NOFOLLOW"
        );
        assert!(
            open_cal_file(&link_path, false).is_some(),
            "non-cache open should still resolve symlink to regular file"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
