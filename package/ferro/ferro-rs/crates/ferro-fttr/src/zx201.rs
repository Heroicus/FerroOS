// SPDX-License-Identifier: GPL-2.0-only
//! ZX279201 GPON Mini-OLT MAC, Static DBA Dual-Map, Laser Lease Watchdog,
//! 2x Oversampling vs Native 1.244G URX, EqD Drift Control, LOS/Dying-Gasp,
//! Rogue Isolation & Per-ONU Indirect Counter Engine.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use zwrt_olt::bus::{LaserLeaseResult, LaserLeaseState, LinuxSpiBus, Zx279201Bus};

use crate::bosa;
use crate::omci;
use crate::types::{
    err, errno_str, log_err, log_info, reg, DriftMode, FttrContext, OfflineWhy, OnuEntry, OnuState,
    OnuStats, UrxProfile, FTTR_BIP_BURST_THRESH, FTTR_BURST_GAP, FTTR_DARK_SEC,
    FTTR_DISCOVERY_BOOST_SEC, FTTR_DRIFT_HOLD_TICKS, FTTR_DRIFT_MAX_NET, FTTR_DRIFT_SETTLE_SEC,
    FTTR_DRIFT_STALE_MS, FTTR_EQD_ADJ_2X, FTTR_EQD_AT_ZERO_M, FTTR_FRAME_BITS, FTTR_GARBLED_FAST,
    FTTR_GARBLED_GAP_MAX, FTTR_GARBLED_GAP_SEC, FTTR_GARBLED_MAX, FTTR_GARBLED_ROUNDS,
    FTTR_GASP_SEC, FTTR_LASER_LEASE_GAP_MS, FTTR_LASER_LEASE_MS, FTTR_LOST_BURST_WEIGHT,
    FTTR_LOS_SCANS, FTTR_MAX_LEASE_RECOVERS, FTTR_MAX_ONUS, FTTR_MAX_RELIGHT_RETRIES,
    FTTR_MAX_RELOCKS, FTTR_MAX_RELOCKS_BRINGUP, FTTR_MAX_RELOCKS_UNSYNCED, FTTR_OMCI_MAX_TRIES,
    FTTR_OMCI_RETRY_SEC, FTTR_ONU_RANGING_SEC, FTTR_ONU_STALE_SEC, FTTR_QWIN_CYCLES,
    FTTR_QW_FAST_TICKS, FTTR_QW_STEADY_TICKS, FTTR_RELOCK_BRINGUP_SEC, FTTR_RELOCK_CLEAN_SEC,
    FTTR_RELOCK_MAX_SEC, FTTR_RELOCK_MIN_SEC, FTTR_RELOCK_MS, FTTR_RELOCK_REJOIN_SEC,
    FTTR_REREG_TIMEOUTS, FTTR_T3_NATIVE, FTTR_T3_PRERANGED, FTTR_T3_PRERANGED_LEGACY,
    FTTR_T3_RANGED, FTTR_T3_RANGED_LEGACY, FTTR_TEQD_FRAMES, FTTR_TUNE_BAD_TICKS,
    FTTR_TUNE_MAX_ERRORS, FTTR_TUNE_MAX_SEC, FTTR_TUNE_MIN_SEC, FTTR_TUNE_SAMPLE_MS,
    FTTR_TUNE_VERIFY_MS,
};

const ZX201_DBA_RECOVER_AFTER: u8 = 3;
const ZX201_DBA_RECOVER_GAP_SEC: i64 = 30;

const ZX201_LEAD_STOCK: u32 = 0x2e;
const ZX201_LEAD_LEGACY: u32 = 0x40;
const ZX201_LEAD_ALT: u32 = 0x18;

#[inline]
const fn ponrst_2x(lead: u32) -> u32 {
    0xa600_9939u32 | (lead << 16)
}

// 64-bit TDMDBA GPON BWmap entry flags
pub const BWM_FIRST_OF_BURST: u32 = 1 << 31;
pub const BWM_LAST_OF_BURST: u32 = 1 << 30;
pub const BWM_EMPTY_ACCESS: u32 = 1 << 29;
pub const BWM_SN_ACCESS: u32 = 1 << 28;
pub const BWM_RANG_ACCESS: u32 = 1 << 27;
pub const BWM_RANG_WIN: u32 = 1 << 26;
pub const BWM_END_OF_MAP: u32 = 1 << 25;
pub const BWM_END_OF_FRM: u32 = 1 << 24;
pub const BWM_PLOAM_EN: u32 = 1 << 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BwmEntry {
    pub hi: u32,
    pub lo: u32,
}

impl BwmEntry {
    #[inline]
    pub const fn new(alloc_id: u16, start: u16, stop: u16, flags: u32) -> Self {
        Self {
            hi: flags | (((alloc_id as u32) & 0x0fff) << 12),
            lo: ((start as u32) << 16) | (stop as u32),
        }
    }
}

// ============================================================================
// GPON Serial Number Helpers
// ============================================================================

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn parse_gpon_sn(sn_str: &str) -> [u8; 8] {
    let bytes = sn_str.as_bytes();
    let mut raw = [0u8; 8];
    if bytes.len() == 12 {
        raw[..4].copy_from_slice(&bytes[..4]);
        for i in 0..4 {
            let hi = hex_nibble(bytes[4 + i * 2]);
            let lo = hex_nibble(bytes[5 + i * 2]);
            raw[4 + i] = match (hi, lo) {
                (Some(h), Some(l)) => (h << 4) | l,
                _ => 0,
            };
        }
    } else if bytes.len() == 16 {
        for i in 0..8 {
            let hi = hex_nibble(bytes[i * 2]);
            let lo = hex_nibble(bytes[i * 2 + 1]);
            raw[i] = match (hi, lo) {
                (Some(h), Some(l)) => (h << 4) | l,
                _ => 0,
            };
        }
    }
    raw
}

pub fn format_gpon_sn(raw: &[u8; 8]) -> String {
    let ascii_vendor = raw[..4].iter().all(|&b| b.is_ascii_uppercase());
    if ascii_vendor {
        format!(
            "{}{}{}{}{:02X}{:02X}{:02X}{:02X}",
            raw[0] as char,
            raw[1] as char,
            raw[2] as char,
            raw[3] as char,
            raw[4],
            raw[5],
            raw[6],
            raw[7]
        )
    } else {
        format!(
            "{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7]
        )
    }
}

// ============================================================================
// Direct Register & SPI Bus Helpers
// ============================================================================

pub fn reg_read(ctx: &FttrContext, addr: u32) -> Result<u32, i32> {
    let Some(ref bus) = ctx.bus else {
        return Err(err::EBADF);
    };
    bus.read32(addr).map_err(|_| err::EIO)
}

pub fn reg_write(ctx: &FttrContext, addr: u32, val: u32) -> Result<(), i32> {
    if addr == 0x3504 {
        return Ok(());
    }
    let Some(ref bus) = ctx.bus else {
        return Err(err::EBADF);
    };
    bus.write32(addr, val).map_err(|_| err::EIO)
}

fn verify_read_path(ctx: &FttrContext, first_id: u32) -> bool {
    const PROBE_REGS: [u32; 3] = [0x0000_0000, reg::GPIO_OUT, reg::PON_SERDES_PLL];
    let (Ok(id1), Ok(id2)) = (reg_read(ctx, reg::CHIP_ID), reg_read(ctx, reg::CHIP_ID)) else {
        return false;
    };
    if first_id == id1
        && id1 == id2
        && ((first_id >> 16) == 0x201d || (first_id & 0xffff) == 0x201d)
    {
        return true;
    }
    for &r in &PROBE_REGS {
        if let (Ok(v1), Ok(v2)) = (reg_read(ctx, r), reg_read(ctx, r)) {
            if v1 != 0 && v1 != u32::MAX && v1 == v2 {
                return true;
            }
        }
    }
    false
}

fn chip_id_ok(ctx: &FttrContext, expected_id: u32, id_now: u32) -> bool {
    if expected_id == 0 || expected_id == u32::MAX {
        return verify_read_path(ctx, expected_id);
    }
    id_now == expected_id
}

fn write_checked(
    ctx: &FttrContext,
    addr: u32,
    val: u32,
    expected_id: u32,
    name: &str,
) -> Result<(), i32> {
    let before = reg_read(ctx, addr).unwrap_or(0);
    if let Err(rc) = reg_write(ctx, addr, val) {
        log_err(&format!(
            "write FAILED reg=0x{addr:06x} ({name}) val=0x{val:08x} rc=-{rc}"
        ));
        return Err(rc);
    }
    match reg_read(ctx, reg::CHIP_ID) {
        Ok(id_now) if chip_id_ok(ctx, expected_id, id_now) => Ok(()),
        Ok(id_now) => {
            log_err(&format!(
                "SPI WEDGE CAUSED BY reg=0x{addr:06x} ({name}) before=0x{before:08x} wrote=0x{val:08x} chip_id=0x{expected_id:08x}->0x{id_now:08x}"
            ));
            Err(err::EIO)
        }
        Err(_) => {
            log_err(&format!(
                "SPI WEDGE CAUSED BY reg=0x{addr:06x} ({name}) before=0x{before:08x} wrote=0x{val:08x}"
            ));
            Err(err::EIO)
        }
    }
}

fn rmw_checked(
    ctx: &FttrContext,
    addr: u32,
    mask: u32,
    val: u32,
    expected_id: u32,
    name: &str,
) -> Result<(), i32> {
    let cur = reg_read(ctx, addr)?;
    write_checked(ctx, addr, (cur & !mask) | (val & mask), expected_id, name)
}

fn write_set(
    ctx: &FttrContext,
    expected_id: u32,
    set: &[(u32, u32, &str)],
) -> Result<(), i32> {
    for &(r, v, name) in set {
        write_checked(ctx, r, v, expected_id, name)?;
    }
    Ok(())
}

// ============================================================================
// PLOAMd Transmission
// ============================================================================

fn encode_ploamd_words(onu_id: u8, msg_id: u8, pl: &[u8; 10]) -> (u32, u32, u32) {
    let d0 = ((onu_id as u32) << 24)
        | ((msg_id as u32) << 16)
        | ((pl[0] as u32) << 8)
        | (pl[1] as u32);
    let d1 = ((pl[2] as u32) << 24)
        | ((pl[3] as u32) << 16)
        | ((pl[4] as u32) << 8)
        | (pl[5] as u32);
    let d2 = ((pl[6] as u32) << 24)
        | ((pl[7] as u32) << 16)
        | ((pl[8] as u32) << 8)
        | (pl[9] as u32);
    (d0, d1, d2)
}

fn send_ploamd_checked(
    ctx: &FttrContext,
    onu_id: u8,
    msg_id: u8,
    pl: &[u8; 10],
    expected_id: u32,
) -> Result<(), i32> {
    let (d0, d1, d2) = encode_ploamd_words(onu_id, msg_id, pl);
    write_checked(ctx, reg::PLOAMD_DATA0, d0, expected_id, "dplm_data0")?;
    write_checked(ctx, reg::PLOAMD_DATA1, d1, expected_id, "dplm_data1")?;
    write_checked(ctx, reg::PLOAMD_DATA2, d2, expected_id, "dplm_data2")?;
    write_checked(ctx, reg::PLOAMD_CTRL, 0x0000_0007, expected_id, "dplm_ctl")
}

pub fn send_ploamd(
    ctx: &FttrContext,
    onu_id: u8,
    msg_id: u8,
    pl: &[u8; 10],
) -> Result<(), i32> {
    let (d0, d1, d2) = encode_ploamd_words(onu_id, msg_id, pl);
    for _ in 0..50 {
        if let Ok(ctl) = reg_read(ctx, reg::PLOAMD_CTRL) {
            if (ctl & 1) == 0 {
                break;
            }
        }
        ctx.clock.sleep_us(200);
    }
    reg_write(ctx, reg::PLOAMD_DATA0, d0)?;
    reg_write(ctx, reg::PLOAMD_DATA1, d1)?;
    reg_write(ctx, reg::PLOAMD_DATA2, d2)?;
    reg_write(ctx, reg::PLOAMD_CTRL, 0x0000_0007)
}

fn send_ploamd_repeat(ctx: &FttrContext, onu_id: u8, msg_id: u8, pl: &[u8; 10]) {
    let _ = send_ploamd(ctx, onu_id, msg_id, pl);
    ctx.clock.sleep_us(500);
}

// ============================================================================
// Indirect RAM Engines (GURX / GDTX / PUB URSM / TDBA)
// ============================================================================

fn ind_read1(
    ctx: &FttrContext,
    cmd_reg: u32,
    sta_reg: u32,
    data0_reg: u32,
    mem_id: u32,
    addr: u32,
) -> Result<u32, i32> {
    let cmd = (1u32 << 28) | ((mem_id & 0x0f) << 20) | (addr & 0x000f_ffff);
    reg_write(ctx, cmd_reg, cmd)?;
    for _ in 0..200 {
        if let Ok(sta) = reg_read(ctx, sta_reg) {
            if (sta & 1) != 0 {
                return reg_read(ctx, data0_reg);
            }
        }
        ctx.clock.sleep_us(20);
    }
    Err(err::ETIMEDOUT)
}

pub fn urx_read(ctx: &FttrContext, mem_id: u32, addr: u32) -> Result<u32, i32> {
    ind_read1(
        ctx,
        reg::URX_IND_CMD,
        reg::URX_IND_STA,
        reg::URX_IND_DATA0,
        mem_id,
        addr,
    )
}

fn ind_write1(
    ctx: &FttrContext,
    cmd_reg: u32,
    sta_reg: u32,
    data0_reg: u32,
    mem_id: u32,
    addr: u32,
    val: u32,
) -> Result<(), i32> {
    let cmd = ((mem_id & 0x1ff) << 20) | (addr & 0x000f_ffff);
    reg_write(ctx, cmd_reg, cmd)?;
    reg_write(ctx, data0_reg, val)?;
    for _ in 0..200 {
        if let Ok(sta) = reg_read(ctx, sta_reg) {
            if (sta & 1) != 0 {
                return Ok(());
            }
        }
        ctx.clock.sleep_us(20);
    }
    Err(err::ETIMEDOUT)
}

fn ind_write2(
    ctx: &FttrContext,
    cmd_reg: u32,
    sta_reg: u32,
    data0_reg: u32,
    data1_reg: u32,
    mem_id: u32,
    addr: u32,
    hi: u32,
    lo: u32,
) -> Result<(), i32> {
    let cmd = ((mem_id & 0x0f) << 20) | (addr & 0x000f_ffff);
    reg_write(ctx, cmd_reg, cmd)?;
    reg_write(ctx, data1_reg, hi)?;
    reg_write(ctx, data0_reg, lo)?;
    for _ in 0..200 {
        if let Ok(sta) = reg_read(ctx, sta_reg) {
            if (sta & 1) != 0 {
                return Ok(());
            }
        }
        ctx.clock.sleep_us(20);
    }
    Err(err::ETIMEDOUT)
}

pub fn set_tcont_entry(
    ctx: &FttrContext,
    alloc_id: u16,
    onu_id: u8,
    enable: bool,
) -> Result<(), i32> {
    let val = (if enable { 1u32 << 8 } else { 0 }) | (onu_id as u32);
    ind_write1(
        ctx,
        reg::URX_IND_CMD,
        reg::URX_IND_STA,
        reg::URX_IND_DATA0,
        reg::URX_MEM_TCONT,
        alloc_id as u32,
        val,
    )
}

pub fn set_gem_dest(ctx: &FttrContext, gem_port: u16, dest: u8) -> Result<(), i32> {
    if gem_port >= 4096 {
        return Err(err::EINVAL);
    }
    let (mem_id, idx) = if gem_port < 2048 {
        (0x01u32, gem_port as u32)
    } else {
        (0x11u32, (gem_port - 2048) as u32)
    };
    ind_write1(
        ctx,
        reg::URSM_IND_CMD,
        reg::URSM_IND_STA,
        reg::URSM_IND_DATA0,
        mem_id,
        idx,
        (dest & 0x7) as u32,
    )
}

// ============================================================================
// Upstream Receiver Rate Detection & Setup (2x Stock / 2x Legacy / Native)
// ============================================================================

#[inline]
pub fn urx_is_stock(ctx: &FttrContext) -> bool {
    ctx.urx_2x && ctx.urx_prof == UrxProfile::Stock
}

#[inline]
pub fn t3_default(ctx: &FttrContext, ranged: bool) -> u8 {
    if !ctx.urx_2x {
        return FTTR_T3_NATIVE;
    }
    if !urx_is_stock(ctx) {
        return if ranged {
            FTTR_T3_RANGED_LEGACY
        } else {
            FTTR_T3_PRERANGED_LEGACY
        };
    }
    if ranged {
        FTTR_T3_RANGED
    } else {
        FTTR_T3_PRERANGED
    }
}

fn build_upstream_overhead(ctx: &FttrContext) -> [u8; 10] {
    let mut pl = [0x20, 0x00, 0x00, 0xaa, 0xab, 0x59, 0x83, 0x00, 0x00, 0x00];
    if urx_is_stock(ctx) {
        pl[7] = 0x20;
    }
    pl
}

fn urx_set_lead(ctx: &FttrContext, lead: u32) {
    if ctx.urx_2x {
        let _ = reg_write(ctx, reg::URX_PONRST, ponrst_2x(lead));
    }
}

fn urx_detect(ctx: &mut FttrContext) -> Result<u32, i32> {
    let rate = reg_read(ctx, reg::PON_SERDES_RATE)?;
    ctx.urx_2x = (rate & (1 << 25)) == 0;
    ctx.urx_prof = if !ctx.urx_2x {
        UrxProfile::Auto
    } else if ctx.cfg.urx_profile == UrxProfile::Legacy {
        UrxProfile::Legacy
    } else {
        UrxProfile::Stock
    };
    Ok(rate)
}

fn urx_apply_native(ctx: &FttrContext, id: u32, rate: u32) -> Result<(), i32> {
    const NATIVE: &[(u32, u32, &str)] = &[
        (reg::URX_WIN_CFG, 0x3f17_3019, "wincfg"),
        (reg::URX_OPT_RSTCFG, 0x000d_0034, "opt_rstcfg"),
        (reg::URX_BCDR_RSTCFG, 0x0000_142f, "bcdr_rstcfg"),
        (reg::URX_PONRST, 0x142c_a637, "ponrst"),
    ];
    rmw_checked(ctx, reg::GREG_XGPON_SEL, 3 << 10, 3 << 10, id, "xgpon_sel")?;
    write_set(ctx, id, NATIVE)?;
    rmw_checked(ctx, reg::URX_PON_201, 1 << 18, 1 << 18, id, "pon_201")?;
    log_info(&format!("upstream RX 1.244G native (serdes=0x{rate:08x})"));
    Ok(())
}

fn urx_apply_rate(ctx: &FttrContext, id: u32, rate: u32) -> Result<(), i32> {
    const STOCK1: &[(u32, u32, &str)] = &[
        (reg::GREG_XGPON_SEL, 0x0000_0f54, "xgpon_sel"),
        (reg::URX_DEL_CFG1, 0x2fab_5983, "delcfg1"),
        (reg::URX_ALARMCFG, 0x0000_0344, "alarmcfg"),
        (reg::URX_PLM_CRC_FIL_EN, 1, "plm_crc_fil_en"),
        (reg::URX_RXCFG, 0x0000_010c, "rxcfg"),
        (reg::URX_NBCDR, 0x0001_0400, "nbcdr"),
        (reg::URX_WIN_CFG, 0x301d_211d, "wincfg"),
        (reg::URX_PONRST, ponrst_2x(ZX201_LEAD_STOCK), "ponrst"),
    ];
    const STOCK2: &[(u32, u32, &str)] = &[
        (reg::URX_OPT_RSTCFG, 0x000d_0039, "opt_rstcfg"),
        (reg::URX_BCDR_RSTCFG, 0x0000_142e, "bcdr_rstcfg"),
        (reg::URX_BCDR_SETCFG, 0x0000_1430, "bcdr_setcfg"),
        // Latched again after the BCDR settings, matching stock Drv_G_LinkCfgSet
        (reg::URX_PONRST, ponrst_2x(ZX201_LEAD_STOCK), "ponrst"),
        (reg::URX_PON_201, 0x07fd_07ff, "pon_201"),
        (reg::URX_AES_SM4, 0, "aes_sm4"),
        (reg::DBA_PLO_BYTE_G, 0x3101_3100, "plo_byte_g"),
        (reg::DBA_PLO_BYTE_G2, 0x5101_4200, "plo_byte_g2"),
    ];
    const LEGACY: &[(u32, u32, &str)] = &[
        (reg::GREG_XGPON_SEL, 0x0200_0e54, "xgpon_sel"),
        (reg::URX_PLM_CRC_FIL_EN, 0, "plm_crc_fil_en"),
        (reg::URX_DEL_CFG1, 0x0fab_5983, "delcfg1"),
        (reg::URX_NBCDR, 0x0001_0404, "nbcdr"),
        (reg::URX_WIN_CFG, 0x301d_211d, "wincfg"),
        (reg::URX_PONRST, ponrst_2x(ZX201_LEAD_LEGACY), "ponrst"),
        (reg::URX_OPT_RSTCFG, 0x000d_0039, "opt_rstcfg"),
        (reg::URX_BCDR_RSTCFG, 0x0000_142e, "bcdr_rstcfg"),
        (reg::URX_BCDR_SETCFG, 0x0000_1430, "bcdr_setcfg"),
        (reg::URX_PON_201, 0x07fd_07ff, "pon_201"),
        (reg::DBA_PLO_BYTE_G2, 0x5601_4700, "plo_byte_g2"),
        (reg::DBA_PLO_BYTE_G, 0x3101_3100, "plo_byte_g"),
    ];

    if !ctx.urx_2x {
        return urx_apply_native(ctx, id, rate);
    }
    let stock = urx_is_stock(ctx);
    if stock {
        write_set(ctx, id, STOCK1)?;
        rmw_checked(ctx, reg::RSSI_TRIG, 1 << 30, 1 << 30, id, "pon_power")?;
        write_set(ctx, id, STOCK2)?;
    } else {
        write_set(ctx, id, LEGACY)?;
    }
    log_info(&format!(
        "upstream RX 1.244G, 2x oversampled (serdes=0x{rate:08x}, {} setup)",
        if stock { "stock" } else { "legacy" }
    ));
    Ok(())
}

// ============================================================================
// Hardware Initialization & Read-Only Diagnostics
// ============================================================================

pub fn olt_hw_init(ctx: &mut FttrContext) -> Result<(), i32> {
    ctx.hw_ready = false;
    if ctx.bus.is_none() {
        ctx.bus = Some(Arc::new(LinuxSpiBus::open_default()));
    }

    let id = match reg_read(ctx, reg::CHIP_ID) {
        Ok(v) => v,
        Err(rc) => {
            log_err("chip_id read failed");
            return Err(rc);
        }
    };
    if id == 0 || id == u32::MAX {
        if !verify_read_path(ctx, id) {
            log_err(&format!(
                "invalid chip_id=0x{id:08x} (read path not verified)"
            ));
            return Err(err::EIO);
        }
        log_info(&format!(
            "chip_id=0x{id:08x} non-standard but read-path verified, proceeding (G7615V2 non-A batch)"
        ));
    }

    let link = reg_read(ctx, reg::INNER_LINK).unwrap_or(0);
    if (link & 1) == 0 {
        log_err(&format!(
            "inner_link=0x{link:08x} not ready (chip_id=0x{id:08x})"
        ));
        return Err(err::ENOLINK);
    }
    let pon_pll = reg_read(ctx, reg::PON_SERDES_PLL).unwrap_or(0);
    let urx_init = reg_read(ctx, reg::URX_INIT_DONE).unwrap_or(0);
    log_info(&format!(
        "zx201 chip_id=0x{id:08x} inner_link=0x{link:x} pon_pll=0x{pon_pll:x} urx_init=0x{urx_init:x}"
    ));

    // Always start with downstream 1490nm laser safely disabled
    olt_set_laser(ctx, false)?;
    let id_after = reg_read(ctx, reg::CHIP_ID)?;
    if !chip_id_ok(ctx, id, id_after) {
        log_err(&format!(
            "SPI WEDGE CAUSED BY set_laser chip_id=0x{id:08x}->0x{id_after:08x}"
        ));
        return Err(err::EIO);
    }

    let rate = urx_detect(ctx)?;

    write_checked(ctx, reg::GIANT_FRAME_EN, 1, id, "giant_frame_en")?;
    write_checked(
        ctx,
        reg::OPT_CTRL_CFG,
        if urx_is_stock(ctx) { 0x08 } else { 0x0b },
        id,
        "opt_ctrl_cfg",
    )?;
    write_checked(ctx, reg::DTX_PSYNC_CFG, 0xb6ab_31e0, id, "psync_cfg")?;

    // 4-TPID Bridge (0x0701 OMCI over mini-olt, 0x0702 subscriber Ethernet over fttr0)
    let dah = ((ctx.host_mac[0] as u32) << 8) | (ctx.host_mac[1] as u32);
    let dal_sah = ((ctx.host_mac[2] as u32) << 24)
        | ((ctx.host_mac[3] as u32) << 16)
        | ((ctx.host_mac[4] as u32) << 8)
        | (ctx.host_mac[5] as u32);
    write_checked(ctx, reg::OMCI_CFG_DAH, dah, id, "omci_cfg_dah")?;
    write_checked(ctx, reg::OMCI_CFG_DAL_SAH, dal_sah, id, "omci_cfg_dal_sah")?;
    write_checked(ctx, reg::OMCI_CFG_SAL, 0x5a54_4501, id, "omci_cfg_sal")?;
    write_checked(ctx, reg::OMCI_CFG_TPID, 0x0701_88b5, id, "omci_cfg_tpid")?;
    write_checked(ctx, reg::ETH_CFG_TPID, 0x0702_0000, id, "eth_cfg_tpid")?;

    write_checked(ctx, reg::URX_TRDIS, FTTR_TEQD_FRAMES, id, "trdis")?;
    if !urx_is_stock(ctx) {
        write_checked(ctx, reg::URX_RXCFG, 0x0000_10ee, id, "rxcfg")?;
    }
    write_checked(ctx, reg::URX_DEL_CFG0, 0x2fab_5983, id, "delcfg")?;
    urx_apply_rate(ctx, id, rate)?;
    write_checked(ctx, reg::ROGUE_CFG0, 0x0000_0000, id, "rogue_cfg0")?;

    // Broadcast discovery Alloc-ID 0x00fe + URX indirect readback self-test
    let _ = set_tcont_entry(ctx, 0x00fe, 0xfe, true);
    let mut v1 = 0u32;
    let mut v2 = u32::MAX;
    ctx.urx_ind_ok = set_tcont_entry(ctx, 0x00fd, 0, false).is_ok()
        && match urx_read(ctx, reg::URX_MEM_TCONT, 0x00fe) {
            Ok(v) => {
                v1 = v;
                (v & 0x1ff) == 0x1fe
            }
            Err(_) => false,
        }
        && match urx_read(ctx, reg::URX_MEM_TCONT, 0x00fd) {
            Ok(v) => {
                v2 = v;
                (v & 0x1ff) == 0
            }
            Err(_) => false,
        };
    if !ctx.urx_ind_ok {
        log_err(&format!(
            "URX indirect read failed (0x{v1:08x} 0x{v2:08x}), drift/LOS/stats off"
        ));
    }

    // Enable PUB/URSM reassembly & OMCI CRC + MOPC upstream egress
    write_checked(ctx, reg::RSMCON_0, 0x0000_0011, id, "rsmcon_0")?;
    write_checked(ctx, reg::MOPC_EN, 1, id, "mopc_en")?;

    ctx.chip_id = id;
    ctx.dba_active = false;
    ctx.dba_fail_streak = 0;
    ctx.dba_recover_mono = 0;

    dba_init_maps(ctx, id)?;
    write_checked(ctx, reg::DBA_PLOAM_CTRL, 0x0000_0011, id, "dba_ploam_ctrl")?;
    write_checked(ctx, reg::DBA_TMCTRL, 0x0002_0000, id, "dba_tmctrl_off")?;

    let overhead = build_upstream_overhead(ctx);
    let mut ext_burst = [0u8; 10];
    ext_burst[0] = t3_default(ctx, false);
    ext_burst[1] = t3_default(ctx, true);
    send_ploamd_checked(ctx, 0xff, 0x01, &overhead, id)?;
    send_ploamd_checked(ctx, 0xff, 0x14, &ext_burst, id)?;

    let id_post = reg_read(ctx, reg::CHIP_ID)?;
    let link_post = reg_read(ctx, reg::INNER_LINK)?;
    if !chip_id_ok(ctx, id, id_post) || (link_post & 1) == 0 {
        log_err(&format!(
            "SPI health check FAILED after init (id=0x{id:08x}->0x{id_post:08x} link=0x{link:x}->0x{link_post:x})"
        ));
        return Err(err::EIO);
    }

    ctx.hw_ready = true;
    log_info(&format!(
        "zx201 OLT init OK (chip_id=0x{id_post:08x} link=0x{link_post:x})"
    ));
    Ok(())
}

pub fn olt_diag(bus: &dyn Zx279201Bus) -> i32 {
    const PROBES: &[(u32, &str)] = &[
        (reg::CHIP_ID, "chip_id"),
        (reg::OPTICAL_STA, "optical_sta"),
        (reg::GPIO_OUT, "gpio_out"),
        (reg::TX_DIS, "tx_dis"),
        (reg::OPT_CTRL_CFG, "opt_ctrl_cfg"),
        (reg::DTX_TX_CFG, "dtx_tx_cfg"),
        (reg::DTX_SUPERCNT, "dtx_supercnt"),
        (reg::DTX_TX_STA, "dtx_tx_sta"),
        (reg::DTX_PSYNC_CFG, "psync_cfg"),
        (reg::DTX_PONDIS_HWSEL, "dtx_pondis_hwsel"),
        (reg::DGTC_BWM_CNT, "dgtc_bwm_cnt"),
        (reg::PLOAMD_CTRL, "dplm_ctl"),
        (reg::PLOAMD_STA, "cpu_sendplm_cnt"),
        (reg::INNER_LINK, "inner_link"),
        (reg::PON_SERDES_PLL, "pon_serdes_pll"),
        (reg::PON_SERDES_RX, "pon_serdes_rx"),
        (reg::URX_INIT_DONE, "urx_init_done"),
        (reg::GPON_INIT_DONE, "gpon_initial_done"),
        (reg::GIANT_FRAME_EN, "giant_frame_en"),
        (reg::URX_TRDIS, "trdis"),
        (reg::URX_RXCFG, "rxcfg"),
        (reg::URX_DEL_CFG0, "delcfg"),
        (reg::URX_WIN_CFG, "wincfg"),
        (reg::URX_PONRST, "ponrst"),
        (reg::URX_RXSTS, "rxsts"),
        (reg::PLOAMU_ERR, "plm_crc_err_cnt"),
        (reg::PLOAMU_OK, "plm_crc_ok_cnt"),
        (reg::URX_NO_MSG_CNT, "no_message_cnt"),
        (reg::UGTC_ALLOC_CNT, "ugtc_alloc_cnt"),
        (reg::UGTC_PLOAM_CNT, "ugtc_ploam_cnt"),
        (reg::UPPPFDTS, "upppfdts"),
        (reg::DBA_CYCMAPA_G, "dba_cycmapa_g"),
        (reg::DBA_CYCMAPB_G, "dba_cycmapb_g"),
        (reg::DBA_CBAC, "dba_cbac"),
        (reg::DBA_TMCTRL, "dba_tmctrl"),
        (reg::DBA_CBAS, "dba_cbas"),
        (reg::DBA_SWITCH_ACK, "switch_req_ack_g"),
        (reg::DBA_CPU_CTRL, "dba_cpu_ctrl"),
        (reg::DBA_CHS, "dba_chs"),
        (reg::RSMCON_0, "rsmcon_0"),
        (reg::OMCI_CFG_DAH, "omci_cfg_dah"),
        (reg::OMCI_CFG_DAL_SAH, "omci_cfg_dal_sah"),
        (reg::OMCI_CFG_SAL, "omci_cfg_sal"),
        (reg::OMCI_CFG_TPID, "omci_cfg_tpid"),
        (reg::ETH_CFG_TPID, "eth_cfg_tpid"),
    ];
    println!("=== ZX279201 Read-Only Register Dump ===");
    let mut ok_any = false;
    for &(r, name) in PROBES {
        match bus.read32(r) {
            Ok(v) => {
                ok_any = true;
                println!("  0x{r:06x} {name:<18} = 0x{v:08x}");
            }
            Err(_) => {
                println!("  0x{r:06x} {name:<18} = ERR (-5)");
            }
        }
    }
    if ok_any { 0 } else { 1 }
}

// ============================================================================
// Laser Safety & Kernel Laser Lease Watchdog (`ZX201_IOC_LASER_LEASE`)
// ============================================================================

fn lease_apply_result(ctx: &mut FttrContext, res: LaserLeaseResult) -> Result<(), i32> {
    ctx.lease_fed_ms = ctx.mono_ms();
    match res {
        LaserLeaseResult::Ok(_) => {
            if ctx.lease_state == LaserLeaseState::Error {
                log_info("laser lease armed again");
            }
            ctx.lease_state = LaserLeaseState::Armed;
            ctx.lease_err = 0;
            Ok(())
        }
        LaserLeaseResult::Unsupported => {
            if ctx.lease_state != LaserLeaseState::Unsupported {
                log_err(
                    "kernel has no laser lease (zx279201 driver without failsafe); the laser is only switched off when this process exits",
                );
            }
            ctx.lease_state = LaserLeaseState::Unsupported;
            Ok(())
        }
        LaserLeaseResult::TimedOut => {
            if !ctx.lease_lost {
                ctx.lease_lost = true;
                ctx.lease_forced = ctx.lease_forced.saturating_add(1);
                log_err("the kernel switched the 1490nm laser off (lease not renewed in time)");
            }
            Err(err::ETIMEDOUT)
        }
        LaserLeaseResult::Err(code) => {
            if ctx.lease_state != LaserLeaseState::Error || ctx.lease_err != code {
                log_err(&format!("laser lease refused: {}", errno_str(code)));
            }
            ctx.lease_state = LaserLeaseState::Error;
            ctx.lease_err = code;
            Err(code)
        }
    }
}

fn lease_arm(ctx: &mut FttrContext) -> Result<(), i32> {
    let Some(bus) = ctx.bus.clone() else {
        return Err(err::EBADF);
    };
    if ctx.lease_lost {
        return Err(err::ETIMEDOUT);
    }
    if ctx.lease_state == LaserLeaseState::Unsupported {
        return Ok(());
    }
    let res = bus.laser_lease_ioctl(FTTR_LASER_LEASE_MS);
    lease_apply_result(ctx, res)
}

fn lease_disarm(ctx: &mut FttrContext) {
    ctx.lease_expire_forced = false;
    if ctx.lease_state == LaserLeaseState::Unsupported {
        return;
    }
    let Some(bus) = ctx.bus.clone() else {
        return;
    };
    match bus.laser_lease_ioctl(0) {
        LaserLeaseResult::Unsupported => {
            ctx.lease_state = LaserLeaseState::Unsupported;
        }
        _ => {
            ctx.lease_state = LaserLeaseState::Idle;
            ctx.lease_err = 0;
            ctx.lease_lost = false;
        }
    }
}

pub fn laser_lease_feed(ctx: &mut FttrContext) {
    if !ctx.laser_on
        || ctx.lease_lost
        || ctx.lease_expire_forced
        || ctx.bus.is_none()
        || ctx.lease_state == LaserLeaseState::Unsupported
    {
        return;
    }
    let now = ctx.mono_ms();
    if ctx.lease_fed_ms != 0 && now.saturating_sub(ctx.lease_fed_ms) < FTTR_LASER_LEASE_GAP_MS {
        return;
    }
    if let Some(bus) = ctx.bus.clone() {
        let res = bus.laser_lease_ioctl(FTTR_LASER_LEASE_MS);
        let _ = lease_apply_result(ctx, res);
    }
}

pub fn laser_lease_name(ctx: &FttrContext) -> &'static str {
    ctx.lease_state.as_str(ctx.lease_lost)
}

#[inline]
pub fn boost_discovery(ctx: &mut FttrContext, mono_now: i64) {
    let until = mono_now.saturating_add(FTTR_DISCOVERY_BOOST_SEC);
    if until > ctx.discovery_boost_until_mono {
        ctx.discovery_boost_until_mono = until;
    }
}

pub fn olt_set_laser(ctx: &mut FttrContext, on: bool) -> Result<(), i32> {
    let mut off_ctrl_rc: i32 = 0;
    let mut off_reg_rc: i32 = 0;
    let mut dtx_read_ok = false;
    let mut dtx_off_confirmed = false;
    let mut dtx_still_lit = false;

    if on {
        if !ctx.hw_ready || ctx.bus.is_none() {
            return Err(err::ENODEV);
        }
        if !ctx.bosa.calibrated {
            return Err(err::EINVAL);
        }
        reg_write(ctx, reg::GPIO_OUT, reg::UX3326_RST_N_BIT)?;
        ctx.sysfs
            .write_fttr_ctrl("enable=1")
            .map_err(|_| err::ENOENT)?;
        // Laser Safety Iron Law: arm the kernel lease BEFORE asserting
        // `fttr_ctrl("tx_disable=0")` so 1490nm emission NEVER occurs without
        // an active kernel watchdog timer and fd-close shutoff owner.
        // If `forced_off` was not cleared by a prior `tx_disable=1` + lease(0)
        // handshake (or on an older kernel without disarm-ack), this fails
        // closed with `-ETIMEDOUT` while the laser remains dark.
        ctx.lease_lost = false;
        lease_arm(ctx)?;
        if ctx.sysfs.write_fttr_ctrl("tx_disable=0").is_err() {
            lease_disarm(ctx);
            return Err(err::ENOENT);
        }
        if let Some(ref bus) = ctx.bus {
            bus.set_laser_allowed_state(true);
        }
    } else {
        if ctx.sysfs.write_fttr_ctrl("tx_disable=1").is_err() {
            off_ctrl_rc = err::ENOENT;
        }
        if let Some(ref bus) = ctx.bus {
            bus.set_laser_allowed_state(false);
        }
    }

    let mut rc: Result<(), i32> = Ok(());
    if let Ok(dtx) = reg_read(ctx, reg::DTX_TX_CFG) {
        dtx_read_ok = true;
        let dtx_next = if on {
            (dtx | 0x36) & !0x09
        } else {
            (dtx & !0x02) | 0x01
        };
        // On laser-on, ALWAYS write DTX_TX_CFG even when `fttr_ctrl("tx_disable=0")`
        // already cleared PONDIS_SOFT (`0x37 -> 0x36`), so the kernel ioctl path
        // unconditionally commits DTX config bits and refreshes laser ownership.
        if on || dtx_next != dtx {
            rc = reg_write(ctx, reg::DTX_TX_CFG, dtx_next);
            if !on {
                off_reg_rc = rc.err().unwrap_or(0);
            }
        }
        if !on && off_reg_rc == 0 {
            if dtx_next == dtx {
                dtx_off_confirmed = (dtx & 0x01) != 0 && (dtx & 0x02) == 0;
                dtx_still_lit = (dtx & 0x01) == 0;
            } else if let Ok(dtx_rb) = reg_read(ctx, reg::DTX_TX_CFG) {
                dtx_off_confirmed = (dtx_rb & 0x01) != 0 && (dtx_rb & 0x02) == 0;
                dtx_still_lit = (dtx_rb & 0x01) == 0;
            } else {
                dtx_read_ok = false;
            }
        }
    } else if !on {
        rc = reg_write(ctx, reg::DTX_TX_CFG, 0x01);
        off_reg_rc = rc.err().unwrap_or(0);
    } else {
        rc = Err(err::EIO);
    }

    if on {
        if let Err(e) = rc {
            let rb_ctrl_ok = ctx.sysfs.write_fttr_ctrl("tx_disable=1").is_ok();
            if let Some(ref bus) = ctx.bus {
                bus.set_laser_allowed_state(false);
            }
            let rb_reg_ok = reg_write(ctx, reg::DTX_TX_CFG, 0x01).is_ok();
            let rb_reg_confirmed = rb_reg_ok
                && reg_read(ctx, reg::DTX_TX_CFG)
                    .is_ok_and(|v| (v & 0x01) != 0 && (v & 0x02) == 0);
            if rb_ctrl_ok || rb_reg_confirmed {
                lease_disarm(ctx);
                ctx.laser_on = false;
            } else {
                // Kernel lease was already armed before `tx_disable=0`; leaving
                // it unrenewed guarantees hardware shutoff on expiry or fd close.
                ctx.lease_expire_forced = true;
                ctx.laser_on = true;
                log_err(&format!(
                    "laser-on rollback off failed (fttr_ctrl_ok={rb_ctrl_ok} dtx_ok={rb_reg_ok} confirmed={rb_reg_confirmed}); leaving kernel lease to expire"
                ));
            }
            led_update(ctx);
            return Err(e);
        }
        ctx.laser_on = true;
        ctx.lease_expire_forced = false;
        let now = ctx.mono_sec();
        boost_discovery(ctx, now);
    } else {
        // Kernel `fttr_ctrl("tx_disable=1")` atomically asserts DTX_TX_CFG BIT0
        // (`pondis_soft`) and revokes `zx201_laser_allowed` via regmap, returning
        // 0 only on regmap success. If the subsequent userspace ioctl readback
        // fails (e.g. SerDes powered down / transient SPI EIO) while `fttr_ctrl`
        // succeeded and hardware did NOT report PONDIS_SOFT=0, trust the kernel
        // shutoff instead of falsely marking `laser_on=true` and starving lease.
        let off_ok = if dtx_still_lit {
            false
        } else if off_ctrl_rc == 0 {
            !dtx_read_ok || dtx_off_confirmed || off_reg_rc == 0
        } else {
            off_reg_rc == 0 && dtx_off_confirmed
        };
        if !off_ok {
            let fail_rc = if off_ctrl_rc != 0 {
                off_ctrl_rc
            } else if off_reg_rc != 0 {
                off_reg_rc
            } else {
                err::EIO
            };
            ctx.laser_on = true;
            ctx.lease_expire_forced = true;
            log_err(&format!(
                "laser off failed (fttr_ctrl=-{off_ctrl_rc} dtx=-{off_reg_rc} read_ok={dtx_read_ok} confirmed={dtx_off_confirmed}); leaving kernel lease to expire"
            ));
            led_update(ctx);
            return Err(fail_rc);
        }
        if off_ctrl_rc == 0 && (off_reg_rc != 0 || !dtx_read_ok) {
            log_err(&format!(
                "laser off: fttr_ctrl confirmed tx_disable=1 (dtx ioctl degraded rc=-{off_reg_rc} read_ok={dtx_read_ok}); disarming lease"
            ));
        }
        ctx.laser_on = false;
        ctx.lease_expire_forced = false;
        for o in &mut ctx.onus {
            o.los_armed = false;
        }
        lease_disarm(ctx);
    }
    led_update(ctx);
    Ok(())
}

// ============================================================================
// Datapath Sysfs & LED Helpers
// ============================================================================

const SYSFS_ATTR_HAIRPIN: u8 = 1 << 0;
const SYSFS_ATTR_BRPORT: u8 = 1 << 1;
const SYSFS_ATTR_ONU_MASK: u8 = 1 << 2;
const SYSFS_ATTR_ALL: u8 = SYSFS_ATTR_HAIRPIN | SYSFS_ATTR_BRPORT | SYSFS_ATTR_ONU_MASK;

pub fn sync_datapath_sysfs(ctx: &mut FttrContext, force: bool) {
    let mut mask = 0u32;
    for o in &ctx.onus {
        if o.present && o.online && !o.blocked {
            mask |= 1u32 << ((o.onu_id as u32) & 0x1f);
        }
    }
    let mut want_mask = if force || !ctx.sysfs_synced {
        SYSFS_ATTR_ALL
    } else {
        ctx.sysfs_retry_mask
    };
    if ctx.cfg.hairpin != ctx.last_hairpin {
        want_mask |= SYSFS_ATTR_HAIRPIN | SYSFS_ATTR_BRPORT;
    }
    if mask != ctx.last_onu_mask {
        want_mask |= SYSFS_ATTR_ONU_MASK;
    }
    if want_mask == 0 {
        return;
    }

    let hp = if ctx.cfg.hairpin { "1\n" } else { "0\n" };
    let mut failed_mask = 0u8;
    if (want_mask & SYSFS_ATTR_HAIRPIN) != 0
        && !ctx
            .sysfs
            .write_sysfs_checked("/sys/class/net/fttr0/device/fttr_hairpin", hp)
    {
        failed_mask |= SYSFS_ATTR_HAIRPIN;
    }
    if (want_mask & SYSFS_ATTR_BRPORT) != 0
        && !ctx
            .sysfs
            .write_sysfs_checked("/sys/class/net/fttr0/brport/hairpin_mode", hp)
    {
        failed_mask |= SYSFS_ATTR_BRPORT;
    }
    if (want_mask & SYSFS_ATTR_ONU_MASK) != 0
        && !ctx.sysfs.write_sysfs_checked(
            "/sys/class/net/fttr0/device/fttr_onu_mask",
            &format!("0x{mask:08x}\n"),
        )
    {
        failed_mask |= SYSFS_ATTR_ONU_MASK;
    }
    ctx.last_onu_mask = mask;
    ctx.last_hairpin = ctx.cfg.hairpin;
    ctx.sysfs_retry_mask = failed_mask;
    ctx.sysfs_synced = true;
}

pub fn flush_onu_datapath(ctx: &FttrContext, onu_id: u8) {
    ctx.sysfs.write_sysfs(
        "/sys/class/net/fttr0/device/fttr_flush_onu",
        &format!("{onu_id}\n"),
    );
}

pub fn led_update(ctx: &mut FttrContext) {
    let muted = ctx.sysfs.leds_muted();
    if muted {
        ctx.last_led_val = 0;
        return;
    }
    let refresh = if ctx.sysfs.sysroot() == Path::new("/") {
        PathBuf::from("/var/run/ferro-led.refresh-fttr")
    } else {
        ctx.sysfs.sysroot().join("var/run/ferro-led.refresh-fttr")
    };
    if refresh.exists() {
        let _ = std::fs::remove_file(&refresh);
        ctx.last_led_val = -1;
    }
    let any_online = ctx.onus.iter().any(|o| o.present && o.online);
    let want = if ctx.laser_on && any_online { 1 } else { 0 };
    if want == ctx.last_led_val {
        return;
    }
    ctx.sysfs.write_sysfs(
        "/sys/class/leds/green:fttr/brightness",
        if want == 1 { "1" } else { "0" },
    );
    ctx.last_led_val = want;
}

// ============================================================================
// Static DBA Dual-Map Engine (`CYCMAPA_G` / `CYCMAPB_G` / `CBAC` / `CBAS`)
// ============================================================================

fn dba_wait(ctx: &FttrContext, addr: u32, mask: u32, want: u32) -> bool {
    for _ in 0..200 {
        if let Ok(v) = reg_read(ctx, addr) {
            if (v & mask) == want {
                return true;
            }
        }
        ctx.clock.sleep_us(100);
    }
    false
}

pub fn dba_init_maps(ctx: &FttrContext, id: u32) -> Result<(), i32> {
    let idle = BwmEntry::new(
        0x0fff,
        0,
        0,
        BWM_EMPTY_ACCESS | BWM_END_OF_FRM | BWM_END_OF_MAP,
    );
    write_checked(ctx, reg::DBA_CPU_CTRL, 0x0000_0001, id, "dba_force_on")?;
    let res = (|| -> Result<(), i32> {
        write_checked(ctx, reg::DBA_CBAC, 0x0000_0000, id, "dba_cbac_off")?;
        for bank in 0..2u32 {
            ind_write2(
                ctx,
                reg::DBA_BWMCMD,
                reg::DBA_BWMST,
                reg::DBA_BWMDAT0,
                reg::DBA_BWMDAT1,
                bank,
                0,
                idle.hi,
                idle.lo,
            )?;
        }
        write_checked(ctx, reg::DBA_CYCMAPA_G, 0, id, "dba_cycmapa_g")?;
        write_checked(ctx, reg::DBA_CYCMAPB_G, 0, id, "dba_cycmapb_g")?;
        if !dba_wait(ctx, reg::DBA_CBAC, 1 << 16, 1 << 16) {
            log_err("BWmap engine not ready, enabling anyway");
        }
        write_checked(ctx, reg::DBA_CBAC, 0x0001_0001, id, "dba_cbac_on")?;
        write_checked(ctx, reg::DBA_CPU_CTRL, 0, id, "dba_force_off")?;
        Ok(())
    })();
    if res.is_err() {
        let _ = reg_write(ctx, reg::DBA_CPU_CTRL, 0);
    }
    res
}

fn dba_try_recover(ctx: &mut FttrContext) {
    let now = ctx.mono_sec();
    if !ctx.hw_ready || ctx.dba_fail_streak < ZX201_DBA_RECOVER_AFTER {
        return;
    }
    if ctx.dba_recover_mono != 0 && now.saturating_sub(ctx.dba_recover_mono) < ZX201_DBA_RECOVER_GAP_SEC
    {
        return;
    }
    ctx.dba_recover_mono = now;
    ctx.dba_active = false;
    log_err(&format!(
        "BWmap stalled for {} commits, reinitializing static DBA maps",
        ctx.dba_fail_streak
    ));
    if dba_init_maps(ctx, ctx.chip_id).is_err() {
        log_err("BWmap recovery: DBA map reinit failed");
        return;
    }
    if write_checked(ctx, reg::DBA_PLOAM_CTRL, 0x0000_0011, ctx.chip_id, "dba_ploam_ctrl").is_err()
        || write_checked(ctx, reg::DBA_TMCTRL, 0x0002_0000, ctx.chip_id, "dba_tmctrl_off").is_err()
    {
        log_err("BWmap recovery: static DBA mode restore failed");
        return;
    }
    log_info("BWmap recovery: static DBA maps restored");
}

pub fn dba_commit_bwmap(
    ctx: &mut FttrContext,
    entries: &[BwmEntry],
    cycles: u16,
) -> Result<(), i32> {
    if entries.is_empty() {
        return Err(err::EINVAL);
    }
    let mut stage = "cpu_claim";
    let mut res = (|| -> Result<(), i32> {
        reg_write(ctx, reg::DBA_CPU_CTRL, 0x0000_0002)?;
        if !dba_wait(ctx, reg::DBA_CHS, 1, 1) {
            reg_write(ctx, reg::DBA_CPU_CTRL, 0x0000_0003)?;
            if !dba_wait(ctx, reg::DBA_CHS, 1, 1) {
                return Err(err::EBUSY);
            }
        }

        stage = "swovr_clear";
        if !dba_wait(ctx, reg::DBA_CBAC, 1 << 8, 0) {
            return Err(err::EBUSY);
        }

        stage = "cbas_read";
        let cbas = reg_read(ctx, reg::DBA_CBAS)?;
        let act_b = (cbas & (1 << 16)) != 0;
        let target_mem = if act_b { 0x00u32 } else { 0x01u32 };
        let act_cyc = if act_b {
            reg::DBA_CYCMAPB_G
        } else {
            reg::DBA_CYCMAPA_G
        };
        let cyc_reg = if act_b {
            reg::DBA_CYCMAPA_G
        } else {
            reg::DBA_CYCMAPB_G
        };

        stage = "active_cycle";
        if !dba_wait(ctx, act_cyc, 0x0fff_0000, 0) {
            if cycles != 0 {
                return Err(err::EBUSY);
            }
            reg_write(ctx, act_cyc, 0)?;
            if !dba_wait(ctx, act_cyc, 0x0fff_0000, 0) {
                return Err(err::EBUSY);
            }
        }

        stage = "write_bwmap";
        for (i, e) in entries.iter().enumerate() {
            ind_write2(
                ctx,
                reg::DBA_BWMCMD,
                reg::DBA_BWMST,
                reg::DBA_BWMDAT0,
                reg::DBA_BWMDAT1,
                target_mem,
                i as u32,
                e.hi,
                e.lo,
            )?;
        }

        stage = "write_cycles";
        reg_write(ctx, cyc_reg, cycles as u32)?;
        stage = "switch_bwmap";
        reg_write(ctx, reg::DBA_CBAC, 0x0001_0101)?;
        Ok(())
    })();

    // Always attempt to release CPU ownership back to DTX, preserving the first error
    // (upstream ZWRT #870).
    let release_res = reg_write(ctx, reg::DBA_CPU_CTRL, 0x0000_0000);
    if res.is_ok() {
        if let Err(rc) = release_res {
            stage = "cpu_release";
            res = Err(rc);
        }
    }
    match res {
        Ok(()) => {
            ctx.dba_active = true;
            ctx.dba_fail_streak = 0;
            Ok(())
        }
        Err(rc) => {
            ctx.dba_active = false;
            ctx.dba_fail_streak = ctx.dba_fail_streak.saturating_add(1);
            log_err(&format!(
                "BWmap commit failed (-{rc}) stage={stage} streak={}",
                ctx.dba_fail_streak
            ));
            dba_try_recover(ctx);
            Err(rc)
        }
    }
}

pub fn dba_rebuild_steady_map(ctx: &mut FttrContext) {
    let online_slots: Vec<usize> = ctx
        .onus
        .iter()
        .enumerate()
        .filter_map(|(i, o)| (o.present && o.online && !o.blocked).then_some(i))
        .collect();

    if online_slots.is_empty() {
        ctx.us_data_grant_bytes = 0;
        let idle = [BwmEntry::new(
            0x0fff,
            0,
            0,
            BWM_EMPTY_ACCESS | BWM_END_OF_FRM | BWM_END_OF_MAP,
        )];
        let _ = dba_commit_bwmap(ctx, &idle, 0);
        return;
    }

    let n_on = online_slots.len();
    let omci_len = 192u16;
    let share = ((19300u32 - 64) / (n_on as u32)) as u16;
    let max_data_bytes = if share > omci_len + FTTR_BURST_GAP {
        share - omci_len - FTTR_BURST_GAP
    } else {
        8
    };

    let mut map = Vec::with_capacity(n_on * 2);
    let mut total_data_bytes = 0u32;

    for (k, &slot) in online_slots.iter().enumerate() {
        let o = &ctx.onus[slot];
        let mut data_bytes = max_data_bytes;
        if o.rate_limit_us_kbps > 0 {
            let cap = (o.rate_limit_us_kbps.saturating_add(63) / 64).max(8);
            if cap < data_bytes as u32 {
                data_bytes = cap as u16;
            }
        }
        total_data_bytes += data_bytes as u32;

        let s1 = 64u16 + (k as u16) * share;
        let s2 = s1 + omci_len;
        let e2 = s2 + data_bytes - 1;
        let mut f2 = BWM_LAST_OF_BURST;
        if k == n_on - 1 {
            f2 |= BWM_END_OF_FRM | BWM_END_OF_MAP;
        }
        map.push(BwmEntry::new(
            o.onu_id as u16,
            s1,
            s2 - 1,
            BWM_FIRST_OF_BURST | BWM_PLOAM_EN,
        ));
        map.push(BwmEntry::new(o.alloc_id, s2, e2, f2));
    }
    ctx.us_data_grant_bytes = (total_data_bytes / (n_on as u32)) as u16;
    let _ = dba_commit_bwmap(ctx, &map, 0);
}

pub fn olt_refresh_dba(ctx: &mut FttrContext) {
    if !ctx.hw_ready || !ctx.laser_on {
        return;
    }
    dba_rebuild_steady_map(ctx);
}

fn dba_open_quiet_window(ctx: &mut FttrContext, alloc_id: u16, is_sn: bool, mut alt: bool) {
    let f_grant = BWM_FIRST_OF_BURST
        | BWM_LAST_OF_BURST
        | BWM_PLOAM_EN
        | if is_sn {
            BWM_SN_ACCESS
        } else {
            BWM_RANG_ACCESS
        };

    if ctx.urx_prof != UrxProfile::Legacy {
        alt = false;
    }
    if alt {
        ctx.drift_disturbed = true;
    }

    let qwin = [
        BwmEntry::new(0x00ff, 30, 19439, BWM_FIRST_OF_BURST | BWM_RANG_WIN | BWM_END_OF_FRM),
        BwmEntry::new(0x00ff, 0, 14200, BWM_RANG_WIN),
        BwmEntry::new(alloc_id, 14201, 14213, f_grant),
        BwmEntry::new(
            0x00ff,
            14214,
            19400,
            BWM_LAST_OF_BURST | BWM_RANG_WIN | BWM_END_OF_FRM | BWM_END_OF_MAP,
        ),
    ];

    if alt {
        urx_set_lead(ctx, ZX201_LEAD_ALT);
    }
    let _ = dba_commit_bwmap(ctx, &qwin, FTTR_QWIN_CYCLES);
    ctx.clock.sleep_us((FTTR_QWIN_CYCLES as u64) * 250 + 500);
    if alt {
        urx_set_lead(ctx, ZX201_LEAD_LEGACY);
    }
    ctx.clock.sleep_us(3500);
}

// ============================================================================
// ONU Slot Allocation, Tuning, Relock & BIP Watch
// ============================================================================

pub fn online_count(ctx: &FttrContext) -> usize {
    ctx.onus
        .iter()
        .filter(|o| o.present && o.online && !o.blocked)
        .count()
}

pub fn alloc_or_find_onu(ctx: &mut FttrContext, sn: &str, raw_sn: &[u8; 8]) -> Option<usize> {
    let mut free_slot: Option<usize> = None;
    for i in 0..FTTR_MAX_ONUS {
        if ctx.onus[i].present && ctx.onus[i].sn == sn {
            ctx.onus[i].raw_sn = *raw_sn;
            return Some(i);
        }
        if !ctx.onus[i].present && free_slot.is_none() {
            free_slot = Some(i);
        }
    }
    if free_slot.is_none() {
        for i in 0..FTTR_MAX_ONUS {
            let o = &ctx.onus[i];
            if !o.whitelisted
                && !o.blocked
                && !o.enable_sn
                && !o.online
                && o.state == OnuState::Offline
            {
                free_slot = Some(i);
                break;
            }
        }
    }
    let slot = free_slot?;
    let mut fresh = OnuEntry::default();
    fresh.present = true;
    fresh.onu_id = slot as u8;
    fresh.omci_gem = slot as u16;
    fresh.data_gem = 0x0100u16 + slot as u16;
    fresh.alloc_id = 0x0100u16 + slot as u16;
    fresh.omci_anig = 0x8001;
    fresh.raw_sn = *raw_sn;
    fresh.sn = sn.to_string();
    fresh.alias = format!("FTTR-ONU-{}", slot + 1);
    fresh.model = "ZTE-FTTR-ONU".to_string();
    ctx.onus[slot] = fresh;
    Some(slot)
}

fn send_ranging_time(ctx: &FttrContext, onu_id: u8, eqd_total: u32) {
    let mut pl = [0u8; 10];
    pl[1..5].copy_from_slice(&eqd_total.to_be_bytes());
    send_ploamd_repeat(ctx, onu_id, 0x04, &pl);
}

fn send_burst_length(ctx: &FttrContext, onu_id: u8, t3: u8) {
    let mut pl = [0u8; 10];
    pl[0] = t3_default(ctx, false);
    pl[1] = t3;
    send_ploamd_repeat(ctx, onu_id, 0x14, &pl);
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct UpstreamSample {
    pub frames: u32,
    pub want: u32,
    pub got: u32,
    pub lost: u32,
    pub bip: u32,
    pub raw_errors: u32,
    /// Error score normalized onto the `FTTR_TUNE_VERIFY_MS` (450ms / 3600 GPON-frame)
    /// scale so 120ms candidate samples are NEVER falsely compared against 450ms baselines.
    pub norm_errors: u32,
}

pub(crate) fn normalize_sample_errors(raw_errors: u32, frames: u32, ms: u32) -> u32 {
    const VERIFY_REF_FRAMES: u64 = (FTTR_TUNE_VERIFY_MS as u64) * 8; // 125us/frame -> 3600 frames
    if ms == FTTR_TUNE_VERIFY_MS || raw_errors == 0 {
        return raw_errors;
    }
    if frames > 0 {
        let denom = frames as u64;
        let scaled = (raw_errors as u64)
            .saturating_mul(VERIFY_REF_FRAMES)
            .saturating_add(denom / 2)
            / denom;
        scaled.min(u32::MAX as u64) as u32
    } else {
        let denom = ms.max(1) as u64;
        let scaled = (raw_errors as u64)
            .saturating_mul(FTTR_TUNE_VERIFY_MS as u64)
            .saturating_add(denom / 2)
            / denom;
        scaled.min(u32::MAX as u64) as u32
    }
}

pub(crate) fn sample_upstream_errors(ctx: &mut FttrContext, ms: u32) -> UpstreamSample {
    let n = online_count(ctx) as u32;
    laser_lease_feed(ctx);
    let bip0 = reg_read(ctx, reg::URX_BIP_ERR).unwrap_or(0);
    let sop0 = reg_read(ctx, reg::UGTC_BURST_CNT).unwrap_or(0);
    let frm0 = reg_read(ctx, reg::DTX_SUPERCNT).unwrap_or(0);
    ctx.clock.sleep_ms(ms as u64);
    let frm1 = reg_read(ctx, reg::DTX_SUPERCNT).unwrap_or(0);
    let sop1 = reg_read(ctx, reg::UGTC_BURST_CNT).unwrap_or(0);
    let bip1 = reg_read(ctx, reg::URX_BIP_ERR).unwrap_or(0);
    laser_lease_feed(ctx);

    let frames = frm1.wrapping_sub(frm0);
    let want = frames.wrapping_mul(n);
    let got = ((sop1 >> 16).wrapping_sub(sop0 >> 16)) & 0xffff;
    let lost = if want > got.saturating_add(2 * n) {
        want - got
    } else {
        0
    };
    let bip = bip1.wrapping_sub(bip0) & 0x00ff_ffff;
    let raw_errors = lost
        .saturating_mul(FTTR_LOST_BURST_WEIGHT)
        .saturating_add(bip);
    let norm_errors = normalize_sample_errors(raw_errors, frames, ms);
    UpstreamSample {
        frames,
        want,
        got,
        lost,
        bip,
        raw_errors,
        norm_errors,
    }
}

pub(crate) fn tune_onu(ctx: &mut FttrContext, slot: usize) -> bool {
    const CANDIDATES: &[(u8, u8)] = &[
        (FTTR_T3_RANGED, 0),
        (FTTR_T3_RANGED, FTTR_EQD_ADJ_2X),
        (0x20, 1),
        (0x40, 1),
        (0x38, 1),
        (0x40, 0),
        (0x60, 2),
        (0x50, 1),
        (0x18, 1),
        (0x70, 2),
    ];

    if !ctx.urx_2x {
        return true;
    }
    if ctx.lease_lost {
        return false;
    }
    let before = sample_upstream_errors(ctx, FTTR_TUNE_VERIFY_MS);
    if ctx.lease_lost {
        return false;
    }
    if before.raw_errors <= FTTR_TUNE_MAX_ERRORS {
        return true;
    }

    ctx.drift_disturbed = true;
    let orig_t3 = ctx.onus[slot].t3_ranged;
    let orig_adj = ctx.onus[slot].eqd_adj;
    let mut best_sample = before;
    let mut best_t3 = orig_t3;
    let mut best_adj = orig_adj;
    let start_idx = if urx_is_stock(ctx) { 0 } else { 2 };

    for &(cand_t3, cand_adj) in &CANDIDATES[start_idx..] {
        if best_sample.norm_errors == 0 || ctx.lease_lost {
            break;
        }
        if ctx.onus[slot].t3_ranged == cand_t3 && ctx.onus[slot].eqd_adj == cand_adj {
            continue;
        }
        ctx.onus[slot].t3_ranged = cand_t3;
        ctx.onus[slot].eqd_adj = cand_adj;
        let onu_id = ctx.onus[slot].onu_id;
        let eqd_total = ctx.onus[slot].eqd_bits.wrapping_add(cand_adj as u32);
        send_burst_length(ctx, onu_id, cand_t3);
        send_ranging_time(ctx, onu_id, eqd_total);
        ctx.clock.sleep_us(5000);
        let mut cand = sample_upstream_errors(ctx, FTTR_TUNE_SAMPLE_MS);
        if cand.raw_errors == 0 && !ctx.lease_lost {
            cand = sample_upstream_errors(ctx, FTTR_TUNE_VERIFY_MS);
        }
        if ctx.lease_lost {
            return false;
        }
        // Only prefer a candidate when it actually improves the 450ms-normalized error
        // score (or restores bursts when the baseline received zero bursts). Never treat
        // a shorter 120ms zero-burst window (7688) as better than a 450ms zero-burst
        // baseline (28816).
        let better = if best_sample.want > 0 && best_sample.got == 0 && cand.got > 0 {
            true
        } else if cand.want > 0 && cand.got == 0 && best_sample.got == 0 {
            false
        } else {
            cand.norm_errors < best_sample.norm_errors
        };
        if better {
            best_sample = cand;
            best_t3 = cand_t3;
            best_adj = cand_adj;
        }
    }

    ctx.onus[slot].t3_ranged = best_t3;
    ctx.onus[slot].eqd_adj = best_adj;
    let onu_id = ctx.onus[slot].onu_id;
    let eqd_total = ctx.onus[slot].eqd_bits.wrapping_add(best_adj as u32);
    send_burst_length(ctx, onu_id, best_t3);
    send_ranging_time(ctx, onu_id, eqd_total);

    // If a different non-zero candidate won on a 120ms sample, confirm on the same
    // 450ms window as `before` so logs and pass/fail thresholds share an exact scale.
    let final_sample = if (best_t3 != orig_t3 || best_adj != orig_adj)
        && best_sample.norm_errors > 0
        && !ctx.lease_lost
    {
        ctx.clock.sleep_us(5000);
        sample_upstream_errors(ctx, FTTR_TUNE_VERIFY_MS)
    } else {
        best_sample
    };
    if ctx.lease_lost {
        return false;
    }

    let ok = final_sample.norm_errors <= FTTR_TUNE_MAX_ERRORS;
    if ok || final_sample.norm_errors < before.norm_errors {
        log_info(&format!(
            "onu={onu_id} SN={} receiver tuned, errors {} -> {} (norm/450ms, bursts {}/{}, bip {}, preamble {best_t3}, EqD +{best_adj})",
            ctx.onus[slot].sn,
            before.norm_errors,
            final_sample.norm_errors,
            final_sample.got,
            final_sample.want,
            final_sample.bip
        ));
    } else {
        log_err(&format!(
            "onu={onu_id} SN={} receiver tune no improvement, errors {} -> {} (norm/450ms, bursts {}/{}, bip {}, preamble {best_t3}, EqD +{best_adj})",
            ctx.onus[slot].sn,
            before.norm_errors,
            final_sample.norm_errors,
            final_sample.got,
            final_sample.want,
            final_sample.bip
        ));
    }
    ok
}

pub fn olt_relock_reset(ctx: &mut FttrContext) {
    ctx.relocks = 0;
    ctx.relocks_since_sync = 0;
    ctx.relock_cap_logged = false;
    ctx.relock_mono = 0;
    ctx.relock_wait = 0;
    ctx.bringup_mono = 0;
    ctx.relight_fail_streak = 0;
    ctx.lease_recover_streak = 0;
    ctx.tune_mono = 0;
    ctx.tune_wait = 0;
    for o in &mut ctx.onus {
        o.omci_relocks = 0;
    }
}

fn relock_bringup(ctx: &FttrContext, mono_now: i64) -> bool {
    ctx.bringup_mono > 0 && mono_now.saturating_sub(ctx.bringup_mono) < FTTR_RELOCK_BRINGUP_SEC
}

fn other_onu_in_service(ctx: &FttrContext, skip_slot: usize) -> bool {
    ctx.onus.iter().enumerate().any(|(i, n)| {
        i != skip_slot && n.present && n.online && n.state == OnuState::OmciSynced
    })
}

fn relock(ctx: &mut FttrContext, slot: usize, mono_now: i64, check_backoff: bool) -> bool {
    let bringup = relock_bringup(ctx, mono_now);
    let max_relocks = if bringup {
        FTTR_MAX_RELOCKS_BRINGUP
    } else {
        FTTR_MAX_RELOCKS
    };
    let online = online_count(ctx);
    if online == 0
        || other_onu_in_service(ctx, slot)
        || (ctx.onus[slot].state == OnuState::OmciSynced && online > 1)
        || ctx.relocks >= max_relocks
        || ctx.relight_pending
    {
        return false;
    }
    if ctx.relocks_since_sync >= FTTR_MAX_RELOCKS_UNSYNCED {
        if !ctx.relock_cap_logged {
            ctx.relock_cap_logged = true;
            log_err(&format!(
                "onu={} SN={} reached unsynced laser restart cap ({FTTR_MAX_RELOCKS_UNSYNCED}); keeping laser on without further relock restarts until OMCI sync or rescan",
                ctx.onus[slot].onu_id, ctx.onus[slot].sn
            ));
        }
        return false;
    }
    if check_backoff
        && !bringup
        && ctx.relock_mono > 0
        && mono_now.saturating_sub(ctx.relock_mono) < ctx.relock_wait
    {
        return false;
    }
    ctx.relocks = ctx.relocks.saturating_add(1);
    ctx.relocks_since_sync = ctx.relocks_since_sync.saturating_add(1);
    ctx.relock_mono = mono_now;
    let mut wait = if ctx.relock_wait > 0 {
        ctx.relock_wait.saturating_mul(2)
    } else {
        FTTR_RELOCK_MIN_SEC
    };
    wait = wait.clamp(FTTR_RELOCK_MIN_SEC, FTTR_RELOCK_MAX_SEC);
    ctx.relock_wait = wait;
    if bringup {
        ctx.bringup_mono = mono_now;
    }
    ctx.drift_disturbed = true;
    log_err(&format!(
        "onu={} SN={} no clean receiver setting, restarting laser ({}/{}, unsynced {}/{}, next backoff {}s{})",
        ctx.onus[slot].onu_id,
        ctx.onus[slot].sn,
        ctx.relocks,
        max_relocks,
        ctx.relocks_since_sync,
        FTTR_MAX_RELOCKS_UNSYNCED,
        wait,
        if bringup { ", waived during bring-up" } else { "" }
    ));
    for i in 0..FTTR_MAX_ONUS {
        if ctx.onus[i].present
            && (ctx.onus[i].online || ctx.onus[i].state == OnuState::O4Ranging)
        {
            onu_offline(ctx, i);
        }
    }
    match olt_set_laser(ctx, false) {
        Ok(()) => {
            ctx.schedule_relight(FTTR_RELOCK_MS);
        }
        Err(rc) => {
            // If both laser-off paths failed and the kernel lease must expire as
            // the safety net, wait past the lease window instead of immediately
            // overriding it after 300ms.
            let delay_ms = if ctx.lease_expire_forced {
                (FTTR_LASER_LEASE_MS as i64).saturating_add(1000)
            } else {
                FTTR_RELOCK_MS.max(1000)
            };
            log_err(&format!(
                "relock laser-off returned -{rc}; deferring relight attempt by {delay_ms}ms"
            ));
            ctx.schedule_relight(delay_ms);
        }
    }
    true
}

// ============================================================================
// Stock-Aligned EqD Drift Control & `eqd_nudge`
// ============================================================================

fn drift_dump(ctx: &mut FttrContext, slot: usize, pos: u32, neg: u32) {
    let onu_id = ctx.onus[slot].onu_id as u32;
    let base = onu_id * reg::URX_ONU_INFO_WORDS;
    let dow = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_DRIFT_DOW).unwrap_or(0);
    let burst = onu_burst_read(ctx, slot).unwrap_or(0);
    let bip = onu_bip_read(ctx, slot).unwrap_or(0);
    let alm = urx_read(ctx, reg::URX_MEM_ONU_ALARM, onu_id).unwrap_or(0);
    let eqd = ctx.onus[slot]
        .eqd_bits
        .wrapping_add(ctx.onus[slot].eqd_adj as u32);
    log_info(&format!(
        "drift onu={onu_id} t={} pos=0x{pos:08x} neg=0x{neg:08x} dow=0x{dow:08x} burst=0x{burst:08x} bip={bip} alm=0x{:02x} eqd={eqd}",
        ctx.mono_ms(),
        alm & 0xff
    ));
}

fn drift_onu(ctx: &mut FttrContext, slot: usize, now_ms: i64, disturbed: bool) {
    let mode = ctx.effective_drift_mode();
    let lim = (ctx.cfg.drift_limit >> 1) as u32;
    let onu_id = ctx.onus[slot].onu_id as u32;
    let base = onu_id * reg::URX_ONU_INFO_WORDS;
    let sig = ctx.onus[slot]
        .eqd_bits
        .wrapping_add(ctx.onus[slot].eqd_adj as u32);

    let (Ok(pos), Ok(neg)) = (
        urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_DRIFT_POS),
        urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_DRIFT_NEG),
    ) else {
        ctx.onus[slot].drift_read_ms = 0;
        return;
    };

    if mode == DriftMode::Monitor {
        drift_dump(ctx, slot, pos, neg);
    }

    let fresh = disturbed
        || ctx.onus[slot].drift_read_ms == 0
        || ctx.onus[slot].drift_sig != sig
        || now_ms.saturating_sub(ctx.onus[slot].drift_read_ms) > FTTR_DRIFT_STALE_MS;
    ctx.onus[slot].drift_read_ms = now_ms;
    ctx.onus[slot].drift_sig = sig;
    if fresh {
        return;
    }

    let tot = (pos >> 16) + (neg >> 16);
    let avg_p = if tot != 0 { (pos & 0xffff) / tot } else { 0 };
    let avg_n = if tot != 0 { (neg & 0xffff) / tot } else { 0 };
    ctx.onus[slot].drift_avg_pos = avg_p as u16;
    ctx.onus[slot].drift_avg_neg = avg_n as u16;
    if mode != DriftMode::On || (avg_p == 0 && avg_n == 0) {
        return;
    }

    let step: i32 = if avg_p >= lim && avg_n <= lim {
        -(lim as i32)
    } else if avg_p <= lim && avg_n >= lim {
        lim as i32
    } else {
        if avg_p > lim || avg_n > lim {
            let cnt = ctx.onus[slot].drift_both;
            ctx.onus[slot].drift_both = cnt.wrapping_add(1);
            if (cnt & 0x3f) == 0 {
                log_err(&format!(
                    "onu={} SN={} drift out of limits both ways (pos {avg_p} neg {avg_n}, limit {lim})",
                    ctx.onus[slot].onu_id, ctx.onus[slot].sn
                ));
            }
        }
        return;
    };

    let Ok(alm) = urx_read(ctx, reg::URX_MEM_ONU_ALARM, onu_id) else {
        return;
    };
    ctx.onus[slot].drift_dowi = (alm & reg::URX_ALARM_DOWI) != 0;
    if !ctx.onus[slot].drift_dowi {
        ctx.onus[slot].drift_no_dowi = ctx.onus[slot].drift_no_dowi.wrapping_add(1);
        return;
    }

    let next_net = ctx.onus[slot].drift_net + step;
    if next_net > FTTR_DRIFT_MAX_NET
        || next_net < -FTTR_DRIFT_MAX_NET
        || (step < 0 && ctx.onus[slot].eqd_bits < lim)
    {
        if !ctx.onus[slot].drift_capped {
            log_err(&format!(
                "onu={} SN={} drift control at its limit ({:+} bits), leaving it to the BIP watch",
                ctx.onus[slot].onu_id, ctx.onus[slot].sn, ctx.onus[slot].drift_net
            ));
        }
        ctx.onus[slot].drift_capped = true;
        return;
    }

    let old = sig;
    ctx.onus[slot].eqd_bits = (ctx.onus[slot].eqd_bits as i64 + step as i64) as u32;
    ctx.onus[slot].drift_net = next_net;
    ctx.onus[slot].drift_steps = ctx.onus[slot].drift_steps.wrapping_add(1);
    let new_sig = ctx.onus[slot]
        .eqd_bits
        .wrapping_add(ctx.onus[slot].eqd_adj as u32);
    ctx.onus[slot].drift_sig = new_sig;
    send_ranging_time(ctx, ctx.onus[slot].onu_id, new_sig);
    ctx.drift_step_mono = ctx.mono_sec();
    let steps = ctx.onus[slot].drift_steps;
    if steps <= 32 || (steps & 0x1f) == 0 {
        log_info(&format!(
            "onu={} SN={} {} drift (pos {avg_p} neg {avg_n} bits/burst over {tot}, limit {lim}): EqD {old} -> {new_sig} (net {next_net:+}, step {steps})",
            ctx.onus[slot].onu_id,
            ctx.onus[slot].sn,
            if step < 0 { "positive" } else { "negative" }
        ));
    }
}

pub fn olt_drift_tick(ctx: &mut FttrContext) {
    let now_ms = ctx.mono_ms();
    let disturbed = ctx.drift_disturbed;
    ctx.drift_disturbed = false;
    if !ctx.hw_ready
        || !ctx.laser_on
        || !ctx.urx_ind_ok
        || ctx.effective_drift_mode() == DriftMode::Off
    {
        return;
    }
    for i in 0..FTTR_MAX_ONUS {
        if !ctx.onus[i].present || !ctx.onus[i].online || ctx.onus[i].blocked {
            ctx.onus[i].drift_read_ms = 0;
            continue;
        }
        drift_onu(ctx, i, now_ms, disturbed);
    }
}

pub fn olt_eqd_nudge(ctx: &mut FttrContext, onu_id: i32, bits: i32) -> Result<(), i32> {
    if !(0..FTTR_MAX_ONUS as i32).contains(&onu_id) || !(-32..=32).contains(&bits) {
        return Err(err::EINVAL);
    }
    let slot = onu_id as usize;
    if !ctx.onus[slot].online || (bits < 0 && ctx.onus[slot].eqd_bits < (-bits) as u32) {
        return Err(err::ENODEV);
    }
    ctx.onus[slot].eqd_bits = (ctx.onus[slot].eqd_bits as i64 + bits as i64) as u32;
    let total = ctx.onus[slot]
        .eqd_bits
        .wrapping_add(ctx.onus[slot].eqd_adj as u32);
    send_ranging_time(ctx, ctx.onus[slot].onu_id, total);
    ctx.drift_step_mono = ctx.mono_sec();
    ctx.drift_hold_ticks = 0;
    log_info(&format!(
        "onu={} SN={} EqD nudged {bits:+} to {total} (test)",
        ctx.onus[slot].onu_id, ctx.onus[slot].sn
    ));
    Ok(())
}

// ============================================================================
// Relight, Drop ONUs, Lease Loss & Upstream BIP Watch
// ============================================================================

pub fn olt_relight_complete(ctx: &mut FttrContext) {
    if !ctx.relight_pending {
        return;
    }
    ctx.cancel_pending_relight();
    ctx.garbled_streak = 0;
    if !ctx.hw_ready || !ctx.cfg.enabled || !ctx.bosa.calibrated {
        return;
    }
    match olt_set_laser(ctx, true) {
        Ok(()) => {
            ctx.relight_fail_streak = 0;
            ctx.lease_recover_streak = 0;
            ctx.idle_ticks = 0;
            let now = ctx.mono_sec();
            boost_discovery(ctx, now);
            ctx.force_rescan = true;
            ctx.request_poll_in(500);
        }
        Err(rc) => {
            ctx.relight_fail_streak = ctx.relight_fail_streak.saturating_add(1);
            if ctx.relight_fail_streak <= FTTR_MAX_RELIGHT_RETRIES {
                let shift = (ctx.relight_fail_streak - 1).min(5) as u32;
                let backoff_ms = (1000i64 << shift).min(30_000);
                log_err(&format!(
                    "relight laser-on failed (-{rc}, attempt {}/{FTTR_MAX_RELIGHT_RETRIES}); retrying in {backoff_ms}ms",
                    ctx.relight_fail_streak
                ));
                ctx.schedule_relight(backoff_ms);
            } else {
                log_err(&format!(
                    "relight laser-on failed (-{rc}) after {FTTR_MAX_RELIGHT_RETRIES} attempts; holding laser off until laser_on/rescan/reload"
                ));
            }
        }
    }
}

pub fn olt_drop_onus(ctx: &mut FttrContext) {
    for i in 0..FTTR_MAX_ONUS {
        if ctx.onus[i].online {
            onu_offline(ctx, i);
        }
    }
}

pub fn olt_laser_lease_lost(ctx: &mut FttrContext) {
    let relight = ctx.laser_on || ctx.lease_expire_forced;
    olt_drop_onus(ctx);
    let _ = olt_set_laser(ctx, false);
    // Always disarm and clear `lease_lost` after handling a lease expiry so the
    // 1 Hz lease timer never re-enters `olt_laser_lease_lost` in a tight loop.
    lease_disarm(ctx);
    ctx.lease_lost = false;
    ctx.lease_expire_forced = false;
    ctx.laser_on = false;
    if !relight || !ctx.hw_ready || !ctx.cfg.enabled || !ctx.bosa.calibrated {
        return;
    }
    ctx.lease_recover_streak = ctx.lease_recover_streak.saturating_add(1);
    if ctx.lease_recover_streak > FTTR_MAX_LEASE_RECOVERS {
        log_err(&format!(
            "laser lease recovery cap ({FTTR_MAX_LEASE_RECOVERS}) reached; keeping laser off until laser_on/reload"
        ));
        return;
    }
    let delay_ms = match ctx.lease_recover_streak {
        1 => FTTR_RELOCK_MS,
        2 => 2_000,
        3 => 5_000,
        4 => 10_000,
        _ => 30_000,
    };
    ctx.relocks = 0;
    ctx.relock_mono = 0;
    ctx.relock_wait = 0;
    ctx.bringup_mono = 0;
    ctx.tune_mono = 0;
    ctx.tune_wait = 0;
    for o in &mut ctx.onus {
        o.omci_relocks = 0;
    }
    log_info(&format!(
        "switching the 1490nm laser on again (lease recovery {}/{}, delay {}ms)",
        ctx.lease_recover_streak, FTTR_MAX_LEASE_RECOVERS, delay_ms
    ));
    ctx.schedule_relight(delay_ms);
}

fn watch_upstream(ctx: &mut FttrContext, mono_now: i64, mask_changed: &mut bool) {
    let online = online_count(ctx) as u32;
    if !ctx.urx_2x || online == 0 || ctx.relight_pending {
        ctx.bip_watch_valid = false;
        ctx.bip_watch_online = 0;
        ctx.us_bad_ticks = 0;
        return;
    }
    let (Ok(bip), Ok(sop), Ok(frm)) = (
        reg_read(ctx, reg::URX_BIP_ERR),
        reg_read(ctx, reg::UGTC_BURST_CNT),
        reg_read(ctx, reg::DTX_SUPERCNT),
    ) else {
        return;
    };

    if !ctx.bip_watch_valid || ctx.bip_watch_online != online {
        ctx.bip_watch_prev = bip;
        ctx.bip_watch_prev_sop = sop;
        ctx.bip_watch_prev_frm = frm;
        ctx.bip_watch_online = online;
        ctx.bip_watch_valid = true;
        ctx.bip_watch_last_delta = 0;
        ctx.bip_clean_since_mono = mono_now;
        ctx.us_bad_ticks = 0;
        ctx.drift_hold_ticks = 0;
        return;
    }

    let delta = bip.wrapping_sub(ctx.bip_watch_prev) & 0x00ff_ffff;
    let frm_delta = frm.wrapping_sub(ctx.bip_watch_prev_frm);
    let want = frm_delta.wrapping_mul(online);
    let got = ((sop >> 16).wrapping_sub(ctx.bip_watch_prev_sop >> 16)) & 0xffff;
    ctx.bip_watch_prev = bip;
    ctx.bip_watch_prev_sop = sop;
    ctx.bip_watch_prev_frm = frm;
    ctx.bip_watch_last_delta = delta;
    ctx.bip_watch_total = ctx.bip_watch_total.wrapping_add(delta);

    // Burst-loss guard: unplugged/dark ONU, not marginal clock phase
    if frm_delta < 0x10000 && want > 0 && want < 0xe000 && got <= want / 8 {
        ctx.us_bad_ticks = 0;
        return;
    }

    if delta == 0 {
        ctx.us_bad_ticks = 0;
        ctx.drift_hold_ticks = 0;
        let clean_need = ctx.relock_wait.max(FTTR_RELOCK_CLEAN_SEC);
        if ctx.relocks > 0
            && ctx.bip_clean_since_mono > 0
            && mono_now.saturating_sub(ctx.bip_clean_since_mono) >= clean_need
        {
            ctx.relocks = 0;
            ctx.relock_wait = FTTR_RELOCK_MIN_SEC;
        }
        return;
    }

    ctx.bip_clean_since_mono = mono_now;

    if ctx.drift_step_mono > 0
        && mono_now.saturating_sub(ctx.drift_step_mono) <= FTTR_DRIFT_SETTLE_SEC
        && ctx.drift_hold_ticks < FTTR_DRIFT_HOLD_TICKS
    {
        ctx.drift_hold_ticks += 1;
        ctx.us_bad_ticks = 0;
        log_info(&format!(
            "BIP errors ({delta}) while drift control follows the EqD, retune held ({}/{FTTR_DRIFT_HOLD_TICKS})",
            ctx.drift_hold_ticks
        ));
        return;
    }

    ctx.us_bad_ticks = ctx.us_bad_ticks.saturating_add(1);
    if ctx.us_bad_ticks < FTTR_TUNE_BAD_TICKS && delta <= FTTR_BIP_BURST_THRESH {
        return;
    }

    let mut any_healthy = false;
    let mut relock_slot: Option<usize> = None;
    for (i, o) in ctx.onus.iter().enumerate() {
        if !o.present || !o.online || o.blocked {
            continue;
        }
        if o.state == OnuState::OmciSynced {
            any_healthy = true;
        } else if relock_slot.is_none() {
            relock_slot = Some(i);
        }
    }
    if online == 1 && relock_slot.is_none() {
        relock_slot = ctx
            .onus
            .iter()
            .position(|o| o.present && o.online && !o.blocked);
    }
    let can_relock = relock_slot.is_some() && (online == 1 || !any_healthy);

    if can_relock
        && ctx.tune_mono > 0
        && mono_now.saturating_sub(ctx.tune_mono) <= FTTR_RELOCK_CLEAN_SEC
    {
        if let Some(slot) = relock_slot {
            log_err(&format!(
                "onu={} SN={} BIP errors recurred ({delta}) after retune, relocking",
                ctx.onus[slot].onu_id, ctx.onus[slot].sn
            ));
            if relock(ctx, slot, mono_now, true) {
                *mask_changed = true;
                ctx.bip_watch_valid = false;
                ctx.us_bad_ticks = 0;
                ctx.tune_mono = mono_now;
                return;
            }
        }
    }

    if mono_now.saturating_sub(ctx.tune_mono) < ctx.tune_wait {
        return;
    }

    let mut ok = true;
    for i in 0..FTTR_MAX_ONUS {
        if ctx.onus[i].online {
            ok = tune_onu(ctx, i) && ok;
        }
    }
    ctx.bip_watch_valid = false;
    ctx.us_bad_ticks = 0;
    ctx.tune_mono = mono_now;
    if !ok && can_relock {
        if let Some(slot) = relock_slot {
            if relock(ctx, slot, mono_now, true) {
                *mask_changed = true;
                return;
            }
        }
    }
    ctx.tune_wait = if ok {
        FTTR_TUNE_MIN_SEC
    } else {
        ctx.tune_wait.saturating_mul(2)
    }
    .clamp(FTTR_TUNE_MIN_SEC, FTTR_TUNE_MAX_SEC);
}

// ============================================================================
// Per-ONU Indirect Stats (`URX_MEM_ONU_INFO` 24 words + `DTX_MEM_ONU`)
// ============================================================================

fn onu_burst_read(ctx: &mut FttrContext, slot: usize) -> Result<u32, i32> {
    let base = (ctx.onus[slot].onu_id as u32) * reg::URX_ONU_INFO_WORDS;
    let v = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_BURST)?;
    let det = v >> 16;
    let lost = v & 0xffff;
    let o = &mut ctx.onus[slot];
    o.burst_det_pend = o.burst_det_pend.wrapping_add(det);
    o.stats_burst_det = o.stats_burst_det.wrapping_add(det as u64);
    o.stats_burst_lost = o.stats_burst_lost.wrapping_add(lost as u64);
    if det != 0 {
        o.los_scans = 0;
    }
    Ok(v)
}

fn onu_bip_read(ctx: &mut FttrContext, slot: usize) -> Result<u32, i32> {
    let base = (ctx.onus[slot].onu_id as u32) * reg::URX_ONU_INFO_WORDS;
    let v = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_BIP)?;
    ctx.onus[slot].stats_bip = ctx.onus[slot].stats_bip.wrapping_add(v as u64);
    Ok(v)
}

pub fn olt_onu_stats(ctx: &mut FttrContext, id: u32) -> Result<OnuStats, i32> {
    if id as usize >= FTTR_MAX_ONUS {
        return Err(err::EINVAL);
    }
    if !ctx.cfg.enabled || !ctx.hw_ready || !ctx.laser_on {
        return Err(err::ENETDOWN);
    }
    if !ctx.urx_ind_ok {
        return Err(err::EOPNOTSUPP);
    }
    let slot = id as usize;
    if !ctx.onus[slot].present || !ctx.onus[slot].online {
        return Err(err::ENOENT);
    }

    let mut s = OnuStats::default();
    let onu_id = ctx.onus[slot].onu_id as u32;
    let base = onu_id * reg::URX_ONU_INFO_WORDS;
    s.up_ploam_valid = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_PLOAM_VLD).map_err(|_| err::EIO)?;
    s.up_ploam_errors = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_PLOAM_ERR).map_err(|_| err::EIO)?;
    s.up_ploam_fifo_full = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_PLOAM_FULL).map_err(|_| err::EIO)?;
    s.up_fec_error_blocks = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_FEC_ERR_BLK).map_err(|_| err::EIO)?;
    s.up_fec_error_bits = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_FEC_ERR_BIT).map_err(|_| err::EIO)?;
    s.up_fec_corrected_blocks = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_FEC_COR_BLK).map_err(|_| err::EIO)?;
    s.up_fec_code_blocks = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_FEC_BLK).map_err(|_| err::EIO)?;
    let hdr = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_GEM_HDR).map_err(|_| err::EIO)?;
    s.up_gem_bytes = urx_read(ctx, reg::URX_MEM_ONU_INFO, base + reg::URX_INFO_GEM_BYTES).map_err(|_| err::EIO)?;
    s.up_gem_ocg = hdr & 0xffff;
    s.up_gem_ogsl = hdr >> 16;

    let dtx_base = onu_id * 2;
    s.down_gem_frames = ind_read1(
        ctx,
        reg::DTX_IND_CMD,
        reg::DTX_IND_STA,
        reg::DTX_IND_DATA0,
        reg::DTX_MEM_ONU,
        dtx_base,
    )
    .map_err(|_| err::EIO)?;
    s.down_payload_bytes = ind_read1(
        ctx,
        reg::DTX_IND_CMD,
        reg::DTX_IND_STA,
        reg::DTX_IND_DATA0,
        reg::DTX_MEM_ONU,
        dtx_base + 1,
    )
    .map_err(|_| err::EIO)?;

    onu_burst_read(ctx, slot).map_err(|_| err::EIO)?;
    onu_bip_read(ctx, slot).map_err(|_| err::EIO)?;

    let o = &mut ctx.onus[slot];
    s.up_burst_detected = o.stats_burst_det;
    s.up_burst_lost = o.stats_burst_lost;
    s.up_bip_errors = o.stats_bip;
    o.stats_burst_det = 0;
    o.stats_burst_lost = 0;
    o.stats_bip = 0;
    Ok(s)
}

pub fn onu_burst_reset(ctx: &mut FttrContext, slot: usize) {
    if ctx.urx_ind_ok {
        let _ = onu_burst_read(ctx, slot);
        let _ = onu_bip_read(ctx, slot);
    }
    let o = &mut ctx.onus[slot];
    o.los_armed = false;
    o.los_scans = 0;
    o.gasp_mono = 0;
    o.offline_why = OfflineWhy::Other;
    o.burst_valid = false;
    o.burst_det_pend = 0;
    o.burst_det_delta = 0;
    o.burst_det_o5 = 0;
    o.stats_burst_det = 0;
    o.stats_burst_lost = 0;
    o.stats_bip = 0;
}

pub fn burst_tick(ctx: &mut FttrContext) {
    let mono_now = ctx.mono_sec();
    if !ctx.urx_ind_ok {
        return;
    }
    for i in 0..FTTR_MAX_ONUS {
        if !ctx.onus[i].present || !ctx.onus[i].online {
            continue;
        }
        if onu_burst_read(ctx, i).is_err() {
            continue;
        }
        let o = &mut ctx.onus[i];
        o.burst_det_delta = o.burst_det_pend;
        o.burst_det_o5 = o.burst_det_o5.wrapping_add(o.burst_det_pend);
        o.burst_det_pend = 0;
        o.burst_valid = true;
        if o.burst_det_delta != 0 {
            o.burst_seen_mono = mono_now;
        }
    }
}

// ============================================================================
// PLOAMu Discovery, Ranging, LOS/Dying-Gasp & Polling FSM
// ============================================================================

pub fn calc_eqd(info3: u32, info4: u32) -> u32 {
    let mut exp_frm = info3 & 0x0f;
    let mut act_frm = (info3 >> 4) & 0x0f;
    let bit_shift = (info3 >> 13) & 0x07;
    let exp_start = (info4 >> 16) & 0xffff;
    let act_start = info4 & 0xffff;

    if act_frm < exp_frm {
        act_frm += 16;
    }
    exp_frm += FTTR_TEQD_FRAMES;

    let eqd = (exp_frm as i64 - act_frm as i64) * FTTR_FRAME_BITS
        + (exp_start as i64 - act_start as i64) * 8
        - bit_shift as i64;
    if eqd > 0 {
        eqd as u32
    } else {
        0
    }
}

enum PloamPop {
    Empty,
    CrcError,
    Msg {
        onu_id: u8,
        msg_id: u8,
        data: [u8; 10],
        info3: u32,
        info4: u32,
    },
}

fn pop_ploamu(ctx: &FttrContext) -> PloamPop {
    let Ok(sta) = reg_read(ctx, reg::UPPPFDTS) else {
        return PloamPop::Empty;
    };
    if (sta & 1) == 0 {
        return PloamPop::Empty;
    }
    let d0 = reg_read(ctx, reg::UPPPFDT0).unwrap_or(0);
    let d1 = reg_read(ctx, reg::UPPPFDT1).unwrap_or(0);
    let d2 = reg_read(ctx, reg::UPPPFDT2).unwrap_or(0);
    let i3 = reg_read(ctx, reg::UPPPFDT3).unwrap_or(0);
    let i4 = reg_read(ctx, reg::UPPPFDT4).unwrap_or(0);
    let _ = reg_write(ctx, reg::UPPPFDTS, 1);

    if (i3 & (1 << 9)) != 0 {
        return PloamPop::CrcError;
    }
    PloamPop::Msg {
        onu_id: ((d0 >> 24) & 0xff) as u8,
        msg_id: ((d0 >> 16) & 0xff) as u8,
        data: [
            ((d0 >> 8) & 0xff) as u8,
            (d0 & 0xff) as u8,
            ((d1 >> 24) & 0xff) as u8,
            ((d1 >> 16) & 0xff) as u8,
            ((d1 >> 8) & 0xff) as u8,
            (d1 & 0xff) as u8,
            ((d2 >> 24) & 0xff) as u8,
            ((d2 >> 16) & 0xff) as u8,
            ((d2 >> 8) & 0xff) as u8,
            (d2 & 0xff) as u8,
        ],
        info3: i3,
        info4: i4,
    }
}

fn onu_offline(ctx: &mut FttrContext, slot: usize) {
    let onu_id = ctx.onus[slot].onu_id;
    let alloc_id = ctx.onus[slot].alloc_id;
    let omci_gem = ctx.onus[slot].omci_gem;
    let data_gem = ctx.onus[slot].data_gem;

    send_ploamd_repeat(ctx, onu_id, 0x05, &[0u8; 10]);

    let o = &mut ctx.onus[slot];
    o.online = false;
    o.state = OnuState::Offline;
    o.offline_why = OfflineWhy::Other;
    o.online_since_mono = 0;
    o.prov_phase = crate::types::OmciProvPhase::Idle;
    o.prov_sent = 0;
    o.omci_timeouts = 0;
    o.omci_loss = 0;
    o.sync_unanswered = 0;
    o.mib_check = false;
    o.ctrl_head = 0;
    o.ctrl_count = 0;
    o.ctrl_inflight = false;
    o.alarm_fetching = false;

    let _ = set_tcont_entry(ctx, alloc_id, onu_id, false);
    let _ = set_gem_dest(ctx, omci_gem, 0);
    let _ = set_gem_dest(ctx, data_gem, 0);
    flush_onu_datapath(ctx, onu_id);
    dba_rebuild_steady_map(ctx);
    let now = ctx.mono_sec();
    boost_discovery(ctx, now);
}

fn onu_silent(ctx: &mut FttrContext, slot: usize) {
    let now = ctx.mono_sec();
    let (gasp, dark) = {
        let o = &ctx.onus[slot];
        let gasp = o.gasp_mono != 0 && o.last_seen_mono <= o.gasp_mono.saturating_add(FTTR_GASP_SEC);
        let dark = o.los_scans >= FTTR_LOS_SCANS
            || (o.burst_valid
                && o.burst_det_o5 != 0
                && now.saturating_sub(o.burst_seen_mono) >= FTTR_DARK_SEC);
        (gasp, dark)
    };
    onu_offline(ctx, slot);
    if dark {
        ctx.onus[slot].offline_why = if gasp {
            OfflineWhy::Power
        } else {
            OfflineWhy::Silent
        };
    }
}

fn drain_ploamu(ctx: &mut FttrContext, mask_changed: &mut bool, garbled: &mut u32) -> bool {
    let mut got_any = false;
    let mono_now = ctx.mono_sec();

    for _ in 0..256 {
        let (onu_id, msg_id, data, info3, info4) = match pop_ploamu(ctx) {
            PloamPop::Empty => break,
            PloamPop::CrcError => {
                *garbled = garbled.saturating_add(1);
                continue;
            }
            PloamPop::Msg {
                onu_id,
                msg_id,
                data,
                info3,
                info4,
            } => (onu_id, msg_id, data, info3, info4),
        };
        got_any = true;

        let is_sn = (info3 & (1 << 10)) != 0;
        let is_rg = (info3 & (1 << 8)) != 0;

        if msg_id == 0x01 && is_sn {
            let mut raw_sn = [0u8; 8];
            raw_sn.copy_from_slice(&data[..8]);
            let sn_str = format_gpon_sn(&raw_sn);
            let Some(slot) = alloc_or_find_onu(ctx, &sn_str, &raw_sn) else {
                continue;
            };
            ctx.onus[slot].enable_sn = false;
            if ctx.onus[slot].blocked || (!ctx.cfg.auto_auth && !ctx.onus[slot].whitelisted) {
                continue;
            }
            ctx.onus[slot].last_seen_mono = mono_now;
            if ctx.onus[slot].state == OnuState::O4Ranging && ctx.onus[slot].assign_mono == mono_now
            {
                continue;
            }
            if ctx.onus[slot].online {
                onu_offline(ctx, slot);
                *mask_changed = true;
            }
            ctx.onus[slot].assign_mono = mono_now;
            ctx.onus[slot].state = OnuState::O4Ranging;

            let mut assign_pl = [0u8; 10];
            assign_pl[0] = ctx.onus[slot].onu_id;
            assign_pl[1..9].copy_from_slice(&ctx.onus[slot].raw_sn);
            assign_pl[9] = 0;
            send_ploamd_repeat(ctx, 0xff, 0x03, &assign_pl);
            let oid = ctx.onus[slot].onu_id;
            let _ = set_tcont_entry(ctx, oid as u16, oid, true);
            log_info(&format!(
                "O3->O4 discovered SN={} -> Assign_ONU-ID={oid}",
                ctx.onus[slot].sn
            ));
        } else if msg_id == 0x01 && is_rg && (onu_id as usize) < FTTR_MAX_ONUS {
            let slot = onu_id as usize;
            if !ctx.onus[slot].present || ctx.onus[slot].blocked {
                continue;
            }
            if ctx.onus[slot].state != OnuState::O4Ranging {
                ctx.onus[slot].last_seen_mono = mono_now;
                continue;
            }

            let eqd = calc_eqd(info3, info4);
            let dist = if eqd < FTTR_EQD_AT_ZERO_M {
                (FTTR_EQD_AT_ZERO_M - eqd) as f64 * 0.0804
            } else {
                0.0
            };

            if online_count(ctx) == 0
                && (ctx.relock_mono <= 0
                    || mono_now.saturating_sub(ctx.relock_mono) > FTTR_RELOCK_REJOIN_SEC)
            {
                // Do not re-open the zero-backoff bring-up window once we already
                // exhausted the unsynced laser-restart cap without ever reaching
                // OMCI_SYNCED (prevents endless laser-flap storms on incompatible ONUs).
                if ctx.relocks_since_sync < FTTR_MAX_RELOCKS_UNSYNCED {
                    ctx.bringup_mono = mono_now;
                    if ctx.relocks > 0
                        && mono_now.saturating_sub(ctx.relock_mono) >= ctx.relock_wait
                    {
                        ctx.relocks = 0;
                    }
                }
            }
            ctx.garbled_streak = 0;
            ctx.garbled_relights = 0;

            let eqd_adj = if ctx.urx_2x { FTTR_EQD_ADJ_2X } else { 0 };
            let t3_r = t3_default(ctx, true);
            {
                let o = &mut ctx.onus[slot];
                o.eqd_bits = eqd;
                o.distance_m = dist;
                o.last_seen_mono = mono_now;
                if !o.online {
                    o.online_since_mono = mono_now;
                }
                o.online = true;
                o.state = OnuState::O5Operation;
                o.eqd_adj = eqd_adj;
                o.t3_ranged = t3_r;
                o.drift_net = 0;
                o.drift_steps = 0;
                o.drift_no_dowi = 0;
                o.drift_both = 0;
                o.drift_read_ms = 0;
                o.drift_avg_pos = 0;
                o.drift_avg_neg = 0;
                o.drift_dowi = false;
                o.drift_capped = false;
            }
            onu_burst_reset(ctx, slot);
            ctx.onus[slot].burst_seen_mono = mono_now;

            let oid = ctx.onus[slot].onu_id;
            let omci_gem = ctx.onus[slot].omci_gem;
            let data_gem = ctx.onus[slot].data_gem;
            let alloc_id = ctx.onus[slot].alloc_id;

            // 1. Extended_Burst_Length (0x14) and Ranging_Time (0x04)
            send_burst_length(ctx, oid, t3_r);
            send_ranging_time(ctx, oid, eqd.wrapping_add(eqd_adj as u32));

            // 2. Configure_Port-ID (0x0e): activate OMCC GEM = onu_id
            let mut cp_pl = [0u8; 10];
            cp_pl[0] = 0x01;
            cp_pl[1] = ((omci_gem >> 4) & 0xff) as u8;
            cp_pl[2] = ((omci_gem & 0x0f) << 4) as u8;
            send_ploamd_repeat(ctx, oid, 0x0e, &cp_pl);

            // 3. Assign_Alloc-ID (0x0a): Data T-CONT = 0x100 + onu_id
            let mut aa_pl = [0u8; 10];
            aa_pl[0] = ((alloc_id >> 4) & 0xff) as u8;
            aa_pl[1] = ((alloc_id & 0x0f) << 4) as u8;
            aa_pl[2] = 0x01;
            send_ploamd_repeat(ctx, oid, 0x0a, &aa_pl);

            // 4. GURX T-CONT & URSM GEM destinations
            let _ = set_tcont_entry(ctx, oid as u16, oid, true);
            let _ = set_tcont_entry(ctx, alloc_id, oid, true);
            let _ = set_gem_dest(ctx, omci_gem, 2);
            let _ = set_gem_dest(ctx, data_gem, 1);
            let _ = set_gem_dest(ctx, 0x0ffd, 1);
            let _ = set_gem_dest(ctx, 0x0ffe, 1);

            // 5. Commit steady-state DBA BWmap, tune receiver, trigger OMCI
            dba_rebuild_steady_map(ctx);
            ctx.clock.sleep_us(20_000);
            if !tune_onu(ctx, slot) && relock(ctx, slot, mono_now, false) {
                *mask_changed = true;
                return true;
            }
            ctx.bip_watch_valid = false;
            ctx.bip_clean_since_mono = mono_now;
            {
                let o = &mut ctx.onus[slot];
                o.prov_tries = 0;
                o.omci_timeouts = 0;
                o.omci_loss = 0;
                o.sync_unanswered = 0;
                o.prov_sent = 0;
            }
            let _ = omci::provision_onu(ctx, slot);
            boost_discovery(ctx, mono_now);
            *mask_changed = true;
            log_info(&format!(
                "O4->O5 ONLINE onu={oid} SN={} EqD={eqd} bits (~{dist:.1}m) omci_gem={omci_gem} data_gem=0x{data_gem:x}",
                ctx.onus[slot].sn
            ));
        } else if msg_id == 0x03
            && (onu_id as usize) < FTTR_MAX_ONUS
            && ctx.onus[onu_id as usize].present
        {
            ctx.onus[onu_id as usize].gasp_mono = mono_now;
        } else if (onu_id as usize) < FTTR_MAX_ONUS && ctx.onus[onu_id as usize].present {
            ctx.onus[onu_id as usize].last_seen_mono = mono_now;
        }
    }
    got_any
}

fn discovery_t3(ctx: &FttrContext) -> (u8, bool) {
    let mut t3 = 0u8;
    let mut mixed = false;
    for o in &ctx.onus {
        if !o.online {
            continue;
        }
        if t3 != 0 && o.t3_ranged != t3 {
            mixed = true;
        }
        t3 = o.t3_ranged;
    }
    (if t3 != 0 { t3 } else { t3_default(ctx, true) }, mixed)
}

fn discover_gpon(
    ctx: &mut FttrContext,
    t3: u8,
    garbled: &mut u32,
    mask_changed: &mut bool,
    active: &mut bool,
    has_ranging: &mut bool,
    round_garbled: &mut u32,
    decoded: &mut bool,
) {
    let overhead = build_upstream_overhead(ctx);
    send_ploamd_repeat(ctx, 0xff, 0x01, &overhead);
    send_burst_length(ctx, 0xff, t3);
    for i in 0..FTTR_MAX_ONUS {
        if ctx.onus[i].online && ctx.onus[i].t3_ranged != t3 {
            send_burst_length(ctx, ctx.onus[i].onu_id, ctx.onus[i].t3_ranged);
        }
    }

    let mut tries = if *garbled != 0 {
        6
    } else if online_count(ctx) != 0 {
        1
    } else {
        2
    };
    let mut n = 0;
    while n < tries && !*has_ranging && !ctx.relight_pending {
        let err0 = if urx_is_stock(ctx) {
            reg_read(ctx, reg::PLOAMU_ERR).ok()
        } else {
            None
        };
        *garbled = 0;
        dba_open_quiet_window(ctx, 0x00fe, true, (n & 1) != 0);
        if drain_ploamu(ctx, mask_changed, garbled) {
            *active = true;
            *decoded = true;
        }
        if let Some(e0) = err0 {
            if let Ok(e1) = reg_read(ctx, reg::PLOAMU_ERR) {
                *garbled = e1.wrapping_sub(e0) & 0xffff;
            }
        }
        if ctx.relight_pending {
            break;
        }
        dba_rebuild_steady_map(ctx);
        *round_garbled = round_garbled.saturating_add(*garbled);
        if *garbled != 0 {
            tries = 6;
        }
        for o in &ctx.onus {
            if o.present && o.state == OnuState::O4Ranging {
                *has_ranging = true;
            }
        }
        n += 1;
    }
}

pub fn garbled_relight(ctx: &mut FttrContext, garbled: u32, decoded: bool, has_ranging: bool) {
    let mono_now = ctx.mono_sec();
    if !ctx.urx_2x {
        return;
    }
    if online_count(ctx) != 0 {
        ctx.garbled_streak = 0;
        ctx.garbled_relights = 0;
        return;
    }
    if ctx.relight_pending || !ctx.laser_on || has_ranging || decoded {
        return;
    }
    if garbled == 0 {
        ctx.garbled_streak = 0;
        return;
    }
    ctx.garbled_streak = ctx.garbled_streak.saturating_add(1);
    if ctx.garbled_streak < FTTR_GARBLED_ROUNDS {
        return;
    }
    if ctx.garbled_relights >= FTTR_GARBLED_MAX {
        if ctx.garbled_relights == FTTR_GARBLED_MAX {
            ctx.garbled_relights = ctx.garbled_relights.saturating_add(1);
            log_err(&format!(
                "garbled SN laser restart cap ({FTTR_GARBLED_MAX}) reached; holding laser on until link-up or rescan"
            ));
        }
        ctx.garbled_streak = 0;
        return;
    }
    let gap = if ctx.garbled_relights == 0 {
        0
    } else if ctx.garbled_relights < FTTR_GARBLED_FAST {
        FTTR_GARBLED_GAP_SEC
    } else {
        FTTR_GARBLED_GAP_MAX
    };
    if mono_now.saturating_sub(ctx.garbled_relight_mono) < gap {
        return;
    }
    ctx.garbled_relights = ctx.garbled_relights.saturating_add(1);
    ctx.garbled_relight_total = ctx.garbled_relight_total.wrapping_add(1);
    ctx.garbled_relight_mono = mono_now;
    log_err(&format!(
        "SN answers garbled for {} rounds, none decoded, restarting laser ({})",
        ctx.garbled_streak, ctx.garbled_relights
    ));
    ctx.garbled_streak = 0;
    ctx.drift_disturbed = true;
    let _ = olt_set_laser(ctx, false);
    ctx.schedule_relight(FTTR_RELOCK_MS);
}

fn repeat_enable_sn(ctx: &FttrContext) {
    let none = [0u8; 10];
    for o in &ctx.onus {
        if !o.present || !o.enable_sn {
            continue;
        }
        let mut msg = [0u8; 10];
        msg[1..9].copy_from_slice(&o.raw_sn);
        send_ploamd_repeat(ctx, 0xff, 0x06, &msg);
        send_ploamd_repeat(ctx, o.onu_id, 0x05, &none);
    }
}

pub fn olt_los_tick(ctx: &mut FttrContext) {
    let mono_now = ctx.mono_sec();
    if !ctx.hw_ready || !ctx.laser_on || ctx.relight_pending || !ctx.urx_ind_ok {
        return;
    }
    let mut gasp = 0u32;
    if urx_is_stock(ctx) {
        if let Ok(g) = reg_read(ctx, reg::URX_GASP) {
            gasp = g;
            if gasp != 0 {
                let _ = reg_write(ctx, reg::URX_GASP, gasp);
            }
        }
    }
    for i in 0..FTTR_MAX_ONUS {
        if !ctx.onus[i].present || !ctx.onus[i].online {
            continue;
        }
        let oid = ctx.onus[i].onu_id;
        if (oid as usize) < 32 && (gasp & (1u32 << oid)) != 0 {
            ctx.onus[i].gasp_mono = mono_now;
        }
        let Ok(alm) = urx_read(ctx, reg::URX_MEM_ONU_ALARM, oid as u32) else {
            ctx.onus[i].los_scans = 0;
            continue;
        };
        if (alm & (reg::URX_ALARM_LOSI | reg::URX_ALARM_LOFI)) == 0 {
            ctx.onus[i].los_scans = 0;
            if ctx.onus[i].burst_det_o5 != 0 {
                ctx.onus[i].los_armed = true;
            }
            continue;
        }
        if !ctx.onus[i].los_armed
            || ctx.onus[i].blocked
            || ctx.onus[i].state != OnuState::OmciSynced
        {
            continue;
        }
        if ctx.onus[i].los_scans == 0 {
            ctx.onus[i].los_mono = mono_now;
        }
        ctx.onus[i].los_scans = ctx.onus[i].los_scans.saturating_add(1);
        let los_mono = ctx.onus[i].los_mono;
        if onu_burst_read(ctx, i).is_err() || ctx.onus[i].last_seen_mono >= los_mono {
            ctx.onus[i].los_scans = 0;
        }
    }
    let mut changed = false;
    for i in 0..FTTR_MAX_ONUS {
        if !ctx.onus[i].present || !ctx.onus[i].online || ctx.onus[i].los_scans < FTTR_LOS_SCANS {
            continue;
        }
        let los_mono = ctx.onus[i].los_mono;
        onu_silent(ctx, i);
        log_err(&format!(
            "onu={} SN={} no light from it for {}s, offline{}",
            ctx.onus[i].onu_id,
            ctx.onus[i].sn,
            mono_now.saturating_sub(los_mono),
            if ctx.onus[i].offline_why == OfflineWhy::Power {
                " (dying gasp: power lost)"
            } else {
                ""
            }
        ));
        changed = true;
    }
    if changed {
        sync_datapath_sysfs(ctx, false);
        led_update(ctx);
    }
}

pub fn olt_poll_ploam_and_ranging(ctx: &mut FttrContext) -> bool {
    let mut garbled = 0u32;
    let mut mask_changed = false;
    let mut active = false;
    let mono_now = ctx.mono_sec();

    if !ctx.hw_ready || !ctx.laser_on {
        return false;
    }

    ctx.poll_tick = ctx.poll_tick.wrapping_add(1);

    // 1. Hardware rogue continuous-laser detector
    if ctx.cfg.rogue_detect {
        if let Ok(rogue) = reg_read(ctx, reg::ROGUE_RESULT) {
            if (rogue & 0x8000_0000) != 0 {
                let bad_id = (rogue & 0x7f) as u8;
                ctx.rogue_alarm = true;
                ctx.rogue_slot = bad_id as i32;
                active = true;
                if (bad_id as usize) < FTTR_MAX_ONUS
                    && ctx.onus[bad_id as usize].present
                    && !ctx.onus[bad_id as usize].blocked
                {
                    let _ = olt_isolate_onu(ctx, bad_id, true);
                }
            }
        }
    }

    // 2. Drain pending upstream PLOAMu messages
    if drain_ploamu(ctx, &mut mask_changed, &mut garbled) {
        active = true;
    }

    // 3. Process ONUs waiting in O4 (Ranging)
    let mut has_ranging = false;
    for i in 0..FTTR_MAX_ONUS {
        if ctx.relight_pending {
            break;
        }
        if !ctx.onus[i].present
            || ctx.onus[i].blocked
            || ctx.onus[i].state != OnuState::O4Ranging
        {
            continue;
        }
        if mono_now.saturating_sub(ctx.onus[i].assign_mono) > FTTR_ONU_RANGING_SEC {
            log_err(&format!(
                "ranging timeout onu={} SN={}",
                ctx.onus[i].onu_id, ctx.onus[i].sn
            ));
            onu_offline(ctx, i);
            mask_changed = true;
            continue;
        }
        has_ranging = true;
        active = true;
        let oid = ctx.onus[i].onu_id as u16;
        for n in 0..2 {
            if ctx.onus[i].state != OnuState::O4Ranging || ctx.relight_pending {
                break;
            }
            dba_open_quiet_window(ctx, oid, false, (n & 1) != 0);
            let _ = drain_ploamu(ctx, &mut mask_changed, &mut garbled);
            if ctx.relight_pending {
                break;
            }
            dba_rebuild_steady_map(ctx);
        }
    }

    // 4. Periodic discovery Quiet Window with adaptive boost/steady cadence
    let (t3, mixed_t3) = discovery_t3(ctx);
    let n_online = online_count(ctx);
    let do_rescan = ctx.force_rescan;
    let mut qw_ticks = FTTR_QW_FAST_TICKS;
    ctx.force_rescan = false;

    if n_online >= FTTR_MAX_ONUS {
        ctx.qw_period_s = 0;
    } else {
        if n_online > 0 && (mixed_t3 || mono_now >= ctx.discovery_boost_until_mono) {
            qw_ticks = FTTR_QW_STEADY_TICKS;
        }
        ctx.qw_period_s = qw_ticks * 2;
    }

    if !has_ranging
        && !ctx.relight_pending
        && n_online < FTTR_MAX_ONUS
        && (do_rescan
            || (!ctx.dba_active && ctx.dba_fail_streak < ZX201_DBA_RECOVER_AFTER)
            || (ctx.poll_tick % qw_ticks == 1))
    {
        let mut round_garbled = 0u32;
        let mut decoded = false;
        repeat_enable_sn(ctx);
        discover_gpon(
            ctx,
            t3,
            &mut garbled,
            &mut mask_changed,
            &mut active,
            &mut has_ranging,
            &mut round_garbled,
            &mut decoded,
        );
        garbled_relight(ctx, round_garbled, decoded, has_ranging);
    }

    // 5. Upstream PLOAM CRC-OK counter
    if let Ok(ploam_cnt) = reg_read(ctx, reg::PLOAMU_OK) {
        if (ploam_cnt & 0xffff) > 0 {
            active = true;
        }
    }

    burst_tick(ctx);

    // 6. Age out silent ONUs, retry OMCI, handle solo-OMCI wedge relock, poll telemetry
    for i in 0..FTTR_MAX_ONUS {
        if ctx.relight_pending {
            break;
        }
        if !ctx.onus[i].present || !ctx.onus[i].online {
            continue;
        }
        if ctx.onus[i].last_seen_mono > 0
            && mono_now.saturating_sub(ctx.onus[i].last_seen_mono) > FTTR_ONU_STALE_SEC
        {
            log_err(&format!(
                "onu={} SN={} silent for {FTTR_ONU_STALE_SEC}s, offline",
                ctx.onus[i].onu_id, ctx.onus[i].sn
            ));
            onu_silent(ctx, i);
            mask_changed = true;
            continue;
        }
        active = true;

        if ctx.onus[i].state == OnuState::O5Operation
            && ctx.onus[i].prov_phase == crate::types::OmciProvPhase::Idle
            && ctx.onus[i].omci_timeouts >= FTTR_REREG_TIMEOUTS
            && ctx.onus[i].omci_relocks < FTTR_MAX_RELOCKS
            && !other_onu_in_service(ctx, i)
            && relock(ctx, i, mono_now, true)
        {
            ctx.onus[i].omci_relocks = ctx.onus[i].omci_relocks.saturating_add(1);
            mask_changed = true;
            continue;
        }

        if let Some(rssi_dbm) = bosa::sample_burst_rssi_dbm(ctx) {
            ctx.onus[i].olt_rx_supported = true;
            ctx.onus[i].olt_rx_dbm = rssi_dbm;
        } else {
            ctx.onus[i].olt_rx_supported = false;
        }

        let need_retry = {
            let o = &ctx.onus[i];
            let shift = if o.prov_tries > 0 {
                (o.prov_tries - 1).min(16) as u32
            } else {
                0
            };
            o.state == OnuState::O5Operation
                && o.prov_phase == crate::types::OmciProvPhase::Idle
                && o.prov_tries < FTTR_OMCI_MAX_TRIES
                && mono_now.saturating_sub(o.provision_mono) >= (FTTR_OMCI_RETRY_SEC << shift)
        };
        if need_retry {
            let _ = omci::provision_onu(ctx, i);
            log_err(&format!(
                "onu={} SN={} OMCI provisioning retry, attempt {}",
                ctx.onus[i].onu_id, ctx.onus[i].sn, ctx.onus[i].prov_tries
            ));
        }
        let _ = omci::poll_onu_telemetry(ctx, i);
    }

    watch_upstream(ctx, mono_now, &mut mask_changed);

    if mask_changed {
        sync_datapath_sysfs(ctx, false);
    }
    led_update(ctx);
    active
}

pub fn olt_isolate_onu(ctx: &mut FttrContext, onu_id: u8, isolate: bool) -> Result<(), i32> {
    let slot = onu_id as usize;
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present {
        return Err(err::ENOENT);
    }
    if ctx.onus[slot].raw_sn[0] == 0
        && ctx.onus[slot].raw_sn[1] == 0
        && !ctx.onus[slot].sn.is_empty()
    {
        ctx.onus[slot].raw_sn = parse_gpon_sn(&ctx.onus[slot].sn);
    }
    let mut msg = [0u8; 10];
    msg[0] = if isolate { 0xff } else { 0x00 };
    msg[1..9].copy_from_slice(&ctx.onus[slot].raw_sn);

    send_ploamd(ctx, 0xff, 0x06, &msg)?;

    let (alloc_id, omci_gem, data_gem) = {
        let o = &mut ctx.onus[slot];
        o.blocked = isolate;
        o.enable_sn = !isolate && !o.online;
        if isolate {
            o.online = false;
            o.online_since_mono = 0;
            o.state = OnuState::RogueIsolated;
        } else {
            o.state = OnuState::Offline;
        }
        (o.alloc_id, o.omci_gem, o.data_gem)
    };
    if isolate {
        if ctx.hw_ready {
            let _ = set_tcont_entry(ctx, alloc_id, onu_id, false);
            let _ = set_gem_dest(ctx, omci_gem, 0);
            let _ = set_gem_dest(ctx, data_gem, 0);
        }
        flush_onu_datapath(ctx, onu_id);
        if ctx.hw_ready {
            dba_rebuild_steady_map(ctx);
        }
    } else {
        let now = ctx.mono_sec();
        boost_discovery(ctx, now);
    }
    sync_datapath_sysfs(ctx, false);
    Ok(())
}

pub fn olt_reboot_onu(ctx: &mut FttrContext, onu_id: u8) -> Result<(), i32> {
    let slot = onu_id as usize;
    if slot >= FTTR_MAX_ONUS || !ctx.onus[slot].present {
        return Err(err::ENOENT);
    }
    let (alloc_id, omci_gem, data_gem) = {
        let o = &mut ctx.onus[slot];
        o.online = false;
        o.online_since_mono = 0;
        o.state = OnuState::Offline;
        (o.alloc_id, o.omci_gem, o.data_gem)
    };
    if ctx.hw_ready {
        let _ = set_tcont_entry(ctx, alloc_id, onu_id, false);
        let _ = set_gem_dest(ctx, omci_gem, 0);
        let _ = set_gem_dest(ctx, data_gem, 0);
    }
    flush_onu_datapath(ctx, onu_id);
    if ctx.hw_ready {
        dba_rebuild_steady_map(ctx);
    }
    let now = ctx.mono_sec();
    boost_discovery(ctx, now);
    sync_datapath_sysfs(ctx, false);
    send_ploamd(ctx, onu_id, 0x05, &[0u8; 10])
}
