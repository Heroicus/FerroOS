// SPDX-License-Identifier: GPL-2.0-only
//! Bit-exact G100S ZX279133 TCF (384-queue 15-section 18 MiB) hardware codecs
//! (`zx279133-tcf.h`, `zx279133-tcf-queue.h`, `746`, `778`):
//! - 15-section 384-queue base allocator (`0x9500_0000` / `0x0120_0000`) with
//!   strict 256-byte alignment and non-overlap verification
//! - 90-word descriptor / QMG / DESCRD / WSCH register plan (`hi/lo = 335/235 - 2*delta`)
//! - WOESCH RAM `0..3` indirect command encoder (strictly enforcing `fill >= 1`,
//!   NEVER `0`, RAM 1 read-only, RAM 2/3 private QIDs only)

pub const EINVAL: i32 = -22;
pub const ENOSPC: i32 = -28;
pub const EIO: i32 = -5;
pub const EUCLEAN: i32 = -117;

/// G100S reserved TCF carveout physical base and size (`18 MiB`, `746`).
pub const TCF_RESERVED_BASE: u64 = 0x9500_0000;
pub const TCF_RESERVED_SIZE: u64 = 0x0120_0000;

/// TCF register offsets (NPPT-relative unless marked WOE-relative).
pub const TCF_GATE: u32 = 0x00b8;
pub const TCF_EXT: u32 = 0x018c;
pub const TCF_DESC: u32 = 0x0190;
pub const TCF_CFG: u32 = 0x2c800;
pub const TCF_CMD: u32 = 0x2c814;
pub const TCF_DONE: u32 = 0x2c818;
pub const TCF_DATA: u32 = 0x2c81c;
pub const TCF_FILL_TIME: u32 = 0x2c828;
pub const TCF_MODE_WOE: u32 = 0x4074;
pub const TCF_ENABLE_WOE: u32 = 0x4754;

pub const TCF_QIDS: u16 = 384;
pub const TCF_SECTIONS: usize = 15;
pub const TCF_PLAN_WORDS: usize = 90;

/// WOESCH RAM 0..3 value masks and bounded micro-doze constants (`778`).
pub const TCF_SEL_MASK: u32 = 0x0000_000f;
pub const TCF_DEPTH_MASK: u32 = 0x0000_ffff;
pub const TCF_FILL_MASK: u32 = 0x0000_1fff;
pub const TCF_CAP_MASK: u32 = 0x003f_ffff;
pub const TCF_CMD_CLEAR_MASK: u32 = 0xffc0_01ff;

pub const TCF_DOZE_FILL_DEFAULT: u32 = 10;
pub const TCF_DOZE_FILL_MIN: u32 = 1;
pub const TCF_DOZE_FILL_MAX: u32 = 64;
pub const TCF_DOZE_CAP_DEFAULT: u32 = 4096;
pub const TCF_DOZE_CAP_MIN: u32 = 2048;
pub const TCF_DOZE_CAP_MAX: u32 = 16384;

/// One TCF queue section descriptor (`struct zx133_tcf_section`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TcfSection {
    pub end: u16,
    pub code: u8,
    pub ring: u8,
}

/// OEM 15-section 384-queue TCF layout (`zx133_tcf_layout` in `zx279133-tcf.h`).
pub const TCF_LAYOUT: [TcfSection; TCF_SECTIONS] = [
    TcfSection { end: 3, code: 0, ring: 0 },
    TcfSection { end: 7, code: 0, ring: 1 },
    TcfSection { end: 11, code: 0, ring: 2 },
    TcfSection { end: 15, code: 0, ring: 3 },
    TcfSection { end: 19, code: 0, ring: 4 },
    TcfSection { end: 23, code: 0, ring: 5 },
    TcfSection { end: 63, code: 4, ring: 0 },
    TcfSection { end: 191, code: 7, ring: 2 },
    TcfSection { end: 199, code: 0, ring: 2 },
    TcfSection { end: 207, code: 0, ring: 2 },
    TcfSection { end: 223, code: 0, ring: 4 },
    TcfSection { end: 263, code: 0, ring: 4 },
    TcfSection { end: 303, code: 0, ring: 0 },
    TcfSection { end: 343, code: 0, ring: 0 },
    TcfSection { end: 383, code: 0, ring: 0 },
];

/// Returns `true` if `qid` is an assignable private station queue (`25..=63`
/// Band 0 or `65..=191` Band 1; queues `24`/`64` are reserved for multicast).
#[inline]
pub const fn tcf_is_private_qid(qid: u16) -> bool {
    (qid >= 25 && qid <= 63) || (qid >= 65 && qid <= 191)
}

/// Returns the default multicast TCF queue for `band` (`24` for 2.4G, `64` for 5G).
#[inline]
pub const fn tcf_mc_qid(band: u8) -> u16 {
    if band != 0 { 64 } else { 24 }
}

/// Computes the byte size of section `idx` (`(end + 1 - first) * (64 << code) * 16 + 256`).
#[inline]
pub const fn tcf_section_bytes(first: u16, s: TcfSection) -> u32 {
    let queues = (s.end as u32) + 1 - (first as u32);
    let descs = 64u32 << (s.code as u32);
    queues * descs * 16 + 256
}

/// Computes the 15 section DMA base addresses inside `[pa, pa + len)` (`zx133_tcf_bases`).
///
/// Enforces non-zero 256-byte-aligned 32-bit DMA base, no 32-bit wrap,
/// section monotonicity, and `len` fit (`-ENOSPC` if too small).
pub fn tcf_compute_bases(pa: u64, len: u64) -> Result<[u32; TCF_SECTIONS], i32> {
    if pa == 0 || (pa & 255) != 0 || len == 0 || pa > (u32::MAX as u64) {
        return Err(EINVAL);
    }
    if (len - 1) > (u32::MAX as u64) - pa {
        return Err(EINVAL);
    }

    let mut bases = [0u32; TCF_SECTIONS];
    let mut cur_pa = pa;
    let mut rem = len;
    let mut first: u16 = 0;

    let mut i = 0;
    while i < TCF_SECTIONS {
        let s = TCF_LAYOUT[i];
        if s.end < first
            || s.end >= TCF_QIDS
            || s.code > 7
            || s.ring >= 6
            || (i >= 6 && (((s.end + 1) & 7) != 0))
        {
            return Err(EINVAL);
        }
        let bytes = tcf_section_bytes(first, s) as u64;
        if bytes > rem {
            return Err(ENOSPC);
        }
        bases[i] = cur_pa as u32;
        cur_pa += bytes;
        rem -= bytes;
        first = s.end + 1;
        i += 1;
    }

    if first != TCF_QIDS {
        return Err(EINVAL);
    }
    Ok(bases)
}

/// Verifies 256-byte alignment, strict non-overlap, and carveout containment
/// for a precomputed 15-section `bases` array, returning total bytes consumed.
pub fn tcf_verify_bases(pa: u64, len: u64, bases: &[u32; TCF_SECTIONS]) -> Result<u32, i32> {
    if pa == 0 || (pa & 255) != 0 || len == 0 || pa > (u32::MAX as u64) {
        return Err(EINVAL);
    }
    if (len - 1) > (u32::MAX as u64) - pa {
        return Err(EINVAL);
    }
    let end_pa = pa + len;
    let mut prev_end = pa;
    let mut first: u16 = 0;
    let mut total: u64 = 0;

    let mut i = 0;
    while i < TCF_SECTIONS {
        let b = bases[i] as u64;
        if (b & 255) != 0 || b < prev_end {
            return Err(EINVAL);
        }
        let bytes = tcf_section_bytes(first, TCF_LAYOUT[i]) as u64;
        let sec_end = b + bytes;
        if sec_end > end_pa {
            return Err(ENOSPC);
        }
        prev_end = sec_end;
        total += bytes;
        first = TCF_LAYOUT[i].end + 1;
        i += 1;
    }
    Ok(total as u32)
}

/// Target MMIO aperture for a TCF register plan entry.
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum TcfRegSpace {
    Nppt = 0,
    Woe = 1,
}

/// One masked register update in the 90-word TCF bringup plan (`zx133_tcf_words`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct TcfRegWrite {
    pub offset: u32,
    pub mask: u32,
    pub value: u32,
    pub space: TcfRegSpace,
    pub _pad: [u8; 3],
}

impl TcfRegWrite {
    pub const ZERO: Self = Self {
        offset: 0,
        mask: 0,
        value: 0,
        space: TcfRegSpace::Nppt,
        _pad: [0; 3],
    };
}

/// Generates the exact 90-word TCF descriptor / QMG / DESCRD / WSCH / WOE
/// register write plan (`zx133_tcf_words` in `zx279133-tcf.h`) directly into
/// caller-owned `out` (zero large stack allocation!).
///
/// `raw_delta` is `readl(woe + 0x48e4)` (masked to `& 0x0f`); computes
/// `hi = 335 - 2 * delta`, `lo = 235 - 2 * delta`.
pub fn tcf_build_reg_plan(
    bases: &[u32; TCF_SECTIONS],
    raw_delta: u32,
    out: &mut [TcfRegWrite; TCF_PLAN_WORDS],
) -> Result<usize, i32> {
    let mut n: usize = 0;

    macro_rules! push_word {
        ($space:expr, $off:expr, $mask:expr, $val:expr) => {{
            if let Some(slot) = out.get_mut(n) {
                *slot = TcfRegWrite {
                    offset: $off,
                    mask: $mask,
                    value: $val,
                    space: $space,
                    _pad: [0; 3],
                };
            } else {
                return Err(EINVAL);
            }
            n += 1;
        }};
    }

    // 1. 15 section base addresses mirrored to NPPT QMG + WOE DESCRD (30 words).
    let mut i = 0;
    while i < TCF_SECTIONS {
        let base = bases[i];
        push_word!(TcfRegSpace::Nppt, 0x24188 + 4 * (i as u32), u32::MAX, base);
        push_word!(TcfRegSpace::Woe, 0x4880 + 4 * (i as u32), u32::MAX, base);
        i += 1;
    }

    // 2. Section limits & ring mappings (15 QMG + 15 DESCRD + 14 WSCH = 23 words).
    let mut i = 0;
    while i < TCF_SECTIONS {
        let mut qmg = 0u32;
        let mut desc = 0u32;
        let mut seq = 0u32;
        let mask: u32 = if i == 14 { 1 } else { 0x0001_0001 };
        let mut j = 0;
        while j < 2 && i + j < TCF_SECTIONS {
            let s = TCF_LAYOUT[i + j];
            let shift = (j * 16) as u32;
            qmg |= ((s.end as u32) | ((s.code as u32) << 9)) << shift;
            desc |= ((s.code as u32) | ((s.end as u32) << 3) | ((s.ring as u32) << 12)) << shift;
            seq |= (s.end as u32) << shift;
            j += 1;
        }
        push_word!(TcfRegSpace::Nppt, 0x241c4 + 2 * (i as u32), 0x0fff * mask, qmg);
        push_word!(TcfRegSpace::Woe, 0x48bc + 2 * (i as u32), 0x7fff * mask, desc);
        if i < 14 {
            push_word!(TcfRegSpace::Nppt, 0x2c880 + 2 * (i as u32), 0x01ff * mask, seq);
        }
        i += 2;
    }

    // 3. WSCH timers, weights, templates 0..14 (4 + 1 + 2 + 8 = 15 words).
    let mut i = 0u32;
    while i < 4 {
        let m = if i == 3 { 0x00ff_ffff } else { u32::MAX };
        push_word!(TcfRegSpace::Nppt, 0x2c8cc + 4 * i, m, 0x6464_6464);
        i += 1;
    }
    push_word!(TcfRegSpace::Nppt, 0x2c8c8, 0x3fff_ffff, 0);
    let mut i = 0u32;
    while i < 2 {
        push_word!(TcfRegSpace::Nppt, 0x2c8c0 + 4 * i, u32::MAX, 0x000a_000a);
        i += 1;
    }
    let mut i = 0u32;
    while i < 8 {
        let m = if i == 7 { 0x01ff } else { 0x01ff_01ff };
        let v = if i != 0 { 0x0001_0001 } else { 0x0002_0001 };
        push_word!(TcfRegSpace::Nppt, 0x2c840 + 4 * i, m, v);
        i += 1;
    }

    // 4. 45 eight-queue group-to-ring mappings across 6 words + 0x2c824 (7 words).
    let mut section: usize = 6;
    let mut grp = 0u32;
    while grp < 45 {
        let mut bits = 0u32;
        let mut mask = 0u32;
        let mut j = 0u32;
        while j < 8 && grp + j < 45 {
            let target_end = 31 + (grp + j) * 8;
            while section < TCF_SECTIONS && (TCF_LAYOUT[section].end as u32) < target_end {
                section += 1;
            }
            if section >= TCF_SECTIONS {
                return Err(EINVAL);
            }
            bits |= (TCF_LAYOUT[section].ring as u32) << (4 * j);
            mask |= 7u32 << (4 * j);
            j += 1;
        }
        push_word!(TcfRegSpace::Nppt, 0x2c868 + (grp / 8) * 4, mask, bits);
        grp += 8;
    }
    push_word!(TcfRegSpace::Nppt, 0x2c824, 0x3f, 0);

    // 5. WOE TX ring hi/lo thresholds: hi = 335 - 2*delta, lo = 235 - 2*delta (15 words).
    let delta = raw_delta & 15;
    let hi = 315 + 20 - 2 * delta;
    let lo = 215 + 20 - 2 * delta;
    let mut i = 0u32;
    while i < 6 {
        push_word!(TcfRegSpace::Woe, 0x4a1c + 4 * i, 0x01ff, hi);
        push_word!(TcfRegSpace::Woe, 0x4a34 + 4 * i, 0x00ff, lo);
        i += 1;
    }
    let mut i = 0u32;
    while i < 3 {
        push_word!(TcfRegSpace::Woe, 0x4c40 + 4 * i, 0x00ff, lo);
        i += 1;
    }

    Ok(n)
}

/// WOESCH indirect RAM selector (`0..=3`, `zx133_tcf_ind` in `zx279133-tcf.h`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum WoeschRam {
    /// RAM 0: dequeue selector (`0..=0xf`, all 384 queues, R/W).
    Selector = 0,
    /// RAM 1: live pending queue depth (`0..=0xffff`, all 384 queues, READ-ONLY).
    Depth = 1,
    /// RAM 2: token bucket refill rate (`1..=0x1fff`, private QIDs only, R/W; ZERO FORBIDDEN!).
    Fill = 2,
    /// RAM 3: token bucket cap (`1..=0x3fffff`, private QIDs only, R/W).
    Cap = 3,
}

/// Returns the valid value mask for `ram`.
#[inline]
pub const fn woesch_ram_mask(ram: WoeschRam) -> u32 {
    match ram {
        WoeschRam::Selector => TCF_SEL_MASK,
        WoeschRam::Depth => TCF_DEPTH_MASK,
        WoeschRam::Fill => TCF_FILL_MASK,
        WoeschRam::Cap => TCF_CAP_MASK,
    }
}

/// Encoded WOESCH indirect transaction (`TCF_CMD` + optional `TCF_DATA`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct WoeschIndCmd {
    pub cmd_word: u32,
    pub data_word: u32,
    pub value_mask: u32,
    pub write: bool,
    pub _pad: [u8; 3],
}

/// Encodes a WOESCH RAM `0..3` indirect command (`zx133_tcf_ind` + Iron Law enforcement):
/// - Rejects `prev_cmd == u32::MAX` (bus fault `-EIO`).
/// - Rejects writes to RAM 1 (`Depth`, read-only).
/// - Rejects RAM 2/3 (`Fill`/`Cap`) on non-private QIDs (must be `25..=63` or `65..=191`).
/// - **IRON LAW**: Rejects `fill == 0` on RAM 2 writes (`fill >= 1` strictly enforced — `0` is NEVER a pause API!).
pub const fn woesch_ind_encode(
    prev_cmd: u32,
    qid: u16,
    ram: WoeschRam,
    write: bool,
    write_val: u32,
) -> Result<WoeschIndCmd, i32> {
    if prev_cmd == u32::MAX {
        return Err(EIO);
    }
    if qid >= TCF_QIDS {
        return Err(EINVAL);
    }
    let table = ram as u8;
    let mask = woesch_ram_mask(ram);
    if table >= 2 && !tcf_is_private_qid(qid) {
        return Err(EINVAL);
    }
    if write {
        if table == (WoeschRam::Depth as u8) || write_val > mask {
            return Err(EINVAL);
        }
        // Iron Law: NEVER write fill == 0 to WOESCH RAM 2 (stalls/corrupts scheduler).
        if table == (WoeschRam::Fill as u8) && write_val == 0 {
            return Err(EINVAL);
        }
    }

    let cmd_word = (prev_cmd & !TCF_CMD_CLEAR_MASK)
        | (qid as u32)
        | ((table as u32) << 22)
        | if write { 0 } else { 1u32 << 27 };

    Ok(WoeschIndCmd {
        cmd_word,
        data_word: if write { write_val } else { 0 },
        value_mask: mask,
        write,
        _pad: [0; 3],
    })
}

/// Validates and clamps requested bounded micro-doze `(fill, cap)` against
/// `778` hardware limits (`fill` default 10, clamped `[1, 64]`; `cap` default
/// 4096, clamped `[2048, 16384]`), never exceeding `(saved_fill, saved_cap)`.
#[inline]
pub const fn tcf_clamp_doze_params(
    req_fill: u32,
    req_cap: u32,
    saved_fill: u32,
    saved_cap: u32,
) -> Result<(u32, u32), i32> {
    if saved_fill == 0 || saved_fill > TCF_FILL_MASK || saved_cap == 0 || saved_cap > TCF_CAP_MASK {
        return Err(EINVAL);
    }
    let target_fill = if req_fill == 0 {
        TCF_DOZE_FILL_DEFAULT
    } else if req_fill < TCF_DOZE_FILL_MIN {
        TCF_DOZE_FILL_MIN
    } else if req_fill > TCF_DOZE_FILL_MAX {
        TCF_DOZE_FILL_MAX
    } else {
        req_fill
    };
    let target_cap = if req_cap == 0 {
        TCF_DOZE_CAP_DEFAULT
    } else if req_cap < TCF_DOZE_CAP_MIN {
        TCF_DOZE_CAP_MIN
    } else if req_cap > TCF_DOZE_CAP_MAX {
        TCF_DOZE_CAP_MAX
    } else {
        req_cap
    };
    let fill = if saved_fill < target_fill { saved_fill } else { target_fill };
    let cap = if saved_cap < target_cap { saved_cap } else { target_cap };
    Ok((fill, cap))
}

/// Validates TCF EXT/MODE/DESC/format registers (`zx133_tcf_check_format`).
#[inline]
pub const fn tcf_check_format(
    ext_reg: u32,
    mode_reg: u32,
    desc_reg: u32,
    w40c0: u32,
    w40c4: u32,
    w40c8: u32,
    enabled: bool,
) -> Result<(), i32> {
    let want_ext = if enabled { 0u32 } else { 1u32 };
    if (ext_reg & 1) != want_ext || ((mode_reg & (1 << 2)) != 0) != enabled {
        return Err(EUCLEAN);
    }
    if (mode_reg & 0x1_000b) != 0x0b
        || (desc_reg & 7) != 0
        || (w40c0 & 0x7f) != 16
        || (w40c4 & 0xff) != 76
        || (w40c8 & 0x3f) != 16
    {
        return Err(EINVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcf_15_section_18mib_allocator_and_verifier() {
        let bases = tcf_compute_bases(TCF_RESERVED_BASE, TCF_RESERVED_SIZE).unwrap();
        assert_eq!(bases[0], 0x9500_0000);
        // Every base is 256-byte aligned and strictly monotonic.
        for i in 0..TCF_SECTIONS {
            assert_eq!(bases[i] & 255, 0);
            if i > 0 {
                assert!(bases[i] > bases[i - 1]);
            }
        }
        // Total bytes across all 15 sections = 17,657,600 (0x010d_6f00) <= 18 MiB (0x0120_0000).
        let total = tcf_verify_bases(TCF_RESERVED_BASE, TCF_RESERVED_SIZE, &bases).unwrap();
        assert_eq!(total, 17_657_600);
        assert!((total as u64) <= TCF_RESERVED_SIZE);

        // Reject unaligned PA, zero PA, or undersized region.
        assert_eq!(tcf_compute_bases(TCF_RESERVED_BASE + 64, TCF_RESERVED_SIZE), Err(EINVAL));
        assert_eq!(tcf_compute_bases(0, TCF_RESERVED_SIZE), Err(EINVAL));
        assert_eq!(tcf_compute_bases(TCF_RESERVED_BASE, (total - 256) as u64), Err(ENOSPC));

        // Reject overlapping bases in verifier.
        let mut bad_bases = bases;
        bad_bases[7] = bad_bases[6];
        assert_eq!(
            tcf_verify_bases(TCF_RESERVED_BASE, TCF_RESERVED_SIZE, &bad_bases),
            Err(EINVAL)
        );
    }

    #[test]
    fn tcf_90_word_plan_and_hi_lo_thresholds() {
        let bases = tcf_compute_bases(TCF_RESERVED_BASE, TCF_RESERVED_SIZE).unwrap();
        let mut plan = [TcfRegWrite::ZERO; TCF_PLAN_WORDS];
        let count = tcf_build_reg_plan(&bases, 0x25, &mut plan).unwrap(); // delta = 0x25 & 15 = 5
        assert_eq!(count, 90);

        // First two entries are section 0 base -> NPPT 0x24188 & WOE 0x4880.
        assert_eq!(plan[0].space, TcfRegSpace::Nppt);
        assert_eq!(plan[0].offset, 0x24188);
        assert_eq!(plan[0].value, 0x9500_0000);
        assert_eq!(plan[1].space, TcfRegSpace::Woe);
        assert_eq!(plan[1].offset, 0x4880);
        assert_eq!(plan[1].value, 0x9500_0000);

        // Last 15 words are 6*(hi, lo) + 3*lo with hi = 335 - 2*5 = 325, lo = 235 - 2*5 = 225.
        for ring in 0..6usize {
            let hi_w = plan[75 + ring * 2];
            let lo_w = plan[75 + ring * 2 + 1];
            assert_eq!(hi_w.space, TcfRegSpace::Woe);
            assert_eq!(hi_w.offset, 0x4a1c + 4 * (ring as u32));
            assert_eq!(hi_w.mask, 0x01ff);
            assert_eq!(hi_w.value, 325);
            assert_eq!(lo_w.space, TcfRegSpace::Woe);
            assert_eq!(lo_w.offset, 0x4a34 + 4 * (ring as u32));
            assert_eq!(lo_w.mask, 0x00ff);
            assert_eq!(lo_w.value, 225);
        }
        for r in 0..3usize {
            let w = plan[87 + r];
            assert_eq!(w.space, TcfRegSpace::Woe);
            assert_eq!(w.offset, 0x4c40 + 4 * (r as u32));
            assert_eq!(w.value, 225);
        }
    }

    #[test]
    fn woesch_ram_indirect_forbids_zero_fill_and_non_private_qids() {
        // IRON LAW: fill == 0 MUST be rejected!
        assert_eq!(woesch_ind_encode(0, 65, WoeschRam::Fill, true, 0), Err(EINVAL));
        // fill >= 1 on private QID succeeds.
        let c = woesch_ind_encode(0x0000_0200, 65, WoeschRam::Fill, true, 10).unwrap();
        assert_eq!(c.cmd_word, 0x0000_0200 | (2u32 << 22) | 65);
        assert_eq!(c.data_word, 10);

        // Read on RAM 1 (Depth) works for multicast QID 64, write rejected.
        let r1 = woesch_ind_encode(0, 64, WoeschRam::Depth, false, 0).unwrap();
        assert_eq!(r1.cmd_word, (1u32 << 27) | (1u32 << 22) | 64);
        assert_eq!(woesch_ind_encode(0, 64, WoeschRam::Depth, true, 1), Err(EINVAL));

        // Multicast QIDs 24 and 64 are NOT private -> RAM 2/3 rejected.
        assert_eq!(woesch_ind_encode(0, 24, WoeschRam::Fill, true, 10), Err(EINVAL));
        assert_eq!(woesch_ind_encode(0, 64, WoeschRam::Cap, true, 4096), Err(EINVAL));

        // Bus fault all-ones prev_cmd -> -EIO.
        assert_eq!(woesch_ind_encode(u32::MAX, 65, WoeschRam::Fill, false, 0), Err(EIO));

        // Micro-doze parameter clamping never drops below fill=1 and never relaxes saved_fill.
        assert_eq!(tcf_clamp_doze_params(0, 0, 500, 65536), Ok((10, 4096)));
        assert_eq!(tcf_clamp_doze_params(100, 32768, 500, 65536), Ok((64, 16384)));
        assert_eq!(tcf_clamp_doze_params(20, 8192, 5, 2048), Ok((5, 2048)));
        assert_eq!(tcf_clamp_doze_params(10, 4096, 0, 4096), Err(EINVAL));
    }
}
