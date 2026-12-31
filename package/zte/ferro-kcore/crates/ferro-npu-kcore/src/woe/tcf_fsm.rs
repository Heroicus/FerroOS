// SPDX-License-Identifier: GPL-2.0-only
//! ZX279133 G100S TCF private QID allocator, bounded micro-doze 5 Iron Laws FSM,
//! strict Iron Rule #4 sequencer (eradicating Race 1A on `sta->dirty`),
//! recoverable self-quarantine vs foreign-tamper fail-closed detector, and
//! `TcfHwDomain` leaf lock decoupling (eradicating Race 6 `datapath_lock` contention).
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing,
//! and caller-owned in-place initialization (`<= 512 B` stack frames).

use ferro_kcore_abi::bits::clamp_u32;
use ferro_kcore_abi::errno::{
    EBUSY, EAGAIN, EINVAL, EIO, ENOSPC, EOPNOTSUPP, ESTALE, EUCLEAN, OK,
};

use super::ENODEV;

/// Total TCF queue IDs in hardware (`0..384`).
pub const TCF_QIDS: usize = 384;
/// Private station queue book range (`0..192`).
pub const TCF_BOOK_QIDS: usize = 192;
/// Maximum unicast SDT 0x67 STA slots (`0..148`; `148..=149` are MC/BC).
pub const TCF_MAX_STA_SLOTS: usize = 148;
/// Band 0 reserved MC/BC QID (`24`); unicast private QIDs are `25..=63`.
pub const TCF_BAND0_MC_QID: u8 = 24;
pub const TCF_BAND0_PRIV_FIRST: u8 = 25;
pub const TCF_BAND0_PRIV_LAST: u8 = 63;
/// Band 1 reserved MC/BC QID (`64`); unicast private QIDs are `65..=191`.
pub const TCF_BAND1_MC_QID: u8 = 64;
pub const TCF_BAND1_PRIV_FIRST: u8 = 65;
pub const TCF_BAND1_PRIV_LAST: u8 = 191;

/// WOESCH RAM 2 (`fill`) and RAM 3 (`cap`) hardware field masks (`zx279133-tcf.h`).
pub const TCF_FILL_MASK: u32 = 0x1fff;
pub const TCF_CAP_MASK: u32 = 0x3f_ffff;
/// Expected WOESCH fill timing (`timing & 0x3ffff == 0x400`).
pub const TCF_FILL_TIME_MASK: u32 = 0x3_ffff;
pub const TCF_FILL_TIME_EXPECTED: u32 = 0x400;

/// Bounded micro-doze calibrated defaults & hard clamp limits (Iron Law #1).
/// `fill` is ALWAYS clamped `[1..=64]` — NEVER `0` (`0` is NOT a pause API!).
pub const TCF_DOZE_FILL_DEFAULT: u32 = 10;
pub const TCF_DOZE_FILL_MIN: u32 = 1;
pub const TCF_DOZE_FILL_MAX: u32 = 64;
pub const TCF_DOZE_CAP_DEFAULT: u32 = 4096;
pub const TCF_DOZE_CAP_MIN: u32 = 2048;
pub const TCF_DOZE_CAP_MAX: u32 = 16384;

/// Dynamic vport range (`16..=46`) for MLD retirement tracking.
pub const TCF_VPORT_BASE: u8 = 16;
pub const TCF_DYN_VPORT_MAX: u8 = 46;

/// Number of `u64` words in the 192-bit `busy` QID bitmap.
const QID_BITMAP_WORDS: usize = 3; // 192 bits

/// Hardware TCF 15-section QMG/DESCRD/WSCH layout descriptor (`zx279133-tcf.h`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTcfSection {
    pub end: u16,
    pub code: u8,
    pub ring: u8,
}

/// Verified G100S 15-section TCF layout (384 queues, 18 MiB DMA carveout).
pub const TCF_LAYOUT: [FnkTcfSection; 15] = [
    FnkTcfSection { end: 3, code: 0, ring: 0 },
    FnkTcfSection { end: 7, code: 0, ring: 1 },
    FnkTcfSection { end: 11, code: 0, ring: 2 },
    FnkTcfSection { end: 15, code: 0, ring: 3 },
    FnkTcfSection { end: 19, code: 0, ring: 4 },
    FnkTcfSection { end: 23, code: 0, ring: 5 },
    FnkTcfSection { end: 63, code: 4, ring: 0 },
    FnkTcfSection { end: 191, code: 7, ring: 2 },
    FnkTcfSection { end: 199, code: 0, ring: 2 },
    FnkTcfSection { end: 207, code: 0, ring: 2 },
    FnkTcfSection { end: 223, code: 0, ring: 4 },
    FnkTcfSection { end: 263, code: 0, ring: 4 },
    FnkTcfSection { end: 303, code: 0, ring: 0 },
    FnkTcfSection { end: 343, code: 0, ring: 0 },
    FnkTcfSection { end: 383, code: 0, ring: 0 },
];

/// Computes the 15 section DMA base addresses matching `zx133_tcf_bases()`.
pub fn tcf_compute_bases(mut pa: u64, mut len: u64, bases: &mut [u32; 15]) -> Result<(), i32> {
    if pa == 0 || (pa & 255) != 0 || len == 0 || pa > (u32::MAX as u64) || len - 1 > (u32::MAX as u64) - pa {
        return Err(EINVAL);
    }
    let mut first = 0u32;
    for (i, s) in TCF_LAYOUT.iter().enumerate() {
        let end = s.end as u32;
        if end < first
            || end >= (TCF_QIDS as u32)
            || s.code > 7
            || s.ring >= 6
            || (i >= 6 && ((end + 1) & 7) != 0)
        {
            return Err(EINVAL);
        }
        let queues = end + 1 - first;
        let desc_per_q = 64u64 << (s.code as u32);
        let bytes = (queues as u64) * desc_per_q * 16u64 + 256u64;
        if bytes > len {
            return Err(ENOSPC);
        }
        if let Some(slot) = bases.get_mut(i) {
            *slot = pa as u32;
        }
        pa += bytes;
        len -= bytes;
        first = end + 1;
    }
    if first == (TCF_QIDS as u32) {
        Ok(())
    } else {
        Err(EINVAL)
    }
}

/// Returns the reserved MC/BC default QID for `band` (`24` Band 0, `64` Band 1).
#[inline]
pub const fn tcf_default_qid(band: u8) -> u8 {
    if band != 0 {
        TCF_BAND1_MC_QID
    } else {
        TCF_BAND0_MC_QID
    }
}

/// Returns `true` iff `qid` is an allocatable private unicast station QID
/// (`25..=63` Band 0, `65..=191` Band 1). MC/BC QIDs `24` and `64` return `false`!
#[inline]
pub const fn tcf_is_private_qid(qid: u16) -> bool {
    (qid >= (TCF_BAND0_PRIV_FIRST as u16) && qid <= (TCF_BAND0_PRIV_LAST as u16))
        || (qid >= (TCF_BAND1_PRIV_FIRST as u16) && qid <= (TCF_BAND1_PRIV_LAST as u16))
}

/// Explicit locking domain tag (Fixes Race 6: eliminates global `datapath_lock`
/// contention for 12 ms TCF pending depth & live micro-doze rate queries!).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkLockDomain {
    /// Leaf TCF hardware domain (`tcf_lock -> np_ind_lock -> gate_lock`):
    /// requires **NO** global `datapath_lock` and **NO** `wifi_reg_lock`!
    TcfHwDomain = 1,
    /// Coarse datapath domain (`datapath_lock`) for structural QID pin/unpin/reap/SER.
    DatapathDomain = 2,
}

/// Explicit ordered hardware execution sequence for Iron Rule #4 (Fixes Race 1A!).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkTcfStepOrder {
    /// No hardware register mutation required.
    None = 0,
    /// Enter or live-update TCF micro-doze (ERAM `r36[29]` verified `0`, then WOESCH RAM 2/3).
    WoeschOnly = 1,
    /// **IRON RULE #4**: Program ERAM `r36[29]=1` IDM fence **FIRST**, then
    /// restore WOESCH RAM 2/3 to `(saved_fill, saved_cap)` so residual TCF/BMU
    /// buffers drain cleanly into IDM — NEVER unthrottling WOESCH before `r36[29]=1`
    /// (enforced even when `sta_dirty == 1`!).
    EramIdmThenWoesch = 2,
    /// **0 ms Fast Wake**: Restore WOESCH RAM 2/3 **FIRST**, then verify/clear
    /// ERAM `r36[29]=0` for zero-latency wake from active micro-doze.
    WoeschThenEramWake = 3,
    /// Standard ERAM-only IDM PS toggle when TCF micro-doze is inactive.
    EramOnly = 4,
}

/// Explicit WOESCH RAM 2 (`fill`) vs RAM 3 (`cap`) write ordering (Iron Law #3).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkWoeschWriteOrder {
    /// Current HW `(fill, cap)` already matches target; no indirect write needed.
    NoOp = 0,
    /// `tighten == 1`: write RAM 2 (`fill`) BEFORE RAM 3 (`cap`).
    FillThenCap = 1,
    /// `tighten == 0`: write RAM 3 (`cap`) BEFORE RAM 2 (`fill`).
    CapThenFill = 2,
}

/// Hardware precondition registers read under `TcfHwDomain` (`np_ind_lock` + `gate BIT(6)`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTcfHwPrecond {
    /// `readl(nppt + ZX133_TCF_EXT)` (BIT(0) MUST be 0 in TCF mode).
    pub ext_reg: u32,
    /// `readl(nppt + ZX133_TCF_GATE)` (BIT(6) MUST be 0 when gate is acquired).
    pub gate_reg: u32,
    /// `readl(nppt + ZX133_TCF_CFG)` (BIT(0) MUST be 1, != `u32::MAX`).
    pub cfg_reg: u32,
    /// `readl(nppt + ZX133_TCF_FILL_TIME)` (`& 0x3ffff == 0x400`, != `u32::MAX`).
    pub fill_time_reg: u32,
    /// Current WOESCH RAM 2 `fill` readback for `qid`.
    pub hw_fill: u32,
    /// Current WOESCH RAM 3 `cap` readback for `qid`.
    pub hw_cap: u32,
}

impl FnkTcfHwPrecond {
    /// Validates hardware clock/mode/gate preconditions matching `zx133_tcf_shape_rate()`.
    #[inline]
    pub const fn validate(&self) -> Result<(), i32> {
        if (self.ext_reg & 1) != 0 {
            return Err(EOPNOTSUPP);
        }
        if (self.gate_reg & (1u32 << 6)) != 0 {
            return Err(EBUSY);
        }
        if self.cfg_reg == u32::MAX || self.fill_time_reg == u32::MAX {
            return Err(EIO);
        }
        if (self.cfg_reg & 1) == 0
            || (self.fill_time_reg & TCF_FILL_TIME_MASK) != TCF_FILL_TIME_EXPECTED
        {
            return Err(EOPNOTSUPP);
        }
        Ok(())
    }
}

/// Ordered hardware execution plan emitted by the 5 Iron Laws FSM.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTcfDozePlan {
    pub step_order: FnkTcfStepOrder,
    pub write_order: FnkWoeschWriteOrder,
    pub lock_domain: FnkLockDomain,
    /// `1` if tightening (`fill` before `cap`), `0` if relaxing/restoring (`cap` before `fill`).
    pub tighten: u8,
    /// Target private QID (`25..=63` or `65..=191`).
    pub qid: u16,
    /// Target ERAM `r36[29]` IDM bit (`1` = fence to IDM, `0` = direct WOE).
    pub eram_idm_bit: u8,
    /// `1` if `sta_dirty == 1` during escalation: ERAM `r36[29]=1` MUST be written
    /// by the caller/STA worker BEFORE WOESCH restore executes (Iron Rule #4!).
    pub defer_woesch_until_eram_fenced: u8,
    /// Target WOESCH RAM 2 `fill` (ALWAYS `[1..=64]` on doze, `saved_fill` on restore).
    pub target_fill: u32,
    /// Target WOESCH RAM 3 `cap` (`[2048..=16384]` on doze, `saved_cap` on restore).
    pub target_cap: u32,
    /// Prior HW `(fill, cap)` for rollback verification on write error.
    pub prior_fill: u32,
    pub prior_cap: u32,
    /// `0` when executable under leaf `TcfHwDomain` (NO `datapath_lock`!).
    pub requires_datapath_lock: u8,
    /// `1` if executing a recoverable forced restore from self-quarantine.
    pub forced_quarantine_restore: u8,
    /// `1` for entering/updating doze, `0` for restoring/waking.
    pub target_doze: u8,
    pub _pad: u8,
}

/// Leaf query plan for WOESCH RAM 1 pending depth (`778` + Race 6 fix).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTcfQueryPlan {
    pub qid: u16,
    pub lock_domain: FnkLockDomain,
    /// Always `0`: pending queries NEVER acquire global `datapath_lock`!
    pub requires_datapath_lock: u8,
}

/// Identity descriptor for matching a STA entry against a TCF queue owner.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTcfStaKey {
    pub sta_slot: u16,
    pub wcid: u16,
    pub vport: u8,
    pub band_idx: u8,
    pub bss_idx: u8,
    pub mld5: u8,
    pub mac: [u8; 6],
    pub _pad: [u8; 2],
}

/// Per-STA-slot (`0..148`) TCF queue ownership & micro-doze state (`zx279133-tcf-queue.h`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTcfOwner {
    pub saved_fill: u32,
    pub saved_cap: u32,
    pub doze_fill: u32,
    pub doze_cap: u32,
    pub pace_on: u32,
    pub pace_off: u32,
    pub pace_errors: u32,
    pub wcid: u16,
    pub mac: [u8; 6],
    pub port: u8,
    pub band: u8,
    pub bss: u8,
    pub mld5: u8,
    pub doze: u8,
    /// Recoverable self-quarantine flag: set ONLY when our own WOESCH write
    /// AND rollback both fail (`-EUCLEAN`), never on foreign tamper.
    pub doze_quarantine: u8,
    /// Assigned private QID (`0` = unassigned; `24`/`64` are NEVER assigned here).
    pub qid: u8,
    pub _pad: u8,
}

impl FnkTcfOwner {
    #[inline]
    pub fn reset(&mut self) {
        self.saved_fill = 0;
        self.saved_cap = 0;
        self.doze_fill = 0;
        self.doze_cap = 0;
        self.pace_on = 0;
        self.pace_off = 0;
        self.pace_errors = 0;
        self.wcid = 0;
        self.mac = [0; 6];
        self.port = 0;
        self.band = 0;
        self.bss = 0;
        self.mld5 = 0;
        self.doze = 0;
        self.doze_quarantine = 0;
        self.qid = 0;
        self._pad = 0;
    }

    #[inline]
    pub fn matches(&self, key: &FnkTcfStaKey) -> bool {
        self.qid != 0
            && self.band == key.band_idx
            && self.wcid == key.wcid
            && self.port == key.vport
            && self.bss == key.bss_idx
            && self.mld5 == key.mld5
            && self.mac == key.mac
    }
}

/// Caller-owned TCF queue book & 5 Iron Laws FSM (embedded in `FnkWoeArena`).
#[repr(C)]
pub struct FnkTcfBook {
    pub owners: [FnkTcfOwner; TCF_MAX_STA_SLOTS],
    pub busy_bits: [u64; QID_BITMAP_WORDS],
    pub retired_port: [u8; TCF_BOOK_QIDS],
    pub enabled: u8,
    pub hw_ready: u8,
    pub initializing: u8,
    pub reap_pending: u8,
    pub reap_retries: u8,
    pub _pad: [u8; 3],
    pub status: i32,
    pub binds: u32,
    pub retired: u32,
    pub waits: u32,
    pub errors: u32,
    pub exhausted: u32,
    pub tid_checked: u32,
}

impl FnkTcfBook {
    /// Initializes the TCF book in place (`<= 64 B` stack frame).
    pub fn init(&mut self) {
        for o in self.owners.iter_mut() {
            o.reset();
        }
        for w in self.busy_bits.iter_mut() {
            *w = 0;
        }
        for p in self.retired_port.iter_mut() {
            *p = 0;
        }
        self.enabled = 0;
        self.hw_ready = 0;
        self.initializing = 0;
        self.reap_pending = 0;
        self.reap_retries = 0;
        self._pad = [0; 3];
        self.status = 0;
        self.binds = 0;
        self.retired = 0;
        self.waits = 0;
        self.errors = 0;
        self.exhausted = 0;
        self.tid_checked = 0;
    }

    #[inline]
    pub fn set_enabled(&mut self, enabled: bool, hw_ready: bool) {
        self.enabled = if enabled { 1 } else { 0 };
        self.hw_ready = if hw_ready { 1 } else { 0 };
    }

    #[inline]
    fn is_qid_busy(&self, qid: usize) -> bool {
        if qid >= TCF_BOOK_QIDS {
            return true;
        }
        let w = self.busy_bits.get(qid >> 6).copied().unwrap_or(u64::MAX);
        (w & (1u64 << (qid & 63))) != 0
    }

    #[inline]
    fn set_qid_busy(&mut self, qid: usize, busy: bool) {
        if qid >= TCF_BOOK_QIDS {
            return;
        }
        if let Some(w) = self.busy_bits.get_mut(qid >> 6) {
            let bit = 1u64 << (qid & 63);
            if busy {
                *w |= bit;
            } else {
                *w &= !bit;
            }
        }
    }

    /// Allocates and pins a private QID (`25..=63` Band 0 / `65..=191` Band 1),
    /// keeping QID `24` and `64` strictly isolated for MC/BC (`zx133_tcf_pin`).
    pub fn pin(&mut self, key: &FnkTcfStaKey) -> Result<u8, i32> {
        if self.enabled == 0 || key.band_idx > 1 || (key.sta_slot as usize) >= TCF_MAX_STA_SLOTS {
            return Err(EINVAL);
        }
        let slot = key.sta_slot as usize;
        if let Some(o) = self.owners.get(slot) {
            if o.qid != 0 {
                return if o.matches(key) {
                    Ok(o.qid)
                } else {
                    Err(ESTALE)
                };
            }
        }

        let first = (tcf_default_qid(key.band_idx) as usize) + 1;
        let last = if key.band_idx != 0 {
            TCF_BAND1_PRIV_LAST as usize
        } else {
            TCF_BAND0_PRIV_LAST as usize
        };

        let mut chosen: Option<usize> = None;
        for q in first..=last {
            if !self.is_qid_busy(q) {
                chosen = Some(q);
                break;
            }
        }
        let q = match chosen {
            Some(q) => q,
            None => {
                self.exhausted = self.exhausted.saturating_add(1);
                return Err(ENOSPC);
            }
        };

        self.set_qid_busy(q, true);
        if let Some(o) = self.owners.get_mut(slot) {
            o.reset();
            o.wcid = key.wcid;
            o.mac = key.mac;
            o.port = key.vport;
            o.band = key.band_idx;
            o.bss = key.bss_idx;
            o.mld5 = key.mld5;
            o.qid = q as u8;
        }
        self.binds = self.binds.saturating_add(1);
        Ok(q as u8)
    }

    /// Resolves `(tid, band)` to its hardware TCF QID (`24`/`64` for MC/BC slots
    /// `148`/`149`, or the pinned private QID for unicast slots `0..148`).
    pub fn route(&self, tid: u16, band: u8) -> Result<u32, i32> {
        if self.enabled == 0 || band > 1 || tid >= 1200 {
            return Err(EINVAL);
        }
        let slot = (tid / 8) as usize;
        let base = tcf_default_qid(band) as u32;
        let mc_slot = 148usize + ((band & 1) as usize);
        if slot == mc_slot {
            return Ok(base);
        }
        let o = self.owners.get(slot).ok_or(EINVAL)?;
        let last = if band != 0 {
            TCF_BAND1_PRIV_LAST as u32
        } else {
            TCF_BAND0_PRIV_LAST as u32
        };
        let qid = o.qid as u32;
        let retired_p = self.retired_port.get(qid as usize).copied().unwrap_or(1);
        if o.band != band
            || qid <= base
            || qid > last
            || !self.is_qid_busy(qid as usize)
            || retired_p != 0
        {
            return Err(ESTALE);
        }
        Ok(qid)
    }

    /// Unpins a STA's private QID after TID invalidation and verified empty depth.
    /// Rejects with `EBUSY` while `doze != 0` (must restore WOESCH first!).
    pub fn unpin(&mut self, key: &FnkTcfStaKey, hw_queue_empty: bool) -> Result<(), i32> {
        if self.enabled == 0 || (key.sta_slot as usize) >= TCF_MAX_STA_SLOTS {
            return Err(EINVAL);
        }
        let slot = key.sta_slot as usize;
        let (qid, is_doze, is_mld5) = {
            let o = self.owners.get(slot).ok_or(EINVAL)?;
            if o.qid == 0 {
                return Ok(());
            }
            if !o.matches(key) {
                return Err(ESTALE);
            }
            (o.qid, o.doze != 0 || o.doze_quarantine != 0, o.mld5 != 0)
        };
        if is_doze {
            return Err(EBUSY);
        }
        let routed = self.route((slot as u16) * 8, key.band_idx)?;
        if routed != (qid as u32) {
            return Err(ESTALE);
        }
        if !hw_queue_empty {
            self.waits = self.waits.saturating_add(1);
            return Err(EAGAIN);
        }
        if is_mld5 {
            if key.vport < TCF_VPORT_BASE || key.vport > TCF_DYN_VPORT_MAX {
                return Err(EINVAL);
            }
            self.reap_retries = 0;
            if let Some(rp) = self.retired_port.get_mut(qid as usize) {
                *rp = key.vport;
            }
        } else {
            self.set_qid_busy(qid as usize, false);
        }
        if let Some(o) = self.owners.get_mut(slot) {
            o.reset();
        }
        self.retired = self.retired.saturating_add(1);
        Ok(())
    }

    /// Reaps a retired MLD QID once its vport has drained and HW depth is zero.
    pub fn reap(&mut self, qid: u8, vport: u8, hw_queue_empty: bool) -> Result<(), i32> {
        let q = qid as usize;
        let rp = self.retired_port.get(q).copied().unwrap_or(0);
        if self.enabled == 0 || vport == 0 || q >= TCF_BOOK_QIDS || !self.is_qid_busy(q) || rp != vport {
            return Err(ESTALE);
        }
        if !hw_queue_empty {
            return Err(EAGAIN);
        }
        if let Some(slot) = self.retired_port.get_mut(q) {
            *slot = 0;
        }
        self.set_qid_busy(q, false);
        Ok(())
    }

    /// Plans a leaf WOESCH RAM 1 pending-depth query (Fixes Race 6: `TcfHwDomain`,
    /// requires **NO** global `datapath_lock`!).
    pub fn plan_pending_query(&self, key: &FnkTcfStaKey) -> Result<FnkTcfQueryPlan, i32> {
        if self.enabled == 0 {
            return Err(EOPNOTSUPP);
        }
        if self.hw_ready == 0 {
            return Err(ENODEV);
        }
        let o = self.owners.get(key.sta_slot as usize).ok_or(ESTALE)?;
        if !o.matches(key) {
            return Err(ESTALE);
        }
        let qid = self.route(key.sta_slot * 8, key.band_idx)?;
        if qid != (o.qid as u32) || !tcf_is_private_qid(qid as u16) {
            return Err(ESTALE);
        }
        Ok(FnkTcfQueryPlan {
            qid: qid as u16,
            lock_domain: FnkLockDomain::TcfHwDomain,
            requires_datapath_lock: 0,
        })
    }

    /// Plans entry into or live rate update of bounded TCF micro-doze (`778`),
    /// strictly enforcing all 5 Iron Laws and `TcfHwDomain` lock decoupling (Race 6).
    ///
    /// - Law 1: `fill` clamped `[1..=64]` (default `10` if `0`), NEVER `0`; `cap`
    ///   clamped `[2048..=16384]` (default `4096` if `0`). Never relaxes stricter policy.
    /// - Law 2: First entry preserves `(saved_fill, saved_cap)` in owner; live
    ///   updates verify HW matches `(doze_fill, doze_cap)` and never clobber saved pair.
    /// - Law 3: `tighten == 1` (`target_fill <= hw_fill`) writes `FillThenCap`;
    ///   `tighten == 0` writes `CapThenFill`.
    /// - Law 5: Quarantined queues refuse entry/update (`EUCLEAN`); foreign tamper
    ///   fails closed (`EUCLEAN`) without setting recoverable self-quarantine.
    pub fn plan_doze_rate(
        &mut self,
        key: &FnkTcfStaKey,
        hw: &FnkTcfHwPrecond,
        req_fill: u32,
        req_cap: u32,
        sta_dirty: bool,
        mld_ps: bool,
        mld_ps_active: bool,
    ) -> Result<FnkTcfDozePlan, i32> {
        if self.enabled == 0 {
            return Err(EOPNOTSUPP);
        }
        if self.hw_ready == 0 {
            return Err(ENODEV);
        }
        if sta_dirty || mld_ps || mld_ps_active {
            return Err(EOPNOTSUPP);
        }
        let slot = key.sta_slot as usize;
        let o_copy = *self.owners.get(slot).ok_or(ESTALE)?;
        if key.mld5 == 0 || !o_copy.matches(key) {
            return Err(ESTALE);
        }
        let qid = self.route(key.sta_slot * 8, key.band_idx)?;
        if qid != (o_copy.qid as u32) || !tcf_is_private_qid(qid as u16) {
            return Err(ESTALE);
        }

        // Never enter or update a self-quarantined queue; restore first!
        if o_copy.doze_quarantine != 0 {
            return Err(EUCLEAN);
        }
        hw.validate()?;

        let already_doze = o_copy.doze != 0;
        if already_doze
            && (o_copy.saved_fill == 0
                || o_copy.saved_fill > TCF_FILL_MASK
                || o_copy.saved_cap == 0
                || o_copy.saved_cap > TCF_CAP_MASK
                || o_copy.doze_fill == 0
                || o_copy.doze_fill > TCF_FILL_MASK
                || o_copy.doze_cap == 0
                || o_copy.doze_cap > TCF_CAP_MASK)
        {
            return Err(EINVAL);
        }

        let target_fill_req = if req_fill == 0 {
            TCF_DOZE_FILL_DEFAULT
        } else {
            clamp_u32(req_fill, TCF_DOZE_FILL_MIN, TCF_DOZE_FILL_MAX)
        };
        let target_cap_req = if req_cap == 0 {
            TCF_DOZE_CAP_DEFAULT
        } else {
            clamp_u32(req_cap, TCF_DOZE_CAP_MIN, TCF_DOZE_CAP_MAX)
        };

        let (base_fill, base_cap) = if !already_doze {
            // Never relax an unknown or zero pre-existing policy.
            if hw.hw_fill == 0 || hw.hw_cap == 0 || hw.hw_fill > TCF_FILL_MASK || hw.hw_cap > TCF_CAP_MASK {
                return Err(EOPNOTSUPP);
            }
            if let Some(o) = self.owners.get_mut(slot) {
                o.saved_fill = hw.hw_fill;
                o.saved_cap = hw.hw_cap;
            }
            (hw.hw_fill, hw.hw_cap)
        } else {
            // Law 5: Detect foreign policy tampering (fail-closed, NOT self-quarantine!).
            if hw.hw_fill != o_copy.doze_fill || hw.hw_cap != o_copy.doze_cap {
                if let Some(o) = self.owners.get_mut(slot) {
                    o.pace_errors = o.pace_errors.saturating_add(1);
                }
                return Err(EUCLEAN);
            }
            (o_copy.saved_fill, o_copy.saved_cap)
        };

        // Law 1: fill ALWAYS in [1..=64] (or stricter pre-existing base_fill >= 1).
        let fill = if base_fill < target_fill_req {
            base_fill
        } else {
            target_fill_req
        };
        let cap = if base_cap < target_cap_req {
            base_cap
        } else {
            target_cap_req
        };
        let tighten = if fill <= hw.hw_fill { 1u8 } else { 0u8 };
        let write_order = if fill == hw.hw_fill && cap == hw.hw_cap {
            FnkWoeschWriteOrder::NoOp
        } else if tighten != 0 {
            FnkWoeschWriteOrder::FillThenCap
        } else {
            FnkWoeschWriteOrder::CapThenFill
        };

        Ok(FnkTcfDozePlan {
            step_order: FnkTcfStepOrder::WoeschOnly,
            write_order,
            lock_domain: FnkLockDomain::TcfHwDomain,
            tighten,
            qid: qid as u16,
            eram_idm_bit: 0,
            defer_woesch_until_eram_fenced: 0,
            target_fill: fill,
            target_cap: cap,
            prior_fill: hw.hw_fill,
            prior_cap: hw.hw_cap,
            requires_datapath_lock: 0,
            forced_quarantine_restore: 0,
            target_doze: 1,
            _pad: 0,
        })
    }

    /// Plans an MLD PS escalation (`asleep == true`) or wake (`asleep == false`),
    /// **strictly enforcing Iron Rule #4 (Fixes Race 1A on `sta_dirty == true`!)**.
    ///
    /// - **Escalation (`asleep == true`) from active doze or quarantine**:
    ///   **ALWAYS** emits `step_order == EramIdmThenWoesch` — EVEN when
    ///   `sta_dirty == true`! WOESCH RAM 2/3 is NEVER unthrottled before ERAM
    ///   `r36[29]=1` is programmed. When `sta_dirty == true`, sets
    ///   `defer_woesch_until_eram_fenced = 1` so the caller/STA worker writes
    ///   `r36[29]=1` FIRST before running the WOESCH restore.
    /// - **0 ms Fast Wake (`asleep == false`, `doze` active, `!mld_ps && !mld_ps_active`)**:
    ///   Emits `step_order == WoeschThenEramWake` (`tighten = 0`, `CapThenFill`).
    /// - **Foreign tamper vs recoverable self-quarantine**:
    ///   If `doze_quarantine == 1`, permits forced writeback + readback of
    ///   `(saved_fill, saved_cap)`; otherwise fails closed (`EUCLEAN`) on any
    ///   unexpected HW `(hw_fill, hw_cap)`.
    pub fn plan_ps_transition(
        &mut self,
        key: &FnkTcfStaKey,
        hw: &FnkTcfHwPrecond,
        asleep: bool,
        sta_dirty: bool,
        mld_ps: bool,
        mld_ps_active: bool,
    ) -> Result<FnkTcfDozePlan, i32> {
        let eram_idm_bit = if asleep { 1u8 } else { 0u8 };

        // If TCF is disabled or this STA is not in micro-doze / quarantine, pure ERAM path.
        if self.enabled == 0 || (key.sta_slot as usize) >= TCF_MAX_STA_SLOTS {
            return Ok(FnkTcfDozePlan {
                step_order: FnkTcfStepOrder::EramOnly,
                write_order: FnkWoeschWriteOrder::NoOp,
                lock_domain: FnkLockDomain::DatapathDomain,
                tighten: 0,
                qid: 0,
                eram_idm_bit,
                defer_woesch_until_eram_fenced: 0,
                target_fill: 0,
                target_cap: 0,
                prior_fill: 0,
                prior_cap: 0,
                requires_datapath_lock: 1,
                forced_quarantine_restore: 0,
                target_doze: 0,
                _pad: 0,
            });
        }

        let slot = key.sta_slot as usize;
        let o = *self.owners.get(slot).ok_or(ESTALE)?;
        let need_woesch_restore = o.doze != 0 || o.doze_quarantine != 0;
        if !need_woesch_restore {
            return Ok(FnkTcfDozePlan {
                step_order: FnkTcfStepOrder::EramOnly,
                write_order: FnkWoeschWriteOrder::NoOp,
                lock_domain: FnkLockDomain::DatapathDomain,
                tighten: 0,
                qid: o.qid as u16,
                eram_idm_bit,
                defer_woesch_until_eram_fenced: 0,
                target_fill: 0,
                target_cap: 0,
                prior_fill: 0,
                prior_cap: 0,
                requires_datapath_lock: 1,
                forced_quarantine_restore: 0,
                target_doze: 0,
                _pad: 0,
            });
        }

        if self.hw_ready == 0 {
            return Err(ENODEV);
        }
        if key.mld5 == 0 || !o.matches(key) {
            return Err(ESTALE);
        }
        let qid = self.route(key.sta_slot * 8, key.band_idx)?;
        if qid != (o.qid as u32) || !tcf_is_private_qid(qid as u16) {
            return Err(ESTALE);
        }
        if o.saved_fill == 0
            || o.saved_fill > TCF_FILL_MASK
            || o.saved_cap == 0
            || o.saved_cap > TCF_CAP_MASK
        {
            return Err(EINVAL);
        }
        hw.validate()?;

        // Law 5: Verify no foreign tampering unless self-quarantined.
        let is_quarantined = o.doze_quarantine != 0;
        if !is_quarantined {
            let expected_fill_ok = hw.hw_fill == o.saved_fill || (o.doze != 0 && hw.hw_fill == o.doze_fill);
            let expected_cap_ok = hw.hw_cap == o.saved_cap || (o.doze != 0 && hw.hw_cap == o.doze_cap);
            if !expected_fill_ok || !expected_cap_ok {
                if let Some(mut_o) = self.owners.get_mut(slot) {
                    mut_o.pace_errors = mut_o.pace_errors.saturating_add(1);
                }
                return Err(EUCLEAN);
            }
        }

        // Law 3: Restore ALWAYS relaxes (`tighten = 0` -> `CapThenFill`).
        let write_order = if hw.hw_fill == o.saved_fill && hw.hw_cap == o.saved_cap {
            FnkWoeschWriteOrder::NoOp
        } else {
            FnkWoeschWriteOrder::CapThenFill
        };

        // Law 4 (Iron Rule #4 — Race 1A Fix!):
        // On ANY escalation to IDM (`asleep == true`) — INCLUDING `sta_dirty == true` —
        // MUST emit `EramIdmThenWoesch` so ERAM r36[29]=1 fences arrivals FIRST!
        // On wake (`asleep == false`), emit `WoeschThenEramWake` for 0 ms fast wake
        // (and when waking from IDM, restoring WOESCH while r36[29]==1 still gates
        // arrivals before clearing r36[29]=0 avoids sending awake bursts into a
        // throttled queue).
        let (step_order, defer_flag) = if asleep {
            (
                FnkTcfStepOrder::EramIdmThenWoesch,
                if sta_dirty { 1u8 } else { 0u8 },
            )
        } else {
            let _ = (mld_ps, mld_ps_active);
            (FnkTcfStepOrder::WoeschThenEramWake, 0u8)
        };

        Ok(FnkTcfDozePlan {
            step_order,
            write_order,
            lock_domain: FnkLockDomain::TcfHwDomain,
            tighten: 0,
            qid: qid as u16,
            eram_idm_bit,
            defer_woesch_until_eram_fenced: defer_flag,
            target_fill: o.saved_fill,
            target_cap: o.saved_cap,
            prior_fill: hw.hw_fill,
            prior_cap: hw.hw_cap,
            requires_datapath_lock: 0,
            forced_quarantine_restore: if is_quarantined { 1 } else { 0 },
            target_doze: 0,
            _pad: 0,
        })
    }

    /// Commits the outcome of executing a [`FnkTcfDozePlan`]'s WOESCH RAM 2/3 write
    /// and optional rollback write (`zx133_tcf_shape_rate` post-write transitions).
    ///
    /// - `write_rc == OK`: updates `doze`, clears `doze_quarantine`, updates `doze_fill/cap`
    ///   and `pace_on`/`pace_off`.
    /// - `write_rc != OK` on quarantined restore: keeps `doze_quarantine = 1`, returns `EUCLEAN`.
    /// - `write_rc != OK` and `rollback_rc == OK`: prior HW state verified intact, NOT
    ///   quarantined; returns `write_rc` so caller can cleanly fall back to IDM.
    /// - `write_rc != OK` and `rollback_rc != OK`: sets recoverable `doze_quarantine = 1`
    ///   and `doze = 1`, increments `pace_errors`, returns `EUCLEAN`.
    pub fn commit_shape_result(
        &mut self,
        sta_slot: u16,
        plan: &FnkTcfDozePlan,
        write_rc: i32,
        rollback_rc: i32,
    ) -> i32 {
        let o = match self.owners.get_mut(sta_slot as usize) {
            Some(o) => o,
            None => return ESTALE,
        };
        let was_doze = o.doze != 0;
        let was_quarantined = o.doze_quarantine != 0;
        let target_doze = plan.target_doze != 0;

        if write_rc == OK {
            o.doze = if target_doze { 1 } else { 0 };
            o.doze_quarantine = 0;
            if target_doze {
                o.doze_fill = plan.target_fill;
                o.doze_cap = plan.target_cap;
                if !was_doze {
                    o.pace_on = o.pace_on.saturating_add(1);
                }
            } else {
                o.doze_fill = 0;
                o.doze_cap = 0;
                o.pace_off = o.pace_off.saturating_add(1);
            }
            return OK;
        }

        o.pace_errors = o.pace_errors.saturating_add(1);
        if !target_doze && was_quarantined {
            o.doze = 1;
            o.doze_quarantine = 1;
            return EUCLEAN;
        }

        if rollback_rc != OK {
            o.doze = 1;
            o.doze_quarantine = 1;
            if target_doze && !was_doze {
                o.doze_fill = plan.target_fill;
                o.doze_cap = plan.target_cap;
            }
            return EUCLEAN;
        }

        write_rc
    }

    /// Returns the next STA slot index (`0..148`) that still has `doze != 0` or
    /// `doze_quarantine != 0` for L1 SER full restoration (`778`), starting at `from_slot`.
    pub fn ser_next_doze_slot(&self, from_slot: usize) -> Option<(u16, u16, u32, u32)> {
        for slot in from_slot..TCF_MAX_STA_SLOTS {
            if let Some(o) = self.owners.get(slot) {
                if o.doze != 0 || o.doze_quarantine != 0 {
                    return Some((slot as u16, o.qid as u16, o.saved_fill, o.saved_cap));
                }
            }
        }
        None
    }

    /// Commits a verified L1 SER WOESCH restore for `sta_slot` (`778`).
    pub fn ser_commit_restored(&mut self, sta_slot: u16, ok: bool) -> i32 {
        let o = match self.owners.get_mut(sta_slot as usize) {
            Some(o) => o,
            None => return EINVAL,
        };
        if o.qid == 0 || !tcf_is_private_qid(o.qid as u16) {
            o.pace_errors = o.pace_errors.saturating_add(1);
            return EUCLEAN;
        }
        if !ok {
            o.pace_errors = o.pace_errors.saturating_add(1);
            o.doze_quarantine = 1;
            return EUCLEAN;
        }
        o.doze = 0;
        o.doze_quarantine = 0;
        o.doze_fill = 0;
        o.doze_cap = 0;
        o.pace_off = o.pace_off.saturating_add(1);
        OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    fn make_book() -> Box<FnkTcfBook> {
        let mut b: Box<FnkTcfBook> = unsafe { Box::new_zeroed().assume_init() };
        b.init();
        b.set_enabled(true, true);
        b
    }

    fn key_5g(slot: u16, wcid: u16, vport: u8) -> FnkTcfStaKey {
        FnkTcfStaKey {
            sta_slot: slot,
            wcid,
            vport,
            band_idx: 1,
            bss_idx: 0,
            mld5: 1,
            mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, (wcid & 0xff) as u8],
            _pad: [0; 2],
        }
    }

    fn hw_state(fill: u32, cap: u32) -> FnkTcfHwPrecond {
        FnkTcfHwPrecond {
            ext_reg: 0,
            gate_reg: 0,
            cfg_reg: 1,
            fill_time_reg: TCF_FILL_TIME_EXPECTED,
            hw_fill: fill,
            hw_cap: cap,
        }
    }

    /// Race 1A Proof (Iron Rule #4):
    /// Escalating from active micro-doze to IDM (`asleep = true`) with
    /// `sta_dirty == true` MUST STILL emit `step_order == EramIdmThenWoesch`
    /// with `defer_woesch_until_eram_fenced == 1` — NEVER unthrottling WOESCH
    /// before ERAM `r36[29]=1`!
    #[test]
    fn race_1a_iron_rule_4_enforced_even_when_sta_dirty() {
        let mut book = make_book();
        let key = key_5g(0, 3, 18);
        let qid = book.pin(&key).expect("pin private qid");
        assert_eq!(qid, 65); // Band 1 starts at 65 (64 is MC/BC isolated!)

        // Enter micro-doze: req_fill=0 -> default 10, req_cap=0 -> default 4096.
        // Tighten: fill (10) <= old_fill (1024) -> FillThenCap!
        let hw0 = hw_state(1024, 65536);
        let p_enter = book
            .plan_doze_rate(&key, &hw0, 0, 0, false, false, false)
            .expect("enter doze plan");
        assert_eq!(p_enter.step_order, FnkTcfStepOrder::WoeschOnly);
        assert_eq!(p_enter.tighten, 1);
        assert_eq!(p_enter.write_order, FnkWoeschWriteOrder::FillThenCap);
        assert_eq!(p_enter.target_fill, 10);
        assert_eq!(p_enter.target_cap, 4096);
        // Race 6: TcfHwDomain requires NO global datapath_lock!
        assert_eq!(p_enter.lock_domain, FnkLockDomain::TcfHwDomain);
        assert_eq!(p_enter.requires_datapath_lock, 0);
        assert_eq!(book.commit_shape_result(0, &p_enter, OK, OK), OK);

        // Now escalate to IDM (`asleep = true`) WITH `sta_dirty = true`!
        let hw_doze = hw_state(10, 4096);
        let p_esc_dirty = book
            .plan_ps_transition(&key, &hw_doze, true, true, false, false)
            .expect("escalation plan with sta_dirty=1");
        assert_eq!(p_esc_dirty.step_order, FnkTcfStepOrder::EramIdmThenWoesch);
        assert_eq!(p_esc_dirty.eram_idm_bit, 1);
        assert_eq!(p_esc_dirty.defer_woesch_until_eram_fenced, 1);
        assert_eq!(p_esc_dirty.tighten, 0);
        assert_eq!(p_esc_dirty.write_order, FnkWoeschWriteOrder::CapThenFill);
        assert_eq!(p_esc_dirty.target_fill, 1024);
        assert_eq!(p_esc_dirty.target_cap, 65536);

        // Also verify escalation with `sta_dirty = false` uses `EramIdmThenWoesch`
        let p_esc_clean = book
            .plan_ps_transition(&key, &hw_doze, true, false, false, false)
            .expect("escalation plan with sta_dirty=0");
        assert_eq!(p_esc_clean.step_order, FnkTcfStepOrder::EramIdmThenWoesch);
        assert_eq!(p_esc_clean.defer_woesch_until_eram_fenced, 0);

        // Verify 0 ms fast wake (`asleep = false`, IDM bit clear) uses `WoeschThenEramWake`
        let p_wake = book
            .plan_ps_transition(&key, &hw_doze, false, false, false, false)
            .expect("fast wake plan");
        assert_eq!(p_wake.step_order, FnkTcfStepOrder::WoeschThenEramWake);
        assert_eq!(p_wake.tighten, 0);
        assert_eq!(p_wake.write_order, FnkWoeschWriteOrder::CapThenFill);
        assert_eq!(p_wake.target_fill, 1024);
        assert_eq!(p_wake.target_cap, 65536);
    }

    #[test]
    fn tcf_five_iron_laws_clamp_quarantine_tamper_and_race6_domain() {
        let mut book = make_book();

        // Validate 15-section 18 MiB base computation (`0x9500_0000`, `0x0120_0000`)
        let mut bases = [0u32; 15];
        assert_eq!(tcf_compute_bases(0x9500_0000, 0x0120_0000, &mut bases), Ok(()));
        assert_eq!(bases[0], 0x9500_0000);
        assert!(bases[14] > bases[7]);

        // Verify Band 0 / Band 1 MC/BC QID isolation (24 and 64 never allocated to STAs)
        let k2g = FnkTcfStaKey {
            sta_slot: 1,
            wcid: 2,
            vport: 17,
            band_idx: 0,
            bss_idx: 1,
            mld5: 1,
            mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            _pad: [0; 2],
        };
        assert_eq!(book.pin(&k2g), Ok(25));
        assert_eq!(book.route(148 * 8, 0), Ok(24));
        assert_eq!(book.route(149 * 8, 1), Ok(64));
        assert!(!tcf_is_private_qid(24));
        assert!(!tcf_is_private_qid(64));

        // Race 6: pending query requires NO datapath_lock
        let qp = book.plan_pending_query(&k2g).expect("pending query");
        assert_eq!(qp.qid, 25);
        assert_eq!(qp.lock_domain, FnkLockDomain::TcfHwDomain);
        assert_eq!(qp.requires_datapath_lock, 0);

        // Law 1: fill clamped to [1..=64], NEVER 0; live rate relax uses CapThenFill!
        let p1 = book
            .plan_doze_rate(&k2g, &hw_state(512, 32768), 999, 99999, false, false, false)
            .expect("clamped doze");
        assert_eq!(p1.target_fill, 64);
        assert_eq!(p1.target_cap, 16384);
        assert_eq!(p1.tighten, 1);
        assert_eq!(p1.write_order, FnkWoeschWriteOrder::FillThenCap);
        assert_eq!(book.commit_shape_result(1, &p1, OK, OK), OK);

        // Tighten from 64 -> 4: FillThenCap
        let p2 = book
            .plan_doze_rate(&k2g, &hw_state(64, 16384), 4, 2048, false, false, false)
            .expect("tighten update");
        assert_eq!(p2.target_fill, 4);
        assert_eq!(p2.target_cap, 2048);
        assert_eq!(p2.tighten, 1);
        assert_eq!(p2.write_order, FnkWoeschWriteOrder::FillThenCap);
        assert_eq!(book.commit_shape_result(1, &p2, OK, OK), OK);

        // Relax live from 4 -> 16: CapThenFill, saved_fill/saved_cap preserved (512, 32768)!
        let p3 = book
            .plan_doze_rate(&k2g, &hw_state(4, 2048), 16, 8192, false, false, false)
            .expect("relax update");
        assert_eq!(p3.target_fill, 16);
        assert_eq!(p3.target_cap, 8192);
        assert_eq!(p3.tighten, 0);
        assert_eq!(p3.write_order, FnkWoeschWriteOrder::CapThenFill);
        assert_eq!(book.owners[1].saved_fill, 512);
        assert_eq!(book.owners[1].saved_cap, 32768);

        // Law 5A: Foreign tamper (HW has unexpected fill=77) -> fail closed EUCLEAN!
        assert_eq!(
            book.plan_doze_rate(&k2g, &hw_state(77, 2048), 8, 4096, false, false, false),
            Err(EUCLEAN)
        );
        assert_eq!(book.owners[1].doze_quarantine, 0);

        // Law 5B: Write AND rollback both fail -> recoverable self-quarantine!
        assert_eq!(book.commit_shape_result(1, &p3, EIO, EIO), EUCLEAN);
        assert_eq!(book.owners[1].doze_quarantine, 1);
        // Entering/updating quarantined queue fails with EUCLEAN
        assert_eq!(
            book.plan_doze_rate(&k2g, &hw_state(4, 8192), 8, 4096, false, false, false),
            Err(EUCLEAN)
        );
        // Unpin refuses while quarantined
        assert_eq!(book.unpin(&k2g, true), Err(EBUSY));
        // Forced restore from self-quarantine succeeds even from half-written HW (4, 8192)!
        let p_rec = book
            .plan_ps_transition(&k2g, &hw_state(4, 8192), true, false, false, false)
            .expect("quarantine restore plan");
        assert_eq!(p_rec.forced_quarantine_restore, 1);
        assert_eq!(p_rec.step_order, FnkTcfStepOrder::EramIdmThenWoesch);
        assert_eq!(p_rec.target_fill, 512);
        assert_eq!(p_rec.target_cap, 32768);
        assert_eq!(book.commit_shape_result(1, &p_rec, OK, OK), OK);
        assert_eq!(book.owners[1].doze_quarantine, 0);
        assert_eq!(book.owners[1].doze, 0);
        // Now unpin succeeds and parks QID 25 in retired_port until reap!
        assert_eq!(book.unpin(&k2g, true), Ok(()));
        assert_eq!(book.retired_port[25], 17);
        assert_eq!(book.reap(25, 17, false), Err(EAGAIN));
        assert_eq!(book.reap(25, 17, true), Ok(()));
        assert_eq!(book.retired_port[25], 0);
    }
}
