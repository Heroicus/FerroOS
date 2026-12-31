// SPDX-License-Identifier: GPL-2.0-only
//! BTTL SEC PD0–PD3 multi-queue descriptor ring state machine, split-PD0
//! zero-copy DMA classifier (`263`), backlog admission & drain fairness (`261`),
//! and direct-batch doorbell coalescing (`268`).
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing, and
//! caller-owned fixed-size ring storage initialized in-place (`<= 512 B` stack).

use core::ptr;

use crate::{
    FERRO_SEC_EBADMSG, FERRO_SEC_EBUSY, FERRO_SEC_EINPROGRESS, FERRO_SEC_EINVAL, FERRO_SEC_EIO,
    FERRO_SEC_ENOMEM, FERRO_SEC_ENOSPC, FERRO_SEC_ESTALE, FERRO_SEC_OK,
};

// ---------------------------------------------------------------------------
// Hardware Constants (verified against ZX279133/ZX279132 patches 257/261/263/268)
// ---------------------------------------------------------------------------

pub const ZX_MAX_HW_QUEUES: u8 = 4;
pub const ZX_RING_SLOTS: u16 = 4096;
pub const ZX_PD0_SLOTS: u16 = 2048;
pub const ZX_PD0_DIR_SLOTS: u16 = 1024;
pub const ZX_PD0_ENC_BASE: u16 = 0;
pub const ZX_PD0_DEC_BASE: u16 = 1024;
pub const ZX_PD1_BASE: u16 = 2048;
pub const ZX_PD1_SLOTS: u16 = 2048;

pub const ZX_DESC_STRIDE: u32 = 128;
pub const ZX_PD_SIZE: u32 = 64;
pub const ZX_KHB_SIZE: u32 = 64;
pub const ZX_CTX_STATIC_OFFSET: u32 = 0x080000;
pub const ZX_CTX_STATIC_SIZE: u32 = 320;
pub const ZX_CTX_KEY_MAX: u32 = 96;
pub const ZX_CTX_AAD_OFFSET: u32 = 192;
pub const ZX_CTX_AAD_MAX: u32 = 128;
pub const ZX_CTX_DYNAMIC_OFFSET: u32 = 0x1c0000;
pub const ZX_CTX_DYNAMIC_SIZE: u32 = 64;
pub const ZX_RING_TOTAL_SIZE: u32 = 0x200000;
pub const ZX_RING_WIN_512K_MASK: u32 = 0xfff8;
pub const ZX_RING_WIN_DISABLED_MASK: u32 = 0xffff;
pub const ZX_MAX_PKT_LEN: u32 = 65280;

pub const ZX_CTRL_QUEUE_CFG_2Q: u32 = 0x14;
pub const ZX_CTRL_RAM_GAP_1Q: u16 = 0x7f8;
pub const ZX_CTRL_RAM_GAP_2Q: u16 = 0x3f8;
pub const ZX_CTRL_RAM_GAP_4Q: u16 = 0x1f8;
pub const ZX_MUX_FIFO_SHARE: u16 = 0x3fc;

pub const ZX_DRAIN_BATCH: u16 = 64;
pub const ZX_DIRECT_MAX_BATCH: u16 = 64;
pub const ZX_DIRECT_ICV_LEN: u32 = 16;
pub const ZX_BOUNCE_SLOT_SIZE: u32 = 20480;

pub const ZX_PD_STATUS_OK: u16 = 0xffff;
pub const ZX_PD_STATUS_ICV_MASK: u16 = 0xefff;
pub const ZX_PD_STATUS_ICV_FAIL: u16 = 0x0102;

pub const PD_DIR_ENC: u8 = 0;
pub const PD_DIR_DEC: u8 = 1;

pub const PD_RING_MAX_SLOTS: usize = 1024;
pub const PD_RING_BITMAP_WORDS: usize = PD_RING_MAX_SLOTS / 64;
pub const PD_BACKLOG_CAPACITY: usize = 256;
pub const PD_DB_BATCH_CAPACITY: usize = 64;

/// Submit request flags (`FerroSecPdSubmitReq::flags`).
pub const PD_SUB_F_MAY_BACKLOG: u32 = 1 << 0;
pub const PD_SUB_F_DIRECT_BATCH: u32 = 1 << 1;
pub const PD_SUB_F_FLUSH_DB: u32 = 1 << 2;
pub const PD_SUB_F_SPLIT_PD0_ZC: u32 = 1 << 3;
pub const PD_SUB_F_USES_BPOOL: u32 = 1 << 4;

/// Submit result actions (`FerroSecPdSubmitResult::action`).
pub const PD_ACT_REJECTED: u8 = 0;
pub const PD_ACT_SUBMIT_SINGLE_DB: u8 = 1;
pub const PD_ACT_STAGED_COALESCED: u8 = 2;
pub const PD_ACT_FLUSH_COALESCED_DB: u8 = 3;
pub const PD_ACT_BACKLOGGED: u8 = 4;

/// Doorbell flush modes (`FerroSecDbFlushPlan::mode`).
pub const PD_DB_MODE_NONE: u8 = 0;
pub const PD_DB_MODE_SINGLE_PULSE: u8 = 1;
pub const PD_DB_MODE_COALESCED: u8 = 2;

/// Queue topology operating modes (`FerroSecQueueTopology::mode`).
pub const PD_TOPO_1Q_MUX: u8 = 0;
pub const PD_TOPO_2Q_DEDICATED: u8 = 1;
pub const PD_TOPO_4Q_DEDICATED: u8 = 2;

/// Split-PD0 zero-copy path classifications (`FerroSecZcPlan::path`).
pub const PD_ZC_PATH_FULL: u8 = 0;
pub const PD_ZC_PATH_INPLACE: u8 = 1;
pub const PD_ZC_PATH_DUAL: u8 = 2;
pub const PD_ZC_PATH_HALF_SRC_ZC: u8 = 3;
pub const PD_ZC_PATH_HALF_DST_ZC: u8 = 4;
pub const PD_ZC_PATH_BPOOL_BOTH: u8 = 5;
pub const PD_ZC_PATH_KMALLOC_BOUNCE: u8 = 6;

/// BPool usage flags matching `ZX_BPOOL_*` in `258`/`263`.
pub const PD_BPOOL_NONE: u8 = 0;
pub const PD_BPOOL_SRC_ONLY: u8 = 1;
pub const PD_BPOOL_DST_ONLY: u8 = 2;
pub const PD_BPOOL_BOTH: u8 = 3;

/// Internal per-slot flags (`FerroSecPdRing::slot_flags`).
const SLOT_F_DIRECT_BATCH: u8 = 1 << 0;
const SLOT_F_FROM_BACKLOG: u8 = 1 << 1;
const SLOT_F_SPLIT_PD0_ZC: u8 = 1 << 2;
const SLOT_F_USES_BPOOL: u8 = 1 << 3;

// ---------------------------------------------------------------------------
// #[repr(C)] FFI Structures
// ---------------------------------------------------------------------------

/// Multi-queue BTTL SEC hardware topology plan for PD0..PD3.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecQueueTopology {
    pub mode: u8,
    pub cpu_num: u8,
    pub active_wins: u8,
    pub pd0_mux_active: u8,
    pub pd0_max_inflight: u16,
    pub sec_max_inflight: u16,
    pub queue_cfg_reg: u32,
    pub ram_gap_reg: u32,
    pub win_base: [u32; 4],
    pub win_mask: [u32; 4],
}

/// Configuration for initializing one caller-owned direction ring.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecPdRingCfg {
    pub ring_phys_base: u32,
    pub slot_base: u16,
    pub slot_capacity: u16,
    pub max_inflight: u16,
    pub batch_watermark: u16,
    pub backlog_max: u16,
    pub queue_id: u8,
    pub dir: u8,
    pub hw_queues: u8,
    pub mux_active: u8,
    pub db_batch_ok: u8,
    pub _pad: u8,
}

/// Single descriptor submission request to `ferro_sec_pd_ring_submit`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecPdSubmitReq {
    pub req_cookie: u64,
    pub sa_handle: u64,
    pub payload_len: u32,
    pub flags: u32,
}

/// Submission outcome and hardware push/doorbell directive.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecPdSubmitResult {
    pub action: u8,
    pub db_mode: u8,
    pub hw_slot: u16,
    pub rel_slot: u16,
    pub db_count: u16,
    pub pd_phys: u32,
    pub seq: u32,
}

/// Coalesced doorbell flush plan returned to the C driver for MMIO FIFO+DB write.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecDbFlushPlan {
    pub mode: u8,
    pub queue_id: u8,
    pub dir: u8,
    pub _pad0: u8,
    pub count: u16,
    pub _pad1: u16,
    pub fifo_push_off: u32,
    pub db_reg_off: u32,
    pub pd_phys: [u32; PD_DB_BATCH_CAPACITY],
    pub hw_slots: [u16; PD_DB_BATCH_CAPACITY],
}

/// Verified completion record produced by `ferro_sec_pd_ring_complete`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecPdCompletion {
    pub req_cookie: u64,
    pub sa_handle: u64,
    pub status: i32,
    pub seq: u32,
    pub hw_slot: u16,
    pub rel_slot: u16,
    pub out_of_order: u8,
    pub slot_flags: u8,
    pub _pad: [u8; 2],
}

/// Single backlogged request entry (no heap allocation; stored inside ring).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecBacklogEntry {
    pub req_cookie: u64,
    pub sa_handle: u64,
    pub payload_len: u32,
    pub flags: u32,
}

/// One backlog entry promoted to an active hardware ring slot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecBacklogPromoted {
    pub entry: FerroSecBacklogEntry,
    pub pd_phys: u32,
    pub seq: u32,
    pub hw_slot: u16,
    pub rel_slot: u16,
    pub _pad: [u8; 4],
}

/// Snapshot of ring counters and verification telemetry.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecPdRingStats {
    pub submitted: u64,
    pub completed: u64,
    pub errors: u64,
    pub backlogged: u64,
    pub backlog_promoted: u64,
    pub backlog_failed: u64,
    pub ring_full_rejects: u64,
    pub db_coalesced_flushes: u64,
    pub db_single_pulses: u64,
    pub db_idle_flushes: u64,
    pub out_of_order_completions: u64,
    pub spurious_completions: u64,
    pub ring_wraps: u64,
    pub inflight_count: u16,
    pub free_count: u16,
    pub backlog_count: u16,
    pub pending_db_count: u16,
    pub slot_capacity: u16,
    pub max_inflight: u16,
    pub batch_watermark: u16,
    pub queue_id: u8,
    pub dir: u8,
    pub mux_active: u8,
    pub db_batch_ok: u8,
    pub resetting: u8,
    pub _pad: [u8; 5],
}

/// Input to the split-PD0 zero-copy & ARM64 cacheline-safe DMA path classifier.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecZcInput {
    pub full_va: u64,
    pub src_va: u64,
    pub dst_va: u64,
    pub pay_in_len: u32,
    pub pay_out_len: u32,
    pub total_span: u32,
    pub aad_len: u32,
    pub dcache_line: u32,
    pub dir: u8,
    pub is_rfc4106: u8,
    pub same_src_dst: u8,
    pub hw_unaligned_dma_ok: u8,
    pub gcm_dual_dma_ok: u8,
    pub gcm_ring_aad_ok: u8,
    pub bpool_ready: u8,
    pub _pad: [u8; 5],
}

/// Zero-copy & DMA cache-sync plan returned by `ferro_sec_pd_classify_zc`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecZcPlan {
    pub path: u8,
    pub bpool_flags: u8,
    pub stage_aad_in_ring: u8,
    pub copy_aad_only: u8,
    pub aad_padded_len: u16,
    pub _pad: u16,
    pub sync_in_len: u32,
    pub sync_out_len: u32,
    pub sync_bidir_len: u32,
    pub head_pad: u32,
}

/// Caller-allocated per-queue, per-direction descriptor ring state machine.
///
/// Never placed on the stack; allocate via `kzalloc(ferro_sec_pd_ring_size())`
/// and initialize in-place via `ferro_sec_pd_ring_init`.
#[repr(C)]
pub struct FerroSecPdRing {
    pub ring_phys_base: u32,
    pub slot_base: u16,
    pub slot_capacity: u16,
    pub max_inflight: u16,
    pub batch_watermark: u16,
    pub backlog_max: u16,
    pub queue_id: u8,
    pub dir: u8,
    pub hw_queues: u8,
    pub mux_active: u8,
    pub db_batch_ok: u8,
    pub resetting: u8,

    pub free_head: u16,
    pub free_tail: u16,
    pub free_count: u16,
    pub inflight_count: u16,

    pub submit_seq: u32,
    pub expected_complete_seq: u32,
    pub ooo_holes: u16,
    pub _pad_seq: u16,

    pub backlog_head: u16,
    pub backlog_tail: u16,
    pub backlog_count: u16,
    pub pending_db_count: u16,

    pub submitted: u64,
    pub completed: u64,
    pub errors: u64,
    pub backlogged: u64,
    pub backlog_promoted: u64,
    pub backlog_failed: u64,
    pub ring_full_rejects: u64,
    pub db_coalesced_flushes: u64,
    pub db_single_pulses: u64,
    pub db_idle_flushes: u64,
    pub out_of_order_completions: u64,
    pub spurious_completions: u64,
    pub ring_wraps: u64,

    pub slot_in_use: [u64; PD_RING_BITMAP_WORDS],
    pub free_ring: [u16; PD_RING_MAX_SLOTS],
    pub slot_seq: [u32; PD_RING_MAX_SLOTS],
    pub slot_cookie: [u64; PD_RING_MAX_SLOTS],
    pub slot_sa_handle: [u64; PD_RING_MAX_SLOTS],
    pub slot_flags: [u8; PD_RING_MAX_SLOTS],

    pub pending_pd_phys: [u32; PD_DB_BATCH_CAPACITY],
    pub pending_hw_slots: [u16; PD_DB_BATCH_CAPACITY],
    pub backlog_ring: [FerroSecBacklogEntry; PD_BACKLOG_CAPACITY],
}

// ---------------------------------------------------------------------------
// Pure Helpers
// ---------------------------------------------------------------------------

#[inline]
pub const fn decode_pd_status(raw_be_status: u16) -> i32 {
    if raw_be_status == ZX_PD_STATUS_OK {
        FERRO_SEC_OK
    } else if (raw_be_status & ZX_PD_STATUS_ICV_MASK) == ZX_PD_STATUS_ICV_FAIL {
        FERRO_SEC_EBADMSG
    } else {
        FERRO_SEC_EIO
    }
}

#[inline]
pub const fn fifo_push_offset(q: u8, dir: u8) -> u32 {
    let q32 = (q & 0x3) as u32;
    if dir == PD_DIR_DEC {
        0x10 + q32 * 4
    } else {
        q32 * 4
    }
}

#[inline]
pub const fn doorbell_reg_offset(q: u8, dir: u8) -> u32 {
    let q32 = (q & 0x3) as u32;
    if dir == PD_DIR_DEC {
        0x090 + q32 * 4
    } else {
        0x080 + q32 * 4
    }
}

#[inline]
const fn seq32_after(a: u32, b: u32) -> bool {
    (b.wrapping_sub(a) as i32) < 0
}

#[inline]
const fn align_up_u32(val: u32, align: u32) -> u32 {
    if align == 0 || !align.is_power_of_two() {
        return val;
    }
    let mask = align - 1;
    val.saturating_add(mask) & !mask
}

#[inline]
const fn is_aligned_u64(val: u64, align: u64) -> bool {
    if align == 0 || !align.is_power_of_two() {
        return false;
    }
    (val & (align - 1)) == 0
}

#[inline]
const fn next_idx(idx: u16, cap: u16) -> u16 {
    if cap <= 1 {
        return 0;
    }
    let n = idx.wrapping_add(1);
    if n >= cap {
        0
    } else {
        n
    }
}

/// Computes the 1Q-Mux / 2Q / 4Q hardware queue configuration and WIN0..WIN3
/// 512 KiB address constraint windows matching `zx_ipsec_hw_init()`.
pub fn plan_queue_topology(
    hw_queues: u8,
    force_mux_pd0: bool,
    default_qcfg: u32,
    ring_phys: u32,
) -> Result<FerroSecQueueTopology, i32> {
    if (ring_phys & 0x07ffff) != 0 {
        return Err(FERRO_SEC_EINVAL);
    }

    let (mode, cpu_num, ram_gap, pd0_mux, pd0_max, sec_max, qcfg) = if force_mux_pd0 || hw_queues <= 1
    {
        (
            PD_TOPO_1Q_MUX,
            1u8,
            ZX_CTRL_RAM_GAP_1Q,
            1u8,
            ZX_MUX_FIFO_SHARE,
            ZX_MUX_FIFO_SHARE,
            default_qcfg,
        )
    } else if hw_queues == 2 {
        (
            PD_TOPO_2Q_DEDICATED,
            2u8,
            ZX_CTRL_RAM_GAP_2Q,
            0u8,
            ZX_CTRL_RAM_GAP_2Q,
            ZX_CTRL_RAM_GAP_2Q,
            ZX_CTRL_QUEUE_CFG_2Q,
        )
    } else if hw_queues == 4 {
        (
            PD_TOPO_4Q_DEDICATED,
            4u8,
            ZX_CTRL_RAM_GAP_4Q,
            0u8,
            ZX_CTRL_RAM_GAP_4Q,
            ZX_CTRL_RAM_GAP_4Q,
            default_qcfg,
        )
    } else {
        return Err(FERRO_SEC_EINVAL);
    };

    let base_hi = (ring_phys >> 16) & ZX_RING_WIN_512K_MASK;
    let mut win_base = [0u32; 4];
    let mut win_mask = [ZX_RING_WIN_DISABLED_MASK; 4];

    let mut i = 0usize;
    while i < 4 {
        if (i as u8) < cpu_num {
            if let Some(wb) = win_base.get_mut(i) {
                *wb = base_hi;
            }
            if let Some(wm) = win_mask.get_mut(i) {
                *wm = ZX_RING_WIN_512K_MASK;
            }
        }
        i += 1;
    }

    Ok(FerroSecQueueTopology {
        mode,
        cpu_num,
        active_wins: cpu_num,
        pd0_mux_active: pd0_mux,
        pd0_max_inflight: pd0_max,
        sec_max_inflight: sec_max,
        queue_cfg_reg: qcfg,
        ram_gap_reg: ram_gap as u32,
        win_base,
        win_mask,
    })
}

/// Computes fair ENC/DEC backlog drain budgets using alternating priority when
/// both directions have pending work.
pub fn compute_fair_drain_budget(
    enc_backlog: u16,
    dec_backlog: u16,
    total_budget: u16,
    last_favored_dir: u8,
) -> (u16, u16, u8) {
    if total_budget == 0 || (enc_backlog == 0 && dec_backlog == 0) {
        return (0, 0, last_favored_dir & 1);
    }
    if enc_backlog == 0 {
        let dec = if dec_backlog < total_budget {
            dec_backlog
        } else {
            total_budget
        };
        return (0, dec, PD_DIR_ENC);
    }
    if dec_backlog == 0 {
        let enc = if enc_backlog < total_budget {
            enc_backlog
        } else {
            total_budget
        };
        return (enc, 0, PD_DIR_DEC);
    }

    let favor_dec = (last_favored_dir & 1) == PD_DIR_ENC;
    let half = total_budget / 2;
    let rem = total_budget - half * 2;

    let mut enc_quota = half + if !favor_dec { rem } else { 0 };
    let mut dec_quota = half + if favor_dec { rem } else { 0 };

    if enc_quota > enc_backlog {
        let spare = enc_quota - enc_backlog;
        enc_quota = enc_backlog;
        let dec_need = dec_backlog.saturating_sub(dec_quota);
        dec_quota += if spare < dec_need { spare } else { dec_need };
    } else if dec_quota > dec_backlog {
        let spare = dec_quota - dec_backlog;
        dec_quota = dec_backlog;
        let enc_need = enc_backlog.saturating_sub(enc_quota);
        enc_quota += if spare < enc_need { spare } else { enc_need };
    }

    let next_favored = if favor_dec { PD_DIR_DEC } else { PD_DIR_ENC };
    (enc_quota, dec_quota, next_favored)
}

/// Classifies the optimal cacheline-safe DMA path for split-PD0 AES-GCM / RFC4106
/// matching patches `258`, `263`, and `268`.
pub fn classify_zc_path(input: &FerroSecZcInput) -> Result<FerroSecZcPlan, i32> {
    if input.dir > PD_DIR_DEC {
        return Err(FERRO_SEC_EINVAL);
    }
    let dcache = if input.dcache_line < 64 || !input.dcache_line.is_power_of_two() {
        64u32
    } else {
        input.dcache_line
    };

    let aad_padded = align_up_u32(input.aad_len, 16);
    let pay_span = if input.pay_in_len >= input.pay_out_len {
        input.pay_in_len
    } else {
        input.pay_out_len
    };

    if input.aad_len > ZX_MAX_PKT_LEN
        || pay_span > ZX_MAX_PKT_LEN
        || aad_padded.saturating_add(pay_span) > ZX_MAX_PKT_LEN
    {
        return Err(FERRO_SEC_EINVAL);
    }

    let stage_aad_in_ring = input.aad_len == 0
        || (input.gcm_ring_aad_ok != 0 && aad_padded <= ZX_CTX_AAD_MAX);

    let dcache64 = dcache as u64;
    let unaligned_ok = input.hw_unaligned_dma_ok != 0;

    // Cacheline alignment bounds for direct bidirectional DMA sync (268).
    let base_va = if input.dst_va != 0 {
        input.dst_va
    } else if input.src_va != 0 {
        input.src_va
    } else {
        input.full_va
    };
    let head_pad = if base_va != 0 {
        (base_va & (dcache64 - 1)) as u32
    } else {
        0
    };
    let sync_in_len = align_up_u32(head_pad.saturating_add(input.pay_in_len), dcache);
    let sync_out_len = align_up_u32(head_pad.saturating_add(input.pay_out_len), dcache);
    let sync_bidir_len = if sync_in_len >= sync_out_len {
        sync_in_len
    } else {
        sync_out_len
    };

    let mut plan = FerroSecZcPlan {
        path: PD_ZC_PATH_KMALLOC_BOUNCE,
        bpool_flags: PD_BPOOL_NONE,
        stage_aad_in_ring: if stage_aad_in_ring { 1 } else { 0 },
        copy_aad_only: 0,
        aad_padded_len: aad_padded as u16,
        _pad: 0,
        sync_in_len,
        sync_out_len,
        sync_bidir_len,
        head_pad,
    };

    if !stage_aad_in_ring {
        return Ok(plan);
    }

    let can_zc_src = |va: u64, span: u32| -> bool {
        va != 0 && span > 0 && (is_aligned_u64(va, 16) || unaligned_ok)
    };
    let can_zc_dst_hw = |va: u64, span: u32, hw_va: u64| -> bool {
        va != 0
            && hw_va != 0
            && span > 0
            && is_aligned_u64(va, dcache64)
            && (span & (dcache - 1)) == 0
            && (is_aligned_u64(hw_va, 16) || unaligned_ok)
    };

    // 1. Full in-place contiguous buffer (AAD + payload).
    if input.same_src_dst != 0 && input.full_va != 0 {
        let hw_pay_va = input.full_va.wrapping_add(input.aad_len as u64);
        if can_zc_dst_hw(input.full_va, input.total_span, hw_pay_va) {
            plan.path = PD_ZC_PATH_FULL;
            return Ok(plan);
        }
    }

    let dual_ok = input.gcm_dual_dma_ok != 0;
    let bpool_ok = input.bpool_ready != 0;

    if input.same_src_dst != 0 {
        // 2. In-place payload ZC or RFC4106 cacheline-safe promotion (263).
        let rfc4106_inpl_ok = input.is_rfc4106 != 0
            && input.full_va != 0
            && unaligned_ok
            && dcache <= 64
            && input.total_span >= dcache;
        if can_zc_dst_hw(input.src_va, pay_span, input.src_va) || rfc4106_inpl_ok {
            plan.path = PD_ZC_PATH_INPLACE;
            return Ok(plan);
        }
        // 3. In-place Half-ZC src promotion: DMA_TO_DEVICE src + 64B-aligned bpool dst.
        if dual_ok
            && bpool_ok
            && can_zc_src(input.src_va, input.pay_in_len)
            && input.pay_out_len <= ZX_BOUNCE_SLOT_SIZE
        {
            plan.path = PD_ZC_PATH_HALF_SRC_ZC;
            plan.bpool_flags = PD_BPOOL_DST_ONLY;
            return Ok(plan);
        }
    } else {
        let src_ok = can_zc_src(input.src_va, input.pay_in_len);
        let dst_ok = can_zc_dst_hw(input.dst_va, input.pay_out_len, input.dst_va);

        // 4. Separate SG aliases pointing to identical payload VA.
        if input.src_va != 0
            && input.src_va == input.dst_va
            && can_zc_dst_hw(input.dst_va, pay_span, input.dst_va)
        {
            plan.path = PD_ZC_PATH_INPLACE;
            plan.copy_aad_only = 1;
            return Ok(plan);
        }

        // 5. Dual non-overlapping DMA zero-copy (kTLS TX / separate dst).
        if dual_ok && src_ok && dst_ok {
            let s_end = input.src_va.saturating_add(input.pay_in_len as u64);
            let d_end = input.dst_va.saturating_add(input.pay_out_len as u64);
            if s_end <= input.dst_va || d_end <= input.src_va {
                plan.path = PD_ZC_PATH_DUAL;
                plan.copy_aad_only = 1;
                return Ok(plan);
            }
        }

        // 6. Half-ZC dst (fragmented src -> WC bpool, direct DMA_FROM_DEVICE dst).
        if dual_ok
            && bpool_ok
            && !src_ok
            && dst_ok
            && input.pay_in_len <= ZX_BOUNCE_SLOT_SIZE
        {
            plan.path = PD_ZC_PATH_HALF_DST_ZC;
            plan.bpool_flags = PD_BPOOL_SRC_ONLY;
            plan.copy_aad_only = 1;
            return Ok(plan);
        }

        // 7. Half-ZC src (contiguous src -> DMA_TO_DEVICE, fragmented dst -> cached bpool).
        if dual_ok
            && bpool_ok
            && src_ok
            && !dst_ok
            && input.pay_out_len <= ZX_BOUNCE_SLOT_SIZE
        {
            plan.path = PD_ZC_PATH_HALF_SRC_ZC;
            plan.bpool_flags = PD_BPOOL_DST_ONLY;
            return Ok(plan);
        }
    }

    // 8. Full bpool bounce (WC src + cached dst) when within 20 KiB slot size.
    if dual_ok
        && bpool_ok
        && input.pay_in_len <= ZX_BOUNCE_SLOT_SIZE
        && input.pay_out_len <= ZX_BOUNCE_SLOT_SIZE
    {
        plan.path = PD_ZC_PATH_BPOOL_BOTH;
        plan.bpool_flags = PD_BPOOL_BOTH;
        return Ok(plan);
    }

    Ok(plan)
}

// ---------------------------------------------------------------------------
// FerroSecPdRing State Machine Methods
// ---------------------------------------------------------------------------

impl FerroSecPdRing {
    /// Initializes a caller-owned `FerroSecPdRing` strictly in-place (zero large stack frames).
    pub unsafe fn init_in_place(dst: *mut Self, cfg: &FerroSecPdRingCfg) -> i32 {
        if dst.is_null() {
            return FERRO_SEC_EINVAL;
        }
        if cfg.queue_id >= ZX_MAX_HW_QUEUES || cfg.dir > PD_DIR_DEC {
            return FERRO_SEC_EINVAL;
        }
        if (cfg.ring_phys_base & 0x07ffff) != 0 {
            return FERRO_SEC_EINVAL;
        }
        if cfg.slot_capacity == 0 || (cfg.slot_capacity as usize) > PD_RING_MAX_SLOTS {
            return FERRO_SEC_EINVAL;
        }
        if (cfg.slot_base as u32).saturating_add(cfg.slot_capacity as u32) > (ZX_RING_SLOTS as u32)
        {
            return FERRO_SEC_EINVAL;
        }

        ptr::write_bytes(dst, 0, 1);
        let ring = &mut *dst;

        let cap = cfg.slot_capacity;
        let max_inf = if cfg.max_inflight == 0 || cfg.max_inflight > cap {
            cap
        } else {
            cfg.max_inflight
        };
        let wm = if cfg.batch_watermark == 0 {
            16
        } else if cfg.batch_watermark > ZX_DIRECT_MAX_BATCH {
            ZX_DIRECT_MAX_BATCH
        } else {
            cfg.batch_watermark
        };
        let bl_max = if cfg.backlog_max == 0 || (cfg.backlog_max as usize) > PD_BACKLOG_CAPACITY {
            PD_BACKLOG_CAPACITY as u16
        } else {
            cfg.backlog_max
        };

        ring.ring_phys_base = cfg.ring_phys_base;
        ring.slot_base = cfg.slot_base;
        ring.slot_capacity = cap;
        ring.max_inflight = max_inf;
        ring.batch_watermark = wm;
        ring.backlog_max = bl_max;
        ring.queue_id = cfg.queue_id;
        ring.dir = cfg.dir;
        ring.hw_queues = if cfg.hw_queues == 0 { 1 } else { cfg.hw_queues };
        ring.mux_active = if cfg.mux_active != 0 { 1 } else { 0 };
        ring.db_batch_ok = if cfg.db_batch_ok != 0 { 1 } else { 0 };
        ring.resetting = 0;

        ring.free_head = 0;
        ring.free_tail = 0;
        ring.free_count = cap;
        ring.inflight_count = 0;
        ring.submit_seq = 1;
        ring.expected_complete_seq = 1;

        let mut i = 0u16;
        while i < cap {
            if let Some(slot) = ring.free_ring.get_mut(i as usize) {
                *slot = i;
            }
            i += 1;
        }

        FERRO_SEC_OK
    }

    #[inline]
    pub fn effective_max_inflight(&self) -> u16 {
        let limit = if self.mux_active != 0 && self.max_inflight > ZX_MUX_FIFO_SHARE {
            ZX_MUX_FIFO_SHARE
        } else {
            self.max_inflight
        };
        if limit > self.slot_capacity {
            self.slot_capacity
        } else {
            limit
        }
    }

    #[inline]
    fn slot_is_used(&self, rel: u16) -> bool {
        let word = (rel as usize) >> 6;
        let bit = (rel as usize) & 63;
        match self.slot_in_use.get(word) {
            Some(&w) => (w & (1u64 << bit)) != 0,
            None => false,
        }
    }

    #[inline]
    fn slot_set_used(&mut self, rel: u16, used: bool) {
        let word = (rel as usize) >> 6;
        let bit = (rel as usize) & 63;
        if let Some(w) = self.slot_in_use.get_mut(word) {
            if used {
                *w |= 1u64 << bit;
            } else {
                *w &= !(1u64 << bit);
            }
        }
    }

    #[inline]
    fn can_coalesce_db(&self, req_flags: u32) -> bool {
        self.db_batch_ok != 0
            && self.mux_active == 0
            && (req_flags & PD_SUB_F_DIRECT_BATCH) != 0
    }

    fn alloc_slot_internal(
        &mut self,
        cookie: u64,
        sa_handle: u64,
        sflags: u8,
    ) -> Result<(u16, u16, u32, u32), i32> {
        if self.free_count == 0 || self.inflight_count >= self.effective_max_inflight() {
            return Err(FERRO_SEC_EBUSY);
        }

        let head = self.free_head as usize;
        let rel = match self.free_ring.get(head) {
            Some(&v) => v,
            None => return Err(FERRO_SEC_EIO),
        };
        if rel >= self.slot_capacity || self.slot_is_used(rel) {
            return Err(FERRO_SEC_EIO);
        }

        let next_head = next_idx(self.free_head, self.slot_capacity);
        if next_head == 0 && self.free_head != 0 {
            self.ring_wraps = self.ring_wraps.saturating_add(1);
        }
        self.free_head = next_head;
        self.free_count -= 1;
        self.inflight_count += 1;
        self.slot_set_used(rel, true);

        let seq = self.submit_seq;
        self.submit_seq = self.submit_seq.wrapping_add(1);
        if self.submit_seq == 0 {
            self.submit_seq = 1;
        }

        let ridx = rel as usize;
        if let Some(s) = self.slot_seq.get_mut(ridx) {
            *s = seq;
        }
        if let Some(c) = self.slot_cookie.get_mut(ridx) {
            *c = cookie;
        }
        if let Some(h) = self.slot_sa_handle.get_mut(ridx) {
            *h = sa_handle;
        }
        if let Some(f) = self.slot_flags.get_mut(ridx) {
            *f = sflags;
        }

        let hw_slot = self.slot_base.wrapping_add(rel);
        let pd_phys = self
            .ring_phys_base
            .wrapping_add((hw_slot as u32) * ZX_DESC_STRIDE);
        self.submitted = self.submitted.saturating_add(1);
        Ok((hw_slot, rel, pd_phys, seq))
    }

    fn enqueue_backlog(&mut self, req: &FerroSecPdSubmitReq) -> i32 {
        self.ring_full_rejects = self.ring_full_rejects.saturating_add(1);
        if (req.flags & PD_SUB_F_MAY_BACKLOG) == 0 {
            return FERRO_SEC_ENOSPC;
        }
        if self.backlog_count >= self.backlog_max
            || (self.backlog_count as usize) >= PD_BACKLOG_CAPACITY
        {
            return FERRO_SEC_ENOMEM;
        }

        let tail = self.backlog_tail as usize;
        if let Some(slot) = self.backlog_ring.get_mut(tail) {
            *slot = FerroSecBacklogEntry {
                req_cookie: req.req_cookie,
                sa_handle: req.sa_handle,
                payload_len: req.payload_len,
                flags: req.flags,
            };
        } else {
            return FERRO_SEC_EIO;
        }

        self.backlog_tail = next_idx(self.backlog_tail, PD_BACKLOG_CAPACITY as u16);
        self.backlog_count += 1;
        self.backlogged = self.backlogged.saturating_add(1);
        FERRO_SEC_EBUSY
    }

    /// Updates runtime mux / batch doorbell / watermark controls.
    pub fn set_mode(&mut self, mux_active: u8, db_batch_ok: u8, batch_watermark: u16) -> i32 {
        if batch_watermark == 0 || batch_watermark > ZX_DIRECT_MAX_BATCH {
            return FERRO_SEC_EINVAL;
        }
        self.mux_active = if mux_active != 0 { 1 } else { 0 };
        self.db_batch_ok = if db_batch_ok != 0 { 1 } else { 0 };
        self.batch_watermark = batch_watermark;
        FERRO_SEC_OK
    }

    /// Submits one descriptor to the ring (handling reset/full backlog admission,
    /// FIFO no-overtake, and direct-batch doorbell coalescing).
    ///
    /// Return codes follow Linux Crypto API (`261`) & direct batch (`268`):
    /// - `FERRO_SEC_EINPROGRESS` (`-115`) or `FERRO_SEC_OK` (`0`): accepted into HW slot.
    ///   (Returns `0` for direct-batch / immediate HW submit, `-EINPROGRESS` when
    ///    `PD_SUB_F_MAY_BACKLOG` async semantics apply? Keep unambiguous:
    ///    returns `FERRO_SEC_OK` when placed in a HW slot; `FERRO_SEC_EBUSY` when
    ///    accepted into the backlog; `FERRO_SEC_ENOSPC`/`FERRO_SEC_ENOMEM` on drop!)
    pub fn submit(
        &mut self,
        req: &FerroSecPdSubmitReq,
        out: &mut FerroSecPdSubmitResult,
    ) -> i32 {
        *out = FerroSecPdSubmitResult {
            action: PD_ACT_REJECTED,
            db_mode: PD_DB_MODE_NONE,
            hw_slot: 0,
            rel_slot: 0,
            db_count: 0,
            pd_phys: 0,
            seq: 0,
        };

        if req.payload_len > ZX_MAX_PKT_LEN {
            return FERRO_SEC_EINVAL;
        }

        // During HW reset or when backlog is non-empty, preserve strict FIFO order (261).
        if self.resetting != 0 || self.backlog_count > 0 {
            if (req.flags & PD_SUB_F_DIRECT_BATCH) != 0 && (req.flags & PD_SUB_F_MAY_BACKLOG) == 0 {
                self.ring_full_rejects = self.ring_full_rejects.saturating_add(1);
                return FERRO_SEC_EBUSY;
            }
            let rc = self.enqueue_backlog(req);
            if rc == FERRO_SEC_EBUSY {
                out.action = PD_ACT_BACKLOGGED;
            }
            return rc;
        }

        let mut sflags = 0u8;
        if (req.flags & PD_SUB_F_DIRECT_BATCH) != 0 {
            sflags |= SLOT_F_DIRECT_BATCH;
        }
        if (req.flags & PD_SUB_F_SPLIT_PD0_ZC) != 0 {
            sflags |= SLOT_F_SPLIT_PD0_ZC;
        }
        if (req.flags & PD_SUB_F_USES_BPOOL) != 0 {
            sflags |= SLOT_F_USES_BPOOL;
        }

        let (hw_slot, rel_slot, pd_phys, seq) =
            match self.alloc_slot_internal(req.req_cookie, req.sa_handle, sflags) {
                Ok(v) => v,
                Err(_) => {
                    if (req.flags & PD_SUB_F_DIRECT_BATCH) != 0
                        && (req.flags & PD_SUB_F_MAY_BACKLOG) == 0
                    {
                        self.ring_full_rejects = self.ring_full_rejects.saturating_add(1);
                        return FERRO_SEC_EBUSY;
                    }
                    let rc = self.enqueue_backlog(req);
                    if rc == FERRO_SEC_EBUSY {
                        out.action = PD_ACT_BACKLOGGED;
                    }
                    return rc;
                }
            };

        out.hw_slot = hw_slot;
        out.rel_slot = rel_slot;
        out.pd_phys = pd_phys;
        out.seq = seq;

        if self.can_coalesce_db(req.flags) {
            let pidx = self.pending_db_count as usize;
            if pidx < PD_DB_BATCH_CAPACITY {
                if let Some(p) = self.pending_pd_phys.get_mut(pidx) {
                    *p = pd_phys;
                }
                if let Some(s) = self.pending_hw_slots.get_mut(pidx) {
                    *s = hw_slot;
                }
                self.pending_db_count += 1;
            }

            let hit_watermark = self.pending_db_count >= self.batch_watermark
                || (self.pending_db_count as usize) >= PD_DB_BATCH_CAPACITY;
            let force_flush = (req.flags & PD_SUB_F_FLUSH_DB) != 0;

            out.db_mode = PD_DB_MODE_COALESCED;
            out.db_count = self.pending_db_count;
            if hit_watermark || force_flush {
                out.action = PD_ACT_FLUSH_COALESCED_DB;
            } else {
                out.action = PD_ACT_STAGED_COALESCED;
            }
        } else {
            self.db_single_pulses = self.db_single_pulses.saturating_add(1);
            out.action = PD_ACT_SUBMIT_SINGLE_DB;
            out.db_mode = PD_DB_MODE_SINGLE_PULSE;
            out.db_count = 1;
        }

        if (req.flags & PD_SUB_F_MAY_BACKLOG) != 0 {
            FERRO_SEC_EINPROGRESS
        } else {
            FERRO_SEC_OK
        }
    }

    /// Extracts staged direct-batch descriptors into a single MMIO flush plan
    /// when `force != 0` (idle/poll end) or `pending_db_count >= batch_watermark`.
    pub fn flush_doorbell(&mut self, force: bool, out: &mut FerroSecDbFlushPlan) -> i32 {
        out.mode = PD_DB_MODE_NONE;
        out.queue_id = self.queue_id;
        out.dir = self.dir;
        out._pad0 = 0;
        out.count = 0;
        out._pad1 = 0;
        out.fifo_push_off = fifo_push_offset(self.queue_id, self.dir);
        out.db_reg_off = doorbell_reg_offset(self.queue_id, self.dir);

        let n = self.pending_db_count;
        if n == 0 {
            return FERRO_SEC_OK;
        }
        let hit_wm = n >= self.batch_watermark || (n as usize) >= PD_DB_BATCH_CAPACITY;
        if !force && !hit_wm {
            return FERRO_SEC_OK;
        }

        let copy_n = if (n as usize) > PD_DB_BATCH_CAPACITY {
            PD_DB_BATCH_CAPACITY
        } else {
            n as usize
        };
        let mut i = 0usize;
        while i < copy_n {
            if let (Some(dst_p), Some(&src_p)) =
                (out.pd_phys.get_mut(i), self.pending_pd_phys.get(i))
            {
                *dst_p = src_p;
            }
            if let (Some(dst_s), Some(&src_s)) =
                (out.hw_slots.get_mut(i), self.pending_hw_slots.get(i))
            {
                *dst_s = src_s;
            }
            i += 1;
        }

        self.pending_db_count = 0;
        out.count = copy_n as u16;
        if self.db_batch_ok != 0 && self.mux_active == 0 && copy_n > 1 {
            out.mode = PD_DB_MODE_COALESCED;
            self.db_coalesced_flushes = self.db_coalesced_flushes.saturating_add(1);
            if force && !hit_wm {
                self.db_idle_flushes = self.db_idle_flushes.saturating_add(1);
            }
        } else {
            out.mode = PD_DB_MODE_SINGLE_PULSE;
            self.db_single_pulses = self.db_single_pulses.saturating_add(copy_n as u64);
            if force && !hit_wm {
                self.db_idle_flushes = self.db_idle_flushes.saturating_add(1);
            }
        }

        FERRO_SEC_OK
    }

    /// Validates a hardware FIFO completion `pd_phys` and PD status word, checks
    /// address window, split-PD0 direction bounds, occupancy bitmap, and
    /// completion sequence ordering, then returns the slot to the free ring.
    pub fn complete(
        &mut self,
        pd_phys: u32,
        raw_pd_status: u16,
        out: &mut FerroSecPdCompletion,
    ) -> i32 {
        *out = FerroSecPdCompletion {
            req_cookie: 0,
            sa_handle: 0,
            status: FERRO_SEC_ESTALE,
            seq: 0,
            hw_slot: 0,
            rel_slot: 0,
            out_of_order: 0,
            slot_flags: 0,
            _pad: [0; 2],
        };

        // 1. Validate 512 KiB QI address window and 128B descriptor stride alignment.
        let win_base = (self.ring_phys_base >> 16) & ZX_RING_WIN_512K_MASK;
        let pd_win = (pd_phys >> 16) & ZX_RING_WIN_512K_MASK;
        if pd_win != win_base || pd_phys < self.ring_phys_base {
            self.spurious_completions = self.spurious_completions.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }
        let rel_bytes = pd_phys - self.ring_phys_base;
        if (rel_bytes & (ZX_DESC_STRIDE - 1)) != 0 {
            self.spurious_completions = self.spurious_completions.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }

        let hw_slot_u32 = rel_bytes >> 7;
        if hw_slot_u32 >= (ZX_RING_SLOTS as u32) {
            self.spurious_completions = self.spurious_completions.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }
        let hw_slot = hw_slot_u32 as u16;

        // 2. Enforce strict split-PD0 ENC/DEC or PD1 slot boundary.
        let max_hw = self.slot_base.wrapping_add(self.slot_capacity);
        if hw_slot < self.slot_base || hw_slot >= max_hw {
            self.spurious_completions = self.spurious_completions.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }
        let rel = hw_slot - self.slot_base;

        // 3. Reject double/spurious completion via occupancy bitmap.
        if !self.slot_is_used(rel) || self.inflight_count == 0 {
            self.spurious_completions = self.spurious_completions.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }

        let ridx = rel as usize;
        let seq = self.slot_seq.get(ridx).copied().unwrap_or(0);
        let cookie = self.slot_cookie.get(ridx).copied().unwrap_or(0);
        let sa_handle = self.slot_sa_handle.get(ridx).copied().unwrap_or(0);
        let sflags = self.slot_flags.get(ridx).copied().unwrap_or(0);

        // 4. Completion-order verification (wrap-safe monotonic seq32).
        let ooo = if seq == self.expected_complete_seq {
            0u8
        } else {
            self.out_of_order_completions = self.out_of_order_completions.saturating_add(1);
            self.ooo_holes = self.ooo_holes.saturating_add(1);
            1u8
        };

        // 5. Return slot to free ring tail and clear occupancy state.
        self.slot_set_used(rel, false);
        if let Some(s) = self.slot_seq.get_mut(ridx) {
            *s = 0;
        }
        if let Some(c) = self.slot_cookie.get_mut(ridx) {
            *c = 0;
        }
        if let Some(h) = self.slot_sa_handle.get_mut(ridx) {
            *h = 0;
        }
        if let Some(f) = self.slot_flags.get_mut(ridx) {
            *f = 0;
        }

        let tail = self.free_tail as usize;
        if let Some(slot) = self.free_ring.get_mut(tail) {
            *slot = rel;
        }
        self.free_tail = next_idx(self.free_tail, self.slot_capacity);
        self.free_count += 1;
        self.inflight_count -= 1;

        // Advance expected_complete_seq cleanly (O(1) in-order fast path;
        // exact hole-skip recovery when oldest in-flight slot closes an OOO gap).
        if self.inflight_count == 0 {
            self.expected_complete_seq = self.submit_seq;
            self.ooo_holes = 0;
        } else if ooo == 0 {
            if self.ooo_holes == 0 {
                let mut next_exp = self.expected_complete_seq.wrapping_add(1);
                if next_exp == 0 {
                    next_exp = 1;
                }
                self.expected_complete_seq = next_exp;
            } else {
                let mut oldest: Option<u32> = None;
                let mut w_idx = 0usize;
                while w_idx < PD_RING_BITMAP_WORDS {
                    let mut word = self.slot_in_use.get(w_idx).copied().unwrap_or(0);
                    while word != 0 {
                        let bit = word.trailing_zeros() as usize;
                        word &= word - 1;
                        let slot_i = (w_idx << 6) + bit;
                        if let Some(&s) = self.slot_seq.get(slot_i) {
                            if s != 0 {
                                oldest = match oldest {
                                    None => Some(s),
                                    Some(cur) => {
                                        if seq32_after(cur, s) {
                                            Some(s)
                                        } else {
                                            Some(cur)
                                        }
                                    }
                                };
                            }
                        }
                    }
                    w_idx += 1;
                }
                match oldest {
                    Some(min_seq) => {
                        let skipped = min_seq
                            .wrapping_sub(self.expected_complete_seq)
                            .saturating_sub(1);
                        self.ooo_holes = self.ooo_holes.saturating_sub(skipped as u16);
                        self.expected_complete_seq = min_seq;
                    }
                    None => {
                        self.expected_complete_seq = self.submit_seq;
                        self.ooo_holes = 0;
                    }
                }
            }
        }

        let status = decode_pd_status(raw_pd_status);
        self.completed = self.completed.saturating_add(1);
        if status != FERRO_SEC_OK {
            self.errors = self.errors.saturating_add(1);
        }

        out.req_cookie = cookie;
        out.sa_handle = sa_handle;
        out.status = status;
        out.seq = seq;
        out.hw_slot = hw_slot;
        out.rel_slot = rel;
        out.out_of_order = ooo;
        out.slot_flags = sflags;
        FERRO_SEC_OK
    }

    /// Promotes up to `max_items` FIFO entries from backlog into active ring slots.
    pub fn drain_backlog(
        &mut self,
        max_items: u16,
        out_promoted: &mut [FerroSecBacklogPromoted],
    ) -> u16 {
        if self.resetting != 0 || self.backlog_count == 0 || max_items == 0 {
            return 0;
        }

        let limit = if (max_items as usize) < out_promoted.len() {
            max_items as usize
        } else {
            out_promoted.len()
        };

        let mut promoted = 0usize;
        while promoted < limit && self.backlog_count > 0 {
            if self.free_count == 0 || self.inflight_count >= self.effective_max_inflight() {
                break;
            }
            let head = self.backlog_head as usize;
            let entry = match self.backlog_ring.get(head) {
                Some(&e) => e,
                None => break,
            };

            let mut sflags = SLOT_F_FROM_BACKLOG;
            if (entry.flags & PD_SUB_F_DIRECT_BATCH) != 0 {
                sflags |= SLOT_F_DIRECT_BATCH;
            }
            if (entry.flags & PD_SUB_F_SPLIT_PD0_ZC) != 0 {
                sflags |= SLOT_F_SPLIT_PD0_ZC;
            }
            if (entry.flags & PD_SUB_F_USES_BPOOL) != 0 {
                sflags |= SLOT_F_USES_BPOOL;
            }

            let (hw_slot, rel_slot, pd_phys, seq) =
                match self.alloc_slot_internal(entry.req_cookie, entry.sa_handle, sflags) {
                    Ok(v) => v,
                    Err(_) => break,
                };

            self.backlog_head = next_idx(self.backlog_head, PD_BACKLOG_CAPACITY as u16);
            self.backlog_count -= 1;
            self.backlog_promoted = self.backlog_promoted.saturating_add(1);

            if let Some(dst) = out_promoted.get_mut(promoted) {
                *dst = FerroSecBacklogPromoted {
                    entry,
                    pd_phys,
                    seq,
                    hw_slot,
                    rel_slot,
                    _pad: [0; 4],
                };
            }
            promoted += 1;
        }

        promoted as u16
    }

    /// Pops and fails queued backlog entries (e.g., `-ESHUTDOWN` during quiesce/remove).
    pub fn fail_backlog(&mut self, out_failed: &mut [FerroSecBacklogEntry]) -> u16 {
        let mut count = 0usize;
        while count < out_failed.len() && self.backlog_count > 0 {
            let head = self.backlog_head as usize;
            if let (Some(dst), Some(&entry)) =
                (out_failed.get_mut(count), self.backlog_ring.get(head))
            {
                *dst = entry;
            }
            self.backlog_head = next_idx(self.backlog_head, PD_BACKLOG_CAPACITY as u16);
            self.backlog_count -= 1;
            self.backlog_failed = self.backlog_failed.saturating_add(1);
            count += 1;
        }
        count as u16
    }

    /// Reclaims all in-flight slots and discards pending unstaged doorbells during
    /// hardware recovery/quiesce, restoring exact ring-free invariant.
    pub fn reclaim_all(&mut self) -> u16 {
        let mut reclaimed = 0u16;
        let cap = self.slot_capacity;

        let mut rel = 0u16;
        while rel < cap {
            if self.slot_is_used(rel) {
                self.slot_set_used(rel, false);
                let ridx = rel as usize;
                if let Some(s) = self.slot_seq.get_mut(ridx) {
                    *s = 0;
                }
                if let Some(c) = self.slot_cookie.get_mut(ridx) {
                    *c = 0;
                }
                if let Some(h) = self.slot_sa_handle.get_mut(ridx) {
                    *h = 0;
                }
                if let Some(f) = self.slot_flags.get_mut(ridx) {
                    *f = 0;
                }
                reclaimed += 1;
            }
            rel += 1;
        }

        // Rebuild canonical free ring cleanly.
        self.free_head = 0;
        self.free_tail = 0;
        self.free_count = cap;
        self.inflight_count = 0;
        self.pending_db_count = 0;
        self.expected_complete_seq = self.submit_seq;
        self.ooo_holes = 0;

        let mut i = 0u16;
        while i < cap {
            if let Some(slot) = self.free_ring.get_mut(i as usize) {
                *slot = i;
            }
            i += 1;
        }

        reclaimed
    }

    pub fn stats(&self) -> FerroSecPdRingStats {
        FerroSecPdRingStats {
            submitted: self.submitted,
            completed: self.completed,
            errors: self.errors,
            backlogged: self.backlogged,
            backlog_promoted: self.backlog_promoted,
            backlog_failed: self.backlog_failed,
            ring_full_rejects: self.ring_full_rejects,
            db_coalesced_flushes: self.db_coalesced_flushes,
            db_single_pulses: self.db_single_pulses,
            db_idle_flushes: self.db_idle_flushes,
            out_of_order_completions: self.out_of_order_completions,
            spurious_completions: self.spurious_completions,
            ring_wraps: self.ring_wraps,
            inflight_count: self.inflight_count,
            free_count: self.free_count,
            backlog_count: self.backlog_count,
            pending_db_count: self.pending_db_count,
            slot_capacity: self.slot_capacity,
            max_inflight: self.effective_max_inflight(),
            batch_watermark: self.batch_watermark,
            queue_id: self.queue_id,
            dir: self.dir,
            mux_active: self.mux_active,
            db_batch_ok: self.db_batch_ok,
            resetting: self.resetting,
            _pad: [0; 5],
        }
    }
}
