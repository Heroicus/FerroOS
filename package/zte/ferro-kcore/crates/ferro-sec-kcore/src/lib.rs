// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `#![no_std]` ZX279133/ZX279132 BTTL SEC Hardware Crypto & IPsec
//! Kernel Core (`ferro-sec-kcore`).
//!
//! Exports the unified `ferro_sec_*` C-ABI surface declared in
//! `include/ferro_sec_kcore.h`:
//! - `pd_sched`: PD0–PD3 multi-queue descriptor ring state machine, split-PD0
//!   zero-copy classifier (`263`), backlog admission & drain fairness (`261`),
//!   and direct-batch doorbell coalescing (`268`).
//! - `sa_lifecycle`: Hardware SA / session slot allocator with monotonic
//!   `epoch` + refcount UAF fence, 20-algorithm BTTL SEC `[PD | KHB]` encoder,
//!   and explicit volatile key zeroization.
//! - `bpool`: Lazy BPool (`259`/`263`) lifecycle FSM with zero-leak invariants
//!   across OOM, ring-full, and concurrent PD0/PD1 error paths.
//! - `ktls`: TLS 1.2/1.3 AES-GCM & ChaCha20-Poly1305 record framing validator,
//!   nonce/IV + J0 builder, 64-bit sequence-wrap guard, and clean SW fallback.
//!
//! Safety invariants:
//! - Strictly `#![no_std]`, `core`-only, zero external crates, zero heap/alloc.
//! - Zero floating-point (`f32`/`f64`), zero NEON/ARMv8 Crypto intrinsics.
//! - Zero panicking indexing (`arr[i]` forbidden in kernel paths).
//! - All large contexts are caller-allocated and initialized in-place so every
//!   ARM64 function stack frame stays `<= 512 B`.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod bpool;
pub mod ktls;
pub mod pd_sched;
pub mod sa_lifecycle;

use core::mem::{align_of, size_of};
use core::slice;

/// Shared `ferro-sec-kcore` C-ABI contract version.
pub const FERRO_SEC_KCORE_ABI_VERSION: u32 = 1;

/// Linux negative `-errno` status codes (`asm-generic/errno*.h`).
pub const FERRO_SEC_OK: i32 = 0;
pub const FERRO_SEC_EPERM: i32 = -1;
pub const FERRO_SEC_ENOENT: i32 = -2;
pub const FERRO_SEC_EIO: i32 = -5;
pub const FERRO_SEC_EAGAIN: i32 = -11;
pub const FERRO_SEC_ENOMEM: i32 = -12;
pub const FERRO_SEC_EBUSY: i32 = -16;
pub const FERRO_SEC_ENODEV: i32 = -19;
pub const FERRO_SEC_EINVAL: i32 = -22;
pub const FERRO_SEC_ENOSPC: i32 = -28;
pub const FERRO_SEC_EBADMSG: i32 = -74;
pub const FERRO_SEC_EOPNOTSUPP: i32 = -95;
pub const FERRO_SEC_ESHUTDOWN: i32 = -108;
pub const FERRO_SEC_ETIMEDOUT: i32 = -110;
pub const FERRO_SEC_EINPROGRESS: i32 = -115;
pub const FERRO_SEC_ESTALE: i32 = -116;
pub const FERRO_SEC_EKEYEXPIRED: i32 = -127;

#[cfg(all(target_os = "none", not(test)))]
extern "C" {
    fn ferro_sec_kcore_panic(line: u32) -> !;
}

#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let line = info.location().map_or(0, |loc| loc.line());
    unsafe { ferro_sec_kcore_panic(line) }
}

// ---------------------------------------------------------------------------
// Compile-time ABI Layout Lockstep Assertions (mirrored in ferro_sec_kcore.h)
// ---------------------------------------------------------------------------

const _: () = {
    assert!(size_of::<pd_sched::FerroSecQueueTopology>() == 48);
    assert!(align_of::<pd_sched::FerroSecQueueTopology>() == 4);

    assert!(size_of::<pd_sched::FerroSecPdRingCfg>() == 20);
    assert!(align_of::<pd_sched::FerroSecPdRingCfg>() == 4);

    assert!(size_of::<pd_sched::FerroSecPdSubmitReq>() == 24);
    assert!(align_of::<pd_sched::FerroSecPdSubmitReq>() == 8);

    assert!(size_of::<pd_sched::FerroSecPdSubmitResult>() == 16);
    assert!(align_of::<pd_sched::FerroSecPdSubmitResult>() == 4);

    assert!(size_of::<pd_sched::FerroSecDbFlushPlan>() == 400);
    assert!(align_of::<pd_sched::FerroSecDbFlushPlan>() == 4);

    assert!(size_of::<pd_sched::FerroSecPdCompletion>() == 32);
    assert!(align_of::<pd_sched::FerroSecPdCompletion>() == 8);

    assert!(size_of::<pd_sched::FerroSecBacklogEntry>() == 24);
    assert!(align_of::<pd_sched::FerroSecBacklogEntry>() == 8);

    assert!(size_of::<pd_sched::FerroSecBacklogPromoted>() == 40);
    assert!(align_of::<pd_sched::FerroSecBacklogPromoted>() == 8);

    assert!(size_of::<pd_sched::FerroSecPdRingStats>() == 128);
    assert!(align_of::<pd_sched::FerroSecPdRingStats>() == 8);

    assert!(size_of::<pd_sched::FerroSecZcInput>() == 56);
    assert!(align_of::<pd_sched::FerroSecZcInput>() == 8);

    assert!(size_of::<pd_sched::FerroSecZcPlan>() == 24);
    assert!(align_of::<pd_sched::FerroSecZcPlan>() == 4);

    assert!(size_of::<sa_lifecycle::FerroSecAlgInfo>() == 12);
    assert!(align_of::<sa_lifecycle::FerroSecAlgInfo>() == 2);

    assert!(size_of::<sa_lifecycle::FerroSecSaAllocReq>() == 152);
    assert!(align_of::<sa_lifecycle::FerroSecSaAllocReq>() == 4);

    assert!(size_of::<sa_lifecycle::FerroSecSaSnap>() == 48);
    assert!(align_of::<sa_lifecycle::FerroSecSaSnap>() == 8);

    assert!(size_of::<sa_lifecycle::FerroSecDescEncodeReq>() == 40);
    assert!(align_of::<sa_lifecycle::FerroSecDescEncodeReq>() == 8);

    assert!(size_of::<bpool::FerroSecBpoolCfg>() == 20);
    assert!(align_of::<bpool::FerroSecBpoolCfg>() == 4);

    assert!(size_of::<bpool::FerroSecBpoolAllocRes>() == 8);
    assert!(align_of::<bpool::FerroSecBpoolAllocRes>() == 4);

    assert!(size_of::<bpool::FerroSecBpoolTickAction>() == 8);
    assert!(align_of::<bpool::FerroSecBpoolTickAction>() == 4);

    assert!(size_of::<bpool::FerroSecBpoolSnap>() == 88);
    assert!(align_of::<bpool::FerroSecBpoolSnap>() == 8);

    assert!(size_of::<ktls::FerroSecKtlsSeqGuard>() == 32);
    assert!(align_of::<ktls::FerroSecKtlsSeqGuard>() == 8);

    assert!(size_of::<ktls::FerroSecKtlsNonceReq>() == 40);
    assert!(align_of::<ktls::FerroSecKtlsNonceReq>() == 8);

    assert!(size_of::<ktls::FerroSecKtlsRecordReq>() == 56);
    assert!(align_of::<ktls::FerroSecKtlsRecordReq>() == 8);

    assert!(size_of::<ktls::FerroSecKtlsRecordPlan>() == 32);
    assert!(align_of::<ktls::FerroSecKtlsRecordPlan>() == 2);
};

// ============================================================================
// 1. Handshake & Shared Hardware Primitives
// ============================================================================

/// Exported ABI version handshake for `zx279133-ipsec.ko`.
#[no_mangle]
pub extern "C" fn ferro_sec_kcore_abi_version() -> u32 {
    FERRO_SEC_KCORE_ABI_VERSION
}

/// Explicit volatile key/secret buffer zeroization (immune to dead-store elimination).
#[no_mangle]
pub extern "C" fn ferro_sec_volatile_zeroize(buf: *mut u8, len: usize) {
    unsafe {
        sa_lifecycle::volatile_zeroize_raw(buf, len);
    }
}

/// Decodes the big-endian u16 PD completion status word at `PD + 0x1e`.
#[no_mangle]
pub extern "C" fn ferro_sec_decode_pd_status(raw_be_status: u16) -> i32 {
    pd_sched::decode_pd_status(raw_be_status)
}

/// Plans 1Q-Mux / 2Q / 4Q hardware queue configuration and WIN0..WIN3 windows.
#[no_mangle]
pub extern "C" fn ferro_sec_queue_topology_plan(
    hw_queues: u8,
    force_mux_pd0: u8,
    default_qcfg: u32,
    ring_phys: u32,
    out_plan: *mut pd_sched::FerroSecQueueTopology,
) -> i32 {
    if out_plan.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match pd_sched::plan_queue_topology(hw_queues, force_mux_pd0 != 0, default_qcfg, ring_phys) {
        Ok(plan) => {
            unsafe {
                *out_plan = plan;
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

// ============================================================================
// 2. PD0–PD3 Descriptor Ring, Backlog, Direct-Batch Doorbell & Split-PD0 ZC
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_size() -> usize {
    size_of::<pd_sched::FerroSecPdRing>()
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_align() -> usize {
    align_of::<pd_sched::FerroSecPdRing>()
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_init(
    ring: *mut pd_sched::FerroSecPdRing,
    cfg: *const pd_sched::FerroSecPdRingCfg,
) -> i32 {
    if ring.is_null() || cfg.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { pd_sched::FerroSecPdRing::init_in_place(ring, &*cfg) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_set_mode(
    ring: *mut pd_sched::FerroSecPdRing,
    mux_active: u8,
    db_batch_ok: u8,
    batch_watermark: u16,
) -> i32 {
    if ring.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *ring).set_mode(mux_active, db_batch_ok, batch_watermark) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_set_resetting(
    ring: *mut pd_sched::FerroSecPdRing,
    resetting: u8,
) -> i32 {
    if ring.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe {
        (&mut *ring).resetting = if resetting != 0 { 1 } else { 0 };
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_submit(
    ring: *mut pd_sched::FerroSecPdRing,
    req: *const pd_sched::FerroSecPdSubmitReq,
    out_res: *mut pd_sched::FerroSecPdSubmitResult,
) -> i32 {
    if ring.is_null() || req.is_null() || out_res.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *ring).submit(&*req, &mut *out_res) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_flush_db(
    ring: *mut pd_sched::FerroSecPdRing,
    force: u8,
    out_db: *mut pd_sched::FerroSecDbFlushPlan,
) -> i32 {
    if ring.is_null() || out_db.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *ring).flush_doorbell(force != 0, &mut *out_db) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_complete(
    ring: *mut pd_sched::FerroSecPdRing,
    pd_phys: u32,
    raw_pd_status: u16,
    out_comp: *mut pd_sched::FerroSecPdCompletion,
) -> i32 {
    if ring.is_null() || out_comp.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *ring).complete(pd_phys, raw_pd_status, &mut *out_comp) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_drain_backlog(
    ring: *mut pd_sched::FerroSecPdRing,
    max_items: u16,
    out_promoted: *mut pd_sched::FerroSecBacklogPromoted,
    out_count: *mut u16,
) -> i32 {
    if ring.is_null() || out_count.is_null() || (max_items > 0 && out_promoted.is_null()) {
        return FERRO_SEC_EINVAL;
    }
    let slice = if max_items == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(out_promoted, max_items as usize) }
    };
    let n = unsafe { (&mut *ring).drain_backlog(max_items, slice) };
    unsafe {
        *out_count = n;
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_fail_backlog(
    ring: *mut pd_sched::FerroSecPdRing,
    _err_code: i32,
    out_failed: *mut pd_sched::FerroSecBacklogEntry,
    max_out: u16,
    out_count: *mut u16,
) -> i32 {
    if ring.is_null() || out_count.is_null() || (max_out > 0 && out_failed.is_null()) {
        return FERRO_SEC_EINVAL;
    }
    let slice = if max_out == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(out_failed, max_out as usize) }
    };
    let n = unsafe { (&mut *ring).fail_backlog(slice) };
    unsafe {
        *out_count = n;
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_reclaim_all(
    ring: *mut pd_sched::FerroSecPdRing,
    out_reclaimed: *mut u16,
) -> i32 {
    if ring.is_null() {
        return FERRO_SEC_EINVAL;
    }
    let n = unsafe { (&mut *ring).reclaim_all() };
    if !out_reclaimed.is_null() {
        unsafe {
            *out_reclaimed = n;
        }
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_ring_stats(
    ring: *const pd_sched::FerroSecPdRing,
    out_stats: *mut pd_sched::FerroSecPdRingStats,
) -> i32 {
    if ring.is_null() || out_stats.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe {
        *out_stats = (&*ring).stats();
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_fair_drain_budget(
    enc_backlog: u16,
    dec_backlog: u16,
    total_budget: u16,
    last_favored_dir: u8,
    out_enc: *mut u16,
    out_dec: *mut u16,
    out_next_favored: *mut u8,
) -> i32 {
    if out_enc.is_null() || out_dec.is_null() || out_next_favored.is_null() {
        return FERRO_SEC_EINVAL;
    }
    let (e, d, next) = pd_sched::compute_fair_drain_budget(
        enc_backlog,
        dec_backlog,
        total_budget,
        last_favored_dir,
    );
    unsafe {
        *out_enc = e;
        *out_dec = d;
        *out_next_favored = next;
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_pd_classify_zc(
    input: *const pd_sched::FerroSecZcInput,
    out_plan: *mut pd_sched::FerroSecZcPlan,
) -> i32 {
    if input.is_null() || out_plan.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match pd_sched::classify_zc_path(unsafe { &*input }) {
        Ok(plan) => {
            unsafe {
                *out_plan = plan;
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

// ============================================================================
// 3. Hardware SA / Session Lifecycle & 20-Algorithm Descriptor Encoder
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_sec_sa_table_size() -> usize {
    size_of::<sa_lifecycle::FerroSecSaTable>()
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_table_align() -> usize {
    align_of::<sa_lifecycle::FerroSecSaTable>()
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_table_init(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    ring_phys: u32,
) -> i32 {
    if tbl.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { sa_lifecycle::FerroSecSaTable::init_in_place(tbl, ring_phys) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_alg_info(
    alg_id: u8,
    out_info: *mut sa_lifecycle::FerroSecAlgInfo,
) -> i32 {
    if out_info.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match sa_lifecycle::alg_info(alg_id) {
        Some(info) => {
            unsafe {
                *out_info = info;
            }
            FERRO_SEC_OK
        }
        None => FERRO_SEC_EOPNOTSUPP,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_alloc(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    req: *const sa_lifecycle::FerroSecSaAllocReq,
    out_handle: *mut u64,
    out_cstat_enc_phys: *mut u32,
    out_cstat_dec_phys: *mut u32,
) -> i32 {
    if tbl.is_null() || req.is_null() || out_handle.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *tbl).alloc(&*req) } {
        Ok((h, enc_p, dec_p)) => {
            unsafe {
                *out_handle = h;
                if !out_cstat_enc_phys.is_null() {
                    *out_cstat_enc_phys = enc_p;
                }
                if !out_cstat_dec_phys.is_null() {
                    *out_cstat_dec_phys = dec_p;
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_acquire(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    handle: u64,
) -> i32 {
    if tbl.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *tbl).acquire(handle) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_release(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    handle: u64,
    out_freed: *mut u8,
) -> i32 {
    if tbl.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *tbl).release(handle) } {
        Ok(freed) => {
            if !out_freed.is_null() {
                unsafe {
                    *out_freed = if freed { 1 } else { 0 };
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_revoke(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    handle: u64,
    out_freed_now: *mut u8,
) -> i32 {
    if tbl.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *tbl).revoke(handle) } {
        Ok(freed) => {
            if !out_freed_now.is_null() {
                unsafe {
                    *out_freed_now = if freed { 1 } else { 0 };
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_rekey(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    old_handle: u64,
    new_req: *const sa_lifecycle::FerroSecSaAllocReq,
    out_new_handle: *mut u64,
    out_old_freed_now: *mut u8,
) -> i32 {
    if tbl.is_null() || new_req.is_null() || out_new_handle.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *tbl).rekey(old_handle, &*new_req) } {
        Ok((new_h, freed)) => {
            unsafe {
                *out_new_handle = new_h;
                if !out_old_freed_now.is_null() {
                    *out_old_freed_now = if freed { 1 } else { 0 };
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_query(
    tbl: *const sa_lifecycle::FerroSecSaTable,
    handle: u64,
    out_snap: *mut sa_lifecycle::FerroSecSaSnap,
) -> i32 {
    if tbl.is_null() || out_snap.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&*tbl).query(handle) } {
        Ok(snap) => {
            unsafe {
                *out_snap = snap;
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_encode_desc(
    tbl: *const sa_lifecycle::FerroSecSaTable,
    req: *const sa_lifecycle::FerroSecDescEncodeReq,
    out_desc128: *mut u8,
) -> i32 {
    if tbl.is_null() || req.is_null() || out_desc128.is_null() {
        return FERRO_SEC_EINVAL;
    }
    let out_arr = unsafe { &mut *(out_desc128 as *mut [u8; 128]) };
    unsafe { (&*tbl).encode_desc(&*req, out_arr) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_sa_table_teardown(
    tbl: *mut sa_lifecycle::FerroSecSaTable,
    out_wiped: *mut u16,
) -> i32 {
    if tbl.is_null() {
        return FERRO_SEC_EINVAL;
    }
    let wiped = unsafe { (&mut *tbl).teardown_all() };
    if !out_wiped.is_null() {
        unsafe {
            *out_wiped = wiped;
        }
    }
    FERRO_SEC_OK
}

// ============================================================================
// 4. Lazy BPool (`259`/`263`) Lifecycle FSM
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_size() -> usize {
    size_of::<bpool::FerroSecBpool>()
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_align() -> usize {
    align_of::<bpool::FerroSecBpool>()
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_init(
    pool: *mut bpool::FerroSecBpool,
    cfg: *const bpool::FerroSecBpoolCfg,
) -> i32 {
    if pool.is_null() || cfg.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { bpool::FerroSecBpool::init_in_place(pool, &*cfg) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_begin_alloc(
    pool: *mut bpool::FerroSecBpool,
    now_ms: u64,
    ignore_cooldown: u8,
    out_target_slots: *mut u16,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *pool).begin_alloc(now_ms, ignore_cooldown != 0) } {
        Ok(target) => {
            if !out_target_slots.is_null() {
                unsafe {
                    *out_target_slots = target;
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_commit_alloc(
    pool: *mut bpool::FerroSecBpool,
    built_slots: u16,
    now_ms: u64,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).commit_alloc(built_slots, now_ms) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_alloc_slot(
    pool: *mut bpool::FerroSecBpool,
    owner: u8,
    may_sleep: u8,
    now_ms: u64,
    out_res: *mut bpool::FerroSecBpoolAllocRes,
) -> i32 {
    if pool.is_null() || out_res.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).alloc_slot(owner, may_sleep != 0, now_ms, &mut *out_res) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_free_slot(
    pool: *mut bpool::FerroSecBpool,
    slot_idx: u16,
    token: u32,
    now_ms: u64,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).free_slot(slot_idx, token, now_ms) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_free_batch(
    pool: *mut bpool::FerroSecBpool,
    slot_ids: *const u16,
    tokens: *const u32,
    count: u16,
    now_ms: u64,
    out_freed: *mut u16,
) -> i32 {
    if pool.is_null() || (count > 0 && (slot_ids.is_null() || tokens.is_null())) {
        return FERRO_SEC_EINVAL;
    }
    let freed = if count == 0 {
        0
    } else {
        let ids = unsafe { slice::from_raw_parts(slot_ids, count as usize) };
        let toks = unsafe { slice::from_raw_parts(tokens, count as usize) };
        unsafe { (&mut *pool).free_batch(ids, toks, now_ms) }
    };
    if !out_freed.is_null() {
        unsafe {
            *out_freed = freed;
        }
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_commit_burst(
    pool: *mut bpool::FerroSecBpool,
    added_slots: u16,
    now_ms: u64,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).commit_burst(added_slots, now_ms) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_tick(
    pool: *mut bpool::FerroSecBpool,
    now_ms: u64,
    out_action: *mut bpool::FerroSecBpoolTickAction,
) -> i32 {
    if pool.is_null() || out_action.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe {
        *out_action = (&mut *pool).tick(now_ms);
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_commit_shrink(
    pool: *mut bpool::FerroSecBpool,
    new_total_slots: u16,
    now_ms: u64,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).commit_shrink(new_total_slots, now_ms) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_set_gcm_tfms(
    pool: *mut bpool::FerroSecBpool,
    active_tfms: u32,
    now_ms: u64,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe {
        (&mut *pool).set_active_gcm_tfms(active_tfms, now_ms);
    }
    FERRO_SEC_OK
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_begin_release(
    pool: *mut bpool::FerroSecBpool,
    now_ms: u64,
    force: u8,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).begin_release(now_ms, force != 0) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_finish_release(pool: *mut bpool::FerroSecBpool) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).finish_release() }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_begin_teardown(pool: *mut bpool::FerroSecBpool) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *pool).begin_teardown() }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_reclaim_owner(
    pool: *mut bpool::FerroSecBpool,
    owner: u8,
    now_ms: u64,
    out_reclaimed: *mut u16,
) -> i32 {
    if pool.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *pool).reclaim_owner(owner, now_ms) } {
        Ok(n) => {
            if !out_reclaimed.is_null() {
                unsafe {
                    *out_reclaimed = n;
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_bpool_audit(
    pool: *const bpool::FerroSecBpool,
    out_snap: *mut bpool::FerroSecBpoolSnap,
) -> i32 {
    if pool.is_null() || out_snap.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe {
        *out_snap = (&*pool).audit();
    }
    FERRO_SEC_OK
}

// ============================================================================
// 5. kTLS (`258`) Record Framing, Nonce/IV, Sequence Guard & SW Fallback
// ============================================================================

#[no_mangle]
pub extern "C" fn ferro_sec_ktls_seq_init(
    guard: *mut ktls::FerroSecKtlsSeqGuard,
    initial_seq: u64,
    hard_limit: u64,
    rekey_warn_limit: u64,
) -> i32 {
    if guard.is_null() {
        return FERRO_SEC_EINVAL;
    }
    unsafe { (&mut *guard).init(initial_seq, hard_limit, rekey_warn_limit) }
}

#[no_mangle]
pub extern "C" fn ferro_sec_ktls_seq_advance(
    guard: *mut ktls::FerroSecKtlsSeqGuard,
    out_seq: *mut u64,
    out_rekey_warn: *mut u8,
) -> i32 {
    if guard.is_null() || out_seq.is_null() {
        return FERRO_SEC_EINVAL;
    }
    match unsafe { (&mut *guard).advance() } {
        Ok((seq, warn)) => {
            unsafe {
                *out_seq = seq;
                if !out_rekey_warn.is_null() {
                    *out_rekey_warn = if warn { 1 } else { 0 };
                }
            }
            FERRO_SEC_OK
        }
        Err(e) => e,
    }
}

#[no_mangle]
pub extern "C" fn ferro_sec_ktls_build_nonce(
    req: *const ktls::FerroSecKtlsNonceReq,
    out_nonce12: *mut u8,
    out_j0_16: *mut u8,
) -> i32 {
    if req.is_null() || out_nonce12.is_null() {
        return FERRO_SEC_EINVAL;
    }
    let nonce_arr = unsafe { &mut *(out_nonce12 as *mut [u8; 12]) };
    let j0_opt = if out_j0_16.is_null() {
        None
    } else {
        Some(unsafe { &mut *(out_j0_16 as *mut [u8; 16]) })
    };
    ktls::build_nonce(unsafe { &*req }, nonce_arr, j0_opt)
}

#[no_mangle]
pub extern "C" fn ferro_sec_ktls_plan_record(
    req: *const ktls::FerroSecKtlsRecordReq,
    out_plan: *mut ktls::FerroSecKtlsRecordPlan,
) -> i32 {
    if req.is_null() || out_plan.is_null() {
        return FERRO_SEC_EINVAL;
    }
    ktls::plan_record(unsafe { &*req }, unsafe { &mut *out_plan })
}

// ============================================================================
// Unit, Property & Fault-Injection Test Suite
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::MaybeUninit;
    use std::boxed::Box;
    use std::vec::Vec;

    use bpool::*;
    use ktls::*;
    use pd_sched::*;
    use sa_lifecycle::*;

    fn new_pd_ring(cfg: &FerroSecPdRingCfg) -> Box<FerroSecPdRing> {
        let mut boxed = Box::<FerroSecPdRing>::new_uninit();
        let rc = unsafe { FerroSecPdRing::init_in_place(boxed.as_mut_ptr(), cfg) };
        assert_eq!(rc, FERRO_SEC_OK);
        unsafe { boxed.assume_init() }
    }

    fn new_sa_table(ring_phys: u32) -> Box<FerroSecSaTable> {
        let mut boxed = Box::<FerroSecSaTable>::new_uninit();
        let rc = unsafe { FerroSecSaTable::init_in_place(boxed.as_mut_ptr(), ring_phys) };
        assert_eq!(rc, FERRO_SEC_OK);
        unsafe { boxed.assume_init() }
    }

    fn new_bpool(cfg: &FerroSecBpoolCfg) -> Box<FerroSecBpool> {
        let mut boxed = Box::<FerroSecBpool>::new_uninit();
        let rc = unsafe { FerroSecBpool::init_in_place(boxed.as_mut_ptr(), cfg) };
        assert_eq!(rc, FERRO_SEC_OK);
        unsafe { boxed.assume_init() }
    }

    fn make_sa_req(alg_id: u8, cklen: u8, aklen: u8, spi: u32) -> FerroSecSaAllocReq {
        let mut req = FerroSecSaAllocReq {
            alg_id,
            dir: SA_DIR_BIDIR,
            cipher_key_len: cklen,
            auth_key_len: aklen,
            icv_len: 0,
            key_id: 0,
            _pad: 0,
            spi,
            owner_tag: 0x1001,
            cipher_key: [0u8; SA_MAX_CIPHER_KEY],
            dec_key: [0u8; SA_MAX_CIPHER_KEY],
            auth_key: [0u8; SA_MAX_AUTH_KEY],
            salt: [0x11, 0x22, 0x33, 0x44],
            _pad2: 0,
        };
        for i in 0..(cklen as usize) {
            req.cipher_key[i] = (0xa0u8).wrapping_add(i as u8);
            req.dec_key[i] = (0x50u8).wrapping_add(i as u8);
        }
        for i in 0..(aklen as usize) {
            req.auth_key[i] = (0xc0u8).wrapping_add(i as u8);
        }
        req
    }

    #[test]
    fn abi_version_status_decode_and_queue_topology() {
        assert_eq!(ferro_sec_kcore_abi_version(), 1);
        assert_eq!(ferro_sec_decode_pd_status(0xffff), FERRO_SEC_OK);
        assert_eq!(ferro_sec_decode_pd_status(0x0102), FERRO_SEC_EBADMSG);
        assert_eq!(ferro_sec_decode_pd_status(0x1102), FERRO_SEC_EBADMSG);
        assert_eq!(ferro_sec_decode_pd_status(0x1234), FERRO_SEC_EIO);

        // 2Q dedicated mode (CPU_NUM=2, QCFG=0x14, RAM_GAP=0x3f8)
        let mut topo = MaybeUninit::<FerroSecQueueTopology>::uninit();
        let rc = ferro_sec_queue_topology_plan(2, 0, 0xdeadbeef, 0x9d50_0000, topo.as_mut_ptr());
        assert_eq!(rc, FERRO_SEC_OK);
        let topo = unsafe { topo.assume_init() };
        assert_eq!(topo.mode, PD_TOPO_2Q_DEDICATED);
        assert_eq!(topo.cpu_num, 2);
        assert_eq!(topo.queue_cfg_reg, ZX_CTRL_QUEUE_CFG_2Q);
        assert_eq!(topo.ram_gap_reg, ZX_CTRL_RAM_GAP_2Q as u32);
        assert_eq!(topo.win_base, [0x9d50, 0x9d50, 0, 0]);
        assert_eq!(topo.win_mask, [0xfff8, 0xfff8, 0xffff, 0xffff]);

        // 4Q dedicated mode preserves default_qcfg
        let mut topo4 = MaybeUninit::<FerroSecQueueTopology>::uninit();
        assert_eq!(
            ferro_sec_queue_topology_plan(4, 0, 0x5a5a, 0x9d50_0000, topo4.as_mut_ptr()),
            FERRO_SEC_OK
        );
        let topo4 = unsafe { topo4.assume_init() };
        assert_eq!(topo4.mode, PD_TOPO_4Q_DEDICATED);
        assert_eq!(topo4.queue_cfg_reg, 0x5a5a);
        assert_eq!(topo4.ram_gap_reg, ZX_CTRL_RAM_GAP_4Q as u32);
        assert_eq!(topo4.win_mask, [0xfff8, 0xfff8, 0xfff8, 0xfff8]);

        // 1Q-Mux forced
        let mut topo1 = MaybeUninit::<FerroSecQueueTopology>::uninit();
        assert_eq!(
            ferro_sec_queue_topology_plan(2, 1, 0x77, 0x9d50_0000, topo1.as_mut_ptr()),
            FERRO_SEC_OK
        );
        let mut topo1 = unsafe { topo1.assume_init() };
        assert_eq!(topo1.mode, PD_TOPO_1Q_MUX);
        assert_eq!(topo1.pd0_mux_active, 1);
        assert_eq!(topo1.pd0_max_inflight, ZX_MUX_FIFO_SHARE);

        // Unaligned ring_phys rejected
        assert_eq!(
            ferro_sec_queue_topology_plan(2, 0, 0, 0x9d50_1000, &mut topo1),
            FERRO_SEC_EINVAL
        );
    }

    #[test]
    fn sa_rekey_teardown_and_delayed_irq_uaf_fence() {
        let mut tbl = new_sa_table(0x9d50_0000);
        let req1 = make_sa_req(SA_ALG_AES_128_GCM, 16, 0, 0x1111_2222);

        let (h1, enc_p1, dec_p1) = tbl.alloc(&req1).expect("alloc h1");
        let (ep1, slot1) = unpack_sa_handle(h1);
        assert_eq!(ep1, 1);
        assert_eq!(slot1, 0);
        assert_eq!(enc_p1, 0x9d50_0000 + ZX_CTX_STATIC_OFFSET + 2048 * ZX_CTX_STATIC_SIZE);
        assert_eq!(dec_p1, enc_p1 + ZX_CTX_STATIC_SIZE);

        // Acquire 3 in-flight hardware descriptor refs.
        assert_eq!(tbl.acquire(h1), FERRO_SEC_OK);
        assert_eq!(tbl.acquire(h1), FERRO_SEC_OK);
        assert_eq!(tbl.acquire(h1), FERRO_SEC_OK);
        assert_eq!(tbl.query(h1).unwrap().refcnt, 4);

        // Concurrent make-before-break rekey while 3 IRQs are still in-flight!
        let req2 = make_sa_req(SA_ALG_AES_256_GCM, 32, 0, 0x3333_4444);
        let (h2, old_freed_now) = tbl.rekey(h1, &req2).expect("rekey h1 -> h2");
        assert!(!old_freed_now, "old SA must remain alive for in-flight IRQs");
        assert_ne!(unpack_sa_handle(h2).1, slot1);
        assert!(unpack_sa_handle(h2).0 > ep1);

        // Old handle is REVOKING: new submissions MUST be fenced with -ESTALE!
        assert_eq!(tbl.acquire(h1), FERRO_SEC_ESTALE);
        assert_eq!(tbl.revoke(h1), Err(FERRO_SEC_ESTALE));
        assert_eq!(tbl.query(h1).unwrap().state, SA_STATE_REVOKING);
        assert_eq!(tbl.query(h1).unwrap().refcnt, 3);

        // Delayed IRQ completions #1 and #2: keys stay intact until last IRQ!
        assert_eq!(tbl.release(h1), Ok(false));
        assert_eq!(tbl.release(h1), Ok(false));
        assert_ne!(tbl.slots[slot1 as usize].enc_key[0], 0);

        // Final delayed IRQ #3 drops refcnt to 0 -> volatile zeroization + epoch bump!
        assert_eq!(tbl.release(h1), Ok(true));
        assert_eq!(tbl.slots[slot1 as usize].state, SA_STATE_FREE);
        assert_eq!(tbl.slots[slot1 as usize].refcnt, 0);
        assert!(tbl.slots[slot1 as usize].enc_key.iter().all(|&b| b == 0));
        assert!(tbl.slots[slot1 as usize].dec_key.iter().all(|&b| b == 0));
        assert!(tbl.slots[slot1 as usize].auth_key.iter().all(|&b| b == 0));
        assert!(tbl.slots[slot1 as usize].salt.iter().all(|&b| b == 0));

        // Duplicate late IRQ with old handle MUST be rejected (no double-free / UAF)!
        assert_eq!(tbl.release(h1), Err(FERRO_SEC_ESTALE));

        // Exhaust and reuse slot 0: old handle h1 STILL rejected even while slot 0 is ACTIVE!
        tbl.alloc_cursor = 0;
        let (h3, _, _) = tbl.alloc(&req1).expect("reuse slot 0");
        assert_eq!(unpack_sa_handle(h3).1, 0);
        assert_ne!(unpack_sa_handle(h3).0, ep1);
        assert_eq!(tbl.acquire(h1), FERRO_SEC_ESTALE);
        assert_eq!(tbl.release(h1), Err(FERRO_SEC_ESTALE));
        assert_eq!(tbl.acquire(h3), FERRO_SEC_OK);

        // Teardown wipes all remaining live slots with volatile zeroize.
        let wiped = tbl.teardown_all();
        assert_eq!(wiped, 2); // h2 and h3
        assert_eq!(tbl.active_count, 0);
        assert_eq!(tbl.revoking_count, 0);
        for slot in tbl.slots.iter() {
            assert!(slot.enc_key.iter().all(|&b| b == 0));
            assert!(slot.auth_key.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn all_20_algorithms_descriptor_bit_layout() {
        let mut tbl = new_sa_table(0x9d50_0000);

        let cases: [(u8, u8, u8, bool); 20] = [
            (SA_ALG_AES_128_GCM, 16, 0, true),
            (SA_ALG_AES_192_GCM, 24, 0, true),
            (SA_ALG_AES_256_GCM, 32, 0, true),
            (SA_ALG_AES_128_CBC, 16, 0, true),
            (SA_ALG_AES_192_CBC, 24, 0, true),
            (SA_ALG_AES_256_CBC, 32, 0, true),
            (SA_ALG_AES_128_CTR, 16, 0, true),
            (SA_ALG_AES_192_CTR, 24, 0, true),
            (SA_ALG_AES_256_CTR, 32, 0, true),
            (SA_ALG_CHACHA20_POLY1305, 32, 0, false),
            (SA_ALG_SHA1, 0, 0, true),
            (SA_ALG_SHA256, 0, 0, true),
            (SA_ALG_SHA512, 0, 0, true),
            (SA_ALG_HMAC_SHA1, 0, 20, true),
            (SA_ALG_HMAC_SHA224, 0, 28, true),
            (SA_ALG_HMAC_SHA256, 0, 32, true),
            (SA_ALG_HMAC_SHA384, 0, 48, true),
            (SA_ALG_HMAC_SHA512, 0, 64, true),
            (SA_ALG_AUTHENC_HMAC_SHA1_AES_CBC, 16, 20, true),
            (SA_ALG_AUTHENC_HMAC_SHA256_AES_CBC, 32, 32, true),
        ];

        for &(alg_id, cklen, aklen, hw_native) in cases.iter() {
            let info = alg_info(alg_id).expect("alg info exists");
            assert_eq!(info.alg_id, alg_id);

            let req = make_sa_req(alg_id, cklen, aklen, 0x5000 + alg_id as u32);
            let (h, enc_p, dec_p) = tbl.alloc(&req).expect("alloc SA");
            let mut desc = [0xaa; 128];

            let enc_req = FerroSecDescEncodeReq {
                sa_handle: h,
                hw_slot: 7,
                plain_len: 64,
                aad_len: if (info.flags & SA_ALG_F_AEAD) != 0 { 16 } else { 0 },
                icv_len: info.icv_len as u16,
                dir: PD_DIR_ENC,
                _pad: [0; 3],
                flags: if info.hw_cipher_id == ZX_CIPHER_AES_GCM {
                    SA_DESC_F_INLINE_AAD
                } else {
                    0
                },
                src_phys: 0x8000_1000,
                src2_phys: 0x8000_2000,
                dst_phys: 0x8000_3000,
                cstat_override_phys: 0,
            };

            let rc = tbl.encode_desc(&enc_req, &mut desc);
            if !hw_native {
                assert_eq!(rc, FERRO_SEC_EOPNOTSUPP);
                assert_eq!(tbl.revoke(h), Ok(true));
                continue;
            }
            assert_eq!(rc, FERRO_SEC_OK);

            // Verify PD header big-endian KHB pointer & direction.
            let expected_pd_phys = 0x9d50_0000u32 + 7 * ZX_DESC_STRIDE;
            let got_khb_ptr = u32::from_be_bytes([desc[0x24], desc[0x25], desc[0x26], desc[0x27]]);
            assert_eq!(got_khb_ptr, expected_pd_phys + ZX_PD_SIZE);
            assert_eq!(u16::from_be_bytes([desc[0x38], desc[0x39]]), 0);

            // Verify KHB algorithm bytes match zx279133-ipsec.c bit layout.
            let khb = &desc[64..128];
            assert_eq!(khb[0x01], info.hw_cipher_id);
            assert_eq!(khb[0x02], info.hw_auth_id);
            assert_eq!(khb[0x05], cklen);
            assert_eq!(khb[0x06], aklen);
            assert_eq!(
                u32::from_be_bytes([khb[0x30], khb[0x31], khb[0x32], khb[0x33]]),
                enc_p
            );
            assert_eq!(
                u32::from_be_bytes([khb[0x38], khb[0x39], khb[0x3a], khb[0x3b]]),
                0x8000_3000
            );

            if info.hw_cipher_id == ZX_CIPHER_AES_GCM {
                assert_eq!(khb[0x00], ZX_KHB_CIPHER_ONLY_ENC);
                let expected_aad = 0x9d50_0000 + ZX_CTX_STATIC_OFFSET + 7 * ZX_CTX_STATIC_SIZE + ZX_CTX_AAD_OFFSET;
                assert_eq!(
                    u32::from_be_bytes([khb[0x08], khb[0x09], khb[0x0a], khb[0x0b]]),
                    expected_aad
                );
                assert_eq!(u16::from_be_bytes([khb[0x28], khb[0x29]]), 64); // icv_off = plain_len
            } else if (info.flags & SA_ALG_F_AUTHENC) != 0 {
                assert_eq!(khb[0x00], ZX_KHB_AUTHENC_ENC);
                assert_eq!(u16::from_be_bytes([khb[0x28], khb[0x29]]), 0xffff);
                // Also test DEC path uses dec_p and ZX_KHB_AUTHENC_DEC!
                let mut dec_req = enc_req;
                dec_req.dir = PD_DIR_DEC;
                assert_eq!(tbl.encode_desc(&dec_req, &mut desc), FERRO_SEC_OK);
                assert_eq!(desc[64], ZX_KHB_AUTHENC_DEC);
                assert_eq!(
                    u32::from_be_bytes([desc[64 + 0x30], desc[64 + 0x31], desc[64 + 0x32], desc[64 + 0x33]]),
                    dec_p
                );
                assert_eq!(u16::from_be_bytes([desc[64 + 0x28], desc[64 + 0x29]]), 80); // aad+plain
            } else if (info.flags & SA_ALG_F_HASH_ONLY) != 0 {
                assert_eq!(khb[0x00], ZX_KHB_HASH_ONLY);
                assert_eq!(u16::from_be_bytes([khb[0x2a], khb[0x2b]]), info.icv_len as u16);
            } else if (info.flags & SA_ALG_F_USE_DEC_CSTAT) != 0 {
                // CBC DEC selects reverse key ctxStatic slot.
                let mut dec_req = enc_req;
                dec_req.dir = PD_DIR_DEC;
                assert_eq!(tbl.encode_desc(&dec_req, &mut desc), FERRO_SEC_OK);
                assert_eq!(desc[64], ZX_KHB_CIPHER_ONLY_DEC);
                assert_eq!(
                    u32::from_be_bytes([desc[64 + 0x30], desc[64 + 0x31], desc[64 + 0x32], desc[64 + 0x33]]),
                    dec_p
                );
            }

            assert_eq!(tbl.revoke(h), Ok(true));
        }

        // Invalid algorithm ID returns EOPNOTSUPP.
        assert!(alg_info(0).is_none());
        assert!(alg_info(21).is_none());
    }

    #[test]
    fn volatile_zeroize_clears_key_buffers() {
        for &len in &[0usize, 1, 16, 32, 64, 96, 128] {
            let mut key = std::vec![0x5a; len];
            ferro_sec_volatile_zeroize(key.as_mut_ptr(), len);
            for i in 0..len {
                let b = unsafe { core::ptr::read_volatile(key.as_ptr().add(i)) };
                assert_eq!(b, 0);
            }
        }
        // Null pointer is a safe no-op.
        ferro_sec_volatile_zeroize(core::ptr::null_mut(), 64);
    }

    #[test]
    fn pd0_pd1_10000_op_batch_backlog_and_wrap_stress() {
        // Split-PD0 ENC (0..1024) + DEC (1024..2048) + PD1 (2048..3072)
        let enc_cfg = FerroSecPdRingCfg {
            ring_phys_base: 0x9d50_0000,
            slot_base: ZX_PD0_ENC_BASE,
            slot_capacity: ZX_PD0_DIR_SLOTS,
            max_inflight: 64, // tight watermark to force frequent backlog & wrap!
            batch_watermark: 16,
            backlog_max: 256,
            queue_id: 0,
            dir: PD_DIR_ENC,
            hw_queues: 2,
            mux_active: 0,
            db_batch_ok: 1,
            _pad: 0,
        };
        let dec_cfg = FerroSecPdRingCfg {
            slot_base: ZX_PD0_DEC_BASE,
            dir: PD_DIR_DEC,
            ..enc_cfg
        };
        let pd1_cfg = FerroSecPdRingCfg {
            slot_base: ZX_PD1_BASE,
            slot_capacity: 512,
            max_inflight: 128,
            batch_watermark: 8,
            queue_id: 1,
            dir: PD_DIR_ENC,
            ..enc_cfg
        };

        let mut enc_ring = new_pd_ring(&enc_cfg);
        let mut dec_ring = new_pd_ring(&dec_cfg);
        let mut pd1_ring = new_pd_ring(&pd1_cfg);

        let mut inflight_enc: Vec<(u32, u64)> = Vec::new();
        let mut inflight_dec: Vec<(u32, u64)> = Vec::new();
        let mut inflight_pd1: Vec<(u32, u64)> = Vec::new();
        let mut flush_plan = MaybeUninit::<FerroSecDbFlushPlan>::uninit();

        // 10,000+ operations across PD0 ENC/DEC + PD1 with coalesced doorbells,
        // backlog spillover, OOO completions, and multiple ring wraps!
        let mut total_completed = 0u64;
        for op in 0u64..10_500 {
            let is_direct = (op % 3) != 0;
            let flags = if is_direct {
                PD_SUB_F_DIRECT_BATCH | PD_SUB_F_SPLIT_PD0_ZC
            } else {
                PD_SUB_F_MAY_BACKLOG | PD_SUB_F_USES_BPOOL
            };
            let req = FerroSecPdSubmitReq {
                req_cookie: op + 1,
                sa_handle: pack_sa_handle(1, 0),
                payload_len: 1400,
                flags,
            };

            // PD0 ENC
            let mut res = MaybeUninit::<FerroSecPdSubmitResult>::uninit();
            let rc = enc_ring.submit(&req, unsafe { res.assume_init_mut() });
            let res = unsafe { res.assume_init() };
            if rc == FERRO_SEC_OK || rc == FERRO_SEC_EINPROGRESS {
                assert!(res.hw_slot < ZX_PD0_DEC_BASE);
                inflight_enc.push((res.pd_phys, req.req_cookie));
                if res.action == PD_ACT_FLUSH_COALESCED_DB {
                    assert_eq!(
                        enc_ring.flush_doorbell(false, unsafe { flush_plan.assume_init_mut() }),
                        FERRO_SEC_OK
                    );
                    let fp = unsafe { flush_plan.assume_init_ref() };
                    assert_eq!(fp.mode, PD_DB_MODE_COALESCED);
                    assert_eq!(fp.count, 16);
                }
            } else {
                assert!(rc == FERRO_SEC_EBUSY || rc == FERRO_SEC_ENOSPC);
            }

            // PD0 DEC
            let mut dres = MaybeUninit::<FerroSecPdSubmitResult>::uninit();
            let drc = dec_ring.submit(&req, unsafe { dres.assume_init_mut() });
            let dres = unsafe { dres.assume_init() };
            if drc == FERRO_SEC_OK || drc == FERRO_SEC_EINPROGRESS {
                assert!(dres.hw_slot >= ZX_PD0_DEC_BASE && dres.hw_slot < ZX_PD0_SLOTS);
                inflight_dec.push((dres.pd_phys, req.req_cookie));
                if dres.action == PD_ACT_FLUSH_COALESCED_DB {
                    assert_eq!(
                        dec_ring.flush_doorbell(false, unsafe { flush_plan.assume_init_mut() }),
                        FERRO_SEC_OK
                    );
                }
            }

            // PD1 every 2nd op
            if (op & 1) == 0 {
                let mut p1res = MaybeUninit::<FerroSecPdSubmitResult>::uninit();
                let p1rc = pd1_ring.submit(&req, unsafe { p1res.assume_init_mut() });
                let p1res = unsafe { p1res.assume_init() };
                if p1rc == FERRO_SEC_OK || p1rc == FERRO_SEC_EINPROGRESS {
                    assert!(p1res.hw_slot >= ZX_PD1_BASE);
                    inflight_pd1.push((p1res.pd_phys, req.req_cookie));
                    if p1res.action == PD_ACT_FLUSH_COALESCED_DB {
                        assert_eq!(
                            pd1_ring.flush_doorbell(false, unsafe { flush_plan.assume_init_mut() }),
                            FERRO_SEC_OK
                        );
                    }
                }
            }

            // Periodically drain completions (injecting occasional OOO swap + idle DB flush).
            if inflight_enc.len() >= 48 {
                let _ = enc_ring.flush_doorbell(true, unsafe { flush_plan.assume_init_mut() });
                if inflight_enc.len() >= 2 && (op % 7) == 0 {
                    inflight_enc.swap(0, 1);
                }
                for (pd_phys, exp_cookie) in inflight_enc.drain(..24) {
                    let mut comp = MaybeUninit::<FerroSecPdCompletion>::uninit();
                    let status_word = if (exp_cookie % 251) == 0 { 0x1102 } else { 0xffff };
                    assert_eq!(
                        enc_ring.complete(pd_phys, status_word, unsafe { comp.assume_init_mut() }),
                        FERRO_SEC_OK
                    );
                    let comp = unsafe { comp.assume_init() };
                    assert_eq!(comp.req_cookie, exp_cookie);
                    total_completed += 1;
                }

                // Promote backlogged ENC entries fairly.
                let mut promo = [FerroSecBacklogPromoted {
                    entry: FerroSecBacklogEntry {
                        req_cookie: 0,
                        sa_handle: 0,
                        payload_len: 0,
                        flags: 0,
                    },
                    pd_phys: 0,
                    seq: 0,
                    hw_slot: 0,
                    rel_slot: 0,
                    _pad: [0; 4],
                }; 32];
                let n = enc_ring.drain_backlog(16, &mut promo);
                for item in promo.iter().take(n as usize) {
                    inflight_enc.push((item.pd_phys, item.entry.req_cookie));
                }
            }

            if inflight_dec.len() >= 48 {
                let _ = dec_ring.flush_doorbell(true, unsafe { flush_plan.assume_init_mut() });
                for (pd_phys, exp_cookie) in inflight_dec.drain(..24) {
                    let mut comp = MaybeUninit::<FerroSecPdCompletion>::uninit();
                    assert_eq!(
                        dec_ring.complete(pd_phys, 0xffff, unsafe { comp.assume_init_mut() }),
                        FERRO_SEC_OK
                    );
                    assert_eq!(unsafe { comp.assume_init().req_cookie }, exp_cookie);
                    total_completed += 1;
                }
                let mut promo = [FerroSecBacklogPromoted {
                    entry: FerroSecBacklogEntry {
                        req_cookie: 0,
                        sa_handle: 0,
                        payload_len: 0,
                        flags: 0,
                    },
                    pd_phys: 0,
                    seq: 0,
                    hw_slot: 0,
                    rel_slot: 0,
                    _pad: [0; 4],
                }; 16];
                let n = dec_ring.drain_backlog(16, &mut promo);
                for item in promo.iter().take(n as usize) {
                    inflight_dec.push((item.pd_phys, item.entry.req_cookie));
                }
            }

            if inflight_pd1.len() >= 64 {
                let _ = pd1_ring.flush_doorbell(true, unsafe { flush_plan.assume_init_mut() });
                for (pd_phys, exp_cookie) in inflight_pd1.drain(..32) {
                    let mut comp = MaybeUninit::<FerroSecPdCompletion>::uninit();
                    assert_eq!(
                        pd1_ring.complete(pd_phys, 0xffff, unsafe { comp.assume_init_mut() }),
                        FERRO_SEC_OK
                    );
                    assert_eq!(unsafe { comp.assume_init().req_cookie }, exp_cookie);
                    total_completed += 1;
                }
            }
        }

        // Drain all remaining in-flight & backlog items cleanly!
        let drain_ring = |ring: &mut FerroSecPdRing, queue: &mut Vec<(u32, u64)>| {
            let mut fp = MaybeUninit::<FerroSecDbFlushPlan>::uninit();
            let _ = ring.flush_doorbell(true, unsafe { fp.assume_init_mut() });
            loop {
                for (pd_phys, exp_cookie) in queue.drain(..) {
                    let mut comp = MaybeUninit::<FerroSecPdCompletion>::uninit();
                    assert_eq!(
                        ring.complete(pd_phys, 0xffff, unsafe { comp.assume_init_mut() }),
                        FERRO_SEC_OK
                    );
                    assert_eq!(unsafe { comp.assume_init().req_cookie }, exp_cookie);
                }
                let mut promo = [FerroSecBacklogPromoted {
                    entry: FerroSecBacklogEntry {
                        req_cookie: 0,
                        sa_handle: 0,
                        payload_len: 0,
                        flags: 0,
                    },
                    pd_phys: 0,
                    seq: 0,
                    hw_slot: 0,
                    rel_slot: 0,
                    _pad: [0; 4],
                }; 32];
                let n = ring.drain_backlog(32, &mut promo);
                if n == 0 {
                    break;
                }
                for item in promo.iter().take(n as usize) {
                    queue.push((item.pd_phys, item.entry.req_cookie));
                }
            }
        };

        drain_ring(&mut enc_ring, &mut inflight_enc);
        drain_ring(&mut dec_ring, &mut inflight_dec);
        drain_ring(&mut pd1_ring, &mut inflight_pd1);

        let es = enc_ring.stats();
        let ds = dec_ring.stats();
        let ps = pd1_ring.stats();

        assert!(total_completed >= 15_000);
        assert_eq!(es.inflight_count, 0);
        assert_eq!(es.free_count, ZX_PD0_DIR_SLOTS);
        assert_eq!(es.backlog_count, 0);
        assert!(es.ring_wraps >= 8, "expected multiple ring wraps");
        assert!(es.db_coalesced_flushes > 100);
        assert!(es.out_of_order_completions > 0);
        assert_eq!(ds.inflight_count, 0);
        assert_eq!(ds.free_count, ZX_PD0_DIR_SLOTS);
        assert_eq!(ps.inflight_count, 0);
        assert_eq!(ps.free_count, 512);

        // Cross-direction / spurious completion rejection!
        let mut bad_comp = MaybeUninit::<FerroSecPdCompletion>::uninit();
        let dec_slot_phys = 0x9d50_0000 + (ZX_PD0_DEC_BASE as u32) * ZX_DESC_STRIDE;
        assert_eq!(
            enc_ring.complete(dec_slot_phys, 0xffff, unsafe { bad_comp.assume_init_mut() }),
            FERRO_SEC_ESTALE
        );

        // Fairness budget alternates favor cleanly between ENC and DEC.
        let (b_e1, b_d1, next1) = compute_fair_drain_budget(50, 50, 15, PD_DIR_DEC);
        assert_eq!((b_e1, b_d1, next1), (8, 7, PD_DIR_ENC));
        let (b_e2, b_d2, next2) = compute_fair_drain_budget(50, 50, 15, next1);
        assert_eq!((b_e2, b_d2, next2), (7, 8, PD_DIR_DEC));

        // Reset mode forces MAY_BACKLOG into backlog and non-backlog to -ENOSPC, then fail_backlog drains.
        enc_ring.resetting = 1;
        let bl_req = FerroSecPdSubmitReq {
            req_cookie: 0xfeed,
            sa_handle: 1,
            payload_len: 128,
            flags: PD_SUB_F_MAY_BACKLOG,
        };
        let mut r = MaybeUninit::<FerroSecPdSubmitResult>::uninit();
        assert_eq!(enc_ring.submit(&bl_req, unsafe { r.assume_init_mut() }), FERRO_SEC_EBUSY);
        let nobl_req = FerroSecPdSubmitReq { flags: 0, ..bl_req };
        assert_eq!(enc_ring.submit(&nobl_req, unsafe { r.assume_init_mut() }), FERRO_SEC_ENOSPC);
        let mut failed = [FerroSecBacklogEntry {
            req_cookie: 0,
            sa_handle: 0,
            payload_len: 0,
            flags: 0,
        }; 4];
        assert_eq!(enc_ring.fail_backlog(&mut failed), 1);
        assert_eq!(failed[0].req_cookie, 0xfeed);
    }

    #[test]
    fn split_pd0_zc_cacheline_safety() {
        // kTLS sk_page_frag packed at unaligned +5 offset: MUST NOT take direct DMA_FROM_DEVICE!
        let ktls_unaligned = FerroSecZcInput {
            full_va: 0xffff_0000_0001_0005,
            src_va: 0xffff_0000_0001_0005,
            dst_va: 0xffff_0000_0001_0005,
            pay_in_len: 16384,
            pay_out_len: 16400,
            total_span: 16405,
            aad_len: 5,
            dcache_line: 64,
            dir: PD_DIR_ENC,
            is_rfc4106: 0,
            same_src_dst: 1,
            hw_unaligned_dma_ok: 1,
            gcm_dual_dma_ok: 1,
            gcm_ring_aad_ok: 1,
            bpool_ready: 1,
            _pad: [0; 5],
        };
        let plan = classify_zc_path(&ktls_unaligned).unwrap();
        assert_eq!(plan.path, PD_ZC_PATH_HALF_SRC_ZC);
        assert_eq!(plan.bpool_flags, PD_BPOOL_DST_ONLY);
        assert_eq!(plan.head_pad, 5);
        assert_eq!(plan.sync_bidir_len, 16448); // ALIGN(5 + 16400, 64)

        // XFRM ESP rfc4106 in-place promotes to ZC_INPLACE safely (263).
        let mut esp_inpl = ktls_unaligned;
        esp_inpl.is_rfc4106 = 1;
        esp_inpl.pay_in_len = 1400;
        esp_inpl.pay_out_len = 1416;
        esp_inpl.total_span = 1432;
        let esp_plan = classify_zc_path(&esp_inpl).unwrap();
        assert_eq!(esp_plan.path, PD_ZC_PATH_INPLACE);
        assert_eq!(esp_plan.bpool_flags, PD_BPOOL_NONE);
    }

    #[test]
    fn bpool_lazy_fsm_oom_burst_shrink_zero_leak_property() {
        let cfg = FerroSecBpoolCfg {
            base_slots: 32,
            max_slots: 64,
            burst_high_pct: 75,
            shrink_low_pct: 25,
            enabled: 1,
            dual_dma_ok: 1,
            idle_timeout_ms: 120_000,
            oom_cooldown_ms: 5_000,
            shrink_hyst_ms: 10_000,
        };
        let mut pool = new_bpool(&cfg);

        // Cold boot: UNINIT, 0 bytes allocated, alloc returns INIT_SYNC/INIT_ASYNC hint.
        assert_eq!(pool.audit().alloc_bytes, 0);
        let mut ares = MaybeUninit::<FerroSecBpoolAllocRes>::uninit();
        assert_eq!(
            pool.alloc_slot(BPOOL_OWNER_PD0_ENC, true, 1_000, unsafe { ares.assume_init_mut() }),
            FERRO_SEC_ENOSPC
        );
        assert_eq!(unsafe { ares.assume_init().action_hint }, BPOOL_ACT_INIT_SYNC);

        // Lazy init OOM rollback + 5s cooldown enforcement.
        assert_eq!(pool.begin_alloc(1_000, false), Ok(32));
        assert_eq!(pool.commit_alloc(8, 1_000), FERRO_SEC_ENOMEM); // < 16 min -> OOM rollback
        assert_eq!(pool.state, BPOOL_STATE_UNINIT);
        assert_eq!(pool.begin_alloc(3_000, false), Err(FERRO_SEC_ENOMEM)); // still in 5s cooldown

        // Retry after 5s cooldown succeeds -> ACTIVE (32 slots).
        assert_eq!(pool.begin_alloc(6_500, false), Ok(32));
        assert_eq!(pool.commit_alloc(32, 6_500), FERRO_SEC_OK);
        assert_eq!(pool.state, BPOOL_STATE_ACTIVE);
        assert_eq!(pool.audit().invariants_ok, 1);

        // Push utilization to 75% (24/32) -> triggers EXPAND_BURST hint!
        let mut held: Vec<(u16, u32)> = Vec::new();
        let mut saw_burst_hint = false;
        for _ in 0..24 {
            assert_eq!(
                pool.alloc_slot(BPOOL_OWNER_PD0_ENC, false, 7_000, unsafe {
                    ares.assume_init_mut()
                }),
                FERRO_SEC_OK
            );
            let r = unsafe { ares.assume_init() };
            if r.action_hint == BPOOL_ACT_EXPAND_BURST {
                saw_burst_hint = true;
            }
            held.push((r.slot_idx, r.token));
        }
        assert!(saw_burst_hint);

        // Burst expansion OOM leaves pool safely ACTIVE with zero leaked slots.
        assert_eq!(pool.commit_burst(0, 7_100), FERRO_SEC_ENOMEM);
        assert_eq!(pool.audit().invariants_ok, 1);

        // Burst expansion succeeds (+32 slots -> 64 total, BURST state).
        assert_eq!(pool.commit_burst(32, 12_500), FERRO_SEC_OK);
        assert_eq!(pool.state, BPOOL_STATE_BURST);
        assert_eq!(pool.total_slots, 64);
        assert_eq!(pool.audit().invariants_ok, 1);

        // Allocate one upper-half slot (>= 32), then drain below 25% utilization.
        let mut upper_slot = None;
        while held.len() < 40 {
            assert_eq!(
                pool.alloc_slot(BPOOL_OWNER_PD0_DEC, false, 13_000, unsafe {
                    ares.assume_init_mut()
                }),
                FERRO_SEC_OK
            );
            let r = unsafe { ares.assume_init() };
            if r.slot_idx >= 32 && upper_slot.is_none() {
                upper_slot = Some((r.slot_idx, r.token));
            } else {
                held.push((r.slot_idx, r.token));
            }
        }
        // Release all lower slots so only 1 upper slot remains (<= 25% util).
        for (idx, tok) in held.drain(..) {
            assert_eq!(pool.free_slot(idx, tok, 14_000), FERRO_SEC_OK);
        }

        // Hysteresis tick arms at 14_000; before 24_000 it must NOT shrink.
        let t1 = pool.tick(14_000);
        assert_eq!(t1.action, BPOOL_ACT_NONE);
        assert_eq!(pool.tick(20_000).action, BPOOL_ACT_NONE);

        // At 25_000 (>10s hysteresis): enters SHRINKING, but upper slot still busy -> EBUSY!
        let t2 = pool.tick(25_000);
        assert_eq!(t2.state, BPOOL_STATE_SHRINKING);
        assert_eq!(t2.action, BPOOL_ACT_NONE);
        assert_eq!(pool.commit_shrink(32, 25_000), FERRO_SEC_EBUSY);

        // Free upper slot -> tick recommends SHRINK_TO_BASE -> commit_shrink succeeds!
        let (uidx, utok) = upper_slot.unwrap();
        assert_eq!(pool.free_slot(uidx, utok, 26_000), FERRO_SEC_OK);
        assert_eq!(pool.free_slot(uidx, utok, 26_000), FERRO_SEC_ESTALE); // double-free blocked!
        let t3 = pool.tick(26_000);
        assert_eq!(t3.action, BPOOL_ACT_SHRINK_TO_BASE);
        assert_eq!(pool.commit_shrink(32, 26_000), FERRO_SEC_OK);
        assert_eq!(pool.state, BPOOL_STATE_ACTIVE);
        assert_eq!(pool.total_slots, 32);

        // Active GCM TFM suppresses 120s idle reclaim (`263`).
        pool.set_active_gcm_tfms(1, 26_000);
        assert_eq!(pool.tick(200_000).action, BPOOL_ACT_NONE);
        assert_eq!(pool.begin_release(200_000, false), FERRO_SEC_EBUSY);

        // Close last GCM TFM -> idle timer starts at 200_000 -> releases at 320_000!
        pool.set_active_gcm_tfms(0, 200_000);
        assert_eq!(pool.tick(319_999).action, BPOOL_ACT_NONE);
        assert_eq!(pool.tick(320_000).action, BPOOL_ACT_RELEASE_IDLE);
        assert_eq!(pool.begin_release(320_000, false), FERRO_SEC_OK);
        assert_eq!(pool.finish_release(), FERRO_SEC_OK);
        assert_eq!(pool.state, BPOOL_STATE_UNINIT);
        assert_eq!(pool.audit().alloc_bytes, 0);

        // Property / fault-injection test: 5,000 random PD0_ENC/PD0_DEC/PD1 alloc/free/reclaim ops.
        assert_eq!(pool.begin_alloc(400_000, true), Ok(32));
        assert_eq!(pool.commit_alloc(32, 400_000), FERRO_SEC_OK);
        let mut live: Vec<(u16, u32, u8)> = Vec::new();
        let mut seed = 0x1234_5678_9abc_def1u64;
        for step in 0u64..5_000 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            let op = (seed >> 32) % 10;
            let now = 400_000 + step;
            match op {
                0..=4 => {
                    let owner = match (seed >> 16) % 3 {
                        0 => BPOOL_OWNER_PD0_ENC,
                        1 => BPOOL_OWNER_PD0_DEC,
                        _ => BPOOL_OWNER_PD1,
                    };
                    if pool.alloc_slot(owner, false, now, unsafe { ares.assume_init_mut() })
                        == FERRO_SEC_OK
                    {
                        let r = unsafe { ares.assume_init() };
                        live.push((r.slot_idx, r.token, owner));
                    }
                }
                5..=7 => {
                    if !live.is_empty() {
                        let pos = ((seed >> 8) as usize) % live.len();
                        let (idx, tok, _) = live.swap_remove(pos);
                        assert_eq!(pool.free_slot(idx, tok, now), FERRO_SEC_OK);
                        // Inject occasional double-free attempt.
                        if (step % 11) == 0 {
                            assert_eq!(pool.free_slot(idx, tok, now), FERRO_SEC_ESTALE);
                        }
                    }
                }
                8 => {
                    // Simulate PD0/PD1 error-path owner reclaim!
                    let owner = match (seed >> 24) % 3 {
                        0 => BPOOL_OWNER_PD0_ENC,
                        1 => BPOOL_OWNER_PD0_DEC,
                        _ => BPOOL_OWNER_PD1,
                    };
                    let expected = live.iter().filter(|x| x.2 == owner).count() as u16;
                    assert_eq!(pool.reclaim_owner(owner, now), Ok(expected));
                    live.retain(|x| x.2 != owner);
                }
                _ => {
                    // Batch free up to 4 items.
                    let n = core::cmp::min(4, live.len());
                    let mut ids = [0u16; 4];
                    let mut toks = [0u32; 4];
                    for i in 0..n {
                        let (idx, tok, _) = live.pop().unwrap();
                        ids[i] = idx;
                        toks[i] = tok;
                    }
                    assert_eq!(pool.free_batch(&ids[..n], &toks[..n], now), n as u16);
                }
            }
            let snap = pool.audit();
            assert_eq!(snap.invariants_ok, 1, "invariant broken at step {}", step);
            assert_eq!(snap.in_use as usize, live.len());
        }

        // Teardown with live buffers refuses until drained, then succeeds with zero leaks!
        if !live.is_empty() {
            assert_eq!(pool.begin_teardown(), FERRO_SEC_EBUSY);
            let _ = pool.reclaim_owner(BPOOL_OWNER_PD0_ENC, 500_000);
            let _ = pool.reclaim_owner(BPOOL_OWNER_PD0_DEC, 500_000);
            let _ = pool.reclaim_owner(BPOOL_OWNER_PD1, 500_000);
        }
        assert_eq!(pool.begin_teardown(), FERRO_SEC_OK);
        assert_eq!(pool.finish_release(), FERRO_SEC_OK);
        let final_snap = pool.audit();
        assert_eq!(final_snap.invariants_ok, 1);
        assert_eq!(final_snap.in_use, 0);
        assert_eq!(final_snap.total_slots, 0);
    }

    #[test]
    fn ktls_tls12_tls13_framing_nonce_seq_wrap_and_fallback() {
        // 1. Sequence-wrap safety guard MUST block wraparound at u64::MAX!
        let mut guard = MaybeUninit::<FerroSecKtlsSeqGuard>::uninit();
        assert_eq!(
            ferro_sec_ktls_seq_init(guard.as_mut_ptr(), u64::MAX - 2, u64::MAX, u64::MAX - 1),
            FERRO_SEC_OK
        );
        let mut seq = 0u64;
        let mut warn = 0u8;
        assert_eq!(ferro_sec_ktls_seq_advance(guard.as_mut_ptr(), &mut seq, &mut warn), FERRO_SEC_OK);
        assert_eq!(seq, u64::MAX - 2);
        assert_eq!(warn, 1); // next seq reaches warn_limit
        assert_eq!(ferro_sec_ktls_seq_advance(guard.as_mut_ptr(), &mut seq, &mut warn), FERRO_SEC_OK);
        assert_eq!(seq, u64::MAX - 1);
        assert_eq!(warn, 1);
        // Next advance hits hard_limit (u64::MAX) -> MUST fail closed with EKEYEXPIRED!
        assert_eq!(
            ferro_sec_ktls_seq_advance(guard.as_mut_ptr(), &mut seq, &mut warn),
            FERRO_SEC_EKEYEXPIRED
        );
        assert_eq!(
            ferro_sec_ktls_seq_advance(guard.as_mut_ptr(), &mut seq, &mut warn),
            FERRO_SEC_EKEYEXPIRED
        );

        // 2. Nonce & J0 construction: TLS 1.2 AES-GCM (salt || explicit IV)
        let nreq12 = FerroSecKtlsNonceReq {
            seq_num: 0x0102_0304_0506_0708,
            tls_version: KTLS_VER_1_2,
            cipher: KTLS_CIPHER_AES_128_GCM,
            gcm_iv_mode: KTLS_GCM_IV_MODE_J0_16B,
            _pad: 0,
            static_iv: [0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 0, 0, 0, 0, 0],
            explicit_iv: [0; 8],
            use_seq_as_explicit: 1,
            _pad2: [0; 3],
        };
        let mut nonce12 = [0u8; 12];
        let mut j0 = [0u8; 16];
        assert_eq!(
            ferro_sec_ktls_build_nonce(&nreq12, nonce12.as_mut_ptr(), j0.as_mut_ptr()),
            FERRO_SEC_OK
        );
        assert_eq!(
            nonce12,
            [0xca, 0xfe, 0xba, 0xbe, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
        assert_eq!(&j0[12..16], &[0, 0, 0, 1]);

        // 3. Nonce construction: TLS 1.3 ChaCha20-Poly1305 (RFC 8446 §5.3 XOR)
        let nreq13 = FerroSecKtlsNonceReq {
            seq_num: 0x0000_0000_0000_00ff,
            tls_version: KTLS_VER_1_3,
            cipher: KTLS_CIPHER_CHACHA20_POLY1305,
            gcm_iv_mode: KTLS_GCM_IV_MODE_RAW_12B,
            _pad: 0,
            static_iv: [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0],
            explicit_iv: [0; 8],
            use_seq_as_explicit: 0,
            _pad2: [0; 3],
        };
        assert_eq!(
            ferro_sec_ktls_build_nonce(&nreq13, nonce12.as_mut_ptr(), j0.as_mut_ptr()),
            FERRO_SEC_OK
        );
        assert_eq!(
            nonce12,
            [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0x3f]
        );
        assert_eq!(&j0[12..16], &[0, 0, 0, 0]);

        // 4. TLS 1.3 AES-256-GCM TX record plan -> HW offload, 5B outer AAD, +1B inner CT.
        let full_caps = KTLS_HW_CAP_GCM
            | KTLS_HW_CAP_RING_AAD
            | KTLS_HW_CAP_DUAL_DMA
            | KTLS_HW_CAP_UNALIGNED_DMA
            | KTLS_HW_CAP_BPOOL_READY;
        let rec13 = FerroSecKtlsRecordReq {
            seq_num: 42,
            src_va: 0xffff_0000_0010_0000,
            dst_va: 0xffff_0000_0020_0005, // unaligned sk_page_frag dst!
            full_va: 0,
            input_len: 16384,
            min_hw_offload_len: 64,
            hw_caps: full_caps,
            dcache_line: 64,
            tls_version: KTLS_VER_1_3,
            cipher: KTLS_CIPHER_AES_256_GCM,
            dir: PD_DIR_ENC,
            content_type: KTLS_CT_APPLICATION_DATA,
            same_src_dst: 0,
            seq_exhausted: 0,
            gcm_iv_mode: KTLS_GCM_IV_MODE_J0_16B,
        };
        let mut plan = MaybeUninit::<FerroSecKtlsRecordPlan>::uninit();
        assert_eq!(ferro_sec_ktls_plan_record(&rec13, plan.as_mut_ptr()), FERRO_SEC_OK);
        let p = unsafe { plan.assume_init() };
        assert_eq!(p.route, KTLS_ROUTE_HW_OFFLOAD);
        assert_eq!(p.reason, KTLS_REASON_OK_HW);
        assert_eq!(p.aad_len, 5);
        assert_eq!(p.crypt_plain_len, 16385);
        assert_eq!(p.wire_body_len, 16401);
        assert_eq!(&p.aad_bytes[0..5], &[0x17, 0x03, 0x03, 0x40, 0x11]);
        // Unaligned dst MUST use HALF_SRC_ZC + cached bpool dst (never raw DMA_FROM_DEVICE)!
        assert_eq!(p.dma_path, PD_ZC_PATH_HALF_SRC_ZC);
        assert_eq!(p.bpool_flags, PD_BPOOL_DST_ONLY);

        // 5. ChaCha20-Poly1305 cleanly routes to SW fallback with valid TLS 1.2 13B AAD.
        let mut rec_chacha = rec13;
        rec_chacha.tls_version = KTLS_VER_1_2;
        rec_chacha.cipher = KTLS_CIPHER_CHACHA20_POLY1305;
        rec_chacha.input_len = 1024;
        assert_eq!(ferro_sec_ktls_plan_record(&rec_chacha, plan.as_mut_ptr()), FERRO_SEC_OK);
        let pc = unsafe { plan.assume_init() };
        assert_eq!(pc.route, KTLS_ROUTE_SW_FALLBACK);
        assert_eq!(pc.reason, KTLS_REASON_SW_UNSUPPORTED_CIPHER);
        assert_eq!(pc.aad_len, 13);
        assert_eq!(pc.explicit_iv_len, 0);
        assert_eq!(pc.wire_body_len, 1040);
        assert_eq!(pc.aad_bytes[8], KTLS_CT_APPLICATION_DATA);
        assert_eq!(&pc.aad_bytes[9..13], &[0x03, 0x03, 0x04, 0x00]);

        // 6. Max-record-length enforcement & RX underflow rejection!
        let mut too_big = rec13;
        too_big.input_len = KTLS_MAX_PLAINTEXT_LEN + 1;
        assert_eq!(ferro_sec_ktls_plan_record(&too_big, plan.as_mut_ptr()), FERRO_SEC_EINVAL);
        assert_eq!(unsafe { plan.assume_init().reason }, KTLS_REASON_ERR_RECORD_TOO_LARGE);

        let mut rx_short = rec13;
        rx_short.dir = PD_DIR_DEC;
        rx_short.input_len = 16; // < 17 minimum for TLS 1.3 (inner_ct + 16B tag)
        assert_eq!(ferro_sec_ktls_plan_record(&rx_short, plan.as_mut_ptr()), FERRO_SEC_EBADMSG);
        assert_eq!(unsafe { plan.assume_init().reason }, KTLS_REASON_ERR_RECORD_TOO_SHORT);

        let mut rx_huge = rec13;
        rx_huge.dir = PD_DIR_DEC;
        rx_huge.input_len = KTLS_TLS13_MAX_RECORD_LEN + 1;
        assert_eq!(ferro_sec_ktls_plan_record(&rx_huge, plan.as_mut_ptr()), FERRO_SEC_EBADMSG);

        // 7. Sequence-exhausted record fails closed with EKEYEXPIRED!
        let mut seq_dead = rec13;
        seq_dead.seq_exhausted = 1;
        assert_eq!(ferro_sec_ktls_plan_record(&seq_dead, plan.as_mut_ptr()), FERRO_SEC_EKEYEXPIRED);

        // 8. Empty payload & small record route cleanly to SW fallback!
        let mut empty_rec = rec13;
        empty_rec.tls_version = KTLS_VER_1_2;
        empty_rec.input_len = 0;
        assert_eq!(ferro_sec_ktls_plan_record(&empty_rec, plan.as_mut_ptr()), FERRO_SEC_OK);
        assert_eq!(unsafe { plan.assume_init().reason }, KTLS_REASON_SW_EMPTY_PAYLOAD);

        let mut tiny_rec = rec13;
        tiny_rec.input_len = 16;
        assert_eq!(ferro_sec_ktls_plan_record(&tiny_rec, plan.as_mut_ptr()), FERRO_SEC_OK);
        assert_eq!(unsafe { plan.assume_init().reason }, KTLS_REASON_SW_SMALL_RECORD);
    }

    #[test]
    fn c_abi_null_pointer_and_roundtrip_safety() {
        assert!(ferro_sec_pd_ring_size() > 0 && ferro_sec_pd_ring_align() >= 8);
        assert!(ferro_sec_sa_table_size() > 0 && ferro_sec_sa_table_align() >= 8);
        assert!(ferro_sec_bpool_size() > 0 && ferro_sec_bpool_align() >= 8);

        assert_eq!(ferro_sec_pd_ring_init(core::ptr::null_mut(), core::ptr::null()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_pd_ring_submit(core::ptr::null_mut(), core::ptr::null(), core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_pd_ring_flush_db(core::ptr::null_mut(), 1, core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_pd_ring_complete(core::ptr::null_mut(), 0, 0, core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_sa_table_init(core::ptr::null_mut(), 0), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_sa_alloc(core::ptr::null_mut(), core::ptr::null(), core::ptr::null_mut(), core::ptr::null_mut(), core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_sa_encode_desc(core::ptr::null(), core::ptr::null(), core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_bpool_init(core::ptr::null_mut(), core::ptr::null()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_bpool_alloc_slot(core::ptr::null_mut(), 1, 0, 0, core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_ktls_seq_init(core::ptr::null_mut(), 0, 0, 0), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_ktls_build_nonce(core::ptr::null(), core::ptr::null_mut(), core::ptr::null_mut()), FERRO_SEC_EINVAL);
        assert_eq!(ferro_sec_ktls_plan_record(core::ptr::null(), core::ptr::null_mut()), FERRO_SEC_EINVAL);
    }

    #[test]
    fn pd_direct_batch_db_fallback_and_reclaim_modes() {
        let cfg = FerroSecPdRingCfg {
            ring_phys_base: 0x9d50_0000,
            slot_base: ZX_PD0_ENC_BASE,
            slot_capacity: 64,
            max_inflight: 64,
            batch_watermark: 4,
            backlog_max: 16,
            queue_id: 0,
            dir: PD_DIR_ENC,
            hw_queues: 2,
            mux_active: 0,
            db_batch_ok: 0, // silicon probe failed -> single-pulse fallback!
            _pad: 0,
        };
        let mut ring = new_pd_ring(&cfg);
        let req = FerroSecPdSubmitReq {
            req_cookie: 1,
            sa_handle: 1,
            payload_len: 256,
            flags: PD_SUB_F_DIRECT_BATCH,
        };
        let mut res = MaybeUninit::<FerroSecPdSubmitResult>::uninit();
        assert_eq!(ring.submit(&req, unsafe { res.assume_init_mut() }), FERRO_SEC_OK);
        let r = unsafe { res.assume_init() };
        assert_eq!(r.action, PD_ACT_SUBMIT_SINGLE_DB);
        assert_eq!(r.db_mode, PD_DB_MODE_SINGLE_PULSE);
        assert_eq!(ring.stats().db_coalesced_flushes, 0);
        assert_eq!(ring.stats().db_single_pulses, 1);

        // Even with db_batch_ok=1, mux_active=1 must stay on single-pulse (268).
        assert_eq!(ring.set_mode(1, 1, 4), FERRO_SEC_OK);
        assert_eq!(ring.submit(&req, unsafe { res.assume_init_mut() }), FERRO_SEC_OK);
        assert_eq!(unsafe { res.assume_init().db_mode }, PD_DB_MODE_SINGLE_PULSE);

        // Disable mux: 3 staged + idle flush emits COALESCED count=3 with exact MMIO offsets.
        assert_eq!(ring.set_mode(0, 1, 4), FERRO_SEC_OK);
        for k in 0..3 {
            let rq = FerroSecPdSubmitReq { req_cookie: 10 + k, ..req };
            assert_eq!(ring.submit(&rq, unsafe { res.assume_init_mut() }), FERRO_SEC_OK);
            assert_eq!(unsafe { res.assume_init().action }, PD_ACT_STAGED_COALESCED);
        }
        let mut fp = MaybeUninit::<FerroSecDbFlushPlan>::uninit();
        // Non-forced flush before watermark does nothing.
        assert_eq!(ring.flush_doorbell(false, unsafe { fp.assume_init_mut() }), FERRO_SEC_OK);
        assert_eq!(unsafe { fp.assume_init().count }, 0);
        // Idle/forced flush drains 3 coalesced descriptors.
        assert_eq!(ring.flush_doorbell(true, unsafe { fp.assume_init_mut() }), FERRO_SEC_OK);
        let fp = unsafe { fp.assume_init() };
        assert_eq!(fp.mode, PD_DB_MODE_COALESCED);
        assert_eq!(fp.count, 3);
        assert_eq!(fp.fifo_push_off, 0x00);
        assert_eq!(fp.db_reg_off, 0x080);

        // Reclaim all in-flight slots cleanly restores full capacity.
        assert_eq!(ring.reclaim_all(), 5);
        assert_eq!(ring.stats().inflight_count, 0);
        assert_eq!(ring.stats().free_count, 64);
        assert_eq!(ring.stats().pending_db_count, 0);
    }

    #[test]
    fn sa_epoch_wraparound_and_table_exhaustion() {
        let mut tbl = new_sa_table(0x9d50_0000);
        tbl.next_epoch = u32::MAX - 1;
        let req = make_sa_req(SA_ALG_AES_128_GCM, 16, 0, 0x99);

        let (h1, _, _) = tbl.alloc(&req).unwrap();
        let (h2, _, _) = tbl.alloc(&req).unwrap();
        let (h3, _, _) = tbl.alloc(&req).unwrap();
        assert_eq!(unpack_sa_handle(h1).0, u32::MAX - 1);
        assert_eq!(unpack_sa_handle(h2).0, u32::MAX);
        assert_eq!(unpack_sa_handle(h3).0, 1); // skips 0 cleanly!

        // Fill remaining 253 slots -> total 256 active.
        let mut handles = Vec::new();
        handles.push(h1);
        handles.push(h2);
        handles.push(h3);
        for i in 3..SA_MAX_SLOTS {
            let (h, _, _) = tbl.alloc(&make_sa_req(SA_ALG_AES_128_CTR, 16, 0, i as u32)).unwrap();
            handles.push(h);
        }
        assert_eq!(tbl.active_count, SA_MAX_SLOTS as u16);
        assert_eq!(tbl.alloc(&req), Err(FERRO_SEC_ENOSPC));

        // Rekey when table is full fails atomically and preserves old SA intact!
        assert_eq!(tbl.rekey(h1, &req), Err(FERRO_SEC_ENOSPC));
        assert_eq!(tbl.query(h1).unwrap().state, SA_STATE_ACTIVE);

        // Revoke one slot -> rekey succeeds!
        assert_eq!(tbl.revoke(handles.pop().unwrap()), Ok(true));
        let (h1_new, freed) = tbl.rekey(h1, &req).unwrap();
        assert!(freed);
        assert_eq!(tbl.query(h1), Err(FERRO_SEC_ENOENT));
        assert_eq!(tbl.query(h1_new).unwrap().state, SA_STATE_ACTIVE);
    }

    #[test]
    fn ktls_tls12_explicit_iv_ccm_and_dual_zc_paths() {
        // Explicit IV mode (use_seq_as_explicit = 0)
        let nreq = FerroSecKtlsNonceReq {
            seq_num: 999,
            tls_version: KTLS_VER_1_2,
            cipher: KTLS_CIPHER_AES_256_GCM,
            gcm_iv_mode: KTLS_GCM_IV_MODE_J0_16B,
            _pad: 0,
            static_iv: [0xaa, 0xbb, 0xcc, 0xdd, 0, 0, 0, 0, 0, 0, 0, 0],
            explicit_iv: [1, 2, 3, 4, 5, 6, 7, 8],
            use_seq_as_explicit: 0,
            _pad2: [0; 3],
        };
        let mut nonce = [0u8; 12];
        assert_eq!(ferro_sec_ktls_build_nonce(&nreq, nonce.as_mut_ptr(), core::ptr::null_mut()), FERRO_SEC_OK);
        assert_eq!(nonce, [0xaa, 0xbb, 0xcc, 0xdd, 1, 2, 3, 4, 5, 6, 7, 8]);

        // 64B-aligned non-overlapping separate src/dst kTLS TX -> PD_ZC_PATH_DUAL!
        let rec = FerroSecKtlsRecordReq {
            seq_num: 7,
            src_va: 0xffff_0000_0010_0000,
            dst_va: 0xffff_0000_0020_0000,
            full_va: 0,
            input_len: 16384 - 16, // pay_out = 16384 (64B aligned)
            min_hw_offload_len: 0,
            hw_caps: KTLS_HW_CAP_GCM | KTLS_HW_CAP_RING_AAD | KTLS_HW_CAP_DUAL_DMA,
            dcache_line: 64,
            tls_version: KTLS_VER_1_2,
            cipher: KTLS_CIPHER_AES_128_GCM,
            dir: PD_DIR_ENC,
            content_type: KTLS_CT_APPLICATION_DATA,
            same_src_dst: 0,
            seq_exhausted: 0,
            gcm_iv_mode: KTLS_GCM_IV_MODE_J0_16B,
        };
        let mut plan = MaybeUninit::<FerroSecKtlsRecordPlan>::uninit();
        assert_eq!(ferro_sec_ktls_plan_record(&rec, plan.as_mut_ptr()), FERRO_SEC_OK);
        let p = unsafe { plan.assume_init() };
        assert_eq!(p.route, KTLS_ROUTE_HW_OFFLOAD);
        assert_eq!(p.dma_path, PD_ZC_PATH_DUAL);
        assert_eq!(p.explicit_iv_len, 8);

        // TLS 1.2 AES-GCM RX exact boundaries: 24B min, 16408B max, 16409B rejected!
        let mut rx12 = rec;
        rx12.dir = PD_DIR_DEC;
        rx12.input_len = 23;
        assert_eq!(ferro_sec_ktls_plan_record(&rx12, plan.as_mut_ptr()), FERRO_SEC_EBADMSG);
        rx12.input_len = KTLS_TLS12_GCM_MAX_RECORD_LEN;
        assert_eq!(ferro_sec_ktls_plan_record(&rx12, plan.as_mut_ptr()), FERRO_SEC_OK);
        rx12.input_len = KTLS_TLS12_GCM_MAX_RECORD_LEN + 1;
        assert_eq!(ferro_sec_ktls_plan_record(&rx12, plan.as_mut_ptr()), FERRO_SEC_EBADMSG);

        // AES-128-CCM without KTLS_HW_CAP_CCM cleanly falls back to SW!
        let mut ccm = rec;
        ccm.cipher = KTLS_CIPHER_AES_128_CCM;
        assert_eq!(ferro_sec_ktls_plan_record(&ccm, plan.as_mut_ptr()), FERRO_SEC_OK);
        assert_eq!(unsafe { plan.assume_init().route }, KTLS_ROUTE_SW_FALLBACK);
        assert_eq!(unsafe { plan.assume_init().reason }, KTLS_REASON_SW_HW_UNAVAILABLE);
    }
}
