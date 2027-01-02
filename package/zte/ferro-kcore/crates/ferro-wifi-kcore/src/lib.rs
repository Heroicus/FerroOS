// SPDX-License-Identifier: GPL-2.0-only
//! Kernel-space `#![no_std]` Wi-Fi 7 MLO / WOE / PS / RRO core linked into `mt7996e.ko`.
//!
//! Exports the complete `ferro_wifi_*` C-ABI surface over the Wave 2A-1 core engine
//! (`mlo_fsm`, `ps_engine`, `admission_gate`, `ser_fsm`) and Wave 2A-2 datapath &
//! control-plane engines (`tx_ring`, `rro_rx`, `mru_policy`, `ba_scheduler`,
//! `ctrl_policy`, `telemetry`).
//!
//! Invariants:
//! - Strictly `#![no_std]`, zero external crates, zero heap allocation.
//! - Every exported symbol carries the `ferro_wifi_` prefix required by
//!   `scripts/zwrt/build-ferro-kcore.sh`.
//! - All large engine state lives in caller-allocated `FerroWifiCtx` (`kzalloc`),
//!   initialized in-place to keep every arm64 function stack frame `<= 512 B`.

#![no_std]

#[cfg(test)]
extern crate std;

pub mod ba_scheduler;
pub mod core_engine;
pub mod ctrl_policy;
pub mod datapath_engine;
pub mod mru_policy;
pub mod rro_rx;
pub mod telemetry;
pub mod tx_ring;

use core::mem::{align_of, size_of};
use core::ptr;
use core::slice;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ferro_kcore_abi::KCORE_ABI_VERSION;

use crate::ba_scheduler::{
    parse_sdo_ba_triggers, select_next_wmm_ba_tid, BaCheckRequest, BaEdccaPolicy,
    BaRateLimiterTable, BaScheduleDecision, SdoBaTrigger, SdoParseSummary,
};
use crate::core_engine::{
    elapsed_u64, evaluate_admission, mlo_evaluate_woe_route, mlo_select_tx_link,
    should_withdraw_vport, t2lm_effective_disabled_mask, t2lm_evaluate_woe_sync,
    wcid_alloc_band_split, FwkAdmissionResult, FwkConfig, FwkHwEpochSnap, FwkPsAction, FwkPsOp,
    FwkSerAction, FwkStaSnap, MloLinkHysteresis, MloTxLinkDecision, MloWoeRouteEval, PeerHwMode,
    PsEngineState, SerFsmState, T2lmWoeAction, T2lmWoeState, WcidAllocResult, FWK_EINVAL,
    FWK_OK,
};
use crate::ctrl_policy::{
    apply_eht160_mcs12_13_backoff, clamp_eht160_backoff_qdb, effective_rts_threshold,
    get_red_tokens, CtrlPolicyConfig, RadioBand, RedTokenPools,
};
use crate::mru_policy::{
    build_pp_mru_cmd, MruHwEnv, MruPolicyState, MruReplayAction, PP_EN_CTRL_CMD_LEN,
};
use crate::rro_rx::{
    classify_r24_rxd, validate_rx_tag_recycle, validate_trap_header, EmiDidxAdvance,
    EmiRingTracker, ParsedRxdmadC, R24Counters, RroBaSessionTable, RxdmadDropReason, TaAliasTable,
    TrapReassemblyAction, TrapReassemblyState, WoeRxTag, TRAP_MAX_SKB_FRAGS,
};
use crate::telemetry::{
    classify_v7_source, encode_v7_drop_key, is_v7_s3_r16, txs_ppdu_net_tx_bytes, V7DropHistogram,
    V7DropSource, WtblPollThrottle,
};
use crate::tx_ring::{
    compute_host_batch_budget, encode_txd3, CpuDmadDesc, CpuDmadState, FreeBatchAccumulator,
    FwkBandTokenRange, FwkTokenRouter, HostBatchBudget, HostBatchInput, RxPollBandAction,
    TxFreeCollectResult, Txd3Params, WOE_MAX_BANDS,
};

#[cfg(all(target_os = "none", not(test)))]
extern "C" {
    fn ferro_wifi_kcore_panic(line: u32) -> !;
}

#[cfg(all(target_os = "none", not(test)))]
#[panic_handler]
fn panic(info: &core::panic::PanicInfo<'_>) -> ! {
    let line = info.location().map_or(0, |loc| loc.line());
    unsafe { ferro_wifi_kcore_panic(line) }
}

// ---------------------------------------------------------------------------
// FFI Summary & Decision Structures (`#[repr(C)]`, matching `ferro_wifi_kcore.h`)
// ---------------------------------------------------------------------------

/// Compact diagnostic snapshot of a single bound PS peer (`zte_qidx` / `woe_tx`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkPeerDebugSnap {
    pub wcid: u16,
    pub partner_wcid: u16,
    pub tcf_cookie: u32,
    pub generation: u32,
    pub ps_changes: u32,
    pub eram_writes: u32,
    pub idm_entries: u32,
    pub tcf_doze_entries: u32,
    pub tcf_doze_wakes: u32,
    pub tcf_5g_hold_entries: u32,
    pub grace_cancels: u32,
    pub grace_expires: u32,
    pub r16_fuse_trips: u32,
    pub r16_recoveries: u32,
    pub rx_pm_stale_ignored: u32,
    pub rx_pm_ttl_expired: u32,
    pub drain_completed: u32,
    pub drain_expired: u32,
    pub drain_last_us: u32,
    pub cross_band_spill_prevented: u32,
    pub fallback_2g_entries: u32,
    pub ps_hold_arm_count: u32,
    pub ps_hold_wake_clear_count: u32,
    pub ps_hold_timeout_count: u32,
    pub bound: u8,
    pub mlo: u8,
    pub revoked: u8,
    pub wanted_asleep: u8,
    pub mode_applied: u8,
    pub grace_active: u8,
    pub r16_backoff_level: u8,
    pub r16_permanent_blocked: u8,
    pub ps_hold_active: u8,
    pub ps_hold_level: u8,
    pub _pad: [u8; 2],
}

/// Compact global PS engine counters snapshot (`zte_qidx`).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkPsGlobalSnap {
    pub ser_epoch: u32,
    pub stale_epoch_drops: u32,
    pub doze_active: u16,
    pub stopped: u8,
    pub _pad: u8,
}

/// Compact end-of-NAPI-poll action for one WOE TX band.
/// `kind`: `0 = Idle`, `1 = DrainTokens`, `2 = SyncTxDone`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkRxPollAction {
    pub kind: u8,
    pub defer_sync: u8,
    pub flush_cpu_dmad: u8,
    pub _pad: u8,
    pub count: u16,
    pub _pad2: u16,
}

pub const FWK_RX_POLL_IDLE: u8 = 0;
pub const FWK_RX_POLL_DRAIN_TOKENS: u8 = 1;
pub const FWK_RX_POLL_SYNC_TX_DONE: u8 = 2;

/// Compact multi-fragment WOE RX trap reassembly directive.
/// `action`: `0 = SingleComplete`, `1 = StartMultiFrag`, `2 = AppendFrag`,
/// `3 = ReassembledComplete`, `4 = DropLen`, `5 = DropFragOverflow`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkTrapReasmDecision {
    pub action: u8,
    pub drop_stale_head: u8,
    pub frag_idx: u8,
    pub drop_this_buf_overflow: u8,
    pub nr_frags: u8,
    pub _pad: u8,
    pub sdl0: u16,
    pub total_len: u32,
}

pub const FWK_TRAP_SINGLE_COMPLETE: u8 = 0;
pub const FWK_TRAP_START_MULTI_FRAG: u8 = 1;
pub const FWK_TRAP_APPEND_FRAG: u8 = 2;
pub const FWK_TRAP_REASSEMBLED_COMPLETE: u8 = 3;
pub const FWK_TRAP_DROP_LEN: u8 = 4;
pub const FWK_TRAP_DROP_FRAG_OVERFLOW: u8 = 5;

pub const FWK_BA_DECISION_INELIGIBLE: u8 = 0;
pub const FWK_BA_DECISION_START_SESSION: u8 = 1;
pub const FWK_BA_DECISION_RATE_LIMITED: u8 = 2;

/// Number of host-TX MLO hysteresis tracking slots keyed by primary WCID.
const MLO_HYST_SLOTS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct MloHystSlot {
    last_use_us: u64,
    hyst: MloLinkHysteresis,
    wcid: u16,
    used: u8,
    _pad: [u8; 5],
}

/// Caller-allocated opaque `ferro-wifi-kcore` per-device engine context.
///
/// Allocated in `zte_woe.c` via `devm_kzalloc(dev, ferro_wifi_ctx_size(), GFP_KERNEL)`
/// and initialized in-place via [`ferro_wifi_ctx_init`].
#[repr(C)]
pub struct FerroWifiCtx {
    ps: PsEngineState,
    mlo_cfg: FwkConfig,
    ser: SerFsmState,
    ser_epoch_pub: AtomicU32,
    ser_phase_pub: AtomicU32,
    token_router: FwkTokenRouter,
    ctrl: CtrlPolicyConfig,
    ba_edcca: BaEdccaPolicy,
    emi_rx: EmiRingTracker,
    trap_reasm: TrapReassemblyState,
    r24_counters: [AtomicU64; 5],
    cpu_dmad: [CpuDmadState; WOE_MAX_BANDS],
    ta_aliases: TaAliasTable,
    ta_mirror: [rro_rx::TaAliasEntry; rro_rx::TA_ALIAS_CAPACITY],
    rro_ba: RroBaSessionTable,
    ba_limiter: BaRateLimiterTable,
    wtbl_poll: WtblPollThrottle,
    mlo_tx_hyst: [MloHystSlot; MLO_HYST_SLOTS],
}

// Compile-time ABI size/alignment lockstep assertions (mirrored in `ferro_wifi_kcore.h`).
const _: () = {
    assert!(size_of::<FwkPeerDebugSnap>() == 104);
    assert!(align_of::<FwkPeerDebugSnap>() == 4);

    assert!(size_of::<FwkPsGlobalSnap>() == 12);
    assert!(align_of::<FwkPsGlobalSnap>() == 4);

    assert!(size_of::<FwkRxPollAction>() == 8);
    assert!(align_of::<FwkRxPollAction>() == 2);

    assert!(size_of::<FwkTrapReasmDecision>() == 12);
    assert!(align_of::<FwkTrapReasmDecision>() == 4);

    assert!(size_of::<T2lmWoeState>() == 4);
    assert!(align_of::<T2lmWoeState>() == 2);

    assert!(size_of::<MloTxLinkDecision>() == 8);
    assert!(align_of::<MloTxLinkDecision>() == 1);

    assert!(size_of::<MloWoeRouteEval>() == 24);
    assert!(align_of::<MloWoeRouteEval>() == 8);

    assert!(size_of::<WcidAllocResult>() == 8);
    assert!(align_of::<WcidAllocResult>() == 4);

    assert!(size_of::<FreeBatchAccumulator>() == 544);
    assert!(align_of::<FreeBatchAccumulator>() == 8);

    assert!(size_of::<TxFreeCollectResult>() == 8);
    assert!(align_of::<TxFreeCollectResult>() == 2);

    assert!(size_of::<HostBatchInput>() == 6);
    assert!(align_of::<HostBatchInput>() == 2);

    assert!(size_of::<HostBatchBudget>() == 4);
    assert!(align_of::<HostBatchBudget>() == 2);

    assert!(size_of::<CpuDmadDesc>() == 16);
    assert!(align_of::<CpuDmadDesc>() == 1);

    assert!(size_of::<Txd3Params>() == 7);
    assert!(align_of::<Txd3Params>() == 1);

    assert!(size_of::<WoeRxTag>() == 16);
    assert!(align_of::<WoeRxTag>() == 8);

    assert!(size_of::<ParsedRxdmadC>() == 16);
    assert!(align_of::<ParsedRxdmadC>() == 8);

    assert!(size_of::<EmiDidxAdvance>() == 4);
    assert!(align_of::<EmiDidxAdvance>() == 2);

    assert!(size_of::<R24Counters>() == 40);
    assert!(align_of::<R24Counters>() == 8);

    assert!(size_of::<MruPolicyState>() == 16);
    assert!(align_of::<MruPolicyState>() == 8);

    assert!(size_of::<BaCheckRequest>() == 24);
    assert!(align_of::<BaCheckRequest>() == 2);

    assert!(size_of::<SdoBaTrigger>() == 4);
    assert!(align_of::<SdoBaTrigger>() == 2);

    assert!(size_of::<SdoParseSummary>() == 10);
    assert!(align_of::<SdoParseSummary>() == 2);

    assert!(size_of::<RedTokenPools>() == 12);
    assert!(align_of::<RedTokenPools>() == 2);

    assert!(size_of::<V7DropHistogram>() == 104);
    assert!(align_of::<V7DropHistogram>() == 4);
};

#[inline]
unsafe fn read_mac(ptr: *const u8) -> Option<[u8; 6]> {
    if ptr.is_null() {
        return None;
    }
    let s = slice::from_raw_parts(ptr, 6);
    Some([s[0], s[1], s[2], s[3], s[4], s[5]])
}

#[inline]
fn ps_op_from_u32(op: u32) -> Option<FwkPsOp> {
    match op {
        0 => Some(FwkPsOp::Noop),
        1 => Some(FwkPsOp::SetDirect),
        2 => Some(FwkPsOp::SetTcfPace),
        3 => Some(FwkPsOp::SetIdmFence),
        4 => Some(FwkPsOp::Revoke),
        5 => Some(FwkPsOp::QueryTcfPending),
        _ => None,
    }
}

fn lookup_or_alloc_hyst(
    slots: &mut [MloHystSlot; MLO_HYST_SLOTS],
    wcid: u16,
    now_us: u64,
) -> &mut MloLinkHysteresis {
    let mut found_idx: Option<usize> = None;
    let mut free_idx: Option<usize> = None;
    let mut oldest_idx: usize = 0;
    let mut oldest_age: u64 = 0;

    let mut i = 0usize;
    while i < MLO_HYST_SLOTS {
        let slot = &slots[i];
        if slot.used != 0 && slot.wcid == wcid {
            found_idx = Some(i);
            break;
        }
        if slot.used == 0 {
            if free_idx.is_none() {
                free_idx = Some(i);
            }
        } else {
            let age = elapsed_u64(now_us, slot.last_use_us);
            if age >= oldest_age {
                oldest_age = age;
                oldest_idx = i;
            }
        }
        i += 1;
    }

    const _: () = assert!(MLO_HYST_SLOTS.is_power_of_two());
    if let Some(idx) = found_idx {
        let slot = &mut slots[idx & (MLO_HYST_SLOTS - 1)];
        slot.last_use_us = now_us;
        return &mut slot.hyst;
    }

    let target = free_idx.unwrap_or(oldest_idx) & (MLO_HYST_SLOTS - 1);
    let slot = &mut slots[target];
    slot.wcid = wcid;
    slot.used = 1;
    slot.last_use_us = now_us;
    slot.hyst.reset();
    &mut slot.hyst
}

// ===========================================================================
// 1. ABI Handshake & Opaque Context Lifecycle
// ===========================================================================

/// Exported ABI version handshake for `mt7996e.ko`.
#[no_mangle]
pub extern "C" fn ferro_wifi_kcore_abi_version() -> u32 {
    KCORE_ABI_VERSION
}

/// Returns the byte size of the opaque per-device `FerroWifiCtx` state.
#[no_mangle]
pub extern "C" fn ferro_wifi_ctx_size() -> usize {
    size_of::<FerroWifiCtx>()
}

/// Returns the required byte alignment of `FerroWifiCtx`.
#[no_mangle]
pub extern "C" fn ferro_wifi_ctx_align() -> usize {
    align_of::<FerroWifiCtx>()
}

/// Populates `out_cfg` with the verified FerroOS production configuration defaults.
#[no_mangle]
pub extern "C" fn ferro_wifi_config_default(out_cfg: *mut FwkConfig) {
    if out_cfg.is_null() {
        return;
    }
    unsafe {
        *out_cfg = FwkConfig::default_ferro();
    }
}

/// Initializes a caller-allocated `FerroWifiCtx` buffer in-place (`kzalloc` / `devm_kzalloc`).
#[no_mangle]
pub extern "C" fn ferro_wifi_ctx_init(
    ctx_mem: *mut u8,
    mem_len: usize,
    cfg: *const FwkConfig,
) -> i32 {
    if ctx_mem.is_null() || mem_len < size_of::<FerroWifiCtx>() {
        return FWK_EINVAL;
    }
    if (ctx_mem as usize) % align_of::<FerroWifiCtx>() != 0 {
        return FWK_EINVAL;
    }
    let eff_cfg = if cfg.is_null() {
        FwkConfig::default_ferro()
    } else {
        unsafe { *cfg }
    };

    unsafe {
        // Zero entire context in-place (calls `memset`, 0 bytes on stack).
        ptr::write_bytes(ctx_mem, 0, size_of::<FerroWifiCtx>());
        let ctx = &mut *(ctx_mem as *mut FerroWifiCtx);
        ctx.ps.init_in_place(eff_cfg);
        ctx.mlo_cfg = eff_cfg;
        ctx.ser.init_in_place();
        ctx.ser_epoch_pub.store(ctx.ser.ser_epoch(), Ordering::Release);
        ctx.ser_phase_pub.store(ctx.ser.phase_raw(), Ordering::Release);
        ctx.token_router = FwkTokenRouter::DEFAULT_48M;
        ctx.ctrl = CtrlPolicyConfig::DEFAULT;
        ctx.ba_edcca = BaEdccaPolicy::DEFAULT;
        ctx.emi_rx = EmiRingTracker::new(0);
        ctx.trap_reasm = TrapReassemblyState::new(TRAP_MAX_SKB_FRAGS);
        ctx.rro_ba.rx_token_capacity = rro_rx::MT7990_RX_TOKEN_SIZE;
    }
    FWK_OK
}

/// Updates live runtime PS / MLO configuration inside `FerroWifiCtx`.
/// Caller holds both `ps->lock` and `mlo_tx_lock`.
#[no_mangle]
pub extern "C" fn ferro_wifi_ctx_update_config(
    ctx: *mut FerroWifiCtx,
    cfg: *const FwkConfig,
) -> i32 {
    if ctx.is_null() || cfg.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        let new_cfg = *cfg;
        (&mut *ptr::addr_of_mut!((*ctx).ps)).update_config(new_cfg);
        ptr::addr_of_mut!((*ctx).mlo_cfg).write(new_cfg);
    }
    FWK_OK
}

// ===========================================================================
// 2. PS Engine (`ps_engine.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_bind_peer(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    wcid: u16,
    phy_idx: u8,
    mac_ptr: *const u8,
    mlo: bool,
    generation: u32,
    start_fenced: bool,
    now_us: u64,
) -> bool {
    if ctx.is_null() {
        return false;
    }
    let Some(mac) = (unsafe { read_mac(mac_ptr) }) else {
        return false;
    };
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).bind_peer(
            vport,
            wcid,
            phy_idx,
            mac,
            mlo,
            generation,
            start_fenced,
            now_us,
        )
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_unbind_peer(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    wcid: u16,
    mac_ptr: *const u8,
) -> bool {
    if ctx.is_null() {
        return false;
    }
    let Some(mac) = (unsafe { read_mac(mac_ptr) }) else {
        return false;
    };
    unsafe { (&mut *ptr::addr_of_mut!((*ctx).ps)).unbind_peer(vport, wcid, mac) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_on_rx_pm(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    is_sec_link: bool,
    pm_val: u8,
    obs_ts_us: u64,
    now_us: u64,
    sta_snap: *const FwkStaSnap,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).on_rx_pm_observe(
            vport,
            is_sec_link,
            pm_val,
            obs_ts_us,
            now_us,
            &*sta_snap,
            &mut *out_action,
        );
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_on_mcu_sync(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    is_sec_link: bool,
    mcu_asleep: bool,
    sync_ts_us: u64,
    now_us: u64,
    sta_snap: *const FwkStaSnap,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).on_mcu_ps_sync(
            vport,
            is_sec_link,
            mcu_asleep,
            sync_ts_us,
            now_us,
            &*sta_snap,
            &mut *out_action,
        );
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_on_clean_tx_ack(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    is_sec_link: bool,
    now_us: u64,
    sta_snap: *const FwkStaSnap,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).on_clean_tx_ack(
            vport,
            is_sec_link,
            now_us,
            &*sta_snap,
            &mut *out_action,
        );
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_on_event(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    setup_sleep_hint: bool,
    now_us: u64,
    sta_snap: *const FwkStaSnap,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps))
            .on_ps_event(vport, setup_sleep_hint, now_us, &*sta_snap, &mut *out_action);
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_on_r16_loss(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    now_us: u64,
    hw_free_count: u32,
    host_free_count: u32,
    r16_headers: u32,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).on_r16_loss(
            vport,
            now_us,
            hw_free_count,
            host_free_count,
            r16_headers,
            &mut *out_action,
        );
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_on_hold_timeout(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    now_us: u64,
    sta_snap: *const FwkStaSnap,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps))
            .on_ps_hold_timeout(vport, now_us, &*sta_snap, &mut *out_action);
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_tick_worker(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    now_us: u64,
    sta_snap: *const FwkStaSnap,
    hw_snap: *const FwkHwEpochSnap,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || hw_snap.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).tick_worker(
            vport,
            now_us,
            &*sta_snap,
            &*hw_snap,
            &mut *out_action,
        );
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_commit_op(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    op: u32,
    is_5g_hold_pace: bool,
    errno: i32,
    now_us: u64,
    out_action: *mut FwkPsAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let Some(ps_op) = ps_op_from_u32(op) else {
        return FWK_EINVAL;
    };
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).commit_op_result(
            vport,
            ps_op,
            is_5g_hold_pace,
            errno,
            now_us,
            &mut *out_action,
        );
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_earliest_due_us(
    ctx: *const FerroWifiCtx,
    now_us: u64,
    out_due_us: *mut u64,
) -> bool {
    if ctx.is_null() || out_due_us.is_null() {
        return false;
    }
    let res = unsafe { (&*ptr::addr_of!((*ctx).ps)).earliest_due_us(now_us) };
    match res {
        Some(due) => {
            unsafe {
                *out_due_us = due;
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_peer_due_us(
    ctx: *const FerroWifiCtx,
    vport: u8,
    now_us: u64,
    out_due_us: *mut u64,
) -> bool {
    if ctx.is_null() || out_due_us.is_null() {
        return false;
    }
    let res = unsafe { (&*ptr::addr_of!((*ctx).ps)).vport_due_us(vport, now_us) };
    match res {
        Some(due) => {
            unsafe {
                *out_due_us = due;
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_stop_for_ser(ctx: *mut FerroWifiCtx, new_ser_epoch: u32) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).stop_for_ser(new_ser_epoch);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_resume_after_ser(
    ctx: *mut FerroWifiCtx,
    new_ser_epoch: u32,
    now_us: u64,
) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ps)).resume_after_ser(new_ser_epoch, now_us);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_mark_revoked(ctx: *mut FerroWifiCtx, vport: u8) -> bool {
    if ctx.is_null() {
        return false;
    }
    let ps = unsafe { &mut *ptr::addr_of_mut!((*ctx).ps) };
    let Some(peer) = ps.peer_mut(vport) else {
        return false;
    };
    let was_doze = peer.mode_applied == PeerHwMode::TcfMicroDoze;
    peer.bound = false;
    peer.revoked = true;
    peer.pending = false;
    peer.mode_applied = PeerHwMode::Direct;
    if was_doze && ps.doze_active > 0 {
        ps.doze_active -= 1;
    }
    true
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_peer_snapshot(
    ctx: *const FerroWifiCtx,
    vport: u8,
    out_snap: *mut FwkPeerDebugSnap,
) -> bool {
    if ctx.is_null() || out_snap.is_null() {
        return false;
    }
    let Some(peer) = (unsafe { (&*ptr::addr_of!((*ctx).ps)).peer(vport) }) else {
        return false;
    };
    unsafe {
        *out_snap = FwkPeerDebugSnap {
            wcid: peer.wcid,
            partner_wcid: peer.partner_wcid,
            tcf_cookie: peer.tcf_cookie,
            generation: peer.generation,
            ps_changes: peer.ps_changes,
            eram_writes: peer.eram_writes,
            idm_entries: peer.idm_entries,
            tcf_doze_entries: peer.tcf_doze_entries,
            tcf_doze_wakes: peer.tcf_doze_wakes,
            tcf_5g_hold_entries: peer.tcf_5g_hold_entries,
            grace_cancels: peer.grace_cancels,
            grace_expires: peer.grace_expires,
            r16_fuse_trips: peer.r16_fuse_trips,
            r16_recoveries: peer.r16_recoveries,
            rx_pm_stale_ignored: peer.rx_pm_stale_ignored,
            rx_pm_ttl_expired: peer.rx_pm_ttl_expired,
            drain_completed: peer.drain_completed,
            drain_expired: peer.drain_expired,
            drain_last_us: peer.drain_last_us,
            cross_band_spill_prevented: peer.mlo_hyst.cross_band_spill_prevented,
            fallback_2g_entries: peer.mlo_hyst.fallback_2g_entries,
            ps_hold_arm_count: peer.ps_hold_arm_count,
            ps_hold_wake_clear_count: peer.ps_hold_wake_clear_count,
            ps_hold_timeout_count: peer.ps_hold_timeout_count,
            bound: u8::from(peer.bound),
            mlo: u8::from(peer.mlo),
            revoked: u8::from(peer.revoked),
            wanted_asleep: u8::from(peer.wanted_asleep),
            mode_applied: peer.mode_applied as u8,
            grace_active: u8::from(peer.grace_active),
            r16_backoff_level: peer.r16_backoff_level,
            r16_permanent_blocked: u8::from(peer.r16_permanent_blocked),
            ps_hold_active: u8::from(peer.ps_hold_active),
            ps_hold_level: peer.ps_hold_level,
            _pad: [0; 2],
        };
    }
    true
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ps_global_snapshot(
    ctx: *const FerroWifiCtx,
    out_snap: *mut FwkPsGlobalSnap,
) -> bool {
    if ctx.is_null() || out_snap.is_null() {
        return false;
    }
    let ps = unsafe { &*ptr::addr_of!((*ctx).ps) };
    unsafe {
        *out_snap = FwkPsGlobalSnap {
            ser_epoch: ps.ser_epoch,
            stale_epoch_drops: ps.stale_epoch_drops,
            doze_active: ps.doze_active,
            stopped: u8::from(ps.stopped),
            _pad: 0,
        };
    }
    true
}

// ===========================================================================
// 3. MLO Link Selection, T2LM/ATTLM & Band-Split WCID Allocator (`mlo_fsm.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_mlo_select_tx_link(
    ctx: *mut FerroWifiCtx,
    wcid_key: u16,
    sta_snap: *const FwkStaSnap,
    now_us: u64,
    out_decision: *mut MloTxLinkDecision,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_decision.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        let cfg = *ptr::addr_of!((*ctx).mlo_cfg);
        let hyst = lookup_or_alloc_hyst(
            &mut *ptr::addr_of_mut!((*ctx).mlo_tx_hyst),
            wcid_key,
            now_us,
        );
        *out_decision = mlo_select_tx_link(hyst, &cfg, &*sta_snap, now_us);
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_mlo_clear_hyst(ctx: *mut FerroWifiCtx, wcid_key: u16) {
    if ctx.is_null() {
        return;
    }
    let slots = unsafe { &mut *ptr::addr_of_mut!((*ctx).mlo_tx_hyst) };
    for slot in slots.iter_mut() {
        if slot.used != 0 && slot.wcid == wcid_key {
            slot.used = 0;
            slot.wcid = 0;
            slot.last_use_us = 0;
            slot.hyst.reset();
        }
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_mlo_eval_woe_route(
    ctx: *mut FerroWifiCtx,
    vport: u8,
    sta_snap: *const FwkStaSnap,
    setup_sleep_hint: bool,
    now_us: u64,
    out_eval: *mut MloWoeRouteEval,
) -> i32 {
    if ctx.is_null() || sta_snap.is_null() || out_eval.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        let ps = &mut *ptr::addr_of_mut!((*ctx).ps);
        let cfg = ps.cfg;
        if let Some(peer) = ps.peer_mut(vport) {
            *out_eval = mlo_evaluate_woe_route(
                &mut peer.mlo_hyst,
                &cfg,
                &*sta_snap,
                setup_sleep_hint,
                now_us,
            );
        } else {
            let mut tmp = MloLinkHysteresis::empty();
            *out_eval = mlo_evaluate_woe_route(&mut tmp, &cfg, &*sta_snap, setup_sleep_hint, now_us);
        }
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_t2lm_effective_disabled(
    valid_links: u16,
    neg_ttlm_disabled: u16,
    attlm_disabled: u16,
) -> u16 {
    t2lm_effective_disabled_mask(valid_links, neg_ttlm_disabled, attlm_disabled)
}

#[no_mangle]
pub extern "C" fn ferro_wifi_t2lm_evaluate_sync(
    state: *mut T2lmWoeState,
    is_mlo: bool,
    valid_links: u16,
    neg_ttlm_disabled: u16,
    attlm_disabled: u16,
    had_vport: bool,
    was_pending: bool,
    authorized: bool,
) -> u32 {
    if state.is_null() {
        return T2lmWoeAction::Noop as u32;
    }
    let act = unsafe {
        t2lm_evaluate_woe_sync(
            &mut *state,
            is_mlo,
            valid_links,
            neg_ttlm_disabled,
            attlm_disabled,
            had_vport,
            was_pending,
            authorized,
        )
    };
    act as u32
}

#[no_mangle]
pub extern "C" fn ferro_wifi_wcid_alloc_band_split(
    mask_ptr: *mut u32,
    mask_words: usize,
    band_idx: u8,
    limit: u16,
    out_res: *mut WcidAllocResult,
) -> i32 {
    if mask_ptr.is_null() || mask_words == 0 || out_res.is_null() {
        return FWK_EINVAL;
    }
    let mask = unsafe { slice::from_raw_parts_mut(mask_ptr, mask_words) };
    let res = wcid_alloc_band_split(mask, band_idx, limit);
    unsafe {
        *out_res = res;
    }
    res.errno
}

// ===========================================================================
// 4. Admission Gate (`admission_gate.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_admission_check(
    ctx: *const FerroWifiCtx,
    sta_snap: *const FwkStaSnap,
    out_res: *mut FwkAdmissionResult,
) -> i32 {
    if sta_snap.is_null() || out_res.is_null() {
        return FWK_EINVAL;
    }
    let cfg = if ctx.is_null() {
        FwkConfig::default_ferro()
    } else {
        unsafe { *ptr::addr_of!((*ctx).ps.cfg) }
    };
    let res = unsafe { evaluate_admission(&cfg, &*sta_snap) };
    unsafe {
        *out_res = res;
    }
    res.errno
}

#[no_mangle]
pub extern "C" fn ferro_wifi_should_withdraw_vport(
    sw_crypto: bool,
    four_addr: bool,
    decap_offload_enabled: bool,
    t2lm_disabled_mask: u16,
) -> bool {
    should_withdraw_vport(sw_crypto, four_addr, decap_offload_enabled, t2lm_disabled_mask)
}

// ===========================================================================
// 5. SER FSM (`ser_fsm.rs`)
// ===========================================================================

#[inline]
unsafe fn publish_ser_atomics(ctx: *mut FerroWifiCtx, act: &FwkSerAction) {
    (*ptr::addr_of!((*ctx).ser_epoch_pub)).store(act.ser_epoch, Ordering::Release);
    (*ptr::addr_of!((*ctx).ser_phase_pub)).store(act.phase as u32, Ordering::Release);
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_epoch(ctx: *const FerroWifiCtx) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    unsafe { (*ptr::addr_of!((*ctx).ser_epoch_pub)).load(Ordering::Acquire) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_phase(ctx: *const FerroWifiCtx) -> u32 {
    if ctx.is_null() {
        return 0;
    }
    unsafe { (*ptr::addr_of!((*ctx).ser_phase_pub)).load(Ordering::Acquire) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_accept_event(ctx: *mut FerroWifiCtx, event_epoch: u32) -> bool {
    if ctx.is_null() {
        return false;
    }
    unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).accept_event(event_epoch) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_begin(
    ctx: *mut FerroWifiCtx,
    rx_bound: bool,
    tcf_enabled: bool,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act = unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).begin(rx_bound, tcf_enabled) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_enter_quiesce(
    ctx: *mut FerroWifiCtx,
    rx_bound: bool,
    tcf_enabled: bool,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act = unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).enter_quiesce(rx_bound, tcf_enabled) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_on_rx_quiesced(
    ctx: *mut FerroWifiCtx,
    rx_part1_err: i32,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act = unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).on_rx_quiesced(rx_part1_err) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_on_tx_fenced(
    ctx: *mut FerroWifiCtx,
    band0_ready: bool,
    band1_ready: bool,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act =
        unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).on_tx_fenced(band0_ready, band1_ready) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_on_tx_reset_done(
    ctx: *mut FerroWifiCtx,
    reset_err: i32,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act = unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).on_tx_reset_done(reset_err) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_on_rebind_done(
    ctx: *mut FerroWifiCtx,
    band0_ok: bool,
    band1_ok: bool,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act =
        unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).on_rebind_done(band0_ok, band1_ok) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_on_resume_done(
    ctx: *mut FerroWifiCtx,
    fw_recovered: bool,
    enable_err: i32,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act =
        unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).on_resume_done(fw_recovered, enable_err) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ser_rollback(
    ctx: *mut FerroWifiCtx,
    err_code: i32,
    out_action: *mut FwkSerAction,
) -> i32 {
    if ctx.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act = unsafe { (&mut *ptr::addr_of_mut!((*ctx).ser)).rollback_to_native_tx(err_code) };
    unsafe {
        publish_ser_atomics(ctx, &act);
        *out_action = act;
    }
    act.err_code
}

// ===========================================================================
// 6. TX Ring & Token Routing (`tx_ring.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_configure_tokens(
    ctx: *mut FerroWifiCtx,
    native_token_size: u16,
    b0_start: u16,
    b0_count: u16,
    b1_start: u16,
    b1_count: u16,
) -> i32 {
    if ctx.is_null() {
        return FWK_EINVAL;
    }
    let Some(r0) = FwkBandTokenRange::from_start_count(0, b0_start, b0_count) else {
        return FWK_EINVAL;
    };
    let Some(r1) = FwkBandTokenRange::from_start_count(1, b1_start, b1_count) else {
        return FWK_EINVAL;
    };
    match FwkTokenRouter::from_ranges(native_token_size, r0, r1) {
        Ok(router) => {
            unsafe {
                ptr::addr_of_mut!((*ctx).token_router).write(router);
            }
            FWK_OK
        }
        Err(rc) => rc,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_route_token(ctx: *const FerroWifiCtx, token_id: u16) -> u8 {
    if ctx.is_null() {
        return tx_ring::TokenRoute::Unknown as u8;
    }
    unsafe { (&*ptr::addr_of!((*ctx).token_router)).route(token_id) as u8 }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_free_batch_reset(batch: *mut FreeBatchAccumulator) {
    if batch.is_null() {
        return;
    }
    unsafe {
        (*batch).reset();
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_free_collect(
    ctx: *const FerroWifiCtx,
    batch: *mut FreeBatchAccumulator,
    token_id: u16,
    wcid_is_sta: bool,
    wcid_phy_idx: u8,
    out_res: *mut TxFreeCollectResult,
) -> i32 {
    if ctx.is_null() || batch.is_null() || out_res.is_null() {
        return FWK_EINVAL;
    }
    let res = unsafe {
        (*batch).collect(
            &*ptr::addr_of!((*ctx).token_router),
            token_id,
            wcid_is_sta,
            wcid_phy_idx,
        )
    };
    unsafe {
        *out_res = res;
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_free_commit_drain(
    batch: *mut FreeBatchAccumulator,
    band_idx: u8,
    defer_sync: bool,
) -> u16 {
    if batch.is_null() {
        return 0;
    }
    unsafe { (*batch).commit_drain(band_idx, defer_sync) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_poll_complete(
    batch: *mut FreeBatchAccumulator,
    band_idx: u8,
    band_configured: bool,
    cpu_dmad_pending: bool,
    out_action: *mut FwkRxPollAction,
) -> i32 {
    if batch.is_null() || out_action.is_null() {
        return FWK_EINVAL;
    }
    let act = unsafe { (*batch).poll_complete_action(band_idx, band_configured, cpu_dmad_pending) };
    let encoded = match act {
        RxPollBandAction::Idle => FwkRxPollAction {
            kind: FWK_RX_POLL_IDLE,
            defer_sync: 0,
            flush_cpu_dmad: 0,
            _pad: 0,
            count: 0,
            _pad2: 0,
        },
        RxPollBandAction::DrainTokens {
            count,
            defer_sync,
            flush_cpu_dmad,
        } => FwkRxPollAction {
            kind: FWK_RX_POLL_DRAIN_TOKENS,
            defer_sync: u8::from(defer_sync),
            flush_cpu_dmad: u8::from(flush_cpu_dmad),
            _pad: 0,
            count,
            _pad2: 0,
        },
        RxPollBandAction::SyncTxDone { flush_cpu_dmad } => FwkRxPollAction {
            kind: FWK_RX_POLL_SYNC_TX_DONE,
            defer_sync: 0,
            flush_cpu_dmad: u8::from(flush_cpu_dmad),
            _pad: 0,
            count: 0,
            _pad2: 0,
        },
    };
    unsafe {
        *out_action = encoded;
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_encode_cpu_dmad(
    cpu_txd_pa_lo: u32,
    len0: u32,
    buf1_pa_lo: u32,
    len1: u32,
    info: u32,
    out_desc: *mut CpuDmadDesc,
) {
    if out_desc.is_null() {
        return;
    }
    unsafe {
        *out_desc = CpuDmadDesc::encode(cpu_txd_pa_lo, len0, buf1_pa_lo, len1, info);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_host_batch_budget(
    input: *const HostBatchInput,
    out_budget: *mut HostBatchBudget,
) -> i32 {
    if input.is_null() || out_budget.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        *out_budget = compute_host_batch_budget(*input);
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_encode_txd3(params: *const Txd3Params) -> u32 {
    if params.is_null() {
        return 0;
    }
    unsafe { encode_txd3(*params) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_dmad_stage(ctx: *mut FerroWifiCtx, band_idx: u8, next_wr: u32) {
    let b = band_idx as usize;
    if ctx.is_null() || b >= WOE_MAX_BANDS {
        return;
    }
    unsafe {
        let slot = &mut *ptr::addr_of_mut!((*ctx).cpu_dmad)
            .cast::<CpuDmadState>()
            .add(b);
        slot.stage(next_wr);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_dmad_pending_wr(
    ctx: *const FerroWifiCtx,
    band_idx: u8,
    woe_active: bool,
    out_wr: *mut u32,
) -> bool {
    let b = band_idx as usize;
    if ctx.is_null() || out_wr.is_null() || b >= WOE_MAX_BANDS {
        return false;
    }
    let slot = unsafe {
        &*ptr::addr_of!((*ctx).cpu_dmad)
            .cast::<CpuDmadState>()
            .add(b)
    };
    match slot.pending_wr_to_submit(woe_active) {
        Some(wr) => {
            unsafe {
                *out_wr = wr;
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_dmad_complete_flush(
    ctx: *mut FerroWifiCtx,
    band_idx: u8,
    submit_rc: i32,
) -> bool {
    let b = band_idx as usize;
    if ctx.is_null() || b >= WOE_MAX_BANDS {
        return false;
    }
    unsafe {
        let slot = &mut *ptr::addr_of_mut!((*ctx).cpu_dmad)
            .cast::<CpuDmadState>()
            .add(b);
        slot.complete_flush(submit_rc)
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_tx_dmad_reset(ctx: *mut FerroWifiCtx, band_idx: u8) {
    let b = band_idx as usize;
    if ctx.is_null() || b >= WOE_MAX_BANDS {
        return;
    }
    unsafe {
        let slot = &mut *ptr::addr_of_mut!((*ctx).cpu_dmad)
            .cast::<CpuDmadState>()
            .add(b);
        slot.reset();
    }
}

// ===========================================================================
// 7. RRO 3.1 & WOE RX (`rro_rx.rs`)
// ===========================================================================

/// Validates a WOE RX page-pool recycle tag. Returns `0` on success (writing
/// `out_token`), or a non-zero `RxTagError` code (`1..=5`) on failure.
#[no_mangle]
pub extern "C" fn ferro_wifi_rro_validate_tag(
    tag: *const WoeRxTag,
    sdp0_pa: u64,
    expected_buf_addr: usize,
    actual_buf_addr: usize,
    expected_dma_addr: u64,
    out_token: *mut u16,
) -> u8 {
    if tag.is_null() {
        return rro_rx::RxTagError::BadMagic as u8;
    }
    if ((tag as usize) & (align_of::<WoeRxTag>() - 1)) != 0 {
        return rro_rx::RxTagError::BadMagic as u8;
    }
    let tag_val = unsafe { ptr::read_unaligned(tag) };
    match validate_rx_tag_recycle(
        &tag_val,
        sdp0_pa,
        expected_buf_addr,
        actual_buf_addr,
        expected_dma_addr,
    ) {
        Ok(tok) => {
            if !out_token.is_null() {
                unsafe {
                    *out_token = tok;
                }
            }
            0
        }
        Err(err) => err as u8,
    }
}

/// Parses a 16-byte LE32 `rxdmad_c` descriptor and evaluates `repeat/oldpkt/pn` filters.
/// `out_drop_reason`: `0` = accept, `1` = Repeat, `2` = OldPkt, `3` = PnChkFail.
#[no_mangle]
pub extern "C" fn ferro_wifi_rro_parse_rxdmad_c(
    raw16: *const u8,
    out_parsed: *mut ParsedRxdmadC,
    out_drop_reason: *mut u8,
) -> i32 {
    if raw16.is_null() || out_parsed.is_null() {
        return FWK_EINVAL;
    }
    let bytes = unsafe { *(raw16 as *const [u8; 16]) };
    let parsed = ParsedRxdmadC::from_le_bytes(&bytes);
    let drop_code = match parsed.drop_reason() {
        None => 0,
        Some(RxdmadDropReason::Repeat) => RxdmadDropReason::Repeat as u8,
        Some(RxdmadDropReason::OldPkt) => RxdmadDropReason::OldPkt as u8,
        Some(RxdmadDropReason::PnChkFail) => RxdmadDropReason::PnChkFail as u8,
    };
    unsafe {
        *out_parsed = parsed;
        if !out_drop_reason.is_null() {
            *out_drop_reason = drop_code;
        }
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_validate_trap_hdr(
    trap_type: u8,
    reorder_flag: bool,
    low_power_flag: bool,
    payload_len: usize,
) -> bool {
    validate_trap_header(trap_type, reorder_flag, low_power_flag, payload_len)
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_classify_r24(
    ctx: *mut FerroWifiCtx,
    rxd0_le: u32,
    rxd2_le: u32,
    rxd3_le: u32,
) -> u8 {
    let cls = classify_r24_rxd(rxd0_le, rxd2_le, rxd3_le);
    let idx = cls as usize;
    if !ctx.is_null() && idx < 5 {
        unsafe {
            (&*ptr::addr_of!((*ctx).r24_counters))[idx].fetch_add(1, Ordering::Relaxed);
        }
    }
    cls as u8
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_get_r24_counters(
    ctx: *const FerroWifiCtx,
    out_cnt: *mut R24Counters,
) -> i32 {
    if ctx.is_null() || out_cnt.is_null() {
        return FWK_EINVAL;
    }
    unsafe {
        let slots = &*ptr::addr_of!((*ctx).r24_counters);
        *out_cnt = R24Counters {
            non_data: slots[rro_rx::R24FrameClass::NonNormalPkt as usize].load(Ordering::Relaxed),
            null_ndata: slots[rro_rx::R24FrameClass::NullOrMgmtNdata as usize]
                .load(Ordering::Relaxed),
            mc_bc: slots[rro_rx::R24FrameClass::McBc as usize].load(Ordering::Relaxed),
            non_hdrt: slots[rro_rx::R24FrameClass::NonHdrt as usize].load(Ordering::Relaxed),
            uc_hdrt: slots[rro_rx::R24FrameClass::UcHdrt as usize].load(Ordering::Relaxed),
        };
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_emi_init(ctx: *mut FerroWifiCtx, ndesc: u16) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        ptr::addr_of_mut!((*ctx).emi_rx).write(EmiRingTracker::new(ndesc));
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_emi_reset(ctx: *mut FerroWifiCtx) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).emi_rx)).reset_indices();
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_emi_on_rd_idx(
    ctx: *mut FerroWifiCtx,
    rd_idx: u16,
    out_cidx: *mut u16,
) -> bool {
    if ctx.is_null() || out_cidx.is_null() {
        return false;
    }
    match unsafe { (&mut *ptr::addr_of_mut!((*ctx).emi_rx)).on_rd_idx(rd_idx) } {
        Some(cidx) => {
            unsafe {
                *out_cidx = cidx;
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_emi_poll_didx(
    ctx: *mut FerroWifiCtx,
    emi_didx: u16,
    out_adv: *mut EmiDidxAdvance,
) -> bool {
    if ctx.is_null() || out_adv.is_null() {
        return false;
    }
    match unsafe { (&mut *ptr::addr_of_mut!((*ctx).emi_rx)).poll_didx(emi_didx) } {
        Some(adv) => {
            unsafe {
                *out_adv = adv;
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_emi_hw_has_more(ctx: *const FerroWifiCtx, hw_didx: u16) -> bool {
    if ctx.is_null() {
        return false;
    }
    unsafe { (&*ptr::addr_of!((*ctx).emi_rx)).hw_has_more(hw_didx) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_ta_insert(
    ctx: *mut FerroWifiCtx,
    ta_mac: *const u8,
    mld_mac: *const u8,
) -> i32 {
    if ctx.is_null() {
        return FWK_EINVAL;
    }
    let (Some(ta), Some(mld)) = (unsafe { (read_mac(ta_mac), read_mac(mld_mac)) }) else {
        return FWK_EINVAL;
    };
    let (ta_aliases, ta_mirror) = unsafe {
        (
            &mut *ptr::addr_of_mut!((*ctx).ta_aliases),
            &mut *ptr::addr_of_mut!((*ctx).ta_mirror),
        )
    };
    match ta_aliases.insert(ta, mld) {
        Ok(idx) => {
            if let Some(slot) = ta_mirror.get_mut(idx) {
                slot.ta_mac = ta;
                slot.mld_mac = mld;
                slot.used = true;
            }
            FWK_OK
        }
        Err(rc) => rc,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_ta_delete_by_ta(
    ctx: *mut FerroWifiCtx,
    ta_mac: *const u8,
) -> bool {
    if ctx.is_null() {
        return false;
    }
    let Some(ta) = (unsafe { read_mac(ta_mac) }) else {
        return false;
    };
    let (ta_aliases, ta_mirror) = unsafe {
        (
            &mut *ptr::addr_of_mut!((*ctx).ta_aliases),
            &mut *ptr::addr_of_mut!((*ctx).ta_mirror),
        )
    };
    let removed = ta_aliases.delete_by_ta(&ta);
    if removed {
        for slot in ta_mirror.iter_mut() {
            if slot.used && slot.ta_mac == ta {
                *slot = rro_rx::TaAliasEntry::EMPTY;
                break;
            }
        }
    }
    removed
}

/// Pops one TA alias matching `mld_mac_or_null` (or any entry if `NULL`), removes it
/// from the 64-entry table, writes the 6-byte TA MAC into `out_ta_mac`, and returns `true`.
#[no_mangle]
pub extern "C" fn ferro_wifi_rro_ta_pop_for_mld(
    ctx: *mut FerroWifiCtx,
    mld_mac_or_null: *const u8,
    out_ta_mac: *mut u8,
) -> bool {
    if ctx.is_null() || out_ta_mac.is_null() {
        return false;
    }
    let filter_mld = unsafe { read_mac(mld_mac_or_null) };
    let (ta_aliases, ta_mirror) = unsafe {
        (
            &mut *ptr::addr_of_mut!((*ctx).ta_aliases),
            &mut *ptr::addr_of_mut!((*ctx).ta_mirror),
        )
    };
    for slot in ta_mirror.iter_mut() {
        if !slot.used {
            continue;
        }
        if let Some(mld) = filter_mld {
            if slot.mld_mac != mld {
                continue;
            }
        }
        let ta = slot.ta_mac;
        let _ = ta_aliases.delete_by_ta(&ta);
        *slot = rro_rx::TaAliasEntry::EMPTY;
        unsafe {
            ptr::copy_nonoverlapping(ta.as_ptr(), out_ta_mac, 6);
        }
        return true;
    }
    false
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_ta_lookup(
    ctx: *const FerroWifiCtx,
    ta_mac: *const u8,
    out_mld_mac: *mut u8,
) -> bool {
    if ctx.is_null() || out_mld_mac.is_null() {
        return false;
    }
    let Some(ta) = (unsafe { read_mac(ta_mac) }) else {
        return false;
    };
    match unsafe { (&*ptr::addr_of!((*ctx).ta_aliases)).lookup(&ta) } {
        Some(mld) => {
            unsafe {
                ptr::copy_nonoverlapping(mld.as_ptr(), out_mld_mac, 6);
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_ta_count(ctx: *const FerroWifiCtx) -> u16 {
    if ctx.is_null() {
        return 0;
    }
    unsafe { (&*ptr::addr_of!((*ctx).ta_aliases)).len() as u16 }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_trap_push_segment(
    ctx: *mut FerroWifiCtx,
    qid: u8,
    sdl0: u16,
    more: bool,
    buf_size: u32,
    skb_head_max: u32,
    buf_offset: u32,
    out_dec: *mut FwkTrapReasmDecision,
) -> i32 {
    if ctx.is_null() || out_dec.is_null() {
        return FWK_EINVAL;
    }
    let res = unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).trap_reasm))
            .push_segment(qid, sdl0, more, buf_size, skb_head_max, buf_offset)
    };
    let dec = match res {
        TrapReassemblyAction::SingleComplete { sdl0 } => FwkTrapReasmDecision {
            action: FWK_TRAP_SINGLE_COMPLETE,
            drop_stale_head: 0,
            frag_idx: 0,
            drop_this_buf_overflow: 0,
            nr_frags: 0,
            _pad: 0,
            sdl0,
            total_len: sdl0 as u32,
        },
        TrapReassemblyAction::SingleCompleteDropStale { sdl0 } => FwkTrapReasmDecision {
            action: FWK_TRAP_SINGLE_COMPLETE,
            drop_stale_head: 1,
            frag_idx: 0,
            drop_this_buf_overflow: 0,
            nr_frags: 0,
            _pad: 0,
            sdl0,
            total_len: sdl0 as u32,
        },
        TrapReassemblyAction::StartMultiFrag {
            drop_stale_head,
            sdl0,
        } => FwkTrapReasmDecision {
            action: FWK_TRAP_START_MULTI_FRAG,
            drop_stale_head: u8::from(drop_stale_head),
            frag_idx: 0,
            drop_this_buf_overflow: 0,
            nr_frags: 0,
            _pad: 0,
            sdl0,
            total_len: sdl0 as u32,
        },
        TrapReassemblyAction::AppendFrag {
            frag_idx,
            drop_this_buf_overflow,
        } => FwkTrapReasmDecision {
            action: FWK_TRAP_APPEND_FRAG,
            drop_stale_head: 0,
            frag_idx,
            drop_this_buf_overflow: u8::from(drop_this_buf_overflow),
            nr_frags: 0,
            _pad: 0,
            sdl0,
            total_len: 0,
        },
        TrapReassemblyAction::ReassembledComplete {
            total_len,
            nr_frags,
        } => FwkTrapReasmDecision {
            action: FWK_TRAP_REASSEMBLED_COMPLETE,
            drop_stale_head: 0,
            frag_idx: nr_frags.saturating_sub(1),
            drop_this_buf_overflow: 0,
            nr_frags,
            _pad: 0,
            sdl0,
            total_len,
        },
        TrapReassemblyAction::DropLen { drop_stale_head } => FwkTrapReasmDecision {
            action: FWK_TRAP_DROP_LEN,
            drop_stale_head: u8::from(drop_stale_head),
            frag_idx: 0,
            drop_this_buf_overflow: 0,
            nr_frags: 0,
            _pad: 0,
            sdl0,
            total_len: 0,
        },
        TrapReassemblyAction::DropFragOverflow => FwkTrapReasmDecision {
            action: FWK_TRAP_DROP_FRAG_OVERFLOW,
            drop_stale_head: 1,
            frag_idx: 0,
            drop_this_buf_overflow: 1,
            nr_frags: 0,
            _pad: 0,
            sdl0,
            total_len: 0,
        },
    };
    unsafe {
        *out_dec = dec;
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_rro_trap_drop_head(ctx: *mut FerroWifiCtx) -> bool {
    if ctx.is_null() {
        return false;
    }
    unsafe { (&mut *ptr::addr_of_mut!((*ctx).trap_reasm)).drop_head() }
}

// ===========================================================================
// 8. MRU Policy (`mru_policy.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_mru_init(state: *mut MruPolicyState, boot_mode: i8) {
    if state.is_null() {
        return;
    }
    unsafe {
        *state = MruPolicyState::new(boot_mode);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_mru_begin_apply(
    state: *mut MruPolicyState,
    supported: bool,
    ready: bool,
    enable: bool,
    out_cmd16: *mut u8,
) -> i32 {
    if state.is_null() || out_cmd16.is_null() {
        return FWK_EINVAL;
    }
    let env = MruHwEnv { supported, ready };
    match unsafe { (*state).begin_apply(env, enable) } {
        Ok(cmd) => {
            unsafe {
                ptr::copy_nonoverlapping(cmd.as_ptr(), out_cmd16, PP_EN_CTRL_CMD_LEN);
            }
            FWK_OK
        }
        Err(rc) => rc,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_mru_finish_apply(
    state: *mut MruPolicyState,
    enable: bool,
    mcu_ret: i32,
    still_ready: bool,
) -> i32 {
    if state.is_null() {
        return FWK_EINVAL;
    }
    unsafe { (*state).finish_apply(enable, mcu_ret, still_ready) }
}

/// Evaluates MRU SER/bringup replay.
/// Returns `1` if `out_cmd16` should be sent (setting `*out_enable`), `0` on NoOp,
/// or a negative `-errno` when deferred/unsupported.
#[no_mangle]
pub extern "C" fn ferro_wifi_mru_prepare_replay(
    state: *mut MruPolicyState,
    supported: bool,
    ready: bool,
    out_enable: *mut bool,
    out_cmd16: *mut u8,
) -> i32 {
    if state.is_null() || out_enable.is_null() || out_cmd16.is_null() {
        return FWK_EINVAL;
    }
    let env = MruHwEnv { supported, ready };
    match unsafe { (*state).prepare_replay(env) } {
        MruReplayAction::NoOp => 0,
        MruReplayAction::Deferred(rc) => rc,
        MruReplayAction::SendCmd { enable, cmd } => {
            unsafe {
                *out_enable = enable;
                ptr::copy_nonoverlapping(cmd.as_ptr(), out_cmd16, PP_EN_CTRL_CMD_LEN);
            }
            1
        }
    }
}

/// Updates the 64-BSS active mask and evaluates replay in one step.
/// Returns `1` if `out_cmd16` should be sent, `0` on NoOp, or `< 0` on deferred errno.
#[no_mangle]
pub extern "C" fn ferro_wifi_mru_on_bss_change(
    state: *mut MruPolicyState,
    supported: bool,
    ready: bool,
    band_idx: u8,
    bss_idx: u8,
    active: bool,
    out_enable: *mut bool,
    out_cmd16: *mut u8,
) -> i32 {
    if state.is_null() || out_enable.is_null() || out_cmd16.is_null() {
        return FWK_EINVAL;
    }
    let env = MruHwEnv { supported, ready };
    match unsafe { (*state).on_bss_change(env, band_idx, bss_idx, active) } {
        MruReplayAction::NoOp => 0,
        MruReplayAction::Deferred(rc) => rc,
        MruReplayAction::SendCmd { enable, cmd } => {
            unsafe {
                *out_enable = enable;
                ptr::copy_nonoverlapping(cmd.as_ptr(), out_cmd16, PP_EN_CTRL_CMD_LEN);
            }
            1
        }
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_mru_debugfs_get(state: *const MruPolicyState, ready: bool) -> u64 {
    if state.is_null() {
        return mru_policy::MRU_DEBUGFS_NO_BSS;
    }
    unsafe { (*state).debugfs_get(ready) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_mru_build_cmd(enable: bool, out_cmd16: *mut u8) {
    if out_cmd16.is_null() {
        return;
    }
    let cmd = build_pp_mru_cmd(enable);
    unsafe {
        ptr::copy_nonoverlapping(cmd.as_ptr(), out_cmd16, PP_EN_CTRL_CMD_LEN);
    }
}

// ===========================================================================
// 9. BA Scheduler (`ba_scheduler.rs`)
// ===========================================================================

/// Evaluates TX BA eligibility and per-`def_wcid` 1-second rate limiting.
/// Returns `0` (`Ineligible`), `1` (`StartSession`), or `2` (`RateLimited`).
#[no_mangle]
pub extern "C" fn ferro_wifi_ba_check_tid(
    ctx: *mut FerroWifiCtx,
    req: *const BaCheckRequest,
    now_us: u64,
    out_def_wcid: *mut u16,
    out_tid: *mut u8,
) -> u8 {
    if ctx.is_null() || req.is_null() {
        return FWK_BA_DECISION_INELIGIBLE;
    }
    match unsafe { (&mut *ptr::addr_of_mut!((*ctx).ba_limiter)).try_schedule_tx_ba(&*req, now_us) } {
        BaScheduleDecision::Ineligible => FWK_BA_DECISION_INELIGIBLE,
        BaScheduleDecision::StartSession { def_wcid, tid } => {
            unsafe {
                if !out_def_wcid.is_null() {
                    *out_def_wcid = def_wcid;
                }
                if !out_tid.is_null() {
                    *out_tid = tid;
                }
            }
            FWK_BA_DECISION_START_SESSION
        }
        BaScheduleDecision::RateLimited { def_wcid } => {
            unsafe {
                if !out_def_wcid.is_null() {
                    *out_def_wcid = def_wcid;
                }
            }
            FWK_BA_DECISION_RATE_LIMITED
        }
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ba_clear_wcid(ctx: *mut FerroWifiCtx, wcid_idx: u16) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).ba_limiter)).clear_wcid(wcid_idx);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ba_select_next_wmm_tid(
    ampdu_state_mask: u16,
    now_sec: u32,
    out_tid: *mut u8,
) -> bool {
    if out_tid.is_null() {
        return false;
    }
    match select_next_wmm_ba_tid(ampdu_state_mask, now_sec) {
        Some(tid) => {
            unsafe {
                *out_tid = tid;
            }
            true
        }
        None => false,
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ba_parse_sdo_events(
    data: *const u8,
    len: usize,
    out_triggers: *mut SdoBaTrigger,
    max_triggers: usize,
    out_summary: *mut SdoParseSummary,
) -> i32 {
    if data.is_null() || out_summary.is_null() || (max_triggers > 0 && out_triggers.is_null()) {
        return FWK_EINVAL;
    }
    let slice_in = unsafe { slice::from_raw_parts(data, len) };
    let slice_out = if max_triggers == 0 {
        &mut []
    } else {
        unsafe { slice::from_raw_parts_mut(out_triggers, max_triggers) }
    };
    let summary = parse_sdo_ba_triggers(slice_in, slice_out);
    unsafe {
        *out_summary = summary;
    }
    FWK_OK
}

// ===========================================================================
// 10. Control-Plane Policy (`ctrl_policy.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_ctrl_get_red_tokens(
    woe_active: bool,
    band_counts: *const u32,
    num_bands: usize,
    host_token_size: u32,
    out_pools: *mut RedTokenPools,
) -> i32 {
    if out_pools.is_null() || (num_bands > 0 && band_counts.is_null()) {
        return FWK_EINVAL;
    }
    let counts = if num_bands == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(band_counts, num_bands) }
    };
    unsafe {
        *out_pools = get_red_tokens(woe_active, counts, host_token_size);
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ctrl_default_oem_red_en() -> bool {
    CtrlPolicyConfig::DEFAULT.oem_red_en
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ctrl_clamp_eht160_backoff(qdb: i32) -> i8 {
    clamp_eht160_backoff_qdb(qdb)
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ctrl_apply_eht160_backoff(
    band: u8,
    mcs12_13_hdb: *mut i8,
    backoff_qdb: i32,
    max_power_hdb: i32,
) {
    if mcs12_13_hdb.is_null() {
        return;
    }
    let radio = match band {
        0 => RadioBand::Band2GHz,
        1 => RadioBand::Band5GHz,
        _ => RadioBand::Band6GHz,
    };
    let pair = unsafe { &mut *(mcs12_13_hdb as *mut [i8; 2]) };
    apply_eht160_mcs12_13_backoff(radio, pair, backoff_qdb, max_power_hdb);
}

#[no_mangle]
pub extern "C" fn ferro_wifi_ctrl_effective_rts_thresh(is_mt7990: bool, requested: u32) -> u32 {
    effective_rts_threshold(is_mt7990, requested)
}

// ===========================================================================
// 11. Telemetry & WTBL Poll Throttle (`telemetry.rs`)
// ===========================================================================

#[no_mangle]
pub extern "C" fn ferro_wifi_should_poll_sta(
    ctx: *mut FerroWifiCtx,
    woe_active: bool,
    wcid_idx: u16,
    now_us: u64,
) -> bool {
    if ctx.is_null() {
        return true;
    }
    unsafe { (&mut *ptr::addr_of_mut!((*ctx).wtbl_poll)).should_poll_sta(woe_active, wcid_idx, now_us) }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_wtbl_poll_clear(ctx: *mut FerroWifiCtx, wcid_idx: u16) {
    if ctx.is_null() {
        return;
    }
    unsafe {
        (&mut *ptr::addr_of_mut!((*ctx).wtbl_poll)).clear_wcid(wcid_idx);
    }
}

#[no_mangle]
pub extern "C" fn ferro_wifi_v7_drop_is_s3_r16(ver: u8, info_host: u32) -> bool {
    is_v7_s3_r16(ver, info_host)
}

#[no_mangle]
pub extern "C" fn ferro_wifi_v7_drop_classify_source(tokens: u32, hw: u32, host: u32) -> u8 {
    classify_v7_source(tokens, hw, host) as u8
}

#[no_mangle]
pub extern "C" fn ferro_wifi_v7_drop_encode_key(source: u8, stat: u8, reason: u8) -> u16 {
    encode_v7_drop_key(V7DropSource::from_u8(source), stat, reason)
}

#[no_mangle]
pub extern "C" fn ferro_wifi_v7_drop_record_pair(
    hist: *mut V7DropHistogram,
    words_le: *const u32,
    n_words: usize,
    tokens: u32,
    hw: u32,
    host: u32,
) -> i32 {
    if hist.is_null() || (n_words > 0 && words_le.is_null()) {
        return FWK_EINVAL;
    }
    let slice_words = if n_words == 0 {
        &[]
    } else {
        unsafe { slice::from_raw_parts(words_le, n_words) }
    };
    unsafe {
        (*hist).record_pair_le32(slice_words, tokens, hw, host);
    }
    FWK_OK
}

#[no_mangle]
pub extern "C" fn ferro_wifi_txs_ppdu_net_tx_bytes(tx_bytes: u32, retry_bytes: u32) -> u32 {
    txs_ppdu_net_tx_bytes(tx_bytes, retry_bytes)
}

// ===========================================================================
// C-ABI Roundtrip Tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_engine::{
        FwkLinkSnap, FwkSerPhase, FWK_ACT_SINGLE_5G_HOLD_PACING, FWK_BAND_2G, FWK_BAND_5G,
        FWK_CFG_MLO_PS_BYPASS, FWK_LINK_F_BEACON_OK, FWK_LINK_F_BSSID_VALID,
        FWK_LINK_F_CHAN_MATCH, FWK_LINK_F_EHT_CAP, FWK_LINK_F_HE_CAP, FWK_LINK_F_MCU_PS,
        FWK_LINK_F_MLD_SECURE, FWK_LINK_F_PEER_ADDR_VALID, FWK_LINK_F_PTK_READY, FWK_LINK_F_STA,
        FWK_LINK_F_VALID, FWK_REASON_STALE_RX_PM_IGNORED, FWK_RX_PM_SLEEP, FWK_SER_STEP_QUIESCE_RX,
        FWK_STA_F_AUTHORIZED, FWK_STA_F_DEFLINK_MATCH, FWK_STA_F_DISTINCT_LINK_ADDRS,
        FWK_STA_F_ENCAP_OFFLOAD, FWK_STA_F_HW_READY, FWK_STA_F_IS_MT7990, FWK_STA_F_MLO,
        FWK_STA_F_MLO_PENDING, FWK_STA_F_SETUP_BSSID_MATCH, FWK_STA_F_TARGET_ELIGIBLE,
        FWK_STA_F_VIF_IS_AP, FWK_STA_F_VIF_IS_MLD, FWK_STA_F_WME,
    };

    /// Heap-backed aligned buffer emulating Linux `kzalloc(ferro_wifi_ctx_size(), GFP_KERNEL)`.
    fn alloc_test_ctx() -> std::boxed::Box<[u64]> {
        let sz = ferro_wifi_ctx_size();
        assert!(sz > 0);
        assert!(ferro_wifi_ctx_align() <= 8);
        let words = (sz + 7) / 8;
        let mut buf = std::vec![0u64; words].into_boxed_slice();
        let mut cfg = FwkConfig::legacy_v65_for_test();
        ferro_wifi_config_default(&mut cfg);
        assert_eq!(cfg.primary_5g_hold_us, 0);
        let rc = ferro_wifi_ctx_init(buf.as_mut_ptr() as *mut u8, sz, &cfg);
        assert_eq!(rc, FWK_OK);
        buf
    }

    fn make_dual_mlo_snap() -> FwkStaSnap {
        let mut def = FwkLinkSnap::empty();
        def.wcid = 128;
        def.ps_span = 520;
        def.rssi_dbm = -55;
        def.link_id = 0;
        def.band_idx = FWK_BAND_5G;
        def.bss_idx = 1;
        def.flags = FWK_LINK_F_VALID
            | FWK_LINK_F_STA
            | FWK_LINK_F_PTK_READY
            | FWK_LINK_F_MLD_SECURE
            | FWK_LINK_F_BEACON_OK
            | FWK_LINK_F_HE_CAP
            | FWK_LINK_F_EHT_CAP
            | FWK_LINK_F_CHAN_MATCH
            | FWK_LINK_F_BSSID_VALID
            | FWK_LINK_F_PEER_ADDR_VALID;

        let mut sec = FwkLinkSnap::empty();
        sec.wcid = 2;
        sec.ps_span = 520;
        sec.rssi_dbm = -60;
        sec.link_id = 1;
        sec.band_idx = FWK_BAND_2G;
        sec.bss_idx = 0;
        sec.flags = def.flags;

        let mut sta = FwkStaSnap::empty();
        sta.def = def;
        sta.sec = sec;
        sta.flags = FWK_STA_F_MLO
            | FWK_STA_F_VIF_IS_MLD
            | FWK_STA_F_VIF_IS_AP
            | FWK_STA_F_ENCAP_OFFLOAD
            | FWK_STA_F_WME
            | FWK_STA_F_AUTHORIZED
            | FWK_STA_F_MLO_PENDING
            | FWK_STA_F_HW_READY
            | FWK_STA_F_IS_MT7990
            | FWK_STA_F_TARGET_ELIGIBLE
            | FWK_STA_F_DISTINCT_LINK_ADDRS
            | FWK_STA_F_SETUP_BSSID_MATCH
            | FWK_STA_F_DEFLINK_MATCH;
        sta.sta_link_gen = 3;
        sta.vif_link_gen = 3;
        sta.vif_beacon_gen = 3;
        sta.ser_epoch = 1;
        sta.sta_valid_links = 0b11;
        sta.vif_valid_links = 0b11;
        sta.vif_active_links = 0b11;
        sta.peer_mld_links = 0b11;
        sta.woe_setup_wcid = 128;
        sta.fw_mld_idx = 128;
        sta.deflink_id = 0;
        sta.seclink_id = 1;
        sta.woe_setup_id = 0;
        sta.fw_mld_link_id = 0;
        sta.fw_sec_link_id = 1;
        sta.has_sec = 1;
        sta
    }

    #[test]
    fn wifi_kcore_abi_version_is_one() {
        assert_eq!(ferro_wifi_kcore_abi_version(), 1);
        assert!(!ferro_wifi_ctrl_default_oem_red_en());
    }

    #[test]
    fn ffi_ps_mlo_admission_ser_roundtrip() {
        let mut buf = alloc_test_ctx();
        let ctx = buf.as_mut_ptr() as *mut FerroWifiCtx;
        let mac = [0xa6u8, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let mut sta = make_dual_mlo_snap();

        // Admission check via C-ABI
        let mut adm = FwkAdmissionResult::reject(FWK_EINVAL, 0);
        assert_eq!(ferro_wifi_admission_check(ctx, &sta, &mut adm), FWK_OK);
        assert_eq!(adm.admitted, 1);
        assert_eq!(adm.setup_wcid, 128);
        assert!(ferro_wifi_should_withdraw_vport(true, false, true, 0));
        assert!(!ferro_wifi_should_withdraw_vport(false, false, true, 0));

        // Bind peer + monotonic RX-PM vs MCU PS_SYNC ordering via C-ABI
        assert!(ferro_wifi_ps_bind_peer(
            ctx,
            16,
            128,
            FWK_BAND_5G,
            mac.as_ptr(),
            true,
            1,
            false,
            1_000,
        ));
        let mut act = FwkPsAction::noop(16);
        assert_eq!(
            ferro_wifi_ps_on_mcu_sync(ctx, 16, false, false, 10_000, 10_000, &sta, &mut act),
            FWK_OK
        );
        // Stale CPU0 RX-PM=2 at ts=9_800 must be ignored!
        assert_eq!(
            ferro_wifi_ps_on_rx_pm(
                ctx,
                16,
                false,
                FWK_RX_PM_SLEEP,
                9_800,
                10_050,
                &sta,
                &mut act
            ),
            FWK_OK
        );
        assert_eq!(act.reason_code, FWK_REASON_STALE_RX_PM_IGNORED);

        // 5 GHz AWDL asymmetric sleep with opt-in 32 ms hold + MLO TCF doze (bypass OFF)
        let mut hold_cfg = FwkConfig::default_ferro();
        hold_cfg.primary_5g_hold_us = 32_000;
        hold_cfg.flags = (hold_cfg.flags & !FWK_CFG_MLO_PS_BYPASS)
            | crate::core_engine::FWK_CFG_MLO_TCF_DOZE;
        assert_eq!(ferro_wifi_ctx_update_config(ctx, &hold_cfg), FWK_OK);
        sta.def.flags |= FWK_LINK_F_MCU_PS;
        let mut link_dec = MloTxLinkDecision {
            selected_link_id: 0,
            selected_band: 0,
            hold_5g_active: 0,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
        assert_eq!(
            ferro_wifi_mlo_select_tx_link(ctx, 128, &sta, 100_000, &mut link_dec),
            FWK_OK
        );
        assert_eq!(link_dec.selected_band, FWK_BAND_5G);
        assert_eq!(link_dec.hold_5g_active, 1);

        // PS worker enters single-link 5G hold pacing after 5 ms grace
        assert_eq!(
            ferro_wifi_ps_on_mcu_sync(ctx, 16, false, true, 100_000, 100_000, &sta, &mut act),
            FWK_OK
        );
        let hw = FwkHwEpochSnap::empty();
        assert_eq!(
            ferro_wifi_ps_tick_worker(ctx, 16, 105_000, &sta, &hw, &mut act),
            FWK_OK
        );
        assert_eq!(act.op, FwkPsOp::SetTcfPace);
        assert_eq!(act.tcf_fill, 8);
        assert_eq!(act.tcf_cap, 4096);
        assert_ne!(act.action_flags & FWK_ACT_SINGLE_5G_HOLD_PACING, 0);

        let mut commit_act = FwkPsAction::noop(16);
        assert_eq!(
            ferro_wifi_ps_commit_op(ctx, 16, act.op as u32, true, FWK_OK, 105_000, &mut commit_act),
            FWK_OK
        );

        // Snapshot verifies peer state
        let mut psnap = FwkPeerDebugSnap {
            wcid: 0,
            partner_wcid: 0,
            tcf_cookie: 0,
            generation: 0,
            ps_changes: 0,
            eram_writes: 0,
            idm_entries: 0,
            tcf_doze_entries: 0,
            tcf_doze_wakes: 0,
            tcf_5g_hold_entries: 0,
            grace_cancels: 0,
            grace_expires: 0,
            r16_fuse_trips: 0,
            r16_recoveries: 0,
            rx_pm_stale_ignored: 0,
            rx_pm_ttl_expired: 0,
            drain_completed: 0,
            drain_expired: 0,
            drain_last_us: 0,
            cross_band_spill_prevented: 0,
            fallback_2g_entries: 0,
            ps_hold_arm_count: 0,
            ps_hold_wake_clear_count: 0,
            ps_hold_timeout_count: 0,
            bound: 0,
            mlo: 0,
            revoked: 0,
            wanted_asleep: 0,
            mode_applied: 0,
            grace_active: 0,
            r16_backoff_level: 0,
            r16_permanent_blocked: 0,
            ps_hold_active: 0,
            ps_hold_level: 0,
            _pad: [0; 2],
        };
        assert!(ferro_wifi_ps_peer_snapshot(ctx, 16, &mut psnap));
        assert_eq!(psnap.bound, 1);
        assert_eq!(psnap.mode_applied, PeerHwMode::TcfPace5gHold as u8);
        assert_eq!(psnap.rx_pm_stale_ignored, 1);

        // C-ABI roundtrip for OEM default rx_pm=2 observe-only + opt-in ferro_wifi_ps_on_clean_tx_ack.
        assert_eq!(
            ferro_wifi_ps_on_clean_tx_ack(ptr::null_mut(), 17, false, 0, &sta, &mut act),
            FWK_EINVAL
        );
        let mac_nm = [0x02u8, 0xaa, 0xbb, 0xcc, 0xdd, 0x17];
        assert!(ferro_wifi_ps_bind_peer(
            ctx,
            17,
            129,
            FWK_BAND_5G,
            mac_nm.as_ptr(),
            false,
            1,
            false,
            1_000,
        ));
        let mut sta_nm = make_dual_mlo_snap();
        sta_nm.flags &= !FWK_STA_F_MLO;
        sta_nm.has_sec = 0;
        sta_nm.def.wcid = 129;
        // Restore default config before non-MLO rx_pm=2 observe-only check.
        let def_cfg = FwkConfig::default_ferro();
        assert_eq!(ferro_wifi_ctx_update_config(ctx, &def_cfg), FWK_OK);
        // Default OEM config: unconfirmed rx_pm=2 is observe-only (no IdmFence / TcfMicroDoze).
        assert_eq!(
            ferro_wifi_ps_on_rx_pm(ctx, 17, false, FWK_RX_PM_SLEEP, 199_000, 199_000, &sta_nm, &mut act),
            FWK_OK
        );
        assert_eq!(act.action_flags, 0);
        // Opt in FWK_CFG_RX_PM_SLEEP_FENCE via live config update (bypass OFF): non-MLO 5G enters SetIdmFence
        // (never SetTcfPace), and clean TX ACK at >= 1.5 ms clears phantom sleep cleanly.
        let mut opt_cfg = FwkConfig::default_ferro();
        opt_cfg.flags = (opt_cfg.flags & !FWK_CFG_MLO_PS_BYPASS)
            | crate::core_engine::FWK_CFG_RX_PM_SLEEP_FENCE;
        assert_eq!(ferro_wifi_ctx_update_config(ctx, &opt_cfg), FWK_OK);
        assert_eq!(
            ferro_wifi_ps_on_rx_pm(ctx, 17, false, FWK_RX_PM_SLEEP, 200_000, 200_000, &sta_nm, &mut act),
            FWK_OK
        );
        assert_eq!(
            ferro_wifi_ps_tick_worker(ctx, 17, 200_000, &sta_nm, &hw, &mut act),
            FWK_OK
        );
        assert_eq!(act.op, FwkPsOp::SetIdmFence);
        assert_eq!(
            ferro_wifi_ps_commit_op(ctx, 17, act.op as u32, false, FWK_OK, 200_000, &mut commit_act),
            FWK_OK
        );
        assert_eq!(
            ferro_wifi_ps_on_clean_tx_ack(ctx, 17, false, 203_500, &sta_nm, &mut act),
            FWK_OK
        );
        assert_ne!(act.action_flags & crate::core_engine::FWK_ACT_CLEAR_DEF_RX_PM, 0);
        assert_ne!(act.action_flags & crate::core_engine::FWK_ACT_CLEAR_INFLIGHT_LIMIT, 0);

        // SER FSM C-ABI roundtrip
        let mut ser_act = FwkSerAction {
            phase: FwkSerPhase::Running,
            ser_epoch: 0,
            step_flags: 0,
            err_code: 0,
        };
        assert_eq!(ferro_wifi_ser_epoch(ctx), 1);
        assert_eq!(ferro_wifi_ser_phase(ctx), FwkSerPhase::Running as u32);
        assert_eq!(ferro_wifi_ser_begin(ctx, true, true, &mut ser_act), FWK_OK);
        assert_eq!(ser_act.phase, FwkSerPhase::Entering);
        assert_eq!(ferro_wifi_ser_epoch(ctx), ser_act.ser_epoch);
        assert_eq!(ferro_wifi_ser_phase(ctx), FwkSerPhase::Entering as u32);
        assert_eq!(
            ferro_wifi_ser_enter_quiesce(ctx, true, true, &mut ser_act),
            FWK_OK
        );
        assert_eq!(ferro_wifi_ser_phase(ctx), FwkSerPhase::DrainingRx as u32);
        assert_ne!(ser_act.step_flags & FWK_SER_STEP_QUIESCE_RX, 0);
        ferro_wifi_ps_stop_for_ser(ctx, ser_act.ser_epoch);
        assert!(!ferro_wifi_ser_accept_event(ctx, 1));
    }

    #[test]
    fn ffi_cpu_dmad_disjoint_band_projection_and_bounds() {
        let mut buf = alloc_test_ctx();
        let ctx = buf.as_mut_ptr() as *mut FerroWifiCtx;

        ferro_wifi_tx_dmad_stage(ctx, 0, 11);
        ferro_wifi_tx_dmad_stage(ctx, 1, 22);
        ferro_wifi_tx_dmad_stage(ctx, 2, 99); // Out of bounds must safely no-op

        let mut wr0 = 0u32;
        let mut wr1 = 0u32;
        let mut wr_oob = 0u32;
        assert!(ferro_wifi_tx_dmad_pending_wr(ctx, 0, true, &mut wr0));
        assert!(ferro_wifi_tx_dmad_pending_wr(ctx, 1, true, &mut wr1));
        assert!(!ferro_wifi_tx_dmad_pending_wr(ctx, 2, true, &mut wr_oob));
        assert_eq!((wr0, wr1, wr_oob), (11, 22, 0));

        assert!(ferro_wifi_tx_dmad_complete_flush(ctx, 0, 0));
        assert!(!ferro_wifi_tx_dmad_pending_wr(ctx, 0, true, &mut wr0));
        assert!(ferro_wifi_tx_dmad_pending_wr(ctx, 1, true, &mut wr1));
        assert_eq!(wr1, 22);

        assert!(!ferro_wifi_tx_dmad_complete_flush(ctx, 2, 0));
        ferro_wifi_tx_dmad_reset(ctx, 1);
        ferro_wifi_tx_dmad_reset(ctx, 2);
        assert!(!ferro_wifi_tx_dmad_pending_wr(ctx, 1, true, &mut wr1));
    }

    #[test]
    fn ffi_tx_rro_mru_ba_ctrl_telemetry_roundtrip() {
        let mut buf = alloc_test_ctx();
        let ctx = buf.as_mut_ptr() as *mut FerroWifiCtx;

        // TX token router & per-CPU free batch roundtrip
        assert_eq!(
            ferro_wifi_tx_configure_tokens(ctx, 4096, 2048, 7168, 9216, 16384),
            FWK_OK
        );
        assert_eq!(ferro_wifi_tx_route_token(ctx, 42), 0); // Host
        assert_eq!(ferro_wifi_tx_route_token(ctx, 2048), 1); // Band 0
        assert_eq!(ferro_wifi_tx_route_token(ctx, 9216), 2); // Band 1

        let mut batch = FreeBatchAccumulator::ZERO;
        ferro_wifi_tx_free_batch_reset(&mut batch);
        let mut col = TxFreeCollectResult {
            route: tx_ring::TokenRoute::Unknown,
            claimed_by_woe: false,
            hw_cross_band: false,
            should_flush: false,
            defer_sync: false,
            band_idx: 0,
            batch_count: 0,
        };
        assert_eq!(
            ferro_wifi_tx_free_collect(ctx, &mut batch, 9216, true, 0, &mut col),
            FWK_OK
        );
        assert!(col.claimed_by_woe);
        assert!(col.hw_cross_band);
        assert_eq!(col.band_idx, 1);
        assert_eq!(ferro_wifi_tx_free_commit_drain(&mut batch, 1, false), 1);

        // RRO EMI & TA alias roundtrip
        ferro_wifi_rro_emi_init(ctx, 1024);
        let mut cidx = 0u16;
        assert!(ferro_wifi_rro_emi_on_rd_idx(ctx, 0, &mut cidx));
        assert_eq!(cidx, 1023);
        let mut adv = EmiDidxAdvance {
            new_didx: 0,
            delta: 0,
        };
        assert!(ferro_wifi_rro_emi_poll_didx(ctx, 17, &mut adv));
        assert_eq!(adv.delta, 17);

        let ta = [0x02u8, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
        let mld = [0xa6u8, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        assert_eq!(ferro_wifi_rro_ta_insert(ctx, ta.as_ptr(), mld.as_ptr()), FWK_OK);
        assert_eq!(ferro_wifi_rro_ta_count(ctx), 1);
        let mut found_mld = [0u8; 6];
        assert!(ferro_wifi_rro_ta_lookup(ctx, ta.as_ptr(), found_mld.as_mut_ptr()));
        assert_eq!(found_mld, mld);
        assert!(ferro_wifi_rro_ta_delete_by_ta(ctx, ta.as_ptr()));
        assert_eq!(ferro_wifi_rro_ta_count(ctx), 0);

        // Multi-fragment trap reassembly roundtrip (verifies final frag_idx == nr_frags - 1)
        let mut tdec = FwkTrapReasmDecision {
            action: 0,
            drop_stale_head: 0,
            frag_idx: 0,
            drop_this_buf_overflow: 0,
            nr_frags: 0,
            _pad: 0,
            sdl0: 0,
            total_len: 0,
        };
        assert_eq!(
            ferro_wifi_rro_trap_push_segment(ctx, 1, 1500, true, 2048, 1728, 64, &mut tdec),
            FWK_OK
        );
        assert_eq!(tdec.action, FWK_TRAP_START_MULTI_FRAG);
        assert_eq!(
            ferro_wifi_rro_trap_push_segment(ctx, 1, 1500, true, 2048, 1728, 64, &mut tdec),
            FWK_OK
        );
        assert_eq!(tdec.action, FWK_TRAP_APPEND_FRAG);
        assert_eq!(tdec.frag_idx, 0);
        assert_eq!(
            ferro_wifi_rro_trap_push_segment(ctx, 1, 500, false, 2048, 1728, 64, &mut tdec),
            FWK_OK
        );
        assert_eq!(tdec.action, FWK_TRAP_REASSEMBLED_COMPLETE);
        assert_eq!(tdec.nr_frags, 2);
        assert_eq!(tdec.frag_idx, 1);
        assert_eq!(tdec.total_len, 3500);

        // Cross-band standalone single-segment frame after active multi-frag head:
        // drops stale head and delivers single-segment frame cleanly.
        assert_eq!(
            ferro_wifi_rro_trap_push_segment(ctx, 4, 800, true, 2048, 1728, 64, &mut tdec),
            FWK_OK
        );
        assert_eq!(tdec.action, FWK_TRAP_START_MULTI_FRAG);
        assert_eq!(tdec.drop_stale_head, 0);
        assert_eq!(
            ferro_wifi_rro_trap_push_segment(ctx, 5, 96, false, 2048, 1728, 64, &mut tdec),
            FWK_OK
        );
        assert_eq!(tdec.action, FWK_TRAP_SINGLE_COMPLETE);
        assert_eq!(tdec.drop_stale_head, 1);
        assert_eq!(tdec.sdl0, 96);
        assert_eq!(tdec.total_len, 96);
        assert_eq!(
            ferro_wifi_rro_trap_push_segment(ctx, 5, 120, false, 2048, 1728, 64, &mut tdec),
            FWK_OK
        );
        assert_eq!(tdec.action, FWK_TRAP_SINGLE_COMPLETE);
        assert_eq!(tdec.drop_stale_head, 0);
        assert_eq!(tdec.sdl0, 120);

        // MRU policy roundtrip
        let mut mru = MruPolicyState::new(0);
        ferro_wifi_mru_init(&mut mru, 1);
        let mut enable = false;
        let mut cmd16 = [0u8; 16];
        assert_eq!(
            ferro_wifi_mru_on_bss_change(&mut mru, true, true, 1, 2, true, &mut enable, cmd16.as_mut_ptr()),
            1
        );
        assert!(enable);
        assert_eq!(cmd16, build_pp_mru_cmd(true));
        assert_eq!(ferro_wifi_mru_finish_apply(&mut mru, true, 0, true), FWK_OK);
        assert_eq!(ferro_wifi_mru_debugfs_get(&mru, true), 1);

        // BA scheduler & WTBL poll throttle roundtrip
        let req = BaCheckRequest {
            woe_active: true,
            wcid_idx: 130,
            def_wcid_idx: 128,
            wcid_is_sta: true,
            wcid_sta_disabled: false,
            def_is_sta: true,
            def_sta_disabled: false,
            sta_wme: true,
            is_mlo: true,
            mlo_target: true,
            def_is_deflink: true,
            woe_vport: 16,
            woe_mld_secure: true,
            has_ht: true,
            has_he: true,
            has_eht: true,
            ampdu_state_mask: 0,
            tid: 0,
        };
        let mut out_wcid = 0u16;
        let mut out_tid = 0u8;
        assert_eq!(
            ferro_wifi_ba_check_tid(ctx, &req, 100_000, &mut out_wcid, &mut out_tid),
            FWK_BA_DECISION_START_SESSION
        );
        assert_eq!((out_wcid, out_tid), (128, 0));
        assert_eq!(
            ferro_wifi_ba_check_tid(ctx, &req, 500_000, &mut out_wcid, &mut out_tid),
            FWK_BA_DECISION_RATE_LIMITED
        );
        assert!(ferro_wifi_should_poll_sta(ctx, true, 128, 1_000));
        assert!(!ferro_wifi_should_poll_sta(ctx, true, 128, 100_000));
        assert!(ferro_wifi_should_poll_sta(ctx, true, 128, 251_000));

        // Control policy & v7 drop histogram roundtrip
        let band_cnts = [7168u32, 16384u32];
        let mut pools = RedTokenPools {
            hw_tkn: [0; 4],
            sw_tkn: 0,
            _pad: 0,
        };
        assert_eq!(
            ferro_wifi_ctrl_get_red_tokens(true, band_cnts.as_ptr(), 2, 2048, &mut pools),
            FWK_OK
        );
        assert_eq!(pools.hw_tkn, [7168, 16384, 16384, 2048]);
        assert_eq!(pools.sw_tkn, 8192);
        assert_eq!(ferro_wifi_ctrl_clamp_eht160_backoff(99), 8);
        assert_eq!(ferro_wifi_ctrl_effective_rts_thresh(true, u32::MAX), 2347);
        assert_eq!(ferro_wifi_txs_ppdu_net_tx_bytes(500, 1200), 0);

        let w_r16: u32 = telemetry::MT_TXFREE_INFO_HEADER | (3u32 << 28) | 0x10;
        assert!(ferro_wifi_v7_drop_is_s3_r16(7, w_r16));
        let mut hist = V7DropHistogram::new();
        let words = [w_r16.to_le()];
        assert_eq!(
            ferro_wifi_v7_drop_record_pair(&mut hist, words.as_ptr(), 1, 1, 1, 0),
            FWK_OK
        );
        let key = ferro_wifi_v7_drop_encode_key(
            ferro_wifi_v7_drop_classify_source(1, 1, 0),
            3,
            0x10,
        );
        assert_eq!(hist.find_key(key).unwrap().headers, 1);

        // Unaligned WoeRxTag pointer and unaligned sdp0_pa must fail cleanly without UB.
        #[repr(C, align(4))]
        struct AlignedScratch([u8; 32]);
        let raw = AlignedScratch([0u8; 32]);
        let unaligned_ptr = unsafe { raw.0.as_ptr().add(1) as *const WoeRxTag };
        let mut out_tok = 0u16;
        assert_eq!(
            ferro_wifi_rro_validate_tag(unaligned_ptr, 0x1000, 0x2000, 0x2000, 0x1000, &mut out_tok),
            rro_rx::RxTagError::BadMagic as u8
        );
        let valid_tag = rro_rx::WoeRxTag::new(77, 0);
        assert_eq!(
            ferro_wifi_rro_validate_tag(&valid_tag, 0x1004, 0x2000, 0x2000, 0x1004, &mut out_tok),
            rro_rx::RxTagError::InvalidPa as u8
        );
        assert_eq!(
            ferro_wifi_rro_validate_tag(&valid_tag, 0x1000, 0x2000, 0x2000, 0x1000, &mut out_tok),
            0
        );
        assert_eq!(out_tok, 77);
    }
}
