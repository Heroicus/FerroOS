// SPDX-License-Identifier: GPL-2.0-only
//! Lazy BPool (`259` / `263`) lifecycle finite-state machine:
//! `UNINIT (idle) -> ALLOCATING -> ACTIVE -> BURST -> SHRINKING (hysteresis) -> TEARDOWN`
//!
//! Guarantees **zero leaked buffers** across OOM, ring-full, double-free, and
//! concurrent PD0/PD1 error paths via a 256-bit occupancy bitmap, per-slot
//! generation tokens, owner tagging, and strict structural invariants.

use core::ptr;

use crate::{
    FERRO_SEC_EBUSY, FERRO_SEC_EINVAL, FERRO_SEC_ENODEV, FERRO_SEC_ENOMEM, FERRO_SEC_ENOSPC,
    FERRO_SEC_ESTALE, FERRO_SEC_OK,
};

// ---------------------------------------------------------------------------
// Constants (matching patches 258/259/263)
// ---------------------------------------------------------------------------

pub const BPOOL_MAX_SLOTS: usize = 256;
pub const BPOOL_DEF_SLOTS: u16 = 128;
pub const BPOOL_MIN_SLOTS: u16 = 16;
pub const BPOOL_CHUNK_SLOTS: u16 = 16;
pub const BPOOL_SLOT_SIZE: u32 = 20480;
pub const BPOOL_BITMAP_WORDS: usize = BPOOL_MAX_SLOTS / 64;

pub const BPOOL_DEFAULT_IDLE_MS: u32 = 120_000;
pub const BPOOL_DEFAULT_OOM_COOLDOWN_MS: u32 = 5_000;
pub const BPOOL_DEFAULT_SHRINK_HYST_MS: u32 = 10_000;

/// Lazy BPool FSM states (`FerroSecBpoolSnap::state`).
pub const BPOOL_STATE_UNINIT: u8 = 0;
pub const BPOOL_STATE_ALLOCATING: u8 = 1;
pub const BPOOL_STATE_ACTIVE: u8 = 2;
pub const BPOOL_STATE_BURST: u8 = 3;
pub const BPOOL_STATE_SHRINKING: u8 = 4;
pub const BPOOL_STATE_TEARDOWN: u8 = 5;

/// Buffer ownership tags for error-path isolation & zero-leak reclamation.
pub const BPOOL_OWNER_NONE: u8 = 0;
pub const BPOOL_OWNER_PD0_ENC: u8 = 1;
pub const BPOOL_OWNER_PD0_DEC: u8 = 2;
pub const BPOOL_OWNER_PD1: u8 = 3;

/// Follow-up action hints emitted by `alloc_slot` / `tick`.
pub const BPOOL_ACT_NONE: u8 = 0;
pub const BPOOL_ACT_INIT_SYNC: u8 = 1;
pub const BPOOL_ACT_INIT_ASYNC: u8 = 2;
pub const BPOOL_ACT_EXPAND_BURST: u8 = 3;
pub const BPOOL_ACT_SHRINK_TO_BASE: u8 = 4;
pub const BPOOL_ACT_RELEASE_IDLE: u8 = 5;

// ---------------------------------------------------------------------------
// #[repr(C)] FFI Structures
// ---------------------------------------------------------------------------

/// Configuration for initializing a caller-owned `FerroSecBpool`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecBpoolCfg {
    pub base_slots: u16,
    pub max_slots: u16,
    pub burst_high_pct: u8,
    pub shrink_low_pct: u8,
    pub enabled: u8,
    pub dual_dma_ok: u8,
    pub idle_timeout_ms: u32,
    pub oom_cooldown_ms: u32,
    pub shrink_hyst_ms: u32,
}

/// Output of `ferro_sec_bpool_alloc_slot`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecBpoolAllocRes {
    pub token: u32,
    pub slot_idx: u16,
    pub action_hint: u8,
    pub state: u8,
}

/// Output of `ferro_sec_bpool_tick`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecBpoolTickAction {
    pub action: u8,
    pub state: u8,
    pub target_slots: u16,
    pub next_check_ms: u32,
}

/// Audit and telemetry snapshot returned by `ferro_sec_bpool_audit`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FerroSecBpoolSnap {
    pub lazy_inits: u64,
    pub burst_expansions: u64,
    pub shrink_cycles: u64,
    pub idle_releases: u64,
    pub oom_failures: u64,
    pub double_free_blocked: u64,
    pub owner_reclaims: u64,
    pub alloc_bytes: u64,
    pub active_gcm_tfms: u32,
    pub total_slots: u16,
    pub base_slots: u16,
    pub max_slots: u16,
    pub free_count: u16,
    pub in_use: u16,
    pub bitmap_popcount: u16,
    pub state: u8,
    pub removing: u8,
    pub invariants_ok: u8,
    pub _pad: [u8; 5],
}

/// Caller-owned Lazy BPool FSM state.
#[repr(C)]
pub struct FerroSecBpool {
    pub state: u8,
    pub enabled: u8,
    pub dual_dma_ok: u8,
    pub removing: u8,
    pub burst_high_pct: u8,
    pub shrink_low_pct: u8,
    pub _pad0: u16,

    pub base_slots: u16,
    pub max_slots: u16,
    pub total_slots: u16,
    pub free_head: u16,
    pub free_tail: u16,
    pub free_count: u16,
    pub in_use: u16,
    pub _pad1: u16,

    pub idle_timeout_ms: u32,
    pub oom_cooldown_ms: u32,
    pub shrink_hyst_ms: u32,
    pub active_gcm_tfms: u32,
    pub next_token: u32,
    pub _pad2: u32,

    pub idle_since_ms: u64,
    pub oom_fail_ms: u64,
    pub low_util_since_ms: u64,
    pub oom_fail_valid: u8,
    pub low_util_armed: u8,
    pub idle_armed: u8,
    pub _pad3: [u8; 5],

    pub lazy_inits: u64,
    pub burst_expansions: u64,
    pub shrink_cycles: u64,
    pub idle_releases: u64,
    pub oom_failures: u64,
    pub double_free_blocked: u64,
    pub owner_reclaims: u64,

    pub slot_in_use: [u64; BPOOL_BITMAP_WORDS],
    pub free_ring: [u16; BPOOL_MAX_SLOTS],
    pub slot_owner: [u8; BPOOL_MAX_SLOTS],
    pub slot_token: [u32; BPOOL_MAX_SLOTS],
}

// ---------------------------------------------------------------------------
// Wrap-Safe Time & Bitmap Helpers
// ---------------------------------------------------------------------------

#[inline]
const fn elapsed_u64(now: u64, since: u64) -> u64 {
    let d = now.wrapping_sub(since) as i64;
    if d <= 0 {
        0
    } else {
        d as u64
    }
}

#[inline]
const fn next_ring_idx(idx: u16, cap: u16) -> u16 {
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

impl FerroSecBpool {
    /// Initializes a caller-owned `FerroSecBpool` in-place (zero stack temp).
    pub unsafe fn init_in_place(dst: *mut Self, cfg: &FerroSecBpoolCfg) -> i32 {
        if dst.is_null() {
            return FERRO_SEC_EINVAL;
        }
        ptr::write_bytes(dst, 0, 1);
        let pool = &mut *dst;

        let mut base = if cfg.base_slots == 0 {
            BPOOL_DEF_SLOTS
        } else {
            cfg.base_slots
        };
        if base < BPOOL_MIN_SLOTS {
            base = BPOOL_MIN_SLOTS;
        }
        if (base as usize) > BPOOL_MAX_SLOTS {
            base = BPOOL_MAX_SLOTS as u16;
        }

        let mut max_s = if cfg.max_slots == 0 {
            BPOOL_MAX_SLOTS as u16
        } else {
            cfg.max_slots
        };
        if max_s < base {
            max_s = base;
        }
        if (max_s as usize) > BPOOL_MAX_SLOTS {
            max_s = BPOOL_MAX_SLOTS as u16;
        }

        let high_pct = if cfg.burst_high_pct == 0 || cfg.burst_high_pct > 100 {
            75
        } else {
            cfg.burst_high_pct
        };
        let low_pct = if cfg.shrink_low_pct == 0 || cfg.shrink_low_pct >= high_pct {
            25
        } else {
            cfg.shrink_low_pct
        };

        pool.state = BPOOL_STATE_UNINIT;
        pool.enabled = if cfg.enabled != 0 { 1 } else { 0 };
        pool.dual_dma_ok = if cfg.dual_dma_ok != 0 { 1 } else { 0 };
        pool.removing = 0;
        pool.burst_high_pct = high_pct;
        pool.shrink_low_pct = low_pct;
        pool.base_slots = base;
        pool.max_slots = max_s;
        pool.idle_timeout_ms = cfg.idle_timeout_ms;
        pool.oom_cooldown_ms = if cfg.oom_cooldown_ms == 0 {
            BPOOL_DEFAULT_OOM_COOLDOWN_MS
        } else {
            cfg.oom_cooldown_ms
        };
        pool.shrink_hyst_ms = if cfg.shrink_hyst_ms == 0 {
            BPOOL_DEFAULT_SHRINK_HYST_MS
        } else {
            cfg.shrink_hyst_ms
        };
        pool.next_token = 1;
        FERRO_SEC_OK
    }

    #[inline]
    fn slot_is_used(&self, idx: u16) -> bool {
        let word = (idx as usize) >> 6;
        let bit = (idx as usize) & 63;
        match self.slot_in_use.get(word) {
            Some(&w) => (w & (1u64 << bit)) != 0,
            None => false,
        }
    }

    #[inline]
    fn slot_set_used(&mut self, idx: u16, used: bool) {
        let word = (idx as usize) >> 6;
        let bit = (idx as usize) & 63;
        if let Some(w) = self.slot_in_use.get_mut(word) {
            if used {
                *w |= 1u64 << bit;
            } else {
                *w &= !(1u64 << bit);
            }
        }
    }

    #[inline]
    fn is_ready_state(&self) -> bool {
        self.state == BPOOL_STATE_ACTIVE
            || self.state == BPOOL_STATE_BURST
            || self.state == BPOOL_STATE_SHRINKING
    }

    #[inline]
    fn cooldown_active(&self, now_ms: u64) -> bool {
        self.oom_fail_valid != 0
            && elapsed_u64(now_ms, self.oom_fail_ms) < (self.oom_cooldown_ms as u64)
    }

    #[inline]
    fn alloc_token(&mut self) -> u32 {
        let tok = self.next_token;
        let mut next = tok.wrapping_add(1);
        if next == 0 {
            next = 1;
        }
        self.next_token = next;
        tok
    }

    #[inline]
    fn mark_idle(&mut self, now_ms: u64) {
        self.idle_since_ms = now_ms;
        self.idle_armed = 1;
    }

    /// Rebuilds `free_ring` cleanly from the occupancy bitmap over `[0 .. total_slots)`.
    /// Called only on structural resize (burst expansion / shrink) so there are
    /// NEVER gaps, duplicates, or out-of-range indices in `free_ring`.
    fn rebuild_free_ring(&mut self) {
        let mut count = 0u16;
        let mut idx = 0u16;
        while idx < self.total_slots {
            if !self.slot_is_used(idx) {
                if let Some(dst) = self.free_ring.get_mut(count as usize) {
                    *dst = idx;
                }
                count += 1;
            }
            idx += 1;
        }
        self.free_head = 0;
        self.free_tail = if count >= self.total_slots { 0 } else { count };
        self.free_count = count;
    }

    /// Begins lazy allocation (`UNINIT -> ALLOCATING`), honoring OOM cooldown.
    pub fn begin_alloc(&mut self, now_ms: u64, ignore_cooldown: bool) -> Result<u16, i32> {
        if self.removing != 0 || self.state == BPOOL_STATE_TEARDOWN {
            return Err(FERRO_SEC_ENODEV);
        }
        if self.is_ready_state() {
            return Ok(self.total_slots);
        }
        if self.enabled == 0 || self.dual_dma_ok == 0 {
            return Err(FERRO_SEC_ENODEV);
        }
        if self.state == BPOOL_STATE_ALLOCATING {
            return Err(FERRO_SEC_EBUSY);
        }
        if !ignore_cooldown && self.cooldown_active(now_ms) {
            return Err(FERRO_SEC_ENOMEM);
        }

        self.state = BPOOL_STATE_ALLOCATING;
        Ok(self.base_slots)
    }

    /// Completes lazy allocation. If `built_slots < BPOOL_MIN_SLOTS`, treats as
    /// OOM rollback (`ALLOCATING -> UNINIT`), arms cooldown, and guarantees 0 slots.
    pub fn commit_alloc(&mut self, built_slots: u16, now_ms: u64) -> i32 {
        if self.state != BPOOL_STATE_ALLOCATING {
            return FERRO_SEC_EINVAL;
        }
        if built_slots < BPOOL_MIN_SLOTS || (built_slots as usize) > BPOOL_MAX_SLOTS {
            self.total_slots = 0;
            self.free_count = 0;
            self.free_head = 0;
            self.free_tail = 0;
            self.in_use = 0;
            self.slot_in_use = [0; BPOOL_BITMAP_WORDS];
            self.oom_fail_ms = now_ms;
            self.oom_fail_valid = 1;
            self.oom_failures = self.oom_failures.saturating_add(1);
            self.state = BPOOL_STATE_UNINIT;
            return FERRO_SEC_ENOMEM;
        }

        let capped = if built_slots > self.max_slots {
            self.max_slots
        } else {
            built_slots
        };
        self.total_slots = capped;
        self.in_use = 0;
        self.slot_in_use = [0; BPOOL_BITMAP_WORDS];
        let mut i = 0usize;
        while i < BPOOL_MAX_SLOTS {
            if let Some(o) = self.slot_owner.get_mut(i) {
                *o = BPOOL_OWNER_NONE;
            }
            if let Some(t) = self.slot_token.get_mut(i) {
                *t = 0;
            }
            i += 1;
        }
        self.rebuild_free_ring();
        self.oom_fail_valid = 0;
        self.low_util_armed = 0;
        self.state = if capped > self.base_slots {
            BPOOL_STATE_BURST
        } else {
            BPOOL_STATE_ACTIVE
        };
        self.mark_idle(now_ms);
        self.lazy_inits = self.lazy_inits.saturating_add(1);
        FERRO_SEC_OK
    }

    /// Allocates one buffer slot for `owner`, returning a unique generation token
    /// and an optional lifecycle hint (`INIT_SYNC`, `INIT_ASYNC`, `EXPAND_BURST`).
    pub fn alloc_slot(
        &mut self,
        owner: u8,
        may_sleep: bool,
        now_ms: u64,
        out: &mut FerroSecBpoolAllocRes,
    ) -> i32 {
        *out = FerroSecBpoolAllocRes {
            token: 0,
            slot_idx: 0,
            action_hint: BPOOL_ACT_NONE,
            state: self.state,
        };

        if owner == BPOOL_OWNER_NONE || owner > BPOOL_OWNER_PD1 {
            return FERRO_SEC_EINVAL;
        }
        if self.removing != 0 || self.state == BPOOL_STATE_TEARDOWN {
            return FERRO_SEC_ENOSPC;
        }

        if !self.is_ready_state() {
            if self.state == BPOOL_STATE_UNINIT
                && self.enabled != 0
                && self.dual_dma_ok != 0
                && !self.cooldown_active(now_ms)
            {
                out.action_hint = if may_sleep {
                    BPOOL_ACT_INIT_SYNC
                } else {
                    BPOOL_ACT_INIT_ASYNC
                };
            }
            return FERRO_SEC_ENOSPC;
        }

        if self.free_count == 0 || self.total_slots == 0 {
            if self.total_slots < self.max_slots && !self.cooldown_active(now_ms) {
                out.action_hint = BPOOL_ACT_EXPAND_BURST;
            }
            return FERRO_SEC_ENOSPC;
        }

        let head = self.free_head as usize;
        let idx = match self.free_ring.get(head) {
            Some(&v) => v,
            None => return FERRO_SEC_ENOSPC,
        };
        if idx >= self.total_slots || self.slot_is_used(idx) {
            return FERRO_SEC_ENOSPC;
        }

        self.free_head = next_ring_idx(self.free_head, self.total_slots);
        self.free_count -= 1;
        self.in_use += 1;
        self.idle_armed = 0;

        let tok = self.alloc_token();
        self.slot_set_used(idx, true);
        if let Some(o) = self.slot_owner.get_mut(idx as usize) {
            *o = owner;
        }
        if let Some(t) = self.slot_token.get_mut(idx as usize) {
            *t = tok;
        }

        // Hysteresis cancellation if utilization climbs back above low threshold.
        let util_num = (self.in_use as u32) * 100;
        let high_thresh = (self.total_slots as u32) * (self.burst_high_pct as u32);
        let low_thresh = (self.total_slots as u32) * (self.shrink_low_pct as u32);

        if util_num > low_thresh {
            self.low_util_armed = 0;
            if self.state == BPOOL_STATE_SHRINKING {
                self.state = if self.total_slots > self.base_slots {
                    BPOOL_STATE_BURST
                } else {
                    BPOOL_STATE_ACTIVE
                };
            }
        }

        if util_num >= high_thresh
            && self.total_slots < self.max_slots
            && !self.cooldown_active(now_ms)
        {
            out.action_hint = BPOOL_ACT_EXPAND_BURST;
        }

        out.slot_idx = idx;
        out.token = tok;
        out.state = self.state;
        FERRO_SEC_OK
    }

    /// Returns a single slot, verifying bitmap occupancy and generation token.
    pub fn free_slot(&mut self, slot_idx: u16, token: u32, now_ms: u64) -> i32 {
        if slot_idx >= self.total_slots
            || self.in_use == 0
            || self.free_count >= self.total_slots
            || !self.slot_is_used(slot_idx)
        {
            self.double_free_blocked = self.double_free_blocked.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }
        let stored_tok = self.slot_token.get(slot_idx as usize).copied().unwrap_or(0);
        if token == 0 || stored_tok != token {
            self.double_free_blocked = self.double_free_blocked.saturating_add(1);
            return FERRO_SEC_ESTALE;
        }

        self.slot_set_used(slot_idx, false);
        if let Some(o) = self.slot_owner.get_mut(slot_idx as usize) {
            *o = BPOOL_OWNER_NONE;
        }
        if let Some(t) = self.slot_token.get_mut(slot_idx as usize) {
            *t = 0;
        }

        let tail = self.free_tail as usize;
        if let Some(dst) = self.free_ring.get_mut(tail) {
            *dst = slot_idx;
        }
        self.free_tail = next_ring_idx(self.free_tail, self.total_slots);
        self.free_count += 1;
        self.in_use -= 1;

        if self.in_use == 0 {
            self.mark_idle(now_ms);
        }
        FERRO_SEC_OK
    }

    /// Batch-frees up to `count` slots (used by PD0 completion drain).
    pub fn free_batch(&mut self, slot_ids: &[u16], tokens: &[u32], now_ms: u64) -> u16 {
        let mut n = slot_ids.len();
        if tokens.len() < n {
            n = tokens.len();
        }
        let mut freed = 0u16;
        let mut i = 0usize;
        while i < n {
            if let (Some(&idx), Some(&tok)) = (slot_ids.get(i), tokens.get(i)) {
                if self.free_slot(idx, tok, now_ms) == FERRO_SEC_OK {
                    freed += 1;
                }
            }
            i += 1;
        }
        freed
    }

    /// Commits a burst expansion (`ACTIVE/BURST -> BURST`), appending newly
    /// allocated chunk slots cleanly without disturbing in-use slots.
    pub fn commit_burst(&mut self, added_slots: u16, now_ms: u64) -> i32 {
        if self.removing != 0 || !self.is_ready_state() {
            return FERRO_SEC_ENODEV;
        }
        if added_slots == 0 {
            // Burst expansion OOM: stay safely in current tier with cooldown.
            self.oom_fail_ms = now_ms;
            self.oom_fail_valid = 1;
            self.oom_failures = self.oom_failures.saturating_add(1);
            return FERRO_SEC_ENOMEM;
        }

        let new_total_u32 = (self.total_slots as u32).saturating_add(added_slots as u32);
        if new_total_u32 > (self.max_slots as u32) || new_total_u32 > (BPOOL_MAX_SLOTS as u32) {
            return FERRO_SEC_EINVAL;
        }

        self.total_slots = new_total_u32 as u16;
        self.rebuild_free_ring();
        self.state = BPOOL_STATE_BURST;
        self.low_util_armed = 0;
        self.oom_fail_valid = 0;
        self.burst_expansions = self.burst_expansions.saturating_add(1);
        FERRO_SEC_OK
    }

    /// Periodic / event-driven hysteresis tick evaluating shrink (`BURST ->
    /// SHRINKING -> ACTIVE`) and full idle reclaim (`ACTIVE -> TEARDOWN -> UNINIT`).
    pub fn tick(&mut self, now_ms: u64) -> FerroSecBpoolTickAction {
        let mut act = FerroSecBpoolTickAction {
            action: BPOOL_ACT_NONE,
            state: self.state,
            target_slots: self.total_slots,
            next_check_ms: 0,
        };

        if self.removing != 0 || !self.is_ready_state() || self.total_slots == 0 {
            return act;
        }

        // 1. Check burst -> shrink hysteresis when expanded above base_slots.
        if self.total_slots > self.base_slots {
            let util_num = (self.in_use as u32) * 100;
            let low_thresh = (self.total_slots as u32) * (self.shrink_low_pct as u32);
            if util_num <= low_thresh {
                if self.low_util_armed == 0 {
                    self.low_util_since_ms = now_ms;
                    self.low_util_armed = 1;
                    act.next_check_ms = self.shrink_hyst_ms;
                } else {
                    let el = elapsed_u64(now_ms, self.low_util_since_ms);
                    if el >= (self.shrink_hyst_ms as u64) {
                        self.state = BPOOL_STATE_SHRINKING;
                        act.state = self.state;
                        if self.upper_tail_idle(self.base_slots) {
                            act.action = BPOOL_ACT_SHRINK_TO_BASE;
                            act.target_slots = self.base_slots;
                        } else {
                            // Upper burst slots still draining; recheck soon.
                            act.next_check_ms = 500;
                        }
                    } else {
                        act.next_check_ms = (self.shrink_hyst_ms as u64 - el) as u32;
                    }
                }
            } else {
                self.low_util_armed = 0;
                self.state = BPOOL_STATE_BURST;
                act.state = self.state;
            }
            return act;
        }

        // 2. At base_slots: evaluate full idle release (suppressed while GCM TFMs active).
        if self.in_use == 0
            && self.free_count == self.total_slots
            && self.active_gcm_tfms == 0
            && self.idle_timeout_ms > 0
        {
            if self.idle_armed == 0 {
                self.mark_idle(now_ms);
                act.next_check_ms = self.idle_timeout_ms;
            } else {
                let el = elapsed_u64(now_ms, self.idle_since_ms);
                if el >= (self.idle_timeout_ms as u64) {
                    act.action = BPOOL_ACT_RELEASE_IDLE;
                    act.target_slots = 0;
                } else {
                    act.next_check_ms = (self.idle_timeout_ms as u64 - el) as u32;
                }
            }
        }

        act
    }

    fn upper_tail_idle(&self, new_total: u16) -> bool {
        let mut idx = new_total;
        while idx < self.total_slots {
            if self.slot_is_used(idx) {
                return false;
            }
            idx += 1;
        }
        true
    }

    /// Commits a shrink back to `new_total_slots` (typically `base_slots`),
    /// refusing if any slot in `[new_total_slots .. total_slots)` is still in use.
    pub fn commit_shrink(&mut self, new_total_slots: u16, now_ms: u64) -> i32 {
        if self.state != BPOOL_STATE_SHRINKING && self.state != BPOOL_STATE_BURST {
            return FERRO_SEC_EINVAL;
        }
        if new_total_slots < BPOOL_MIN_SLOTS || new_total_slots >= self.total_slots {
            return FERRO_SEC_EINVAL;
        }
        if !self.upper_tail_idle(new_total_slots) {
            return FERRO_SEC_EBUSY;
        }

        self.total_slots = new_total_slots;
        self.rebuild_free_ring();
        self.low_util_armed = 0;
        self.state = if self.total_slots > self.base_slots {
            BPOOL_STATE_BURST
        } else {
            BPOOL_STATE_ACTIVE
        };
        if self.in_use == 0 {
            self.mark_idle(now_ms);
        }
        self.shrink_cycles = self.shrink_cycles.saturating_add(1);
        FERRO_SEC_OK
    }

    /// Updates active GCM TFM reference count (`263`: suppresses idle reclaim
    /// while active; re-arms idle timer when count drops to 0 with `in_use == 0`).
    pub fn set_active_gcm_tfms(&mut self, count: u32, now_ms: u64) {
        self.active_gcm_tfms = count;
        if count == 0 && self.is_ready_state() && self.in_use == 0 {
            self.mark_idle(now_ms);
        }
    }

    /// Begins releasing the pool (`ACTIVE/BURST/SHRINKING -> TEARDOWN`) when all
    /// buffers have been returned. Refuses with `-EBUSY` if any buffer is in use!
    pub fn begin_release(&mut self, now_ms: u64, force: bool) -> i32 {
        if self.state == BPOOL_STATE_UNINIT {
            return FERRO_SEC_OK;
        }
        if !self.is_ready_state() {
            return FERRO_SEC_EBUSY;
        }
        if self.in_use > 0 || self.free_count != self.total_slots {
            return FERRO_SEC_EBUSY;
        }
        if !force {
            if self.active_gcm_tfms > 0
                || self.idle_timeout_ms == 0
                || self.idle_armed == 0
                || elapsed_u64(now_ms, self.idle_since_ms) < (self.idle_timeout_ms as u64)
            {
                return FERRO_SEC_EBUSY;
            }
        }
        self.state = BPOOL_STATE_TEARDOWN;
        FERRO_SEC_OK
    }

    /// Finishes pool release (`TEARDOWN -> UNINIT`) after caller unmaps/frees DMA pages.
    pub fn finish_release(&mut self) -> i32 {
        if self.state != BPOOL_STATE_TEARDOWN {
            return FERRO_SEC_EINVAL;
        }
        if self.in_use != 0 {
            return FERRO_SEC_EBUSY;
        }
        self.total_slots = 0;
        self.free_head = 0;
        self.free_tail = 0;
        self.free_count = 0;
        self.slot_in_use = [0; BPOOL_BITMAP_WORDS];
        self.oom_fail_valid = 0;
        self.low_util_armed = 0;
        self.idle_armed = 0;
        self.state = BPOOL_STATE_UNINIT;
        self.idle_releases = self.idle_releases.saturating_add(1);
        FERRO_SEC_OK
    }

    /// Marks the pool as permanently removing (driver unload), blocking all new
    /// allocations immediately. Returns `OK` if `in_use == 0`, else `-EBUSY`
    /// indicating the caller must drain in-flight PD0/PD1 slots first.
    pub fn begin_teardown(&mut self) -> i32 {
        self.removing = 1;
        if self.in_use > 0 {
            return FERRO_SEC_EBUSY;
        }
        if self.state != BPOOL_STATE_UNINIT {
            self.state = BPOOL_STATE_TEARDOWN;
        }
        FERRO_SEC_OK
    }

    /// Emergency zero-leak reclamation of all slots owned by `owner` (e.g., on
    /// PD0 ENC/DEC or PD1 hardware reset / abort path).
    pub fn reclaim_owner(&mut self, owner: u8, now_ms: u64) -> Result<u16, i32> {
        if owner == BPOOL_OWNER_NONE || owner > BPOOL_OWNER_PD1 {
            return Err(FERRO_SEC_EINVAL);
        }
        let mut reclaimed = 0u16;
        let mut idx = 0u16;
        while idx < self.total_slots {
            let is_match = self.slot_is_used(idx)
                && self.slot_owner.get(idx as usize).copied().unwrap_or(0) == owner;
            if is_match {
                let tok = self.slot_token.get(idx as usize).copied().unwrap_or(0);
                if self.free_slot(idx, tok, now_ms) == FERRO_SEC_OK {
                    reclaimed += 1;
                    self.owner_reclaims = self.owner_reclaims.saturating_add(1);
                }
            }
            idx += 1;
        }
        Ok(reclaimed)
    }

    /// Audits all zero-leak structural invariants in O(total_slots):
    /// 1. `free_count + in_use == total_slots`
    /// 2. `popcount(slot_in_use) == in_use`
    /// 3. Zero out-of-range bits set in `slot_in_use`
    /// 4. Every entry in the active `free_ring` window is distinct, `< total_slots`,
    ///    and has its `slot_in_use` bit cleared.
    pub fn audit(&self) -> FerroSecBpoolSnap {
        let mut pop = 0u16;
        let mut oob_bit = false;
        let mut i = 0u16;
        while (i as usize) < BPOOL_MAX_SLOTS {
            if self.slot_is_used(i) {
                if i >= self.total_slots {
                    oob_bit = true;
                } else {
                    pop += 1;
                }
            }
            i += 1;
        }

        let mut free_ring_ok = true;
        let mut seen = [0u64; BPOOL_BITMAP_WORDS];
        if self.total_slots > 0 {
            let mut cur = self.free_head;
            let mut step = 0u16;
            while step < self.free_count {
                let slot = self.free_ring.get(cur as usize).copied().unwrap_or(u16::MAX);
                if slot >= self.total_slots || self.slot_is_used(slot) {
                    free_ring_ok = false;
                    break;
                }
                let w = (slot as usize) >> 6;
                let b = (slot as usize) & 63;
                if let Some(word) = seen.get_mut(w) {
                    if (*word & (1u64 << b)) != 0 {
                        free_ring_ok = false;
                        break;
                    }
                    *word |= 1u64 << b;
                }
                cur = next_ring_idx(cur, self.total_slots);
                step += 1;
            }
        } else if self.free_count != 0 || self.in_use != 0 {
            free_ring_ok = false;
        }

        let inv_ok = !oob_bit
            && free_ring_ok
            && self.free_count.saturating_add(self.in_use) == self.total_slots
            && pop == self.in_use;

        let alloc_bytes = if self.is_ready_state() {
            // Both WC src + cached dst sides (2 * total_slots * 20 KiB).
            (self.total_slots as u64) * (BPOOL_SLOT_SIZE as u64) * 2
        } else {
            0
        };

        FerroSecBpoolSnap {
            lazy_inits: self.lazy_inits,
            burst_expansions: self.burst_expansions,
            shrink_cycles: self.shrink_cycles,
            idle_releases: self.idle_releases,
            oom_failures: self.oom_failures,
            double_free_blocked: self.double_free_blocked,
            owner_reclaims: self.owner_reclaims,
            alloc_bytes,
            active_gcm_tfms: self.active_gcm_tfms,
            total_slots: self.total_slots,
            base_slots: self.base_slots,
            max_slots: self.max_slots,
            free_count: self.free_count,
            in_use: self.in_use,
            bitmap_popcount: pop,
            state: self.state,
            removing: self.removing,
            invariants_ok: if inv_ok { 1 } else { 0 },
            _pad: [0; 5],
        }
    }
}
