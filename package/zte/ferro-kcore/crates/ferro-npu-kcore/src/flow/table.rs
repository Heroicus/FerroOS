// SPDX-License-Identifier: GPL-2.0-only
//! Caller-owned hardware flow storage allocators (`#![no_std]`, zero heap):
//! - 4-way DDR cuckoo allocator with 1-hop Make-Before-Break relocation
//!   (`FnkCuckooMove`, zero-drop invariant, Patch 741).
//! - ZCAM 4x5 (5,120-slot on ZX279133) / 4x4 (4,096-slot on ZX279132) victim
//!   CAM bitmap with strictly monotonic `zcam_occupied` accounting and
//!   double-free rejection (Patch 741 / 749).
//! - IKEY 4,096-slot (8,192 on ZX279132) bitmap allocator.
//! - Refcounted `age` slot allocator + cropped Bank0 age sweep planner (Patch 741 / 779).

use super::errno::{EINVAL, ENOENT, ENOSPC, ESTALE, OK};
use super::hash_prim::{crc16_rev, crc32_rev_way};
use super::key::FAST_KEY_SIZE;

// ==================== Constants ====================

pub const DDR_WAYS_MAX: usize = 4;
pub const DDR_MAX_WAY_BUCKETS: u32 = 65_536;
pub const DDR_TOTAL_BUCKETS_MAX: u32 = (DDR_WAYS_MAX as u32) * DDR_MAX_WAY_BUCKETS;
pub const DDR_OWNER_NONE: u32 = u32::MAX;

/// Per-way hash selector byte (`zx279132_ddr_way_selector`, Patch 741).
pub const DDR_WAY_SELECTORS: [u8; DDR_WAYS_MAX] = [0x00, 0x08, 0x0c, 0x10];

/// Per-way 512-bit DDR entry footer byte (`zx279132_ddr_way_footer`, Patch 741).
pub const DDR_WAY_FOOTERS: [u8; DDR_WAYS_MAX] = [0xe0, 0xe8, 0xec, 0xf0];

pub const FAST_MULTI_SELECTOR: u8 = 0x01;
pub const FAST_FULL_SELECTOR: u8 = 0x00;
pub const FAST_FULL_FOOTER: u8 = 0xe0;

pub const ZCAM_BLOCKS: u8 = 4;
pub const ZCAM_CELLS_133: u8 = 5;
pub const ZCAM_CELLS_132: u8 = 4;
pub const ZCAM_ADDRS: usize = 256;
pub const ZCAM_SLOTS_133: usize = (ZCAM_BLOCKS as usize) * (ZCAM_CELLS_133 as usize) * ZCAM_ADDRS; // 5120
pub const ZCAM_SLOTS_132: usize = (ZCAM_BLOCKS as usize) * (ZCAM_CELLS_132 as usize) * ZCAM_ADDRS; // 4096

pub const IKEY_DEPTH_133: u16 = 4096;
pub const IKEY_DEPTH_132: u16 = 8192;

pub const AGE_BANK0_DEPTH_133: u32 = 1 << 17; // 131,072 slots = 1,024 rows * 128 bits
pub const AGE_ROW_BITS: u32 = 128;
pub const AGE_REFCNT_MAX: u8 = 250;
pub const AGE_SWEEP_MIN_MS: u64 = 2_000;

// ==================== Panic-Free Bitmap Primitives ====================

/// Returns the number of `u64` words required to hold `bits` bitmap entries.
#[inline]
pub const fn bitmap_words(bits: usize) -> usize {
    if bits == 0 {
        0
    } else {
        ((bits - 1) / 64) + 1
    }
}

#[inline]
pub fn bitmap_test(bits: &[u64], idx: usize) -> bool {
    let w = idx >> 6;
    let b = (idx & 63) as u32;
    match bits.get(w) {
        Some(&word) => ((word >> b) & 1) != 0,
        None => false,
    }
}

/// Sets bit `idx` and returns `Some(was_previously_set)`, or `None` if out of bounds.
#[inline]
pub fn bitmap_test_and_set(bits: &mut [u64], idx: usize) -> Option<bool> {
    let w = idx >> 6;
    let mask = 1u64 << ((idx & 63) as u32);
    let slot = bits.get_mut(w)?;
    let prev = (*slot & mask) != 0;
    *slot |= mask;
    Some(prev)
}

/// Clears bit `idx` and returns `Some(was_previously_set)`, or `None` if out of bounds.
#[inline]
pub fn bitmap_test_and_clear(bits: &mut [u64], idx: usize) -> Option<bool> {
    let w = idx >> 6;
    let mask = 1u64 << ((idx & 63) as u32);
    let slot = bits.get_mut(w)?;
    let prev = (*slot & mask) != 0;
    *slot &= !mask;
    Some(prev)
}

/// Finds the lowest clear bit strictly below `depth`.
pub fn bitmap_find_first_zero(bits: &[u64], depth: usize) -> Option<usize> {
    let total_words = bitmap_words(depth);
    let mut w = 0usize;
    while w < total_words {
        let word = *bits.get(w)?;
        let inv = !word;
        if inv != 0 {
            let bit = (w << 6) + (inv.trailing_zeros() as usize);
            if bit < depth {
                return Some(bit);
            }
            return None;
        }
        w += 1;
    }
    None
}

/// Finds the highest set bit strictly below `depth` (mirrors Linux `find_last_bit()`).
pub fn bitmap_find_last_one(bits: &[u64], depth: usize) -> Option<usize> {
    if depth == 0 {
        return None;
    }
    let total_words = bitmap_words(depth);
    if total_words > bits.len() {
        return None;
    }
    let mut w = total_words;
    while w > 0 {
        w -= 1;
        let mut word = *bits.get(w)?;
        let base = w << 6;
        if base + 64 > depth {
            let valid_bits = (depth - base) as u32;
            let mask = if valid_bits >= 64 {
                u64::MAX
            } else {
                (1u64 << valid_bits) - 1
            };
            word &= mask;
        }
        if word != 0 {
            let high_bit = 63 - (word.leading_zeros() as usize);
            return Some(base + high_bit);
        }
    }
    None
}

/// Counts set bits strictly below `depth`.
pub fn bitmap_weight(bits: &[u64], depth: usize) -> usize {
    let total_words = bitmap_words(depth);
    let mut acc = 0usize;
    let mut w = 0usize;
    while w < total_words {
        let Some(&raw) = bits.get(w) else { break };
        let base = w << 6;
        let word = if base + 64 > depth {
            let valid_bits = (depth - base) as u32;
            let mask = if valid_bits >= 64 {
                u64::MAX
            } else {
                (1u64 << valid_bits) - 1
            };
            raw & mask
        } else {
            raw
        };
        acc += word.count_ones() as usize;
        w += 1;
    }
    acc
}

// ==================== 4-Way DDR Cuckoo Allocator (Patch 741) ====================

/// Computes the global DDR bucket index for `(key, way)` given `way_buckets`
/// (power of two, `1..=65536`), bit-exact with `zx279132_ddr_way_bucket()`.
#[inline]
pub fn ddr_way_bucket(key: &[u8; FAST_KEY_SIZE], way: u8, way_buckets: u32) -> u32 {
    let w = (way as usize) & 3;
    let mut hash_input = [0u8; 49];
    hash_input[0] = DDR_WAY_SELECTORS[w];
    hash_input[1..1 + FAST_KEY_SIZE].copy_from_slice(key);
    let crc = crc32_rev_way(w as u8, &hash_input);
    let mask = way_buckets.saturating_sub(1);
    ((w as u32) * way_buckets) + (crc & mask)
}

/// 1-hop Make-Before-Break cuckoo relocation directive returned to the C/Rust
/// hardware writer so the relocated victim stays valid in hardware at BOTH
/// `src_bucket` and `dst_bucket` across the transition (zero packet drops).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FnkCuckooMove {
    pub valid: bool,
    pub src_way: u8,
    pub dst_way: u8,
    pub new_footer: u8,
    pub victim_owner_id: u32,
    pub src_bucket: u32,
    pub dst_bucket: u32,
}

impl FnkCuckooMove {
    pub const NONE: Self = Self {
        valid: false,
        src_way: 0,
        dst_way: 0,
        new_footer: 0,
        victim_owner_id: DDR_OWNER_NONE,
        src_bucket: 0,
        dst_bucket: 0,
    };
}

/// Allocation plan produced by [`DdrCuckooTable::plan_alloc`].
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FnkDdrAllocPlan {
    pub bucket: u32,
    pub way: u8,
    pub footer: u8,
    pub relocated: bool,
    pub _pad: u8,
    pub cuckoo_move: FnkCuckooMove,
}

/// Victim lookup descriptor returned by the caller's owner-key resolver during
/// 1-hop cuckoo probing.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DdrVictimInfo {
    pub key: [u8; FAST_KEY_SIZE],
    /// Must be `false` for stale, retired, or quarantined entries.
    pub relocatable: bool,
    pub _pad: [u8; 3],
}

/// Caller-owned 4-way DDR cuckoo table (`ways` in `1..=4`, `way_buckets`
/// power-of-two in `1..=65536`).
pub struct DdrCuckooTable<'a> {
    used: &'a mut [u64],
    owners: &'a mut [u32],
    ways: u8,
    way_buckets: u32,
    occupied: u32,
    relocations: u64,
}

impl<'a> DdrCuckooTable<'a> {
    /// Creates a new caller-owned 4-way DDR cuckoo allocator.
    ///
    /// - `ways`: `1..=4` (4 for ZX279133/ZX279132 4-bulk DDR).
    /// - `way_buckets`: power-of-two buckets per way (`1..=65536`).
    /// - `used`: caller-owned bitmap of at least `bitmap_words(ways * way_buckets)` `u64`s.
    /// - `owners`: caller-owned owner-ID slice of at least `ways * way_buckets` `u32`s
    ///   (caller initializes unused slots to `DDR_OWNER_NONE`, or calls [`Self::clear_all`]).
    pub fn new(
        used: &'a mut [u64],
        owners: &'a mut [u32],
        ways: u8,
        way_buckets: u32,
    ) -> Result<Self, i32> {
        if ways == 0
            || (ways as usize) > DDR_WAYS_MAX
            || way_buckets == 0
            || way_buckets > DDR_MAX_WAY_BUCKETS
            || !way_buckets.is_power_of_two()
        {
            return Err(EINVAL);
        }
        let total = (ways as usize) * (way_buckets as usize);
        if used.len() < bitmap_words(total) || owners.len() < total {
            return Err(EINVAL);
        }
        let occupied = bitmap_weight(used, total) as u32;
        Ok(Self {
            used,
            owners,
            ways,
            way_buckets,
            occupied,
            relocations: 0,
        })
    }

    /// Resets bitmap, owner arena, and counters cleanly.
    pub fn clear_all(&mut self) {
        let total = self.capacity() as usize;
        let words = bitmap_words(total);
        for slot in self.used.iter_mut().take(words) {
            *slot = 0;
        }
        for owner in self.owners.iter_mut().take(total) {
            *owner = DDR_OWNER_NONE;
        }
        self.occupied = 0;
    }

    #[inline]
    pub const fn ways(&self) -> u8 {
        self.ways
    }

    #[inline]
    pub const fn way_buckets(&self) -> u32 {
        self.way_buckets
    }

    #[inline]
    pub const fn capacity(&self) -> u32 {
        (self.ways as u32) * self.way_buckets
    }

    #[inline]
    pub const fn occupied(&self) -> u32 {
        self.occupied
    }

    #[inline]
    pub const fn relocations(&self) -> u64 {
        self.relocations
    }

    #[inline]
    pub fn owner_of(&self, bucket: u32) -> u32 {
        match self.owners.get(bucket as usize) {
            Some(&id) => id,
            None => DDR_OWNER_NONE,
        }
    }

    #[inline]
    pub fn is_occupied(&self, bucket: u32) -> bool {
        if bucket >= self.capacity() {
            return false;
        }
        bitmap_test(self.used, bucket as usize)
    }

    /// Pure read-only allocation & 1-hop MBB cuckoo relocation planner.
    ///
    /// Mutates NO state so failed hardware relocation never corrupts table
    /// accounting. Call [`Self::begin_mbb_move`] / [`Self::complete_mbb_move`]
    /// (or [`Self::apply_alloc_plan`]) to commit the plan.
    pub fn plan_alloc<F>(
        &self,
        key: &[u8; FAST_KEY_SIZE],
        mut victim_lookup: F,
    ) -> Result<FnkDdrAllocPlan, i32>
    where
        F: FnMut(u32) -> Option<DdrVictimInfo>,
    {
        let mut buckets = [0u32; DDR_WAYS_MAX];
        let mut w = 0u8;
        while w < self.ways {
            let b = ddr_way_bucket(key, w, self.way_buckets);
            buckets[w as usize] = b;
            if !bitmap_test(self.used, b as usize) {
                return Ok(FnkDdrAllocPlan {
                    bucket: b,
                    way: w,
                    footer: DDR_WAY_FOOTERS[w as usize],
                    relocated: false,
                    _pad: 0,
                    cuckoo_move: FnkCuckooMove::NONE,
                });
            }
            w += 1;
        }

        if self.ways <= 1 {
            return Err(ENOSPC);
        }

        // Bounded 1-hop Make-Before-Break cuckoo search across candidate ways.
        let mut w = 0u8;
        while w < self.ways {
            let src_b = buckets[w as usize];
            let victim_id = self.owner_of(src_b);
            if victim_id != DDR_OWNER_NONE {
                if let Some(vinfo) = victim_lookup(victim_id) {
                    if vinfo.relocatable {
                        let mut vw = 0u8;
                        while vw < self.ways {
                            if vw != w {
                                let dst_b = ddr_way_bucket(&vinfo.key, vw, self.way_buckets);
                                if !bitmap_test(self.used, dst_b as usize) {
                                    return Ok(FnkDdrAllocPlan {
                                        bucket: src_b,
                                        way: w,
                                        footer: DDR_WAY_FOOTERS[w as usize],
                                        relocated: true,
                                        _pad: 0,
                                        cuckoo_move: FnkCuckooMove {
                                            valid: true,
                                            src_way: w,
                                            dst_way: vw,
                                            new_footer: DDR_WAY_FOOTERS[vw as usize],
                                            victim_owner_id: victim_id,
                                            src_bucket: src_b,
                                            dst_bucket: dst_b,
                                        },
                                    });
                                }
                            }
                            vw += 1;
                        }
                    }
                }
            }
            w += 1;
        }

        Err(ENOSPC)
    }

    /// Phase 1 of explicit Make-Before-Break relocation (zero-drop invariant):
    /// marks `dst_bucket` occupied by `victim_owner_id` WHILE `src_bucket`
    /// remains occupied by `victim_owner_id`, matching the hardware window
    /// where both copies are live before clearing `src_bucket`.
    pub fn begin_mbb_move(&mut self, mv: &FnkCuckooMove) -> i32 {
        if !mv.valid || mv.victim_owner_id == DDR_OWNER_NONE {
            return EINVAL;
        }
        let cap = self.capacity();
        if mv.src_bucket >= cap || mv.dst_bucket >= cap || mv.src_bucket == mv.dst_bucket {
            return EINVAL;
        }
        if !bitmap_test(self.used, mv.src_bucket as usize)
            || self.owner_of(mv.src_bucket) != mv.victim_owner_id
        {
            return ESTALE;
        }
        if bitmap_test(self.used, mv.dst_bucket as usize) {
            return ENOSPC;
        }
        if bitmap_test_and_set(self.used, mv.dst_bucket as usize) != Some(false) {
            return EINVAL;
        }
        if let Some(slot) = self.owners.get_mut(mv.dst_bucket as usize) {
            *slot = mv.victim_owner_id;
        } else {
            let _ = bitmap_test_and_clear(self.used, mv.dst_bucket as usize);
            return EINVAL;
        }
        self.occupied = self.occupied.saturating_add(1);
        OK
    }

    /// Rollback for Phase 1 if hardware MBB write fails before clearing `src_bucket`.
    pub fn rollback_mbb_move(&mut self, mv: &FnkCuckooMove) -> i32 {
        if !mv.valid || mv.dst_bucket >= self.capacity() {
            return EINVAL;
        }
        if self.owner_of(mv.dst_bucket) != mv.victim_owner_id {
            return ESTALE;
        }
        if bitmap_test_and_clear(self.used, mv.dst_bucket as usize) == Some(true) {
            if let Some(slot) = self.owners.get_mut(mv.dst_bucket as usize) {
                *slot = DDR_OWNER_NONE;
            }
            self.occupied = self.occupied.saturating_sub(1);
            OK
        } else {
            ENOENT
        }
    }

    /// Phase 2 of explicit Make-Before-Break relocation: after hardware clears
    /// `src_bucket` and drains in-flight PPU lookups, transfers `src_bucket`
    /// ownership to `new_owner_id`.
    pub fn complete_mbb_move(&mut self, mv: &FnkCuckooMove, new_owner_id: u32) -> i32 {
        if !mv.valid || new_owner_id == DDR_OWNER_NONE {
            return EINVAL;
        }
        if !self.is_occupied(mv.dst_bucket) || self.owner_of(mv.dst_bucket) != mv.victim_owner_id {
            return ESTALE;
        }
        if !self.is_occupied(mv.src_bucket) || self.owner_of(mv.src_bucket) != mv.victim_owner_id {
            return ESTALE;
        }
        if let Some(slot) = self.owners.get_mut(mv.src_bucket as usize) {
            *slot = new_owner_id;
        } else {
            return EINVAL;
        }
        self.relocations = self.relocations.saturating_add(1);
        OK
    }

    /// Single-step commit of a validated [`FnkDdrAllocPlan`] after hardware
    /// relocation (if `plan.relocated`) has succeeded.
    pub fn apply_alloc_plan(&mut self, plan: &FnkDdrAllocPlan, new_owner_id: u32) -> i32 {
        if new_owner_id == DDR_OWNER_NONE || plan.bucket >= self.capacity() {
            return EINVAL;
        }
        if plan.relocated {
            let rc = self.begin_mbb_move(&plan.cuckoo_move);
            if rc != OK {
                return rc;
            }
            self.complete_mbb_move(&plan.cuckoo_move, new_owner_id)
        } else {
            if bitmap_test(self.used, plan.bucket as usize) {
                return ENOSPC;
            }
            if bitmap_test_and_set(self.used, plan.bucket as usize) != Some(false) {
                return EINVAL;
            }
            if let Some(slot) = self.owners.get_mut(plan.bucket as usize) {
                *slot = new_owner_id;
            } else {
                let _ = bitmap_test_and_clear(self.used, plan.bucket as usize);
                return EINVAL;
            }
            self.occupied = self.occupied.saturating_add(1);
            OK
        }
    }

    /// Releases `bucket`, rejecting double-free (`ENOENT`) and owner mismatch (`ESTALE`).
    pub fn release(&mut self, bucket: u32, expected_owner_id: Option<u32>) -> i32 {
        if bucket >= self.capacity() {
            return EINVAL;
        }
        if !bitmap_test(self.used, bucket as usize) {
            return ENOENT;
        }
        if let Some(exp) = expected_owner_id {
            if self.owner_of(bucket) != exp {
                return ESTALE;
            }
        }
        if bitmap_test_and_clear(self.used, bucket as usize) == Some(true) {
            if let Some(slot) = self.owners.get_mut(bucket as usize) {
                *slot = DDR_OWNER_NONE;
            }
            self.occupied = self.occupied.saturating_sub(1);
            OK
        } else {
            ENOENT
        }
    }
}

// ==================== ZCAM 4x5 Victim CAM Allocator (Patch 741 / 749) ====================

/// Hardware ZCAM address tuple `(block, cell, addr)`.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ZcamSlot {
    pub block: u8,
    pub cell: u8,
    pub addr: u8,
    pub _pad: u8,
}

/// Caller-owned ZCAM 4x5 (`5120`-slot on ZX279133) / 4x4 (`4096`-slot on ZX279132)
/// victim CAM bitmap allocator with strictly monotonic `zcam_occupied` accounting
/// (Patch 749) and reserved last-cell protection for Host/Mcast/Wi-Fi/FTTR (Patch 741).
pub struct ZcamVictimTable<'a> {
    used: &'a mut [u64],
    cells: u8,
    capacity: u32,
    reserve_for_non_flow: u32,
    zcam_occupied: u32,
    flow_used: u32,
    double_free_rejects: u32,
}

impl<'a> ZcamVictimTable<'a> {
    /// Creates a caller-owned ZCAM table (`cells` = 5 for 5,120-slot ZX279133,
    /// `4` for 4,096-slot ZX279132).
    pub fn new(
        used: &'a mut [u64],
        cells: u8,
        reserve_for_non_flow: u32,
    ) -> Result<Self, i32> {
        if cells == 0 || cells > ZCAM_CELLS_133 {
            return Err(EINVAL);
        }
        let capacity = (ZCAM_BLOCKS as usize) * (cells as usize) * ZCAM_ADDRS;
        if used.len() < bitmap_words(capacity) {
            return Err(EINVAL);
        }
        let occupied = bitmap_weight(used, capacity) as u32;
        Ok(Self {
            used,
            cells,
            capacity: capacity as u32,
            reserve_for_non_flow,
            zcam_occupied: occupied,
            flow_used: 0,
            double_free_rejects: 0,
        })
    }

    #[inline]
    pub const fn capacity(&self) -> u32 {
        self.capacity
    }

    #[inline]
    pub const fn occupied(&self) -> u32 {
        self.zcam_occupied
    }

    #[inline]
    pub const fn flow_used(&self) -> u32 {
        self.flow_used
    }

    #[inline]
    pub const fn double_free_rejects(&self) -> u32 {
        self.double_free_rejects
    }

    /// O(1) summary mirroring `zx279133_hosts_zcam_summary()` (Patch 749).
    #[inline]
    pub const fn summary(&self) -> (u32, u32) {
        let used = if self.zcam_occupied > self.capacity {
            self.capacity
        } else {
            self.zcam_occupied
        };
        (used, self.capacity)
    }

    /// Linear bit index `(block * cells + cell) * 256 + addr`.
    #[inline]
    pub const fn slot_index(&self, slot: ZcamSlot) -> Option<usize> {
        if slot.block >= ZCAM_BLOCKS || slot.cell >= self.cells {
            return None;
        }
        Some(
            ((slot.block as usize) * (self.cells as usize) + (slot.cell as usize)) * ZCAM_ADDRS
                + (slot.addr as usize),
        )
    }

    /// Allocates a ZCAM slot for an arbitrary key (`1..=48` bytes) using the
    /// exact dual-CRC16 (`0x1021` / `0x8005`) probing and reserved last-cell
    /// policy of `zx279133_hosts_zcam_alloc_key_raw()` (Patch 741).
    pub fn alloc_key(&mut self, key: &[u8], selector: u8, is_flow: bool) -> Result<ZcamSlot, i32> {
        if key.is_empty() || key.len() > 48 {
            return Err(EINVAL);
        }
        if is_flow
            && self.reserve_for_non_flow > 0
            && self.zcam_occupied.saturating_add(self.reserve_for_non_flow) >= self.capacity
        {
            return Err(ENOSPC);
        }

        let mut hash_input = [0u8; 49];
        hash_input[0] = selector;
        hash_input[1..1 + key.len()].copy_from_slice(key);

        let crc_pair = [
            crc16_rev(0x1021, &hash_input),
            crc16_rev(0x8005, &hash_input),
        ];

        let max_shared_cells = if self.cells > 1 {
            self.cells - 1
        } else {
            self.cells
        };

        // Non-flow callers (Host/Mcast/Wi-Fi/FTTR) probe the reserved last cell first.
        if !is_flow && self.cells > 1 {
            let cell = self.cells - 1;
            let mut block = 0u8;
            while block < ZCAM_BLOCKS {
                let addr = (crc_pair[(block & 1) as usize] >> cell) as u8;
                let slot = ZcamSlot {
                    block,
                    cell,
                    addr,
                    _pad: 0,
                };
                if let Some(bit_idx) = self.slot_index(slot) {
                    if bitmap_test_and_set(self.used, bit_idx) == Some(false) {
                        self.zcam_occupied = self.zcam_occupied.saturating_add(1);
                        return Ok(slot);
                    }
                }
                block += 1;
            }
        }

        // Probe shared cells across all 4 blocks.
        let mut block = 0u8;
        while block < ZCAM_BLOCKS {
            let crc = crc_pair[(block & 1) as usize];
            let mut cell = 0u8;
            while cell < max_shared_cells {
                let addr = (crc >> cell) as u8;
                let slot = ZcamSlot {
                    block,
                    cell,
                    addr,
                    _pad: 0,
                };
                if let Some(bit_idx) = self.slot_index(slot) {
                    if bitmap_test_and_set(self.used, bit_idx) == Some(false) {
                        self.zcam_occupied = self.zcam_occupied.saturating_add(1);
                        if is_flow {
                            self.flow_used = self.flow_used.saturating_add(1);
                        }
                        return Ok(slot);
                    }
                }
                cell += 1;
            }
            block += 1;
        }

        Err(ENOSPC)
    }

    /// Convenience wrapper for 16-byte fast-flow victim CAM allocation.
    #[inline]
    pub fn alloc_flow(&mut self, key: &[u8; FAST_KEY_SIZE], selector: u8) -> Result<ZcamSlot, i32> {
        self.alloc_key(key, selector, true)
    }

    /// Releases a ZCAM slot. Strictly enforces monotonic `zcam_occupied`:
    /// releasing an already-free slot is rejected with `ENOENT` and NEVER
    /// underflows or decrements `zcam_occupied`.
    pub fn release(&mut self, slot: ZcamSlot, is_flow: bool) -> i32 {
        let Some(bit_idx) = self.slot_index(slot) else {
            return EINVAL;
        };
        match bitmap_test_and_clear(self.used, bit_idx) {
            Some(true) => {
                self.zcam_occupied = self.zcam_occupied.saturating_sub(1);
                if is_flow {
                    self.flow_used = self.flow_used.saturating_sub(1);
                }
                OK
            }
            Some(false) => {
                self.double_free_rejects = self.double_free_rejects.saturating_add(1);
                ENOENT
            }
            None => EINVAL,
        }
    }
}

// ==================== IKEY Bitmap Allocator ====================

/// Caller-owned FAST_IKEY (`4096`-slot on ZX279133 / `8192`-slot on ZX279132)
/// bitmap allocator.
pub struct IkeyTable<'a> {
    used: &'a mut [u64],
    depth: u16,
    occupied: u16,
}

impl<'a> IkeyTable<'a> {
    pub fn new(used: &'a mut [u64], depth: u16) -> Result<Self, i32> {
        if depth == 0 || depth > IKEY_DEPTH_132 || used.len() < bitmap_words(depth as usize) {
            return Err(EINVAL);
        }
        let occupied = bitmap_weight(used, depth as usize) as u16;
        Ok(Self {
            used,
            depth,
            occupied,
        })
    }

    #[inline]
    pub const fn depth(&self) -> u16 {
        self.depth
    }

    #[inline]
    pub const fn occupied(&self) -> u16 {
        self.occupied
    }

    pub fn alloc(&mut self) -> Result<u16, i32> {
        let Some(bit) = bitmap_find_first_zero(self.used, self.depth as usize) else {
            return Err(ENOSPC);
        };
        if bitmap_test_and_set(self.used, bit) != Some(false) {
            return Err(EINVAL);
        }
        self.occupied = self.occupied.saturating_add(1);
        Ok(bit as u16)
    }

    pub fn release(&mut self, index: u16) -> i32 {
        if index >= self.depth {
            return EINVAL;
        }
        match bitmap_test_and_clear(self.used, index as usize) {
            Some(true) => {
                self.occupied = self.occupied.saturating_sub(1);
                OK
            }
            Some(false) => ENOENT,
            None => EINVAL,
        }
    }
}

// ==================== Refcounted Age Allocator & Cropped Bank0 Sweep (Patch 741 / 779) ====================

/// Allocation result for an age slot (`age` index + initial `age_seen` generation).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AgeAllocResult {
    pub age: u32,
    pub age_seen: u32,
    pub shared: bool,
    pub _pad: [u8; 3],
}

/// Cropped Bank0 age sweep directive (Patch 779): sweeps only
/// `DIV_ROUND_UP(last_active_bit + 1, 128)` rows instead of all 1,024 rows,
/// and skips MMIO entirely when zero age entries are active.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Bank0SweepPlan {
    pub should_sweep: bool,
    pub _pad: [u8; 3],
    pub sweep_depth: u32,
    pub rows_to_read: u32,
    pub next_gen: u32,
}

/// Caller-owned refcounted age-slot allocator + cropped Bank0 sweep planner.
pub struct AgeTable<'a> {
    used: &'a mut [u64],
    refcnt: &'a mut [u8],
    last_gen: &'a mut [u32],
    depth: u32,
    active_slots: u32,
    sweep_gen: u32,
    sweep_valid: bool,
    last_sweep_ms: u64,
}

impl<'a> AgeTable<'a> {
    pub fn new(
        used: &'a mut [u64],
        refcnt: &'a mut [u8],
        last_gen: &'a mut [u32],
        depth: u32,
    ) -> Result<Self, i32> {
        let d = depth as usize;
        if depth == 0
            || depth > AGE_BANK0_DEPTH_133
            || used.len() < bitmap_words(d)
            || refcnt.len() < d
            || last_gen.len() < d
        {
            return Err(EINVAL);
        }
        let active_slots = bitmap_weight(used, d) as u32;
        Ok(Self {
            used,
            refcnt,
            last_gen,
            depth,
            active_slots,
            sweep_gen: 0,
            sweep_valid: false,
            last_sweep_ms: 0,
        })
    }

    #[inline]
    pub const fn depth(&self) -> u32 {
        self.depth
    }

    #[inline]
    pub const fn active_slots(&self) -> u32 {
        self.active_slots
    }

    #[inline]
    pub const fn sweep_gen(&self) -> u32 {
        self.sweep_gen
    }

    #[inline]
    pub fn refcount_of(&self, age: u32) -> u8 {
        match self.refcnt.get(age as usize) {
            Some(&r) => r,
            None => 0,
        }
    }

    /// Allocates a new age slot or shares `peer_age` by incrementing its
    /// refcount (up to `AGE_REFCNT_MAX = 250`), mirroring `zx279133_fast_age_alloc()`
    /// (Patch 741).
    pub fn alloc(&mut self, peer_age: Option<u32>) -> Result<AgeAllocResult, i32> {
        if let Some(pa) = peer_age {
            if pa < self.depth {
                if let (Some(rc), Some(&gen)) =
                    (self.refcnt.get_mut(pa as usize), self.last_gen.get(pa as usize))
                {
                    if *rc > 0 && *rc < AGE_REFCNT_MAX && bitmap_test(self.used, pa as usize) {
                        *rc += 1;
                        return Ok(AgeAllocResult {
                            age: pa,
                            age_seen: gen,
                            shared: true,
                            _pad: [0; 3],
                        });
                    }
                }
            }
        }

        let Some(bit) = bitmap_find_first_zero(self.used, self.depth as usize) else {
            return Err(ENOSPC);
        };
        if bitmap_test_and_set(self.used, bit) != Some(false) {
            return Err(EINVAL);
        }
        if let Some(rc) = self.refcnt.get_mut(bit) {
            *rc = 1;
        }
        if let Some(lg) = self.last_gen.get_mut(bit) {
            *lg = self.sweep_gen;
        }
        self.active_slots = self.active_slots.saturating_add(1);
        Ok(AgeAllocResult {
            age: bit as u32,
            age_seen: self.sweep_gen,
            shared: false,
            _pad: [0; 3],
        })
    }

    /// Decrements refcount on `age` and frees the bitmap bit only when refcount
    /// reaches zero (`zx279133_fast_age_release()`, Patch 741). Rejects double-free
    /// with `ENOENT`.
    pub fn release(&mut self, age: u32) -> i32 {
        if age >= self.depth {
            return EINVAL;
        }
        let Some(rc) = self.refcnt.get_mut(age as usize) else {
            return EINVAL;
        };
        if *rc == 0 {
            return ENOENT;
        }
        *rc -= 1;
        if *rc > 0 {
            return OK;
        }
        if bitmap_test_and_clear(self.used, age as usize) == Some(true) {
            self.active_slots = self.active_slots.saturating_sub(1);
        }
        OK
    }

    /// Computes a cropped Bank0 age sweep plan (Patch 779):
    /// - Enforces `min_interval_ms` (default `AGE_SWEEP_MIN_MS = 2000`).
    /// - Skips sweep completely when zero entries are active.
    /// - Otherwise crops depth to `find_last_one(used, depth) + 1` and
    ///   `rows_to_read = ceil(sweep_depth / 128)`.
    pub fn plan_bank0_sweep(&self, now_ms: u64, min_interval_ms: u64) -> Bank0SweepPlan {
        if self.sweep_valid {
            let elapsed = now_ms.wrapping_sub(self.last_sweep_ms) as i64;
            if elapsed < (min_interval_ms as i64) {
                return Bank0SweepPlan {
                    should_sweep: false,
                    _pad: [0; 3],
                    sweep_depth: 0,
                    rows_to_read: 0,
                    next_gen: self.sweep_gen,
                };
            }
        }

        let Some(last_bit) = bitmap_find_last_one(self.used, self.depth as usize) else {
            return Bank0SweepPlan {
                should_sweep: false,
                _pad: [0; 3],
                sweep_depth: 0,
                rows_to_read: 0,
                next_gen: self.sweep_gen,
            };
        };

        let sweep_depth = (last_bit as u32) + 1;
        let rows_to_read = ((sweep_depth - 1) / AGE_ROW_BITS) + 1;
        let mut next_gen = self.sweep_gen.wrapping_add(1);
        if next_gen == 0 {
            next_gen = 1;
        }

        Bank0SweepPlan {
            should_sweep: true,
            _pad: [0; 3],
            sweep_depth,
            rows_to_read,
            next_gen,
        }
    }

    /// Applies one 128-bit SMMU0 Bank0 `READ_CLEAR128` row into `last_gen`,
    /// supporting all 4 silicon bit-ordering modes (`1..=4`, Patch 741).
    pub fn apply_bank0_row(
        &mut self,
        row_idx: u32,
        words: [u32; 4],
        rclr128_mode: u8,
        sweep_depth: u32,
        next_gen: u32,
    ) {
        let base_idx = row_idx.saturating_mul(AGE_ROW_BITS);
        let limit = if sweep_depth < self.depth {
            sweep_depth
        } else {
            self.depth
        };
        let mut w = 0u32;
        while w < 4 {
            let mut word = words[w as usize];
            while word != 0 {
                let bit = word.trailing_zeros();
                word &= word - 1;
                let b = match rclr128_mode {
                    1 => (w << 5) | bit,
                    2 => ((3 - w) << 5) | (31 - bit),
                    3 => ((3 - w) << 5) | bit,
                    _ => (w << 5) | (31 - bit),
                };
                let idx = base_idx.saturating_add(b);
                if idx < limit {
                    if let Some(slot) = self.last_gen.get_mut(idx as usize) {
                        *slot = next_gen;
                    }
                }
            }
            w += 1;
        }
    }

    /// Marks the Bank0 sweep completed at `now_ms` with `next_gen`.
    #[inline]
    pub fn commit_bank0_sweep(&mut self, now_ms: u64, next_gen: u32) {
        self.sweep_gen = next_gen;
        self.last_sweep_ms = now_ms;
        self.sweep_valid = true;
    }

    /// Checks whether hardware hit `age` since `age_seen`. Returns `Some(new_gen)`
    /// if active, `None` otherwise.
    #[inline]
    pub fn check_hit(&self, age: u32, age_seen: u32) -> Option<u32> {
        let &gen = self.last_gen.get(age as usize)?;
        if gen != age_seen {
            Some(gen)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;
    use std::vec::Vec;

    fn make_synthetic_key(id: u32) -> [u8; FAST_KEY_SIZE] {
        // Mix id deterministically into a realistic 5-tuple fast key
        let mut k = [0u8; FAST_KEY_SIZE];
        let v = id.wrapping_mul(0x9e37_79b9);
        let sport = (10000 + (id % 50000)) as u16;
        let dport = (443 + ((id / 50000) % 1000)) as u16;
        k[0..2].copy_from_slice(&41u16.to_le_bytes());
        k[3..5].copy_from_slice(&dport.to_le_bytes());
        k[5..7].copy_from_slice(&sport.to_le_bytes());
        k[7..11].copy_from_slice(&v.to_le_bytes());
        k[11..15].copy_from_slice(&(0xc0a8_0a00u32 ^ id).to_le_bytes());
        k[15] = if (id & 1) == 0 { 6 } else { 17 };
        k
    }

    #[test]
    fn ddr_4bulk_cuckoo_exceeds_85_pct_load_with_zero_drop_mbb() {
        // 4 ways x 1024 buckets = 4096 total buckets; push to >85% load factor (>3482 entries)
        let way_buckets = 1024u32;
        let total = (DDR_WAYS_MAX as u32 * way_buckets) as usize;
        let mut used = vec![0u64; bitmap_words(total)];
        let mut owners = vec![DDR_OWNER_NONE; total];

        let mut tbl = DdrCuckooTable::new(&mut used, &mut owners, 4, way_buckets).unwrap();
        let mut flow_keys: Vec<[u8; FAST_KEY_SIZE]> = Vec::new();
        let mut flow_buckets: Vec<u32> = Vec::new();
        let mut flow_ways: Vec<u8> = Vec::new();

        let target_flows = (total * 90) / 100; // 90% (> 85% requirement)
        let mut id = 0u32;
        let mut mbb_verified = 0u32;

        while (tbl.occupied() as usize) < target_flows && id < (total as u32) * 4 {
            let key = make_synthetic_key(id);
            let plan = tbl.plan_alloc(&key, |owner_id| {
                flow_keys.get(owner_id as usize).map(|&k| DdrVictimInfo {
                    key: k,
                    relocatable: true,
                    _pad: [0; 3],
                })
            });

            if let Ok(plan) = plan {
                let new_id = flow_keys.len() as u32;
                if plan.relocated {
                    let mv = plan.cuckoo_move;
                    assert!(mv.valid);
                    assert_ne!(mv.src_way, mv.dst_way);
                    assert_ne!(mv.src_bucket, mv.dst_bucket);
                    assert_eq!(mv.new_footer, DDR_WAY_FOOTERS[mv.dst_way as usize]);
                    assert_eq!(flow_buckets[mv.victim_owner_id as usize], mv.src_bucket);

                    // Once, explicitly test MBB rollback on simulated HW failure:
                    if mbb_verified == 0 {
                        let occ_before = tbl.occupied();
                        assert_eq!(tbl.begin_mbb_move(&mv), OK);
                        assert_eq!(tbl.occupied(), occ_before + 1);
                        assert_eq!(tbl.rollback_mbb_move(&mv), OK);
                        assert_eq!(tbl.occupied(), occ_before);
                        assert!(!tbl.is_occupied(mv.dst_bucket));
                        assert_eq!(tbl.owner_of(mv.src_bucket), mv.victim_owner_id);
                    }

                    // Phase 1 MBB: BOTH src and dst are live for victim -> ZERO-DROP invariant!
                    assert_eq!(tbl.begin_mbb_move(&mv), OK);
                    assert!(tbl.is_occupied(mv.src_bucket));
                    assert!(tbl.is_occupied(mv.dst_bucket));
                    assert_eq!(tbl.owner_of(mv.src_bucket), mv.victim_owner_id);
                    assert_eq!(tbl.owner_of(mv.dst_bucket), mv.victim_owner_id);

                    // Phase 2 MBB: src handed to new flow, victim lives at dst
                    assert_eq!(tbl.complete_mbb_move(&mv, new_id), OK);
                    assert_eq!(tbl.owner_of(mv.dst_bucket), mv.victim_owner_id);
                    assert_eq!(tbl.owner_of(mv.src_bucket), new_id);
                    flow_buckets[mv.victim_owner_id as usize] = mv.dst_bucket;
                    flow_ways[mv.victim_owner_id as usize] = mv.dst_way;
                    mbb_verified += 1;
                } else {
                    assert_eq!(tbl.apply_alloc_plan(&plan, new_id), OK);
                }
                flow_keys.push(key);
                flow_buckets.push(plan.bucket);
                flow_ways.push(plan.way);
            }
            id += 1;
        }

        let load_pct = (tbl.occupied() as usize * 100) / total;
        assert!(
            load_pct > 85,
            "expected >85% 4-bulk DDR load factor, got {}%",
            load_pct
        );
        assert!(mbb_verified > 100, "expected heavy 1-hop MBB relocations");
        assert_eq!(tbl.relocations(), mbb_verified as u64);

        // Verify 65,536-bucket-per-way addressing stays within [way*65536 .. (way+1)*65536)
        let probe_key = make_synthetic_key(999_999);
        for w in 0..4u8 {
            let b = ddr_way_bucket(&probe_key, w, DDR_MAX_WAY_BUCKETS);
            assert!(b >= (w as u32) * DDR_MAX_WAY_BUCKETS);
            assert!(b < ((w as u32) + 1) * DDR_MAX_WAY_BUCKETS);
        }

        // Verify every single live flow hashes to its recorded bucket & owner
        for (fid, ((&k, &b), &w)) in flow_keys
            .iter()
            .zip(flow_buckets.iter())
            .zip(flow_ways.iter())
            .enumerate()
        {
            assert_eq!(ddr_way_bucket(&k, w, way_buckets), b);
            assert_eq!(tbl.owner_of(b), fid as u32);
            assert!(tbl.is_occupied(b));
        }

        // Verify rollback_mbb_move preserves original owner on simulated HW failure
        let victim_b = flow_buckets[0];
        assert_eq!(tbl.release(victim_b, Some(0)), OK);
        // Double-free rejected cleanly
        assert_eq!(tbl.release(victim_b, Some(0)), ENOENT);
        assert_eq!(tbl.occupied() as usize, flow_keys.len() - 1);
    }

    #[test]
    fn zcam_5120_monotonic_occupied_double_free_rejection_and_reserved_cell() {
        let mut bits = vec![0u64; bitmap_words(ZCAM_SLOTS_133)];
        let mut zcam = ZcamVictimTable::new(&mut bits, ZCAM_CELLS_133, 64).unwrap();
        assert_eq!(zcam.capacity(), 5120);
        assert_eq!(zcam.occupied(), 0);

        let key = make_synthetic_key(7);
        // Non-flow caller gets reserved cell 4 first
        let host_slot = zcam.alloc_key(&key, 0x03, false).unwrap();
        assert_eq!(host_slot.cell, 4);
        assert_eq!(zcam.occupied(), 1);
        assert_eq!(zcam.flow_used(), 0);

        // Flow caller NEVER touches reserved cell 4
        let flow_slot = zcam.alloc_flow(&key, FAST_FULL_SELECTOR).unwrap();
        assert!(flow_slot.cell < 4);
        assert_eq!(zcam.occupied(), 2);
        assert_eq!(zcam.flow_used(), 1);

        // Release flow slot once -> succeeds and decrements monotonically
        assert_eq!(zcam.release(flow_slot, true), OK);
        assert_eq!(zcam.occupied(), 1);
        assert_eq!(zcam.flow_used(), 0);

        // Double-free MUST be rejected and NEVER decrement occupied
        assert_eq!(zcam.release(flow_slot, true), ENOENT);
        assert_eq!(zcam.occupied(), 1);
        assert_eq!(zcam.double_free_rejects(), 1);

        // Out-of-bounds slot rejected with EINVAL
        assert_eq!(
            zcam.release(
                ZcamSlot {
                    block: 4,
                    cell: 0,
                    addr: 0,
                    _pad: 0
                },
                false
            ),
            EINVAL
        );

        // Release host slot -> back to exact 0
        assert_eq!(zcam.release(host_slot, false), OK);
        assert_eq!(zcam.occupied(), 0);
        assert_eq!(zcam.release(host_slot, false), ENOENT);
        assert_eq!(zcam.occupied(), 0);
        assert_eq!(zcam.summary(), (0, 5120));
    }

    #[test]
    fn ikey_4096_and_age_refcount_with_cropped_bank0_sweep() {
        let mut ikey_bits = vec![0u64; bitmap_words(IKEY_DEPTH_133 as usize)];
        let mut ikey = IkeyTable::new(&mut ikey_bits, IKEY_DEPTH_133).unwrap();
        let i0 = ikey.alloc().unwrap();
        let i1 = ikey.alloc().unwrap();
        assert_eq!((i0, i1), (0, 1));
        assert_eq!(ikey.occupied(), 2);
        assert_eq!(ikey.release(i0), OK);
        assert_eq!(ikey.release(i0), ENOENT); // double-free rejected
        assert_eq!(ikey.alloc().unwrap(), 0); // slot reused

        // Age allocator with refcounting & cropped Bank0 sweep (Patch 779)
        let depth = 4096u32;
        let mut age_bits = vec![0u64; bitmap_words(depth as usize)];
        let mut age_refcnt = vec![0u8; depth as usize];
        let mut age_last_gen = vec![0u32; depth as usize];
        let mut age = AgeTable::new(&mut age_bits, &mut age_refcnt, &mut age_last_gen, depth)
            .unwrap();

        // Empty table -> sweep skipped (0 rows read!)
        let p0 = age.plan_bank0_sweep(1000, AGE_SWEEP_MIN_MS);
        assert!(!p0.should_sweep);
        assert_eq!(p0.rows_to_read, 0);

        // Allocate age slot 0, then share it with reverse-direction peer
        let a0 = age.alloc(None).unwrap();
        assert_eq!(a0.age, 0);
        assert!(!a0.shared);
        let a0_peer = age.alloc(Some(a0.age)).unwrap();
        assert_eq!(a0_peer.age, 0);
        assert!(a0_peer.shared);
        assert_eq!(age.refcount_of(0), 2);
        assert_eq!(age.active_slots(), 1);

        // Allocate up to slot 200 -> cropped sweep reads only ceil(201/128) = 2 rows (not 32/1024!)
        let mut allocs = Vec::new();
        for _ in 0..200 {
            allocs.push(age.alloc(None).unwrap().age);
        }
        assert_eq!(*allocs.last().unwrap(), 200);
        let plan = age.plan_bank0_sweep(5000, AGE_SWEEP_MIN_MS);
        assert!(plan.should_sweep);
        assert_eq!(plan.sweep_depth, 201);
        assert_eq!(plan.rows_to_read, 2);
        assert_eq!(plan.next_gen, 1);

        // Apply row 0 with bit 0 set in mode 1
        age.apply_bank0_row(0, [1u32, 0, 0, 0], 1, plan.sweep_depth, plan.next_gen);
        age.commit_bank0_sweep(5000, plan.next_gen);
        assert_eq!(age.check_hit(0, a0.age_seen), Some(1));
        assert_eq!(age.check_hit(1, 0), None);

        // Within 2000ms cooldown -> sweep throttled
        assert!(!age.plan_bank0_sweep(6500, AGE_SWEEP_MIN_MS).should_sweep);
        // After 2000ms -> sweep allowed again
        assert!(age.plan_bank0_sweep(7000, AGE_SWEEP_MIN_MS).should_sweep);

        // Releasing peer decrements refcount 2 -> 1 without freeing slot 0
        assert_eq!(age.release(0), OK);
        assert_eq!(age.refcount_of(0), 1);
        assert_eq!(age.release(0), OK);
        assert_eq!(age.refcount_of(0), 0);
        assert_eq!(age.release(0), ENOENT); // double-free rejected
    }
}
