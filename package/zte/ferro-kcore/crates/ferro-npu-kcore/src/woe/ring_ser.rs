// SPDX-License-Identifier: GPL-2.0-only
//! ZX279133 WOE 48 MiB (`770`) & 32 MiB DDR geometry validator, non-power-of-two
//! TX_TOK_RING (`7168` Band 0 / `16384` Band 1) EQ2 1-slot SW reserve tracker (`777`),
//! TKPLA clear-on-consume + SER resync guard, IDM free-ring DMA-lag retry decision
//! (`wifi_rls_zero_skips`), and L1 SER in-place state machine (`762`/`771`/`772`).
//!
//! Strictly `#![no_std]`, zero heap allocation, zero panicking indexing,
//! and caller-owned in-place initialization (`<= 512 B` stack frames).

use ferro_kcore_abi::errno::{EBUSY, EINVAL, ENOMEM, OK};
use ferro_kcore_abi::ring::ring_next;

use super::stats::{fnk_eq2_verify, FnkEq2Report};

/// Number of WOE radio ports (`0` = Band 0, `1` = Band 1).
pub const WOE_MAX_PORTS: usize = 2;
/// Maximum tokens per port (`16384` for OEM 48M Band 1).
pub const WOE_MAX_TOKENS_PER_PORT: usize = 16_384;
/// Number of `u64` words covering `16384` token bits (`256 * 64 = 16384`).
pub const WOE_TOK_BITMAP_WORDS: usize = WOE_MAX_TOKENS_PER_PORT / 64;
/// Shared TKPLA 8B ring depth (`4096` entries = `32 KiB`).
pub const WOE_TKPLA_DEPTH: u32 = 4096;
/// MT7916 / MT7993 WFDMA safe max ring depth (`2048`).
pub const WOE_WFDMA_MAX_SAFE_DEPTH: u32 = 2048;
/// Connac3 15-bit TX_FREE token ID upper bound (`32767`).
pub const WOE_CONNAC3_MAX_TOKEN_ID: u32 = 32_767;

// -----------------------------------------------------------------------------
// DDR Geometry Constants (Legacy 32 MiB & OEM 48 MiB MT7993 — Patch 770)
// -----------------------------------------------------------------------------
pub const DDR_32M_SIZE: u32 = 0x0200_0000;
pub const DDR_32M_PER_PORT_SIZE: u32 = 0x0090_0000;
pub const DDR_32M_TKPLA_OFF: u32 = 0x0120_0000;
pub const DDR_32M_REORDER_OFF: u32 = 0x0124_0000;

pub const DDR_48M_MIN_SIZE: u32 = 0x0300_0000;
pub const DDR_48M_PORT0_SIZE: u32 = 0x00e0_0000; // 14.0 MiB (1.5M + 8192x1600B)
pub const DDR_48M_PORT1_OFF: u32 = 0x00e0_0000;
pub const DDR_48M_PORT1_SIZE: u32 = 0x01a8_0000; // 26.5 MiB (1.5M + 16384x1600B)
pub const DDR_48M_TKPLA_OFF: u32 = 0x0288_0000; // 256 KiB shared TKPLA
pub const DDR_48M_REORDER_OFF: u32 = 0x028c_0000; // 7.25 MiB HW BA Reorder

pub const TX_BUFRING_OFF: u32 = 0x0000_0000;
pub const LEGACY_TX_TOKRING_OFF: u32 = 0x0000_8000;
pub const LEGACY_TX_DMAD_OFF: u32 = 0x0001_0000;
pub const LEGACY_TX_BUF_POOL_OFF: u32 = 0x0010_0000;
pub const LEGACY_TX_BUF_SIZE: u32 = 2048;
pub const LEGACY_CPU_RING_DEPTH: u32 = 1024;
pub const LEGACY_BAND0_TOKEN_START: u16 = 1024;
pub const LEGACY_BAND0_TOKEN_COUNT: u32 = 2048;
pub const LEGACY_BAND1_TOKEN_START: u16 = 4096;
pub const LEGACY_BAND1_TOKEN_COUNT: u32 = 4096;

pub const OEM48M_TX_TOKRING_OFF: u32 = 0x0001_0000;
pub const OEM48M_TX_DMAD_OFF: u32 = 0x0001_8000;
pub const OEM48M_TX_BUF_POOL_OFF: u32 = 0x0018_0000;
pub const OEM48M_TX_BUF_SIZE: u32 = 1600;
pub const OEM48M_CPU_RING_DEPTH: u32 = 2048;
pub const OEM48M_WOE_TXD_DEPTH: u32 = 8192;
pub const OEM48M_TKPLA_INT_THD: u32 = 64;
pub const OEM48M_BAND0_BUF_DEPTH: u32 = 8192;
pub const OEM48M_BAND1_BUF_DEPTH: u32 = 16_384;
pub const OEM48M_BAND0_TOKEN_START: u16 = 2048;
pub const OEM48M_BAND0_TOKEN_COUNT: u32 = 7168; // non-PoT: 2048..9215!
pub const OEM48M_BAND1_TOKEN_START: u16 = 9216;
pub const OEM48M_BAND1_TOKEN_COUNT: u32 = 16_384; // 9216..25599

pub const CPU_DMAD_OFF: u32 = 0x0002_0000;
pub const RX_FALLBACK_OFF: u32 = 0x0002_8000;
pub const CPU_TXD_OFF: u32 = 0x0004_0000;
pub const TX_TXD_OFF: u32 = 0x0008_0000;
pub const CPU_TXD_STRIDE: u32 = 128;

// Compile-time invariants mirroring Patch 770 `static_assert`s.
const _: () = {
    assert!(OEM48M_BAND0_BUF_DEPTH * 4 <= OEM48M_TX_TOKRING_OFF);
    assert!(OEM48M_BAND1_BUF_DEPTH * 4 <= OEM48M_TX_TOKRING_OFF);
    assert!(OEM48M_TX_TOKRING_OFF + OEM48M_BAND1_TOKEN_COUNT * 2 <= OEM48M_TX_DMAD_OFF);
    assert!(OEM48M_TX_DMAD_OFF + WOE_WFDMA_MAX_SAFE_DEPTH * 16 <= CPU_DMAD_OFF);
    assert!(CPU_DMAD_OFF + OEM48M_CPU_RING_DEPTH * 16 <= RX_FALLBACK_OFF);
    assert!(CPU_TXD_OFF + OEM48M_CPU_RING_DEPTH * CPU_TXD_STRIDE <= TX_TXD_OFF);
    assert!(TX_TXD_OFF + OEM48M_WOE_TXD_DEPTH * 128 <= OEM48M_TX_BUF_POOL_OFF);
    assert!(OEM48M_TX_BUF_POOL_OFF + OEM48M_BAND0_BUF_DEPTH * OEM48M_TX_BUF_SIZE == DDR_48M_PORT0_SIZE);
    assert!(OEM48M_TX_BUF_POOL_OFF + OEM48M_BAND1_BUF_DEPTH * OEM48M_TX_BUF_SIZE == DDR_48M_PORT1_SIZE);
    assert!(DDR_48M_PORT1_OFF + DDR_48M_PORT1_SIZE == DDR_48M_TKPLA_OFF);
    assert!(DDR_48M_TKPLA_OFF + WOE_TKPLA_DEPTH * 8 <= DDR_48M_REORDER_OFF);
    assert!(DDR_48M_REORDER_OFF < DDR_48M_MIN_SIZE);
    assert!((OEM48M_BAND0_TOKEN_START as u32) >= OEM48M_CPU_RING_DEPTH);
    assert!((OEM48M_BAND0_TOKEN_START as u32) + OEM48M_BAND0_TOKEN_COUNT == (OEM48M_BAND1_TOKEN_START as u32));
    assert!((OEM48M_BAND1_TOKEN_START as u32) + OEM48M_BAND1_TOKEN_COUNT <= WOE_CONNAC3_MAX_TOKEN_ID);
    assert!(OEM48M_BAND0_TOKEN_COUNT <= WOE_MAX_TOKENS_PER_PORT as u32);
    assert!(OEM48M_BAND1_TOKEN_COUNT <= WOE_MAX_TOKENS_PER_PORT as u32);
};

/// Validated WOE DDR geometry for either OEM 48 MiB (`770`) or legacy 32 MiB.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkWoeDdrGeometry {
    pub expanded_48m: u8,
    pub _pad: [u8; 3],
    pub tokring_off: u32,
    pub tx_dmad_off: u32,
    pub buf_pool_off: u32,
    pub tkpla_off: u32,
    pub reorder_off: u32,
    pub reorder_size: u32,
    pub tkpla_int_thd: u32,
    pub tx_buf_size: u32,
    pub cpu_ring_depth: u32,
    pub woe_txd_depth: u32,
    pub port_ddr_off: [u32; WOE_MAX_PORTS],
    pub port_ddr_size: [u32; WOE_MAX_PORTS],
    pub buf_depth: [u32; WOE_MAX_PORTS],
    pub tok_start: [u16; WOE_MAX_PORTS],
    pub tok_count: [u32; WOE_MAX_PORTS],
}

/// Validates 48 MiB (`770`) or 32 MiB WOE DDR geometry and TCF non-overlap.
pub const fn fnk_woe_validate_ddr_geometry(
    ddr_pa: u64,
    ddr_size: u32,
    chip_id: u16,
    is_132: bool,
    tcf_pa: u64,
    tcf_size: u32,
) -> Result<FnkWoeDdrGeometry, i32> {
    if ddr_pa == 0 || (ddr_pa & 0xfff) != 0 || ddr_size < DDR_32M_SIZE {
        return Err(EINVAL);
    }
    let ddr_end = ddr_pa.saturating_add(ddr_size as u64);
    if ddr_end > (u32::MAX as u64) + 1 {
        return Err(EINVAL);
    }
    // Enforce non-overlap with optional 18 MiB TCF region (0x9500_0000..0x9620_0000).
    if tcf_size != 0 {
        let tcf_end = tcf_pa.saturating_add(tcf_size as u64);
        if tcf_pa == 0 || (tcf_pa & 0xff) != 0 || (ddr_pa < tcf_end && ddr_end > tcf_pa) {
            return Err(EINVAL);
        }
    }

    let is_mt7993_family = chip_id == 0x7990 || chip_id == 0x7993;
    let expanded_48m = !is_132 && ddr_size >= DDR_48M_MIN_SIZE && is_mt7993_family;

    if expanded_48m {
        Ok(FnkWoeDdrGeometry {
            expanded_48m: 1,
            _pad: [0; 3],
            tokring_off: OEM48M_TX_TOKRING_OFF,
            tx_dmad_off: OEM48M_TX_DMAD_OFF,
            buf_pool_off: OEM48M_TX_BUF_POOL_OFF,
            tkpla_off: DDR_48M_TKPLA_OFF,
            reorder_off: DDR_48M_REORDER_OFF,
            reorder_size: ddr_size - DDR_48M_REORDER_OFF,
            tkpla_int_thd: OEM48M_TKPLA_INT_THD,
            tx_buf_size: OEM48M_TX_BUF_SIZE,
            cpu_ring_depth: OEM48M_CPU_RING_DEPTH,
            woe_txd_depth: OEM48M_WOE_TXD_DEPTH,
            port_ddr_off: [0, DDR_48M_PORT1_OFF],
            port_ddr_size: [DDR_48M_PORT0_SIZE, DDR_48M_PORT1_SIZE],
            buf_depth: [OEM48M_BAND0_BUF_DEPTH, OEM48M_BAND1_BUF_DEPTH],
            tok_start: [OEM48M_BAND0_TOKEN_START, OEM48M_BAND1_TOKEN_START],
            tok_count: [OEM48M_BAND0_TOKEN_COUNT, OEM48M_BAND1_TOKEN_COUNT],
        })
    } else {
        if ddr_size < DDR_32M_REORDER_OFF {
            return Err(ENOMEM);
        }
        let b0_buf = if is_132 { 2048 } else { 4096 };
        Ok(FnkWoeDdrGeometry {
            expanded_48m: 0,
            _pad: [0; 3],
            tokring_off: LEGACY_TX_TOKRING_OFF,
            tx_dmad_off: LEGACY_TX_DMAD_OFF,
            buf_pool_off: LEGACY_TX_BUF_POOL_OFF,
            tkpla_off: DDR_32M_TKPLA_OFF,
            reorder_off: DDR_32M_REORDER_OFF,
            reorder_size: ddr_size - DDR_32M_REORDER_OFF,
            tkpla_int_thd: 256,
            tx_buf_size: LEGACY_TX_BUF_SIZE,
            cpu_ring_depth: LEGACY_CPU_RING_DEPTH,
            woe_txd_depth: WOE_WFDMA_MAX_SAFE_DEPTH,
            port_ddr_off: [0, DDR_32M_PER_PORT_SIZE],
            port_ddr_size: [DDR_32M_PER_PORT_SIZE, DDR_32M_PER_PORT_SIZE],
            buf_depth: [b0_buf, 4096],
            tok_start: [LEGACY_BAND0_TOKEN_START, LEGACY_BAND1_TOKEN_START],
            tok_count: [LEGACY_BAND0_TOKEN_COUNT, LEGACY_BAND1_TOKEN_COUNT],
        })
    }
}

// -----------------------------------------------------------------------------
// Non-PoT TX_TOK_RING EQ2 1-Slot SW Reserve Tracker (Patch 777)
// -----------------------------------------------------------------------------

/// Action emitted by [`fnk_woe_tok_recycle_one`].
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkTokRecycleAction {
    /// Ignored: token outside port's `[token_start, token_start + token_count)`.
    OutOfRange = 0,
    /// Ignored: duplicate TX_FREE (token not marked in-flight).
    DupFree = 1,
    /// Ignored: token already queued in deferred FIFO.
    AlreadyDeferred = 2,
    /// Deferred: TKPLA PA not yet visible (`token_pa_valid == 0`).
    DeferredNoPa = 3,
    /// Held in 1-slot SW reserve (`rsv_tok`, `rsv_pa`) to prevent `WR == RD` stall!
    HeldInReserve = 4,
    /// Deferred because `WR == RD` full collision AND 1-slot reserve is already occupied.
    DeferredRingFull = 5,
    /// Recycled cleanly into hardware TX_TOK_RING & TX_BUF_RING at `(twr, bwr)`.
    RecycledToRing = 6,
    /// Fatal ring error (deferred FIFO overflow or uninitialized ring).
    Error = 7,
}

/// Output descriptor emitted by [`fnk_woe_tok_recycle_one`] and [`fnk_woe_tok_flush_rsv`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTokRecycleResult {
    pub action: FnkTokRecycleAction,
    pub _pad: u8,
    pub tok: u16,
    pub pa: u32,
    pub twr: u32,
    pub bwr: u32,
}

impl FnkTokRecycleResult {
    #[inline]
    const fn simple(action: FnkTokRecycleAction, tok: u16) -> Self {
        Self {
            action,
            _pad: 0,
            tok,
            pa: 0,
            twr: 0,
            bwr: 0,
        }
    }
}

/// Caller-owned per-port non-PoT TX_TOK_RING & EQ2 tracker (`777`).
/// Supports both `7168` (Band 0 non-PoT) and `16384` (Band 1) with zero heap.
#[repr(C)]
pub struct FnkTokRingState {
    pub initialized: u8,
    pub has_rsv_tok: u8,
    pub token_start: u16,
    pub rsv_tok: u16,
    pub deferred_head: u16,
    pub deferred_tail: u16,
    pub deferred_free_cnt: u16,
    pub token_count: u32,
    pub tok_ring_depth: u32,
    pub buf_ring_depth: u32,
    pub pool_pa: u32,
    pub tx_buf_size: u32,
    pub rsv_pa: u32,
    pub tok_ring_wr: u32,
    pub tok_ring_sw_rd: u32,
    pub buf_ring_wr: u32,
    pub tok_ring_free: u32,
    pub tx_tok_rsv_holds: u64,
    pub tx_tkpla_deferred: u64,
    pub tx_dup_free: u64,
    pub tx_free_batches: u64,
    pub tkpla_err_count: u64,
    pub token_in_flight: [u64; WOE_TOK_BITMAP_WORDS],
    pub token_deferred: [u64; WOE_TOK_BITMAP_WORDS],
    pub token_pa_valid: [u64; WOE_TOK_BITMAP_WORDS],
    pub token_pa_map: [u32; WOE_MAX_TOKENS_PER_PORT],
    pub tok_ring_shadow: [u16; WOE_MAX_TOKENS_PER_PORT],
    pub deferred_free_tok: [u16; WOE_MAX_TOKENS_PER_PORT],
}

impl FnkTokRingState {
    /// Zero-initializes the ring state in place (`<= 64 B` stack frame).
    pub fn init(&mut self) {
        self.initialized = 0;
        self.has_rsv_tok = 0;
        self.token_start = 0;
        self.rsv_tok = 0;
        self.deferred_head = 0;
        self.deferred_tail = 0;
        self.deferred_free_cnt = 0;
        self.token_count = 0;
        self.tok_ring_depth = 0;
        self.buf_ring_depth = 0;
        self.pool_pa = 0;
        self.tx_buf_size = 0;
        self.rsv_pa = 0;
        self.tok_ring_wr = 0;
        self.tok_ring_sw_rd = 0;
        self.buf_ring_wr = 0;
        self.tok_ring_free = 0;
        self.tx_tok_rsv_holds = 0;
        self.tx_tkpla_deferred = 0;
        self.tx_dup_free = 0;
        self.tx_free_batches = 0;
        self.tkpla_err_count = 0;
        for w in self.token_in_flight.iter_mut() {
            *w = 0;
        }
        for w in self.token_deferred.iter_mut() {
            *w = 0;
        }
        for w in self.token_pa_valid.iter_mut() {
            *w = 0;
        }
        for x in self.token_pa_map.iter_mut() {
            *x = 0;
        }
        for x in self.tok_ring_shadow.iter_mut() {
            *x = 0;
        }
        for x in self.deferred_free_tok.iter_mut() {
            *x = 0;
        }
    }

    #[inline]
    fn bm_test(words: &[u64; WOE_TOK_BITMAP_WORDS], idx: usize) -> bool {
        match words.get(idx >> 6) {
            Some(&w) => (w & (1u64 << (idx & 63))) != 0,
            None => false,
        }
    }

    #[inline]
    fn bm_set(words: &mut [u64; WOE_TOK_BITMAP_WORDS], idx: usize) -> bool {
        if let Some(w) = words.get_mut(idx >> 6) {
            let mask = 1u64 << (idx & 63);
            let was = (*w & mask) != 0;
            *w |= mask;
            was
        } else {
            false
        }
    }

    #[inline]
    fn bm_clear(words: &mut [u64; WOE_TOK_BITMAP_WORDS], idx: usize) {
        if let Some(w) = words.get_mut(idx >> 6) {
            *w &= !(1u64 << (idx & 63));
        }
    }

    fn bm_weight(words: &[u64; WOE_TOK_BITMAP_WORDS], count: u32) -> u32 {
        let full_words = (count / 64) as usize;
        let rem_bits = count & 63;
        let mut total = 0u32;
        for i in 0..full_words {
            if let Some(&w) = words.get(i) {
                total += w.count_ones();
            }
        }
        if rem_bits != 0 {
            if let Some(&w) = words.get(full_words) {
                total += (w & ((1u64 << rem_bits) - 1)).count_ones();
            }
        }
        total
    }

    /// Seeds TX_TOK_RING and TX_BUF_RING on init or SER TX reset (`770`/`777`).
    /// Establishes exact EQ2 invariant: `free == token_count, inflight == 0, deferred == 0, rsv == 0`.
    pub fn seed(
        &mut self,
        token_start: u16,
        token_count: u32,
        buf_ring_depth: u32,
        pool_pa: u32,
        tx_buf_size: u32,
    ) -> Result<(), i32> {
        if token_count == 0
            || (token_count as usize) > WOE_MAX_TOKENS_PER_PORT
            || buf_ring_depth == 0
            || tx_buf_size == 0
            || (token_start as u32).saturating_add(token_count) > WOE_CONNAC3_MAX_TOKEN_ID + 1
        {
            return Err(EINVAL);
        }
        for w in self.token_in_flight.iter_mut() {
            *w = 0;
        }
        for w in self.token_deferred.iter_mut() {
            *w = 0;
        }
        for w in self.token_pa_valid.iter_mut() {
            *w = 0;
        }
        for i in 0..(token_count as usize) {
            if let Some(sh) = self.tok_ring_shadow.get_mut(i) {
                *sh = token_start.wrapping_add(i as u16);
            }
            if let Some(pm) = self.token_pa_map.get_mut(i) {
                *pm = 0;
            }
        }
        self.token_start = token_start;
        self.token_count = token_count;
        self.tok_ring_depth = token_count;
        self.buf_ring_depth = buf_ring_depth;
        self.pool_pa = pool_pa;
        self.tx_buf_size = tx_buf_size;
        self.tok_ring_wr = token_count - 1;
        self.tok_ring_sw_rd = 0;
        self.buf_ring_wr = buf_ring_depth - 1;
        self.tok_ring_free = token_count;
        self.deferred_head = 0;
        self.deferred_tail = 0;
        self.deferred_free_cnt = 0;
        self.has_rsv_tok = 0;
        self.rsv_tok = 0;
        self.rsv_pa = 0;
        self.initialized = 1;
        Ok(())
    }

    /// Synchronizes hardware-popped tokens from live `TX_TOK_RING_RD` (`777`).
    /// Marks newly popped tokens in `token_in_flight` and decrements `tok_ring_free`.
    pub fn sync_in_flight(&mut self, hw_rd: u32) -> u32 {
        if self.initialized == 0 || self.tok_ring_depth == 0 || hw_rd >= self.tok_ring_depth {
            return self.tok_ring_sw_rd;
        }
        let mut steps = 0u32;
        while self.tok_ring_sw_rd != hw_rd && steps < self.tok_ring_depth {
            let popped = self
                .tok_ring_shadow
                .get(self.tok_ring_sw_rd as usize)
                .copied()
                .unwrap_or(0);
            if popped >= self.token_start
                && (popped as u32) < (self.token_start as u32) + self.token_count
            {
                let idx = (popped - self.token_start) as usize;
                let already = Self::bm_set(&mut self.token_in_flight, idx);
                if !already && self.tok_ring_free > 0 {
                    self.tok_ring_free -= 1;
                }
            }
            self.tok_ring_sw_rd = ring_next(self.tok_ring_sw_rd, self.tok_ring_depth);
            steps += 1;
        }
        hw_rd
    }

    /// Records a validated TKPLA `(tok -> buf_pa)` mapping (`770`/`777`).
    pub fn record_tkpla_pa(&mut self, tok: u16, pa: u32) -> Result<(), i32> {
        if self.initialized == 0
            || tok < self.token_start
            || (tok as u32) >= (self.token_start as u32) + self.token_count
        {
            return Err(EINVAL);
        }
        let idx = (tok - self.token_start) as usize;
        if let Some(slot) = self.token_pa_map.get_mut(idx) {
            *slot = pa;
        }
        let _ = Self::bm_set(&mut self.token_pa_valid, idx);
        Ok(())
    }

    /// Pops one entry from the deferred FIFO for retry in `tx_free_batch`.
    pub fn pop_deferred(&mut self) -> Option<u16> {
        if self.deferred_free_cnt == 0 {
            return None;
        }
        let tok = self
            .deferred_free_tok
            .get(self.deferred_head as usize)
            .copied()?;
        self.deferred_head = ring_next(self.deferred_head as u32, WOE_MAX_TOKENS_PER_PORT as u32) as u16;
        self.deferred_free_cnt -= 1;
        if tok >= self.token_start
            && (tok as u32) < (self.token_start as u32) + self.token_count
        {
            Self::bm_clear(&mut self.token_deferred, (tok - self.token_start) as usize);
        }
        Some(tok)
    }

    /// Preserves EQ2 conservation during Wi-Fi ops unregister (`777`):
    /// moves any held `rsv_tok` back to `token_in_flight` before clearing reserve.
    pub fn unregister_preserve_eq2(&mut self) {
        if self.has_rsv_tok != 0 {
            let tok = self.rsv_tok;
            if tok >= self.token_start
                && (tok as u32) < (self.token_start as u32) + self.token_count
            {
                let _ = Self::bm_set(&mut self.token_in_flight, (tok - self.token_start) as usize);
            }
            self.has_rsv_tok = 0;
        }
        self.rsv_tok = 0;
        self.rsv_pa = 0;
    }

    /// Verifies EQ2 token conservation invariant:
    /// `free + inflight + deferred + rsv == token_count`.
    pub fn verify_eq2(&self) -> FnkEq2Report {
        let raw_in_flight = Self::bm_weight(&self.token_in_flight, self.token_count);
        let def_bits = Self::bm_weight(&self.token_deferred, self.token_count);
        fnk_eq2_verify(
            self.tok_ring_free,
            raw_in_flight,
            self.deferred_free_cnt as u32,
            def_bits,
            self.has_rsv_tok != 0,
            self.token_count,
        )
    }
}

/// Flushes the 1-slot SW reserve (`rsv_tok`, `rsv_pa`) into the non-PoT
/// TX_TOK_RING when `twr != hw_rd` (`777`: `zte_woe_133_flush_rsv_tok_locked`).
///
/// `cached_hw_rd` is updated via `live_hw_rd` ONLY on apparent full (`twr == *cached_hw_rd`).
pub fn fnk_woe_tok_flush_rsv(
    p: &mut FnkTokRingState,
    cached_hw_rd: &mut u32,
    live_hw_rd: u32,
) -> FnkTokRecycleResult {
    if p.initialized == 0 || p.has_rsv_tok == 0 || p.tok_ring_depth == 0 || p.buf_ring_depth == 0 {
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::OutOfRange, 0);
    }
    let twr = ring_next(p.tok_ring_wr, p.tok_ring_depth);
    if twr == *cached_hw_rd {
        *cached_hw_rd = p.sync_in_flight(live_hw_rd);
    }
    if twr == *cached_hw_rd {
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::HeldInReserve, p.rsv_tok);
    }

    let bwr = ring_next(p.buf_ring_wr, p.buf_ring_depth);
    let tok = p.rsv_tok;
    let pa = p.rsv_pa;
    p.buf_ring_wr = bwr;
    if let Some(sh) = p.tok_ring_shadow.get_mut(twr as usize) {
        *sh = tok;
    }
    p.tok_ring_wr = twr;
    p.has_rsv_tok = 0;
    p.rsv_tok = 0;
    p.rsv_pa = 0;
    p.tok_ring_free = p.tok_ring_free.saturating_add(1);

    FnkTokRecycleResult {
        action: FnkTokRecycleAction::RecycledToRing,
        _pad: 0,
        tok,
        pa,
        twr,
        bwr,
    }
}

/// Recycles one TX_FREE token into the non-PoT TX_TOK_RING with 1-slot SW
/// reserve protection (`777`: `zte_woe_133_recycle_one_tok_locked`).
///
/// Strictly conserves EQ2 (`free + inflight + deferred + rsv == token_count`)
/// across every branch!
pub fn fnk_woe_tok_recycle_one(
    p: &mut FnkTokRingState,
    tok: u16,
    from_deferred: bool,
    cached_hw_rd: &mut u32,
    live_hw_rd: u32,
) -> FnkTokRecycleResult {
    if p.initialized == 0 || p.tok_ring_depth == 0 || p.buf_ring_depth == 0 {
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::Error, tok);
    }
    if tok < p.token_start || (tok as u32) >= (p.token_start as u32) + p.token_count {
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::OutOfRange, tok);
    }
    let idx = (tok - p.token_start) as usize;

    // Duplicate-free protection: token must be marked in-flight.
    if !FnkTokRingState::bm_test(&p.token_in_flight, idx) {
        p.tx_dup_free = p.tx_dup_free.saturating_add(1);
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::DupFree, tok);
    }
    if !from_deferred && FnkTokRingState::bm_test(&p.token_deferred, idx) {
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::AlreadyDeferred, tok);
    }

    // TKPLA PA not yet landed: defer token (preserving EQ2: inflight-- deferred++).
    if !FnkTokRingState::bm_test(&p.token_pa_valid, idx) {
        if (p.deferred_free_cnt as usize) < WOE_MAX_TOKENS_PER_PORT {
            let _ = FnkTokRingState::bm_set(&mut p.token_deferred, idx);
            if let Some(slot) = p.deferred_free_tok.get_mut(p.deferred_tail as usize) {
                *slot = tok;
            }
            p.deferred_tail =
                ring_next(p.deferred_tail as u32, WOE_MAX_TOKENS_PER_PORT as u32) as u16;
            p.deferred_free_cnt += 1;
            p.tx_tkpla_deferred = p.tx_tkpla_deferred.saturating_add(1);
            return FnkTokRecycleResult::simple(FnkTokRecycleAction::DeferredNoPa, tok);
        }
        p.tkpla_err_count = p.tkpla_err_count.saturating_add(1);
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::Error, tok);
    }

    // Guard WR == RD collision (HW treats WR == RD as empty!).
    // Re-sample live HW RD ONLY on apparent full.
    let twr = ring_next(p.tok_ring_wr, p.tok_ring_depth);
    if twr == *cached_hw_rd {
        *cached_hw_rd = p.sync_in_flight(live_hw_rd);
    }
    if twr == *cached_hw_rd {
        if p.has_rsv_tok == 0 {
            FnkTokRingState::bm_clear(&mut p.token_in_flight, idx);
            let pa = p.token_pa_map.get(idx).copied().unwrap_or(0);
            FnkTokRingState::bm_clear(&mut p.token_pa_valid, idx);
            p.rsv_tok = tok;
            p.rsv_pa = pa;
            p.has_rsv_tok = 1;
            p.tx_tok_rsv_holds = p.tx_tok_rsv_holds.saturating_add(1);
            return FnkTokRecycleResult {
                action: FnkTokRecycleAction::HeldInReserve,
                _pad: 0,
                tok,
                pa,
                twr,
                bwr: p.buf_ring_wr,
            };
        }
        if (p.deferred_free_cnt as usize) < WOE_MAX_TOKENS_PER_PORT {
            let _ = FnkTokRingState::bm_set(&mut p.token_deferred, idx);
            if let Some(slot) = p.deferred_free_tok.get_mut(p.deferred_tail as usize) {
                *slot = tok;
            }
            p.deferred_tail =
                ring_next(p.deferred_tail as u32, WOE_MAX_TOKENS_PER_PORT as u32) as u16;
            p.deferred_free_cnt += 1;
            p.tx_tkpla_deferred = p.tx_tkpla_deferred.saturating_add(1);
            return FnkTokRecycleResult::simple(FnkTokRecycleAction::DeferredRingFull, tok);
        }
        p.tkpla_err_count = p.tkpla_err_count.saturating_add(1);
        return FnkTokRecycleResult::simple(FnkTokRecycleAction::Error, tok);
    }

    FnkTokRingState::bm_clear(&mut p.token_in_flight, idx);
    let pa = p.token_pa_map.get(idx).copied().unwrap_or(0);
    FnkTokRingState::bm_clear(&mut p.token_pa_valid, idx);

    let bwr = ring_next(p.buf_ring_wr, p.buf_ring_depth);
    p.buf_ring_wr = bwr;
    if let Some(sh) = p.tok_ring_shadow.get_mut(twr as usize) {
        *sh = tok;
    }
    p.tok_ring_wr = twr;
    p.tok_ring_free = p.tok_ring_free.saturating_add(1);

    FnkTokRecycleResult {
        action: FnkTokRecycleAction::RecycledToRing,
        _pad: 0,
        tok,
        pa,
        twr,
        bwr,
    }
}

// -----------------------------------------------------------------------------
// TKPLA Clear-on-Consume Validator & SER Resync Guard (Patches 770 & 777)
// -----------------------------------------------------------------------------

/// 8-byte non-PAO TKPLA ring entry (`zx279133-woe.c`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTkplaEntry8b {
    pub buf_pa: u32,
    pub token_id: u16,
    pub buf_cnt: u8,
    pub rsv: u8,
}

/// Port descriptor for dynamic TKPLA token->port dispatch (`770`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTkplaPortRange {
    pub initialized: u8,
    pub _pad: u8,
    pub token_start: u16,
    pub token_count: u32,
    pub pool_pa: u32,
    pub buf_ring_depth: u32,
    pub tx_buf_size: u32,
}

/// Validated TKPLA consumption result (`always clear buf_cnt = 0` on consume!).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkTkplaResolved {
    pub port_idx: u8,
    pub clear_buf_cnt: u8,
    pub token_id: u16,
    pub buf_pa: u32,
}

/// Validates a TKPLA 8B ring entry using exact modulo `(pa - pool_pa) % tx_buf_size`
/// (supporting non-PoT `1600B` OEM 48M buffer slots, Patch `770`) and instructs
/// caller to clear `buf_cnt = 0` on consume (`777`).
pub fn fnk_woe_tkpla_validate_entry(
    entry: &FnkTkplaEntry8b,
    ports: &[FnkTkplaPortRange; WOE_MAX_PORTS],
) -> Result<FnkTkplaResolved, i32> {
    let cnt = entry.buf_cnt & 0x1f;
    if cnt != 1 || entry.buf_pa == 0 {
        return Err(EINVAL);
    }
    let tok = entry.token_id;
    for (pidx, pr) in ports.iter().enumerate() {
        if pr.initialized == 0 || pr.tx_buf_size == 0 || pr.buf_ring_depth == 0 {
            continue;
        }
        if tok >= pr.token_start && (tok as u32) < (pr.token_start as u32) + pr.token_count {
            let pool_bytes = (pr.buf_ring_depth as u64).saturating_mul(pr.tx_buf_size as u64);
            if entry.buf_pa < pr.pool_pa {
                return Err(EINVAL);
            }
            let off = (entry.buf_pa - pr.pool_pa) as u64;
            if off >= pool_bytes || (off % (pr.tx_buf_size as u64)) != 0 {
                return Err(EINVAL);
            }
            return Ok(FnkTkplaResolved {
                port_idx: pidx as u8,
                clear_buf_cnt: 1,
                token_id: tok,
                buf_pa: entry.buf_pa,
            });
        }
    }
    Err(EINVAL)
}

/// Shared-TKPLA SER resync guard (`777`: `zte_woe_133_tkpla_can_resync`).
///
/// Only permits resyncing `tkpla_rdp` to live `TKPLA_WRP` when EVERY band is
/// stopped (`!any_port_running`) AND either `!any_port_enabled` OR `ser_recovering`
/// with every initialized port SER-held.
#[inline]
pub const fn fnk_woe_tkpla_can_resync(
    any_port_running: bool,
    any_port_enabled: bool,
    ser_recovering: bool,
    port_initialized: [bool; WOE_MAX_PORTS],
    port_ser_held: [bool; WOE_MAX_PORTS],
) -> bool {
    if any_port_running {
        return false;
    }
    if !any_port_enabled {
        return true;
    }
    if !ser_recovering {
        return false;
    }
    let p0_ok = !port_initialized[0] || port_ser_held[0];
    let p1_ok = !port_initialized[1] || port_ser_held[1];
    p0_ok && p1_ok
}

// -----------------------------------------------------------------------------
// IDM FREE_RING2/3/4 DMA-Lag Retry Decision (Patch 777)
// -----------------------------------------------------------------------------

/// Action for IDM `FREE_RING2/3/4` slot consumption (`777`).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkIdmRlsAction {
    /// Non-zero PA ready: clear DDR slot to `0` and pass `pa` to recycle CB.
    Recycle = 0,
    /// First read returned `0`: issue `udelay(1); dma_rmb();` and re-read slot once!
    RetryAfterUdelay1DmaRmb = 1,
    /// Retry also returned `0`: clear DDR slot to `0`, increment `wifi_rls_zero_skips`,
    /// and NEVER pass PA `0` to recycle callback!
    SkipZero = 2,
}

/// Decision descriptor emitted by [`fnk_idm_rls_decide`].
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkIdmRlsDecision {
    pub action: FnkIdmRlsAction,
    pub clear_slot_zero: u8,
    pub inc_wifi_rls_zero_skips: u8,
    pub _pad: u8,
    pub pa: u32,
}

/// Pure IDM free-ring DMA-lag retry & zero-skip classifier (`777`).
#[inline]
pub const fn fnk_idm_rls_decide(pa_first: u32, pa_retry: Option<u32>) -> FnkIdmRlsDecision {
    if pa_first != 0 {
        return FnkIdmRlsDecision {
            action: FnkIdmRlsAction::Recycle,
            clear_slot_zero: 1,
            inc_wifi_rls_zero_skips: 0,
            _pad: 0,
            pa: pa_first,
        };
    }
    match pa_retry {
        None => FnkIdmRlsDecision {
            action: FnkIdmRlsAction::RetryAfterUdelay1DmaRmb,
            clear_slot_zero: 0,
            inc_wifi_rls_zero_skips: 0,
            _pad: 0,
            pa: 0,
        },
        Some(pa2) if pa2 != 0 => FnkIdmRlsDecision {
            action: FnkIdmRlsAction::Recycle,
            clear_slot_zero: 1,
            inc_wifi_rls_zero_skips: 0,
            _pad: 0,
            pa: pa2,
        },
        Some(_) => FnkIdmRlsDecision {
            action: FnkIdmRlsAction::SkipZero,
            clear_slot_zero: 1,
            inc_wifi_rls_zero_skips: 1,
            _pad: 0,
            pa: 0,
        },
    }
}

// -----------------------------------------------------------------------------
// L1 SER In-Place State Machine (Patches 762, 771, 772)
// -----------------------------------------------------------------------------

/// OEM ZX279133 TX SER drain readiness check (`771`: `woe_get_ser_tx_ready`).
#[inline]
#[allow(clippy::too_many_arguments)]
pub const fn fnk_woe_ser_tx_ready_133(
    cpu_ins_dmad: u32,
    cpu_req_dmad: u32,
    tok_prefetch_eop: u32,
    tok_prefetch_cmd: u32,
    txbm_storage_fifo_sta: u32,
    band: u8,
    tcf_enabled: bool,
    dmad_in: u32,
    dmad_out: u32,
) -> bool {
    if cpu_ins_dmad != cpu_req_dmad {
        return false;
    }
    let eop16 = tok_prefetch_eop & 0xffff;
    let cmd16 = tok_prefetch_cmd & 0xffff;
    let empty_bit = 1u32 << (((band as u32) & 1) * 10 + 5);
    if eop16 != cmd16 || (txbm_storage_fifo_sta & empty_bit) == 0 {
        return false;
    }
    if !tcf_enabled && dmad_in != dmad_out {
        return false;
    }
    true
}

/// Strict in-place L1 SER phase progression (`762`/`771`/`772`):
/// `Idle -> Begun -> SerModeArmed -> RxSerPart1Done -> IdmDrained ->
///  RawCbUnregistered -> RxSkbPurged -> TxResetDone -> RxSerPart2Done -> Idle`
/// (with deterministic `abort()` rollback from ANY intermediate phase!).
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum FnkSerState {
    Idle = 0,
    Begun = 1,
    SerModeArmed = 2,
    RxSerPart1Done = 3,
    IdmDrained = 4,
    RawCbUnregistered = 5,
    RxSkbPurged = 6,
    TxResetDone = 7,
    RxSerPart2Done = 8,
    Aborted = 9,
}

/// Deterministic rollback plan emitted when L1 SER aborts mid-flight.
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkSerAbortPlan {
    pub failed_from_state: FnkSerState,
    pub clear_ser_recovering: u8,
    pub notify_woe_disabled: u8,
    pub mark_needs_tx_reset: u8,
    pub keep_ser_mode_armed: u8,
    pub reregister_raw_cb_skipped: u8,
    pub _pad: [u8; 2],
    pub fault_errno: i32,
}

/// L1 SER in-place state machine tracker (`762`/`771`/`772`).
#[repr(C)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct FnkSerFsm {
    pub state: FnkSerState,
    pub ser_recovering: u8,
    pub ports_ser_held_mask: u8,
    pub ports_needs_tx_reset_mask: u8,
    pub ser_epoch: u32,
    pub ser_ok_count: u64,
    pub ser_abort_count: u64,
    pub last_fault_errno: i32,
    pub _pad: u32,
}

impl FnkSerFsm {
    #[inline]
    pub fn reset(&mut self) {
        self.state = FnkSerState::Idle;
        self.ser_recovering = 0;
        self.ports_ser_held_mask = 0;
        self.ports_needs_tx_reset_mask = 0;
        self.ser_epoch = 0;
        self.ser_ok_count = 0;
        self.ser_abort_count = 0;
        self.last_fault_errno = OK;
        self._pad = 0;
    }

    /// Logical `zte_woe_any_enabled()` override while `ser_recovering == 1` (`771`).
    #[inline]
    pub const fn logical_woe_enabled(&self, hw_ports_active: bool) -> bool {
        self.ser_recovering != 0 || hw_ports_active
    }

    /// Step 1: `ser_begin` — arms `ser_recovering` ONLY if WOE was active (`771`).
    pub fn ser_begin(&mut self, woe_was_active: bool) -> Result<u32, i32> {
        if self.state != FnkSerState::Idle && self.state != FnkSerState::Aborted {
            return Err(EBUSY);
        }
        if !woe_was_active {
            return Err(EINVAL);
        }
        let mut next_ep = self.ser_epoch.wrapping_add(1);
        if next_ep == 0 {
            next_ep = 1;
        }
        self.ser_epoch = next_ep;
        self.ser_recovering = 1;
        self.state = FnkSerState::Begun;
        self.last_fault_errno = OK;
        Ok(next_ep)
    }

    /// Step 2: `set_ser_mode(1)` — both ports enter SER hold.
    pub fn on_set_ser_mode_armed(&mut self, ports_mask: u8) -> Result<(), i32> {
        if self.state != FnkSerState::Begun || ports_mask == 0 {
            return Err(EINVAL);
        }
        self.ports_ser_held_mask = ports_mask;
        self.ports_needs_tx_reset_mask |= ports_mask;
        self.state = FnkSerState::SerModeArmed;
        Ok(())
    }

    /// Step 3: `rx_ser_part1` — ring 0 quiesced, pointers zeroed, NP1 `left_bp == 0`.
    pub fn on_rx_ser_part1_done(&mut self) -> Result<(), i32> {
        if self.state != FnkSerState::SerModeArmed {
            return Err(EINVAL);
        }
        self.state = FnkSerState::RxSerPart1Done;
        Ok(())
    }

    /// Step 4: `drain_idm` — FREE_RING2/3/4 + forced IDM SER BP pop drained.
    pub fn on_drain_idm_done(&mut self) -> Result<(), i32> {
        if self.state != FnkSerState::RxSerPart1Done {
            return Err(EINVAL);
        }
        self.state = FnkSerState::IdmDrained;
        Ok(())
    }

    /// Step 5: `unregister_raw_cb` — RCU-synced detach before RX SKB purge.
    pub fn on_unregister_raw_cb_done(&mut self) -> Result<(), i32> {
        if self.state != FnkSerState::IdmDrained {
            return Err(EINVAL);
        }
        self.state = FnkSerState::RawCbUnregistered;
        Ok(())
    }

    /// Step 6: `purge_rx_skb` — stale RX SKBs / page refs purged safely.
    pub fn on_purge_rx_skb_done(&mut self) -> Result<(), i32> {
        if self.state != FnkSerState::RawCbUnregistered {
            return Err(EINVAL);
        }
        self.state = FnkSerState::RxSkbPurged;
        Ok(())
    }

    /// Step 7: `ser_reset_tx` — CRM reset + `BP_RPTR_RST_EN` + TX rings seeded.
    pub fn on_ser_reset_tx_done(&mut self, reset_ports_mask: u8) -> Result<(), i32> {
        if self.state != FnkSerState::RxSkbPurged {
            return Err(EINVAL);
        }
        self.ports_needs_tx_reset_mask &= !reset_ports_mask;
        self.state = FnkSerState::TxResetDone;
        Ok(())
    }

    /// Step 8: `rx_ser_part2` — clear `0x5004`/`0x4d98`/`0x4ffc`, re-enable ring 0.
    pub fn on_rx_ser_part2_done(&mut self) -> Result<(), i32> {
        if self.state != FnkSerState::TxResetDone {
            return Err(EINVAL);
        }
        self.state = FnkSerState::RxSerPart2Done;
        Ok(())
    }

    /// Step 9A: `commit` — finalizes in-place L1 SER once `rx_ser_part2` succeeded
    /// and ports are re-enabled (`771`).
    pub fn commit(&mut self, ports_reenabled: bool) -> Result<(), i32> {
        if self.state != FnkSerState::RxSerPart2Done {
            return Err(EINVAL);
        }
        self.ser_recovering = 0;
        self.ports_ser_held_mask = 0;
        if ports_reenabled {
            self.ser_ok_count = self.ser_ok_count.saturating_add(1);
            self.state = FnkSerState::Idle;
            Ok(())
        } else {
            self.ser_abort_count = self.ser_abort_count.saturating_add(1);
            self.state = FnkSerState::Aborted;
            Err(EBUSY)
        }
    }

    /// Step 9B: `abort` — deterministic fault rollback from ANY phase (`771`).
    pub fn abort(&mut self, fault_errno: i32) -> FnkSerAbortPlan {
        let from = self.state;
        let was_recovering = self.ser_recovering != 0;
        self.ser_recovering = 0;
        if was_recovering {
            self.ser_abort_count = self.ser_abort_count.saturating_add(1);
        }
        self.last_fault_errno = fault_errno;
        self.ports_needs_tx_reset_mask |= self.ports_ser_held_mask;
        self.state = FnkSerState::Aborted;

        FnkSerAbortPlan {
            failed_from_state: from,
            clear_ser_recovering: if was_recovering { 1 } else { 0 },
            notify_woe_disabled: 1,
            mark_needs_tx_reset: if self.ports_needs_tx_reset_mask != 0 {
                1
            } else {
                0
            },
            keep_ser_mode_armed: if self.ports_ser_held_mask != 0 { 1 } else { 0 },
            reregister_raw_cb_skipped: if (from as u8) >= (FnkSerState::RawCbUnregistered as u8) {
                1
            } else {
                0
            },
            _pad: [0; 2],
            fault_errno,
        }
    }
}

/// Caller-owned ring & SER arena (embedded in `FnkWoeArena`).
#[repr(C)]
pub struct FnkWoeRingSerArena {
    pub ports: [FnkTokRingState; WOE_MAX_PORTS],
    pub ser: FnkSerFsm,
}

impl FnkWoeRingSerArena {
    /// Initializes both port token rings and the L1 SER FSM in place (`<= 64 B` stack).
    pub fn init(&mut self) {
        for p in self.ports.iter_mut() {
            p.init();
        }
        self.ser.reset();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    struct Xorshift64(u64);
    impl Xorshift64 {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    fn run_eq2_property_test(token_start: u16, token_count: u32, buf_depth: u32, seed_val: u64) {
        let mut ring: Box<FnkTokRingState> = unsafe { Box::new_zeroed().assume_init() };
        ring.init();
        let pool_pa = 0x9218_0000u32;
        let buf_sz = 1600u32;
        ring.seed(token_start, token_count, buf_depth, pool_pa, buf_sz)
            .expect("seed ring");
        assert!(ring.verify_eq2().is_ok());

        let mut rng = Xorshift64(seed_val);
        let mut hw_rd: u32 = 0;
        let mut cached_hw_rd: u32 = 0;
        let mut ser_resets = 0u32;
        let mut in_flight_list: std::vec::Vec<u16> = std::vec::Vec::with_capacity(token_count as usize);

        for step in 0..100_000u32 {
            let op = (rng.next() % 100) as u32;

            if op < 35 && ring.tok_ring_free > 0 {
                // Hardware pops 1..=min(64, free) tokens, including occasional full drain to 0
                // so twr == hw_rd triggers 1-slot SW reserve & deferred ring-full!
                let pop_n = if op == 0 && ring.tok_ring_free <= 256 {
                    ring.tok_ring_free
                } else {
                    let max_p = core::cmp::min(ring.tok_ring_free, 32);
                    ((rng.next() as u32) % max_p) + 1
                };
                // Simulate HW advancing hw_rd; sync in chunks of at most token_count - 1
                // (never wrapping all the way around to the exact same pointer in one unsynced jump).
                let mut rem = pop_n;
                while rem > 0 {
                    let chunk = core::cmp::min(rem, token_count - 1);
                    let mut cur = hw_rd;
                    for _ in 0..chunk {
                        let tok = ring.tok_ring_shadow[cur as usize];
                        in_flight_list.push(tok);
                        cur = ring_next(cur, token_count);
                    }
                    hw_rd = cur;
                    let synced = ring.sync_in_flight(hw_rd);
                    // Sometimes leave cached_hw_rd slightly stale to test lazy re-sample!
                    if (rng.next() & 3) != 0 {
                        cached_hw_rd = synced;
                    }
                    rem -= chunk;
                }
            } else if op < 55 && !in_flight_list.is_empty() {
                // TKPLA delivers PA for a random subset of in-flight tokens
                let n = core::cmp::min(in_flight_list.len(), 16);
                for _ in 0..n {
                    let idx = (rng.next() as usize) % in_flight_list.len();
                    let tok = in_flight_list[idx];
                    let buf_idx = (rng.next() as u32) % buf_depth;
                    let pa = pool_pa + buf_idx * buf_sz;
                    let _ = ring.record_tkpla_pa(tok, pa);
                }
            } else if op < 90 {
                // Batch TX_FREE: flush reserve -> retry deferred -> free new tokens
                if ring.has_rsv_tok != 0 {
                    let _ = fnk_woe_tok_flush_rsv(&mut ring, &mut cached_hw_rd, hw_rd);
                }
                let def_n = ring.deferred_free_cnt;
                for _ in 0..def_n {
                    if let Some(dtok) = ring.pop_deferred() {
                        let _ = fnk_woe_tok_recycle_one(
                            &mut ring,
                            dtok,
                            true,
                            &mut cached_hw_rd,
                            hw_rd,
                        );
                    }
                }
                if !in_flight_list.is_empty() {
                    let batch = core::cmp::min(in_flight_list.len(), ((rng.next() as usize) % 24) + 1);
                    for _ in 0..batch {
                        let idx = (rng.next() as usize) % in_flight_list.len();
                        let tok = in_flight_list.swap_remove(idx);
                        // Deliver PA most of the time, omit sometimes to force DeferredNoPa!
                        if (rng.next() % 5) != 0 {
                            let pa = pool_pa + ((rng.next() as u32) % buf_depth) * buf_sz;
                            let _ = ring.record_tkpla_pa(tok, pa);
                        }
                        let res = fnk_woe_tok_recycle_one(
                            &mut ring,
                            tok,
                            false,
                            &mut cached_hw_rd,
                            hw_rd,
                        );
                        // If deferred, keep track only if needed; duplicates also test dup_free!
                        if matches!(
                            res.action,
                            FnkTokRecycleAction::DeferredNoPa
                                | FnkTokRecycleAction::DeferredRingFull
                        ) {
                            // Keep in deferred queue inside `ring`; occasionally trigger a duplicate
                            if (rng.next() & 7) == 0 {
                                let _ = fnk_woe_tok_recycle_one(
                                    &mut ring,
                                    tok,
                                    false,
                                    &mut cached_hw_rd,
                                    hw_rd,
                                );
                            }
                        } else if res.action == FnkTokRecycleAction::RecycledToRing
                            && (rng.next() & 15) == 0
                        {
                            // Inject duplicate free on already-recycled token
                            let dup = fnk_woe_tok_recycle_one(
                                &mut ring,
                                tok,
                                false,
                                &mut cached_hw_rd,
                                hw_rd,
                            );
                            assert_eq!(dup.action, FnkTokRecycleAction::DupFree);
                        }
                    }
                }
            } else if op < 97 || (step % 2500 == 1250) {
                // Deliberately force a full-ring collision (drain remaining -> recycle 2 -> hit rsv + deferred)
                let rem = ring.tok_ring_free;
                if rem > 0 {
                    let mut left = rem;
                    while left > 0 {
                        let chunk = core::cmp::min(left, token_count - 1);
                        let mut cur = hw_rd;
                        for _ in 0..chunk {
                            in_flight_list.push(ring.tok_ring_shadow[cur as usize]);
                            cur = ring_next(cur, token_count);
                        }
                        hw_rd = cur;
                        cached_hw_rd = ring.sync_in_flight(hw_rd);
                        left -= chunk;
                    }
                    // Now free == 0 and (tok_ring_wr + 1) % N == hw_rd -> recycling hits 1-slot reserve!
                    if in_flight_list.len() >= 2 {
                        let t1 = in_flight_list.pop().unwrap();
                        let t2 = in_flight_list.pop().unwrap();
                        let _ = ring.record_tkpla_pa(t1, pool_pa);
                        let _ = ring.record_tkpla_pa(t2, pool_pa + buf_sz);
                        let _ = fnk_woe_tok_recycle_one(&mut ring, t1, false, &mut cached_hw_rd, hw_rd);
                        let _ = fnk_woe_tok_recycle_one(&mut ring, t2, false, &mut cached_hw_rd, hw_rd);
                    }
                }
            } else if op == 98 {
                // Unregister preserving EQ2 while rsv may be held
                ring.unregister_preserve_eq2();
                assert!(ring.verify_eq2().is_ok());
                // Re-seed after unregister
                ring.seed(token_start, token_count, buf_depth, pool_pa, buf_sz)
                    .unwrap();
                hw_rd = 0;
                cached_hw_rd = 0;
                in_flight_list.clear();
                ser_resets += 1;
            } else {
                // Explicit L1 SER reset
                ring.seed(token_start, token_count, buf_depth, pool_pa, buf_sz)
                    .unwrap();
                hw_rd = 0;
                cached_hw_rd = 0;
                in_flight_list.clear();
                ser_resets += 1;
            }

            let eq2 = ring.verify_eq2();
            assert!(
                eq2.is_ok(),
                "EQ2 violation at step {step} (depth={token_count}): {eq2:?}"
            );
        }

        assert!(ring.tx_tok_rsv_holds > 0, "1-slot SW reserve path must be exercised");
        assert!(ring.tx_tkpla_deferred > 0, "deferred path must be exercised");
        assert!(ring.tx_dup_free > 0, "dup_free path must be exercised");
        assert!(ser_resets > 0, "SER reset path must be exercised");
    }

    /// 100,000-step EQ2 Property Test on non-PoT 7168 (Band 0) & PoT 16384 (Band 1)!
    #[test]
    fn eq2_100k_step_property_test_non_pot_7168_and_16384() {
        run_eq2_property_test(
            OEM48M_BAND0_TOKEN_START,
            OEM48M_BAND0_TOKEN_COUNT,
            OEM48M_BAND0_BUF_DEPTH,
            0xdead_beef_cafe_7168,
        );
        run_eq2_property_test(
            OEM48M_BAND1_TOKEN_START,
            OEM48M_BAND1_TOKEN_COUNT,
            OEM48M_BAND1_BUF_DEPTH,
            0x1234_5678_9abc_1638,
        );
    }

    #[test]
    fn eq2_reserve_hold_and_flush_exact_transition() {
        let mut ring: Box<FnkTokRingState> = unsafe { Box::new_zeroed().assume_init() };
        ring.init();
        let n = OEM48M_BAND0_TOKEN_COUNT; // 7168 non-PoT
        ring.seed(OEM48M_BAND0_TOKEN_START, n, OEM48M_BAND0_BUF_DEPTH, 0x9218_0000, 1600)
            .unwrap();

        // Drain all 7168 tokens in two chunks so hw_rd wraps back to 0 (WR=7167, RD=0).
        let _ = ring.sync_in_flight(4000);
        let mut cached = ring.sync_in_flight(0);
        assert_eq!(ring.tok_ring_free, 0);
        assert!(ring.verify_eq2().is_ok());

        // Recycle token 2048 when twr == 0 == hw_rd -> MUST hold in 1-slot SW reserve!
        ring.record_tkpla_pa(2048, 0x9218_0000).unwrap();
        let r1 = fnk_woe_tok_recycle_one(&mut ring, 2048, false, &mut cached, 0);
        assert_eq!(r1.action, FnkTokRecycleAction::HeldInReserve);
        assert_eq!(ring.has_rsv_tok, 1);
        assert_eq!(ring.rsv_tok, 2048);
        assert_eq!(ring.tx_tok_rsv_holds, 1);
        assert!(ring.verify_eq2().is_ok());

        // Second token when reserve occupied & ring full -> DeferredRingFull!
        ring.record_tkpla_pa(2049, 0x9218_0000 + 1600).unwrap();
        let r2 = fnk_woe_tok_recycle_one(&mut ring, 2049, false, &mut cached, 0);
        assert_eq!(r2.action, FnkTokRecycleAction::DeferredRingFull);
        assert_eq!(ring.deferred_free_cnt, 1);
        assert!(ring.verify_eq2().is_ok());

        // Flush while ring is still full (twr == hw_rd == 0) keeps reserve intact
        let f_full = fnk_woe_tok_flush_rsv(&mut ring, &mut cached, 0);
        assert_eq!(f_full.action, FnkTokRecycleAction::HeldInReserve);
        assert_eq!(ring.has_rsv_tok, 1);
        assert!(ring.verify_eq2().is_ok());

        // Unregister preserves EQ2 by moving rsv_tok back to in_flight!
        ring.unregister_preserve_eq2();
        assert_eq!(ring.has_rsv_tok, 0);
        assert!(ring.verify_eq2().is_ok());

        // Verify fnk_woe_tok_flush_rsv succeeds cleanly once live hw_rd advances past twr
        ring.seed(OEM48M_BAND0_TOKEN_START, n, OEM48M_BAND0_BUF_DEPTH, 0x9218_0000, 1600)
            .unwrap();
        let mut stale_rd = ring.sync_in_flight(1);
        assert_eq!(stale_rd, 1);
        // Manually put 1 token in reserve (simulating prior full hold) and advance live hw_rd to 2
        ring.has_rsv_tok = 1;
        ring.rsv_tok = 2048;
        ring.rsv_pa = 0x9218_0000;
        FnkTokRingState::bm_clear(&mut ring.token_in_flight, 0);
        assert!(ring.verify_eq2().is_ok());
        // Flush reserve into twr=0 != live_hw_rd=2 -> RecycledToRing, rsv=0, free++
        let f_ok = fnk_woe_tok_flush_rsv(&mut ring, &mut stale_rd, 2);
        assert_eq!(f_ok.action, FnkTokRecycleAction::RecycledToRing);
        assert_eq!(f_ok.tok, 2048);
        assert_eq!(f_ok.twr, 0);
        assert_eq!(ring.has_rsv_tok, 0);
        assert!(ring.verify_eq2().is_ok());
    }

    #[test]
    fn ddr_geometry_tkpla_idm_rls_and_ser_ordering_with_fault_rollback() {
        // 48 MiB MT7993 valid + non-overlapping 18 MiB TCF
        let g48 = fnk_woe_validate_ddr_geometry(
            0x9200_0000,
            DDR_48M_MIN_SIZE,
            0x7993,
            false,
            0x9500_0000,
            0x0120_0000,
        )
        .expect("48M geometry");
        assert_eq!(g48.expanded_48m, 1);
        assert_eq!(g48.tok_count, [7168, 16384]);
        assert_eq!(g48.tx_buf_size, 1600);

        // Overlapping TCF region rejected!
        assert_eq!(
            fnk_woe_validate_ddr_geometry(
                0x9200_0000,
                DDR_48M_MIN_SIZE,
                0x7993,
                false,
                0x94f0_0000,
                0x0120_0000,
            ),
            Err(EINVAL)
        );

        // 32 MiB legacy geometry valid
        let g32 = fnk_woe_validate_ddr_geometry(
            0x9300_0000,
            DDR_32M_SIZE,
            0x7916,
            false,
            0,
            0,
        )
        .expect("32M geometry");
        assert_eq!(g32.expanded_48m, 0);
        assert_eq!(g32.tx_buf_size, 2048);

        // TKPLA non-PoT 1600B exact modulo validation
        let ports = [
            FnkTkplaPortRange {
                initialized: 1,
                _pad: 0,
                token_start: 2048,
                token_count: 7168,
                pool_pa: 0x9218_0000,
                buf_ring_depth: 8192,
                tx_buf_size: 1600,
            },
            FnkTkplaPortRange {
                initialized: 1,
                _pad: 0,
                token_start: 9216,
                token_count: 16384,
                pool_pa: 0x92f8_0000,
                buf_ring_depth: 16384,
                tx_buf_size: 1600,
            },
        ];
        let good_entry = FnkTkplaEntry8b {
            buf_pa: 0x9218_0000 + 3 * 1600,
            token_id: 2051,
            buf_cnt: 1,
            rsv: 0,
        };
        let resolved = fnk_woe_tkpla_validate_entry(&good_entry, &ports).unwrap();
        assert_eq!(resolved.port_idx, 0);
        assert_eq!(resolved.clear_buf_cnt, 1);
        let misaligned = FnkTkplaEntry8b {
            buf_pa: 0x9218_0000 + 1604,
            token_id: 2051,
            buf_cnt: 1,
            rsv: 0,
        };
        assert_eq!(fnk_woe_tkpla_validate_entry(&misaligned, &ports), Err(EINVAL));

        // TKPLA SER resync guard: blocked if sibling band not SER-held!
        assert!(!fnk_woe_tkpla_can_resync(false, true, true, [true, true], [true, false]));
        assert!(fnk_woe_tkpla_can_resync(false, true, true, [true, true], [true, true]));
        assert!(!fnk_woe_tkpla_can_resync(true, true, true, [true, true], [true, true]));

        // IDM free-ring DMA-lag retry & zero-skip decision (777)
        assert_eq!(
            fnk_idm_rls_decide(0, None).action,
            FnkIdmRlsAction::RetryAfterUdelay1DmaRmb
        );
        let late_ok = fnk_idm_rls_decide(0, Some(0x9300_1000));
        assert_eq!(late_ok.action, FnkIdmRlsAction::Recycle);
        assert_eq!(late_ok.clear_slot_zero, 1);
        let zero_skip = fnk_idm_rls_decide(0, Some(0));
        assert_eq!(zero_skip.action, FnkIdmRlsAction::SkipZero);
        assert_eq!(zero_skip.clear_slot_zero, 1);
        assert_eq!(zero_skip.inc_wifi_rls_zero_skips, 1);

        // L1 SER strict ordering + fault injection rollback
        let mut ser = FnkSerFsm {
            state: FnkSerState::Idle,
            ser_recovering: 0,
            ports_ser_held_mask: 0,
            ports_needs_tx_reset_mask: 0,
            ser_epoch: 0,
            ser_ok_count: 0,
            ser_abort_count: 0,
            last_fault_errno: 0,
            _pad: 0,
        };
        ser.reset();

        // Happy path: exact 9-step order
        assert_eq!(ser.ser_begin(true), Ok(1));
        assert!(ser.logical_woe_enabled(false)); // stays logically enabled mid-SER!
        // Skipping step 2 must fail!
        assert_eq!(ser.on_rx_ser_part1_done(), Err(EINVAL));
        assert_eq!(ser.on_set_ser_mode_armed(0b11), Ok(()));
        assert_eq!(ser.on_rx_ser_part1_done(), Ok(()));
        assert_eq!(ser.on_drain_idm_done(), Ok(()));
        // Skipping unregister_raw_cb must fail!
        assert_eq!(ser.on_purge_rx_skb_done(), Err(EINVAL));
        assert_eq!(ser.on_unregister_raw_cb_done(), Ok(()));
        assert_eq!(ser.on_purge_rx_skb_done(), Ok(()));
        assert_eq!(ser.on_ser_reset_tx_done(0b11), Ok(()));
        assert_eq!(ser.on_rx_ser_part2_done(), Ok(()));
        assert_eq!(ser.commit(true), Ok(()));
        assert_eq!(ser.state, FnkSerState::Idle);
        assert_eq!(ser.ser_ok_count, 1);

        // Fault injection at `purge_rx_skb` (after raw_cb detached): deterministic abort rollback!
        assert_eq!(ser.ser_begin(true), Ok(2));
        assert_eq!(ser.on_set_ser_mode_armed(0b11), Ok(()));
        assert_eq!(ser.on_rx_ser_part1_done(), Ok(()));
        assert_eq!(ser.on_drain_idm_done(), Ok(()));
        assert_eq!(ser.on_unregister_raw_cb_done(), Ok(()));
        let abort_plan = ser.abort(-110); // -ETIMEDOUT
        assert_eq!(abort_plan.failed_from_state, FnkSerState::RawCbUnregistered);
        assert_eq!(abort_plan.clear_ser_recovering, 1);
        assert_eq!(abort_plan.notify_woe_disabled, 1);
        assert_eq!(abort_plan.mark_needs_tx_reset, 1);
        assert_eq!(abort_plan.reregister_raw_cb_skipped, 1);
        assert_eq!(ser.state, FnkSerState::Aborted);
        assert_eq!(ser.ser_abort_count, 1);
        assert!(!ser.logical_woe_enabled(false));

        // TX SER ready check (771): low 16 bits of prefetch EOP/CMD must match
        assert!(fnk_woe_ser_tx_ready_133(
            10, 10, 0x0001_0005, 0x0000_0005, 1 << 5, 0, true, 1, 2
        ));
        assert!(!fnk_woe_ser_tx_ready_133(
            10, 10, 0x0001_0005, 0x0000_0005, 1 << 5, 0, false, 1, 2
        ));
    }
}
