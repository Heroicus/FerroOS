// SPDX-License-Identifier: GPL-2.0-only
//! WOE TX Ring & Token Routing Engine (`ferro-wifi-kcore`).
//!
//! Replaces the host/direct TX ring management, per-band token routing,
//! `hw_cross_band` attribution, per-CPU 128-entry `free_batch` accumulator,
//! `cpu_dmad_pending` lockstep state, dynamic bounded host TX batch budget,
//! and TXD/DMAD control-word encoding from `zte_woe.c`, Patch `210`, Patch `223`,
//! Patch `281`, and Patch `284`.
//!
//! Strict `#![no_std]` kernel module: `core` only, zero heap allocation,
//! zero floating-point, zero panicking indexing, stack frames <= 512 B.

/// Maximum number of ZX279133 WOE radio ports (Band 0 = 2.4 GHz, Band 1 = 5 GHz).
pub const WOE_MAX_BANDS: usize = 2;

/// Maximum bytes copied into each CPU TXD slot (`MT7996_ZTE_WOE_CPU_TXD_MAX_LEN`).
pub const WOE_CPU_TXD_MAX_LEN: u32 = 128;

/// Per-CPU TX_FREE hardware token batch capacity (`MT7996_ZTE_WOE_BATCH_MAX`).
pub const WOE_FREE_BATCH_MAX: usize = 128;

/// Minimum allowed WOE hardware token start index (`zte_woe.c:2383`).
pub const WOE_MIN_TOKEN_START: u16 = 1024;

/// Maximum 15-bit MSDU token ID mask (`MT_TXFREE_INFO_MSDU_ID = GENMASK(14, 0)`).
pub const MT_TXFREE_MSDU_ID_MAX: u16 = 0x7fff;

/// Default 48 MiB WOE layout: Host tokens `0..=2047` (2048 tokens).
pub const WOE_48M_HOST_TOKEN_SIZE: u16 = 2048;
/// Default 48 MiB WOE layout: Band 0 (2.4 GHz) tokens `2048..=9215` (7168 tokens).
pub const WOE_48M_BAND0_TOKEN_START: u16 = 2048;
pub const WOE_48M_BAND0_TOKEN_COUNT: u16 = 7168;
pub const WOE_48M_BAND0_TOKEN_END: u16 = 9215;
/// Default 48 MiB WOE layout: Band 1 (5 GHz) tokens `9216..=25599` (16384 tokens).
pub const WOE_48M_BAND1_TOKEN_START: u16 = 9216;
pub const WOE_48M_BAND1_TOKEN_COUNT: u16 = 16384;
pub const WOE_48M_BAND1_TOKEN_END: u16 = 25599;

/// Bounded WOE host TX burst cap per TXQ (`223-mt76-publish-woe-host-tx-in-bounded-batches`).
pub const WOE_HOST_TX_BURST_LIMIT: u16 = 64;
/// Bounded WOE host TX total budget per `mt76_txq_schedule` pass (`223`).
pub const WOE_HOST_TX_SCHEDULE_BUDGET: u16 = 256;
/// Maximum host TX inflight/burst limit during STA PS or 5 GHz asymmetric sleep (`MT_PS_TX_LIMIT`).
pub const WOE_HOST_TX_PS_LIMIT: u16 = 8;

/// `mt76_desc.ctrl` bitfields (`dma.h`).
pub const MT_DMA_CTL_SD_LEN1_MASK: u32 = 0x0000_3fff;
pub const MT_DMA_CTL_LAST_SEC1: u32 = 1u32 << 14;
pub const MT_DMA_CTL_M_DONE: u32 = 1u32 << 15;
pub const MT_DMA_CTL_SD_LEN0_MASK: u32 = 0x3fff_0000;
pub const MT_DMA_CTL_SD_LEN0_SHIFT: u32 = 16;
pub const MT_DMA_CTL_LAST_SEC0: u32 = 1u32 << 30;
pub const MT_DMA_CTL_DMA_DONE: u32 = 1u32 << 31;

/// `MT_TXD3_*` bitfields (`mt76_connac3_mac.h`).
pub const MT_TXD3_NO_ACK: u32 = 1u32 << 0;
pub const MT_TXD3_PROTECT_FRAME: u32 = 1u32 << 1;
pub const MT_TXD3_REM_TX_COUNT_MASK: u32 = 0x0000_f800;
pub const MT_TXD3_REM_TX_COUNT_SHIFT: u32 = 11;
pub const MT_TXD3_SW_POWER_MGMT: u32 = 1u32 << 29;

const EINVAL: i32 = -22;

/// Configurable per-band WOE hardware token range (`[token_start, token_end]` inclusive).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FwkBandTokenRange {
    pub band_id: u8,
    pub configured: bool,
    pub _pad: [u8; 2],
    pub token_start: u16,
    pub token_end: u16,
    pub token_count: u16,
    pub _pad2: u16,
}

impl FwkBandTokenRange {
    /// Unconfigured empty slot.
    pub const EMPTY: Self = Self {
        band_id: 0,
        configured: false,
        _pad: [0; 2],
        token_start: 0,
        token_end: 0,
        token_count: 0,
        _pad2: 0,
    };

    /// Construct and validate a WOE band token range (`zte_woe.c:2382-2388`).
    pub const fn from_start_count(band_id: u8, token_start: u16, token_count: u16) -> Option<Self> {
        if (band_id as usize) >= WOE_MAX_BANDS {
            return None;
        }
        if token_start < WOE_MIN_TOKEN_START || token_count == 0 {
            return None;
        }
        if token_start >= MT_TXFREE_MSDU_ID_MAX {
            return None;
        }
        if (token_count as u32) > (MT_TXFREE_MSDU_ID_MAX as u32) - (token_start as u32) {
            return None;
        }
        let token_end = token_start + token_count - 1;
        Some(Self {
            band_id,
            configured: true,
            _pad: [0; 2],
            token_start,
            token_end,
            token_count,
            _pad2: 0,
        })
    }

    /// Returns `true` if `token_id` lies in this configured band range.
    #[inline]
    pub const fn contains(&self, token_id: u16) -> bool {
        self.configured && token_id >= self.token_start && token_id <= self.token_end
    }
}

/// Result of O(1) token routing.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TokenRoute {
    /// Host software TX token (`token_id < host_token_size`).
    Host = 0,
    /// WOE hardware token owned by Band 0 (2.4 GHz).
    Band0 = 1,
    /// WOE hardware token owned by Band 1 (5 GHz).
    Band1 = 2,
    /// Unowned or out-of-range token.
    Unknown = 3,
}

impl TokenRoute {
    /// Returns `Some(band_idx)` for WOE hardware bands (`0` or `1`).
    #[inline]
    pub const fn woe_band(self) -> Option<u8> {
        match self {
            Self::Band0 => Some(0),
            Self::Band1 => Some(1),
            Self::Host | Self::Unknown => None,
        }
    }
}

/// O(1) per-band token range router.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct FwkTokenRouter {
    pub host_token_size: u16,
    pub _pad: u16,
    pub bands: [FwkBandTokenRange; WOE_MAX_BANDS],
}

impl FwkTokenRouter {
    /// Default 48 MiB MT7993 layout:
    /// - Host: `0..=2047`
    /// - Band 0: `2048..=9215` (7168 tokens)
    /// - Band 1: `9216..=25599` (16384 tokens)
    pub const DEFAULT_48M: Self = Self {
        host_token_size: WOE_48M_HOST_TOKEN_SIZE,
        _pad: 0,
        bands: [
            FwkBandTokenRange {
                band_id: 0,
                configured: true,
                _pad: [0; 2],
                token_start: WOE_48M_BAND0_TOKEN_START,
                token_end: WOE_48M_BAND0_TOKEN_END,
                token_count: WOE_48M_BAND0_TOKEN_COUNT,
                _pad2: 0,
            },
            FwkBandTokenRange {
                band_id: 1,
                configured: true,
                _pad: [0; 2],
                token_start: WOE_48M_BAND1_TOKEN_START,
                token_end: WOE_48M_BAND1_TOKEN_END,
                token_count: WOE_48M_BAND1_TOKEN_COUNT,
                _pad2: 0,
            },
        ],
    };

    /// Creates the default 48 MiB WOE token router.
    #[inline]
    pub const fn default_48m() -> Self {
        Self::DEFAULT_48M
    }

    /// Initializes a router from runtime-discovered `FwkBandTokenRange` descriptors
    /// (`zte_woe.c:2382-2413`).
    ///
    /// Enforces strictly monotonic non-overlapping layout:
    /// `0 <= host < band0.start <= band0.end < band1.start <= band1.end`.
    pub const fn from_ranges(
        native_token_size: u16,
        band0: FwkBandTokenRange,
        band1: FwkBandTokenRange,
    ) -> Result<Self, i32> {
        if !band0.configured || !band1.configured {
            return Err(EINVAL);
        }
        if band0.band_id != 0 || band1.band_id != 1 {
            return Err(EINVAL);
        }
        if band0.token_start < WOE_MIN_TOKEN_START || band0.token_count == 0 {
            return Err(EINVAL);
        }
        if band1.token_start < WOE_MIN_TOKEN_START || band1.token_count == 0 {
            return Err(EINVAL);
        }
        if band0.token_start > native_token_size {
            return Err(EINVAL);
        }
        if band0.token_end != band0.token_start.saturating_add(band0.token_count - 1) {
            return Err(EINVAL);
        }
        if band1.token_end != band1.token_start.saturating_add(band1.token_count - 1) {
            return Err(EINVAL);
        }
        if band1.token_start <= band0.token_end {
            return Err(EINVAL);
        }
        if band1.token_end >= MT_TXFREE_MSDU_ID_MAX {
            return Err(EINVAL);
        }
        Ok(Self {
            host_token_size: band0.token_start,
            _pad: 0,
            bands: [band0, band1],
        })
    }

    /// O(1) constant-time token routing (no loops, no table lookup).
    #[inline]
    pub const fn route(&self, token_id: u16) -> TokenRoute {
        if token_id < self.host_token_size {
            return TokenRoute::Host;
        }
        if self.bands[0].contains(token_id) {
            return TokenRoute::Band0;
        }
        if self.bands[1].contains(token_id) {
            return TokenRoute::Band1;
        }
        TokenRoute::Unknown
    }

    /// Returns whether `band` is configured.
    #[inline]
    pub const fn band_configured(&self, band: u8) -> bool {
        match band {
            0 => self.bands[0].configured,
            1 => self.bands[1].configured,
            _ => false,
        }
    }
}

/// Detects `hw_cross_band`: a WOE hardware token from `token_band` completed
/// against a STA WCID whose radio is `wcid_phy_idx != token_band` (`zte_woe.c:3854`).
#[inline]
pub const fn is_hw_cross_band(wcid_is_sta: bool, wcid_phy_idx: u8, token_band: u8) -> bool {
    wcid_is_sta && wcid_phy_idx != token_band
}

/// Outcome of collecting a single TX_FREE token into the per-CPU batch accumulator.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TxFreeCollectResult {
    /// O(1) route classification for `token_id`.
    pub route: TokenRoute,
    /// True if token belongs to a WOE hardware band (caller skips `mt76_token_release`).
    pub claimed_by_woe: bool,
    /// True if `wcid_is_sta && wcid_phy_idx != token_band`.
    pub hw_cross_band: bool,
    /// True if the band's 128-entry batch reached capacity and must flush immediately.
    pub should_flush: bool,
    /// True when immediate flush should pass `defer_sync = true` (`zte_woe.c:3862`).
    pub defer_sync: bool,
    /// Band index (`0` or `1`) when `claimed_by_woe` is true.
    pub band_idx: u8,
    /// Current queued batch count for `band_idx` (128 when `should_flush` is true).
    pub batch_count: u16,
}

/// Action required for one band at the end of an RX NAPI poll (`mt7996_woe_op_rx_poll_complete`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RxPollBandAction {
    /// Band unconfigured or idle with nothing to drain/sync.
    Idle,
    /// Drain `count` accumulated hardware tokens with `defer_sync = false`,
    /// then flush `cpu_dmad_pending` if `flush_cpu_dmad` is set.
    DrainTokens {
        count: u16,
        defer_sync: bool,
        flush_cpu_dmad: bool,
    },
    /// No pending hardware tokens, but `need_sync` or `cpu_dmad_pending` requires
    /// `zte_woe_sync_tx_done(band)` (and optional `cpu_dmad` flush).
    SyncTxDone { flush_cpu_dmad: bool },
}

/// Per-band storage inside a per-CPU `free_batch` ring accumulator.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FreeBatchBand {
    pub tokens: [u16; WOE_FREE_BATCH_MAX],
    pub count: u16,
    pub need_sync: bool,
    pub _pad: [u8; 5],
    pub hw_free_total: u64,
}

impl FreeBatchBand {
    pub const ZERO: Self = Self {
        tokens: [0; WOE_FREE_BATCH_MAX],
        count: 0,
        need_sync: false,
        _pad: [0; 5],
        hw_free_total: 0,
    };

    /// Resets per-band batch state in-place.
    pub fn reset(&mut self) {
        self.count = 0;
        self.need_sync = false;
        self.hw_free_total = 0;
    }

    /// Returns the currently buffered hardware tokens without copying.
    #[inline]
    pub fn pending_tokens(&self) -> &[u16] {
        let len = (self.count as usize).min(WOE_FREE_BATCH_MAX);
        match self.tokens.get(..len) {
            Some(s) => s,
            None => &[],
        }
    }
}

/// Per-CPU 128-entry `free_batch` accumulator across both WOE bands
/// (`struct mt7996_zte_woe_free_batch`, `zte_woe.c:111-115`).
#[repr(C)]
pub struct FreeBatchAccumulator {
    pub bands: [FreeBatchBand; WOE_MAX_BANDS],
}

impl FreeBatchAccumulator {
    /// Zero-initialized constant suitable for static/in-place placement.
    pub const ZERO: Self = Self {
        bands: [FreeBatchBand::ZERO; WOE_MAX_BANDS],
    };

    /// Resets both bands in-place with O(1) stack usage.
    pub fn reset(&mut self) {
        for b in self.bands.iter_mut() {
            b.reset();
        }
    }

    /// Collects one `TX_FREE` token (`mt7996_zte_woe_tx_free_collect`, `zte_woe.c:3837-3879`).
    ///
    /// When a WOE band reaches `WOE_FREE_BATCH_MAX` (128), `should_flush` is set with
    /// `defer_sync = true`; caller must pass `pending_tokens(band)` to the NPU backend
    /// and then call `commit_drain(band, true)`.
    pub fn collect(
        &mut self,
        router: &FwkTokenRouter,
        token_id: u16,
        wcid_is_sta: bool,
        wcid_phy_idx: u8,
    ) -> TxFreeCollectResult {
        let route = router.route(token_id);
        if let Some(band_idx) = route.woe_band() {
            let cross = is_hw_cross_band(wcid_is_sta, wcid_phy_idx, band_idx);
            if let Some(b) = self.bands.get_mut(band_idx as usize) {
                let idx = b.count as usize;
                if let Some(slot) = b.tokens.get_mut(idx) {
                    *slot = token_id;
                    b.count = b.count.saturating_add(1);
                }
                let should_flush = (b.count as usize) >= WOE_FREE_BATCH_MAX;
                return TxFreeCollectResult {
                    route,
                    claimed_by_woe: true,
                    hw_cross_band: cross,
                    should_flush,
                    defer_sync: should_flush,
                    band_idx,
                    batch_count: b.count,
                };
            }
        }

        if route == TokenRoute::Host {
            for i in 0..WOE_MAX_BANDS {
                if router.band_configured(i as u8) {
                    if let Some(b) = self.bands.get_mut(i) {
                        b.need_sync = true;
                    }
                }
            }
        }

        TxFreeCollectResult {
            route,
            claimed_by_woe: false,
            hw_cross_band: false,
            should_flush: false,
            defer_sync: false,
            band_idx: 0,
            batch_count: 0,
        }
    }

    /// Peeks the queued tokens for `band` before submitting to `zte_woe_tx_free_batch`.
    #[inline]
    pub fn pending_tokens(&self, band: u8) -> &[u16] {
        match self.bands.get(band as usize) {
            Some(b) => b.pending_tokens(),
            None => &[],
        }
    }

    /// Commits a completed flush (`mt7996_woe_drain_free`, `zte_woe.c:2113-2123`),
    /// accounting `hw_free_total`, resetting `count = 0`, and updating `need_sync = defer_sync`.
    pub fn commit_drain(&mut self, band: u8, defer_sync: bool) -> u16 {
        let Some(b) = self.bands.get_mut(band as usize) else {
            return 0;
        };
        let cnt = b.count;
        b.hw_free_total = b.hw_free_total.saturating_add(cnt as u64);
        b.count = 0;
        b.need_sync = defer_sync;
        cnt
    }

    /// Evaluates end-of-NAPI-poll action for `band` (`mt7996_woe_op_rx_poll_complete`, `zte_woe.c:2125-2156`).
    ///
    /// Note: for `DrainTokens`, the caller should submit `pending_tokens(band)` and call
    /// `commit_drain(band, false)`. For `SyncTxDone`, `need_sync` is already cleared.
    pub fn poll_complete_action(
        &mut self,
        band: u8,
        band_configured: bool,
        cpu_dmad_pending: bool,
    ) -> RxPollBandAction {
        let Some(b) = self.bands.get_mut(band as usize) else {
            return RxPollBandAction::Idle;
        };
        if !band_configured {
            b.count = 0;
            b.need_sync = false;
            return RxPollBandAction::Idle;
        }
        if b.count > 0 {
            return RxPollBandAction::DrainTokens {
                count: b.count,
                defer_sync: false,
                flush_cpu_dmad: cpu_dmad_pending,
            };
        }
        if b.need_sync || cpu_dmad_pending {
            b.need_sync = false;
            return RxPollBandAction::SyncTxDone {
                flush_cpu_dmad: cpu_dmad_pending,
            };
        }
        RxPollBandAction::Idle
    }
}

/// Per-band `cpu_dmad_pending` publication state (`zte_woe.c:1866-1903`, `2087-2108`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuDmadState {
    pub pending_wr: u32,
    pub pending: bool,
    pub _pad: [u8; 3],
    pub tx_calls: u64,
    pub tx_ok: u64,
    pub tx_err: u64,
}

impl CpuDmadState {
    pub const ZERO: Self = Self {
        pending_wr: 0,
        pending: false,
        _pad: [0; 3],
        tx_calls: 0,
        tx_ok: 0,
        tx_err: 0,
    };

    #[inline]
    pub const fn new() -> Self {
        Self::ZERO
    }

    /// Resets state (e.g. on SER / ring reset).
    pub fn reset(&mut self) {
        self.pending_wr = 0;
        self.pending = false;
    }

    /// Records a TX attempt call.
    #[inline]
    pub fn record_call(&mut self) {
        self.tx_calls = self.tx_calls.saturating_add(1);
    }

    /// Records a TX allocation/descriptor error.
    #[inline]
    pub fn record_err(&mut self) {
        self.tx_err = self.tx_err.saturating_add(1);
    }

    /// Stages a freshly written CPU DMAD descriptor (`next_dmad_wr`) under `cpu_tx_lock`.
    #[inline]
    pub fn stage(&mut self, next_dmad_wr: u32) {
        self.pending_wr = next_dmad_wr;
        self.pending = true;
        self.tx_ok = self.tx_ok.saturating_add(1);
    }

    /// Returns `Some(wr_idx)` if a staged CPU DMAD should be submitted now.
    #[inline]
    pub const fn pending_wr_to_submit(&self, woe_active: bool) -> Option<u32> {
        if self.pending && woe_active {
            Some(self.pending_wr)
        } else {
            None
        }
    }

    /// Clears `pending` after `zte_woe_submit_cpu_dmad()` succeeds (`rc == 0`).
    /// Keeps `pending == true` if submission returned busy/error so completion IRQ retries.
    #[inline]
    pub fn complete_flush(&mut self, submit_rc: i32) -> bool {
        if self.pending && submit_rc == 0 {
            self.pending = false;
            true
        } else {
            false
        }
    }

    /// Returns `true` if `tx_cleanup` must invoke `zte_woe_sync_tx_done()` (`zte_woe.c:2103`).
    #[inline]
    pub const fn needs_cleanup_sync(&self, force_flush: bool) -> bool {
        force_flush || self.pending
    }

    /// Returns `true` when ring snapshot for PS barrier is clean (`zte_woe.c:1899`).
    #[inline]
    pub const fn is_snapshot_clean(&self) -> bool {
        !self.pending
    }
}

/// Inputs for computing the dynamic bounded WOE host TX batch budget.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostBatchInput {
    /// True if the target queue is a WOE TX queue.
    pub is_woe_tx: bool,
    /// True if the STA is in power-save (MCU PS, early RX-PM=2, or WOE PS sleep).
    pub sta_ps_active: bool,
    /// True if an MLO STA has 5 GHz asymmetric sleep while 2.4 GHz remains awake.
    pub asymmetric_5g_sleep: bool,
    /// True if `MT_WCID_FLAG_PS_HOLD` or `MT_WCID_FLAG_TX_HOLD` is active.
    pub ps_hold_active: bool,
    /// Optional tighter inflight limit (0 = use default).
    pub custom_ps_cap: u16,
}

/// Dynamic bounded host TX batch budget (`223` + `284`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostBatchBudget {
    /// Per-TXQ burst cap (`64` normal WOE, `<= 8` during PS/5G asymmetric sleep, `0` if held).
    pub burst_limit: u16,
    /// Total schedule-pass frame budget (`256` normal WOE, `<= 8` during PS/5G asymmetric sleep, `0` if held).
    pub schedule_budget: u16,
}

/// Computes the dynamic bounded host TX batch budget.
///
/// - `ps_hold_active`: `(0, 0)` (zero frames dequeued while PS_HOLD is armed).
/// - `sta_ps_active || asymmetric_5g_sleep`: throttled strictly to `<= 8` (`WOE_HOST_TX_PS_LIMIT`).
/// - Normal WOE TX: `(64, 256)` (`223`).
/// - Non-WOE native TX: `(u16::MAX, u16::MAX)` (unbounded by WOE batching).
#[inline]
pub const fn compute_host_batch_budget(input: HostBatchInput) -> HostBatchBudget {
    if input.ps_hold_active {
        return HostBatchBudget {
            burst_limit: 0,
            schedule_budget: 0,
        };
    }
    if input.sta_ps_active || input.asymmetric_5g_sleep {
        let cap = if input.custom_ps_cap > 0 && input.custom_ps_cap < WOE_HOST_TX_PS_LIMIT {
            input.custom_ps_cap
        } else {
            WOE_HOST_TX_PS_LIMIT
        };
        return HostBatchBudget {
            burst_limit: cap,
            schedule_budget: cap,
        };
    }
    if input.is_woe_tx {
        HostBatchBudget {
            burst_limit: WOE_HOST_TX_BURST_LIMIT,
            schedule_budget: WOE_HOST_TX_SCHEDULE_BUDGET,
        }
    } else {
        HostBatchBudget {
            burst_limit: u16::MAX,
            schedule_budget: u16::MAX,
        }
    }
}

/// Stateful per-schedule-pass budget tracker (`mt76_txq_schedule`, `223:47-76`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HostTxBudgetTracker {
    pub burst_limit: u16,
    pub remaining: i32,
}

impl HostTxBudgetTracker {
    #[inline]
    pub const fn new(budget: HostBatchBudget) -> Self {
        Self {
            burst_limit: budget.burst_limit,
            remaining: budget.schedule_budget as i32,
        }
    }

    /// Returns `true` if a single TXQ burst should stop after `n_frames`.
    #[inline]
    pub const fn burst_reached(&self, n_frames: u16) -> bool {
        self.burst_limit == 0 || n_frames >= self.burst_limit
    }

    /// Consumes `sent_frames` from the pass budget and returns `true` if exhausted
    /// (caller should break out of the BH loop and reschedule `tx_worker`).
    #[inline]
    pub fn consume(&mut self, sent_frames: u16) -> bool {
        self.remaining = self.remaining.saturating_sub(sent_frames as i32);
        self.remaining <= 0
    }

    /// Returns `true` when the pass budget hit `<= 0` and `tx_worker` must be rescheduled.
    #[inline]
    pub const fn needs_worker_resched(&self) -> bool {
        self.remaining <= 0
    }
}

/// Encodes `mt76_desc.ctrl` for a WOE CPU DMAD (`zte_woe.c:2075-2080`).
///
/// - `len0` is clamped to `WOE_CPU_TXD_MAX_LEN` (128 bytes) and placed in `SD_LEN0` (`bits 29..16`).
/// - If `len1 > 0`: sets `SD_LEN1` (`bits 13..0`) and `LAST_SEC1` (`BIT(14)`).
/// - If `len1 == 0`: sets `LAST_SEC0` (`BIT(30)`).
#[inline]
pub const fn encode_cpu_dmad_ctrl(len0: u32, len1: u32) -> u32 {
    let clamped_len0 = if len0 > WOE_CPU_TXD_MAX_LEN {
        WOE_CPU_TXD_MAX_LEN
    } else {
        len0
    };
    let mut ctrl = (clamped_len0 << MT_DMA_CTL_SD_LEN0_SHIFT) & MT_DMA_CTL_SD_LEN0_MASK;
    if len1 > 0 {
        ctrl |= (len1 & MT_DMA_CTL_SD_LEN1_MASK) | MT_DMA_CTL_LAST_SEC1;
    } else {
        ctrl |= MT_DMA_CTL_LAST_SEC0;
    }
    ctrl
}

/// Exact 16-byte `struct mt76_desc` wire representation (`dma.h:113-118`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuDmadDesc {
    pub buf0: [u8; 4],
    pub ctrl: [u8; 4],
    pub buf1: [u8; 4],
    pub info: [u8; 4],
}

const _: () = assert!(core::mem::size_of::<CpuDmadDesc>() == 16);

impl CpuDmadDesc {
    /// Builds a complete little-endian 16-byte `mt76_desc` for WOE CPU TX
    /// (`zte_woe.c:2075-2085`).
    #[inline]
    pub const fn encode(
        cpu_txd_pa_lo: u32,
        len0: u32,
        buf1_pa_lo: u32,
        len1: u32,
        info: u32,
    ) -> Self {
        let ctrl = encode_cpu_dmad_ctrl(len0, len1);
        let b1 = if len1 > 0 { buf1_pa_lo } else { 0 };
        Self {
            buf0: cpu_txd_pa_lo.to_le_bytes(),
            ctrl: ctrl.to_le_bytes(),
            buf1: b1.to_le_bytes(),
            info: info.to_le_bytes(),
        }
    }

    #[inline]
    pub const fn ctrl_host(&self) -> u32 {
        u32::from_le_bytes(self.ctrl)
    }
}

/// Parameters for encoding `TXD3` (`mt7996_mac_write_txwi`, Patch `281`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Txd3Params {
    /// Remaining TX retry count (5-bit field `0..=31`, normally `15`).
    pub rem_tx_count: u8,
    /// True for 802.3 encap offload OR 802.11 data frames.
    pub is_data: bool,
    /// True on MT7990/MT7993 silicon.
    pub is_mt7990: bool,
    /// Runtime override (`zte_oem_data_sw_pm`, default `false` per OEM P7N20).
    pub oem_data_sw_pm: bool,
    /// Frame is encrypted (`MT_TXD3_PROTECT_FRAME`).
    pub protect_frame: bool,
    /// No-ACK frame (`MT_TXD3_NO_ACK`).
    pub no_ack: bool,
    /// Beacon frame (clears `SW_POWER_MGMT`).
    pub is_beacon: bool,
}

/// Encodes Connac3 `TXD3` word (`281:82-92`).
///
/// On MT7993 (`is_mt7990 == true`), host data frames clear `MT_TXD3_SW_POWER_MGMT` (`0`)
/// by default (`oem_data_sw_pm == false`) so HW/WM PLE buffers frames when WTBL PSM=1
/// and sets Beacon TIM. Management/control frames keep `SW_POWER_MGMT = 1` (except beacons).
#[inline]
pub const fn encode_txd3(params: Txd3Params) -> u32 {
    let mut val =
        ((params.rem_tx_count as u32) << MT_TXD3_REM_TX_COUNT_SHIFT) & MT_TXD3_REM_TX_COUNT_MASK;
    if !params.is_beacon && (!params.is_data || !params.is_mt7990 || params.oem_data_sw_pm) {
        val |= MT_TXD3_SW_POWER_MGMT;
    }
    if params.protect_frame {
        val |= MT_TXD3_PROTECT_FRAME;
    }
    if params.no_ack {
        val |= MT_TXD3_NO_ACK;
    }
    val
}
