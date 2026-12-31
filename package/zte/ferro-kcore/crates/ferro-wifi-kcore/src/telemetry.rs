// SPDX-License-Identifier: GPL-2.0-only
//! Per-WCID Drop Histogram, Per-Link MLO Telemetry & WTBL Poll Throttle (`ferro-wifi-kcore`).
//!
//! Replaces:
//! - Per-WCID `v7_drop[8]` 8-slot histogram + overflow counter with exact key encoding
//!   `(source << 7) | (stat << 5) | reason` (`283`),
//! - Exact `v7_s3_r16` detector (`ver == 7 && stat == 3 && tx_count == 0 && reason == 0x10`) (`211`, `283`, `284`),
//! - `hw_cross_band` counter (`211`, `zte_woe.c:3854`),
//! - Per-link `tx_retries` / `tx_failed` / ACK-RSSI negated EWMA (`286`),
//! - 250 ms wrap-safe WTBL poll throttle in microseconds (`should_poll_sta`, `279`, `zte_woe.c:3881-3898`),
//! - TXS PPDU byte subtraction underflow guard (`279:13-28`).
//!
//! Strict `#![no_std]` kernel module: `core` only, zero heap allocation,
//! zero floating-point, zero panicking indexing, stack frames <= 512 B.

/// Number of fixed drop-key slots per WCID (`link->v7_drop[8]`, `283:287`).
pub const V7_DROP_SLOTS: usize = 8;

/// Maximum WTBL entries tracked by the 250 ms poll throttle (`MT7996_ZTE_WOE_WTBL_MAX`).
pub const WTBL_MAX_ENTRIES: usize = 1024;

/// 250 ms WTBL poll throttle window in microseconds (`MT7996_ZTE_WOE_STA_POLL_JIFFIES = HZ / 4`).
pub const WTBL_POLL_INTERVAL_US: u64 = 250_000;

/// TX_FREE v7 bitfields (`mt76_connac3_mac.h:290-297`, `283`).
pub const MT_TXFREE_INFO_PAIR: u32 = 1u32 << 31;
pub const MT_TXFREE_INFO_HEADER: u32 = 1u32 << 30;
pub const MT_TXFREE_INFO_STAT_MASK: u32 = 0x3000_0000;
pub const MT_TXFREE_INFO_STAT_SHIFT: u32 = 28;
pub const MT_TXFREE_INFO_COUNT_MASK: u32 = 0x0f00_0000;
pub const MT_TXFREE_INFO_COUNT_SHIFT: u32 = 24;
pub const MT_TXFREE_INFO_WLAN_ID_MASK: u32 = 0x00ff_f000;
pub const MT_TXFREE_INFO_WLAN_ID_SHIFT: u32 = 12;
pub const MT_TXFREE_V7_REASON_MASK: u32 = 0x0000_001f;

/// MT7993 PLE dozing-STA lifetime purge reason code (`0x10 = 16`).
pub const V7_DROP_REASON_PLE_DOZE_PURGE: u8 = 0x10;

/// TXS PPDU bitfields (`mt76_connac3_mac.h:315, 352-360`, `279:17-28`).
pub const MT_TXS0_TXS_FORMAT_MASK: u32 = 0x0180_0000;
pub const MT_TXS0_TXS_FORMAT_SHIFT: u32 = 23;
pub const MT_TXS5_MPDU_TX_BYTE_MASK: u32 = 0x0000_7fff;
pub const MT_TXS6_MPDU_FAIL_CNT_MASK: u32 = 0x7ff0_0000;
pub const MT_TXS6_MPDU_FAIL_CNT_SHIFT: u32 = 20;
pub const MT_TXS7_MPDU_RETRY_CNT_MASK: u32 = 0x7ff0_0000;
pub const MT_TXS7_MPDU_RETRY_CNT_SHIFT: u32 = 20;
pub const MT_TXS7_MPDU_RETRY_BYTE_MASK: u32 = 0x0000_7fff;

/// Linux `DECLARE_EWMA(avg_signal, 10, 8)` precision and weight shifts (`mt7996.h:284`).
const EWMA_PRECISION_SHIFT: u32 = 10;
const EWMA_WEIGHT_SHIFT: u32 = 3; // weight_rcp = 8 = 1 << 3

// ---------------------------------------------------------------------------
// 1. TX_FREE v7 `v7_s3_r16` Detector & `v7_drop[8]` Histogram (`283`)
// ---------------------------------------------------------------------------

/// Token-pair source classification (`283:65-67`, `119-122`).
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum V7DropSource {
    /// Pair had zero tokens or at least one token was not resolved (`hw + host != tokens`).
    Unresolved = 0,
    /// All resolved tokens in this WCID pair belonged to WOE hardware rings.
    Hw = 1,
    /// All resolved tokens in this WCID pair belonged to host software TX.
    Host = 2,
    /// WCID pair contained both WOE hardware and host software tokens.
    Mixed = 3,
}

impl V7DropSource {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            1 => Self::Hw,
            2 => Self::Host,
            3 => Self::Mixed,
            _ => Self::Unresolved,
        }
    }
}

/// Classifies the source of a WCID pair in a TX_FREE v7 event (`283:119-122`).
#[inline]
pub const fn classify_v7_source(tokens: u32, hw: u32, host: u32) -> V7DropSource {
    if tokens == 0 || hw.saturating_add(host) != tokens {
        return V7DropSource::Unresolved;
    }
    let code = (if hw > 0 { 1u8 } else { 0u8 }) | (if host > 0 { 2u8 } else { 0u8 });
    V7DropSource::from_u8(code)
}

/// Encodes the exact `v7_drop` histogram key: `(source << 7) | (stat << 5) | reason` (`283:141-143`).
///
/// For `stat == 1`, hardware stores a latency value instead of a drop reason,
/// so the lower 5 reason bits are explicitly masked to `0`.
/// Returns `0` if `stat == 0` (not a drop header).
#[inline]
pub const fn encode_v7_drop_key(source: V7DropSource, stat: u8, reason: u8) -> u16 {
    let st = stat & 0x03;
    if st == 0 {
        return 0;
    }
    let s = (source as u16) & 0x03;
    let r = if st >= 2 { (reason & 0x1f) as u16 } else { 0 };
    (s << 7) | ((st as u16) << 5) | r
}

/// Decodes a non-zero `v7_drop` key back into `(source, stat, reason)` (`283:86-88`).
/// Returns `reason = -1` for `stat == 1` (matching `mt7996_woe_drop_show`).
#[inline]
pub const fn decode_v7_drop_key(key: u16) -> Option<(V7DropSource, u8, i8)> {
    if key == 0 {
        return None;
    }
    let source = V7DropSource::from_u8(((key >> 7) & 0x03) as u8);
    let stat = ((key >> 5) & 0x03) as u8;
    let reason = if stat == 1 { -1i8 } else { (key & 0x1f) as i8 };
    Some((source, stat, reason))
}

/// Exact `v7_s3_r16` detector (`ver == 7 && stat == 3 && tx_count == 0 && reason == 0x10`, `283:217`).
#[inline]
pub const fn is_v7_s3_r16(ver: u8, info_host: u32) -> bool {
    if ver != 7 {
        return false;
    }
    let stat = ((info_host & MT_TXFREE_INFO_STAT_MASK) >> MT_TXFREE_INFO_STAT_SHIFT) as u8;
    let tx_count = ((info_host & MT_TXFREE_INFO_COUNT_MASK) >> MT_TXFREE_INFO_COUNT_SHIFT) as u8;
    let reason = (info_host & MT_TXFREE_V7_REASON_MASK) as u8;
    stat == 3 && tx_count == 0 && reason == V7_DROP_REASON_PLE_DOZE_PURGE
}

/// Parsed TX_FREE status header word (`info & MT_TXFREE_INFO_HEADER != 0`, `PAIR == 0`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TxFreeStatusWord {
    pub stat: u8,
    pub tx_count: u8,
    pub reason: u8,
    pub is_v7_s3_r16: bool,
    pub tx_retries: u32,
    pub tx_failed: u32,
}

/// Parses a TX_FREE status header word (host byte order).
#[inline]
pub const fn parse_txfree_status_word(ver: u8, info_host: u32) -> TxFreeStatusWord {
    let stat = ((info_host & MT_TXFREE_INFO_STAT_MASK) >> MT_TXFREE_INFO_STAT_SHIFT) as u8;
    let tx_count = ((info_host & MT_TXFREE_INFO_COUNT_MASK) >> MT_TXFREE_INFO_COUNT_SHIFT) as u8;
    let reason = (info_host & MT_TXFREE_V7_REASON_MASK) as u8;
    let tx_retries = if tx_count > 0 { (tx_count - 1) as u32 } else { 0 };
    let tx_failed = tx_retries + if stat != 0 { 1 } else { 0 };
    TxFreeStatusWord {
        stat,
        tx_count,
        reason,
        is_v7_s3_r16: is_v7_s3_r16(ver, info_host),
        tx_retries,
        tx_failed,
    }
}

/// Single histogram slot (`struct mt7996_v7_drop`, `283:277-281`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct V7DropSlot {
    pub key: u16,
    pub _pad: u16,
    pub headers: u32,
    pub no_try: u32,
}

impl V7DropSlot {
    pub const EMPTY: Self = Self {
        key: 0,
        _pad: 0,
        headers: 0,
        no_try: 0,
    };
}

/// Per-WCID 8-slot `v7_drop` histogram + overflow counters (`283:109-162`).
///
/// Slots are never recycled until the link is reinitialized (`reset()`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct V7DropHistogram {
    pub slots: [V7DropSlot; V7_DROP_SLOTS],
    pub overflow: u32,
    pub overflow_no_try: u32,
}

impl V7DropHistogram {
    pub const ZERO: Self = Self {
        slots: [V7DropSlot::EMPTY; V7_DROP_SLOTS],
        overflow: 0,
        overflow_no_try: 0,
    };

    #[inline]
    pub const fn new() -> Self {
        Self::ZERO
    }

    pub fn reset(&mut self) {
        for slot in self.slots.iter_mut() {
            *slot = V7DropSlot::EMPTY;
        }
        self.overflow = 0;
        self.overflow_no_try = 0;
    }

    /// Inserts or updates a single encoded non-zero key in the 8-slot table,
    /// falling back to `overflow` / `overflow_no_try` when all 8 slots hold distinct keys.
    pub fn record_key(&mut self, key: u16, no_try: bool) {
        if key == 0 {
            return;
        }
        for slot in self.slots.iter_mut() {
            if slot.key == 0 {
                slot.key = key;
            }
            if slot.key == key {
                slot.headers = slot.headers.saturating_add(1);
                if no_try {
                    slot.no_try = slot.no_try.saturating_add(1);
                }
                return;
            }
        }
        self.overflow = self.overflow.saturating_add(1);
        if no_try {
            self.overflow_no_try = self.overflow_no_try.saturating_add(1);
        }
    }

    /// Scans a slice of raw LE32 TX_FREE v7 info words belonging to one WCID pair
    /// (`mt7996_v7_drop_pair`, `283:109-162`).
    pub fn record_pair_le32(&mut self, words_le: &[u32], tokens: u32, hw: u32, host: u32) {
        let source = classify_v7_source(tokens, hw, host);
        for &raw in words_le.iter() {
            let info = u32::from_le(raw);
            if (info & (MT_TXFREE_INFO_HEADER | MT_TXFREE_INFO_PAIR)) != MT_TXFREE_INFO_HEADER {
                continue;
            }
            let stat = ((info & MT_TXFREE_INFO_STAT_MASK) >> MT_TXFREE_INFO_STAT_SHIFT) as u8;
            if stat == 0 {
                continue;
            }
            let reason = (info & MT_TXFREE_V7_REASON_MASK) as u8;
            let key = encode_v7_drop_key(source, stat, reason);
            let no_try = ((info & MT_TXFREE_INFO_COUNT_MASK) >> MT_TXFREE_INFO_COUNT_SHIFT) == 0;
            self.record_key(key, no_try);
        }
    }

    /// Looks up a slot by exact encoded key.
    pub fn find_key(&self, key: u16) -> Option<V7DropSlot> {
        if key == 0 {
            return None;
        }
        for slot in self.slots.iter() {
            if slot.key == key {
                return Some(*slot);
            }
        }
        None
    }
}

// ---------------------------------------------------------------------------
// 2. Integer ACK-RSSI EWMA & Per-Link MLO Telemetry (`286`)
// ---------------------------------------------------------------------------

/// Integer EWMA matching Linux `DECLARE_EWMA(avg_signal, 10, 8)` (`mt7996.h:284`).
///
/// Stores positive magnitude (`-ack_signal`) scaled by `1 << 10`, with weight `1/8`.
/// Zero floating point, overflow-safe.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EwmaAvgSignal {
    internal: u64,
}

impl EwmaAvgSignal {
    pub const ZERO: Self = Self { internal: 0 };

    #[inline]
    pub const fn new() -> Self {
        Self::ZERO
    }

    #[inline]
    pub fn reset(&mut self) {
        self.internal = 0;
    }

    /// Adds a positive RSSI magnitude sample (`1..=127`, i.e. `-ack_signal`).
    #[inline]
    pub fn add_magnitude(&mut self, mag: u8) {
        let val = (mag as u64) << EWMA_PRECISION_SHIFT;
        if self.internal == 0 {
            self.internal = val;
        } else {
            // ((internal << 3) - internal + val) >> 3 == (internal * 7 + val) / 8
            let weighted = self
                .internal
                .saturating_mul((1u64 << EWMA_WEIGHT_SHIFT) - 1)
                .saturating_add(val);
            self.internal = weighted >> EWMA_WEIGHT_SHIFT;
        }
    }

    /// Reads the integer EWMA magnitude (`internal >> 10`).
    #[inline]
    pub const fn read_magnitude(&self) -> u64 {
        self.internal >> EWMA_PRECISION_SHIFT
    }

    /// Reads the negated dBm average (`-(avg as i8)`) if within `1..128` (`286:145-156`).
    #[inline]
    pub const fn read_dbm(&self) -> Option<i8> {
        let avg = self.read_magnitude();
        if avg > 0 && avg < 128 {
            Some(-(avg as i8))
        } else {
            None
        }
    }
}

/// Snapshot delta exported by `mt7996_link_sta_statistics` (`286:130-165`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LinkStatsSnapshot {
    pub tx_bytes_delta: u64,
    pub tx_retries_delta: u32,
    pub tx_failed_delta: u32,
    pub ack_signal: Option<i8>,
    pub avg_ack_signal: Option<i8>,
}

/// Per-link MLO telemetry state (`struct mt7996_sta_link` counters, `211`, `283`, `286`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LinkTelemetry {
    pub v7_drop: V7DropHistogram,
    /// Raw non-zero TX_FREE status header counts for `stat = 1, 2, 3`.
    pub free_stat: [u32; 3],
    pub free_no_try: u32,
    pub free_v7_s3_r16: u32,
    pub hw_cross_band: u32,
    pub woe_free: u64,
    pub host_free: u64,
    pub tx_retries: u32,
    pub tx_retries_last: u32,
    pub tx_retries_base: u32,
    pub tx_failed: u32,
    pub tx_failed_last: u32,
    pub tx_failed_base: u32,
    pub tx_bytes: u64,
    pub tx_bytes_last: u64,
    pub tx_bytes_base: u64,
    pub ack_signal: i8,
    pub _pad: [u8; 7],
    pub avg_ack_signal: EwmaAvgSignal,
}

impl LinkTelemetry {
    pub const ZERO: Self = Self {
        v7_drop: V7DropHistogram::ZERO,
        free_stat: [0; 3],
        free_no_try: 0,
        free_v7_s3_r16: 0,
        hw_cross_band: 0,
        woe_free: 0,
        host_free: 0,
        tx_retries: 0,
        tx_retries_last: 0,
        tx_retries_base: 0,
        tx_failed: 0,
        tx_failed_last: 0,
        tx_failed_base: 0,
        tx_bytes: 0,
        tx_bytes_last: 0,
        tx_bytes_base: 0,
        ack_signal: 0,
        _pad: [0; 7],
        avg_ack_signal: EwmaAvgSignal::ZERO,
    };

    #[inline]
    pub const fn new() -> Self {
        Self::ZERO
    }

    /// Reinitializes all per-link telemetry counters on link init (`283:250`, `286:88-98`).
    pub fn reset(&mut self) {
        self.v7_drop.reset();
        self.free_stat = [0; 3];
        self.free_no_try = 0;
        self.free_v7_s3_r16 = 0;
        self.hw_cross_band = 0;
        self.woe_free = 0;
        self.host_free = 0;
        self.tx_retries = 0;
        self.tx_retries_last = 0;
        self.tx_retries_base = 0;
        self.tx_failed = 0;
        self.tx_failed_last = 0;
        self.tx_failed_base = 0;
        self.tx_bytes = 0;
        self.tx_bytes_last = 0;
        self.tx_bytes_base = 0;
        self.ack_signal = 0;
        self.avg_ack_signal.reset();
    }

    /// Accounts one TX_FREE status header word onto this link (`283:205-232`, `286:31-45`).
    pub fn record_txfree_status(
        &mut self,
        ver: u8,
        woe_active: bool,
        info_host: u32,
    ) -> TxFreeStatusWord {
        let parsed = parse_txfree_status_word(ver, info_host);
        if woe_active && parsed.stat != 0 {
            if let Some(slot) = self.free_stat.get_mut((parsed.stat - 1) as usize) {
                *slot = slot.saturating_add(1);
            }
            if parsed.tx_count == 0 {
                self.free_no_try = self.free_no_try.saturating_add(1);
            }
            if parsed.is_v7_s3_r16 {
                self.free_v7_s3_r16 = self.free_v7_s3_r16.saturating_add(1);
            }
        }
        if parsed.tx_retries > 0 {
            self.tx_retries = self.tx_retries.wrapping_add(parsed.tx_retries);
        }
        if parsed.tx_failed > 0 {
            self.tx_failed = self.tx_failed.wrapping_add(parsed.tx_failed);
        }
        parsed
    }

    /// Increments `hw_cross_band` when a WOE token completed on a mismatched radio.
    #[inline]
    pub fn record_hw_cross_band(&mut self) {
        self.hw_cross_band = self.hw_cross_band.saturating_add(1);
    }

    /// Accounts per-link hardware and host TX_FREE token counts.
    #[inline]
    pub fn record_txfree_tokens(&mut self, hw: u32, host: u32) {
        self.woe_free = self.woe_free.saturating_add(hw as u64);
        self.host_free = self.host_free.saturating_add(host as u64);
    }

    /// Updates instantaneous ACK RSSI (`-127..=-1` dBm) and EWMA (`286:145-156`).
    #[inline]
    pub fn record_ack_signal(&mut self, rssi_dbm: i8) {
        if rssi_dbm < 0 && rssi_dbm > i8::MIN {
            self.ack_signal = rssi_dbm;
            let mag = (-(rssi_dbm as i16)) as u8;
            self.avg_ack_signal.add_magnitude(mag);
        }
    }

    /// Snapshots per-link deltas for `mt7996_link_sta_statistics` (`286:140-163`).
    pub fn snapshot(&mut self) -> LinkStatsSnapshot {
        self.tx_bytes_last = self.tx_bytes;
        self.tx_retries_last = self.tx_retries;
        self.tx_failed_last = self.tx_failed;

        let ack_signal = if self.ack_signal < 0 && self.ack_signal > i8::MIN {
            Some(self.ack_signal)
        } else {
            None
        };
        let avg_ack_signal = if ack_signal.is_some() {
            self.avg_ack_signal.read_dbm()
        } else {
            None
        };

        LinkStatsSnapshot {
            tx_bytes_delta: self.tx_bytes_last.wrapping_sub(self.tx_bytes_base),
            tx_retries_delta: self.tx_retries_last.wrapping_sub(self.tx_retries_base),
            tx_failed_delta: self.tx_failed_last.wrapping_sub(self.tx_failed_base),
            ack_signal,
            avg_ack_signal,
        }
    }

    /// Advances base offsets during MLO link removal/reconfig (`286:110-115`).
    #[inline]
    pub fn reset_bases(&mut self) {
        self.tx_bytes_base = self.tx_bytes_last;
        self.tx_retries_base = self.tx_retries_last;
        self.tx_failed_base = self.tx_failed_last;
    }
}

// ---------------------------------------------------------------------------
// 3. 250 ms Wrap-Safe WTBL Poll Throttle (`should_poll_sta`, `279`, `zte_woe.c:3881-3898`)
// ---------------------------------------------------------------------------

#[inline]
const fn time_before_u64(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// 250 ms wrap-safe WTBL stat poll throttle across `0..1024` WCIDs (`zte_woe.c:3881-3898`).
#[repr(C)]
pub struct WtblPollThrottle {
    next_poll_us: [u64; WTBL_MAX_ENTRIES],
}

impl WtblPollThrottle {
    /// Zero-initialized constant (`0` = never polled).
    pub const ZERO: Self = Self {
        next_poll_us: [0; WTBL_MAX_ENTRIES],
    };

    /// Resets all 1024 poll timestamps in-place.
    pub fn reset(&mut self) {
        for slot in self.next_poll_us.iter_mut() {
            *slot = 0;
        }
    }

    /// Clears one WCID's poll deadline (e.g. on STA teardown/reinit).
    #[inline]
    pub fn clear_wcid(&mut self, idx: u16) {
        if let Some(slot) = self.next_poll_us.get_mut(idx as usize) {
            *slot = 0;
        }
    }

    /// Wrap-safe 250 ms WTBL poll gate (`mt7996_zte_woe_should_poll_sta`).
    ///
    /// - Returns `true` immediately when `!woe_active` or `idx >= 1024`.
    /// - Returns `false` if `now_us` is strictly before the stored deadline (wrap-safe).
    /// - Otherwise arms `next = (now_us + 250_000) ?: 1` and returns `true`.
    pub fn should_poll_sta(&mut self, woe_active: bool, idx: u16, now_us: u64) -> bool {
        if !woe_active {
            return true;
        }
        let Some(slot) = self.next_poll_us.get_mut(idx as usize) else {
            return true;
        };
        let next = *slot;
        if next != 0 && time_before_u64(now_us, next) {
            return false;
        }
        let mut new_next = now_us.wrapping_add(WTBL_POLL_INTERVAL_US);
        if new_next == 0 {
            new_next = 1;
        }
        *slot = new_next;
        true
    }
}

// ---------------------------------------------------------------------------
// 4. TXS PPDU Byte Subtraction Underflow Guard (`279:13-28`)
// ---------------------------------------------------------------------------

/// Guarded net TX byte computation for PPDU-based TXS (`279:21-25`).
///
/// Prevents unsigned underflow when firmware reports `retry_bytes >= tx_bytes`.
#[inline]
pub const fn txs_ppdu_net_tx_bytes(tx_bytes: u32, retry_bytes: u32) -> u32 {
    if tx_bytes > retry_bytes {
        tx_bytes - retry_bytes
    } else {
        0
    }
}

/// Decoded PPDU TXS telemetry increment (`mt76_connac2_mac_fill_txs`, `279:17-28`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TxsPpduDelta {
    pub net_tx_bytes: u32,
    pub tx_failed: u32,
    pub tx_retries: u32,
}

/// Extracts PPDU-based TXS stats with unsigned underflow protection (`txs_format > 1`).
#[inline]
pub const fn parse_txs_ppdu_delta(
    txs0_le: u32,
    txs5_le: u32,
    txs6_le: u32,
    txs7_le: u32,
) -> Option<TxsPpduDelta> {
    let txs0 = u32::from_le(txs0_le);
    let fmt = (txs0 & MT_TXS0_TXS_FORMAT_MASK) >> MT_TXS0_TXS_FORMAT_SHIFT;
    if fmt <= 1 {
        return None;
    }
    let tx_b = u32::from_le(txs5_le) & MT_TXS5_MPDU_TX_BYTE_MASK;
    let rty_b = u32::from_le(txs7_le) & MT_TXS7_MPDU_RETRY_BYTE_MASK;
    let tx_failed = (u32::from_le(txs6_le) & MT_TXS6_MPDU_FAIL_CNT_MASK) >> MT_TXS6_MPDU_FAIL_CNT_SHIFT;
    let tx_retries =
        (u32::from_le(txs7_le) & MT_TXS7_MPDU_RETRY_CNT_MASK) >> MT_TXS7_MPDU_RETRY_CNT_SHIFT;
    Some(TxsPpduDelta {
        net_tx_bytes: txs_ppdu_net_tx_bytes(tx_b, rty_b),
        tx_failed,
        tx_retries,
    })
}
