// SPDX-License-Identifier: GPL-2.0-only
//! Block-Ack Scheduler, SDO Auto-BA Parser, BAR Retry & Post-CAC EDCCA Policy (`ferro-wifi-kcore`).
//!
//! Replaces MLO `def_wcid` resolution (`233`), per-WCID 1-second BA rate-limiting across
//! WMM TIDs `{0, 1, 4, 5}` (`273`, `zte_woe.c:3900-3952`), `PKT_TYPE_SDO_EVENT`
//! (`MT7996_SDO_EVENT_BA_TRIGGER`) binary parsing (`282`), and BAR retry / post-CAC
//! EDCCA command descriptors (`276`, `282`).
//!
//! Strict `#![no_std]` kernel module: `core` only, zero heap allocation,
//! zero floating-point, zero panicking indexing, stack frames <= 512 B.

/// Maximum WTBL WCID index tracked by the WOE BA rate limiter (`MT7996_ZTE_WOE_WTBL_MAX`).
pub const BA_WTBL_MAX: usize = 1024;

/// Sentinel indicating no distinct `def_wcid` pointer is set (`wcid->def_wcid == NULL`).
pub const WCID_NONE: u16 = u16::MAX;

/// Number of IEEE 802.11 QoS TIDs considered by WOE BA scheduling (`0..8`).
pub const BA_NUM_TIDS: u8 = 8;

/// Primary BE TID always prioritized first (`233`, `273`).
pub const WMM_BA_PRIMARY_TID: u8 = 0;

/// Secondary WMM TIDs `{BK=1, VI=4, VI=5}` rotated once TID 0 is established (`273:24`).
pub const WMM_BA_SECONDARY_TIDS: [u8; 3] = [1, 4, 5];

/// Complete WMM TID set managed by the WOE BA scheduler `{0, 1, 4, 5}`.
pub const WMM_BA_ALL_TIDS: [u8; 4] = [0, 1, 4, 5];

/// Bitmask for secondary WMM TIDs `{1, 4, 5}`.
pub const WMM_BA_SECONDARY_MASK: u16 = (1u16 << 1) | (1u16 << 4) | (1u16 << 5);

/// Per-WCID BA request rate-limit window: 1 second in microseconds (`MT7996_ZTE_WOE_BA_START_JIFFIES = HZ`).
pub const BA_RATE_LIMIT_US: u64 = 1_000_000;

/// `PKT_TYPE_SDO_EVENT` RX packet type (`282:23`).
pub const PKT_TYPE_SDO_EVENT: u8 = 0x0d;

/// `PKT_TYPE_SDO_EVENT` header and entry bitmasks (`282:149-158`).
pub const MT7996_SDO_EVENT_COUNT_MASK: u32 = 0x07f0_0000;
pub const MT7996_SDO_EVENT_COUNT_SHIFT: u32 = 20;
pub const MT7996_SDO_EVENT_DW_LEN_MASK: u32 = 0xf800_0000;
pub const MT7996_SDO_EVENT_DW_LEN_SHIFT: u32 = 27;
pub const MT7996_SDO_EVENT_ID_MASK: u32 = 0x07e0_0000;
pub const MT7996_SDO_EVENT_ID_SHIFT: u32 = 21;
pub const MT7996_SDO_EVENT_BA_TRIG_WLAN_IDX_MASK: u32 = 0x0000_3fff;
pub const MT7996_SDO_EVENT_BA_TRIG_TID_MASK: u32 = 0x0001_c000;
pub const MT7996_SDO_EVENT_BA_TRIG_TID_SHIFT: u32 = 14;

/// SDO event ID for hardware BA trigger (`282:157`).
pub const MT7996_SDO_EVENT_BA_TRIGGER: u8 = 0;

/// TXS0 bitfields used for TXS-driven BA check (`273:43-45`).
pub const MT_TXS0_TID_MASK: u32 = 0x1c00_0000;
pub const MT_TXS0_TID_SHIFT: u32 = 26;
pub const MT_TXS0_TXS_FORMAT_MASK: u32 = 0x0180_0000;
pub const MT_TXS0_TXS_FORMAT_SHIFT: u32 = 23;
pub const MT_TXS0_ACK_ERROR_MASK: u32 = 0x0007_0000;

/// MCU command tags for SDO Auto-BA, BAR retry, and EDCCA (`282:350-366`).
pub const UNI_CMD_SDO_AUTO_BA: u16 = 3;
pub const UNI_BAND_CONFIG_EDCCA_ENABLE: u16 = 0x05;
pub const UNI_BAND_CONFIG_EDCCA_THRESHOLD: u16 = 0x06;
pub const UNI_BAND_CONFIG_BAR_RETRY: u16 = 0x0f;

/// OEM SDO Auto-BA default timeout (`282:332`).
pub const OEM_SDO_AUTO_BA_TIMEOUT_MS: u32 = 1000;

/// OEM Band 0 MMIO EDCCA registers (`ZTE_wlan_edcca_setting`, -50/-40 dBm, `282:266-267`).
pub const OEM_EDCCA_BAND0_REG_0: u32 = 0x8308_8554;
pub const OEM_EDCCA_BAND0_VAL_0: u8 = 0xce;
pub const OEM_EDCCA_BAND0_REG_1: u32 = 0x8308_8558;
pub const OEM_EDCCA_BAND0_VAL_1: u8 = 0xd8;
pub const OEM_EDCCA_BAND0_MASK: u32 = 0x0000_00ff;

// ---------------------------------------------------------------------------
// 1. MLO `def_wcid` Resolution & WMM TID Selection (`233`, `273`)
// ---------------------------------------------------------------------------

/// Resolves the primary/default WCID index for BA operations (`233:11`, `zte_woe.c:3912`):
/// `READ_ONCE(wcid->def_wcid) ?: wcid`.
#[inline]
pub const fn resolve_def_wcid(wcid_idx: u16, def_wcid_idx: Option<u16>) -> u16 {
    match def_wcid_idx {
        Some(idx) if idx != WCID_NONE => idx,
        _ => wcid_idx,
    }
}

/// Selects the next WMM TID from `{0, 1, 4, 5}` that lacks an active TX BA session
/// (`273:19-36`).
///
/// - Always requests TID `0` (BE) first if not set in `ampdu_state_mask`.
/// - Once TID `0` is active, rotates through `{1, 4, 5}` starting at `now_sec % 3`
///   to avoid starving VI (`4`/`5`) behind BK (`1`) under the 1-second rate limiter.
#[inline]
pub const fn select_next_wmm_ba_tid(ampdu_state_mask: u16, now_sec: u32) -> Option<u8> {
    if (ampdu_state_mask & (1u16 << WMM_BA_PRIMARY_TID)) == 0 {
        return Some(WMM_BA_PRIMARY_TID);
    }
    if (ampdu_state_mask & WMM_BA_SECONDARY_MASK) == WMM_BA_SECONDARY_MASK {
        return None;
    }
    let start = (now_sec % 3) as usize;
    let mut i = 0usize;
    while i < 3 {
        let tid = WMM_BA_SECONDARY_TIDS[(start + i) % 3];
        if (ampdu_state_mask & (1u16 << (tid as u32))) == 0 {
            return Some(tid);
        }
        i += 1;
    }
    None
}

/// Extracts a BA-trigger TID from a successful non-format-0 TXS word (`273:42-45`).
#[inline]
pub const fn txs_ba_trigger_tid(woe_active: bool, wcid_is_sta: bool, txs0: u32) -> Option<u8> {
    if !woe_active || !wcid_is_sta {
        return None;
    }
    let fmt = (txs0 & MT_TXS0_TXS_FORMAT_MASK) >> MT_TXS0_TXS_FORMAT_SHIFT;
    if fmt == 0 || (txs0 & MT_TXS0_ACK_ERROR_MASK) != 0 {
        return None;
    }
    Some(((txs0 & MT_TXS0_TID_MASK) >> MT_TXS0_TID_SHIFT) as u8)
}

// ---------------------------------------------------------------------------
// 2. Per-WCID 1-Second BA Rate-Limiter (`zte_woe.c:3900-3952`)
// ---------------------------------------------------------------------------

/// Input metadata for `mt7996_zte_woe_check_tx_ba`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BaCheckRequest {
    pub woe_active: bool,
    pub wcid_idx: u16,
    /// `WCID_NONE` if `wcid->def_wcid == NULL`.
    pub def_wcid_idx: u16,
    pub wcid_is_sta: bool,
    pub wcid_sta_disabled: bool,
    pub def_is_sta: bool,
    pub def_sta_disabled: bool,
    pub sta_wme: bool,
    pub is_mlo: bool,
    pub mlo_target: bool,
    pub def_is_deflink: bool,
    pub woe_vport: u8,
    pub woe_mld_secure: bool,
    pub has_ht: bool,
    pub has_he: bool,
    pub has_eht: bool,
    pub ampdu_state_mask: u16,
    pub tid: u8,
}

/// Decision returned by `BaRateLimiterTable::try_schedule_tx_ba`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BaScheduleDecision {
    /// Start TX BA session on `(def_wcid, tid)`.
    StartSession { def_wcid: u16, tid: u8 },
    /// Suppressed because the per-WCID 1-second cooldown has not expired.
    RateLimited { def_wcid: u16 },
    /// Rejected due to eligibility / inactive WOE / existing AMPDU session.
    Ineligible,
}

#[inline]
const fn time_before_u64(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) < 0
}

/// Wrap-safe 1-second per-WCID BA rate-limiter table (`ctx->ba_start_next[1024]`).
#[repr(C)]
pub struct BaRateLimiterTable {
    next_allowed_us: [u64; BA_WTBL_MAX],
}

impl BaRateLimiterTable {
    /// Zero-initialized constant (`0` = never armed).
    pub const ZERO: Self = Self {
        next_allowed_us: [0; BA_WTBL_MAX],
    };

    /// Resets all 1024 WCID timers in-place.
    pub fn reset(&mut self) {
        for slot in self.next_allowed_us.iter_mut() {
            *slot = 0;
        }
    }

    /// Clears rate-limit state for a single WCID (e.g. on STA removal/reinit).
    #[inline]
    pub fn clear_wcid(&mut self, wcid_idx: u16) {
        if let Some(slot) = self.next_allowed_us.get_mut(wcid_idx as usize) {
            *slot = 0;
        }
    }

    /// Evaluates full `mt7996_zte_woe_check_tx_ba` eligibility and 1-second
    /// per-`def_wcid` rate-limiting (`zte_woe.c:3900-3952`).
    pub fn try_schedule_tx_ba(&mut self, req: &BaCheckRequest, now_us: u64) -> BaScheduleDecision {
        if !req.woe_active
            || !req.wcid_is_sta
            || req.wcid_sta_disabled
            || req.tid >= BA_NUM_TIDS
            || !req.def_is_sta
            || req.def_sta_disabled
            || !req.sta_wme
        {
            return BaScheduleDecision::Ineligible;
        }

        let def_wcid = resolve_def_wcid(
            req.wcid_idx,
            if req.def_wcid_idx == WCID_NONE {
                None
            } else {
                Some(req.def_wcid_idx)
            },
        );
        if (def_wcid as usize) >= BA_WTBL_MAX {
            return BaScheduleDecision::Ineligible;
        }

        if (req.ampdu_state_mask & (1u16 << (req.tid as u32))) != 0 {
            return BaScheduleDecision::Ineligible;
        }

        if req.is_mlo {
            if !req.mlo_target
                || !req.def_is_deflink
                || req.woe_vport == 0
                || !req.woe_mld_secure
                || !(req.has_eht || req.has_he)
            {
                return BaScheduleDecision::Ineligible;
            }
        } else if !(req.has_ht || req.has_he) {
            return BaScheduleDecision::Ineligible;
        }

        let Some(slot) = self.next_allowed_us.get_mut(def_wcid as usize) else {
            return BaScheduleDecision::Ineligible;
        };
        let next = *slot;
        if next != 0 && time_before_u64(now_us, next) {
            return BaScheduleDecision::RateLimited { def_wcid };
        }

        let mut new_next = now_us.wrapping_add(BA_RATE_LIMIT_US);
        if new_next == 0 {
            new_next = 1;
        }
        *slot = new_next;

        BaScheduleDecision::StartSession {
            def_wcid,
            tid: req.tid,
        }
    }
}

// ---------------------------------------------------------------------------
// 3. `PKT_TYPE_SDO_EVENT` Binary Parser (`282:75-106`)
// ---------------------------------------------------------------------------

/// Decoded `MT7996_SDO_EVENT_BA_TRIGGER` event entry.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SdoBaTrigger {
    pub wlan_idx: u16,
    pub tid: u8,
    pub _pad: u8,
}

/// Summary returned by `parse_sdo_ba_triggers`.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SdoParseSummary {
    /// Header `total` event count advertised in `event[0]`.
    pub advertised_total: u16,
    /// Number of event headers processed before end-of-buffer.
    pub parsed_events: u16,
    /// Number of `MT7996_SDO_EVENT_BA_TRIGGER` entries written into `out`.
    pub triggers_written: u16,
    /// Number of triggers skipped because `out` was full.
    pub triggers_dropped_full: u16,
    /// True if buffer was truncated before `advertised_total` events completed.
    pub truncated: bool,
}

/// Parses a `PKT_TYPE_SDO_EVENT` (`0x0d`) binary buffer into `out` (`282:75-106`).
///
/// Zero-heap, panic-free, overflow-safe against malformed `dw_len` or truncated frames.
pub fn parse_sdo_ba_triggers(data: &[u8], out: &mut [SdoBaTrigger]) -> SdoParseSummary {
    if data.len() < 8 {
        return SdoParseSummary {
            advertised_total: 0,
            parsed_events: 0,
            triggers_written: 0,
            triggers_dropped_full: 0,
            truncated: !data.is_empty(),
        };
    }

    let hdr0 = match (data.first(), data.get(1), data.get(2), data.get(3)) {
        (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) => u32::from_le_bytes([b0, b1, b2, b3]),
        _ => 0,
    };
    let total = ((hdr0 & MT7996_SDO_EVENT_COUNT_MASK) >> MT7996_SDO_EVENT_COUNT_SHIFT) as u16;

    let mut offset: usize = 8; // `&event[2]`
    let mut parsed_events: u16 = 0;
    let mut triggers_written: u16 = 0;
    let mut triggers_dropped_full: u16 = 0;
    let mut truncated = false;

    while parsed_events < total {
        let Some(end_word) = offset.checked_add(4) else {
            truncated = true;
            break;
        };
        if end_word > data.len() {
            truncated = true;
            break;
        }
        let info = match (
            data.get(offset),
            data.get(offset + 1),
            data.get(offset + 2),
            data.get(offset + 3),
        ) {
            (Some(&b0), Some(&b1), Some(&b2), Some(&b3)) => u32::from_le_bytes([b0, b1, b2, b3]),
            _ => {
                truncated = true;
                break;
            }
        };

        let event_id = ((info & MT7996_SDO_EVENT_ID_MASK) >> MT7996_SDO_EVENT_ID_SHIFT) as u8;
        let dw_len = ((info & MT7996_SDO_EVENT_DW_LEN_MASK) >> MT7996_SDO_EVENT_DW_LEN_SHIFT) as usize;

        if event_id == MT7996_SDO_EVENT_BA_TRIGGER {
            let wlan_idx = (info & MT7996_SDO_EVENT_BA_TRIG_WLAN_IDX_MASK) as u16;
            let tid = ((info & MT7996_SDO_EVENT_BA_TRIG_TID_MASK)
                >> MT7996_SDO_EVENT_BA_TRIG_TID_SHIFT) as u8;
            if let Some(slot) = out.get_mut(triggers_written as usize) {
                *slot = SdoBaTrigger {
                    wlan_idx,
                    tid,
                    _pad: 0,
                };
                triggers_written = triggers_written.saturating_add(1);
            } else {
                triggers_dropped_full = triggers_dropped_full.saturating_add(1);
            }
        }

        parsed_events = parsed_events.saturating_add(1);
        let step_bytes = (1usize.saturating_add(dw_len)).saturating_mul(4);
        match offset.checked_add(step_bytes) {
            Some(next_off) => offset = next_off,
            None => {
                truncated = parsed_events < total;
                break;
            }
        }
    }

    SdoParseSummary {
        advertised_total: total,
        parsed_events,
        triggers_written,
        triggers_dropped_full,
        truncated,
    }
}

// ---------------------------------------------------------------------------
// 4. SDO Auto-BA, BAR Retry & Post-CAC EDCCA Policy Descriptors (`282`)
// ---------------------------------------------------------------------------

/// Policy toggles for SDO Auto-BA, BAR retry, and EDCCA (`282:187-194`, `276:93`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BaEdccaPolicy {
    /// Send `UNI_CMD_SDO_AUTO_BA` (default `true`).
    pub oem_sdo_ba_en: bool,
    /// Send `UNI_BAND_CONFIG_BAR_RETRY` = 1 per valid band (opt-in, default `false`).
    pub oem_bar_retry_en: bool,
    /// Send OEM EDCCA init + post-CAC re-apply (default `true`).
    pub oem_edcca_en: bool,
    pub _pad: u8,
    /// SDO Auto-BA timeout in ms (default `1000`).
    pub sdo_ba_timeout_ms: u32,
}

impl BaEdccaPolicy {
    pub const DEFAULT: Self = Self {
        oem_sdo_ba_en: true,
        oem_bar_retry_en: false,
        oem_edcca_en: true,
        _pad: 0,
        sdo_ba_timeout_ms: OEM_SDO_AUTO_BA_TIMEOUT_MS,
    };

    #[inline]
    pub const fn new() -> Self {
        Self::DEFAULT
    }
}

/// Builds the exact 16-byte `UNI_CMD_SDO_AUTO_BA` payload (`282:320-335`).
#[inline]
pub const fn build_sdo_auto_ba_cmd(enable: bool, target: u8, timeout_ms: u32) -> [u8; 16] {
    let tag = UNI_CMD_SDO_AUTO_BA.to_le_bytes();
    let len = 12u16.to_le_bytes();
    let to = timeout_ms.to_le_bytes();
    [
        0,
        0,
        0,
        0,
        tag[0],
        tag[1],
        len[0],
        len[1],
        if enable { 1 } else { 0 },
        target,
        0,
        0,
        to[0],
        to[1],
        to[2],
        to[3],
    ]
}

/// Builds the exact 12-byte `UNI_BAND_CONFIG_BAR_RETRY` payload (`282:291-306`).
#[inline]
pub const fn build_bar_retry_cmd(band_idx: u8, enable: bool) -> [u8; 12] {
    let tag = UNI_BAND_CONFIG_BAR_RETRY.to_le_bytes();
    let len = 8u16.to_le_bytes();
    [
        band_idx,
        0,
        0,
        0,
        tag[0],
        tag[1],
        len[0],
        len[1],
        if enable { 1 } else { 0 },
        0,
        0,
        0,
    ]
}

/// Exact EDCCA MCU + Band 0 MMIO descriptor produced for init or post-CAC (`282:203-270`).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EdccaBandDescriptor {
    pub band_idx: u8,
    pub apply_band0_mmio: bool,
    pub _pad: [u8; 2],
    /// 16-byte `UNI_BAND_CONFIG_EDCCA_THRESHOLD` (`0x06`, `thld = [0x7f; 4]`, `init = 1`).
    pub thld_cmd: [u8; 16],
    /// 12-byte `UNI_BAND_CONFIG_EDCCA_ENABLE` (`0x05`, `enable = 1`, `std = 0`).
    pub enable_cmd: [u8; 12],
}

/// Builds the exact OEM EDCCA command pair for `band_idx` (`0` or `1`).
///
/// Used both during `mac_init` (for all valid bands) and immediately after
/// `RDD_CAC_END` in `mt7996_dfs_init_radar_detector` (`282:137`).
#[inline]
pub const fn build_edcca_band_descriptor(band_idx: u8) -> Option<EdccaBandDescriptor> {
    if band_idx > 1 {
        return None;
    }
    let thld_tag = UNI_BAND_CONFIG_EDCCA_THRESHOLD.to_le_bytes();
    let thld_len = 12u16.to_le_bytes();
    let en_tag = UNI_BAND_CONFIG_EDCCA_ENABLE.to_le_bytes();
    let en_len = 8u16.to_le_bytes();

    Some(EdccaBandDescriptor {
        band_idx,
        apply_band0_mmio: band_idx == 0,
        _pad: [0; 2],
        thld_cmd: [
            band_idx,
            0,
            0,
            0,
            thld_tag[0],
            thld_tag[1],
            thld_len[0],
            thld_len[1],
            0x7f,
            0x7f,
            0x7f,
            0x7f,
            1,
            0,
            0,
            0,
        ],
        enable_cmd: [
            band_idx,
            0,
            0,
            0,
            en_tag[0],
            en_tag[1],
            en_len[0],
            en_len[1],
            1,
            0,
            0,
            0,
        ],
    })
}
