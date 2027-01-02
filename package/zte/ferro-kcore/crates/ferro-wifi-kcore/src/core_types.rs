// SPDX-License-Identifier: GPL-2.0-only
//! Shared `#![no_std]` `#[repr(C)]` FFI data types, configuration presets,
//! flag constants, and wrap-safe monotonic microsecond helpers for
//! `ferro-wifi-kcore`.

use core::mem::{align_of, size_of};

/// First dedicated per-STA child WOE vport (inclusive).
pub const FWK_PS_VPORT_BASE: u8 = 16;
/// Exclusive upper bound for per-STA WOE vports (USB owns vport 47).
pub const FWK_PS_VPORT_END: u8 = 47;
/// Fixed-size peer table capacity (`16..47` = 31 slots).
pub const FWK_MAX_PEERS: usize = (FWK_PS_VPORT_END - FWK_PS_VPORT_BASE) as usize;
/// Maximum WTBL station index accepted by WOE (`MT7996_ZTE_WOE_WTBL_MAX`).
pub const FWK_WTBL_MAX: u16 = 1024;
/// Maximum IEEE 802.11be MLD link IDs (`IEEE80211_MLD_MAX_NUM_LINKS`).
pub const FWK_MAX_MLD_LINKS: u8 = 15;
/// Unspecified MLD link sentinel (`IEEE80211_LINK_UNSPECIFIED`).
pub const FWK_LINK_UNSPECIFIED: u8 = 15;

/// Radio band index for 2.4 GHz (`MT_BAND0`).
pub const FWK_BAND_2G: u8 = 0;
/// Radio band index for 5 GHz (`MT_BAND1`).
pub const FWK_BAND_5G: u8 = 1;

/// MT7993 dedicated Band 0 (2.4 GHz) station WCID range `[1, 127]`.
pub const FWK_BAND0_WCID_MIN: u16 = 1;
pub const FWK_BAND0_WCID_MAX: u16 = 127;
/// MT7993 dedicated Band 1 (5 GHz) station WCID range `[128, 254]`
/// (32-aligned start, strictly `< 255` to avoid `0x00ff` `fw_mld_idx` sentinel
/// and MT7993 WM's `< 256` TXBF/sounding table boundary).
pub const FWK_BAND1_WCID_MIN: u16 = 128;
pub const FWK_BAND1_WCID_MAX: u16 = 254;

/// Maximum MLO transient admission re-arms (`MT7996_MLO_REARMS`).
pub const FWK_MLO_REARMS_MAX: u8 = 2;
/// Default host TX inflight cap during active PS (`MT_PS_TX_LIMIT`).
pub const FWK_PS_TX_LIMIT: u16 = 8;

/// Observed RX Power-Management bit state (`link->woe_rx_pm`).
pub const FWK_RX_PM_UNKNOWN: u8 = 0;
pub const FWK_RX_PM_AWAKE: u8 = 1;
/// QoS-Data `PM=1` (subject to HW RRO 3.1 BA reorder; observe-only unless `FWK_CFG_RX_PM_SLEEP_FENCE`).
pub const FWK_RX_PM_SLEEP: u8 = 2;
/// 802.11 Null / QoS-Null `PM=1` (never enters HW RRO 3.1 BA reorder; real-time fence with 120 ms TTL + 1.5 ms clean-TX-ACK self-heal) or silicon-verified non-MLO `hw_free r16` sleep proof.
pub const FWK_RX_PM_NULL_SLEEP: u8 = 3;

/// Returns true for any RX-PM sleep state (`FWK_RX_PM_SLEEP` or `FWK_RX_PM_NULL_SLEEP`).
#[inline]
pub const fn is_rx_pm_sleep(pm: u8) -> bool {
    pm == FWK_RX_PM_SLEEP || pm == FWK_RX_PM_NULL_SLEEP
}

/// Default MLO PS micro-sleep bounce grace window (`5_000 us` = 5 ms) so
/// brief MLO sleeps stay in `Direct` NPU TX with zero `r16` hits.
pub const FWK_MLO_PS_GRACE_US: u32 = 5_000;

/// Number of exponential backoff steps for the recoverable `r16` breaker.
pub const FWK_R16_BACKOFF_LEVELS: usize = 4;
/// Number of adaptive backoff steps for proactive `PS_HOLD`.
pub const FWK_PS_HOLD_LEVELS: usize = 3;

/// Linux-compatible negative `-errno` values for kernel FFI results.
pub const FWK_OK: i32 = 0;
pub const FWK_EIO: i32 = -5;
pub const FWK_EAGAIN: i32 = -11;
pub const FWK_EBUSY: i32 = -16;
pub const FWK_ENODEV: i32 = -19;
pub const FWK_EINVAL: i32 = -22;
pub const FWK_ENOSPC: i32 = -28;
pub const FWK_EOPNOTSUPP: i32 = -95;
pub const FWK_ETIMEDOUT: i32 = -110;
pub const FWK_ESTALE: i32 = -116;

// ---------------------------------------------------------------------------
// `FwkConfig::flags` bit definitions
// ---------------------------------------------------------------------------
pub const FWK_CFG_TCF_ENABLED: u32 = 1 << 0;
pub const FWK_CFG_MLO_PS_PAIR: u32 = 1 << 1;
pub const FWK_CFG_MLO_PARTNER_PS_GATE: u32 = 1 << 2;
pub const FWK_CFG_MLO_TCF_DOZE: u32 = 1 << 3;
/// MLO + Non-MLO PS bypass: keeps all verified WOE peers in Direct NPU TX
/// (`ERAM r36[29] = 0`, zero `tx_inflight_limit`, zero `rx_ttl`, zero `PS_HOLD`)
/// across PS edges, while STILL fencing MLO `Blocked` topology to `SetIdmFence`.
/// Default OFF in v7.0.1 (opt-in via `zte_mlo_ps_bypass=1`).
pub const FWK_CFG_MLO_PS_BYPASS: u32 = 1 << 4;
pub const FWK_CFG_ALLOW_2G_SETUP: u32 = 1 << 5;
pub const FWK_CFG_MLD_DIRECT: u32 = 1 << 6;
pub const FWK_CFG_MLO_ENABLED: u32 = 1 << 7;
/// Test-only legacy v6.5.0 Bug 1A: permanent one-shot `shape_blocked` fuse.
pub const FWK_CFG_LEGACY_PERMANENT_BREAKER: u32 = 1 << 8;
/// Test-only legacy v6.5.0 Bug 1B: forced `sleep_pending` ERAM IDM round-trip.
pub const FWK_CFG_LEGACY_FORCE_SLEEP_PENDING: u32 = 1 << 9;
/// Test-only legacy v6.5.0 Bug 2: zero 5 GHz anti-flap hysteresis.
pub const FWK_CFG_LEGACY_NO_5G_HYSTERESIS: u32 = 1 << 10;
/// Test-only legacy v6.5.0 Symptom C: reactive host-only `PS_HOLD` + fixed 100 ms leak.
pub const FWK_CFG_LEGACY_HOST_ONLY_PS_HOLD: u32 = 1 << 11;
/// Test-only legacy v6.5.0 Bug 1E: unordered CPU0/CPU1 `woe_rx_pm` + no TTL.
pub const FWK_CFG_LEGACY_UNORDERED_RX_PM: u32 = 1 << 12;
/// Deprecated: proactive `PS_HOLD` on normal sleep is disabled to prevent 802.11
/// Beacon TIM starvation (`PS_HOLD` is armed reactively on HW+host `r16` loss only).
pub const FWK_CFG_PROACTIVE_PS_HOLD: u32 = 1 << 13;
/// Opt-in A/B diagnostic flag: allow unconfirmed QoS-Data RX `PM=1` (`rx_pm == 2`) to
/// trigger WOE sleep fence / `tx_inflight_limit` / 120 ms TTL under WOE RRO 3.1.
/// Default OFF (Null/QoS-Null `PM=1` `rx_pm == 3` bypasses RRO reorder and always fences).
pub const FWK_CFG_RX_PM_SLEEP_FENCE: u32 = 1 << 14;
/// Reactive `v7 stat=3 reason=16` guard: arm adaptive `40/80/160 ms` `PS_HOLD`,
/// 1-frame TIM probe, and silicon-verified non-MLO early `IdmFence` on `r16` loss.
/// Default OFF (matches ZTE OEM; runtime opt-in via `zte_woe_r16_ps_hold=1`).
pub const FWK_CFG_R16_PS_HOLD: u32 = 1 << 15;

// ---------------------------------------------------------------------------
// `FwkLinkSnap::flags` bit definitions
// ---------------------------------------------------------------------------
pub const FWK_LINK_F_VALID: u32 = 1 << 0;
pub const FWK_LINK_F_STA: u32 = 1 << 1;
pub const FWK_LINK_F_DISABLED: u32 = 1 << 2;
pub const FWK_LINK_F_OFFCHANNEL: u32 = 1 << 3;
pub const FWK_LINK_F_MCU_PS: u32 = 1 << 4;
pub const FWK_LINK_F_PS_SLEEP_HINT: u32 = 1 << 5;
pub const FWK_LINK_F_SW_CRYPTO: u32 = 1 << 6;
pub const FWK_LINK_F_4ADDR: u32 = 1 << 7;
pub const FWK_LINK_F_PTK_READY: u32 = 1 << 8;
pub const FWK_LINK_F_MLD_SECURE: u32 = 1 << 9;
pub const FWK_LINK_F_HW_KEY_NONZERO: u32 = 1 << 10;
pub const FWK_LINK_F_TWT_ACTIVE: u32 = 1 << 11;
pub const FWK_LINK_F_CSA_ACTIVE: u32 = 1 << 12;
pub const FWK_LINK_F_BEACON_OK: u32 = 1 << 13;
pub const FWK_LINK_F_HE_CAP: u32 = 1 << 14;
pub const FWK_LINK_F_EHT_CAP: u32 = 1 << 15;
pub const FWK_LINK_F_CHAN_MATCH: u32 = 1 << 16;
pub const FWK_LINK_F_BSSID_VALID: u32 = 1 << 17;
pub const FWK_LINK_F_PEER_ADDR_VALID: u32 = 1 << 18;
pub const FWK_LINK_F_PS_HOLD_ACTIVE: u32 = 1 << 19;

// ---------------------------------------------------------------------------
// `FwkStaSnap::flags` bit definitions
// ---------------------------------------------------------------------------
pub const FWK_STA_F_MLO: u32 = 1 << 0;
pub const FWK_STA_F_VIF_IS_MLD: u32 = 1 << 1;
pub const FWK_STA_F_VIF_IS_AP: u32 = 1 << 2;
pub const FWK_STA_F_ENCAP_OFFLOAD: u32 = 1 << 3;
pub const FWK_STA_F_WME: u32 = 1 << 4;
pub const FWK_STA_F_AUTHORIZED: u32 = 1 << 5;
pub const FWK_STA_F_MLO_PENDING: u32 = 1 << 6;
pub const FWK_STA_F_SW_CRYPTO: u32 = 1 << 7;
pub const FWK_STA_F_4ADDR: u32 = 1 << 8;
pub const FWK_STA_F_HW_READY: u32 = 1 << 9;
pub const FWK_STA_F_IS_MT7990: u32 = 1 << 10;
pub const FWK_STA_F_NEG_TTLM_VALID: u32 = 1 << 11;
pub const FWK_STA_F_TARGET_ELIGIBLE: u32 = 1 << 12;
pub const FWK_STA_F_DISTINCT_LINK_ADDRS: u32 = 1 << 13;
pub const FWK_STA_F_SETUP_BSSID_MATCH: u32 = 1 << 14;
pub const FWK_STA_F_NON_MLO_ADDR_MATCH: u32 = 1 << 15;
pub const FWK_STA_F_DEFLINK_MATCH: u32 = 1 << 16;
pub const FWK_STA_F_SEC_BSSID_MATCH: u32 = 1 << 17;

// ---------------------------------------------------------------------------
// `FwkPsAction::action_flags` bit definitions
// ---------------------------------------------------------------------------
pub const FWK_ACT_ARM_PS_HOLD: u32 = 1 << 0;
pub const FWK_ACT_CLEAR_PS_HOLD: u32 = 1 << 1;
pub const FWK_ACT_SET_INFLIGHT_LIMIT: u32 = 1 << 2;
pub const FWK_ACT_CLEAR_INFLIGHT_LIMIT: u32 = 1 << 3;
pub const FWK_ACT_SCHEDULE_WORK: u32 = 1 << 4;
pub const FWK_ACT_SET_RECHECK: u32 = 1 << 5;
pub const FWK_ACT_CLEAR_RECHECK: u32 = 1 << 6;
pub const FWK_ACT_QUEUE_REKEY_WORK: u32 = 1 << 7;
pub const FWK_ACT_SINGLE_5G_HOLD_PACING: u32 = 1 << 8;
pub const FWK_ACT_DUAL_SLEEP_DOZE: u32 = 1 << 9;
pub const FWK_ACT_TXQ_SCHEDULE: u32 = 1 << 10;
pub const FWK_ACT_CLEAR_DEF_RX_PM: u32 = 1 << 11;
pub const FWK_ACT_CLEAR_SEC_RX_PM: u32 = 1 << 12;

// ---------------------------------------------------------------------------
// `FwkPsAction::reason_code` diagnostic identifiers
// ---------------------------------------------------------------------------
pub const FWK_REASON_NONE: u32 = 0;
pub const FWK_REASON_GRACE_ARMED: u32 = 1;
pub const FWK_REASON_GRACE_CANCELED: u32 = 2;
pub const FWK_REASON_SINGLE_5G_HOLD_PACE: u32 = 3;
pub const FWK_REASON_DUAL_SLEEP_TCF_DOZE: u32 = 4;
pub const FWK_REASON_IDM_FENCE_SLEEP: u32 = 5;
pub const FWK_REASON_IDM_ESCALATE_R16: u32 = 6;
pub const FWK_REASON_IDM_ESCALATE_PENDING: u32 = 7;
pub const FWK_REASON_IDM_ESCALATE_EXPIRE: u32 = 8;
pub const FWK_REASON_WAKE_HOLD_DEFER: u32 = 9;
pub const FWK_REASON_WAKE_DRAIN_WAIT: u32 = 10;
pub const FWK_REASON_WAKE_DRAIN_COMPLETE: u32 = 11;
pub const FWK_REASON_WAKE_DRAIN_TIMEOUT: u32 = 12;
pub const FWK_REASON_WAKE_DIRECT_IMMEDIATE: u32 = 13;
pub const FWK_REASON_STALE_RX_PM_IGNORED: u32 = 14;
pub const FWK_REASON_RX_PM_TTL_EXPIRED: u32 = 15;
pub const FWK_REASON_PS_HOLD_PROACTIVE: u32 = 16;
pub const FWK_REASON_PS_HOLD_BACKOFF_EXTEND: u32 = 17;
pub const FWK_REASON_PS_HOLD_TIMEOUT_CLEAR: u32 = 18;
pub const FWK_REASON_SER_EPOCH_STALE: u32 = 19;
pub const FWK_REASON_REVOKED_ESTALE: u32 = 20;
pub const FWK_REASON_CONTROLLED_2G_FALLBACK: u32 = 21;

// ---------------------------------------------------------------------------
// `FwkSerAction::step_flags` bit definitions
// ---------------------------------------------------------------------------
pub const FWK_SER_STEP_STOP_PS: u32 = 1 << 0;
pub const FWK_SER_STEP_QUIESCE_RX: u32 = 1 << 1;
pub const FWK_SER_STEP_FENCE_TX_BANDS: u32 = 1 << 2;
pub const FWK_SER_STEP_RESET_TCF_PAIR: u32 = 1 << 3;
pub const FWK_SER_STEP_RESET_TX_RINGS: u32 = 1 << 4;
pub const FWK_SER_STEP_CLEAR_PCPU_BATCH: u32 = 1 << 5;
pub const FWK_SER_STEP_REBIND_WIFI_OPS: u32 = 1 << 6;
pub const FWK_SER_STEP_ENABLE_WOE: u32 = 1 << 7;
pub const FWK_SER_STEP_RESUME_PS: u32 = 1 << 8;
pub const FWK_SER_STEP_ROLLBACK_NATIVE_TX: u32 = 1 << 9;
pub const FWK_SER_STEP_ABORT_CLEANUP: u32 = 1 << 10;

// ---------------------------------------------------------------------------
// `FwkAdmissionResult::reason` identifiers
// ---------------------------------------------------------------------------
pub const FWK_ADMIT_OK: u32 = 0;
pub const FWK_ADMIT_HW_NOT_READY: u32 = 1;
pub const FWK_ADMIT_NOT_TARGET: u32 = 2;
pub const FWK_ADMIT_NO_ENCAP_OFFLOAD: u32 = 3;
pub const FWK_ADMIT_SW_CRYPTO: u32 = 4;
pub const FWK_ADMIT_4ADDR: u32 = 5;
pub const FWK_ADMIT_NO_PTK: u32 = 6;
pub const FWK_ADMIT_NONZERO_KEY_IDX: u32 = 7;
pub const FWK_ADMIT_T2LM_DORMANT: u32 = 8;
pub const FWK_ADMIT_TOPOLOGY_INVALID: u32 = 9;
pub const FWK_ADMIT_MLO_DISABLED: u32 = 10;
pub const FWK_ADMIT_MLO_IDENTITY_MISMATCH: u32 = 11;
pub const FWK_ADMIT_MLO_LINK_GEN_MISMATCH: u32 = 12;
pub const FWK_ADMIT_MLO_SEC_LINK_INVALID: u32 = 13;
pub const FWK_ADMIT_MLO_DISTINCT_BSS_FAIL: u32 = 14;
pub const FWK_ADMIT_2G_DISABLED: u32 = 15;
pub const FWK_ADMIT_BEACON_OR_CSA: u32 = 16;
pub const FWK_ADMIT_CHAN_MISMATCH: u32 = 17;
pub const FWK_ADMIT_BSSID_MISMATCH: u32 = 18;
pub const FWK_ADMIT_ELIGIBLE_ONLY: u32 = 19;
pub const FWK_ADMIT_LINK_STATE_INVALID: u32 = 20;

// ---------------------------------------------------------------------------
// Wrap-safe monotonic microsecond (`u64`) & epoch (`u32`) arithmetic helpers
// ---------------------------------------------------------------------------

/// Returns `true` if `a` is strictly after `b` on a wrapping 64-bit timeline.
#[inline]
pub const fn time_after_u64(a: u64, b: u64) -> bool {
    (b.wrapping_sub(a) as i64) < 0
}

/// Returns `true` if `a` is at or after `b` on a wrapping 64-bit timeline.
#[inline]
pub const fn time_after_eq_u64(a: u64, b: u64) -> bool {
    (a.wrapping_sub(b) as i64) >= 0
}

/// Returns `true` if `a` is strictly before `b` on a wrapping 64-bit timeline.
#[inline]
pub const fn time_before_u64(a: u64, b: u64) -> bool {
    time_after_u64(b, a)
}

/// Returns `true` if `a` is at or before `b` on a wrapping 64-bit timeline.
#[inline]
pub const fn time_before_eq_u64(a: u64, b: u64) -> bool {
    time_after_eq_u64(b, a)
}

/// Wrap-safe elapsed microseconds from `start` to `now` (0 if `now` is before `start`).
#[inline]
pub const fn elapsed_u64(now: u64, start: u64) -> u64 {
    if time_after_eq_u64(now, start) {
        now.wrapping_sub(start)
    } else {
        0
    }
}

/// Wrap-safe remaining microseconds until `deadline` (0 if already reached/passed).
#[inline]
pub const fn remaining_u64(deadline: u64, now: u64) -> u64 {
    if time_after_u64(deadline, now) {
        deadline.wrapping_sub(now)
    } else {
        0
    }
}

/// Clamps `val` to `[min_v, max_v]`.
#[inline]
pub const fn clamp_u32(val: u32, min_v: u32, max_v: u32) -> u32 {
    if val < min_v {
        min_v
    } else if val > max_v {
        max_v
    } else {
        val
    }
}

/// Returns `1u16 << bit`, or `0` if `bit >= 16`.
#[inline]
pub const fn link_bit(link_id: u8) -> u16 {
    if link_id >= 16 {
        0
    } else {
        1u16 << link_id
    }
}

// ---------------------------------------------------------------------------
// Exact `#[repr(C)]` FFI structures
// ---------------------------------------------------------------------------

/// Core policy and timing configuration (all durations in microseconds).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkConfig {
    pub flags: u32,
    /// Primary 5 GHz anti-flap hold window before allowing 2.4 GHz spillover (us).
    pub primary_5g_hold_us: u32,
    /// Undispatched MLO PS bounce grace window cancelling sub-1ms round-trips (us).
    pub ps_grace_us: u32,
    /// Maximum dual-sleep TCF micro-doze duration before IDM escalation (us).
    pub tcf_doze_max_us: u32,
    /// Maximum WOESCH TCF pending packet threshold before fuse escalation.
    pub tcf_doze_pending_max: u32,
    /// Maximum `v7_s3_r16` hits within a paced interval before tripping breaker.
    pub tcf_doze_r16_max: u32,
    /// Continuous clean awake interval (`r16 == 0`) that resets backoff to level 0 (us).
    pub r16_clean_reset_us: u32,
    /// Exponential backoff ladder (us) for recoverable `r16` breaker.
    pub r16_backoff_us: [u32; FWK_R16_BACKOFF_LEVELS],
    /// Dual-sleep TCF micro-doze fill unit (clamped `4..=8` in Ferro mode).
    pub tcf_doze_fill: u32,
    /// Dual-sleep TCF micro-doze token bucket cap bytes (clamped `2048..=4096` in Ferro mode).
    pub tcf_doze_cap: u32,
    /// Single-link 5 GHz transient sleep hold TCF pacing fill unit (`8`).
    pub single_5g_pace_fill: u32,
    /// Single-link 5 GHz transient sleep hold TCF pacing cap bytes (`4096`).
    pub single_5g_pace_cap: u32,
    /// Wake hold delay when resuming from TCF doze/pacing (us).
    pub wake_hold_tcf_us: u32,
    /// Wake hold delay when resuming from IDM fence (us).
    pub wake_hold_idm_us: u32,
    /// Monotonic hard cap for IDM wake drain (us).
    pub drain_max_us: u32,
    /// TXQ backlog low-water threshold for IDM drain completion.
    pub drain_low_backlog: u32,
    /// Auto-expiry TTL for unconfirmed `rx_pm == 2` observations (us).
    pub rx_pm_ttl_us: u32,
    /// Adaptive `PS_HOLD` backoff ladder (us): `[40ms, 80ms, 160ms]`.
    pub ps_hold_backoff_us: [u32; FWK_PS_HOLD_LEVELS],
    /// 5 GHz RSSI degradation threshold (dBm) for controlled 2.4 GHz fallback.
    pub degrade_rssi_dbm: i32,
    /// 5 GHz retry ratio degradation threshold in permille (`0..=1000`).
    pub degrade_retry_permille: u32,
    /// Confirmation hysteresis window for 5 GHz link degradation fallback (us).
    pub degrade_window_us: u32,
    /// Host TX inflight packet limit during active PS (`2` in Ferro low-latency mode, `MT_PS_TX_LIMIT = 8` in legacy).
    pub ps_tx_inflight_limit: u16,
    /// Maximum concurrent peers allowed in TCF micro-doze (default `8`).
    pub max_concurrent_doze: u16,
}

impl FwkConfig {
    /// Production FerroOS Wi-Fi 7 MLO / PS / WOE configuration (OEM-balanced PS defaults).
    pub const fn default_ferro() -> Self {
        Self {
            flags: FWK_CFG_TCF_ENABLED
                | FWK_CFG_MLO_PS_PAIR
                | FWK_CFG_ALLOW_2G_SETUP
                | FWK_CFG_MLD_DIRECT
                | FWK_CFG_MLO_ENABLED,
            primary_5g_hold_us: 0,
            ps_grace_us: FWK_MLO_PS_GRACE_US,
            tcf_doze_max_us: 36_000,
            tcf_doze_pending_max: 1536,
            tcf_doze_r16_max: 8,
            r16_clean_reset_us: 5_000_000,
            r16_backoff_us: [80_000, 200_000, 500_000, 2_000_000],
            tcf_doze_fill: 6,
            tcf_doze_cap: 3072,
            single_5g_pace_fill: 8,
            single_5g_pace_cap: 4096,
            wake_hold_tcf_us: 0,
            wake_hold_idm_us: 0,
            drain_max_us: super::ps_engine::FWK_PS_WAKE_DRAIN_CAP_US,
            drain_low_backlog: 16,
            rx_pm_ttl_us: 120_000,
            ps_hold_backoff_us: [40_000, 80_000, 160_000],
            degrade_rssi_dbm: -82,
            degrade_retry_permille: 450,
            degrade_window_us: 32_000,
            ps_tx_inflight_limit: 2,
            max_concurrent_doze: 8,
        }
    }

    /// Faithful `FerroOS v6.5.0` legacy preset used strictly by Red->Green proof tests
    /// to reproduce the verified live hardware regressions before comparing against
    /// `Self::default_ferro()`.
    pub const fn legacy_v65_for_test() -> Self {
        Self {
            flags: FWK_CFG_TCF_ENABLED
                | FWK_CFG_MLO_PS_PAIR
                | FWK_CFG_MLO_TCF_DOZE
                | FWK_CFG_ALLOW_2G_SETUP
                | FWK_CFG_MLD_DIRECT
                | FWK_CFG_MLO_ENABLED
                | FWK_CFG_RX_PM_SLEEP_FENCE
                | FWK_CFG_R16_PS_HOLD
                | FWK_CFG_LEGACY_PERMANENT_BREAKER
                | FWK_CFG_LEGACY_FORCE_SLEEP_PENDING
                | FWK_CFG_LEGACY_NO_5G_HYSTERESIS
                | FWK_CFG_LEGACY_HOST_ONLY_PS_HOLD
                | FWK_CFG_LEGACY_UNORDERED_RX_PM,
            primary_5g_hold_us: 0,
            ps_grace_us: 0,
            tcf_doze_max_us: 24_000,
            tcf_doze_pending_max: 2048,
            tcf_doze_r16_max: 8,
            r16_clean_reset_us: 0,
            r16_backoff_us: [80_000, 80_000, 80_000, 80_000],
            tcf_doze_fill: 16,
            tcf_doze_cap: 6144,
            single_5g_pace_fill: 0,
            single_5g_pace_cap: 0,
            wake_hold_tcf_us: 0,
            wake_hold_idm_us: 5_000,
            drain_max_us: 250_000,
            drain_low_backlog: 8,
            rx_pm_ttl_us: 0,
            ps_hold_backoff_us: [100_000, 100_000, 100_000],
            degrade_rssi_dbm: -127,
            degrade_retry_permille: 1000,
            degrade_window_us: 0,
            ps_tx_inflight_limit: FWK_PS_TX_LIMIT,
            max_concurrent_doze: 1,
        }
    }

    #[inline]
    pub const fn has_flag(&self, bit: u32) -> bool {
        (self.flags & bit) != 0
    }

    #[inline]
    pub const fn effective_doze_fill(&self) -> u32 {
        if self.has_flag(FWK_CFG_LEGACY_PERMANENT_BREAKER) {
            clamp_u32(self.tcf_doze_fill, 1, 64)
        } else {
            clamp_u32(self.tcf_doze_fill, 4, 8)
        }
    }

    #[inline]
    pub const fn effective_doze_cap(&self) -> u32 {
        if self.has_flag(FWK_CFG_LEGACY_PERMANENT_BREAKER) {
            clamp_u32(self.tcf_doze_cap, 2048, 16384)
        } else {
            clamp_u32(self.tcf_doze_cap, 2048, 4096)
        }
    }
}

/// Per-link hardware & protocol snapshot captured from `mt7996_sta_link`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkLinkSnap {
    /// Monotonic microsecond timestamp of latest RX-PM observation on this link.
    pub rx_pm_ts_us: u64,
    /// Monotonic microsecond timestamp of latest MCU `PS_SYNC` on this link.
    pub mcu_ps_ts_us: u64,
    /// Bitmask of `FWK_LINK_F_*` flags.
    pub flags: u32,
    /// Hardware WTBL station WCID index.
    pub wcid: u16,
    /// WCID span covered by the last MCU Tag 2 PS bitmap (0 if unknown / Tag 0/1).
    pub ps_span: u16,
    /// Recent TX retry ratio in permille (`0..=1000`).
    pub retry_permille: u16,
    /// Recent ACK/RX RSSI in dBm (e.g. `-55`).
    pub rssi_dbm: i16,
    /// IEEE 802.11be MLD link ID (`0..15`).
    pub link_id: u8,
    /// Radio band index (`0` = 2.4 GHz, `1` = 5 GHz).
    pub band_idx: u8,
    /// Hardware BSS index (`vl->mt76.idx`).
    pub bss_idx: u8,
    /// Bound WOE vport (`0` if unbound, `16..47` if bound).
    pub woe_vport: u8,
    /// Observed RX PM state (`0` unknown, `1` awake, `2` sleep).
    pub rx_pm: u8,
    pub _pad: [u8; 7],
}

impl FwkLinkSnap {
    pub const fn empty() -> Self {
        Self {
            rx_pm_ts_us: 0,
            mcu_ps_ts_us: 0,
            flags: 0,
            wcid: 0,
            ps_span: 0,
            retry_permille: 0,
            rssi_dbm: -50,
            link_id: FWK_LINK_UNSPECIFIED,
            band_idx: 0,
            bss_idx: 0,
            woe_vport: 0,
            rx_pm: FWK_RX_PM_UNKNOWN,
            _pad: [0; 7],
        }
    }

    #[inline]
    pub const fn has_flag(&self, bit: u32) -> bool {
        (self.flags & bit) != 0
    }
}

/// Station, VIF, and MLO topology snapshot passed from kernel C wrappers into Rust.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkStaSnap {
    pub def: FwkLinkSnap,
    pub sec: FwkLinkSnap,
    /// Bitmask of `FWK_STA_F_*` flags.
    pub flags: u32,
    pub sta_link_gen: u32,
    pub vif_link_gen: u32,
    pub vif_beacon_gen: u32,
    pub ser_epoch: u32,
    pub sta_valid_links: u16,
    pub vif_valid_links: u16,
    pub vif_active_links: u16,
    pub peer_mld_links: u16,
    pub tx_released_links: u16,
    pub quiet_links: u16,
    /// Negotiated T2LM disabled link bitmask (`valid & ~(dl[0] & ul[0])`).
    pub neg_ttlm_disabled: u16,
    /// AP-wide advertised T2LM disabled link bitmask (`attlm_stop_links | attlm_hold_links`).
    pub attlm_disabled: u16,
    pub woe_setup_wcid: u16,
    pub fw_mld_idx: u16,
    pub deflink_id: u8,
    pub seclink_id: u8,
    pub woe_setup_id: u8,
    pub fw_mld_link_id: u8,
    pub fw_sec_link_id: u8,
    pub has_sec: u8,
    /// Data-plane WOE direct target link ID (`FWK_LINK_UNSPECIFIED` when unbound).
    /// When equal to `seclink_id` (and `sec.band_idx == FWK_BAND_5G`), WOE1 hardware
    /// direct TX targets the 5 GHz secondary link while control-plane `PEER_MLD_INFO`
    /// remains anchored on `deflink`.
    pub woe_direct_id: u8,
    /// Data-plane WOE direct target radio band (`0 = 2.4 GHz`, `1 = 5 GHz`).
    pub woe_direct_band: u8,
}

impl FwkStaSnap {
    pub const fn empty() -> Self {
        Self {
            def: FwkLinkSnap::empty(),
            sec: FwkLinkSnap::empty(),
            flags: 0,
            sta_link_gen: 0,
            vif_link_gen: 0,
            vif_beacon_gen: 0,
            ser_epoch: 1,
            sta_valid_links: 0,
            vif_valid_links: 0,
            vif_active_links: 0,
            peer_mld_links: 0,
            tx_released_links: 0,
            quiet_links: 0,
            neg_ttlm_disabled: 0,
            attlm_disabled: 0,
            woe_setup_wcid: 0,
            fw_mld_idx: 0,
            deflink_id: FWK_LINK_UNSPECIFIED,
            seclink_id: FWK_LINK_UNSPECIFIED,
            woe_setup_id: FWK_LINK_UNSPECIFIED,
            fw_mld_link_id: FWK_LINK_UNSPECIFIED,
            fw_sec_link_id: FWK_LINK_UNSPECIFIED,
            has_sec: 0,
            woe_direct_id: FWK_LINK_UNSPECIFIED,
            woe_direct_band: 0,
        }
    }

    #[inline]
    pub const fn has_flag(&self, bit: u32) -> bool {
        (self.flags & bit) != 0
    }

    /// True when the active WOE hardware direct vport targets the verified 5 GHz
    /// secondary link (`seclink_id`) while control-plane `PEER_MLD_INFO` remains on
    /// the 2.4 GHz `deflink`.
    #[inline]
    pub const fn direct_is_sec(&self) -> bool {
        self.has_sec != 0
            && self.woe_direct_id < FWK_MAX_MLD_LINKS
            && self.woe_direct_id == self.seclink_id
            && self.seclink_id != self.deflink_id
            && self.sec.band_idx == FWK_BAND_5G
    }

    /// Returns the link snapshot corresponding to the hardware WOE direct target.
    #[inline]
    pub const fn direct_link(&self) -> &FwkLinkSnap {
        if self.direct_is_sec() {
            &self.sec
        } else {
            &self.def
        }
    }
}

/// Hardware NPU epoch, TXQ backlog, and WOESCH pending snapshot.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkHwEpochSnap {
    pub idm_started: u64,
    pub idm_done: u64,
    pub dmad_submitted: u64,
    pub dmad_consumed: u64,
    pub partner_submitted: u64,
    pub partner_consumed: u64,
    pub idm_pending: u32,
    pub txq_backlog: u32,
    pub tcf_pending: u32,
    pub tcf_pending_valid: u8,
    pub tcf_stale: u8,
    pub valid: u8,
    pub _pad: u8,
}

impl FwkHwEpochSnap {
    pub const fn empty() -> Self {
        Self {
            idm_started: 0,
            idm_done: 0,
            dmad_submitted: 0,
            dmad_consumed: 0,
            partner_submitted: 0,
            partner_consumed: 0,
            idm_pending: 0,
            txq_backlog: 0,
            tcf_pending: 0,
            tcf_pending_valid: 0,
            tcf_stale: 0,
            valid: 0,
            _pad: 0,
        }
    }
}

/// Hardware/NPU PS operation emitted by `ps_engine`.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwkPsOp {
    Noop = 0,
    SetDirect = 1,
    SetTcfPace = 2,
    SetIdmFence = 3,
    Revoke = 4,
    QueryTcfPending = 5,
}

/// Concrete action bundle emitted by `ps_engine` to the kernel C shim.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkPsAction {
    pub next_due_us: u64,
    pub ps_hold_until_us: u64,
    pub op: FwkPsOp,
    pub tcf_fill: u32,
    pub tcf_cap: u32,
    pub action_flags: u32,
    pub reason_code: u32,
    pub tx_inflight_limit: u16,
    pub vport: u8,
    pub eram_write_needed: u8,
}

impl FwkPsAction {
    pub const fn noop(vport: u8) -> Self {
        Self {
            next_due_us: 0,
            ps_hold_until_us: 0,
            op: FwkPsOp::Noop,
            tcf_fill: 0,
            tcf_cap: 0,
            action_flags: 0,
            reason_code: FWK_REASON_NONE,
            tx_inflight_limit: 0,
            vport,
            eram_write_needed: 0,
        }
    }

    #[inline]
    pub fn reset_noop(&mut self, vport: u8) {
        self.next_due_us = 0;
        self.ps_hold_until_us = 0;
        self.op = FwkPsOp::Noop;
        self.tcf_fill = 0;
        self.tcf_cap = 0;
        self.action_flags = 0;
        self.reason_code = FWK_REASON_NONE;
        self.tx_inflight_limit = 0;
        self.vport = vport;
        self.eram_write_needed = 0;
    }

    #[inline]
    pub const fn has_flag(&self, bit: u32) -> bool {
        (self.action_flags & bit) != 0
    }
}

/// Explicit L1 SER recovery / detach state machine phase.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FwkSerPhase {
    Running = 0,
    Entering = 1,
    Quiesced = 2,
    DrainingRx = 3,
    ResettingTx = 4,
    Rebinding = 5,
    Resuming = 6,
    Detached = 7,
}

/// Output directive of a `ser_fsm` transition.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkSerAction {
    pub phase: FwkSerPhase,
    pub ser_epoch: u32,
    pub step_flags: u32,
    pub err_code: i32,
}

impl FwkSerAction {
    #[inline]
    pub const fn has_step(&self, bit: u32) -> bool {
        (self.step_flags & bit) != 0
    }
}

/// Pure admission gate evaluation result.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwkAdmissionResult {
    pub errno: i32,
    pub reason: u32,
    pub setup_wcid: u16,
    pub t2lm_disabled_mask: u16,
    pub band_idx: u8,
    pub bss_idx: u8,
    pub admitted: u8,
    pub mark_t2lm_suspended: u8,
}

impl FwkAdmissionResult {
    pub const fn reject(errno: i32, reason: u32) -> Self {
        Self {
            errno,
            reason,
            setup_wcid: 0,
            t2lm_disabled_mask: 0,
            band_idx: 0,
            bss_idx: 0,
            admitted: 0,
            mark_t2lm_suspended: 0,
        }
    }

    pub const fn admit(setup_wcid: u16, band_idx: u8, bss_idx: u8) -> Self {
        Self {
            errno: FWK_OK,
            reason: FWK_ADMIT_OK,
            setup_wcid,
            t2lm_disabled_mask: 0,
            band_idx,
            bss_idx,
            admitted: 1,
            mark_t2lm_suspended: 0,
        }
    }
}

// ---------------------------------------------------------------------------
// Compile-time ABI size and alignment assertions
// ---------------------------------------------------------------------------
const _: () = {
    assert!(size_of::<FwkConfig>() == 108);
    assert!(align_of::<FwkConfig>() == 4);

    assert!(size_of::<FwkLinkSnap>() == 40);
    assert!(align_of::<FwkLinkSnap>() == 8);

    assert!(size_of::<FwkStaSnap>() == 128);
    assert!(align_of::<FwkStaSnap>() == 8);

    assert!(size_of::<FwkHwEpochSnap>() == 64);
    assert!(align_of::<FwkHwEpochSnap>() == 8);

    assert!(size_of::<FwkPsOp>() == 4);
    assert!(align_of::<FwkPsOp>() == 4);

    assert!(size_of::<FwkPsAction>() == 40);
    assert!(align_of::<FwkPsAction>() == 8);

    assert!(size_of::<FwkSerPhase>() == 4);
    assert!(align_of::<FwkSerPhase>() == 4);

    assert!(size_of::<FwkSerAction>() == 16);
    assert!(align_of::<FwkSerAction>() == 4);

    assert!(size_of::<FwkAdmissionResult>() == 16);
    assert!(align_of::<FwkAdmissionResult>() == 4);
};
