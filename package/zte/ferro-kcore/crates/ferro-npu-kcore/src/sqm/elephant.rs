// SPDX-License-Identifier: GPL-2.0-only
//! Time + bytes dual-threshold sustained elephant classifier and Q1 small-packet
//! fast-attack filter for ZX279133 NPU SQM.
//!
//! Eliminates live speedtest false demotion (`elephant_mb=24` firing in `0.53 s`
//! at 360 Mbps + `256 KiB/s` secondary MAC idle chatter):
//! - Default `elephant_mb = 128` (MiB) AND `min_duration_ms = 5_000` (5.0 s).
//! - Contention requires active `Q1`/`Q2` latency-sensitive traffic (`hi_prio_busy`)
//!   OR secondary MAC bandwidth `>= 10%` of link capacity (not `256 KiB/s` chatter).
//! - Preserves `782` small-packet `Q1 <= 512 B` gaming/VoIP fast-attack while
//!   rejecting `Q0` ACK, `Q2` HTTPS, and `Q1 1472 B` bulk UDP false triggers.

use super::{max_u64, ERR_EINVAL, ERR_OK};

/// Default sustained elephant byte threshold in MiB (`128 MiB = 134_217_728 B`).
pub const FNK_ELEPHANT_DEFAULT_MB: u32 = 128;

/// Maximum configurable elephant threshold in MiB (`4 GiB`).
pub const FNK_ELEPHANT_MAX_MB: u32 = 4_096;

/// Default minimum flow age in milliseconds before elephant demotion (`5.0 s`).
pub const FNK_ELEPHANT_DEFAULT_MIN_DURATION_MS: u32 = 5_000;

/// Minimum cooldown between repeated hardware demotions (`5.0 s`, matches patch `727`).
pub const FNK_ELEPHANT_COOLDOWN_MS: u32 = 5_000;

/// Secondary MAC contention threshold as percentage of link downlink capacity (`10%`).
pub const FNK_ELEPHANT_SECONDARY_MAC_PCT: u32 = 10;

/// Fallback downlink capacity in kbps when unconfigured (`500 Mbps`, matches `317`).
pub const FNK_ELEPHANT_FALLBACK_LINK_KBPS: u32 = 500_000;

/// Minimum upload volume for retroactive PCDN/seeding Q7 demotion (`64 MiB`).
pub const FNK_PCDN_UL_MIN_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum average packet size for Q1 real-time gaming/VoIP fast-attack (`782`).
pub const FNK_HI_RT_MAX_PKT_BYTES: u64 = 512;

/// Foreground contention detector thresholds (matching `nf_flow_table_sqm.c`).
pub const FNK_HI_LIGHT_MIN_BPS: u64 = 262_144; // 256 KiB/s
pub const FNK_HI_HEAVY_MIN_BPS: u64 = 2_097_152; // 2 MiB/s
pub const FNK_HI_LIGHT_PPS: u64 = 80;
pub const FNK_HI_LIGHT_RT_PPS: u64 = 25;
pub const FNK_HI_HEAVY_RT_PPS: u64 = 120;
pub const FNK_HI_HOLD_MS: u64 = 1_500;

/// Foreground latency-sensitive contention stage (`enum nf_sqm_hi_stage`).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkHiStage {
    Idle = 0,
    Light = 1,
    Heavy = 2,
}

impl FnkHiStage {
    #[inline]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Light,
            2 => Self::Heavy,
            _ => Self::Idle,
        }
    }
}

/// Input packet/byte accounting sample for the foreground `hi_prio_busy` filter.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkHiSampleInput {
    /// Hardware SQM queue (`0..=7`).
    pub queue: u8,
    /// Classified OAF/DPI category ID (`0` = unclassified).
    pub cat_id: u8,
    /// Classified OAF/DPI application ID (`0` = unclassified).
    pub app_id: u16,
    /// Current `hi_prio_busy` stage (`0..=2`).
    pub current_stage: u8,
    pub _pad: [u8; 3],
    /// Sample packet count.
    pub pkts: u64,
    /// Sample byte count.
    pub bytes: u64,
    /// Accumulated `hi_rt_window_pkts` before this sample.
    pub window_rt_pkts: u64,
}

/// Filtered accounting deltas and fast-attack trigger decision.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkHiSampleResult {
    /// Bytes accepted into `hi_window_bytes` (`0` for Q0, Q3..Q7, or unclassified).
    pub add_window_bytes: u64,
    /// Packets accepted into `hi_window_pkts` (`0` for Q0, Q3..Q7, or unclassified).
    pub add_window_pkts: u64,
    /// Real-time packets accepted into `hi_rt_window_pkts` (ONLY classified Q1 `<= 512 B/pkt`).
    pub add_rt_pkts: u64,
    /// `true` iff small-packet Q1 fast-attack should immediately promote `hi_prio_busy`.
    pub fast_attack: bool,
    pub _pad: [u8; 7],
}

/// 500 ms window evaluation input for `fnk_sqm_hi_eval_stage()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkHiWindowInput {
    pub window_bytes: u64,
    pub window_pkts: u64,
    pub window_rt_pkts: u64,
    /// Window elapsed duration in ms (clamped `>= 250 ms` for normal polls; ignored if `force_attack`).
    pub dt_ms: u32,
    /// Configured downlink rate in kbps (`0` -> 500 Mbps fallback).
    pub link_down_kbps: u32,
    pub force_attack: u8,
    pub _pad: [u8; 7],
}

/// Demotion action returned by `fnk_sqm_eval_elephant()`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FnkElephantAction {
    /// Keep flow on its current queue (no demotion).
    Keep = 0,
    /// Demote sustained bulk download to Q6 (stays Wi-Fi `AC_BE`, zero cascaded leaf PLCR).
    DemoteQ6Bulk = 1,
    /// Retroactive demotion of sustained upload-heavy PCDN/seeding flow to Q7.
    DemoteQ7Pcdn = 2,
}

/// Input snapshot for `fnk_sqm_eval_elephant()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkElephantInput {
    /// Cumulative upload bytes on this flow.
    pub ul_bytes: u64,
    /// Cumulative download bytes on this flow.
    pub dl_bytes: u64,
    /// Elapsed flow lifetime in milliseconds since bind/start.
    pub flow_duration_ms: u64,
    /// Milliseconds elapsed since previous hardware demotion (`u64::MAX` if never demoted).
    pub since_last_demote_ms: u64,
    /// Secondary active MAC bandwidth in bytes/sec (1-second window).
    pub secondary_mac_bytes_ps: u64,
    /// Configured downlink link capacity in kbps (`0` -> 500_000 kbps fallback).
    pub link_down_kbps: u32,
    /// Byte threshold in MiB (`0` = disabled; default `128`).
    pub elephant_mb: u32,
    /// Minimum flow duration in ms (`0` -> defaults to `5_000`).
    pub min_duration_ms: u32,
    /// Current bound hardware queue (`0..=7`).
    pub current_queue: u8,
    /// Current `hi_prio_busy` stage (`0 = Idle`, `1 = Light`, `2 = Heavy`).
    pub hi_prio_stage: u8,
    /// Non-zero if `hi_prio_busy` hold timer is active (`now < hi_busy_until`).
    pub hi_prio_active: u8,
    /// Prior hardware demotion count (`0`, `1`, or `2`).
    pub hw_demoted: u8,
    /// Non-zero if flow has `NF_SQM_F_PINNED` or `NF_SQM_F_EXEMPT`.
    pub is_pinned_or_exempt: u8,
    /// Non-zero if flow is already classified as BT/P2P (`NF_SQM_F_BT`).
    pub is_bt: u8,
    /// Non-zero if an explicit MAC policy (`VIP`/`QUEUE`/`LOW`/`BLOCK`) is active.
    pub has_mac_policy: u8,
    pub _pad: u8,
}

impl FnkElephantInput {
    /// Builds a default uncontended Q4 flow snapshot (`elephant_mb = 128`, `min_duration_ms = 5_000`).
    #[inline]
    pub const fn new_q4(dl_bytes: u64, flow_duration_ms: u64, link_down_kbps: u32) -> Self {
        Self {
            ul_bytes: 0,
            dl_bytes,
            flow_duration_ms,
            since_last_demote_ms: u64::MAX,
            secondary_mac_bytes_ps: 0,
            link_down_kbps,
            elephant_mb: FNK_ELEPHANT_DEFAULT_MB,
            min_duration_ms: FNK_ELEPHANT_DEFAULT_MIN_DURATION_MS,
            current_queue: 4,
            hi_prio_stage: 0,
            hi_prio_active: 0,
            hw_demoted: 0,
            is_pinned_or_exempt: 0,
            is_bt: 0,
            has_mac_policy: 0,
            _pad: 0,
        }
    }
}

/// Classification outcome from `fnk_sqm_eval_elephant()`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FnkElephantDecision {
    pub action: FnkElephantAction,
    pub target_queue: u8,
    pub new_hw_demoted: u8,
    pub contended: bool,
    pub release_probe: bool,
    pub _pad: [u8; 3],
}

/// Filters a flow accounting sample for foreground `hi_prio_busy` detection.
///
/// Enforces:
/// 1. Only verified classified apps (`cat_id != 0 || app_id != 0`, patch `782`).
/// 2. Only `Q1` and `Q2` latency-sensitive traffic (rejects `Q0` ACK/DNS bursts
///    and `Q3..Q7` bulk traffic so they never self-trigger contention).
/// 3. Real-time small-packet fast-attack (`add_rt_pkts` & `fast_attack`) fires
///    STRICTLY for `Q1` with `bytes <= pkts * 512` — rejecting `Q0` ACK, `Q2`
///    HTTPS, and `Q1 1472 B` bulk UDP false triggers!
pub const fn fnk_sqm_hi_sample_filter(sample: &FnkHiSampleInput) -> FnkHiSampleResult {
    let classified = sample.cat_id != 0 || sample.app_id != 0;
    let q = sample.queue & 7;

    if !classified || sample.pkts == 0 || (q != 1 && q != 2) {
        return FnkHiSampleResult {
            add_window_bytes: 0,
            add_window_pkts: 0,
            add_rt_pkts: 0,
            fast_attack: false,
            _pad: [0; 7],
        };
    }

    // Small-packet real-time gaming/VoIP detector: strictly Q1 && avg <= 512 B/pkt.
    let small_q1 = q == 1 && sample.bytes <= sample.pkts.saturating_mul(FNK_HI_RT_MAX_PKT_BYTES);
    let add_rt_pkts = if small_q1 { sample.pkts } else { 0 };
    let new_rt_total = sample.window_rt_pkts.saturating_add(add_rt_pkts);
    let fast_attack = small_q1
        && sample.current_stage < FnkHiStage::Heavy as u8
        && new_rt_total >= FNK_HI_LIGHT_RT_PPS;

    FnkHiSampleResult {
        add_window_bytes: sample.bytes,
        add_window_pkts: sample.pkts,
        add_rt_pkts,
        fast_attack,
        _pad: [0; 7],
    }
}

/// Evaluates the 500 ms foreground window into `FnkHiStage` (`Idle` / `Light` / `Heavy`).
pub const fn fnk_sqm_hi_eval_stage(w: &FnkHiWindowInput) -> FnkHiStage {
    let link_kbps = if w.link_down_kbps == 0 {
        FNK_ELEPHANT_FALLBACK_LINK_KBPS
    } else {
        w.link_down_kbps
    };
    let bw_down_bytes_ps = (link_kbps as u64) * 125;
    let light_bps = max_u64(FNK_HI_LIGHT_MIN_BPS, (bw_down_bytes_ps * 3) / 100);
    let heavy_bps = max_u64(FNK_HI_HEAVY_MIN_BPS, (bw_down_bytes_ps * 20) / 100);

    let (bps_sec, pps_sec, rt_pps_sec) = if w.force_attack != 0 && w.dt_ms < 500 {
        (
            w.window_bytes.saturating_mul(2),
            w.window_pkts.saturating_mul(2),
            w.window_rt_pkts.saturating_mul(2),
        )
    } else {
        let dt = if w.dt_ms < 250 { 250u64 } else { w.dt_ms as u64 };
        (
            w.window_bytes.saturating_mul(1_000) / dt,
            w.window_pkts.saturating_mul(1_000) / dt,
            w.window_rt_pkts.saturating_mul(1_000) / dt,
        )
    };

    if bps_sec >= heavy_bps || rt_pps_sec >= FNK_HI_HEAVY_RT_PPS {
        FnkHiStage::Heavy
    } else if bps_sec >= light_bps
        || pps_sec >= FNK_HI_LIGHT_PPS
        || rt_pps_sec >= FNK_HI_LIGHT_RT_PPS
    {
        FnkHiStage::Light
    } else {
        FnkHiStage::Idle
    }
}

/// Returns `true` iff a secondary active MAC is using `>= 10%` of downlink capacity
/// (replacing the legacy `256 KiB/s` idle-chatter trigger).
#[inline]
pub const fn fnk_sqm_secondary_mac_contended(
    secondary_mac_bytes_ps: u64,
    link_down_kbps: u32,
) -> bool {
    if secondary_mac_bytes_ps == 0 {
        return false;
    }
    let eff_kbps = if link_down_kbps == 0 {
        FNK_ELEPHANT_FALLBACK_LINK_KBPS
    } else {
        link_down_kbps
    };
    // link_bytes_ps = eff_kbps * 1000 / 8 = eff_kbps * 125.
    // secondary_mac_bytes_ps >= 10% of link_bytes_ps <=>
    // secondary_mac_bytes_ps * 100 >= link_bytes_ps * 10.
    let link_bytes_ps = (eff_kbps as u64) * 125;
    secondary_mac_bytes_ps.saturating_mul(100)
        >= link_bytes_ps.saturating_mul(FNK_ELEPHANT_SECONDARY_MAC_PCT as u64)
}

/// Evaluates whether a hardware-offloaded flow qualifies for sustained elephant
/// classification (`Q6`) or upload-heavy PCDN demotion (`Q7`).
///
/// Dual threshold:
/// - Requires BOTH `total_bytes >= elephant_mb MiB` (default `128 MiB`) AND
///   `flow_duration_ms >= min_duration_ms` (default `5_000 ms`).
/// - Requires genuine contention: either active `Q1`/`Q2` latency-sensitive
///   traffic (`hi_prio_active && hi_prio_stage >= Light`, never self-triggered
///   by `Q0..=Q2`) OR secondary MAC bandwidth `>= 10%` of link capacity.
pub const fn fnk_sqm_eval_elephant(input: &FnkElephantInput) -> FnkElephantDecision {
    let q = input.current_queue & 7;
    let keep = FnkElephantDecision {
        action: FnkElephantAction::Keep,
        target_queue: q,
        new_hw_demoted: input.hw_demoted,
        contended: false,
        release_probe: false,
        _pad: [0; 3],
    };

    if input.has_mac_policy != 0
        || input.is_pinned_or_exempt != 0
        || input.hw_demoted >= 2
        || input.elephant_mb == 0
    {
        return keep;
    }

    if input.hw_demoted > 0 && input.since_last_demote_ms < FNK_ELEPHANT_COOLDOWN_MS as u64 {
        return keep;
    }

    let capped_mb = if input.elephant_mb > FNK_ELEPHANT_MAX_MB {
        FNK_ELEPHANT_MAX_MB
    } else {
        input.elephant_mb
    };
    let elephant_bytes = (capped_mb as u64) << 20;
    let min_dur_ms = if input.min_duration_ms == 0 {
        FNK_ELEPHANT_DEFAULT_MIN_DURATION_MS as u64
    } else {
        input.min_duration_ms as u64
    };

    // Contention requires active Q1/Q2 foreground (not self-established by Q0..Q2)
    // OR secondary MAC bandwidth >= 10% of link capacity.
    let hi_contended = q > 2 && input.hi_prio_active != 0 && input.hi_prio_stage >= 1;
    let mac_contended =
        fnk_sqm_secondary_mac_contended(input.secondary_mac_bytes_ps, input.link_down_kbps);
    let contended = hi_contended || mac_contended;

    // Sustained duration gate applies to both elephant and PCDN demotions.
    if input.flow_duration_ms < min_dur_ms {
        return FnkElephantDecision { contended, ..keep };
    }

    let total_bytes = input.ul_bytes.saturating_add(input.dl_bytes);
    let pcdn_min = max_u64(elephant_bytes.saturating_mul(2), FNK_PCDN_UL_MIN_BYTES);

    // Rule 1: Sustained upload-heavy PCDN / seeding -> Q7.
    if q >= 3 && input.ul_bytes >= pcdn_min && input.ul_bytes > input.dl_bytes.saturating_mul(4) {
        return FnkElephantDecision {
            action: FnkElephantAction::DemoteQ7Pcdn,
            target_queue: 7,
            new_hw_demoted: 2,
            contended,
            release_probe: true,
            _pad: [0; 3],
        };
    }

    // Rule 2: Sustained contended bulk flow on Q3..Q5 -> Q6 (retains Wi-Fi AC_BE!).
    if input.hw_demoted == 0
        && q >= 3
        && q < 6
        && input.is_bt == 0
        && total_bytes >= elephant_bytes
        && contended
    {
        let release_probe =
            input.dl_bytes >= elephant_bytes && input.dl_bytes >= input.ul_bytes.saturating_mul(2);
        return FnkElephantDecision {
            action: FnkElephantAction::DemoteQ6Bulk,
            target_queue: 6,
            new_hw_demoted: 1,
            contended: true,
            release_probe,
            _pad: [0; 3],
        };
    }

    FnkElephantDecision { contended, ..keep }
}

/// C-ABI export: filter foreground `hi_prio_busy` sample.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_hi_sample_filter(
    input: *const FnkHiSampleInput,
    out: *mut FnkHiSampleResult,
) -> i32 {
    if input.is_null() || out.is_null() {
        return ERR_EINVAL;
    }
    let inp = unsafe { &*input };
    let res = fnk_sqm_hi_sample_filter(inp);
    unsafe {
        *out = res;
    }
    ERR_OK
}

/// C-ABI export: evaluate sustained elephant classification.
#[no_mangle]
pub extern "C" fn ferro_npu_sqm_eval_elephant(
    input: *const FnkElephantInput,
    out: *mut FnkElephantDecision,
) -> i32 {
    if input.is_null() || out.is_null() {
        return ERR_EINVAL;
    }
    let inp = unsafe { &*input };
    let dec = fnk_sqm_eval_elephant(inp);
    unsafe {
        *out = dec;
    }
    ERR_OK
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    #[test]
    fn speedtest_45mb_in_1s_and_150mb_in_3s_are_not_demoted() {
        // 45 MiB in 1.0 s (typical 360 Mbps speedtest 1s mark), even with Q1 gaming active.
        let mut s1 = FnkElephantInput::new_q4(45 * MIB, 1_000, 360_000);
        s1.hi_prio_active = 1;
        s1.hi_prio_stage = FnkHiStage::Light as u8;
        let d1 = fnk_sqm_eval_elephant(&s1);
        assert_eq!(d1.action, FnkElephantAction::Keep);
        assert_eq!(d1.target_queue, 4);

        // 150 MiB in 3.0 s (> 128 MiB bytes, but < 5.0 s duration gate!) -> NOT demoted.
        let mut s2 = FnkElephantInput::new_q4(150 * MIB, 3_000, 360_000);
        s2.hi_prio_active = 1;
        s2.hi_prio_stage = FnkHiStage::Heavy as u8;
        let d2 = fnk_sqm_eval_elephant(&s2);
        assert_eq!(d2.action, FnkElephantAction::Keep);
        assert_eq!(d2.target_queue, 4);
    }

    #[test]
    fn sustained_130mb_over_6s_with_q1_gaming_is_cleanly_classified() {
        // 130 MiB over 6.0 s WITH active Q1 gaming -> cleanly classified to Q6.
        let mut s = FnkElephantInput::new_q4(130 * MIB, 6_000, 360_000);
        s.hi_prio_active = 1;
        s.hi_prio_stage = FnkHiStage::Light as u8;
        let d = fnk_sqm_eval_elephant(&s);
        assert_eq!(d.action, FnkElephantAction::DemoteQ6Bulk);
        assert_eq!(d.target_queue, 6);
        assert_eq!(d.new_hw_demoted, 1);
        assert!(d.contended);
        assert!(d.release_probe);
    }

    #[test]
    fn secondary_mac_requires_10pct_bw_rejects_256kib_idle_chatter() {
        // 360 Mbps link => 45_000_000 B/s => 10% threshold = 4_500_000 B/s (36 Mbps).
        // Legacy 256 KiB/s (262_144 B/s) idle chatter MUST NOT trigger contention!
        assert!(!fnk_sqm_secondary_mac_contended(262_144, 360_000));
        assert!(!fnk_sqm_secondary_mac_contended(4_499_999, 360_000));
        assert!(fnk_sqm_secondary_mac_contended(4_500_000, 360_000));

        // 130 MiB in 6.0 s with ONLY 256 KiB/s idle chatter on second MAC -> Keep!
        let mut idle = FnkElephantInput::new_q4(130 * MIB, 6_000, 360_000);
        idle.secondary_mac_bytes_ps = 262_144;
        let d_idle = fnk_sqm_eval_elephant(&idle);
        assert_eq!(d_idle.action, FnkElephantAction::Keep);
        assert!(!d_idle.contended);

        // 130 MiB in 6.0 s with 40 Mbps (5_000_000 B/s >= 10%) on second MAC -> DemoteQ6Bulk!
        let mut busy = FnkElephantInput::new_q4(130 * MIB, 6_000, 360_000);
        busy.secondary_mac_bytes_ps = 5_000_000;
        let d_busy = fnk_sqm_eval_elephant(&busy);
        assert_eq!(d_busy.action, FnkElephantAction::DemoteQ6Bulk);
        assert_eq!(d_busy.target_queue, 6);
        assert!(d_busy.contended);
    }

    #[test]
    fn hi_fast_attack_keeps_q1_small_pkts_and_rejects_false_triggers() {
        // 1. Classified Q1 small-packet gaming (120 B/pkt, 30 pkts) => fast_attack!
        let q1_game = FnkHiSampleInput {
            queue: 1,
            cat_id: 2,
            app_id: 1001,
            current_stage: 0,
            _pad: [0; 3],
            pkts: 30,
            bytes: 30 * 120,
            window_rt_pkts: 0,
        };
        let r_game = fnk_sqm_hi_sample_filter(&q1_game);
        assert_eq!(r_game.add_rt_pkts, 30);
        assert!(r_game.fast_attack);

        // 2. Q0 TCP ACK (64 B/pkt, 200 pkts) => REJECTED (never triggers contention).
        let q0_ack = FnkHiSampleInput {
            queue: 0,
            cat_id: 1,
            app_id: 10,
            current_stage: 0,
            _pad: [0; 3],
            pkts: 200,
            bytes: 200 * 64,
            window_rt_pkts: 0,
        };
        let r_q0 = fnk_sqm_hi_sample_filter(&q0_ack);
        assert_eq!(r_q0.add_window_bytes, 0);
        assert_eq!(r_q0.add_window_pkts, 0);
        assert_eq!(r_q0.add_rt_pkts, 0);
        assert!(!r_q0.fast_attack);

        // 3. Q2 HTTPS (100 pkts, 1400 B/pkt) => NO rt_pkts, NO fast_attack!
        let q2_https = FnkHiSampleInput {
            queue: 2,
            cat_id: 3,
            app_id: 443,
            current_stage: 0,
            _pad: [0; 3],
            pkts: 100,
            bytes: 100 * 1400,
            window_rt_pkts: 0,
        };
        let r_q2 = fnk_sqm_hi_sample_filter(&q2_https);
        assert_eq!(r_q2.add_rt_pkts, 0);
        assert!(!r_q2.fast_attack);

        // 4. Q1 1472 B bulk UDP (100 pkts) => NO rt_pkts, NO fast_attack!
        let q1_bulk_udp = FnkHiSampleInput {
            queue: 1,
            cat_id: 2,
            app_id: 2001,
            current_stage: 0,
            _pad: [0; 3],
            pkts: 100,
            bytes: 100 * 1472,
            window_rt_pkts: 0,
        };
        let r_bulk = fnk_sqm_hi_sample_filter(&q1_bulk_udp);
        assert_eq!(r_bulk.add_rt_pkts, 0);
        assert!(!r_bulk.fast_attack);

        // 5. Unclassified Q1 small packets (cat_id=0, app_id=0) => REJECTED (782 gate).
        let q1_unclass = FnkHiSampleInput {
            queue: 1,
            cat_id: 0,
            app_id: 0,
            current_stage: 0,
            _pad: [0; 3],
            pkts: 50,
            bytes: 50 * 100,
            window_rt_pkts: 0,
        };
        let r_unc = fnk_sqm_hi_sample_filter(&q1_unclass);
        assert_eq!(r_unc.add_rt_pkts, 0);
        assert!(!r_unc.fast_attack);
    }

    #[test]
    fn q0_to_q2_flows_are_never_elephant_demoted_and_pcdn_upload_demotes_to_q7() {
        for q in 0..=2u8 {
            let mut s = FnkElephantInput::new_q4(500 * MIB, 20_000, 360_000);
            s.current_queue = q;
            s.secondary_mac_bytes_ps = 10_000_000;
            assert_eq!(fnk_sqm_eval_elephant(&s).action, FnkElephantAction::Keep);
        }

        // Sustained upload-heavy PCDN (> 256 MiB UL, UL > 4*DL, >= 5s) -> Q7.
        let mut pcdn = FnkElephantInput::new_q4(10 * MIB, 10_000, 360_000);
        pcdn.ul_bytes = 300 * MIB;
        let dp = fnk_sqm_eval_elephant(&pcdn);
        assert_eq!(dp.action, FnkElephantAction::DemoteQ7Pcdn);
        assert_eq!(dp.target_queue, 7);
        assert_eq!(dp.new_hw_demoted, 2);

        // Cooldown (< 5s since previous demote) prevents thrashing Q6 -> Q7 immediately.
        let mut cd = pcdn;
        cd.current_queue = 6;
        cd.hw_demoted = 1;
        cd.since_last_demote_ms = 2_000;
        assert_eq!(fnk_sqm_eval_elephant(&cd).action, FnkElephantAction::Keep);
    }

    #[test]
    fn hi_window_stage_transitions_light_and_heavy() {
        let idle = FnkHiWindowInput {
            window_bytes: 50_000,
            window_pkts: 20,
            window_rt_pkts: 5,
            dt_ms: 500,
            link_down_kbps: 360_000,
            force_attack: 0,
            _pad: [0; 7],
        };
        assert_eq!(fnk_sqm_hi_eval_stage(&idle), FnkHiStage::Idle);

        // 15 rt pkts in 500 ms => 30 rt pps >= 25 => Light.
        let mut light = idle;
        light.window_rt_pkts = 15;
        assert_eq!(fnk_sqm_hi_eval_stage(&light), FnkHiStage::Light);

        // 65 rt pkts in 500 ms => 130 rt pps >= 120 => Heavy.
        let mut heavy = idle;
        heavy.window_rt_pkts = 65;
        assert_eq!(fnk_sqm_hi_eval_stage(&heavy), FnkHiStage::Heavy);
    }

    #[test]
    fn forced_eval_only_doubles_when_dt_under_500ms() {
        // Early forced evaluation (dt_ms < 500): 15 rt pkts doubles to 30 rt pps -> Light.
        let early = FnkHiWindowInput {
            window_bytes: 0,
            window_pkts: 15,
            window_rt_pkts: 15,
            dt_ms: 100,
            link_down_kbps: 360_000,
            force_attack: 1,
            _pad: [0; 7],
        };
        assert_eq!(fnk_sqm_hi_eval_stage(&early), FnkHiStage::Light);

        // Late forced evaluation (dt_ms >= 500): 30 rt pkts over 2000 ms is 15 rt pps -> Idle
        // (must NOT double counters to 60 rt pps -> Light!).
        let late = FnkHiWindowInput {
            window_bytes: 0,
            window_pkts: 30,
            window_rt_pkts: 30,
            dt_ms: 2_000,
            link_down_kbps: 360_000,
            force_attack: 1,
            _pad: [0; 7],
        };
        assert_eq!(fnk_sqm_hi_eval_stage(&late), FnkHiStage::Idle);

        // Boundary (dt_ms == 500): 60 rt pkts over 500 ms is 120 rt pps -> Heavy,
        // while 30 rt pkts over 500 ms is 60 rt pps -> Light (not doubled to 120).
        let boundary = FnkHiWindowInput {
            window_bytes: 0,
            window_pkts: 30,
            window_rt_pkts: 30,
            dt_ms: 500,
            link_down_kbps: 360_000,
            force_attack: 1,
            _pad: [0; 7],
        };
        assert_eq!(fnk_sqm_hi_eval_stage(&boundary), FnkHiStage::Light);
    }
}
