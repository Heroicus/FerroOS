// SPDX-License-Identifier: GPL-2.0-only
//! Wi-Fi 7 MLO Link Selection FSM, Primary 5 GHz Anti-Flap Hysteresis,
//! Unified T2LM + ATTLM Safe Mask, and MT7993 Band-Split WCID Allocator.

use super::core_types::{
    elapsed_u64, is_rx_pm_sleep, link_bit, time_before_u64, FwkConfig, FwkLinkSnap, FwkStaSnap,
    FWK_BAND0_WCID_MAX, FWK_BAND0_WCID_MIN, FWK_BAND1_WCID_MAX, FWK_BAND1_WCID_MIN,
    FWK_BAND_2G, FWK_BAND_5G, FWK_CFG_LEGACY_NO_5G_HYSTERESIS, FWK_CFG_LEGACY_UNORDERED_RX_PM,
    FWK_CFG_MLO_PARTNER_PS_GATE, FWK_CFG_MLO_PS_BYPASS, FWK_CFG_MLO_PS_PAIR,
    FWK_CFG_RX_PM_SLEEP_FENCE, FWK_ENOSPC, FWK_LINK_F_CSA_ACTIVE, FWK_LINK_F_DISABLED, FWK_LINK_F_HW_KEY_NONZERO, FWK_LINK_F_MCU_PS, FWK_LINK_F_MLD_SECURE,
    FWK_LINK_F_OFFCHANNEL, FWK_LINK_F_PS_SLEEP_HINT, FWK_LINK_F_PTK_READY, FWK_LINK_F_STA,
    FWK_LINK_F_VALID, FWK_LINK_UNSPECIFIED, FWK_MAX_MLD_LINKS, FWK_OK, FWK_RX_PM_SLEEP,
    FWK_STA_F_AUTHORIZED, FWK_STA_F_DEFLINK_MATCH, FWK_STA_F_MLO, FWK_STA_F_NEG_TTLM_VALID,
    FWK_WTBL_MAX,
};

// ---------------------------------------------------------------------------
// Unified T2LM + ATTLM Safe Mask & Suspend/Resume FSM (Patch 287)
// ---------------------------------------------------------------------------

/// Computes the negotiated T2LM disabled link mask from uniform TID0 downlink/uplink maps.
#[inline]
pub const fn t2lm_neg_disabled_from_maps(
    valid_links: u16,
    dl_tid0: u16,
    ul_tid0: u16,
    ttlm_valid: bool,
) -> u16 {
    if !ttlm_valid {
        return 0;
    }
    let active = dl_tid0 & ul_tid0 & valid_links;
    valid_links & !active
}

/// Validates that all 8 TIDs in both downlink and uplink maps carry identical non-zero masks
/// across `valid_links` (uniform T2LM enforcement).
pub fn t2lm_maps_uniform(dl: &[u16; 8], ul: &[u16; 8], valid_links: u16) -> bool {
    let dl0 = dl[0] & valid_links;
    let ul0 = ul[0] & valid_links;
    if dl0 == 0 || ul0 == 0 {
        return false;
    }
    let mut tid = 1usize;
    while tid < 8 {
        let d = match dl.get(tid) {
            Some(v) => *v & valid_links,
            None => return false,
        };
        let u = match ul.get(tid) {
            Some(v) => *v & valid_links,
            None => return false,
        };
        if d != dl0 || u != ul0 {
            return false;
        }
        tid += 1;
    }
    true
}

/// Unified T2LM + ATTLM effective disabled link mask:
/// `effective_disabled = (neg_ttlm_disabled | (attlm_disabled & valid_links)) & valid_links`.
/// Negotiated T2LM teardown can NEVER clobber active AP-wide ATTLM dormancy.
#[inline]
pub const fn t2lm_effective_disabled_mask(
    valid_links: u16,
    neg_ttlm_disabled: u16,
    attlm_disabled: u16,
) -> u16 {
    (neg_ttlm_disabled | (attlm_disabled & valid_links)) & valid_links
}

/// Per-STA WOE T2LM/ATTLM suspension tracking state.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct T2lmWoeState {
    pub disabled_links: u16,
    pub suspended: u8,
    pub _pad: u8,
}

impl T2lmWoeState {
    pub const fn empty() -> Self {
        Self {
            disabled_links: 0,
            suspended: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.disabled_links = 0;
        self.suspended = 0;
    }
}

/// Directive returned by [`t2lm_evaluate_woe_sync`].
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum T2lmWoeAction {
    /// No WOE state change needed.
    Noop = 0,
    /// Withdraw active WOE vport (if any), cancel retries, and mark suspended.
    SuspendAndWithdraw = 1,
    /// Dormancy ended after suspension: arm immediate `woe_recheck` & queue `woe_rekey_work`.
    ResumeRecheck = 2,
    /// No dormancy and not previously suspended, but active vport exists: run policy recheck.
    PolicyRecheck = 3,
}

/// Evaluates unified T2LM + ATTLM state for an MLO STA, preventing both WOE
/// frame blasts onto dormant links and permanent post-dormancy WOE starvation.
pub fn t2lm_evaluate_woe_sync(
    state: &mut T2lmWoeState,
    is_mlo: bool,
    valid_links: u16,
    neg_ttlm_disabled: u16,
    attlm_disabled: u16,
    had_vport: bool,
    was_pending: bool,
    authorized: bool,
) -> T2lmWoeAction {
    if !is_mlo {
        return T2lmWoeAction::Noop;
    }

    let eff_disabled =
        t2lm_effective_disabled_mask(valid_links, neg_ttlm_disabled, attlm_disabled);
    if eff_disabled != 0 {
        state.disabled_links = eff_disabled;
        if had_vport || was_pending || authorized {
            state.suspended = 1;
        }
        return T2lmWoeAction::SuspendAndWithdraw;
    }

    state.disabled_links = 0;
    if state.suspended != 0 {
        state.suspended = 0;
        if authorized && !had_vport {
            return T2lmWoeAction::ResumeRecheck;
        }
        return T2lmWoeAction::Noop;
    }

    if had_vport {
        T2lmWoeAction::PolicyRecheck
    } else {
        T2lmWoeAction::Noop
    }
}

// ---------------------------------------------------------------------------
// Primary 5 GHz Lock + 32 ms Anti-Flap Hysteresis & WOE Route Evaluation
// ---------------------------------------------------------------------------

/// Per-STA primary 5 GHz anti-flap hysteresis state.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MloLinkHysteresis {
    /// Monotonic timestamp (us) when primary 5 GHz link entered transient sleep.
    pub primary_5g_sleep_since_us: u64,
    /// Monotonic timestamp (us) when 5 GHz link first crossed degradation threshold.
    pub degrade_since_us: u64,
    /// Count of host/WOE 2.4 GHz spillover events prevented during `< 32 ms` hold.
    pub cross_band_spill_prevented: u32,
    /// Count of controlled 2.4 GHz fallback activations after sustained absence/degradation.
    pub fallback_2g_entries: u32,
    pub primary_5g_asleep: u8,
    pub degrade_active: u8,
    pub fallback_2g_active: u8,
    pub _pad: u8,
}

impl MloLinkHysteresis {
    pub const fn empty() -> Self {
        Self {
            primary_5g_sleep_since_us: 0,
            degrade_since_us: 0,
            cross_band_spill_prevented: 0,
            fallback_2g_entries: 0,
            primary_5g_asleep: 0,
            degrade_active: 0,
            fallback_2g_active: 0,
            _pad: 0,
        }
    }

    #[inline]
    pub fn reset(&mut self) {
        self.primary_5g_sleep_since_us = 0;
        self.degrade_since_us = 0;
        self.cross_band_spill_prevented = 0;
        self.fallback_2g_entries = 0;
        self.primary_5g_asleep = 0;
        self.degrade_active = 0;
        self.fallback_2g_active = 0;
    }

    #[inline]
    pub fn reset_timers(&mut self) {
        self.primary_5g_sleep_since_us = 0;
        self.degrade_since_us = 0;
        self.primary_5g_asleep = 0;
        self.degrade_active = 0;
        self.fallback_2g_active = 0;
    }
}

/// Host TX MLO link selection decision.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MloTxLinkDecision {
    pub selected_link_id: u8,
    pub selected_band: u8,
    /// 1 if 5 GHz is transiently asleep `< 32 ms` and host TX stayed locked to 5 GHz.
    pub hold_5g_active: u8,
    /// 1 if controlled 2.4 GHz fallback is active (`>= 32 ms` absence or sustained degradation).
    pub fallback_2g_active: u8,
    /// 1 if a frame spilled onto 2.4 GHz while 5 GHz was transiently asleep `< 32 ms`.
    pub spilled_to_2g: u8,
    pub _pad: [u8; 3],
}

/// WOE direct-path route classification for an MLO STA.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MloWoeRouteState {
    /// Pair/single-link verified and primary awake -> direct WOE TX allowed.
    DirectAwake = 0,
    /// Primary 5 GHz transiently asleep `< 32 ms` while 2.4 GHz is awake:
    /// engage TCF pacing (`fill=8, cap=4096`) to prevent gigabit WOE1 `hw_cross_band` flood.
    Hold5gSingleSleepPace = 1,
    /// Sustained `>= 32 ms` 5 GHz absence or sustained degradation with awake verified 2.4 GHz:
    /// controlled fallback permitted.
    Controlled2gFallback = 2,
    /// Both links asleep; check `pace_allowed` for TCF micro-doze vs IDM fence.
    DualSleep = 3,
    /// Route invalid/restricted/dormant -> IDM fence required.
    Blocked = 4,
}

/// Detailed WOE MLO route evaluation output.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MloWoeRouteEval {
    pub state: MloWoeRouteState,
    /// Monotonic deadline (us) when the 32 ms 5 GHz hold window expires (0 if inactive).
    pub hold_5g_deadline_us: u64,
    /// 1 if verified firmware pair + complete bitmap coverage permits TCF micro-doze.
    pub pace_allowed: u8,
    /// 1 if pair identity/security invariants hold.
    pub pair_valid: u8,
    pub def_asleep: u8,
    pub sec_asleep: u8,
    pub _pad: [u8; 4],
}

/// Evaluates whether a link is effectively asleep, respecting timestamp ordering and
/// the `rx_pm_ttl_us` expiry invariant (unless running in legacy test mode).
#[inline]
pub const fn link_effective_asleep(
    link: &FwkLinkSnap,
    now_us: u64,
    cfg: &FwkConfig,
) -> bool {
    if link.has_flag(FWK_LINK_F_MCU_PS) || link.has_flag(FWK_LINK_F_PS_SLEEP_HINT) {
        return true;
    }
    if !is_rx_pm_sleep(link.rx_pm) {
        return false;
    }
    if cfg.has_flag(FWK_CFG_LEGACY_UNORDERED_RX_PM) {
        return true;
    }
    // QoS-Data `PM=1` (`FWK_RX_PM_SLEEP`) can arrive out-of-order after HW RRO 3.1
    // BA reorder, so it requires explicit `FWK_CFG_RX_PM_SLEEP_FENCE`.
    // 802.11 Null / QoS-Null `PM=1` (`FWK_RX_PM_NULL_SLEEP`) never enters RRO 3.1
    // reorder and is always honored (still bounded by mcu_ps_ts_us + 120 ms TTL).
    if link.rx_pm == FWK_RX_PM_SLEEP && !cfg.has_flag(FWK_CFG_RX_PM_SLEEP_FENCE) {
        return false;
    }
    // Reject CPU0 RX-PM traps older than the latest CPU1 MCU PS_SYNC.
    if link.mcu_ps_ts_us != 0 && time_before_u64(link.rx_pm_ts_us, link.mcu_ps_ts_us) {
        return false;
    }
    // Auto-expire unconfirmed RX PM=2 once TTL elapses (fixes WOE RX bypass phantom sleep).
    if cfg.rx_pm_ttl_us > 0
        && link.rx_pm_ts_us != 0
        && elapsed_u64(now_us, link.rx_pm_ts_us) >= cfg.rx_pm_ttl_us as u64
    {
        return false;
    }
    true
}

#[inline]
const fn link_is_usable(sta: &FwkStaSnap, link: &FwkLinkSnap, blocked_mask: u16) -> bool {
    let id = link.link_id;
    if id >= FWK_MAX_MLD_LINKS {
        return false;
    }
    let bit = link_bit(id);
    if (blocked_mask & bit) != 0 {
        return false;
    }
    if (sta.sta_valid_links & bit) == 0 || (sta.vif_active_links & bit) == 0 {
        return false;
    }
    link.has_flag(FWK_LINK_F_VALID)
        && link.has_flag(FWK_LINK_F_STA)
        && !link.has_flag(FWK_LINK_F_DISABLED)
        && !link.has_flag(FWK_LINK_F_OFFCHANNEL)
        && link.wcid < FWK_WTBL_MAX
}

#[inline]
const fn link_is_degraded(link: &FwkLinkSnap, cfg: &FwkConfig) -> bool {
    (link.rssi_dbm as i32) <= cfg.degrade_rssi_dbm
        || (link.retry_permille as u32) >= cfg.degrade_retry_permille
}

/// Identifies `(primary_5g, secondary_2g)` references if this dual-link STA spans 5 GHz and 2.4 GHz.
#[inline]
fn split_5g_2g<'a>(sta: &'a FwkStaSnap) -> Option<(&'a FwkLinkSnap, &'a FwkLinkSnap)> {
    if sta.has_sec == 0 {
        return None;
    }
    if sta.def.band_idx == FWK_BAND_5G && sta.sec.band_idx == FWK_BAND_2G {
        Some((&sta.def, &sta.sec))
    } else if sta.sec.band_idx == FWK_BAND_5G && sta.def.band_idx == FWK_BAND_2G {
        Some((&sta.sec, &sta.def))
    } else {
        None
    }
}

/// Selects the host TX MLO link with primary 5 GHz lock and `32 ms` anti-flap hysteresis.
///
/// When 5 GHz enters transient sleep (`< cfg.primary_5g_hold_us`) while 2.4 GHz is awake,
/// host TX stays locked to 5 GHz instead of spilling onto 20 MHz 2.4 GHz. Controlled
/// 2.4 GHz fallback activates only after `>= primary_5g_hold_us` 5 GHz absence or sustained
/// link degradation (RSSI/retry beyond threshold for `>= degrade_window_us`).
pub fn mlo_select_tx_link(
    hyst: &mut MloLinkHysteresis,
    cfg: &FwkConfig,
    sta: &FwkStaSnap,
    now_us: u64,
) -> MloTxLinkDecision {
    let def_id = sta.deflink_id;
    let sec_id = sta.seclink_id;

    if def_id >= FWK_MAX_MLD_LINKS
        || sec_id >= FWK_MAX_MLD_LINKS
        || sec_id == def_id
        || sta.has_sec == 0
    {
        hyst.reset_timers();
        return MloTxLinkDecision {
            selected_link_id: def_id,
            selected_band: sta.def.band_idx,
            hold_5g_active: 0,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    }

    let eff_t2lm_disabled = t2lm_effective_disabled_mask(
        sta.sta_valid_links,
        sta.neg_ttlm_disabled,
        sta.attlm_disabled,
    );
    let blocked = sta.tx_released_links | sta.quiet_links | eff_t2lm_disabled;

    let def_ok = link_is_usable(sta, &sta.def, blocked);
    let sec_ok = link_is_usable(sta, &sta.sec, blocked);

    if !sec_ok {
        hyst.reset_timers();
        return MloTxLinkDecision {
            selected_link_id: def_id,
            selected_band: sta.def.band_idx,
            hold_5g_active: 0,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    }
    if !def_ok {
        return MloTxLinkDecision {
            selected_link_id: sec_id,
            selected_band: sta.sec.band_idx,
            hold_5g_active: 0,
            fallback_2g_active: if sta.sec.band_idx == FWK_BAND_2G { 1 } else { 0 },
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    }

    // Legacy v6.5.0 mode: immediate zero-hysteresis flip to whichever link is awake.
    if cfg.has_flag(FWK_CFG_LEGACY_NO_5G_HYSTERESIS) || cfg.primary_5g_hold_us == 0 {
        let def_ps = link_effective_asleep(&sta.def, now_us, cfg);
        let sec_ps = link_effective_asleep(&sta.sec, now_us, cfg);
        let chosen = if def_ps != sec_ps {
            if def_ps {
                &sta.sec
            } else {
                &sta.def
            }
        } else if def_ps {
            &sta.def
        } else if sta.sec.band_idx > sta.def.band_idx {
            &sta.sec
        } else {
            &sta.def
        };
        let spilled = if let Some((l5, _l2)) = split_5g_2g(sta) {
            u8::from(chosen.band_idx == FWK_BAND_2G && link_effective_asleep(l5, now_us, cfg))
        } else {
            0
        };
        return MloTxLinkDecision {
            selected_link_id: chosen.link_id,
            selected_band: chosen.band_idx,
            hold_5g_active: 0,
            fallback_2g_active: u8::from(chosen.band_idx == FWK_BAND_2G),
            spilled_to_2g: spilled,
            _pad: [0; 3],
        };
    }

    // Ferro mode with primary 5 GHz lock & 32 ms anti-flap hysteresis.
    let Some((link5, link2)) = split_5g_2g(sta) else {
        let def_ps = link_effective_asleep(&sta.def, now_us, cfg);
        let sec_ps = link_effective_asleep(&sta.sec, now_us, cfg);
        let chosen = if def_ps && !sec_ps {
            &sta.sec
        } else if !def_ps && sec_ps {
            &sta.def
        } else if sta.sec.band_idx > sta.def.band_idx {
            &sta.sec
        } else {
            &sta.def
        };
        return MloTxLinkDecision {
            selected_link_id: chosen.link_id,
            selected_band: chosen.band_idx,
            hold_5g_active: 0,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    };

    let ps5 = link_effective_asleep(link5, now_us, cfg);
    let ps2 = link_effective_asleep(link2, now_us, cfg);

    if !ps5 {
        // 5 GHz is awake: clear transient sleep timer.
        hyst.primary_5g_asleep = 0;
        hyst.primary_5g_sleep_since_us = 0;

        // Check severe sustained 5 GHz degradation with hysteresis window.
        if !ps2 && link_is_degraded(link5, cfg) && !link_is_degraded(link2, cfg) {
            if hyst.degrade_active == 0 {
                hyst.degrade_active = 1;
                hyst.degrade_since_us = now_us;
            }
            if elapsed_u64(now_us, hyst.degrade_since_us) >= cfg.degrade_window_us as u64 {
                if hyst.fallback_2g_active == 0 {
                    hyst.fallback_2g_active = 1;
                    hyst.fallback_2g_entries = hyst.fallback_2g_entries.saturating_add(1);
                }
                return MloTxLinkDecision {
                    selected_link_id: link2.link_id,
                    selected_band: FWK_BAND_2G,
                    hold_5g_active: 0,
                    fallback_2g_active: 1,
                    spilled_to_2g: 0,
                    _pad: [0; 3],
                };
            }
        } else {
            hyst.degrade_active = 0;
            hyst.degrade_since_us = 0;
            hyst.fallback_2g_active = 0;
        }

        return MloTxLinkDecision {
            selected_link_id: link5.link_id,
            selected_band: FWK_BAND_5G,
            hold_5g_active: 0,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    }

    // 5 GHz is asleep.
    hyst.degrade_active = 0;
    hyst.degrade_since_us = 0;

    if ps2 {
        // Both links asleep: stay anchored on 5 GHz primary.
        hyst.fallback_2g_active = 0;
        if hyst.primary_5g_asleep == 0 {
            hyst.primary_5g_asleep = 1;
            hyst.primary_5g_sleep_since_us = now_us;
        }
        return MloTxLinkDecision {
            selected_link_id: link5.link_id,
            selected_band: FWK_BAND_5G,
            hold_5g_active: 0,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    }

    // 5 GHz asleep while 2.4 GHz is awake: enforce 32 ms primary-5G hold window.
    if hyst.primary_5g_asleep == 0 {
        hyst.primary_5g_asleep = 1;
        hyst.primary_5g_sleep_since_us = now_us;
    }

    let absent_us = elapsed_u64(now_us, hyst.primary_5g_sleep_since_us);
    if absent_us < cfg.primary_5g_hold_us as u64 {
        hyst.fallback_2g_active = 0;
        hyst.cross_band_spill_prevented = hyst.cross_band_spill_prevented.saturating_add(1);
        return MloTxLinkDecision {
            selected_link_id: link5.link_id,
            selected_band: FWK_BAND_5G,
            hold_5g_active: 1,
            fallback_2g_active: 0,
            spilled_to_2g: 0,
            _pad: [0; 3],
        };
    }

    // Sustained >= 32 ms 5 GHz absence: controlled 2.4 GHz fallback.
    if hyst.fallback_2g_active == 0 {
        hyst.fallback_2g_active = 1;
        hyst.fallback_2g_entries = hyst.fallback_2g_entries.saturating_add(1);
    }
    MloTxLinkDecision {
        selected_link_id: link2.link_id,
        selected_band: FWK_BAND_2G,
        hold_5g_active: 0,
        fallback_2g_active: 1,
        spilled_to_2g: 0,
        _pad: [0; 3],
    }
}

/// Evaluates whether the MLO pair identity and security invariants allow direct/paced WOE TX,
/// and classifies the route into `DirectAwake`, `Hold5gSingleSleepPace`, `Controlled2gFallback`,
/// `DualSleep`, or `Blocked`.
pub fn mlo_evaluate_woe_route(
    hyst: &mut MloLinkHysteresis,
    cfg: &FwkConfig,
    sta: &FwkStaSnap,
    setup_sleep_hint: bool,
    now_us: u64,
) -> MloWoeRouteEval {
    let mut out = MloWoeRouteEval {
        state: MloWoeRouteState::Blocked,
        hold_5g_deadline_us: 0,
        pace_allowed: 0,
        pair_valid: 0,
        def_asleep: 0,
        sec_asleep: 0,
        _pad: [0; 4],
    };

    if !sta.has_flag(FWK_STA_F_MLO) || sta.deflink_id >= FWK_MAX_MLD_LINKS {
        return out;
    }

    let setup_id = sta.deflink_id;
    let sec_id = sta.seclink_id;
    let eff_t2lm_disabled = t2lm_effective_disabled_mask(
        sta.sta_valid_links,
        sta.neg_ttlm_disabled,
        sta.attlm_disabled,
    );
    if eff_t2lm_disabled != 0 {
        return out;
    }

    let bypass = cfg.has_flag(FWK_CFG_MLO_PS_BYPASS);
    let def_sleep = if bypass {
        false
    } else {
        setup_sleep_hint || link_effective_asleep(&sta.def, now_us, cfg)
    };
    out.def_asleep = u8::from(def_sleep);

    let def = &sta.def;
    let def_bit = link_bit(setup_id);
    // Single-link MLO STA (including post-partner-removal fallback to 2.4 GHz deflink).
    let single_link = (sec_id >= FWK_MAX_MLD_LINKS || sec_id == setup_id || sta.has_sec == 0)
        && sta.sta_valid_links == def_bit;
    let peer_links_ok = if single_link {
        (sta.peer_mld_links & def_bit) == def_bit
    } else {
        sta.peer_mld_links == sta.sta_valid_links
    };
    let def_valid = def.has_flag(FWK_LINK_F_STA)
        && def.has_flag(FWK_LINK_F_VALID)
        && def.link_id == setup_id
        && def.wcid < FWK_WTBL_MAX
        && !def.has_flag(FWK_LINK_F_HW_KEY_NONZERO)
        && !def.has_flag(FWK_LINK_F_DISABLED)
        && !def.has_flag(FWK_LINK_F_OFFCHANNEL)
        && !def.has_flag(FWK_LINK_F_CSA_ACTIVE)
        && def.has_flag(FWK_LINK_F_MLD_SECURE)
        && def.has_flag(FWK_LINK_F_PTK_READY)
        && sta.has_flag(FWK_STA_F_AUTHORIZED)
        && sta.has_flag(FWK_STA_F_DEFLINK_MATCH)
        && sta.sta_link_gen == sta.vif_link_gen
        && sta.quiet_links == 0
        && !sta.has_flag(FWK_STA_F_NEG_TTLM_VALID)
        && (sta.tx_released_links & def_bit) == 0
        && sta.woe_setup_id == setup_id
        && sta.woe_setup_wcid == def.wcid
        && sta.fw_mld_idx == def.wcid
        && sta.fw_mld_link_id == setup_id
        && peer_links_ok;

    if single_link {
        out.state = if def_valid && !def_sleep {
            MloWoeRouteState::DirectAwake
        } else {
            MloWoeRouteState::Blocked
        };
        return out;
    }

    if !def_valid || sec_id >= FWK_MAX_MLD_LINKS || sec_id == setup_id || sta.has_sec == 0 {
        return out;
    }

    // Validate partner link invariants (`zte_woe.c:mt7996_mlo_route_ready`).
    let sec = &sta.sec;
    let pair_mask = def_bit | link_bit(sec_id);
    let sec_valid = sec.has_flag(FWK_LINK_F_STA)
        && sec.has_flag(FWK_LINK_F_VALID)
        && sec.link_id == sec_id
        && sec.wcid < FWK_WTBL_MAX
        && sec.woe_vport == 0
        && sta.fw_sec_link_id == sec_id
        && sec.band_idx == (def.band_idx ^ 1)
        && !sec.has_flag(FWK_LINK_F_HW_KEY_NONZERO)
        && !sec.has_flag(FWK_LINK_F_DISABLED)
        && !sec.has_flag(FWK_LINK_F_OFFCHANNEL)
        && !sec.has_flag(FWK_LINK_F_CSA_ACTIVE)
        && sec.has_flag(FWK_LINK_F_MLD_SECURE)
        && sec.has_flag(FWK_LINK_F_PTK_READY)
        && sta.sta_valid_links == pair_mask
        && (sta.tx_released_links & pair_mask) == 0;
    if !sec_valid {
        return out;
    }

    let sec_sleep = if bypass {
        false
    } else {
        link_effective_asleep(sec, now_us, cfg)
    };
    out.sec_asleep = u8::from(sec_sleep);

    if cfg.has_flag(FWK_CFG_MLO_PARTNER_PS_GATE) {
        out.state = if !def_sleep && !sec_sleep {
            MloWoeRouteState::DirectAwake
        } else {
            MloWoeRouteState::Blocked
        };
        return out;
    }

    let pair_mask = link_bit(setup_id) | link_bit(sec_id);
    let pair = cfg.has_flag(FWK_CFG_MLO_PS_PAIR)
        && def.ps_span > sec.wcid
        && sec.ps_span > def.wcid
        && (sta.tx_released_links & pair_mask) == 0
        && sec.woe_vport == 0
        && !sta.has_flag(FWK_STA_F_NEG_TTLM_VALID)
        && sta.quiet_links == 0
        && sta.has_flag(FWK_STA_F_AUTHORIZED)
        && sta.has_flag(FWK_STA_F_DEFLINK_MATCH)
        && sta.sta_link_gen == sta.vif_link_gen
        && sta.woe_setup_id == setup_id
        && sta.woe_setup_wcid == def.wcid
        && sta.fw_mld_idx == def.wcid
        && sta.fw_mld_link_id == setup_id
        && sta.fw_sec_link_id == sec_id
        && sta.sta_valid_links == pair_mask
        && sta.peer_mld_links == pair_mask
        && def.has_flag(FWK_LINK_F_VALID)
        && def.link_id == setup_id
        && !def.has_flag(FWK_LINK_F_DISABLED)
        && !def.has_flag(FWK_LINK_F_OFFCHANNEL)
        && !def.has_flag(FWK_LINK_F_HW_KEY_NONZERO)
        && def.has_flag(FWK_LINK_F_PTK_READY)
        && def.has_flag(FWK_LINK_F_MLD_SECURE);

    out.pair_valid = u8::from(pair);

    // P0-A Pitfall #2 & #3 + Round-1 P1-3:
    // Use the 5 GHz `sec` link as the primary PS predicate BOTH when WOE1 is already
    // bound to `sec` (`sta.direct_is_sec()`) AND during unbound pre-admission retry /
    // recheck (`def.woe_vport == 0 && woe_direct_id == UNSPECIFIED && def=2.4G && sec=5G`).
    // - 5 GHz direct awake -> DirectAwake even if 2.4 GHz `def` is asleep (and even
    //   when `pair == false`), so 2.4G sleep never blocks 5G WOE1 admission/upgrade!
    // - 5 GHz direct asleep & 2.4 GHz awake -> Hold5gSingleSleepPace (< hold_us) or
    //   Controlled2gFallback (`pace_allowed = 0`), which keeps bound WOE1 IDM-fenced
    //   and prevents unbound pre-admit recheck from spinning `woe_rekey_work`!
    let pre_admit_5g_sec = sta.def.woe_vport == 0
        && sta.woe_direct_id == FWK_LINK_UNSPECIFIED
        && sta.has_sec != 0
        && sta.seclink_id < FWK_MAX_MLD_LINKS
        && sta.seclink_id != sta.deflink_id
        && sta.def.band_idx == FWK_BAND_2G
        && sta.sec.band_idx == FWK_BAND_5G;
    if sta.direct_is_sec() || pre_admit_5g_sec {
        if !sec_sleep {
            hyst.primary_5g_asleep = 0;
            hyst.primary_5g_sleep_since_us = 0;
            hyst.fallback_2g_active = 0;
            out.state = MloWoeRouteState::DirectAwake;
            return out;
        }
        if def_sleep {
            // Both 5 GHz direct and 2.4 GHz partner asleep.
            if !pair {
                return out;
            }
            if def.ps_span > def.wcid && sec.ps_span > sec.wcid {
                out.pace_allowed = 1;
            }
            hyst.primary_5g_asleep = 0;
            hyst.primary_5g_sleep_since_us = 0;
            hyst.fallback_2g_active = 0;
            out.state = MloWoeRouteState::DualSleep;
            return out;
        }
        // 5 GHz direct (`sec`) asleep while 2.4 GHz partner (`def`) is awake.
        if hyst.primary_5g_asleep == 0 {
            hyst.primary_5g_asleep = 1;
            hyst.primary_5g_sleep_since_us = now_us;
        }
        let absent_us = elapsed_u64(now_us, hyst.primary_5g_sleep_since_us);
        if pair
            && !cfg.has_flag(FWK_CFG_LEGACY_NO_5G_HYSTERESIS)
            && cfg.primary_5g_hold_us > 0
            && absent_us < cfg.primary_5g_hold_us as u64
        {
            hyst.cross_band_spill_prevented = hyst.cross_band_spill_prevented.saturating_add(1);
            out.state = MloWoeRouteState::Hold5gSingleSleepPace;
            out.hold_5g_deadline_us = hyst
                .primary_5g_sleep_since_us
                .wrapping_add(cfg.primary_5g_hold_us as u64);
            return out;
        }
        if hyst.fallback_2g_active == 0 {
            hyst.fallback_2g_active = 1;
            hyst.fallback_2g_entries = hyst.fallback_2g_entries.saturating_add(1);
        }
        out.state = MloWoeRouteState::Controlled2gFallback;
        return out;
    }

    // Legacy / Xiaomi (`def` is the direct link): preserve exact existing behavior.
    // If primary 5 GHz is awake (both awake, or only 2.4 GHz sleeping): direct WOE awake.
    if !def_sleep {
        // Also check if 5 GHz is the secondary link and asleep.
        if let Some((link5, _link2)) = split_5g_2g(sta) {
            let ps5 = if link5.link_id == def.link_id {
                def_sleep
            } else {
                sec_sleep
            };
            if !ps5 {
                hyst.primary_5g_asleep = 0;
                hyst.primary_5g_sleep_since_us = 0;
                hyst.fallback_2g_active = 0;
                out.state = MloWoeRouteState::DirectAwake;
                return out;
            }
        } else {
            out.state = MloWoeRouteState::DirectAwake;
            return out;
        }
    }

    if !pair {
        return out;
    }

    // Both links asleep -> DualSleep with TCF micro-doze eligibility.
    if def_sleep && sec_sleep {
        if def.ps_span > def.wcid && sec.ps_span > sec.wcid {
            out.pace_allowed = 1;
        }
        out.state = MloWoeRouteState::DualSleep;
        return out;
    }

    // Asymmetric sleep: one link awake, one link asleep.
    // Legacy v6.5.0 bug: immediately returned DirectAwake whenever 2.4 GHz stayed awake,
    // causing gigabit WOE1 to blast 100K+ hw_cross_band packets onto 2.4 GHz.
    if cfg.has_flag(FWK_CFG_LEGACY_NO_5G_HYSTERESIS) || cfg.primary_5g_hold_us == 0 {
        out.state = MloWoeRouteState::DirectAwake;
        return out;
    }

    // Ferro fix: check whether 5 GHz is the sleeping link while 2.4 GHz is awake.
    if let Some((link5, _link2)) = split_5g_2g(sta) {
        let ps5 = if link5.link_id == def.link_id {
            def_sleep
        } else {
            sec_sleep
        };
        if ps5 {
            if hyst.primary_5g_asleep == 0 {
                hyst.primary_5g_asleep = 1;
                hyst.primary_5g_sleep_since_us = now_us;
            }
            let absent_us = elapsed_u64(now_us, hyst.primary_5g_sleep_since_us);
            if absent_us < cfg.primary_5g_hold_us as u64 {
                hyst.fallback_2g_active = 0;
                hyst.cross_band_spill_prevented =
                    hyst.cross_band_spill_prevented.saturating_add(1);
                out.state = MloWoeRouteState::Hold5gSingleSleepPace;
                out.hold_5g_deadline_us = hyst
                    .primary_5g_sleep_since_us
                    .wrapping_add(cfg.primary_5g_hold_us as u64);
                out.pace_allowed = 1;
                return out;
            }
            if hyst.fallback_2g_active == 0 {
                hyst.fallback_2g_active = 1;
                hyst.fallback_2g_entries = hyst.fallback_2g_entries.saturating_add(1);
            }
            out.state = MloWoeRouteState::Controlled2gFallback;
            return out;
        }
    }

    out.state = MloWoeRouteState::DirectAwake;
    out
}

// ---------------------------------------------------------------------------
// MT7993 Band-Split WCID Allocator (Patch 283)
// ---------------------------------------------------------------------------

/// Result of band-split WCID allocation.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WcidAllocResult {
    /// `0` on success, `-ENOSPC` if no WCID is available.
    pub errno: i32,
    /// Allocated station WCID index (`1..limit`), or `0` on error.
    pub wcid: u16,
    /// `1` if fallback to the full `1..limit` pool was used (e.g. `limit <= 128` or pool full).
    pub fallback_used: u8,
    pub _pad: u8,
}

/// Scans `[start, end)` in a `u32` bitmap, allocates the lowest free bit, and returns it.
fn bitmap_alloc_range(mask: &mut [u32], start: u16, end: u16) -> Option<u16> {
    if start >= end {
        return None;
    }
    let max_bits = mask.len().saturating_mul(32);
    let eff_end = if (end as usize) > max_bits {
        max_bits
    } else {
        end as usize
    };
    let mut idx = start as usize;
    while idx < eff_end {
        let word_idx = idx / 32;
        let bit_idx = idx % 32;
        let word = match mask.get_mut(word_idx) {
            Some(w) => w,
            None => return None,
        };
        let bit_mask = 1u32 << bit_idx;
        if (*word & bit_mask) == 0 {
            *word |= bit_mask;
            return Some(idx as u16);
        }
        idx += 1;
    }
    None
}

/// Explicit MT7993 band-split WCID allocator (Patch 283):
/// - Band 0 (2.4 GHz): dedicated pool `1..=min(127, limit - 1)`
/// - Band 1 (5 GHz): dedicated pool `128..=min(254, limit - 1)` when `limit > 128`
/// - Falls back to `1..limit` with `fallback_used = 1` if `limit <= 128` (for Band 1)
///   or if the dedicated band pool is exhausted.
pub fn wcid_alloc_band_split(mask: &mut [u32], band_idx: u8, limit: u16) -> WcidAllocResult {
    let max_bits = mask.len().saturating_mul(32);
    let eff_limit = if (limit as usize) > max_bits {
        if max_bits > u16::MAX as usize {
            u16::MAX
        } else {
            max_bits as u16
        }
    } else {
        limit
    };

    if eff_limit <= FWK_BAND0_WCID_MIN {
        return WcidAllocResult {
            errno: FWK_ENOSPC,
            wcid: 0,
            fallback_used: 0,
            _pad: 0,
        };
    }

    if band_idx != FWK_BAND_2G {
        // Band 1 (5 GHz): dedicated pool 128..min(255, eff_limit) = 128..=min(254, eff_limit-1).
        if eff_limit > FWK_BAND1_WCID_MIN {
            let b1_end = if eff_limit < FWK_BAND1_WCID_MAX + 1 {
                eff_limit
            } else {
                FWK_BAND1_WCID_MAX + 1
            };
            if let Some(wcid) = bitmap_alloc_range(mask, FWK_BAND1_WCID_MIN, b1_end) {
                return WcidAllocResult {
                    errno: FWK_OK,
                    wcid,
                    fallback_used: 0,
                    _pad: 0,
                };
            }
        }
        // Fallback when limit <= 128 or Band 1 dedicated pool is exhausted.
        if let Some(wcid) = bitmap_alloc_range(mask, FWK_BAND0_WCID_MIN, eff_limit) {
            return WcidAllocResult {
                errno: FWK_OK,
                wcid,
                fallback_used: 1,
                _pad: 0,
            };
        }
    } else {
        // Band 0 (2.4 GHz): dedicated pool 1..min(128, eff_limit) = 1..=min(127, eff_limit-1).
        let b0_end = if eff_limit < FWK_BAND0_WCID_MAX + 1 {
            eff_limit
        } else {
            FWK_BAND0_WCID_MAX + 1
        };
        if let Some(wcid) = bitmap_alloc_range(mask, FWK_BAND0_WCID_MIN, b0_end) {
            return WcidAllocResult {
                errno: FWK_OK,
                wcid,
                fallback_used: 0,
                _pad: 0,
            };
        }
        // Fallback if Band 0 dedicated pool is exhausted.
        if let Some(wcid) = bitmap_alloc_range(mask, FWK_BAND0_WCID_MIN, eff_limit) {
            return WcidAllocResult {
                errno: FWK_OK,
                wcid,
                fallback_used: 1,
                _pad: 0,
            };
        }
    }

    WcidAllocResult {
        errno: FWK_ENOSPC,
        wcid: 0,
        fallback_used: 0,
        _pad: 0,
    }
}

/// Releases a previously allocated WCID index in `mask` (bounds-checked, never panics).
pub fn wcid_free(mask: &mut [u32], wcid: u16) -> bool {
    if wcid == 0 {
        return false;
    }
    let idx = wcid as usize;
    let word_idx = idx / 32;
    let bit_idx = idx % 32;
    if let Some(word) = mask.get_mut(word_idx) {
        let bit_mask = 1u32 << bit_idx;
        let was_set = (*word & bit_mask) != 0;
        *word &= !bit_mask;
        was_set
    } else {
        false
    }
}

/// Checks whether a WCID bit is currently allocated in `mask`.
#[inline]
pub fn wcid_is_used(mask: &[u32], wcid: u16) -> bool {
    let idx = wcid as usize;
    let word_idx = idx / 32;
    let bit_idx = idx % 32;
    match mask.get(word_idx) {
        Some(word) => (*word & (1u32 << bit_idx)) != 0,
        None => false,
    }
}
