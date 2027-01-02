// SPDX-License-Identifier: GPL-2.0-only
//! Pure WOE security, topology, PTK0, dual-link MLO, and T2LM/ATTLM admission gate.
//!
//! Mirrors the invariants of `zte_woe.c` (`mt7996_mld5_vport`, `mt7996_mld5_members`),
//! Patch 280 (`MT_WCID_FLAG_SW_CRYPTO`, `4ADDR`, encap offload), and Patch 287
//! (uniform T2LM + AP-wide ATTLM dormancy protection).

use super::core_types::{
    link_bit, FwkAdmissionResult, FwkConfig, FwkStaSnap, FWK_ADMIT_2G_DISABLED, FWK_ADMIT_4ADDR,
    FWK_ADMIT_BEACON_OR_CSA, FWK_ADMIT_BSSID_MISMATCH, FWK_ADMIT_CHAN_MISMATCH,
    FWK_ADMIT_ELIGIBLE_ONLY, FWK_ADMIT_HW_NOT_READY, FWK_ADMIT_LINK_STATE_INVALID,
    FWK_ADMIT_MLO_DISABLED, FWK_ADMIT_MLO_DISTINCT_BSS_FAIL, FWK_ADMIT_MLO_IDENTITY_MISMATCH,
    FWK_ADMIT_MLO_LINK_GEN_MISMATCH, FWK_ADMIT_MLO_SEC_LINK_INVALID, FWK_ADMIT_NONZERO_KEY_IDX,
    FWK_ADMIT_NOT_TARGET, FWK_ADMIT_NO_ENCAP_OFFLOAD, FWK_ADMIT_NO_PTK, FWK_ADMIT_SW_CRYPTO,
    FWK_ADMIT_T2LM_DORMANT, FWK_ADMIT_TOPOLOGY_INVALID, FWK_BAND_2G, FWK_BAND_5G,
    FWK_CFG_ALLOW_2G_SETUP, FWK_CFG_MLD_DIRECT, FWK_CFG_MLO_ENABLED, FWK_EAGAIN, FWK_EOPNOTSUPP,
    FWK_LINK_F_4ADDR, FWK_LINK_F_BEACON_OK, FWK_LINK_F_BSSID_VALID, FWK_LINK_F_CHAN_MATCH,
    FWK_LINK_F_CSA_ACTIVE, FWK_LINK_F_DISABLED, FWK_LINK_F_EHT_CAP, FWK_LINK_F_HE_CAP,
    FWK_LINK_F_HW_KEY_NONZERO, FWK_LINK_F_MLD_SECURE, FWK_LINK_F_OFFCHANNEL,
    FWK_LINK_F_PEER_ADDR_VALID, FWK_LINK_F_PTK_READY, FWK_LINK_F_STA, FWK_LINK_F_SW_CRYPTO,
    FWK_LINK_F_VALID, FWK_MAX_MLD_LINKS, FWK_STA_F_4ADDR, FWK_STA_F_AUTHORIZED,
    FWK_STA_F_DEFLINK_MATCH, FWK_STA_F_DISTINCT_LINK_ADDRS, FWK_STA_F_ENCAP_OFFLOAD,
    FWK_STA_F_HW_READY, FWK_STA_F_IS_MT7990, FWK_STA_F_MLO, FWK_STA_F_MLO_PENDING,
    FWK_STA_F_NON_MLO_ADDR_MATCH, FWK_STA_F_SEC_BSSID_MATCH, FWK_STA_F_SETUP_BSSID_MATCH,
    FWK_STA_F_SW_CRYPTO, FWK_STA_F_TARGET_ELIGIBLE, FWK_STA_F_VIF_IS_AP, FWK_STA_F_VIF_IS_MLD,
    FWK_STA_F_WME, FWK_WTBL_MAX,
};
use super::mlo_fsm::t2lm_effective_disabled_mask;

/// Pure admission validator for WOE direct hardware forwarding.
pub fn evaluate_admission(cfg: &FwkConfig, sta: &FwkStaSnap) -> FwkAdmissionResult {
    // 1. Hardware, target & AP encap-offload prerequisites.
    if !sta.has_flag(FWK_STA_F_IS_MT7990) || !sta.has_flag(FWK_STA_F_HW_READY) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_HW_NOT_READY);
    }
    if !sta.has_flag(FWK_STA_F_TARGET_ELIGIBLE) || !sta.has_flag(FWK_STA_F_WME) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_NOT_TARGET);
    }
    if !sta.has_flag(FWK_STA_F_VIF_IS_AP) || !sta.has_flag(FWK_STA_F_ENCAP_OFFLOAD) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_NO_ENCAP_OFFLOAD);
    }

    let is_mlo = sta.has_flag(FWK_STA_F_MLO);
    let vif_is_mld = sta.has_flag(FWK_STA_F_VIF_IS_MLD);

    if is_mlo && !cfg.has_flag(FWK_CFG_MLO_ENABLED) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_MLO_DISABLED);
    }

    // 2. Hard security gates (Patch 280): SW_CRYPTO and 4ADDR are unconditionally rejected.
    if sta.has_flag(FWK_STA_F_SW_CRYPTO)
        || sta.def.has_flag(FWK_LINK_F_SW_CRYPTO)
        || (sta.has_sec != 0 && sta.sec.has_flag(FWK_LINK_F_SW_CRYPTO))
    {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_SW_CRYPTO);
    }
    if sta.has_flag(FWK_STA_F_4ADDR)
        || sta.def.has_flag(FWK_LINK_F_4ADDR)
        || (sta.has_sec != 0 && sta.sec.has_flag(FWK_LINK_F_4ADDR))
    {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_4ADDR);
    }

    // 3. Confirmed PTK0 gate (`woe_ptk_ready` + `hw_key_idx == 0`).
    if !sta.def.has_flag(FWK_LINK_F_PTK_READY) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_NO_PTK);
    }
    if sta.def.has_flag(FWK_LINK_F_HW_KEY_NONZERO) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_NONZERO_KEY_IDX);
    }

    // 4. Unified T2LM + ATTLM dormancy gate (Patch 287).
    if is_mlo {
        let t2lm_disabled = t2lm_effective_disabled_mask(
            sta.sta_valid_links,
            sta.neg_ttlm_disabled,
            sta.attlm_disabled,
        );
        if t2lm_disabled != 0 {
            let mut res = FwkAdmissionResult::reject(FWK_EAGAIN, FWK_ADMIT_T2LM_DORMANT);
            res.t2lm_disabled_mask = t2lm_disabled;
            res.mark_t2lm_suspended = u8::from(sta.has_flag(FWK_STA_F_AUTHORIZED));
            return res;
        }
    }

    // 5. Link topology cardinality gate.
    let link_cnt = sta.sta_valid_links.count_ones();
    if vif_is_mld {
        if is_mlo {
            if link_cnt != 1 && link_cnt != 2 {
                return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
            }
        } else if link_cnt != 1 {
            return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
        }
    } else if is_mlo || sta.sta_valid_links != 0 || sta.vif_valid_links != 0 {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
    }

    let id = sta.deflink_id;
    let band = sta.def.band_idx;
    if id >= FWK_MAX_MLD_LINKS || band > 1 {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
    }
    if band == 0 && !cfg.has_flag(FWK_CFG_ALLOW_2G_SETUP) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_2G_DISABLED);
    }

    // Helper: whether an authorized pending MLO STA may receive transient `-EAGAIN`.
    let mlo_may_retry = is_mlo
        && sta.has_flag(FWK_STA_F_AUTHORIZED)
        && sta.has_flag(FWK_STA_F_MLO_PENDING)
        && sta.has_flag(FWK_STA_F_DEFLINK_MATCH)
        && sta.woe_setup_id == id
        && sta.woe_setup_wcid == sta.def.wcid
        && sta.sta_link_gen == sta.vif_link_gen;

    // 6. MLO-specific member, security, fw_mld_idx & link_gen invariants.
    //    When `def` is 2.4 GHz and a verified 5 GHz `sec` partner is ready, prefer
    //    5 GHz hardware WOE1 direct binding while keeping control-plane `PEER_MLD_INFO`
    //    on `deflink`.
    let mut use_sec_5g = false;
    if is_mlo {
        if !vif_is_mld {
            return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
        }
        if sta.sta_link_gen != sta.vif_link_gen {
            return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_MLO_LINK_GEN_MISMATCH);
        }

        let def_bit = link_bit(id);
        let other = sta.seclink_id;
        let is_single = (other >= FWK_MAX_MLD_LINKS || other == id)
            && sta.has_sec == 0
            && sta.sta_valid_links == def_bit;
        let peer_links_ok = if is_single {
            // Single-link MLO: either associated single-link (`peer_mld_links == def_bit`)
            // or dynamic partner-link removal keeping `deflink` setup anchor intact.
            (sta.peer_mld_links & def_bit) == def_bit
                && (sta.peer_mld_links != def_bit || sta.fw_sec_link_id == id)
        } else {
            sta.peer_mld_links == sta.sta_valid_links
        };
        let active_subset = (sta.sta_valid_links & sta.vif_active_links) == sta.sta_valid_links
            && (sta.sta_valid_links & sta.vif_valid_links) == sta.sta_valid_links;
        let setup_identity_ok = sta.has_flag(FWK_STA_F_AUTHORIZED)
            && sta.has_flag(FWK_STA_F_MLO_PENDING)
            && sta.has_flag(FWK_STA_F_DEFLINK_MATCH)
            && active_subset
            && sta.woe_setup_id == id
            && sta.woe_setup_wcid == sta.def.wcid
            && sta.fw_mld_idx == sta.woe_setup_wcid
            && sta.fw_mld_link_id == id
            && peer_links_ok
            && sta.def.has_flag(FWK_LINK_F_MLD_SECURE)
            && sta.def.has_flag(FWK_LINK_F_EHT_CAP)
            && sta.def.has_flag(FWK_LINK_F_HE_CAP)
            && sta.def.has_flag(FWK_LINK_F_PEER_ADDR_VALID);

        if !setup_identity_ok {
            let rc = if mlo_may_retry {
                FWK_EAGAIN
            } else {
                FWK_EOPNOTSUPP
            };
            return FwkAdmissionResult::reject(rc, FWK_ADMIT_MLO_IDENTITY_MISMATCH);
        }

        if !is_single {
            // Dual-link MLO invariants.
            if other >= FWK_MAX_MLD_LINKS
                || other == id
                || sta.has_sec == 0
                || sta.sta_valid_links != (def_bit | link_bit(other))
                || sta.fw_sec_link_id != other
            {
                let rc = if mlo_may_retry {
                    FWK_EAGAIN
                } else {
                    FWK_EOPNOTSUPP
                };
                return FwkAdmissionResult::reject(rc, FWK_ADMIT_MLO_SEC_LINK_INVALID);
            }

            let other_band = band ^ 1;
            let sec = &sta.sec;
            // Hard topology/identity/security checks on `sec` (must always hold).
            let sec_base_ok = sec.wcid != sta.woe_setup_wcid
                && sec.wcid < FWK_WTBL_MAX
                && sec.woe_vport == 0
                && sec.band_idx == other_band
                && sec.link_id == other
                && sec.has_flag(FWK_LINK_F_VALID)
                && sec.has_flag(FWK_LINK_F_STA)
                && !sec.has_flag(FWK_LINK_F_DISABLED)
                && !sec.has_flag(FWK_LINK_F_HW_KEY_NONZERO)
                && sec.has_flag(FWK_LINK_F_EHT_CAP)
                && sec.has_flag(FWK_LINK_F_PEER_ADDR_VALID)
                && sec.has_flag(FWK_LINK_F_BSSID_VALID);

            if !sec_base_ok {
                let rc = if mlo_may_retry {
                    FWK_EAGAIN
                } else {
                    FWK_EOPNOTSUPP
                };
                return FwkAdmissionResult::reject(rc, FWK_ADMIT_MLO_SEC_LINK_INVALID);
            }

            // Distinct BSS rows and distinct link/BSSID addresses.
            if sta.def.bss_idx == sec.bss_idx || !sta.has_flag(FWK_STA_F_DISTINCT_LINK_ADDRS) {
                return FwkAdmissionResult::reject(
                    FWK_EOPNOTSUPP,
                    FWK_ADMIT_MLO_DISTINCT_BSS_FAIL,
                );
            }

            let sec_rf_unavail = sec.has_flag(FWK_LINK_F_OFFCHANNEL)
                || sec.has_flag(FWK_LINK_F_CSA_ACTIVE)
                || !sec.has_flag(FWK_LINK_F_BEACON_OK);
            let sec_ready = sec.has_flag(FWK_LINK_F_MLD_SECURE)
                && sec.has_flag(FWK_LINK_F_PTK_READY)
                && sec.has_flag(FWK_LINK_F_CHAN_MATCH);

            if band == FWK_BAND_2G && other_band == FWK_BAND_5G {
                if !sec_ready || sec_rf_unavail {
                    // Pitfall #6 + Round-1 P1-1:
                    // When a 5 GHz partner link exists yet transiently lacks
                    // PTK0 / MLD_SECURE / CHAN_MATCH (AUTHORIZE race) OR is
                    // temporarily unavailable due to CSA / offchannel / !BEACON_OK,
                    // return -EAGAIN (mlo_may_retry) instead of pinning onto 2.4 GHz
                    // WOE0 (which would both be Blocked by mlo_fsm during CSA/offchannel
                    // and strand the STA on 2.4 GHz after 5 GHz recovers!).
                    // Only true single-link 2.4 GHz STAs (no 5 GHz partner) admit on 2.4 GHz.
                    let rc = if mlo_may_retry {
                        FWK_EAGAIN
                    } else {
                        FWK_EOPNOTSUPP
                    };
                    return FwkAdmissionResult::reject(rc, FWK_ADMIT_MLO_SEC_LINK_INVALID);
                }
                // Pitfall #4: verify 5 GHz VIF setup BSSID sync before binding WOE1!
                if !sta.has_flag(FWK_STA_F_SEC_BSSID_MATCH) {
                    return FwkAdmissionResult::reject(
                        FWK_EOPNOTSUPP,
                        FWK_ADMIT_BSSID_MISMATCH,
                    );
                }
                use_sec_5g = true;
            } else if !sec_ready || sec_rf_unavail {
                // `def` is 5 GHz (`sec` is 2.4 GHz): preserve strict dual-link gate.
                let rc = if mlo_may_retry {
                    FWK_EAGAIN
                } else {
                    FWK_EOPNOTSUPP
                };
                return FwkAdmissionResult::reject(rc, FWK_ADMIT_MLO_SEC_LINK_INVALID);
            }
        }
    } else if vif_is_mld {
        let def_bit = link_bit(id);
        if sta.sta_valid_links != def_bit
            || (sta.vif_active_links & def_bit) == 0
            || (sta.vif_valid_links & def_bit) == 0
        {
            return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
        }
    } else if id != 0 {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_TOPOLOGY_INVALID);
    }

    // 7. Setup link operational state, beacon/CSA, channel & BSSID match checks.
    let def = &sta.def;
    if def.wcid >= FWK_WTBL_MAX
        || def.woe_vport != 0
        || def.link_id != id
        || !def.has_flag(FWK_LINK_F_STA)
        || def.has_flag(FWK_LINK_F_DISABLED)
        || def.has_flag(FWK_LINK_F_OFFCHANNEL)
        || (vif_is_mld && !def.has_flag(FWK_LINK_F_VALID))
        || !def.has_flag(FWK_LINK_F_BSSID_VALID)
    {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_LINK_STATE_INVALID);
    }
    if !is_mlo && !sta.has_flag(FWK_STA_F_NON_MLO_ADDR_MATCH) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_BSSID_MISMATCH);
    }
    if !def.has_flag(FWK_LINK_F_BEACON_OK) || def.has_flag(FWK_LINK_F_CSA_ACTIVE) {
        let rc = if is_mlo
            && sta.has_flag(FWK_STA_F_AUTHORIZED)
            && sta.has_flag(FWK_STA_F_MLO_PENDING)
        {
            FWK_EAGAIN
        } else {
            FWK_EOPNOTSUPP
        };
        return FwkAdmissionResult::reject(rc, FWK_ADMIT_BEACON_OR_CSA);
    }
    if !def.has_flag(FWK_LINK_F_CHAN_MATCH) {
        let rc = if is_mlo
            && sta.has_flag(FWK_STA_F_AUTHORIZED)
            && sta.has_flag(FWK_STA_F_MLO_PENDING)
        {
            FWK_EAGAIN
        } else {
            FWK_EOPNOTSUPP
        };
        return FwkAdmissionResult::reject(rc, FWK_ADMIT_CHAN_MISMATCH);
    }
    if !use_sec_5g && !sta.has_flag(FWK_STA_F_SETUP_BSSID_MATCH) {
        return FwkAdmissionResult::reject(FWK_EOPNOTSUPP, FWK_ADMIT_BSSID_MISMATCH);
    }

    if !cfg.has_flag(FWK_CFG_MLD_DIRECT) {
        return FwkAdmissionResult::reject(FWK_EAGAIN, FWK_ADMIT_ELIGIBLE_ONLY);
    }

    if use_sec_5g {
        return FwkAdmissionResult::admit(sta.sec.wcid, FWK_BAND_5G, sta.sec.bss_idx);
    }

    let setup_wcid = if is_mlo { sta.fw_mld_idx } else { def.wcid };
    FwkAdmissionResult::admit(setup_wcid, band, def.bss_idx)
}

/// Evaluates whether an active WOE vport mapping must be immediately withdrawn
/// upon runtime security, 4-addr, decap-offload, or T2LM/ATTLM changes.
#[inline]
pub const fn should_withdraw_vport(
    sw_crypto: bool,
    four_addr: bool,
    decap_offload_enabled: bool,
    t2lm_disabled_mask: u16,
) -> bool {
    sw_crypto || four_addr || !decap_offload_enabled || t2lm_disabled_mask != 0
}
