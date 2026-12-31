// SPDX-License-Identifier: GPL-2.0-only
//! Datapath & Control-Plane Facade for `ferro-wifi-kcore`.
//!
//! Re-exports the six Wave 2A-2 engines:
//! - [`tx_ring`]: O(1) per-band token router, `hw_cross_band`, 128-entry `free_batch`,
//!   `cpu_dmad_pending`, dynamic host TX batch budget, TXD/DMAD encoders.
//! - [`rro_rx`]: 64-entry MLO TA->MLD alias table, 16B `0x574f4552` RX tag validator +
//!   EAPOL `0x888e` blacklist, `rxdmad_c` parser/filters, `r24` classifier, EMI DIDX/CIDX
//!   wrap math, multi-frag trap reassembly validator, RRO BA session ID tracking.
//! - [`mru_policy`]: Exact replacement of `zte_mru.c` (64-BSS bitmask, SER replay, 16B PP cmd).
//! - [`ba_scheduler`]: MLO `def_wcid`, WMM TID `{0,1,4,5}` 1s rate limiter,
//!   `PKT_TYPE_SDO_EVENT` parser, SDO Auto-BA / BAR retry / post-CAC EDCCA descriptors.
//! - [`ctrl_policy`]: `oem_red_en = false` default, EHT160 MCS12/13 quarter-dB backoff,
//!   dense-STA DL-OFDMA & `STA_REC_MURU` gate, VHT `<= 80 MHz` 7991B A-MSDU cap, RED token pools.
//! - [`telemetry`]: `v7_drop[8]` histogram + overflow, `v7_s3_r16`, per-link retries/failed/ACK-RSSI
//!   EWMA, 250 ms wrap-safe WTBL poll throttle, TXS underflow guard.
//!
//! Strict `#![no_std]` kernel module: `core` only in production code.

pub use crate::ba_scheduler;
pub use crate::ctrl_policy;
pub use crate::mru_policy;
pub use crate::rro_rx;
pub use crate::telemetry;
pub use crate::tx_ring;

pub use crate::ba_scheduler::{
    build_bar_retry_cmd, build_edcca_band_descriptor, build_sdo_auto_ba_cmd,
    parse_sdo_ba_triggers, resolve_def_wcid, select_next_wmm_ba_tid, txs_ba_trigger_tid,
    BaCheckRequest, BaEdccaPolicy, BaRateLimiterTable, BaScheduleDecision, EdccaBandDescriptor,
    SdoBaTrigger, SdoParseSummary, BA_RATE_LIMIT_US, PKT_TYPE_SDO_EVENT, WCID_NONE,
    WMM_BA_ALL_TIDS,
};
pub use crate::ctrl_policy::{
    apply_eht160_mcs12_13_backoff, build_oem_mlo_config_cmd, clamp_eht160_backoff_qdb,
    compute_sta_amsdu_policy, effective_rts_threshold, evaluate_sta_muru_tlv, get_red_tokens,
    is_sta_muru_push_eligible, recommend_dense_sta_ofdma, BackoffUpdateAction, CtrlPolicyConfig,
    OfdmaTransitionAction, RadioBand, RedTokenPools, StaAmsduInput, StaAmsduPolicy, StaBandwidth,
    StaMuruDecision, StaMuruInput,
};
pub use crate::mru_policy::{
    build_pp_mru_cmd, build_pp_punct_cmd, validate_pp_mcu_reply, MruHwEnv, MruPolicyState,
    MruReplayAction, MRU_BOOT_AUTO, MRU_BOOT_FW_DEFAULT, MRU_BOOT_OFF, PP_EN_CTRL_CMD_LEN,
};
pub use crate::rro_rx::{
    advance_rro_magic_cnt, build_rro_del_ba_session_cmd, classify_r24_rxd, emi_cidx_from_rd_idx,
    emi_ring_delta, is_rx_offload_blacklisted, is_valid_ether_addr, is_valid_rx_token,
    parse_rro_ba_delete_tlv, parse_rro_ba_status_tlv, r24_is_mgmt_or_ctrl,
    validate_rx_offload_candidate, validate_rx_tag_recycle, validate_trap_header, EmiDidxAdvance,
    EmiRingTracker, ParsedRxdmadC, R24Counters, R24FrameClass, RroBaDeleteEvent, RroBaSessionEntry,
    RroBaSessionTable, RroBaStatusEvent, RxTagError, RxdmadDropReason, TaAliasEntry, TaAliasTable,
    TrapReassemblyAction, TrapReassemblyState, WoeRxTag, ETH_P_PAE, MT76_ZTE_WOE_RX_TAG_MAGIC,
    MT7990_RX_TOKEN_SIZE, TA_ALIAS_CAPACITY,
};
pub use crate::telemetry::{
    classify_v7_source, decode_v7_drop_key, encode_v7_drop_key, is_v7_s3_r16,
    parse_txfree_status_word, parse_txs_ppdu_delta, txs_ppdu_net_tx_bytes, EwmaAvgSignal,
    LinkStatsSnapshot, LinkTelemetry, TxFreeStatusWord, TxsPpduDelta, V7DropHistogram, V7DropSlot,
    V7DropSource, WtblPollThrottle, V7_DROP_SLOTS, WTBL_POLL_INTERVAL_US,
};
pub use crate::tx_ring::{
    compute_host_batch_budget, encode_cpu_dmad_ctrl, encode_txd3, is_hw_cross_band, CpuDmadDesc,
    CpuDmadState, FreeBatchAccumulator, FreeBatchBand, FwkBandTokenRange, FwkTokenRouter,
    HostBatchBudget, HostBatchInput, HostTxBudgetTracker, RxPollBandAction, TokenRoute,
    TxFreeCollectResult, Txd3Params, WOE_FREE_BATCH_MAX,
};

/// Compact global datapath/control-plane facade (<= 160 B, safe on kernel stack).
///
/// Large per-CPU / per-WTBL tables (`FreeBatchAccumulator`, `TaAliasTable`,
/// `RroBaSessionTable`, `BaRateLimiterTable`, `WtblPollThrottle`) are owned
/// directly by the caller's heap/per-CPU context to enforce the `<= 512 B`
/// per-function arm64 stack frame invariant.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct DatapathPolicyFacade {
    pub token_router: FwkTokenRouter,
    pub mru: MruPolicyState,
    pub ctrl: CtrlPolicyConfig,
    pub ba_edcca: BaEdccaPolicy,
    pub emi_rx: EmiRingTracker,
}

const _: () = assert!(core::mem::size_of::<DatapathPolicyFacade>() <= 256);

impl DatapathPolicyFacade {
    /// Creates the default MT7993 48 MiB facade with verified safe defaults
    /// (`oem_red_en = false`, `oem_ofdma_dl_en = false`, `eht160_mcs12_backoff_qdb = 0`).
    #[inline]
    pub const fn new_mt7993_48m(mru_boot_mode: i8, rxdmad_c_ndesc: u16) -> Self {
        Self {
            token_router: FwkTokenRouter::DEFAULT_48M,
            mru: MruPolicyState::new(mru_boot_mode),
            ctrl: CtrlPolicyConfig::DEFAULT,
            ba_edcca: BaEdccaPolicy::DEFAULT,
            emi_rx: EmiRingTracker::new(rxdmad_c_ndesc),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // =========================================================================
    // 1. tx_ring tests
    // =========================================================================

    #[test]
    fn tx_ring_48m_token_routing_o1_and_custom_ranges() {
        let r = FwkTokenRouter::default_48m();
        // Host range: 0..=2047
        assert_eq!(r.route(0), TokenRoute::Host);
        assert_eq!(r.route(2047), TokenRoute::Host);
        // Band 0 range: 2048..=9215 (7168 tokens)
        assert_eq!(r.route(2048), TokenRoute::Band0);
        assert_eq!(r.route(5000), TokenRoute::Band0);
        assert_eq!(r.route(9215), TokenRoute::Band0);
        // Band 1 range: 9216..=25599 (16384 tokens)
        assert_eq!(r.route(9216), TokenRoute::Band1);
        assert_eq!(r.route(25599), TokenRoute::Band1);
        // Out of range
        assert_eq!(r.route(25600), TokenRoute::Unknown);
        assert_eq!(r.route(u16::MAX), TokenRoute::Unknown);

        // Configurable custom init via FwkBandTokenRange
        let b0 = FwkBandTokenRange::from_start_count(0, 1024, 4096).unwrap();
        let b1 = FwkBandTokenRange::from_start_count(1, 5120, 8192).unwrap();
        let custom = FwkTokenRouter::from_ranges(16384, b0, b1).unwrap();
        assert_eq!(custom.route(1023), TokenRoute::Host);
        assert_eq!(custom.route(1024), TokenRoute::Band0);
        assert_eq!(custom.route(5119), TokenRoute::Band0);
        assert_eq!(custom.route(5120), TokenRoute::Band1);
        assert_eq!(custom.route(13311), TokenRoute::Band1);
        assert_eq!(custom.route(13312), TokenRoute::Unknown);

        // Reject invalid / overlapping ranges
        assert!(FwkBandTokenRange::from_start_count(0, 512, 1024).is_none()); // start < 1024
        assert!(FwkBandTokenRange::from_start_count(2, 2048, 1024).is_none()); // band >= 2
        let overlap_b1 = FwkBandTokenRange::from_start_count(1, 5000, 4096).unwrap();
        assert!(FwkTokenRouter::from_ranges(16384, b0, overlap_b1).is_err());
    }

    #[test]
    fn tx_ring_hw_cross_band_and_128_entry_batch_flush() {
        let router = FwkTokenRouter::default_48m();
        let mut batch = FreeBatchAccumulator::ZERO;

        // Band 1 token (9216) completing on Band 0 STA (phy_idx=0) -> hw_cross_band!
        let first = batch.collect(&router, 9216, true, 0);
        assert!(first.claimed_by_woe);
        assert_eq!(first.band_idx, 1);
        assert!(first.hw_cross_band);
        assert!(!first.should_flush);
        assert_eq!(first.batch_count, 1);

        // Non-STA WCID never flags hw_cross_band
        assert!(!is_hw_cross_band(false, 0, 1));
        assert!(!is_hw_cross_band(true, 1, 1));
        assert!(is_hw_cross_band(true, 0, 1));

        // Fill remaining 127 tokens for Band 1 -> 128th triggers flush with defer_sync=true
        for k in 1..127u16 {
            let res = batch.collect(&router, 9216 + k, true, 1);
            assert!(!res.hw_cross_band);
            assert!(!res.should_flush);
        }
        let res128 = batch.collect(&router, 9216 + 127, true, 1);
        assert!(res128.should_flush);
        assert!(res128.defer_sync);
        assert_eq!(res128.batch_count, 128);
        assert_eq!(batch.pending_tokens(1).len(), 128);
        assert_eq!(batch.pending_tokens(1)[0], 9216);
        assert_eq!(batch.pending_tokens(1)[127], 9216 + 127);

        // Commit drain with defer_sync=true -> sets need_sync=true, count=0, hw_free_total=128
        let drained = batch.commit_drain(1, res128.defer_sync);
        assert_eq!(drained, 128);
        assert_eq!(batch.bands[1].hw_free_total, 128);
        assert!(batch.bands[1].need_sync);

        // End of NAPI poll with count==0 and need_sync==true -> SyncTxDone
        assert_eq!(
            batch.poll_complete_action(1, true, false),
            RxPollBandAction::SyncTxDone {
                flush_cpu_dmad: false
            }
        );
        assert_eq!(batch.poll_complete_action(1, true, false), RxPollBandAction::Idle);

        // Host token marks need_sync on both configured bands
        let host_res = batch.collect(&router, 42, true, 1);
        assert!(!host_res.claimed_by_woe);
        assert_eq!(host_res.route, TokenRoute::Host);
        assert!(batch.bands[0].need_sync);
        assert!(batch.bands[1].need_sync);
    }

    #[test]
    fn tx_ring_cpu_dmad_pending_dynamic_ps_budget_and_encoders() {
        let mut dmad = CpuDmadState::new();
        assert!(dmad.is_snapshot_clean());
        assert!(!dmad.needs_cleanup_sync(false));
        dmad.record_call();
        dmad.stage(77);
        assert!(!dmad.is_snapshot_clean());
        assert!(dmad.needs_cleanup_sync(false));
        assert_eq!(dmad.pending_wr_to_submit(false), None);
        assert_eq!(dmad.pending_wr_to_submit(true), Some(77));
        assert!(!dmad.complete_flush(-16)); // EBUSY keeps pending
        assert!(dmad.pending);
        assert!(dmad.complete_flush(0));
        assert!(!dmad.pending);

        // Dynamic host batch budget: normal WOE (64/256), PS (<=8), 5G asym sleep (<=8), PS_HOLD (0)
        let normal = compute_host_batch_budget(HostBatchInput {
            is_woe_tx: true,
            sta_ps_active: false,
            asymmetric_5g_sleep: false,
            ps_hold_active: false,
            custom_ps_cap: 0,
        });
        assert_eq!(normal.burst_limit, 64);
        assert_eq!(normal.schedule_budget, 256);

        let ps_b = compute_host_batch_budget(HostBatchInput {
            is_woe_tx: true,
            sta_ps_active: true,
            asymmetric_5g_sleep: false,
            ps_hold_active: false,
            custom_ps_cap: 0,
        });
        assert!(ps_b.burst_limit <= 8 && ps_b.schedule_budget <= 8);
        assert_eq!(ps_b.burst_limit, 8);

        let asym_5g = compute_host_batch_budget(HostBatchInput {
            is_woe_tx: true,
            sta_ps_active: false,
            asymmetric_5g_sleep: true,
            ps_hold_active: false,
            custom_ps_cap: 4,
        });
        assert_eq!(asym_5g.burst_limit, 4);
        assert_eq!(asym_5g.schedule_budget, 4);

        let held = compute_host_batch_budget(HostBatchInput {
            is_woe_tx: true,
            sta_ps_active: true,
            asymmetric_5g_sleep: true,
            ps_hold_active: true,
            custom_ps_cap: 0,
        });
        assert_eq!(held.burst_limit, 0);
        assert_eq!(held.schedule_budget, 0);

        let mut tracker = HostTxBudgetTracker::new(normal);
        assert!(!tracker.burst_reached(63));
        assert!(tracker.burst_reached(64));
        assert!(!tracker.consume(64));
        assert!(!tracker.consume(128));
        assert!(tracker.consume(64));
        assert!(tracker.needs_worker_resched());

        // DMAD ctrl word encoder (SD_LEN0 clamped to 128, LAST_SEC0 vs LAST_SEC1)
        let ctrl_single = encode_cpu_dmad_ctrl(200, 0);
        assert_eq!(ctrl_single, (128u32 << 16) | tx_ring::MT_DMA_CTL_LAST_SEC0);
        let ctrl_two = encode_cpu_dmad_ctrl(64, 1500);
        assert_eq!(
            ctrl_two,
            (64u32 << 16) | 1500u32 | tx_ring::MT_DMA_CTL_LAST_SEC1
        );
        let desc = CpuDmadDesc::encode(0x1234_5000, 64, 0x2000_0000, 1500, 0xdead_beef);
        assert_eq!(desc.ctrl_host(), ctrl_two);
        assert_eq!(u32::from_le_bytes(desc.buf0), 0x1234_5000);
        assert_eq!(u32::from_le_bytes(desc.buf1), 0x2000_0000);

        // TXD3 SW_POWER_MGMT=0 on MT7993 data frames, =1 on mgmt frames, =0 on beacons
        let txd3_data = encode_txd3(Txd3Params {
            rem_tx_count: 15,
            is_data: true,
            is_mt7990: true,
            oem_data_sw_pm: false,
            protect_frame: true,
            no_ack: false,
            is_beacon: false,
        });
        assert_eq!(txd3_data & tx_ring::MT_TXD3_SW_POWER_MGMT, 0);
        assert_eq!((txd3_data & tx_ring::MT_TXD3_REM_TX_COUNT_MASK) >> 11, 15);
        assert_ne!(txd3_data & tx_ring::MT_TXD3_PROTECT_FRAME, 0);

        let txd3_mgmt = encode_txd3(Txd3Params {
            rem_tx_count: 15,
            is_data: false,
            is_mt7990: true,
            oem_data_sw_pm: false,
            protect_frame: false,
            no_ack: false,
            is_beacon: false,
        });
        assert_ne!(txd3_mgmt & tx_ring::MT_TXD3_SW_POWER_MGMT, 0);
    }

    // =========================================================================
    // 2. rro_rx tests
    // =========================================================================

    #[test]
    fn rro_rx_16b_tag_layout_eapol_reject_and_token_pa_validation() {
        assert_eq!(core::mem::size_of::<WoeRxTag>(), 16);
        assert_eq!(MT76_ZTE_WOE_RX_TAG_MAGIC, 0x574f_4552);

        let mut tag = WoeRxTag::new(35_871, 3);
        assert!(is_valid_rx_token(35_871));
        assert!(!is_valid_rx_token(35_872));
        assert_eq!(
            validate_rx_tag_recycle(&tag, 0x4000_0040, 0x1000, 0x1000, 0x4000_0040),
            Ok(35_871)
        );
        // EAPOL 0x888e MUST NEVER be offloaded
        assert!(is_rx_offload_blacklisted(ETH_P_PAE));
        assert_eq!(
            validate_rx_offload_candidate(&tag, 0x4000_0040, 0x1000, 0x1000, 0x4000_0040, 0x888e),
            Err(RxTagError::EapolBlacklisted)
        );
        // Normal IPv4 0x0800 allowed
        assert_eq!(
            validate_rx_offload_candidate(&tag, 0x4000_0040, 0x1000, 0x1000, 0x4000_0040, 0x0800),
            Ok(35_871)
        );
        // PA mismatch & bad magic
        assert_eq!(
            validate_rx_tag_recycle(&tag, 0x4000_0040, 0x1000, 0x1000, 0x4000_0080),
            Err(RxTagError::TokenPaMismatch)
        );
        tag.invalidate();
        assert_eq!(
            validate_rx_tag_recycle(&tag, 0x4000_0040, 0x1000, 0x1000, 0x4000_0040),
            Err(RxTagError::BadMagic)
        );
    }

    #[test]
    fn rro_rx_rxdmad_c_parser_drop_filters_and_r24_classifier() {
        // Construct LE32 4-word rxdmad_c with 36-bit PA, token=12345, sdl0=1514, ls=0 (more=true)
        let d0: u32 = 0x8000_1240;
        let d1: u32 = (1514u32 << 16) | 0; // LS=0 => more=true
        let d2: u32 = (12345u32 << 16) | (0u32 << 12) | 0x2; // sdp0_h = 2
        let d3: u32 = 0x7u32 << 28; // magic_cnt = 7
        let mut raw = [0u8; 16];
        raw[0..4].copy_from_slice(&d0.to_le_bytes());
        raw[4..8].copy_from_slice(&d1.to_le_bytes());
        raw[8..12].copy_from_slice(&d2.to_le_bytes());
        raw[12..16].copy_from_slice(&d3.to_le_bytes());

        let parsed = ParsedRxdmadC::from_le_bytes(&raw);
        assert_eq!(parsed.sdp0_pa, 0x0002_8000_1240);
        assert_eq!(parsed.rx_token_id, 12345);
        assert_eq!(parsed.sdl0, 1514);
        assert!(parsed.more);
        assert_eq!(parsed.magic_cnt, 7);
        assert_eq!(parsed.drop_reason(), None);

        // Repeat / OldPkt / PN check fail drop filters
        let rep = ParsedRxdmadC::from_host_words([d0, d1 | rro_rx::RRO_RXDMAD_DATA1_LS_MASK, (1u32 << 12), 0]);
        assert!(!rep.more);
        assert_eq!(rep.drop_reason(), Some(RxdmadDropReason::Repeat));
        let old = ParsedRxdmadC::from_host_words([d0, d1, 2u32 << 12, 0]);
        assert_eq!(old.drop_reason(), Some(RxdmadDropReason::OldPkt));
        let pn1 = ParsedRxdmadC::from_host_words([d0, d1, 13u32 << 12, 0]);
        assert_eq!(pn1.drop_reason(), Some(RxdmadDropReason::PnChkFail));
        let pn2 = ParsedRxdmadC::from_host_words([d0, d1 | rro_rx::MT_DMA_CTL_PN_CHK_FAIL, 0, 0]);
        assert_eq!(pn2.drop_reason(), Some(RxdmadDropReason::PnChkFail));

        assert!(validate_trap_header(0x62, false, false, 16));
        assert!(!validate_trap_header(0x63, false, false, 16));
        assert!(!validate_trap_header(0x62, true, false, 16));
        assert!(!validate_trap_header(0x62, false, false, 15));

        // r24 classifier across all 5 classes
        let rxd0_normal = (rro_rx::PKT_TYPE_NORMAL as u32) << rro_rx::MT_RXD0_PKT_TYPE_SHIFT;
        let rxd0_other = 0u32; // PKT_TYPE_TXS
        let rxd3_u2m = rro_rx::MT_RXD3_NORMAL_U2M << rro_rx::MT_RXD3_NORMAL_ADDR_TYPE_SHIFT;
        let rxd3_mc = 2u32 << rro_rx::MT_RXD3_NORMAL_ADDR_TYPE_SHIFT;

        assert_eq!(
            classify_r24_rxd(rxd0_other.to_le(), 0, rxd3_u2m.to_le()),
            R24FrameClass::NonNormalPkt
        );
        assert_eq!(
            classify_r24_rxd(
                rxd0_normal.to_le(),
                rro_rx::MT_RXD2_NORMAL_NULL_FRAME.to_le(),
                rxd3_u2m.to_le()
            ),
            R24FrameClass::NullOrMgmtNdata
        );
        assert!(r24_is_mgmt_or_ctrl(
            rxd0_normal.to_le(),
            rro_rx::MT_RXD2_NORMAL_NDATA.to_le()
        ));
        assert_eq!(
            classify_r24_rxd(rxd0_normal.to_le(), rro_rx::MT_RXD2_NORMAL_HDR_TRANS.to_le(), rxd3_mc.to_le()),
            R24FrameClass::McBc
        );
        assert_eq!(
            classify_r24_rxd(rxd0_normal.to_le(), 0, rxd3_u2m.to_le()),
            R24FrameClass::NonHdrt
        );
        assert_eq!(
            classify_r24_rxd(
                rxd0_normal.to_le(),
                rro_rx::MT_RXD2_NORMAL_HDR_TRANS.to_le(),
                rxd3_u2m.to_le()
            ),
            R24FrameClass::UcHdrt
        );
    }

    #[test]
    fn rro_rx_emi_wraparound_ta_alias_multifrag_and_ba_sessions() {
        // EMI wraparound math
        let mut emi = EmiRingTracker::new(1024);
        assert_eq!(emi.on_rd_idx(0), Some(1023));
        assert_eq!(emi.on_rd_idx(1), Some(0));
        assert_eq!(emi.on_rd_idx(1024), None);

        assert_eq!(emi.poll_didx(0), None);
        assert_eq!(
            emi.poll_didx(1020),
            Some(EmiDidxAdvance {
                new_didx: 1020,
                delta: 1020
            })
        );
        // Wrap around 1024 -> 1020 to 5 = 9 descriptors
        assert_eq!(
            emi.poll_didx(5),
            Some(EmiDidxAdvance {
                new_didx: 5,
                delta: 9
            })
        );
        assert!(emi.hw_has_more(6));
        assert!(!emi.hw_has_more(5));
        assert_eq!(advance_rro_magic_cnt(1023, 1024, 15), 0);

        // 64-entry TA alias table: add, update, delete, full
        let mut ta_tbl = TaAliasTable::ZERO;
        let mld = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        assert!(ta_tbl.insert(mld, mld).is_err()); // identity rejected
        assert!(ta_tbl.insert([0x01, 0, 0, 0, 0, 1], mld).is_err()); // multicast rejected

        for i in 0..64u8 {
            let ta = [0x02, 0x00, 0x00, 0x00, 0x01, i + 1];
            assert!(ta_tbl.insert(ta, mld).is_ok());
        }
        assert_eq!(ta_tbl.len(), 64);
        // 65th distinct TA fails with -ENOSPC (-28)
        assert_eq!(ta_tbl.insert([0x02, 0, 0, 0, 2, 1], mld), Err(-28));
        // Existing TA updates in-place without failing
        let mld2 = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
        let ta0 = [0x02, 0x00, 0x00, 0x00, 0x01, 1];
        assert!(ta_tbl.insert(ta0, mld2).is_ok());
        assert_eq!(ta_tbl.lookup(&ta0), Some(mld2));
        assert_eq!(ta_tbl.delete_by_mld(&mld), 63);
        assert_eq!(ta_tbl.len(), 1);
        assert!(ta_tbl.delete_by_ta(&ta0));
        assert!(ta_tbl.is_empty());

        // Multi-fragment trap reassembly state machine
        let mut reasm = TrapReassemblyState::new(2);
        assert_eq!(
            reasm.push_segment(4, 1500, false, 2048, 1728, 64),
            TrapReassemblyAction::SingleComplete { sdl0: 1500 }
        );
        assert_eq!(
            reasm.push_segment(4, 1000, true, 2048, 1728, 64),
            TrapReassemblyAction::StartMultiFrag {
                drop_stale_head: false,
                sdl0: 1000
            }
        );
        assert_eq!(
            reasm.push_segment(4, 800, true, 2048, 1728, 64),
            TrapReassemblyAction::AppendFrag {
                frag_idx: 0,
                drop_this_buf_overflow: false
            }
        );
        assert_eq!(
            reasm.push_segment(4, 400, false, 2048, 1728, 64),
            TrapReassemblyAction::ReassembledComplete {
                total_len: 2200,
                nr_frags: 2
            }
        );
        // Frag overflow (> max_frags=2) drops cleanly at final segment
        let _ = reasm.push_segment(4, 1000, true, 2048, 1728, 64);
        let _ = reasm.push_segment(4, 500, true, 2048, 1728, 64);
        let _ = reasm.push_segment(4, 500, true, 2048, 1728, 64);
        assert_eq!(
            reasm.push_segment(4, 500, false, 2048, 1728, 64),
            TrapReassemblyAction::DropFragOverflow
        );
        // Mismatched qid drops stale head
        let _ = reasm.push_segment(4, 1000, true, 2048, 1728, 64);
        assert_eq!(
            reasm.push_segment(5, 600, true, 2048, 1728, 64),
            TrapReassemblyAction::StartMultiFrag {
                drop_stale_head: true,
                sdl0: 600
            }
        );

        // RRO BA session ID tracking + TLV parsers
        let mut sessions = RroBaSessionTable::ZERO;
        assert_eq!(sessions.rx_token_capacity, 35_872);
        assert!(sessions.bind_session(128, 0, 42).is_ok());
        assert_eq!(sessions.lookup_session_id(128, 0), Some(42));
        assert_eq!(sessions.delete_by_session_id(42), Some((128, 0)));
        assert!(sessions.is_empty());

        let del_cmd = build_rro_del_ba_session_cmd(42);
        assert_eq!(del_cmd, [0, 0, 0, 0, 6, 0, 8, 0, 42, 0, 0, 0]);
    }

    // =========================================================================
    // 3. mru_policy tests
    // =========================================================================

    #[test]
    fn mru_policy_byte_exact_pp_cmd_64_bss_mask_and_ser_replay() {
        // Exact byte-for-byte check against zte_mru.c static_assert(sizeof(cmd) == 16)
        assert_eq!(
            build_pp_mru_cmd(true),
            [0, 0, 0, 0, 0, 0, 12, 0, 0, 1, 0, 1, 0, 0, 0, 0]
        );
        assert_eq!(
            build_pp_mru_cmd(false),
            [0, 0, 0, 0, 0, 0, 12, 0, 1, 1, 0, 0, 0, 0, 0, 0]
        );
        // Punctuation guard (openwrt/mt76#1229)
        assert_eq!(build_pp_punct_cmd(1, 0)[10], 0);
        assert_eq!(build_pp_punct_cmd(1, 0x0003)[10], 2);
        assert_eq!(build_pp_punct_cmd(1, 0x0003)[12], 0x03);

        let env_ok = MruHwEnv {
            supported: true,
            ready: true,
        };
        let env_not_ready = MruHwEnv {
            supported: true,
            ready: false,
        };
        let mut mru = MruPolicyState::new(MRU_BOOT_FW_DEFAULT);

        // No BSS yet -> debugfs reads 3
        assert_eq!(mru.debugfs_get(true), 3);

        // Activate BSS 0 and BSS 63 on Band 1 (64-bit mask boundary)
        assert_eq!(mru.on_bss_change(env_ok, 1, 0, true), MruReplayAction::NoOp);
        assert_eq!(
            mru.on_bss_change(env_ok, 1, 63, true),
            MruReplayAction::NoOp
        );
        assert_eq!(mru.bss_mask, (1u64 << 0) | (1u64 << 63));
        assert_eq!(mru.debugfs_get(true), 2); // unacked

        // Apply enable=true
        let cmd = mru.begin_apply(env_ok, true).unwrap();
        assert_eq!(cmd, build_pp_mru_cmd(true));
        assert_eq!(mru.finish_apply(true, 0, true), 0);
        assert_eq!(mru.ack, 2);
        assert_eq!(mru.request, 2);
        assert_eq!(mru.debugfs_get(true), 1);

        // SER enter clears ack/pending but retains bss_mask & request
        mru.on_ser_reset_enter();
        assert_eq!(mru.ack, 0);
        assert_eq!(mru.debugfs_get(true), 2);

        // Replay while !ready marks pending=true and returns -ENETDOWN
        assert_eq!(
            mru.prepare_replay(env_not_ready),
            MruReplayAction::Deferred(mru_policy::MRU_ENETDOWN)
        );
        assert!(mru.pending);

        // Replay after SER ready re-emits enable=true command
        assert_eq!(
            mru.prepare_replay(env_ok),
            MruReplayAction::SendCmd {
                enable: true,
                cmd: build_pp_mru_cmd(true),
            }
        );
        assert_eq!(mru.finish_apply(true, 0, true), 0);
        assert_eq!(mru.debugfs_get(true), 1);

        // Turning off both BSSes clears ack/pending and returns debugfs=3
        let _ = mru.on_bss_change(env_ok, 1, 0, false);
        assert_eq!(mru.bss_mask, 1u64 << 63);
        let _ = mru.on_bss_change(env_ok, 1, 63, false);
        assert_eq!(mru.bss_mask, 0);
        assert_eq!(mru.ack, 0);
        assert_eq!(mru.debugfs_get(true), 3);
    }

    // =========================================================================
    // 4. ba_scheduler tests
    // =========================================================================

    #[test]
    fn ba_scheduler_wmm_tids_1s_rate_limit_and_sdo_event_parser() {
        // MLO def_wcid resolution
        assert_eq!(resolve_def_wcid(130, Some(3)), 3);
        assert_eq!(resolve_def_wcid(130, Some(WCID_NONE)), 130);
        assert_eq!(resolve_def_wcid(130, None), 130);

        // WMM TIDs {0, 1, 4, 5}: TID 0 always first, then rotates {1, 4, 5}
        assert_eq!(select_next_wmm_ba_tid(0, 0), Some(0));
        assert_eq!(select_next_wmm_ba_tid(1 << 0, 0), Some(1));
        assert_eq!(select_next_wmm_ba_tid(1 << 0, 1), Some(4));
        assert_eq!(select_next_wmm_ba_tid(1 << 0, 2), Some(5));
        assert_eq!(
            select_next_wmm_ba_tid((1 << 0) | (1 << 1) | (1 << 4), 0),
            Some(5)
        );
        assert_eq!(
            select_next_wmm_ba_tid((1 << 0) | (1 << 1) | (1 << 4) | (1 << 5), 0),
            None
        );

        // 1-second rate limiter on resolved def_wcid=3 (with wraparound test)
        let mut limiter = BaRateLimiterTable::ZERO;
        let req = BaCheckRequest {
            woe_active: true,
            wcid_idx: 130,
            def_wcid_idx: 3,
            wcid_is_sta: true,
            wcid_sta_disabled: false,
            def_is_sta: true,
            def_sta_disabled: false,
            sta_wme: true,
            is_mlo: true,
            mlo_target: true,
            def_is_deflink: true,
            woe_vport: 17,
            woe_mld_secure: true,
            has_ht: true,
            has_he: true,
            has_eht: true,
            ampdu_state_mask: 0,
            tid: 0,
        };
        let t0 = u64::MAX - 200_000;
        assert_eq!(
            limiter.try_schedule_tx_ba(&req, t0),
            BaScheduleDecision::StartSession {
                def_wcid: 3,
                tid: 0
            }
        );
        // 500 ms later (wrapped past u64::MAX) -> still rate-limited
        assert_eq!(
            limiter.try_schedule_tx_ba(&req, t0.wrapping_add(500_000)),
            BaScheduleDecision::RateLimited { def_wcid: 3 }
        );
        // Exactly 1,000,000 us later -> allowed again
        assert_eq!(
            limiter.try_schedule_tx_ba(&req, t0.wrapping_add(1_000_000)),
            BaScheduleDecision::StartSession {
                def_wcid: 3,
                tid: 0
            }
        );

        // PKT_TYPE_SDO_EVENT binary parser: 3 events (BA trigger wcid=128 tid=5, unknown 1-DW event, BA trigger wcid=3 tid=0)
        let mut pkt = [0u8; 24];
        let hdr0: u32 = 3u32 << ba_scheduler::MT7996_SDO_EVENT_COUNT_SHIFT;
        let ev0: u32 = (0u32 << 27) | (0u32 << 21) | (5u32 << 14) | 128u32;
        let ev1: u32 = (1u32 << 27) | (7u32 << 21); // unknown event with 1 extra payload DW
        let ev1_extra: u32 = 0xaaaa_5555;
        let ev2: u32 = (0u32 << 27) | (0u32 << 21) | (0u32 << 14) | 3u32;
        pkt[0..4].copy_from_slice(&hdr0.to_le_bytes());
        pkt[8..12].copy_from_slice(&ev0.to_le_bytes());
        pkt[12..16].copy_from_slice(&ev1.to_le_bytes());
        pkt[16..20].copy_from_slice(&ev1_extra.to_le_bytes());
        pkt[20..24].copy_from_slice(&ev2.to_le_bytes());

        let mut out = [SdoBaTrigger {
            wlan_idx: 0,
            tid: 0,
            _pad: 0,
        }; 4];
        let summary = parse_sdo_ba_triggers(&pkt, &mut out);
        assert_eq!(summary.advertised_total, 3);
        assert_eq!(summary.parsed_events, 3);
        assert_eq!(summary.triggers_written, 2);
        assert!(!summary.truncated);
        assert_eq!(out[0], SdoBaTrigger { wlan_idx: 128, tid: 5, _pad: 0 });
        assert_eq!(out[1], SdoBaTrigger { wlan_idx: 3, tid: 0, _pad: 0 });

        // Policy descriptors: SDO Auto-BA (16B), BAR retry (12B), EDCCA Band 0/1
        let ba_cmd = build_sdo_auto_ba_cmd(true, 0, 1000);
        assert_eq!(ba_cmd[4..8], [3, 0, 12, 0]);
        assert_eq!(u32::from_le_bytes([ba_cmd[12], ba_cmd[13], ba_cmd[14], ba_cmd[15]]), 1000);
        let bar_cmd = build_bar_retry_cmd(1, true);
        assert_eq!(bar_cmd, [1, 0, 0, 0, 0x0f, 0, 8, 0, 1, 0, 0, 0]);
        let edcca0 = build_edcca_band_descriptor(0).unwrap();
        assert!(edcca0.apply_band0_mmio);
        let edcca1 = build_edcca_band_descriptor(1).unwrap();
        assert!(!edcca1.apply_band0_mmio);
        assert!(build_edcca_band_descriptor(2).is_none());
    }

    // =========================================================================
    // 5. ctrl_policy tests
    // =========================================================================

    #[test]
    fn ctrl_policy_oem_red_false_default_eht160_backoff_and_vht_amsdu_cap() {
        let mut cfg = CtrlPolicyConfig::new();
        // CRITICAL: Explicit regression assertion fixing commit c302d42e (276:97)!
        assert!(
            !cfg.oem_red_en,
            "oem_red_en MUST default to false to prevent MT7993 SDO RED drop regression"
        );
        assert!(!cfg.oem_ofdma_dl_en);
        assert_eq!(cfg.eht160_mcs12_backoff_qdb, 0);
        assert_eq!(cfg.oem_amsdu_num, 31);

        // EHT160 MCS12/13 quarter-dB backoff clamp [-8, +8] and regulatory max-power bound
        assert_eq!(clamp_eht160_backoff_qdb(-99), -8);
        assert_eq!(clamp_eht160_backoff_qdb(99), 8);

        let mut limits = [40i8, 38i8]; // 20.0 dBm, 19.0 dBm (0.5 dBm units)
        // +6 qdb -> delta_hdb = (6+1)/2 = 3 -> trims 1.5 dB
        apply_eht160_mcs12_13_backoff(RadioBand::Band5GHz, &mut limits, 6, 44);
        assert_eq!(limits, [37, 35]);

        // -8 qdb -> boost +2.0 dB (+4 hdb), MUST cap at regulatory bound 40!
        apply_eht160_mcs12_13_backoff(RadioBand::Band5GHz, &mut limits, -20, 40);
        assert_eq!(limits, [40, 39]);

        // 2.4 GHz band must never be modified
        let mut limits_2g = [40i8, 38i8];
        apply_eht160_mcs12_13_backoff(RadioBand::Band2GHz, &mut limits_2g, 8, 44);
        assert_eq!(limits_2g, [40, 38]);

        // VHT <= 80 MHz 7991B A-MSDU cap on MT7990
        let vht80 = compute_sta_amsdu_policy(
            &cfg,
            StaAmsduInput {
                is_mt7990: true,
                vht_supported: true,
                has_he: false,
                bandwidth: StaBandwidth::Bw80,
                max_amsdu_len: 11454,
            },
        )
        .unwrap();
        assert!(vht80.vht_capped_to_7991);
        assert_eq!(vht80.effective_max_bytes, 7991);
        assert_eq!(vht80.max_mpdu_size_code, 1);
        assert_eq!(vht80.max_amsdu_num, 31);

        // HE/EHT peer at 80 MHz keeps full 11454B
        let he80 = compute_sta_amsdu_policy(
            &cfg,
            StaAmsduInput {
                is_mt7990: true,
                vht_supported: true,
                has_he: true,
                bandwidth: StaBandwidth::Bw80,
                max_amsdu_len: 11454,
            },
        )
        .unwrap();
        assert!(!he80.vht_capped_to_7991);
        assert_eq!(he80.effective_max_bytes, 11454);

        // STA_REC_MURU transition gate
        let muru_in = StaMuruInput {
            is_mt7990: true,
            vif_is_ap: true,
            sta_has_he: true,
            ap_mu_beamformer_cap: true,
            force_tlv: false,
        };
        assert_eq!(evaluate_sta_muru_tlv(&cfg, muru_in), StaMuruDecision::Omit);
        assert_eq!(
            cfg.set_ofdma_dl_enable(true, true, true, false, false),
            OfdmaTransitionAction::PushStaRecMuruAllConnectedHe {
                enable: true,
                force_tlv: true,
            }
        );
        assert_eq!(
            evaluate_sta_muru_tlv(&cfg, muru_in),
            StaMuruDecision::Emit {
                mimo_dl_en: false,
                ofdma_dl_en: true,
            }
        );
        assert_eq!(
            cfg.set_ofdma_dl_enable(true, true, true, false, false),
            OfdmaTransitionAction::NoChange
        );

        // Dynamic WOE RED token pools (48M layout: 7168, 16384, host=2048)
        let pools = get_red_tokens(true, &[7168, 16384], 2048);
        assert_eq!(pools.hw_tkn, [7168, 16384, 16384, 2048]);
        assert_eq!(pools.sw_tkn, 8192);
        assert_eq!(effective_rts_threshold(true, u32::MAX), 2347);
    }

    // =========================================================================
    // 6. telemetry tests
    // =========================================================================

    #[test]
    fn telemetry_v7_s3_r16_8slot_histogram_overflow_wtbl_poll_and_txs_guard() {
        // Exact v7_s3_r16 detection: ver==7 && stat==3 && tx_count==0 && reason==0x10
        let w_r16: u32 = telemetry::MT_TXFREE_INFO_HEADER | (3u32 << 28) | (0u32 << 24) | 0x10;
        assert!(is_v7_s3_r16(7, w_r16));
        assert!(!is_v7_s3_r16(6, w_r16));
        assert!(!is_v7_s3_r16(7, w_r16 | (1u32 << 24))); // tx_count == 1
        assert!(!is_v7_s3_r16(7, (w_r16 & !0x1f) | 0x11)); // reason == 0x11

        // Exact key encoding: (source << 7) | (stat << 5) | reason (stat==1 masks reason to 0)
        assert_eq!(
            encode_v7_drop_key(V7DropSource::Hw, 3, 0x10),
            (1u16 << 7) | (3u16 << 5) | 0x10
        );
        assert_eq!(
            encode_v7_drop_key(V7DropSource::Host, 1, 0x1f),
            (2u16 << 7) | (1u16 << 5)
        );
        assert_eq!(
            decode_v7_drop_key(encode_v7_drop_key(V7DropSource::Host, 1, 0x1f)),
            Some((V7DropSource::Host, 1, -1))
        );

        // 8-slot histogram + overflow on 9th distinct key
        let mut hist = V7DropHistogram::new();
        for reason in 0..8u8 {
            let w = telemetry::MT_TXFREE_INFO_HEADER | (3u32 << 28) | (reason as u32);
            hist.record_pair_le32(&[w.to_le()], 1, 1, 0);
        }
        assert_eq!(hist.overflow, 0);
        // Repeat existing key -> increments headers/no_try, no overflow
        let w_dup = telemetry::MT_TXFREE_INFO_HEADER | (3u32 << 28) | 0u32;
        hist.record_pair_le32(&[w_dup.to_le()], 1, 1, 0);
        let key0 = encode_v7_drop_key(V7DropSource::Hw, 3, 0);
        assert_eq!(hist.find_key(key0).unwrap().headers, 2);
        assert_eq!(hist.find_key(key0).unwrap().no_try, 2);
        assert_eq!(hist.overflow, 0);
        // 9th distinct key -> triggers overflow & overflow_no_try
        let w_9th = telemetry::MT_TXFREE_INFO_HEADER | (3u32 << 28) | 0x10;
        hist.record_pair_le32(&[w_9th.to_le()], 1, 1, 0);
        assert_eq!(hist.overflow, 1);
        assert_eq!(hist.overflow_no_try, 1);

        // Per-link telemetry: retries, failed, v7_s3_r16, hw_cross_band, ACK-RSSI EWMA
        let mut link = LinkTelemetry::new();
        link.record_txfree_status(7, true, w_r16);
        assert_eq!(link.free_v7_s3_r16, 1);
        assert_eq!(link.free_no_try, 1);
        assert_eq!(link.tx_retries, 0);
        assert_eq!(link.tx_failed, 1);
        link.record_hw_cross_band();
        assert_eq!(link.hw_cross_band, 1);

        link.record_ack_signal(-56);
        link.record_ack_signal(-64);
        let snap = link.snapshot();
        assert_eq!(snap.ack_signal, Some(-64));
        // EWMA(10, 8): init=56, next=(56*7 + 64)/8 = 57 -> -57 dBm
        assert_eq!(snap.avg_ack_signal, Some(-57));

        // 250 ms wrap-safe WTBL poll throttle
        let mut poll = WtblPollThrottle::ZERO;
        let wrap_t = u64::MAX - 100_000;
        assert!(poll.should_poll_sta(true, 128, wrap_t));
        assert!(!poll.should_poll_sta(true, 128, wrap_t.wrapping_add(249_999)));
        assert!(poll.should_poll_sta(true, 128, wrap_t.wrapping_add(250_000)));
        // When WOE inactive -> always true
        assert!(poll.should_poll_sta(false, 128, wrap_t.wrapping_add(250_001)));

        // TXS underflow guard (retry_bytes > tx_bytes must yield 0, never wrap to ~4GB!)
        assert_eq!(txs_ppdu_net_tx_bytes(500, 1200), 0);
        assert_eq!(txs_ppdu_net_tx_bytes(1200, 1200), 0);
        assert_eq!(txs_ppdu_net_tx_bytes(1500, 300), 1200);
        let txs0 = 2u32 << telemetry::MT_TXS0_TXS_FORMAT_SHIFT;
        let delta = parse_txs_ppdu_delta(
            txs0.to_le(),
            500u32.to_le(),
            (3u32 << 20).to_le(),
            ((5u32 << 20) | 1200u32).to_le(),
        )
        .unwrap();
        assert_eq!(delta.net_tx_bytes, 0);
        assert_eq!(delta.tx_failed, 3);
        assert_eq!(delta.tx_retries, 5);
    }

    #[test]
    fn datapath_policy_facade_defaults_are_safe() {
        let facade = DatapathPolicyFacade::new_mt7993_48m(MRU_BOOT_FW_DEFAULT, 1024);
        assert!(!facade.ctrl.oem_red_en);
        assert!(!facade.ctrl.oem_ofdma_dl_en);
        assert_eq!(facade.ctrl.eht160_mcs12_backoff_qdb, 0);
        assert_eq!(facade.token_router.route(9216), TokenRoute::Band1);
        assert_eq!(facade.mru.debugfs_get(true), 3);
        assert!(facade.ba_edcca.oem_sdo_ba_en);
        assert!(!facade.ba_edcca.oem_bar_retry_en);
        assert!(facade.ba_edcca.oem_edcca_en);
    }

    #[test]
    fn edge_cases_rro_mru_ba_ctrl_telemetry_and_tx_ring() {
        // --- tx_ring edge cases ---
        let mut batch = FreeBatchAccumulator::ZERO;
        let router = FwkTokenRouter::default_48m();
        let _ = batch.collect(&router, 2048, true, 0);
        assert_eq!(
            batch.poll_complete_action(0, true, true),
            RxPollBandAction::DrainTokens {
                count: 1,
                defer_sync: false,
                flush_cpu_dmad: true,
            }
        );
        assert_eq!(batch.poll_complete_action(0, false, true), RxPollBandAction::Idle);
        assert_eq!(batch.bands[0].count, 0);

        let txd3_bcn = encode_txd3(Txd3Params {
            rem_tx_count: 15,
            is_data: false,
            is_mt7990: true,
            oem_data_sw_pm: true,
            protect_frame: false,
            no_ack: true,
            is_beacon: true,
        });
        assert_eq!(txd3_bcn & tx_ring::MT_TXD3_SW_POWER_MGMT, 0);
        assert_ne!(txd3_bcn & tx_ring::MT_TXD3_NO_ACK, 0);

        let txd3_override = encode_txd3(Txd3Params {
            rem_tx_count: 15,
            is_data: true,
            is_mt7990: true,
            oem_data_sw_pm: true,
            protect_frame: false,
            no_ack: false,
            is_beacon: false,
        });
        assert_ne!(txd3_override & tx_ring::MT_TXD3_SW_POWER_MGMT, 0);

        // --- rro_rx edge cases: TLV parsers, sync_sta_aliases, R24Counters, TrapReassembly len drop ---
        let mut status_tlv = [0u8; 16];
        status_tlv[0..2].copy_from_slice(&0u16.to_le_bytes()); // UNI_WED_RRO_BA_SESSION_STATUS
        status_tlv[2..4].copy_from_slice(&16u16.to_le_bytes());
        status_tlv[4..6].copy_from_slice(&129u16.to_le_bytes()); // wlan_id
        status_tlv[6] = 4; // tid
        status_tlv[8..12].copy_from_slice(&0u32.to_le_bytes()); // status=0
        status_tlv[12..14].copy_from_slice(&77u16.to_le_bytes()); // session_id
        let ev_st = parse_rro_ba_status_tlv(&status_tlv).unwrap();
        assert_eq!(ev_st.wlan_id, 129);
        assert_eq!(ev_st.tid, 4);
        assert_eq!(ev_st.status, 0);
        assert_eq!(ev_st.session_id, 77);

        let mut del_tlv = [0u8; 12];
        del_tlv[0..2].copy_from_slice(&2u16.to_le_bytes()); // UNI_WED_RRO_BA_SESSION_DELETE
        del_tlv[2..4].copy_from_slice(&12u16.to_le_bytes());
        del_tlv[4..6].copy_from_slice(&77u16.to_le_bytes());
        assert_eq!(parse_rro_ba_delete_tlv(&del_tlv).unwrap().session_id, 77);

        let mut ta_tbl = TaAliasTable::ZERO;
        let mld = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
        let ta_a = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe1];
        let ta_b = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe2];
        let inserted = ta_tbl
            .sync_sta_aliases(mld, &[mld, [0; 6], ta_a, ta_b, ta_a])
            .unwrap();
        assert_eq!(inserted, 3); // ta_a updated in-place on dup, table holds 2 distinct entries
        assert_eq!(ta_tbl.len(), 2);
        assert_eq!(ta_tbl.lookup(&ta_a), Some(mld));
        assert_eq!(ta_tbl.lookup(&ta_b), Some(mld));

        let mut r24_cnt = R24Counters::ZERO;
        r24_cnt.record(R24FrameClass::NonNormalPkt);
        r24_cnt.record(R24FrameClass::NullOrMgmtNdata);
        r24_cnt.record(R24FrameClass::McBc);
        r24_cnt.record(R24FrameClass::NonHdrt);
        r24_cnt.record(R24FrameClass::UcHdrt);
        assert_eq!(
            (
                r24_cnt.non_data,
                r24_cnt.null_ndata,
                r24_cnt.mc_bc,
                r24_cnt.non_hdrt,
                r24_cnt.uc_hdrt
            ),
            (1, 1, 1, 1, 1)
        );

        let mut reasm = TrapReassemblyState::new(17);
        assert_eq!(
            reasm.push_segment(0, 0, false, 2048, 1728, 64),
            TrapReassemblyAction::DropLen {
                drop_stale_head: false
            }
        );
        let _ = reasm.push_segment(0, 500, true, 2048, 1728, 64);
        assert!(reasm.drop_head());
        assert!(!reasm.drop_head());

        // --- mru_policy edge cases ---
        assert_eq!(validate_pp_mcu_reply(0x02, 0x02, 0x01, 0x01, 40, 36), 0);
        assert_eq!(
            validate_pp_mcu_reply(0x00, 0x02, 0x01, 0x01, 40, 36),
            mru_policy::MRU_EPROTO
        );
        assert_eq!(MruPolicyState::debugfs_parse_set(2), Err(mru_policy::MRU_EINVAL));
        assert_eq!(MruPolicyState::debugfs_parse_set(1), Ok(true));

        let env_ok = MruHwEnv {
            supported: true,
            ready: true,
        };
        let mut mru_auto = MruPolicyState::new(MRU_BOOT_AUTO);
        // Band 0 and bss_idx >= 64 ignored
        assert_eq!(mru_auto.on_bss_change(env_ok, 0, 0, true), MruReplayAction::NoOp);
        assert_eq!(mru_auto.on_bss_change(env_ok, 1, 64, true), MruReplayAction::NoOp);
        // Band 1 BSS 2 triggers boot_mode=1 auto replay immediately
        assert_eq!(
            mru_auto.on_bss_change(env_ok, 1, 2, true),
            MruReplayAction::SendCmd {
                enable: true,
                cmd: build_pp_mru_cmd(true),
            }
        );
        // Positive firmware error maps to -EREMOTEIO, !still_ready maps to -ENETDOWN
        assert_eq!(mru_auto.finish_apply(true, 5, true), mru_policy::MRU_EREMOTEIO);
        assert_eq!(mru_auto.finish_apply(true, 0, false), mru_policy::MRU_ENETDOWN);
        assert_eq!(mru_auto.finish_apply(true, 0, true), 0);
        mru_auto.on_full_restart();
        assert_eq!(mru_auto.bss_mask, 0);
        assert_eq!(mru_auto.ack, 0);
        assert_eq!(mru_auto.request, 2);

        // --- ba_scheduler edge cases ---
        let txs_ok = (1u32 << 23) | (4u32 << 26); // format=1, tid=4, ack_err=0
        assert_eq!(txs_ba_trigger_tid(true, true, txs_ok), Some(4));
        assert_eq!(txs_ba_trigger_tid(true, true, txs_ok | (1u32 << 16)), None); // ACK timeout
        assert_eq!(txs_ba_trigger_tid(true, true, 4u32 << 26), None); // format=0

        // Truncated SDO event and max dw_len must never panic
        let mut trunc_pkt = [0u8; 12];
        trunc_pkt[0..4].copy_from_slice(&(5u32 << 20).to_le_bytes());
        trunc_pkt[8..12].copy_from_slice(&((31u32 << 27) | (0u32 << 21) | 7u32).to_le_bytes());
        let mut out = [SdoBaTrigger {
            wlan_idx: 0,
            tid: 0,
            _pad: 0,
        }; 2];
        let s = parse_sdo_ba_triggers(&trunc_pkt, &mut out);
        assert_eq!(s.parsed_events, 1);
        assert_eq!(s.triggers_written, 1);
        assert!(s.truncated);
        assert_eq!(out[0].wlan_idx, 7);

        let mut limiter = BaRateLimiterTable::ZERO;
        let bad_mlo = BaCheckRequest {
            woe_active: true,
            wcid_idx: 130,
            def_wcid_idx: 3,
            wcid_is_sta: true,
            wcid_sta_disabled: false,
            def_is_sta: true,
            def_sta_disabled: false,
            sta_wme: true,
            is_mlo: true,
            mlo_target: true,
            def_is_deflink: true,
            woe_vport: 17,
            woe_mld_secure: false, // not secure yet
            has_ht: true,
            has_he: true,
            has_eht: true,
            ampdu_state_mask: 0,
            tid: 0,
        };
        assert_eq!(
            limiter.try_schedule_tx_ba(&bad_mlo, 10_000),
            BaScheduleDecision::Ineligible
        );

        // --- ctrl_policy edge cases ---
        let mut cfg = CtrlPolicyConfig::new();
        assert_eq!(
            cfg.set_eht160_backoff_qdb(4, true, true, false),
            BackoffUpdateAction::StoredDeferred { qdb: 4 }
        );
        assert_eq!(
            cfg.set_eht160_backoff_qdb(4, true, false, false),
            BackoffUpdateAction::NoChange
        );
        assert_eq!(
            cfg.set_eht160_backoff_qdb(-6, true, false, false),
            BackoffUpdateAction::ApplyNon2gPhys { qdb: -6 }
        );
        let mut unset_lim = [ctrl_policy::SKU_LIMIT_UNSET, 40];
        apply_eht160_mcs12_13_backoff(RadioBand::Band5GHz, &mut unset_lim, 8, 44);
        assert_eq!(unset_lim, [ctrl_policy::SKU_LIMIT_UNSET, 36]);

        assert!(!recommend_dense_sta_ofdma(&cfg, 3));
        assert!(recommend_dense_sta_ofdma(&cfg, 4));
        assert!(is_sta_muru_push_eligible(true, true, true));
        assert!(!is_sta_muru_push_eligible(false, true, true));

        let vht160 = compute_sta_amsdu_policy(
            &cfg,
            StaAmsduInput {
                is_mt7990: true,
                vht_supported: true,
                has_he: false,
                bandwidth: StaBandwidth::Bw160,
                max_amsdu_len: 11454,
            },
        )
        .unwrap();
        assert!(!vht160.vht_capped_to_7991);
        assert_eq!(vht160.effective_max_bytes, 11454);

        let no_woe_red = get_red_tokens(false, &[7168, 16384], 2048);
        assert_eq!(no_woe_red.hw_tkn, [0x4000; 4]);
        assert_eq!(no_woe_red.sw_tkn, 0x2000);
        let mlo_cmd = build_oem_mlo_config_cmd();
        assert_eq!(mlo_cmd.len(), 20);
        assert_eq!(&mlo_cmd[4..10], &[0x06, 0x00, 0x10, 0x00, 0x02, 0x07]);

        // --- telemetry edge cases ---
        assert_eq!(classify_v7_source(0, 0, 0), V7DropSource::Unresolved);
        assert_eq!(classify_v7_source(3, 1, 1), V7DropSource::Unresolved);
        assert_eq!(classify_v7_source(3, 0, 3), V7DropSource::Host);
        assert_eq!(classify_v7_source(3, 1, 2), V7DropSource::Mixed);
        assert_eq!(parse_txs_ppdu_delta((1u32 << 23).to_le(), 0, 0, 0), None);

        let mut link = LinkTelemetry::new();
        link.tx_bytes = 5000;
        link.tx_retries = 12;
        link.tx_failed = 4;
        let s1 = link.snapshot();
        assert_eq!((s1.tx_bytes_delta, s1.tx_retries_delta, s1.tx_failed_delta), (5000, 12, 4));
        link.reset_bases();
        link.tx_bytes = 5500;
        let s2 = link.snapshot();
        assert_eq!((s2.tx_bytes_delta, s2.tx_retries_delta, s2.tx_failed_delta), (500, 0, 0));

        let mut poll = WtblPollThrottle::ZERO;
        // Wrap landing exactly on 0 gets adjusted to 1
        let exact_zero_wrap = u64::MAX - WTBL_POLL_INTERVAL_US + 1;
        assert!(poll.should_poll_sta(true, 1, exact_zero_wrap));
        assert!(!poll.should_poll_sta(true, 1, 0));
        assert!(poll.should_poll_sta(true, 1, 1));
        assert!(poll.should_poll_sta(true, 1024, 1)); // out-of-range WCID always unthrottled
    }
}
