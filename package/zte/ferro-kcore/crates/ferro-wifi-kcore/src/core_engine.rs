// SPDX-License-Identifier: GPL-2.0-only
//! `ferro-wifi-kcore` Core Engine Facade (MLO FSM + PS Engine + Admission Gate + SER FSM)
//! and the 6 deterministic Red->Green Hardware Proof Tests.

#[path = "core_types.rs"]
pub mod core_types;
#[path = "mlo_fsm.rs"]
pub mod mlo_fsm;
#[path = "ps_engine.rs"]
pub mod ps_engine;
#[path = "admission_gate.rs"]
pub mod admission_gate;
#[path = "ser_fsm.rs"]
pub mod ser_fsm;

pub use admission_gate::*;
pub use core_types::*;
pub use mlo_fsm::*;
pub use ps_engine::*;
pub use ser_fsm::*;

#[cfg(test)]
mod proof_tests {
    use super::*;

    const TEST_VPORT: u8 = 16;
    const TEST_MAC: [u8; 6] = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0]; // live iPhone MLO MAC
    const DEF_5G_WCID: u16 = 128; // Band 1 (5 GHz) primary setup WCID
    const SEC_2G_WCID: u16 = 2; // Band 0 (2.4 GHz) partner WCID

    fn make_valid_dual_mlo_sta() -> FwkStaSnap {
        let mut def = FwkLinkSnap::empty();
        def.wcid = DEF_5G_WCID;
        def.ps_span = 520;
        def.rssi_dbm = -54;
        def.retry_permille = 20;
        def.link_id = 0;
        def.band_idx = FWK_BAND_5G;
        def.bss_idx = 1;
        def.woe_vport = 0;
        def.flags = FWK_LINK_F_VALID
            | FWK_LINK_F_STA
            | FWK_LINK_F_PTK_READY
            | FWK_LINK_F_MLD_SECURE
            | FWK_LINK_F_BEACON_OK
            | FWK_LINK_F_HE_CAP
            | FWK_LINK_F_EHT_CAP
            | FWK_LINK_F_CHAN_MATCH
            | FWK_LINK_F_BSSID_VALID
            | FWK_LINK_F_PEER_ADDR_VALID;

        let mut sec = FwkLinkSnap::empty();
        sec.wcid = SEC_2G_WCID;
        sec.ps_span = 520;
        sec.rssi_dbm = -58;
        sec.retry_permille = 15;
        sec.link_id = 1;
        sec.band_idx = FWK_BAND_2G;
        sec.bss_idx = 0;
        sec.woe_vport = 0;
        sec.flags = FWK_LINK_F_VALID
            | FWK_LINK_F_STA
            | FWK_LINK_F_PTK_READY
            | FWK_LINK_F_MLD_SECURE
            | FWK_LINK_F_BEACON_OK
            | FWK_LINK_F_HE_CAP
            | FWK_LINK_F_EHT_CAP
            | FWK_LINK_F_CHAN_MATCH
            | FWK_LINK_F_BSSID_VALID
            | FWK_LINK_F_PEER_ADDR_VALID;

        let mut sta = FwkStaSnap::empty();
        sta.def = def;
        sta.sec = sec;
        sta.flags = FWK_STA_F_MLO
            | FWK_STA_F_VIF_IS_MLD
            | FWK_STA_F_VIF_IS_AP
            | FWK_STA_F_ENCAP_OFFLOAD
            | FWK_STA_F_WME
            | FWK_STA_F_AUTHORIZED
            | FWK_STA_F_MLO_PENDING
            | FWK_STA_F_HW_READY
            | FWK_STA_F_IS_MT7990
            | FWK_STA_F_TARGET_ELIGIBLE
            | FWK_STA_F_DISTINCT_LINK_ADDRS
            | FWK_STA_F_SETUP_BSSID_MATCH
            | FWK_STA_F_DEFLINK_MATCH;
        sta.sta_link_gen = 7;
        sta.vif_link_gen = 7;
        sta.vif_beacon_gen = 7;
        sta.ser_epoch = 1;
        sta.sta_valid_links = 0b11;
        sta.vif_valid_links = 0b11;
        sta.vif_active_links = 0b11;
        sta.peer_mld_links = 0b11;
        sta.woe_setup_wcid = DEF_5G_WCID;
        sta.fw_mld_idx = DEF_5G_WCID;
        sta.deflink_id = 0;
        sta.seclink_id = 1;
        sta.woe_setup_id = 0;
        sta.fw_mld_link_id = 0;
        sta.fw_sec_link_id = 1;
        sta.has_sec = 1;
        sta
    }

    fn clean_hw_snap(tcf_pending: u32, txq_backlog: u32) -> FwkHwEpochSnap {
        FwkHwEpochSnap {
            idm_started: 100,
            idm_done: 100,
            dmad_submitted: 50,
            dmad_consumed: 50,
            partner_submitted: 10,
            partner_consumed: 10,
            idm_pending: 0,
            txq_backlog,
            tcf_pending,
            tcf_pending_valid: 1,
            tcf_stale: 0,
            valid: 1,
            _pad: 0,
        }
    }

    /// Drives the PS worker until the current pending transition settles or `max_steps` hits.
    fn drive_op(
        engine: &mut PsEngineState,
        now_us: u64,
        sta: &FwkStaSnap,
        hw: &FwkHwEpochSnap,
    ) -> FwkPsAction {
        let mut act = FwkPsAction::noop(TEST_VPORT);
        engine.tick_worker(TEST_VPORT, now_us, sta, hw, &mut act);
        if act.eram_write_needed != 0 {
            let is_5g_hold = act.has_flag(FWK_ACT_SINGLE_5G_HOLD_PACING);
            let mut commit_act = FwkPsAction::noop(TEST_VPORT);
            engine.commit_op_result(TEST_VPORT, act.op, is_5g_hold, FWK_OK, now_us, &mut commit_act);
        }
        act
    }

    // -----------------------------------------------------------------------
    // PROOF 1: Bug 1A — Permanent `shape_blocked` causes ps_changes explosion
    //          and >15% punt_tx vs Ferro recoverable exponential backoff
    // -----------------------------------------------------------------------
    #[test]
    fn red_iphone_permanent_shape_blocked_causes_ps_changes_explosion() {
        fn run_iphone_session(cfg: FwkConfig) -> (u32, u64, u64, u32) {
            let mut engine = PsEngineState::new_const(cfg);
            assert!(engine.bind_peer(
                TEST_VPORT,
                DEF_5G_WCID,
                FWK_BAND_5G,
                TEST_MAC,
                true,
                1,
                false,
                1_000,
            ));
            let sta = make_valid_dual_mlo_sta();
            let mut act = FwkPsAction::noop(TEST_VPORT);
            let mut now_us: u64 = 100_000;
            let mut total_pkts: u64 = 0;
            let mut punt_pkts: u64 = 0;

            // Simulate 560 Apple AWDL / PS dual micro-sleep cycles (18 ms sleep every 100 ms;
            // 1000 pkts/cycle: 180 pkts arrive during the 18 ms sleep + 15 pkts during wake drain).
            for cycle in 0u32..560 {
                // Both links enter dual sleep at cycle start.
                engine.on_mcu_ps_sync(TEST_VPORT, false, true, now_us, now_us, &sta, &mut act);
                engine.on_mcu_ps_sync(TEST_VPORT, true, true, now_us, now_us, &sta, &mut act);

                // Dispatch sleep after grace (if configured) or immediately.
                let dispatch_t = now_us + cfg.ps_grace_us as u64;
                let hw_doze = clean_hw_snap(120, 0);
                let _ = drive_op(&mut engine, dispatch_t, &sta, &hw_doze);

                // Inject a one-time 8-hit v7_s3_r16 RF glitch during cycle 0 while in TCF micro-doze.
                if cycle == 0 {
                    engine.on_r16_loss(TEST_VPORT, dispatch_t + 2_000, 8, 0, 8, &mut act);
                    let _ = drive_op(&mut engine, dispatch_t + 2_000, &sta, &hw_doze);
                }

                // Count packets arriving during the 18 ms sleep interval.
                let sleep_end = now_us + 8_000;
                total_pkts += 1000;
                if engine.peer(TEST_VPORT).unwrap().mode_applied == PeerHwMode::IdmFence {
                    // During IDM fence, downlink traffic punts through CPU Q11 (180 pkts/18ms).
                    punt_pkts += 180;
                }

                // Both links wake at +18 ms.
                engine.on_mcu_ps_sync(TEST_VPORT, false, false, sleep_end, sleep_end, &sta, &mut act);
                engine.on_mcu_ps_sync(TEST_VPORT, true, false, sleep_end, sleep_end, &sta, &mut act);

                let wake_hold = if engine.peer(TEST_VPORT).unwrap().mode_applied == PeerHwMode::IdmFence {
                    cfg.wake_hold_idm_us as u64
                } else {
                    cfg.wake_hold_tcf_us as u64
                };
                if engine.peer(TEST_VPORT).unwrap().mode_applied == PeerHwMode::IdmFence {
                    // Wake hold + drain traffic also punts while r36[29] == 1.
                    punt_pkts += 20;
                }
                let wake_done_t = sleep_end + wake_hold;
                let _ = drive_op(&mut engine, wake_done_t, &sta, &clean_hw_snap(0, 4));

                // Let clean-awake timer advance during awake window (e.g. at cycle 60, >5 s clean).
                let awake_check_t = sleep_end + 50_000;
                let _ = drive_op(&mut engine, awake_check_t, &sta, &clean_hw_snap(0, 0));

                now_us += 100_000; // 100 ms per cycle -> 56 seconds total
            }

            let peer = engine.peer(TEST_VPORT).unwrap();
            (peer.ps_changes, punt_pkts, total_pkts, peer.r16_recoveries)
        }

        // RED: Legacy v6.5.0 permanent `shape_blocked` explodes ps_changes >= 1048 & punt_tx > 15%.
        let (leg_ps_changes, leg_punt, leg_total, leg_recov) =
            run_iphone_session(FwkConfig::legacy_v65_for_test());
        let leg_punt_permille = (leg_punt * 1000) / leg_total;
        assert!(
            leg_ps_changes >= 1048,
            "legacy v6.5.0 must reproduce ps_changes explosion (>=1048), got {}",
            leg_ps_changes
        );
        assert!(
            leg_punt_permille > 150,
            "legacy v6.5.0 must reproduce >15% punt_tx, got {} permille",
            leg_punt_permille
        );
        assert_eq!(leg_recov, 0, "legacy v6.5.0 never recovers from shape_blocked");

        // GREEN: Opt-in TCF micro-doze + recoverable r16 backoff (bypass OFF) crushes both metrics.
        let mut opt_doze_cfg = FwkConfig::default_ferro();
        opt_doze_cfg.flags = (opt_doze_cfg.flags & !FWK_CFG_MLO_PS_BYPASS)
            | FWK_CFG_MLO_TCF_DOZE
            | FWK_CFG_R16_PS_HOLD;
        let (ferro_ps_changes, ferro_punt, ferro_total, ferro_recov) =
            run_iphone_session(opt_doze_cfg);
        let ferro_punt_permille = (ferro_punt * 1000) / ferro_total;
        assert!(
            ferro_ps_changes <= 4,
            "Ferro Rust must keep ps_changes <= 4, got {}",
            ferro_ps_changes
        );
        assert!(
            ferro_punt_permille < 5,
            "Ferro Rust must keep punt_tx < 0.5% (<5 permille), got {} permille",
            ferro_punt_permille
        );
        assert!(
            ferro_recov >= 1,
            "Ferro Rust must reset r16 backoff level after 5 s clean awake"
        );

        // Also explicitly verify the full 80ms -> 200ms -> 500ms -> 2000ms exponential backoff ladder
        // and clean 5s reset back to level 0 when opted in.
        let mut ladder = PsEngineState::new_const(opt_doze_cfg);
        ladder.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
        let sta = make_valid_dual_mlo_sta();
        let hw_ok = clean_hw_snap(0, 0);
        let mut act = FwkPsAction::noop(TEST_VPORT);
        let expected_backoffs = [80_000u64, 200_000, 500_000, 2_000_000];
        let mut t = 100_000u64;
        for &exp_cd in &expected_backoffs {
            ladder.on_mcu_ps_sync(TEST_VPORT, false, true, t, t, &sta, &mut act);
            ladder.on_mcu_ps_sync(TEST_VPORT, true, true, t, t, &sta, &mut act);
            t += FwkConfig::default_ferro().ps_grace_us as u64;
            let _ = drive_op(&mut ladder, t, &sta, &hw_ok);
            assert_eq!(ladder.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::TcfMicroDoze);
            ladder.on_r16_loss(TEST_VPORT, t + 1_000, 8, 0, 8, &mut act);
            let cd_until = ladder.peer(TEST_VPORT).unwrap().r16_cooldown_until_us;
            assert_eq!(cd_until - (t + 1_000), exp_cd);
            let _ = drive_op(&mut ladder, t + 1_000, &sta, &hw_ok); // escalates to IdmFence
            // Wake back to Direct and advance past cooldown (still < 5 s clean so backoff does not reset).
            let wake_t = t + 10_000;
            ladder.on_mcu_ps_sync(TEST_VPORT, false, false, wake_t, wake_t, &sta, &mut act);
            ladder.on_mcu_ps_sync(TEST_VPORT, true, false, wake_t, wake_t, &sta, &mut act);
            let _ = drive_op(&mut ladder, wake_t + 1_000, &sta, &hw_ok);
            t = cd_until + 10_000;
        }
        assert_eq!(ladder.peer(TEST_VPORT).unwrap().r16_backoff_level, 3);
        // After 5 s continuous clean awake with r16 == 0, backoff level resets cleanly to 0.
        let _ = drive_op(&mut ladder, t + 5_000_000, &sta, &hw_ok);
        assert_eq!(ladder.peer(TEST_VPORT).unwrap().r16_backoff_level, 0);
        assert_eq!(ladder.peer(TEST_VPORT).unwrap().r16_recoveries, 1);
    }

    // -----------------------------------------------------------------------
    // PROOF 2: Bug 1B & 1D — Sub-ms PS bounce `sleep_pending` amplification
    //          (0 ERAM writes) + <= 6 ms bounded drain (no 250 ms livelock)
    // -----------------------------------------------------------------------
    #[test]
    fn red_sub_ms_ps_bounce_sleep_pending_amplification() {
        let sta = make_valid_dual_mlo_sta();

        // Part A: 400 us PS bounce from Direct mode.
        let run_bounce = |cfg: FwkConfig| -> (u32, u32, u32) {
            let mut engine = PsEngineState::new_const(cfg);
            engine.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
            let mut act = FwkPsAction::noop(TEST_VPORT);

            // Sleep edge at t = 1_000_000 us.
            engine.on_mcu_ps_sync(TEST_VPORT, false, true, 1_000_000, 1_000_000, &sta, &mut act);
            engine.on_mcu_ps_sync(TEST_VPORT, true, true, 1_000_000, 1_000_000, &sta, &mut act);

            // Wake arrives 400 us later, BEFORE worker dispatch!
            engine.on_mcu_ps_sync(TEST_VPORT, false, false, 1_000_400, 1_000_400, &sta, &mut act);
            engine.on_mcu_ps_sync(TEST_VPORT, true, false, 1_000_400, 1_000_400, &sta, &mut act);

            // Run worker passes to let any pending ERAM round-trip complete.
            let hw = clean_hw_snap(0, 0);
            let mut t = 1_000_400;
            for _ in 0..8 {
                let a = drive_op(&mut engine, t, &sta, &hw);
                if a.next_due_us > t {
                    t = a.next_due_us;
                } else {
                    t += 5_000;
                }
            }
            let p = engine.peer(TEST_VPORT).unwrap();
            (p.eram_writes, p.ps_changes, p.grace_cancels)
        };

        // RED: Legacy v6.5.0 `sleep_pending` forces an IDM fence + wake round-trip (>= 2 ERAM writes).
        let (leg_writes, leg_changes, leg_cancels) = run_bounce(FwkConfig::legacy_v65_for_test());
        assert!(
            leg_writes >= 2 && leg_changes >= 2,
            "legacy must force sleep_pending round-trip, got writes={} changes={}",
            leg_writes,
            leg_changes
        );
        assert_eq!(leg_cancels, 0);

        // GREEN: Ferro Rust (with bypass OFF) 1000 us MLO grace cancels sub-ms bounce with ZERO ERAM writes!
        let mut bounce_cfg = FwkConfig::default_ferro();
        bounce_cfg.flags &= !FWK_CFG_MLO_PS_BYPASS;
        let (ferro_writes, ferro_changes, ferro_cancels) = run_bounce(bounce_cfg);
        assert_eq!(ferro_writes, 0, "Ferro must perform 0 ERAM writes on 400 us bounce");
        assert_eq!(ferro_changes, 0, "Ferro must perform 0 ps_changes on 400 us bounce");
        assert_eq!(ferro_cancels, 1, "Ferro must record 1 grace cancel");

        // Band-0 (2.4 GHz) non-MLO non-TCF STA MUST still fence immediately (0 us grace) when bypass OFF!
        {
            let mut non_mlo_2g_sta = make_valid_dual_mlo_sta();
            non_mlo_2g_sta.flags &= !FWK_STA_F_MLO;
            non_mlo_2g_sta.has_sec = 0;
            non_mlo_2g_sta.def.wcid = SEC_2G_WCID;
            non_mlo_2g_sta.def.band_idx = FWK_BAND_2G;
            let mut non_mlo_2g_cfg = FwkConfig::default_ferro();
            non_mlo_2g_cfg.flags &= !FWK_CFG_MLO_PS_BYPASS;
            let mut non_mlo_2g = PsEngineState::new_const(non_mlo_2g_cfg);
            assert!(non_mlo_2g.bind_peer(
                TEST_VPORT,
                SEC_2G_WCID,
                FWK_BAND_2G,
                TEST_MAC,
                false,
                1,
                false,
                1_000,
            ));
            let mut nm_act = FwkPsAction::noop(TEST_VPORT);
            non_mlo_2g.on_mcu_ps_sync(
                TEST_VPORT,
                false,
                true,
                1_000_000,
                1_000_000,
                &non_mlo_2g_sta,
                &mut nm_act,
            );
            assert!(
                !non_mlo_2g.peer(TEST_VPORT).unwrap().grace_active,
                "2.4G non-MLO must NOT arm bounce grace"
            );
            assert_eq!(nm_act.next_due_us, 1_000_000, "2.4G non-MLO sleep must schedule immediately");
            assert!(!nm_act.has_flag(FWK_ACT_ARM_PS_HOLD), "non-MLO normal sleep must NOT arm PS_HOLD");
            let disp = drive_op(&mut non_mlo_2g, 1_000_000, &non_mlo_2g_sta, &clean_hw_snap(0, 0));
            assert_eq!(disp.op, FwkPsOp::SetIdmFence);
            assert!(!disp.has_flag(FWK_ACT_ARM_PS_HOLD));
        }

        // Band-1 (5 GHz) non-MLO STA strictly uses 0 us grace + Direct <-> IdmFence
        // (never trickles through TcfMicroDoze, even if FWK_CFG_MLO_TCF_DOZE is toggled on)!
        {
            let mut non_mlo_5g_sta = make_valid_dual_mlo_sta();
            non_mlo_5g_sta.flags &= !FWK_STA_F_MLO;
            non_mlo_5g_sta.has_sec = 0;
            let mut cfg_with_doze = FwkConfig::default_ferro();
            cfg_with_doze.flags = (cfg_with_doze.flags & !FWK_CFG_MLO_PS_BYPASS) | FWK_CFG_MLO_TCF_DOZE;
            let mut non_mlo_5g = PsEngineState::new_const(cfg_with_doze);
            assert!(non_mlo_5g.bind_peer(
                TEST_VPORT,
                DEF_5G_WCID,
                FWK_BAND_5G,
                TEST_MAC,
                false,
                1,
                false,
                1_000,
            ));
            let mut nm_act = FwkPsAction::noop(TEST_VPORT);
            non_mlo_5g.on_mcu_ps_sync(
                TEST_VPORT,
                false,
                true,
                1_000_000,
                1_000_000,
                &non_mlo_5g_sta,
                &mut nm_act,
            );
            assert!(!non_mlo_5g.peer(TEST_VPORT).unwrap().grace_active);
            assert_eq!(nm_act.next_due_us, 1_000_000);
            let disp = drive_op(&mut non_mlo_5g, 1_000_000, &non_mlo_5g_sta, &clean_hw_snap(0, 0));
            assert_eq!(disp.op, FwkPsOp::SetIdmFence);
            assert_eq!(non_mlo_5g.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::IdmFence);
            non_mlo_5g.on_mcu_ps_sync(
                TEST_VPORT,
                false,
                false,
                1_010_000,
                1_010_000,
                &non_mlo_5g_sta,
                &mut nm_act,
            );
            let wake_disp = drive_op(&mut non_mlo_5g, 1_010_000, &non_mlo_5g_sta, &clean_hw_snap(0, 0));
            assert_eq!(wake_disp.op, FwkPsOp::SetDirect);
            assert_eq!(wake_disp.reason_code, FWK_REASON_WAKE_DRAIN_COMPLETE);
            assert_eq!(non_mlo_5g.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::Direct);
        }

        // Part B: Bounded <= 6 ms drain under continuous Q11 refill (no 250 ms livelock).
        let run_drain = |cfg: FwkConfig, sustained_backlog: u32| -> u32 {
            let mut engine = PsEngineState::new_const(cfg);
            // Start peer fenced in IDM.
            engine.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, true, 1_000);
            let mut act = FwkPsAction::noop(TEST_VPORT);

            // Wake arrives at t = 2_000_000 us.
            let wake_t = 2_000_000u64;
            engine.on_mcu_ps_sync(TEST_VPORT, false, false, wake_t, wake_t, &sta, &mut act);
            engine.on_mcu_ps_sync(TEST_VPORT, true, false, wake_t, wake_t, &sta, &mut act);

            let hw_busy = clean_hw_snap(0, sustained_backlog);
            let mut t = wake_t;
            for _ in 0..400 {
                let a = drive_op(&mut engine, t, &sta, &hw_busy);
                if engine.peer(TEST_VPORT).unwrap().mode_applied == PeerHwMode::Direct {
                    break;
                }
                assert!(a.next_due_us > t, "drain must advance monotonically");
                t = a.next_due_us;
            }
            assert_eq!(
                engine.peer(TEST_VPORT).unwrap().mode_applied,
                PeerHwMode::Direct,
                "peer must finish waking to Direct"
            );
            engine.peer(TEST_VPORT).unwrap().drain_last_us
        };

        // RED: Legacy v6.5.0 livelocks to 250 ms when Q11 keeps backlog=12 (> 8).
        let leg_drain_us = run_drain(FwkConfig::legacy_v65_for_test(), 12);
        assert!(
            leg_drain_us >= 250_000,
            "legacy must reproduce 250 ms drain livelock, got {} us",
            leg_drain_us
        );

        let mut drain_cfg = FwkConfig::default_ferro();
        drain_cfg.flags &= !FWK_CFG_MLO_PS_BYPASS;

        // GREEN 1: Ferro Rust clears backlog=12 (<= 16) immediately with 0 us IDM wake hold!
        let ferro_drain_12_us = run_drain(drain_cfg, 12);
        assert_eq!(
            ferro_drain_12_us, 0,
            "Ferro must drain backlog=12 immediately with 0 us wake hold, got {} us",
            ferro_drain_12_us
        );

        // GREEN 2: Even with moderate sustained backlog=32 (> 16, <= 64), Ferro strictly caps
        // drain at 2_000 us (FWK_PS_WAKE_DRAIN_CAP_US, 125x tighter than 250 ms legacy)!
        let ferro_drain_32_us = run_drain(drain_cfg, 32);
        assert_eq!(
            ferro_drain_32_us, 2_000,
            "Ferro must strictly bound monotonic drain to 2_000 us, got {} us",
            ferro_drain_32_us
        );
    }

    // -----------------------------------------------------------------------
    // PROOF 3: Bug 1E / Bug 2 — Stale CPU0 RX-PM trap rejected, 120 ms TTL
    //          expiry with C clear flags, and silent clear when MCU PS active
    // -----------------------------------------------------------------------
    #[test]
    fn red_woe_rx_cpu0_cpu1_stale_rx_pm_phantom_sleep() {
        let sta = make_valid_dual_mlo_sta();

        // Scenario 1: CPU1 MCU PS_SYNC awake @ t=10_000 vs stale CPU0 RX-PM=2 @ obs_ts=9_800.
        let mut legacy = PsEngineState::new_const(FwkConfig::legacy_v65_for_test());
        let mut opt_cfg = FwkConfig::default_ferro();
        opt_cfg.flags = (opt_cfg.flags & !FWK_CFG_MLO_PS_BYPASS)
            | FWK_CFG_RX_PM_SLEEP_FENCE
            | FWK_CFG_MLO_TCF_DOZE;
        let mut ferro = PsEngineState::new_const(opt_cfg);
        assert_eq!(FwkConfig::default_ferro().rx_pm_ttl_us, 120_000);
        legacy.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
        ferro.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);

        // Verify OEM default (FWK_CFG_RX_PM_SLEEP_FENCE OFF) never creates phantom sleep on rx_pm=2.
        let mut oem = PsEngineState::new_const(FwkConfig::default_ferro());
        oem.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
        let mut oem_act = FwkPsAction::noop(TEST_VPORT);
        oem.on_rx_pm_observe(TEST_VPORT, false, FWK_RX_PM_SLEEP, 20_000, 20_000, &sta, &mut oem_act);
        oem.on_rx_pm_observe(TEST_VPORT, true, FWK_RX_PM_SLEEP, 20_000, 20_000, &sta, &mut oem_act);
        assert_eq!(oem.peer(TEST_VPORT).unwrap().def_rx_pm, FWK_RX_PM_UNKNOWN);
        assert!(!oem.peer(TEST_VPORT).unwrap().wanted_asleep);
        assert_eq!(oem.peer(TEST_VPORT).unwrap().rx_pm_sleep_observed, 2);
        assert_eq!(oem.earliest_due_us(20_000), None);

        let mut act = FwkPsAction::noop(TEST_VPORT);
        // CPU1 MCU says both links are awake at t=10_000 us.
        legacy.on_mcu_ps_sync(TEST_VPORT, false, false, 10_000, 10_000, &sta, &mut act);
        legacy.on_mcu_ps_sync(TEST_VPORT, true, false, 10_000, 10_000, &sta, &mut act);
        ferro.on_mcu_ps_sync(TEST_VPORT, false, false, 10_000, 10_000, &sta, &mut act);
        ferro.on_mcu_ps_sync(TEST_VPORT, true, false, 10_000, 10_000, &sta, &mut act);

        // Stale CPU0 trap with PM=1 (rx_pm=2) from t=9_800 arrives at now=10_050.
        legacy.on_rx_pm_observe(TEST_VPORT, false, FWK_RX_PM_SLEEP, 9_800, 10_050, &sta, &mut act);
        assert_eq!(
            legacy.peer(TEST_VPORT).unwrap().def_rx_pm,
            FWK_RX_PM_SLEEP,
            "legacy v6.5.0 blindly accepts stale CPU0 rx_pm=2"
        );

        ferro.on_rx_pm_observe(TEST_VPORT, false, FWK_RX_PM_SLEEP, 9_800, 10_050, &sta, &mut act);
        assert_eq!(act.reason_code, FWK_REASON_STALE_RX_PM_IGNORED);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().def_rx_pm, FWK_RX_PM_UNKNOWN);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().rx_pm_stale_ignored, 1);
        assert!(!ferro.peer(TEST_VPORT).unwrap().wanted_asleep);

        // Scenario 2: Valid RX-PM=2 on both links @ t=20_000, then WOE RX bypasses CPU0
        // so PM=0 never reaches CPU0 and no MCU PS_SYNC confirms sleep.
        legacy.on_rx_pm_observe(TEST_VPORT, false, FWK_RX_PM_SLEEP, 20_000, 20_000, &sta, &mut act);
        legacy.on_rx_pm_observe(TEST_VPORT, true, FWK_RX_PM_SLEEP, 20_000, 20_000, &sta, &mut act);
        let _ = drive_op(&mut legacy, 20_000, &sta, &clean_hw_snap(0, 0));

        ferro.on_rx_pm_observe(TEST_VPORT, false, FWK_RX_PM_SLEEP, 20_000, 20_000, &sta, &mut act);
        ferro.on_rx_pm_observe(TEST_VPORT, true, FWK_RX_PM_SLEEP, 20_000, 20_000, &sta, &mut act);
        let _ = drive_op(&mut ferro, 25_000, &sta, &clean_hw_snap(0, 0)); // enters TCF micro-doze after 5ms grace
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::TcfMicroDoze);

        // At t = 35_000 us (15 ms) & t = 70_000 us (50 ms), real client sleep MUST NOT
        // falsely wake before the 120 ms (> 1 DTIM) rx_pm_ttl_us window!
        let _ = drive_op(&mut ferro, 35_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().def_rx_pm, FWK_RX_PM_SLEEP);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().rx_pm_ttl_expired, 0);
        let _ = drive_op(&mut ferro, 70_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().def_rx_pm, FWK_RX_PM_SLEEP);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().rx_pm_ttl_expired, 0);

        // Advance past t = 140_000 us (exact 120_000 us rx_pm_ttl_us expiry) and t = 500_000 us.
        let _ = drive_op(&mut legacy, 500_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(
            legacy.peer(TEST_VPORT).unwrap().def_rx_pm,
            FWK_RX_PM_SLEEP,
            "RED: legacy strands rx_pm=2 indefinitely under WOE RX bypass"
        );
        assert!(legacy.peer(TEST_VPORT).unwrap().wanted_asleep);

        let exp_act = drive_op(&mut ferro, 140_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(
            ferro.peer(TEST_VPORT).unwrap().def_rx_pm,
            FWK_RX_PM_UNKNOWN,
            "GREEN: Ferro expires unconfirmed rx_pm=2 at 120_000 us TTL"
        );
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().sec_rx_pm, FWK_RX_PM_UNKNOWN);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().rx_pm_ttl_expired, 2);
        assert!(
            exp_act.has_flag(FWK_ACT_CLEAR_DEF_RX_PM) && exp_act.has_flag(FWK_ACT_CLEAR_SEC_RX_PM),
            "GREEN: Ferro MUST emit C clear flags for both def and sec woe_rx_pm"
        );
        // After TTL wake from IdmFence (escalated at 21ms+36ms=57ms), 0 us IDM wake hold -> Direct immediately.
        assert_eq!(
            ferro.peer(TEST_VPORT).unwrap().mode_applied,
            PeerHwMode::Direct,
            "GREEN: Ferro restores Direct mode cleanly upon TTL expiry"
        );

        // Scenario 3: Redundant RX-PM=2 while MCU PS is ALREADY active MUST clear silently
        // without incrementing rx_pm_ttl_expired and without triggering a false wake!
        let mut mcu_sta = make_valid_dual_mlo_sta();
        mcu_sta.def.flags |= FWK_LINK_F_MCU_PS;
        mcu_sta.sec.flags |= FWK_LINK_F_MCU_PS;
        ferro.on_mcu_ps_sync(TEST_VPORT, false, true, 200_000, 200_000, &mcu_sta, &mut act);
        ferro.on_mcu_ps_sync(TEST_VPORT, true, true, 200_000, 200_000, &mcu_sta, &mut act);
        let prev_ttl_exp = ferro.peer(TEST_VPORT).unwrap().rx_pm_ttl_expired;
        ferro.on_rx_pm_observe(TEST_VPORT, false, FWK_RX_PM_SLEEP, 200_500, 200_500, &mcu_sta, &mut act);
        assert!(
            act.has_flag(FWK_ACT_CLEAR_DEF_RX_PM),
            "redundant rx_pm=2 while def_mcu_ps==true must emit FWK_ACT_CLEAR_DEF_RX_PM"
        );
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().def_rx_pm, FWK_RX_PM_UNKNOWN);
        assert_eq!(
            ferro.peer(TEST_VPORT).unwrap().rx_pm_ttl_expired,
            prev_ttl_exp,
            "redundant rx_pm=2 while MCU PS active must NOT increment rx_pm_ttl_expired"
        );
        assert!(ferro.peer(TEST_VPORT).unwrap().wanted_asleep);
    }

    // -----------------------------------------------------------------------
    // PROOF 4: Bug 2 — 5 GHz AWDL asymmetric sleep -> 2.4 GHz `hw_cross_band` leak
    //          vs Ferro 32 ms primary-5G hold + single-link TCF pacing
    // -----------------------------------------------------------------------
    #[test]
    fn red_5g_awdl_asymmetric_sleep_24g_hw_cross_band_leak() {
        let mut sta = make_valid_dual_mlo_sta();
        // 5 GHz (`def`, link 0) enters asymmetric AWDL sleep while 2.4 GHz (`sec`, link 1) stays awake.
        sta.def.flags |= FWK_LINK_F_MCU_PS;

        let legacy_cfg = FwkConfig::legacy_v65_for_test();
        // Opt-in 32 ms 5G hold + MLO TCF doze config (default production config uses
        // primary_5g_hold_us = 0 to avoid locking host TX onto a sleeping 5G link).
        let mut ferro_cfg = FwkConfig::default_ferro();
        ferro_cfg.primary_5g_hold_us = 32_000;
        ferro_cfg.flags = (ferro_cfg.flags & !FWK_CFG_MLO_PS_BYPASS) | FWK_CFG_MLO_TCF_DOZE;

        // RED: Legacy v6.5.0 spills every frame immediately onto 2.4 GHz and leaves WOE DirectAwake.
        let mut leg_hyst = MloLinkHysteresis::empty();
        let mut leg_spill: u32 = 0;
        let mut leg_woe_unbounded: u32 = 0;
        for step in 0u64..25 {
            let t = 100_000 + step * 1_000; // 25 ms AWDL excursion
            let tx_dec = mlo_select_tx_link(&mut leg_hyst, &legacy_cfg, &sta, t);
            if tx_dec.selected_band == FWK_BAND_2G {
                leg_spill += 1;
            }
            let woe_eval = mlo_evaluate_woe_route(&mut leg_hyst, &legacy_cfg, &sta, false, t);
            if woe_eval.state == MloWoeRouteState::DirectAwake {
                leg_woe_unbounded += 1;
            }
        }
        assert_eq!(leg_spill, 25, "RED: legacy immediately spills host TX onto 2.4 GHz");
        assert_eq!(
            leg_woe_unbounded, 25,
            "RED: legacy leaves WOE DirectAwake causing hw_cross_band flood"
        );

        // GREEN: Ferro Rust holds 5 GHz across the entire 25 ms (< 32 ms) AWDL excursion
        // with cross_band_spill == 0 and engages TCF pacing (fill=8, cap=4096) on WOE!
        let mut ferro_hyst = MloLinkHysteresis::empty();
        let mut ferro_spill: u32 = 0;
        let mut ferro_woe_unbounded: u32 = 0;
        for step in 0u64..25 {
            let t = 100_000 + step * 1_000;
            let tx_dec = mlo_select_tx_link(&mut ferro_hyst, &ferro_cfg, &sta, t);
            if tx_dec.selected_band == FWK_BAND_2G {
                ferro_spill += 1;
            }
            assert_eq!(tx_dec.selected_band, FWK_BAND_5G);
            assert_eq!(tx_dec.hold_5g_active, 1);

            let woe_eval = mlo_evaluate_woe_route(&mut ferro_hyst, &ferro_cfg, &sta, false, t);
            if woe_eval.state == MloWoeRouteState::DirectAwake {
                ferro_woe_unbounded += 1;
            }
            assert_eq!(woe_eval.state, MloWoeRouteState::Hold5gSingleSleepPace);
        }
        assert_eq!(ferro_spill, 0, "GREEN: zero cross-band host TX spill during 25 ms AWDL");
        assert_eq!(ferro_woe_unbounded, 0, "GREEN: zero unbounded WOE spillover during 25 ms AWDL");

        // Verify PS engine engages single-link 5G hold TCF pacing (fill=8, cap=4096) after 5 ms grace.
        let mut ps = PsEngineState::new_const(ferro_cfg);
        ps.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
        let mut act = FwkPsAction::noop(TEST_VPORT);
        ps.on_mcu_ps_sync(TEST_VPORT, false, true, 100_000, 100_000, &sta, &mut act);
        assert_eq!(act.reason_code, FWK_REASON_GRACE_ARMED);
        let pace_act = drive_op(&mut ps, 105_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(pace_act.op, FwkPsOp::SetTcfPace);
        assert_eq!(pace_act.tcf_fill, 8);
        assert_eq!(pace_act.tcf_cap, 4096);
        assert!(pace_act.has_flag(FWK_ACT_SINGLE_5G_HOLD_PACING));
        assert_eq!(ps.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::TcfPace5gHold);

        // Sustained 5 GHz absence >= 32 ms (t = 132_000 us) -> controlled 2.4 GHz fallback!
        let fb_tx = mlo_select_tx_link(&mut ferro_hyst, &ferro_cfg, &sta, 132_000);
        assert_eq!(fb_tx.selected_band, FWK_BAND_2G);
        assert_eq!(fb_tx.fallback_2g_active, 1);
        let fb_woe = mlo_evaluate_woe_route(&mut ferro_hyst, &ferro_cfg, &sta, false, 132_000);
        assert_eq!(fb_woe.state, MloWoeRouteState::Controlled2gFallback);

        // 5 GHz wakes at t = 140_000 us -> immediately re-locks to 5 GHz!
        sta.def.flags &= !FWK_LINK_F_MCU_PS;
        let wake_tx = mlo_select_tx_link(&mut ferro_hyst, &ferro_cfg, &sta, 140_000);
        assert_eq!(wake_tx.selected_band, FWK_BAND_5G);
        assert_eq!(wake_tx.fallback_2g_active, 0);

        // Severe 5 GHz RSSI degradation (-88 dBm <= -82 dBm) requires >= 32 ms hysteresis window.
        sta.def.rssi_dbm = -88;
        let dip_10ms = mlo_select_tx_link(&mut ferro_hyst, &ferro_cfg, &sta, 150_000);
        assert_eq!(dip_10ms.selected_band, FWK_BAND_5G);
        let dip_20ms = mlo_select_tx_link(&mut ferro_hyst, &ferro_cfg, &sta, 160_000);
        assert_eq!(dip_20ms.selected_band, FWK_BAND_5G);
        let sustained_35ms = mlo_select_tx_link(&mut ferro_hyst, &ferro_cfg, &sta, 185_000);
        assert_eq!(sustained_35ms.selected_band, FWK_BAND_2G);
        assert_eq!(sustained_35ms.fallback_2g_active, 1);
    }

    // -----------------------------------------------------------------------
    // PROOF 5: Symptom C — Reactive host-only `PS_HOLD` & 100 ms periodic leak storm
    //          vs Ferro proactive HW+host `PS_HOLD` + adaptive 40->80->160 ms backoff
    // -----------------------------------------------------------------------
    #[test]
    fn red_v7_s3_r16_reactive_hold_and_100ms_leak_storm() {
        let mut sta = make_valid_dual_mlo_sta();
        sta.def.flags |= FWK_LINK_F_MCU_PS;
        sta.sec.flags |= FWK_LINK_F_MCU_PS;

        // RED: Legacy v6.5.0 ignores hw_free r16 and leaks a fresh burst every 100 ms!
        let mut leg = PsEngineState::new_const(FwkConfig::legacy_v65_for_test());
        leg.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
        let mut act = FwkPsAction::noop(TEST_VPORT);
        leg.on_mcu_ps_sync(TEST_VPORT, false, true, 100_000, 100_000, &sta, &mut act);
        leg.on_mcu_ps_sync(TEST_VPORT, true, true, 100_000, 100_000, &sta, &mut act);
        assert!(
            !leg.peer(TEST_VPORT).unwrap().ps_hold_active,
            "RED: legacy does NOT proactively arm PS_HOLD on dual-sleep"
        );

        // hw_free r16 burst (host_free == 0): legacy ignores it!
        leg.on_r16_loss(TEST_VPORT, 102_000, 4, 0, 4, &mut act);
        assert!(
            !leg.peer(TEST_VPORT).unwrap().ps_hold_active,
            "RED: legacy ignores hw_free r16 bursts"
        );

        // Now host_free r16 burst finally arms legacy fixed 100 ms PS_HOLD, followed by 500 ms sleep.
        let mut leg_r16_drops: u32 = 4;
        let mut leg_leak_waves: u32 = 0;
        leg.on_r16_loss(TEST_VPORT, 105_000, 0, 8, 8, &mut act);
        leg_r16_drops += 8;
        assert!(leg.peer(TEST_VPORT).unwrap().ps_hold_active);

        let mut t = 105_000u64;
        while t < 605_000 {
            let until = leg.peer(TEST_VPORT).unwrap().ps_hold_until_us;
            t = until;
            leg.on_ps_hold_timeout(TEST_VPORT, t, &sta, &mut act);
            if act.has_flag(FWK_ACT_CLEAR_PS_HOLD) && act.has_flag(FWK_ACT_TXQ_SCHEDULE) {
                // Cleared hold while still asleep -> leaked 8 host frames -> 8 more r16 drops!
                leg_leak_waves += 1;
                leg_r16_drops += 8;
                leg.on_r16_loss(TEST_VPORT, t + 500, 0, 8, 8, &mut act);
            }
        }
        assert!(
            leg_leak_waves >= 4 && leg_r16_drops >= 32,
            "RED: legacy must exhibit periodic 100 ms leak storm, got waves={} drops={}",
            leg_leak_waves,
            leg_r16_drops
        );

        // GREEN (Opt-out diagnostic): with FWK_CFG_R16_PS_HOLD explicitly cleared, r16
        // records telemetry ONLY and NEVER arms PS_HOLD or 1-frame TIM probe.
        {
            let mut no_r16_cfg = FwkConfig::default_ferro();
            no_r16_cfg.flags &= !(FWK_CFG_R16_PS_HOLD | FWK_CFG_MLO_PS_BYPASS);
            let mut oem = PsEngineState::new_const(no_r16_cfg);
            oem.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);
            oem.on_mcu_ps_sync(TEST_VPORT, false, true, 100_000, 100_000, &sta, &mut act);
            oem.on_mcu_ps_sync(TEST_VPORT, true, true, 100_000, 100_000, &sta, &mut act);
            let s = drive_op(&mut oem, 105_000, &sta, &clean_hw_snap(0, 0));
            assert_eq!(s.op, FwkPsOp::SetIdmFence);
            oem.on_r16_loss(TEST_VPORT, 106_000, 4, 8, 12, &mut act);
            assert_eq!(act.action_flags, 0);
            assert!(!oem.peer(TEST_VPORT).unwrap().ps_hold_active);
            assert_eq!(oem.peer(TEST_VPORT).unwrap().r16_loss_events, 12);
            assert_eq!(oem.peer(TEST_VPORT).unwrap().tx_inflight_limit, 2);
        }

        // GREEN (Opt-in diagnostic A/B): when FWK_CFG_MLO_TCF_DOZE | FWK_CFG_R16_PS_HOLD
        // are opted in, normal r16==0 sleep still avoids TIM starvation while reactive r16
        // uses 1-frame TIM probe along the 40ms -> 80ms -> 160ms adaptive ladder.
        let mut opt_cfg = FwkConfig::default_ferro();
        opt_cfg.flags = (opt_cfg.flags & !FWK_CFG_MLO_PS_BYPASS)
            | FWK_CFG_MLO_TCF_DOZE
            | FWK_CFG_R16_PS_HOLD;
        let mut ferro = PsEngineState::new_const(opt_cfg);
        ferro.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);

        // Test 1: Normal r16==0 dual-sleep MUST NOT arm PS_HOLD (keeps Beacon TIM alive!).
        ferro.on_mcu_ps_sync(TEST_VPORT, false, true, 100_000, 100_000, &sta, &mut act);
        ferro.on_mcu_ps_sync(TEST_VPORT, true, true, 100_000, 100_000, &sta, &mut act);
        let sleep_act = drive_op(&mut ferro, 105_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(sleep_act.op, FwkPsOp::SetTcfPace);
        assert!(
            !ferro.peer(TEST_VPORT).unwrap().ps_hold_active && !sleep_act.has_flag(FWK_ACT_ARM_PS_HOLD),
            "GREEN: normal r16==0 sleep must NOT arm PS_HOLD (no TIM starvation)"
        );
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().ps_hold_arm_count, 0);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().tx_inflight_limit, 2);

        // Test 2: Real hw_free-only r16 burst immediately arms reactive 40ms PS_HOLD!
        ferro.on_r16_loss(TEST_VPORT, 106_000, 4, 0, 4, &mut act);
        assert!(
            ferro.peer(TEST_VPORT).unwrap().ps_hold_active,
            "GREEN: Ferro arms PS_HOLD reactively on hw_free r16 burst"
        );
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().ps_hold_until_us, 106_000 + 40_000);

        // Test 3: Simulate deep sleep across adaptive 40ms -> 80ms -> 160ms ladder.
        // At each timeout, Ferro sends at most 1 TIM probe frame (tx_inflight_limit == 1)
        // instead of Legacy's 8-frame leak storm; if that 1 probe triggers r16, on_r16_loss()
        // immediately re-arms PS_HOLD at the next backoff tier!
        let mut observed_durations = [0u64; 3];
        let mut ferro_r16_drops: u32 = 4; // initial burst
        let mut ft = 106_000u64;
        for step in 0..3 {
            let until = ferro.peer(TEST_VPORT).unwrap().ps_hold_until_us;
            observed_durations[step] = until - ft;
            ft = until;
            ferro.on_ps_hold_timeout(TEST_VPORT, ft, &sta, &mut act);
            assert_eq!(act.reason_code, FWK_REASON_PS_HOLD_TIMEOUT_CLEAR);
            assert!(act.has_flag(FWK_ACT_CLEAR_PS_HOLD));
            assert!(act.has_flag(FWK_ACT_SET_INFLIGHT_LIMIT));
            assert!(act.has_flag(FWK_ACT_TXQ_SCHEDULE));
            assert_eq!(act.tx_inflight_limit, 1, "GREEN: TIM probe capped to 1 frame");
            assert!(!ferro.peer(TEST_VPORT).unwrap().ps_hold_active);
            // Simulate deaf STA: the single TIM probe hits host_free r16 -> re-arms next tier!
            if step < 2 {
                ferro_r16_drops += 1;
                ft += 500;
                ferro.on_r16_loss(TEST_VPORT, ft, 0, 1, 1, &mut act);
                assert!(ferro.peer(TEST_VPORT).unwrap().ps_hold_active);
            }
        }
        assert_eq!(observed_durations, [40_000, 80_000, 160_000]);
        assert!(
            ferro_r16_drops <= 6 && ferro_r16_drops * 4 < leg_r16_drops,
            "GREEN: single-frame TIM probes avoid 8-frame leak storms (ferro={} vs legacy={})",
            ferro_r16_drops,
            leg_r16_drops
        );

        // Wake immediately clears tx_inflight_limit and resets adaptive backoff level to 0,
        // even when wake arrives after TIM probe already cleared ps_hold_active!
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().ps_hold_level, 2);
        sta.def.flags &= !FWK_LINK_F_MCU_PS;
        sta.sec.flags &= !FWK_LINK_F_MCU_PS;
        let mut wake_act_def = FwkPsAction::noop(TEST_VPORT);
        let mut wake_act_sec = FwkPsAction::noop(TEST_VPORT);
        ferro.on_mcu_ps_sync(
            TEST_VPORT,
            false,
            false,
            ft + 10_000,
            ft + 10_000,
            &sta,
            &mut wake_act_def,
        );
        ferro.on_mcu_ps_sync(
            TEST_VPORT,
            true,
            false,
            ft + 10_000,
            ft + 10_000,
            &sta,
            &mut wake_act_sec,
        );
        let combined_wake_flags = wake_act_def.action_flags | wake_act_sec.action_flags;
        assert!(!ferro.peer(TEST_VPORT).unwrap().ps_hold_active);
        assert_eq!(ferro.peer(TEST_VPORT).unwrap().ps_hold_level, 0);
        assert_ne!(combined_wake_flags & FWK_ACT_CLEAR_INFLIGHT_LIMIT, 0);
    }

    // -----------------------------------------------------------------------
    // PROOF 6: Dekker `PS_HOLD` concurrent wake invariant + SER epoch fence &
    //          deterministic rollback + unified T2LM/ATTLM suspend/resume
    // -----------------------------------------------------------------------
    #[test]
    fn red_dekker_ps_hold_concurrent_wake_and_ser_epoch_safety() {
        // Part A: Exhaustive Dekker PS_HOLD vs concurrent wake interleavings.
        let latch = DekkerPsHoldLatch::new();

        // Interleaving 1: Wake finishes before arm starts -> arm MUST abort & leave STA unheld.
        latch.enter_ps_limit(FWK_PS_TX_LIMIT);
        assert!(!latch.wake_clear());
        let outcome = latch.try_arm(50_000, false);
        assert_eq!(
            outcome,
            DekkerArmOutcome::AbortedByConcurrentWake {
                need_txq_schedule: true
            }
        );
        assert!(latch.invariant_holds());

        // Interleaving 2: Arm finishes before wake -> wake clears PS_HOLD & reschedules TXQ.
        latch.enter_ps_limit(FWK_PS_TX_LIMIT);
        assert_eq!(latch.try_arm(90_000, false), DekkerArmOutcome::Armed);
        assert!(latch.is_held(50_000));
        assert!(latch.wake_clear());
        assert!(latch.invariant_holds());

        // Interleaving 3: Exact simultaneous race:
        //   CPU0(arm): sets ps_hold=true
        //   CPU1(wake): sets tx_inflight_limit=0 + smp_mb()
        //   CPU0(arm): smp_mb() + reads tx_inflight_limit==0 -> self-clears ps_hold!
        //   CPU1(wake): swaps ps_hold=false -> at least one side reschedules TXQ, STA is unheld!
        latch.enter_ps_limit(FWK_PS_TX_LIMIT);
        assert!(latch.begin_arm_before_recheck(120_000));
        latch.begin_wake_clear_limit();
        let arm_res = latch.finish_arm_recheck_after_set();
        let wake_sched = latch.finish_wake_clear_hold();
        let arm_sched = matches!(
            arm_res,
            DekkerArmOutcome::AbortedByConcurrentWake {
                need_txq_schedule: true
            }
        );
        assert!(arm_sched || wake_sched, "at least one side must reschedule TXQ");
        assert!(
            latch.invariant_holds(),
            "Dekker invariant violated: awake STA left in PS_HOLD!"
        );

        // Part B: SER FSM explicit phase transitions, pre-SER epoch fence & deterministic rollback.
        let mut ser = SerFsmState::new();
        let mut ps = PsEngineState::new_const(FwkConfig::default_ferro());
        ps.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000);

        let pre_ser_epoch = ser.ser_epoch();
        assert_eq!(pre_ser_epoch, 1);
        assert!(ser.accept_event(pre_ser_epoch));

        // Begin L1 SER with RX bound + TCF enabled.
        let a1 = ser.begin(true, true);
        assert_eq!(a1.phase, FwkSerPhase::Entering);
        assert!(a1.ser_epoch > pre_ser_epoch);
        ps.stop_for_ser(a1.ser_epoch);

        // Pre-SER event arriving during SER MUST be rejected by BOTH SER FSM and PS engine!
        let mut stale_sta = make_valid_dual_mlo_sta();
        stale_sta.ser_epoch = pre_ser_epoch;
        let mut ps_act = FwkPsAction::noop(TEST_VPORT);
        assert!(!ser.accept_event(pre_ser_epoch));
        ps.on_ps_event(TEST_VPORT, true, 50_000, &stale_sta, &mut ps_act);
        assert_eq!(ps_act.reason_code, FWK_REASON_SER_EPOCH_STALE);

        // Verify RX quiesce happens BEFORE TX band fence!
        let a2 = ser.enter_quiesce(true, true);
        assert_eq!(a2.phase, FwkSerPhase::DrainingRx);
        assert!(a2.has_step(FWK_SER_STEP_QUIESCE_RX));
        assert!(!a2.has_step(FWK_SER_STEP_FENCE_TX_BANDS));

        let a3 = ser.on_rx_quiesced(FWK_OK);
        assert_eq!(a3.phase, FwkSerPhase::Quiesced);
        assert!(a3.has_step(FWK_SER_STEP_FENCE_TX_BANDS));

        let a4 = ser.on_tx_fenced(true, true);
        assert_eq!(a4.phase, FwkSerPhase::ResettingTx);
        assert!(a4.has_step(FWK_SER_STEP_RESET_TCF_PAIR));

        let a5 = ser.on_tx_reset_done(FWK_OK);
        assert_eq!(a5.phase, FwkSerPhase::Rebinding);
        assert!(a5.has_step(FWK_SER_STEP_REBIND_WIFI_OPS));

        let a6 = ser.on_rebind_done(true, true);
        assert_eq!(a6.phase, FwkSerPhase::Resuming);
        assert!(a6.has_step(FWK_SER_STEP_ENABLE_WOE));

        let a7 = ser.on_resume_done(true, FWK_OK);
        assert_eq!(a7.phase, FwkSerPhase::Running);
        assert!(a7.has_step(FWK_SER_STEP_RESUME_PS));
        ps.resume_after_ser(a7.ser_epoch, 60_000);

        // Pre-SER epoch is STILL rejected after resume; new epoch is accepted!
        assert!(!ser.accept_event(pre_ser_epoch));
        assert!(ser.accept_event(a7.ser_epoch));
        ps.on_ps_event(TEST_VPORT, true, 61_000, &stale_sta, &mut ps_act);
        assert_eq!(ps_act.reason_code, FWK_REASON_SER_EPOCH_STALE);
        assert!(ps.stale_epoch_drops >= 2);

        // Failure during next SER deterministically rolls back to Detached (native TX).
        let _ = ser.begin(true, true);
        let _ = ser.enter_quiesce(true, true);
        let _ = ser.on_rx_quiesced(FWK_OK);
        let fail_act = ser.on_tx_fenced(true, false); // band 1 stuck not idle!
        assert_eq!(fail_act.phase, FwkSerPhase::Detached);
        assert!(fail_act.has_step(FWK_SER_STEP_ROLLBACK_NATIVE_TX));
        assert_eq!(ser.rollback_count, 1);

        // Part C: Unified T2LM + ATTLM safe mask & suspend/resume without permanent starvation.
        let cfg = FwkConfig::default_ferro();
        let mut t2lm = T2lmWoeState::empty();
        let mut sta = make_valid_dual_mlo_sta();

        // Both ATTLM (link 1) and negotiated T2LM (link 0) disable links -> suspend & block admission.
        let act_s1 = t2lm_evaluate_woe_sync(&mut t2lm, true, 0b11, 0b01, 0b10, true, false, true);
        assert_eq!(act_s1, T2lmWoeAction::SuspendAndWithdraw);
        assert_eq!(t2lm.disabled_links, 0b11);
        assert_eq!(t2lm.suspended, 1);

        sta.neg_ttlm_disabled = 0b01;
        sta.attlm_disabled = 0b10;
        let adm_dormant = evaluate_admission(&cfg, &sta);
        assert_eq!(adm_dormant.admitted, 0);
        assert_eq!(adm_dormant.errno, FWK_EAGAIN);
        assert_eq!(adm_dormant.reason, FWK_ADMIT_T2LM_DORMANT);
        assert_eq!(adm_dormant.t2lm_disabled_mask, 0b11);
        assert_eq!(adm_dormant.mark_t2lm_suspended, 1);

        // Negotiated T2LM clears while ATTLM is STILL active on link 1 -> MUST NOT clobber ATTLM!
        let act_s2 = t2lm_evaluate_woe_sync(&mut t2lm, true, 0b11, 0b00, 0b10, false, false, true);
        assert_eq!(act_s2, T2lmWoeAction::SuspendAndWithdraw);
        assert_eq!(t2lm.disabled_links, 0b10);
        assert_eq!(t2lm.suspended, 1);

        // ATTLM finally clears -> ResumeRecheck fires cleanly (no permanent WOE starvation!).
        let act_s3 = t2lm_evaluate_woe_sync(&mut t2lm, true, 0b11, 0b00, 0b00, false, false, true);
        assert_eq!(act_s3, T2lmWoeAction::ResumeRecheck);
        assert_eq!(t2lm.disabled_links, 0);
        assert_eq!(t2lm.suspended, 0);

        sta.neg_ttlm_disabled = 0;
        sta.attlm_disabled = 0;
        let adm_ok = evaluate_admission(&cfg, &sta);
        assert_eq!(adm_ok.admitted, 1);
        assert_eq!(adm_ok.errno, FWK_OK);
        assert_eq!(adm_ok.setup_wcid, DEF_5G_WCID);
    }

    // -----------------------------------------------------------------------
    // Additional Invariant Tests: Band-Split WCID Allocator & Admission Gate
    // -----------------------------------------------------------------------
    #[test]
    fn mt7993_band_split_wcid_allocator_invariants() {
        let mut mask = [0u32; 16]; // 512 WCIDs

        // Band 0 allocates 1..=127; Band 1 allocates 128..=254.
        let r0 = wcid_alloc_band_split(&mut mask, FWK_BAND_2G, 512);
        assert_eq!(r0.errno, FWK_OK);
        assert_eq!(r0.wcid, 1);
        assert_eq!(r0.fallback_used, 0);

        let r1 = wcid_alloc_band_split(&mut mask, FWK_BAND_5G, 512);
        assert_eq!(r1.errno, FWK_OK);
        assert_eq!(r1.wcid, 128);
        assert_eq!(r1.fallback_used, 0);
        assert!(wcid_is_used(&mask, 128));
        assert!(wcid_free(&mut mask, 128));
        assert!(!wcid_is_used(&mask, 128));

        // Fill Band 1 dedicated pool (128..=254 = 127 slots) -> next Band 1 triggers fallback,
        // never returning 255 from dedicated pool before falling back!
        for expected in 128u16..=254u16 {
            let r = wcid_alloc_band_split(&mut mask, FWK_BAND_5G, 512);
            assert_eq!(r.errno, FWK_OK);
            assert_eq!(r.wcid, expected);
            assert_eq!(r.fallback_used, 0);
        }
        let r_fb = wcid_alloc_band_split(&mut mask, FWK_BAND_5G, 512);
        assert_eq!(r_fb.errno, FWK_OK);
        assert_eq!(r_fb.wcid, 2); // slot 1 already taken by Band 0
        assert_eq!(r_fb.fallback_used, 1);

        // When limit <= 128, Band 1 immediately flags fallback.
        let mut small_mask = [0u32; 4];
        let r_small = wcid_alloc_band_split(&mut small_mask, FWK_BAND_5G, 128);
        assert_eq!(r_small.errno, FWK_OK);
        assert_eq!(r_small.wcid, 1);
        assert_eq!(r_small.fallback_used, 1);
    }

    #[test]
    fn admission_gate_security_and_mlo_invariants() {
        let cfg = FwkConfig::default_ferro();
        let base = make_valid_dual_mlo_sta();
        assert_eq!(evaluate_admission(&cfg, &base).admitted, 1);

        // SW_CRYPTO rejected.
        let mut s = base;
        s.def.flags |= FWK_LINK_F_SW_CRYPTO;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_SW_CRYPTO);

        // 4ADDR rejected.
        let mut s = base;
        s.flags |= FWK_STA_F_4ADDR;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_4ADDR);

        // Encap offload disabled rejected.
        let mut s = base;
        s.flags &= !FWK_STA_F_ENCAP_OFFLOAD;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_NO_ENCAP_OFFLOAD);

        // Missing PTK0 rejected.
        let mut s = base;
        s.def.flags &= !FWK_LINK_F_PTK_READY;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_NO_PTK);

        // Non-zero hw_key_idx rejected.
        let mut s = base;
        s.def.flags |= FWK_LINK_F_HW_KEY_NONZERO;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_NONZERO_KEY_IDX);

        // fw_mld_idx != setup_wcid rejected.
        let mut s = base;
        s.fw_mld_idx = DEF_5G_WCID + 1;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_MLO_IDENTITY_MISMATCH);

        // link_gen mismatch rejected.
        let mut s = base;
        s.sta_link_gen = 99;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_MLO_LINK_GEN_MISMATCH);

        // Identical BSS index across MLO links rejected.
        let mut s = base;
        s.sec.bss_idx = s.def.bss_idx;
        assert_eq!(evaluate_admission(&cfg, &s).reason, FWK_ADMIT_MLO_DISTINCT_BSS_FAIL);

        // Beacon off rejected with transient -EAGAIN for authorized pending MLO STA.
        let mut s = base;
        s.def.flags &= !FWK_LINK_F_BEACON_OK;
        let res = evaluate_admission(&cfg, &s);
        assert_eq!(res.errno, FWK_EAGAIN);
        assert_eq!(res.reason, FWK_ADMIT_BEACON_OR_CSA);
    }

    #[test]
    fn wrap_safe_monotonic_u64_timestamps_and_public_api_coverage() {
        let near_max = u64::MAX - 1_000;
        let wrapped = 4_000u64;
        assert!(time_after_u64(wrapped, near_max));
        assert!(time_before_u64(near_max, wrapped));
        assert!(time_before_eq_u64(near_max, wrapped));
        assert!(time_before_eq_u64(wrapped, wrapped));
        assert_eq!(elapsed_u64(wrapped, near_max), 5_001);
        assert_eq!(remaining_u64(wrapped, near_max), 5_001);
        assert_eq!(remaining_u64(near_max, wrapped), 0);

        // Verify T2LM map helpers & reset.
        let dl = [0b01u16; 8];
        let ul = [0b01u16; 8];
        assert!(t2lm_maps_uniform(&dl, &ul, 0b11));
        assert_eq!(t2lm_neg_disabled_from_maps(0b11, dl[0], ul[0], true), 0b10);
        assert_eq!(t2lm_neg_disabled_from_maps(0b11, dl[0], ul[0], false), 0);
        let mut t2lm = T2lmWoeState::empty();
        t2lm.disabled_links = 0b10;
        t2lm.suspended = 1;
        t2lm.reset();
        assert_eq!(t2lm.disabled_links, 0);
        assert_eq!(t2lm.suspended, 0);

        // Verify admission withdrawal helper & errno/flag constants.
        assert!(should_withdraw_vport(true, false, true, 0));
        assert!(should_withdraw_vport(false, true, true, 0));
        assert!(should_withdraw_vport(false, false, false, 0));
        assert!(should_withdraw_vport(false, false, true, 0b01));
        assert!(!should_withdraw_vport(false, false, true, 0));
        assert_eq!(FWK_MLO_REARMS_MAX, 2);
        assert_eq!(FWK_EBUSY, -16);
        assert_eq!(FWK_EINVAL, -22);
        assert_eq!(FWK_ETIMEDOUT, -110);
        assert_ne!(FWK_LINK_F_PS_HOLD_ACTIVE, 0);

        // Verify in-place initializers, unbind, peer_mut, earliest_due_us, and latch/SER reset.
        let hw_empty = FwkHwEpochSnap::empty();
        assert_eq!(hw_empty.valid, 0);

        let mut ser = SerFsmState::new();
        let _: SerPhase = ser.phase();
        let _ = ser.begin(false, false);
        ser.init_in_place();
        assert_eq!(ser.phase(), SerPhase::Running);
        assert_eq!(ser.ser_epoch(), 1);

        let latch = DekkerPsHoldLatch::new();
        latch.enter_ps_limit(FWK_PS_TX_LIMIT);
        let _ = latch.try_arm(10_000, false);
        latch.reset();
        assert!(latch.invariant_holds());

        let mut ps = PsEngineState::new_const(FwkConfig::legacy_v65_for_test());
        ps.init_in_place(FwkConfig::default_ferro());
        assert!(ps.bind_peer(TEST_VPORT, DEF_5G_WCID, FWK_BAND_5G, TEST_MAC, true, 1, false, 100));
        assert!(ps.earliest_due_us(100).is_none());
        if let Some(p) = ps.peer_mut(TEST_VPORT) {
            p.pending = true;
            p.due_us = 5_000;
        }
        assert_eq!(ps.earliest_due_us(1_000), Some(5_000));
        assert!(ps.unbind_peer(TEST_VPORT, DEF_5G_WCID, TEST_MAC));
        assert!(ps.earliest_due_us(1_000).is_none());
    }

    // -----------------------------------------------------------------------
    // PROOF 7: P0-A MLO 5 GHz Preferred Direct Binding (def=2.4G, sec=5G)
    //          covering Pitfalls #2, #3, #4, #5, #6 + Xiaomi def=5G zero regression
    // -----------------------------------------------------------------------
    fn make_2g_def_5g_sec_mlo_sta() -> FwkStaSnap {
        let link_flags = FWK_LINK_F_VALID
            | FWK_LINK_F_STA
            | FWK_LINK_F_PTK_READY
            | FWK_LINK_F_MLD_SECURE
            | FWK_LINK_F_BEACON_OK
            | FWK_LINK_F_HE_CAP
            | FWK_LINK_F_EHT_CAP
            | FWK_LINK_F_CHAN_MATCH
            | FWK_LINK_F_BSSID_VALID
            | FWK_LINK_F_PEER_ADDR_VALID;

        let mut def = FwkLinkSnap::empty();
        def.wcid = 2; // 2.4 GHz setup/deflink WCID (e.g. Apple MLD associated on 2.4G)
        def.ps_span = 520;
        def.rssi_dbm = -48;
        def.link_id = 0;
        def.band_idx = FWK_BAND_2G;
        def.bss_idx = 0;
        def.flags = link_flags;

        let mut sec = FwkLinkSnap::empty();
        sec.wcid = 131; // 5 GHz partner WCID
        sec.ps_span = 520;
        sec.rssi_dbm = -52;
        sec.link_id = 1;
        sec.band_idx = FWK_BAND_5G;
        sec.bss_idx = 1;
        sec.flags = link_flags;

        let mut sta = FwkStaSnap::empty();
        sta.def = def;
        sta.sec = sec;
        sta.flags = FWK_STA_F_MLO
            | FWK_STA_F_VIF_IS_MLD
            | FWK_STA_F_VIF_IS_AP
            | FWK_STA_F_ENCAP_OFFLOAD
            | FWK_STA_F_WME
            | FWK_STA_F_AUTHORIZED
            | FWK_STA_F_MLO_PENDING
            | FWK_STA_F_HW_READY
            | FWK_STA_F_IS_MT7990
            | FWK_STA_F_TARGET_ELIGIBLE
            | FWK_STA_F_DISTINCT_LINK_ADDRS
            | FWK_STA_F_SETUP_BSSID_MATCH
            | FWK_STA_F_SEC_BSSID_MATCH
            | FWK_STA_F_DEFLINK_MATCH;
        sta.sta_link_gen = 1;
        sta.vif_link_gen = 1;
        sta.vif_beacon_gen = 1;
        sta.ser_epoch = 1;
        sta.sta_valid_links = 0b11;
        sta.vif_valid_links = 0b11;
        sta.vif_active_links = 0b11;
        sta.peer_mld_links = 0b11;
        sta.woe_setup_wcid = 2;
        sta.fw_mld_idx = 2;
        sta.deflink_id = 0;
        sta.seclink_id = 1;
        sta.woe_setup_id = 0;
        sta.fw_mld_link_id = 0;
        sta.fw_sec_link_id = 1;
        sta.has_sec = 1;
        sta
    }

    #[test]
    fn p0a_mlo_2g_setup_prefers_5g_direct_and_avoids_all_6_pitfalls() {
        let cfg = FwkConfig::default_ferro();
        let base = make_2g_def_5g_sec_mlo_sta();

        // 1. Happy path: def=2.4G (wcid=2), sec=5G (wcid=131) -> admits 5G WOE1 direct!
        let adm = evaluate_admission(&cfg, &base);
        assert_eq!(adm.admitted, 1);
        assert_eq!(adm.errno, FWK_OK);
        assert_eq!(adm.setup_wcid, 131);
        assert_eq!(adm.band_idx, FWK_BAND_5G);
        assert_eq!(adm.bss_idx, 1);

        // 2. Pitfall #4: 5G sec BSSID mismatch -> rejected (never publishes stale 2.4G BSSID).
        let mut bad_sec_bssid = base;
        bad_sec_bssid.flags &= !FWK_STA_F_SEC_BSSID_MATCH;
        let adm_bad_bssid = evaluate_admission(&cfg, &bad_sec_bssid);
        assert_eq!(adm_bad_bssid.admitted, 0);
        assert_eq!(adm_bad_bssid.reason, FWK_ADMIT_BSSID_MISMATCH);

        // 3. Pitfall #6: 5G sec transiently missing PTK_READY or MLD_SECURE (AUTHORIZE race)
        //    -> returns -EAGAIN to trigger woe_retry instead of pinning to 2.4G!
        for missing in [FWK_LINK_F_PTK_READY, FWK_LINK_F_MLD_SECURE, FWK_LINK_F_CHAN_MATCH] {
            let mut race = base;
            race.sec.flags &= !missing;
            let res = evaluate_admission(&cfg, &race);
            assert_eq!(res.admitted, 0);
            assert_eq!(res.errno, FWK_EAGAIN);
            assert_eq!(res.reason, FWK_ADMIT_MLO_SEC_LINK_INVALID);
        }

        // 4. Round-1 P1-1: 5G transiently unavailable (CSA / offchannel / !BEACON_OK)
        //    MUST return -EAGAIN instead of pinning onto 2.4G WOE0, so once 5G recovers
        //    the STA immediately admits straight onto 5G WOE1!
        {
            let mut csa = base;
            csa.sec.flags |= FWK_LINK_F_CSA_ACTIVE;
            let res = evaluate_admission(&cfg, &csa);
            assert_eq!(res.admitted, 0);
            assert_eq!(res.errno, FWK_EAGAIN);
            assert_eq!(res.reason, FWK_ADMIT_MLO_SEC_LINK_INVALID);

            // Once CSA clears -> immediately admits onto 5G WOE1 (wcid=131, band=1)!
            csa.sec.flags &= !FWK_LINK_F_CSA_ACTIVE;
            let res_rec = evaluate_admission(&cfg, &csa);
            assert_eq!(res_rec.admitted, 1);
            assert_eq!(res_rec.setup_wcid, 131);
            assert_eq!(res_rec.band_idx, FWK_BAND_5G);

            let mut offch = base;
            offch.sec.flags |= FWK_LINK_F_OFFCHANNEL;
            let res2 = evaluate_admission(&cfg, &offch);
            assert_eq!(res2.admitted, 0);
            assert_eq!(res2.errno, FWK_EAGAIN);
            assert_eq!(res2.reason, FWK_ADMIT_MLO_SEC_LINK_INVALID);

            let mut nobcn = base;
            nobcn.sec.flags &= !FWK_LINK_F_BEACON_OK;
            let res3 = evaluate_admission(&cfg, &nobcn);
            assert_eq!(res3.admitted, 0);
            assert_eq!(res3.errno, FWK_EAGAIN);
            assert_eq!(res3.reason, FWK_ADMIT_MLO_SEC_LINK_INVALID);
        }

        // 4b. Round-1 P1-3: Unbound (woe_vport == 0, woe_direct_id == UNSPECIFIED) pre-admit
        //     route evaluation for dual-link 2.4G-setup + 5G-partner:
        //     - 2.4G asleep + 5G awake (even with pair == false) -> DirectAwake (never blocks 5G retry/upgrade!)
        //     - 5G asleep + 2.4G awake -> Controlled2gFallback (never spins woe_rekey_work!)
        {
            let mut pre = base;
            pre.def.woe_vport = 0;
            pre.woe_direct_id = FWK_LINK_UNSPECIFIED;
            pre.def.flags |= FWK_LINK_F_MCU_PS;
            pre.sec.flags &= !FWK_LINK_F_MCU_PS;
            pre.def.ps_span = 0;
            pre.sec.ps_span = 0;
            let mut pre_hyst = MloLinkHysteresis::empty();
            let ev_pre_5g_awake = mlo_evaluate_woe_route(&mut pre_hyst, &cfg, &pre, true, 5_000);
            assert_eq!(ev_pre_5g_awake.state, MloWoeRouteState::DirectAwake);

            pre.def.flags &= !FWK_LINK_F_MCU_PS;
            pre.sec.flags |= FWK_LINK_F_MCU_PS;
            let ev_pre_5g_sleep = mlo_evaluate_woe_route(&mut pre_hyst, &cfg, &pre, false, 6_000);
            assert_eq!(ev_pre_5g_sleep.state, MloWoeRouteState::Controlled2gFallback);
        }

        // 5. Pitfall #5 (5G partner link removed while keeping deflink anchor in peer_mld_links):
        //    single-link 2.4G MLO safely falls back to 2.4G WOE0!
        {
            let mut single_after_rem = base;
            single_after_rem.has_sec = 0;
            single_after_rem.seclink_id = 0;
            single_after_rem.sta_valid_links = 0b01;
            single_after_rem.peer_mld_links = 0b11; // PEER_MLD_INFO stays anchored from assoc
            let res = evaluate_admission(&cfg, &single_after_rem);
            assert_eq!(res.admitted, 1);
            assert_eq!(res.setup_wcid, 2);
            assert_eq!(res.band_idx, FWK_BAND_2G);
            assert_eq!(res.bss_idx, 0);
        }

        // 6. Pitfall #2 & #3: PS engine bound to 5G direct (wcid=131, band=1) while
        //    control plane stays on 2.4G def (wcid=2, setup_id=0).
        let mut sta = base;
        sta.woe_direct_id = 1;
        sta.woe_direct_band = FWK_BAND_5G;
        assert!(sta.direct_is_sec());
        assert_eq!(sta.direct_link().wcid, 131);

        let mut ps = PsEngineState::new_const(cfg);
        assert!(ps.bind_peer(TEST_VPORT, 131, FWK_BAND_5G, TEST_MAC, true, 1, true, 1_000));
        let mut act = FwkPsAction::noop(TEST_VPORT);

        // Initial bind starts fenced; wake_ready MUST validate control-plane def (wcid=2)
        // AND data-plane direct sec (wcid=131) and transition to SetDirect!
        ps.on_ps_event(TEST_VPORT, false, 2_000, &sta, &mut act);
        let wake_act = drive_op(&mut ps, 2_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(wake_act.op, FwkPsOp::SetDirect);
        assert_eq!(ps.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::Direct);

        // Pitfall #2: 2.4G def sleeps while 5G direct (sec) stays awake, EVEN with pair=false
        // (ps_span=0) -> MUST stay DirectAwake (never fence awake 5G WOE1)!
        sta.def.flags |= FWK_LINK_F_MCU_PS;
        sta.def.ps_span = 0;
        sta.sec.ps_span = 0;
        ps.on_mcu_ps_sync(TEST_VPORT, false, true, 10_000, 10_000, &sta, &mut act);
        assert!(!ps.peer(TEST_VPORT).unwrap().wanted_asleep);
        assert_eq!(ps.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::Direct);
        let mut hyst = MloLinkHysteresis::empty();
        let ev_2g_sleep = mlo_evaluate_woe_route(&mut hyst, &cfg, &sta, true, 10_000);
        assert_eq!(ev_2g_sleep.state, MloWoeRouteState::DirectAwake);

        // Pitfall #3 (ANTI-FLOOD): 5G direct (sec) sleeps while 2.4G def is awake!
        // With default primary_5g_hold_us=0, WOE1 MUST IMMEDIATELY SetIdmFence
        // (NEVER SetDirect into sleeping 5G wcid=131!) and MUST NOT throttle Host TX
        // (`tx_inflight_limit == 0`, so CPU Host TX drives awake 2.4G at full speed)!
        sta.def.flags &= !FWK_LINK_F_MCU_PS;
        sta.sec.flags |= FWK_LINK_F_MCU_PS;
        sta.def.ps_span = 520;
        sta.sec.ps_span = 520;
        ps.on_mcu_ps_sync(TEST_VPORT, false, false, 20_000, 20_000, &sta, &mut act);
        ps.on_mcu_ps_sync(TEST_VPORT, true, true, 20_000, 20_000, &sta, &mut act);
        assert!(ps.peer(TEST_VPORT).unwrap().wanted_asleep);
        assert_eq!(ps.peer(TEST_VPORT).unwrap().tx_inflight_limit, 0);
        assert!(!ps.peer(TEST_VPORT).unwrap().grace_active);
        let fence_act = drive_op(&mut ps, 20_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(fence_act.op, FwkPsOp::SetIdmFence);
        assert_eq!(ps.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::IdmFence);

        // Even after >= 50 ms of 5G sleep (2.4G still awake), WOE1 stays fenced!
        ps.tick_worker(TEST_VPORT, 70_000, &sta, &clean_hw_snap(0, 0), &mut act);
        assert_eq!(act.op, FwkPsOp::Noop);
        assert_eq!(ps.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::IdmFence);

        // 5G direct wakes up -> immediately releases IDM fence back to 5G WOE1 Direct!
        sta.sec.flags &= !FWK_LINK_F_MCU_PS;
        ps.on_mcu_ps_sync(TEST_VPORT, true, false, 80_000, 80_000, &sta, &mut act);
        assert!(!ps.peer(TEST_VPORT).unwrap().wanted_asleep);
        let unwake_act = drive_op(&mut ps, 80_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(unwake_act.op, FwkPsOp::SetDirect);
        assert_eq!(ps.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::Direct);

        // 7. Pitfall #3 with optional primary_5g_hold_us=32ms + TCF pacing enabled:
        //    <32ms enters TcfPace5gHold; at >=32ms escalates to SetIdmFence (NEVER SetDirect)!
        let mut hold_cfg = cfg;
        hold_cfg.primary_5g_hold_us = 32_000;
        hold_cfg.flags |= FWK_CFG_MLO_TCF_DOZE;
        let mut ps_hold = PsEngineState::new_const(hold_cfg);
        assert!(ps_hold.bind_peer(TEST_VPORT, 131, FWK_BAND_5G, TEST_MAC, true, 1, false, 1_000));
        sta.sec.flags |= FWK_LINK_F_MCU_PS;
        ps_hold.on_mcu_ps_sync(TEST_VPORT, true, true, 100_000, 100_000, &sta, &mut act);
        let pace = drive_op(&mut ps_hold, 105_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(pace.op, FwkPsOp::SetTcfPace);
        assert_eq!(ps_hold.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::TcfPace5gHold);
        let esc = drive_op(&mut ps_hold, 132_000, &sta, &clean_hw_snap(0, 0));
        assert_eq!(esc.op, FwkPsOp::SetIdmFence);
        assert_eq!(ps_hold.peer(TEST_VPORT).unwrap().mode_applied, PeerHwMode::IdmFence);
        assert_eq!(ps_hold.peer(TEST_VPORT).unwrap().tx_inflight_limit, 0);

        // 8. Xiaomi zero-regression: def=5G (wcid=128), sec=2.4G (wcid=2) still binds def=128!
        let xiaomi = make_valid_dual_mlo_sta();
        let x_adm = evaluate_admission(&cfg, &xiaomi);
        assert_eq!(x_adm.admitted, 1);
        assert_eq!(x_adm.setup_wcid, DEF_5G_WCID);
        assert_eq!(x_adm.band_idx, FWK_BAND_5G);
        assert_eq!(x_adm.bss_idx, 1);
    }
}
