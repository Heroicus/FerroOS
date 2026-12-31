// SPDX-License-Identifier: GPL-2.0-only
//! `ferro-fttr`: Pure-Rust Unified FTTR Mini-OLT & OMCI Daemon (complete `zte-fttrd` replacement).
//!
//! Zero external crates, zero `libubus`/`libubox`/`libuci`.

pub mod bosa;
pub mod cli;
pub mod config;
pub mod ipc;
pub mod omci;
pub mod types;
pub mod zx201;

pub use cli::run_cli;

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::thread;

    use ferro_common::json::JsonValue;
    use ferro_wifi_ctl::ubus_wire::{
        decode_blobmsg_to_json, encode_blobmsg_from_json, BlobBuf, UbusFrame, UBUS_ATTR_DATA,
        UBUS_ATTR_METHOD, UBUS_ATTR_OBJID, UBUS_ATTR_OBJPATH, UBUS_ATTR_OBJTYPE, UBUS_ATTR_STATUS,
        UBUS_MSG_ADD_OBJECT, UBUS_MSG_DATA, UBUS_MSG_HELLO, UBUS_MSG_INVOKE,
        UBUS_MSG_REMOVE_OBJECT, UBUS_MSG_STATUS, UBUS_STATUS_NOT_SUPPORTED, UBUS_STATUS_OK,
    };
    use zwrt_olt::bus::{
        InMemoryBus, LaserLeaseResult, LaserLeaseState, MockUx3326I2c, Ux3326I2cBus, Zx279201Bus,
    };
    use zwrt_olt::ux3326::{crc32_le, Ux3326Calibration};

    use crate::bosa;
    use crate::cli;
    use crate::config;
    use crate::ipc::{self, UbusFttrAdapter, UdsRpcServer};
    use crate::omci::{
        self, MockOmciTransport, OmciRecvOutcome, OmciWireFrame, OMCI_ACT_GET, OMCI_ACT_MIB_RESET,
        OMCI_ACT_SET, OMCI_DEV_ID_BASELINE, OMCI_ETYPE, OMCI_TPID, OMCI_TRAILER_LEN,
    };
    use crate::types::{
        err, reg, Clock, DriftMode, FttrContext, MibEntry, MockClock, MockSysfsIo, OfflineWhy,
        OmciProvPhase, OnuState, UrxProfile, FTTR_DRIFT_MAX_NET, FTTR_GARBLED_MAX, FTTR_MAX_ONUS,
        FTTR_MAX_RELOCKS, FTTR_MIB_UBUS_MAX, FTTR_T3_PRERANGED, FTTR_T3_RANGED,
        UX3326S_CAL_SIZE, UX3326_CAL_SIZE,
    };
    use crate::zx201::{self, BwmEntry, BWM_EMPTY_ACCESS, BWM_END_OF_FRM, BWM_END_OF_MAP};

    fn make_temp_dir(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let short_tag = &tag[..tag.len().min(8)];
        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "fft_{short_tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn make_valid_ux3326s_blob() -> Vec<u8> {
        let mut lower_a2 = [0u8; 108];
        for i in 0..40 {
            lower_a2[0x2c + i] = (i as u8) + 1;
        }
        let mut page80 = [0u8; 44];
        page80[0] = 0x11;
        page80[0x10] = 0x00; // reg 0x90 latch
        let mut p81 = [0u16; 84];
        let mut p82 = [0u16; 84];
        let mut p83 = [0u16; 42];
        let mut p84 = [0u16; 42];
        let mut p85 = [0u8; 42];
        for i in 0..84 {
            p81[i] = 200 + (i as u16);
            p82[i] = 300 + (i as u16);
        }
        for i in 0..42 {
            p83[i] = 150 + (i as u16);
            p84[i] = 250 + (i as u16);
            p85[i] = ((i % 60) + 1) as u8;
        }
        Ux3326Calibration::build_5744_blob(&lower_a2, &page80, &p81, &p82, &p83, &p84, &p85)
    }

    fn make_test_ctx(
        dir: &Path,
        serdes_rate: u32,
        urx_profile: UrxProfile,
    ) -> (
        FttrContext,
        Arc<InMemoryBus>,
        Arc<MockClock>,
        Arc<MockSysfsIo>,
        Arc<MockOmciTransport>,
    ) {
        let clock = Arc::new(MockClock::new(1000));
        let sysfs = Arc::new(MockSysfsIo::new(dir));
        let bus = Arc::new(InMemoryBus::new_zx279201());
        let omci_tx = Arc::new(MockOmciTransport::new());

        bus.seed_reg(reg::PON_SERDES_RATE, serdes_rate);
        bus.seed_reg(reg::RSSI_TRIG, 0x0012_3456);
        bus.seed_reg(reg::GREG_XGPON_SEL, 0x0200_0254);
        bus.seed_reg(reg::URX_PON_201, 0x07f9_07ff);

        let mut ctx = FttrContext::new(clock.clone(), sysfs.clone());
        ctx.bus = Some(bus.clone());
        ctx.omci = Some(omci_tx.clone());
        ctx.bosa.calibrated = true;
        ctx.cfg.enabled = true;
        ctx.cfg.auto_auth = true;
        ctx.cfg.urx_profile = urx_profile;
        ctx.cfg.drift_mode = DriftMode::Auto;
        (ctx, bus, clock, sysfs, omci_tx)
    }

    #[test]
    fn cli_help_and_unknown_args_contract() {
        assert_eq!(cli::run_cli(&["zte-fttrd".into(), "--help".into()]), 0);
        assert_eq!(cli::run_cli(&["zte-fttrd".into(), "-h".into()]), 0);
        assert_eq!(
            cli::run_cli(&["zte-fttrd".into(), "--bogus-flag".into()]),
            2
        );
    }

    #[test]
    fn urx_stock_legacy_and_native_profiles_exact_registers_and_ploamd() {
        let dir = make_temp_dir("urx_profiles");

        // 1. 2x oversampling (BIT25 == 0) + Auto -> Stock
        let (mut ctx, bus, _, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        assert_eq!(zx201::olt_hw_init(&mut ctx), Ok(()));
        assert!(ctx.urx_2x);
        assert_eq!(ctx.urx_prof, UrxProfile::Stock);
        assert!(ctx.urx_ind_ok);
        assert_eq!(ctx.effective_drift_mode(), DriftMode::On);
        assert_eq!(bus.peek_reg(reg::OPT_CTRL_CFG), 0x0000_0008);
        assert_eq!(bus.peek_reg(reg::GREG_XGPON_SEL), 0x0000_0f54);
        assert_eq!(bus.peek_reg(reg::URX_DEL_CFG1), 0x2fab_5983);
        assert_eq!(bus.peek_reg(reg::URX_ALARMCFG), 0x0000_0344);
        assert_eq!(bus.peek_reg(reg::URX_PLM_CRC_FIL_EN), 1);
        assert_eq!(bus.peek_reg(reg::URX_RXCFG), 0x0000_010c);
        assert_eq!(bus.peek_reg(reg::URX_NBCDR), 0x0001_0400);
        assert_eq!(bus.peek_reg(reg::URX_WIN_CFG), 0x301d_211d);
        assert_eq!(bus.peek_reg(reg::URX_PONRST), 0xa62e_9939);
        assert_eq!(bus.peek_reg(reg::RSSI_TRIG), 0x0012_3456 | (1 << 30));
        assert_eq!(bus.peek_reg(reg::URX_OPT_RSTCFG), 0x000d_0039);
        assert_eq!(bus.peek_reg(reg::URX_BCDR_RSTCFG), 0x0000_142e);
        assert_eq!(bus.peek_reg(reg::URX_BCDR_SETCFG), 0x0000_1430);
        assert_eq!(bus.peek_reg(reg::URX_PON_201), 0x07fd_07ff);
        assert_eq!(bus.peek_reg(reg::DBA_PLO_BYTE_G), 0x3101_3100);
        assert_eq!(bus.peek_reg(reg::DBA_PLO_BYTE_G2), 0x5101_4200);

        // Verify double-latch of PONRST before and after BCDR_SETCFG
        let writes: Vec<(u32, u32)> = bus
            .ops()
            .into_iter()
            .filter_map(|op| match op {
                zwrt_olt::bus::BusOp::Write { addr, val } => Some((addr, val)),
                _ => None,
            })
            .collect();
        let p1 = writes
            .iter()
            .position(|&w| w == (reg::URX_PONRST, 0xa62e_9939))
            .unwrap();
        let r92 = writes
            .iter()
            .position(|&w| w == (reg::URX_BCDR_SETCFG, 0x0000_1430))
            .unwrap();
        let p2 = writes[r92 + 1..]
            .iter()
            .position(|&w| w == (reg::URX_PONRST, 0xa62e_9939));
        assert!(p1 < r92 && p2.is_some());

        // Broadcast Upstream_Overhead[7]=0x20 + Extended_Burst_Length=0x77/0x11
        let tx = bus.gpon_tx_ploams();
        assert!(tx.len() >= 2);
        assert_eq!((tx[0].words[0] >> 16) & 0xffff, 0xff01);
        assert_eq!((tx[0].words[2] >> 16) & 0xff, 0x20);
        assert_eq!((tx[1].words[0] >> 16) & 0xffff, 0xff14);
        assert_eq!((tx[1].words[0] >> 8) & 0xff, FTTR_T3_PRERANGED as u32);
        assert_eq!(tx[1].words[0] & 0xff, FTTR_T3_RANGED as u32);

        // 2. 2x + Legacy
        let (mut ctx_leg, bus_leg, _, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Legacy);
        assert_eq!(zx201::olt_hw_init(&mut ctx_leg), Ok(()));
        assert_eq!(ctx_leg.urx_prof, UrxProfile::Legacy);
        assert_eq!(bus_leg.peek_reg(reg::OPT_CTRL_CFG), 0x0000_000b);
        assert_eq!(bus_leg.peek_reg(reg::URX_RXCFG), 0x0000_10ee);
        assert_eq!(bus_leg.peek_reg(reg::URX_PONRST), 0xa640_9939);

        // 3. Native 1.244G (BIT25 == 1)
        let (mut ctx_nat, bus_nat, _, _, _) = make_test_ctx(&dir, 0x6200_2200, UrxProfile::Auto);
        assert_eq!(zx201::olt_hw_init(&mut ctx_nat), Ok(()));
        assert!(!ctx_nat.urx_2x);
        assert_eq!(ctx_nat.effective_drift_mode(), DriftMode::Off);
        assert_eq!(bus_nat.peek_reg(reg::URX_WIN_CFG), 0x3f17_3019);
        assert_eq!(bus_nat.peek_reg(reg::URX_PONRST), 0x142c_a637);
        assert_ne!(bus_nat.peek_reg(reg::URX_PON_201) & (1 << 18), 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn drift_control_dowi_gate_cap_and_eqd_nudge() {
        let dir = make_temp_dir("drift");
        let (mut ctx, bus, clock, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        let o = &mut ctx.onus[0];
        o.present = true;
        o.online = true;
        o.onu_id = 0;
        o.eqd_bits = 200_000;
        o.eqd_adj = 1;
        o.sn = "ZTEG00000001".into();

        // Seed URX indirect drift counters: pos = (10 << 16) | 50 -> avg_p = 5 >= lim(4)
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            reg::URX_INFO_DRIFT_POS,
            vec![(10 << 16) | 50],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            reg::URX_INFO_DRIFT_NEG,
            vec![0],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_ALARM as u16,
            0,
            vec![0],
        );

        // Tick 1 opens window only
        zx201::olt_drift_tick(&mut ctx);
        assert_eq!(ctx.onus[0].drift_steps, 0);
        assert_eq!(ctx.onus[0].eqd_bits, 200_000);

        // Tick 2 without DOWi -> increments drift_no_dowi, no EqD move
        clock.advance_ms(100);
        zx201::olt_drift_tick(&mut ctx);
        assert_eq!(ctx.onus[0].drift_steps, 0);
        assert_eq!(ctx.onus[0].drift_no_dowi, 1);

        // With DOWi set -> positive drift shifts EqD by -4
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_ALARM as u16,
            0,
            vec![reg::URX_ALARM_DOWI],
        );
        clock.advance_ms(100);
        zx201::olt_drift_tick(&mut ctx);
        assert_eq!(ctx.onus[0].drift_steps, 1);
        assert!(ctx.onus[0].drift_dowi);
        assert_eq!(ctx.onus[0].drift_net, -4);
        assert_eq!(ctx.onus[0].eqd_bits, 199_996);

        // Negative drift with DOWi -> shifts +4 up to cap +64
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            reg::URX_INFO_DRIFT_POS,
            vec![0],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            reg::URX_INFO_DRIFT_NEG,
            vec![(10 << 16) | 60],
        );
        for _ in 0..25 {
            clock.advance_ms(100);
            zx201::olt_drift_tick(&mut ctx);
        }
        assert_eq!(ctx.onus[0].drift_net, FTTR_DRIFT_MAX_NET);
        assert!(ctx.onus[0].drift_capped);
        assert_eq!(ctx.onus[0].eqd_bits, 200_000 + FTTR_DRIFT_MAX_NET as u32);

        // eqd_nudge bounds (-32..=32)
        assert_eq!(zx201::olt_eqd_nudge(&mut ctx, 0, 33), Err(err::EINVAL));
        assert_eq!(zx201::olt_eqd_nudge(&mut ctx, 0, -33), Err(err::EINVAL));
        assert_eq!(zx201::olt_eqd_nudge(&mut ctx, 0, -16), Ok(()));
        assert_eq!(
            ctx.onus[0].eqd_bits,
            200_000 + FTTR_DRIFT_MAX_NET as u32 - 16
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dba_32_onu_scaling_rogue_isolation_and_per_onu_stats() {
        let dir = make_temp_dir("dba_32_stats");
        let (mut ctx, bus, _, sysfs, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        // Allocate all 32 ONUs, 33rd returns None
        for i in 0..FTTR_MAX_ONUS {
            let raw_sn = [b'Z', b'T', b'E', b'G', 0, 0, 0, (i + 1) as u8];
            let sn = zx201::format_gpon_sn(&raw_sn);
            let slot = zx201::alloc_or_find_onu(&mut ctx, &sn, &raw_sn).unwrap();
            assert_eq!(slot, i);
            ctx.onus[slot].online = true;
            ctx.onus[slot].state = OnuState::OmciSynced;
        }
        assert!(zx201::alloc_or_find_onu(&mut ctx, "ZTEG00000021", &[b'Z', b'T', b'E', b'G', 0, 0, 0, 33]).is_none());

        // 32-ONU steady DBA BWmap grant width == 257 B
        zx201::dba_rebuild_steady_map(&mut ctx);
        assert_eq!(ctx.us_data_grant_bytes, 257);

        // Rogue ONU 23 isolation (must not alias ONU 7) + OOB rogue 85 ignored safely
        bus.seed_reg(reg::ROGUE_RESULT, 0x8000_0017);
        let _ = zx201::olt_poll_ploam_and_ranging(&mut ctx);
        assert!(ctx.rogue_alarm && ctx.rogue_slot == 23);
        assert!(ctx.onus[23].blocked && !ctx.onus[23].online);
        assert_eq!(ctx.onus[23].state, OnuState::RogueIsolated);
        assert!(!ctx.onus[7].blocked && ctx.onus[7].online);
        assert_eq!(ctx.us_data_grant_bytes, 276);
        assert_eq!(
            sysfs.last_sysfs("/sys/class/net/fttr0/device/fttr_flush_onu").as_deref(),
            Some("23\n")
        );

        bus.seed_reg(reg::ROGUE_RESULT, 0x8000_0055);
        let _ = zx201::olt_poll_ploam_and_ranging(&mut ctx);
        assert!(!ctx.onus[21].blocked && !ctx.onus[5].blocked);
        bus.seed_reg(reg::ROGUE_RESULT, 0);

        // Per-ONU indirect stats (slot 0 & slot 31) + 64-bit accumulator
        let id = 31u32;
        let base = id * reg::URX_ONU_INFO_WORDS;
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            base + reg::URX_INFO_PLOAM_VLD,
            vec![123],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            base + reg::URX_INFO_GEM_HDR,
            vec![(42 << 16) | 7],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            base + reg::URX_INFO_GEM_BYTES,
            vec![9999],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            base + reg::URX_INFO_BURST,
            vec![(15 << 16) | 2],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            base + reg::URX_INFO_BIP,
            vec![5],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGdtx,
            0,
            reg::DTX_MEM_ONU as u16,
            id * 2,
            vec![888],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGdtx,
            0,
            reg::DTX_MEM_ONU as u16,
            id * 2 + 1,
            vec![44444],
        );
        ctx.onus[31].stats_burst_det = (u32::MAX as u64) + 10;
        let st = zx201::olt_onu_stats(&mut ctx, 31).unwrap();
        assert_eq!(st.up_ploam_valid, 123);
        assert_eq!(st.up_gem_ogsl, 42);
        assert_eq!(st.up_gem_ocg, 7);
        assert_eq!(st.up_gem_bytes, 9999);
        assert_eq!(st.up_burst_detected, (u32::MAX as u64) + 25);
        assert_eq!(st.up_burst_lost, 2);
        assert_eq!(st.up_bip_errors, 5);
        assert_eq!(st.down_gem_frames, 888);
        assert_eq!(st.down_payload_bytes, 44444);

        // Unisolate ONU 23 restores enable_sn
        assert_eq!(zx201::olt_isolate_onu(&mut ctx, 23, false), Ok(()));
        assert!(!ctx.onus[23].blocked && ctx.onus[23].enable_sn);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn los_dying_gasp_5_scan_offline_and_garbled_relight_cap() {
        let dir = make_temp_dir("los_garbled");
        let (mut ctx, bus, clock, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        // Garbled SN relight cap at FTTR_GARBLED_MAX (12)
        for _ in 0..(FTTR_GARBLED_MAX as u32 + 4) {
            clock.advance_sec(70);
            zx201::garbled_relight(&mut ctx, 3, false, false);
            zx201::garbled_relight(&mut ctx, 3, false, false);
            if ctx.relight_pending {
                zx201::olt_relight_complete(&mut ctx);
            }
        }
        assert_eq!(ctx.garbled_relight_total, FTTR_GARBLED_MAX as u32);
        assert!(ctx.laser_on);

        // Online ONU resets garbled_relights and tests 5-scan LOS + dying gasp
        let o = &mut ctx.onus[0];
        o.present = true;
        o.online = true;
        o.onu_id = 0;
        o.sn = "ZTEG00000001".into();
        o.state = OnuState::OmciSynced;
        o.burst_det_o5 = 100;
        o.los_armed = true;
        o.last_seen_mono = clock.mono_sec() - 2;
        zx201::garbled_relight(&mut ctx, 0, false, false);
        assert_eq!(ctx.garbled_relights, 0);

        // Trigger hardware dying gasp + LOSI|LOFI for 5 scans -> offline with OfflineWhy::Power
        bus.seed_reg(reg::URX_GASP, 1 << 0);
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_ALARM as u16,
            0,
            vec![reg::URX_ALARM_LOSI | reg::URX_ALARM_LOFI],
        );
        bus.seed_indir(
            zwrt_olt::regs::IndirBase::GponGurx,
            0,
            reg::URX_MEM_ONU_INFO as u16,
            reg::URX_INFO_BURST,
            vec![0],
        );
        for _ in 0..5 {
            clock.advance_sec(1);
            zx201::olt_los_tick(&mut ctx);
        }
        assert!(!ctx.onus[0].online);
        assert_eq!(ctx.onus[0].offline_why, OfflineWhy::Power);
        assert_eq!(ctx.onus[0].offline_why.as_str(false), "power_off");

        // Second case: LOS without dying gasp -> OfflineWhy::Silent ("no_signal")
        {
            let o = &mut ctx.onus[0];
            o.online = true;
            o.state = OnuState::OmciSynced;
            o.los_armed = true;
            o.los_scans = 0;
            o.gasp_mono = 0;
            o.burst_det_o5 = 50;
            o.offline_why = OfflineWhy::Other;
            o.last_seen_mono = clock.mono_sec() - 5;
        }
        bus.seed_reg(reg::URX_GASP, 0);
        for _ in 0..5 {
            clock.advance_sec(1);
            zx201::olt_los_tick(&mut ctx);
        }
        assert!(!ctx.onus[0].online);
        assert_eq!(ctx.onus[0].offline_why, OfflineWhy::Silent);
        assert_eq!(ctx.onus[0].offline_why.as_str(false), "no_signal");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ux3326s_crc32_program_ddm_por_reload_and_3poll_i2c_fault_laser_off_latch() {
        let dir = make_temp_dir("ux3326s");
        let (mut ctx, bus, _, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();

        let blob = make_valid_ux3326s_blob();
        assert_eq!(blob.len(), UX3326S_CAL_SIZE);
        assert!(bosa::ux3326s_blob_valid(&blob).is_some());

        // Corrupt 1 byte -> CRC32 must reject
        let mut bad_blob = blob.clone();
        bad_blob[0x120] ^= 0x01;
        assert!(bosa::ux3326s_blob_valid(&bad_blob).is_none());

        fs::create_dir_all(dir.join("etc/zte")).unwrap();
        fs::write(dir.join("etc/zte/bob_ux3326s.bin"), &blob).unwrap();

        let i2c = Arc::new(MockUx3326I2c::with_gpio6_bus(bus.clone()));
        ctx.i2c = Some(i2c.clone());
        ctx.bosa.i2c_bus = 1;
        ctx.bosa.calibrated = false;

        assert_eq!(bosa::bosa_init(&mut ctx), Ok(()));
        assert!(ctx.bosa.is_ux3326s);
        assert!(ctx.bosa.calibrated);
        assert!(ctx.bosa.id_ok);
        assert_eq!(ctx.bosa.verify_errors, 0);

        // Cache created under root-private 0700 dir
        let cache_meta = fs::metadata(&ctx.bosa.cal_dir).unwrap();
        assert_eq!(cache_meta.permissions().mode() & 0o777, 0o700);
        assert!(ctx.bosa.cal_dir.join("bob_ux3326s.bin").exists());

        // Turn laser on + verify SFF-8472 DDM decode (temp=42.5C, vcc=3.30V, bias=20mA, tx=+3dBm, rx=-15dBm)
        zx201::olt_set_laser(&mut ctx, true).unwrap();
        assert!(ctx.laser_on);
        let temp_raw: i16 = (42.5 * 256.0) as i16;
        let vcc_raw: u16 = 33_000;
        let bias_raw: u16 = 10_000;
        let tx_raw: u16 = 19_953; // ~3.0 dBm
        let rx_raw: u16 = 316; // ~-15.0 dBm
        let mut ddm = [0u8; 10];
        ddm[0..2].copy_from_slice(&temp_raw.to_be_bytes());
        ddm[2..4].copy_from_slice(&vcc_raw.to_be_bytes());
        ddm[4..6].copy_from_slice(&bias_raw.to_be_bytes());
        ddm[6..8].copy_from_slice(&tx_raw.to_be_bytes());
        ddm[8..10].copy_from_slice(&rx_raw.to_be_bytes());
        i2c.seed_ddm_6d(ddm);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert!((ctx.bosa.temp_c - 42.5).abs() < 0.05);
        assert!((ctx.bosa.vcc_v - 3.30).abs() < 0.01);
        assert!((ctx.bosa.bias_ma - 20.0).abs() < 0.05);
        assert!((ctx.bosa.tx_power_dbm - 3.0).abs() < 0.05);
        assert!((ctx.bosa.rx_power_dbm - (-15.0)).abs() < 0.05);

        // POR brownout wipe (0x2c..0x53 all zero on 2 consecutive polls -> auto reload & relight!)
        i2c.inject_full_por_wipe();
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.por_hits, 1);
        assert!(ctx.laser_on);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.reloads, 1);
        assert!(ctx.bosa.calibrated);
        assert!(ctx.laser_on);

        // 3-poll I2C fault safety latch -> forces laser OFF & disarms lease!
        i2c.set_nack_all(true);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.i2c_fails, 1);
        assert!(ctx.laser_on);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.i2c_fails, 2);
        assert!(ctx.laser_on);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert!(ctx.bosa.i2c_fault);
        assert!(!ctx.laser_on, "3rd I2C failure MUST force laser OFF");
        assert!(!ctx.bosa.calibrated);
        assert_eq!(ctx.lease_state, LaserLeaseState::Idle);

        // I2C recovery reloads calibration and relights laser
        i2c.set_nack_all(false);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert!(!ctx.bosa.i2c_fault);
        assert!(ctx.bosa.calibrated);
        assert!(ctx.laser_on);
        assert_eq!(ctx.bosa.reloads, 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ux3326_legacy_ini_parse_and_temperature_lut_compensation() {
        let dir = make_temp_dir("ux3326_legacy");
        let (mut ctx, _, clock, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);

        // Verify INI parser on real shipped UX3326.ini format
        let mut ini_text = String::new();
        for r in 0..0x28u8 {
            ini_text.push_str(&format!("UX3326__{r:02X}__{r} = {:X}\n", r + 0x40));
        }
        assert!(bosa::ux3326_parse_ini_text(&ini_text, &mut ctx.bosa));
        assert!(ctx.bosa.cal_loaded);
        assert_eq!(ctx.bosa.cal_buf[0x00], 0x40);
        assert_eq!(ctx.bosa.cal_buf[0x27], 0x67);
        assert_eq!(
            crc32_le(&ctx.bosa.cal_buf[..0x53c]),
            ctx.bosa.cal_crc32
        );

        // Verify stock sub_2C400 LUT index table
        for &(temp, want) in &[
            (-100, 0),
            (-39, 0),
            (-38, 1),
            (-37, 1),
            (-36, 2),
            (0, 20),
            (25, 32),
            (26, 33),
            (126, 83),
            (200, 83),
        ] {
            assert_eq!(bosa::ux3326_lut_index(temp), want);
        }

        // Verify modulation & APD temperature LUT validation + 5s rate limiting
        struct FlatMockI2c {
            regs: Mutex<[u8; 256]>,
        }
        impl Ux3326I2cBus for FlatMockI2c {
            fn read_reg(&self, _addr: u16, reg: u8) -> zwrt_olt::hal::Result<u8> {
                Ok(self.regs.lock().unwrap()[reg as usize])
            }
            fn write_reg(&self, _addr: u16, reg: u8, val: u8) -> zwrt_olt::hal::Result<()> {
                self.regs.lock().unwrap()[reg as usize] = val;
                Ok(())
            }
        }
        let flat_i2c = Arc::new(FlatMockI2c {
            regs: Mutex::new([0u8; 256]),
        });
        ctx.i2c = Some(flat_i2c.clone());
        ctx.bosa.is_ux3326s = false;
        ctx.bosa.cal_buf = vec![0u8; UX3326_CAL_SIZE];
        for r in 0..0x28usize {
            ctx.bosa.cal_buf[r] = (r as u8) + 0x40;
        }
        ctx.bosa.cal_buf[0x06] = (220u16 >> 2) as u8;
        ctx.bosa.cal_buf[0x07] = (220u16 & 3) as u8;
        ctx.bosa.cal_buf[0x1e] = (360u16 >> 2) as u8;
        ctx.bosa.cal_buf[0x1f] = (360u16 & 3) as u8;
        for i in 0..84usize {
            let m = (170 + i * 2) as u16;
            ctx.bosa.cal_buf[0x0e0 + 2 * i..0x0e0 + 2 * i + 2].copy_from_slice(&m.to_le_bytes());
            let a = (300 + i) as u16;
            ctx.bosa.cal_buf[0x188 + 2 * i..0x188 + 2 * i + 2].copy_from_slice(&a.to_le_bytes());
        }
        ctx.bosa.cal_buf[0x539] = 1;
        ctx.bosa.cal_buf[0x53b] = 1;
        ctx.bosa.cal_buf[0x4e8..0x4f0].copy_from_slice(&1.0f64.to_le_bytes());
        ctx.bosa.cal_buf[0x4f0..0x4f8].copy_from_slice(&(-32768.0f64).to_le_bytes());
        ctx.bosa.cal_loaded = true;

        bosa::ux3326_lut_setup(&mut ctx.bosa);
        assert_eq!(ctx.bosa.lut_mask, 0x06);
        assert_eq!(bosa::ux3326_program_static_init(&mut ctx), Ok(()));

        // Seed temp = 40.0 C -> LUT entry 40
        let raw_t = (40.0 * 256.0 + 32768.0) as u16;
        {
            let mut r = flat_i2c.regs.lock().unwrap();
            r[0x2e] = (raw_t >> 8) as u8;
            r[0x2f] = raw_t as u8;
        }
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.last_lut_idx, 40);
        let mod_reg = {
            let r = flat_i2c.regs.lock().unwrap();
            ((r[0x06] as u16) << 2) | (r[0x07] as u16)
        };
        assert_eq!(mod_reg, 170 + 40 * 2);

        // Temperature jump within 5s is rate-limited; after 5s applies
        let raw_t2 = (60.0 * 256.0 + 32768.0) as u16;
        {
            let mut r = flat_i2c.regs.lock().unwrap();
            r[0x2e] = (raw_t2 >> 8) as u8;
            r[0x2f] = raw_t2 as u8;
        }
        clock.advance_ms(2000);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.last_lut_idx, 40);
        clock.advance_ms(4000);
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(ctx.bosa.last_lut_idx, 50);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn omci_all_actions_rx_counters_local_fail_isolation_and_mib_3pass_512_truncation() {
        let dir = make_temp_dir("omci_full");
        let (mut ctx, _, clock, _, omci_tx) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        let o = &mut ctx.onus[0];
        o.present = true;
        o.online = true;
        o.onu_id = 0;
        o.omci_gem = 0;
        o.data_gem = 0x0100;
        o.alloc_id = 0x0100;
        o.sn = "ZTEG00000001".into();
        o.state = OnuState::O5Operation;
        o.omci_uni_cnt = 4;
        o.omci_uni[0..4].copy_from_slice(&[0x0101, 0x0102, 0x0103, 0x0104]);

        // 1. Local send failures during provisioning must NOT pollute omci_timeouts or omci_loss
        *omci_tx.tx_fail_errno.lock().unwrap() = Some(err::EAGAIN);
        assert_eq!(omci::provision_onu(&mut ctx, 0), Ok(()));
        for j in 0..=omci::OMCI_RESENDS {
            assert_eq!(ctx.omci_tx.provision_attempts, (j as u64) + 1);
            assert_eq!(ctx.omci_tx.provision_errors, (j as u64) + 1);
            assert_eq!(ctx.omci_tx.last_errno, err::EAGAIN as u32);
            assert_eq!(ctx.onus[0].prov_sent, 0);
            clock.advance_ms(omci::OMCI_TIMEOUT_SLOW_MS);
            assert_eq!(omci::provision_tick(&mut ctx), j < omci::OMCI_RESENDS);
        }
        assert_eq!(ctx.onus[0].prov_phase, OmciProvPhase::Idle);
        assert_eq!(ctx.onus[0].omci_timeouts, 0);
        assert_eq!(ctx.onus[0].omci_loss, 0);
        *omci_tx.tx_fail_errno.lock().unwrap() = None;

        // 2. All 6 mutually exclusive omci_rx counters + unsolicited alarm notification
        let base_frame = OmciWireFrame {
            da: [0; 6],
            sa: [0; 6],
            tpid: OMCI_TPID,
            gem: 0,
            etype: OMCI_ETYPE,
            tc_id: 0x9999,
            msg_type: 0x20 | 15,
            dev_id: OMCI_DEV_ID_BASELINE,
            me_class: 2,
            me_inst: 0,
            content: [0; 32],
            trailer_len: OMCI_TRAILER_LEN,
        };
        omci_tx.push_rx_raw(OmciRecvOutcome::Interrupted);
        omci_tx.push_rx_raw(OmciRecvOutcome::Frame(vec![0u8; 60])); // short
        omci_tx.push_rx_frame(OmciWireFrame { tpid: 0x86dd, ..base_frame }); // other_tpid
        omci_tx.push_rx_frame(OmciWireFrame { dev_id: 0, ..base_frame }); // bad_format
        omci_tx.push_rx_frame(OmciWireFrame { trailer_len: 0, ..base_frame }); // bad_format
        omci_tx.push_rx_frame(OmciWireFrame { msg_type: OMCI_ACT_MIB_RESET, ..base_frame }); // non_response
        omci_tx.push_rx_frame(OmciWireFrame { msg_type: 0x10, ..base_frame }); // non_response + alarm!
        omci_tx.push_rx_frame(OmciWireFrame { gem: FTTR_MAX_ONUS as u16, ..base_frame }); // unknown_gem
        omci_tx.push_rx_frame(OmciWireFrame { gem: 1, ..base_frame }); // unknown_gem (absent)
        omci_tx.push_rx_frame(base_frame); // valid response
        omci_tx.push_rx_raw(OmciRecvOutcome::Error(err::EIO)); // socket_errors

        omci::handle_rx(&mut ctx);
        assert_eq!(ctx.omci_rx.socket_frames, 9);
        assert_eq!(ctx.omci_rx.short_frames, 1);
        assert_eq!(ctx.omci_rx.other_tpid, 1);
        assert_eq!(ctx.omci_rx.bad_format, 2);
        assert_eq!(ctx.omci_rx.non_response, 2);
        assert_eq!(ctx.omci_rx.unknown_gem, 2);
        assert_eq!(ctx.omci_rx.responses, 1);
        assert_eq!(ctx.omci_rx.socket_errors, 1);
        assert!(ctx.onus[0].alarms_dirty);

        // 3. 3-pass MIB 512 truncation priority: vendor >= 65280 first, then priority std, then rest
        ctx.onus[0].mib_entries.clear();
        ctx.onus[0].mib_vendor_count = 0;
        for i in 0..400u16 {
            // Non-priority standard ME (class 500)
            ctx.onus[0].mib_entries.push(MibEntry {
                me_class: 500,
                me_inst: i,
                attr_mask: 0x8000,
                data: [0; 26],
            });
        }
        for i in 0..200u16 {
            // Priority standard ME (class 349 PoE / class 11 UNI)
            ctx.onus[0].mib_entries.push(MibEntry {
                me_class: if i == 0 { 349 } else { 11 },
                me_inst: 0x0101 + i,
                attr_mask: 0xfc00,
                data: [0; 26],
            });
        }
        for i in 0..150u16 {
            // Vendor ME (>= 65280, incl. 65322 LED)
            ctx.onus[0].mib_entries.push(MibEntry {
                me_class: if i == 0 { 65322 } else { 65300 },
                me_inst: i,
                attr_mask: 0x8000,
                data: [0; 26],
            });
            ctx.onus[0].mib_vendor_count += 1;
        }
        let dump = ipc::handle_mib_dump_rpc(
            &ctx,
            &JsonValue::Object(vec![("onu_id".into(), JsonValue::Int(0))]),
        )
        .unwrap();
        assert_eq!(dump.get_u64("total_entries"), Some(750));
        assert_eq!(dump.get_u64("vendor_count"), Some(150));
        assert_eq!(dump.get_bool("truncated"), Some(true));
        assert_eq!(dump.get_u64("returned_entries"), Some(FTTR_MIB_UBUS_MAX as u64));
        let arr = dump.get_array("entries").unwrap();
        // First 150 must ALL be vendor MEs
        assert!(arr[..150].iter().all(|e| e.get_bool("vendor") == Some(true)));
        // Next 200 must ALL be priority std MEs (349 / 11)
        assert!(arr[150..350]
            .iter()
            .all(|e| matches!(e.get_u64("me_class"), Some(349) | Some(11))));
        // Remaining 162 are class 500
        assert!(arr[350..512]
            .iter()
            .all(|e| e.get_u64("me_class") == Some(500)));

        // 4. Exercise ALL 16 action RPC commands cleanly
        ctx.onus[0].state = OnuState::OmciSynced;
        ctx.onus[0].prov_phase = OmciProvPhase::Idle;
        ctx.onus[0].eqd_bits = 100_000;
        ctx.onus[0].omci_uni_cnt = 1;
        ctx.onus[0].omci_uni[0] = 0x0101;
        ctx.onus[0].uni_count = 1;
        ctx.onus[0].unis[0].me_inst = 0x0101;

        let actions: Vec<JsonValue> = vec![
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("uni_admin".into())),
                ("onu_id".into(), JsonValue::Int(0)),
                ("port".into(), JsonValue::Int(1)),
                ("enable".into(), JsonValue::Bool(false)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("uni_config".into())),
                ("onu_id".into(), JsonValue::Int(0)),
                ("port".into(), JsonValue::Int(1)),
                ("speed_mode".into(), JsonValue::Str("1000f".into())),
                ("vlan_id".into(), JsonValue::Int(43)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("onu_rate_limit".into())),
                ("onu_id".into(), JsonValue::Int(0)),
                ("rate_us_kbps".into(), JsonValue::Int(50000)),
                ("rate_ds_kbps".into(), JsonValue::Int(100000)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("poe_control".into())),
                ("onu_id".into(), JsonValue::Int(0)),
                ("port".into(), JsonValue::Int(1)),
                ("enabled".into(), JsonValue::Bool(true)),
                ("max_power_mw".into(), JsonValue::Int(30000)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("led_control".into())),
                ("onu_id".into(), JsonValue::Int(0)),
                ("enabled".into(), JsonValue::Bool(false)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("refresh_alarms".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("omci_reboot".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("eqd_nudge".into())),
                ("onu_id".into(), JsonValue::Int(0)),
                ("value".into(), JsonValue::Int(8)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("mib_upload_ro".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
        ];
        for act in &actions {
            let cmd = act.get_str("cmd").unwrap();
            let res = ipc::handle_action_rpc(&mut ctx, act).unwrap();
            assert_eq!(
                res.get_bool("ok"),
                Some(true),
                "action '{cmd}' failed: {}",
                res.to_json_string()
            );
        }
        assert!(ctx.onus[0].unis[0].admin_locked);
        assert_eq!(ctx.onus[0].unis[0].speed_mode, "1000f");
        assert_eq!(ctx.onus[0].unis[0].vlan_id, 43);
        assert_eq!(ctx.onus[0].rate_limit_us_kbps, 50_000);
        assert_eq!(ctx.onus[0].rate_limit_ds_kbps, 100_000);

        let disruptive_actions: Vec<JsonValue> = vec![
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("mib_reset".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
            JsonValue::Object(vec![("cmd".into(), JsonValue::Str("rescan".into()))]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("isolate_onu".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("unisolate_onu".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
            JsonValue::Object(vec![
                ("cmd".into(), JsonValue::Str("reboot_onu".into())),
                ("onu_id".into(), JsonValue::Int(0)),
            ]),
            JsonValue::Object(vec![("cmd".into(), JsonValue::Str("laser_off".into()))]),
            JsonValue::Object(vec![("cmd".into(), JsonValue::Str("laser_on".into()))]),
        ];
        for act in &disruptive_actions {
            let cmd = act.get_str("cmd").unwrap();
            let res = ipc::handle_action_rpc(&mut ctx, act).unwrap();
            assert_eq!(
                res.get_bool("ok"),
                Some(true),
                "action '{cmd}' failed: {}",
                res.to_json_string()
            );
        }
        assert!(ctx.laser_on);

        // Verify OMCI frames were transmitted onto mock transport
        let sent = omci_tx.drain_tx();
        assert!(sent.iter().any(|f| f.me_class == 11 && f.msg_type == OMCI_ACT_SET));
        assert!(sent.iter().any(|f| f.me_class == 256)); // omci_reboot
        assert!(sent.iter().any(|f| f.me_class == 2)); // alarms / mib_reset

        // Also check ME 263 ANI-G RX/TX optical power parse & ME 2 audit
        ctx.onus[0].online = true;
        ctx.onus[0].state = OnuState::OmciSynced;
        ctx.onus[0].prov_phase = OmciProvPhase::Idle;
        let mut anig_c = [0u8; 32];
        anig_c[0] = 0; // ok
        anig_c[1..3].copy_from_slice(&0x0044u16.to_be_bytes());
        anig_c[3..5].copy_from_slice(&(-9000i16).to_be_bytes()); // -18.0 dBm
        anig_c[5..7].copy_from_slice(&(1250i16).to_be_bytes()); // +2.5 dBm
        omci_tx.push_rx_frame(OmciWireFrame {
            msg_type: 0x20 | (OMCI_ACT_GET & 0x1f),
            me_class: 263,
            me_inst: 0x8001,
            content: anig_c,
            ..base_frame
        });
        omci::handle_rx(&mut ctx);
        assert!((ctx.onus[0].onu_rx_dbm - (-18.0)).abs() < 0.01);
        assert!((ctx.onus[0].onu_tx_dbm - 2.5).abs() < 0.01);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn uds_jsonrpc_roundtrip_and_reload_urx_profile_guard_and_laser_shutdown() {
        let dir = make_temp_dir("uds_ipc");
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n\toption urx_profile 'stock'\n",
        )
        .unwrap();

        let (mut ctx, bus, _, sysfs, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Stock);
        config::load_uci_config(&dir, &mut ctx);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        let sock_path = dir.join("ferro-fttr.sock");
        let server = UdsRpcServer::bind(&sock_path).unwrap();
        assert_eq!(
            fs::metadata(&sock_path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let sock_cli = sock_path.clone();
        let client_thread = thread::spawn(move || {
            let st = ipc::uds_rpc_call(&sock_cli, "status", &JsonValue::Object(vec![]), 2000)
                .expect("UDS status RPC");
            assert_eq!(st.get_bool("hw_ready"), Some(true));
            assert_eq!(st.get_bool("laser_on"), Some(true));
            assert_eq!(st.get_str("laser_guard"), Some("armed"));
            assert_eq!(st.get_u64("laser_lease_ms"), Some(5000));
            assert_eq!(st.get_str("urx_profile"), Some("stock"));
            assert_eq!(st.get_str("drift_control"), Some("on"));
            assert!(st.get_obj("omci_rx").is_some());
            assert!(st.get_obj("omci_tx").is_some());

            // Action laser_off via UDS
            let act = ipc::uds_rpc_call(
                &sock_cli,
                "action",
                &JsonValue::Object(vec![("cmd".into(), JsonValue::Str("laser_off".into()))]),
                2000,
            )
            .expect("UDS laser_off");
            assert_eq!(act.get_bool("ok"), Some(true));

            // Reload after changing urx_profile -> must return NOT_SUPPORTED error
            let reload_err = ipc::uds_rpc_call(
                &sock_cli,
                "reload",
                &JsonValue::Object(vec![]),
                2000,
            )
            .unwrap_err();
            assert!(reload_err.contains("8") || reload_err.contains("restart"));
        });

        // Mutate urx_profile after client's first two calls: write it now (only read on reload)
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n\toption urx_profile 'legacy'\n",
        )
        .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        while !client_thread.is_finished() && std::time::Instant::now() < deadline {
            server.accept_and_serve(&mut ctx);
            thread::sleep(std::time::Duration::from_millis(5));
        }
        client_thread.join().unwrap();
        assert_eq!(ctx.cfg.urx_profile, UrxProfile::Stock);

        // Guaranteed Laser Safety Iron Law teardown
        zx201::olt_set_laser(&mut ctx, true).unwrap();
        assert!(ctx.laser_on);
        cli::laser_safety_shutdown(&mut ctx);
        assert!(!ctx.laser_on);
        assert_eq!(ctx.lease_state, LaserLeaseState::Idle);
        assert!(bus.is_laser_disabled_hw().unwrap());
        assert_eq!(bus.peek_reg(reg::GPIO_OUT) & reg::UX3326_RST_N_BIT, 0);
        assert_eq!(
            sysfs.last_sysfs("/sys/class/net/fttr0/device/fttr_onu_mask").as_deref(),
            Some("0x00000000\n")
        );
        assert_eq!(bus.laser_lease_calls().last().copied(), Some(0));
        assert_eq!(bus.laser_lease_ioctl(0), LaserLeaseResult::Ok(0));

        drop(server);
        assert!(!sock_path.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ubus_wire_zte_fttr_object_registration_and_invoke_roundtrip() {
        let dir = make_temp_dir("ubus_fttr");
        let sock_path = dir.join("ubus.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let (mut ctx, _, _, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        let mock_ubusd = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            UbusFrame::new(UBUS_MSG_HELLO, 0, 0x1001, Vec::new())
                .write_to(&mut conn)
                .unwrap();

            // Expect ADD_OBJECT "zte.fttr"
            let add_req = UbusFrame::read_from(&mut conn).unwrap();
            assert_eq!(add_req.hdr.msg_type, UBUS_MSG_ADD_OBJECT);
            assert_eq!(
                add_req.find_attr(UBUS_ATTR_OBJPATH).and_then(|a| a.as_str()),
                Some("zte.fttr")
            );
            let mut d = BlobBuf::new();
            d.put_u32(UBUS_ATTR_OBJID, 0x7001);
            d.put_u32(UBUS_ATTR_OBJTYPE, 0x8001);
            UbusFrame::new(UBUS_MSG_DATA, add_req.hdr.seq, 0, d.into_bytes())
                .write_to(&mut conn)
                .unwrap();
            let mut s = BlobBuf::new();
            s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
            UbusFrame::new(UBUS_MSG_STATUS, add_req.hdr.seq, 0, s.into_bytes())
                .write_to(&mut conn)
                .unwrap();

            // Inject INVOKE "status"
            let mut inv = BlobBuf::new();
            inv.put_u32(UBUS_ATTR_OBJID, 0x7001);
            inv.put_str(UBUS_ATTR_METHOD, "status");
            inv.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(&JsonValue::Object(vec![])));
            UbusFrame::new(UBUS_MSG_INVOKE, 7, 0x2002, inv.into_bytes())
                .write_to(&mut conn)
                .unwrap();

            let r_data = UbusFrame::read_from(&mut conn).unwrap();
            assert_eq!(r_data.hdr.msg_type, UBUS_MSG_DATA);
            let payload = decode_blobmsg_to_json(r_data.find_attr(UBUS_ATTR_DATA).unwrap().data)
                .unwrap();
            assert_eq!(payload.get_bool("hw_ready"), Some(true));
            assert_eq!(payload.get_bool("laser_on"), Some(true));
            assert_eq!(payload.get_str("urx_profile"), Some("stock"));

            let r_stat = UbusFrame::read_from(&mut conn).unwrap();
            assert_eq!(
                r_stat.find_attr(UBUS_ATTR_STATUS).unwrap().as_u32(),
                Some(UBUS_STATUS_OK)
            );

            // Expect REMOVE_OBJECT on drop
            let rem = UbusFrame::read_from(&mut conn).unwrap();
            assert_eq!(rem.hdr.msg_type, UBUS_MSG_REMOVE_OBJECT);
            let mut s2 = BlobBuf::new();
            s2.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
            UbusFrame::new(UBUS_MSG_STATUS, rem.hdr.seq, 0, s2.into_bytes())
                .write_to(&mut conn)
                .unwrap();
        });

        let mut adapter = UbusFttrAdapter::connect_and_register(&sock_path).unwrap();
        assert_eq!(adapter.obj_id(), 0x7001);
        for _ in 0..50 {
            let _ = adapter.handle_readable(&mut ctx);
            if mock_ubusd.is_finished() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        drop(adapter);
        mock_ubusd.join().unwrap();

        // Also check direct reload NOT_SUPPORTED code mapping
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/zte_fttr"),
            "config fttr 'global'\n\toption enabled '1'\n\toption urx_profile 'legacy'\n",
        )
        .unwrap();
        let err_r = ipc::handle_reload_rpc(&mut ctx).unwrap_err();
        assert_eq!(err_r.ubus_status, UBUS_STATUS_NOT_SUPPORTED);

        // Verify FTTR_MAX_RELOCKS constant sanity
        assert_eq!(FTTR_MAX_RELOCKS, 3);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dba_stall_recovery_and_lease_expiry_relight_fsm() {
        let dir = make_temp_dir("dba_lease_fsm");
        let (mut ctx, bus, clock, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        // Lease expiry triggers lease_lost, drops ONUs, turns laser off, schedules relight
        ctx.onus[0].present = true;
        ctx.onus[0].online = true;
        ctx.onus[0].onu_id = 0;
        ctx.onus[0].state = OnuState::OmciSynced;

        bus.inject_laser_lease_timeout();
        clock.advance_ms(600);
        zx201::laser_lease_feed(&mut ctx);
        assert!(ctx.lease_lost);
        assert_eq!(ctx.lease_forced, 1);
        assert_eq!(zx201::laser_lease_name(&ctx), "forced_off");

        zx201::olt_laser_lease_lost(&mut ctx);
        assert!(!ctx.onus[0].online);
        assert!(!ctx.laser_on);
        assert!(ctx.relight_pending);
        assert!(!ctx.lease_lost); // disarmed cleanly

        zx201::olt_relight_complete(&mut ctx);
        assert!(ctx.laser_on);
        assert_eq!(ctx.lease_state, LaserLeaseState::Armed);

        // Verify BwmEntry commit works cleanly on idle map
        let idle = [BwmEntry::new(
            0x0fff,
            0,
            0,
            BWM_EMPTY_ACCESS | BWM_END_OF_FRM | BWM_END_OF_MAP,
        )];
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Ok(()));
        assert!(ctx.dba_active);
        assert_eq!(ctx.dba_fail_streak, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rereg_mib_zero_sync_audit_and_solo_omci_wedge_relock_with_second_slave_protection() {
        let dir = make_temp_dir("rereg");
        let (mut ctx, _bus, clock, _, omci_tx) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        ctx.onus[0].present = true;
        ctx.onus[0].online = true;
        ctx.onus[0].onu_id = 0;
        ctx.onus[0].sn = "ZTEG11111111".into();
        ctx.onus[0].omci_gem = 0;
        ctx.onus[0].data_gem = 0x0100;
        ctx.onus[0].alloc_id = 0x0100;
        ctx.onus[0].state = OnuState::OmciSynced;
        ctx.onus[0].prov_phase = OmciProvPhase::Idle;

        let host_mac = ctx.host_mac;
        let make_rx = |msg_type: u8, me_class: u16, me_inst: u16, content: [u8; 32]| {
            OmciWireFrame {
                da: host_mac,
                sa: [0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
                tpid: OMCI_TPID,
                gem: 0,
                etype: OMCI_ETYPE,
                tc_id: 0x0100,
                msg_type: 0x20 | (msg_type & 0x1f),
                dev_id: OMCI_DEV_ID_BASELINE,
                me_class,
                me_inst,
                content,
                trailer_len: OMCI_TRAILER_LEN,
            }
        };

        // Case #558a: sync=0 on ONU that never counted -> sends ME 268 GET audit
        let mut sync0 = [0u8; 32];
        sync0[0] = 0; // OK
        sync0[1..3].copy_from_slice(&0x8000u16.to_be_bytes());
        sync0[3] = 0; // mib_data_sync == 0
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 2, 0, sync0));
        omci::handle_rx(&mut ctx);
        assert!(ctx.onus[0].mib_check);
        let sent = omci_tx.drain_tx();
        assert!(sent
            .iter()
            .any(|f| f.me_class == 268 && f.me_inst == 0x0100 && f.msg_type == OMCI_ACT_GET));

        // ME 268 result=0 (still present) -> stays OmciSynced, logs once, prov_tries=0
        let mut gem_ok = [0u8; 32];
        gem_ok[0] = 0;
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 268, 0x0100, gem_ok));
        omci::handle_rx(&mut ctx);
        assert!(!ctx.onus[0].mib_check);
        assert_eq!(ctx.onus[0].state, OnuState::OmciSynced);
        assert!(ctx.onus[0].mib_zero_logged);

        // ME 268 result=2 (unusable processing error) -> left alone, NO re-provision
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 2, 0, sync0));
        omci::handle_rx(&mut ctx);
        assert!(ctx.onus[0].mib_check);
        let mut gem_err2 = [0u8; 32];
        gem_err2[0] = 2;
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 268, 0x0100, gem_err2));
        omci::handle_rx(&mut ctx);
        assert_eq!(ctx.onus[0].state, OnuState::OmciSynced);

        // ME 268 result=5 (unknown instance -> MIB truly wiped) -> re-provisions
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 2, 0, sync0));
        omci::handle_rx(&mut ctx);
        let mut gem_gone = [0u8; 32];
        gem_gone[0] = 5;
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 268, 0x0100, gem_gone));
        omci::handle_rx(&mut ctx);
        assert_eq!(ctx.onus[0].state, OnuState::O5Operation);
        assert_eq!(ctx.onus[0].prov_phase, OmciProvPhase::Reset);

        // Case #558b: ONU that previously reported sync>0 and later drops to 0 re-provisions immediately
        ctx.onus[0].state = OnuState::OmciSynced;
        ctx.onus[0].prov_phase = OmciProvPhase::Idle;
        ctx.onus[0].mib_counts = false;
        let mut sync5 = sync0;
        sync5[3] = 5;
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 2, 0, sync5));
        omci::handle_rx(&mut ctx);
        assert!(ctx.onus[0].mib_counts);
        omci_tx.push_rx_frame(make_rx(OMCI_ACT_GET, 2, 0, sync0));
        omci::handle_rx(&mut ctx);
        assert_eq!(ctx.onus[0].state, OnuState::O5Operation);
        assert_eq!(ctx.onus[0].prov_phase, OmciProvPhase::Reset);

        // Case #564: Solo OMCI wedge triggers bounded relock; 2nd synced slave blocks relock!
        ctx.onus[0].state = OnuState::O5Operation;
        ctx.onus[0].prov_phase = OmciProvPhase::Idle;
        ctx.onus[0].omci_timeouts = 3;
        ctx.onus[0].prov_tries = 5;
        ctx.onus[0].omci_relocks = 0;
        ctx.onus[0].last_seen_mono = clock.mono_sec();
        ctx.onus[1].present = true;
        ctx.onus[1].online = true;
        ctx.onus[1].onu_id = 1;
        ctx.onus[1].state = OnuState::OmciSynced;
        ctx.onus[1].last_seen_mono = clock.mono_sec();
        ctx.relight_pending = false;
        ctx.relocks = 0;
        ctx.relock_mono = 0;
        ctx.relock_wait = 0;

        // With 2nd slave synced -> MUST NOT trigger relight
        zx201::olt_poll_ploam_and_ranging(&mut ctx);
        assert!(!ctx.relight_pending);
        assert_eq!(ctx.relocks, 0);
        assert_eq!(ctx.onus[0].omci_relocks, 0);

        // Remove 2nd slave -> solo wedged slave triggers bounded relock
        ctx.onus[1].online = false;
        zx201::olt_poll_ploam_and_ranging(&mut ctx);
        assert!(ctx.relight_pending);
        assert_eq!(ctx.relocks, 1);
        assert_eq!(ctx.onus[0].omci_relocks, 1);

        // Exhaust relock budget -> refuses once omci_relocks >= FTTR_MAX_RELOCKS
        ctx.relight_pending = false;
        ctx.laser_on = true;
        ctx.onus[0].online = true;
        ctx.onus[0].state = OnuState::O5Operation;
        ctx.onus[0].omci_timeouts = 3;
        ctx.onus[0].omci_relocks = FTTR_MAX_RELOCKS;
        ctx.relocks = 0;
        clock.advance_sec(300);
        ctx.onus[0].last_seen_mono = clock.mono_sec();
        zx201::olt_poll_ploam_and_ranging(&mut ctx);
        assert!(!ctx.relight_pending);
        assert_eq!(ctx.relocks, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dba_3_stall_recovery_and_30s_cooldown() {
        let dir = make_temp_dir("dba3stl");
        let (mut ctx, bus, clock, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        let idle = [BwmEntry::new(
            0x0fff,
            0,
            0,
            BWM_EMPTY_ACCESS | BWM_END_OF_FRM | BWM_END_OF_MAP,
        )];
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Ok(()));
        assert_eq!(ctx.dba_fail_streak, 0);
        assert_eq!(ctx.dba_recover_mono, 0);

        // Simulate DBA engine stall: DBA_CBAC bit 8 (swovr_clear) stuck high -> EBUSY
        bus.seed_reg(reg::DBA_CBAC, 1 << 8);
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Err(err::EBUSY));
        assert_eq!(ctx.dba_fail_streak, 1);
        assert_eq!(ctx.dba_recover_mono, 0);
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Err(err::EBUSY));
        assert_eq!(ctx.dba_fail_streak, 2);
        assert_eq!(ctx.dba_recover_mono, 0);

        // On 3rd consecutive stall, dba_try_recover runs and records dba_recover_mono
        let t_rec1 = clock.mono_sec();
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Err(err::EBUSY));
        assert_eq!(ctx.dba_recover_mono, t_rec1);
        assert_eq!(ctx.dba_fail_streak, 3);

        // Re-inject stall after recovery cleared DBA_CBAC: within 30s cooldown,
        // further stalls MUST NOT re-trigger recovery.
        bus.seed_reg(reg::DBA_CBAC, 1 << 8);
        clock.advance_sec(10);
        for _ in 0..3 {
            assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Err(err::EBUSY));
        }
        assert_eq!(ctx.dba_recover_mono, t_rec1);
        assert_eq!(ctx.dba_fail_streak, 6);

        // After 30s cooldown elapses, next stall triggers recovery again
        clock.advance_sec(25);
        let t_rec2 = clock.mono_sec();
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Err(err::EBUSY));
        assert_eq!(ctx.dba_recover_mono, t_rec2);
        assert_eq!(ctx.dba_fail_streak, 7);

        // dba_try_recover restored DBA_CBAC -> next commit succeeds and resets fail_streak
        assert_eq!(zx201::dba_commit_bwmap(&mut ctx, &idle, 0), Ok(()));
        assert!(ctx.dba_active);
        assert_eq!(ctx.dba_fail_streak, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ux3326_bad_lut_rejection_and_brownout_sentinel_self_heal() {
        let dir = make_temp_dir("ux3326b");
        let (mut ctx, _, _, _, _) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        let i2c = Arc::new(MockUx3326I2c::new());
        ctx.i2c = Some(i2c.clone());

        // Build a 1344-byte bob_ux3326.bin blob with valid fixed regs (0x02=0xaa, 0x06..0x11)
        // and a corrupted BIAS LUT (flag enabled at 0x538, step jump 400 -> 900)
        let mut blob = vec![0u8; UX3326_CAL_SIZE];
        blob[0x00] = 0x12;
        blob[0x02] = 0xaa;
        blob[0x06] = 100; // fixed BIAS = 400 (100 << 2)
        blob[0x07] = 0;
        blob[0x08] = 0x55; // sentinel reg 0x08
        blob[0x538] = 1; // enable BIAS LUT check
        for i in 0..64 {
            let v: u16 = if i == 30 { 900 } else { 400 };
            blob[0x138 + 2 * i] = (v & 0xff) as u8;
            blob[0x138 + 2 * i + 1] = (v >> 8) as u8;
        }
        let crc = crc32_le(&blob[..0x53c]);
        blob[0x53c..0x540].copy_from_slice(&crc.to_le_bytes());

        let blob_path = dir.join("etc/zte/bob_ux3326.bin");
        fs::create_dir_all(blob_path.parent().unwrap()).unwrap();
        fs::write(&blob_path, &blob).unwrap();

        bosa::bosa_init(&mut ctx).unwrap();
        assert!(ctx.bosa.calibrated);
        // Bad BIAS LUT must be rejected -> lut_mask == 0 and fixed reg 0x06=100 preserved
        assert_eq!(ctx.bosa.lut_mask, 0);
        let addr = crate::types::UX3326_I2C_ADDR;
        assert_eq!(i2c.read_reg(addr, 0x02).unwrap(), 0xaa);
        assert_eq!(i2c.read_reg(addr, 0x06).unwrap(), 100);
        assert_eq!(i2c.read_reg(addr, 0x08).unwrap(), 0x55);

        // Simulate brownout sentinel drift on reg 0x02 and reg 0x08 -> 16th poll self-heals!
        i2c.write_reg(addr, 0x02, 0x00).unwrap();
        i2c.write_reg(addr, 0x08, 0x00).unwrap();
        ctx.bosa.poll_seq = 15; // next poll increments to 16 ((16 & 0x0f) == 0)
        bosa::poll_ddm_and_lut(&mut ctx);
        assert_eq!(i2c.read_reg(addr, 0x02).unwrap(), 0xaa);
        assert_eq!(i2c.read_reg(addr, 0x08).unwrap(), 0x55);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_o5_omci_provisioning_handshake_reset_upload_config_synced() {
        let dir = make_temp_dir("omci_hs");
        let (mut ctx, _, clock, _, omci_tx) = make_test_ctx(&dir, 0x6000_2200, UrxProfile::Auto);
        zx201::olt_hw_init(&mut ctx).unwrap();
        zx201::olt_set_laser(&mut ctx, true).unwrap();

        ctx.onus[0].present = true;
        ctx.onus[0].online = true;
        ctx.onus[0].onu_id = 0;
        ctx.onus[0].sn = "ZTEG99887766".into();
        ctx.onus[0].omci_gem = 0;
        ctx.onus[0].data_gem = 0x0100;
        ctx.onus[0].alloc_id = 0x0100;
        ctx.onus[0].omci_anig = 0x8001;
        ctx.onus[0].state = OnuState::O5Operation;

        omci::provision_onu(&mut ctx, 0).unwrap();
        assert_eq!(ctx.onus[0].prov_phase, OmciProvPhase::Reset);

        // Drive full OMCI responder until OmciSynced (capped at 64 steps to prevent infinite loop)
        let mut saw_olt_g = false;
        let mut saw_gem_iw = false;
        let mut steps = 0usize;
        while ctx.onus[0].state != OnuState::OmciSynced && steps < 64 {
            steps += 1;
            let tx_frames = omci_tx.drain_tx();
            assert!(!tx_frames.is_empty(), "expected OMCI TX at step {steps}");
            for tx in tx_frames {
                let act = tx.msg_type & 0x1f;
                if tx.me_class == 131 {
                    // OLT-G must carry "ZWRT-FTTR"
                    assert!(tx.content.windows(9).any(|w| w == b"ZWRT-FTTR"));
                    saw_olt_g = true;
                }
                if tx.me_class == 266 {
                    saw_gem_iw = true;
                }
                let mut rc = [0u8; 32];
                if act == 0x0d {
                    // MIB Upload -> 2 entries (ME 11 UNI 0x0101 + ME 349 PoE 0x0101)
                    rc[0..2].copy_from_slice(&2u16.to_be_bytes());
                } else if act == 0x0e {
                    let seq = u16::from_be_bytes([tx.content[0], tx.content[1]]);
                    if seq == 0 {
                        rc[0..2].copy_from_slice(&11u16.to_be_bytes());
                        rc[2..4].copy_from_slice(&0x0101u16.to_be_bytes());
                        rc[4..6].copy_from_slice(&0x8000u16.to_be_bytes());
                    } else {
                        rc[0..2].copy_from_slice(&349u16.to_be_bytes());
                        rc[2..4].copy_from_slice(&0x0101u16.to_be_bytes());
                        rc[4..6].copy_from_slice(&0x8000u16.to_be_bytes());
                    }
                } else {
                    rc[0] = 0; // Result OK
                }
                omci_tx.push_rx_frame(OmciWireFrame {
                    da: ctx.host_mac,
                    sa: [0x00, 0x01, 0x02, 0x03, 0x04, 0x05],
                    tpid: OMCI_TPID,
                    gem: tx.gem,
                    etype: OMCI_ETYPE,
                    tc_id: tx.tc_id,
                    msg_type: 0x20 | act,
                    dev_id: OMCI_DEV_ID_BASELINE,
                    me_class: tx.me_class,
                    me_inst: tx.me_inst,
                    content: rc,
                    trailer_len: OMCI_TRAILER_LEN,
                });
                omci::handle_rx(&mut ctx);
            }
            clock.advance_ms(10);
        }

        assert_eq!(ctx.onus[0].state, OnuState::OmciSynced);
        assert_eq!(ctx.onus[0].prov_phase, OmciProvPhase::Idle);
        assert!(saw_olt_g, "OLT-G 'ZWRT-FTTR' must be provisioned");
        assert!(saw_gem_iw, "GEM IW TP (ME 266) must be provisioned");
        assert_eq!(ctx.onus[0].omci_uni_cnt, 1);
        assert_eq!(ctx.onus[0].omci_uni[0], 0x0101);
        assert_eq!(ctx.onus[0].mib_entries.len(), 2);

        let _ = fs::remove_dir_all(&dir);
    }
}
