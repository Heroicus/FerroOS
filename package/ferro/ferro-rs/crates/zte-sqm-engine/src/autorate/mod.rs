// SPDX-License-Identifier: GPL-2.0-only
//! Zero-fork, direction-aware NPU hardware Autorate + Time-Window MAC Guard daemon
//! (`main_sqm_npu_autorate`) with 10 Gbps ceiling clamp and zero-alloc hot loop.

pub mod algo;
pub mod io;

pub use algo::{
    build_icmp_echo_packet, build_icmp_timestamp_packet, calc_icmp_timestamp_owd_us,
    calc_q0_kbps, calc_rate_bounds, clamp_target_rate, extract_icmp_echo_reply_seq,
    format_state_json, format_state_kv_stack, icmp_checksum_be, match_icmp_echo_reply,
    parse_icmp_timestamp_reply, parse_q_caps_csv, parse_reflector_list, parse_state_kv,
    should_apply_rate, sync_plcr_caps, sync_plcr_caps_v2, write_npu_dl_pipe_rate,
    write_npu_qos_rate, AutorateConfig, AutorateController, AutorateStateSnapshot, CounterDelta,
    IcmpTimestampReply, QosActuator, ReflectorAddr, ReflectorSample, ZteNpuQosTelemetry,
    ZteSeddrSqmTelemetry, AUTORATE_CADENCE_MS, AUTORATE_CUT_COOLDOWN_NS, AUTORATE_HOLD_NS,
    AUTORATE_INC_INTERVAL_NS, AUTORATE_LOW_LOAD_PCT, AUTORATE_PROBE_INTERVAL_NS,
    DEFAULT_AUTORATE_DEC_MS, DEFAULT_AUTORATE_INC_MS, DEFAULT_AUTORATE_MAX_PCT,
    DEFAULT_AUTORATE_MIN_PCT, DEFAULT_ECN_CIR_PCT, DEFAULT_REFLECTORS, MAX_PORTS, MAX_REFLECTORS,
    NPU_QOS_MAX_RATE_KBPS, ZTE_NPU_QOS_TELEM_F_HW_READY, ZTE_NPU_QOS_TELEM_F_RED_VALID,
    ZTE_SEDDR_TELEMETRY_MAGIC, ZTE_SEDDR_TELEMETRY_VERSION,
};
pub use io::{
    clear_state_file_cache, compute_mac_policy_inputs_fingerprint, detect_active_l3_wan_if,
    detect_active_l3_wan_ifs, invoke_hist_flush, maybe_flush_mac_history, maybe_sync_mac_policies,
    write_state_file_atomic, HistFlushState, IcmpProber, LinuxNpuCtl, PortSet, SeddrMmap,
    AUTORATE_ARGS_PATH, GUARD_FLAG_PATH, MAC_SYNC_INTERVAL_MS, SEDDR_DEV_PATH, STATE_OUT_PATH,
    STATE_TMP_PATH, ZTE_NPU_CTL_IOC_GET_QOS_TELEMETRY,
};

use crate::common::{install_signal_handler, resolve_sys_path};
use std::fs;
use std::os::raw::{c_int, c_long};
use std::sync::atomic::{AtomicBool, Ordering};
use ferro_sys::libc_ffi;

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

fn sleep_ms_interruptible(ms: u32) {
    if STOP_FLAG.load(Ordering::Relaxed) {
        return;
    }
    let req = libc_ffi::timespec {
        tv_sec: (ms / 1000) as libc_ffi::time_t,
        tv_nsec: ((ms % 1000) as c_long) * 1_000_000,
    };
    unsafe {
        let _ = libc_ffi::nanosleep(&req, std::ptr::null_mut());
    }
}

fn print_usage() {
    eprintln!(
        "Usage:\n  sqm-npu-autorate --policy-guard\n  sqm-npu-autorate --status-json\n  sqm-npu-autorate --from-uci\n  sqm-npu-autorate <wan_ifs> <lan_ifs> <base_up_kbps> <base_down_kbps> [reflectors] [inc_ms] [dec_ms] [min_pct] [max_pct] [ds_mode] [ds_bt_pct] [ds_bulk_pct] [q0_pct] [dl_use_plcr] [ecn_ce_mark] [ecn_cir_pct] [q_caps_csv] [allow_over_base]"
    );
}

fn parse_u32_arg(args: &[String], idx: usize, default: u32) -> u32 {
    args.get(idx)
        .and_then(|s| s.trim().parse::<u32>().ok())
        .unwrap_or(default)
}

/// Multi-call applet entry point for `sqm-npu-autorate` (C-style `args[0]` = applet basename).
pub fn main_sqm_npu_autorate(args: &[String]) -> i32 {
    STOP_FLAG.store(false, Ordering::SeqCst);
    install_signal_handler(libc_ffi::SIGINT, on_signal);
    install_signal_handler(libc_ffi::SIGTERM, on_signal);

    let mut last_min_stamp: i32 = -1;
    let mut hs = HistFlushState::default();

    if let Some(first) = args.get(1).map(|s| s.as_str()) {
        if first == "-h" || first == "--help" {
            print_usage();
            return 0;
        }
        if first == "--status-json" || first == "status-json" {
            let p = resolve_sys_path(None, STATE_OUT_PATH);
            let snap = fs::read_to_string(&p)
                .ok()
                .map(|line| parse_state_kv(&line))
                .unwrap_or_else(|| AutorateStateSnapshot {
                    running: false,
                    state: "stopped".to_string(),
                    ..AutorateStateSnapshot::default()
                });
            println!("{}", format_state_json(&snap));
            return 0;
        }
        if first == "--policy-guard" {
            while !STOP_FLAG.load(Ordering::Relaxed) {
                maybe_sync_mac_policies(&mut last_min_stamp);
                maybe_flush_mac_history(&mut hs, false);
                sleep_ms_interruptible(2000);
            }
            maybe_flush_mac_history(&mut hs, true);
            return 0;
        }
    }

    let cfg = if args.get(1).map(|s| s.as_str()) == Some("--from-uci") {
        match AutorateConfig::load_uci_file(None) {
            Some(c) => c,
            None => return 0,
        }
    } else {
        let wan_arg = args.get(1).map(|s| s.as_str()).unwrap_or("none");
        let lan_arg = args.get(2).map(|s| s.as_str()).unwrap_or("none");
        let base_up = parse_u32_arg(args, 3, 0);
        let base_down = parse_u32_arg(args, 4, 0);
        let refl_arg = args
            .get(5)
            .map(|s| s.as_str())
            .unwrap_or(DEFAULT_REFLECTORS);
        let inc_ms = parse_u32_arg(args, 6, DEFAULT_AUTORATE_INC_MS);
        let dec_ms = parse_u32_arg(args, 7, DEFAULT_AUTORATE_DEC_MS);
        let min_pct = parse_u32_arg(args, 8, DEFAULT_AUTORATE_MIN_PCT);
        let max_pct = parse_u32_arg(args, 9, DEFAULT_AUTORATE_MAX_PCT);
        let ds_mode = parse_u32_arg(args, 10, 0);
        let ds_bt_pct = parse_u32_arg(args, 11, 65);
        let ds_bulk_pct = parse_u32_arg(args, 12, 85);
        let q0_pct = parse_u32_arg(args, 13, 0).min(100);
        let dl_use_plcr = parse_u32_arg(args, 14, 0) != 0;
        let ecn_ce_mark = parse_u32_arg(args, 15, 1) != 0;
        let ecn_cir_pct = parse_u32_arg(args, 16, DEFAULT_ECN_CIR_PCT);
        let q_caps = match args.get(17).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            Some(csv) => parse_q_caps_csv(csv),
            None => [q0_pct, 0, 0, 0, 0, 0, 0, 0],
        };
        let allow_over_base = parse_u32_arg(args, 18, 0) != 0;

        AutorateConfig::build(
            wan_arg, lan_arg, base_up, base_down, refl_arg, inc_ms, dec_ms, min_pct, max_pct,
            ds_mode, ds_bt_pct, ds_bulk_pct, q_caps[0],
        )
        .with_q_caps(q_caps)
        .with_allow_over_base(allow_over_base)
        .with_dl_pipe(dl_use_plcr, ecn_ce_mark, ecn_cir_pct)
    };

    if (cfg.base_up == 0 && cfg.base_down == 0) || cfg.refl_cnt == 0 {
        return 0;
    }

    let wan_ports = PortSet::open(&cfg.wan_arg, None);
    let lan_ports = PortSet::open(&cfg.lan_arg, None);
    let mut wan_if_arr = [""; MAX_PORTS];
    let mut lan_if_arr = [""; MAX_PORTS];
    let wan_n = wan_ports.as_str_array(&mut wan_if_arr);
    let lan_n = lan_ports.as_str_array(&mut lan_if_arr);
    let wan_ifs = &wan_if_arr[..wan_n];
    let lan_ifs = &lan_if_arr[..lan_n];

    let mut ctl = LinuxNpuCtl::open();
    let (wan_if4, wan_if6) = detect_active_l3_wan_ifs(None);
    let mut prober = IcmpProber::open_with_wan_families(
        cfg.has_v4,
        cfg.has_v6,
        wan_if4.as_deref(),
        wan_if6.as_deref(),
    );
    let mut last_sock_retry_ns = libc_ffi::monotonic_ns();

    let icmp_ident = (unsafe { libc_ffi::getpid() } & 0xffff) as u16;
    let mut icmp_seq: u16 = 1;

    let init_snap = ctl.read_qos_telemetry();
    let init_ns = libc_ffi::monotonic_ns();
    let init_ul = if init_snap.is_some() {
        0
    } else {
        wan_ports.read_tx_bytes()
    };
    let init_dl = if init_snap.is_some() {
        0
    } else {
        wan_ports.read_rx_bytes()
    };
    let mut ctrl = AutorateController::new(&cfg, init_snap, init_ns, init_ul, init_dl);

    sleep_ms_interruptible(1000);

    // Compact zero-alloc hot loop
    let procd_managed = std::env::var("SQM_NPU_PROCD_MANAGED").as_deref() == Ok("1");
    let args_path = resolve_sys_path(None, AUTORATE_ARGS_PATH);
    while !STOP_FLAG.load(Ordering::Relaxed) {
        if procd_managed && !args_path.exists() {
            break;
        }
        maybe_sync_mac_policies(&mut last_min_stamp);
        maybe_flush_mac_history(&mut hs, false);

        let now_ns = libc_ffi::monotonic_ns();
        if now_ns.saturating_sub(last_sock_retry_ns) >= 5_000_000_000 {
            last_sock_retry_ns = now_ns;
            if !ctl.is_ready() {
                ctl.retry_open();
            }
            let (cur_v4, cur_v6) = detect_active_l3_wan_ifs(None);
            prober.sync_wan_ifs(cur_v4.as_deref(), cur_v6.as_deref());
            if prober.needs_retry(cfg.has_v4, cfg.has_v6) {
                prober.retry(cfg.has_v4, cfg.has_v6);
            }
        }

        let telem_snap = ctl.read_qos_telemetry();
        let Some(delta) = ctrl.sample_counters(ctl.is_ready(), telem_snap, now_ns, || {
            (wan_ports.read_tx_bytes(), wan_ports.read_rx_bytes())
        }) else {
            sleep_ms_interruptible(150);
            continue;
        };

        let (ul_kbps_ach, dl_kbps_ach) = ctrl.smooth_rates_kbps(delta);
        let ach_kbps = ul_kbps_ach.saturating_add(dl_kbps_ach);

        let ul_load_pct = if ctrl.applied_up > 0 {
            (((ul_kbps_ach as u64) * 100) / (ctrl.applied_up as u64)) as u32
        } else {
            0
        };
        let dl_load_pct = if ctrl.applied_down > 0 {
            (((dl_kbps_ach as u64) * 100) / (ctrl.applied_down as u64)) as u32
        } else {
            0
        };
        let load_pct = ul_load_pct.max(dl_load_pct);

        if load_pct < AUTORATE_LOW_LOAD_PCT && delta.ul_qlen == 0 && delta.dl_qlen == 0 {
            ctrl.consec_timeouts = 0;
            ctrl.alarm_score = 0;
            ctrl.idle_recover_step_at(&cfg, &mut ctl, wan_ifs, lan_ifs, now_ns);
            sync_plcr_caps_v2(
                &mut ctl,
                cfg.dl_use_plcr,
                cfg.ds_mode,
                cfg.ds_bt_pct,
                cfg.ds_bulk_pct,
                ctrl.applied_down,
                &mut ctrl.last_plcr_down,
                &mut ctrl.last_plcr_ns,
                now_ns,
            );

            let mut idle_rtt = 0u32;
            let any_uninit = (0..cfg.refl_cnt).any(|i| ctrl.refl_base_rtt_us[i] == 0);
            if prober.has_any()
                && (any_uninit || now_ns.saturating_sub(ctrl.last_idle_probe_ns) >= 20_000_000_000)
            {
                let (samples, scnt) = prober.probe_concurrent(
                    &cfg.reflectors,
                    cfg.refl_cnt,
                    icmp_ident,
                    icmp_seq,
                    420,
                    &STOP_FLAG,
                );
                icmp_seq = icmp_seq.wrapping_add(cfg.refl_cnt.max(1) as u16);
                ctrl.last_idle_probe_ns = now_ns;
                for s in &samples[..scnt] {
                    if s.rtt_us > 0 {
                        let _ = ctrl.update_rtt_baseline(s.refl_idx, s.rtt_us, load_pct);
                        if idle_rtt == 0 || s.rtt_us < idle_rtt {
                            idle_rtt = s.rtt_us;
                        }
                    }
                }
            }

            let rep_base = ctrl.min_reflector_baseline(cfg.refl_cnt);
            write_state_file_atomic(
                "idle",
                load_pct,
                ul_load_pct,
                dl_load_pct,
                ach_kbps,
                ctrl.applied_up,
                ctrl.applied_down,
                ctrl.reported_ceiling_mem_kbps(&cfg),
                if idle_rtt > 0 { idle_rtt } else { rep_base },
                rep_base,
                0,
                delta.ul_qlen,
                delta.dl_qlen,
                ctrl.have_seddr,
            );
            sleep_ms_interruptible(1500);
            continue;
        }

        let (samples, scnt, sent_cnt) = prober.probe_concurrent_with_sent(
            &cfg.reflectors,
            cfg.refl_cnt,
            icmp_ident,
            icmp_seq,
            420,
            &STOP_FLAG,
        );
        icmp_seq = icmp_seq.wrapping_add(cfg.refl_cnt.max(1) as u16);

        let (zone, rep_rtt, cur_base, delta_us) = ctrl.step_loaded_batch(
            &cfg,
            &mut ctl,
            wan_ifs,
            lan_ifs,
            now_ns,
            load_pct,
            ul_load_pct,
            dl_load_pct,
            delta.ul_qlen,
            delta.dl_qlen,
            &samples[..scnt],
            prober.has_any() && sent_cnt > 0,
        );

        sync_plcr_caps_v2(
            &mut ctl,
            cfg.dl_use_plcr,
            cfg.ds_mode,
            cfg.ds_bt_pct,
            cfg.ds_bulk_pct,
            ctrl.applied_down,
            &mut ctrl.last_plcr_down,
            &mut ctrl.last_plcr_ns,
            now_ns,
        );
        write_state_file_atomic(
            zone,
            load_pct,
            ul_load_pct,
            dl_load_pct,
            ach_kbps,
            ctrl.applied_up,
            ctrl.applied_down,
            ctrl.reported_ceiling_mem_kbps(&cfg),
            rep_rtt,
            cur_base,
            delta_us,
            delta.ul_qlen,
            delta.dl_qlen,
            ctrl.have_seddr,
        );
        let elapsed_ms = (libc_ffi::monotonic_ns().saturating_sub(now_ns) / 1_000_000) as u32;
        sleep_ms_interruptible(AUTORATE_CADENCE_MS.saturating_sub(elapsed_ms).max(50));
    }

    maybe_flush_mac_history(&mut hs, true);
    clear_state_file_cache();
    let _ = fs::remove_file(STATE_OUT_PATH);
    0
}
