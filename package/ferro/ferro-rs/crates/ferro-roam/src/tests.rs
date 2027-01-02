// SPDX-License-Identifier: GPL-2.0-only
//! Exhaustive offline test suite for `ferro-roam` (`usteerd`), porting 100% of test vectors from:
//! - `tests/wifi7/roam_guards.py`
//! - `tests/wifi7/roam_usteer_policy.py`
//! - `tests/wifi7/roam_uci_safety.py`
//! - `tests/accel/test_schedutil_asymmetric.py`
//! plus shared `ferro-mesh` primitives (`Q4Ewma`, `SteerTokenBucket`, `ClientPinTable`),
//! `nl80211` MLD/FDB logic, UDP:16720 `APMSG` wire codec, and live mock-`ubusd` service tests.

use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{
    encode_blobmsg_from_json, BlobBuf, UbusClient, UbusEvent, UbusFrame, UBUS_ATTR_DATA,
    UBUS_ATTR_METHOD, UBUS_ATTR_OBJID, UBUS_ATTR_OBJPATH, UBUS_ATTR_OBJTYPE, UBUS_ATTR_STATUS,
    UBUS_MSG_ADD_OBJECT, UBUS_MSG_DATA, UBUS_MSG_HELLO, UBUS_MSG_INVOKE, UBUS_MSG_REMOVE_OBJECT,
    UBUS_MSG_STATUS, UBUS_STATUS_OK,
};
use ferro_netd::netlink::{
    BrFdbEntry, NeighborInfo, Nl80211Interface, Nl80211MloLink, Nl80211Station, AF_BRIDGE,
    NUD_FAILED, NUD_PERMANENT, NUD_REACHABLE,
};

use crate::config::{
    evaluate_active_role, is_zmesh_controller_active, usteer_has_active_role, ActiveRoleReason,
    UsteerConfig, MLD_BAND_STEERING_KEY,
};
use crate::core::{
    build_beacon_scan_plan, compute_notify_policy, has_better_load, link_name_matches,
    measurement_get_rssi, read_link_identity, sanitize_rcpi_to_dbm, sanitize_rssi_dbm,
    select_beacon_measurement_mode, validate_mld_rrm_nr, BandKind, BeaconMeasurementMode,
    ClientPin, ClientPinTable, EngineAction, LinkIdentity, LocalNode, MeasurementReport,
    NodeCommon, NotifyPolicy, Q4Ewma, RemoteNode, RoamEngine, RoamPolicy, RoamReason,
    RrmNeighborReport, StaConnState, SteerTokenBucket, LINK_USABLE_KEY, NO_SIGNAL,
    USTEER_ROAM_LOG_MAX,
};
use crate::nl80211::{
    apply_nl80211_interface, check_brforward_moved_off_local_wifi, check_fdb_moved_off_local_wifi,
    evaluate_nl80211_station, StationMatchKind,
};
use crate::peer_sync::{
    build_local_apmsg, decode_apmsg, encode_apmsg, ingest_remote_apmsg,
    prune_expired_remote_nodes,
};
use crate::ubus_svc::{
    build_action_args, dispatch_ubus_method, ingest_hostapd_clients_reply, parse_rrm_nr_own_reply,
    register_local_node_from_status, usteer_object_spec,
};
use crate::run_cli;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn mk_temp_root(tag: &str) -> PathBuf {
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ferro-roam-test-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("etc/config")).unwrap();
    dir
}

fn fttr_test_config() -> UsteerConfig {
    let mut cfg = UsteerConfig::default();
    cfg.measurement_report_timeout = 120_000;
    cfg.seen_policy_timeout = 30_000;
    cfg.initial_connect_delay = 0;
    cfg.roam_trigger_interval = 15_000;
    cfg.roam_scan_interval = 10_000;
    cfg.steer_reject_timeout = 60_000;
    cfg.load_kick_min_clients = 5;
    cfg.load_kick_threshold = 75;
    cfg.fttr_roam_enabled = true;
    cfg.roam_rssi_5g = -70;
    cfg.roam_rssi_2g = -60;
    cfg.band_steer_5g_bonus = 20;
    cfg.band_steer_2g_margin = 10;
    cfg.roam_rssi_delta = 10;
    cfg.roam_load_limit = 80;
    cfg.bounce_window_ms = 60_000;
    cfg.bounce_limit = 3;
    cfg.bounce_dwell_ms = 1_200_000;
    cfg.auto_disassoc_imminent = true;
    cfg.btm_disassoc_timer = 30;
    cfg.mld_sta_roam = false;
    cfg.legacy_sta_roam = false;
    cfg.fdb_evict_enabled = true;
    cfg.fdb_evict_inactive_ms = 200;
    cfg
}

fn mk_local(name: &str, ssid: &str, b5: u8, freq: u32, mld: bool, now: u64) -> LocalNode {
    let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, b5];
    let op_class = if freq >= 4000 { 128 } else { 81 };
    let channel = if freq >= 4000 { 44 } else { 6 };
    let nr_hex = format!(
        "0200000000{:02x}00000000{:02x}{:02x}07",
        b5, op_class, channel
    );
    let mut ln = LocalNode {
        node: NodeCommon {
            name: name.to_string(),
            ssid: ssid.to_string(),
            bssid,
            freq,
            channel,
            op_class,
            n_assoc: 0,
            max_assoc: 0,
            noise: -95,
            load: 0,
            disabled: false,
            rrm_nr: Some(RrmNeighborReport {
                bssid_str: format!("02:00:00:00:00:{b5:02x}"),
                ssid: ssid.to_string(),
                nr_hex,
            }),
        },
        obj_id: b5 as u32 + 100,
        iface: "zte-mld0".to_string(),
        ifindex: 10,
        wiphy: 0,
        nl80211_present: true,
        link: LinkIdentity {
            ssid: ssid.to_string(),
            ifname: "zte-mld0".to_string(),
            bssid,
            id: if freq >= 4000 { 1 } else { 0 },
            mld,
            enabled: true,
            invalid: false,
            replied: true,
            unclassified_mld: false,
            clients_ready: true,
            status_ready: true,
            nr_ready: true,
            last_complete: now,
        },
        poll_in_progress: false,
    };
    if !mld {
        ln.iface = name.strip_prefix("hostapd.").unwrap_or(name).to_string();
    }
    ln
}

fn mk_remote(key: &str, ssid: &str, b5: u8, freq: u32, now: u64) -> RemoteNode {
    let bssid = [0x02, 0x00, 0x00, 0x00, 0x00, b5];
    let op_class = if freq >= 4000 { 128 } else { 81 };
    let channel = if freq >= 4000 { 44 } else { 6 };
    RemoteNode {
        host_addr: "192.168.10.2".to_string(),
        host_id: 2,
        last_seen_ms: now,
        node: NodeCommon {
            name: key.to_string(),
            ssid: ssid.to_string(),
            bssid,
            freq,
            channel,
            op_class,
            n_assoc: 0,
            max_assoc: 0,
            noise: -95,
            load: 0,
            disabled: false,
            rrm_nr: Some(RrmNeighborReport {
                bssid_str: format!("02:00:00:00:00:{b5:02x}"),
                ssid: ssid.to_string(),
                nr_hex: format!(
                    "0200000000{:02x}00000000{:02x}{:02x}07",
                    b5, op_class, channel
                ),
            }),
        },
    }
}

fn set_mr(engine: &mut RoamEngine, sta_mac: [u8; 6], node_key: &str, ts: u64, rcpi: u8, rsni: u8) {
    engine.sta_mut(sta_mac).measurements.insert(
        node_key.to_string(),
        MeasurementReport {
            node_key: node_key.to_string(),
            timestamp: ts,
            rcpi,
            rsni,
        },
    );
}

// ============================================================================
// 1. Ported from `tests/wifi7/roam_guards.py` (MLD link freshness & identity)
// ============================================================================

#[test]
fn guard_mld_link_freshness_and_overlapping_poll_invalidation() {
    let now = 5000u64;
    let update = 1000u32;
    let mut ln = LocalNode {
        ifindex: 1,
        iface: "zte-mld0".to_string(),
        ..Default::default()
    };
    ln.node.name = "hostapd.zte-mld0.link1".to_string();

    // Non-MLD AP is usable unless unclassified_mld
    assert!(ln.link_usable(now, update, 1));
    ln.link.unclassified_mld = true;
    assert!(!ln.link_usable(now, update, 1));
    ln.link.unclassified_mld = false;

    // MLD AP requires enabled, rrm_nr, nl80211_present, live ifindex match, and fresh last_complete
    ln.link.mld = true;
    ln.link.id = 1;
    ln.link.ifname = "zte-mld0".to_string();
    ln.link.ssid = "Ferro7".to_string();
    ln.link.bssid = [0x02, 0x11, 0x22, 0x33, 0x44, 0x55];
    ln.link.enabled = true;
    ln.nl80211_present = true;
    ln.node.rrm_nr = Some(RrmNeighborReport {
        bssid_str: "02:11:22:33:44:55".into(),
        ssid: "Ferro7".into(),
        nr_hex: "02112233445500000000812c07".into(),
    });

    // Stale (> 2 * local_sta_update) or future timestamp -> unusable
    ln.link.last_complete = 2999;
    assert!(!ln.link_usable(now, update, 1));
    ln.link.last_complete = 5001;
    assert!(!ln.link_usable(now, update, 1));
    ln.link.last_complete = now;
    assert!(ln.link_usable(now, update, 1));

    // Live ifindex mismatch -> unusable
    ln.ifindex = 2;
    assert!(!ln.link_usable(now, update, 1));
    ln.ifindex = 1;

    // Overlapping poll with unchanged freq/channel/op_class preserves usability
    ln.node.freq = 5220;
    ln.node.channel = 44;
    ln.node.op_class = 129;
    let status_same = JsonValue::Object(vec![
        ("ifname".into(), JsonValue::Str("zte-mld0".into())),
        ("mld_link_id".into(), JsonValue::Int(1)),
        ("bssid".into(), JsonValue::Str("02:11:22:33:44:55".into())),
        ("status".into(), JsonValue::Str("ENABLED".into())),
        ("ssid".into(), JsonValue::Str("Ferro7".into())),
        ("freq".into(), JsonValue::Int(5220)),
        ("channel".into(), JsonValue::Int(44)),
        ("op_class".into(), JsonValue::Int(129)),
    ]);
    ln.poll_start();
    ln.on_clients_freq(5220);
    ln.on_status_update(&status_same);
    assert!(ln.link_usable(now, update, 1));

    // Freq drift invalidates last_complete & rrm_nr immediately
    ln.poll_start();
    ln.on_clients_freq(5260);
    assert!(!ln.link_usable(now, update, 1));
    assert_eq!(ln.link.last_complete, 0);
    assert!(ln.node.rrm_nr.is_none());

    // op_class drift invalidates last_complete & rrm_nr
    ln.node.freq = 5220;
    ln.node.channel = 44;
    ln.node.op_class = 129;
    ln.node.rrm_nr = Some(RrmNeighborReport {
        bssid_str: "02:11:22:33:44:55".into(),
        ssid: "Ferro7".into(),
        nr_hex: "02112233445500000000812c07".into(),
    });
    ln.link.last_complete = now;
    let status_op_changed = JsonValue::Object(vec![
        ("ifname".into(), JsonValue::Str("zte-mld0".into())),
        ("mld_link_id".into(), JsonValue::Int(1)),
        ("bssid".into(), JsonValue::Str("02:11:22:33:44:55".into())),
        ("status".into(), JsonValue::Str("ENABLED".into())),
        ("ssid".into(), JsonValue::Str("Ferro7".into())),
        ("freq".into(), JsonValue::Int(5220)),
        ("channel".into(), JsonValue::Int(44)),
        ("op_class".into(), JsonValue::Int(128)),
    ]);
    ln.poll_start();
    ln.on_clients_freq(5220);
    ln.on_status_update(&status_op_changed);
    assert!(!ln.link_usable(now, update, 1));
    assert_eq!(ln.link.last_complete, 0);
    assert!(ln.node.rrm_nr.is_none());

    // Channel drift invalidates last_complete & rrm_nr
    ln.node.op_class = 129;
    ln.node.rrm_nr = Some(RrmNeighborReport {
        bssid_str: "02:11:22:33:44:55".into(),
        ssid: "Ferro7".into(),
        nr_hex: "02112233445500000000812c07".into(),
    });
    ln.link.last_complete = now;
    let status_ch_changed = JsonValue::Object(vec![
        ("ifname".into(), JsonValue::Str("zte-mld0".into())),
        ("mld_link_id".into(), JsonValue::Int(1)),
        ("bssid".into(), JsonValue::Str("02:11:22:33:44:55".into())),
        ("status".into(), JsonValue::Str("ENABLED".into())),
        ("ssid".into(), JsonValue::Str("Ferro7".into())),
        ("freq".into(), JsonValue::Int(5220)),
        ("channel".into(), JsonValue::Int(48)),
        ("op_class".into(), JsonValue::Int(129)),
    ]);
    ln.poll_start();
    ln.on_clients_freq(5220);
    ln.on_status_update(&status_ch_changed);
    assert!(!ln.link_usable(now, update, 1));
    assert_eq!(ln.link.last_complete, 0);
    assert!(ln.node.rrm_nr.is_none());

    // Link identity validation & RRM NR validation
    let id = read_link_identity(&status_same);
    assert!(id.mld && !id.invalid && id.enabled);
    assert!(link_name_matches(&id, "hostapd.zte-mld0.link1"));
    assert!(!link_name_matches(&id, "hostapd.zte-mld0"));
    let mut id_ready = id.clone();
    id_ready.status_ready = true;
    assert!(validate_mld_rrm_nr(
        &id_ready,
        44,
        129,
        &[
            "02:11:22:33:44:55".into(),
            "Ferro7".into(),
            "02112233445500000000812c07".into()
        ]
    ));
    // Wrong op_class/channel bytes in NR hex -> rejected
    assert!(!validate_mld_rrm_nr(
        &id_ready,
        44,
        129,
        &[
            "02:11:22:33:44:55".into(),
            "Ferro7".into(),
            "02112233445500000000802c07".into()
        ]
    ));
}

// ============================================================================
// 2. Ported from `tests/accel/test_schedutil_asymmetric.py` (Zero-Probe-IPC)
// ============================================================================

#[test]
fn zero_probe_ipc_notify_and_btq_policy_pre_and_post_101() {
    let mut cfg = UsteerConfig::default();

    // 1. Default zero-probe-IPC on non-MLD AP: notify_response=0, btq_answer=true
    assert_eq!(
        compute_notify_policy(&cfg, false, false),
        NotifyPolicy {
            notify_response: false,
            bss_transition_query_answer: true
        }
    );

    // 2. probe_steering enabled on non-MLD -> notify_response=1, btq_answer=false
    cfg.probe_steering = true;
    assert_eq!(
        compute_notify_policy(&cfg, false, false),
        NotifyPolicy {
            notify_response: true,
            bss_transition_query_answer: false
        }
    );
    cfg.probe_steering = false;

    // 3. assoc_steering enabled on non-MLD -> notify_response=1, btq_answer=false
    cfg.assoc_steering = true;
    assert_eq!(
        compute_notify_policy(&cfg, false, false),
        NotifyPolicy {
            notify_response: true,
            bss_transition_query_answer: false
        }
    );
    cfg.assoc_steering = false;

    // 4. min_snr != 0 (positive SNR or negative dBm) -> notify_response=1, btq_answer=false
    for v in [15, -75] {
        cfg.min_snr = v;
        assert_eq!(
            compute_notify_policy(&cfg, false, false),
            NotifyPolicy {
                notify_response: true,
                bss_transition_query_answer: false
            }
        );
    }
    cfg.min_snr = 0;

    // 5. min_connect_snr alone does NOT enable notify_response
    cfg.min_connect_snr = 20;
    assert_eq!(
        compute_notify_policy(&cfg, false, false),
        NotifyPolicy {
            notify_response: false,
            bss_transition_query_answer: true
        }
    );
    cfg.min_connect_snr = 0;

    // 6. Shared MLD AP with fttr_roam_enabled=false -> notify=0 AND btq_answer=false
    cfg.probe_steering = true;
    cfg.min_snr = 15;
    assert_eq!(
        compute_notify_policy(&cfg, false, true),
        NotifyPolicy {
            notify_response: false,
            bss_transition_query_answer: false
        }
    );

    // 7. Disabled node -> both off
    assert_eq!(
        compute_notify_policy(&cfg, true, false),
        NotifyPolicy {
            notify_response: false,
            bss_transition_query_answer: false
        }
    );

    // 8. Post-101: Shared MLD AP with fttr_roam_enabled=true -> btq_answer=true, still notify=0
    cfg.fttr_roam_enabled = true;
    assert_eq!(
        compute_notify_policy(&cfg, false, true),
        NotifyPolicy {
            notify_response: false,
            bss_transition_query_answer: true
        }
    );
    // Disabled shared MLD AP even with fttr_roam_enabled=true -> both off
    assert_eq!(
        compute_notify_policy(&cfg, true, true),
        NotifyPolicy {
            notify_response: false,
            bss_transition_query_answer: false
        }
    );
    // Non-MLD AP with probe_steering=true & fttr_roam_enabled=true -> notify=1, btq=0
    assert_eq!(
        compute_notify_policy(&cfg, false, false),
        NotifyPolicy {
            notify_response: true,
            bss_transition_query_answer: false
        }
    );
}

// ============================================================================
// 3. Ported from `tests/wifi7/roam_usteer_policy.py` (ALL 11 test vectors!)
// ============================================================================

#[test]
fn policy_01_has_better_load_bugfix_and_shared_ap_safety() {
    let cfg = fttr_test_config();
    let mut ln2g = mk_local("hostapd.zte-mld0", "FTTR", 1, 2437, true, 200_000);
    let mut ln5g = mk_local("hostapd.zte-mld0.link1", "FTTR", 2, 5220, true, 200_000);
    ln2g.node.n_assoc = 6;
    ln2g.node.load = 85;
    ln5g.node.n_assoc = 2;
    ln5g.node.load = 20;
    assert!(has_better_load(&cfg, &ln2g.node, &ln5g.node));
    assert!(!has_better_load(&cfg, &ln5g.node, &ln2g.node));
    ln2g.node.load = 20;
    assert!(!has_better_load(&cfg, &ln2g.node, &ln5g.node));

    // Shared-AP safety invariant: non-FTTR single-BSS probe/assoc/kick never fire on MLD AP
    let mut eng = RoamEngine::new(UsteerConfig {
        probe_steering: true,
        assoc_steering: true,
        min_connect_snr: -50,
        load_kick_enabled: true,
        load_kick_min_clients: 1,
        load_kick_threshold: 10,
        ..UsteerConfig::default()
    });
    let mut mld_ln = mk_local("hostapd.zte-mld0", "FTTR", 1, 2437, true, 200_000);
    mld_ln.node.n_assoc = 5;
    mld_ln.node.load = 95;
    eng.local_nodes.insert("hostapd.zte-mld0".into(), mld_ln);
    let sta = [0xaa, 0, 0, 0, 0, 1];
    let si = eng.sta_info_mut(sta, "hostapd.zte-mld0", true);
    si.connected = StaConnState::Connected;
    si.signal = -85;
    assert!(eng.allow_probe_or_assoc("hostapd.zte-mld0", &sta, true, -90));
    assert!(eng.allow_probe_or_assoc("hostapd.zte-mld0", &sta, false, -90));
    assert!(eng.local_node_kick("hostapd.zte-mld0").is_empty());
}

#[test]
fn policy_02_11k_rcpi_standard_apple_and_expiry() {
    let now = 200_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes.insert(
        "ln5g".into(),
        mk_local("ln5g", "FTTR", 2, 5220, true, now),
    );
    let sta = [0xaa, 0, 0, 0, 0, 1];

    // Standard RCPI: (96 / 2) - 110 = -62 dBm
    assert_eq!(measurement_get_rssi(96, 255), -62);
    set_mr(&mut eng, sta, "ln5g", now, 96, 255);
    assert_eq!(eng.effective_rssi(&sta, "ln5g", now), (-62, true));

    // Apple rsni == 0 quirk: 193 - 255 = -62 dBm
    assert_eq!(measurement_get_rssi(193, 0), -62);
    set_mr(&mut eng, sta, "ln5g", now, 193, 0);
    assert_eq!(eng.effective_rssi(&sta, "ln5g", now), (-62, true));

    // Expired (> 120_000 ms) -> NO_SIGNAL
    set_mr(&mut eng, sta, "ln5g", now - 130_000, 193, 0);
    assert_eq!(eng.effective_rssi(&sta, "ln5g", now), (NO_SIGNAL, false));
}

#[test]
fn policy_03_2g_to_5g_scan_wait_backoff_deadband_and_2g_crit_floor() {
    let mut now = 200_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes.insert(
        "ln2g".into(),
        mk_local("ln2g", "FTTR", 1, 2437, true, now),
    );
    eng.local_nodes.insert(
        "ln5g".into(),
        mk_local("ln5g", "FTTR", 2, 5220, true, now),
    );
    eng.remote_nodes
        .insert("rn5g".into(), mk_remote("rn5g", "FTTR", 3, 5220, now));

    let sta = [0xaa, 0, 0, 0, 0, 1];
    {
        let si = eng.sta_info_mut(sta, "ln2g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -55;
        si.bss_transition = true;
        si.rrm = 1u8 << 5; // ACTIVE
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }

    // Keep MLD links fresh as time advances
    let refresh_links = |e: &mut RoamEngine, t: u64| {
        for ln in e.local_nodes.values_mut() {
            ln.link.last_complete = t;
        }
    };

    // Tick 1: triggers 11k scan and waits
    let acts = eng.fttr_roam_check("ln2g", now, |_| 10);
    assert_eq!(acts.len(), 1);
    assert!(matches!(acts[0], EngineAction::TriggerBeaconScan { .. }));
    assert_eq!(eng.stats.beacon_req_tx, 1);

    // Tick 2 (+500 ms): no report yet -> waits
    now += 500;
    refresh_links(&mut eng, now);
    assert!(eng.fttr_roam_check("ln2g", now, |_| 10).is_empty());

    // Weak 5G 11k report (-75 dBm < -70) blocks steer & arms exponential backoff
    set_mr(&mut eng, sta, "ln5g", now, 70, 255);
    assert!(eng.fttr_roam_check("ln2g", now, |_| 10).is_empty());
    assert_eq!(eng.stas[&sta].nodes["ln2g"].fttr_scan_empty_streak, 1);
    assert!(!eng.stas[&sta].nodes["ln2g"].fttr_scan_pending);

    // +10 s (< backed-off 20 s): NO scan storm
    now += 10_000;
    refresh_links(&mut eng, now);
    assert!(eng.fttr_roam_check("ln2g", now, |_| 10).is_empty());
    assert_eq!(eng.stats.beacon_req_tx, 1);

    // +10 s more (total +20 s): sends scan #2, then strong 5G (-62 dBm) steers!
    now += 10_000;
    refresh_links(&mut eng, now);
    let acts2 = eng.fttr_roam_check("ln2g", now, |_| 10);
    assert_eq!(acts2.len(), 1);
    assert!(matches!(acts2[0], EngineAction::TriggerBeaconScan { .. }));
    assert_eq!(eng.stats.beacon_req_tx, 2);

    now += 500;
    refresh_links(&mut eng, now);
    set_mr(&mut eng, sta, "ln5g", now, 96, 255); // -62 dBm
    let acts3 = eng.fttr_roam_check("ln2g", now, |_| 10);
    assert_eq!(acts3.len(), 1);
    match &acts3[0] {
        EngineAction::SendBtm {
            target_node_key,
            disassoc_imminent,
            abridged,
            ..
        } => {
            assert_eq!(target_node_key.as_deref(), Some("ln5g"));
            assert!(!disassoc_imminent);
            assert!(*abridged);
        }
        other => panic!("expected SendBtm, got {other:?}"),
    }
    assert_eq!(eng.stats.btm_2g_to_5g, 1);
    assert_eq!(eng.stas[&sta].nodes["ln2g"].fttr_scan_empty_streak, 0);

    // 3b: 2.4G deadband [-75, -60) resets btm_gentle_tries & emits ZERO scans/BTMs
    {
        let si = eng.sta_info_mut(sta, "ln2g", true);
        si.signal = -68;
        si.btm_gentle_tries = 2;
    }
    now += 20_000;
    refresh_links(&mut eng, now);
    assert!(eng.fttr_roam_check("ln2g", now, |_| 10).is_empty());
    assert_eq!(eng.stats.beacon_req_tx, 2);
    assert_eq!(eng.stas[&sta].nodes["ln2g"].btm_gentle_tries, 0);

    // Overloaded 5G peers -> ZERO scans even at -50 dBm
    eng.sta_info_mut(sta, "ln2g", true).signal = -50;
    eng.local_nodes.get_mut("ln5g").unwrap().node.load = 90;
    eng.remote_nodes.get_mut("rn5g").unwrap().node.load = 90;
    now += 20_000;
    refresh_links(&mut eng, now);
    assert!(eng.fttr_roam_check("ln2g", now, |_| 10).is_empty());
    assert_eq!(eng.stats.beacon_req_tx, 2);

    // 3c: 2.4G at -69 dBm NEVER escalates; weak_2g=-75, crit_2g=-83
    let mut now2 = 200_000u64;
    let mut eng2 = RoamEngine::new(fttr_test_config());
    eng2.local_nodes
        .insert("ln2g".into(), mk_local("ln2g", "FTTR", 1, 2437, true, now2));
    eng2.remote_nodes.insert(
        "rn2g".into(),
        mk_remote("rn2g", "FTTR", 3, 2437, now2),
    );
    {
        let si = eng2.sta_info_mut(sta, "ln2g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -69;
        si.bss_transition = true;
        si.btm_gentle_tries = 2;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    set_mr(&mut eng2, sta, "rn2g", now2, 110, 255); // -55 dBm
    assert!(eng2.fttr_roam_check("ln2g", now2, |_| 10).is_empty());
    assert_eq!(eng2.stas[&sta].nodes["ln2g"].btm_gentle_tries, 0);

    // -78 (< -75) -> gentle BTM
    eng2.sta_info_mut(sta, "ln2g", true).signal = -78;
    let a1 = eng2.fttr_roam_check("ln2g", now2, |_| 10);
    assert!(matches!(
        a1.first(),
        Some(EngineAction::SendBtm {
            disassoc_imminent: false,
            ..
        })
    ));

    // -84 (< -83 crit) with btm_gentle_tries==2 -> escalated imminent BTM (timer=30)
    {
        let si = eng2.sta_info_mut(sta, "ln2g", true);
        si.signal = -84;
        si.btm_gentle_tries = 2;
    }
    now2 += 20_000;
    eng2.local_nodes.get_mut("ln2g").unwrap().link.last_complete = now2;
    let a2 = eng2.fttr_roam_check("ln2g", now2, |_| 10);
    assert!(matches!(
        a2.first(),
        Some(EngineAction::SendBtm {
            disassoc_imminent: true,
            disassoc_timer: 30,
            ..
        })
    ));
}

#[test]
fn policy_04_05_5g_to_2g_margin_gentle_escalation_and_antibounce() {
    let mut now = 200_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes
        .insert("ln2g".into(), mk_local("ln2g", "FTTR", 1, 2437, true, now));
    eng.local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now));
    let sta = [0xaa, 0, 0, 0, 0, 2];
    {
        let si = eng.sta_info_mut(sta, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -73;
        si.bss_transition = true;
        si.rrm = 0;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }

    // 2.4G at -66 dBm (+7 dB < +10 margin) -> blocked
    set_mr(&mut eng, sta, "ln2g", now, 88, 255);
    assert!(eng.fttr_roam_check("ln5g", now, |_| 10).is_empty());

    // 2.4G at -61 dBm (+12 dB >= +10 margin) -> gentle BTM #1
    set_mr(&mut eng, sta, "ln2g", now, 98, 255);
    let a1 = eng.fttr_roam_check("ln5g", now, |_| 10);
    assert!(matches!(
        a1.first(),
        Some(EngineAction::SendBtm {
            target_node_key: Some(k),
            disassoc_imminent: false,
            ..
        }) if k == "ln2g"
    ));
    assert_eq!(eng.stats.btm_5g_to_2g, 1);

    // Signal drops to -80 (< crit -78): try #2 still gentle, try #3 escalates!
    eng.sta_info_mut(sta, "ln5g", true).signal = -80;
    now += 20_000;
    for ln in eng.local_nodes.values_mut() {
        ln.link.last_complete = now;
    }
    let a2 = eng.fttr_roam_check("ln5g", now, |_| 10);
    assert!(matches!(
        a2.first(),
        Some(EngineAction::SendBtm {
            disassoc_imminent: false,
            ..
        })
    ));

    now += 20_000;
    for ln in eng.local_nodes.values_mut() {
        ln.link.last_complete = now;
    }
    let a3 = eng.fttr_roam_check("ln5g", now, |_| 10);
    assert!(matches!(
        a3.first(),
        Some(EngineAction::SendBtm {
            disassoc_imminent: true,
            disassoc_timer: 30,
            ..
        })
    ));
    assert_eq!(eng.stats.btm_escalated, 1);

    // 3 events within 40 s <= 60 s bounce window triggered 1200 s dwell!
    assert!(eng.stas[&sta].bounce_blocked(now));
    now += 20_000;
    for ln in eng.local_nodes.values_mut() {
        ln.link.last_complete = now;
    }
    assert!(eng.fttr_roam_check("ln5g", now, |_| 10).is_empty());
    assert_eq!(eng.stats.bounce_suppressed, 1);

    // Signal recovery resets btm_gentle_tries
    eng.sta_info_mut(sta, "ln5g", true).signal = -55;
    assert!(eng.fttr_roam_check("ln5g", now, |_| 10).is_empty());
    assert_eq!(eng.stas[&sta].nodes["ln5g"].btm_gentle_tries, 0);
}

#[test]
fn policy_06_07_mlo_sta_protection_and_legacy_non11v_kick() {
    let now = 200_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes
        .insert("ln2g".into(), mk_local("ln2g", "FTTR", 1, 2437, true, now));
    eng.local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now));
    eng.remote_nodes
        .insert("rn5g".into(), mk_remote("rn5g", "FTTR", 3, 5220, now));

    let sta = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
    {
        let si = eng.sta_info_mut(sta, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -74;
        si.bss_transition = true;
        si.mld_sta = true;
    }
    set_mr(&mut eng, sta, "rn5g", now, 100, 255); // -60 dBm (+14 dB)
    set_mr(&mut eng, sta, "ln2g", now, 120, 255); // -50 dBm local 2.4G (MUST be skipped for MLO STA!)

    // mld_sta_roam=false -> MLO STA untouched
    assert!(eng.fttr_roam_check("ln5g", now, |_| 10).is_empty());

    // mld_sta_roam=true -> cross-AP ONLY (never intra-AP ln2g!)
    eng.config.mld_sta_roam = true;
    let acts = eng.fttr_roam_check("ln5g", now, |_| 10);
    assert!(matches!(
        acts.first(),
        Some(EngineAction::SendBtm {
            target_node_key: Some(k),
            ..
        }) if k == "rn5g"
    ));
    assert_eq!(eng.stats.btm_cross_ap, 1);

    // 7. Legacy non-11v STA forced roam gate
    let mut eng2 = RoamEngine::new(fttr_test_config());
    eng2.local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now));
    eng2.remote_nodes
        .insert("rn5g".into(), mk_remote("rn5g", "FTTR", 3, 5220, now));
    let leg = [0xcc, 0, 0, 0, 0, 7];
    {
        let si = eng2.sta_info_mut(leg, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -80;
        si.bss_transition = false;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    set_mr(&mut eng2, leg, "rn5g", now, 100, 255); // -60 dBm (+20 dB)
    assert!(eng2.fttr_roam_check("ln5g", now, |_| 10).is_empty());
    eng2.config.legacy_sta_roam = true;
    let kicks = eng2.fttr_roam_check("ln5g", now, |_| 10);
    assert!(matches!(
        kicks.first(),
        Some(EngineAction::KickClientBan {
            ban_time_ms: 5000,
            deauth: true,
            ..
        })
    ));
    assert_eq!(eng2.stats.legacy_kick_tx, 1);
}

#[test]
fn policy_08_three_factor_fdb_eviction_and_reject_backoff() {
    let mut now = 200_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now));
    let sta = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe1];
    {
        let si = eng.sta_info_mut(sta, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = now - 30_000; // local_age = 30000 ms
        si.mld_sta = true;
    }
    let rem_bssid = [0x02, 0, 0, 0, 0, 3];

    // (a) Spoofed UDP with MAC still on local Wi-Fi FDB -> DENIED
    assert!(eng
        .try_fdb_evict_stale_sta(sta, "FTTR", rem_bssid, 1000, now, |_| None, |_, _| Some(500))
        .is_empty());
    assert_eq!(eng.stats.fdb_evict_denied_fdb, 1);
    assert_eq!(eng.stas[&sta].nodes["ln5g"].connected, StaConnState::Connected);

    // (b) FDB moved, but STA still active on local air (50 < 200) -> DENIED
    assert!(eng
        .try_fdb_evict_stale_sta(sta, "FTTR", rem_bssid, 1000, now, |_| Some(77), |_, _| Some(50))
        .is_empty());
    assert_eq!(eng.stats.fdb_evict_denied_active, 1);

    // (c) Stale UDP (remote_age 40000 >= local_age 30000) -> DENIED
    assert!(eng
        .try_fdb_evict_stale_sta(sta, "FTTR", rem_bssid, 40_000, now, |_| Some(77), |_, _| Some(500))
        .is_empty());

    // (d) All 3 factors confirmed -> EVICT!
    let evicts = eng.try_fdb_evict_stale_sta(
        sta,
        "FTTR",
        rem_bssid,
        1000,
        now,
        |_| Some(77),
        |_, _| Some(500),
    );
    assert_eq!(evicts.len(), 1);
    assert!(matches!(evicts[0], EngineAction::EvictStaleClient { .. }));
    assert_eq!(eng.stats.fdb_evict_ok, 1);
    assert_eq!(eng.stas[&sta].fdb_evict_count, 1);
    assert_eq!(
        eng.stas[&sta].nodes["ln5g"].connected,
        StaConnState::NotConnected
    );

    // Exponential BTM reject backoff up to 300 s cap
    eng.remote_nodes
        .insert("rn5g".into(), mk_remote("rn5g", "FTTR", 3, 5220, now));
    let sta2 = [0xdd, 0, 0, 0, 0, 9];
    {
        let si = eng.sta_info_mut(sta2, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -75;
        si.bss_transition = true;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    set_mr(&mut eng, sta2, "rn5g", now, 100, 255); // -60 dBm
    // Reject twice: streak=2 -> backoff = 60_000 << 1 = 120_000 ms
    eng.handle_btm_response("ln5g", sta2, 6, now);
    eng.handle_btm_response("ln5g", sta2, 6, now);
    assert_eq!(eng.stats.btm_rejected, 2);
    assert_eq!(eng.stas[&sta2].steer_reject_count, 2);
    now += 119_000;
    eng.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now;
    set_mr(&mut eng, sta2, "rn5g", now, 100, 255);
    assert!(eng.fttr_roam_check("ln5g", now, |_| 10).is_empty());
    now += 1_500;
    eng.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now;
    set_mr(&mut eng, sta2, "rn5g", now, 100, 255);
    assert_eq!(eng.fttr_roam_check("ln5g", now, |_| 10).len(), 1);
}

#[test]
fn policy_09_10_11_beacon_modes_standalone_suppression_and_exponential_backoff() {
    // 9. Mode selection (Active -> Passive -> Table -> None)
    assert_eq!(
        select_beacon_measurement_mode(0x73),
        Some(BeaconMeasurementMode::Active)
    );
    assert_eq!(
        select_beacon_measurement_mode(0x53),
        Some(BeaconMeasurementMode::Passive)
    );
    assert_eq!(
        select_beacon_measurement_mode(0x43),
        Some(BeaconMeasurementMode::Table)
    );
    assert_eq!(select_beacon_measurement_mode(0x03), None);

    // Live macOS 0x43 Table flow -> 1.5 s wait -> co-located fallback steers 2.4G->5G
    let mut now = 200_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes
        .insert("ln2g".into(), mk_local("ln2g", "FTTR", 1, 2437, true, now));
    eng.local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now));
    let mac = [0xaa, 0, 0, 0, 0, 9];
    {
        let si = eng.sta_info_mut(mac, "ln2g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -55;
        si.bss_transition = true;
        si.rrm = 0x43;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    let s1 = eng.fttr_roam_check("ln2g", now, |_| 10);
    assert!(matches!(
        s1.first(),
        Some(EngineAction::TriggerBeaconScan { plan, .. })
        if plan.mode == BeaconMeasurementMode::Table
    ));
    now += 500;
    for ln in eng.local_nodes.values_mut() {
        ln.link.last_complete = now;
    }
    assert!(eng.fttr_roam_check("ln2g", now, |_| 10).is_empty());
    now += 1100;
    for ln in eng.local_nodes.values_mut() {
        ln.link.last_complete = now;
    }
    let b1 = eng.fttr_roam_check("ln2g", now, |_| 10);
    assert!(matches!(
        b1.first(),
        Some(EngineAction::SendBtm {
            target_node_key: Some(k),
            ..
        }) if k == "ln5g"
    ));
    assert_eq!(eng.stats.btm_2g_to_5g, 1);

    // 10. Standalone mode (no usable remote peers): weak_link NEVER triggers 102.4ms 802.11k scans
    let mut now_s = 200_000u64;
    let mut eng_s = RoamEngine::new(fttr_test_config());
    eng_s
        .local_nodes
        .insert("ln2g".into(), mk_local("ln2g", "FTTR", 1, 2437, true, now_s));
    eng_s
        .local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now_s));
    {
        let si = eng_s.sta_info_mut(mac, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -73;
        si.bss_transition = true;
        si.rrm = 0x73;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    for _ in 0..10 {
        for ln in eng_s.local_nodes.values_mut() {
            ln.link.last_complete = now_s;
        }
        assert!(eng_s.fttr_roam_check("ln5g", now_s, |_| 10).is_empty());
        now_s += 10_000;
    }
    assert_eq!(eng_s.stats.beacon_req_tx, 0);

    // Remote AP on different SSID or overloaded does not count as usable roaming peer
    eng_s
        .remote_nodes
        .insert("other".into(), mk_remote("other", "OTHER", 4, 5220, now_s));
    let mut busy = mk_remote("busy", "FTTR", 5, 5220, now_s);
    busy.node.load = 85;
    eng_s.remote_nodes.insert("busy".into(), busy);
    for ln in eng_s.local_nodes.values_mut() {
        ln.link.last_complete = now_s;
    }
    assert!(eng_s.fttr_roam_check("ln5g", now_s, |_| 10).is_empty());
    assert_eq!(eng_s.stats.beacon_req_tx, 0);

    // 11. Multi-AP weak_link exponential backoff (10s -> 20s -> 40s -> 80s -> 160s -> 300s)
    let mut now_b = 200_000u64;
    let mut eng_b = RoamEngine::new(fttr_test_config());
    eng_b
        .local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "FTTR", 2, 5220, true, now_b));
    eng_b
        .remote_nodes
        .insert("rn5g".into(), mk_remote("rn5g", "FTTR", 3, 5220, now_b));
    {
        let si = eng_b.sta_info_mut(mac, "ln5g", true);
        si.connected = StaConnState::Connected;
        si.connected_since = 50_000;
        si.signal = -73;
        si.bss_transition = true;
        si.rrm = 0x73;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    let expected_wait = [20_000u64, 40_000, 80_000, 160_000, 300_000];
    for (step, &wait_ms) in expected_wait.iter().enumerate() {
        eng_b.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now_b;
        let a = eng_b.fttr_roam_check("ln5g", now_b, |_| 10);
        assert_eq!(a.len(), 1);
        assert_eq!(eng_b.stats.beacon_req_tx, (step + 1) as u32);
        now_b += 500;
        eng_b.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now_b;
        set_mr(&mut eng_b, mac, "rn5g", now_b, 70, 255); // -75 dBm (not better)
        assert!(eng_b.fttr_roam_check("ln5g", now_b, |_| 10).is_empty());
        assert_eq!(
            eng_b.stas[&mac].nodes["ln5g"].fttr_scan_empty_streak,
            (step + 1) as u8
        );
        // 1 s before backoff expires -> NO scan
        now_b += wait_ms - 1000;
        eng_b.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now_b;
        assert!(eng_b.fttr_roam_check("ln5g", now_b, |_| 10).is_empty());
        assert_eq!(eng_b.stats.beacon_req_tx, (step + 1) as u32);
        now_b += 1000;
    }
    // Scan #6 at 300 s cap -> strong remote AP (-58 dBm) steers & resets streak
    eng_b.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now_b;
    assert_eq!(eng_b.fttr_roam_check("ln5g", now_b, |_| 10).len(), 1);
    assert_eq!(eng_b.stats.beacon_req_tx, 6);
    now_b += 500;
    eng_b.local_nodes.get_mut("ln5g").unwrap().link.last_complete = now_b;
    set_mr(&mut eng_b, mac, "rn5g", now_b, 104, 255); // -58 dBm
    let steer = eng_b.fttr_roam_check("ln5g", now_b, |_| 10);
    assert!(matches!(
        steer.first(),
        Some(EngineAction::SendBtm {
            target_node_key: Some(k),
            ..
        }) if k == "rn5g"
    ));
    assert_eq!(eng_b.stats.btm_cross_ap, 1);
    assert_eq!(eng_b.stas[&mac].nodes["ln5g"].fttr_scan_empty_streak, 0);
}

// ============================================================================
// 4. Non-Mutating `zte_roam` Overlay & ZMesh Controller Yield (`roam_uci_safety.py`)
// ============================================================================

#[test]
fn config_non_mutating_overlay_presets_18_overrides_and_zmesh_yield() {
    let root = mk_temp_root("uci-overlay");
    let usteer_path = root.join("etc/config/usteer");
    let wireless_path = root.join("etc/config/wireless");
    let zte_roam_path = root.join("etc/config/zte_roam");
    let zmesh_path = root.join("etc/config/zmesh");

    let usteer_orig = "config usteer\n\toption network 'lan'\n\toption local_mode '0'\n";
    let wireless_orig = "config wifi-iface 'zte_wifi7_mlo'\n\toption ieee80211r '0'\n";
    fs::write(&usteer_path, usteer_orig).unwrap();
    fs::write(&wireless_path, wireless_orig).unwrap();
    fs::write(
        &zte_roam_path,
        "config roam 'global'\n\toption enabled '0'\n\toption profile 'balanced'\n\toption fdb_evict_enabled '1'\n\toption mld_sta_roam '0'\n\toption legacy_sta_roam '0'\n\toption local_mode '0'\n",
    )
    .unwrap();

    // Fresh boot: no active policy -> inactive (0 KB RAM!)
    assert_eq!(evaluate_active_role(&root), ActiveRoleReason::NoActivePolicy);
    assert!(!usteer_has_active_role(&root));

    // Enable zte_roam balanced preset
    fs::write(
        &zte_roam_path,
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'balanced'\n",
    )
    .unwrap();
    assert_eq!(evaluate_active_role(&root), ActiveRoleReason::ZteRoamEnabled);
    let bal = UsteerConfig::load_effective(&root);
    assert!(bal.fttr_roam_enabled && bal.mld_band_steering && bal.fdb_evict_enabled);
    assert!(bal.auto_disassoc_imminent && !bal.mld_sta_roam && !bal.legacy_sta_roam);
    assert_eq!((bal.roam_rssi_5g, bal.roam_rssi_2g, bal.roam_rssi_delta, bal.roam_load_limit), (-70, -60, 10, 80));
    assert_eq!(bal.band_steering_min_snr, -60);
    assert_eq!(bal.interfaces, vec!["br-lan".to_string()]);

    // Aggressive preset
    fs::write(
        &zte_roam_path,
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'aggressive'\n",
    )
    .unwrap();
    let agg = UsteerConfig::load_effective(&root);
    assert_eq!((agg.roam_rssi_5g, agg.roam_rssi_2g, agg.band_steer_2g_margin, agg.roam_rssi_delta, agg.roam_load_limit), (-65, -58, 8, 8, 75));
    assert_eq!((agg.roam_trigger_interval, agg.roam_scan_interval, agg.bounce_dwell_ms), (10_000, 8_000, 900_000));
    assert!(agg.auto_disassoc_imminent);

    // Conservative preset
    fs::write(
        &zte_roam_path,
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'conservative'\n",
    )
    .unwrap();
    let cons = UsteerConfig::load_effective(&root);
    assert_eq!((cons.roam_rssi_5g, cons.roam_rssi_2g, cons.band_steer_5g_bonus, cons.band_steer_2g_margin, cons.roam_rssi_delta, cons.roam_load_limit), (-75, -55, 15, 12, 12, 85));
    assert_eq!((cons.roam_trigger_interval, cons.roam_scan_interval), (30_000, 15_000));
    assert!(!cons.auto_disassoc_imminent);

    // All 18 overrides take precedence over preset
    fs::write(
        &zte_roam_path,
        concat!(
            "config roam 'global'\n",
            "\toption enabled '1'\n",
            "\toption profile 'balanced'\n",
            "\toption roam_rssi_5g '-68'\n",
            "\toption roam_rssi_2g '-57'\n",
            "\toption band_steer_5g_bonus '22'\n",
            "\toption band_steer_2g_margin '9'\n",
            "\toption roam_rssi_delta '7'\n",
            "\toption roam_load_limit '72'\n",
            "\toption roam_trigger_interval '12000'\n",
            "\toption roam_scan_interval '9000'\n",
            "\toption bounce_window_ms '45000'\n",
            "\toption bounce_limit '4'\n",
            "\toption bounce_dwell_ms '600000'\n",
            "\toption auto_disassoc_imminent '0'\n",
            "\toption btm_disassoc_timer '45'\n",
            "\toption mld_sta_roam '1'\n",
            "\toption legacy_sta_roam '1'\n",
            "\toption fdb_evict_enabled '0'\n",
            "\toption fdb_evict_inactive_ms '350'\n",
            "\toption local_mode '1'\n",
        ),
    )
    .unwrap();
    let ovr = UsteerConfig::load_effective(&root);
    assert_eq!(ovr.roam_rssi_5g, -68);
    assert_eq!(ovr.roam_rssi_2g, -57);
    assert_eq!(ovr.band_steer_5g_bonus, 22);
    assert_eq!(ovr.band_steer_2g_margin, 9);
    assert_eq!(ovr.roam_rssi_delta, 7);
    assert_eq!(ovr.roam_load_limit, 72);
    assert_eq!(ovr.roam_trigger_interval, 12_000);
    assert_eq!(ovr.roam_scan_interval, 9_000);
    assert_eq!(ovr.bounce_window_ms, 45_000);
    assert_eq!(ovr.bounce_limit, 4);
    assert_eq!(ovr.bounce_dwell_ms, 600_000);
    assert!(!ovr.auto_disassoc_imminent);
    assert_eq!(ovr.btm_disassoc_timer, 45);
    assert!(ovr.mld_sta_roam);
    assert!(ovr.legacy_sta_roam);
    assert!(!ovr.fdb_evict_enabled);
    assert_eq!(ovr.fdb_evict_inactive_ms, 350);
    assert!(ovr.local_mode);

    // ZMesh controller yield (Issue #56)
    fs::write(
        &zmesh_path,
        "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption arch_mode 'zmesh_hybrid'\n\toption fttr_slave '0'\n",
    )
    .unwrap();
    assert!(is_zmesh_controller_active(&root));
    assert_eq!(
        evaluate_active_role(&root),
        ActiveRoleReason::YieldedToZmeshController
    );
    assert!(!usteer_has_active_role(&root));

    // ZMesh agent / prplmesh / fttr_slave do NOT suppress usteer
    for (role, arch, slave) in [
        ("agent", "zmesh_hybrid", "0"),
        ("controller", "prplmesh", "0"),
        ("controller", "zmesh_hybrid", "1"),
    ] {
        fs::write(
            &zmesh_path,
            format!(
                "config zmesh 'global'\n\toption enabled '1'\n\toption role '{role}'\n\toption arch_mode '{arch}'\n\toption fttr_slave '{slave}'\n"
            ),
        )
        .unwrap();
        assert!(!is_zmesh_controller_active(&root));
        assert!(usteer_has_active_role(&root));
    }

    // stagefp invariant: /etc/config/usteer and /etc/config/wireless untouched byte-for-byte
    assert_eq!(fs::read_to_string(&usteer_path).unwrap(), usteer_orig);
    assert_eq!(fs::read_to_string(&wireless_path).unwrap(), wireless_orig);

    let _ = fs::remove_dir_all(&root);
}

// ============================================================================
// 5. Shared `ferro-mesh` Core Primitives (Q4 EWMA, Token Bucket, Client Pinning)
// ============================================================================

#[test]
fn shared_core_q4_ewma_token_bucket_and_client_pinning() {
    // Sanitizer bounds
    assert_eq!(sanitize_rssi_dbm(0, 0), None);
    assert_eq!(sanitize_rssi_dbm(-127, 0), None);
    assert_eq!(sanitize_rssi_dbm(-9, 0), None);
    assert_eq!(sanitize_rssi_dbm(-105, 0), None);
    assert_eq!(sanitize_rssi_dbm(-65, 2), Some(-63));
    assert_eq!(sanitize_rcpi_to_dbm(220), None);
    assert_eq!(sanitize_rcpi_to_dbm(96), Some(-62));

    // Q4 EWMA steady 3/8, fast walk 6/8, steep cliff 7/8
    let mut ewma = Q4Ewma::new();
    assert_eq!(ewma.smoothed_dbm(), None);
    assert_eq!(ewma.push_raw(0, 0, -72), None); // invalid ignored
    assert_eq!(ewma.push_raw(-60, 0, -72), Some(-60));
    assert_eq!(ewma.raw_q4(), Some(-60 * 16));
    // Steady tracking: (5 * -960 + 3 * -1024 - 4) / 8 = (-4800 - 3072 - 4) / 8 = -984 -> -62 dBm
    assert_eq!(ewma.push_raw(-64, 0, -72), Some(-62));
    // Steep cliff drop (>= 8 dB into <= -78): 7/8 weight immediately crosses threshold!
    let cliff = ewma.push_raw(-82, 0, -72).unwrap();
    assert!(cliff <= -79, "expected steep cliff <= -79, got {cliff}");

    // Per-500ms token bucket (max 2 global / max 1 per slot)
    let mut bucket = SteerTokenBucket::new();
    assert!(bucket.try_take(0, 1000));
    assert!(!bucket.try_take(0, 1100)); // slot 0 exhausted
    assert!(bucket.try_take(1, 1100)); // slot 1 ok (global = 2)
    assert!(!bucket.try_take(2, 1200)); // global cap (2) reached
    assert!(bucket.try_take(2, 1500)); // new 500ms window resets bucket

    // Client pinning table (node AL-MAC and/or band)
    let mut pins = ClientPinTable::new();
    let sta = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
    let node_a = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01];
    let node_b = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02];
    assert!(pins.set(ClientPin {
        mac: sta,
        node_al: Some(node_a),
        band: Some(BandKind::Band5g),
    }));
    assert!(pins.allows(&sta, Some(&node_a), BandKind::Band5g));
    assert!(!pins.allows(&sta, Some(&node_a), BandKind::Band2g));
    assert!(!pins.allows(&sta, Some(&node_b), BandKind::Band5g));
    assert!(pins.remove(&sta));
    assert!(pins.allows(&sta, Some(&node_b), BandKind::Band2g));
    assert!(RoamPolicy::default().mld_preserve_primary_5g);
}

// ============================================================================
// 6. `nl80211`, UDP:16720 `APMSG`, `ubus_svc` (all 9+ methods), & CLI Tests
// ============================================================================

#[test]
fn nl80211_station_matching_and_bridge_fdb_verification() {
    let now = 200_000u64;
    let ln = mk_local("hostapd.zte-mld0.link1", "FTTR", 2, 5220, true, now);
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let mut si = crate::core::StaNodeInfo::new("hostapd.zte-mld0.link1", true);
    si.legacy_authorized = true;

    // Missing mlo_link_id on MLD AP MUST NOT infer link 0 or match link 1
    let st_missing = Nl80211Station {
        ifindex: 10,
        mac,
        mld_addr: None,
        mlo_link_id: None,
        signal_avg_dbm: Some(-58),
        connected_time_sec: Some(120),
        inactive_time_ms: Some(40),
        ..Default::default()
    };
    assert!(evaluate_nl80211_station(&ln, &mac, &si, &st_missing).is_none());

    // Exact link_id=1 + legacy_authorized + connected_time confirms legacy link
    let st_legacy = Nl80211Station {
        mlo_link_id: Some(1),
        ..st_missing.clone()
    };
    let upd = evaluate_nl80211_station(&ln, &mac, &si, &st_legacy).unwrap();
    assert_eq!(upd.kind, StationMatchKind::LegacyMldLink);
    assert!(upd.link_confirmed);
    assert_eq!(upd.signal_dbm, -58);

    // MLO STA match via mld_addr
    si.legacy_authorized = false;
    si.mld_sta = true;
    let st_mlo = Nl80211Station {
        ifindex: 10,
        mac,
        mld_addr: Some(mac),
        signal_dbm: Some(-61),
        inactive_time_ms: Some(300),
        connected_time_sec: Some(90),
        ..Default::default()
    };
    let upd_mlo = evaluate_nl80211_station(&ln, &mac, &si, &st_mlo).unwrap();
    assert_eq!(upd_mlo.kind, StationMatchKind::MldSta);
    assert_eq!(upd_mlo.signal_dbm, -61);
    assert_eq!(upd_mlo.inactive_ms, Some(300));

    // Unclassified MLD detected from nl80211 GET_INTERFACE
    let mut non_mld = mk_local("hostapd.phy0-ap0", "FTTR", 1, 2437, false, now);
    apply_nl80211_interface(
        &mut non_mld,
        &Nl80211Interface {
            ifindex: 10,
            wiphy: 0,
            mlo_links: vec![Nl80211MloLink {
                link_id: 0,
                ..Default::default()
            }],
            ..Default::default()
        },
    );
    assert!(non_mld.link.unclassified_mld);
    assert!(!non_mld.link_usable(now, 3000, 10));

    // AF_BRIDGE FDB verification (ignoring NUD_PERMANENT/FAILED; denying if still on local AP)
    let fdb_entries = vec![
        NeighborInfo {
            ifindex: 10,
            family: AF_BRIDGE,
            state: NUD_PERMANENT, // ignored
            dst: None,
            lladdr: Some(mac),
            vlan: None,
            master: None,
        },
        NeighborInfo {
            ifindex: 77,
            family: AF_BRIDGE,
            state: NUD_REACHABLE,
            dst: None,
            lladdr: Some(mac),
            vlan: None,
            master: None,
        },
    ];
    assert_eq!(check_fdb_moved_off_local_wifi(&mac, &[10, 11], &fdb_entries), Some(77));

    let mut both = fdb_entries.clone();
    both.push(NeighborInfo {
        ifindex: 10,
        family: AF_BRIDGE,
        state: NUD_REACHABLE,
        dst: None,
        lladdr: Some(mac),
        vlan: None,
        master: None,
    });
    assert_eq!(check_fdb_moved_off_local_wifi(&mac, &[10, 11], &both), None);
    let failed_only = vec![NeighborInfo {
        ifindex: 77,
        family: AF_BRIDGE,
        state: NUD_FAILED,
        dst: None,
        lladdr: Some(mac),
        vlan: None,
        master: None,
    }];
    assert_eq!(check_fdb_moved_off_local_wifi(&mac, &[10], &failed_only), None);

    // brforward fallback check
    let br_entries = vec![BrFdbEntry {
        mac,
        port_no: 5,
        is_local: false,
        ageing_timer_value: 10,
    }];
    assert_eq!(check_brforward_moved_off_local_wifi(&mac, &[2, 3], &br_entries), Some(5));
    assert_eq!(check_brforward_moved_off_local_wifi(&mac, &[5], &br_entries), None);

    let _ = ln.node.freq;
}

#[test]
fn peer_sync_apmsg_wire_roundtrip_connected_age_and_expiry() {
    let now = 300_000u64;
    let mut src_eng = RoamEngine::new(fttr_test_config());
    src_eng
        .local_nodes
        .insert("hostapd.zte-mld0.link1".into(), mk_local("hostapd.zte-mld0.link1", "FTTR", 2, 5220, true, now));
    let mac = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
    {
        let si = src_eng.sta_info_mut(mac, "hostapd.zte-mld0.link1", true);
        si.connected = StaConnState::Connected;
        si.signal = -54;
        si.seen = now - 500;
        si.last_connected = now - 2000;
        si.connected_since = now - 1200; // connected_age = 1200 ms (< 15000 ms)
    }
    src_eng.host_info.insert(
        "router".into(),
        JsonValue::Object(vec![("model".into(), JsonValue::Str("G100S".into()))]),
    );

    let msg = build_local_apmsg(&src_eng, 0x1122_3344, 7, now);
    let wire = encode_apmsg(&msg);
    let decoded = decode_apmsg(&wire).expect("decode APMSG");
    assert_eq!(decoded.host_id, 0x1122_3344);
    assert_eq!(decoded.seq, 7);
    assert_eq!(decoded.nodes.len(), 1);
    assert_eq!(decoded.nodes[0].stas.len(), 1);
    assert!(decoded.nodes[0].stas[0].has_connected_age);
    assert_eq!(decoded.nodes[0].stas[0].connected_age, 1200);

    // Receiver ingests APMSG and emits FDB evict candidate (< 15000 ms)
    let mut dst_eng = RoamEngine::new(fttr_test_config());
    let cands = ingest_remote_apmsg(
        &mut dst_eng,
        IpAddr::V4(Ipv4Addr::new(192, 168, 10, 2)),
        0x9999_0001,
        &decoded,
        now,
    );
    assert_eq!(cands.len(), 1);
    assert_eq!(cands[0].sta_mac, mac);
    assert_eq!(cands[0].remote_connected_age, 1200);
    assert_eq!(dst_eng.remote_nodes.len(), 1);

    // Prune after remote_node_timeout * remote_update_interval (10 * 3000 = 30000 ms)
    assert_eq!(prune_expired_remote_nodes(&mut dst_eng, now + 29_000), 0);
    assert_eq!(prune_expired_remote_nodes(&mut dst_eng, now + 31_000), 1);
    assert!(dst_eng.remote_nodes.is_empty());
}

#[test]
fn ubus_svc_all_methods_roam_log_wrap_and_mock_ubusd_roundtrip() {
    let now = 500_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    eng.local_nodes.insert(
        "hostapd.zte-mld0.link1".into(),
        mk_local("hostapd.zte-mld0.link1", "FTTR", 2, 5220, true, now),
    );
    eng.remote_nodes
        .insert("192.168.10.2#ap1".into(), mk_remote("192.168.10.2#ap1", "FTTR", 3, 5220, now));

    // Push 40 events to test 32-entry circular log wrap
    for i in 0..40u8 {
        eng.stats.record_event(
            now - ((40 - i) as u64) * 100,
            [0xaa, 0, 0, 0, 0, i],
            [0x02, 0, 0, 0, 0, 2],
            [0x02, 0, 0, 0, 0, 3],
            RoamReason::CrossAp,
            -75,
            -58,
            true,
            false,
        );
    }
    assert_eq!(eng.stats.log_len(), USTEER_ROAM_LOG_MAX);

    // Verify all 9+ ubus methods via dispatcher
    let (li, _) = dispatch_ubus_method(&mut eng, "local_info", &JsonValue::Object(vec![]), now, &|_| 10);
    let li_json = li.unwrap().unwrap();
    let link_obj = li_json.get("hostapd.zte-mld0.link1").unwrap();
    assert_eq!(link_obj.get_bool("link_ready"), Some(true));
    assert_eq!(link_obj.get_bool(LINK_USABLE_KEY), Some(true));
    assert_eq!(link_obj.get_i64("mld_link_id"), Some(1));

    let (ri, _) = dispatch_ubus_method(&mut eng, "remote_info", &JsonValue::Object(vec![]), now, &|_| 10);
    assert!(ri.unwrap().unwrap().get("192.168.10.2#ap1").is_some());

    let (rh, _) = dispatch_ubus_method(&mut eng, "remote_hosts", &JsonValue::Object(vec![]), now, &|_| 10);
    assert!(rh.unwrap().unwrap().get("192.168.10.2").is_some());

    let (gc, _) = dispatch_ubus_method(&mut eng, "get_config", &JsonValue::Object(vec![]), now, &|_| 10);
    let gc_json = gc.unwrap().unwrap();
    assert_eq!(gc_json.get_bool(MLD_BAND_STEERING_KEY), Some(false));
    assert_eq!(gc_json.get_i64("roam_rssi_5g"), Some(-70));

    // update_config merges without wiping other fields
    let (uc, sync_acts) = dispatch_ubus_method(
        &mut eng,
        "update_config",
        &JsonValue::Object(vec![(MLD_BAND_STEERING_KEY.into(), JsonValue::Bool(true))]),
        now,
        &|_| 10,
    );
    assert!(uc.is_ok());
    assert_eq!(sync_acts.len(), 1);
    assert!(eng.config.mld_band_steering && eng.config.fttr_roam_enabled);

    // set_config resets defaults before applying
    let (sc, _) = dispatch_ubus_method(
        &mut eng,
        "set_config",
        &JsonValue::Object(vec![("roam_rssi_5g".into(), JsonValue::Int(-66))]),
        now,
        &|_| 10,
    );
    assert!(sc.is_ok());
    assert_eq!(eng.config.roam_rssi_5g, -66);
    assert!(!eng.config.mld_band_steering);

    // set_node_data & delete_node_data
    let (snd, _) = dispatch_ubus_method(
        &mut eng,
        "set_node_data",
        &JsonValue::Object(vec![
            ("node".into(), JsonValue::Str("n1".into())),
            (
                "data".into(),
                JsonValue::Object(vec![("role".into(), JsonValue::Str("master".into()))]),
            ),
        ]),
        now,
        &|_| 10,
    );
    assert!(snd.is_ok());
    assert!(eng.host_info.contains_key("n1"));
    let (dnd, _) = dispatch_ubus_method(
        &mut eng,
        "delete_node_data",
        &JsonValue::Object(vec![("node".into(), JsonValue::Str("n1".into()))]),
        now,
        &|_| 10,
    );
    assert!(dnd.is_ok());
    assert!(!eng.host_info.contains_key("n1"));

    // roam_stats verifies all 12 counters + 32 events
    let (rs, _) = dispatch_ubus_method(&mut eng, "roam_stats", &JsonValue::Object(vec![]), now, &|_| 10);
    let rs_json = rs.unwrap().unwrap();
    let counters = rs_json.get("counters").unwrap();
    for key in [
        "btm_2g_to_5g",
        "btm_5g_to_2g",
        "btm_cross_ap",
        "btm_escalated",
        "btm_rejected",
        "beacon_req_tx",
        "beacon_report_rx",
        "bounce_suppressed",
        "legacy_kick_tx",
        "fdb_evict_ok",
        "fdb_evict_denied_fdb",
        "fdb_evict_denied_active",
    ] {
        assert!(counters.get(key).is_some(), "missing counter {key}");
    }
    let events = rs_json.get_array("events").unwrap();
    assert_eq!(events.len(), 32);
    assert_eq!(events[0].get_str("sta"), Some("aa:00:00:00:00:08")); // oldest after 40 pushes
    assert_eq!(events[31].get_str("sta"), Some("aa:00:00:00:00:27")); // newest (39 = 0x27)

    // Beacon scan channel_reports grouping + hostapd client ingestion
    let mut scan_band = false;
    let peers: Vec<(String, &NodeCommon)> = vec![
        ("ln2g".into(), &eng.local_nodes["hostapd.zte-mld0.link1"].node),
        ("rn5g".into(), &eng.remote_nodes["192.168.10.2#ap1"].node),
    ];
    let plan = build_beacon_scan_plan("FTTR", "other", &peers, 0x73, &eng.config, &mut scan_band)
        .unwrap();
    let (method, args) = build_action_args(&EngineAction::TriggerBeaconScan {
        node_name: "n".into(),
        obj_id: 1,
        sta_mac: [0xaa; 6],
        ssid: "FTTR".into(),
        plan,
    })
    .unwrap();
    assert_eq!(method, "rrm_beacon_req");
    assert_eq!(args.get_i64("reporting_detail"), Some(0));

    // hostapd get_clients & rrm_nr_get_own parsing
    let clients_reply = JsonValue::Object(vec![
        ("freq".into(), JsonValue::Int(5220)),
        (
            "clients".into(),
            JsonValue::Object(vec![(
                "aa:bb:cc:dd:ee:01".into(),
                JsonValue::Object(vec![
                    ("assoc".into(), JsonValue::Bool(true)),
                    ("authorized".into(), JsonValue::Bool(true)),
                    ("mld_sta".into(), JsonValue::Bool(false)),
                    (
                        "extended_capabilities".into(),
                        JsonValue::Array(vec![
                            JsonValue::Int(0),
                            JsonValue::Int(0),
                            JsonValue::Int(0x08),
                        ]),
                    ),
                    ("rrm".into(), JsonValue::Array(vec![JsonValue::Int(0x73)])),
                ]),
            )]),
        ),
    ]);
    ingest_hostapd_clients_reply(&mut eng, "hostapd.zte-mld0.link1", &clients_reply, now);
    let mac = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    assert!(eng.stas[&mac].nodes["hostapd.zte-mld0.link1"].bss_transition);
    assert!(eng.stas[&mac].nodes["hostapd.zte-mld0.link1"].legacy_authorized);
    let (cl, _) = dispatch_ubus_method(&mut eng, "get_clients", &JsonValue::Object(vec![]), now, &|_| 10);
    assert!(cl.unwrap().unwrap().get("aa:bb:cc:dd:ee:01").is_some());
    assert!(parse_rrm_nr_own_reply(&JsonValue::Object(vec![(
        "value".into(),
        JsonValue::Array(vec![
            JsonValue::Str("02:00:00:00:00:02".into()),
            JsonValue::Str("FTTR".into()),
            JsonValue::Str("02000000000200000000802c07".into()),
        ]),
    )]))
    .is_some());

    // Register local node from status
    let status = JsonValue::Object(vec![
        ("ifname".into(), JsonValue::Str("zte-mld0".into())),
        ("mld_link_id".into(), JsonValue::Int(0)),
        ("bssid".into(), JsonValue::Str("02:00:00:00:00:01".into())),
        ("status".into(), JsonValue::Str("ENABLED".into())),
        ("ssid".into(), JsonValue::Str("FTTR".into())),
        ("freq".into(), JsonValue::Int(2437)),
        ("channel".into(), JsonValue::Int(6)),
        ("op_class".into(), JsonValue::Int(81)),
    ]);
    assert!(register_local_node_from_status(&mut eng, "hostapd.zte-mld0", 55, &status, &|_| 10).is_some());

    // End-to-end mock ubusd registration & INVOKE dispatch for "usteer"
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let sock_path = std::env::temp_dir().join(format!(
        "ferro-roam-ubusd-{}-{id}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();
    let srv = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        UbusFrame::new(UBUS_MSG_HELLO, 0, 1, vec![]).write_to(&mut conn).unwrap();
        let add = UbusFrame::read_from(&mut conn).unwrap();
        assert_eq!(add.hdr.msg_type, UBUS_MSG_ADD_OBJECT);
        assert_eq!(add.find_attr(UBUS_ATTR_OBJPATH).unwrap().as_str(), Some("usteer"));
        let mut d = BlobBuf::new();
        d.put_u32(UBUS_ATTR_OBJID, 0x1234);
        d.put_u32(UBUS_ATTR_OBJTYPE, 0x5678);
        UbusFrame::new(UBUS_MSG_DATA, add.hdr.seq, 0, d.into_bytes()).write_to(&mut conn).unwrap();
        let mut s = BlobBuf::new();
        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
        UbusFrame::new(UBUS_MSG_STATUS, add.hdr.seq, 0, s.as_bytes().to_vec()).write_to(&mut conn).unwrap();

        // Forward a roam_stats invoke
        let mut inv = BlobBuf::new();
        inv.put_u32(UBUS_ATTR_OBJID, 0x1234);
        inv.put_str(UBUS_ATTR_METHOD, "roam_stats");
        inv.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(&JsonValue::Object(vec![])));
        UbusFrame::new(UBUS_MSG_INVOKE, 77, 99, inv.into_bytes()).write_to(&mut conn).unwrap();

        let r_data = UbusFrame::read_from(&mut conn).unwrap();
        assert_eq!(r_data.hdr.msg_type, UBUS_MSG_DATA);
        let r_stat = UbusFrame::read_from(&mut conn).unwrap();
        assert_eq!(r_stat.hdr.msg_type, UBUS_MSG_STATUS);

        let rem = UbusFrame::read_from(&mut conn).unwrap();
        assert_eq!(rem.hdr.msg_type, UBUS_MSG_REMOVE_OBJECT);
        UbusFrame::new(UBUS_MSG_STATUS, rem.hdr.seq, 0, s.as_bytes().to_vec()).write_to(&mut conn).unwrap();
    });

    let mut cli = UbusClient::connect(&sock_path).unwrap();
    let (oid, _) = cli.add_object(&usteer_object_spec()).unwrap();
    assert_eq!(oid, 0x1234);
    let ev = cli.read_event().unwrap();
    match ev {
        UbusEvent::Invoke(req) => {
            let (res, _) = dispatch_ubus_method(&mut eng, &req.method, &req.data, now, &|_| 10);
            let payload = res.unwrap().unwrap();
            cli.reply_invoke(&req, Ok(Some(&payload))).unwrap();
        }
        other => panic!("expected Invoke, got {other:?}"),
    }
    cli.remove_object(oid).unwrap();
    drop(cli);
    srv.join().unwrap();
    let _ = fs::remove_file(&sock_path);
}

#[test]
fn cli_help_check_active_dump_config_and_zero_ram_exit() {
    let root = mk_temp_root("cli");
    let root_s = root.to_string_lossy().into_owned();

    assert_eq!(run_cli(&["usteerd".into(), "--help".into()]), 0);
    // Inactive under explicit --root -> --check-active exits 1, daemon exits 0 cleanly (0 KB RAM!)
    assert_eq!(
        run_cli(&["usteerd".into(), "--check-active".into(), "--root".into(), root_s.clone()]),
        1
    );
    assert_eq!(run_cli(&["usteerd".into(), "--root".into(), root_s.clone()]), 0);

    // Enable zte_roam -> --check-active exits 0, --dump-config exits 0
    fs::write(
        root.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'balanced'\n",
    )
    .unwrap();
    assert_eq!(
        run_cli(&["usteerd".into(), "--check-active".into(), "--root".into(), root_s.clone()]),
        0
    );
    assert_eq!(
        run_cli(&["usteerd".into(), "--dump-config".into(), "--root".into(), root_s]),
        0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn non_fttr_mld_band_steering_cooldown_btm_query_and_udp_loopback() {
    let mut now = 400_000u64;
    let mut cfg = UsteerConfig::default();
    cfg.fttr_roam_enabled = false;
    cfg.mld_band_steering = true;
    cfg.local_sta_update = 3_000;
    cfg.band_steering_interval = 6_000; // min_count = 2 ticks
    cfg.band_steering_min_snr = -60;

    let mut eng = RoamEngine::new(cfg);
    eng.local_nodes
        .insert("ln2g".into(), mk_local("ln2g", "Ferro7", 1, 2437, true, now));
    eng.local_nodes
        .insert("ln5g".into(), mk_local("ln5g", "Ferro7", 2, 5220, true, now));

    // Legacy authorized & confirmed STA on 2.4G MLD link
    let leg = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];
    {
        let si = eng.sta_info_mut(leg, "ln2g", true);
        si.connected = StaConnState::Connected;
        si.signal = -52;
        si.bss_transition = true;
        si.legacy_authorized = true;
        si.link_confirmed = true;
    }
    // Unconfirmed MLO STA MUST NOT be band-steered
    let mlo = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe0];
    {
        let si = eng.sta_info_mut(mlo, "ln2g", true);
        si.connected = StaConnState::Connected;
        si.signal = -50;
        si.bss_transition = true;
        si.mld_sta = true;
    }

    // Tick 1: below_snr_count reaches 1 (< 2) -> hold
    assert!(eng.band_steering_perform_steer("ln2g", now, |_| 10).is_empty());
    // Tick 2: min_ticks (2) reached -> steers ONLY legacy STA with bounded 1x backoff (6s)
    now += 3_000;
    for ln in eng.local_nodes.values_mut() {
        ln.link.last_complete = now;
    }
    let acts = eng.band_steering_perform_steer("ln2g", now, |_| 10);
    assert_eq!(acts.len(), 1);
    assert!(matches!(acts[0], EngineAction::SendBtm { sta_mac, disassoc_imminent: false, .. } if sta_mac == leg));
    assert_eq!(eng.stas[&leg].nodes["ln2g"].mld_steer_attempts, 1);
    assert_eq!(eng.stas[&leg].mld_steer_after, now + 6_000);

    // Non-FTTR BTM query on shared MLD AP is ignored (Patch 100); enabled under FTTR (Patch 101)
    assert!(eng.handle_btm_query("ln2g", leg, 7, now, |_| 10).is_none());
    eng.config.fttr_roam_enabled = true;
    eng.handle_beacon_report(leg, [0x02, 0, 0, 0, 0, 2], 102, 255, now); // -59 dBm
    assert_eq!(eng.stats.beacon_report_rx, 1);
    let q_act = eng.handle_btm_query("ln2g", leg, 7, now, |_| 10).unwrap();
    assert!(matches!(
        q_act,
        EngineAction::SendBtm {
            dialog_token: 7,
            abridged: true,
            target_node_key: Some(ref k),
            ..
        } if k == "ln5g"
    ));

    // Loopback UDP APMSG TX/RX via PeerSyncSocket on ephemeral ports
    let mut tx = crate::peer_sync::PeerSyncSocket::bind(false, 0).unwrap();
    let rx = crate::peer_sync::PeerSyncSocket::bind(false, 0).unwrap();
    let rx_addr = std::net::SocketAddr::new(
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        rx.local_addr().unwrap().port(),
    );
    let sent = tx.send_to(&eng, rx_addr, now).unwrap();
    assert!(sent > 20);
    let mut got = Vec::new();
    for _ in 0..20 {
        got = rx.drain_incoming();
        if !got.is_empty() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1.nodes.len(), 2);
}

#[test]
fn config_zmesh_controller_yields_usteerd_regardless_of_onboard_state() {
    let root = mk_temp_root("zmesh-single-owner");
    let root_s = root.to_string_lossy().into_owned();

    fs::write(
        root.join("etc/config/usteer"),
        concat!(
            "config usteer\n",
            "\toption enabled '1'\n",
            "\toption mld_band_steering '1'\n",
            "\toption band_steering_interval '30000'\n",
            "\toption band_steering_min_snr '-60'\n",
        ),
    )
    .unwrap();
    fs::write(
        root.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '0'\n",
    )
    .unwrap();

    // Strict Issue #56 single-controller ownership: whenever zmesh controller is enabled
    // (even when agent-only `onboard_state` remains 'standalone' or 'unconfigured'), ONLY
    // zmeshd runs and owns local hostapd 2.4G -> 5G & same-MLD steering.
    for state in ["standalone", "unconfigured", "configured", "active", "bound"] {
        fs::write(
            root.join("etc/config/zmesh"),
            format!(
                "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption onboard_state '{state}'\n"
            ),
        )
        .unwrap();
        assert!(
            is_zmesh_controller_active(&root),
            "zmesh enabled controller (onboard_state='{state}') must yield usteerd"
        );
        assert_eq!(
            evaluate_active_role(&root),
            ActiveRoleReason::YieldedToZmeshController
        );
        assert_eq!(
            run_cli(&[
                "usteerd".into(),
                "--check-active".into(),
                "--root".into(),
                root_s.clone(),
            ]),
            1
        );
    }

    // When zmesh is disabled (enabled='0'), ONLY usteerd runs and owns local MLD band steering.
    fs::write(
        root.join("etc/config/zmesh"),
        concat!(
            "config zmesh 'global'\n",
            "\toption enabled '0'\n",
            "\toption role 'controller'\n",
            "\toption onboard_state 'standalone'\n",
        ),
    )
    .unwrap();
    assert!(!is_zmesh_controller_active(&root));
    assert_eq!(
        evaluate_active_role(&root),
        ActiveRoleReason::UsteerPolicyEnabled
    );
    assert_eq!(
        run_cli(&[
            "usteerd".into(),
            "--check-active".into(),
            "--root".into(),
            root_s,
        ]),
        0
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn mld_band_steer_single_link_2g_mlo_legacy_below_snr_and_bounded_backoff() {
    use ferro_netd::netlink::Nl80211StaLinkInfo;

    let mut now = 500_000u64;
    let mut cfg = UsteerConfig::default();
    cfg.fttr_roam_enabled = false;
    cfg.mld_band_steering = true;
    cfg.local_sta_update = 3_000;
    cfg.band_steering_interval = 30_000; // min_ticks = clamp(10, 2, 5) = 5 ticks (~15s)
    cfg.band_steering_min_snr = -60;

    let mut eng = RoamEngine::new(cfg);
    eng.local_nodes.insert(
        "hostapd.zte-mld0".into(),
        mk_local("hostapd.zte-mld0", "Ferro7", 1, 2437, true, now),
    );
    eng.local_nodes.insert(
        "hostapd.zte-mld0.link1".into(),
        mk_local("hostapd.zte-mld0.link1", "Ferro7", 2, 5220, true, now),
    );

    let mlo_single = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x10];
    let leg_dual = [0x12, 0x34, 0x56, 0x78, 0x9a, 0x20];
    let mlo_dual = [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0x30];
    let iot_11n = [0x30, 0x40, 0x50, 0x60, 0x70, 0x40];

    let clients_2g = JsonValue::Object(vec![
        ("freq".into(), JsonValue::Int(2437)),
        (
            "clients".into(),
            JsonValue::Object(vec![
                (
                    "a6:b0:4d:f6:ae:10".into(),
                    JsonValue::Object(vec![
                        ("assoc".into(), JsonValue::Bool(true)),
                        ("authorized".into(), JsonValue::Bool(true)),
                        ("mld_sta".into(), JsonValue::Bool(true)),
                        ("eht".into(), JsonValue::Bool(true)),
                        (
                            "extended_capabilities".into(),
                            JsonValue::Array(vec![
                                JsonValue::Int(0),
                                JsonValue::Int(0),
                                JsonValue::Int(0x08),
                            ]),
                        ),
                    ]),
                ),
                (
                    "12:34:56:78:9a:20".into(),
                    JsonValue::Object(vec![
                        ("assoc".into(), JsonValue::Bool(true)),
                        ("authorized".into(), JsonValue::Bool(true)),
                        ("mld_sta".into(), JsonValue::Bool(false)),
                        ("he".into(), JsonValue::Bool(true)),
                        (
                            "extended_capabilities".into(),
                            JsonValue::Array(vec![
                                JsonValue::Int(0),
                                JsonValue::Int(0),
                                JsonValue::Int(0x08),
                            ]),
                        ),
                    ]),
                ),
                (
                    "a6:b0:4d:f6:ae:30".into(),
                    JsonValue::Object(vec![
                        ("assoc".into(), JsonValue::Bool(true)),
                        ("authorized".into(), JsonValue::Bool(true)),
                        ("mld_sta".into(), JsonValue::Bool(true)),
                        ("eht".into(), JsonValue::Bool(true)),
                        (
                            "extended_capabilities".into(),
                            JsonValue::Array(vec![
                                JsonValue::Int(0),
                                JsonValue::Int(0),
                                JsonValue::Int(0x08),
                            ]),
                        ),
                    ]),
                ),
                (
                    "30:40:50:60:70:40".into(),
                    JsonValue::Object(vec![
                        ("assoc".into(), JsonValue::Bool(true)),
                        ("authorized".into(), JsonValue::Bool(true)),
                        ("mld_sta".into(), JsonValue::Bool(false)),
                        ("ht".into(), JsonValue::Bool(true)),
                        (
                            "extended_capabilities".into(),
                            JsonValue::Array(vec![
                                JsonValue::Int(0),
                                JsonValue::Int(0),
                                JsonValue::Int(0x00),
                            ]),
                        ),
                    ]),
                ),
            ]),
        ),
    ]);
    let clients_5g = JsonValue::Object(vec![
        ("freq".into(), JsonValue::Int(5220)),
        (
            "clients".into(),
            JsonValue::Object(vec![(
                "a6:b0:4d:f6:ae:30".into(),
                JsonValue::Object(vec![
                    ("assoc".into(), JsonValue::Bool(true)),
                    ("authorized".into(), JsonValue::Bool(true)),
                    ("mld_sta".into(), JsonValue::Bool(true)),
                    ("eht".into(), JsonValue::Bool(true)),
                    (
                        "extended_capabilities".into(),
                        JsonValue::Array(vec![
                            JsonValue::Int(0),
                            JsonValue::Int(0),
                            JsonValue::Int(0x08),
                        ]),
                    ),
                ]),
            )]),
        ),
    ]);

    ingest_hostapd_clients_reply(&mut eng, "hostapd.zte-mld0", &clients_2g, now);
    ingest_hostapd_clients_reply(&mut eng, "hostapd.zte-mld0.link1", &clients_5g, now);

    // Confirm nl80211 link_confirmed works for BOTH single-link-2.4G MLO STA AND legacy STA,
    // while multi-link MLO STA (mlo_links=[0, 1]) is NOT link_confirmed for single-link steer.
    let ln2g_snap = eng.local_nodes["hostapd.zte-mld0"].clone();
    let nl_stas = vec![
        Nl80211Station {
            ifindex: 10,
            mac: mlo_single,
            mld_addr: Some(mlo_single),
            mlo_links: vec![Nl80211StaLinkInfo {
                link_id: 0,
                signal_avg_dbm: Some(-52),
                connected_time_sec: Some(70),
                ..Default::default()
            }],
            ..Default::default()
        },
        Nl80211Station {
            ifindex: 10,
            mac: leg_dual,
            mld_addr: None,
            mlo_link_id: Some(0),
            signal_avg_dbm: Some(-54),
            connected_time_sec: Some(70),
            ..Default::default()
        },
        Nl80211Station {
            ifindex: 10,
            mac: mlo_dual,
            mld_addr: Some(mlo_dual),
            mlo_links: vec![
                Nl80211StaLinkInfo {
                    link_id: 0,
                    signal_avg_dbm: Some(-50),
                    connected_time_sec: Some(70),
                    ..Default::default()
                },
                Nl80211StaLinkInfo {
                    link_id: 1,
                    signal_avg_dbm: Some(-55),
                    connected_time_sec: Some(70),
                    ..Default::default()
                },
            ],
            ..Default::default()
        },
        Nl80211Station {
            ifindex: 10,
            mac: iot_11n,
            mld_addr: None,
            mlo_link_id: Some(0),
            signal_avg_dbm: Some(-48),
            connected_time_sec: Some(70),
            ..Default::default()
        },
    ];
    for st in &nl_stas {
        let si = eng
            .stas
            .get_mut(&st.mac)
            .unwrap()
            .nodes
            .get_mut("hostapd.zte-mld0")
            .unwrap();
        let upd = evaluate_nl80211_station(&ln2g_snap, &st.mac, si, st).unwrap();
        si.signal = upd.signal_dbm;
        si.link_confirmed = upd.link_confirmed;
    }
    assert!(eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].link_confirmed);
    assert!(eng.stas[&leg_dual].nodes["hostapd.zte-mld0"].link_confirmed);
    assert!(!eng.stas[&mlo_dual].nodes["hostapd.zte-mld0"].link_confirmed);
    assert!(eng.stas[&iot_11n].nodes["hostapd.zte-mld0"].link_confirmed);

    // Also verify driver variant without mlo_links (mld_addr present, mlo_links empty):
    // single-link MLO STA still gets link_confirmed, while mlo_dual is still blocked by link1 presence.
    {
        let st_no_links = Nl80211Station {
            ifindex: 10,
            mac: mlo_single,
            mld_addr: Some(mlo_single),
            signal_dbm: Some(-52),
            connected_time_sec: Some(70),
            ..Default::default()
        };
        let si_ref = &eng.stas[&mlo_single].nodes["hostapd.zte-mld0"];
        let upd = evaluate_nl80211_station(&ln2g_snap, &mlo_single, si_ref, &st_no_links).unwrap();
        assert_eq!(upd.kind, StationMatchKind::MldSta);
        assert!(upd.link_confirmed);
    }

    let refresh = |e: &mut RoamEngine, t: u64| {
        for ln in e.local_nodes.values_mut() {
            ln.link.last_complete = t;
        }
    };

    // 4 good ticks (below min_ticks=5) -> hold
    for _ in 0..4 {
        refresh(&mut eng, now);
        assert!(eng
            .band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .is_empty());
        now += 3_000;
    }
    assert_eq!(
        eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].below_snr_count,
        4
    );

    // si.below_snr fix: signal drops below -60 on mlo_single -> resets counter to 0 (no steer!),
    // while leg_dual completes tick 5 and steers!
    eng.sta_info_mut(mlo_single, "hostapd.zte-mld0", true).signal = -72;
    refresh(&mut eng, now);
    let acts = eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10);
    assert_eq!(acts.len(), 1);
    assert!(matches!(
        acts[0],
        EngineAction::SendBtm {
            sta_mac,
            disassoc_imminent: false,
            ..
        } if sta_mac == leg_dual
    ));
    assert_eq!(
        eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].below_snr_count,
        0
    );
    assert_eq!(
        eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].mld_steer_attempts,
        0
    );
    assert_eq!(
        eng.stas[&leg_dual].nodes["hostapd.zte-mld0"].mld_steer_attempts,
        1
    );
    assert_eq!(eng.stas[&leg_dual].mld_steer_after, now + 30_000);

    // Restore mlo_single good RSSI (-52): needs 5 fresh consecutive ticks -> Attempt #1 fires!
    eng.sta_info_mut(mlo_single, "hostapd.zte-mld0", true).signal = -52;
    for _ in 0..4 {
        now += 3_000;
        refresh(&mut eng, now);
        assert!(eng
            .band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .is_empty());
    }
    now += 3_000;
    refresh(&mut eng, now);
    let a1 = eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10);
    assert_eq!(a1.len(), 1);
    assert!(matches!(
        a1[0],
        EngineAction::SendBtm {
            sta_mac,
            disassoc_imminent: false,
            abridged: true,
            ..
        } if sta_mac == mlo_single
    ));
    let t1 = now;
    assert_eq!(
        eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].mld_steer_attempts,
        1
    );
    assert_eq!(eng.stas[&mlo_single].mld_steer_after, t1 + 30_000);

    // Bounded exponential backoff on mlo_single: 30s (1x) -> 60s (2x) -> 120s (4x) -> stops at 3!
    // Remove leg_dual so assertions focus cleanly on mlo_single (while keeping mlo_dual & iot_11n!)
    eng.sta_info_mut(leg_dual, "hostapd.zte-mld0", true)
        .mark_disconnected();

    // Advance in 3s ticks up to t1 + 27s (< 30s backoff): zero BTMs
    for _ in 0..9 {
        now += 3_000;
        refresh(&mut eng, now);
        assert!(eng
            .band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .is_empty());
    }
    // t1 + 30s: Attempt #2 fires with 60s (2x) backoff
    now += 3_000;
    assert_eq!(now, t1 + 30_000);
    refresh(&mut eng, now);
    let a2 = eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10);
    assert_eq!(a2.len(), 1);
    assert!(matches!(
        a2[0],
        EngineAction::SendBtm {
            sta_mac,
            disassoc_imminent: false,
            ..
        } if sta_mac == mlo_single
    ));
    let t2 = now;
    assert_eq!(
        eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].mld_steer_attempts,
        2
    );
    assert_eq!(eng.stas[&mlo_single].mld_steer_after, t2 + 60_000);

    // Advance up to t2 + 57s (< 60s backoff): zero BTMs
    for _ in 0..19 {
        now += 3_000;
        refresh(&mut eng, now);
        assert!(eng
            .band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .is_empty());
    }
    // t2 + 60s: Attempt #3 fires with 120s (4x) backoff
    now += 3_000;
    assert_eq!(now, t2 + 60_000);
    refresh(&mut eng, now);
    let a3 = eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10);
    assert_eq!(a3.len(), 1);
    assert!(matches!(
        a3[0],
        EngineAction::SendBtm {
            sta_mac,
            disassoc_imminent: false,
            ..
        } if sta_mac == mlo_single
    ));
    assert_eq!(
        eng.stas[&mlo_single].nodes["hostapd.zte-mld0"].mld_steer_attempts,
        3
    );
    assert_eq!(eng.stas[&mlo_single].mld_steer_after, now + 120_000);

    // Past 120s & 300s: cap of 3 attempts per association reached -> stops cleanly!
    // Dual-link MLO STA and pure 11n non-BTM IoT were NEVER steered across all ticks!
    for _ in 0..10 {
        now += 30_000;
        refresh(&mut eng, now);
        assert!(eng
            .band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .is_empty());
    }
    assert_eq!(eng.stas[&mlo_dual].steer_tx_count, 0);
    assert_eq!(eng.stas[&iot_11n].steer_tx_count, 0);

    // Backoff cap verification for default 120s interval: 120s -> 240s -> 300s cap (not 480s)
    eng.config.band_steering_interval = 120_000;
    {
        let sta = eng.sta_mut(mlo_single);
        sta.mld_steer_after = 0;
        let si = sta.nodes.get_mut("hostapd.zte-mld0").unwrap();
        si.mark_disconnected();
        si.connected = StaConnState::Connected;
        si.signal = -50;
        si.mld_sta = true;
        si.mld_authorized = true;
        si.link_confirmed = true;
        si.bss_transition = true;
    }
    for _ in 0..4 {
        now += 3_000;
        refresh(&mut eng, now);
        assert!(eng
            .band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .is_empty());
    }
    now += 3_000;
    refresh(&mut eng, now);
    assert_eq!(
        eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10)
            .len(),
        1
    );
    assert_eq!(eng.stas[&mlo_single].mld_steer_after, now + 120_000);
    // Simulate attempt 2 & 3 timing to confirm 300_000 ms cap
    eng.stas.get_mut(&mlo_single).unwrap().mld_steer_after = 0;
    for _ in 0..5 {
        now += 3_000;
        refresh(&mut eng, now);
        let _ = eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10);
    }
    assert_eq!(eng.stas[&mlo_single].mld_steer_after, now + 240_000);
    eng.stas.get_mut(&mlo_single).unwrap().mld_steer_after = 0;
    for _ in 0..5 {
        now += 3_000;
        refresh(&mut eng, now);
        let _ = eng.band_steering_perform_steer("hostapd.zte-mld0", now, |_| 10);
    }
    assert_eq!(eng.stas[&mlo_single].mld_steer_after, now + 300_000);
}

#[test]
fn nl80211_4level_signal_fallback_and_range_filter_fixes_woe_rro_no_signal() {
    use ferro_netd::netlink::Nl80211StaLinkInfo;

    let now = 600_000u64;
    let mac = [0xaa, 0xbb, 0xcc, 0x11, 0x22, 0x33];

    // 1. Legacy MLD link under MT7993 WOE+RRO: only ack_signal_avg_dbm / ack_signal_dbm populated,
    //    or signal_avg_dbm is out-of-range (0) -> must fall back to ack_signal_* in (-127..0).
    let ln_leg = mk_local("hostapd.zte-mld0", "Ferro7", 1, 2437, true, now);
    let mut si_leg = crate::core::StaNodeInfo::new("hostapd.zte-mld0", true);
    si_leg.legacy_authorized = true;

    let st_ack_avg = Nl80211Station {
        ifindex: 10,
        mac,
        mld_addr: None,
        mlo_link_id: Some(0),
        signal_avg_dbm: Some(0),       // invalid -> skipped
        signal_dbm: Some(-128),        // out of (-127..0) -> skipped
        ack_signal_avg_dbm: Some(-57), // level 3 valid!
        ack_signal_dbm: Some(-64),
        connected_time_sec: Some(45),
        ..Default::default()
    };
    let u1 = evaluate_nl80211_station(&ln_leg, &mac, &si_leg, &st_ack_avg).expect("ack_signal_avg");
    assert_eq!(u1.kind, StationMatchKind::LegacyMldLink);
    assert_eq!(u1.signal_dbm, -57);
    assert!(u1.link_confirmed);

    // 2. Non-MLD STA falling back all the way to level 4 `ack_signal_dbm`
    let ln_non = mk_local("hostapd.phy0-ap0", "Ferro7", 2, 2437, false, now);
    let si_non = crate::core::StaNodeInfo::new("hostapd.phy0-ap0", false);
    let st_ack_last = Nl80211Station {
        ifindex: ln_non.ifindex as u32,
        mac,
        signal_avg_dbm: Some(0),
        signal_dbm: None,
        ack_signal_avg_dbm: Some(12), // invalid positive -> skipped
        ack_signal_dbm: Some(-63),    // level 4 valid!
        connected_time_sec: Some(30),
        ..Default::default()
    };
    let u2 = evaluate_nl80211_station(&ln_non, &mac, &si_non, &st_ack_last).expect("ack_signal");
    assert_eq!(u2.kind, StationMatchKind::NonMld);
    assert_eq!(u2.signal_dbm, -63);

    // 3. MLD STA with per-link WOE+RRO ack_signal fallback
    let ln_mld5 = mk_local("hostapd.zte-mld0.link1", "Ferro7", 3, 5220, true, now);
    let mut si_mld = crate::core::StaNodeInfo::new("hostapd.zte-mld0.link1", true);
    si_mld.mld_sta = true;
    let st_mld = Nl80211Station {
        ifindex: 10,
        mac,
        mld_addr: Some(mac),
        mlo_links: vec![Nl80211StaLinkInfo {
            link_id: 1,
            ack_signal_avg_dbm: Some(-53),
            connected_time_sec: Some(120),
            ..Default::default()
        }],
        ..Default::default()
    };
    let u3 = evaluate_nl80211_station(&ln_mld5, &mac, &si_mld, &st_mld).expect("mld ack_signal_avg");
    assert_eq!(u3.kind, StationMatchKind::MldSta);
    assert_eq!(u3.signal_dbm, -53);
    assert!(u3.link_confirmed);

    // 4. All signal values out of (-127..0) -> NO_SIGNAL (or None for LegacyMldLink)
    let st_bad = Nl80211Station {
        ifindex: 10,
        mac,
        mld_addr: Some(mac),
        signal_avg_dbm: Some(0),
        signal_dbm: Some(-128),
        ack_signal_avg_dbm: Some(5),
        ack_signal_dbm: Some(-128),
        connected_time_sec: Some(20),
        ..Default::default()
    };
    let u4 = evaluate_nl80211_station(&ln_mld5, &mac, &si_mld, &st_bad).unwrap();
    assert_eq!(u4.signal_dbm, NO_SIGNAL);

    // Boundary values inside (-127..0): -127 and -1 are accepted
    let st_min_edge = Nl80211Station {
        ifindex: 10,
        mac,
        mld_addr: Some(mac),
        ack_signal_dbm: Some(-127),
        connected_time_sec: Some(20),
        ..Default::default()
    };
    assert_eq!(
        evaluate_nl80211_station(&ln_mld5, &mac, &si_mld, &st_min_edge)
            .unwrap()
            .signal_dbm,
        -127
    );
}

#[test]
fn peer_sync_apmsg_and_directed_broadcast_filter_unusable_and_wan() {
    use crate::peer_sync::{
        build_local_apmsg_with, compute_directed_broadcast_v4, resolve_iface_ipv4_subnet,
    };
    use ferro_netd::netlink::{AddrInfo, IpAddrKind, LinkInfo};

    let now = 700_000u64;
    let mut eng = RoamEngine::new(fttr_test_config());
    let ln_good = mk_local("hostapd.zte-mld0", "Ferro7", 1, 2437, true, now);
    let mut ln_stale = mk_local("hostapd.zte-mld0.link1", "Ferro7", 2, 5220, true, now);
    ln_stale.link.last_complete = 0; // not usable
    let mut ln_vanished = mk_local("hostapd.phy1-ap0", "Ferro7", 3, 5745, true, now);
    ln_vanished.iface = "phy1-ap0".into();

    eng.local_nodes.insert("hostapd.zte-mld0".into(), ln_good);
    eng.local_nodes
        .insert("hostapd.zte-mld0.link1".into(), ln_stale);
    eng.local_nodes.insert("hostapd.phy1-ap0".into(), ln_vanished);

    // Filter out both stale node and vanished netdev (live_ifindex == 0 for phy1-ap0)
    let msg = build_local_apmsg_with(&eng, 0x2233_4455, 1, now, &|iface| {
        if iface == "zte-mld0" { 10 } else { 0 }
    });
    assert_eq!(msg.nodes.len(), 1);
    assert_eq!(msg.nodes[0].name, "hostapd.zte-mld0");

    // Directed broadcast math & br-lan scoping (never picks WAN / lo)
    assert_eq!(
        compute_directed_broadcast_v4(Ipv4Addr::new(192, 168, 10, 1), 24),
        Some(Ipv4Addr::new(192, 168, 10, 255))
    );
    assert_eq!(
        compute_directed_broadcast_v4(Ipv4Addr::new(10, 1, 2, 3), 16),
        Some(Ipv4Addr::new(10, 1, 255, 255))
    );
    assert_eq!(
        compute_directed_broadcast_v4(Ipv4Addr::new(192, 168, 10, 1), 32),
        None
    );

    let links = vec![
        LinkInfo {
            ifindex: 2,
            name: "eth0.2".into(), // WAN
            mtu: 1500,
            flags: 0,
            up: true,
            running: true,
            lower_up: true,
            mac: None,
            master_ifindex: None,
            operstate: 6,
            kind: None,
        },
        LinkInfo {
            ifindex: 9,
            name: "br-lan".into(),
            mtu: 1500,
            flags: 0,
            up: true,
            running: true,
            lower_up: true,
            mac: None,
            master_ifindex: None,
            operstate: 6,
            kind: Some("bridge".into()),
        },
    ];
    let addrs = vec![
        AddrInfo {
            ifindex: 2,
            family: 2,
            prefix_len: 24,
            addr: IpAddrKind::V4(Ipv4Addr::new(100, 64, 1, 2)),
            label: Some("eth0.2".into()),
        },
        AddrInfo {
            ifindex: 9,
            family: 2,
            prefix_len: 24,
            addr: IpAddrKind::V4(Ipv4Addr::new(192, 168, 50, 1)),
            label: Some("br-lan".into()),
        },
    ];
    assert_eq!(
        resolve_iface_ipv4_subnet("br-lan", &links, &addrs),
        Some((Ipv4Addr::new(192, 168, 50, 1), Ipv4Addr::new(192, 168, 50, 255)))
    );
}

#[test]
fn event_loop_subscriber_objects_prune_dead_nodes_and_filter_rrm_nr_link_usable() {
    use std::collections::BTreeMap;
    use ferro_wifi_ctl::ubus_wire::{
        decode_blobmsg_to_json, UBUS_ATTR_TARGET, UBUS_MSG_LOOKUP, UBUS_MSG_SUBSCRIBE,
    };
    use crate::event_loop::{
        discover_hostapd_nodes_with, handle_ubus_event_with, push_synchronized_rrm_nrs_and_steer,
    };
    use crate::nl80211::Nl80211Client;

    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let sock_path = std::env::temp_dir().join(format!(
        "ferro-roam-sub-{}-{id}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let srv = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        UbusFrame::new(UBUS_MSG_HELLO, 0, 1, vec![]).write_to(&mut conn).unwrap();

        let mut next_sub = 0x9001u32;
        let mut lookup_round = 0usize;
        let mut subscribed_targets: Vec<(u32, u32)> = Vec::new();
        let mut removed_ids: Vec<u32> = Vec::new();
        let mut pushed_nr_lists: Vec<Vec<String>> = Vec::new();
        let mut seen_btm_tx = false;

        loop {
            let Ok(frame) = UbusFrame::read_from(&mut conn) else {
                break;
            };
            match frame.hdr.msg_type {
                UBUS_MSG_LOOKUP => {
                    lookup_round += 1;
                    // Round 1: both BSSs live; Round 2: hostapd.zte-mld0.link1 vanished!
                    let mut d1 = BlobBuf::new();
                    d1.put_str(UBUS_ATTR_OBJPATH, "hostapd.zte-mld0");
                    d1.put_u32(UBUS_ATTR_OBJID, 0x3001);
                    d1.put_u32(UBUS_ATTR_OBJTYPE, 0x4001);
                    UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d1.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();
                    if lookup_round == 1 {
                        let mut d2 = BlobBuf::new();
                        d2.put_str(UBUS_ATTR_OBJPATH, "hostapd.zte-mld0.link1");
                        d2.put_u32(UBUS_ATTR_OBJID, 0x3002);
                        d2.put_u32(UBUS_ATTR_OBJTYPE, 0x4001);
                        UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d2.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    let mut s = BlobBuf::new();
                    s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                    UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();
                }
                UBUS_MSG_ADD_OBJECT => {
                    let sub_id = next_sub;
                    next_sub += 1;
                    let mut d = BlobBuf::new();
                    d.put_u32(UBUS_ATTR_OBJID, sub_id);
                    d.put_u32(UBUS_ATTR_OBJTYPE, 0);
                    UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();
                    let mut s = BlobBuf::new();
                    s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                    UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();
                }
                UBUS_MSG_SUBSCRIBE => {
                    let sid = frame.find_attr(UBUS_ATTR_OBJID).unwrap().as_u32().unwrap();
                    let tid = frame.find_attr(UBUS_ATTR_TARGET).unwrap().as_u32().unwrap();
                    subscribed_targets.push((tid, sid));
                    let mut s = BlobBuf::new();
                    s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                    UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();
                }
                UBUS_MSG_INVOKE => {
                    let tid = frame.find_attr(UBUS_ATTR_OBJID).unwrap().as_u32().unwrap();
                    let method = frame.find_attr(UBUS_ATTR_METHOD).unwrap().as_str().unwrap();
                    match method {
                        "get_status" => {
                            let is_5g = tid == 0x3002;
                            let resp = JsonValue::Object(vec![
                                ("ifname".into(), JsonValue::Str("zte-mld0".into())),
                                ("mld_link_id".into(), JsonValue::Int(if is_5g { 1 } else { 0 })),
                                (
                                    "bssid".into(),
                                    JsonValue::Str(if is_5g {
                                        "02:00:00:00:00:02".into()
                                    } else {
                                        "02:00:00:00:00:01".into()
                                    }),
                                ),
                                ("status".into(), JsonValue::Str("ENABLED".into())),
                                ("ssid".into(), JsonValue::Str("Ferro7".into())),
                                ("freq".into(), JsonValue::Int(if is_5g { 5220 } else { 2437 })),
                                ("channel".into(), JsonValue::Int(if is_5g { 44 } else { 6 })),
                                ("op_class".into(), JsonValue::Int(if is_5g { 128 } else { 81 })),
                            ]);
                            let mut d = BlobBuf::new();
                            d.put_u32(UBUS_ATTR_OBJID, tid);
                            d.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(&resp));
                            UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                                .write_to(&mut conn)
                                .unwrap();
                        }
                        "rrm_nr_set" => {
                            let data = decode_blobmsg_to_json(frame.find_attr(UBUS_ATTR_DATA).unwrap().data).unwrap();
                            let bssids = data
                                .get("list")
                                .and_then(JsonValue::as_array)
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|row| row.as_array().and_then(|r| r.first()?.as_str().map(str::to_string)))
                                        .collect::<Vec<_>>()
                                })
                                .unwrap_or_default();
                            pushed_nr_lists.push(bssids);
                        }
                        "bss_transition_request" => {
                            seen_btm_tx = true;
                        }
                        _ => {}
                    }
                    let mut s = BlobBuf::new();
                    s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                    UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();

                    // After subscriber objects registered for 2.4G, emit incoming subscriber INVOKE
                    if subscribed_targets.len() == 2 && method == "rrm_nr_get_own" {
                        // no-op marker
                    }
                }
                UBUS_MSG_REMOVE_OBJECT => {
                    let oid = frame.find_attr(UBUS_ATTR_OBJID).unwrap().as_u32().unwrap();
                    removed_ids.push(oid);
                    let mut s = BlobBuf::new();
                    s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                    UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                        .write_to(&mut conn)
                        .unwrap();
                }
                _ => break,
            }
        }
        (subscribed_targets, removed_ids, pushed_nr_lists, seen_btm_tx)
    });

    let now = 800_000u64;
    let mut cfg = fttr_test_config();
    cfg.local_sta_update = 3_000;
    let mut eng = RoamEngine::new(cfg);
    let mut sub_objs: BTreeMap<u32, String> = BTreeMap::new();
    let mut nl = Nl80211Client::new();
    let mut ubus = UbusClient::connect(&sock_path).unwrap();

    // 1. Discover registers BOTH BSSs with separate subscriber objects
    assert!(!discover_hostapd_nodes_with(
        &mut ubus,
        &mut eng,
        &mut sub_objs,
        &mut nl,
        &|_| 10
    ));
    assert_eq!(eng.local_nodes.len(), 2);
    assert_eq!(sub_objs.len(), 2);
    let sub_2g_id = *sub_objs
        .iter()
        .find(|(_, n)| *n == "hostapd.zte-mld0")
        .unwrap()
        .0;
    let sub_5g_id = *sub_objs
        .iter()
        .find(|(_, n)| *n == "hostapd.zte-mld0.link1")
        .unwrap()
        .0;
    assert_ne!(sub_2g_id, sub_5g_id);

    // Prepare NR, nl80211 presence, and link freshness, plus one non-usable stale node to check `rrm_nr_set` filter
    {
        let ln0 = eng.local_nodes.get_mut("hostapd.zte-mld0").unwrap();
        ln0.nl80211_present = true;
        ln0.link.last_complete = now;
        ln0.node.rrm_nr = Some(RrmNeighborReport {
            bssid_str: "02:00:00:00:00:01".into(),
            ssid: "Ferro7".into(),
            nr_hex: "02000000000100000000510607".into(),
        });
    }
    {
        let ln1 = eng.local_nodes.get_mut("hostapd.zte-mld0.link1").unwrap();
        ln1.nl80211_present = true;
        ln1.link.last_complete = now;
        ln1.node.rrm_nr = Some(RrmNeighborReport {
            bssid_str: "02:00:00:00:00:02".into(),
            ssid: "Ferro7".into(),
            nr_hex: "02000000000200000000802c07".into(),
        });
    }
    // Add an unusable MLD link with same SSID: must NEVER appear in `rrm_nr_set`
    let mut ln_unusable = mk_local("hostapd.zte-mld0.dead", "Ferro7", 9, 5745, true, now);
    ln_unusable.link.enabled = false;
    eng.local_nodes.insert("hostapd.zte-mld0.dead".into(), ln_unusable);

    let names: Vec<String> = vec!["hostapd.zte-mld0".into(), "hostapd.zte-mld0.link1".into()];
    push_synchronized_rrm_nrs_and_steer(&mut ubus, &mut eng, &names, now, &|_| 10);

    // 2. Dispatch incoming `UBUS_MSG_INVOKE` targeting `sub_2g_id` with `beacon-report` + `bss-transition-query`
    let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0x01];
    {
        let si = eng.sta_info_mut(sta_mac, "hostapd.zte-mld0", true);
        si.connected = StaConnState::Connected;
        si.signal = -68;
        si.bss_transition = true;
    }
    let beacon_ev = UbusEvent::Invoke(ferro_wifi_ctl::ubus_wire::UbusIncomingInvoke {
        peer: 1,
        seq: 10,
        obj_id: sub_2g_id,
        method: "beacon-report".into(),
        data: JsonValue::Object(vec![
            ("address".into(), JsonValue::Str("12:34:56:78:9a:01".into())),
            ("bssid".into(), JsonValue::Str("02:00:00:00:00:02".into())),
            ("rcpi".into(), JsonValue::Int(110)),
            ("rsni".into(), JsonValue::Int(40)),
        ]),
        no_reply: true,
    });
    handle_ubus_event_with(&mut ubus, &mut eng, &sub_objs, beacon_ev, now, &|_| 10);
    assert_eq!(eng.stats.beacon_report_rx, 1);

    let query_ev = UbusEvent::Invoke(ferro_wifi_ctl::ubus_wire::UbusIncomingInvoke {
        peer: 1,
        seq: 11,
        obj_id: sub_2g_id,
        method: "bss-transition-query".into(),
        data: JsonValue::Object(vec![
            ("address".into(), JsonValue::Str("12:34:56:78:9a:01".into())),
            ("dialog-token".into(), JsonValue::Int(5)),
        ]),
        no_reply: true,
    });
    handle_ubus_event_with(&mut ubus, &mut eng, &sub_objs, query_ev, now, &|_| 10);

    // 3. Round 2 discover: hostapd.zte-mld0.link1 vanished from ubus.lookup -> pruned & subscriber removed
    let _ = discover_hostapd_nodes_with(&mut ubus, &mut eng, &mut sub_objs, &mut nl, &|_| 10);
    assert!(!eng.local_nodes.contains_key("hostapd.zte-mld0.link1"));
    assert!(eng.local_nodes.contains_key("hostapd.zte-mld0"));
    assert_eq!(sub_objs.len(), 1);

    drop(ubus);
    let (subs, removed, pushed_nrs, seen_btm) = srv.join().unwrap();
    let _ = fs::remove_file(&sock_path);

    assert_eq!(subs, vec![(0x3001, sub_2g_id), (0x3002, sub_5g_id)]);
    assert!(removed.contains(&sub_5g_id));
    assert!(seen_btm, "bss-transition-query must trigger SendBtm to hostapd");
    // Unusable node `02:00:00:00:00:09` MUST NOT appear in any `rrm_nr_set` call
    assert_eq!(pushed_nrs.len(), 2);
    for nr_list in &pushed_nrs {
        assert!(!nr_list.iter().any(|b| b == "02:00:00:00:00:09"));
    }
}

#[test]
fn event_loop_btm_query_replies_before_sending_btm_and_uses_status_1_when_handled() {
    use std::collections::BTreeMap;
    use ferro_wifi_ctl::ubus_wire::UbusIncomingInvoke;
    use crate::event_loop::handle_ubus_event_with;

    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let sock_path = std::env::temp_dir().join(format!(
        "ferro-roam-btm-order-{}-{id}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    // Wire frames recorded in exact arrival order: (msg_type, seq, peer, status_opt, method_opt)
    type WireEv = (u8, u16, u32, Option<u32>, Option<String>);
    let srv = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        UbusFrame::new(UBUS_MSG_HELLO, 0, 1, vec![]).write_to(&mut conn).unwrap();

        let mut events: Vec<WireEv> = Vec::new();
        while let Ok(frame) = UbusFrame::read_from(&mut conn) {
            let status_opt = frame.find_attr(UBUS_ATTR_STATUS).and_then(|a| a.as_u32());
            let method_opt = frame
                .find_attr(UBUS_ATTR_METHOD)
                .and_then(|a| a.as_str())
                .map(str::to_string);
            events.push((
                frame.hdr.msg_type,
                frame.hdr.seq,
                frame.hdr.peer,
                status_opt,
                method_opt.clone(),
            ));
            if frame.hdr.msg_type == UBUS_MSG_INVOKE {
                let mut s = BlobBuf::new();
                s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                    .write_to(&mut conn)
                    .unwrap();
            }
        }
        events
    });

    let now = 900_000u64;
    let mut cfg = fttr_test_config();
    cfg.local_sta_update = 3_000;
    let mut eng = RoamEngine::new(cfg);
    eng.local_nodes.insert(
        "hostapd.zte-mld0".into(),
        mk_local("hostapd.zte-mld0", "Ferro7", 1, 2437, true, now),
    );
    eng.local_nodes.insert(
        "hostapd.zte-mld0.link1".into(),
        mk_local("hostapd.zte-mld0.link1", "Ferro7", 2, 5220, true, now),
    );

    let sub_2g_id = 0x9001u32;
    let mut sub_objs: BTreeMap<u32, String> = BTreeMap::new();
    sub_objs.insert(sub_2g_id, "hostapd.zte-mld0".into());

    let sta_mac = [0x12, 0x34, 0x56, 0x78, 0x9a, 0x11];
    {
        let si = eng.sta_info_mut(sta_mac, "hostapd.zte-mld0", true);
        si.connected = StaConnState::Connected;
        si.signal = -68;
        si.bss_transition = true;
    }

    let mut ubus = UbusClient::connect(&sock_path).unwrap();

    // 1. Handled `bss-transition-query` (no_reply=false): MUST emit STATUS=1 BEFORE outbound `bss_transition_request`!
    let handled_ev = UbusEvent::Invoke(UbusIncomingInvoke {
        peer: 0x42,
        seq: 101,
        obj_id: sub_2g_id,
        method: "bss-transition-query".into(),
        data: JsonValue::Object(vec![
            ("address".into(), JsonValue::Str("12:34:56:78:9a:11".into())),
            ("dialog-token".into(), JsonValue::Int(7)),
        ]),
        no_reply: false,
    });
    handle_ubus_event_with(&mut ubus, &mut eng, &sub_objs, handled_ev, now, &|_| 10);

    // 2. Unhandled `bss-transition-query` (unknown STA, no_reply=false): MUST reply STATUS=0 (OK) with no BTM invoke
    let unhandled_ev = UbusEvent::Invoke(UbusIncomingInvoke {
        peer: 0x42,
        seq: 102,
        obj_id: sub_2g_id,
        method: "bss-transition-query".into(),
        data: JsonValue::Object(vec![
            ("address".into(), JsonValue::Str("de:ad:be:ef:00:01".into())),
            ("dialog-token".into(), JsonValue::Int(8)),
        ]),
        no_reply: false,
    });
    handle_ubus_event_with(&mut ubus, &mut eng, &sub_objs, unhandled_ev, now, &|_| 10);

    // 3. Non-BTM-query subscriber invoke (`beacon-report`, no_reply=false): MUST reply STATUS=0 (OK)
    let beacon_ev = UbusEvent::Invoke(UbusIncomingInvoke {
        peer: 0x42,
        seq: 103,
        obj_id: sub_2g_id,
        method: "beacon-report".into(),
        data: JsonValue::Object(vec![
            ("address".into(), JsonValue::Str("12:34:56:78:9a:11".into())),
            ("bssid".into(), JsonValue::Str("02:00:00:00:00:02".into())),
            ("rcpi".into(), JsonValue::Int(110)),
            ("rsni".into(), JsonValue::Int(40)),
        ]),
        no_reply: false,
    });
    handle_ubus_event_with(&mut ubus, &mut eng, &sub_objs, beacon_ev, now, &|_| 10);

    drop(ubus);
    let wire_events = srv.join().unwrap();
    let _ = fs::remove_file(&sock_path);

    assert_eq!(wire_events.len(), 4, "unexpected wire events: {wire_events:?}");
    // Frame 0: reply_invoke(Err(1)) for handled bss-transition-query MUST arrive BEFORE Frame 1
    assert_eq!(wire_events[0], (UBUS_MSG_STATUS, 101, 0x42, Some(1), None));
    // Frame 1: outbound bss_transition_request invoke
    assert_eq!(wire_events[1].0, UBUS_MSG_INVOKE);
    assert_eq!(wire_events[1].4.as_deref(), Some("bss_transition_request"));
    // Frame 2: reply_invoke(Ok(None)) for unhandled bss-transition-query
    assert_eq!(wire_events[2], (UBUS_MSG_STATUS, 102, 0x42, Some(UBUS_STATUS_OK), None));
    // Frame 3: reply_invoke(Ok(None)) for beacon-report
    assert_eq!(wire_events[3], (UBUS_MSG_STATUS, 103, 0x42, Some(UBUS_STATUS_OK), None));
}

#[test]
fn event_loop_poll_timeout_scales_up_to_5s_and_rrm_nr_set_skips_unchanged_reports() {
    use std::collections::BTreeMap;
    use ferro_wifi_ctl::ubus_wire::decode_blobmsg_to_json;
    use crate::event_loop::{
        compute_poll_timeout_ms, push_synchronized_rrm_nrs_and_steer_cached,
    };

    // 1. Poll timeout ceiling raised to 5000ms while preserving 50ms lower bound
    assert_eq!(compute_poll_timeout_ms(1_000, 1_010), 50);
    assert_eq!(compute_poll_timeout_ms(1_000, 4_000), 3_000);
    assert_eq!(compute_poll_timeout_ms(1_000, 31_000), 5_000);

    // 2. rrm_nr_set deduplication: only writes to hostapd when the NR payload changes or obj_id restarts
    let id = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let sock_path = std::env::temp_dir().join(format!(
        "ferro-roam-nr-dedup-{}-{id}.sock",
        std::process::id()
    ));
    let _ = fs::remove_file(&sock_path);
    let listener = UnixListener::bind(&sock_path).unwrap();

    let srv = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        UbusFrame::new(UBUS_MSG_HELLO, 0, 1, vec![]).write_to(&mut conn).unwrap();
        let mut calls: Vec<(u32, Vec<String>)> = Vec::new();
        while let Ok(frame) = UbusFrame::read_from(&mut conn) {
            if frame.hdr.msg_type != UBUS_MSG_INVOKE {
                break;
            }
            let tid = frame.find_attr(UBUS_ATTR_OBJID).unwrap().as_u32().unwrap();
            let method = frame.find_attr(UBUS_ATTR_METHOD).unwrap().as_str().unwrap();
            if method == "rrm_nr_set" {
                let data = decode_blobmsg_to_json(frame.find_attr(UBUS_ATTR_DATA).unwrap().data)
                    .unwrap();
                let nr_hexes = data
                    .get("list")
                    .and_then(JsonValue::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|row| {
                                row.as_array()
                                    .and_then(|r| r.get(2)?.as_str().map(str::to_string))
                            })
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                calls.push((tid, nr_hexes));
            }
            let mut s = BlobBuf::new();
            s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
            UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                .write_to(&mut conn)
                .unwrap();
        }
        calls
    });

    let now = 900_000u64;
    let mut cfg = fttr_test_config();
    cfg.local_sta_update = 3_000;
    let mut eng = RoamEngine::new(cfg);

    let mut ln0 = mk_local("hostapd.wlan0", "Ferro7", 1, 2437, true, now);
    ln0.obj_id = 0x5001;
    ln0.nl80211_present = true;
    ln0.link.last_complete = now;
    ln0.node.rrm_nr = Some(RrmNeighborReport {
        bssid_str: "02:00:00:00:00:01".into(),
        ssid: "Ferro7".into(),
        nr_hex: "nr_hex_2g_v1".into(),
    });
    let mut ln1 = mk_local("hostapd.wlan1", "Ferro7", 2, 5220, true, now);
    ln1.obj_id = 0x5002;
    ln1.nl80211_present = true;
    ln1.link.last_complete = now;
    ln1.node.rrm_nr = Some(RrmNeighborReport {
        bssid_str: "02:00:00:00:00:02".into(),
        ssid: "Ferro7".into(),
        nr_hex: "nr_hex_5g_v1".into(),
    });
    eng.local_nodes.insert("hostapd.wlan0".into(), ln0);
    eng.local_nodes.insert("hostapd.wlan1".into(), ln1);

    let names = vec!["hostapd.wlan0".to_string(), "hostapd.wlan1".to_string()];
    let mut cache: BTreeMap<(String, u32), Vec<[String; 3]>> = BTreeMap::new();
    let mut ubus = UbusClient::connect(&sock_path).unwrap();

    // Tick 1: initial push -> 2 calls (wlan0 gets 5G NR, wlan1 gets 2.4G NR)
    push_synchronized_rrm_nrs_and_steer_cached(&mut ubus, &mut eng, &names, now, &|_| 10, &mut cache);

    // Tick 2: identical NRs -> 0 additional calls!
    push_synchronized_rrm_nrs_and_steer_cached(
        &mut ubus,
        &mut eng,
        &names,
        now + 1_000,
        &|_| 10,
        &mut cache,
    );

    // Tick 3: 5G channel changes (wlan1 NR updated) -> ONLY wlan0 receives a new rrm_nr_set
    eng.local_nodes
        .get_mut("hostapd.wlan1")
        .unwrap()
        .node
        .rrm_nr
        .as_mut()
        .unwrap()
        .nr_hex = "nr_hex_5g_v2".into();
    push_synchronized_rrm_nrs_and_steer_cached(
        &mut ubus,
        &mut eng,
        &names,
        now + 2_000,
        &|_| 10,
        &mut cache,
    );

    // Tick 4: wlan1 hostapd restarts with a new obj_id -> ONLY wlan1 re-pushes
    eng.local_nodes.get_mut("hostapd.wlan1").unwrap().obj_id = 0x5099;
    push_synchronized_rrm_nrs_and_steer_cached(
        &mut ubus,
        &mut eng,
        &names,
        now + 2_500,
        &|_| 10,
        &mut cache,
    );

    drop(ubus);
    let calls = srv.join().unwrap();
    let _ = fs::remove_file(&sock_path);

    assert_eq!(
        calls,
        vec![
            (0x5001, vec!["nr_hex_5g_v1".to_string()]),
            (0x5002, vec!["nr_hex_2g_v1".to_string()]),
            (0x5001, vec!["nr_hex_5g_v2".to_string()]),
            (0x5099, vec!["nr_hex_2g_v1".to_string()]),
        ]
    );
}
