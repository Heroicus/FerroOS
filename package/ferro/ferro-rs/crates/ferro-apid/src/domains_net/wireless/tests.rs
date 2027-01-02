// SPDX-License-Identifier: GPL-2.0-only
//! Unit tests for `domains_net::wireless` submodules.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::Mutex;

use ferro_common::rate_slots::HwRateSlotManager;

use crate::live_hw::client_access::AccessKind;
use crate::snapshot::BoardCapabilities;

use super::super::clients::collect_clients;
use super::super::devices::{
    apply_network_doc_atomic, is_active_eth_wan_port, is_wired_lan_port,
    validate_mgmt_bridge_candidate,
};
use super::super::qos::{handle_traffic_qos_get, handle_traffic_qos_set};
use super::super::shared::test_support::{make_req, resp_body, temp_dir};
use super::super::shared::{load_tsv_map, parse_uci_file, UciSection};
use super::super::wan::handle_wan_interfaces_set_with_sysroot;

use super::{handle_wireless_state_post, handle_wireless_state_post_with_sysroot};
use super::mlo::{
    append_disable_11r_cleanup_ops, classify_set_mlo_reply, is_excluded_primary_ap_name,
    parse_set_mlo_params, resolve_primary_wifi_targets, SetMloReplyOutcome, WirelessUciOp,
};
use super::radios::{
    check_mlo_radio_patch_conflicts, fetch_mru_status_json, handle_wireless_radios_get,
    parse_and_validate_radio_patches, resolve_and_validate_radio_channel,
    validate_mlo_unified_constraints,
};
use super::roaming::{
    check_roaming_mlo_conflict, handle_wireless_mesh_get, handle_wireless_roaming_get,
    plan_wireless_roaming_uci_ops, MESH_PAIR_UBUS_METHOD, MESH_SYNC_UBUS_ARGS,
};
use super::spectrum::{
    handle_wireless_spectrum, parse_nl80211_survey_metrics, parse_nl80211_survey_metrics_seq,
};
use super::ssids::{
    handle_wireless_ssids_get, parse_hostapd_runtime_ssid_conf, resolve_ssid_candidate_ifnames,
    resolve_wifi_iface_in_uci,
};

#[test]
fn wireless_set_mru_validation_and_sysroot_isolation_for_radios_and_ssids() {
    let dir = temp_dir("mru_ctrl");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio1'\n\toption band '5g'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ssid 'Ferro5G'\n\toption hidden '1'\n\toption isolate '1'\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100s_17n3();

    // Sysroot GET must stay strictly isolated (never forks live zte-mru)
    assert!(fetch_mru_status_json(Some(&sys)).is_none());
    let ssids_resp = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(ssids_resp.contains("\"hidden\":true"), "{ssids_resp}");
    assert!(ssids_resp.contains("\"isolate\":true"), "{ssids_resp}");

    // POST set_mru on radios (enabled: true) and ssids (mru: false)
    let r_on = handle_wireless_state_post(
        "radios",
        &make_req("{\"action\":\"set_mru\",\"enabled\":true}"),
        &tx,
        &board,
        "mru-1",
    );
    assert_eq!(r_on.status, 200, "{}", resp_body(&r_on));
    assert!(resp_body(&r_on).contains("\"action\":\"set_mru\""));
    assert!(resp_body(&r_on).contains("\"enabled\":true"));
    assert_eq!(
        load_tsv_map(&tx.join("wireless_radios.tsv")).get("mru").map(String::as_str),
        Some("true")
    );

    let s_off = handle_wireless_state_post(
        "ssids",
        &make_req("{\"action\":\"set_mru\",\"mru\":false}"),
        &tx,
        &board,
        "mru-2",
    );
    assert_eq!(s_off.status, 200, "{}", resp_body(&s_off));
    assert!(resp_body(&s_off).contains("\"enabled\":false"));
    assert_eq!(
        load_tsv_map(&tx.join("wireless_ssids.tsv")).get("mru").map(String::as_str),
        Some("false")
    );

    // Missing boolean -> 400 VALIDATION_ERROR
    let bad = handle_wireless_state_post(
        "radios",
        &make_req("{\"action\":\"set_mru\"}"),
        &tx,
        &board,
        "mru-3",
    );
    assert_eq!(bad.status, 400);

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn issue27_mesh_nodes_single_phy_hostapd_discovery_and_nl80211_survey() {
    let dir = temp_dir("issue27_wifi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("var/run/hostapd")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/phy0.0-ap0/wireless")).unwrap();
    fs::create_dir_all(sys.join("sys/class/net/phy0.1-ap0/wireless")).unwrap();
    fs::create_dir_all(&tx).unwrap();

    // 1. Issue #27-1: Mesh ubus nodes passthrough + open_pair_window method
    assert_eq!(MESH_PAIR_UBUS_METHOD, "open_pair_window");
    assert_eq!(MESH_SYNC_UBUS_ARGS, &["call", "zte.mesh", "sync_all"]);
    fs::write(
        sys.join("etc/config/zte_mesh"),
        "config mesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n\toption backhaul_mode 'auto'\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zte_mesh_status.json"),
        r#"{"enabled":true,"role":"controller","pair_mode":"idle","pair_remaining":0,"controller_ip":"192.168.10.1","local_node_id":"node-master","lldp_count":3,"nodes":[{"node_id":"node-master","model":"G100P-17N6","role":"controller","backhaul":"local","ip":"192.168.10.1","online":true,"clients":8},{"node_id":"node-2","model":"ZXHN-AP1","role":"agent","backhaul":"ethernet","ip":"192.168.10.2","online":true,"clients":4}]}"#,
    )
    .unwrap();
    let board = BoardCapabilities::g100p_17n6();
    let mesh_body = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    assert!(mesh_body.contains(r#""G100P-17N6""#), "{mesh_body}");
    assert!(mesh_body.contains(r#""ZXHN-AP1""#), "{mesh_body}");
    assert!(mesh_body.contains(r#""lldp_count":3"#), "{mesh_body}");
    let pair_req = handle_wireless_state_post(
        "mesh",
        &make_req(r#"{"action":"open_pair_window","seconds":120}"#),
        &tx,
        &board,
        "m-pair",
    );
    assert_eq!(pair_req.status, 200, "{}", resp_body(&pair_req));

    // 2. Issue #27-2: OpenWrt 25.12 single-phy multi-band (`phy0.0-ap0` + `phy0.1-ap0`)
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption ssid 'Ferro-2G'\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption ssid 'Ferro-5G'\n",
    )
    .unwrap();
    fs::write(sys.join("var/run/hostapd/phy0.0-ap0"), "").unwrap();
    fs::write(sys.join("var/run/hostapd/phy0.1-ap0"), "").unwrap();
    fs::write(sys.join("sys/class/net/phy0.0-ap0/operstate"), "up\n").unwrap();
    fs::write(sys.join("sys/class/net/phy0.1-ap0/operstate"), "unknown\n").unwrap();
    fs::write(sys.join("sys/class/net/phy0.1-ap0/carrier"), "1\n").unwrap();

    let radios_body = resp_body(&handle_wireless_radios_get(Some(&sys), &board));
    assert!(radios_body.contains(r#""primary_ifname":"phy0.0-ap0""#), "{radios_body}");
    assert!(radios_body.contains(r#""primary_ifname":"phy0.1-ap0""#), "{radios_body}");
    assert!(radios_body.contains(r#""ap_enabled_count":2"#), "{radios_body}");
    assert!(!radios_body.contains("DEGRADED_NOT_ENABLED"), "{radios_body}");

    let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(ssids_body.contains(r#""ifname":"phy0.0-ap0""#), "{ssids_body}");
    assert!(ssids_body.contains(r#""ifname":"phy0.1-ap0""#), "{ssids_body}");
    assert!(!ssids_body.contains("DEGRADED_NOT_ENABLED"), "{ssids_body}");

    // 3. Issue #27-5: Spectrum unsupported when no survey data, direct when present, + binary nl80211 TLV decode
    let spec_unsup = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
    assert!(spec_unsup.contains(r#""telemetry_state":"unsupported""#), "{spec_unsup}");

    fs::write(sys.join("tmp/wifi_survey.tsv"), "2g\t-91,28\n5g\t-95,12\n").unwrap();
    let spec_dir = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
    assert!(spec_dir.contains(r#""telemetry_state":"direct""#), "{spec_dir}");
    assert!(spec_dir.contains(r#""noise_dbm":-91"#), "{spec_dir}");
    assert!(spec_dir.contains(r#""busy_pct":28"#), "{spec_dir}");
    assert!(spec_dir.contains(r#""noise_dbm":-95"#), "{spec_dir}");
    assert!(spec_dir.contains(r#""busy_pct":12"#), "{spec_dir}");

    // Binary NL80211_CMD_NEW_SURVEY_RESULTS TLV test (5180 MHz, noise -93 dBm, active 1000ms, busy 250ms => 25%)
    let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
        let len = (4 + val.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(val);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    };
    let mut nested = Vec::new();
    put_attr(&mut nested, 1, &5180u32.to_ne_bytes()); // FREQUENCY
    put_attr(&mut nested, 2, &[(-93i8) as u8]); // NOISE
    put_attr(&mut nested, 3, &[]); // IN_USE
    put_attr(&mut nested, 4, &1000u64.to_ne_bytes()); // TIME
    put_attr(&mut nested, 5, &250u64.to_ne_bytes()); // TIME_BUSY
    let mut payload = vec![51u8, 1, 0, 0]; // NL80211_CMD_NEW_SURVEY_RESULTS
    put_attr(&mut payload, 84, &nested); // NL80211_ATTR_SURVEY_INFO (uapi nl80211.h = 84)
    let total = (16 + payload.len()) as u32;
    let mut nlmsg = Vec::new();
    nlmsg.extend_from_slice(&total.to_ne_bytes());
    nlmsg.extend_from_slice(&28u16.to_ne_bytes()); // family id
    nlmsg.extend_from_slice(&0u16.to_ne_bytes());
    nlmsg.extend_from_slice(&1u32.to_ne_bytes());
    nlmsg.extend_from_slice(&0u32.to_ne_bytes());
    nlmsg.extend_from_slice(&payload);

    let mut in_use_5g = None;
    let mut any_5g = None;
    parse_nl80211_survey_metrics(&nlmsg, "5g", &mut in_use_5g, &mut any_5g);
    let s5 = in_use_5g.expect("5g survey parsed");
    assert_eq!(s5.noise_dbm, Some(-93));
    assert_eq!(s5.busy_pct, Some(25));
    assert_eq!(s5.freq_mhz, Some(5180));

    let mut in_use_2g = None;
    let mut any_2g = None;
    parse_nl80211_survey_metrics(&nlmsg, "2g", &mut in_use_2g, &mut any_2g);
    assert!(in_use_2g.is_none(), "5 GHz survey must not bleed into 2.4 GHz band");

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn v420_wireless_no_auto_channel_unified_mlo_save_roaming_and_spectrum() {
    let dir = temp_dir("v420_wifi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. P0 MT7993 channel="auto" resolution & channel/htmode/country validation
    assert_eq!(resolve_and_validate_radio_channel("2g", "EHT40", "CN", "auto").unwrap(), "6");
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "auto").unwrap(), "36");
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "auto").unwrap(), "149");
    assert!(resolve_and_validate_radio_channel("5g", "EHT160", "CN", "149").is_err());
    assert!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "165").is_err());
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT20", "CN", "165").unwrap(), "165");
    assert!(resolve_and_validate_radio_channel("2g", "EHT40", "US", "13").is_err());

    // Single radio save with channel="auto" pins safe fixed channel (never writes "auto")
    let r_auto = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"save","name":"radio1","band":"5g","channel":"auto","htmode":"EHT160"}"#),
        &tx,
        &board,
        "w-auto",
    );
    assert_eq!(r_auto.status, 200, "{}", resp_body(&r_auto));
    assert!(resp_body(&r_auto).contains(r#""resolved_channel":"36""#), "{}", resp_body(&r_auto));
    let r_tsv = fs::read_to_string(tx.join("wireless_radios.tsv")).unwrap();
    assert!(!r_tsv.contains("\tauto"), "channel='auto' leaked to TSV: {r_tsv}");

    // Reject illegal 5G 160MHz + ch149 combo
    let r_bad = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"save","name":"radio1","band":"5g","channel":"149","htmode":"EHT160"}"#),
        &tx,
        &board,
        "w-bad-ch",
    );
    assert_eq!(r_bad.status, 400);

    // 2. P0 Atomic MLO dual-band save (`save_mlo_unified`)
    let r_uni = handle_wireless_state_post(
        "radios",
        &make_req(
            r#"{"action":"save_mlo_unified","country":"CN","mru":true,"ssid":"Ferro-MLO",
                    "encryption":"sae","key":"UltraMloPass99","hidden":false,
                    "radios":{"radio0":{"band":"2g","channel":"auto","htmode":"EHT40","txpower":"20"},
                              "radio1":{"band":"5g","channel":"auto","htmode":"EHT160","txpower":"23"}}}"#,
        ),
        &tx,
        &board,
        "w-uni",
    );
    assert_eq!(r_uni.status, 200, "{}", resp_body(&r_uni));
    let uni_b = resp_body(&r_uni);
    assert!(uni_b.contains(r#""radio0":"6""#), "{uni_b}");
    assert!(uni_b.contains(r#""radio1":"36""#), "{uni_b}");
    let uni_tsv = fs::read_to_string(tx.join("wireless_radios.tsv")).unwrap();
    assert!(!uni_tsv.contains("UltraMloPass99"), "MLO key leaked to TSV!");

    // Allow all 4 valid 802.11be MLO modes (sae-mixed, sae, sae-compat, owe); reject psk2/none!
    for (tag, enc, key_field) in [
        ("w-uni-mixed", "sae-mixed", r#","key":"UltraMloPass99""#),
        ("w-uni-compat", "sae-compat", r#","key":"UltraMloPass99""#),
        ("w-uni-owe", "owe", ""),
    ] {
        let r_ok = handle_wireless_state_post(
            "radios",
            &make_req(&format!(
                r#"{{"action":"save_mlo_unified","country":"CN","ssid":"Ferro-MLO","encryption":"{enc}"{key_field},"disabled":false,"radios":{{"radio0":{{"band":"2g","channel":"6"}},"radio1":{{"band":"5g","channel":"36"}}}}}}"#
            )),
            &tx,
            &board,
            tag,
        );
        assert_eq!(r_ok.status, 200, "{tag}: {}", resp_body(&r_ok));
    }

    for (tag, bad_enc) in [("w-uni-psk2", "psk2"), ("w-uni-none", "none")] {
        let r_bad_enc = handle_wireless_state_post(
            "radios",
            &make_req(&format!(
                r#"{{"action":"save_mlo_unified","encryption":"{bad_enc}","radios":{{"radio0":{{"band":"2g","channel":"6"}},"radio1":{{"band":"5g","channel":"36"}}}}}}"#
            )),
            &tx,
            &board,
            tag,
        );
        assert_eq!(r_bad_enc.status, 400, "{tag}: {}", resp_body(&r_bad_enc));
        let b = resp_body(&r_bad_enc);
        assert!(b.contains("sae-mixed") && b.contains("owe"), "{tag}: {b}");
    }

    for enc in ["sae", "sae-mixed", "sae-compat", "owe"] {
        let (en_ok, stdin_enc) = parse_set_mlo_params(&format!(
            r#"{{"action":"set_mlo","enabled":true,"encryption":"{enc}"}}"#
        ))
        .unwrap();
        assert!(en_ok);
        assert!(stdin_enc.contains(&format!(r#""encryption":"{enc}""#)), "{stdin_enc}");
    }
    for bad_enc in ["psk2", "none"] {
        let err = parse_set_mlo_params(&format!(
            r#"{{"action":"set_mlo","enabled":true,"encryption":"{bad_enc}"}}"#
        ))
        .unwrap_err();
        assert!(err.contains("sae-mixed") && err.contains("owe"), "{bad_enc}: {err}");
    }

    for bad_enc in ["psk2", "none"] {
        let s_mlo_bad = handle_wireless_state_post(
            "ssids",
            &make_req(&format!(
                r#"{{"action":"save","name":"default_mlo","mlo":true,"encryption":"{bad_enc}","key":"ValidPass99"}}"#
            )),
            &tx,
            &board,
            "s-mlo-bad",
        );
        assert_eq!(s_mlo_bad.status, 400, "{bad_enc}: {}", resp_body(&s_mlo_bad));
    }

    // Reject empty password when switching open -> encrypted without existing key
    let s_empty_pw = handle_wireless_state_post(
        "ssids",
        &make_req(r#"{"action":"save","name":"guest_ap","encryption":"sae","has_existing_key":false,"key":""}"#),
        &tx,
        &board,
        "s-empty-pw",
    );
    assert_eq!(s_empty_pw.status, 400);

    // 3. P0 Roaming defaults (ieee80211r=false, bss_transition, profile, roam_rssi_5g/2g, mlo_active)
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption channel '6'\n\toption htmode 'EHT40'\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption channel '36'\n\toption htmode 'EHT160'\n\
             config wifi-iface 'mld0'\n\tlist device 'radio0'\n\tlist device 'radio1'\n\toption mlo '1'\n\toption ssid 'Ferro-MLO'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'aggressive'\n\toption bss_transition '1'\n\toption roam_rssi_5g '-68'\n\toption roam_rssi_2g '-75'\n",
    )
    .unwrap();
    let roam_body = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(roam_body.contains(r#""ieee80211r":false"#), "{roam_body}");
    assert!(roam_body.contains(r#""bss_transition":true"#), "{roam_body}");
    assert!(roam_body.contains(r#""profile":"aggressive""#), "{roam_body}");
    assert!(roam_body.contains(r#""roam_rssi_5g":"-68""#), "{roam_body}");
    assert!(roam_body.contains(r#""roam_rssi_2g":"-78""#), "{roam_body}");
    assert!(roam_body.contains(r#""mlo_active":true"#), "{roam_body}");

    // 4. P0 Spectrum: attr 82 ignored (real uapi is 84) + active_width_mhz emitted
    let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
        let len = (4 + val.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(val);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    };
    let mut nested = Vec::new();
    put_attr(&mut nested, 1, &5180u32.to_ne_bytes());
    put_attr(&mut nested, 2, &[(-90i8) as u8]);
    put_attr(&mut nested, 3, &[]);
    let mut bad_payload = vec![51u8, 1, 0, 0];
    put_attr(&mut bad_payload, 82, &nested); // legacy wrong attr id 82 MUST NOT parse
    let total = (16 + bad_payload.len()) as u32;
    let mut nlmsg = Vec::new();
    nlmsg.extend_from_slice(&total.to_ne_bytes());
    nlmsg.extend_from_slice(&28u16.to_ne_bytes());
    nlmsg.extend_from_slice(&0u16.to_ne_bytes());
    nlmsg.extend_from_slice(&1u32.to_ne_bytes());
    nlmsg.extend_from_slice(&0u32.to_ne_bytes());
    nlmsg.extend_from_slice(&bad_payload);
    let mut iu = None;
    let mut any = None;
    parse_nl80211_survey_metrics(&nlmsg, "5g", &mut iu, &mut any);
    assert!(iu.is_none() && any.is_none(), "legacy attr 82 must not match NL80211_ATTR_SURVEY_INFO=84");

    let spec_body = resp_body(&handle_wireless_spectrum(Some(&sys), &board));
    assert!(spec_body.contains(r#""active_width_mhz""#), "{spec_body}");

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn issue36_roaming_11r_consistency_scrub_and_rssi_sync() {
    let dir = temp_dir("issue36_11r_rssi");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // 1. Disabled default_radio0/1 with ieee80211r='1' MUST NOT trigger ieee80211r=true
    //    on GET /api/wireless/roaming when zte_roam.global.ieee80211r='0' and active APs have '0'.
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption ieee80211r '0'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config global 'global'\n\toption roam_11r '0'\n\toption roam_rssi_threshold '-69'\n\toption roam_rssi_2g '-76'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '0'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
    )
    .unwrap();

    let body_disabled = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(body_disabled.contains(r#""ieee80211r":false"#), "{body_disabled}");
    assert!(
        body_disabled.contains(r#""effective_11r_sections":[]"#),
        "{body_disabled}"
    );
    // Falls back cleanly to zmesh unified RSSI when unset in zte_roam
    assert!(body_disabled.contains(r#""roam_rssi_5g":"-69""#), "{body_disabled}");
    assert!(
        body_disabled.contains(r#""roam_rssi_threshold":"-69""#),
        "{body_disabled}"
    );
    assert!(body_disabled.contains(r#""roam_rssi_2g":"-76""#), "{body_disabled}");

    // 2. Active zmesh_ap_radio0 with ieee80211r='1' MUST be reflected truthfully as
    //    ieee80211r=true on GET /api/wireless/roaming even if zte_roam.global.ieee80211r='0'!
    let sunny_wireless = "\
config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '1'\n\n\
config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ieee80211r '1'\n\toption disabled '0'\n\n\
config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption disabled '0'\n\n\
config wifi-iface 'uplink_sta'\n\toption device 'radio1'\n\toption mode 'sta'\n\toption ieee80211r '1'\n\toption disabled '0'\n";
    fs::write(sys.join("etc/config/wireless"), sunny_wireless).unwrap();

    let body_active = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(body_active.contains(r#""ieee80211r":true"#), "{body_active}");
    assert!(
        body_active.contains(r#""effective_11r_sections":["zmesh_ap_radio0","zmesh_ap_radio1"]"#),
        "{body_active}"
    );

    // 3. Saving ieee80211r=false via POST /api/wireless/roaming scrubs ALL wifi-iface
    //    sections (default_radio*, zmesh_ap_*, zmesh_ext*, plus non-AP with stray 11r),
    //    zte_roam, zmesh, and zte_mesh, AND syncs roam_rssi_5g / roam_rssi_threshold / roam_rssi_2g!
    let w_uci = parse_uci_file(&sys.join("etc/config/wireless"));
    let roam_payload = r#"{"enabled":true,"profile":"aggressive","ieee80211k":true,"bss_transition":true,"ieee80211r":false,"roam_rssi_5g":-67,"roam_rssi_2g":-74}"#;
    let roam_plan = plan_wireless_roaming_uci_ops(roam_payload, &w_uci, true, true);
    assert!(roam_plan.wireless_changed);
    assert!(roam_plan.zmesh_changed);
    assert!(roam_plan.zte_mesh_changed);

    let expected_sets = [
        ("zte_roam.global.ieee80211r", "0"),
        ("zte_roam.global.roam_rssi_5g", "-67"),
        ("zte_roam.global.roam_rssi_threshold", "-67"),
        ("zte_roam.global.roam_rssi_2g", "-58"),
        ("zmesh.global.roam_11r", "0"),
        ("zmesh.global.roam_rssi_threshold", "-67"),
        ("zmesh.global.roam_rssi_2g", "-74"),
        ("zte_mesh.global.ieee80211r", "0"),
        ("zte_mesh.global.rssi_steer_threshold", "-67"),
        ("wireless.default_radio0.ieee80211r", "0"),
        ("wireless.default_radio1.ieee80211r", "0"),
        ("wireless.zmesh_ap_radio0.ieee80211r", "0"),
        ("wireless.zmesh_ext1_radio0.ieee80211r", "0"),
        ("wireless.zmesh_ap_radio1.ieee80211r", "0"),
        ("wireless.zmesh_ext1_radio1.ieee80211r", "0"),
        ("wireless.uplink_sta.ieee80211r", "0"),
    ];
    for (k, v) in expected_sets {
        assert!(
            roam_plan
                .ops
                .contains(&WirelessUciOp::Set(k.to_string(), v.to_string())),
            "missing expected UCI set {k}={v} in {:?}",
            roam_plan.ops
        );
    }
    for pkg in ["zte_roam", "zmesh", "zte_mesh", "wireless"] {
        assert!(
            roam_plan.ops.contains(&WirelessUciOp::Commit(pkg)),
            "missing commit for {pkg}"
        );
    }

    // Verify POST /api/wireless/roaming TSV persistence syncs roam_rssi_threshold = roam_rssi_5g
    let post_resp = handle_wireless_state_post(
        "roaming",
        &make_req(roam_payload),
        &tx,
        &board,
        "roam-sync",
    );
    assert_eq!(post_resp.status, 200, "{}", resp_body(&post_resp));
    let roam_tsv = load_tsv_map(&tx.join("wireless_roaming.tsv"));
    assert_eq!(roam_tsv.get("roam_rssi_5g").map(String::as_str), Some("-67"));
    assert_eq!(
        roam_tsv.get("roam_rssi_threshold").map(String::as_str),
        Some("-67")
    );
    assert_eq!(roam_tsv.get("roam_rssi_2g").map(String::as_str), Some("-74"));
    assert_eq!(roam_tsv.get("ieee80211r").map(String::as_str), Some("false"));

    // 4. set_mlo validates enabled/mlo conflict, missing params, and classifies helper JSON strictly (zero UCI pre-mutation!)
    let _ = &w_uci;
    let mlo_missing = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"set_mlo"}"#),
        &tx,
        &board,
        "mlo-missing",
    );
    assert_eq!(mlo_missing.status, 400);
    let mlo_conflict = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"set_mlo","enabled":true,"mlo":false}"#),
        &tx,
        &board,
        "mlo-conflict",
    );
    assert_eq!(mlo_conflict.status, 400);
    let mlo_bad_band = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"set_mlo","enabled":true,"source_band":"6g"}"#),
        &tx,
        &board,
        "mlo-band",
    );
    assert_eq!(mlo_bad_band.status, 400);
    let (en, stdin_payload) = parse_set_mlo_params(
        r#"{"action":"set_mlo","enabled":true,"mlo":true,"disable_80211r":true,"source_band":"5g","upgrade_wpa3":true,"keep_current_creds":false}"#,
    )
    .unwrap();
    assert!(en);
    assert!(stdin_payload.contains(r#""disable_80211r":true"#));
    assert!(stdin_payload.contains(r#""source_band":"5g""#));
    assert!(stdin_payload.contains(r#""upgrade_wpa3":true"#));
    assert!(stdin_payload.contains(r#""keep_current_creds":false"#));
    assert!(matches!(
        classify_set_mlo_reply(r#"{"ok":false,"error":"802.11r conflict","mlo":{"pending":false,"can_enable":false}}"#).unwrap(),
        SetMloReplyOutcome::Rejected { ref error, .. } if error == "802.11r conflict"
    ));
    assert!(matches!(
        classify_set_mlo_reply(r#"{"ok":true,"error":"","mlo":{"pending":true,"operation_id":"op-42","op_target":"enable"}}"#).unwrap(),
        SetMloReplyOutcome::AcceptedPending { .. }
    ));
    assert!(matches!(
        classify_set_mlo_reply(r#"{"ok":true,"error":"","mlo":{"pending":false,"active":true}}"#).unwrap(),
        SetMloReplyOutcome::AlreadyTarget { .. }
    ));
    assert!(classify_set_mlo_reply("not json").is_err());

    // Direct deletion of managed zte_wifi7_mlo is blocked with 409
    let del_mlo = handle_wireless_state_post(
        "ssids",
        &make_req(r#"{"action":"delete","name":"zte_wifi7_mlo"}"#),
        &tx,
        &board,
        "del-mlo",
    );
    assert_eq!(del_mlo.status, 409);
    assert!(resp_body(&del_mlo).contains("PROTECTED_MLO_IFACE"));

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn v423_mesh_remote_wifi_clients_classified_as_wifi_and_n6_ap_ord_skips_disabled() {
    let dir = temp_dir("v423_mesh_wifi_ap_ord");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("proc/net")).unwrap();
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100p_17n6();

    // 1. Sub-node Wi-Fi client behind br-lan/lan1 + sub-node wired client + offline node client
    fs::write(
        sys.join("tmp/dhcp.leases"),
        "1799000000 aa:bb:cc:dd:ee:01 192.168.5.108 PhoneMesh5G *\n\
             1799000000 aa:bb:cc:dd:ee:02 192.168.5.109 WiredBehindNode *\n\
             1799000000 aa:bb:cc:dd:ee:03 192.168.5.110 DirectLanPC *\n",
    )
    .unwrap();
    fs::write(
        sys.join("proc/net/arp"),
        "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.108    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n\
             192.168.5.109    0x1         0x2         aa:bb:cc:dd:ee:02     *        br-lan\n\
             192.168.5.110    0x1         0x2         aa:bb:cc:dd:ee:03     *        lan2\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":2,"nodes":[
              {"node_id":"ax5400","al_mac":"11:22:33:44:55:66","name":"AX5400 Pro","online":true,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:01","bssid":"11:22:33:44:55:67","ip":"192.168.5.108","conn_type":"wifi","band":"5g","phy_mode":"11ax","signal":-58,"tx_mbps":1201,"rx_mbps":866},
                 {"mac":"aa:bb:cc:dd:ee:02","bssid":"00:00:00:00:00:00","ip":"192.168.5.109","conn_type":"wired","band":"","signal":0,"tx_mbps":1000,"rx_mbps":1000},
                 {"mac":"aa:bb:cc:dd:ee:04","bssid":"11:22:33:44:55:68","ip":"192.168.5.122","hostname":"ESP_IoT","conn_type":"wifi","band":"2.4g","signal":-64,"tx_mbps":72,"rx_mbps":65}
               ]},
              {"node_id":"offline-node","al_mac":"22:33:44:55:66:77","name":"OfflineAP","online":false,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:03","conn_type":"wifi","band":"5g","signal":-70}
               ]}
            ]}"#,
    )
    .unwrap();

    let hw_slots = Mutex::new(HwRateSlotManager::new());
    let (clients, present) = collect_clients(Some(&sys), &tx, &hw_slots);
    assert!(present);
    let c_mesh_wifi = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:01")
        .expect("mesh wifi client present");
    assert_eq!(c_mesh_wifi.access.kind, AccessKind::Wifi);
    assert_eq!(c_mesh_wifi.signal_dbm, Some(-58));
    assert_eq!(c_mesh_wifi.access.wifi_standard, "Wi-Fi 6");
    assert_eq!(c_mesh_wifi.interface, "mesh-5g");

    let c_mesh_wired = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:02")
        .expect("mesh wired client present");
    assert_eq!(c_mesh_wired.access.kind, AccessKind::Wired);
    assert_eq!(c_mesh_wired.interface, "mesh-eth");
    assert_eq!(c_mesh_wired.access.connection(c_mesh_wired.online, c_mesh_wired.via_mesh), "mesh_eth");
    assert!(c_mesh_wired.via_mesh);
    assert_eq!(c_mesh_wired.mesh_node, "11:22:33:44:55:66");

    let c_direct_lan = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:03")
        .expect("offline node must not reclassify direct lan client");
    assert_eq!(c_direct_lan.access.kind, AccessKind::Wired);
    assert_eq!(c_direct_lan.interface, "lan2");
    assert!(!c_direct_lan.via_mesh);

    let c_pure_mesh = clients
        .iter()
        .find(|c| c.mac == "aa:bb:cc:dd:ee:04")
        .expect("pure mesh wifi client without arp/lease included");
    assert_eq!(c_pure_mesh.access.kind, AccessKind::Wifi);
    assert_eq!(c_pure_mesh.interface, "mesh-2g");
    assert_eq!(c_pure_mesh.access.band, "2.4G");
    assert_eq!(c_pure_mesh.access.connection(c_pure_mesh.online, c_pure_mesh.via_mesh), "mesh_2g");
    assert!(c_pure_mesh.via_mesh);
    assert_eq!(c_pure_mesh.access.wifi_standard, "Mesh 2.4G");
    assert_eq!(c_pure_mesh.signal_dbm, Some(-64));

    // 2. N6 6-section wireless layout: disabled default_radio0/1 must NOT shift ap_ord of active zmesh_ap_radio0/1!
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n\
             config wifi-iface 'default_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption disabled '1'\n\n\
             config wifi-iface 'default_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Main5G'\n\toption disabled '1'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ext2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Main5G'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n\toption ssid 'Ext5G'\n\toption disabled '0'\n",
    )
    .unwrap();
    let ssids_body = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ap_radio0","device":"radio0","ifname":"phy0.0-ap0""#),
        "zmesh_ap_radio0 must map to phy0.0-ap0, not shifted by disabled default_radio0: {ssids_body}"
    );
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ext1_radio0","device":"radio0","ifname":"phy0.0-ap1""#),
        "zmesh_ext1_radio0 must map to phy0.0-ap1: {ssids_body}"
    );
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ap_radio1","device":"radio1","ifname":"phy0.1-ap0""#),
        "zmesh_ap_radio1 must map to phy0.1-ap0: {ssids_body}"
    );
    assert!(
        ssids_body.contains(r#""uci_section":"zmesh_ext1_radio1","device":"radio1","ifname":"phy0.1-ap1""#),
        "zmesh_ext1_radio1 must map to phy0.1-ap1: {ssids_body}"
    );

    // 3. Issue #36 (4.2.2 retest #3): when zte_roam.global exists without explicit RSSI options,
    //    both /api/wireless/mesh and /api/wireless/roaming must fall back to zmesh.global (-74/-78).
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config zte_roam 'global'\n\toption enabled '0'\n\toption ieee80211r '0'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-74'\n\toption roam_rssi_2g '-78'\n\toption roam_rssi_threshold '-74'\n",
    )
    .unwrap();
    let mesh_body = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_body = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_body.contains(r#""roam_rssi_5g":-74"#)
            && mesh_body.contains(r#""roam_rssi_threshold":-74"#)
            && mesh_body.contains(r#""roam_rssi_2g":-78"#),
        "mesh API must fall back to zmesh.global RSSI when zte_roam omits it: {mesh_body}"
    );
    assert!(
        roam_body.contains(r#""roam_rssi_5g":"-74""#)
            && roam_body.contains(r#""roam_rssi_threshold":"-74""#)
            && roam_body.contains(r#""roam_rssi_2g":"-78""#),
        "roaming API must match mesh API RSSI fallback: {roam_body}"
    );

    // 4. P1-2: Failed ap1 must NOT borrow ap0's AP-ENABLED, runtime hostapd conf SSID matches exact ifname,
    //    and STA sections are marked NON_AP instead of probed as AP.
    fs::create_dir_all(sys.join("var/run")).unwrap();
    fs::write(sys.join("var/run/hostapd-phy0.0-ap0.state"), "AP-ENABLED\n").unwrap();
    fs::write(
        sys.join("var/run/hostapd-phy0.conf"),
        "interface=phy0.0-ap0\nssid=Ext2G\nbss=phy0.0-ap1\nssid=Main2G\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Main2G'\n\toption ieee80211r '1'\n\toption mobility_domain '4f57'\n\toption ft_over_ds '0'\n\toption zmesh_orig_ssid 'Old'\n\toption disabled '0'\n\n\
             config wifi-iface 'zmesh_ext1_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n\toption ssid 'Ext2G'\n\toption disabled '0'\n\n\
             config wifi-iface 'sta_uplink'\n\toption device 'radio0'\n\toption mode 'sta'\n\toption ssid 'Up'\n\toption disabled '0'\n",
    )
    .unwrap();
    let ssids_p12 = resp_body(&handle_wireless_ssids_get(Some(&sys), &board));
    assert!(
        ssids_p12.contains(r#""uci_section":"zmesh_ap_radio0","device":"radio0","ifname":"phy0.0-ap1""#)
            && ssids_p12.contains(r#""ifname":"phy0.0-ap1","ssid":"Main2G""#)
            && ssids_p12.contains(r#""ap_enabled":false,"ready_state":"DEGRADED_NOT_ENABLED""#),
        "Main2G on failed phy0.0-ap1 must NOT borrow phy0.0-ap0 AP-ENABLED: {ssids_p12}"
    );
    assert!(
        ssids_p12.contains(r#""uci_section":"zmesh_ext1_radio0","device":"radio0","ifname":"phy0.0-ap0""#),
        "Ext2G must match runtime hostapd conf phy0.0-ap0 by SSID: {ssids_p12}"
    );
    assert!(
        ssids_p12.contains(r#""uci_section":"sta_uplink""#)
            && ssids_p12.contains(r#""ready_state":"NON_AP""#),
        "STA section must report NON_AP: {ssids_p12}"
    );

    // 5. P1-3 & P1-7: Disabling 11r via roaming scrubs ft_over_ds + mobility_domain + zmesh_orig_*
    //    AND saving roam_rssi_5g writes BOTH zmesh.global.roam_rssi_threshold and zmesh.global.roam_rssi_5g!
    let w_parsed = parse_uci_file(&sys.join("etc/config/wireless"));
    let rplan = plan_wireless_roaming_uci_ops(
        r#"{"ieee80211r":false,"roam_rssi_5g":-70,"roam_rssi_2g":-76}"#,
        &w_parsed,
        true,
        false,
    );
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.ft_over_ds")));
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio0.mobility_domain")));
    assert!(!rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k.contains("zmesh_orig_"))), "roaming FT cleanup must preserve zmesh_orig_* metadata: {:?}", rplan.ops);
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, v) if k == "zmesh.global.roam_rssi_5g" && v == "-70")));
    assert!(rplan.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, v) if k == "zmesh.global.roam_rssi_threshold" && v == "-70")));

    // 6. P1-7: Legacy zte_mesh-only fallback matches between Mesh API and Roaming API
    let _ = fs::remove_file(sys.join("etc/config/zmesh"));
    fs::write(
        sys.join("etc/config/zte_mesh"),
        "config zte_mesh 'global'\n\toption rssi_steer_threshold '-74'\n",
    )
    .unwrap();
    let mesh_leg = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_leg = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_leg.contains(r#""roam_rssi_5g":-74"#) && roam_leg.contains(r#""roam_rssi_5g":"-74""#),
        "legacy zte_mesh RSSI must match across mesh and roaming APIs: mesh={mesh_leg} roam={roam_leg}"
    );

    // 7. P1-A: hostapd ssid2="ASCII" (with backslash escapes) & ssid2=<hex> (UTF-8 甘蔗4G),
    //    plus rejecting ordinal fallback when runtime SSID mismatches want_ssid.
    let mut rt_ssids = BTreeMap::new();
    parse_hostapd_runtime_ssid_conf(
        "interface=phy0.0-ap0\nssid2=\"Ext\\\"\\\\2G\"\nbss=phy0.0-ap1\nssid2=e79498e894973447\n",
        &mut rt_ssids,
    );
    assert_eq!(rt_ssids.get("phy0.0-ap0").map(String::as_str), Some("Ext\"\\2G"));
    assert_eq!(rt_ssids.get("phy0.0-ap1").map(String::as_str), Some("甘蔗4G"));

    let mut mismatch_rt = BTreeMap::new();
    mismatch_rt.insert("phy0.0-ap0".to_string(), "Ext2G".to_string());
    let mut primary_sec = UciSection {
        stype: "wifi-iface".to_string(),
        name: "zmesh_ap_radio0".to_string(),
        ..Default::default()
    };
    primary_sec.options.insert("ssid".to_string(), "Main2G".to_string());
    let cands_mm = resolve_ssid_candidate_ifnames(
        "radio0",
        Some("2g"),
        0,
        0,
        &primary_sec,
        &mismatch_rt,
        &BTreeSet::new(),
    );
    assert!(
        !cands_mm.iter().any(|c| c == "phy0.0-ap0"),
        "failed primary SSID must never fall back to phy0.0-ap0 broadcasting Ext2G: {cands_mm:?}"
    );

    // 8. P1-B / P0-07: FT-only cleanup includes r0_key_lifetime, reassociation_deadline, ft_iface,
    //    and MUST preserve zmesh_orig_* metadata (never wipe zmesh restoration keys).
    let mut ft_sec = UciSection {
        stype: "wifi-iface".to_string(),
        name: "zmesh_ap_radio1".to_string(),
        ..Default::default()
    };
    ft_sec.options.insert("r0_key_lifetime".to_string(), "10000".to_string());
    ft_sec.options.insert("reassociation_deadline".to_string(), "20000".to_string());
    ft_sec.options.insert("ft_iface".to_string(), "br-lan".to_string());
    ft_sec.lists.insert("zmesh_orig_r0kh".to_string(), vec!["ff:ff:ff:ff:ff:ff,*,abc".to_string()]);
    let mut ft_ops = Vec::new();
    append_disable_11r_cleanup_ops(&mut ft_ops, "zmesh_ap_radio1", &ft_sec);
    for key in [
        "wireless.zmesh_ap_radio1.r0_key_lifetime",
        "wireless.zmesh_ap_radio1.reassociation_deadline",
        "wireless.zmesh_ap_radio1.ft_iface",
    ] {
        assert!(
            ft_ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == key)),
            "missing FT cleanup op for {key}: {ft_ops:?}"
        );
    }
    assert!(
        !ft_ops.iter().any(|op| matches!(op, WirelessUciOp::DeleteQuiet(k) if k == "wireless.zmesh_ap_radio1.zmesh_orig_r0kh")),
        "FT cleanup must not delete zmesh_orig_r0kh metadata: {ft_ops:?}"
    );

    // 9. P1-E: SQM GET exposes strict_mask and per-queue modes; POST validates & syncs strict_mask bit 0.
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '1'\n\toption strict_mask '0'\n",
    )
    .unwrap();
    let _ = fs::remove_file(tx.join("qos_state.tsv"));
    let q_m0 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_m0.contains(r#""strict_mask":1"#) && q_m0.contains(r#""strict_q0":true"#),
        "default placeholder strict_mask=0 with strict_q0=1 must resolve to mask 1 matching policy.rs: {q_m0}"
    );
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '0'\n\toption strict_mask '0'\n",
    )
    .unwrap();
    let q_m0_off = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_m0_off.contains(r#""strict_mask":0"#) && q_m0_off.contains(r#""strict_q0":false"#),
        "strict_mask=0 with strict_q0=0 must resolve to mask 0: {q_m0_off}"
    );
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption strict_q0 '0'\n\toption strict_mask '3'\n",
    )
    .unwrap();
    let q_m3 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_m3.contains(r#""strict_mask":3"#)
            && q_m3.contains(r#""strict_q0":true"#)
            && q_m3.contains(r#""id":0,"name":"Q0 Strict Control/VoIP","mode":"strict_priority""#)
            && q_m3.contains(r#""id":1,"name":"Q1 Realtime/Gaming","mode":"strict_priority""#)
            && q_m3.contains(r#""id":2,"name":"Q2 Interactive/DNS","mode":"wrr""#),
        "strict_mask=3 must render Q0 and Q1 strict_priority: {q_m3}"
    );
    let r_bad_mask = handle_traffic_qos_set(&make_req(r#"{"strict_mask":256}"#), &tx, &board, "q-bad");
    assert_eq!(r_bad_mask.status, 400, "{}", resp_body(&r_bad_mask));
    let r_set_sq0 = handle_traffic_qos_set(&make_req(r#"{"strict_q0":true}"#), &tx, &board, "q-sq0");
    assert_eq!(r_set_sq0.status, 200, "{}", resp_body(&r_set_sq0));
    let q_after_sq0 = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_after_sq0.contains(r#""strict_mask":1"#) && q_after_sq0.contains(r#""strict_q0":true"#),
        "strict_q0=true must set bit 0 of strict_mask: {q_after_sq0}"
    );

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn pass3_p1a_p1c_p1e_p25_fixes() {
    let dir = temp_dir("pass3_fixes");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("tmp")).unwrap();
    fs::create_dir_all(sys.join("proc/net")).unwrap();
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100p_17n6();

    // 1. P1-A: explicit `ifname` and MLO branches must enforce `has_mismatch()` and `claimed`.
    let mut rt = BTreeMap::new();
    rt.insert("wlan0-ap0".to_string(), "OtherSSID".to_string());
    rt.insert("zte-mld0".to_string(), "WrongMLO".to_string());
    rt.insert("mld-custom".to_string(), "WrongCustomMLO".to_string());
    rt.insert("wlan-mlo0".to_string(), "RightMLO".to_string());

    let mut explicit_mm = UciSection {
        stype: "wifi-iface".to_string(),
        name: "custom_ap".to_string(),
        ..Default::default()
    };
    explicit_mm.options.insert("ifname".to_string(), "wlan0-ap0".to_string());
    explicit_mm.options.insert("ssid".to_string(), "TargetSSID".to_string());
    assert!(
        resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &BTreeSet::new()).is_empty(),
        "explicit ifname mismatching runtime SSID must be rejected"
    );
    explicit_mm.options.insert("ssid".to_string(), "OtherSSID".to_string());
    assert_eq!(
        resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &BTreeSet::new()),
        vec!["wlan0-ap0".to_string()]
    );
    let mut claimed = BTreeSet::new();
    claimed.insert("wlan0-ap0".to_string());
    assert!(
        resolve_ssid_candidate_ifnames("radio0", Some("2g"), 0, 0, &explicit_mm, &rt, &claimed).is_empty(),
        "explicit ifname already claimed must be rejected"
    );

    let mut mlo_all_mm = UciSection {
        stype: "wifi-iface".to_string(),
        name: "zte_wifi7_mlo".to_string(),
        ..Default::default()
    };
    mlo_all_mm.options.insert("mlo".to_string(), "1".to_string());
    mlo_all_mm.options.insert("ifname".to_string(), "wlan0-ap0".to_string());
    mlo_all_mm.options.insert("mld".to_string(), "mld-custom".to_string());
    mlo_all_mm.options.insert("ssid".to_string(), "RightMLO".to_string());
    assert!(
        resolve_ssid_candidate_ifnames("radio0", Some("5g"), 1, 0, &mlo_all_mm, &rt, &BTreeSet::new()).is_empty(),
        "MLO candidates mismatching runtime SSID must all be rejected"
    );
    mlo_all_mm.options.insert("ifname".to_string(), "wlan-mlo0".to_string());
    assert_eq!(
        resolve_ssid_candidate_ifnames("radio0", Some("5g"), 1, 0, &mlo_all_mm, &rt, &BTreeSet::new()),
        vec!["wlan-mlo0".to_string()],
        "MLO must keep matching candidate while excluding mismatched mld/zte-mld0"
    );

    // 2. P1-C: unmanaged Mesh node must NEVER overwrite local wired client to `mesh-*` or synthesize phantoms.
    fs::write(
        sys.join("tmp/dhcp.leases"),
        "1799000000 aa:bb:cc:dd:ee:10 192.168.5.50 WiredPC *\n",
    )
    .unwrap();
    fs::write(
        sys.join("proc/net/arp"),
        "IP address       HW type     Flags       HW address            Mask     Device\n\
             192.168.5.50     0x1         0x2         aa:bb:cc:dd:ee:10     *        lan2\n",
    )
    .unwrap();
    fs::write(
        sys.join("tmp/zmesh_nodes.json"),
        r#"{"count":1,"nodes":[
              {"node_id":"foreign-ap","al_mac":"33:44:55:66:77:88","name":"NeighborAP","online":true,"managed":false,
               "clients":[
                 {"mac":"aa:bb:cc:dd:ee:10","ip":"192.168.5.50","conn_type":"wifi","band":"5g","phy_mode":"11ax","signal":-61,"tx_mbps":866,"rx_mbps":600},
                 {"mac":"aa:bb:cc:dd:ee:11","ip":"192.168.5.99","hostname":"Phantom","conn_type":"wifi","band":"5g","signal":-70}
               ]}
            ]}"#,
    )
    .unwrap();
    let hw_slots = Mutex::new(HwRateSlotManager::new());
    let (clients, present) = collect_clients(Some(&sys), &tx, &hw_slots);
    assert!(present);
    let c_wired = clients.iter().find(|c| c.mac == "aa:bb:cc:dd:ee:10").expect("wired client");
    assert_eq!(c_wired.access.kind, AccessKind::Wired, "unmanaged node must not flip wired to wifi");
    assert_eq!(c_wired.interface, "lan2", "unmanaged node must not overwrite interface to mesh-*");
    assert!(c_wired.signal_dbm.is_none(), "unmanaged node must not inject radio telemetry");
    assert!(
        !clients.iter().any(|c| c.mac == "aa:bb:cc:dd:ee:11"),
        "unmanaged node must not synthesize phantom entries"
    );

    // 3. P2-5: `/api/wireless/roaming` and `/api/wireless/mesh` return identical RSSI thresholds
    //    both when `usteer` has explicit RSSI fields and when it does not.
    let _ = fs::remove_file(sys.join("etc/config/zte_roam"));
    let _ = fs::remove_file(sys.join("etc/config/zte_mesh"));
    fs::write(
        sys.join("etc/config/usteer"),
        "config usteer 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-61'\n\toption roam_rssi_threshold '-61'\n\toption roam_rssi_2g '-68'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-74'\n\toption roam_rssi_threshold '-74'\n\toption roam_rssi_2g '-79'\n",
    )
    .unwrap();
    let mesh_u1 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_u1 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_u1.contains(r#""roam_rssi_5g":-74"#)
            && mesh_u1.contains(r#""roam_rssi_threshold":-74"#)
            && mesh_u1.contains(r#""roam_rssi_2g":-79"#),
        "{mesh_u1}"
    );
    assert!(
        roam_u1.contains(r#""roam_rssi_5g":"-74""#)
            && roam_u1.contains(r#""roam_rssi_threshold":"-74""#)
            && roam_u1.contains(r#""roam_rssi_2g":"-79""#),
        "usteer explicit RSSI must not diverge roaming GET from mesh GET: {roam_u1}"
    );
    let _ = fs::remove_file(sys.join("etc/config/zmesh"));
    let mesh_u2 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_u2 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_u2.contains(r#""roam_rssi_5g":-72"#) && mesh_u2.contains(r#""roam_rssi_2g":-78"#),
        "{mesh_u2}"
    );
    assert!(
        roam_u2.contains(r#""roam_rssi_5g":"-72""#) && roam_u2.contains(r#""roam_rssi_2g":"-78""#),
        "usteer explicit RSSI without zmesh must still match mesh GET defaults: {roam_u2}"
    );
    fs::write(
        sys.join("etc/config/usteer"),
        "config usteer 'global'\n\toption enabled '1'\n",
    )
    .unwrap();
    fs::write(
        sys.join("etc/config/zmesh"),
        "config zmesh 'global'\n\toption enabled '1'\n\toption roam_rssi_5g '-73'\n\toption roam_rssi_2g '-77'\n",
    )
    .unwrap();
    let mesh_u3 = resp_body(&handle_wireless_mesh_get(Some(&sys), &board));
    let roam_u3 = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(
        mesh_u3.contains(r#""roam_rssi_5g":-73"#) && mesh_u3.contains(r#""roam_rssi_2g":-77"#),
        "{mesh_u3}"
    );
    assert!(
        roam_u3.contains(r#""roam_rssi_5g":"-73""#) && roam_u3.contains(r#""roam_rssi_2g":"-77""#),
        "{roam_u3}"
    );

    // 4. P1-E: legacy `balanced` mode resolves strict_mask=0 / strict_q0=false matching policy.rs.
    let _ = fs::remove_file(tx.join("qos_state.tsv"));
    fs::write(
        sys.join("etc/config/sqm-npu"),
        "config wan 'wan'\n\toption enabled '1'\n\toption profile 'balanced'\n\toption strict_q0 '1'\n\toption strict_mask '3'\n",
    )
    .unwrap();
    let q_bal = resp_body(&handle_traffic_qos_get(Some(&sys), &tx, &board));
    assert!(
        q_bal.contains(r#""strict_mask":0"#)
            && q_bal.contains(r#""strict_q0":false"#)
            && !q_bal.contains(r#""mode":"strict_priority""#),
        "balanced mode must report strict_mask=0 and all queues wrr: {q_bal}"
    );

    let _ = fs::remove_dir_all(&dir);
}


#[test]
fn wave4_final_audit_2a_2b_saecompat_regressions() {
    let dir = std::env::temp_dir().join(format!("ferro_w4_final_{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let sys = dir.join("sysroot");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    for p in ["lan1", "lan2", "lan3", "lan4", "eth1", "fttr0", "fttr1", "mini-olt", "virt0"] {
        fs::create_dir_all(sys.join(format!("sys/class/net/{p}"))).unwrap();
    }
    // Mark virt0 as a kernel virtual interface under /sys/devices/virtual/net/virt0.
    fs::create_dir_all(sys.join("sys/devices/virtual/net/virt0")).unwrap();
    let net_path = sys.join("etc/config/network");
    let orig_net = "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'
\tlist ports 'fttr0'
\toption vlan_filtering '1'

config bridge-vlan
\toption device 'br-lan'
\toption vlan '10'
\tlist ports 'lan1:u*'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
\toption ipaddr '192.168.10.1'

config interface 'wan'
\toption device 'eth1'
\toption proto 'dhcp'

config interface 'wan2'
\toption device 'lan2'
\toption proto 'pppoe'
";
    fs::write(&net_path, orig_net).unwrap();
    let board = BoardCapabilities::unknown_board();

    // apply_network_doc_atomic rejects invalid rendered UCI without overwriting disk.
    let bad_rendered = "config interface 'wan'\n\toption proto 'dhcp'\n";
    assert!(apply_network_doc_atomic(Some(&sys), &net_path, orig_net, bad_rendered, false, None).is_err());
    assert_eq!(fs::read_to_string(&net_path).unwrap(), orig_net);

    // virt0 excluded by virtual sysfs, wan2 port (lan2) occupied,
    // and br-lan.10 missing bridge-vlan 10 rejected with 409 BR_LAN_NO_WIRED_PORT.
    let parsed_net = crate::wan_mode::UciDocument::parse_strict(orig_net).unwrap();
    assert!(!is_wired_lan_port(&parsed_net, Some(&sys), "br-lan", "virt0", true));
    assert!(is_active_eth_wan_port(&parsed_net, "eth1"));
    assert!(is_active_eth_wan_port(&parsed_net, "lan2"));
    assert!(!is_wired_lan_port(&parsed_net, Some(&sys), "br-lan", "lan2", true));
    let missing_vid = crate::wan_mode::UciDocument::parse_strict(
        "\
config device
\toption name 'br-lan'
\toption type 'bridge'
\tlist ports 'lan1'

config interface 'lan'
\toption device 'br-lan.10'
\toption proto 'static'
",
    )
    .unwrap();
    let vid_err = validate_mgmt_bridge_candidate(&missing_vid, Some(&sys)).unwrap_err();
    assert_eq!(vid_err.0, 409);
    assert_eq!(vid_err.1, "BR_LAN_NO_WIRED_PORT", "{vid_err:?}");

    // P1-11: br-lan can preserve existing fttr0, but MUST reject adding fttr1 or mini-olt.
    let add_fttr1 = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","fttr0","fttr1"]}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-11-fttr1",
    );
    assert_eq!(add_fttr1.status, 409, "{}", resp_body(&add_fttr1));
    assert!(resp_body(&add_fttr1).contains("PROTECTED_PORT"));

    let add_olt = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","fttr0","mini-olt"]}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-11-olt",
    );
    assert_eq!(add_olt.status, 409, "{}", resp_body(&add_olt));
    assert!(resp_body(&add_olt).contains("PROTECTED_PORT"));

    let keep_fttr0 = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"save_device","name":"br-lan","ports":["lan1","fttr0","lan3"]}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-11-keep",
    );
    assert_eq!(keep_fttr0.status, 200, "{}", resp_body(&keep_fttr0));

    // P1-12: unprotected `stop lan` MUST be rejected with 409 PROTECTED_MGMT_IFACE.
    let stop_lan = handle_wan_interfaces_set_with_sysroot(
        &make_req(r#"{"action":"stop","name":"lan"}"#),
        Some(&sys),
        &tx,
        &board,
        "p1-12-stop-lan",
    );
    assert_eq!(stop_lan.status, 409, "{}", resp_body(&stop_lan));
    assert!(resp_body(&stop_lan).contains("PROTECTED_MGMT_IFACE"));

    // P0-07 & P1-10: unresolved section ref returns None; excluded primary AP names match tokenized rules.
    let w_path = sys.join("etc/config/wireless");
    fs::write(
        &w_path,
        "\
config wifi-device 'radio0'
\toption band '2g'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption band '5g'
\toption htmode 'EHT160'

config wifi-iface 'zte_wifi7_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'MainMLO'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Normal2G'
",
    )
    .unwrap();
    let w_uci = parse_uci_file(&w_path);
    assert_eq!(resolve_wifi_iface_in_uci(&w_uci, Some("nonexistent_sec"), None), None);
    assert_eq!(resolve_wifi_iface_in_uci(&w_uci, Some("@wifi-iface[99]"), None), None);
    assert!(resolve_wifi_iface_in_uci(&w_uci, Some("zte_wifi7_mlo"), None).is_some());
    for excluded in ["iot_main", "extra_lan", "home_guest", "main_bh", "zmesh_ext1_radio0"] {
        assert!(is_excluded_primary_ap_name(excluded), "{excluded} must be excluded");
    }
    assert!(!is_excluded_primary_ap_name("default_radio0"));

    // P1-N05: pending=true rejects empty/missing operation_id or invalid op_target.
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"operation_id":"","op_target":"enable"}}"#
    )
    .is_err());
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"op_target":"enable"}}"#
    )
    .is_err());
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-1","op_target":"invalid"}}"#
    )
    .is_err());
    assert!(classify_set_mlo_reply(
        r#"{"ok":true,"mlo":{"pending":true,"operation_id":"op-1","op_target":"disable"}}"#
    )
    .is_ok());

    // P1-S02: save_mlo_unified rejects HE20/VHT80, >32B SSID, and >63B key.
    let r_he = handle_wireless_state_post(
        "radios",
        &make_req(r#"{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","radios":{"radio0":{"htmode":"HE20"},"radio1":{"htmode":"VHT80"}}}"#),
        &tx,
        &board,
        "s02-he-vht",
    );
    assert_eq!(r_he.status, 400, "{}", resp_body(&r_he));
    assert!(resp_body(&r_he).contains("VALIDATION_ERROR"));

    let long_key = "a".repeat(64);
    let r_key = handle_wireless_state_post(
        "radios",
        &make_req(&format!(
            r#"{{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","key":"{long_key}","radios":{{"radio0":{{"htmode":"EHT40"}},"radio1":{{"htmode":"EHT80"}}}}}}"#
        )),
        &tx,
        &board,
        "s02-long-key",
    );
    assert_eq!(r_key.status, 400, "{}", resp_body(&r_key));

    let long_ssid = "S".repeat(33);
    let r_ssid = handle_wireless_state_post(
        "radios",
        &make_req(&format!(
            r#"{{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"{long_ssid}","radios":{{"radio0":{{"htmode":"EHT40"}},"radio1":{{"htmode":"EHT80"}}}}}}"#
        )),
        &tx,
        &board,
        "s02-long-ssid",
    );
    assert_eq!(r_ssid.status, 400, "{}", resp_body(&r_ssid));

    let ok_patches = parse_and_validate_radio_patches(
        r#"{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","key":"ValidPass123","radios":{"radio0":{"htmode":"EHT40"},"radio1":{"htmode":"EHT160"}}}"#,
        Some(&w_uci),
    )
    .unwrap();
    assert!(validate_mlo_unified_constraints(
        r#"{"action":"save_mlo_unified","encryption":"sae-compat","ssid":"Ferro7","key":"ValidPass123"}"#,
        &ok_patches,
        Some(&w_uci),
    )
    .is_ok());

    // P1-S03: roaming MUST reject explicit ieee80211r=true under managed MLO with 409 MLO_CONFLICT,
    //         and planner MUST never emit ieee80211r=1.
    let roam_err = check_roaming_mlo_conflict(r#"{"ieee80211r":true}"#, &w_uci).unwrap_err();
    assert_eq!(roam_err.0, 409);
    assert_eq!(roam_err.1, "MLO_CONFLICT", "{roam_err:?}");
    let roam_plan = plan_wireless_roaming_uci_ops(
        r#"{"ieee80211r":true,"ieee80211k":true}"#,
        &w_uci,
        true,
        true,
    );
    assert!(
        !roam_plan.ops.iter().any(|op| matches!(
            op,
            WirelessUciOp::Set(k, v)
                if (k.ends_with("ieee80211r") || k.ends_with("roam_11r")) && v == "1"
        )),
        "must never enable 11r under managed MLO: {:?}",
        roam_plan.ops
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn codex_2b_radio_mlo_guards_strict_wifi_device_and_paused_mld_targets() {
    let dir = temp_dir("codex_2b_radios_mlo");
    fs::create_dir_all(dir.join("etc/config")).unwrap();
    let w_path = dir.join("etc/config/wireless");
    fs::write(
        &w_path,
        "\
config wifi-device 'radio0'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT40'

config wifi-device 'radio1'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'

config wifi-device 'radio2'
\toption band '5g'
\toption channel '149'
\toption htmode 'EHT80'

config wifi-iface 'zte_wifi7_mlo'
\tlist device 'radio0'
\tlist device 'radio1'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption encryption 'sae'
\toption ssid 'MainMLO'

config wifi-iface 'other_mld'
\tlist device 'radio0'
\tlist device 'radio1'
\toption ifname 'custom-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'ThirdPartyMLO'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'ExtraLAN'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'ExtraLAN'
",
    )
    .unwrap();
    let w_uci = parse_uci_file(&w_path);

    // 2B #1: Under active managed MLO, ordinary save or save_mlo_unified MUST return 409 MLO_CONFLICT
    //        when downgrading an MLO-bound radio off EHT or disabling it individually.
    for body in [
        r#"{"action":"save","name":"radio1","htmode":"HE80"}"#,
        r#"{"action":"save","name":"radio0","disabled":true}"#,
        r#"{"action":"save","name":"radio1","enabled":false}"#,
        r#"{"action":"save_mlo_unified","radios":{"radio0":{"disabled":true},"radio1":{"channel":"36"}}}"#,
        r#"{"action":"save_mlo_unified","radios":{"radio0":{"htmode":"EHT40"},"radio1":{"htmode":"HE80"}}}"#,
    ] {
        let patches = parse_and_validate_radio_patches(body, Some(&w_uci)).unwrap();
        let err = check_mlo_radio_patch_conflicts(&w_uci, &patches).unwrap_err();
        assert_eq!(err.0, 409, "body={body} err={err:?}");
        assert_eq!(err.1, "MLO_CONFLICT", "body={body} err={err:?}");
    }

    // Top-level MLD broadcast pause, keeping EHT, re-enabling, or editing unrelated radio2 stay allowed.
    for body in [
        r#"{"action":"save_mlo_unified","disabled":true,"radios":{"radio0":{"channel":"6"},"radio1":{"channel":"36"}}}"#,
        r#"{"action":"save","name":"radio0","htmode":"EHT40","disabled":false}"#,
        r#"{"action":"save","name":"radio2","htmode":"HE80","disabled":true}"#,
    ] {
        let patches = parse_and_validate_radio_patches(body, Some(&w_uci)).unwrap();
        assert!(
            check_mlo_radio_patch_conflicts(&w_uci, &patches).is_ok(),
            "unexpected conflict for {body}"
        );
    }

    // 2B #2: Radio API MUST reject wifi-iface / third-party MLD sections (400 INVALID_RADIO)
    //        and nonexistent section names (404 RADIO_NOT_FOUND).
    for body in [
        r#"{"action":"save","name":"other_mld","disabled":true}"#,
        r#"{"action":"save","name":"zte_wifi7_mlo","disabled":true}"#,
        r#"{"action":"save_all","radios":{"other_mld":{"disabled":true}}}"#,
        r#"{"action":"save_all","radios":[{"name":"other_mld","disabled":true}]}"#,
    ] {
        let err = parse_and_validate_radio_patches(body, Some(&w_uci)).unwrap_err();
        assert_eq!(err.0, 400, "body={body} err={err:?}");
        assert_eq!(err.1, "INVALID_RADIO", "body={body} err={err:?}");
    }
    let missing_err = parse_and_validate_radio_patches(
        r#"{"action":"save","name":"radio9","disabled":true}"#,
        Some(&w_uci),
    )
    .unwrap_err();
    assert_eq!(missing_err.0, 404, "{missing_err:?}");
    assert_eq!(missing_err.1, "RADIO_NOT_FOUND", "{missing_err:?}");

    // 2B #11: Temporarily paused managed MLD (`disabled='1'`) MUST still be guarded by 2B #1
    //         and recognized by `resolve_primary_wifi_targets` (never falling back to ExtraLAN).
    let paused_w_uci_raw = fs::read_to_string(&w_path).unwrap().replace(
        "\toption ssid 'MainMLO'\n",
        "\toption ssid 'MainMLO'\n\toption disabled '1'\n",
    );
    fs::write(&w_path, paused_w_uci_raw).unwrap();
    let paused_uci = parse_uci_file(&w_path);
    let paused_patch = parse_and_validate_radio_patches(
        r#"{"action":"save","name":"radio0","disabled":true}"#,
        Some(&paused_uci),
    )
    .unwrap();
    assert_eq!(
        check_mlo_radio_patch_conflicts(&paused_uci, &paused_patch)
            .unwrap_err()
            .1,
        "MLO_CONFLICT"
    );
    let targets = resolve_primary_wifi_targets(&paused_uci, "radio1", "radio0").unwrap();
    assert!(targets.is_mlo, "paused managed MLD must stay selected: {targets:?}");
    assert_eq!(
        targets.ap_refs,
        vec![("wireless.zte_wifi7_mlo".to_string(), "sae".to_string())]
    );
    assert_eq!(targets.radio_names, vec!["radio0".to_string(), "radio1".to_string()]);
    assert_eq!(targets.default_encryption, "sae");

    // Non-MLO fallback remains intact when no managed MLD exists.
    let non_mlo_uci: Vec<UciSection> = paused_uci
        .into_iter()
        .filter(|s| s.name != "zte_wifi7_mlo" && s.name != "other_mld")
        .collect();
    assert!(
        check_mlo_radio_patch_conflicts(&non_mlo_uci, &paused_patch).is_ok(),
        "non-MLO router may disable radio0 freely"
    );
    let non_mlo_targets = resolve_primary_wifi_targets(&non_mlo_uci, "radio1", "radio0").unwrap();
    assert!(!non_mlo_targets.is_mlo);
    assert_eq!(non_mlo_targets.default_encryption, "sae-mixed");
    assert_eq!(
        non_mlo_targets.ap_refs,
        vec![
            ("wireless.default_radio1".to_string(), String::new()),
            ("wireless.default_radio0".to_string(), String::new()),
        ]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wireless_country_5g_nl80211_ack_seq_and_roaming_11r_rules() {
    // 1. Country-aware 5G fallback & channel restrictions
    assert_eq!(resolve_and_validate_radio_channel("5g", "EHT80", "JP", "auto").unwrap(), "36");
    assert!(resolve_and_validate_radio_channel("5g", "EHT80", "CN", "100").is_err());
    assert!(resolve_and_validate_radio_channel("5g", "EHT80", "JP", "149").is_err());

    // 2. nl80211 seq check, NLMSG_ERROR(0) ACK must not terminate before NLMSG_DONE, NLM_F_DUMP_INTR skipped
    let put_attr = |dst: &mut Vec<u8>, ty: u16, val: &[u8]| {
        let len = (4 + val.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(val);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    };
    let push_msg = |dst: &mut Vec<u8>, ty: u16, flags: u16, seq: u32, payload: &[u8]| {
        let total = (16 + payload.len()) as u32;
        dst.extend_from_slice(&total.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(&flags.to_ne_bytes());
        dst.extend_from_slice(&seq.to_ne_bytes());
        dst.extend_from_slice(&0u32.to_ne_bytes());
        dst.extend_from_slice(payload);
    };
    let mut nested = Vec::new();
    put_attr(&mut nested, 1, &5180u32.to_ne_bytes());
    put_attr(&mut nested, 2, &[(-88i8) as u8]);
    put_attr(&mut nested, 3, &[]);
    let mut surv_payload = vec![51u8, 1, 0, 0];
    put_attr(&mut surv_payload, 84, &nested);

    let mut stream = Vec::new();
    push_msg(&mut stream, 2, 0, 2, &0i32.to_ne_bytes()); // NLMSG_ERROR err=0 ACK
    push_msg(&mut stream, 28, 0, 99, &surv_payload); // wrong seq
    push_msg(&mut stream, 28, 0x0010, 2, &surv_payload); // NLM_F_DUMP_INTR
    let mut iu = None;
    let mut any = None;
    assert!(!parse_nl80211_survey_metrics_seq(&stream, "5g", 2, None, &mut iu, &mut any));
    assert!(iu.is_none() && any.is_none());

    let mut tail = Vec::new();
    push_msg(&mut tail, 28, 0, 2, &surv_payload); // valid seq=2
    push_msg(&mut tail, 3, 0, 2, &[]); // NLMSG_DONE
    assert!(parse_nl80211_survey_metrics_seq(&tail, "5g", 2, None, &mut iu, &mut any));
    assert_eq!(iu.unwrap().noise_dbm, Some(-88));

    // Without IN_USE, CH36 must not be relabeled as CH44; accept an exact match later.
    let mut fallback = None;
    for freq in [5180u32, 5220] {
        let mut attrs = Vec::new();
        put_attr(&mut attrs, 1, &freq.to_ne_bytes());
        put_attr(&mut attrs, 2, &[(-85i8) as u8]);
        let mut payload = vec![51u8, 1, 0, 0];
        put_attr(&mut payload, 84, &attrs);
        let mut frame = Vec::new();
        push_msg(&mut frame, 28, 0, 2, &payload);
        parse_nl80211_survey_metrics_seq(&frame, "5g", 2, Some(5220), &mut None, &mut fallback);
        assert_eq!(fallback.as_ref().and_then(|s| s.freq_mhz), (freq == 5220).then_some(freq));
    }

    // 3. Roaming 11r enable skips open/owe/guest, sets ft_over_ds=0 and ft_psk_generate_local appropriately,
    //    and preserves roam_11r='auto' when roam_11r_mode='auto'.
    let mut w = Vec::new();
    for (name, enc, net, iso) in [
        ("ap_sae", "sae-mixed", "lan", "0"),
        ("ap_psk", "psk2", "lan", "0"),
        ("ap_open", "none", "lan", "0"),
        ("ap_owe", "owe", "lan", "0"),
        ("ap_guest", "psk2", "guest", "1"),
    ] {
        let mut s = UciSection {
            stype: "wifi-iface".to_string(),
            name: name.to_string(),
            ..Default::default()
        };
        s.options.insert("mode".to_string(), "ap".to_string());
        s.options.insert("encryption".to_string(), enc.to_string());
        s.options.insert("network".to_string(), net.to_string());
        s.options.insert("isolate".to_string(), iso.to_string());
        w.push(s);
    }
    let p_en = plan_wireless_roaming_uci_ops(
        r#"{"enabled":true,"ieee80211r":true,"roam_rssi_5g":-70,"roam_rssi_2g":-78}"#,
        &w,
        true,
        false,
    );
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_sae.ieee80211r".into(), "1".into())));
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_sae.ft_over_ds".into(), "0".into())));
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_sae.ft_psk_generate_local".into(), "0".into())));
    assert!(p_en.ops.contains(&WirelessUciOp::Set("wireless.ap_psk.ft_psk_generate_local".into(), "1".into())));
    assert!(!p_en.ops.iter().any(|op| matches!(op, WirelessUciOp::Set(k, _) if k.contains("ap_open") || k.contains("ap_owe") || k.contains("ap_guest"))));
    assert!(!p_en.ops.contains(&WirelessUciOp::Set("zte_roam.global.roam_rssi_2g".into(), "-78".into())));

    let p_auto = plan_wireless_roaming_uci_ops(
        r#"{"enabled":true,"roam_11r_mode":"auto","roam_rssi_5g":-70,"roam_rssi_2g":-78}"#,
        &w,
        true,
        false,
    );
    assert!(p_auto.ops.contains(&WirelessUciOp::DeleteQuiet("zte_roam.global.ieee80211r".into())));
    assert!(p_auto.ops.contains(&WirelessUciOp::Set("zmesh.global.roam_11r".into(), "auto".into())));
}

#[test]
fn wave3_wireless_radios_mlo_ssids_roaming_mru_tx_and_schema_rejection() {
    let sr = temp_dir("w3-wireless");
    let tx_dir = sr.join("tx_state");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(sr.join("etc/modules.d")).unwrap();
    fs::create_dir_all(sr.join("proc/device-tree")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    fs::write(
        sr.join("proc/device-tree/compatible"),
        b"zte,g100s-17n3\0zte,zx279133\0",
    )
    .unwrap();
    let board = BoardCapabilities::detect(Some(&sr));

    let base_wireless = concat!(
        "config wifi-device 'radio0'\n",
        "\toption type 'mac80211'\n",
        "\toption band '2g'\n",
        "\toption channel '6'\n",
        "\toption htmode 'EHT40'\n",
        "\toption country 'CN'\n\n",
        "config wifi-device 'radio1'\n",
        "\toption type 'mac80211'\n",
        "\toption band '5g'\n",
        "\toption channel '36'\n",
        "\toption htmode 'EHT160'\n",
        "\toption country 'CN'\n\n",
        "config wifi-iface 'default_radio0'\n",
        "\toption device 'radio0'\n",
        "\toption mode 'ap'\n",
        "\toption network 'lan'\n",
        "\toption ssid 'Ferro-2G'\n",
        "\toption encryption 'sae-mixed'\n",
        "\toption key 'FerroPass1234'\n\n",
        "config wifi-iface 'default_radio1'\n",
        "\toption device 'radio1'\n",
        "\toption mode 'ap'\n",
        "\toption network 'lan'\n",
        "\toption ssid 'Ferro-5G'\n",
        "\toption encryption 'sae-mixed'\n",
        "\toption key 'FerroPass1234'\n\n",
        "config wifi-iface 'guest_ap'\n",
        "\toption device 'radio0'\n",
        "\toption mode 'ap'\n",
        "\toption network 'guest'\n",
        "\toption isolate '1'\n",
        "\toption ssid 'Ferro-Guest'\n",
        "\toption encryption 'psk2'\n",
        "\toption key 'GuestPass1234'\n",
    );
    let base_roam = "config roam 'global'\n\toption enabled '1'\n\toption ieee80211r '0'\n\toption roam_rssi_5g '-72'\n";
    let base_zmesh = "config zmesh 'global'\n\toption enabled '1'\n\toption roam_11r '0'\n\toption roam_rssi_threshold '-72'\n";
    fs::write(sr.join("etc/config/wireless"), base_wireless).unwrap();
    fs::write(sr.join("etc/config/zte_roam"), base_roam).unwrap();
    fs::write(sr.join("etc/config/zmesh"), base_zmesh).unwrap();
    fs::write(sr.join("etc/modules.d/mt7996e"), "mt7996e zte_mru=0\n").unwrap();

    // 1. Pre-commit schema rejection on radios (`channel=100` invalid for CN 5G): 0 disk writes!
    let bad_radio = make_req(r#"{"action":"save","name":"radio1","channel":"100","htmode":"EHT160"}"#);
    let bad_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &bad_radio,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-radio-bad",
    );
    assert_eq!(bad_resp.status, 400, "body={}", resp_body(&bad_resp));
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), base_wireless);
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());

    // 2. Radios Class A commit_timed_tx + rollback restores /etc/config/wireless byte-for-byte
    let ok_radio = make_req(r#"{"action":"save","name":"radio1","channel":"149","htmode":"EHT80"}"#);
    let ok_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &ok_radio,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-radio-ok",
    );
    assert_eq!(ok_resp.status, 200, "body={}", resp_body(&ok_resp));
    let ok_body = resp_body(&ok_resp);
    assert!(ok_body.contains("\"tx_id\":\"tx-"), "body={ok_body}");
    assert!(ok_body.contains("\"tx\":{\"id\":\"tx-"), "body={ok_body}");
    assert!(ok_body.contains("\"domain\":\"wireless_core\""), "body={ok_body}");
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("option channel '149'"));
    let tx_id = crate::http::extract_json_string(&ok_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sr), Some(&tx_id), None).unwrap();
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), base_wireless);

    // 3. set_mru -> Class B apply_sync_bundle (zero 90s tx manifest!)
    let mru_req = make_req(r#"{"action":"set_mru","enabled":true}"#);
    let mru_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &mru_req,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-mru",
    );
    assert_eq!(mru_resp.status, 200, "body={}", resp_body(&mru_resp));
    assert!(!resp_body(&mru_resp).contains("\"tx_id\""));
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(fs::read_to_string(sr.join("etc/modules.d/mt7996e")).unwrap().contains("zte_mru=1"));

    // 4. SSIDs: guest create/save/delete -> Class B (no 90s tx); primary/lan save & delete -> Class A!
    let guest_save = make_req(
        r#"{"action":"save","name":"guest_ap","ssid":"Ferro-Guest-2","encryption":"psk2","key":"GuestPass9999"}"#,
    );
    let gs_resp = handle_wireless_state_post_with_sysroot(
        "ssids",
        &guest_save,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-ssid-guest",
    );
    assert_eq!(gs_resp.status, 200, "body={}", resp_body(&gs_resp));
    assert!(!resp_body(&gs_resp).contains("\"tx_id\""), "guest save must be Class B");
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("Ferro-Guest-2"));

    let pri_save = make_req(
        r#"{"action":"save","name":"default_radio1","ssid":"Ferro-5G-New","encryption":"sae-mixed","key":"NewPass12345"}"#,
    );
    let ps_resp = handle_wireless_state_post_with_sysroot(
        "ssids",
        &pri_save,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-ssid-pri",
    );
    assert_eq!(ps_resp.status, 200, "body={}", resp_body(&ps_resp));
    let ps_body = resp_body(&ps_resp);
    assert!(ps_body.contains("\"tx_id\":\"tx-"), "primary SSID save must be Class A: {ps_body}");
    let ps_tx = crate::http::extract_json_string(&ps_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sr), Some(&ps_tx), None).unwrap();
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("Ferro-5G'"));

    // 5. Roaming: RSSI-only (wireless_changed=false) -> Class B; 11r/11k/11v (wireless_changed=true) -> Class A multi-file bundle!
    let rssi_req = make_req(r#"{"roam_rssi_5g":-75,"roam_rssi_2g":-80}"#);
    let rssi_resp = handle_wireless_state_post_with_sysroot(
        "roaming",
        &rssi_req,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-roam-rssi",
    );
    assert_eq!(rssi_resp.status, 200, "body={}", resp_body(&rssi_resp));
    assert!(!resp_body(&rssi_resp).contains("\"tx_id\""), "RSSI-only must be Class B");
    assert!(!sr.join("tmp/ferro-net-tx/manifest.json").exists());
    assert!(fs::read_to_string(sr.join("etc/config/zte_roam")).unwrap().contains("'-75'"));

    let before_roam = fs::read_to_string(sr.join("etc/config/zte_roam")).unwrap();
    let before_zmesh = fs::read_to_string(sr.join("etc/config/zmesh")).unwrap();
    let before_wireless = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
    let r11_req = make_req(r#"{"enabled":true,"ieee80211r":true,"ieee80211k":true,"bss_transition":true}"#);
    let r11_resp = handle_wireless_state_post_with_sysroot(
        "roaming",
        &r11_req,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-roam-11r",
    );
    assert_eq!(r11_resp.status, 200, "body={}", resp_body(&r11_resp));
    let r11_body = resp_body(&r11_resp);
    assert!(r11_body.contains("\"tx_id\":\"tx-"), "11r roam must be Class A: {r11_body}");
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("option ieee80211r '1'"));
    assert!(fs::read_to_string(sr.join("etc/config/zte_roam")).unwrap().contains("option ieee80211r '1'"));
    assert!(fs::read_to_string(sr.join("etc/config/zmesh")).unwrap().contains("option roam_11r '1'"));

    // Confirm 11r, then verify MLO enable without disable_80211r is rejected pre-commit (409 MLO_11R_CONFLICT, 0 disk writes)
    let r11_tx = crate::http::extract_json_string(&r11_body, "tx_id").unwrap();
    crate::infra::tx::confirm_tx(Some(&sr), Some(&r11_tx), None).unwrap();
    let w_with_11r = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();

    let mlo_conflict = make_req(r#"{"action":"set_mlo","enabled":true}"#);
    let mc_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &mlo_conflict,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-mlo-conflict",
    );
    assert_eq!(mc_resp.status, 409, "body={}", resp_body(&mc_resp));
    assert!(resp_body(&mc_resp).contains("MLO_11R_CONFLICT"));
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), w_with_11r);

    // 6. set_mlo with disable_80211r=true -> Class A commit_timed_tx bundling wireless + zte_roam + zmesh, rollback restores all!
    let mlo_ok = make_req(r#"{"action":"set_mlo","enabled":true,"disable_80211r":true}"#);
    let mok_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &mlo_ok,
        Some(&sr),
        &tx_dir,
        &board,
        "w3-mlo-ok",
    );
    assert_eq!(mok_resp.status, 200, "body={}", resp_body(&mok_resp));
    let mok_body = resp_body(&mok_resp);
    assert!(mok_body.contains("\"tx_id\":\"tx-"), "body={mok_body}");
    assert!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap().contains("config wifi-iface 'zte_wifi7_mlo'"));
    let mok_tx = crate::http::extract_json_string(&mok_body, "tx_id").unwrap();
    crate::infra::tx::rollback_tx(Some(&sr), Some(&mok_tx), None).unwrap();
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), w_with_11r);
    let _ = (before_roam, before_zmesh, before_wireless);
    let _ = fs::remove_dir_all(&sr);
}

#[test]
fn issue56_roaming_profile_zmesh_sync_no_11r_race_and_ft_status() {
    let dir = temp_dir("issue56_roaming");
    let sys = dir.join("sys");
    let tx = dir.join("tx");
    fs::create_dir_all(sys.join("etc/config")).unwrap();
    fs::create_dir_all(sys.join("var/run/zmesh")).unwrap();
    fs::create_dir_all(&tx).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    let base_wireless = concat!(
        "config wifi-device 'radio0'\n\toption band '2g'\n\toption disabled '0'\n\n",
        "config wifi-device 'radio1'\n\toption band '5g'\n\toption disabled '0'\n\n",
        "config wifi-iface 'zmesh_ap_radio0'\n\toption device 'radio0'\n\toption mode 'ap'\n",
        "\toption network 'lan'\n\toption ssid 'Home56'\n\toption encryption 'sae-mixed'\n",
        "\toption key 'HomePass1234'\n\toption ieee80211r '0'\n\toption disabled '0'\n\n",
        "config wifi-iface 'zmesh_ap_radio1'\n\toption device 'radio1'\n\toption mode 'ap'\n",
        "\toption network 'lan'\n\toption ssid 'Home56'\n\toption encryption 'sae-mixed'\n",
        "\toption key 'HomePass1234'\n\toption ieee80211r '0'\n\toption disabled '0'\n",
    );
    let base_zmesh = concat!(
        "config zmesh 'global'\n",
        "\toption enabled '1'\n",
        "\toption role 'controller'\n",
        "\toption ssid 'Home56'\n",
        "\toption encryption 'sae-mixed'\n",
        "\toption roam_11r 'auto'\n",
        "\toption roam_rssi_5g '-72'\n",
        "\toption roam_rssi_2g '-78'\n",
        "\toption roam_hysteresis '8'\n",
        "\toption roam_cooldown '45'\n",
    );
    fs::write(sys.join("etc/config/wireless"), base_wireless).unwrap();
    fs::write(sys.join("etc/config/zmesh"), base_zmesh).unwrap();
    fs::write(
        sys.join("etc/config/zte_roam"),
        "config roam 'global'\n\toption enabled '1'\n\toption profile 'balanced'\n",
    )
    .unwrap();

    // 1. profile=aggressive + ieee80211r=true under active zmeshd controller:
    //    - maps aggressive -> zmesh.global.roam_hysteresis='4' & roam_cooldown='15'
    //    - does NOT directly mutate wireless.zmesh_ap_radio0/1.ieee80211r (owned by zmeshd sync-local-wifi)
    let r_agg = handle_wireless_state_post_with_sysroot(
        "roaming",
        &make_req(r#"{"enabled":true,"profile":"aggressive","ieee80211k":true,"bss_transition":true,"ieee80211r":true,"roam_rssi_5g":-66,"roam_rssi_2g":-72}"#),
        Some(&sys),
        &tx,
        &board,
        "i56-agg",
    );
    assert_eq!(r_agg.status, 200, "{}", resp_body(&r_agg));
    let zm_after_agg = fs::read_to_string(sys.join("etc/config/zmesh")).unwrap();
    assert!(zm_after_agg.contains("option roam_hysteresis '4'"), "{zm_after_agg}");
    assert!(zm_after_agg.contains("option roam_cooldown '15'"), "{zm_after_agg}");
    assert!(zm_after_agg.contains("option roam_rssi_5g '-66'"), "{zm_after_agg}");
    assert!(zm_after_agg.contains("option roam_rssi_2g '-72'"), "{zm_after_agg}");
    assert!(zm_after_agg.contains("option roam_11r '1'"), "{zm_after_agg}");
    let w_after_agg = fs::read_to_string(sys.join("etc/config/wireless")).unwrap();
    assert!(!w_after_agg.contains("option ieee80211r '1'"), "zmeshd must own zmesh_ap_* 11r: {w_after_agg}");

    // Confirm tx if any before next profile check
    if let Some(tx_id) = crate::http::extract_json_string(&resp_body(&r_agg), "tx_id") {
        crate::infra::tx::confirm_tx(Some(&sys), Some(&tx_id), None).unwrap();
    }

    // 2. balanced -> hyst=6, cooldown=30; conservative -> hyst=10, cooldown=60
    let r_bal = handle_wireless_state_post_with_sysroot(
        "roaming",
        &make_req(r#"{"profile":"balanced","roam_rssi_5g":-72,"roam_rssi_2g":-78}"#),
        Some(&sys),
        &tx,
        &board,
        "i56-bal",
    );
    assert_eq!(r_bal.status, 200, "{}", resp_body(&r_bal));
    let zm_bal = fs::read_to_string(sys.join("etc/config/zmesh")).unwrap();
    assert!(zm_bal.contains("option roam_hysteresis '6'"), "{zm_bal}");
    assert!(zm_bal.contains("option roam_cooldown '30'"), "{zm_bal}");

    let r_con = handle_wireless_state_post_with_sysroot(
        "roaming",
        &make_req(r#"{"profile":"conservative","roam_rssi_5g":-78,"roam_rssi_2g":-82}"#),
        Some(&sys),
        &tx,
        &board,
        "i56-con",
    );
    assert_eq!(r_con.status, 200, "{}", resp_body(&r_con));
    let zm_con = fs::read_to_string(sys.join("etc/config/zmesh")).unwrap();
    assert!(zm_con.contains("option roam_hysteresis '10'"), "{zm_con}");
    assert!(zm_con.contains("option roam_cooldown '60'"), "{zm_con}");

    // 3. GET /api/wireless/roaming exposes effective_11r, zte_ft, and ft_block_reason from ft_runtime.json
    fs::write(
        sys.join("var/run/zmesh/ft_runtime.json"),
        "{\"effective_11r\":false,\"roam_11r_mode\":\"1\",\"mdid\":\"5a4d\",\"zte_ft\":true,\"has_hetero_nodes\":true,\"ft_block_reason\":\"forced_on_zte_no_sae\"}\n",
    )
    .unwrap();
    let get_sae = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(get_sae.contains(r#""effective_11r":false"#), "{get_sae}");
    assert!(get_sae.contains(r#""zte_ft":false"#), "{get_sae}");
    assert!(get_sae.contains(r#""ft_block_reason":"forced_on_zte_no_sae""#), "{get_sae}");

    fs::write(
        sys.join("var/run/zmesh/ft_runtime.json"),
        "{\"effective_11r\":true,\"roam_11r_mode\":\"1\",\"mdid\":\"5254\",\"zte_ft\":true,\"has_hetero_nodes\":true,\"ft_block_reason\":\"forced_on_zte\"}\n",
    )
    .unwrap();
    let get_psk = resp_body(&handle_wireless_roaming_get(Some(&sys), &board));
    assert!(get_psk.contains(r#""effective_11r":true"#), "{get_psk}");
    assert!(get_psk.contains(r#""zte_ft":true"#), "{get_psk}");
    assert!(get_psk.contains(r#""ft_block_reason":"forced_on_zte""#), "{get_psk}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v615_mlo_unified_and_ssids_support_four_modes_without_gcmp256_or_sae_ext_key() {
    let dir = temp_dir("v615_mlo_4modes");
    let sr = dir.join("sys");
    let tx_dir = dir.join("tx");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    let board = BoardCapabilities::g100s_17n3();

    // Start with a v6.1.4 managed MLD carrying stale gcmp256='1' & sae_ext_key='1'
    // plus a sibling guest AP also carrying stale gcmp256='1' & sae_ext_key='1'.
    let base_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'FerroMLO'
\toption encryption 'sae'
\toption key 'InitPass1234'
\toption ieee80211w '2'
\toption gcmp256 '1'
\toption sae_ext_key '1'
\toption disabled '0'

config wifi-iface 'guest_ap'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'guest'
\toption ssid 'GuestWiFi'
\toption encryption 'sae-compat'
\toption key 'GuestPass1234'
\toption gcmp256 '1'
\toption sae_ext_key '1'
\toption isolate '1'
\toption disabled '0'
";
    fs::write(sr.join("etc/config/wireless"), base_wireless).unwrap();

    // Helper to confirm timed tx so subsequent mutations start cleanly.
    let confirm_if_tx = |resp: &crate::http::HttpResponse| {
        let body = resp_body(resp);
        if let Some(tx_id) = crate::http::extract_json_string(&body, "tx_id") {
            crate::infra::tx::confirm_tx(Some(&sr), Some(&tx_id), None).unwrap();
        }
    };

    // 1. Cycle all 4 valid modes on save_mlo_unified and assert exact UCI output.
    for (enc, want_11w, key_json, want_key) in [
        ("sae-mixed", "1", r#","key":"InitPass1234""#, Some("InitPass1234")),
        ("sae", "2", r#","key":"InitPass1234""#, Some("InitPass1234")),
        ("sae-compat", "0", r#","key":"InitPass1234""#, Some("InitPass1234")),
        ("owe", "2", "", None),
    ] {
        let req = make_req(&format!(
            r#"{{"action":"save_mlo_unified","ssid":"FerroMLO","encryption":"{enc}"{key_json},"radios":{{"radio0":{{"channel":"6","htmode":"EHT20"}},"radio1":{{"channel":"36","htmode":"EHT160"}}}}}}"#
        ));
        let resp = handle_wireless_state_post_with_sysroot(
            "radios",
            &req,
            Some(&sr),
            &tx_dir,
            &board,
            &format!("v615-uni-{enc}"),
        );
        assert_eq!(resp.status, 200, "{enc}: {}", resp_body(&resp));
        confirm_if_tx(&resp);

        let uci = parse_uci_file(&sr.join("etc/config/wireless"));
        let mlo = uci.iter().find(|s| s.name == "zte_wifi7_mlo").unwrap();
        assert_eq!(mlo.opt("encryption"), Some(enc));
        assert_eq!(mlo.opt("ieee80211w"), Some(want_11w));
        assert_eq!(mlo.opt("gcmp256"), None, "{enc} must delete gcmp256");
        assert_eq!(mlo.opt("sae_ext_key"), None, "{enc} must delete sae_ext_key");
        assert_eq!(mlo.opt("key"), want_key, "{enc} key mismatch");
    }

    // 1b. Direct save_mlo_unified POST omitting "encryption" on an existing encryption='owe' MLD
    //     MUST NOT write `option key` even if "key" is supplied in the JSON payload.
    let owe_omit_enc_req = make_req(
        r#"{"action":"save_mlo_unified","ssid":"FerroMLO-OWE","key":"ShouldNeverStick99","radios":{"radio0":{"channel":"6"},"radio1":{"channel":"36"}}}"#,
    );
    let owe_omit_enc_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &owe_omit_enc_req,
        Some(&sr),
        &tx_dir,
        &board,
        "v615-owe-omit-enc",
    );
    assert_eq!(owe_omit_enc_resp.status, 200, "{}", resp_body(&owe_omit_enc_resp));
    confirm_if_tx(&owe_omit_enc_resp);
    let uci_owe = parse_uci_file(&sr.join("etc/config/wireless"));
    let mlo_owe = uci_owe.iter().find(|s| s.name == "zte_wifi7_mlo").unwrap();
    assert_eq!(mlo_owe.opt("ssid"), Some("FerroMLO-OWE"));
    assert_eq!(mlo_owe.opt("encryption"), Some("owe"));
    assert_eq!(mlo_owe.opt("key"), None, "must never write key onto existing owe MLD");

    // 2. While on passwordless OWE, switching back to sae-mixed WITHOUT key is rejected (400),
    //    while providing a key succeeds and writes sae-mixed + ieee80211w='1' + key.
    let no_key_req = make_req(
        r#"{"action":"save_mlo_unified","ssid":"FerroMLO","encryption":"sae-mixed","radios":{"radio0":{"channel":"6"},"radio1":{"channel":"36"}}}"#,
    );
    let no_key_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &no_key_req,
        Some(&sr),
        &tx_dir,
        &board,
        "v615-owe-to-sae-nokey",
    );
    assert_eq!(no_key_resp.status, 400, "{}", resp_body(&no_key_resp));

    let with_key_req = make_req(
        r#"{"action":"save_mlo_unified","ssid":"FerroMLO","encryption":"sae-mixed","key":"BackToPass99","radios":{"radio0":{"channel":"6"},"radio1":{"channel":"36"}}}"#,
    );
    let with_key_resp = handle_wireless_state_post_with_sysroot(
        "radios",
        &with_key_req,
        Some(&sr),
        &tx_dir,
        &board,
        "v615-owe-to-sae-ok",
    );
    assert_eq!(with_key_resp.status, 200, "{}", resp_body(&with_key_resp));
    confirm_if_tx(&with_key_resp);
    let uci_back = parse_uci_file(&sr.join("etc/config/wireless"));
    let mlo_back = uci_back.iter().find(|s| s.name == "zte_wifi7_mlo").unwrap();
    assert_eq!(mlo_back.opt("encryption"), Some("sae-mixed"));
    assert_eq!(mlo_back.opt("ieee80211w"), Some("1"));
    assert_eq!(mlo_back.opt("key"), Some("BackToPass99"));

    // 3. Reject psk2 / none on save_mlo_unified without mutating disk.
    for bad in ["psk2", "none"] {
        let req = make_req(&format!(
            r#"{{"action":"save_mlo_unified","ssid":"FerroMLO","encryption":"{bad}","key":"BackToPass99","radios":{{"radio0":{{"channel":"6"}},"radio1":{{"channel":"36"}}}}}}"#
        ));
        let resp = handle_wireless_state_post_with_sysroot(
            "radios",
            &req,
            Some(&sr),
            &tx_dir,
            &board,
            &format!("v615-bad-{bad}"),
        );
        assert_eq!(resp.status, 400, "{bad}: {}", resp_body(&resp));
    }

    // 4. ssids save on guest_ap cleans stale gcmp256/sae_ext_key and sets exact ieee80211w + OWE key removal.
    for (enc, want_11w, want_key) in [
        ("sae-compat", Some("0"), Some("GuestPass1234")),
        ("sae-mixed", Some("1"), Some("GuestPass1234")),
        ("sae", Some("2"), Some("GuestPass1234")),
        ("owe", Some("2"), None),
    ] {
        let req = make_req(&format!(
            r#"{{"action":"save","name":"guest_ap","ssid":"GuestWiFi","encryption":"{enc}","key":"GuestPass1234"}}"#
        ));
        let resp = handle_wireless_state_post_with_sysroot(
            "ssids",
            &req,
            Some(&sr),
            &tx_dir,
            &board,
            &format!("v615-ssid-{enc}"),
        );
        assert_eq!(resp.status, 200, "guest {enc}: {}", resp_body(&resp));
        let uci = parse_uci_file(&sr.join("etc/config/wireless"));
        let g = uci.iter().find(|s| s.name == "guest_ap").unwrap();
        assert_eq!(g.opt("encryption"), Some(enc));
        assert_eq!(g.opt("ieee80211w"), want_11w);
        assert_eq!(g.opt("gcmp256"), None, "guest {enc} must delete gcmp256");
        assert_eq!(g.opt("sae_ext_key"), None, "guest {enc} must delete sae_ext_key");
        assert_eq!(g.opt("key"), want_key, "guest {enc} key mismatch");
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn v615_save_band_atomic_tx_noscan_2g_40mhz_and_wifi_mlo_supported() {
    let dir = temp_dir("v615_save_band_noscan");
    let sr = dir.join("sys");
    let tx_dir = dir.join("tx");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    let board_wifi7 = BoardCapabilities::g100s_17n3();
    let board_wifi6 = BoardCapabilities::g7615_132();

    let base_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'
\toption disabled '0'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'
\toption disabled '0'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Home2G'
\toption encryption 'sae-mixed'
\toption key 'Pass2G12345'
\toption gcmp256 '1'
\toption sae_ext_key '1'
\toption disabled '0'

config wifi-iface 'open_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'guest'
\toption ssid 'OpenGuest'
\toption encryption 'none'
\toption disabled '0'
";
    fs::write(sr.join("etc/config/wireless"), base_wireless).unwrap();

    // 0. GET /api/wireless/radios exposes wifi_mlo_supported accurately (true on G100S, false on G7615).
    let get_w7 = resp_body(&handle_wireless_radios_get(Some(&sr), &board_wifi7));
    assert!(get_w7.contains(r#""wifi_mlo_supported":true"#), "{get_w7}");
    let get_w6 = resp_body(&handle_wireless_radios_get(Some(&sr), &board_wifi6));
    assert!(get_w6.contains(r#""wifi_mlo_supported":false"#), "{get_w6}");

    let confirm_tx = |resp: &crate::http::HttpResponse| -> String {
        let body = resp_body(resp);
        let tx_id = crate::http::extract_json_string(&body, "tx_id")
            .unwrap_or_else(|| panic!("expected Class A tx_id in {body}"));
        crate::infra::tx::confirm_tx(Some(&sr), Some(&tx_id), None).unwrap();
        tx_id
    };

    // 1. save_band on radio0 (EHT20 -> EHT40, NO ssid_patch): sets htmode='EHT40' + noscan='1',
    //    leaves default_radio0 untouched, single commit_timed_tx.
    let r_eht40 = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio0","device":"radio0","band":"2g","disabled":false,"enabled":true,"channel":"6","htmode":"EHT40","txpower":"auto","country":"CN"}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "sb-eht40",
    );
    assert_eq!(r_eht40.status, 200, "{}", resp_body(&r_eht40));
    confirm_tx(&r_eht40);
    let uci1 = parse_uci_file(&sr.join("etc/config/wireless"));
    let r0 = uci1.iter().find(|s| s.name == "radio0").unwrap();
    assert_eq!(r0.opt("htmode"), Some("EHT40"));
    assert_eq!(r0.opt("noscan"), Some("1"));
    let ap0 = uci1.iter().find(|s| s.name == "default_radio0").unwrap();
    assert_eq!(ap0.opt("ssid"), Some("Home2G"));
    assert_eq!(ap0.opt("gcmp256"), Some("1"), "untouched AP must stay unchanged without ssid_patch");

    // 2. save_band switching EHT40 -> EHT20 deletes noscan cleanly.
    let r_eht20 = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio0","band":"2g","channel":"6","htmode":"EHT20"}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "sb-eht20",
    );
    assert_eq!(r_eht20.status, 200, "{}", resp_body(&r_eht20));
    confirm_tx(&r_eht20);
    let uci2 = parse_uci_file(&sr.join("etc/config/wireless"));
    let r0_2 = uci2.iter().find(|s| s.name == "radio0").unwrap();
    assert_eq!(r0_2.opt("htmode"), Some("EHT20"));
    assert_eq!(r0_2.opt("noscan"), None, "20MHz must delete noscan");

    // 5G radio EHT40/EHT80 must NEVER set noscan.
    let r_5g = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT40"}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "sb-5g-40",
    );
    assert_eq!(r_5g.status, 200, "{}", resp_body(&r_5g));
    confirm_tx(&r_5g);
    let uci_5g = parse_uci_file(&sr.join("etc/config/wireless"));
    assert_eq!(
        uci_5g.iter().find(|s| s.name == "radio1").unwrap().opt("noscan"),
        None,
        "5G radio must not get 2.4G noscan"
    );

    // 3. save_band with BOTH htmode='EHT40' AND ssid_patch (action='save', even with ssid_patch placed
    //    FIRST in JSON and distinct disabled flags!): atomically updates radio0 + default_radio0 in ONE tx,
    //    clears stale gcmp256/sae_ext_key, sets ieee80211w='2', and rollback restores both!
    let before_save_raw = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
    let r_both_save = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"ssid_patch":{"action":"save","uci_section":"default_radio0","device":"radio0","ssid":"Home2G-Fast","encryption":"sae","key":"NewPass2G99","hidden":true,"disabled":true},"action":"save_band","name":"radio0","band":"2g","channel":"11","htmode":"EHT40","disabled":false}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "sb-both-save",
    );
    assert_eq!(r_both_save.status, 200, "{}", resp_body(&r_both_save));
    let both_body = resp_body(&r_both_save);
    let both_tx = crate::http::extract_json_string(&both_body, "tx_id").unwrap();
    let uci3 = parse_uci_file(&sr.join("etc/config/wireless"));
    let r0_3 = uci3.iter().find(|s| s.name == "radio0").unwrap();
    assert_eq!(r0_3.opt("channel"), Some("11"));
    assert_eq!(r0_3.opt("htmode"), Some("EHT40"));
    assert_eq!(r0_3.opt("noscan"), Some("1"));
    assert_eq!(r0_3.opt("disabled"), Some("0"), "radio0 disabled must NOT collide with ssid_patch.disabled");
    let ap0_3 = uci3.iter().find(|s| s.name == "default_radio0").unwrap();
    assert_eq!(ap0_3.opt("ssid"), Some("Home2G-Fast"));
    assert_eq!(ap0_3.opt("encryption"), Some("sae"));
    assert_eq!(ap0_3.opt("ieee80211w"), Some("2"));
    assert_eq!(ap0_3.opt("key"), Some("NewPass2G99"));
    assert_eq!(ap0_3.opt("hidden"), Some("1"));
    assert_eq!(ap0_3.opt("disabled"), Some("1"));
    assert_eq!(ap0_3.opt("gcmp256"), None);
    assert_eq!(ap0_3.opt("sae_ext_key"), None);

    // Single atomic rollback restores BOTH radio0 AND default_radio0 byte-for-byte!
    crate::infra::tx::rollback_tx(Some(&sr), Some(&both_tx), None).unwrap();
    assert_eq!(fs::read_to_string(sr.join("etc/config/wireless")).unwrap(), before_save_raw);

    // 4. save_band with htmode='HT40+' + ssid_patch (action='create') creates AP & sets noscan='1' in ONE tx.
    let r_both_create = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio0","band":"2g","channel":"1","htmode":"HT40+","ssid_patch":{"action":"create","name":"iot_2g","ssid":"IoT-40MHz","encryption":"sae-mixed","key":"IoTPass12345","isolate":true,"network":"lan"}}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "sb-both-create",
    );
    assert_eq!(r_both_create.status, 200, "{}", resp_body(&r_both_create));
    confirm_tx(&r_both_create);
    let uci4 = parse_uci_file(&sr.join("etc/config/wireless"));
    let r0_4 = uci4.iter().find(|s| s.name == "radio0").unwrap();
    assert_eq!(r0_4.opt("htmode"), Some("HT40+"));
    assert_eq!(r0_4.opt("noscan"), Some("1"));
    let iot = uci4.iter().find(|s| s.name == "iot_2g").unwrap();
    assert_eq!(iot.opt("device"), Some("radio0"));
    assert_eq!(iot.opt("mode"), Some("ap"));
    assert_eq!(iot.opt("ssid"), Some("IoT-40MHz"));
    assert_eq!(iot.opt("encryption"), Some("sae-mixed"));
    assert_eq!(iot.opt("ieee80211w"), Some("1"));
    assert_eq!(iot.opt("key"), Some("IoTPass12345"));
    assert_eq!(iot.opt("isolate"), Some("1"));
    assert_eq!(iot.opt("gcmp256"), None);
    assert_eq!(iot.opt("sae_ext_key"), None);

    // 5. Reject PROTECTED_MLO_IFACE (409) & empty password on open AP (400) with ZERO disk mutations!
    let snap_before_rej = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
    for (tag, bad_patch, want_status, want_code) in [
        (
            "sb-rej-mld-name",
            r#"{"action":"save","name":"zte_wifi7_mlo","ssid":"HackMLO"}"#,
            409,
            "PROTECTED_MLO_IFACE",
        ),
        (
            "sb-rej-mld-flag",
            r#"{"action":"save","name":"default_radio0","mlo":true,"encryption":"sae","key":"ValidPass99"}"#,
            409,
            "PROTECTED_MLO_IFACE",
        ),
        (
            "sb-rej-multi-dev",
            r#"{"action":"save","name":"default_radio0","device":"radio0,radio1","ssid":"Multi"}"#,
            409,
            "PROTECTED_MLO_IFACE",
        ),
        (
            "sb-rej-empty-pw",
            r#"{"action":"save","name":"open_radio0","encryption":"sae-mixed","key":""}"#,
            400,
            "VALIDATION_ERROR",
        ),
        (
            "sb-rej-short-pw",
            r#"{"action":"save","name":"default_radio0","encryption":"sae-mixed","key":"1234"}"#,
            400,
            "VALIDATION_ERROR",
        ),
        (
            "sb-rej-long-ssid",
            r#"{"action":"save","name":"default_radio0","ssid":"123456789012345678901234567890123"}"#,
            400,
            "VALIDATION_ERROR",
        ),
    ] {
        let resp = handle_wireless_state_post_with_sysroot(
            "radios",
            &make_req(&format!(
                r#"{{"action":"save_band","name":"radio0","band":"2g","channel":"6","htmode":"EHT20","ssid_patch":{bad_patch}}}"#
            )),
            Some(&sr),
            &tx_dir,
            &board_wifi7,
            tag,
        );
        assert_eq!(resp.status, want_status, "{tag}: {}", resp_body(&resp));
        assert!(resp_body(&resp).contains(want_code), "{tag}: {}", resp_body(&resp));
        assert_eq!(
            fs::read_to_string(sr.join("etc/config/wireless")).unwrap(),
            snap_before_rej,
            "{tag}: rejected save_band must perform 0 disk writes"
        );
    }

    // 6. [P1-2] Malformed JSON with ssid_patch, save_band without radio target, and nonexistent
    //    ssid_patch.device are ALL rejected with 400 and ZERO disk writes (never cross-contaminating radio0).
    for (tag, raw_body, want_code) in [
        (
            "sb-malformed-json",
            r#"{"action":"save_band","name":"radio0","channel":"6","htmode":"EHT40","ssid_patch":{"name":"default_radio0","disabled":true,}}"#,
            "VALIDATION_ERROR",
        ),
        (
            "sb-missing-radio",
            r#"{"action":"save_band","htmode":"EHT40"}"#,
            "VALIDATION_ERROR",
        ),
        (
            "sb-bad-ssid-dev",
            r#"{"action":"save_band","name":"radio0","channel":"6","htmode":"EHT20","ssid_patch":{"action":"save","name":"default_radio0","device":"radio9","ssid":"BadDev"}}"#,
            "INVALID_RADIO",
        ),
    ] {
        let resp = handle_wireless_state_post_with_sysroot(
            "radios",
            &make_req(raw_body),
            Some(&sr),
            &tx_dir,
            &board_wifi7,
            tag,
        );
        assert_eq!(resp.status, 400, "{tag}: {}", resp_body(&resp));
        assert!(resp_body(&resp).contains(want_code), "{tag}: {}", resp_body(&resp));
        assert_eq!(
            fs::read_to_string(sr.join("etc/config/wireless")).unwrap(),
            snap_before_rej,
            "{tag}: rejected payload must perform 0 disk writes"
        );
    }

    // 7. [P1-1] 802.11r AP encryption transitions via BOTH save_band(ssid_patch) AND POST /api/wireless/ssids:
    //    - psk2 <-> sae-mixed syncs ft_psk_generate_local ('1' for psk*, '0' for sae*)
    //    - switching to owe or none deletes key, ieee80211r, and ALL FT-only options (incl. r0kh/r1kh lists).
    let ft_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'
\toption disabled '0'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'Roam2G'
\toption encryption 'sae-mixed'
\toption key 'RoamPass1234'
\toption ieee80211r '1'
\toption mobility_domain '5a4d'
\toption ft_over_ds '0'
\toption ft_psk_generate_local '0'
\tlist r0kh 'ff:ff:ff:ff:ff:ff,*,00112233445566778899aabbccddeeff'
\tlist r1kh '00:00:00:00:00:00,00:00:00:00:00:00,00112233445566778899aabbccddeeff'
\toption nasid 'ferro1'
\toption pmk_r1_push '1'
\toption disabled '0'

config wifi-iface 'guest_11r'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'guest'
\toption ssid 'GuestRoam'
\toption encryption 'psk2'
\toption key 'GuestPass1234'
\toption ieee80211r '1'
\toption mobility_domain '5a4d'
\toption ft_over_ds '0'
\toption ft_psk_generate_local '1'
\toption isolate '1'
\toption disabled '0'
";
    fs::write(sr.join("etc/config/wireless"), ft_wireless).unwrap();

    // 7a. save_band(ssid_patch): sae-mixed -> psk2 syncs ft_psk_generate_local='1'
    let r_to_psk = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio0","channel":"6","htmode":"EHT20","ssid_patch":{"action":"save","name":"default_radio0","encryption":"psk2"}}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "ft-sae-to-psk",
    );
    assert_eq!(r_to_psk.status, 200, "{}", resp_body(&r_to_psk));
    confirm_tx(&r_to_psk);
    let u_psk = parse_uci_file(&sr.join("etc/config/wireless"));
    let ap_psk = u_psk.iter().find(|s| s.name == "default_radio0").unwrap();
    assert_eq!(ap_psk.opt("encryption"), Some("psk2"));
    assert_eq!(ap_psk.opt("ieee80211r"), Some("1"));
    assert_eq!(ap_psk.opt("ft_psk_generate_local"), Some("1"));

    // 7b. POST /api/wireless/ssids: psk2 -> sae-mixed syncs ft_psk_generate_local='0'
    let r_to_sae = handle_wireless_state_post_with_sysroot(
        "ssids",
        &make_req(r#"{"action":"save","name":"guest_11r","encryption":"sae-mixed"}"#),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "ft-psk-to-sae",
    );
    assert_eq!(r_to_sae.status, 200, "{}", resp_body(&r_to_sae));
    let u_sae = parse_uci_file(&sr.join("etc/config/wireless"));
    let g_sae = u_sae.iter().find(|s| s.name == "guest_11r").unwrap();
    assert_eq!(g_sae.opt("encryption"), Some("sae-mixed"));
    assert_eq!(g_sae.opt("ieee80211r"), Some("1"));
    assert_eq!(g_sae.opt("ft_psk_generate_local"), Some("0"));

    // 7c. save_band(ssid_patch): switch default_radio0 -> owe clears key, ieee80211r, and ALL FT options!
    let r_to_owe = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio0","channel":"6","htmode":"EHT20","ssid_patch":{"action":"save","name":"default_radio0","encryption":"owe"}}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "ft-to-owe",
    );
    assert_eq!(r_to_owe.status, 200, "{}", resp_body(&r_to_owe));
    confirm_tx(&r_to_owe);
    let u_owe = parse_uci_file(&sr.join("etc/config/wireless"));
    let ap_owe = u_owe.iter().find(|s| s.name == "default_radio0").unwrap();
    assert_eq!(ap_owe.opt("encryption"), Some("owe"));
    assert_eq!(ap_owe.opt("ieee80211w"), Some("2"));
    assert_eq!(ap_owe.opt("key"), None);
    for ft in [
        "ieee80211r",
        "mobility_domain",
        "ft_over_ds",
        "ft_psk_generate_local",
        "nasid",
        "pmk_r1_push",
    ] {
        assert_eq!(ap_owe.opt(ft), None, "owe must clear {ft}");
    }
    assert!(!ap_owe.lists.contains_key("r0kh") && !ap_owe.lists.contains_key("r1kh"));

    // 7d. POST /api/wireless/ssids: switch guest_11r -> none clears key, ieee80211r, and FT options!
    let r_to_none = handle_wireless_state_post_with_sysroot(
        "ssids",
        &make_req(r#"{"action":"save","name":"guest_11r","encryption":"none"}"#),
        Some(&sr),
        &tx_dir,
        &board_wifi7,
        "ft-to-none",
    );
    assert_eq!(r_to_none.status, 200, "{}", resp_body(&r_to_none));
    let u_none = parse_uci_file(&sr.join("etc/config/wireless"));
    let g_none = u_none.iter().find(|s| s.name == "guest_11r").unwrap();
    assert_eq!(g_none.opt("encryption"), Some("none"));
    assert_eq!(g_none.opt("key"), None);
    assert_eq!(g_none.opt("ieee80211r"), None);
    assert_eq!(g_none.opt("mobility_domain"), None);
    assert_eq!(g_none.opt("ft_psk_generate_local"), None);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn save_mlo_unified_clears_stale_radio_disabled_when_enabling_mlo() {
    let dir = temp_dir("mlo-self-heal-radio-disabled");
    let sr = dir.join("sr");
    let tx_dir = dir.join("tx");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    fs::write(
        sr.join("etc/config/wireless"),
        "config wifi-device 'radio0'\n\
         \toption type 'mac80211'\n\
         \toption band '2g'\n\
         \toption channel '6'\n\
         \toption htmode 'EHT20'\n\
         \toption country 'CN'\n\
         \toption disabled '1'\n\n\
         config wifi-device 'radio1'\n\
         \toption type 'mac80211'\n\
         \toption band '5g'\n\
         \toption channel '44'\n\
         \toption htmode 'EHT160'\n\
         \toption country 'CN'\n\
         \toption disabled '1'\n\n\
         config wifi-iface 'zte_wifi7_mlo'\n\
         \toption zte_owner 'zte-wifi7-v2'\n\
         \toption ifname 'zte-mld0'\n\
         \tlist device 'radio0'\n\
         \tlist device 'radio1'\n\
         \toption mode 'ap'\n\
         \toption network 'lan'\n\
         \toption mlo '1'\n\
         \toption ssid 'FerroOS'\n\
         \toption encryption 'sae-mixed'\n\
         \toption key 'TestPass1234'\n\
         \toption disabled '0'\n",
    )
    .unwrap();

    let board = BoardCapabilities::g100s_17n3();
    let r = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(r#"{"action":"save_mlo_unified","ssid":"FerroOS","encryption":"sae-mixed","disabled":false}"#),
        Some(&sr),
        &tx_dir,
        &board,
        "mlo-heal-1",
    );
    assert_eq!(r.status, 200, "{}", resp_body(&r));
    let u = parse_uci_file(&sr.join("etc/config/wireless"));
    let r0 = u.iter().find(|s| s.name == "radio0").unwrap();
    let r1 = u.iter().find(|s| s.name == "radio1").unwrap();
    let mld = u.iter().find(|s| s.name == "zte_wifi7_mlo").unwrap();
    assert_eq!(r0.opt("disabled"), None, "stale radio0.disabled='1' must be cleared");
    assert_eq!(r1.opt("disabled"), None, "stale radio1.disabled='1' must be cleared");
    assert_eq!(mld.opt("disabled"), Some("0"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn country_txpower_save_leaves_unchanged_mlo_section_byte_identical() {
    let dir = temp_dir("mlo_unchanged_bytes");
    let sr = dir.join("sysroot");
    let tx_dir = dir.join("tx");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    let initial = "config wifi-device 'radio0'\n\
        \toption type 'mac80211'\n\
        \toption band '2g'\n\
        \toption country 'CN'\n\
        \toption channel '6'\n\
        \toption htmode 'EHT40'\n\n\
        config wifi-device 'radio1'\n\
        \toption type 'mac80211'\n\
        \toption band '5g'\n\
        \toption country 'CN'\n\
        \toption channel '36'\n\
        \toption htmode 'EHT160'\n\n\
        config wifi-iface 'zte_wifi7_mlo'\n\
        \toption zte_owner 'zte-wifi7-v2'\n\
        \toption ifname 'zte-mld0'\n\
        \tlist device 'radio0'\n\
        \tlist device 'radio1'\n\
        \toption mode 'ap'\n\
        \toption network 'lan'\n\
        \toption mlo '1'\n\
        \toption ssid 'Home7'\n\
        \toption encryption 'sae-mixed'\n\
        \toption key 'MySecretPass123'\n";
    fs::write(sr.join("etc/config/wireless"), initial).unwrap();
    let mlo_orig_block = initial.split("config wifi-iface 'zte_wifi7_mlo'").nth(1).unwrap();

    let board = BoardCapabilities::g100s_17n3();
    let r = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_mlo_unified","ssid":"Home7","encryption":"sae-mixed","hidden":false,"disabled":false,"country":"PA","radios":[{"name":"radio0","band":"2g","channel":"6","htmode":"EHT40","txpower":"auto","country":"PA"},{"name":"radio1","band":"5g","channel":"36","htmode":"EHT160","txpower":"auto","country":"PA"}]}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board,
        "mlo-noop-sec",
    );
    assert_eq!(r.status, 200, "{}", resp_body(&r));
    let after = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
    assert!(after.contains("option country 'PA'"));
    let mlo_after_block = after.split("config wifi-iface 'zte_wifi7_mlo'").nth(1).unwrap();
    assert_eq!(
        mlo_after_block, mlo_orig_block,
        "pure country/txpower save must keep zte_wifi7_mlo section verbatim (preserving .zte-wifi7-original/owner digest)"
    );

    let _ = crate::infra::tx::confirm_tx(Some(&sr), None, None);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn issue20_part_b_roaming_rssi_only_skips_wireless_restart_and_dfs_tx_extends_to_180s_without_drift() {
    let dir = temp_dir("issue20_roam_dfs");
    let sr = dir.join("sys");
    let tx_dir = dir.join("tx");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();
    let board = BoardCapabilities::g100p_17n6();

    // Realistic G100P-17N6 fixture: radio1 on 5GHz ch36 @ EHT160 (DFS CAC 60s),
    // 11k/11v/11r already enabled on zmesh APs and zmesh.global.
    let base_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT40'
\toption disabled '0'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'
\toption disabled '0'

config wifi-iface 'zmesh_ap_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'psk2'
\toption key 'HomePass1234'
\toption ieee80211k '1'
\toption bss_transition '1'
\toption ieee80211r '1'
\toption ft_over_ds '0'
\toption ft_psk_generate_local '1'
\toption disabled '0'

config wifi-iface 'zmesh_ap_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroHome'
\toption encryption 'psk2'
\toption key 'HomePass1234'
\toption ieee80211k '1'
\toption bss_transition '1'
\toption ieee80211r '1'
\toption ft_over_ds '0'
\toption ft_psk_generate_local '1'
\toption disabled '0'
";
    let base_zmesh = "\
config zmesh 'global'
\toption enabled '1'
\toption role 'controller'
\toption ssid 'FerroHome'
\toption encryption 'psk2'
\toption roam_11r '1'
\toption roam_11k '1'
\toption roam_11v '1'
\toption roam_rssi_5g '-72'
\toption roam_rssi_2g '-78'
\toption roam_hysteresis '6'
\toption roam_cooldown '30'
";
    let base_roam = "\
config roam 'global'
\toption enabled '1'
\toption profile 'balanced'
\toption ieee80211k '1'
\toption bss_transition '1'
\toption ieee80211r '1'
\toption roam_rssi_5g '-72'
\toption roam_rssi_2g '-78'
\toption roam_rssi_threshold '-72'
";
    fs::write(sr.join("etc/config/wireless"), base_wireless).unwrap();
    fs::write(sr.join("etc/config/zmesh"), base_zmesh).unwrap();
    fs::write(sr.join("etc/config/zte_roam"), base_roam).unwrap();

    // 1. Full UI payload changing ONLY RSSI thresholds (-65/-70) while 11k/11v/11r stay unchanged:
    //    MUST take Class B sync path (NO Class A tx_id, NO wireless file rewrite, NO 60s DFS CAC!).
    let r_rssi = handle_wireless_state_post_with_sysroot(
        "roaming",
        &make_req(
            r#"{"enabled":true,"profile":"balanced","ieee80211k":true,"bss_transition":true,"ieee80211r":true,"roam_rssi_5g":-65,"roam_rssi_threshold":-65,"roam_rssi_2g":-70}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board,
        "i20-rssi-only",
    );
    assert_eq!(r_rssi.status, 200, "{}", resp_body(&r_rssi));
    let b_rssi = resp_body(&r_rssi);
    assert!(
        !b_rssi.contains(r#""phase":"pending_confirm""#),
        "RSSI-only save with unchanged 11k/11v/11r must NOT trigger Class A radio restart tx: {b_rssi}"
    );
    assert!(
        !sr.join("tmp/ferro-net-tx/manifest.json").exists(),
        "Class B roaming hot-reload must not create /tmp/ferro-net-tx/manifest.json"
    );
    assert_eq!(
        fs::read_to_string(sr.join("etc/config/wireless")).unwrap(),
        base_wireless,
        "RSSI-only save must leave /etc/config/wireless byte-identical"
    );

    // Readback check: GET /api/wireless/roaming AND GET /api/wireless/mesh MUST report exact -65/-65/-70 (zero drift to -55)
    let get1 = resp_body(&handle_wireless_roaming_get(Some(&sr), &board));
    assert!(get1.contains(r#""profile":"balanced""#), "{get1}");
    assert!(get1.contains(r#""roam_rssi_5g":"-65""#), "{get1}");
    assert!(get1.contains(r#""roam_rssi_2g":"-70""#), "{get1}");
    assert!(get1.contains(r#""roam_rssi_threshold":"-65""#), "{get1}");
    let mesh1 = resp_body(&handle_wireless_mesh_get(Some(&sr), &board));
    assert!(mesh1.contains(r#""roam_rssi_5g":-65"#) || mesh1.contains(r#""roam_rssi_5g":"-65""#), "{mesh1}");
    assert!(mesh1.contains(r#""roam_rssi_2g":-70"#) || mesh1.contains(r#""roam_rssi_2g":"-70""#), "{mesh1}");

    // 2. When 11k IS genuinely toggled on a 5GHz ch36@EHT160 (DFS CAC) router:
    //    MUST take Class A with extended 180s rollback timeout, and post-confirm readback stays -65/-65/-70!
    let r_dfs = handle_wireless_state_post_with_sysroot(
        "roaming",
        &make_req(
            r#"{"enabled":true,"profile":"balanced","ieee80211k":false,"bss_transition":true,"ieee80211r":true,"roam_rssi_5g":-65,"roam_rssi_threshold":-65,"roam_rssi_2g":-70}"#,
        ),
        Some(&sr),
        &tx_dir,
        &board,
        "i20-dfs-11k-toggle",
    );
    assert_eq!(r_dfs.status, 200, "{}", resp_body(&r_dfs));
    let b_dfs = resp_body(&r_dfs);
    assert!(b_dfs.contains(r#""phase":"pending_confirm""#), "{b_dfs}");
    assert!(
        b_dfs.contains(r#""rollback_timeout_s":180"#),
        "DFS 5GHz radio restart tx must extend rollback_timeout_s to 180s: {b_dfs}"
    );
    let tx_id = crate::http::extract_json_string(&b_dfs, "tx_id").expect("tx_id present");
    let st = crate::infra::tx::tx_status(Some(&sr));
    assert_eq!(st.rollback_timeout_s, 180);

    std::thread::sleep(std::time::Duration::from_millis(2100));
    crate::infra::tx::confirm_tx(Some(&sr), Some(&tx_id), None).expect("confirm DFS roaming tx");

    let get2 = resp_body(&handle_wireless_roaming_get(Some(&sr), &board));
    assert!(get2.contains(r#""profile":"balanced""#), "{get2}");
    assert!(get2.contains(r#""ieee80211k":false"#), "{get2}");
    assert!(get2.contains(r#""roam_rssi_5g":"-65""#), "{get2}");
    assert!(get2.contains(r#""roam_rssi_2g":"-70""#), "{get2}");
    assert!(get2.contains(r#""roam_rssi_threshold":"-65""#), "{get2}");
    assert!(!get2.contains("-55"), "post-confirm readback must never drift to -55: {get2}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn wifi_5g_power_balance_24_28_auto_and_channel_ceiling_roundtrip() {
    let dir = temp_dir("wifi_5g_power_balance");
    let sr = dir.join("sys");
    let tx_dir = dir.join("tx");
    fs::create_dir_all(sr.join("etc/config")).unwrap();
    fs::create_dir_all(&tx_dir).unwrap();

    let initial = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '149'
\toption htmode 'EHT80'
\toption txpower '24'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro-2G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro-5G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'
";
    fs::write(sr.join("etc/config/wireless"), initial).unwrap();

    let g100s = BoardCapabilities::g100s_17n3();

    // 1. GET /api/wireless/radios on G100S CN ch149 exposes max=28, recommended=24, thermal_balanced
    let g1 = resp_body(&handle_wireless_radios_get(Some(&sr), &g100s));
    assert!(g1.contains(r#""txpower":"24""#), "{g1}");
    assert!(g1.contains(r#""max_txpower_dbm":28"#), "{g1}");
    assert!(g1.contains(r#""recommended_txpower_dbm":24"#), "{g1}");
    assert!(g1.contains(r#""txpower_policy":"thermal_balanced""#), "{g1}");

    // Non-passive actively-cooled board (BPI-R4) does NOT advertise passive 24 dBm override
    let bpi = BoardCapabilities::bpi_r4();
    let gbpi = resp_body(&handle_wireless_radios_get(Some(&sr), &bpi));
    assert!(!gbpi.contains(r#""recommended_txpower_dbm":24"#), "{gbpi}");
    assert!(!gbpi.contains(r#""txpower_policy":"thermal_balanced""#), "{gbpi}");

    // 2. Manual roundtrip across 28 (full wall power), 24 (balanced), 20/17/14/22 (presets/custom), and auto
    for (req_pwr, expect_uci, expect_json) in [
        ("28", Some("28"), r#""txpower":"28""#),
        ("24", Some("24"), r#""txpower":"24""#),
        ("20", Some("20"), r#""txpower":"20""#),
        ("17", Some("17"), r#""txpower":"17""#),
        ("14", Some("14"), r#""txpower":"14""#),
        ("22", Some("22"), r#""txpower":"22""#),
        ("auto", None, r#""txpower":"auto""#),
        ("24", Some("24"), r#""txpower":"24""#),
    ] {
        let r = handle_wireless_state_post_with_sysroot(
            "radios",
            &make_req(&format!(
                r#"{{"action":"save_band","name":"radio1","band":"5g","channel":"149","htmode":"EHT80","txpower":"{req_pwr}","country":"CN"}}"#
            )),
            Some(&sr),
            &tx_dir,
            &g100s,
            "pwr-roundtrip",
        );
        assert_eq!(r.status, 200, "txpower={req_pwr}: {}", resp_body(&r));
        let _ = crate::infra::tx::confirm_tx(Some(&sr), None, None);
        let pkg = ferro_common::uci::UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(
            pkg.get("radio1", "txpower"),
            expect_uci,
            "UCI mismatch for req txpower={req_pwr}"
        );
        let got = resp_body(&handle_wireless_radios_get(Some(&sr), &g100s));
        assert!(got.contains(expect_json), "GET mismatch for {req_pwr}: {got}");
    }

    // 3. Non-UNII-3 CN ch36 (regdb ceiling 23 dBm @ 80MHz): saving 24 or 28 clamps to 23 dBm and clears recommended_txpower_dbm
    let r_ch36 = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT80","txpower":"28","country":"CN"}"#,
        ),
        Some(&sr),
        &tx_dir,
        &g100s,
        "pwr-ch36-clamp",
    );
    assert_eq!(r_ch36.status, 200, "{}", resp_body(&r_ch36));
    let _ = crate::infra::tx::confirm_tx(Some(&sr), None, None);
    let pkg_ch36 = ferro_common::uci::UciPackage::load(&sr, "wireless").unwrap();
    assert_eq!(pkg_ch36.get("radio1", "txpower"), Some("23"));
    let g_ch36 = resp_body(&handle_wireless_radios_get(Some(&sr), &g100s));
    assert!(g_ch36.contains(r#""max_txpower_dbm":23"#), "{g_ch36}");
    assert!(!g_ch36.contains(r#""recommended_txpower_dbm":24"#), "{g_ch36}");

    // 4. Switching CN ch149 (24 dBm) -> EHT160 ch36 (max 20 dBm) WITHOUT passing txpower auto-clamps 24 -> 20
    let r_back149 = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"149","htmode":"EHT80","txpower":"24","country":"CN"}"#,
        ),
        Some(&sr),
        &tx_dir,
        &g100s,
        "pwr-back149",
    );
    assert_eq!(r_back149.status, 200, "{}", resp_body(&r_back149));
    let _ = crate::infra::tx::confirm_tx(Some(&sr), None, None);

    let r_160 = handle_wireless_state_post_with_sysroot(
        "radios",
        &make_req(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT160","country":"CN"}"#,
        ),
        Some(&sr),
        &tx_dir,
        &g100s,
        "pwr-160-autoclamp",
    );
    assert_eq!(r_160.status, 200, "{}", resp_body(&r_160));
    let _ = crate::infra::tx::confirm_tx(Some(&sr), None, None);
    let pkg_160 = ferro_common::uci::UciPackage::load(&sr, "wireless").unwrap();
    assert_eq!(pkg_160.get("radio1", "txpower"), Some("20"));

    let _ = fs::remove_dir_all(&dir);
}
