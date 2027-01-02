// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust `"usteer"` `ubus` object service & `hostapd.*` RPC bridge via
//! `ferro_wifi_ctl::ubus_wire` (zero `libubus` / `libubox` C dependencies).
//!
//! Exposes ALL 9 upstream/Patch-101 `"usteer"` methods (`local_info`, `remote_info`,
//! `get_clients`, `get_config`, `set_config`, `update_config`, `set_node_data`,
//! `delete_node_data`, `roam_stats`) plus `remote_hosts` & `connected_clients` alias
//! for `luci-app-zte-roam` compatibility.

use std::io;

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{
    UbusClient, UbusMethodSpec, UbusObjectSpec, BLOBMSG_TYPE_ARRAY, BLOBMSG_TYPE_BOOL,
    BLOBMSG_TYPE_INT32, BLOBMSG_TYPE_STRING, BLOBMSG_TYPE_TABLE, UBUS_STATUS_INVALID_ARGUMENT,
    UBUS_STATUS_METHOD_NOT_FOUND,
};

use crate::config::MLD_BAND_STEERING_KEY;
use crate::core::{
    format_mac_str, link_name_matches, parse_mac_str, read_link_identity, EngineAction, LocalNode,
    NodeCommon, NotifyPolicy, RoamEngine, StaConnState, LINK_USABLE_KEY, NO_SIGNAL,
};

/// Build the `"usteer"` `ubus` object specification with exact method signatures.
pub fn usteer_object_spec() -> UbusObjectSpec {
    let config_args = vec![
        ("syslog", BLOBMSG_TYPE_BOOL),
        ("debug_level", BLOBMSG_TYPE_INT32),
        ("ipv6", BLOBMSG_TYPE_BOOL),
        ("local_mode", BLOBMSG_TYPE_BOOL),
        ("sta_block_timeout", BLOBMSG_TYPE_INT32),
        ("local_sta_timeout", BLOBMSG_TYPE_INT32),
        ("measurement_report_timeout", BLOBMSG_TYPE_INT32),
        ("local_sta_update", BLOBMSG_TYPE_INT32),
        ("max_retry_band", BLOBMSG_TYPE_INT32),
        ("max_neighbor_reports", BLOBMSG_TYPE_INT32),
        ("seen_policy_timeout", BLOBMSG_TYPE_INT32),
        ("band_steering_threshold", BLOBMSG_TYPE_INT32),
        ("load_balancing_threshold", BLOBMSG_TYPE_INT32),
        ("remote_update_interval", BLOBMSG_TYPE_INT32),
        ("remote_node_timeout", BLOBMSG_TYPE_INT32),
        ("initial_connect_delay", BLOBMSG_TYPE_INT32),
        ("steer_reject_timeout", BLOBMSG_TYPE_INT32),
        ("min_connect_snr", BLOBMSG_TYPE_INT32),
        ("min_snr", BLOBMSG_TYPE_INT32),
        ("min_snr_kick_delay", BLOBMSG_TYPE_INT32),
        ("signal_diff_threshold", BLOBMSG_TYPE_INT32),
        ("roam_process_timeout", BLOBMSG_TYPE_INT32),
        ("roam_kick_delay", BLOBMSG_TYPE_INT32),
        ("roam_scan_tries", BLOBMSG_TYPE_INT32),
        ("roam_scan_timeout", BLOBMSG_TYPE_INT32),
        ("roam_scan_snr", BLOBMSG_TYPE_INT32),
        ("roam_scan_interval", BLOBMSG_TYPE_INT32),
        ("roam_trigger_snr", BLOBMSG_TYPE_INT32),
        ("roam_trigger_interval", BLOBMSG_TYPE_INT32),
        (MLD_BAND_STEERING_KEY, BLOBMSG_TYPE_BOOL),
        ("band_steering_interval", BLOBMSG_TYPE_INT32),
        ("band_steering_min_snr", BLOBMSG_TYPE_INT32),
        ("fttr_roam_enabled", BLOBMSG_TYPE_BOOL),
        ("roam_rssi_5g", BLOBMSG_TYPE_INT32),
        ("roam_rssi_2g", BLOBMSG_TYPE_INT32),
        ("band_steer_5g_bonus", BLOBMSG_TYPE_INT32),
        ("band_steer_2g_margin", BLOBMSG_TYPE_INT32),
        ("roam_rssi_delta", BLOBMSG_TYPE_INT32),
        ("roam_load_limit", BLOBMSG_TYPE_INT32),
        ("bounce_window_ms", BLOBMSG_TYPE_INT32),
        ("bounce_limit", BLOBMSG_TYPE_INT32),
        ("bounce_dwell_ms", BLOBMSG_TYPE_INT32),
        ("auto_disassoc_imminent", BLOBMSG_TYPE_BOOL),
        ("btm_disassoc_timer", BLOBMSG_TYPE_INT32),
        ("mld_sta_roam", BLOBMSG_TYPE_BOOL),
        ("legacy_sta_roam", BLOBMSG_TYPE_BOOL),
        ("fdb_evict_enabled", BLOBMSG_TYPE_BOOL),
        ("fdb_evict_inactive_ms", BLOBMSG_TYPE_INT32),
        ("link_measurement_interval", BLOBMSG_TYPE_INT32),
        ("probe_steering", BLOBMSG_TYPE_BOOL),
        ("assoc_steering", BLOBMSG_TYPE_BOOL),
        ("load_kick_enabled", BLOBMSG_TYPE_BOOL),
        ("load_kick_threshold", BLOBMSG_TYPE_INT32),
        ("load_kick_delay", BLOBMSG_TYPE_INT32),
        ("load_kick_min_clients", BLOBMSG_TYPE_INT32),
        ("load_kick_reason_code", BLOBMSG_TYPE_INT32),
        ("interfaces", BLOBMSG_TYPE_ARRAY),
        ("ssid_list", BLOBMSG_TYPE_ARRAY),
        ("event_log_types", BLOBMSG_TYPE_ARRAY),
        ("node_up_script", BLOBMSG_TYPE_STRING),
    ];

    UbusObjectSpec {
        path: "usteer".to_string(),
        methods: vec![
            UbusMethodSpec::new("local_info", vec![]),
            UbusMethodSpec::new("remote_info", vec![]),
            UbusMethodSpec::new("remote_hosts", vec![]),
            UbusMethodSpec::new("get_clients", vec![]),
            UbusMethodSpec::new("connected_clients", vec![]),
            UbusMethodSpec::new("get_config", vec![]),
            UbusMethodSpec::new("set_config", config_args.clone()),
            UbusMethodSpec::new("update_config", config_args),
            UbusMethodSpec::new(
                "set_node_data",
                vec![("node", BLOBMSG_TYPE_STRING), ("data", BLOBMSG_TYPE_TABLE)],
            ),
            UbusMethodSpec::new(
                "delete_node_data",
                vec![("node", BLOBMSG_TYPE_STRING), ("data", BLOBMSG_TYPE_TABLE)],
            ),
            UbusMethodSpec::new("roam_stats", vec![]),
        ],
    }
}

fn format_node_common_fields(node: &NodeCommon, out: &mut Vec<(String, JsonValue)>) {
    out.push(("bssid".into(), JsonValue::Str(format_mac_str(&node.bssid))));
    out.push(("ssid".into(), JsonValue::Str(node.ssid.clone())));
    out.push(("freq".into(), JsonValue::Int(node.freq as i64)));
    out.push(("channel".into(), JsonValue::Int(node.channel as i64)));
    out.push(("op_class".into(), JsonValue::Int(node.op_class as i64)));
    out.push(("n_assoc".into(), JsonValue::Int(node.n_assoc as i64)));
    out.push(("noise".into(), JsonValue::Int(node.noise as i64)));
    out.push(("load".into(), JsonValue::Int(node.load as i64)));
    out.push(("max_assoc".into(), JsonValue::Int(node.max_assoc as i64)));
    if let Some(ref nr) = node.rrm_nr {
        out.push((
            "rrm_nr".into(),
            JsonValue::Array(vec![
                JsonValue::Str(nr.bssid_str.clone()),
                JsonValue::Str(nr.ssid.clone()),
                JsonValue::Str(nr.nr_hex.clone()),
            ]),
        ));
    }
}

pub fn build_local_info_json<F>(engine: &RoamEngine, now_ms: u64, live_ifindex_fn: &F) -> JsonValue
where
    F: Fn(&str) -> u32,
{
    let mut entries = Vec::with_capacity(engine.local_nodes.len());
    for (name, ln) in &engine.local_nodes {
        let mut fields = Vec::new();
        fields.push((
            "bssid".into(),
            JsonValue::Str(format_mac_str(&ln.node.bssid)),
        ));
        fields.push(("ssid".into(), JsonValue::Str(ln.node.ssid.clone())));
        fields.push(("freq".into(), JsonValue::Int(ln.node.freq as i64)));
        if ln.link.mld {
            fields.push(("ifname".into(), JsonValue::Str(ln.iface.clone())));
            fields.push(("mld_link_id".into(), JsonValue::Int(ln.link.id as i64)));
            fields.push(("link_ready".into(), JsonValue::Bool(ln.link.enabled)));
            fields.push((
                LINK_USABLE_KEY.into(),
                JsonValue::Bool(ln.link_usable(
                    now_ms,
                    engine.config.local_sta_update,
                    live_ifindex_fn(&ln.iface),
                )),
            ));
        }
        fields.push(("channel".into(), JsonValue::Int(ln.node.channel as i64)));
        fields.push(("op_class".into(), JsonValue::Int(ln.node.op_class as i64)));
        fields.push(("n_assoc".into(), JsonValue::Int(ln.node.n_assoc as i64)));
        fields.push(("noise".into(), JsonValue::Int(ln.node.noise as i64)));
        fields.push(("load".into(), JsonValue::Int(ln.node.load as i64)));
        fields.push(("max_assoc".into(), JsonValue::Int(ln.node.max_assoc as i64)));
        if let Some(ref nr) = ln.node.rrm_nr {
            fields.push((
                "rrm_nr".into(),
                JsonValue::Array(vec![
                    JsonValue::Str(nr.bssid_str.clone()),
                    JsonValue::Str(nr.ssid.clone()),
                    JsonValue::Str(nr.nr_hex.clone()),
                ]),
            ));
        }
        entries.push((name.clone(), JsonValue::Object(fields)));
    }
    JsonValue::Object(entries)
}

pub fn build_remote_info_json(engine: &RoamEngine) -> JsonValue {
    let mut entries = Vec::with_capacity(engine.remote_nodes.len());
    for (key, rn) in &engine.remote_nodes {
        let mut fields = Vec::new();
        format_node_common_fields(&rn.node, &mut fields);
        entries.push((key.clone(), JsonValue::Object(fields)));
    }
    JsonValue::Object(entries)
}

pub fn build_remote_hosts_json(engine: &RoamEngine) -> JsonValue {
    let mut hosts: Vec<String> = engine
        .remote_nodes
        .values()
        .map(|rn| rn.host_addr.clone())
        .collect();
    hosts.sort();
    hosts.dedup();
    let pairs = hosts
        .into_iter()
        .map(|h| {
            (
                h,
                JsonValue::Object(vec![("id".into(), JsonValue::Int(0))]),
            )
        })
        .collect();
    JsonValue::Object(pairs)
}

pub fn build_clients_json(engine: &RoamEngine, now_ms: u64) -> JsonValue {
    let mut clients = Vec::with_capacity(engine.stas.len());
    for (mac, sta) in &engine.stas {
        let mut per_node = Vec::new();
        for (node_key, si) in &sta.nodes {
            let bounce_rem = sta.bounce_until.saturating_sub(now_ms);
            let mut meas = Vec::new();
            for mr in sta.measurements.values() {
                meas.push(JsonValue::Object(vec![
                    ("node".into(), JsonValue::Str(mr.node_key.clone())),
                    (
                        "age_ms".into(),
                        JsonValue::Int(now_ms.saturating_sub(mr.timestamp) as i64),
                    ),
                    ("rcpi".into(), JsonValue::Int(mr.rcpi as i64)),
                    ("rsni".into(), JsonValue::Int(mr.rsni as i64)),
                ]));
            }
            let fields = vec![
                (
                    "connected".into(),
                    JsonValue::Bool(si.connected == StaConnState::Connected),
                ),
                ("signal".into(), JsonValue::Int(si.signal as i64)),
                ("multi-band-operation".into(), JsonValue::Bool(si.mbo)),
                ("mld_sta".into(), JsonValue::Bool(si.mld_sta)),
                ("inactive_ms".into(), JsonValue::Int(si.inactive_ms as i64)),
                ("bounce_remaining_ms".into(), JsonValue::Int(bounce_rem as i64)),
                (
                    "steer_tx_count".into(),
                    JsonValue::Int(sta.steer_tx_count as i64),
                ),
                (
                    "steer_reject_count".into(),
                    JsonValue::Int(sta.steer_reject_count as i64),
                ),
                (
                    "fdb_evict_count".into(),
                    JsonValue::Int(sta.fdb_evict_count as i64),
                ),
                ("measurements".into(), JsonValue::Array(meas)),
            ];
            per_node.push((node_key.clone(), JsonValue::Object(fields)));
        }
        clients.push((format_mac_str(mac), JsonValue::Object(per_node)));
    }
    JsonValue::Object(clients)
}

pub fn build_roam_stats_json(engine: &RoamEngine, now_ms: u64) -> JsonValue {
    let st = &engine.stats;
    let counters = JsonValue::Object(vec![
        ("btm_2g_to_5g".into(), JsonValue::Int(st.btm_2g_to_5g as i64)),
        ("btm_5g_to_2g".into(), JsonValue::Int(st.btm_5g_to_2g as i64)),
        ("btm_cross_ap".into(), JsonValue::Int(st.btm_cross_ap as i64)),
        ("btm_escalated".into(), JsonValue::Int(st.btm_escalated as i64)),
        ("btm_rejected".into(), JsonValue::Int(st.btm_rejected as i64)),
        ("beacon_req_tx".into(), JsonValue::Int(st.beacon_req_tx as i64)),
        (
            "beacon_report_rx".into(),
            JsonValue::Int(st.beacon_report_rx as i64),
        ),
        (
            "bounce_suppressed".into(),
            JsonValue::Int(st.bounce_suppressed as i64),
        ),
        (
            "legacy_kick_tx".into(),
            JsonValue::Int(st.legacy_kick_tx as i64),
        ),
        ("fdb_evict_ok".into(), JsonValue::Int(st.fdb_evict_ok as i64)),
        (
            "fdb_evict_denied_fdb".into(),
            JsonValue::Int(st.fdb_evict_denied_fdb as i64),
        ),
        (
            "fdb_evict_denied_active".into(),
            JsonValue::Int(st.fdb_evict_denied_active as i64),
        ),
    ]);

    let events: Vec<JsonValue> = st
        .ordered_events()
        .into_iter()
        .map(|ent| {
            JsonValue::Object(vec![
                (
                    "age_ms".into(),
                    JsonValue::Int(now_ms.saturating_sub(ent.timestamp) as i64),
                ),
                ("sta".into(), JsonValue::Str(format_mac_str(&ent.sta))),
                (
                    "from_bssid".into(),
                    JsonValue::Str(format_mac_str(&ent.from_bssid)),
                ),
                (
                    "to_bssid".into(),
                    JsonValue::Str(format_mac_str(&ent.to_bssid)),
                ),
                (
                    "reason".into(),
                    JsonValue::Str(ent.reason.as_str().to_string()),
                ),
                ("cur_rssi".into(), JsonValue::Int(ent.cur_rssi as i64)),
                ("target_rssi".into(), JsonValue::Int(ent.target_rssi as i64)),
                ("from_11k".into(), JsonValue::Bool(ent.from_11k)),
                (
                    "disassoc_imminent".into(),
                    JsonValue::Bool(ent.disassoc_imminent),
                ),
            ])
        })
        .collect();

    JsonValue::Object(vec![
        (
            "fttr_roam_enabled".into(),
            JsonValue::Bool(engine.config.fttr_roam_enabled),
        ),
        (
            "fdb_evict_enabled".into(),
            JsonValue::Bool(engine.config.fdb_evict_enabled),
        ),
        (
            "mld_sta_roam".into(),
            JsonValue::Bool(engine.config.mld_sta_roam),
        ),
        (
            "legacy_sta_roam".into(),
            JsonValue::Bool(engine.config.legacy_sta_roam),
        ),
        ("counters".into(), counters),
        ("events".into(), JsonValue::Array(events)),
    ])
}

/// Pure, testable dispatcher for all `"usteer"` ubus methods.
/// Returns `(Result<Option<JsonValue>, u32>, Vec<EngineAction>)` where actions (such as
/// `SyncNotify` after config updates) must be executed by the caller.
pub fn dispatch_ubus_method<F>(
    engine: &mut RoamEngine,
    method: &str,
    args: &JsonValue,
    now_ms: u64,
    live_ifindex_fn: &F,
) -> (Result<Option<JsonValue>, u32>, Vec<EngineAction>)
where
    F: Fn(&str) -> u32,
{
    match method {
        "local_info" => (
            Ok(Some(build_local_info_json(engine, now_ms, live_ifindex_fn))),
            Vec::new(),
        ),
        "remote_info" => (Ok(Some(build_remote_info_json(engine))), Vec::new()),
        "remote_hosts" => (Ok(Some(build_remote_hosts_json(engine))), Vec::new()),
        "get_clients" | "connected_clients" => {
            (Ok(Some(build_clients_json(engine, now_ms))), Vec::new())
        }
        "get_config" => (Ok(Some(engine.config.to_json())), Vec::new()),
        "set_config" => {
            engine.config.apply_json(args, true);
            let actions = engine.sync_all_notify_actions();
            (Ok(None), actions)
        }
        "update_config" => {
            engine.config.apply_json(args, false);
            let actions = engine.sync_all_notify_actions();
            (Ok(None), actions)
        }
        "set_node_data" => {
            let Some(node) = args.get_str("node") else {
                return (Err(UBUS_STATUS_INVALID_ARGUMENT), Vec::new());
            };
            let Some(data) = args.get("data") else {
                return (Err(UBUS_STATUS_INVALID_ARGUMENT), Vec::new());
            };
            engine.host_info.insert(node.to_string(), data.clone());
            (Ok(None), Vec::new())
        }
        "delete_node_data" => {
            let Some(node) = args.get_str("node") else {
                return (Err(UBUS_STATUS_INVALID_ARGUMENT), Vec::new());
            };
            if let Some(data_pairs) = args.get_obj("data") {
                if let Some(JsonValue::Object(existing)) = engine.host_info.get_mut(node) {
                    for (k, _) in data_pairs {
                        existing.retain(|(ek, _)| ek != k);
                    }
                }
            } else {
                engine.host_info.remove(node);
            }
            (Ok(None), Vec::new())
        }
        "roam_stats" => (Ok(Some(build_roam_stats_json(engine, now_ms))), Vec::new()),
        _ => (Err(UBUS_STATUS_METHOD_NOT_FOUND), Vec::new()),
    }
}

// ============================================================================
// `hostapd.*` RPC Argument Builders & Response Parsers
// ============================================================================

pub fn build_notify_response_args(policy: NotifyPolicy) -> JsonValue {
    JsonValue::Object(vec![(
        "notify_response".into(),
        JsonValue::Int(i64::from(u8::from(policy.notify_response))),
    )])
}

pub fn build_btq_answer_args(policy: NotifyPolicy) -> JsonValue {
    JsonValue::Object(vec![(
        "answer".into(),
        JsonValue::Bool(policy.bss_transition_query_answer),
    )])
}

pub fn build_bss_mgmt_enable_args() -> JsonValue {
    JsonValue::Object(vec![
        ("neighbor_report".into(), JsonValue::Bool(true)),
        ("link_measurement".into(), JsonValue::Bool(true)),
        ("bss_transition".into(), JsonValue::Bool(true)),
    ])
}

pub fn build_rrm_nr_set_args(nrs: &[&[String; 3]]) -> JsonValue {
    let list = nrs
        .iter()
        .map(|entry| {
            JsonValue::Array(vec![
                JsonValue::Str(entry[0].clone()),
                JsonValue::Str(entry[1].clone()),
                JsonValue::Str(entry[2].clone()),
            ])
        })
        .collect();
    JsonValue::Object(vec![("list".into(), JsonValue::Array(list))])
}

pub fn build_action_args(action: &EngineAction) -> Option<(&'static str, JsonValue)> {
    match action {
        EngineAction::SendBtm {
            sta_mac,
            dialog_token,
            disassoc_imminent,
            abridged,
            validity_period,
            disassoc_timer,
            neighbors,
            ..
        } => {
            let mut pairs = vec![
                ("addr".into(), JsonValue::Str(format_mac_str(sta_mac))),
                ("dialog_token".into(), JsonValue::Int(*dialog_token as i64)),
                (
                    "disassociation_imminent".into(),
                    JsonValue::Bool(*disassoc_imminent),
                ),
            ];
            if *disassoc_imminent && *disassoc_timer > 0 {
                pairs.push((
                    "disassociation_timer".into(),
                    JsonValue::Int(*disassoc_timer as i64),
                ));
            }
            pairs.push(("abridged".into(), JsonValue::Bool(*abridged)));
            pairs.push((
                "validity_period".into(),
                JsonValue::Int(*validity_period as i64),
            ));
            pairs.push((
                "neighbors".into(),
                JsonValue::Array(
                    neighbors
                        .iter()
                        .map(|n| JsonValue::Str(n.clone()))
                        .collect(),
                ),
            ));
            Some(("bss_transition_request", JsonValue::Object(pairs)))
        }
        EngineAction::TriggerBeaconScan {
            sta_mac,
            ssid,
            plan,
            ..
        } => {
            let mut pairs = vec![
                ("addr".into(), JsonValue::Str(format_mac_str(sta_mac))),
                ("ssid".into(), JsonValue::Str(ssid.clone())),
                ("mode".into(), JsonValue::Int(plan.mode as i64)),
                ("duration".into(), JsonValue::Int(plan.duration as i64)),
                ("reporting_detail".into(), JsonValue::Int(0)),
                ("op_class".into(), JsonValue::Int(plan.op_class as i64)),
                ("channel".into(), JsonValue::Int(plan.channel as i64)),
            ];
            if !plan.channel_reports.is_empty() {
                let reports = plan
                    .channel_reports
                    .iter()
                    .map(|g| {
                        let mut elems = Vec::with_capacity(1 + g.channels.len());
                        elems.push(JsonValue::Int(g.op_class as i64));
                        for &ch in &g.channels {
                            elems.push(JsonValue::Int(ch as i64));
                        }
                        JsonValue::Array(elems)
                    })
                    .collect();
                pairs.push(("channel_reports".into(), JsonValue::Array(reports)));
            }
            Some(("rrm_beacon_req", JsonValue::Object(pairs)))
        }
        EngineAction::KickClientBan {
            sta_mac,
            reason,
            deauth,
            ban_time_ms,
            ..
        } => {
            let mut pairs = vec![
                ("addr".into(), JsonValue::Str(format_mac_str(sta_mac))),
                ("reason".into(), JsonValue::Int(*reason as i64)),
                ("deauth".into(), JsonValue::Bool(*deauth)),
            ];
            if *ban_time_ms > 0 {
                pairs.push(("ban_time".into(), JsonValue::Int(*ban_time_ms as i64)));
            }
            Some(("del_client", JsonValue::Object(pairs)))
        }
        EngineAction::EvictStaleClient { sta_mac, .. } => Some((
            "del_client",
            JsonValue::Object(vec![
                ("addr".into(), JsonValue::Str(format_mac_str(sta_mac))),
                ("reason".into(), JsonValue::Int(3)),
                ("deauth".into(), JsonValue::Bool(false)),
                ("ban_time".into(), JsonValue::Int(0)),
            ]),
        )),
        EngineAction::SyncNotify { .. } => None,
    }
}

fn json_cap_present(cval: &JsonValue, key: &str) -> bool {
    match cval.get(key) {
        Some(JsonValue::Bool(b)) => *b,
        Some(JsonValue::Object(pairs)) => !pairs.is_empty(),
        Some(JsonValue::Int(n)) => *n != 0,
        _ => false,
    }
}

/// Apply a `hostapd.<iface>` `get_clients` JSON reply into `RoamEngine` (Patches 100 + 101).
pub fn ingest_hostapd_clients_reply(
    engine: &mut RoamEngine,
    node_name: &str,
    reply: &JsonValue,
    now_ms: u64,
) {
    let Some(freq) = reply.get_u64("freq").map(|v| v as u32) else {
        return;
    };
    let Some(clients_pairs) = reply.get_obj("clients") else {
        return;
    };

    if let Some(ln) = engine.local_nodes.get_mut(node_name) {
        ln.on_clients_freq(freq);
    } else {
        return;
    }
    let is_5g = freq >= 4000;

    // Mark all previously connected STAs on this node as disconnected unless seen in reply
    for sta in engine.stas.values_mut() {
        if let Some(si) = sta.nodes.get_mut(node_name) {
            if si.connected == StaConnState::Connected {
                si.connected = StaConnState::Disconnected;
            }
        }
    }

    let mut n_assoc = 0u32;
    for (mac_str, cval) in clients_pairs {
        let Some(mac) = parse_mac_str(mac_str) else {
            continue;
        };
        let assoc = cval.get_bool("assoc").unwrap_or(false);
        let authorized = cval.get_bool("authorized").unwrap_or(false);
        let has_mld_sta_field = cval.get("mld_sta").is_some();
        let mld_sta = cval.get_bool("mld_sta").unwrap_or(false);
        let cap_vht = json_cap_present(cval, "vht");
        let cap_he = json_cap_present(cval, "he");
        let cap_eht = json_cap_present(cval, "eht");
        let is_mld_node = engine
            .local_nodes
            .get(node_name)
            .is_some_and(|ln| ln.link.mld);

        if !is_mld_node && has_mld_sta_field {
            if let Some(ln) = engine.local_nodes.get_mut(node_name) {
                ln.link.unclassified_mld = true;
            }
        }
        let shared = engine
            .local_nodes
            .get(node_name)
            .is_some_and(LocalNode::shared_ap);

        // Parse capabilities: extended_capabilities bit 19 (byte 2 bit 3) = BSS Transition (802.11v)
        let mut bss_transition = false;
        if let Some(ext) = cval.get_array("extended_capabilities") {
            if let Some(byte2) = ext.get(2).and_then(JsonValue::as_u64) {
                bss_transition = (byte2 & (1 << 3)) != 0;
            }
        }
        let rrm = cval
            .get_array("rrm")
            .and_then(|arr| arr.first())
            .and_then(JsonValue::as_u64)
            .unwrap_or(0) as u8;
        let mbo = cval.get("mbo").is_some();

        if assoc {
            let sta = engine.sta_mut(mac);
            if is_5g {
                sta.seen_5ghz = true;
            } else {
                sta.seen_2ghz = true;
            }
        }

        let si = engine.sta_info_mut(mac, node_name, true);
        si.mld_sta = mld_sta;
        si.legacy_authorized = assoc && authorized && has_mld_sta_field && !mld_sta;
        si.mld_authorized = assoc && authorized && has_mld_sta_field && mld_sta;
        si.dual_band_capable = mld_sta || cap_vht || cap_he || cap_eht;
        si.link_confirmed = false;
        si.bss_transition = bss_transition;
        si.rrm = rrm;
        si.mbo = mbo;
        if shared {
            si.signal = NO_SIGNAL;
        }
        if assoc {
            if si.connected == StaConnState::NotConnected {
                si.connected_since = now_ms;
            }
            si.connected = StaConnState::Connected;
            si.last_connected = now_ms;
            si.seen = now_ms;
            n_assoc += 1;
        } else {
            si.mark_disconnected();
        }
    }

    // Finalize any STA that vanished from `get_clients`
    for sta in engine.stas.values_mut() {
        if let Some(si) = sta.nodes.get_mut(node_name) {
            if si.connected == StaConnState::Disconnected {
                si.mark_disconnected();
            }
        }
    }

    if let Some(ln) = engine.local_nodes.get_mut(node_name) {
        ln.node.n_assoc = n_assoc;
    }
}

/// Extract `[bssid, ssid, nr_hex]` from a `hostapd.*` `rrm_nr_get_own` JSON reply.
pub fn parse_rrm_nr_own_reply(reply: &JsonValue) -> Option<[String; 3]> {
    let arr = reply.get_array("value")?;
    if arr.len() < 3 {
        return None;
    }
    Some([
        arr[0].as_str()?.to_string(),
        arr[1].as_str()?.to_string(),
        arr[2].as_str()?.to_string(),
    ])
}

/// Register a validated `hostapd.*` BSS into `RoamEngine` using its `get_status` reply.
pub fn register_local_node_from_status(
    engine: &mut RoamEngine,
    ubus_name: &str,
    obj_id: u32,
    status_reply: &JsonValue,
    live_ifindex_fn: &dyn Fn(&str) -> u32,
) -> Option<NotifyPolicy> {
    let iface_from_name = ubus_name.strip_prefix("hostapd.")?;
    if iface_from_name.is_empty() {
        return None;
    }
    let link = read_link_identity(status_reply);
    if !link.replied || link.invalid {
        return None;
    }
    if link.mld && !link_name_matches(&link, ubus_name) {
        return None;
    }
    let iface = if link.mld {
        link.ifname.clone()
    } else {
        iface_from_name.to_string()
    };
    let ifindex = live_ifindex_fn(&iface);
    if ifindex == 0 {
        return None;
    }

    let mut ln = LocalNode {
        node: NodeCommon {
            name: ubus_name.to_string(),
            freq: status_reply.get_u64("freq").unwrap_or(0) as u32,
            channel: status_reply.get_u64("channel").unwrap_or(0) as u32,
            op_class: status_reply.get_u64("op_class").unwrap_or(0) as u32,
            disabled: true,
            ..Default::default()
        },
        obj_id,
        iface,
        ifindex: ifindex as i32,
        wiphy: 0,
        nl80211_present: false,
        link: link.clone(),
        poll_in_progress: false,
    };
    if link.mld {
        ln.node.bssid = link.bssid;
        ln.node.ssid = link.ssid;
    } else {
        if let Some(b) = status_reply.get_str("bssid").and_then(parse_mac_str) {
            ln.node.bssid = b;
        }
        if let Some(s) = status_reply.get_str("ssid") {
            ln.node.ssid = s.to_string();
        }
    }

    engine.local_nodes.insert(ubus_name.to_string(), ln);
    engine.check_node_enabled(ubus_name);
    let ln_ref = engine.local_nodes.get(ubus_name)?;
    Some(crate::core::compute_notify_policy(
        &engine.config,
        ln_ref.node.disabled,
        ln_ref.shared_ap(),
    ))
}

/// Execute a single [`EngineAction`] over a live [`UbusClient`].
pub fn execute_ubus_action(client: &mut UbusClient, action: &EngineAction) -> io::Result<()> {
    match action {
        EngineAction::SyncNotify { obj_id, policy, .. } => {
            let _ = client.invoke_id(*obj_id, "notify_response", &build_notify_response_args(*policy));
            let _ = client.invoke_id(
                *obj_id,
                "bss_transition_query_answer",
                &build_btq_answer_args(*policy),
            );
            Ok(())
        }
        other => {
            let obj_id = match other {
                EngineAction::SendBtm { obj_id, .. }
                | EngineAction::TriggerBeaconScan { obj_id, .. }
                | EngineAction::KickClientBan { obj_id, .. }
                | EngineAction::EvictStaleClient { obj_id, .. } => *obj_id,
                EngineAction::SyncNotify { .. } => return Ok(()),
            };
            if let Some((method, args)) = build_action_args(other) {
                let _ = client.invoke_id(obj_id, method, &args)?;
            }
            Ok(())
        }
    }
}
