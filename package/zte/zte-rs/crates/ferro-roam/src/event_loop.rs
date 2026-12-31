// SPDX-License-Identifier: GPL-2.0-only
//! Single-threaded POSIX `poll()` daemon event loop for `ferro-roam` (`usteerd`).
//!
//! Multiplexes:
//! - Pure-Rust `ubus_wire` socket (serving `"usteer"` RPCs + receiving `hostapd.*` events)
//! - Non-blocking UDP port `16720` LAN peer sync (`APMSG` TX/RX)
//! - `SIGHUP` non-mutating UCI reload (and clean exit if role becomes inactive or ZMesh takes over)
//! - `local_sta_update` (3 s) + `remote_update_interval` (3 s) + `hostapd.*` discovery backoff timers

use std::io;
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{UbusClient, UbusEvent, DEFAULT_UBUS_SOCK};
use zte_sys::libc_ffi::{
    ifname_to_index, monotonic_ms, poll, pollfd, signal, EINTR, POLLIN, SIGHUP, SIGINT, SIGPIPE,
    SIGTERM, SIG_IGN,
};

use crate::config::{usteer_has_active_role, UsteerConfig};
use crate::core::{parse_mac_str, EngineAction, RoamEngine};
use crate::nl80211::{
    apply_nl80211_interface, evaluate_nl80211_station, fdb_moved_off_local_wifi_live,
    Nl80211Client,
};
use crate::peer_sync::{
    ingest_remote_apmsg, local_node_ifindexes, prune_expired_remote_nodes, PeerSyncSocket,
    USTEER_PEER_PORT,
};
use crate::ubus_svc::{
    build_bss_mgmt_enable_args, build_rrm_nr_set_args, dispatch_ubus_method, execute_ubus_action,
    ingest_hostapd_clients_reply, parse_rrm_nr_own_reply, register_local_node_from_status,
    usteer_object_spec,
};

static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static RELOAD_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_stop_signal(_sig: c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

extern "C" fn handle_reload_signal(_sig: c_int) {
    RELOAD_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    STOP_FLAG.store(false, Ordering::SeqCst);
    RELOAD_FLAG.store(false, Ordering::SeqCst);
    unsafe {
        signal(SIGPIPE, SIG_IGN);
        signal(SIGTERM, handle_stop_signal as *const () as usize);
        signal(SIGINT, handle_stop_signal as *const () as usize);
        signal(SIGHUP, handle_reload_signal as *const () as usize);
    }
}

/// Discover `hostapd.*` objects via `ubus`, register validated BSSs, subscribe to events,
/// and enable RRM / notify_response / bss_transition_query_answer.
fn discover_hostapd_nodes(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    sub_obj_id: u32,
    nl: &mut Nl80211Client,
) -> bool {
    let Ok(entries) = ubus.lookup(Some("hostapd.*")) else {
        return false;
    };
    let mut need_retry = false;
    for entry in entries {
        if !entry.path.starts_with("hostapd.") {
            continue;
        }
        if let Some(existing) = engine.local_nodes.get(&entry.path) {
            if existing.obj_id == entry.obj_id {
                continue;
            }
        }
        let Ok(status_replies) = ubus.invoke_id(
            entry.obj_id,
            "get_status",
            &JsonValue::Object(Vec::new()),
        ) else {
            need_retry = true;
            continue;
        };
        let Some(status) = status_replies.into_iter().next() else {
            need_retry = true;
            continue;
        };
        let Some(policy) = register_local_node_from_status(
            engine,
            &entry.path,
            entry.obj_id,
            &status,
            &ifname_to_index,
        ) else {
            need_retry = true;
            continue;
        };

        let _ = ubus.invoke_id(entry.obj_id, "bss_mgmt_enable", &build_bss_mgmt_enable_args());
        let _ = ubus.subscribe(entry.obj_id, sub_obj_id);
        let _ = execute_ubus_action(
            ubus,
            &EngineAction::SyncNotify {
                node_name: entry.path.clone(),
                obj_id: entry.obj_id,
                policy,
            },
        );

        if let Some(ln) = engine.local_nodes.get_mut(&entry.path) {
            if ln.ifindex > 0 {
                if let Ok(Some(iface_info)) = nl.get_interface(ln.ifindex as u32) {
                    apply_nl80211_interface(ln, &iface_info);
                }
            }
        }
    }
    need_retry
}

/// Poll all registered local `hostapd.*` nodes (`get_clients`, `get_status`, `rrm_nr_get_own`,
/// `nl80211` station/survey refresh, `rrm_nr_set`) and run roaming decisions.
///
/// Uses a two-pass loop so ALL MLD links refresh STA membership, `nl80211` signal, and RRM NR
/// before any link pushes `rrm_nr_set` or evaluates 2.4G -> 5G band steering.
fn poll_local_nodes_tick(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    nl: &mut Nl80211Client,
    now_ms: u64,
) {
    let node_names: Vec<String> = engine.local_nodes.keys().cloned().collect();

    // Pass 1: Refresh clients, nl80211 station/survey telemetry, status, and own RRM NR on all links.
    for name in &node_names {
        let Some((obj_id, ifindex, freq)) = engine
            .local_nodes
            .get(name)
            .map(|ln| (ln.obj_id, ln.ifindex, ln.node.freq))
        else {
            continue;
        };

        if let Some(ln) = engine.local_nodes.get_mut(name) {
            ln.abort_incomplete_poll();
            ln.poll_start();
        }

        // 1. get_clients
        let clients_ok = match ubus.invoke_id(obj_id, "get_clients", &JsonValue::Object(Vec::new()))
        {
            Ok(mut replies) => {
                if let Some(r) = replies.pop() {
                    ingest_hostapd_clients_reply(engine, name, &r, now_ms);
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };

        // 2. nl80211 station & survey update
        if ifindex > 0 && nl.is_available() {
            if let Ok(Some(iface_info)) = nl.get_interface(ifindex as u32) {
                if let Some(ln) = engine.local_nodes.get_mut(name) {
                    apply_nl80211_interface(ln, &iface_info);
                }
            }
            if let Ok(Some(survey)) = nl.get_survey_for_freq(ifindex as u32, freq) {
                if let Some(ln) = engine.local_nodes.get_mut(name) {
                    if let Some(n) = survey.noise_dbm {
                        ln.node.noise = n as i32;
                    }
                    if let Some(busy) = survey.busy_pct {
                        ln.node.load = busy as i32;
                    }
                }
            }
            if let Ok(stations) = nl.dump_stations(ifindex as u32) {
                if let Some(ln_snap) = engine.local_nodes.get(name).cloned() {
                    for st in &stations {
                        let sta_key = if engine.stas.contains_key(&st.mac) {
                            st.mac
                        } else if let Some(mld) = st.mld_addr {
                            mld
                        } else {
                            st.mac
                        };
                        let mut updated = false;
                        if let Some(sta) = engine.stas.get_mut(&sta_key) {
                            if let Some(si) = sta.nodes.get_mut(name) {
                                if let Some(upd) =
                                    evaluate_nl80211_station(&ln_snap, &sta_key, si, st)
                                {
                                    si.signal = upd.signal_dbm;
                                    if let Some(inact) = upd.inactive_ms {
                                        si.inactive_ms = inact;
                                    }
                                    if let Some(conn_s) = upd.connected_time_sec {
                                        si.connected_since =
                                            now_ms.saturating_sub((conn_s as u64) * 1000);
                                    }
                                    if upd.link_confirmed {
                                        si.link_confirmed = true;
                                    }
                                    updated = true;
                                }
                            }
                        }
                        if updated {
                            engine.band_steering_sta_update(&sta_key, name);
                        }
                    }
                }
            }
        }

        // 3. get_status
        let status_ok = match ubus.invoke_id(obj_id, "get_status", &JsonValue::Object(Vec::new())) {
            Ok(mut replies) => {
                if let Some(r) = replies.pop() {
                    if let Some(ln) = engine.local_nodes.get_mut(name) {
                        ln.on_status_update(&r);
                    }
                    true
                } else {
                    false
                }
            }
            Err(_) => false,
        };

        // 4. rrm_nr_get_own
        let nr_ok = match ubus.invoke_id(obj_id, "rrm_nr_get_own", &JsonValue::Object(Vec::new())) {
            Ok(mut replies) => {
                let parsed = replies.pop().and_then(|r| parse_rrm_nr_own_reply(&r));
                if let Some(ln) = engine.local_nodes.get_mut(name) {
                    ln.on_rrm_nr_update(parsed);
                }
                true
            }
            Err(_) => false,
        };

        if let Some(ln) = engine.local_nodes.get_mut(name) {
            ln.on_poll_complete(now_ms, clients_ok && status_ok && nr_ok);
        }
    }

    // Pass 2: Push synchronized neighbor reports (`rrm_nr_set`) and execute steering decisions.
    for name in &node_names {
        let Some((obj_id, ssid)) = engine
            .local_nodes
            .get(name)
            .map(|ln| (ln.obj_id, ln.node.ssid.clone()))
        else {
            continue;
        };

        // 5. Push neighbor reports to hostapd (`rrm_nr_set`)
        if !ssid.is_empty() {
            let mut nrs: Vec<[String; 3]> = Vec::new();
            for (other_name, other) in &engine.local_nodes {
                if other_name == name || other.node.ssid != ssid {
                    continue;
                }
                if let Some(ref nr) = other.node.rrm_nr {
                    nrs.push([nr.bssid_str.clone(), nr.ssid.clone(), nr.nr_hex.clone()]);
                }
            }
            for rn in engine.remote_nodes.values() {
                if rn.node.ssid != ssid {
                    continue;
                }
                if let Some(ref nr) = rn.node.rrm_nr {
                    nrs.push([nr.bssid_str.clone(), nr.ssid.clone(), nr.nr_hex.clone()]);
                }
            }
            if !nrs.is_empty() {
                let refs: Vec<&[String; 3]> = nrs.iter().collect();
                let _ = ubus.invoke_id(obj_id, "rrm_nr_set", &build_rrm_nr_set_args(&refs));
            }
        }

        // 6. Execute roaming / band-steering decision tick
        let actions = engine.tick_local_node(name, now_ms, ifname_to_index);
        for act in &actions {
            let _ = execute_ubus_action(ubus, act);
        }
    }
}

fn handle_ubus_event(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    ev: UbusEvent,
    now_ms: u64,
) {
    match ev {
        UbusEvent::Invoke(req) => {
            let (res, actions) =
                dispatch_ubus_method(engine, &req.method, &req.data, now_ms, &ifname_to_index);
            let _ = match res {
                Ok(Some(ref val)) => ubus.reply_invoke(&req, Ok(Some(val))),
                Ok(None) => ubus.reply_invoke(&req, Ok(None)),
                Err(code) => ubus.reply_invoke(&req, Err(code)),
            };
            for act in &actions {
                let _ = execute_ubus_action(ubus, act);
            }
        }
        UbusEvent::Notify {
            obj_id,
            method,
            data,
        } => {
            let Some(node_name) = engine
                .local_nodes
                .iter()
                .find(|(_, ln)| ln.obj_id == obj_id)
                .map(|(k, _)| k.clone())
            else {
                return;
            };
            match method.as_str() {
                "bss-transition-query" => {
                    if let Some(mac) = data.get_str("address").and_then(parse_mac_str) {
                        let dialog = data.get_u64("dialog-token").unwrap_or(1) as u8;
                        if let Some(act) = engine.handle_btm_query(
                            &node_name,
                            mac,
                            dialog,
                            now_ms,
                            ifname_to_index,
                        ) {
                            let _ = execute_ubus_action(ubus, &act);
                        }
                    }
                }
                "bss-transition-response" => {
                    if let Some(mac) = data.get_str("address").and_then(parse_mac_str) {
                        let status = data.get_u64("status-code").unwrap_or(0) as u8;
                        engine.handle_btm_response(&node_name, mac, status, now_ms);
                    }
                }
                "beacon-report" => {
                    if let (Some(sta_mac), Some(bssid)) = (
                        data.get_str("address").and_then(parse_mac_str),
                        data.get_str("bssid").and_then(parse_mac_str),
                    ) {
                        let rcpi = data.get_u64("rcpi").unwrap_or(0) as u8;
                        let rsni = data.get_u64("rsni").unwrap_or(0) as u8;
                        engine.handle_beacon_report(sta_mac, bssid, rcpi, rsni, now_ms);
                    }
                }
                _ => {}
            }
        }
        UbusEvent::Subscribers { .. } | UbusEvent::Other(_) => {}
    }
}

/// Run the single-threaded `usteerd` daemon loop until `SIGTERM`/`SIGINT` or role deactivation.
pub fn run_daemon(root: &Path, ubus_sock: Option<&Path>) -> io::Result<()> {
    if !usteer_has_active_role(root) {
        return Ok(());
    }
    install_signal_handlers();

    let cfg = UsteerConfig::load_effective(root);
    let mut engine = RoamEngine::new(cfg);

    let sock_path = ubus_sock.unwrap_or_else(|| Path::new(DEFAULT_UBUS_SOCK));
    let mut ubus = UbusClient::connect(sock_path)?;
    let (usteer_obj_id, _) = ubus.add_object(&usteer_object_spec())?;

    let mut nl = Nl80211Client::new();
    let mut peer_sock = if !engine.config.local_mode {
        PeerSyncSocket::bind(engine.config.ipv6, USTEER_PEER_PORT).ok()
    } else {
        None
    };

    let mut now = monotonic_ms();
    let mut retry_delay_ms = 1000u64;
    let mut next_discover_ms = if discover_hostapd_nodes(&mut ubus, &mut engine, usteer_obj_id, &mut nl)
    {
        now + retry_delay_ms
    } else {
        now + 30_000
    };
    let mut next_local_tick_ms = now + engine.config.local_sta_update.max(500) as u64;
    let mut next_remote_tick_ms = now + engine.config.remote_update_interval.max(1000) as u64;

    while !STOP_FLAG.load(Ordering::Relaxed) {
        if RELOAD_FLAG.swap(false, Ordering::SeqCst) {
            if !usteer_has_active_role(root) {
                break;
            }
            engine.config = UsteerConfig::load_effective(root);
            let actions = engine.sync_all_notify_actions();
            for act in &actions {
                let _ = execute_ubus_action(&mut ubus, act);
            }
            if engine.config.local_mode {
                peer_sock = None;
            } else if peer_sock.is_none() {
                peer_sock = PeerSyncSocket::bind(engine.config.ipv6, USTEER_PEER_PORT).ok();
            }
        }

        // Drain any ubus events buffered during synchronous invoke replies
        while let Some(ev) = ubus.pop_pending_event() {
            now = monotonic_ms();
            handle_ubus_event(&mut ubus, &mut engine, ev, now);
        }

        now = monotonic_ms();
        let next_deadline = next_local_tick_ms
            .min(next_remote_tick_ms)
            .min(next_discover_ms);
        let timeout_ms = next_deadline.saturating_sub(now).clamp(50, 1000) as c_int;

        let mut pfds = [
            pollfd {
                fd: ubus.as_raw_fd(),
                events: POLLIN,
                revents: 0,
            },
            pollfd {
                fd: peer_sock.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
                events: POLLIN,
                revents: 0,
            },
        ];
        let nfds = if peer_sock.is_some() { 2 } else { 1 };
        let rc = unsafe { poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EINTR) {
                continue;
            }
            break;
        }

        now = monotonic_ms();
        if (pfds[0].revents & POLLIN) != 0 {
            if let Ok(ev) = ubus.read_event() {
                handle_ubus_event(&mut ubus, &mut engine, ev, now);
            } else {
                break;
            }
        }

        if nfds == 2 && (pfds[1].revents & POLLIN) != 0 {
            if let Some(ref ps) = peer_sock {
                let local_id = ps.host_id();
                for (src, msg) in ps.drain_incoming() {
                    let cands = ingest_remote_apmsg(&mut engine, src.ip(), local_id, &msg, now);
                    if !cands.is_empty() {
                        let local_ifaces = local_node_ifindexes(&engine);
                        for cand in cands {
                            let acts = engine.try_fdb_evict_stale_sta(
                                cand.sta_mac,
                                &cand.remote_ssid,
                                cand.remote_bssid,
                                cand.remote_connected_age,
                                now,
                                |mac| fdb_moved_off_local_wifi_live(mac, &local_ifaces),
                                |ln, mac| {
                                    (ln.ifindex > 0)
                                        .then(|| nl.get_sta_inactive_ms(ln.ifindex as u32, mac))
                                        .flatten()
                                },
                            );
                            for act in &acts {
                                let _ = execute_ubus_action(&mut ubus, act);
                            }
                        }
                    }
                }
            }
        }

        if now >= next_discover_ms {
            let need_retry = discover_hostapd_nodes(&mut ubus, &mut engine, usteer_obj_id, &mut nl);
            if need_retry {
                retry_delay_ms = (retry_delay_ms * 2).min(30_000);
                next_discover_ms = now + retry_delay_ms;
            } else {
                retry_delay_ms = 1000;
                next_discover_ms = now + 30_000;
            }
        }

        if now >= next_local_tick_ms {
            poll_local_nodes_tick(&mut ubus, &mut engine, &mut nl, now);
            let step = engine.config.local_sta_update.max(500) as u64;
            next_local_tick_ms = now + step;
        }

        if now >= next_remote_tick_ms {
            if !engine.config.local_mode {
                if let Some(ref mut ps) = peer_sock {
                    let _ = ps.broadcast_local(&engine, now);
                }
                prune_expired_remote_nodes(&mut engine, now);
            }
            let step = engine.config.remote_update_interval.max(1000) as u64;
            next_remote_tick_ms = now + step;
        }
    }

    let _ = ubus.remove_object(usteer_obj_id);
    Ok(())
}
