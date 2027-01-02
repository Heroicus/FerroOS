// SPDX-License-Identifier: GPL-2.0-only
//! Single-threaded POSIX `poll()` daemon event loop for `ferro-roam` (`usteerd`).
//!
//! Multiplexes:
//! - Pure-Rust `ubus_wire` socket (serving `"usteer"` RPCs + receiving `hostapd.*` events)
//! - Non-blocking UDP port `16720` LAN peer sync (`APMSG` TX/RX)
//! - `SIGHUP` non-mutating UCI reload (and clean exit if role becomes inactive or ZMesh takes over)
//! - `local_sta_update` (3 s) + `remote_update_interval` (3 s) + `hostapd.*` discovery backoff timers

use std::collections::BTreeMap;
use std::io;
use std::os::raw::c_int;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use ferro_common::json::JsonValue;
use ferro_wifi_ctl::ubus_wire::{UbusClient, UbusEvent, DEFAULT_UBUS_SOCK};
use ferro_sys::libc_ffi::{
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

/// Discover `hostapd.*` objects via `ubus`, prune stale local nodes absent from the latest lookup,
/// register a dedicated anonymous subscriber object per BSS, subscribe to events, and enable RRM /
/// notify_response / bss_transition_query_answer.
pub(crate) fn discover_hostapd_nodes_with<F>(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    sub_objs: &mut BTreeMap<u32, String>,
    nl: &mut Nl80211Client,
    live_ifindex_fn: &F,
) -> bool
where
    F: Fn(&str) -> u32,
{
    let Ok(entries) = ubus.lookup(Some("hostapd.*")) else {
        return true;
    };

    let mut live_ids: BTreeMap<String, u32> = BTreeMap::new();
    for e in &entries {
        if e.path.starts_with("hostapd.") {
            live_ids.insert(e.path.clone(), e.obj_id);
        }
    }

    // Prune stale local_nodes absent from latest `hostapd.*` lookup or whose object ID changed.
    let stale_names: Vec<String> = engine
        .local_nodes
        .iter()
        .filter_map(|(name, ln)| match live_ids.get(name) {
            Some(&live_id) if live_id == ln.obj_id => None,
            _ => Some(name.clone()),
        })
        .collect();
    for stale in stale_names {
        engine.local_nodes.remove(&stale);
        for sta in engine.stas.values_mut() {
            sta.nodes.remove(&stale);
            sta.measurements.remove(&stale);
        }
        let old_subs: Vec<u32> = sub_objs
            .iter()
            .filter_map(|(&sid, n)| (n == &stale).then_some(sid))
            .collect();
        for sid in old_subs {
            sub_objs.remove(&sid);
            let _ = ubus.remove_object(sid);
        }
    }

    let mut need_retry = entries.is_empty();
    for entry in entries {
        if !entry.path.starts_with("hostapd.") {
            continue;
        }
        let already_subscribed = sub_objs.values().any(|n| n == &entry.path);
        if let Some(existing) = engine.local_nodes.get(&entry.path) {
            if existing.obj_id == entry.obj_id && already_subscribed {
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
            live_ifindex_fn,
        ) else {
            need_retry = true;
            continue;
        };

        let _ = ubus.invoke_id(entry.obj_id, "bss_mgmt_enable", &build_bss_mgmt_enable_args());
        let sub_obj_id = if let Some(existing_sid) = sub_objs
            .iter()
            .find_map(|(&sid, n)| (n == &entry.path).then_some(sid))
        {
            existing_sid
        } else {
            let Ok(sid) = ubus.add_subscriber_object() else {
                engine.local_nodes.remove(&entry.path);
                need_retry = true;
                continue;
            };
            sid
        };
        if ubus.subscribe(entry.obj_id, sub_obj_id).is_err() {
            sub_objs.remove(&sub_obj_id);
            let _ = ubus.remove_object(sub_obj_id);
            engine.local_nodes.remove(&entry.path);
            need_retry = true;
            continue;
        }
        sub_objs.insert(sub_obj_id, entry.path.clone());

        let _ = execute_ubus_action(
            ubus,
            &EngineAction::SyncNotify {
                node_name: entry.path.clone(),
                obj_id: entry.obj_id,
                policy,
            },
        );

        if let Some(ln) = engine.local_nodes.get_mut(&entry.path) {
            if ln.ifindex > 0 && nl.is_available() {
                if let Ok(Some(iface_info)) = nl.get_interface(ln.ifindex as u32) {
                    apply_nl80211_interface(ln, &iface_info);
                }
            }
        }
    }
    need_retry
}

fn discover_hostapd_nodes(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    sub_objs: &mut BTreeMap<u32, String>,
    nl: &mut Nl80211Client,
) -> bool {
    discover_hostapd_nodes_with(ubus, engine, sub_objs, nl, &ifname_to_index)
}

/// Compute `poll(2)` timeout in milliseconds from the earliest timer deadline.
/// Bounded to `[50, 5000]` ms so idle periods do not wake every 1s when no timer is due sooner.
pub(crate) fn compute_poll_timeout_ms(now_ms: u64, next_deadline_ms: u64) -> c_int {
    next_deadline_ms.saturating_sub(now_ms).clamp(50, 5000) as c_int
}

type RrmNrCache = BTreeMap<(String, u32), Vec<[String; 3]>>;

/// Poll all registered local `hostapd.*` nodes (`get_clients`, `get_status`, `rrm_nr_get_own`,
/// `nl80211` station/survey refresh, `rrm_nr_set`) and run roaming decisions.
///
/// Uses a two-pass loop so ALL MLD links refresh STA membership, `nl80211` signal, and RRM NR
/// before any link pushes `rrm_nr_set` or evaluates 2.4G -> 5G band steering.
fn poll_local_nodes_tick(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    nl: &mut Nl80211Client,
    last_pushed_nrs: &mut RrmNrCache,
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
    push_synchronized_rrm_nrs_and_steer_cached(
        ubus,
        engine,
        &node_names,
        now_ms,
        &ifname_to_index,
        last_pushed_nrs,
    );
}

#[cfg(test)]
pub(crate) fn push_synchronized_rrm_nrs_and_steer<F>(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    node_names: &[String],
    now_ms: u64,
    live_ifindex_fn: &F,
) where
    F: Fn(&str) -> u32,
{
    let mut cache = RrmNrCache::new();
    push_synchronized_rrm_nrs_and_steer_cached(
        ubus,
        engine,
        node_names,
        now_ms,
        live_ifindex_fn,
        &mut cache,
    );
}

pub(crate) fn push_synchronized_rrm_nrs_and_steer_cached<F>(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    node_names: &[String],
    now_ms: u64,
    live_ifindex_fn: &F,
    last_pushed_nrs: &mut RrmNrCache,
) where
    F: Fn(&str) -> u32,
{
    // Prune cache entries whose node disappeared or whose hostapd ubus obj_id changed (restart).
    last_pushed_nrs.retain(|(name, oid), _| {
        engine
            .local_nodes
            .get(name)
            .is_some_and(|ln| ln.obj_id == *oid)
    });

    for name in node_names {
        let Some((obj_id, ssid, self_usable)) = engine.local_nodes.get(name).map(|ln| {
            (
                ln.obj_id,
                ln.node.ssid.clone(),
                ln.link_usable(
                    now_ms,
                    engine.config.local_sta_update,
                    live_ifindex_fn(&ln.iface),
                ),
            )
        }) else {
            continue;
        };

        // 5. Push neighbor reports to hostapd (`rrm_nr_set`), strictly filtering `link_usable`
        //    and skipping redundant ubus writes when the effective NR list is unchanged.
        let cache_key = (name.clone(), obj_id);
        if self_usable && !ssid.is_empty() {
            let mut nrs: Vec<[String; 3]> = Vec::new();
            for (other_name, other) in &engine.local_nodes {
                if other_name == name || other.node.ssid != ssid {
                    continue;
                }
                if !other.link_usable(
                    now_ms,
                    engine.config.local_sta_update,
                    live_ifindex_fn(&other.iface),
                ) {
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
                if last_pushed_nrs.get(&cache_key) != Some(&nrs) {
                    let refs: Vec<&[String; 3]> = nrs.iter().collect();
                    if ubus
                        .invoke_id(obj_id, "rrm_nr_set", &build_rrm_nr_set_args(&refs))
                        .is_ok()
                    {
                        last_pushed_nrs.insert(cache_key, nrs);
                    }
                }
            } else {
                last_pushed_nrs.remove(&cache_key);
            }
        } else {
            last_pushed_nrs.remove(&cache_key);
        }

        // 6. Execute roaming / band-steering decision tick
        let actions = engine.tick_local_node(name, now_ms, live_ifindex_fn);
        for act in &actions {
            let _ = execute_ubus_action(ubus, act);
        }
    }
}

fn handle_hostapd_notification<F>(
    engine: &mut RoamEngine,
    node_name: &str,
    method: &str,
    data: &JsonValue,
    now_ms: u64,
    live_ifindex_fn: &F,
) -> Option<EngineAction>
where
    F: Fn(&str) -> u32,
{
    match method {
        "bss-transition-query" => {
            if let Some(mac) = data.get_str("address").and_then(parse_mac_str) {
                let dialog = data.get_u64("dialog-token").unwrap_or(1) as u8;
                return engine.handle_btm_query(node_name, mac, dialog, now_ms, live_ifindex_fn);
            }
        }
        "bss-transition-response" => {
            if let Some(mac) = data.get_str("address").and_then(parse_mac_str) {
                let status = data.get_u64("status-code").unwrap_or(0) as u8;
                engine.handle_btm_response(node_name, mac, status, now_ms);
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
    None
}

pub(crate) fn handle_ubus_event_with<F>(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    sub_objs: &BTreeMap<u32, String>,
    ev: UbusEvent,
    now_ms: u64,
    live_ifindex_fn: &F,
) where
    F: Fn(&str) -> u32,
{
    match ev {
        UbusEvent::Invoke(req) => {
            if let Some(node_name) = sub_objs.get(&req.obj_id).cloned() {
                let act = handle_hostapd_notification(
                    engine,
                    &node_name,
                    &req.method,
                    &req.data,
                    now_ms,
                    live_ifindex_fn,
                );
                let _ = ubus.reply_invoke(
                    &req,
                    if act.is_some() && req.method == "bss-transition-query" {
                        Err(1)
                    } else {
                        Ok(None)
                    },
                );
                if let Some(act) = act {
                    let _ = execute_ubus_action(ubus, &act);
                }
                return;
            }
            let (res, actions) =
                dispatch_ubus_method(engine, &req.method, &req.data, now_ms, live_ifindex_fn);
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
            let Some(node_name) = sub_objs.get(&obj_id).cloned().or_else(|| {
                engine
                    .local_nodes
                    .iter()
                    .find(|(_, ln)| ln.obj_id == obj_id)
                    .map(|(k, _)| k.clone())
            }) else {
                return;
            };
            if let Some(act) = handle_hostapd_notification(
                engine,
                &node_name,
                &method,
                &data,
                now_ms,
                live_ifindex_fn,
            ) {
                let _ = execute_ubus_action(ubus, &act);
            }
        }
        UbusEvent::Subscribers { .. } | UbusEvent::Other(_) => {}
    }
}

fn handle_ubus_event(
    ubus: &mut UbusClient,
    engine: &mut RoamEngine,
    sub_objs: &BTreeMap<u32, String>,
    ev: UbusEvent,
    now_ms: u64,
) {
    handle_ubus_event_with(ubus, engine, sub_objs, ev, now_ms, &ifname_to_index);
}

fn sync_bridge_iface(engine: &RoamEngine) -> &str {
    engine
        .config
        .interfaces
        .first()
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("br-lan")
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
    let mut sub_objs: BTreeMap<u32, String> = BTreeMap::new();
    let mut last_pushed_nrs: RrmNrCache = BTreeMap::new();

    let mut nl = Nl80211Client::new();
    let mut peer_sock = if !engine.config.local_mode {
        PeerSyncSocket::bind_on_iface(
            engine.config.ipv6,
            USTEER_PEER_PORT,
            Some(sync_bridge_iface(&engine)),
        )
        .ok()
    } else {
        None
    };

    let mut now = monotonic_ms();
    let mut retry_delay_ms = 1000u64;
    let mut next_discover_ms = if discover_hostapd_nodes(&mut ubus, &mut engine, &mut sub_objs, &mut nl)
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
            let prev_ipv6 = engine.config.ipv6;
            let prev_iface = sync_bridge_iface(&engine).to_string();
            engine.config = UsteerConfig::load_effective(root);
            let new_iface = sync_bridge_iface(&engine).to_string();
            let actions = engine.sync_all_notify_actions();
            for act in &actions {
                let _ = execute_ubus_action(&mut ubus, act);
            }
            if engine.config.local_mode {
                peer_sock = None;
            } else if peer_sock.is_none() || prev_ipv6 != engine.config.ipv6 || prev_iface != new_iface {
                peer_sock = PeerSyncSocket::bind_on_iface(
                    engine.config.ipv6,
                    USTEER_PEER_PORT,
                    Some(&new_iface),
                )
                .ok();
            }
        }

        // Drain any ubus events buffered during synchronous invoke replies
        while let Some(ev) = ubus.pop_pending_event() {
            now = monotonic_ms();
            handle_ubus_event(&mut ubus, &mut engine, &sub_objs, ev, now);
        }

        now = monotonic_ms();
        let next_deadline = next_local_tick_ms
            .min(next_remote_tick_ms)
            .min(next_discover_ms);
        let timeout_ms = compute_poll_timeout_ms(now, next_deadline);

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
                handle_ubus_event(&mut ubus, &mut engine, &sub_objs, ev, now);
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
            if !engine.config.local_mode && peer_sock.is_none() {
                peer_sock = PeerSyncSocket::bind_on_iface(
                    engine.config.ipv6,
                    USTEER_PEER_PORT,
                    Some(sync_bridge_iface(&engine)),
                )
                .ok();
            }
            let need_retry = discover_hostapd_nodes(&mut ubus, &mut engine, &mut sub_objs, &mut nl);
            if need_retry {
                retry_delay_ms = (retry_delay_ms * 2).min(30_000);
                next_discover_ms = now + retry_delay_ms;
            } else {
                retry_delay_ms = 1000;
                next_discover_ms = now + 30_000;
            }
        }

        if now >= next_local_tick_ms {
            poll_local_nodes_tick(&mut ubus, &mut engine, &mut nl, &mut last_pushed_nrs, now);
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

    for &sid in sub_objs.keys() {
        let _ = ubus.remove_object(sid);
    }
    let _ = ubus.remove_object(usteer_obj_id);
    Ok(())
}
