// SPDX-License-Identifier: GPL-2.0-only
//! Unix Domain Socket JSON-RPC 2.0 server at `/var/run/zmesh/zmeshd.sock`.
//!
//! Implements ALL 14 exact JSON-RPC 2.0 methods with byte-for-byte field parity with
//! `ferro-apid/src/zmesh/` and `zmeshd_main.c`:
//! 1. `zmesh.status`
//! 2. `zmesh.dashboard`
//! 3. `zmesh.reload`
//! 4. `zmesh.modules.list`
//! 5. `zmesh.modules.reload`
//! 6. `zmesh.nodes.list`
//! 7. `zmesh.sync`
//! 8. `zmesh.nodes.adopt`
//! 9. `zmesh.roam.trigger`
//! 10. `zmesh.roam.status`
//! 11. `zmesh.pair`
//! 12. `zmesh.node.action`
//! 13. `zmesh.debug.inject_frame`
//! 14. `zmesh.debug.frames`

use std::fs;
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ferro_common::json::JsonValue;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::monotonic_ms;

use crate::controller::{MeshController, NodeExtState};
use crate::crypto::{hex_encode, zeroize_slice};
use crate::ir::{
    format_mac, htmode_format, mac_is_zero, parse_mac, zmesh_chan_bit, zmesh_mode_bit, ActionIr,
    ActionKind, AkmFlags, HostApi, MeshError, MeshRole, NodeCred, NodeIr, RadioIr, RoamReqIr,
    ZMESH_CAP_KICK, ZMESH_CAP_LED, ZMESH_CAP_LOCATE, ZMESH_CAP_PORTS, ZMESH_CAP_RADIO_OVERRIDE,
    ZMESH_CAP_REBOOT, ZMESH_CAP_STEER, ZMESH_CAP_UPGRADE, ZMESH_ETH_P_1905, ZMESH_MAX_BTM_CANDS,
    ZMESH_MAX_PORTS, ZMESH_MAX_RADIOS, ZMESH_MOD_CAP_AGENTLESS_L3, ZMESH_MOD_CAP_ZMESH_EXT,
    ZMESH_RV_BW, ZMESH_RV_CHANNEL, ZMESH_RV_STA, ZMESH_RV_STATE, ZMESH_RV_TXPOWER, ZMESH_RV_UTIL,
    ZMESH_STEER_F_HARD, ZMESH_STEER_F_SOFT, ZMESH_VERSION_STR,
};
use crate::wire_1905::{
    build_11k_nr_body, build_chan_pref_query, build_chan_sel_req, build_client_assoc_ctrl,
    build_map_policy_cfg, calc_chan_opclass, calc_global_opclass, MapPolicyCfg, BAND_24G, BAND_5G,
    MCAST_1905_MAC,
};

pub const IPC_MAX_REQ: usize = 8192;
pub const IPC_MAX_RESP: usize = 262_144;

pub struct IpcServer {
    listener: UnixListener,
    sock_path: PathBuf,
}

impl IpcServer {
    pub fn bind(sock_path: &Path) -> io::Result<Self> {
        if let Some(parent) = sock_path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let _ = fs::remove_file(sock_path);
        let listener = UnixListener::bind(sock_path)?;
        let _ = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o660));
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            sock_path: sock_path.to_path_buf(),
        })
    }

    pub fn accept_and_serve(&self, ctrl: &mut MeshController) {
        for _ in 0..16 {
            match self.listener.accept() {
                Ok((stream, _)) => serve_stream(ctrl, stream),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
    }
}

impl AsRawFd for IpcServer {
    fn as_raw_fd(&self) -> RawFd {
        self.listener.as_raw_fd()
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.sock_path);
    }
}

fn serve_stream(ctrl: &mut MeshController, mut stream: UnixStream) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));

    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned);
    let mut buf = Vec::with_capacity(512);
    let mut line = String::new();
    let mut total = 0usize;
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                if total > IPC_MAX_REQ {
                    let _ = stream.write_all(
                        b"{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"request too large\"}}\n",
                    );
                    return;
                }
                line.push_str(&String::from_utf8_lossy(&buf));
                if buf.ends_with(b"\n") || line.trim().ends_with('}') {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    if line.trim().is_empty() {
        return;
    }
    let resp = handle_rpc_line(ctrl, line.trim());
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn rpc_error(id: Option<u64>, code: i64, msg: &str) -> String {
    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_str("jsonrpc", "2.0");
    if let Some(i) = id {
        w.kv_u64("id", i);
    }
    w.key_obj("error");
    w.kv_i64("code", code);
    w.kv_str("message", msg);
    w.end_obj();
    w.end_obj();
    let mut s = w.into_string();
    s.push('\n');
    s
}

fn rpc_ok_raw(id: Option<u64>, result_json: &str) -> String {
    let mut w = JsonWriter::with_capacity(result_json.len() + 48);
    w.begin_obj();
    w.kv_str("jsonrpc", "2.0");
    if let Some(i) = id {
        w.kv_u64("id", i);
    }
    w.kv_raw("result", result_json);
    w.end_obj();
    let mut s = w.into_string();
    s.push('\n');
    s
}

/// Processes a single JSON-RPC 2.0 request string and returns a newline-terminated JSON-RPC 2.0 response.
pub fn handle_rpc_line(ctrl: &mut MeshController, req_raw: &str) -> String {
    ctrl.state.rpc_count += 1;
    let Ok(root) = JsonValue::parse(req_raw) else {
        return rpc_error(None, -32700, "parse error");
    };
    let id = root.get_u64("id");
    let Some(method) = root.get_str("method") else {
        return rpc_error(id, -32600, "missing method");
    };
    let params = root.get("params").unwrap_or(&root);

    match method {
        "zmesh.status" | "zmesh.dashboard" => rpc_ok_raw(id, &format_status_json(ctrl)),
        "zmesh.reload" => rpc_ok_raw(id, &rpc_reload(ctrl)),
        "zmesh.modules.list" => rpc_ok_raw(id, &ctrl.registry.dump_json()),
        "zmesh.modules.reload" => rpc_ok_raw(id, &rpc_modules_reload(ctrl)),
        "zmesh.nodes.list" => rpc_ok_raw(id, &format_nodes_json(ctrl)),
        "zmesh.sync" => rpc_sync(ctrl, id, params),
        "zmesh.nodes.adopt" => rpc_nodes_adopt(ctrl, id, params),
        "zmesh.roam.trigger" => rpc_roam_trigger(ctrl, id, params),
        "zmesh.roam.status" => rpc_ok_raw(id, &format_roam_status_json(ctrl)),
        "zmesh.pair" => rpc_ok_raw(id, &rpc_pair(ctrl, params)),
        "zmesh.node.action" => rpc_node_action(ctrl, id, params),
        "zmesh.debug.inject_frame" => rpc_inject_frame(ctrl, id, params),
        "zmesh.debug.frames" => rpc_debug_frames(ctrl, id, params),
        _ => {
            if let Some(mut custom) = ctrl.registry.dispatch_ipc_call(&mut ctrl.state, req_raw) {
                if !custom.ends_with('\n') {
                    custom.push('\n');
                }
                custom
            } else {
                rpc_error(id, -32601, "unknown method")
            }
        }
    }
}

fn format_status_json(ctrl: &MeshController) -> String {
    let st = &ctrl.state;
    let now_ms = monotonic_ms();
    let up_ms = now_ms.saturating_sub(st.boot_ms);
    let pair_rem = if st.pair_until_ms > now_ms {
        (st.pair_until_ms - now_ms) / 1000
    } else {
        0
    };
    let mut managed_total = 0u64;
    let mut managed_online = 0u64;
    let mut discovered_cnt = 0u64;
    for i in 0..st.nodes.len() {
        if st.is_node_managed(i) {
            managed_total += 1;
            if st.nodes[i].online {
                managed_online += 1;
            }
        } else {
            discovered_cnt += 1;
        }
    }
    let ext_avail = ctrl.registry.has_capability(ZMESH_MOD_CAP_ZMESH_EXT);

    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_str("version", ZMESH_VERSION_STR);
    w.kv_str("role", st.role.as_str());
    w.kv_str("bridge", &st.bridge);
    w.kv_str("al_mac", &format_mac(&st.net.local_mac));
    w.kv_bool("l2_active", st.net.l2_active);
    w.kv_bool("udp_active", st.net.udp_active);
    w.kv_u64("uptime_ms", up_ms);
    w.kv_u64("nodes_total", managed_total);
    w.kv_u64("nodes_online", managed_online);
    w.kv_u64("discovered_count", discovered_cnt);
    w.kv_u64("modules_loaded", ctrl.registry.slots.len() as u64);
    w.kv_u64("profiles_loaded", ctrl.registry.profiles.len() as u64);
    w.kv_bool("zmesh_ext_loaded", ext_avail);
    w.kv_str("zmesh_agent_status", "ready");
    w.kv_str("pair_mode", if pair_rem > 0 { "wps" } else { "idle" });
    w.kv_u64("pair_remaining", pair_rem);
    w.kv_str("ssid", &st.intent.ssid);
    w.kv_u64("roam_events", st.roam_events);
    w.key_obj("roam_stats");
    w.kv_u64("total", st.roam_events);
    w.kv_u64("hooks_executed", st.roam_hooks_ran);
    w.kv_u64("reactive_migrations", st.dp.reactive_migrations);
    w.kv_u64("npu_roam_flushes", st.dp.npu_roam_flushes);
    w.kv_u64("fdb_flushes", st.dp.fdb_flushes);
    w.kv_u64("rarp_sent", st.dp.rarp_sent);
    w.kv_str("last_mac", &st.last_roam_mac);
    w.kv_u64("last_ts_ms", st.last_roam_ms);
    w.end_obj();
    w.kv_u64("rx_frames", st.net.rx_frames);
    w.kv_u64("tx_frames", st.net.tx_frames);
    w.kv_u64("wsc_handshakes", st.wsc_handshakes);
    w.kv_u64("rpc_count", st.rpc_count);
    w.end_obj();
    w.into_string()
}

fn rpc_reload(ctrl: &mut MeshController) -> String {
    let ok_uci = ctrl.state.load_uci_config();
    let cp = ctrl.state.conf_path.clone();
    let ok_json = ctrl.state.load_json_config(&cp);
    let pdir = ctrl.state.profile_dir.clone();
    let new_profiles = ctrl.registry.scan_profile_dir(&pdir);
    ctrl.state.reconcile_ft_state(monotonic_ms());

    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("ok", ok_uci || ok_json);
    w.kv_str("roam_11r", ctrl.state.roam_cfg.roam_11r_mode.as_str());
    w.kv_bool("effective_11r", ctrl.state.effective_11r);
    w.kv_str("ft_block_reason", &ctrl.state.ft_block_reason);
    w.kv_i64("roam_hysteresis", ctrl.state.roam_cfg.roam_hysteresis as i64);
    w.kv_bool("roam_auto_steer", ctrl.state.roam_cfg.roam_auto_steer);
    w.kv_bool("fast_roam_offload", ctrl.state.roam_cfg.fast_roam_offload);
    w.kv_u64("new_modules", 0);
    w.kv_u64("new_profiles", new_profiles as u64);
    w.end_obj();
    w.into_string()
}

fn rpc_modules_reload(ctrl: &mut MeshController) -> String {
    let pdir = ctrl.state.profile_dir.clone();
    let new_profiles = ctrl.registry.scan_profile_dir(&pdir);
    let mut w = JsonWriter::with_capacity(128);
    w.begin_obj();
    w.kv_u64("new_modules", 0);
    w.kv_u64("new_profiles", new_profiles as u64);
    w.kv_u64("modules_total", ctrl.registry.slots.len() as u64);
    w.kv_u64("profiles_total", ctrl.registry.profiles.len() as u64);
    w.end_obj();
    w.into_string()
}

fn band_name(band: u8) -> &'static str {
    match band {
        0 => "2.4G",
        2 => "6G",
        _ => "5G",
    }
}

fn subband_name(band: u8, subband: u8) -> &'static str {
    match (band, subband) {
        (0, _) => "2g",
        (1, 1) => "5gh",
        (1, _) => "5g",
        _ => "6g",
    }
}

fn write_radio_json(w: &mut JsonWriter, rd: &RadioIr) {
    let v = rd.valid;
    w.begin_obj();
    w.kv_str("ruid", &format_mac(&rd.ruid));
    w.kv_str("bssid", &format_mac(&rd.bssid));
    w.kv_str("band", band_name(rd.band));
    w.kv_str("subband", subband_name(rd.band, rd.subband));
    w.kv_bool("live", v != 0);
    w.kv_bool(
        "up",
        if (v & ZMESH_RV_STATE) != 0 {
            rd.up
        } else {
            !rd.disabled
        },
    );
    if (v & ZMESH_RV_CHANNEL) != 0 || rd.channel > 0 {
        w.kv_u64("channel", rd.channel as u64);
    } else {
        w.key("channel");
        w.val_null();
    }
    if (v & ZMESH_RV_BW) != 0 || rd.bw_mhz > 0 {
        w.kv_u64("bw_mhz", rd.bw_mhz as u64);
    } else {
        w.key("bw_mhz");
        w.val_null();
    }
    if rd.htmode.is_empty() {
        w.key("htmode");
        w.val_null();
    } else {
        w.kv_str("htmode", &rd.htmode);
    }
    if (v & ZMESH_RV_TXPOWER) != 0 || rd.txpower > 0 {
        w.kv_i64("txpower", rd.txpower as i64);
    } else {
        w.key("txpower");
        w.val_null();
    }
    w.kv_str("power_level", &rd.power_level);
    w.kv_str("txpower_label", &rd.txpower_label);
    if (v & ZMESH_RV_UTIL) != 0 || rd.chan_util_pct > 0 {
        w.kv_u64("chan_util_pct", rd.chan_util_pct as u64);
    } else {
        w.key("chan_util_pct");
        w.val_null();
    }
    if (v & ZMESH_RV_STA) != 0 || rd.sta_count > 0 {
        w.kv_u64("sta_count", rd.sta_count as u64);
    } else {
        w.key("sta_count");
        w.val_null();
    }
    w.kv_bool("disabled", rd.disabled);
    w.kv_str("ssid", &rd.ssid);
    w.kv_str("chan_pref_summary", &rd.chan_pref_summary);
    if rd.cfg_known {
        w.kv_u64("cfg_channel", rd.cfg_channel as u64);
        w.kv_str("cfg_htmode", &rd.cfg_htmode);
        w.kv_i64("cfg_txpower", rd.cfg_txpower as i64);
    }
    w.kv_str("cfg_state", "applied");
    w.kv_str("cfg_error", "");
    if rd.chans != 0 {
        w.key_arr("supported_channels");
        w.val_str("auto");
        for k in 1u8..234 {
            if let Some(bit) = zmesh_chan_bit(rd.band, k) {
                if ((rd.chans >> bit) & 1) != 0 {
                    w.val_str(&k.to_string());
                }
            }
        }
        w.end_arr();
    }
    if rd.modes != 0 {
        w.key_arr("supported_htmodes");
        for g in 0u8..4 {
            for wi in 0u8..5 {
                if (rd.modes & zmesh_mode_bit(g, wi)) != 0 {
                    w.val_str(&htmode_format(g, 20u16 << wi));
                }
            }
        }
        w.end_arr();
    }
    w.end_obj();
}

fn format_nodes_json(ctrl: &MeshController) -> String {
    let st = &ctrl.state;
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_u64("count", st.nodes.len() as u64);
    w.key_arr("nodes");

    for (i, nd) in st.nodes.iter().enumerate() {
        let mac = format_mac(&nd.al_mac);
        let is_m2 = st.node_ext.get(i).is_some_and(|e| e.wsc_m2_sent);
        let is_enr = st.gate.is_enrolled_or_alias(&nd.al_mac);
        let is_mgd = st.is_node_managed(i);
        let pmac = if !mac_is_zero(&nd.parent_mac) {
            format_mac(&nd.parent_mac)
        } else if is_mgd
            && nd.online
            && st.role.is_controller()
            && nd.hops <= 1
            && !mac_is_zero(&st.net.local_mac)
        {
            format_mac(&st.net.local_mac)
        } else {
            String::new()
        };

        w.begin_obj();
        w.kv_str("node_id", &mac);
        w.kv_str("al_mac", &mac);
        w.kv_str("parent_mac", &pmac);
        w.kv_str("name", &nd.name);
        w.kv_str("vendor", &nd.vendor);
        w.kv_str("model", &nd.model);
        w.kv_str("serial_number", &nd.serial_number);
        w.kv_str("gpon_sn", &nd.serial_number);
        w.kv_str("proto_id", &nd.proto_id);
        w.kv_str("profile_id", &nd.profile_id);
        w.kv_str("ip", &nd.mgmt_ip);
        w.kv_str("fw_ver", &nd.fw_ver);
        w.kv_str("hw_ver", &nd.hw_ver);
        w.kv_str("eth_layout", &nd.eth_layout);
        w.kv_str(
            "role",
            if st.role != MeshRole::Agent {
                MeshRole::Agent.as_str()
            } else {
                nd.role.as_str()
            },
        );
        w.kv_str("backhaul_type", nd.backhaul.as_str());
        w.kv_str("backhaul_port", &nd.backhaul_port);
        w.kv_u64("hops", nd.hops.max(1) as u64);
        w.kv_i64("link_rssi_dbm", nd.link_rssi_dbm as i64);
        w.kv_u64("link_tx_mbps", nd.link_tx_mbps as u64);
        w.kv_u64("link_rx_mbps", nd.link_rx_mbps as u64);
        w.kv_i64("light_state", nd.light_state as i64);
        w.kv_bool("encrypted_ready", nd.encrypted_ready);
        w.kv_bool("wsc_m2_sent", is_m2);
        w.kv_bool("enrolled", is_enr);
        w.kv_bool("need_re_pair", nd.need_re_pair);
        w.kv_str("tx_status", &nd.tx_status);
        w.kv_bool("ssh_managed", nd.ssh_managed);
        w.kv_bool("managed", is_mgd);
        w.kv_bool("online", nd.online);
        w.kv_u64("rx_packets", nd.rx_packets as u64);
        w.kv_u64("last_seen_ms", nd.last_seen_ms);

        w.key_obj("capabilities");
        w.kv_bool("led", (nd.caps_mask & ZMESH_CAP_LED) != 0);
        w.kv_bool("locate", (nd.caps_mask & ZMESH_CAP_LOCATE) != 0);
        w.kv_bool("reboot", (nd.caps_mask & ZMESH_CAP_REBOOT) != 0);
        w.kv_bool("radio_cfg", (nd.caps_mask & ZMESH_CAP_RADIO_OVERRIDE) != 0);
        w.kv_bool("radio_override", (nd.caps_mask & ZMESH_CAP_RADIO_OVERRIDE) != 0);
        w.kv_bool("upgrade", (nd.caps_mask & ZMESH_CAP_UPGRADE) != 0);
        w.kv_bool("firmware_upgrade", (nd.caps_mask & ZMESH_CAP_UPGRADE) != 0);
        w.kv_bool("ports", (nd.caps_mask & ZMESH_CAP_PORTS) != 0);
        w.kv_bool("steer", (nd.caps_mask & ZMESH_CAP_STEER) != 0);
        w.kv_bool("kick", (nd.caps_mask & ZMESH_CAP_KICK) != 0);
        w.end_obj();

        w.key_arr("ports");
        for pt in nd.ports.iter().take(ZMESH_MAX_PORTS) {
            w.begin_obj();
            w.kv_u64("slot", pt.slot as u64);
            w.kv_str("ifname", &pt.ifname);
            w.kv_str("label", &pt.label);
            w.kv_str("role", &pt.role);
            w.kv_bool("up", pt.up);
            w.kv_bool("is_uplink", pt.is_uplink);
            w.kv_u64("speed_mbps", pt.speed_mbps as u64);
            w.kv_u64("max_speed_mbps", pt.max_speed_mbps as u64);
            w.kv_str("duplex", &pt.duplex);
            w.end_obj();
        }
        w.end_arr();

        w.key_arr("radios");
        for rd in nd.radios.iter().take(ZMESH_MAX_RADIOS) {
            write_radio_json(&mut w, rd);
        }
        w.end_arr();

        w.key_arr("clients");
        if nd.online {
            if let Some(clis) = st.node_clients.get(i) {
                for rec in clis {
                    let c = &rec.info;
                    w.begin_obj();
                    w.kv_str("mac", &format_mac(&c.mac));
                    w.kv_str("bssid", &format_mac(&c.bssid));
                    w.kv_str("ip", &c.ip);
                    w.kv_str("hostname", &c.hostname);
                    w.kv_str("conn_type", &c.conn_type);
                    w.kv_str("band", &c.band);
                    w.kv_str("vap_role", &c.vap_role);
                    w.kv_str("port_label", &c.port_label);
                    w.kv_str("phy_mode", &c.phy_mode);
                    w.kv_i64("signal_dbm", c.signal_dbm as i64);
                    w.kv_u64("tx_mbps", c.tx_mbps as u64);
                    w.kv_u64("rx_mbps", c.rx_mbps as u64);
                    w.kv_u64("online_sec", c.online_sec as u64);
                    w.end_obj();
                }
            }
        }
        w.end_arr();
        w.end_obj();
    }

    w.end_arr();
    w.end_obj();
    w.into_string()
}

fn node_may_get_profile(ctrl: &MeshController, nd: &NodeIr) -> bool {
    if ctrl.state.is_node_unbound(nd.al_mac) {
        return false;
    }
    if matches!(
        nd.proto_id.as_str(),
        "tplink_tpds" | "owrt_ubus" | "aimesh" | "zml2"
    ) {
        return true;
    }
    ctrl.state.peer_admitted(nd.al_mac)
}

fn apply_intent_params(state: &mut crate::controller::ControllerState, params: &JsonValue) -> bool {
    let mut changed = false;
    if let Some(s) = params.get_str("ssid").filter(|s| !s.is_empty()) {
        state.intent.ssid = s.to_string();
        changed = true;
    }
    if let Some(e) = params.get_str("encryption").filter(|s| !s.is_empty()) {
        state.intent.akm_mask = AkmFlags::from_encryption_str(e);
        changed = true;
    }
    if let Some(p) = params.get_str("passphrase") {
        if !p.is_empty() || state.intent.akm_mask.is_open_or_owe() {
            state.intent.passphrase = p.to_string();
            changed = true;
        }
    }
    if let Some(sc) = params.get_bool("smart_connect") {
        state.roam_cfg.smart_connect = sc;
        state.intent.split_band = !sc;
        changed = true;
    }
    if let Some(s5) = params.get_str("ssid_5g") {
        state.intent.ssid_5g = s5.to_string();
        changed = true;
    }
    if let Some(e5) = params.get_str("encryption_5g") {
        state.intent.akm_mask_5g = if e5.is_empty() {
            AkmFlags::new(0)
        } else {
            AkmFlags::from_encryption_str(e5)
        };
        changed = true;
    }
    if let Some(p5) = params.get_str("passphrase_5g") {
        if !p5.is_empty()
            || !state.intent.split_band
            || state.intent.akm_mask_5g.bits() == 0
            || state.intent.akm_mask_5g.is_open_or_owe()
        {
            state.intent.passphrase_5g = p5.to_string();
            changed = true;
        }
    }
    changed
}

fn rpc_sync(ctrl: &mut MeshController, id: Option<u64>, params: &JsonValue) -> String {
    if ctrl.state.role == MeshRole::Agent {
        return rpc_error(id, -32001, "zmesh.sync registrar RPC rejected in agent role");
    }
    let mut only_idx: Option<usize> = None;
    if let Some(mac_s) = params.get_str("al_mac").filter(|s| !s.is_empty()) {
        let Some(mac) = parse_mac(mac_s) else {
            return rpc_ok_raw(id, r#"{"ok":false,"error":"node not found"}"#);
        };
        let Some(idx) = ctrl.state.find_node_idx(&mac) else {
            return rpc_ok_raw(id, r#"{"ok":false,"error":"node not found"}"#);
        };
        if !node_may_get_profile(ctrl, &ctrl.state.nodes[idx]) {
            return rpc_ok_raw(id, r#"{"ok":false,"error":"node is not admitted"}"#);
        }
        if !ctrl.state.nodes[idx].online {
            return rpc_ok_raw(id, r#"{"ok":false,"error":"node offline"}"#);
        }
        only_idx = Some(idx);
    }

    let _ = apply_intent_params(&mut ctrl.state, params);

    let now_ms = monotonic_ms();
    ctrl.state.rebuild_fronthaul();
    ctrl.state.renew_profile_loaded();
    ctrl.state.reconcile_ft_state(now_ms);
    ctrl.state.intent.tx_id = ctrl.state.intent.tx_id.wrapping_add(1);
    ctrl.state.sync_count += 1;

    let mut dispatched = 0u64;
    let mut skipped = 0u64;
    let mut failed = 0u64;
    let intent_snap = ctrl.state.intent.clone();
    let sync_act = ActionIr {
        kind: ActionKind::WirelessSync,
        ..Default::default()
    };

    for i in 0..ctrl.state.nodes.len() {
        if let Some(one) = only_idx {
            if i != one {
                continue;
            }
        } else if !ctrl.state.nodes[i].online {
            continue;
        }
        if !node_may_get_profile(ctrl, &ctrl.state.nodes[i]) {
            skipped += 1;
            continue;
        }
        let mut nd_clone = ctrl.state.nodes[i].clone();
        let proto = ctrl.state.nodes[i].proto_id.clone();
        let is_wsc_proto = matches!(proto.as_str(), "easymesh" | "zte_oem" | "zmesh_ext");
        let (s2, p2, a2) = intent_snap.band_cred(0);
        let (s5, p5, a5) = intent_snap.band_cred(1);
        let split_diff = intent_snap.split_band && (s2 != s5 || p2 != p5 || a2 != a5);

        let mut node_sent = ctrl
            .registry
            .exec_action(&mut ctrl.state, &mut nd_clone, &sync_act)
            .is_ok();
        if node_sent {
            ctrl.state.nodes[i] = nd_clone;
        } else if is_wsc_proto && (proto != "zmesh_ext" || split_diff) {
            // Issue #22: For split-band 2.4G/5G configs (and stock EasyMesh/ZTE OEM agents),
            // trigger per-band WSC M1->M2 via unicast AP-Autoconfig Renew rather than pushing a
            // single-band 2.4G-only IntentDelta that would overwrite 5G with 2.4G credentials.
            let al = nd_clone.al_mac;
            node_sent = ctrl.state.send_autocfg_renew(al, &[BAND_24G, BAND_5G]);
            if proto == "zte_oem" && !split_diff {
                if let Ok(tx) = ctrl.registry.lower_intent(&ctrl.state.nodes[i], &intent_snap) {
                    if ctrl.state.net.send_l2(tx.dst_mac, tx.ethertype, &tx.payload).is_ok() {
                        node_sent = true;
                    }
                }
            }
        } else if let Ok(tx) = ctrl.registry.lower_intent(&ctrl.state.nodes[i], &intent_snap) {
            if ctrl.state.net.send_l2(tx.dst_mac, tx.ethertype, &tx.payload).is_ok() {
                node_sent = true;
            }
        }
        if node_sent {
            dispatched += 1;
            ctrl.state.reset_node_renew(i, now_ms);
        } else {
            failed += 1;
        }
    }
    if only_idx.is_none() && (dispatched > 0 || skipped == 0) {
        if ctrl
            .state
            .send_autocfg_renew(MCAST_1905_MAC, &[BAND_24G, BAND_5G])
        {
            dispatched = dispatched.max(1);
        }
    }

    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_u64("tx_id", ctrl.state.intent.tx_id as u64);
    w.kv_u64("dispatched", dispatched);
    w.kv_u64("queued", 0);
    w.kv_u64("failed", failed);
    w.kv_u64("not_admitted", skipped);
    w.end_obj();
    rpc_ok_raw(id, &w.into_string())
}

fn rpc_nodes_adopt(ctrl: &mut MeshController, id: Option<u64>, params: &JsonValue) -> String {
    let host_s = params.get_str("host").unwrap_or("").trim().to_string();
    let prof = params.get_str("profile").unwrap_or("").trim().to_string();
    let proto = params.get_str("proto").unwrap_or("").trim().to_string();
    let user = params.get_str("username").unwrap_or("").trim().to_string();
    let mut pass = params.get_str("password").unwrap_or("").to_string();
    let mac_s = params.get_str("al_mac").unwrap_or("").trim().to_string();
    let port = params.get_u64("port").unwrap_or(0) as u16;

    // L2 1905 / FTTR / EasyMesh onboarding path
    if (matches!(proto.as_str(), "zte_oem" | "easymesh") || host_s.is_empty()) && !mac_s.is_empty()
    {
        let mut pb = pass.into_bytes();
        zeroize_slice(&mut pb);
        let Some(adopt_mac) = parse_mac(&mac_s).filter(|m| !mac_is_zero(m)) else {
            return rpc_error(id, -32602, "invalid al_mac");
        };
        if !ctrl.state.role.is_controller() {
            return rpc_error(id, -32002, "controller L2 1905 transport not active");
        }
        ctrl.state.unbound_macs.retain(|m| *m != adopt_mac);
        ctrl.state.gate.enroll(adopt_mac);
        let now_ms = monotonic_ms();
        if ctrl.state.pair_until_ms < now_ms + 120_000 {
            ctrl.state.pair_until_ms = now_ms + 120_000;
        }
        let eff_proto = if !proto.is_empty() {
            proto
        } else if let Some(idx) = ctrl.state.find_node_idx(&adopt_mac) {
            ctrl.state.nodes[idx].need_re_pair = false;
            ctrl.state.nodes[idx].tx_status = "enrolling".to_string();
            ctrl.state.node_ext[idx] = NodeExtState::default();
            if !ctrl.state.nodes[idx].proto_id.is_empty() {
                ctrl.state.nodes[idx].proto_id.clone()
            } else {
                "easymesh".to_string()
            }
        } else {
            "easymesh".to_string()
        };
        ctrl.state.send_discovery();
        let _ = ctrl
            .state
            .send_autocfg_renew(adopt_mac, &[BAND_24G, BAND_5G]);
        ctrl.state.send_topo_query(adopt_mac);

        let mut w = JsonWriter::with_capacity(160);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "enrolling");
        w.kv_str("al_mac", &format_mac(&adopt_mac));
        w.kv_str("proto_id", &eff_proto);
        w.end_obj();
        return rpc_ok_raw(id, &w.into_string());
    }

    // L3 Agentless adoption (owrt_ubus / aimesh / tplink_tpds)
    let has_l3 = ctrl.registry.has_capability(ZMESH_MOD_CAP_AGENTLESS_L3);
    if has_l3 && proto != "zmesh_ext" && !host_s.is_empty() {
        let chosen = if !proto.is_empty() {
            if ctrl.registry.has_module(&proto) {
                Some(proto.clone())
            } else {
                None
            }
        } else {
            ctrl.registry
                .first_with_capability(ZMESH_MOD_CAP_AGENTLESS_L3)
                .map(str::to_string)
        };
        let Some(chosen_proto) = chosen else {
            let mut pb = pass.into_bytes();
            zeroize_slice(&mut pb);
            return rpc_error(id, -32001, "requested agentless protocol module not loaded");
        };
        let adopt_mac = parse_mac(&mac_s)
            .filter(|m| !mac_is_zero(m))
            .or_else(|| {
                ctrl.state
                    .find_node_idx_by_host(&host_s)
                    .map(|i| ctrl.state.nodes[i].al_mac)
            })
            .unwrap_or_else(|| MeshController::synthetic_l3_mac(&host_s));

        ctrl.state.unbound_macs.retain(|m| *m != adopt_mac);
        ctrl.state.node_creds.insert(
            adopt_mac,
            NodeCred {
                host: host_s.clone(),
                port: if port > 0 { port } else { 80 },
                username: if !user.is_empty() {
                    user
                } else {
                    ctrl.state.default_user.clone()
                },
                password: if !pass.is_empty() {
                    std::mem::take(&mut pass)
                } else {
                    ctrl.state.default_pass.clone()
                },
                has_explicit: true,
            },
        );
        let mut pb = pass.into_bytes();
        zeroize_slice(&mut pb);

        let Some(idx) = ctrl.state.upsert_node(adopt_mac, &chosen_proto) else {
            return rpc_error(id, -32000, "node table full");
        };
        ctrl.state.nodes[idx].proto_id = chosen_proto.clone();
        ctrl.state.nodes[idx].mgmt_ip = host_s.clone();
        if !prof.is_empty() {
            ctrl.state.nodes[idx].profile_id = prof;
        }
        ctrl.state.nodes[idx].need_re_pair = false;
        ctrl.state.nodes[idx].tx_status = "adopting".to_string();

        let mut nd_clone = ctrl.state.nodes[idx].clone();
        let act = ActionIr {
            kind: ActionKind::Adopt,
            ..Default::default()
        };
        let _ = ctrl
            .registry
            .exec_action(&mut ctrl.state, &mut nd_clone, &act);
        ctrl.state.nodes[idx] = nd_clone;

        let mut w = JsonWriter::with_capacity(192);
        w.begin_obj();
        w.kv_bool("ok", true);
        w.kv_str("status", "adopting");
        w.kv_str("al_mac", &format_mac(&adopt_mac));
        w.kv_str("host", &host_s);
        w.kv_str("proto_id", &chosen_proto);
        w.end_obj();
        return rpc_ok_raw(id, &w.into_string());
    }

    let mut pb = pass.into_bytes();
    zeroize_slice(&mut pb);
    if !ctrl.registry.has_capability(ZMESH_MOD_CAP_ZMESH_EXT) {
        return rpc_error(id, -32001, "no agentless L3 or zmesh_ext module loaded");
    }
    let mut w = JsonWriter::with_capacity(192);
    w.begin_obj();
    w.kv_str("status", "wip");
    w.kv_str("host", &host_s);
    w.kv_str("profile", if prof.is_empty() { "none" } else { &prof });
    w.kv_str("message", "zmesh-agent onboarding ready");
    w.end_obj();
    rpc_ok_raw(id, &w.into_string())
}

fn rpc_roam_trigger(ctrl: &mut MeshController, id: Option<u64>, params: &JsonValue) -> String {
    let Some(sta_s) = params.get_str("sta_mac") else {
        return rpc_error(id, -32602, "invalid sta_mac");
    };
    let Some(sta_mac) = parse_mac(sta_s).filter(|m| !mac_is_zero(m)) else {
        return rpc_error(id, -32602, "invalid sta_mac");
    };
    let dst_s = params
        .get_str("dst_bssid")
        .or_else(|| params.get_str("target_bssid"))
        .unwrap_or("");
    let Some(dst_bssid) = parse_mac(dst_s).filter(|b| ctrl.state.is_valid_steer_target(b)) else {
        let mut w = JsonWriter::with_capacity(128);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("sta_mac", sta_s);
        w.kv_str("error", "invalid_target_bssid");
        w.kv_u64("frames_sent", 0);
        w.end_obj();
        return rpc_ok_raw(id, &w.into_string());
    };
    let Some((src_slot, src_bssid, src_band)) = ctrl.state.locate_sta_owner(&sta_mac) else {
        let mut w = JsonWriter::with_capacity(128);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("sta_mac", sta_s);
        w.kv_str("error", "sta_not_associated");
        w.kv_u64("frames_sent", 0);
        w.end_obj();
        return rpc_ok_raw(id, &w.into_string());
    };

    let force_hard = params
        .get_str("mode")
        .is_some_and(|m| m.eq_ignore_ascii_case("hard"))
        || params.get_bool("force").unwrap_or(ctrl.state.roam_cfg.roam_force);
    let disassoc_timer = params
        .get_u64("disassoc_timer")
        .map(|v| v.min(65535) as u16)
        .unwrap_or(if force_hard { 100 } else { 0 });

    let cands = ctrl.state.collect_roam_cand_pool();
    let mut dst_channel = ctrl.state.bssid_channel(&dst_bssid);
    let mut dst_op_class = 0u8;
    let mut dst_owner_al = [0u8; 6];
    let mut cand_nr_hex = Vec::new();
    const PREFS: [u8; 3] = [0xff, 0xc8, 0x96];

    if let Some(cb) = cands.iter().find(|c| c.bssid == dst_bssid) {
        dst_channel = cb.channel;
        dst_op_class = cb.op_class;
        dst_owner_al = cb.owner_al;
        if let Some((_, hex)) = build_11k_nr_body(
            &cb.bssid,
            cb.band,
            cb.channel,
            cb.bw_mhz,
            cb.is_he,
            ctrl.state.effective_11r && cb.has_11r,
            true,
            PREFS[0],
        ) {
            cand_nr_hex.push(hex);
        }
    }
    if dst_channel == 0 {
        let mut w = JsonWriter::with_capacity(128);
        w.begin_obj();
        w.kv_bool("ok", false);
        w.kv_str("sta_mac", sta_s);
        w.kv_str("error", "target_channel_unknown");
        w.kv_u64("frames_sent", 0);
        w.end_obj();
        return rpc_ok_raw(id, &w.into_string());
    }
    if dst_op_class == 0 {
        dst_op_class = calc_global_opclass(if dst_channel <= 14 { 0 } else { 1 }, dst_channel, 80);
    }

    let req = RoamReqIr {
        sta_mac,
        src_bssid,
        dst_bssid,
        dst_channel,
        dst_op_class,
        disassoc_timer,
        steer_flags: if force_hard {
            ZMESH_STEER_F_HARD
        } else {
            ZMESH_STEER_F_SOFT
        },
        wildcard_target: false,
        cand_nr_hex: cand_nr_hex
            .into_iter()
            .take(ZMESH_MAX_BTM_CANDS)
            .collect(),
        ifname: String::new(),
    };
    let now_ms = monotonic_ms();
    match ctrl.dispatch_unicast_steer(src_slot, src_band, dst_owner_al, &req, now_ms) {
        Ok(()) => {
            ctrl.state.roam_events += 1;
            ctrl.state.last_roam_mac = sta_s.to_string();
            ctrl.state.last_roam_ms = now_ms;
            let mut w = JsonWriter::with_capacity(160);
            w.begin_obj();
            w.kv_bool("ok", true);
            w.kv_str("sta_mac", sta_s);
            w.kv_u64("src_slot", src_slot as u64);
            w.kv_str("mode", if force_hard { "hard" } else { "soft" });
            w.kv_u64("frames_sent", 1);
            w.kv_u64("hooks_executed", 0);
            w.end_obj();
            rpc_ok_raw(id, &w.into_string())
        }
        Err(e) => {
            let mut w = JsonWriter::with_capacity(128);
            w.begin_obj();
            w.kv_bool("ok", false);
            w.kv_str("sta_mac", sta_s);
            w.kv_str("error", e.as_rpc_str());
            w.kv_u64("frames_sent", 0);
            w.end_obj();
            rpc_ok_raw(id, &w.into_string())
        }
    }
}

fn format_roam_status_json(ctrl: &mut MeshController) -> String {
    ctrl.state.reconcile_ft_state(monotonic_ms());
    let st = &ctrl.state;
    let cands = st.collect_roam_cand_pool();

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("effective_11r", st.effective_11r);
    w.kv_str("roam_11r_mode", st.roam_cfg.roam_11r_mode.as_str());
    w.kv_str("mdid", &format!("{:04x}", st.ft_mdid()));
    w.kv_bool("zte_ft", st.zte_ft);
    w.kv_bool("has_hetero_nodes", st.has_hetero_11r);
    w.kv_str("ft_block_reason", &st.ft_block_reason);
    w.kv_u64("ft_transitions", st.ft_transitions);
    w.kv_bool("roam_11k", st.roam_cfg.roam_11k);
    w.kv_bool("roam_11v", st.roam_cfg.roam_11v);
    w.kv_bool("band_steering", st.roam_cfg.band_steering);
    w.kv_bool("roam_auto_steer", st.roam_cfg.roam_auto_steer);
    w.kv_i64("roam_hysteresis", st.roam_cfg.roam_hysteresis as i64);
    w.kv_u64("roam_cooldown", st.roam_cfg.roam_cooldown_sec as u64);
    w.kv_i64("roam_rssi_2g", st.roam_cfg.roam_rssi_2g as i64);
    w.kv_i64("roam_rssi_5g", st.roam_cfg.roam_rssi_5g as i64);
    w.kv_bool("fast_roam_offload", st.roam_cfg.fast_roam_offload);

    w.key_arr("local_radios");
    for rad in &st.local_radios {
        if !rad.present || rad.disabled {
            continue;
        }
        w.begin_obj();
        w.kv_str("ifname", &rad.ifname);
        w.kv_str("bssid", &format_mac(&rad.bssid));
        w.kv_str("ssid", &rad.ssid);
        w.kv_u64("band", rad.band as u64);
        w.kv_u64("channel", rad.channel as u64);
        w.kv_u64("bw_mhz", rad.bw_mhz as u64);
        w.kv_u64("chan_util_pct", rad.chan_util_pct as u64);
        w.kv_u64("nr_hash", rad.nr_hash as u64);
        w.end_obj();
    }
    w.end_arr();

    w.key_arr("nr_candidates");
    for cb in &cands {
        let nr26 = build_11k_nr_body(
            &cb.bssid,
            cb.band,
            cb.channel,
            cb.bw_mhz,
            cb.is_he,
            st.effective_11r && cb.has_11r,
            false,
            0,
        )
        .map(|(_, h)| h)
        .unwrap_or_default();
        let btm32 = build_11k_nr_body(
            &cb.bssid,
            cb.band,
            cb.channel,
            cb.bw_mhz,
            cb.is_he,
            st.effective_11r && cb.has_11r,
            true,
            0xff,
        )
        .map(|(_, h)| h)
        .unwrap_or_default();
        w.begin_obj();
        w.kv_u64("slot", cb.slot as u64);
        w.kv_str("owner_al", &format_mac(&cb.owner_al));
        w.kv_str("proto_id", &cb.proto_id);
        w.kv_str("bssid", &format_mac(&cb.bssid));
        w.kv_str("ssid", &cb.ssid);
        w.kv_u64("band", cb.band as u64);
        w.kv_u64("channel", cb.channel as u64);
        w.kv_u64("op_class", cb.op_class as u64);
        w.kv_bool("has_11r", cb.has_11r);
        w.kv_str("nr_hex26", &nr26);
        w.kv_str("btm_hex32", &btm32);
        w.end_obj();
    }
    w.end_arr();

    w.key_obj("datapath");
    w.kv_u64("reactive_migrations", st.dp.reactive_migrations);
    w.kv_u64("roam_events", st.roam_events);
    w.kv_bool("npu_available", st.dp.npu_available());
    w.kv_u64("npu_roam_flushes", st.dp.npu_roam_flushes);
    w.kv_u64("npu_flushed_fdb", st.dp.npu_flushed_fdb);
    w.kv_u64("npu_flushed_flows", st.dp.npu_flushed_flows);
    w.kv_u64("fdb_flushes", st.dp.fdb_flushes);
    w.kv_u64("rarp_sent", st.dp.rarp_sent);
    w.kv_u64("idem_suppressed", st.dp.idem_suppressed);
    w.end_obj();

    w.key_obj("steering");
    w.kv_u64("soft_btm_sent", st.roam.soft_btm_sent);
    w.kv_u64("hard_btm_sent", st.roam.hard_btm_sent);
    w.kv_u64("btm_accepted", st.roam.btm_accepted);
    w.kv_u64("btm_rejected", st.roam.btm_rejected);
    w.kv_u64("nr_sync_pushes", st.nr_sync_pushes);
    w.kv_u64("telemetry_queries_sent", st.roam.telemetry_queries_sent);
    w.kv_u64("tracked_stas", st.roam.stas.len() as u64);
    w.kv_u64("invalid_rssi_dropped", st.roam.invalid_rssi_dropped);
    w.end_obj();

    w.key_arr("recent_events");
    for ev in st.roam.recent_events.iter().rev() {
        w.begin_obj();
        w.kv_u64("ts_ms", ev.ts_ms);
        w.kv_str("action", &ev.action);
        w.kv_str("sta_mac", &format_mac(&ev.sta_mac));
        w.kv_str("src_al", &format_mac(&ev.src_al));
        w.kv_str("src_bssid", &format_mac(&ev.src_bssid));
        w.kv_str("dst_al", &format_mac(&ev.dst_al));
        w.kv_str("dst_bssid", &format_mac(&ev.dst_bssid));
        w.kv_i64("rssi_dbm", ev.rssi_dbm as i64);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    w.into_string()
}

fn rpc_pair(ctrl: &mut MeshController, params: &JsonValue) -> String {
    let act = params.get_str("action").unwrap_or("start");
    let now_ms = monotonic_ms();
    if act == "stop" {
        ctrl.state.pair_until_ms = 0;
        r#"{"ok":true,"pair_mode":"idle","pair_remaining":0}"#.to_string()
    } else {
        ctrl.state.pair_until_ms = now_ms + 120_000;
        ctrl.state.send_discovery();
        let als: Vec<[u8; 6]> = ctrl.state.nodes.iter().map(|n| n.al_mac).collect();
        for al in als {
            ctrl.state.send_topo_query(al);
        }
        r#"{"ok":true,"pair_mode":"wps","pair_remaining":120}"#.to_string()
    }
}

fn parse_band_str(s: &str) -> (u8, u8) {
    match s.trim().to_ascii_lowercase().as_str() {
        "2g" | "2.4g" | "0" => (0, 0),
        "5gh" => (1, 1),
        "6g" | "2" => (2, 0),
        _ => (1, 0),
    }
}

fn exec_1905_node_action(
    ctrl: &mut MeshController,
    idx: usize,
    act: &str,
    params: &JsonValue,
) -> Result<(), MeshError> {
    let nd = ctrl.state.nodes[idx].clone();
    if !matches!(nd.proto_id.as_str(), "zte_oem" | "easymesh" | "zmesh_ext") {
        return Err(MeshError::Unsupported);
    }
    match act {
        "wireless_sync" => {
            if ctrl.state.role == MeshRole::Agent {
                return Err(MeshError::Unsupported);
            }
            if !node_may_get_profile(ctrl, &nd) {
                return Err(MeshError::Msg("node is not admitted".to_string()));
            }
            if !nd.online {
                return Err(MeshError::Msg("node offline".to_string()));
            }
            let now_ms = monotonic_ms();
            if apply_intent_params(&mut ctrl.state, params) {
                ctrl.state.rebuild_fronthaul();
                ctrl.state.renew_profile_loaded();
                ctrl.state.reconcile_ft_state(now_ms);
            }
            if !ctrl.state.profile_is_set() {
                return Err(MeshError::Msg("no wifi profile set".to_string()));
            }
            ctrl.state.reset_node_renew(idx, now_ms);
            let ok = ctrl
                .state
                .send_autocfg_renew(nd.al_mac, &[BAND_24G, BAND_5G]);
            if ok {
                Ok(())
            } else {
                Err(MeshError::Io)
            }
        }
        "channel_pref_query" => {
            let mid = ctrl.state.next_mid_val();
            let pkt = build_chan_pref_query(mid);
            ctrl.state.net.send_l2(nd.al_mac, ZMESH_ETH_P_1905, &pkt)
        }
        "set_radio" | "radio_cfg" | "txpower" => {
            let (band, subband) = params
                .get_str("band")
                .map(parse_band_str)
                .unwrap_or((1, 0));
            let channel = params.get_u64("channel").unwrap_or(0).min(255) as u8;
            let bw_mhz = params.get_u64("bw_mhz").unwrap_or(0).min(320) as u16;
            let txpower = params.get_u64("txpower").unwrap_or(0).min(63) as u8;
            let rad = nd
                .radios
                .iter()
                .find(|r| r.present && r.band == band && (subband == 0 || r.subband == subband))
                .ok_or(MeshError::NoEnt)?;
            let ruid = if !mac_is_zero(&rad.ruid) {
                rad.ruid
            } else {
                rad.bssid
            };
            let eff_bw = if bw_mhz > 0 {
                bw_mhz
            } else if rad.bw_mhz > 0 {
                rad.bw_mhz
            } else if band == 0 {
                20
            } else {
                80
            };
            let oc = if channel > 0 || bw_mhz > 0 {
                calc_chan_opclass(band, channel, eff_bw)
            } else {
                0
            };
            let mid = ctrl.state.next_mid_val();
            let pkt = build_chan_sel_req(mid, &ruid, oc, channel, txpower)?;
            ctrl.state.net.send_l2(nd.al_mac, ZMESH_ETH_P_1905, &pkt)
        }
        "map_policy" => {
            let cfg = MapPolicyCfg {
                rpt_interval_sec: params.get_u64("report_interval_s").unwrap_or(10).min(255) as u8,
                rssi_thr_2g_dbm: params
                    .get_i64("rssi_2g")
                    .map(|v| v.clamp(-100, -20) as i8)
                    .unwrap_or(ctrl.state.roam_cfg.roam_rssi_2g),
                rssi_thr_5g_dbm: params
                    .get_i64("rssi_5g")
                    .map(|v| v.clamp(-100, -20) as i8)
                    .unwrap_or(ctrl.state.roam_cfg.roam_rssi_5g),
                rcpi_hyst_db: params
                    .get_u64("hysteresis")
                    .unwrap_or(ctrl.state.roam_cfg.roam_hysteresis as u64)
                    .min(30) as u8,
                chan_util_thresh: params.get_u64("chan_util_thresh").unwrap_or(80).min(255) as u8,
                steer_policy: params.get_u64("steer_policy").unwrap_or(0).min(2) as u8,
            };
            let mid = ctrl.state.next_mid_val();
            let pkt = build_map_policy_cfg(mid, &nd.radios, &cfg);
            ctrl.state.net.send_l2(nd.al_mac, ZMESH_ETH_P_1905, &pkt)
        }
        "assoc_ctrl" | "block" | "unblock" | "kick" => {
            let sta_mac = params
                .get_str("sta_mac")
                .and_then(parse_mac)
                .filter(|m| !mac_is_zero(m))
                .ok_or(MeshError::Inval)?;
            let do_block = if act == "assoc_ctrl" {
                params.get_bool("block").unwrap_or(true)
            } else {
                act != "unblock"
            };
            let validity = if !do_block {
                0
            } else {
                params
                    .get_u64("validity_sec")
                    .unwrap_or(if act == "kick" { 5 } else { 60 })
                    .min(65535) as u16
            };
            let bssid = params
                .get_str("bssid")
                .and_then(parse_mac)
                .filter(|m| !mac_is_zero(m))
                .or_else(|| {
                    nd.radios
                        .iter()
                        .find(|r| r.present && !mac_is_zero(&r.bssid))
                        .map(|r| r.bssid)
                })
                .ok_or(MeshError::NoEnt)?;
            let mid = ctrl.state.next_mid_val();
            let pkt = build_client_assoc_ctrl(mid, &bssid, do_block, validity, &sta_mac)?;
            ctrl.state.net.send_l2(nd.al_mac, ZMESH_ETH_P_1905, &pkt)
        }
        _ => Err(MeshError::Unsupported),
    }
}

fn rpc_node_action(ctrl: &mut MeshController, id: Option<u64>, params: &JsonValue) -> String {
    let Some(mac_s) = params.get_str("al_mac") else {
        return rpc_error(id, -32602, "invalid al_mac or action");
    };
    let Some(act) = params.get_str("action") else {
        return rpc_error(id, -32602, "invalid al_mac or action");
    };
    let Some(mac) = parse_mac(mac_s) else {
        return rpc_error(id, -32602, "invalid al_mac or action");
    };

    let (ok, err_str) = if let Some(idx) = ctrl.state.find_node_idx(&mac) {
        match act {
            "unbind" => {
                let mut nd_clone = ctrl.state.nodes[idx].clone();
                let uact = ActionIr {
                    kind: ActionKind::Unbind,
                    ..Default::default()
                };
                let _ = ctrl
                    .registry
                    .exec_action(&mut ctrl.state, &mut nd_clone, &uact);
                ctrl.state.node_creds.remove(&mac);
                if !ctrl.state.unbound_macs.contains(&mac) {
                    ctrl.state.unbound_macs.push(mac);
                }
                ctrl.state.gate.remove_enrolled(mac);
                ctrl.state.node_rcfg.remove(&mac);
                ctrl.state.remove_node_at(idx);
                ctrl.state.boot_had_hetero = false;
                ctrl.state.reconcile_ft_state(monotonic_ms());
                (true, String::new())
            }
            "query" => {
                ctrl.state.send_topo_query(mac);
                (true, String::new())
            }
            "channel_pref_query" | "set_radio" | "map_policy" | "assoc_ctrl" => {
                match exec_1905_node_action(ctrl, idx, act, params) {
                    Ok(()) => (true, String::new()),
                    Err(e) => (false, e.as_rpc_str().to_string()),
                }
            }
            "wireless_sync" => {
                if ctrl.state.role == MeshRole::Agent {
                    (false, "unsupported".to_string())
                } else if !node_may_get_profile(ctrl, &ctrl.state.nodes[idx]) {
                    (false, "node is not admitted".to_string())
                } else if !ctrl.state.nodes[idx].online {
                    (false, "node offline".to_string())
                } else {
                    let now_ms = monotonic_ms();
                    if apply_intent_params(&mut ctrl.state, params) {
                        ctrl.state.rebuild_fronthaul();
                        ctrl.state.renew_profile_loaded();
                        ctrl.state.reconcile_ft_state(now_ms);
                    }
                    if !ctrl.state.profile_is_set() {
                        (false, "no wifi profile set".to_string())
                    } else {
                        let act_ir = ActionIr {
                            kind: ActionKind::WirelessSync,
                            ..Default::default()
                        };
                        let mut nd_clone = ctrl.state.nodes[idx].clone();
                        match ctrl.registry.exec_action(&mut ctrl.state, &mut nd_clone, &act_ir) {
                            Ok(()) => {
                                ctrl.state.nodes[idx] = nd_clone;
                                ctrl.state.reset_node_renew(idx, now_ms);
                                (true, String::new())
                            }
                            Err(MeshError::Unsupported) => {
                                match exec_1905_node_action(ctrl, idx, act, params) {
                                    Ok(()) => (true, String::new()),
                                    Err(e) => (false, e.as_rpc_str().to_string()),
                                }
                            }
                            Err(e) => (false, e.as_rpc_str().to_string()),
                        }
                    }
                }
            }
            _ => {
                let kind = ActionKind::from_rpc_name(act);
                if kind == ActionKind::None {
                    (false, "unknown action".to_string())
                } else {
                    let (band, subband) = params
                        .get_str("band")
                        .map(parse_band_str)
                        .unwrap_or((1, 0));
                    let act_ir = ActionIr {
                        kind,
                        band,
                        subband,
                        channel: params.get_u64("channel").unwrap_or(0).min(255) as u8,
                        htmode: params.get_str("htmode").unwrap_or("").to_string(),
                        power_level: params.get_str("power_level").unwrap_or("").to_string(),
                        txpower_dbm: params.get_i64("txpower").unwrap_or(0).clamp(-127, 127) as i8,
                        disabled: params.get_bool("disabled").unwrap_or(false),
                        sta_mac: params
                            .get_str("sta_mac")
                            .and_then(parse_mac)
                            .unwrap_or([0; 6]),
                        src_bssid: params
                            .get_str("src_bssid")
                            .and_then(parse_mac)
                            .unwrap_or([0; 6]),
                        target_bssid: params
                            .get_str("target_bssid")
                            .or_else(|| params.get_str("dst_bssid"))
                            .and_then(parse_mac)
                            .unwrap_or([0; 6]),
                        disassoc_timer: params.get_u64("disassoc_timer").unwrap_or(0).min(65535)
                            as u16,
                        ft_enable: params.get_bool("ft_enable").unwrap_or(false),
                        mdid: params.get_u64("mdid").unwrap_or(0).min(65535) as u16,
                        ..Default::default()
                    };
                    let mut nd_clone = ctrl.state.nodes[idx].clone();
                    let res = ctrl
                        .registry
                        .exec_action(&mut ctrl.state, &mut nd_clone, &act_ir);
                    match res {
                        Ok(()) => {
                            ctrl.state.nodes[idx] = nd_clone;
                            (true, String::new())
                        }
                        Err(MeshError::Unsupported) => {
                            match exec_1905_node_action(ctrl, idx, act, params) {
                                Ok(()) => (true, String::new()),
                                Err(e) => (false, e.as_rpc_str().to_string()),
                            }
                        }
                        Err(e) => (false, e.as_rpc_str().to_string()),
                    }
                }
            }
        }
    } else {
        (false, "node not found".to_string())
    };

    let mut w = JsonWriter::with_capacity(160);
    w.begin_obj();
    w.kv_bool("ok", ok);
    w.kv_str("al_mac", mac_s);
    w.kv_str("action", act);
    w.kv_str("error", &err_str);
    w.end_obj();
    rpc_ok_raw(id, &w.into_string())
}

fn decode_hex_str(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(s.len() / 2);
    let mut hi: Option<u8> = None;
    for b in s.bytes() {
        let v = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => 10 + (b - b'a'),
            b'A'..=b'F' => 10 + (b - b'A'),
            _ => continue,
        };
        if let Some(h) = hi.take() {
            out.push((h << 4) | v);
        } else {
            hi = Some(v);
        }
    }
    out
}

fn rpc_inject_frame(ctrl: &mut MeshController, id: Option<u64>, params: &JsonValue) -> String {
    let Some(hex_s) = params.get_str("hex") else {
        return rpc_error(id, -32602, "missing hex");
    };
    let src = params
        .get_str("src_mac")
        .and_then(parse_mac)
        .unwrap_or([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let ethertype = params
        .get_u64("ethertype")
        .map(|v| v as u16)
        .or_else(|| {
            params.get_str("ethertype").and_then(|s| {
                if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
                    u16::from_str_radix(h, 16).ok()
                } else {
                    s.parse::<u16>().ok()
                }
            })
        })
        .unwrap_or(ZMESH_ETH_P_1905);
    let raw = decode_hex_str(hex_s);
    if raw.len() < 8 {
        return rpc_error(id, -32602, "invalid frame hex");
    }
    ctrl.state.last_rx_ev = Default::default();
    let dst = ctrl.state.net.local_mac;
    let ok = ctrl.process_rx_frame(src, dst, ethertype, &raw).is_ok();
    let mut w = JsonWriter::with_capacity(192);
    w.begin_obj();
    w.kv_bool("ok", ok);
    w.kv_str("proto", &ctrl.state.last_rx_ev.source_proto);
    w.kv_str("summary", &ctrl.state.last_rx_ev.summary);
    w.end_obj();
    rpc_ok_raw(id, &w.into_string())
}

fn rpc_debug_frames(ctrl: &MeshController, id: Option<u64>, params: &JsonValue) -> String {
    let filter_mac = if let Some(ms) = params.get_str("al_mac").filter(|s| !s.is_empty()) {
        match parse_mac(ms).filter(|m| !mac_is_zero(m)) {
            Some(m) => Some(m),
            None => return rpc_error(id, -32602, "invalid al_mac"),
        }
    } else {
        None
    };

    let matched: Vec<_> = ctrl
        .state
        .dbg_frames
        .iter()
        .filter(|f| filter_mac.is_none_or(|m| f.src_mac == m))
        .collect();

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_u64("count", matched.len() as u64);
    w.key_arr("frames");
    for f in matched {
        w.begin_obj();
        w.kv_u64("ts_ms", f.ts_ms);
        w.kv_str("src_mac", &format_mac(&f.src_mac));
        w.kv_str("msg_type", &format!("0x{:04x}", f.msg_type));
        w.kv_u64("len", f.raw_len as u64);
        w.kv_str("hex", &hex_encode(&f.bytes));
        w.kv_str("summary", &f.summary);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    rpc_ok_raw(id, &w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ClientIr;
    use crate::wire_1905::{CmduWriter, CMDU_TOPO_RESPONSE, FLAG_LAST_FRAG, TLV_AL_MAC};

    #[test]
    fn all_14_jsonrpc_methods_roundtrip_over_real_unix_socket() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-mesh-ipc-test-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("zmeshd.sock");

        let mut ctrl = MeshController::new(dir.clone());
        ctrl.state.sock_path = sock.clone();
        ctrl.state.ft_runtime_path = dir.join("ft_runtime.json");
        ctrl.state.cluster_state_path = dir.join("roam_cluster_state.json");
        ctrl.state.net.tx_capture = Some(Vec::new());

        let srv = IpcServer::bind(&sock).unwrap();

        let call = |ctrl: &mut MeshController, req: &str| -> JsonValue {
            let mut client = UnixStream::connect(&sock).unwrap();
            client.write_all(req.as_bytes()).unwrap();
            client.write_all(b"\n").unwrap();
            client.flush().unwrap();
            srv.accept_and_serve(ctrl);
            let mut rdr = BufReader::new(client);
            let mut line = String::new();
            rdr.read_line(&mut line).unwrap();
            JsonValue::parse(line.trim()).expect(&format!("invalid JSON: {line}"))
        };

        // 1. zmesh.status & 2. zmesh.dashboard
        let s = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":1,"method":"zmesh.status"}"#);
        assert_eq!(s.get("result").unwrap().get_str("role"), Some("controller"));
        let d = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":2,"method":"zmesh.dashboard"}"#);
        assert_eq!(d.get("result").unwrap().get_str("version"), Some("1.0.0"));

        // 3. zmesh.reload
        let rl = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":3,"method":"zmesh.reload"}"#);
        assert!(rl.get("result").unwrap().get_str("roam_11r").is_some());

        // 4. zmesh.modules.list & 5. zmesh.modules.reload
        let ml = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":4,"method":"zmesh.modules.list"}"#);
        assert_eq!(ml.get("result").unwrap().get_array("modules").unwrap().len(), 4);
        let mr = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":5,"method":"zmesh.modules.reload"}"#);
        assert_eq!(mr.get("result").unwrap().get_u64("modules_total"), Some(4));

        // 13. zmesh.debug.inject_frame -> creates a node via EasyMesh 0x0003!
        let peer = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x11];
        let mut cw = CmduWriter::new(CMDU_TOPO_RESPONSE, 77, FLAG_LAST_FRAG);
        cw.put_tlv(TLV_AL_MAC, &peer).unwrap();
        let hex = hex_encode(&cw.finish());
        let inj = call(
            &mut ctrl,
            &format!(
                r#"{{"jsonrpc":"2.0","id":6,"method":"zmesh.debug.inject_frame","params":{{"src_mac":"02:aa:bb:cc:dd:11","hex":"{hex}"}}}}"#
            ),
        );
        assert_eq!(inj.get("result").unwrap().get_bool("ok"), Some(true));
        assert_eq!(inj.get("result").unwrap().get_str("proto"), Some("easymesh"));

        // 14. zmesh.debug.frames
        let fr = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":7,"method":"zmesh.debug.frames"}"#);
        assert_eq!(fr.get("result").unwrap().get_u64("count"), Some(1));

        // 6. zmesh.nodes.list
        let nl = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":8,"method":"zmesh.nodes.list"}"#);
        assert_eq!(nl.get("result").unwrap().get_u64("count"), Some(1));

        // 11. zmesh.pair
        let pr = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":9,"method":"zmesh.pair","params":{"action":"start"}}"#,
        );
        assert_eq!(pr.get("result").unwrap().get_u64("pair_remaining"), Some(120));

        // 8. zmesh.nodes.adopt (L2 1905)
        let ad = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":10,"method":"zmesh.nodes.adopt","params":{"al_mac":"02:aa:bb:cc:dd:11","proto":"easymesh"}}"#,
        );
        assert_eq!(ad.get("result").unwrap().get_str("status"), Some("enrolling"));

        // 7. zmesh.sync
        let sy = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":11,"method":"zmesh.sync","params":{"ssid":"Ferro7","passphrase":"Password1234"}}"#,
        );
        assert_eq!(sy.get("result").unwrap().get_bool("ok"), Some(true));

        // 10. zmesh.roam.status
        let rs = call(&mut ctrl, r#"{"jsonrpc":"2.0","id":12,"method":"zmesh.roam.status"}"#);
        assert!(rs.get("result").unwrap().get("datapath").is_some());
        assert!(rs.get("result").unwrap().get("steering").is_some());

        // 9. zmesh.roam.trigger (returns structured error when target unknown)
        let rt = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":13,"method":"zmesh.roam.trigger","params":{"sta_mac":"a6:b0:4d:f6:ae:e0","dst_bssid":"02:aa:bb:cc:dd:99"}}"#,
        );
        assert_eq!(rt.get("result").unwrap().get_bool("ok"), Some(false));

        // 9b. zmesh.roam.trigger on local STA returns ok=false when hostapd returns FAIL
        {
            use std::os::unix::net::UnixDatagram;
            use std::sync::atomic::{AtomicBool, Ordering};
            use std::sync::Arc;
            use std::thread;

            let hapd_dir = dir.join("hapd");
            let run_dir = dir.join("run");
            fs::create_dir_all(&hapd_dir).unwrap();
            fs::create_dir_all(&run_dir).unwrap();
            let srv = UnixDatagram::bind(hapd_dir.join("phy0-ap0")).unwrap();
            srv.set_read_timeout(Some(std::time::Duration::from_millis(100))).unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let stop2 = stop.clone();
            let t = thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop2.load(Ordering::Relaxed) {
                    let Ok((n, peer)) = srv.recv_from(&mut buf) else { continue };
                    let Some(pp) = peer.as_pathname() else { continue };
                    let cmd = std::str::from_utf8(&buf[..n]).unwrap_or("").trim();
                    if cmd == "STATUS" {
                        let _ = srv.send_to(b"state=ENABLED\nbssid[0]=02:aa:bb:cc:dd:01\nfreq=2437\n", pp);
                    } else if cmd == "ATTACH" {
                        let _ = srv.send_to(b"OK\n", pp);
                    } else if cmd.starts_with("BSS_TM_REQ ") {
                        let _ = srv.send_to(b"FAIL\n", pp);
                    }
                }
            });
            ctrl.state.run_dir = run_dir.display().to_string();
            ctrl.state.hapd_dir = hapd_dir;
            ctrl.state.probe_local_hapd();
            ctrl.state.local_radios.push(RadioIr {
                ifname: "phy1-ap0".into(),
                bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x02],
                band: 1,
                channel: 36,
                bw_mhz: 80,
                present: true,
                ..Default::default()
            });
            ctrl.state.local_clients.push(ClientIr {
                mac: [0xa6, 0xb0, 0x4d, 0xf6, 0xae, 0xe1],
                bssid: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0x01],
                band: "2.4G".into(),
                signal_dbm: -75,
                ..Default::default()
            });
            let before_roam_events = ctrl.state.roam_events;
            let rt_fail = call(
                &mut ctrl,
                r#"{"jsonrpc":"2.0","id":16,"method":"zmesh.roam.trigger","params":{"sta_mac":"a6:b0:4d:f6:ae:e1","dst_bssid":"02:aa:bb:cc:dd:02"}}"#,
            );
            let rr = rt_fail.get("result").unwrap();
            assert_eq!(rr.get_bool("ok"), Some(false));
            assert_eq!(rr.get_u64("frames_sent"), Some(0));
            assert_eq!(ctrl.state.roam_events, before_roam_events);
            stop.store(true, Ordering::Relaxed);
            t.join().unwrap();
        }

        // 12. zmesh.node.action (query + unbind)
        let aq = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":14,"method":"zmesh.node.action","params":{"al_mac":"02:aa:bb:cc:dd:11","action":"query"}}"#,
        );
        assert_eq!(aq.get("result").unwrap().get_bool("ok"), Some(true));

        let au = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":15,"method":"zmesh.node.action","params":{"al_mac":"02:aa:bb:cc:dd:11","action":"unbind"}}"#,
        );
        assert_eq!(au.get("result").unwrap().get_bool("ok"), Some(true));
        assert_eq!(ctrl.state.nodes.len(), 0);

        // 15. wireless_sync admission gate + inline credential injection + renew reset
        ctrl.state.net.tx_capture = Some(Vec::new());
        ctrl.state.pair_until_ms = 0;
        ctrl.state.gate.wps_gate = true;
        let unadmitted = [0x02, 0x99, 0x88, 0x77, 0x66, 0x55];
        let uidx = ctrl.state.upsert_node(unadmitted, "zte_oem").unwrap();
        ctrl.state.nodes[uidx].online = true;

        let rej = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":17,"method":"zmesh.node.action","params":{"al_mac":"02:99:88:77:66:55","action":"wireless_sync"}}"#,
        );
        let r_rej = rej.get("result").unwrap();
        assert_eq!(r_rej.get_bool("ok"), Some(false));
        assert_eq!(r_rej.get_str("error"), Some("node is not admitted"));
        assert!(ctrl.state.net.tx_capture.as_ref().unwrap().is_empty());

        ctrl.state.gate.enroll(unadmitted);
        ctrl.state.node_ext[uidx].renew_bands = crate::controller::ZMESH_RENEW_BANDS;
        let ok_ws = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":18,"method":"zmesh.node.action","params":{"al_mac":"02:99:88:77:66:55","action":"wireless_sync","ssid":"MainMLO-Live","encryption":"sae-mixed","passphrase":"FreshPassword88"}}"#,
        );
        let r_ok = ok_ws.get("result").unwrap();
        assert_eq!(r_ok.get_bool("ok"), Some(true));
        assert_eq!(ctrl.state.intent.ssid, "MainMLO-Live");
        assert_eq!(ctrl.state.intent.passphrase, "FreshPassword88");
        assert_eq!(ctrl.state.node_ext[uidx].renew_bands, 0);
        assert_eq!(ctrl.state.net.tx_capture.as_ref().unwrap().len(), 2);

        // Switching back to smart_connect=true with empty passphrase_5g MUST clear old 5G secret
        ctrl.state.intent.passphrase_5g = "OldSplit5GKey".to_string();
        ctrl.state.intent.akm_mask_5g = AkmFlags::new(AkmFlags::PSK2);
        let clear_5g = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":19,"method":"zmesh.node.action","params":{"al_mac":"02:99:88:77:66:55","action":"wireless_sync","ssid":"MainMLO-Live","encryption":"sae-mixed","passphrase":"FreshPassword88","smart_connect":true,"ssid_5g":"","encryption_5g":"","passphrase_5g":""}}"#,
        );
        assert_eq!(clear_5g.get("result").unwrap().get_bool("ok"), Some(true));
        assert!(ctrl.state.intent.passphrase_5g.is_empty());
        assert!(!ctrl.state.intent.split_band);

        // Issue #22(c): zmesh.sync with split_band=true to a zmesh_ext agent MUST dispatch
        // AP-Autoconfig Renew (triggering per-band encrypted WSC M2) and NEVER a single-band
        // 2.4G-only IntentDelta vendor frame that overwrites 5G with 2.4G SSID/key.
        let ext_mac = [0x78, 0x52, 0x37, 0xce, 0x20, 0xfe];
        let eidx = ctrl.state.upsert_node(ext_mac, "zmesh_ext").unwrap();
        ctrl.state.nodes[eidx].online = true;
        ctrl.state.gate.enroll(ext_mac);
        ctrl.state.net.tx_capture.as_mut().unwrap().clear();
        let sync_res = call(
            &mut ctrl,
            r#"{"jsonrpc":"2.0","id":20,"method":"zmesh.sync","params":{"al_mac":"78:52:37:ce:20:fe","ssid":"Xiaomi_301","passphrase":"aa222301","encryption":"psk2","smart_connect":false,"ssid_5g":"Xiaomi_301_5G","passphrase_5g":"bb555666","encryption_5g":"sae-mixed"}}"#,
        );
        assert_eq!(sync_res.get("result").unwrap().get_bool("ok"), Some(true));
        let sent_types: Vec<u16> = ctrl
            .state
            .net
            .tx_capture
            .as_ref()
            .unwrap()
            .iter()
            .filter(|(dst, _, _)| *dst == ext_mac)
            .filter_map(|(_, _, pkt)| crate::wire_1905::cmdu_parse(pkt).ok().map(|(h, _)| h.msg_type))
            .collect();
        assert!(
            !sent_types.is_empty()
                && sent_types
                    .iter()
                    .all(|&t| t == crate::wire_1905::CMDU_AP_AUTOCFG_RENEW),
            "split-band sync to zmesh_ext must send AP-Autoconfig Renew, got: {sent_types:x?}"
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
