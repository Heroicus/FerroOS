// SPDX-License-Identifier: GPL-2.0-only
//! Realtek Taurus (`RTL9617C` / `RTL9615C` / `RTL9607DM` / `RTL9607DQ`) native
//! hardware telemetry readers for `ferro-apid`:
//! - `4f5500000.pon` sysfs + `rtl9617c-pon-control` runtime JSON (`/var/run/pon-{omci,identity}.json`, `/var/run/pon-oam/`)
//! - `4f4300000.ethernet` NI / L3FE hardware flowtable & resource counters
//! - Dual 800 MHz Taroko MIPS Packet Engines (`/sys/kernel/rtl9617c_pe/pe{0,1}/stats` & `rtl9617c-pe-radio.{0,1}/stats`)
//! - `rtw89` Wi-Fi 6 + `rtl9617c-wfo` (`/sys/kernel/debug/ieee80211/phy*/pe_status`)
//!
//! Strictly zero ZTE `/dev/zte-pon` or `/dev/zx279133-ctl` accesses.

use std::fs;
use std::path::Path;

use zte_sys::json::JsonWriter;

use crate::snapshot::resolve_in_sysroot;

use super::cache::is_valid_json_obj;
use super::pon::LivePonDetail;

pub const TAURUS_PON_SYSFS_DIR: &str = "/sys/bus/platform/devices/4f5500000.pon";
pub const TAURUS_ETH_DEBUGFS_DIR: &str = "/sys/kernel/debug/4f4300000.ethernet";
pub const TAURUS_PE_SYSFS_DIR: &str = "/sys/kernel/rtl9617c_pe";
pub const TAURUS_PE_RADIO0_STATS: &str = "/sys/devices/platform/rtl9617c-pe-radio.0/stats";
pub const TAURUS_PE_RADIO1_STATS: &str = "/sys/devices/platform/rtl9617c-pe-radio.1/stats";
pub const TAURUS_NI_MCAST_HW_PARAM: &str = "/sys/module/rtl9617c_ni/parameters/mcast_hw";
pub const TAURUS_PON_OMCI_JSON: &str = "/var/run/pon-omci.json";
pub const TAURUS_PON_IDENTITY_JSON: &str = "/var/run/pon-identity.json";
pub const TAURUS_PON_OAM_DIR: &str = "/var/run/pon-oam";
pub const TAURUS_PON_NETDEV: &str = "pon0";
pub const TAURUS_SOC_MACHINE_PATH: &str = "/sys/devices/soc0/machine";

/// Normalize upstream `rtl9617c-pon` mode tokens (`epon-d10g`, `epon-bi10g`, ...) to FerroOS
/// canonical mode strings (`10gepon_asym`, `10gepon_sym`, `xgpon`, `xgspon`, `gpon`, `epon`).
pub fn taurus_pon_mode_to_canonical(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "epon-d10g" | "10g-epon" | "10gepon_asym" => "10gepon_asym".to_string(),
        "epon-bi10g" | "10gepon_sym" => "10gepon_sym".to_string(),
        "xgpon" | "xg-pon" => "xgpon".to_string(),
        "xgspon" | "xgs-pon" => "xgspon".to_string(),
        "gpon" => "gpon".to_string(),
        "epon" | "epon-1g" => "epon".to_string(),
        other => other.to_string(),
    }
}

/// Convert FerroOS canonical PON mode back to `rtl9617c-pon-control` `/etc/config/pon` token.
pub fn canonical_pon_mode_to_taurus(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "10gepon_asym" | "epon-d10g" => "epon-d10g",
        "10gepon_sym" | "epon-bi10g" => "epon-bi10g",
        "xgpon" => "xgpon",
        "xgspon" => "xgspon",
        "gpon" => "gpon",
        "epon" => "epon",
        _ => "epon-d10g",
    }
}

fn read_trimmed(sysroot: Option<&Path>, abs: &str) -> Option<String> {
    let raw = fs::read_to_string(resolve_in_sysroot(sysroot, abs)).ok()?;
    let trimmed = raw.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn read_u64_sysfs(sysroot: Option<&Path>, abs: &str) -> Option<u64> {
    read_trimmed(sysroot, abs)?.parse::<u64>().ok()
}

fn parse_kv_map(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for tok in text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            if !k.is_empty() {
                out.push((k.to_string(), v.to_string()));
            }
        }
    }
    out
}

fn kv_get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

fn mw_to_dbm(mw: f64) -> f64 {
    if mw <= 0.0001 {
        -40.0
    } else {
        10.0 * mw.log10()
    }
}

/// Return true if Realtek Taurus PON kernel/userspace nodes exist beneath `sysroot`.
pub fn has_taurus_pon_node(sysroot: Option<&Path>) -> bool {
    resolve_in_sysroot(sysroot, TAURUS_PON_SYSFS_DIR).exists()
        || resolve_in_sysroot(sysroot, "/sys/class/net/pon0").exists()
        || resolve_in_sysroot(sysroot, TAURUS_PON_OMCI_JSON).exists()
        || resolve_in_sysroot(sysroot, TAURUS_PON_OAM_DIR).is_dir()
}

/// Non-secret factory identity read directly from `/sys/bus/platform/devices/4f5500000.pon/factory_*`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaurusPonFactory {
    pub valid: bool,
    pub sn: String,
    pub mac: String,
    pub vendor_id: String,
    pub model: String,
    pub hw_ver: String,
    pub sw_ver: String,
    pub omcc_ver: String,
}

pub fn read_taurus_factory_identity(sysroot: Option<&Path>) -> Option<TaurusPonFactory> {
    let base = resolve_in_sysroot(sysroot, TAURUS_PON_SYSFS_DIR);
    if !base.exists() {
        return None;
    }
    let read_attr = |name: &str| -> String {
        fs::read_to_string(base.join(name))
            .ok()
            .map(|s| s.trim().to_string())
            .unwrap_or_default()
    };
    let sn = read_attr("factory_serial_number");
    let mac = read_attr("factory_onu_mac");
    let vendor_id = read_attr("factory_vendor_id");
    let model = read_attr("factory_equipment_id");
    let hw_ver = read_attr("factory_hardware_version");
    let sw_ver = read_attr("factory_software_version");
    let omcc_ver = read_attr("factory_omcc_version");
    let valid = !sn.is_empty() || !mac.is_empty() || !vendor_id.is_empty();
    Some(TaurusPonFactory {
        valid,
        sn,
        mac,
        vendor_id,
        model,
        hw_ver,
        sw_ver,
        omcc_ver,
    })
}

/// Detect physical PON line capabilities for Realtek Taurus from `4f5500000.pon/bosa`
/// and board DT compatible (`TYFCA1` / `GN25L95` = GPON/EPON; `GN28L96` = 10G sym;
/// default `RTL9617C` = 10G-EPON asym / XG-PON only).
pub fn detect_taurus_pon_capabilities(sysroot: Option<&Path>) -> (bool, bool, Vec<&'static str>) {
    let bosa_raw = read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/bosa")
        .unwrap_or_default();
    let bosa_kv = parse_kv_map(&bosa_raw);
    let bosa_model = kv_get(&bosa_kv, "model").unwrap_or("");

    let dt_compat = fs::read(resolve_in_sysroot(sysroot, "/proc/device-tree/compatible"))
        .ok()
        .map(|b| String::from_utf8_lossy(&b).to_ascii_lowercase())
        .unwrap_or_default();
    let soc_machine = read_trimmed(sysroot, TAURUS_SOC_MACHINE_PATH)
        .unwrap_or_default()
        .to_ascii_lowercase();

    let is_gpon_only_board = matches!(bosa_model, "GN25L95" | "GN25L98")
        || dt_compat.contains("tyfca1")
        || dt_compat.contains("rtl9607dm")
        || dt_compat.contains("rtl9607dq")
        || dt_compat.contains("hg325ax30")
        || soc_machine.contains("rtl9607dm")
        || soc_machine.contains("rtl9607dq");

    if is_gpon_only_board {
        return (false, false, vec!["gpon", "epon"]);
    }
    if bosa_model == "GN28L96" {
        return (
            false,
            true,
            vec!["xgpon", "xgspon", "10gepon_asym", "10gepon_sym"],
        );
    }
    // Standard RTL9617C 10G asymmetric BOSA (TYFZA1, PT1500, PT1570): physically 10G-EPON asym + XG-PON ONLY.
    (false, false, vec!["xgpon", "10gepon_asym"])
}

fn format_ploam_state_label(state: u32) -> (String, String) {
    let label = match state {
        1 => "O1 (Initial)",
        2 => "O2 (Standby)",
        3 => "O3 (Serial Number)",
        4 => "O4 (Ranging)",
        5 => "O5 (Operation)",
        6 => "O6 (POPUP)",
        7 => "O7 (Emergency Stop)",
        _ => "O1 (Initial)",
    };
    (format!("O{state}"), label.to_string())
}

/// Read Realtek Taurus PON telemetry directly from `/sys/bus/platform/devices/4f5500000.pon/*`,
/// `/sys/class/net/pon0`, and `rtl9617c-pon-control` runtime JSONs (`/var/run/pon-omci.json`,
/// `/var/run/pon-identity.json`, `/var/run/pon-oam/llid-*.json`).
pub fn collect_taurus_pon_detail(sysroot: Option<&Path>) -> Option<LivePonDetail> {
    if !has_taurus_pon_node(sysroot) {
        return None;
    }

    let state_txt =
        read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/state").unwrap_or_default();
    let optical_txt = read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/optical")
        .unwrap_or_default();
    let bosa_txt =
        read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/bosa").unwrap_or_default();
    let xcvr_txt = read_trimmed(
        sysroot,
        "/sys/bus/platform/devices/4f5500000.pon/transceiver",
    )
    .unwrap_or_default();
    let serdes_txt =
        read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/serdes").unwrap_or_default();
    let act_txt = read_trimmed(
        sysroot,
        "/sys/bus/platform/devices/4f5500000.pon/activation",
    )
    .unwrap_or_default();

    let mpcp_txt =
        read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/mpcp").unwrap_or_default();
    let traffic_txt =
        read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/traffic").unwrap_or_default();

    let state_kv = parse_kv_map(&state_txt);
    let mpcp_kv = parse_kv_map(&mpcp_txt);
    let traffic_kv = parse_kv_map(&traffic_txt);
    let optical_kv = parse_kv_map(&optical_txt);
    let bosa_kv = parse_kv_map(&bosa_txt);
    let xcvr_kv = parse_kv_map(&xcvr_txt);
    let serdes_kv = parse_kv_map(&serdes_txt);
    let act_kv = parse_kv_map(&act_txt);

    let raw_mode = kv_get(&state_kv, "mode")
        .or_else(|| kv_get(&serdes_kv, "mode"))
        .or_else(|| kv_get(&optical_kv, "mode"));
    let mode = raw_mode.map(taurus_pon_mode_to_canonical).unwrap_or_default();
    let is_epon = raw_mode
        .map(|m| m.to_ascii_lowercase().starts_with("epon") || mode.contains("epon"))
        .unwrap_or(false);

    let mut out = LivePonDetail {
        mode,
        ..LivePonDetail::default()
    };

    if is_epon {
        // The upstream driver exposes these in dedicated sysfs nodes, not in `state`:
        //   mpcp    -> registered=00000001
        //   traffic -> enabled=1 carrier=1
        // `state` only carries `registered_llids`. Older unit-test fixtures put all of
        // them under `state`, so accept either layout -- otherwise every Taurus EPON
        // board is reported as O1 even while MPCP is registered and PPPoE is up.
        let reg_hex = kv_get(&state_kv, "mpcp_registered")
            .or_else(|| kv_get(&state_kv, "registered_llids"))
            .or_else(|| kv_get(&mpcp_kv, "registered"))
            .unwrap_or("0");
        let reg_val = u32::from_str_radix(reg_hex.trim_start_matches("0x"), 16)
            .or_else(|_| reg_hex.parse::<u32>())
            .unwrap_or(0);
        let carrier = kv_get(&state_kv, "carrier") == Some("1")
            || kv_get(&traffic_kv, "carrier") == Some("1");
        let traffic = kv_get(&state_kv, "traffic_enabled") == Some("1")
            || kv_get(&traffic_kv, "enabled") == Some("1");
        if reg_val != 0 || (carrier && traffic) {
            out.o_state = "EPON_LINK_UP".to_string();
            out.o_state_label = "EPON_LINK_UP (MPCP Registered)".to_string();
        } else {
            out.o_state = "O1".to_string();
            out.o_state_label = "EPON_DISCOVERY".to_string();
        }
    } else {
        let ploam = kv_get(&state_kv, "ploam_state")
            .or_else(|| kv_get(&act_kv, "ploam_state"))
            .or_else(|| kv_get(&act_kv, "state"))
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(1);
        let (st, label) = format_ploam_state_label(ploam);
        out.o_state = st;
        out.o_state_label = label;
        out.onu_id = kv_get(&state_kv, "onu_id")
            .or_else(|| kv_get(&act_kv, "onu_id"))
            .and_then(|s| s.parse::<u64>().ok());
        out.eqd = kv_get(&act_kv, "eqd").and_then(|s| s.parse::<u64>().ok());
    }

    if let Some(los) = kv_get(&optical_kv, "rx_los") {
        out.los = Some(los == "1");
    }
    if let Some(tx_dis) = kv_get(&optical_kv, "tx_disabled") {
        out.tx_laser = Some(tx_dis == "0");
    } else if let Some(tx_sd) = kv_get(&optical_kv, "tx_signal_detect") {
        out.tx_laser = Some(tx_sd == "1");
    }
    if let Some(v) = kv_get(&serdes_kv, "pll_lock").or_else(|| kv_get(&serdes_kv, "pll")) {
        out.pll_lock = Some(v == "1");
    }
    if let Some(v) = kv_get(&serdes_kv, "cdr_lock").or_else(|| kv_get(&serdes_kv, "cdr")) {
        out.cdr_lock = Some(v == "1");
    }
    if let Some(v) = kv_get(&serdes_kv, "sync").or_else(|| kv_get(&serdes_kv, "rx_sync")) {
        out.sync_lock = Some(v == "1");
    }

    if let Some(model) = kv_get(&bosa_kv, "model") {
        if !model.is_empty() && model != "unknown" {
            out.bosa_model = model.to_string();
        }
    }

    // SFF-8472 A2h raw diagnostics emitted by `rtl9617c_bosa_diagnostics()`
    if let Some(t_raw) = kv_get(&xcvr_kv, "temperature_raw").and_then(|s| s.parse::<i16>().ok()) {
        let tc = (t_raw as f64) / 256.0;
        if tc.is_finite() {
            out.temp_c = Some(tc);
        }
    }
    if let Some(v_raw) = kv_get(&xcvr_kv, "voltage_raw").and_then(|s| s.parse::<u16>().ok()) {
        if v_raw > 0 {
            let vv = (v_raw as f64) * 0.0001;
            if vv.is_finite() {
                out.voltage_v = Some(vv);
            }
        }
    }
    if let Some(b_raw) = kv_get(&xcvr_kv, "bias_raw").and_then(|s| s.parse::<u16>().ok()) {
        let bm = (b_raw as f64) * 0.002;
        if bm.is_finite() {
            out.bias_ma = Some(bm);
        }
    }
    if let Some(tx_raw) = kv_get(&xcvr_kv, "tx_power_raw").and_then(|s| s.parse::<u16>().ok()) {
        if tx_raw > 0 {
            let dbm = mw_to_dbm((tx_raw as f64) * 0.0001);
            if dbm.is_finite() {
                out.tx_dbm = Some(dbm);
            }
        }
    }
    if let Some(rx_raw) = kv_get(&xcvr_kv, "rx_power_raw").and_then(|s| s.parse::<u16>().ok()) {
        if rx_raw > 0 {
            let dbm = mw_to_dbm((rx_raw as f64) * 0.0001);
            if dbm.is_finite() {
                out.rx_dbm = Some(dbm);
            }
        }
    }

    // Identity & runtime OMCI/OAM documents from `rtl9617c-pon-control`
    out.active_sn = read_trimmed(
        sysroot,
        "/sys/bus/platform/devices/4f5500000.pon/active_serial_number",
    )
    .or_else(|| {
        read_trimmed(
            sysroot,
            "/sys/bus/platform/devices/4f5500000.pon/factory_serial_number",
        )
    })
    .unwrap_or_default();

    if let Some(id_json) = read_trimmed(sysroot, TAURUS_PON_IDENTITY_JSON) {
        if is_valid_json_obj(&id_json) {
            if let Some(loid) = crate::http::extract_json_string(&id_json, "loid") {
                if !loid.is_empty() {
                    out.active_loid = loid;
                }
            }
            if out.active_sn.is_empty() {
                if let Some(sn) = crate::http::extract_json_string(&id_json, "serial_number") {
                    out.active_sn = sn;
                }
            }
        }
    }

    if let Some(omci_json) = read_trimmed(sysroot, TAURUS_PON_OMCI_JSON) {
        if is_valid_json_obj(&omci_json) {
            if let Some(auth) = crate::http::extract_json_string(&omci_json, "auth_status") {
                out.auth_status = auth;
            } else if omci_json.contains("\"pon_omci_link_up\":true") {
                out.auth_status = "authenticated".to_string();
            }
            out.daemon_status_json = Some(omci_json);
        }
    } else if is_epon {
        let llid0 = resolve_in_sysroot(sysroot, "/var/run/pon-oam/llid-0.json");
        if let Ok(oam_json) = fs::read_to_string(&llid0) {
            let trimmed = oam_json.trim();
            if is_valid_json_obj(trimmed) {
                if let Some(auth) = crate::http::extract_json_string(trimmed, "auth_state")
                    .or_else(|| crate::http::extract_json_string(trimmed, "state"))
                {
                    out.auth_status = auth;
                }
                out.daemon_status_json = Some(trimmed.to_string());
            }
        }
    }

    // Netdev counters on `pon0`
    let pon0_base = resolve_in_sysroot(sysroot, "/sys/class/net/pon0");
    if pon0_base.exists() {
        out.pon_mac = read_trimmed(sysroot, "/sys/class/net/pon0/address")
            .or_else(|| {
                read_trimmed(
                    sysroot,
                    "/sys/bus/platform/devices/4f5500000.pon/onu_mac",
                )
            })
            .unwrap_or_default();
        out.pon_rx_pkts = read_u64_sysfs(sysroot, "/sys/class/net/pon0/statistics/rx_packets");
        out.pon_tx_pkts = read_u64_sysfs(sysroot, "/sys/class/net/pon0/statistics/tx_packets");
    } else {
        out.pon_mac = read_trimmed(sysroot, "/sys/bus/platform/devices/4f5500000.pon/onu_mac")
            .unwrap_or_default();
    }

    Some(out)
}

/// Telemetry for one 800 MHz Taroko RX5281 MIPS Packet Engine core (`PE0` or `PE1`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaurusPeCoreStats {
    pub core: u8,
    pub present: bool,
    pub state: String,
    pub mode: String,
    pub clk_hz: u64,
    pub clk_gated: bool,
    pub util_permille: u32,
    pub feature_mask: u32,
    pub crypto_owned: bool,
    pub crypto_armed: bool,
    pub crypto_ops: u64,
    pub crypto_errs: u64,
    pub feature_packets: u64,
    pub fault_count: u64,
    pub recovery_count: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaurusPeStatus {
    pub present: bool,
    pub active: bool,
    pub cores: [TaurusPeCoreStats; 2],
    pub total_feature_packets: u64,
    pub total_crypto_ops: u64,
    pub total_crypto_errs: u64,
    pub total_faults: u64,
}

fn parse_pe_core_stats_text(core: u8, text: &str) -> TaurusPeCoreStats {
    let mut st = TaurusPeCoreStats {
        core,
        present: true,
        state: "unknown".to_string(),
        mode: "off".to_string(),
        ..Default::default()
    };
    for raw in text.lines() {
        let line = raw.trim();
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "state" => st.state = v.to_string(),
            "mode" => st.mode = v.to_string(),
            "pe_clk_hz" => st.clk_hz = v.parse::<u64>().unwrap_or(0),
            "clk_gated" => st.clk_gated = v != "0",
            "util_permille" => st.util_permille = v.parse::<u32>().unwrap_or(0),
            "feature_mask" => {
                st.feature_mask = u32::from_str_radix(v.trim_start_matches("0x"), 16)
                    .or_else(|_| v.parse::<u32>())
                    .unwrap_or(0);
            }
            "crypto_owned" => st.crypto_owned = v == "1",
            "crypto_armed" => st.crypto_armed = v == "1",
            "crypto_ops" => st.crypto_ops = v.parse::<u64>().unwrap_or(0),
            "crypto_errs" => st.crypto_errs = v.parse::<u64>().unwrap_or(0),
            "fault_count" => st.fault_count = v.parse::<u64>().unwrap_or(0),
            "recovery_count" => st.recovery_count = v.parse::<u64>().unwrap_or(0),
            other if other.starts_with("feat") => {
                // featN=<util_permille> <cycles> <packets> <bytes> <qdepth> <flags> [drops] [ecn]
                let parts: Vec<&str> = v.split_ascii_whitespace().collect();
                if parts.len() >= 3 {
                    if let Ok(pkts) = parts[2].parse::<u64>() {
                        st.feature_packets = st.feature_packets.saturating_add(pkts);
                    }
                }
            }
            _ => {}
        }
    }
    st
}

pub fn read_taurus_pe_status(sysroot: Option<&Path>) -> TaurusPeStatus {
    let mut out = TaurusPeStatus::default();
    for core_idx in 0u8..2 {
        let wired_rel = format!("{TAURUS_PE_SYSFS_DIR}/pe{core_idx}/stats");
        let radio_rel = if core_idx == 0 {
            TAURUS_PE_RADIO0_STATS
        } else {
            TAURUS_PE_RADIO1_STATS
        };
        let raw = fs::read_to_string(resolve_in_sysroot(sysroot, &wired_rel))
            .ok()
            .or_else(|| fs::read_to_string(resolve_in_sysroot(sysroot, radio_rel)).ok());
        if let Some(txt) = raw {
            let core = parse_pe_core_stats_text(core_idx, &txt);
            let running = core.state == "running"
                || (!core.clk_gated && core.mode != "off" && core.mode != "unavailable");
            out.present = true;
            out.active |= running;
            out.total_feature_packets = out
                .total_feature_packets
                .saturating_add(core.feature_packets);
            out.total_crypto_ops = out.total_crypto_ops.saturating_add(core.crypto_ops);
            out.total_crypto_errs = out.total_crypto_errs.saturating_add(core.crypto_errs);
            out.total_faults = out.total_faults.saturating_add(core.fault_count);
            out.cores[core_idx as usize] = core;
        }
    }
    out
}

/// Telemetry from Realtek Taurus `4f4300000.ethernet` NI / L3FE hardware flowtable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaurusFeOffload {
    pub present: bool,
    pub hash_used: Option<u32>,
    pub hash_capacity: Option<u32>,
    pub active_flows: u32,
    pub mcast_hw: Option<bool>,
}

pub fn read_taurus_fe_offload(sysroot: Option<&Path>) -> TaurusFeOffload {
    let mut out = TaurusFeOffload::default();
    if let Ok(res_txt) = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/kernel/debug/4f4300000.ethernet/resources",
    )) {
        out.present = true;
        for (k, v) in parse_kv_map(&res_txt) {
            if matches!(k.as_str(), "hash" | "l3_hash" | "flows") {
                if let Some((u, t)) = v.split_once('/') {
                    if let (Ok(used), Ok(total)) = (u.parse::<u32>(), t.parse::<u32>()) {
                        if total > 0 {
                            out.hash_used = Some(used);
                            out.hash_capacity = Some(total);
                            break;
                        }
                    }
                }
            }
        }
    }
    if let Ok(flows_txt) = fs::read_to_string(resolve_in_sysroot(
        sysroot,
        "/sys/kernel/debug/4f4300000.ethernet/flows",
    )) {
        out.present = true;
        let mut count = 0u32;
        for line in flows_txt.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.contains("deleting=1") {
                continue;
            }
            count = count.saturating_add(1);
        }
        out.active_flows = count;
        if out.hash_used.is_none() {
            out.hash_used = Some(count);
        }
    }
    if let Some(mc) = read_trimmed(sysroot, TAURUS_NI_MCAST_HW_PARAM) {
        out.mcast_hw = Some(matches!(
            mc.to_ascii_lowercase().as_str(),
            "1" | "y" | "yes" | "true"
        ));
    }
    out
}

/// Realtek `rtw89` Wi-Fi 6 + `rtl9617c-wfo` wireless hardware offload status.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaurusWfoStatus {
    pub rtw89_present: bool,
    pub rtw89_drivers: Vec<String>,
    pub wfo_present: bool,
    pub wfo_active: bool,
    pub attached_phys: u32,
    pub running_phys: u32,
    pub peers: u64,
    pub tx_mpdu: u64,
    pub tx_amsdu: u64,
    pub errors: u64,
}

fn parse_phy_pe_status(text: &str, out: &mut TaurusWfoStatus) {
    out.wfo_present = true;
    let mut attached = false;
    let mut running = false;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("slot:") {
            let kv = parse_kv_map(rest);
            if kv_get(&kv, "attached") == Some("1") {
                attached = true;
            }
            if kv_get(&kv, "running") == Some("1") {
                running = true;
            }
        } else if line.starts_with("peer[") {
            out.peers = out.peers.saturating_add(1);
        } else if let Some(rest) = line.strip_prefix("irqs:") {
            let kv = parse_kv_map(rest);
            if let Some(f) = kv_get(&kv, "fault").and_then(|s| s.parse::<u64>().ok()) {
                out.errors = out.errors.saturating_add(f);
            }
        } else if let Some(rest) = line.strip_prefix("pe1_ni:") {
            let kv = parse_kv_map(rest);
            out.tx_mpdu = out.tx_mpdu.saturating_add(
                kv_get(&kv, "mpdu")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            );
            out.tx_amsdu = out.tx_amsdu.saturating_add(
                kv_get(&kv, "amsdu")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            );
            out.errors = out.errors.saturating_add(
                kv_get(&kv, "ni_fail")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            );
        } else if let Some(rest) = line.strip_prefix("pe0_ul:") {
            let kv = parse_kv_map(rest);
            out.errors = out.errors.saturating_add(
                kv_get(&kv, "fail")
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0),
            );
        }
    }
    if attached {
        out.attached_phys = out.attached_phys.saturating_add(1);
    }
    if running {
        out.running_phys = out.running_phys.saturating_add(1);
        out.wfo_active = true;
    }
}

pub fn read_taurus_wfo_status(sysroot: Option<&Path>) -> TaurusWfoStatus {
    let mut out = TaurusWfoStatus::default();
    let cls_dir = resolve_in_sysroot(sysroot, "/sys/class/ieee80211");
    if let Ok(rd) = fs::read_dir(&cls_dir) {
        let mut phys: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| n.starts_with("phy"))
            .collect();
        phys.sort();
        for phy in phys.into_iter().take(4) {
            if let Ok(uev) = fs::read_to_string(cls_dir.join(&phy).join("device/uevent")) {
                for line in uev.lines() {
                    if let Some(drv) = line.trim().strip_prefix("DRIVER=") {
                        if drv.starts_with("rtw89") {
                            out.rtw89_present = true;
                            if !out.rtw89_drivers.iter().any(|d| d == drv) {
                                out.rtw89_drivers.push(drv.to_string());
                            }
                        }
                    }
                }
            }
        }
    }

    let dbg_dir = resolve_in_sysroot(sysroot, "/sys/kernel/debug/ieee80211");
    if let Ok(rd) = fs::read_dir(&dbg_dir) {
        let mut phys: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| n.starts_with("phy"))
            .collect();
        phys.sort();
        for phy in phys.into_iter().take(4) {
            if let Ok(pe_txt) = fs::read_to_string(dbg_dir.join(&phy).join("pe_status")) {
                parse_phy_pe_status(&pe_txt, &mut out);
            }
        }
    }
    out
}

/// Summary triple `(ready, used, capacity)` for `TruthSnapshot` when running on Realtek Taurus.
pub fn read_taurus_offload_summary(sysroot: Option<&Path>) -> (Option<bool>, Option<u32>, u32) {
    let fe = read_taurus_fe_offload(sysroot);
    let pe = read_taurus_pe_status(sysroot);
    let ready = if fe.present || pe.present {
        Some(fe.present || pe.active)
    } else {
        None
    };
    let used = fe.hash_used.or_else(|| fe.present.then_some(fe.active_flows));
    let cap = if fe.present {
        fe.hash_capacity.unwrap_or(4096)
    } else {
        0
    };
    (ready, used, cap)
}

pub fn write_taurus_pe_json(w: &mut JsonWriter, pe: &TaurusPeStatus) {
    w.begin_obj();
    w.kv_bool("present", pe.present);
    w.kv_bool("active", pe.active);
    w.kv_u64("feature_packets", pe.total_feature_packets);
    w.kv_u64("crypto_ops", pe.total_crypto_ops);
    w.kv_u64("crypto_errs", pe.total_crypto_errs);
    w.kv_u64("faults", pe.total_faults);
    w.key_arr("cores");
    for c in &pe.cores {
        w.begin_obj();
        w.kv_u64("core", c.core as u64);
        w.kv_bool("present", c.present);
        w.kv_str("state", &c.state);
        w.kv_str("mode", &c.mode);
        w.kv_u64("clk_hz", c.clk_hz);
        w.kv_bool("clk_gated", c.clk_gated);
        w.kv_u64("util_permille", c.util_permille as u64);
        w.kv_u64("feature_mask", c.feature_mask as u64);
        w.kv_bool("crypto_owned", c.crypto_owned);
        w.kv_bool("crypto_armed", c.crypto_armed);
        w.kv_u64("crypto_ops", c.crypto_ops);
        w.kv_u64("crypto_errs", c.crypto_errs);
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
}

pub fn write_taurus_wfo_json(w: &mut JsonWriter, wfo: &TaurusWfoStatus) {
    w.begin_obj();
    w.kv_bool("rtw89_present", wfo.rtw89_present);
    w.key_arr("rtw89_drivers");
    for d in &wfo.rtw89_drivers {
        w.val_str(d);
    }
    w.end_arr();
    w.kv_bool("wfo_present", wfo.wfo_present);
    w.kv_bool("wfo_active", wfo.wfo_active);
    w.kv_u64("attached_phys", wfo.attached_phys as u64);
    w.kv_u64("running_phys", wfo.running_phys as u64);
    w.kv_u64("peers", wfo.peers);
    w.kv_u64("tx_mpdu", wfo.tx_mpdu);
    w.kv_u64("tx_amsdu", wfo.tx_amsdu);
    w.kv_u64("errors", wfo.errors);
    w.end_obj();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use zte_ota::board::{FlashTopology, TAURUS_ITB_HARD_LIMIT_BYTES, TAURUS_KERNEL_IMAGE_LIMIT_BYTES};

    use crate::domains_net::{
        handle_wan_pon_get, handle_wireless_radios_get, handle_wireless_state_post_with_sysroot,
    };
    use crate::domains_ops::npu;
    use crate::http::HttpRequest;
    use crate::receipt::{HealthStatus, HwProgrammed};
    use crate::snapshot::{BoardCapabilities, TruthSnapshot};

    static TAURUS_SEQ: AtomicU64 = AtomicU64::new(0);

    fn mk_taurus_sysroot(tag: &str, compat_board: &str, with_wifi: bool, pe_crypto: bool) -> PathBuf {
        let id = TAURUS_SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!(
            "ferro-taurus-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);

        let write = |rel: &str, body: &str| {
            let p = root.join(rel.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        };
        let write_bytes = |rel: &str, bytes: &[u8]| {
            let p = root.join(rel.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, bytes).unwrap();
        };

        // 1. Realtek Taurus DT identity (ZERO /dev/zte-pon, ZERO /dev/zx279133-ctl, ZERO /dev/zx279133-sec)
        let compat = format!("{compat_board}\0realtek,rtl9617c\0");
        write_bytes("/proc/device-tree/compatible", compat.as_bytes());
        write("/tmp/sysinfo/board_name", &format!("{compat_board}\n"));
        write("/sys/devices/soc0/machine", "RTL9617C\n");
        // 4×Cortex-A55 online
        write("/sys/devices/system/cpu/online", "0-3\n");
        write("/proc/meminfo", "MemTotal:       456704 kB\nMemAvailable:   312000 kB\n");

        // 512 MiB DDR3 + Taurus reserved-memory pools (lan-deepq, tz, pe-atu-shadow)
        let dt = root.join("sys/firmware/devicetree/base");
        let pools = dt.join("reserved-memory");
        fs::create_dir_all(&pools).unwrap();
        for dir in [&dt, &pools] {
            fs::write(dir.join("#address-cells"), 2u32.to_be_bytes()).unwrap();
            fs::write(dir.join("#size-cells"), 2u32.to_be_bytes()).unwrap();
        }
        let reg64 = |node: &Path, addr: u64, bytes: u64| {
            fs::create_dir_all(node).unwrap();
            fs::write(node.join("reg"), [addr.to_be_bytes(), bytes.to_be_bytes()].concat()).unwrap();
        };
        reg64(&dt.join("memory@0"), 0x0, 512 << 20);
        reg64(&pools.join("lan-deepq@c000000"), 0x0c00_0000, 16 << 20);
        reg64(&pools.join("tz@ffc0000"), 0x0ffc_0000, 256 << 10);
        reg64(&pools.join("pe-atu-shadow@fc00000"), 0x0fc0_0000, 2 << 20);

        // 2. SPI-NAND fitblk MTD layout (`ubi_device`)
        write(
            "/proc/mtd",
            "dev:    size   erasesize  name\n\
             mtd0: 00040000 00020000 \"boot\"\n\
             mtd1: 00200000 00020000 \"fip\"\n\
             mtd2: 00040000 00020000 \"u-boot-env\"\n\
             mtd3: 0f5c0000 00020000 \"ubi_device\"\n",
        );

        // 3. ARMv8 CE crypto in /proc/crypto
        write(
            "/proc/crypto",
            "name         : gcm(aes)\n\
             driver       : gcm-aes-ce\n\
             module       : kernel\n\
             priority     : 300\n",
        );

        // 4. Realtek Taurus 4f5500000.pon sysfs + SFF-8472 A2h DDM + pon0 + rtl9617c-pon-control runtime JSON
        write(
            "/sys/bus/platform/devices/4f5500000.pon/state",
            "mode=epon-d10g mpcp_registered=0x1 carrier=1 traffic_enabled=1\n",
        );
        write(
            "/sys/bus/platform/devices/4f5500000.pon/optical",
            "rx_los=0 tx_disabled=0 tx_signal_detect=1\n",
        );
        write(
            "/sys/bus/platform/devices/4f5500000.pon/bosa",
            "model=UX3320 tx_power=enabled\n",
        );
        // SFF-8472 A2h raw values:
        // temp = 11520 / 256 = 45.0 C; voltage = 33000 * 0.0001 = 3.30 V; bias = 7500 * 0.002 = 15.0 mA;
        // tx = 19953 * 0.0001 mW ~= +3.00 dBm; rx = 100 * 0.0001 mW = -20.00 dBm.
        write(
            "/sys/bus/platform/devices/4f5500000.pon/transceiver",
            "temperature_raw=11520 voltage_raw=33000 bias_raw=7500 tx_power_raw=19953 rx_power_raw=100\n",
        );
        write(
            "/sys/bus/platform/devices/4f5500000.pon/serdes",
            "mode=epon-d10g pll_lock=1 cdr_lock=1 sync=1\n",
        );
        write(
            "/sys/bus/platform/devices/4f5500000.pon/mpcp",
            "llid0_state=registered llid0_llid=0x0123\n",
        );
        write("/sys/bus/platform/devices/4f5500000.pon/onu_mac", "c4:70:0b:96:17:01\n");
        write("/sys/bus/platform/devices/4f5500000.pon/active_serial_number", "RTKG96170001\n");
        write("/sys/bus/platform/devices/4f5500000.pon/factory_serial_number", "RTKG96170001\n");
        write("/sys/bus/platform/devices/4f5500000.pon/factory_onu_mac", "c4:70:0b:96:17:01\n");
        write("/sys/bus/platform/devices/4f5500000.pon/factory_vendor_id", "RTKG\n");
        write("/sys/bus/platform/devices/4f5500000.pon/factory_equipment_id", "TYFZA1\n");
        write("/sys/bus/platform/devices/4f5500000.pon/factory_hardware_version", "V1.0\n");
        write("/sys/bus/platform/devices/4f5500000.pon/factory_software_version", "FerroOS-4.5\n");

        write("/sys/class/net/pon0/operstate", "up\n");
        write("/sys/class/net/pon0/carrier", "1\n");
        write("/sys/class/net/pon0/statistics/rx_packets", "98765\n");
        write("/sys/class/net/pon0/statistics/tx_packets", "54321\n");
        write("/sys/class/net/pon0/statistics/rx_bytes", "12345678\n");
        write("/sys/class/net/pon0/statistics/tx_bytes", "8765432\n");
        write(
            "/var/run/pon-oam/llid-0.json",
            r#"{"llid":291,"state":"registered","oam_established":true,"ctc_version":48,"olt_oui":"11:11:11"}"#,
        );
        write(
            "/etc/config/pon",
            "config pon 'pon'\n\
             \toption enabled '1'\n\
             \toption mode 'epon-d10g'\n\
             \toption onu_mac 'C4:70:0B:96:17:01'\n\
             \toption loid '02199887766'\n\
             \toption loid_password 'super-secret-loid-pw'\n",
        );

        // 5. NI / L3FE debugfs + Dual Taroko MIPS PE stats
        write(
            "/sys/kernel/debug/4f4300000.ethernet/resources",
            "hash=42/4096\n",
        );
        write(
            "/sys/kernel/debug/4f4300000.ethernet/flows",
            "flow 0 ipv4 tcp src=192.168.10.2 dst=1.1.1.1\n\
             flow 1 ipv4 udp src=192.168.10.3 dst=8.8.8.8\n",
        );
        write(
            "/sys/kernel/rtl9617c_pe/pe0/stats",
            &format!(
                "state=running\nmode=wfo+fe\npe_clk_hz=800000000\nclk_gated=0\nutil_permille=185\n\
                 feature_mask=0x3\ncrypto_owned={co}\ncrypto_armed={co}\ncrypto_ops={cops}\ncrypto_errs=0\n\
                 feat0=12000\nfeat1=3400\nfaults=0\n",
                co = if pe_crypto { 1 } else { 0 },
                cops = if pe_crypto { 44100 } else { 0 },
            ),
        );
        write(
            "/sys/kernel/rtl9617c_pe/pe1/stats",
            "state=running\nmode=wfo\npe_clk_hz=800000000\nclk_gated=0\nutil_permille=90\n\
             feature_mask=0x1\ncrypto_owned=0\ncrypto_armed=0\ncrypto_ops=0\ncrypto_errs=0\n\
             feat0=5600\nfaults=0\n",
        );
        write(
            "/proc/net/nf_conntrack",
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.10.2 dst=1.1.1.1 sport=51000 dport=443 [HW_OFFLOAD]\n\
             ipv4 2 udp 17 120 src=192.168.10.3 dst=8.8.8.8 sport=53000 dport=53 [OFFLOAD]\n",
        );
        write(
            "/etc/config/firewall",
            "config defaults\n\
             \toption flow_offloading '1'\n\
             \toption flow_offloading_hw '1'\n\
             \toption flow_offloading_tunnels '1'\n",
        );

        // 6. Optional rtw89 Wi-Fi 6 + rtl9617c-wfo debugfs + wireless UCI
        if with_wifi {
            write(
                "/sys/class/ieee80211/phy0/device/uevent",
                "DRIVER=rtw89_8852ce\nPCI_ID=10EC:C852\n",
            );
            write(
                "/sys/class/ieee80211/phy1/device/uevent",
                "DRIVER=rtw89_8192xbe\nPCI_ID=10EC:8192\n",
            );
            write(
                "/sys/kernel/debug/ieee80211/phy0/pe_status",
                "slot: idx=0 attached=1 running=1\n\
                 peer[0]: mac=aa:bb:cc:dd:ee:01\n\
                 peer[1]: mac=aa:bb:cc:dd:ee:02\n\
                 pe1_ni: mpdu=10240 amsdu=2048 ni_fail=1\n\
                 pe0_ul: fail=0\n\
                 irqs: fault=0\n",
            );
            write(
                "/etc/config/wireless",
                "config wifi-device 'radio0'\n\
                 \toption type 'mac80211'\n\
                 \toption band '2g'\n\
                 \toption channel '6'\n\
                 \toption htmode 'HE20'\n\
                 \toption country 'CN'\n\n\
                 config wifi-iface 'default_radio0'\n\
                 \toption device 'radio0'\n\
                 \toption network 'lan'\n\
                 \toption mode 'ap'\n\
                 \toption ssid 'Ferro-Taurus-2G'\n\
                 \toption encryption 'sae-mixed'\n\n\
                 config wifi-device 'radio1'\n\
                 \toption type 'mac80211'\n\
                 \toption band '5g'\n\
                 \toption channel '36'\n\
                 \toption htmode 'HE80'\n\
                 \toption country 'CN'\n\n\
                 config wifi-iface 'default_radio1'\n\
                 \toption device 'radio1'\n\
                 \toption network 'lan'\n\
                 \toption mode 'ap'\n\
                 \toption ssid 'Ferro-Taurus-5G'\n\
                 \toption encryption 'sae-mixed'\n",
            );
            write("/var/run/hostapd-phy0-ap0.state", "AP-ENABLED\n");
            write("/var/run/hostapd-phy1-ap0.state", "AP-ENABLED\n");
        }

        root
    }

    /// Regression: the real RTL9617C driver reports MPCP registration in the dedicated
    /// `mpcp` sysfs node (`registered=00000001`) and traffic state in `traffic`
    /// (`enabled=1 carrier=1`); only `registered_llids` lives in `state`. The collector
    /// used to read `mpcp_registered` / `carrier` / `traffic_enabled` from `state`, so
    /// every Taurus EPON board was reported as O1 even while PPPoE was up.
    #[test]
    fn taurus_epon_uses_real_mpcp_and_traffic_sysfs_layout() {
        let root = mk_taurus_sysroot("epon-layout", "youhua,pt1570-r10-4ge", false, false);
        let pon = root.join("sys/bus/platform/devices/4f5500000.pon");
        fs::create_dir_all(&pon).unwrap();

        // Exactly what the live kernel exposes (captured from hardware).
        fs::write(
            pon.join("state"),
            "family=epon control=0000030f serdes_reset_n=1 register_reset_n=1 \
epon_status=00000022 signal_loss=0 pcs10g_sync=1 pcs1g_sync=0 registered_llids=00000001\n",
        )
        .unwrap();
        fs::write(
            pon.join("mpcp"),
            "configured=1 enabled=1 llids=1 registered=00000001 waiting=00000000\n",
        )
        .unwrap();
        fs::write(
            pon.join("traffic"),
            "enabled=1 oam_device=pon-oam0 carrier=1 last_llid=0\n",
        )
        .unwrap();
        fs::write(pon.join("optical"), "rx_los=0 tx_disabled=0 tx_signal_detect=1\n").unwrap();
        fs::write(pon.join("serdes"), "mode=epon-d10g\n").unwrap();
        fs::write(pon.join("onu_mac"), "c4:70:0b:96:17:01\n").unwrap();

        let d = collect_taurus_pon_detail(Some(&root)).expect("taurus detail");
        assert_eq!(d.o_state, "EPON_LINK_UP", "o_state={}", d.o_state);
        assert!(d.o_state_label.contains("MPCP Registered"), "{}", d.o_state_label);

        // Legacy layout (everything under `state`) must still work.
        fs::write(
            pon.join("state"),
            "mode=epon-d10g mpcp_registered=0x1 carrier=1 traffic_enabled=1\n",
        )
        .unwrap();
        let d2 = collect_taurus_pon_detail(Some(&root)).expect("taurus detail 2");
        assert_eq!(d2.o_state, "EPON_LINK_UP", "legacy o_state={}", d2.o_state);

        // Genuinely unregistered -> still O1.
        fs::write(pon.join("state"), "family=epon registered_llids=00000000\n").unwrap();
        fs::write(pon.join("mpcp"), "configured=1 enabled=0 registered=00000000\n").unwrap();
        fs::write(pon.join("traffic"), "enabled=0 carrier=0\n").unwrap();
        let d3 = collect_taurus_pon_detail(Some(&root)).expect("taurus detail 3");
        assert_eq!(d3.o_state, "O1", "unregistered o_state={}", d3.o_state);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn full_realtek_taurus_rtl9617c_sysroot_zero_zte_devices_end_to_end() {
        let root = mk_taurus_sysroot("tyfza1", "tianyi,tyfza1-2p5g", true, false);
        let tx_dir = root.join("var/run/ferro-tx");
        fs::create_dir_all(&tx_dir).unwrap();

        // Confirm zero ZTE device nodes exist in simulated Taurus sysroot
        assert!(!root.join("dev/zte-pon").exists());
        assert!(!root.join("dev/zx279133-ctl").exists());
        assert!(!root.join("dev/zx279133-sec").exists());

        // 1. BoardCapabilities::detect -> Realtek Taurus 4xA55 + PE + ARMv8 CE + rtw89/WFO + FitblkSingleUbi
        let board = BoardCapabilities::detect(Some(&root));
        assert!(board.is_realtek_taurus());
        assert!(!board.is_zte());
        assert_eq!(board.board_id, "tyfza1-2p5g");
        assert_eq!(board.compatible, "tianyi,tyfza1-2p5g");
        assert_eq!(board.soc_family, "realtek_taurus");
        assert_eq!(board.cpu_cores, 4);
        assert_eq!(board.npu_backend, "rtl9617c_pe");
        assert_eq!(board.crypto_backend, "armv8_ce");
        assert_eq!(board.wifi_driver, "rtw89");
        assert_eq!(board.wifi_offload, "rtl9617c_wfo");
        assert_eq!(board.pon_netdev, "pon0");
        assert!(board.has_pon);
        assert!(board.has_wifi);
        assert!(!board.supports_mt7996_wifi7());
        assert_eq!(board.flash_topology, FlashTopology::FitblkSingleUbi);
        assert_eq!(board.compat_version, "1.0");
        assert!(!board.supports_automatic_slot_rollback);
        assert_eq!(board.fit_hard_limit_bytes, TAURUS_ITB_HARD_LIMIT_BYTES);
        assert_eq!(board.kernel_partition_bytes, TAURUS_KERNEL_IMAGE_LIMIT_BYTES);

        // 2. PON GET bridges 4f5500000.pon + SFF-8472 A2h DDM + pon-oam without /dev/zte-pon
        let pon_resp = handle_wan_pon_get(Some(&root), &tx_dir, &board);
        assert_eq!(pon_resp.status, 200);
        let pon_body = String::from_utf8(pon_resp.body).unwrap();
        assert!(pon_body.contains(r#""pon_backend":"rtl9617c_pon_control""#), "{pon_body}");
        assert!(pon_body.contains(r#""o_state":"EPON_LINK_UP""#), "{pon_body}");
        assert!(pon_body.contains(r#""hw_programmed":"true""#), "{pon_body}");
        assert!(pon_body.contains(r#""mode":"10gepon_asym""#), "{pon_body}");
        assert!(pon_body.contains(r#""bosa_model":"UX3320""#), "{pon_body}");
        assert!(pon_body.contains(r#""tx_laser":true"#), "{pon_body}");
        assert!(pon_body.contains(r#""pll_lock":true"#), "{pon_body}");
        assert!(pon_body.contains(r#""sn":"RTKG96170001""#), "{pon_body}");
        assert!(pon_body.contains(r#""model":"TYFZA1""#), "{pon_body}");
        assert!(pon_body.contains(r#""temp_c":45.00"#), "{pon_body}");
        assert!(pon_body.contains(r#""voltage_v":3.300"#), "{pon_body}");
        assert!(pon_body.contains(r#""bias_ma":15.00"#), "{pon_body}");
        assert!(pon_body.contains(r#""tx_dbm":3.00"#), "{pon_body}");
        assert!(pon_body.contains(r#""rx_dbm":-20.00"#), "{pon_body}");
        assert!(pon_body.contains(r#""has_loid_password":true"#), "{pon_body}");
        // Secret redaction invariant: plaintext LOID password must NEVER appear in response
        assert!(!pon_body.contains("super-secret-loid-pw"), "{pon_body}");

        // GN25L95 BOSA switches supported_modes to GPON/EPON; GN28L96 unlocks symmetric 10G
        fs::write(
            root.join("sys/bus/platform/devices/4f5500000.pon/bosa"),
            "model=GN25L95 tx_power=enabled\n",
        )
        .unwrap();
        let (dual, sym, modes) = detect_taurus_pon_capabilities(Some(&root));
        assert!(!dual);
        assert!(!sym);
        assert_eq!(modes, vec!["gpon", "epon"]);

        fs::write(
            root.join("sys/bus/platform/devices/4f5500000.pon/bosa"),
            "model=GN28L96 tx_power=enabled\n",
        )
        .unwrap();
        let (dual2, sym2, modes2) = detect_taurus_pon_capabilities(Some(&root));
        assert!(!dual2);
        assert!(sym2);
        assert!(modes2.contains(&"xgspon") && modes2.contains(&"10gepon_sym"), "{modes2:?}");

        // 3. TruthSnapshot::collect -> NI/L3FE + PE + 512 MiB Taurus DT memory + HW_OFFLOAD receipt
        let snap = TruthSnapshot::collect(Some(&root), 1, 5000, 64);
        assert_eq!(snap.board.soc_family, "realtek_taurus");
        assert_eq!(snap.zcam_ready, Some(true));
        assert_eq!(snap.zcam_used, Some(42));
        assert_eq!(snap.zcam_capacity, 4096);
        assert_eq!(snap.conntrack.hw_offload, 1);
        assert_eq!(snap.conntrack.sw_offload, 1);
        assert_eq!(snap.offload_receipt.hw_programmed, HwProgrammed::True);
        assert_eq!(snap.offload_receipt.health, HealthStatus::Healthy);
        let snap_json = snap.to_json(0, 1);
        assert!(snap_json.contains(r#""soc_family":"realtek_taurus""#), "{snap_json}");
        assert!(snap_json.contains(r#""cpu_cores":4"#), "{snap_json}");
        assert!(snap_json.contains(r#""backend":"rtl9617c_pe""#), "{snap_json}");
        assert!(snap_json.contains(r#""physical_kb":524288"#), "{snap_json}");
        assert!(snap_json.contains(r#""bmu":16384"#), "{snap_json}");
        assert!(snap_json.contains(r#""secmon":256"#), "{snap_json}");

        // Anti-fake-green invariant on Taurus: active flows with hw_offload == 0 MUST NOT claim HwProgrammed::True
        fs::write(
            root.join("proc/net/nf_conntrack"),
            "ipv4 2 tcp 6 300 ESTABLISHED src=192.168.10.2 dst=1.1.1.1 sport=51000 dport=443\n",
        )
        .unwrap();
        let snap_no_hw = TruthSnapshot::collect(Some(&root), 2, 6000, 64);
        assert_eq!(snap_no_hw.conntrack.hw_offload, 0);
        assert_ne!(snap_no_hw.offload_receipt.hw_programmed, HwProgrammed::True);

        // 4. NPU domain GET -> reports rtl9617c_pe + armv8_ce + PE/WFO JSON + flow_op_available=false
        let npu_resp = npu::get(Some(&root), &board);
        assert_eq!(npu_resp.status, 200);
        let npu_body = String::from_utf8(npu_resp.body).unwrap();
        assert!(npu_body.contains(r#""npu_backend":"rtl9617c_pe""#), "{npu_body}");
        assert!(npu_body.contains(r#""crypto_backend":"armv8_ce""#), "{npu_body}");
        assert!(npu_body.contains(r#""flow_op_available":false"#), "{npu_body}");
        assert!(npu_body.contains(r#""taurus_pe":{"present":true,"active":true"#), "{npu_body}");
        assert!(npu_body.contains(r#""taurus_wfo":{"rtw89_present":true"#), "{npu_body}");
        assert!(npu_body.contains(r#""peers":2"#), "{npu_body}");
        assert!(npu_body.contains(r#""tx_mpdu":10240"#), "{npu_body}");

        // 5. Wireless GET -> rtw89 Wi-Fi 6 + WFO telemetry, mlo_capable=false; set_mru & set_mlo rejected cleanly
        let radios_resp = handle_wireless_radios_get(Some(&root), &board);
        assert_eq!(radios_resp.status, 200);
        let radios_body = String::from_utf8(radios_resp.body).unwrap();
        assert!(radios_body.contains(r#""wifi_driver":"rtw89""#), "{radios_body}");
        assert!(radios_body.contains(r#""wifi_offload":"rtl9617c_wfo""#), "{radios_body}");
        assert!(radios_body.contains(r#""mlo_capable":false"#), "{radios_body}");
        assert!(radios_body.contains(r#""wfo":{"rtw89_present":true"#), "{radios_body}");

        let mk_post = |json: &str| HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/radios".to_string(),
            path: "/api/wireless/radios".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: json.as_bytes().to_vec(),
        };
        let mru_resp = handle_wireless_state_post_with_sysroot(
            "radios",
            &mk_post(r#"{"action":"set_mru","enabled":true}"#),
            Some(&root),
            &tx_dir,
            &board,
            "req-mru",
        );
        assert_eq!(mru_resp.status, 400);
        assert!(!root.join("etc/modules.d/mt7996e").exists());

        let mlo_resp = handle_wireless_state_post_with_sysroot(
            "radios",
            &mk_post(r#"{"action":"set_mlo","enabled":true}"#),
            Some(&root),
            &tx_dir,
            &board,
            "req-mlo",
        );
        assert_eq!(mlo_resp.status, 400);

        let _ = fs::remove_dir_all(&root);

        // 6. Wire-only Taurus board (e.g., PT1500-H10 2.5G without Wi-Fi) with PE IPsec armed
        let wired_root = mk_taurus_sysroot("pt1500", "youhua,pt1500-h10-2p5g", false, true);
        let wired_board = BoardCapabilities::detect(Some(&wired_root));
        assert!(wired_board.is_realtek_taurus());
        assert_eq!(wired_board.board_id, "pt1500-h10-2p5g");
        assert_eq!(wired_board.compatible, "youhua,pt1500-h10-2p5g");
        assert!(!wired_board.has_wifi);
        assert_eq!(wired_board.wifi_driver, "none");
        assert_eq!(wired_board.wifi_offload, "none");
        assert_eq!(wired_board.crypto_backend, "rtl9617c_pe_ipsec");

        let wired_mlo = handle_wireless_state_post_with_sysroot(
            "radios",
            &mk_post(r#"{"action":"set_mlo","enabled":true}"#),
            Some(&wired_root),
            &wired_root.join("tx"),
            &wired_board,
            "req-wired-mlo",
        );
        assert_eq!(wired_mlo.status, 409);
        let _ = fs::remove_dir_all(&wired_root);
    }
}
