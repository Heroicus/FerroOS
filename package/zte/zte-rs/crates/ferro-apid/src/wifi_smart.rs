// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 7: Wi-Fi Intuitive Power Presets + Throughput Booster +
//! `usteer` Wireless Load Balancing (`GET/POST /api/wireless/smart-tuning`).
//!
//! Zero fake switches — every field maps 1:1 to real OpenWrt UCI configs:
//! - Power presets & exact dBm: `/etc/config/wireless` `wifi-device` (`txpower` deleted for
//!   `wall`/`auto`, or numeric `1..=30` dBm for `standard`=20 / `balanced`=17 / `eco`=14 / `custom`).
//! - Throughput booster (`off` | `level1` | `level2`): real `wifi-device` (`he_bss_color_enabled`,
//!   `tx_burst`, `he_su_beamformer`, `he_mu_beamformer`, `he_su_beamformee`, `eht_su_beamformer`,
//!   `eht_mu_beamformer`, `max_amsdu`) and AP `wifi-iface` (`uapsd`), strictly preserving v6.1.5
//!   Wi-Fi 7 MLO compatibility (NEVER injecting `gcmp256`, `sae_ext_key`, `beacon_prot`, or `11r`).
//! - Wireless load balancing: real `/etc/config/usteer` `@usteer[0]` options
//!   (`load_balancing_threshold`, `load_kick_enabled`, `load_kick_threshold`,
//!   `band_steering_threshold`, `band_steering_interval`, `min_connect_snr`).
//! - Mutations execute atomically under `WIFI7_LOCK_PATH` via Class A [`commit_timed_tx`]
//!   (validated by [`validate_wireless_uci`]) when `/etc/config/wireless` changes, or Class B
//!   [`apply_sync_bundle`] when only `/etc/config/usteer` changes.

use std::collections::BTreeMap;
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::uci::{validate_uci_strict, UciPackage};
use zte_sys::json::JsonWriter;

use crate::domains_net::{
    build_read_receipt, build_write_receipt, spawn_full_wifi_restart, try_lock_wifi_write,
    write_board_header, WIFI7_LOCK_PATH,
};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::sys::{is_live_openwrt_host, is_live_openwrt_sysroot, spawn_detached};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxError,
    TxFileChange, DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::{HwProgrammed, SupportLevel};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

pub const MIN_TXPOWER_DBM: u32 = 1;
pub const MAX_TXPOWER_DBM: u32 = 30;
pub const PRESET_STANDARD_DBM: u32 = 20;
pub const PRESET_BALANCED_DBM: u32 = 17;
pub const PRESET_ECO_DBM: u32 = 14;

pub const DEFAULT_LOAD_BALANCING_THRESHOLD: u64 = 5;
pub const DEFAULT_LOAD_KICK_THRESHOLD: u64 = 75;
pub const MIN_LOAD_KICK_THRESHOLD: u64 = 50;
pub const MAX_LOAD_KICK_THRESHOLD: u64 = 95;
pub const DEFAULT_BAND_STEERING_THRESHOLD: u64 = 5;
pub const ACTIVE_BAND_STEERING_INTERVAL_MS: u64 = 60_000;
pub const MLO_BAND_STEERING_INTERVAL_MS: u64 = 30_000;
pub const PASSIVE_BAND_STEERING_INTERVAL_MS: u64 = 120_000;
pub const MIN_BAND_STEERING_INTERVAL_MS: u64 = 10_000;
pub const MAX_BAND_STEERING_INTERVAL_MS: u64 = 600_000;
pub const MAX_MIN_CONNECT_SNR: u64 = 40;
pub const MAX_LOAD_BALANCING_THRESHOLD: u64 = 50;
pub const MAX_BAND_STEERING_THRESHOLD: u64 = 100;

/// Intuitive TX power preset aligned with OEM `net_11n_conf_t.gch` (200%/100%/80%/60%)
/// plus explicit custom dBm mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowerPreset {
    Wall,
    Standard,
    Balanced,
    Eco,
    Custom,
}

impl PowerPreset {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Wall => "wall",
            Self::Standard => "standard",
            Self::Balanced => "balanced",
            Self::Eco => "eco",
            Self::Custom => "custom",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "wall" | "200%" | "200" | "max" => Some(Self::Wall),
            "standard" | "100%" | "100" => Some(Self::Standard),
            "balanced" | "80%" | "80" => Some(Self::Balanced),
            "eco" | "60%" | "60" => Some(Self::Eco),
            "custom" => Some(Self::Custom),
            _ => None,
        }
    }

    pub fn percent(self) -> Option<u32> {
        match self {
            Self::Wall => Some(200),
            Self::Standard => Some(100),
            Self::Balanced => Some(80),
            Self::Eco => Some(60),
            Self::Custom => None,
        }
    }

    pub fn target(self) -> Option<TxPowerTarget> {
        match self {
            Self::Wall => Some(TxPowerTarget::Auto),
            Self::Standard => Some(TxPowerTarget::Dbm(PRESET_STANDARD_DBM)),
            Self::Balanced => Some(TxPowerTarget::Dbm(PRESET_BALANCED_DBM)),
            Self::Eco => Some(TxPowerTarget::Dbm(PRESET_ECO_DBM)),
            Self::Custom => None,
        }
    }

    pub fn from_uci_txpower(raw: Option<&str>) -> Self {
        match raw.map(str::trim) {
            None | Some("") => Self::Wall,
            Some(s) if s.eq_ignore_ascii_case("auto") => Self::Wall,
            Some(s) => match s.parse::<u32>() {
                Ok(PRESET_STANDARD_DBM) => Self::Standard,
                Ok(PRESET_BALANCED_DBM) => Self::Balanced,
                Ok(PRESET_ECO_DBM) => Self::Eco,
                _ => Self::Custom,
            },
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TxPowerTarget {
    Auto,
    Dbm(u32),
}

impl TxPowerTarget {
    pub fn parse_json_value(val: &JsonValue, field: &str) -> Result<Self, String> {
        match val {
            JsonValue::Str(s) => Self::parse_str(s, field),
            JsonValue::Int(n) => {
                if *n < MIN_TXPOWER_DBM as i64 || *n > MAX_TXPOWER_DBM as i64 {
                    return Err(format!(
                        "{field} 发射功率必须在 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm 之间（或使用 \"auto\"），收到 {n}"
                    ));
                }
                Ok(Self::Dbm(*n as u32))
            }
            JsonValue::Uint(n) => {
                if *n < MIN_TXPOWER_DBM as u64 || *n > MAX_TXPOWER_DBM as u64 {
                    return Err(format!(
                        "{field} 发射功率必须在 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm 之间（或使用 \"auto\"），收到 {n}"
                    ));
                }
                Ok(Self::Dbm(*n as u32))
            }
            _ => Err(format!(
                "{field} 必须为 \"auto\" 或 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} 整数 dBm"
            )),
        }
    }

    pub fn parse_str(raw: &str, field: &str) -> Result<Self, String> {
        let t = raw.trim();
        if t.is_empty() || t.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        let n = t.parse::<u32>().map_err(|_| {
            format!(
                "{field} 发射功率值 '{t}' 无效（仅支持 \"auto\" 或 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm）"
            )
        })?;
        if !(MIN_TXPOWER_DBM..=MAX_TXPOWER_DBM).contains(&n) {
            return Err(format!(
                "{field} 发射功率必须在 {MIN_TXPOWER_DBM}..={MAX_TXPOWER_DBM} dBm 之间，收到 {n}"
            ));
        }
        Ok(Self::Dbm(n))
    }
}

/// Throughput booster level aligned with OEM `net_wlan_smart_t.gch` (`PefEhanceLevel` 0/1/2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoosterLevel {
    Off,
    Level1,
    Level2,
}

impl BoosterLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Level1 => "level1",
            Self::Level2 => "level2",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "none" | "disabled" => Some(Self::Off),
            "level1" | "1" => Some(Self::Level1),
            "level2" | "2" => Some(Self::Level2),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RadioSmartState {
    name: String,
    uci_ref: String,
    band: String,
    disabled: bool,
    channel: String,
    htmode: String,
    txpower: String,
    txpower_dbm: Option<u32>,
    live_txpower_dbm: Option<i64>,
    power_preset: PowerPreset,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct BoosterParamsSnapshot {
    he_bss_color_enabled: bool,
    tx_burst: String,
    uapsd: bool,
    he_su_beamformer: bool,
    he_mu_beamformer: bool,
    he_su_beamformee: bool,
    eht_su_beamformer: bool,
    eht_mu_beamformer: bool,
    max_amsdu: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct LoadBalanceState {
    count_balance_enabled: bool,
    traffic_balance_enabled: bool,
    mld_band_steering: bool,
    load_balancing_threshold: u64,
    load_kick_enabled: bool,
    load_kick_threshold: u64,
    band_steering_threshold: u64,
    band_steering_interval: u64,
    min_connect_snr: u64,
    usteer_present: bool,
}

#[derive(Clone, Debug)]
struct SmartTuningSnapshot {
    radios: Vec<RadioSmartState>,
    power_preset: PowerPreset,
    power_preset_2g: Option<PowerPreset>,
    power_preset_5g: Option<PowerPreset>,
    txpower_2g: Option<String>,
    txpower_5g: Option<String>,
    booster_level: BoosterLevel,
    booster_params: BoosterParamsSnapshot,
    load_balance: LoadBalanceState,
    mlo_active: bool,
    zmesh_controller_active: bool,
    has_wireless_cfg: bool,
}

#[derive(Clone, Debug, Default)]
struct ParsedSmartPost {
    power_preset: Option<PowerPreset>,
    power_preset_2g: Option<PowerPreset>,
    power_preset_5g: Option<PowerPreset>,
    txpower_2g: Option<TxPowerTarget>,
    txpower_5g: Option<TxPowerTarget>,
    radio_overrides: BTreeMap<String, Option<TxPowerTarget>>,
    booster_level: Option<BoosterLevel>,
    count_balance_enabled: Option<bool>,
    traffic_balance_enabled: Option<bool>,
    mld_band_steering: Option<bool>,
    load_balancing_threshold: Option<u64>,
    load_kick_threshold: Option<u64>,
    band_steering_threshold: Option<u64>,
    band_steering_interval: Option<u64>,
    min_connect_snr: Option<u64>,
}

fn is_truthy(val: Option<&str>) -> bool {
    matches!(
        val.map(str::trim),
        Some("1" | "true" | "TRUE" | "yes" | "YES" | "on" | "ON")
    )
}

fn normalize_band(radio_name: &str, band_opt: Option<&str>, channel_opt: Option<&str>) -> String {
    if let Some(raw) = band_opt.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        if lower == "2g" || lower == "2.4g" || lower.contains("2.4") {
            return "2g".to_string();
        }
        if lower == "5g" || lower.contains('5') {
            return "5g".to_string();
        }
        if lower == "6g" || lower.contains('6') {
            return "6g".to_string();
        }
        return lower;
    }
    if let Some(ch) = channel_opt.and_then(|s| s.trim().parse::<u32>().ok()) {
        if (1..=14).contains(&ch) {
            return "2g".to_string();
        }
        if ch >= 36 {
            return "5g".to_string();
        }
    }
    if radio_name.ends_with('0') || radio_name.contains("2g") {
        "2g".to_string()
    } else {
        "5g".to_string()
    }
}

fn parse_iw_txpower_dbm(output: &str) -> Option<i64> {
    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("txpower") {
            let tok = rest.split_ascii_whitespace().next()?;
            if let Ok(val) = tok.parse::<f64>() {
                if val.is_finite() && (0.0..=40.0).contains(&val) {
                    return Some(val.round() as i64);
                }
            }
        }
    }
    None
}

fn probe_live_radio_txpower_dbm(
    sysroot: Option<&Path>,
    radio_name: &str,
    band: &str,
    w_pkg: &UciPackage,
) -> Option<i64> {
    if !is_live_openwrt_sysroot(sysroot) {
        return None;
    }
    let band_idx = if band == "2g" {
        0usize
    } else if band == "5g" {
        1usize
    } else if let Some(rest) = radio_name.strip_prefix("radio") {
        rest.parse::<usize>().unwrap_or(0)
    } else {
        0
    };
    let mut candidates: Vec<String> = Vec::new();
    for iface in w_pkg.sections_of_type("wifi-iface") {
        if is_truthy(iface.get("disabled")) {
            continue;
        }
        let matches_dev = iface.get("device") == Some(radio_name)
            || iface.get_list("device").contains(&radio_name);
        if matches_dev {
            if let Some(ifn) = iface.get("ifname").filter(|s| !s.is_empty()) {
                if !candidates.iter().any(|c| c == ifn) {
                    candidates.push(ifn.to_string());
                }
            }
        }
    }
    for cand in [
        format!("phy0.{band_idx}-ap0"),
        format!("phy{band_idx}-ap0"),
        "zte-mld0".to_string(),
    ] {
        if !candidates.contains(&cand) {
            candidates.push(cand);
        }
    }
    for ifn in candidates {
        if !Path::new(&format!("/sys/class/net/{ifn}")).exists() {
            continue;
        }
        if let Ok((0, stdout, _)) =
            crate::live_hw::run_cmd_capture_timeout("iw", &["dev", &ifn, "info"], 500)
        {
            if let Some(dbm) = parse_iw_txpower_dbm(&stdout) {
                return Some(dbm);
            }
        }
    }
    None
}

fn is_mlo_active_in_pkg(pkg: &UciPackage) -> bool {
    pkg.sections_of_type("wifi-iface").iter().any(|sec| {
        !is_truthy(sec.get("disabled"))
            && (is_truthy(sec.get("mlo"))
                || sec.get("mld").is_some_and(|m| !m.is_empty())
                || sec.get_list("device").len() > 1
                || sec.name() == Some("zte_wifi7_mlo"))
    })
}

fn is_zmesh_controller_active(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let Ok(pkg) = UciPackage::load(root, "zmesh") else {
        return false;
    };
    let Some(sec) = pkg
        .section_by_name("global")
        .or_else(|| pkg.sections().first())
    else {
        return false;
    };
    is_truthy(sec.get("enabled"))
        && sec.get("role").unwrap_or("controller") != "agent"
        && !is_truthy(sec.get("fttr_slave"))
        && sec.get("arch_mode").unwrap_or("zmesh_hybrid") != "prplmesh"
}

fn detect_booster_state(pkg: &UciPackage) -> (BoosterLevel, BoosterParamsSnapshot) {
    let radios = pkg.sections_of_type("wifi-device");
    let ap_ifaces: Vec<_> = pkg
        .sections_of_type("wifi-iface")
        .into_iter()
        .filter(|s| s.get("mode").unwrap_or("ap") == "ap")
        .collect();

    let mut any_l1 = false;
    let mut any_l2 = false;
    let mut all_l2 = !radios.is_empty();
    let mut params = BoosterParamsSnapshot::default();

    for r in &radios {
        let color = is_truthy(r.get("he_bss_color_enabled"));
        let burst_raw = r.get("tx_burst").map(str::trim).unwrap_or("");
        let has_burst = burst_raw == "2.0" || burst_raw == "2";
        let he_su_bf = is_truthy(r.get("he_su_beamformer"));
        let he_mu_bf = is_truthy(r.get("he_mu_beamformer"));
        let he_su_be = is_truthy(r.get("he_su_beamformee"));
        let eht_su_bf = is_truthy(r.get("eht_su_beamformer"));
        let eht_mu_bf = is_truthy(r.get("eht_mu_beamformer"));
        let max_amsdu = is_truthy(r.get("max_amsdu"));

        params.he_bss_color_enabled |= color;
        if params.tx_burst.is_empty() && !burst_raw.is_empty() {
            params.tx_burst = burst_raw.to_string();
        }
        params.he_su_beamformer |= he_su_bf;
        params.he_mu_beamformer |= he_mu_bf;
        params.he_su_beamformee |= he_su_be;
        params.eht_su_beamformer |= eht_su_bf;
        params.eht_mu_beamformer |= eht_mu_bf;
        params.max_amsdu |= max_amsdu;

        let is_l2 = color && has_burst && he_su_bf && he_mu_bf && he_su_be && max_amsdu;
        let is_l1 = color && has_burst;
        if is_l2 {
            any_l2 = true;
        } else {
            all_l2 = false;
        }
        if is_l1 {
            any_l1 = true;
        }
    }

    params.uapsd = ap_ifaces.iter().any(|s| {
        if s.get("uapsd_advertisement_enabled").is_some() {
            is_truthy(s.get("uapsd_advertisement_enabled"))
        } else {
            is_truthy(s.get("uapsd"))
        }
    });

    let level = if all_l2 || any_l2 {
        BoosterLevel::Level2
    } else if any_l1 {
        BoosterLevel::Level1
    } else {
        BoosterLevel::Off
    };
    (level, params)
}

fn read_load_balance_state(sysroot: Option<&Path>) -> LoadBalanceState {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let usteer_path = resolve_in_sysroot(sysroot, "/etc/config/usteer");
    let present = usteer_path.exists();
    let pkg = UciPackage::load_or_empty(root, "usteer").ok();
    let sec = pkg
        .as_ref()
        .and_then(|p| p.section_by_index("usteer", 0));

    let load_balancing_threshold = sec
        .and_then(|s| s.get("load_balancing_threshold"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let load_kick_enabled = sec.is_some_and(|s| is_truthy(s.get("load_kick_enabled")));
    let mld_band_steering = sec.is_some_and(|s| is_truthy(s.get("mld_band_steering")));
    let load_kick_threshold = sec
        .and_then(|s| s.get("load_kick_threshold"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|v| (MIN_LOAD_KICK_THRESHOLD..=MAX_LOAD_KICK_THRESHOLD).contains(v))
        .unwrap_or(DEFAULT_LOAD_KICK_THRESHOLD);
    let band_steering_threshold = sec
        .and_then(|s| s.get("band_steering_threshold"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let band_steering_interval = sec
        .and_then(|s| s.get("band_steering_interval"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);
    let min_connect_snr = sec
        .and_then(|s| s.get("min_connect_snr"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(0);

    LoadBalanceState {
        count_balance_enabled: load_balancing_threshold > 0,
        traffic_balance_enabled: load_kick_enabled,
        mld_band_steering,
        load_balancing_threshold,
        load_kick_enabled,
        load_kick_threshold,
        band_steering_threshold,
        band_steering_interval,
        min_connect_snr,
        usteer_present: present,
    }
}

fn collect_smart_tuning_snapshot(sysroot: Option<&Path>) -> SmartTuningSnapshot {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    let has_wireless_cfg = wireless_path.exists();
    let w_pkg = UciPackage::load_or_empty(root, "wireless")
        .unwrap_or_else(|_| UciPackage::parse(""));

    let mut radios = Vec::new();
    for (idx, sec) in w_pkg.sections_of_type("wifi-device").iter().enumerate() {
        let name = sec
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("radio{idx}"));
        let uci_ref = sec
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("@wifi-device[{idx}]"));
        let band = normalize_band(&name, sec.get("band"), sec.get("channel"));
        let raw_pwr = sec.get("txpower").map(str::trim).filter(|s| !s.is_empty());
        let preset = PowerPreset::from_uci_txpower(raw_pwr);
        let txpower = raw_pwr.unwrap_or("auto").to_string();
        let txpower_dbm = raw_pwr.and_then(|s| s.parse::<u32>().ok());
        let live_txpower_dbm = probe_live_radio_txpower_dbm(sysroot, &name, &band, &w_pkg);

        radios.push(RadioSmartState {
            name,
            uci_ref,
            band,
            disabled: is_truthy(sec.get("disabled")),
            channel: sec.get("channel").unwrap_or("auto").to_string(),
            htmode: sec.get("htmode").unwrap_or("").to_string(),
            txpower,
            txpower_dbm,
            live_txpower_dbm,
            power_preset: preset,
        });
    }

    let power_preset = if radios.is_empty() {
        PowerPreset::Wall
    } else {
        let first = radios[0].power_preset;
        if first != PowerPreset::Custom && radios.iter().all(|r| r.power_preset == first) {
            first
        } else {
            PowerPreset::Custom
        }
    };
    let r2g = radios.iter().find(|r| r.band == "2g");
    let r5g = radios.iter().find(|r| r.band == "5g");
    let (booster_level, booster_params) = detect_booster_state(&w_pkg);
    let mlo_active = is_mlo_active_in_pkg(&w_pkg);
    let load_balance = read_load_balance_state(sysroot);
    let zmesh_controller_active = is_zmesh_controller_active(sysroot);

    SmartTuningSnapshot {
        power_preset_2g: r2g.map(|r| r.power_preset),
        power_preset_5g: r5g.map(|r| r.power_preset),
        txpower_2g: r2g.map(|r| r.txpower.clone()),
        txpower_5g: r5g.map(|r| r.txpower.clone()),
        radios,
        power_preset,
        booster_level,
        booster_params,
        load_balance,
        mlo_active,
        zmesh_controller_active,
        has_wireless_cfg,
    }
}

fn write_snapshot_fields(w: &mut JsonWriter, snap: &SmartTuningSnapshot, board: &BoardCapabilities) {
    w.kv_bool("has_wifi", true);
    w.kv_bool("supported", true);
    w.kv_bool("wifi_mlo_supported", board.wifi_mlo_supported);
    w.kv_bool("mlo_active", snap.mlo_active);
    w.kv_bool("zmesh_controller_active", snap.zmesh_controller_active);

    w.kv_str("power_preset", snap.power_preset.as_str());
    match snap.power_preset_2g {
        Some(p) => w.kv_str("power_preset_2g", p.as_str()),
        None => w.kv_null("power_preset_2g"),
    }
    match snap.power_preset_5g {
        Some(p) => w.kv_str("power_preset_5g", p.as_str()),
        None => w.kv_null("power_preset_5g"),
    }
    match snap.txpower_2g.as_deref() {
        Some(v) => w.kv_str("txpower_2g", v),
        None => w.kv_null("txpower_2g"),
    }
    match snap.txpower_5g.as_deref() {
        Some(v) => w.kv_str("txpower_5g", v),
        None => w.kv_null("txpower_5g"),
    }

    w.key_arr("radios");
    for r in &snap.radios {
        w.begin_obj();
        w.kv_str("name", &r.name);
        w.kv_str("band", &r.band);
        w.kv_bool("disabled", r.disabled);
        w.kv_str("channel", &r.channel);
        w.kv_str("htmode", &r.htmode);
        w.kv_str("txpower", &r.txpower);
        match r.txpower_dbm {
            Some(dbm) => w.kv_u64("txpower_dbm", dbm as u64),
            None => w.kv_null("txpower_dbm"),
        }
        match r.live_txpower_dbm {
            Some(dbm) => w.kv_i64("live_txpower_dbm", dbm),
            None => w.kv_null("live_txpower_dbm"),
        }
        w.kv_str("power_preset", r.power_preset.as_str());
        match r.power_preset.percent() {
            Some(pct) => w.kv_u64("preset_percent", pct as u64),
            None => w.kv_null("preset_percent"),
        }
        w.end_obj();
    }
    w.end_arr();

    w.kv_str("booster_level", snap.booster_level.as_str());
    w.key_obj("booster_params");
    w.kv_bool("he_bss_color_enabled", snap.booster_params.he_bss_color_enabled);
    w.kv_str("tx_burst", &snap.booster_params.tx_burst);
    w.kv_bool("uapsd", snap.booster_params.uapsd);
    w.kv_bool("he_su_beamformer", snap.booster_params.he_su_beamformer);
    w.kv_bool("he_mu_beamformer", snap.booster_params.he_mu_beamformer);
    w.kv_bool("he_su_beamformee", snap.booster_params.he_su_beamformee);
    w.kv_bool("eht_su_beamformer", snap.booster_params.eht_su_beamformer);
    w.kv_bool("eht_mu_beamformer", snap.booster_params.eht_mu_beamformer);
    w.kv_bool("max_amsdu", snap.booster_params.max_amsdu);
    w.end_obj();

    // Flat & nested load-balance fields for ergonomic frontend/CLI consumption
    let lb = &snap.load_balance;
    w.kv_bool("count_balance_enabled", lb.count_balance_enabled);
    w.kv_bool("traffic_balance_enabled", lb.traffic_balance_enabled);
    w.kv_bool("mld_band_steering", lb.mld_band_steering);
    w.kv_u64("load_balancing_threshold", lb.load_balancing_threshold);
    w.kv_bool("load_kick_enabled", lb.load_kick_enabled);
    w.kv_u64("load_kick_threshold", lb.load_kick_threshold);
    w.kv_u64("band_steering_threshold", lb.band_steering_threshold);
    w.kv_u64("band_steering_interval", lb.band_steering_interval);
    w.kv_u64("min_connect_snr", lb.min_connect_snr);

    w.key_obj("load_balance");
    w.kv_bool("count_balance_enabled", lb.count_balance_enabled);
    w.kv_bool("traffic_balance_enabled", lb.traffic_balance_enabled);
    w.kv_bool("mld_band_steering", lb.mld_band_steering);
    w.kv_u64("load_balancing_threshold", lb.load_balancing_threshold);
    w.kv_bool("load_kick_enabled", lb.load_kick_enabled);
    w.kv_u64("load_kick_threshold", lb.load_kick_threshold);
    w.kv_u64("band_steering_threshold", lb.band_steering_threshold);
    w.kv_u64("band_steering_interval", lb.band_steering_interval);
    w.kv_u64("min_connect_snr", lb.min_connect_snr);
    w.kv_bool("usteer_present", lb.usteer_present);
    w.end_obj();
}

fn parse_bool_strict(val: &JsonValue, field: &str) -> Result<bool, String> {
    match val {
        JsonValue::Bool(b) => Ok(*b),
        JsonValue::Int(0) | JsonValue::Uint(0) => Ok(false),
        JsonValue::Int(1) | JsonValue::Uint(1) => Ok(true),
        JsonValue::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" => Ok(false),
            _ => Err(format!("{field} 必须为布尔值")),
        },
        _ => Err(format!("{field} 必须为布尔值")),
    }
}

fn parse_u64_range(val: &JsonValue, field: &str, lo: u64, hi: u64) -> Result<u64, String> {
    let n = match val {
        JsonValue::Uint(u) => *u,
        JsonValue::Int(i) if *i >= 0 => *i as u64,
        JsonValue::Int(i) => {
            return Err(format!("{field} 必须在 {lo}..={hi} 范围内，收到 {i}"));
        }
        JsonValue::Str(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("{field} 必须为 {lo}..={hi} 之间的整数"))?,
        _ => return Err(format!("{field} 必须为 {lo}..={hi} 之间的整数")),
    };
    if !(lo..=hi).contains(&n) {
        return Err(format!("{field} 必须在 {lo}..={hi} 范围内，收到 {n}"));
    }
    Ok(n)
}

fn lookup_lb_field<'a>(root: &'a JsonValue, key: &str) -> Option<&'a JsonValue> {
    root.get(key)
        .or_else(|| root.get("load_balance").and_then(|lb| lb.get(key)))
}

fn parse_smart_post(body: &str) -> Result<ParsedSmartPost, (u16, &'static str, String)> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err((400, "VALIDATION_ERROR", "请求体不能为空".to_string()));
    }
    let root = JsonValue::parse(trimmed)
        .map_err(|e| (400, "VALIDATION_ERROR", format!("JSON 格式无效: {e}")))?;
    if root.as_obj().is_none() {
        return Err((400, "VALIDATION_ERROR", "请求体必须为 JSON 对象".to_string()));
    }

    let mut out = ParsedSmartPost::default();

    if let Some(v) = root.get("power_preset").filter(|v| !v.is_null()) {
        let s = v
            .as_str()
            .ok_or_else(|| (400, "VALIDATION_ERROR", "power_preset 必须为字符串".to_string()))?;
        let preset = PowerPreset::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!(
                    "无效的功率档位 '{s}'（仅支持 wall/standard/balanced/eco/custom）"
                ),
            )
        })?;
        out.power_preset = Some(preset);
    }
    if let Some(v) = root.get("power_preset_2g").filter(|v| !v.is_null()) {
        let s = v.as_str().ok_or_else(|| {
            (400, "VALIDATION_ERROR", "power_preset_2g 必须为字符串".to_string())
        })?;
        out.power_preset_2g = Some(PowerPreset::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!("无效的 2.4G 功率档位 '{s}'"),
            )
        })?);
    }
    if let Some(v) = root.get("power_preset_5g").filter(|v| !v.is_null()) {
        let s = v.as_str().ok_or_else(|| {
            (400, "VALIDATION_ERROR", "power_preset_5g 必须为字符串".to_string())
        })?;
        out.power_preset_5g = Some(PowerPreset::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!("无效的 5G 功率档位 '{s}'"),
            )
        })?);
    }
    if let Some(v) = root.get("txpower_2g").filter(|v| !v.is_null()) {
        out.txpower_2g = Some(
            TxPowerTarget::parse_json_value(v, "txpower_2g")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = root.get("txpower_5g").filter(|v| !v.is_null()) {
        out.txpower_5g = Some(
            TxPowerTarget::parse_json_value(v, "txpower_5g")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }

    if let Some(radios_val) = root.get("radios").filter(|v| !v.is_null()) {
        if let Some(arr) = radios_val.as_array() {
            for item in arr {
                let rname = item
                    .get_str("name")
                    .or_else(|| item.get_str("device"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        (400, "INVALID_RADIO", "radios 数组项缺少 name 字段".to_string())
                    })?;
                if let Some(tv) = item.get("txpower").filter(|v| !v.is_null()) {
                    let target = TxPowerTarget::parse_json_value(tv, rname)
                        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                    out.radio_overrides.insert(rname.to_string(), Some(target));
                } else if let Some(pv) = item.get("power_preset").filter(|v| !v.is_null()) {
                    let ps = pv.as_str().ok_or_else(|| {
                        (400, "VALIDATION_ERROR", format!("{rname}.power_preset 必须为字符串"))
                    })?;
                    let preset = PowerPreset::parse(ps).ok_or_else(|| {
                        (
                            400,
                            "VALIDATION_ERROR",
                            format!("射频 '{rname}' 功率档位 '{ps}' 无效"),
                        )
                    })?;
                    out.radio_overrides.insert(rname.to_string(), preset.target());
                }
            }
        } else if let Some(pairs) = radios_val.as_obj() {
            for (rname, val) in pairs {
                if val.as_obj().is_some() {
                    if let Some(tv) = val.get("txpower").filter(|v| !v.is_null()) {
                        let target = TxPowerTarget::parse_json_value(tv, rname)
                            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                        out.radio_overrides.insert(rname.clone(), Some(target));
                    } else if let Some(pv) = val.get("power_preset").filter(|v| !v.is_null()) {
                        let ps = pv.as_str().ok_or_else(|| {
                            (
                                400,
                                "VALIDATION_ERROR",
                                format!("{rname}.power_preset 必须为字符串"),
                            )
                        })?;
                        let preset = PowerPreset::parse(ps).ok_or_else(|| {
                            (
                                400,
                                "VALIDATION_ERROR",
                                format!("射频 '{rname}' 功率档位 '{ps}' 无效"),
                            )
                        })?;
                        out.radio_overrides.insert(rname.clone(), preset.target());
                    }
                } else if let Some(s) = val.as_str() {
                    if let Some(preset) = PowerPreset::parse(s) {
                        out.radio_overrides.insert(rname.clone(), preset.target());
                    } else {
                        let target = TxPowerTarget::parse_str(s, rname)
                            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                        out.radio_overrides.insert(rname.clone(), Some(target));
                    }
                } else {
                    let target = TxPowerTarget::parse_json_value(val, rname)
                        .map_err(|e| (400, "VALIDATION_ERROR", e))?;
                    out.radio_overrides.insert(rname.clone(), Some(target));
                }
            }
        } else {
            return Err((
                400,
                "VALIDATION_ERROR",
                "radios 必须为数组或对象".to_string(),
            ));
        }
    }

    if let Some(v) = root.get("booster_level").filter(|v| !v.is_null()) {
        let s = match v {
            JsonValue::Str(s) => s.as_str(),
            JsonValue::Int(0) | JsonValue::Uint(0) => "off",
            JsonValue::Int(1) | JsonValue::Uint(1) => "level1",
            JsonValue::Int(2) | JsonValue::Uint(2) => "level2",
            _ => {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    "booster_level 必须为 off / level1 / level2".to_string(),
                ));
            }
        };
        out.booster_level = Some(BoosterLevel::parse(s).ok_or_else(|| {
            (
                400,
                "VALIDATION_ERROR",
                format!("无效的吞吐量助推器档位 '{s}'（仅支持 off / level1 / level2）"),
            )
        })?);
    }

    if let Some(v) = lookup_lb_field(&root, "count_balance_enabled").filter(|v| !v.is_null()) {
        out.count_balance_enabled = Some(
            parse_bool_strict(v, "count_balance_enabled")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "traffic_balance_enabled").filter(|v| !v.is_null()) {
        out.traffic_balance_enabled = Some(
            parse_bool_strict(v, "traffic_balance_enabled")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "mld_band_steering").filter(|v| !v.is_null()) {
        out.mld_band_steering = Some(
            parse_bool_strict(v, "mld_band_steering")
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "load_balancing_threshold").filter(|v| !v.is_null()) {
        out.load_balancing_threshold = Some(
            parse_u64_range(
                v,
                "load_balancing_threshold",
                0,
                MAX_LOAD_BALANCING_THRESHOLD,
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "load_kick_threshold").filter(|v| !v.is_null()) {
        out.load_kick_threshold = Some(
            parse_u64_range(
                v,
                "load_kick_threshold",
                MIN_LOAD_KICK_THRESHOLD,
                MAX_LOAD_KICK_THRESHOLD,
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "band_steering_threshold").filter(|v| !v.is_null()) {
        out.band_steering_threshold = Some(
            parse_u64_range(
                v,
                "band_steering_threshold",
                0,
                MAX_BAND_STEERING_THRESHOLD,
            )
            .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }
    if let Some(v) = lookup_lb_field(&root, "band_steering_interval").filter(|v| !v.is_null()) {
        let raw_int = parse_u64_range(v, "band_steering_interval", 0, MAX_BAND_STEERING_INTERVAL_MS)
            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
        if raw_int != 0 && raw_int < MIN_BAND_STEERING_INTERVAL_MS {
            return Err((
                400,
                "VALIDATION_ERROR",
                format!(
                    "band_steering_interval 必须为 0 或 {MIN_BAND_STEERING_INTERVAL_MS}..={MAX_BAND_STEERING_INTERVAL_MS} ms，收到 {raw_int}"
                ),
            ));
        }
        out.band_steering_interval = Some(raw_int);
    }
    if let Some(v) = lookup_lb_field(&root, "min_connect_snr").filter(|v| !v.is_null()) {
        out.min_connect_snr = Some(
            parse_u64_range(v, "min_connect_snr", 0, MAX_MIN_CONNECT_SNR)
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
        );
    }

    Ok(out)
}

fn validate_smart_bundle(
    files: &[TxFileChange],
    wireless_changed: bool,
    usteer_changed: bool,
) -> Result<(), TxError> {
    if wireless_changed {
        validate_wireless_uci(files)?;
    }
    if usteer_changed {
        let change = files
            .iter()
            .find(|f| f.path.to_string_lossy().ends_with("/etc/config/usteer"))
            .ok_or_else(|| TxError::validation("smart-tuning bundle missing /etc/config/usteer"))?;
        let raw = change
            .content
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or_else(|| TxError::validation("/etc/config/usteer 内容非有效 UTF-8"))?;
        validate_uci_strict(raw)
            .map_err(|e| TxError::validation(format!("usteer UCI 语法错误: {e}")))?;
        let pkg = UciPackage::parse(raw);
        if pkg.section_by_index("usteer", 0).is_none() {
            return Err(TxError::validation("/etc/config/usteer 缺少 config usteer 配置节"));
        }
    }
    Ok(())
}

fn apply_wireless_mutations(
    pkg: &mut UciPackage,
    parsed: &ParsedSmartPost,
    board: &BoardCapabilities,
) -> Result<bool, (u16, &'static str, String)> {
    // Collect immutable metadata of existing wifi-device and wifi-iface sections first
    let radio_meta: Vec<(String, String, String, String)> = pkg
        .sections_of_type("wifi-device")
        .iter()
        .enumerate()
        .map(|(idx, sec)| {
            let name = sec
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("radio{idx}"));
            let uci_ref = sec
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("@wifi-device[{idx}]"));
            let band = normalize_band(&name, sec.get("band"), sec.get("channel"));
            let htmode = sec.get("htmode").unwrap_or("").to_string();
            (name, uci_ref, band, htmode)
        })
        .collect();

    // Validate all explicit per-radio override names refer to real wifi-device sections
    for rname in parsed.radio_overrides.keys() {
        if !radio_meta.iter().any(|(n, _, _, _)| n == rname) {
            if pkg
                .section_by_name(rname)
                .is_some_and(|s| s.stype() != "wifi-device")
            {
                return Err((
                    400,
                    "INVALID_RADIO",
                    format!("'{rname}' 不是有效的 wifi-device 射频节"),
                ));
            }
            return Err((
                404,
                "RADIO_NOT_FOUND",
                format!("未找到射频设备 '{rname}'"),
            ));
        }
    }

    let mut changed = false;

    // 1. Apply power presets & exact dBm per radio
    for (rname, uci_ref, band, _) in &radio_meta {
        let mut target: Option<TxPowerTarget> = parsed.power_preset.and_then(PowerPreset::target);
        if band == "2g" {
            if let Some(p2) = parsed.power_preset_2g {
                target = p2.target();
            }
            if let Some(t2) = parsed.txpower_2g {
                target = Some(t2);
            }
        } else if band == "5g" {
            if let Some(p5) = parsed.power_preset_5g {
                target = p5.target();
            }
            if let Some(t5) = parsed.txpower_5g {
                target = Some(t5);
            }
        }
        if let Some(&ov) = parsed.radio_overrides.get(rname) {
            target = ov;
        }
        if let Some(tgt) = target {
            match tgt {
                TxPowerTarget::Auto => {
                    if pkg.delete_option(uci_ref, "txpower") {
                        changed = true;
                    }
                }
                TxPowerTarget::Dbm(dbm) => {
                    let country = pkg.get(uci_ref, "country").unwrap_or("CN");
                    let ch = pkg.get(uci_ref, "channel").and_then(|c| c.trim().parse::<u32>().ok());
                    let ht = pkg.get(uci_ref, "htmode").unwrap_or("");
                    let cap = crate::domains_net::max_txpower_dbm(band, country, ch, ht);
                    let safe_dbm = dbm.min(cap);
                    if pkg.set(uci_ref, "txpower", &safe_dbm.to_string()) {
                        changed = true;
                    }
                }
            }
        }
    }

    // 2. Apply Throughput Booster (`off` | `level1` | `level2`) — strictly preserving MLO compatibility
    if let Some(level) = parsed.booster_level {
        const LEVEL2_ONLY_KEYS: &[&str] = &[
            "he_su_beamformer",
            "he_mu_beamformer",
            "he_su_beamformee",
            "eht_su_beamformer",
            "eht_mu_beamformer",
            "max_amsdu",
        ];
        for (_, uci_ref, _, htmode) in &radio_meta {
            match level {
                BoosterLevel::Off => {
                    for key in ["he_bss_color_enabled", "tx_burst"] {
                        if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                    for key in LEVEL2_ONLY_KEYS {
                        if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                }
                BoosterLevel::Level1 => {
                    if pkg.set(uci_ref, "he_bss_color_enabled", "1") {
                        changed = true;
                    }
                    if pkg.set(uci_ref, "tx_burst", "2.0") {
                        changed = true;
                    }
                    for key in LEVEL2_ONLY_KEYS {
                        if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                }
                BoosterLevel::Level2 => {
                    for (k, v) in [
                        ("he_bss_color_enabled", "1"),
                        ("tx_burst", "2.0"),
                        ("he_su_beamformer", "1"),
                        ("he_mu_beamformer", "1"),
                        ("he_su_beamformee", "1"),
                        ("max_amsdu", "1"),
                    ] {
                        if pkg.set(uci_ref, k, v) {
                            changed = true;
                        }
                    }
                    let enable_eht_bf =
                        board.wifi_mlo_supported || htmode.to_ascii_uppercase().starts_with("EHT");
                    for key in ["eht_su_beamformer", "eht_mu_beamformer"] {
                        if enable_eht_bf {
                            if pkg.set(uci_ref, key, "1") {
                                changed = true;
                            }
                        } else if pkg.delete_option(uci_ref, key) {
                            changed = true;
                        }
                    }
                }
            }
        }

        // Keep the original option with its AP, including the distinction between unset and "".
        const LONG: &str = "uapsd_advertisement_enabled";
        const SAVED_KEY: &str = "ferro_booster_uapsd_key";
        const SAVED_VALUE: &str = "ferro_booster_uapsd_value";
        for idx in 0..pkg.sections_of_type("wifi-iface").len() {
            let ap = format!("@wifi-iface[{idx}]");
            let saved = match pkg.get(&ap, SAVED_KEY) {
                Some(LONG) => Some(LONG),
                Some("uapsd") => Some("uapsd"),
                _ => None,
            };
            if level == BoosterLevel::Off {
                if let Some(key) = saved {
                    match pkg.get(&ap, SAVED_VALUE).map(str::to_owned) {
                        Some(value) => pkg.set(&ap, key, &value),
                        None => pkg.delete_option(&ap, key),
                    };
                    pkg.delete_option(&ap, SAVED_VALUE);
                    changed |= pkg.delete_option(&ap, SAVED_KEY);
                }
            } else if pkg.get(&ap, "mode").unwrap_or("ap") == "ap" {
                let key = saved.unwrap_or_else(|| if pkg.get(&ap, LONG).is_some() { LONG } else { "uapsd" });
                if saved.is_none() {
                    if let Some(value) = pkg.get(&ap, key).map(str::to_owned) {
                        pkg.set(&ap, SAVED_VALUE, &value);
                    }
                    changed |= pkg.set(&ap, SAVED_KEY, key);
                }
                changed |= pkg.set(&ap, key, "1");
            }
        }
    }

    Ok(changed)
}

fn is_zte_mesh_enabled(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    UciPackage::load_or_empty(root, "zte_mesh")
        .ok()
        .is_some_and(|p| is_truthy(p.get("global", "enabled")))
}

/// Mirror `package/zte/usteer/files/usteer.init`'s `usteer_has_active_role()`.
/// Returns `true` iff `usteerd` owns at least one active steering/roaming role
/// and does not yield to an active ZMesh controller (Issue #56).
pub(crate) fn usteer_has_active_role_in_sysroot(sysroot: Option<&Path>) -> bool {
    if is_zmesh_controller_active(sysroot) {
        return false;
    }
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    if UciPackage::load_or_empty(root, "zte_roam")
        .ok()
        .is_some_and(|p| is_truthy(p.get("global", "enabled")))
    {
        return true;
    }
    if is_zte_mesh_enabled(sysroot) {
        return true;
    }
    let Ok(pkg) = UciPackage::load_or_empty(root, "usteer") else {
        return false;
    };
    let Some(sec) = pkg.section_by_index("usteer", 0) else {
        return false;
    };
    if let Some(en) = sec.get("enabled") {
        if en.trim() == "0" || en.trim().eq_ignore_ascii_case("false") {
            return false;
        }
    }
    for opt in [
        "assoc_steering",
        "probe_steering",
        "load_kick_enabled",
        "mld_band_steering",
        "fttr_roam_enabled",
        "mld_sta_roam",
        "legacy_sta_roam",
    ] {
        if is_truthy(sec.get(opt)) {
            return true;
        }
    }
    for opt in [
        "min_snr",
        "min_connect_snr",
        "roam_scan_snr",
        "roam_trigger_snr",
        "load_balancing_threshold",
    ] {
        if sec
            .get(opt)
            .map(str::trim)
            .is_some_and(|v| !v.is_empty() && v != "0")
        {
            return true;
        }
    }
    false
}

/// Synchronize `/etc/init.d/usteer` enable/disable + restart/stop with its active roles
/// so enabling roaming or MLO band-steering survives reboot despite `95-ferro-mem-slim`.
pub(crate) fn sync_usteer_service_with<F>(
    sysroot: Option<&Path>,
    init_exists: bool,
    mut run_step: F,
) where
    F: FnMut(&str, &[&str], bool),
{
    if !init_exists {
        return;
    }
    if usteer_has_active_role_in_sysroot(sysroot) {
        run_step("/etc/init.d/usteer", &["enable"], true);
        run_step("/etc/init.d/usteer", &["restart"], false);
    } else {
        run_step("/etc/init.d/usteer", &["disable"], true);
        run_step("/etc/init.d/usteer", &["stop"], false);
    }
}

pub(crate) fn sync_usteer_service(sysroot: Option<&Path>) {
    sync_usteer_service_with(
        sysroot,
        Path::new("/etc/init.d/usteer").exists(),
        |prog, args, sync| {
            if sync {
                let _ = crate::live_hw::run_cmd_capture_timeout(prog, args, 5_000);
            } else {
                spawn_detached(prog, args);
            }
        },
    );
}

fn apply_usteer_mutations(
    pkg: &mut UciPackage,
    parsed: &ParsedSmartPost,
    mlo_active: bool,
    standalone: bool,
) -> bool {
    let wants_usteer = parsed.count_balance_enabled.is_some()
        || parsed.traffic_balance_enabled.is_some()
        || parsed.mld_band_steering.is_some()
        || parsed.load_balancing_threshold.is_some()
        || parsed.load_kick_threshold.is_some()
        || parsed.band_steering_threshold.is_some()
        || parsed.band_steering_interval.is_some()
        || parsed.min_connect_snr.is_some();
    if !wants_usteer {
        return false;
    }

    let mut changed = false;
    if pkg.resolve_section("@usteer[0]").is_none() {
        pkg.add_unnamed_section("usteer");
        pkg.set("@usteer[0]", "enabled", "1");
        pkg.set("@usteer[0]", "network", "lan");
        changed = true;
    }
    if pkg.get("@usteer[0]", "network").is_none() {
        if pkg.set("@usteer[0]", "network", "lan") {
            changed = true;
        }
    }

    let existing_lb = pkg
        .get("@usteer[0]", "load_balancing_threshold")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let existing_kick_thr = pkg
        .get("@usteer[0]", "load_kick_threshold")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .filter(|v| (MIN_LOAD_KICK_THRESHOLD..=MAX_LOAD_KICK_THRESHOLD).contains(v))
        .unwrap_or(DEFAULT_LOAD_KICK_THRESHOLD);
    let existing_bs_thr = pkg
        .get("@usteer[0]", "band_steering_threshold")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let existing_bs_int = pkg
        .get("@usteer[0]", "band_steering_interval")
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);

    let default_active_interval = if mlo_active {
        MLO_BAND_STEERING_INTERVAL_MS
    } else {
        ACTIVE_BAND_STEERING_INTERVAL_MS
    };

    let mut any_activating = false;
    let mut enabling_mld_steer = false;

    if let Some(count_en) = parsed.count_balance_enabled {
        let next_lb = if count_en {
            any_activating = true;
            if mlo_active {
                enabling_mld_steer = true;
            }
            parsed
                .load_balancing_threshold
                .filter(|&v| v > 0)
                .unwrap_or_else(|| {
                    if existing_lb > 0 {
                        existing_lb
                    } else {
                        DEFAULT_LOAD_BALANCING_THRESHOLD
                    }
                })
        } else {
            0
        };
        if pkg.set("@usteer[0]", "load_balancing_threshold", &next_lb.to_string()) {
            changed = true;
        }
    } else if let Some(lb) = parsed.load_balancing_threshold {
        if lb > 0 {
            any_activating = true;
            if mlo_active {
                enabling_mld_steer = true;
            }
        }
        if pkg.set("@usteer[0]", "load_balancing_threshold", &lb.to_string()) {
            changed = true;
        }
    }

    if let Some(traffic_en) = parsed.traffic_balance_enabled {
        if traffic_en {
            any_activating = true;
            if mlo_active {
                enabling_mld_steer = true;
            }
            if pkg.set("@usteer[0]", "load_kick_enabled", "1") {
                changed = true;
            }
            let kick_thr = parsed.load_kick_threshold.unwrap_or(existing_kick_thr);
            if pkg.set("@usteer[0]", "load_kick_threshold", &kick_thr.to_string()) {
                changed = true;
            }
            let bs_thr = parsed
                .band_steering_threshold
                .filter(|&v| v > 0)
                .unwrap_or_else(|| {
                    if existing_bs_thr > 0 {
                        existing_bs_thr
                    } else {
                        DEFAULT_BAND_STEERING_THRESHOLD
                    }
                });
            if pkg.set("@usteer[0]", "band_steering_threshold", &bs_thr.to_string()) {
                changed = true;
            }
            let bs_int = parsed.band_steering_interval.unwrap_or_else(|| {
                if existing_bs_int >= MIN_BAND_STEERING_INTERVAL_MS
                    && existing_bs_int != PASSIVE_BAND_STEERING_INTERVAL_MS
                {
                    existing_bs_int
                } else {
                    default_active_interval
                }
            });
            if pkg.set("@usteer[0]", "band_steering_interval", &bs_int.to_string()) {
                changed = true;
            }
        } else {
            if pkg.set("@usteer[0]", "load_kick_enabled", "0") {
                changed = true;
            }
            if let Some(kick_thr) = parsed.load_kick_threshold {
                if pkg.set("@usteer[0]", "load_kick_threshold", &kick_thr.to_string()) {
                    changed = true;
                }
            }
            let bs_thr = parsed.band_steering_threshold.unwrap_or(0);
            if pkg.set("@usteer[0]", "band_steering_threshold", &bs_thr.to_string()) {
                changed = true;
            }
            let bs_int = parsed
                .band_steering_interval
                .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);
            if pkg.set("@usteer[0]", "band_steering_interval", &bs_int.to_string()) {
                changed = true;
            }
        }
    } else {
        if let Some(kick_thr) = parsed.load_kick_threshold {
            if pkg.set("@usteer[0]", "load_kick_threshold", &kick_thr.to_string()) {
                changed = true;
            }
        }
        if let Some(bs_thr) = parsed.band_steering_threshold {
            if bs_thr > 0 && mlo_active {
                any_activating = true;
                enabling_mld_steer = true;
            }
            if pkg.set("@usteer[0]", "band_steering_threshold", &bs_thr.to_string()) {
                changed = true;
            }
        }
        if let Some(bs_int) = parsed.band_steering_interval {
            if pkg.set("@usteer[0]", "band_steering_interval", &bs_int.to_string()) {
                changed = true;
            }
        }
    }

    if let Some(mld_steer) = parsed.mld_band_steering {
        if mld_steer {
            any_activating = true;
            enabling_mld_steer = true;
        } else {
            enabling_mld_steer = false;
            if pkg.set("@usteer[0]", "mld_band_steering", "0") {
                changed = true;
            }
        }
    }

    // On MLO (`zte-mld0`), enable MLD-safe non-MLO 2.4G->5G gentle steering
    // (`mld_band_steering=1`, NEVER `mld_sta_roam=1` per commit 5e95c616 red line),
    // set `local_mode=1` on standalone routers, and shorten passive 120s interval to 30s.
    if enabling_mld_steer {
        if pkg.set("@usteer[0]", "mld_band_steering", "1") {
            changed = true;
        }
        if standalone && !is_truthy(pkg.get("@usteer[0]", "local_mode")) {
            if pkg.set("@usteer[0]", "local_mode", "1") {
                changed = true;
            }
        }
        if parsed.band_steering_interval.is_none() {
            let cur_int = pkg
                .get("@usteer[0]", "band_steering_interval")
                .and_then(|s| s.trim().parse::<u64>().ok())
                .unwrap_or(PASSIVE_BAND_STEERING_INTERVAL_MS);
            if cur_int == PASSIVE_BAND_STEERING_INTERVAL_MS
                || cur_int < MIN_BAND_STEERING_INTERVAL_MS
            {
                if pkg.set(
                    "@usteer[0]",
                    "band_steering_interval",
                    &MLO_BAND_STEERING_INTERVAL_MS.to_string(),
                ) {
                    changed = true;
                }
            }
        }
    } else if parsed.mld_band_steering.is_none()
        && parsed.traffic_balance_enabled == Some(false)
        && parsed.count_balance_enabled != Some(true)
        && pkg
            .get("@usteer[0]", "load_balancing_threshold")
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
            == 0
        && is_truthy(pkg.get("@usteer[0]", "mld_band_steering"))
    {
        if pkg.set("@usteer[0]", "mld_band_steering", "0") {
            changed = true;
        }
    }

    if let Some(snr) = parsed.min_connect_snr {
        if snr > 0 {
            any_activating = true;
        }
        if pkg.set("@usteer[0]", "min_connect_snr", &snr.to_string()) {
            changed = true;
        }
    }

    if any_activating && !is_truthy(pkg.get("@usteer[0]", "enabled")) {
        if pkg.set("@usteer[0]", "enabled", "1") {
            changed = true;
        }
    }

    changed
}

/// `GET /api/wireless/smart-tuning` — reads real `/etc/config/wireless` power/booster state
/// and `/etc/config/usteer` `@usteer[0]` load-balancing state.
pub fn handle_wireless_smart_tuning_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    if !board.has_wifi {
        let mut receipt = build_read_receipt(
            board,
            true,
            HwProgrammed::NotApplicable,
            "wired-only board has no Wi-Fi hardware (has_wifi=false)",
        );
        receipt.support = SupportLevel::Unsupported;
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("has_wifi", false);
        w.kv_bool("supported", false);
        w.kv_bool("wifi_mlo_supported", false);
        w.kv_bool("mlo_active", false);
        w.kv_bool("zmesh_controller_active", false);
        w.kv_str("power_preset", "wall");
        w.kv_null("power_preset_2g");
        w.kv_null("power_preset_5g");
        w.kv_null("txpower_2g");
        w.kv_null("txpower_5g");
        w.key_arr("radios");
        w.end_arr();
        w.kv_str("booster_level", "off");
        w.kv_bool("count_balance_enabled", false);
        w.kv_bool("traffic_balance_enabled", false);
        w.kv_bool("mld_band_steering", false);
        w.kv_u64("load_balancing_threshold", 0);
        w.kv_bool("load_kick_enabled", false);
        w.kv_u64("load_kick_threshold", DEFAULT_LOAD_KICK_THRESHOLD);
        w.kv_u64("band_steering_threshold", 0);
        w.kv_u64("band_steering_interval", PASSIVE_BAND_STEERING_INTERVAL_MS);
        w.kv_u64("min_connect_snr", 0);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let snap = collect_smart_tuning_snapshot(sysroot);
    let has_direct = snap.has_wireless_cfg || snap.load_balance.usteer_present;
    let receipt = build_read_receipt(
        board,
        has_direct,
        HwProgrammed::NotApplicable,
        "Wi-Fi power presets, throughput booster & usteer load-balancing state",
    );
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    write_board_header(&mut w, board);
    write_snapshot_fields(&mut w, &snap, board);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/wireless/smart-tuning` — atomically applies power presets / exact dBm,
/// throughput booster (`off`|`level1`|`level2`), and `usteer` load-balancing options.
pub fn handle_wireless_smart_tuning_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if !board.has_wifi {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            "当前板型为纯有线机型（无无线硬件），不支持无线智能调优操作",
            request_id,
            "wired_only_board_no_wifi",
        );
    }

    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let parsed = match parse_smart_post(body) {
        Ok(p) => p,
        Err((status, code, msg)) => {
            return HttpResponse::error_json(status, code, &msg, request_id);
        }
    };

    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock = match try_lock_wifi_write(&lock_path, 250) {
        Ok(g) => g,
        Err(e) => return HttpResponse::error_json(409, "WIFI_BUSY", &e, request_id),
    };

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let live = sysroot.is_none() && is_live_openwrt_host(tx_state_dir);

    let wants_wireless = parsed.power_preset.is_some()
        || parsed.power_preset_2g.is_some()
        || parsed.power_preset_5g.is_some()
        || parsed.txpower_2g.is_some()
        || parsed.txpower_5g.is_some()
        || !parsed.radio_overrides.is_empty()
        || parsed.booster_level.is_some();

    let mut wireless_pkg: Option<UciPackage> = None;
    let mut wireless_changed = false;
    if wants_wireless {
        let mut pkg = match UciPackage::load(root, "wireless") {
            Ok(p) => p,
            Err(e) => {
                return HttpResponse::error_json(
                    500,
                    "UCI_READ_ERROR",
                    &format!("读取 /etc/config/wireless 失败: {e}"),
                    request_id,
                );
            }
        };
        match apply_wireless_mutations(&mut pkg, &parsed, board) {
            Ok(ch) => {
                wireless_changed = ch;
                if ch {
                    wireless_pkg = Some(pkg);
                }
            }
            Err((status, code, msg)) => {
                return HttpResponse::error_json(status, code, &msg, request_id);
            }
        }
    }

    let mlo_active = if let Some(ref wp) = wireless_pkg {
        is_mlo_active_in_pkg(wp)
    } else {
        UciPackage::load_or_empty(root, "wireless")
            .ok()
            .is_some_and(|wp| is_mlo_active_in_pkg(&wp))
    };
    let standalone = !is_zmesh_controller_active(sysroot) && !is_zte_mesh_enabled(sysroot);

    let mut usteer_pkg = match UciPackage::load_or_empty(root, "usteer") {
        Ok(p) => p,
        Err(e) => {
            return HttpResponse::error_json(
                500,
                "UCI_READ_ERROR",
                &format!("读取 /etc/config/usteer 失败: {e}"),
                request_id,
            );
        }
    };
    let usteer_changed = apply_usteer_mutations(&mut usteer_pkg, &parsed, mlo_active, standalone);

    let mut tx_commit: Option<TxCommitResult> = None;
    let mut applied_live = false;

    if wireless_changed || usteer_changed {
        let mut bundle = TxBundle::new("wireless_core")
            .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });
        if let Some(wp) = wireless_pkg {
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "wireless",
                    "/etc/config/wireless",
                    wp.render(),
                    0,
                ))
                .with_hook(ReloadHook::Wireless);
        }
        if usteer_changed {
            bundle = bundle
                .with_file(TxFileChange::uci(
                    "usteer",
                    "/etc/config/usteer",
                    usteer_pkg.render(),
                    0,
                ))
                .with_hook(ReloadHook::Roaming);
        }

        let reload_fn = || -> Result<(), String> {
            if live {
                if wireless_changed {
                    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                    spawn_full_wifi_restart();
                }
                if usteer_changed {
                    sync_usteer_service(sysroot);
                }
            }
            Ok(())
        };

        if wireless_changed {
            match commit_timed_tx(
                sysroot,
                &bundle,
                |files| validate_smart_bundle(files, true, usteer_changed),
                reload_fn,
            ) {
                Ok(res) => {
                    tx_commit = Some(res);
                }
                Err(e) => return e.to_http_response(request_id),
            }
        } else {
            if let Err(e) = apply_sync_bundle(
                sysroot,
                &bundle,
                |files| validate_smart_bundle(files, false, true),
                reload_fn,
            ) {
                return e.to_http_response(request_id);
            }
            applied_live = live;
        }
    }

    let snap = collect_smart_tuning_snapshot(sysroot);
    let mut receipt = build_write_receipt(
        board,
        if applied_live {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        if tx_commit.is_some() {
            "Wi-Fi smart-tuning committed under 90s auto-rollback transaction"
        } else if usteer_changed {
            "usteer load-balancing configuration saved atomically"
        } else {
            "Wi-Fi smart-tuning unchanged (already matches requested state)"
        },
    );
    if tx_commit.is_some() {
        receipt.runtime_applied = false;
    }

    let mut w = JsonWriter::with_capacity(1280);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("saved", true);
    w.kv_bool("changed", wireless_changed || usteer_changed);
    w.kv_bool("wireless_changed", wireless_changed);
    w.kv_bool("usteer_changed", usteer_changed);
    w.kv_bool("applied_live", applied_live);
    if let Some(ref tx) = tx_commit {
        tx.to_json_fields(&mut w);
    }
    write_snapshot_fields(&mut w, &snap, board);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn make_sysroot(tag: &str, wireless: &str, usteer: Option<&str>) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!(
            "/tmp/ferro_wifi_smart_{}_{}_{}",
            std::process::id(),
            tag,
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("var/run/zte-wifi7")).unwrap();
        fs::write(dir.join("etc/config/wireless"), wireless).unwrap();
        if let Some(u) = usteer {
            fs::write(dir.join("etc/config/usteer"), u).unwrap();
        }
        dir
    }

    fn test_board(has_wifi: bool, mlo: bool) -> BoardCapabilities {
        let mut b = BoardCapabilities::g100s_17n3();
        b.board_id = if has_wifi {
            "g100s-17n3".to_string()
        } else {
            "wired-only".to_string()
        };
        b.compatible = "zte,g100s-17n3".to_string();
        b.has_wifi = has_wifi;
        b.wifi_mlo_supported = mlo;
        b
    }

    fn post_req(body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/smart-tuning".to_string(),
            path: "/api/wireless/smart-tuning".to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    const SAMPLE_WIRELESS_MLO: &str = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'EHT40'
\toption country 'CN'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '36'
\toption htmode 'EHT160'
\toption country 'CN'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'FerroWiFi7'
\toption encryption 'sae-mixed'
\toption key 'Password1234'
\toption ieee80211w '1'
\toption mlo '1'
\tlist device 'radio0'
\tlist device 'radio1'
";

    const SAMPLE_USTEER: &str = "\
config usteer
\toption enabled '1'
\toption network 'lan'
\toption syslog '1'
\toption load_kick_enabled '0'
\toption load_balancing_threshold '0'
\toption band_steering_interval '120000'
\toption min_connect_snr '0'
";

    #[test]
    fn get_defaults_and_power_preset_classification() {
        let sr = make_sysroot("get_def", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let board = test_board(true, true);

        let resp = handle_wireless_smart_tuning_get(Some(&sr), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        let json = JsonValue::parse(&body).unwrap();

        assert_eq!(json.get_bool("has_wifi"), Some(true));
        assert_eq!(json.get_bool("mlo_active"), Some(true));
        assert_eq!(json.get_str("power_preset"), Some("wall"));
        assert_eq!(json.get_str("txpower_2g"), Some("auto"));
        assert_eq!(json.get_str("txpower_5g"), Some("auto"));
        assert_eq!(json.get_str("booster_level"), Some("off"));
        assert_eq!(json.get_bool("count_balance_enabled"), Some(false));
        assert_eq!(json.get_bool("traffic_balance_enabled"), Some(false));
        assert_eq!(json.get_u64("load_kick_threshold"), Some(75));
        assert_eq!(json.get_u64("min_connect_snr"), Some(0));

        assert_eq!(PowerPreset::from_uci_txpower(None), PowerPreset::Wall);
        assert_eq!(PowerPreset::from_uci_txpower(Some("auto")), PowerPreset::Wall);
        assert_eq!(PowerPreset::from_uci_txpower(Some("20")), PowerPreset::Standard);
        assert_eq!(PowerPreset::from_uci_txpower(Some("17")), PowerPreset::Balanced);
        assert_eq!(PowerPreset::from_uci_txpower(Some("14")), PowerPreset::Eco);
        assert_eq!(PowerPreset::from_uci_txpower(Some("18")), PowerPreset::Custom);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn power_presets_dual_band_per_band_and_custom_dbm_roundtrip() {
        let sr = make_sysroot("pwr", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        // 1. Unified dual-band balanced (80% = 17 dBm)
        let r1 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"balanced"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-1",
        );
        assert_eq!(r1.status, 200);
        let j1 = JsonValue::parse(&String::from_utf8(r1.body).unwrap()).unwrap();
        assert_eq!(j1.get_str("power_preset"), Some("balanced"));
        assert_eq!(j1.get_str("txpower_2g"), Some("17"));
        assert_eq!(j1.get_str("txpower_5g"), Some("17"));
        assert_eq!(j1.get_bool("confirm_required"), Some(true));

        let wl1 = UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(wl1.get("radio0", "txpower"), Some("17"));
        assert_eq!(wl1.get("radio1", "txpower"), Some("17"));

        // 2. Per-band custom dBm (`txpower_2g` = 14 eco, `txpower_5g` = 19 custom)
        let r2 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"custom","txpower_2g":"14","txpower_5g":19}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-2",
        );
        assert_eq!(r2.status, 200);
        let j2 = JsonValue::parse(&String::from_utf8(r2.body).unwrap()).unwrap();
        assert_eq!(j2.get_str("power_preset"), Some("custom"));
        assert_eq!(j2.get_str("power_preset_2g"), Some("eco"));
        assert_eq!(j2.get_str("power_preset_5g"), Some("custom"));
        assert_eq!(j2.get_str("txpower_2g"), Some("14"));
        assert_eq!(j2.get_str("txpower_5g"), Some("19"));

        // 3. `power_preset: "custom"` without overrides preserves exact user dBm!
        let r3 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"custom"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-3",
        );
        assert_eq!(r3.status, 200);
        let j3 = JsonValue::parse(&String::from_utf8(r3.body).unwrap()).unwrap();
        assert_eq!(j3.get_bool("changed"), Some(false));
        assert_eq!(j3.get_str("txpower_2g"), Some("14"));
        assert_eq!(j3.get_str("txpower_5g"), Some("19"));

        // 4. `wall` (穿墙 200%) deletes txpower option cleanly -> "auto"
        let r4 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"wall"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-4",
        );
        assert_eq!(r4.status, 200);
        let wl4 = UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(wl4.get("radio0", "txpower"), None);
        assert_eq!(wl4.get("radio1", "txpower"), None);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn booster_restores_each_ap_original_uapsd_without_touching_dtim() {
        let mut pkg = UciPackage::parse("config wifi-device 'radio0'\n\
            config wifi-iface 'short'\n option uapsd '0'\n option dtim_period '3'\n\
            config wifi-iface 'long'\n option uapsd_advertisement_enabled '0'\n\
            config wifi-iface 'both'\n option uapsd '0'\n option uapsd_advertisement_enabled 'yes'\n\
            config wifi-iface\n option mode 'ap'\n\
            config wifi-iface 'sta'\n option mode 'sta'\n option uapsd '0'\n");
        let board = test_board(true, true);
        for level in [BoosterLevel::Level1, BoosterLevel::Level2, BoosterLevel::Off] {
            let post = ParsedSmartPost { booster_level: Some(level), ..Default::default() };
            apply_wireless_mutations(&mut pkg, &post, &board).unwrap();
            pkg = UciPackage::parse(&pkg.render());
            assert_eq!(pkg.get("short", "dtim_period"), Some("3"));
            assert_eq!(pkg.get("sta", "uapsd"), Some("0"));
            assert_eq!(pkg.get("both", "uapsd"), Some("0"));
            if level != BoosterLevel::Off {
                assert_eq!(pkg.get("long", "uapsd_advertisement_enabled"), Some("1"));
                assert_eq!(pkg.get("@wifi-iface[3]", "uapsd"), Some("1"));
            }
        }
        assert_eq!(pkg.get("short", "uapsd"), Some("0"));
        assert_eq!(pkg.get("long", "uapsd_advertisement_enabled"), Some("0"));
        assert_eq!(pkg.get("both", "uapsd_advertisement_enabled"), Some("yes"));
        assert_eq!(pkg.get("@wifi-iface[3]", "uapsd"), None);
        assert!(!pkg.render().contains("ferro_booster_"));
    }

    #[test]
    fn booster_levels_write_real_uci_and_never_break_mlo_v615_compat() {
        let sr = make_sysroot("boost", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        // 1. Level 1
        let r1 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"booster_level":"level1"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-b1",
        );
        assert_eq!(r1.status, 200);
        let wl1 = UciPackage::load(&sr, "wireless").unwrap();
        for radio in ["radio0", "radio1"] {
            assert_eq!(wl1.get(radio, "he_bss_color_enabled"), Some("1"));
            assert_eq!(wl1.get(radio, "tx_burst"), Some("2.0"));
            assert_eq!(wl1.get(radio, "he_su_beamformer"), None);
            assert_eq!(wl1.get(radio, "max_amsdu"), None);
        }
        assert_eq!(wl1.get("zte_wifi7_mlo", "uapsd"), Some("1"));

        // 2. Level 2
        let r2 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"booster_level":"level2"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-b2",
        );
        assert_eq!(r2.status, 200);
        let raw2 = fs::read_to_string(sr.join("etc/config/wireless")).unwrap();
        // STRICT v6.1.5 MLO compatibility invariant: NEVER inject gcmp256/sae_ext_key/beacon_prot/11r!
        assert!(!raw2.contains("gcmp256"), "must never add gcmp256: {raw2}");
        assert!(!raw2.contains("sae_ext_key"), "must never add sae_ext_key: {raw2}");
        assert!(!raw2.contains("beacon_prot"), "must never add beacon_prot: {raw2}");
        assert!(!raw2.contains("ieee80211r"), "must never add ieee80211r: {raw2}");

        let wl2 = UciPackage::load(&sr, "wireless").unwrap();
        for radio in ["radio0", "radio1"] {
            assert_eq!(wl2.get(radio, "he_bss_color_enabled"), Some("1"));
            assert_eq!(wl2.get(radio, "tx_burst"), Some("2.0"));
            assert_eq!(wl2.get(radio, "he_su_beamformer"), Some("1"));
            assert_eq!(wl2.get(radio, "he_mu_beamformer"), Some("1"));
            assert_eq!(wl2.get(radio, "he_su_beamformee"), Some("1"));
            assert_eq!(wl2.get(radio, "eht_su_beamformer"), Some("1"));
            assert_eq!(wl2.get(radio, "eht_mu_beamformer"), Some("1"));
            assert_eq!(wl2.get(radio, "max_amsdu"), Some("1"));
        }
        let get2 = handle_wireless_smart_tuning_get(Some(&sr), &board);
        let j2 = JsonValue::parse(&String::from_utf8(get2.body).unwrap()).unwrap();
        assert_eq!(j2.get_str("booster_level"), Some("level2"));

        // 3. Downgrade back to off cleanly removes booster overrides
        let r3 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"booster_level":"off"}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-b3",
        );
        assert_eq!(r3.status, 200);
        let wl3 = UciPackage::load(&sr, "wireless").unwrap();
        for radio in ["radio0", "radio1"] {
            assert_eq!(wl3.get(radio, "he_bss_color_enabled"), None);
            assert_eq!(wl3.get(radio, "tx_burst"), None);
            assert_eq!(wl3.get(radio, "he_su_beamformer"), None);
            assert_eq!(wl3.get(radio, "eht_su_beamformer"), None);
            assert_eq!(wl3.get(radio, "max_amsdu"), None);
        }

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn usteer_load_balancing_uses_class_b_sync_and_writes_real_options() {
        let sr = make_sysroot("usteer", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        // Enable both count & traffic load balancing with custom thresholds
        let r1 = handle_wireless_smart_tuning_post(
            &post_req(
                r#"{"count_balance_enabled":true,"traffic_balance_enabled":true,"load_kick_threshold":82,"min_connect_snr":15}"#,
            ),
            Some(&sr),
            &tx_dir,
            &board,
            "req-u1",
        );
        assert_eq!(r1.status, 200);
        let j1 = JsonValue::parse(&String::from_utf8(r1.body).unwrap()).unwrap();
        assert_eq!(j1.get_bool("wireless_changed"), Some(false));
        assert_eq!(j1.get_bool("usteer_changed"), Some(true));
        // Class B sync bundle MUST NOT require 90s confirmation banner!
        assert_eq!(j1.get_bool("confirm_required"), None);
        assert_eq!(j1.get_bool("count_balance_enabled"), Some(true));
        assert_eq!(j1.get_bool("traffic_balance_enabled"), Some(true));
        assert_eq!(j1.get_u64("load_kick_threshold"), Some(82));
        assert_eq!(j1.get_u64("min_connect_snr"), Some(15));

        let u1 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u1.get("@usteer[0]", "load_balancing_threshold"), Some("5"));
        assert_eq!(u1.get("@usteer[0]", "load_kick_enabled"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "load_kick_threshold"), Some("82"));
        assert_eq!(u1.get("@usteer[0]", "band_steering_threshold"), Some("5"));
        assert_eq!(u1.get("@usteer[0]", "band_steering_interval"), Some("30000"));
        assert_eq!(u1.get("@usteer[0]", "mld_band_steering"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "local_mode"), Some("1"));
        assert_ne!(u1.get("@usteer[0]", "mld_sta_roam"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "min_connect_snr"), Some("15"));

        // Disable both restores clean passive defaults
        let r2 = handle_wireless_smart_tuning_post(
            &post_req(
                r#"{"count_balance_enabled":false,"traffic_balance_enabled":false,"min_connect_snr":0}"#,
            ),
            Some(&sr),
            &tx_dir,
            &board,
            "req-u2",
        );
        assert_eq!(r2.status, 200);
        let u2 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u2.get("@usteer[0]", "load_balancing_threshold"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "load_kick_enabled"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "mld_band_steering"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "band_steering_threshold"), Some("0"));
        assert_eq!(u2.get("@usteer[0]", "band_steering_interval"), Some("120000"));
        assert_eq!(u2.get("@usteer[0]", "min_connect_snr"), Some("0"));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn usteer_service_sync_enables_on_roam_or_mld_steer_and_disables_when_idle_or_zmesh_active() {
        let sr = make_sysroot("usteer_sync", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));

        let run_sync = |root: &Path| -> Vec<(String, Vec<String>, bool)> {
            let mut calls = Vec::new();
            sync_usteer_service_with(Some(root), true, |prog, args, sync| {
                calls.push((
                    prog.to_string(),
                    args.iter().map(|s| s.to_string()).collect(),
                    sync,
                ));
            });
            calls
        };

        // 1. Passive default usteer + no zte_roam -> disable + stop
        assert!(!usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["disable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["stop".into()], false),
            ]
        );

        // 2. Enabling roaming (zte_roam.global.enabled=1) -> enable + restart (survives 95-ferro-mem-slim!)
        fs::write(
            sr.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '1'\n\toption profile 'balanced'\n",
        )
        .unwrap();
        assert!(usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["enable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["restart".into()], false),
            ]
        );

        // 3. Disabling roaming while mld_band_steering=1 stays enabled & restarted
        fs::write(
            sr.join("etc/config/zte_roam"),
            "config roam 'global'\n\toption enabled '0'\n",
        )
        .unwrap();
        fs::write(
            sr.join("etc/config/usteer"),
            "config usteer\n\toption enabled '1'\n\toption network 'lan'\n\toption mld_band_steering '1'\n\toption local_mode '1'\n\toption band_steering_interval '30000'\n",
        )
        .unwrap();
        assert!(usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["enable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["restart".into()], false),
            ]
        );

        // 4. Active ZMesh controller strictly preempts usteer (Issue #56)
        fs::write(
            sr.join("etc/config/zmesh"),
            "config zmesh 'global'\n\toption enabled '1'\n\toption role 'controller'\n",
        )
        .unwrap();
        assert!(!usteer_has_active_role_in_sysroot(Some(&sr)));
        assert_eq!(
            run_sync(&sr),
            vec![
                ("/etc/init.d/usteer".into(), vec!["disable".into()], true),
                ("/etc/init.d/usteer".into(), vec!["stop".into()], false),
            ]
        );

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn validation_rejects_out_of_range_and_wired_only_boards() {
        let sr = make_sysroot("val", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        for bad in [
            r#"{"power_preset":"turbo"}"#,
            r#"{"txpower_2g":0}"#,
            r#"{"txpower_5g":35}"#,
            r#"{"txpower_2g":"abc"}"#,
            r#"{"booster_level":"level9"}"#,
            r#"{"load_kick_threshold":49}"#,
            r#"{"load_kick_threshold":96}"#,
            r#"{"min_connect_snr":-1}"#,
            r#"{"min_connect_snr":41}"#,
            r#"{"radios":[{"name":"zte_wifi7_mlo","txpower":20}]}"#,
        ] {
            let r = handle_wireless_smart_tuning_post(&post_req(bad), Some(&sr), &tx_dir, &board, "req-bad");
            assert_eq!(r.status, 400, "expected 400 for payload {bad}, got {}", r.status);
        }

        // Unknown radio -> 404
        let r404 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"radios":[{"name":"radio99","txpower":20}]}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-404",
        );
        assert_eq!(r404.status, 404);

        // Wired-only board -> GET reports has_wifi=false, POST rejects 409
        let wired = test_board(false, false);
        let gw = handle_wireless_smart_tuning_get(Some(&sr), &wired);
        assert_eq!(gw.status, 200);
        let jw = JsonValue::parse(&String::from_utf8(gw.body).unwrap()).unwrap();
        assert_eq!(jw.get_bool("has_wifi"), Some(false));
        let pw = handle_wireless_smart_tuning_post(
            &post_req(r#"{"power_preset":"eco"}"#),
            Some(&sr),
            &tx_dir,
            &wired,
            "req-wired",
        );
        assert_eq!(pw.status, 409);

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn iw_txpower_parser_handles_real_openwrt_output() {
        let sample = "\
Interface phy0.1-ap0
\tifindex 14
\twdev 0x2
\taddr 02:5a:4d:00:00:02
\ttype AP
\tchannel 36 (5180 MHz), width: 160 MHz, center1: 5250 MHz
\ttxpower 23.00 dBm
";
        assert_eq!(parse_iw_txpower_dbm(sample), Some(23));
        assert_eq!(parse_iw_txpower_dbm("no power line"), None);
    }

    #[test]
    fn creates_missing_usteer_config_and_handles_wifi6_and_canonical_uapsd() {
        let wifi6_cfg = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption channel '6'
\toption htmode 'HE20'
\toption country 'CN'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption channel '149'
\toption htmode 'HE80'
\toption country 'CN'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption ssid 'WiFi6Home'
\toption encryption 'psk2'
\toption key 'Password1234'
\toption uapsd_advertisement_enabled '0'
";
        let sr = make_sysroot("wifi6_nousteer", wifi6_cfg, None);
        let tx_dir = sr.join("tx");
        let board = test_board(true, false);

        // Missing /etc/config/usteer should be created cleanly with @usteer[0], and
        // Wi-Fi 6 board booster level2 sets HE beamformers + max_amsdu without EHT beamformers,
        // and updates canonical uapsd_advertisement_enabled without injecting duplicate uapsd!
        let r = handle_wireless_smart_tuning_post(
            &post_req(
                r#"{"radios":{"radio0":"eco","radio1":{"txpower":18}},"booster_level":"level2","load_balance":{"count_balance_enabled":true,"traffic_balance_enabled":true,"load_kick_threshold":70,"min_connect_snr":10}}"#,
            ),
            Some(&sr),
            &tx_dir,
            &board,
            "req-w6",
        );
        assert_eq!(r.status, 200);
        let wl = UciPackage::load(&sr, "wireless").unwrap();
        assert_eq!(wl.get("radio0", "txpower"), Some("14"));
        assert_eq!(wl.get("radio1", "txpower"), Some("18"));
        assert_eq!(wl.get("radio1", "he_su_beamformer"), Some("1"));
        assert_eq!(wl.get("radio1", "he_mu_beamformer"), Some("1"));
        assert_eq!(wl.get("radio1", "he_su_beamformee"), Some("1"));
        assert_eq!(wl.get("radio1", "max_amsdu"), Some("1"));
        assert_eq!(wl.get("radio1", "eht_su_beamformer"), None);
        assert_eq!(wl.get("radio1", "eht_mu_beamformer"), None);
        assert_eq!(wl.get("default_radio1", "uapsd_advertisement_enabled"), Some("1"));
        assert_eq!(wl.get("default_radio1", "uapsd"), None);

        let us = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(us.get("@usteer[0]", "enabled"), Some("1"));
        assert_eq!(us.get("@usteer[0]", "network"), Some("lan"));
        assert_eq!(us.get("@usteer[0]", "load_balancing_threshold"), Some("5"));
        assert_eq!(us.get("@usteer[0]", "load_kick_enabled"), Some("1"));
        assert_eq!(us.get("@usteer[0]", "load_kick_threshold"), Some("70"));
        assert_eq!(us.get("@usteer[0]", "band_steering_interval"), Some("60000"));
        assert_eq!(us.get("@usteer[0]", "mld_band_steering"), None);
        assert_eq!(us.get("@usteer[0]", "min_connect_snr"), Some("10"));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn explicit_mld_band_steering_toggles_cleanly_without_enabling_mld_sta_roam() {
        let sr = make_sysroot("mld_bs_only", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        let tx_dir = sr.join("tx");
        let board = test_board(true, true);

        let r1 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"mld_band_steering":true}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-mld-bs-1",
        );
        assert_eq!(r1.status, 200);
        let j1 = JsonValue::parse(&String::from_utf8(r1.body).unwrap()).unwrap();
        assert_eq!(j1.get_bool("mld_band_steering"), Some(true));
        let u1 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u1.get("@usteer[0]", "mld_band_steering"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "local_mode"), Some("1"));
        assert_eq!(u1.get("@usteer[0]", "band_steering_interval"), Some("30000"));
        assert_eq!(u1.get("@usteer[0]", "load_kick_enabled"), Some("0"));
        assert_ne!(u1.get("@usteer[0]", "mld_sta_roam"), Some("1"));
        assert!(usteer_has_active_role_in_sysroot(Some(&sr)));

        let r2 = handle_wireless_smart_tuning_post(
            &post_req(r#"{"mld_band_steering":false}"#),
            Some(&sr),
            &tx_dir,
            &board,
            "req-mld-bs-2",
        );
        assert_eq!(r2.status, 200);
        let u2 = UciPackage::load(&sr, "usteer").unwrap();
        assert_eq!(u2.get("@usteer[0]", "mld_band_steering"), Some("0"));
        assert!(!usteer_has_active_role_in_sysroot(Some(&sr)));

        let _ = fs::remove_dir_all(&sr);
    }

    #[test]
    fn uds_server_wires_get_and_post_smart_tuning_with_auth_and_csrf() {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;
        use std::time::Duration;
        use crate::auth::AuthConfig;
        use crate::http::extract_json_string;
        use crate::server::{ApidConfig, ApidServer};

        let sr = make_sysroot("uds_e2e", SAMPLE_WIRELESS_MLO, Some(SAMPLE_USTEER));
        fs::create_dir_all(sr.join("proc/device-tree")).unwrap();
        fs::write(
            sr.join("proc/device-tree/compatible"),
            b"zte,g100s-17n3\0zte,zx279133\0",
        )
        .unwrap();
        let sock_dir = PathBuf::from(format!("/tmp/fws_{}", std::process::id()));
        let _ = fs::remove_dir_all(&sock_dir);
        fs::create_dir_all(&sock_dir).unwrap();
        let sock = sock_dir.join("a.sock");

        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sr.clone()),
            tx_state_dir: Some(sr.join("tx_state")),
            auth: AuthConfig::for_test_only("root", "SmartTest#7"),
            blackbox_interval_ms: 5000,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).expect("connect");
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // 1. Unauthenticated GET rejected (401)
        let r401 = send("GET /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\n\r\n");
        assert!(r401.starts_with("HTTP/1.1 401 "), "{r401}");

        // 2. Login
        let login_body = r#"{"username":"root","password":"SmartTest#7"}"#;
        let login_resp = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login_resp.starts_with("HTTP/1.1 200 OK"), "{login_resp}");
        let cookie = login_resp
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let csrf = extract_json_string(login_resp.split_once("\r\n\r\n").unwrap().1, "csrf_token")
            .unwrap();

        // 3. Authenticated GET succeeds
        let get_resp = send(&format!(
            "GET /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(get_resp.starts_with("HTTP/1.1 200 OK"), "{get_resp}");
        assert!(get_resp.contains("\"power_preset\":\"wall\""));

        // 4. POST without CSRF blocked (403)
        let post_body = r#"{"count_balance_enabled":true,"load_kick_threshold":80}"#;
        let no_csrf = send(&format!(
            "POST /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            post_body.len(),
            post_body
        ));
        assert!(no_csrf.starts_with("HTTP/1.1 403 "), "{no_csrf}");

        // 5. Authenticated POST with CSRF succeeds and updates /etc/config/usteer
        let post_resp = send(&format!(
            "POST /api/wireless/smart-tuning HTTP/1.1\r\nHost: 192.168.100.1\r\nOrigin: https://192.168.100.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            post_body.len(),
            post_body
        ));
        assert!(post_resp.starts_with("HTTP/1.1 200 OK"), "{post_resp}");
        assert!(post_resp.contains("\"count_balance_enabled\":true"));
        assert!(post_resp.contains("\"load_kick_threshold\":80"));

        handle.stop();
        let _ = fs::remove_dir_all(&sr);
        let _ = fs::remove_dir_all(&sock_dir);
    }
}
