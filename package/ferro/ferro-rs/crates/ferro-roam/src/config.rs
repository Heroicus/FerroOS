// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust UCI configuration loader & non-mutating `/etc/config/zte_roam` in-memory overlay.
//!
//! Strictly preserves:
//! - Zero disk mutations of `/etc/config/usteer` or `/etc/config/wireless` (`stagefp` invariant)
//! - Exact `balanced` / `aggressive` / `conservative` preset tables + all 18 explicit overrides
//! - Exact `usteer_has_active_role()` eligibility gate (0 KB RAM on fresh boot + ZMesh controller yield)

use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;

/// Binary & ubus marker preserved for release verification (`verify-dual-images.py`).
pub const MLD_BAND_STEERING_KEY: &str = "mld_band_steering";

/// Named roaming strategy profiles from `/etc/config/zte_roam`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoamProfile {
    Balanced,
    Aggressive,
    Conservative,
}

impl RoamProfile {
    pub fn from_str_lossy(s: &str) -> Self {
        match s.trim() {
            "aggressive" => Self::Aggressive,
            "conservative" => Self::Conservative,
            _ => Self::Balanced,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Balanced => "balanced",
            Self::Aggressive => "aggressive",
            Self::Conservative => "conservative",
        }
    }
}

/// Complete runtime configuration for `ferro-roam` (`usteerd`), matching upstream OpenWrt `usteer`
/// plus patches `100-mld-steering` and `101-fttr-intelligent-roaming`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsteerConfig {
    pub syslog: bool,
    pub debug_level: u32,
    pub ipv6: bool,
    pub local_mode: bool,

    pub sta_block_timeout: u32,
    pub local_sta_timeout: u32,
    pub measurement_report_timeout: u32,
    pub local_sta_update: u32,
    pub max_retry_band: u32,
    pub max_neighbor_reports: u32,
    pub seen_policy_timeout: u32,
    pub band_steering_threshold: u32,
    pub load_balancing_threshold: u32,
    pub remote_update_interval: u32,
    pub remote_node_timeout: u32,
    pub initial_connect_delay: u32,
    pub steer_reject_timeout: u32,

    pub min_connect_snr: i32,
    pub min_snr: i32,
    pub min_snr_kick_delay: u32,
    pub signal_diff_threshold: i32,

    pub roam_process_timeout: u32,
    pub roam_kick_delay: u32,
    pub roam_scan_tries: u32,
    pub roam_scan_timeout: u32,
    pub roam_scan_snr: i32,
    pub roam_scan_interval: u32,
    pub roam_trigger_snr: i32,
    pub roam_trigger_interval: u32,

    pub mld_band_steering: bool,
    pub band_steering_interval: u32,
    pub band_steering_min_snr: i32,
    pub link_measurement_interval: u32,

    pub probe_steering: bool,
    pub assoc_steering: bool,

    pub load_kick_enabled: bool,
    pub load_kick_threshold: u32,
    pub load_kick_delay: u32,
    pub load_kick_min_clients: u32,
    pub load_kick_reason_code: u32,

    // Patch 101 FTTR intelligent roaming options (opt-in)
    pub fttr_roam_enabled: bool,
    pub roam_rssi_5g: i32,
    pub roam_rssi_2g: i32,
    pub band_steer_5g_bonus: i32,
    pub band_steer_2g_margin: i32,
    pub roam_rssi_delta: i32,
    pub roam_load_limit: u32,
    pub bounce_window_ms: u32,
    pub bounce_limit: u32,
    pub bounce_dwell_ms: u32,
    pub auto_disassoc_imminent: bool,
    pub btm_disassoc_timer: u32,
    pub mld_sta_roam: bool,
    pub legacy_sta_roam: bool,
    pub fdb_evict_enabled: bool,
    pub fdb_evict_inactive_ms: u32,

    pub interfaces: Vec<String>,
    pub ssid_list: Vec<String>,
    pub event_log_types: Vec<String>,
    pub node_up_script: Option<String>,
}

impl Default for UsteerConfig {
    fn default() -> Self {
        Self {
            syslog: true,
            debug_level: 1,
            ipv6: false,
            local_mode: false,

            sta_block_timeout: 30_000,
            local_sta_timeout: 120_000,
            measurement_report_timeout: 120_000,
            local_sta_update: 3_000,
            max_retry_band: 5,
            max_neighbor_reports: 8,
            seen_policy_timeout: 30_000,
            band_steering_threshold: 5,
            load_balancing_threshold: 0,
            remote_update_interval: 3_000,
            remote_node_timeout: 10,
            initial_connect_delay: 0,
            steer_reject_timeout: 60_000,

            min_connect_snr: 0,
            min_snr: 0,
            min_snr_kick_delay: 5_000,
            signal_diff_threshold: 0,

            roam_process_timeout: 5_000,
            roam_kick_delay: 10_000,
            roam_scan_tries: 3,
            roam_scan_timeout: 0,
            roam_scan_snr: 0,
            roam_scan_interval: 10_000,
            roam_trigger_snr: 0,
            roam_trigger_interval: 60_000,

            mld_band_steering: false,
            band_steering_interval: 120_000,
            band_steering_min_snr: -60,
            link_measurement_interval: 30_000,

            probe_steering: false,
            assoc_steering: false,

            load_kick_enabled: false,
            load_kick_threshold: 75,
            load_kick_delay: 10_000,
            load_kick_min_clients: 10,
            load_kick_reason_code: 5,

            fttr_roam_enabled: false,
            roam_rssi_5g: -70,
            roam_rssi_2g: -60,
            band_steer_5g_bonus: 20,
            band_steer_2g_margin: 10,
            roam_rssi_delta: 10,
            roam_load_limit: 80,
            bounce_window_ms: 60_000,
            bounce_limit: 3,
            bounce_dwell_ms: 1_200_000,
            auto_disassoc_imminent: true,
            btm_disassoc_timer: 30,
            mld_sta_roam: false,
            legacy_sta_roam: false,
            fdb_evict_enabled: false,
            fdb_evict_inactive_ms: 200,

            interfaces: Vec::new(),
            ssid_list: Vec::new(),
            event_log_types: Vec::new(),
            node_up_script: None,
        }
    }
}

/// Reason why `usteerd` is active or inactive on boot / reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActiveRoleReason {
    DisabledInUci,
    YieldedToZmeshController,
    ZteRoamEnabled,
    ZteMeshEnabled,
    UsteerPolicyEnabled,
    NoActivePolicy,
}

impl ActiveRoleReason {
    pub fn is_active(self) -> bool {
        matches!(
            self,
            Self::ZteRoamEnabled | Self::ZteMeshEnabled | Self::UsteerPolicyEnabled
        )
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::DisabledInUci => "disabled_in_uci",
            Self::YieldedToZmeshController => "yielded_to_zmesh_controller",
            Self::ZteRoamEnabled => "zte_roam_enabled",
            Self::ZteMeshEnabled => "zte_mesh_enabled",
            Self::UsteerPolicyEnabled => "usteer_policy_enabled",
            Self::NoActivePolicy => "no_active_policy",
        }
    }
}

pub fn parse_uci_bool(raw: &str) -> Option<bool> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" | "enabled" => Some(true),
        "0" | "false" | "no" | "off" | "disabled" => Some(false),
        _ => None,
    }
}

fn parse_uci_i32(raw: &str) -> Option<i32> {
    raw.trim().parse::<i32>().ok()
}

fn parse_uci_u32(raw: &str) -> Option<u32> {
    raw.trim().parse::<u32>().ok()
}

/// Returns true iff `zmeshd` controller is active and owns local hostapd steering (Issue #56).
/// Enforces strict single-controller ownership regardless of `onboard_state` (which is an
/// agent-only state and stays `"standalone"` on active controllers too): when `zmesh.enabled == 1`
/// in controller mode ONLY `zmeshd` runs; when `zmesh.enabled == 0` ONLY `usteerd` runs.
pub fn is_zmesh_controller_active(root: &Path) -> bool {
    let Ok(pkg) = UciPackage::load_or_empty(root, "zmesh") else {
        return false;
    };
    let Some(sec) = pkg.section_by_name("global") else {
        return false;
    };
    let enabled = sec.get("enabled").is_some_and(|v| v.trim() == "1");
    let role = sec.get("role").map(str::trim).unwrap_or("");
    let arch_mode = sec.get("arch_mode").map(str::trim).unwrap_or("");
    let fttr_slave = sec.get("fttr_slave").map(str::trim).unwrap_or("");
    enabled && role != "agent" && arch_mode != "prplmesh" && fttr_slave != "1"
}

/// Evaluate exact `usteer_has_active_role()` eligibility from `<root>/etc/config/{usteer,zte_roam,zte_mesh,zmesh}`.
///
/// Mirrors `usteer.init` (`start_service` + `usteer_has_active_role`):
/// 1. Checks `usteer.@usteer[-1].enabled` (defaults to `1` when unset; `0` disables daemon).
/// 2. Yields to `zmeshd` whenever ZMesh controller is active (`zmesh.global.enabled == 1 && role != agent && arch_mode != prplmesh && fttr_slave != 1`).
/// 3. Active if `zte_roam.global.enabled == 1`.
/// 4. Active if `zte_mesh.global.enabled == 1`.
/// 5. Active if any `config usteer` section enables an active steering/roaming boolean or non-zero threshold.
pub fn evaluate_active_role(root: &Path) -> ActiveRoleReason {
    let usteer_pkg = UciPackage::load_or_empty(root, "usteer").ok();
    if let Some(ref pkg) = usteer_pkg {
        if let Some(last) = pkg.section_by_index("usteer", -1) {
            if let Some(raw) = last.get("enabled") {
                if let Some(false) = parse_uci_bool(raw) {
                    return ActiveRoleReason::DisabledInUci;
                }
                if let Ok(n) = raw.trim().parse::<i32>() {
                    if n <= 0 {
                        return ActiveRoleReason::DisabledInUci;
                    }
                }
            }
        }
    }

    if is_zmesh_controller_active(root) {
        return ActiveRoleReason::YieldedToZmeshController;
    }

    if let Ok(pkg) = UciPackage::load_or_empty(root, "zte_roam") {
        if pkg
            .section_by_name("global")
            .and_then(|s| s.get("enabled"))
            .is_some_and(|v| v.trim() == "1")
        {
            return ActiveRoleReason::ZteRoamEnabled;
        }
    }

    if let Ok(pkg) = UciPackage::load_or_empty(root, "zte_mesh") {
        if pkg
            .section_by_name("global")
            .and_then(|s| s.get("enabled"))
            .is_some_and(|v| v.trim() == "1")
        {
            return ActiveRoleReason::ZteMeshEnabled;
        }
    }

    const ACTIVE_BOOL_OPTS: &[&str] = &[
        "assoc_steering",
        "probe_steering",
        "load_kick_enabled",
        MLD_BAND_STEERING_KEY,
        "fttr_roam_enabled",
        "mld_sta_roam",
        "legacy_sta_roam",
    ];
    const ACTIVE_NONZERO_OPTS: &[&str] = &[
        "min_snr",
        "min_connect_snr",
        "roam_scan_snr",
        "roam_trigger_snr",
        "load_balancing_threshold",
    ];

    if let Some(pkg) = usteer_pkg {
        for sec in pkg.sections_of_type("usteer") {
            for &opt in ACTIVE_BOOL_OPTS {
                if sec.get(opt).and_then(parse_uci_bool) == Some(true) {
                    return ActiveRoleReason::UsteerPolicyEnabled;
                }
            }
            for &opt in ACTIVE_NONZERO_OPTS {
                if let Some(v) = sec.get(opt) {
                    let t = v.trim();
                    if !t.is_empty() && t != "0" {
                        return ActiveRoleReason::UsteerPolicyEnabled;
                    }
                }
            }
        }
    }

    ActiveRoleReason::NoActivePolicy
}

/// Convenience boolean wrapper for [`evaluate_active_role`].
pub fn usteer_has_active_role(root: &Path) -> bool {
    evaluate_active_role(root).is_active()
}

/// Resolve logical OpenWrt network names (e.g. `lan`) into L3 netdev names (e.g. `br-lan`)
/// by reading `<root>/etc/config/network`, falling back to `br-<net>` or `<net>`.
fn resolve_network_devices(root: &Path, networks: &[String]) -> Vec<String> {
    let net_pkg = UciPackage::load_or_empty(root, "network").ok();
    let mut devices = Vec::new();
    for net in networks {
        let mut resolved = None;
        if let Some(ref pkg) = net_pkg {
            if let Some(sec) = pkg.section_by_name(net) {
                if let Some(dev) = sec.get("device").or_else(|| sec.get("ifname")) {
                    let d = dev.trim();
                    if !d.is_empty() {
                        resolved = Some(d.to_string());
                    }
                }
            }
        }
        let dev = resolved.unwrap_or_else(|| {
            if net == "lan" {
                "br-lan".to_string()
            } else {
                net.clone()
            }
        });
        if !devices.contains(&dev) {
            devices.push(dev);
        }
    }
    devices
}

impl UsteerConfig {
    /// Load `/etc/config/usteer` + non-mutating in-memory overlay from `/etc/config/zte_roam`.
    /// Never writes or touches any file on disk (`stagefp` invariant).
    pub fn load_effective(root: &Path) -> Self {
        let mut cfg = Self::default();
        cfg.load_usteer_uci(root);
        cfg.apply_zte_roam_overlay(root);
        cfg
    }

    /// Read `/etc/config/usteer` into `self` (without mutating disk).
    pub fn load_usteer_uci(&mut self, root: &Path) {
        let Ok(pkg) = UciPackage::load_or_empty(root, "usteer") else {
            return;
        };

        let mut networks: Vec<String> = Vec::new();
        if let Some(last) = pkg.section_by_index("usteer", -1) {
            for item in last.get_list("network") {
                for tok in item.split_whitespace() {
                    if !tok.is_empty() && !networks.iter().any(|n| n == tok) {
                        networks.push(tok.to_string());
                    }
                }
            }
            if let Some(opt_net) = last.get("network") {
                for tok in opt_net.split_whitespace() {
                    if !tok.is_empty() && !networks.iter().any(|n| n == tok) {
                        networks.push(tok.to_string());
                    }
                }
            }
        }
        if !networks.is_empty() {
            self.interfaces = resolve_network_devices(root, &networks);
        }

        for sec in pkg.sections_of_type("usteer") {
            macro_rules! opt_bool {
                ($field:ident, $name:expr) => {
                    if let Some(v) = sec.get($name).and_then(parse_uci_bool) {
                        self.$field = v;
                    }
                };
            }
            macro_rules! opt_u32 {
                ($field:ident, $name:expr) => {
                    if let Some(v) = sec.get($name).and_then(parse_uci_u32) {
                        self.$field = v;
                    }
                };
            }
            macro_rules! opt_i32 {
                ($field:ident, $name:expr) => {
                    if let Some(v) = sec.get($name).and_then(parse_uci_i32) {
                        self.$field = v;
                    }
                };
            }

            opt_bool!(syslog, "syslog");
            opt_bool!(ipv6, "ipv6");
            opt_bool!(local_mode, "local_mode");
            opt_bool!(load_kick_enabled, "load_kick_enabled");
            opt_bool!(assoc_steering, "assoc_steering");
            opt_bool!(probe_steering, "probe_steering");
            opt_bool!(mld_band_steering, MLD_BAND_STEERING_KEY);
            opt_bool!(fttr_roam_enabled, "fttr_roam_enabled");
            opt_bool!(auto_disassoc_imminent, "auto_disassoc_imminent");
            opt_bool!(mld_sta_roam, "mld_sta_roam");
            opt_bool!(legacy_sta_roam, "legacy_sta_roam");
            opt_bool!(fdb_evict_enabled, "fdb_evict_enabled");

            if let Some(s) = sec.get("node_up_script") {
                if !s.is_empty() {
                    self.node_up_script = Some(s.to_string());
                }
            }

            let ssids = sec.get_list("ssid_list");
            if !ssids.is_empty() {
                self.ssid_list = ssids.into_iter().map(str::to_string).collect();
            } else if let Some(s) = sec.get("ssid_list") {
                if !s.is_empty() {
                    self.ssid_list = vec![s.to_string()];
                }
            }

            let ev_types = sec.get_list("event_log_types");
            if !ev_types.is_empty() {
                self.event_log_types = ev_types.into_iter().map(str::to_string).collect();
            }

            opt_u32!(debug_level, "debug_level");
            opt_u32!(sta_block_timeout, "sta_block_timeout");
            opt_u32!(local_sta_timeout, "local_sta_timeout");
            opt_u32!(local_sta_update, "local_sta_update");
            opt_u32!(max_neighbor_reports, "max_neighbor_reports");
            opt_u32!(max_retry_band, "max_retry_band");
            opt_u32!(seen_policy_timeout, "seen_policy_timeout");
            opt_u32!(measurement_report_timeout, "measurement_report_timeout");
            opt_u32!(load_balancing_threshold, "load_balancing_threshold");
            opt_u32!(band_steering_threshold, "band_steering_threshold");
            opt_u32!(remote_update_interval, "remote_update_interval");
            opt_u32!(remote_node_timeout, "remote_node_timeout");
            opt_i32!(min_connect_snr, "min_connect_snr");
            opt_i32!(min_snr, "min_snr");
            opt_u32!(min_snr_kick_delay, "min_snr_kick_delay");
            opt_i32!(signal_diff_threshold, "signal_diff_threshold");
            opt_u32!(initial_connect_delay, "initial_connect_delay");
            opt_u32!(steer_reject_timeout, "steer_reject_timeout");
            opt_u32!(roam_process_timeout, "roam_process_timeout");
            opt_u32!(roam_kick_delay, "roam_kick_delay");
            opt_u32!(roam_scan_tries, "roam_scan_tries");
            opt_u32!(roam_scan_timeout, "roam_scan_timeout");
            opt_i32!(roam_scan_snr, "roam_scan_snr");
            opt_u32!(roam_scan_interval, "roam_scan_interval");
            opt_i32!(roam_trigger_snr, "roam_trigger_snr");
            opt_u32!(roam_trigger_interval, "roam_trigger_interval");
            opt_u32!(band_steering_interval, "band_steering_interval");
            opt_i32!(band_steering_min_snr, "band_steering_min_snr");
            opt_u32!(link_measurement_interval, "link_measurement_interval");
            opt_u32!(load_kick_threshold, "load_kick_threshold");
            opt_u32!(load_kick_delay, "load_kick_delay");
            opt_u32!(load_kick_min_clients, "load_kick_min_clients");
            opt_u32!(load_kick_reason_code, "load_kick_reason_code");
            opt_i32!(roam_rssi_5g, "roam_rssi_5g");
            opt_i32!(roam_rssi_2g, "roam_rssi_2g");
            opt_i32!(band_steer_5g_bonus, "band_steer_5g_bonus");
            opt_i32!(band_steer_2g_margin, "band_steer_2g_margin");
            opt_i32!(roam_rssi_delta, "roam_rssi_delta");
            opt_u32!(roam_load_limit, "roam_load_limit");
            opt_u32!(bounce_window_ms, "bounce_window_ms");
            opt_u32!(bounce_limit, "bounce_limit");
            opt_u32!(bounce_dwell_ms, "bounce_dwell_ms");
            opt_u32!(btm_disassoc_timer, "btm_disassoc_timer");
            opt_u32!(fdb_evict_inactive_ms, "fdb_evict_inactive_ms");
        }
    }

    /// Overlay `/etc/config/zte_roam` strictly in memory when `zte_roam.global.enabled == 1`.
    /// Matches `load_zte_roam_overlay()` from `usteer.init` with 100% preset + 18-override parity.
    pub fn apply_zte_roam_overlay(&mut self, root: &Path) -> bool {
        let Ok(pkg) = UciPackage::load_or_empty(root, "zte_roam") else {
            return false;
        };
        let Some(sec) = pkg.section_by_name("global") else {
            return false;
        };
        if sec.get("enabled").map(str::trim) != Some("1") {
            return false;
        }

        let profile = sec
            .get("profile")
            .map(RoamProfile::from_str_lossy)
            .unwrap_or(RoamProfile::Balanced);

        // 1. Exact profile preset table
        let (
            mut rssi_5g,
            mut rssi_2g,
            mut bonus_5g,
            mut margin_2g,
            mut rssi_delta,
            mut load_limit,
            mut trig_int,
            mut scan_int,
            mut bounce_win,
            mut bounce_lim,
            mut bounce_dwell,
            mut auto_imminent,
            mut da_timer,
        ) = match profile {
            RoamProfile::Aggressive => (
                -65, -58, 20, 8, 8, 75u32, 10_000u32, 8_000u32, 60_000u32, 3u32, 900_000u32, true,
                30u32,
            ),
            RoamProfile::Conservative => (
                -75, -55, 15, 12, 12, 85, 30_000, 15_000, 60_000, 3, 1_200_000, false, 30,
            ),
            RoamProfile::Balanced => (
                -70, -60, 20, 10, 10, 80, 15_000, 10_000, 60_000, 3, 1_200_000, true, 30,
            ),
        };

        let mut mld_roam = false;
        let mut legacy_roam = false;
        let mut fdb_evict = true;
        let mut fdb_inact = 200u32;
        let mut local_mode = false;

        // 2. All 18 explicit user overrides take precedence over preset values
        if let Some(v) = sec.get("roam_rssi_5g").and_then(parse_uci_i32) {
            rssi_5g = v;
        }
        if let Some(v) = sec.get("roam_rssi_2g").and_then(parse_uci_i32) {
            rssi_2g = v;
        }
        if let Some(v) = sec.get("band_steer_5g_bonus").and_then(parse_uci_i32) {
            bonus_5g = v;
        }
        if let Some(v) = sec.get("band_steer_2g_margin").and_then(parse_uci_i32) {
            margin_2g = v;
        }
        if let Some(v) = sec.get("roam_rssi_delta").and_then(parse_uci_i32) {
            rssi_delta = v;
        }
        if let Some(v) = sec.get("roam_load_limit").and_then(parse_uci_u32) {
            load_limit = v;
        }
        if let Some(v) = sec.get("roam_trigger_interval").and_then(parse_uci_u32) {
            trig_int = v;
        }
        if let Some(v) = sec.get("roam_scan_interval").and_then(parse_uci_u32) {
            scan_int = v;
        }
        if let Some(v) = sec.get("bounce_window_ms").and_then(parse_uci_u32) {
            bounce_win = v;
        }
        if let Some(v) = sec.get("bounce_limit").and_then(parse_uci_u32) {
            bounce_lim = v;
        }
        if let Some(v) = sec.get("bounce_dwell_ms").and_then(parse_uci_u32) {
            bounce_dwell = v;
        }
        if let Some(v) = sec.get("auto_disassoc_imminent").and_then(parse_uci_bool) {
            auto_imminent = v;
        }
        if let Some(v) = sec.get("btm_disassoc_timer").and_then(parse_uci_u32) {
            da_timer = v;
        }
        if let Some(v) = sec.get("mld_sta_roam").and_then(parse_uci_bool) {
            mld_roam = v;
        }
        if let Some(v) = sec.get("legacy_sta_roam").and_then(parse_uci_bool) {
            legacy_roam = v;
        }
        if let Some(v) = sec.get("fdb_evict_enabled").and_then(parse_uci_bool) {
            fdb_evict = v;
        }
        if let Some(v) = sec.get("fdb_evict_inactive_ms").and_then(parse_uci_u32) {
            fdb_inact = v;
        }
        if let Some(v) = sec.get("local_mode").and_then(parse_uci_bool) {
            local_mode = v;
        }

        self.fttr_roam_enabled = true;
        self.mld_band_steering = true;
        self.local_mode = local_mode;
        self.auto_disassoc_imminent = auto_imminent;
        self.mld_sta_roam = mld_roam;
        self.legacy_sta_roam = legacy_roam;
        self.fdb_evict_enabled = fdb_evict;
        self.roam_rssi_5g = rssi_5g;
        self.roam_rssi_2g = rssi_2g;
        self.band_steer_5g_bonus = bonus_5g;
        self.band_steer_2g_margin = margin_2g;
        self.roam_rssi_delta = rssi_delta;
        self.roam_load_limit = load_limit;
        self.roam_trigger_interval = trig_int;
        self.roam_scan_interval = scan_int;
        self.bounce_window_ms = bounce_win;
        self.bounce_limit = bounce_lim;
        self.bounce_dwell_ms = bounce_dwell;
        self.btm_disassoc_timer = da_timer;
        self.fdb_evict_inactive_ms = fdb_inact;
        self.band_steering_min_snr = rssi_2g;
        true
    }

    /// Serialize complete config to JSON for `ubus call usteer get_config` & `--dump-config`.
    pub fn to_json(&self) -> JsonValue {
        let mut pairs = vec![
            ("syslog".into(), JsonValue::Bool(self.syslog)),
            ("debug_level".into(), JsonValue::Int(self.debug_level as i64)),
            ("ipv6".into(), JsonValue::Bool(self.ipv6)),
            ("local_mode".into(), JsonValue::Bool(self.local_mode)),
            (
                "sta_block_timeout".into(),
                JsonValue::Int(self.sta_block_timeout as i64),
            ),
            (
                "local_sta_timeout".into(),
                JsonValue::Int(self.local_sta_timeout as i64),
            ),
            (
                "measurement_report_timeout".into(),
                JsonValue::Int(self.measurement_report_timeout as i64),
            ),
            (
                "local_sta_update".into(),
                JsonValue::Int(self.local_sta_update as i64),
            ),
            (
                "max_retry_band".into(),
                JsonValue::Int(self.max_retry_band as i64),
            ),
            (
                "max_neighbor_reports".into(),
                JsonValue::Int(self.max_neighbor_reports as i64),
            ),
            (
                "seen_policy_timeout".into(),
                JsonValue::Int(self.seen_policy_timeout as i64),
            ),
            (
                "band_steering_threshold".into(),
                JsonValue::Int(self.band_steering_threshold as i64),
            ),
            (
                "load_balancing_threshold".into(),
                JsonValue::Int(self.load_balancing_threshold as i64),
            ),
            (
                "remote_update_interval".into(),
                JsonValue::Int(self.remote_update_interval as i64),
            ),
            (
                "remote_node_timeout".into(),
                JsonValue::Int(self.remote_node_timeout as i64),
            ),
            (
                "initial_connect_delay".into(),
                JsonValue::Int(self.initial_connect_delay as i64),
            ),
            (
                "steer_reject_timeout".into(),
                JsonValue::Int(self.steer_reject_timeout as i64),
            ),
            (
                "min_connect_snr".into(),
                JsonValue::Int(self.min_connect_snr as i64),
            ),
            ("min_snr".into(), JsonValue::Int(self.min_snr as i64)),
            (
                "min_snr_kick_delay".into(),
                JsonValue::Int(self.min_snr_kick_delay as i64),
            ),
            (
                "signal_diff_threshold".into(),
                JsonValue::Int(self.signal_diff_threshold as i64),
            ),
            (
                "roam_process_timeout".into(),
                JsonValue::Int(self.roam_process_timeout as i64),
            ),
            (
                "roam_kick_delay".into(),
                JsonValue::Int(self.roam_kick_delay as i64),
            ),
            (
                "roam_scan_tries".into(),
                JsonValue::Int(self.roam_scan_tries as i64),
            ),
            (
                "roam_scan_timeout".into(),
                JsonValue::Int(self.roam_scan_timeout as i64),
            ),
            (
                "roam_scan_snr".into(),
                JsonValue::Int(self.roam_scan_snr as i64),
            ),
            (
                "roam_scan_interval".into(),
                JsonValue::Int(self.roam_scan_interval as i64),
            ),
            (
                "roam_trigger_snr".into(),
                JsonValue::Int(self.roam_trigger_snr as i64),
            ),
            (
                "roam_trigger_interval".into(),
                JsonValue::Int(self.roam_trigger_interval as i64),
            ),
            (
                MLD_BAND_STEERING_KEY.into(),
                JsonValue::Bool(self.mld_band_steering),
            ),
            (
                "band_steering_interval".into(),
                JsonValue::Int(self.band_steering_interval as i64),
            ),
            (
                "band_steering_min_snr".into(),
                JsonValue::Int(self.band_steering_min_snr as i64),
            ),
            (
                "link_measurement_interval".into(),
                JsonValue::Int(self.link_measurement_interval as i64),
            ),
            (
                "probe_steering".into(),
                JsonValue::Bool(self.probe_steering),
            ),
            (
                "assoc_steering".into(),
                JsonValue::Bool(self.assoc_steering),
            ),
            (
                "load_kick_enabled".into(),
                JsonValue::Bool(self.load_kick_enabled),
            ),
            (
                "load_kick_threshold".into(),
                JsonValue::Int(self.load_kick_threshold as i64),
            ),
            (
                "load_kick_delay".into(),
                JsonValue::Int(self.load_kick_delay as i64),
            ),
            (
                "load_kick_min_clients".into(),
                JsonValue::Int(self.load_kick_min_clients as i64),
            ),
            (
                "load_kick_reason_code".into(),
                JsonValue::Int(self.load_kick_reason_code as i64),
            ),
            (
                "fttr_roam_enabled".into(),
                JsonValue::Bool(self.fttr_roam_enabled),
            ),
            (
                "roam_rssi_5g".into(),
                JsonValue::Int(self.roam_rssi_5g as i64),
            ),
            (
                "roam_rssi_2g".into(),
                JsonValue::Int(self.roam_rssi_2g as i64),
            ),
            (
                "band_steer_5g_bonus".into(),
                JsonValue::Int(self.band_steer_5g_bonus as i64),
            ),
            (
                "band_steer_2g_margin".into(),
                JsonValue::Int(self.band_steer_2g_margin as i64),
            ),
            (
                "roam_rssi_delta".into(),
                JsonValue::Int(self.roam_rssi_delta as i64),
            ),
            (
                "roam_load_limit".into(),
                JsonValue::Int(self.roam_load_limit as i64),
            ),
            (
                "bounce_window_ms".into(),
                JsonValue::Int(self.bounce_window_ms as i64),
            ),
            (
                "bounce_limit".into(),
                JsonValue::Int(self.bounce_limit as i64),
            ),
            (
                "bounce_dwell_ms".into(),
                JsonValue::Int(self.bounce_dwell_ms as i64),
            ),
            (
                "auto_disassoc_imminent".into(),
                JsonValue::Bool(self.auto_disassoc_imminent),
            ),
            (
                "btm_disassoc_timer".into(),
                JsonValue::Int(self.btm_disassoc_timer as i64),
            ),
            ("mld_sta_roam".into(), JsonValue::Bool(self.mld_sta_roam)),
            (
                "legacy_sta_roam".into(),
                JsonValue::Bool(self.legacy_sta_roam),
            ),
            (
                "fdb_evict_enabled".into(),
                JsonValue::Bool(self.fdb_evict_enabled),
            ),
            (
                "fdb_evict_inactive_ms".into(),
                JsonValue::Int(self.fdb_evict_inactive_ms as i64),
            ),
            (
                "interfaces".into(),
                JsonValue::Array(
                    self.interfaces
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
            (
                "ssid_list".into(),
                JsonValue::Array(
                    self.ssid_list
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
            (
                "event_log_types".into(),
                JsonValue::Array(
                    self.event_log_types
                        .iter()
                        .map(|s| JsonValue::Str(s.clone()))
                        .collect(),
                ),
            ),
        ];
        if let Some(ref script) = self.node_up_script {
            pairs.push(("node_up_script".into(), JsonValue::Str(script.clone())));
        }
        JsonValue::Object(pairs)
    }

    /// Apply JSON config object (`set_config` resets defaults first; `update_config` merges).
    pub fn apply_json(&mut self, obj: &JsonValue, reset_defaults: bool) {
        if reset_defaults {
            *self = Self::default();
        }
        let Some(pairs) = obj.as_obj() else {
            return;
        };
        for (k, v) in pairs {
            match k.as_str() {
                "syslog" => {
                    if let Some(b) = json_to_bool(v) {
                        self.syslog = b;
                    }
                }
                "debug_level" => {
                    if let Some(n) = v.as_u64() {
                        self.debug_level = n as u32;
                    }
                }
                "ipv6" => {
                    if let Some(b) = json_to_bool(v) {
                        self.ipv6 = b;
                    }
                }
                "local_mode" => {
                    if let Some(b) = json_to_bool(v) {
                        self.local_mode = b;
                    }
                }
                "sta_block_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.sta_block_timeout = n as u32;
                    }
                }
                "local_sta_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.local_sta_timeout = n as u32;
                    }
                }
                "measurement_report_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.measurement_report_timeout = n as u32;
                    }
                }
                "local_sta_update" => {
                    if let Some(n) = v.as_u64() {
                        self.local_sta_update = n as u32;
                    }
                }
                "max_retry_band" => {
                    if let Some(n) = v.as_u64() {
                        self.max_retry_band = n as u32;
                    }
                }
                "max_neighbor_reports" => {
                    if let Some(n) = v.as_u64() {
                        self.max_neighbor_reports = n as u32;
                    }
                }
                "seen_policy_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.seen_policy_timeout = n as u32;
                    }
                }
                "band_steering_threshold" => {
                    if let Some(n) = v.as_u64() {
                        self.band_steering_threshold = n as u32;
                    }
                }
                "load_balancing_threshold" => {
                    if let Some(n) = v.as_u64() {
                        self.load_balancing_threshold = n as u32;
                    }
                }
                "remote_update_interval" => {
                    if let Some(n) = v.as_u64() {
                        self.remote_update_interval = n as u32;
                    }
                }
                "remote_node_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.remote_node_timeout = n as u32;
                    }
                }
                "initial_connect_delay" => {
                    if let Some(n) = v.as_u64() {
                        self.initial_connect_delay = n as u32;
                    }
                }
                "steer_reject_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.steer_reject_timeout = n as u32;
                    }
                }
                "min_connect_snr" => {
                    if let Some(n) = v.as_i64() {
                        self.min_connect_snr = n as i32;
                    }
                }
                "min_snr" => {
                    if let Some(n) = v.as_i64() {
                        self.min_snr = n as i32;
                    }
                }
                "min_snr_kick_delay" => {
                    if let Some(n) = v.as_u64() {
                        self.min_snr_kick_delay = n as u32;
                    }
                }
                "signal_diff_threshold" => {
                    if let Some(n) = v.as_i64() {
                        self.signal_diff_threshold = n as i32;
                    }
                }
                "roam_process_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_process_timeout = n as u32;
                    }
                }
                "roam_kick_delay" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_kick_delay = n as u32;
                    }
                }
                "roam_scan_tries" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_scan_tries = n as u32;
                    }
                }
                "roam_scan_timeout" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_scan_timeout = n as u32;
                    }
                }
                "roam_scan_snr" => {
                    if let Some(n) = v.as_i64() {
                        self.roam_scan_snr = n as i32;
                    }
                }
                "roam_scan_interval" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_scan_interval = n as u32;
                    }
                }
                "roam_trigger_snr" => {
                    if let Some(n) = v.as_i64() {
                        self.roam_trigger_snr = n as i32;
                    }
                }
                "roam_trigger_interval" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_trigger_interval = n as u32;
                    }
                }
                MLD_BAND_STEERING_KEY => {
                    if let Some(b) = json_to_bool(v) {
                        self.mld_band_steering = b;
                    }
                }
                "band_steering_interval" => {
                    if let Some(n) = v.as_u64() {
                        self.band_steering_interval = n as u32;
                    }
                }
                "band_steering_min_snr" => {
                    if let Some(n) = v.as_i64() {
                        self.band_steering_min_snr = n as i32;
                    }
                }
                "link_measurement_interval" => {
                    if let Some(n) = v.as_u64() {
                        self.link_measurement_interval = n as u32;
                    }
                }
                "probe_steering" => {
                    if let Some(b) = json_to_bool(v) {
                        self.probe_steering = b;
                    }
                }
                "assoc_steering" => {
                    if let Some(b) = json_to_bool(v) {
                        self.assoc_steering = b;
                    }
                }
                "load_kick_enabled" => {
                    if let Some(b) = json_to_bool(v) {
                        self.load_kick_enabled = b;
                    }
                }
                "load_kick_threshold" => {
                    if let Some(n) = v.as_u64() {
                        self.load_kick_threshold = n as u32;
                    }
                }
                "load_kick_delay" => {
                    if let Some(n) = v.as_u64() {
                        self.load_kick_delay = n as u32;
                    }
                }
                "load_kick_min_clients" => {
                    if let Some(n) = v.as_u64() {
                        self.load_kick_min_clients = n as u32;
                    }
                }
                "load_kick_reason_code" => {
                    if let Some(n) = v.as_u64() {
                        self.load_kick_reason_code = n as u32;
                    }
                }
                "fttr_roam_enabled" => {
                    if let Some(b) = json_to_bool(v) {
                        self.fttr_roam_enabled = b;
                    }
                }
                "roam_rssi_5g" => {
                    if let Some(n) = v.as_i64() {
                        self.roam_rssi_5g = n as i32;
                    }
                }
                "roam_rssi_2g" => {
                    if let Some(n) = v.as_i64() {
                        self.roam_rssi_2g = n as i32;
                    }
                }
                "band_steer_5g_bonus" => {
                    if let Some(n) = v.as_i64() {
                        self.band_steer_5g_bonus = n as i32;
                    }
                }
                "band_steer_2g_margin" => {
                    if let Some(n) = v.as_i64() {
                        self.band_steer_2g_margin = n as i32;
                    }
                }
                "roam_rssi_delta" => {
                    if let Some(n) = v.as_i64() {
                        self.roam_rssi_delta = n as i32;
                    }
                }
                "roam_load_limit" => {
                    if let Some(n) = v.as_u64() {
                        self.roam_load_limit = n as u32;
                    }
                }
                "bounce_window_ms" => {
                    if let Some(n) = v.as_u64() {
                        self.bounce_window_ms = n as u32;
                    }
                }
                "bounce_limit" => {
                    if let Some(n) = v.as_u64() {
                        self.bounce_limit = n as u32;
                    }
                }
                "bounce_dwell_ms" => {
                    if let Some(n) = v.as_u64() {
                        self.bounce_dwell_ms = n as u32;
                    }
                }
                "auto_disassoc_imminent" => {
                    if let Some(b) = json_to_bool(v) {
                        self.auto_disassoc_imminent = b;
                    }
                }
                "btm_disassoc_timer" => {
                    if let Some(n) = v.as_u64() {
                        self.btm_disassoc_timer = n as u32;
                    }
                }
                "mld_sta_roam" => {
                    if let Some(b) = json_to_bool(v) {
                        self.mld_sta_roam = b;
                    }
                }
                "legacy_sta_roam" => {
                    if let Some(b) = json_to_bool(v) {
                        self.legacy_sta_roam = b;
                    }
                }
                "fdb_evict_enabled" => {
                    if let Some(b) = json_to_bool(v) {
                        self.fdb_evict_enabled = b;
                    }
                }
                "fdb_evict_inactive_ms" => {
                    if let Some(n) = v.as_u64() {
                        self.fdb_evict_inactive_ms = n as u32;
                    }
                }
                "interfaces" => {
                    if let Some(arr) = v.as_array() {
                        self.interfaces = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect();
                    }
                }
                "ssid_list" => {
                    if let Some(arr) = v.as_array() {
                        self.ssid_list = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect();
                    }
                }
                "event_log_types" => {
                    if let Some(arr) = v.as_array() {
                        self.event_log_types = arr
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_string))
                            .collect();
                    }
                }
                "node_up_script" => {
                    self.node_up_script = v
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                }
                _ => {}
            }
        }
    }
}

fn json_to_bool(v: &JsonValue) -> Option<bool> {
    if let Some(b) = v.as_bool() {
        return Some(b);
    }
    if let Some(n) = v.as_i64() {
        return Some(n != 0);
    }
    None
}
