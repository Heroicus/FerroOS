// SPDX-License-Identifier: GPL-2.0-only
//! Native OpenWrt 25.12 (`mac80211` / `mt76` / UCI / `hostapd` `ctrl_iface`) backend.
//!
//! Enforces FerroOS / ZWRT hardware & Wi-Fi 7 safety invariants:
//! - Atomic UCI staging (`tmp` + `rename`) with 2PC snapshot & rollback
//! - Strict MLO / 802.11r (FT) mutual exclusion (`zte_wifi7_mlo` / `mlo='1'` / `mld`)
//! - CN `EHT160` `background_radar='0'` guard (prevents 5 GHz AP startup failures on
//!   non-DFS primary channels under CN regulatory domain)
//! - Direct `hostapd` Unix datagram `ctrl_iface` steering, ACL, and neighbor sync

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use ferro_common::flock::FileLock;
use ferro_common::locks;
use ferro_wifi_ctl::hapd_ctrl::{
    format_btm_neighbor_from_nr_hex, parse_kv_lines, HapdCtrlClient, DEFAULT_HAPD_CLIENT_DIR,
};
use ferro_wifi_ctl::sync_local_wifi::derive_ft_kh_key;

use super::core::{
    format_mac, parse_mac, AgentBackend, AgentError, ApplyReport, Band, IntentIr, NeighborEntry,
    RadioInfo, RoamReqIr, StaMetric, AKM_OPEN, AKM_OWE, AKM_PSK2, AKM_PSK2_SAE, AKM_SAE,
    AKM_SAE_COMPAT,
};

pub const DEFAULT_HOSTAPD_CTRL_DIR: &str = "/var/run/hostapd";
pub const WIRELESS_UCI_REL: &str = "etc/config/wireless";

// ----------------------------------------------------------------------------
// Hostapd ctrl_iface abstraction
// ----------------------------------------------------------------------------

/// Control-socket transport to `hostapd` (`/var/run/hostapd/<ifname>`).
pub trait HostapdCtrl {
    fn request(&mut self, ifname: &str, cmd: &str) -> Result<String, AgentError>;
}

/// Real Unix datagram `hostapd` `ctrl_iface` client backed by `ferro_wifi_ctl::hapd_ctrl::HapdCtrlClient`
/// (`chgrp network` + `chmod 0660`, non-blocking, skips `<N>` unsolicited events).
#[derive(Clone, Debug)]
pub struct UnixHostapdCtrl {
    pub ctrl_dir: PathBuf,
    pub run_dir: PathBuf,
    pub dry_run: bool,
}

impl UnixHostapdCtrl {
    pub fn new(ctrl_dir: impl Into<PathBuf>, dry_run: bool) -> Self {
        Self::with_run_dir(ctrl_dir, "/var/run/zmesh", dry_run)
    }

    pub fn with_run_dir(
        ctrl_dir: impl Into<PathBuf>,
        run_dir: impl Into<PathBuf>,
        dry_run: bool,
    ) -> Self {
        Self {
            ctrl_dir: ctrl_dir.into(),
            run_dir: run_dir.into(),
            dry_run,
        }
    }
}

impl HostapdCtrl for UnixHostapdCtrl {
    fn request(&mut self, ifname: &str, cmd: &str) -> Result<String, AgentError> {
        if !is_safe_token(ifname) {
            return Err(AgentError::InvalidArgument(format!(
                "unsafe hostapd ifname: {}",
                ifname
            )));
        }
        if self.dry_run {
            return Ok("OK\n".into());
        }
        #[cfg(unix)]
        {
            let target = self.ctrl_dir.join(ifname);
            let client_dir = if self.run_dir.to_string_lossy().len() <= 72 {
                self.run_dir.as_path()
            } else {
                Path::new(DEFAULT_HAPD_CLIENT_DIR)
            };
            let mut client = HapdCtrlClient::connect(&target, client_dir)
                .map_err(|e| AgentError::Io(format!("connect {}: {}", target.display(), e)))?;
            client.set_timeout_ms(800);
            client
                .request(cmd)
                .map_err(|e| AgentError::Io(format!("hostapd {} '{}': {}", ifname, cmd, e)))
        }
        #[cfg(not(unix))]
        {
            let _ = cmd;
            Err(AgentError::BackendFailed(
                "Unix hostapd ctrl_iface unsupported on this platform".into(),
            ))
        }
    }
}

// ----------------------------------------------------------------------------
// Pure-Rust UCI Document Model (OpenWrt /etc/config/wireless)
// ----------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UciSection {
    pub sec_type: String,
    pub name: String,
    pub options: BTreeMap<String, String>,
    pub lists: BTreeMap<String, Vec<String>>,
}

impl UciSection {
    pub fn new(sec_type: impl Into<String>, name: impl Into<String>) -> Self {
        Self {
            sec_type: sec_type.into(),
            name: name.into(),
            options: BTreeMap::new(),
            lists: BTreeMap::new(),
        }
    }

    pub fn opt(&self, key: &str) -> Option<&str> {
        self.options.get(key).map(String::as_str)
    }

    pub fn opt_bool(&self, key: &str) -> bool {
        matches!(
            self.opt(key).map(str::trim),
            Some("1" | "true" | "yes" | "on")
        )
    }

    pub fn set_opt(&mut self, key: impl Into<String>, val: impl Into<String>) {
        self.options.insert(key.into(), val.into());
    }

    pub fn del_opt(&mut self, key: &str) {
        self.options.remove(key);
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UciDocument {
    pub sections: Vec<UciSection>,
}

impl UciDocument {
    pub fn parse(src: &str) -> Self {
        let mut doc = Self::default();
        let mut anon_idx = 0usize;
        for raw_line in src.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (kw, rest) = match split_first_word(line) {
                Some(pair) => pair,
                None => continue,
            };
            match kw {
                "config" => {
                    let (stype, name_part) = match split_first_word(rest) {
                        Some((t, r)) => (unquote_uci(t), unquote_uci(r)),
                        None => continue,
                    };
                    let name = if name_part.is_empty() {
                        let s = format!("@{}[{}]", stype, anon_idx);
                        anon_idx += 1;
                        s
                    } else {
                        name_part
                    };
                    doc.sections.push(UciSection::new(stype, name));
                }
                "option" => {
                    if let Some(sec) = doc.sections.last_mut() {
                        if let Some((k, v)) = split_first_word(rest) {
                            sec.options.insert(unquote_uci(k), unquote_uci(v));
                        }
                    }
                }
                "list" => {
                    if let Some(sec) = doc.sections.last_mut() {
                        if let Some((k, v)) = split_first_word(rest) {
                            sec.lists
                                .entry(unquote_uci(k))
                                .or_default()
                                .push(unquote_uci(v));
                        }
                    }
                }
                _ => {}
            }
        }
        doc
    }

    pub fn render(&self) -> String {
        let mut out = String::new();
        for (idx, sec) in self.sections.iter().enumerate() {
            if idx > 0 {
                out.push('\n');
            }
            if sec.name.starts_with('@') {
                out.push_str(&format!("config {}\n", sec.sec_type));
            } else {
                out.push_str(&format!("config {} '{}'\n", sec.sec_type, escape_uci(&sec.name)));
            }
            for (k, v) in &sec.options {
                out.push_str(&format!("\toption {} '{}'\n", k, escape_uci(v)));
            }
            for (k, vals) in &sec.lists {
                for v in vals {
                    out.push_str(&format!("\tlist {} '{}'\n", k, escape_uci(v)));
                }
            }
        }
        out
    }

    pub fn find_section(&self, sec_type: &str, name: &str) -> Option<&UciSection> {
        self.sections
            .iter()
            .find(|s| s.sec_type == sec_type && s.name == name)
    }

    pub fn find_section_mut(&mut self, sec_type: &str, name: &str) -> Option<&mut UciSection> {
        self.sections
            .iter_mut()
            .find(|s| s.sec_type == sec_type && s.name == name)
    }

    pub fn find_zmesh_global(&self) -> Option<&UciSection> {
        self.sections.iter().find(|s| is_zmesh_global_section(s))
    }

    pub fn find_zmesh_global_mut(&mut self) -> Option<&mut UciSection> {
        self.sections.iter_mut().find(|s| is_zmesh_global_section(s))
    }
}

pub fn is_zmesh_global_section(s: &UciSection) -> bool {
    s.name == "global" || matches!(s.sec_type.as_str(), "zmesh" | "zte_mesh" | "global")
}

fn split_first_word(s: &str) -> Option<(&str, &str)> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    match s.find(|c: char| c.is_ascii_whitespace()) {
        Some(idx) => Some((&s[..idx], s[idx..].trim())),
        None => Some((s, "")),
    }
}

fn unquote_uci(s: &str) -> String {
    let s = s.trim();
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("'\\''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1].replace("\\\"", "\"")
    } else {
        s.to_string()
    }
}

fn escape_uci(s: &str) -> String {
    s.replace('\'', "'\\''")
}

/// Validates a UCI value (rejects NUL / CR / LF injection).
pub fn is_safe_uci_value(val: &str) -> bool {
    !val.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r')
}

fn is_safe_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

// ----------------------------------------------------------------------------
// Wi-Fi 7 / ZWRT Safety Guards
// ----------------------------------------------------------------------------

/// Maps canonical AKM bitmask to OpenWrt 25.12 `encryption` value and optional `ieee80211w`.
pub fn akm_to_uci_security(akm_mask: u8) -> (&'static str, Option<&'static str>, bool) {
    if akm_mask == AKM_OPEN {
        ("none", None, false)
    } else if akm_mask == AKM_OWE {
        ("owe", Some("2"), false)
    } else if akm_mask == AKM_SAE_COMPAT {
        ("sae-compat", Some("1"), true)
    } else if (akm_mask & AKM_PSK2_SAE) == AKM_PSK2_SAE {
        ("sae-mixed", Some("1"), true)
    } else if (akm_mask & AKM_SAE) != 0 {
        ("sae", Some("2"), true)
    } else if (akm_mask & AKM_PSK2) != 0 {
        ("psk2+ccmp", Some("1"), true)
    } else {
        ("sae-mixed", Some("1"), true)
    }
}

/// Returns `true` if a `wifi-iface` section is an MLO (Multi-Link Operation) interface.
pub fn is_mlo_iface(sec: &UciSection) -> bool {
    if sec.sec_type != "wifi-iface" {
        return false;
    }
    if sec.name == "zte_wifi7_mlo" {
        return true;
    }
    if sec.opt_bool("mlo") {
        return true;
    }
    if sec.opt("mld").map(|v| !v.is_empty()).unwrap_or(false) {
        return true;
    }
    // Multi-device AP entry (e.g. `option device 'radio0 radio1'`)
    if let Some(dev) = sec.opt("device") {
        if dev.split_whitespace().count() > 1 {
            return true;
        }
    }
    false
}

/// Returns `true` if any active managed MLO interface exists in `doc`.
pub fn has_managed_mlo(doc: &UciDocument) -> bool {
    doc.sections.iter().any(|s| {
        s.sec_type == "wifi-iface" && !s.opt_bool("disabled") && is_mlo_iface(s)
    })
}

/// Enforces the CN `EHT160` `background_radar='0'` guard on a 5 GHz `wifi-device`.
///
/// Under CN regulatory domain with `EHT160`, `background_radar` MUST remain `'0'`
/// to prevent 5 GHz AP startup failures on non-DFS primary channels.
/// Returns `true` if the guard intervened (set or forced `background_radar='0'`).
pub fn enforce_cn_eht160_radar_guard(radio: &mut UciSection) -> bool {
    if radio.sec_type != "wifi-device" {
        return false;
    }
    let band = parse_uci_band(radio);
    if band != Band::Band5G {
        return false;
    }
    let country = radio.opt("country").unwrap_or("CN").trim();
    let is_cn = country.is_empty() || country.eq_ignore_ascii_case("CN");
    let htmode = radio.opt("htmode").unwrap_or("").trim();
    let is_eht160 = htmode.eq_ignore_ascii_case("EHT160");

    if is_cn && is_eht160 {
        radio.set_opt("background_radar", "0");
        return true;
    }
    false
}

fn parse_uci_band(radio: &UciSection) -> Band {
    match radio.opt("band").unwrap_or("").to_ascii_lowercase().as_str() {
        "2g" => Band::Band2G,
        "5g" => Band::Band5G,
        "6g" => Band::Band6G,
        _ => {
            let ch = radio
                .opt("channel")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(0);
            if ch >= 36 {
                Band::Band5G
            } else if radio.name.ends_with('1') {
                Band::Band5G
            } else {
                Band::Band2G
            }
        }
    }
}

fn is_excluded_ap_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with("zmesh_ext")
        || lower.starts_with("zmesh_guest_")
        || lower.starts_with("zmesh_iot_")
        || matches!(lower.as_str(), "zmesh_bh_ap" | "zmesh_bh")
    {
        return true;
    }
    lower
        .split(['_', '-'])
        .any(|p| matches!(p, "guest" | "iot" | "extra" | "ext" | "backhaul" | "bh"))
}

fn iface_matches_device(sec: &UciSection, dev: &str) -> bool {
    if let Some(d) = sec.opt("device") {
        if d.split(|c: char| c.is_ascii_whitespace() || c == ',').any(|t| t == dev) {
            return true;
        }
    }
    sec.lists.get("device").is_some_and(|list| {
        list.iter()
            .flat_map(|item| item.split(|c: char| c.is_ascii_whitespace() || c == ','))
            .any(|t| t == dev)
    })
}

fn is_lan_fronthaul_ap(sec: &UciSection) -> bool {
    if sec.sec_type != "wifi-iface" {
        return false;
    }
    if sec.opt("mode").unwrap_or("ap") != "ap" {
        return false;
    }
    let net = sec.opt("network").unwrap_or("lan");
    if net != "lan" {
        return false;
    }
    if sec.opt_bool("disabled")
        || sec.opt_bool("zmesh_suspended")
        || sec.opt_bool("isolate")
        || sec.opt_bool("guest")
        || sec.opt_bool("backhaul")
        || sec.opt("multi_ap").map(str::trim) == Some("1")
    {
        return false;
    }
    if is_excluded_ap_name(&sec.name) {
        return false;
    }
    if matches!(sec.opt("ifname"), Some("zmesh_bh_ap" | "mesh0")) {
        return false;
    }
    let role = sec
        .opt("zte_role")
        .or_else(|| sec.opt("zmesh_role"))
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(role.as_str(), "guest" | "iot" | "extra" | "backhaul") {
        return false;
    }
    true
}

fn atomically_write_file(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("zmesh.tmp");
    fs::write(&tmp, content.as_bytes())?;
    fs::rename(&tmp, path)?;
    Ok(())
}

// ----------------------------------------------------------------------------
// ZwrtBackend Implementation
// ----------------------------------------------------------------------------

pub struct ZwrtBackend<H: HostapdCtrl = UnixHostapdCtrl> {
    pub root_prefix: PathBuf,
    pub bridge: String,
    pub dry_run: bool,
    pub reserved_uplink_channel: u8,
    pub hostapd: H,
    /// Snapshot captured prior to 2PC apply (`tx_id`, original `/etc/config/wireless` text).
    snapshot_2pc: Option<(u32, String)>,
    pub reload_count: u64,
}

impl ZwrtBackend<UnixHostapdCtrl> {
    pub fn new(root_prefix: impl Into<PathBuf>, bridge: impl Into<String>, dry_run: bool) -> Self {
        let root = root_prefix.into();
        let (ctrl_dir, run_dir) = if root == Path::new("/") {
            (
                PathBuf::from(DEFAULT_HOSTAPD_CTRL_DIR),
                PathBuf::from("/var/run/zmesh"),
            )
        } else {
            (root.join("var/run/hostapd"), root.join("var/run/zmesh"))
        };
        Self {
            root_prefix: root,
            bridge: bridge.into(),
            dry_run,
            reserved_uplink_channel: 0,
            hostapd: UnixHostapdCtrl::with_run_dir(ctrl_dir, run_dir, dry_run),
            snapshot_2pc: None,
            reload_count: 0,
        }
    }
}

impl<H: HostapdCtrl> ZwrtBackend<H> {
    pub fn with_hostapd(
        root_prefix: impl Into<PathBuf>,
        bridge: impl Into<String>,
        dry_run: bool,
        hostapd: H,
    ) -> Self {
        Self {
            root_prefix: root_prefix.into(),
            bridge: bridge.into(),
            dry_run,
            reserved_uplink_channel: 0,
            hostapd,
            snapshot_2pc: None,
            reload_count: 0,
        }
    }

    pub fn reserve_uplink(&mut self, channel: u8) {
        self.reserved_uplink_channel = channel;
    }

    pub fn wireless_path(&self) -> PathBuf {
        self.root_prefix.join(WIRELESS_UCI_REL)
    }

    pub fn load_wireless(&self) -> Result<UciDocument, AgentError> {
        let path = self.wireless_path();
        let raw = fs::read_to_string(&path).map_err(|e| {
            AgentError::Io(format!("read {}: {}", path.display(), e))
        })?;
        Ok(UciDocument::parse(&raw))
    }

    fn trigger_wifi_reload(&mut self, mlo_active: bool) -> Result<(), AgentError> {
        self.reload_count += 1;
        if self.dry_run || self.root_prefix != Path::new("/") {
            return Ok(());
        }
        if mlo_active {
            let _ = Command::new("/sbin/wifi").arg("down").status();
            std::thread::sleep(Duration::from_secs(1));
            for attempt in 0..2 {
                match Command::new("/sbin/wifi").arg("up").status() {
                    Ok(st) if st.success() => return Ok(()),
                    Ok(st) if attempt == 1 => {
                        return Err(AgentError::BackendFailed(format!(
                            "/sbin/wifi up failed after retry (exit {:?})",
                            st.code()
                        )));
                    }
                    Err(e) if attempt == 1 => {
                        return Err(AgentError::BackendFailed(format!(
                            "/sbin/wifi up failed after retry: {e}"
                        )));
                    }
                    _ => std::thread::sleep(Duration::from_secs(1)),
                }
            }
            return Err(AgentError::BackendFailed(
                "/sbin/wifi up failed after retry".into(),
            ));
        }
        match Command::new("/sbin/wifi").arg("reload").status() {
            Ok(st) if st.success() => Ok(()),
            Ok(st) => Err(AgentError::BackendFailed(format!(
                "/sbin/wifi reload exited with code {:?}",
                st.code()
            ))),
            Err(e) => Err(AgentError::BackendFailed(format!(
                "failed to run /sbin/wifi reload: {e}"
            ))),
        }
    }

    fn wifi7_lock_path(&self) -> PathBuf {
        locks::resolve_path(&self.root_prefix, "/var/run/zte-wifi7/lock")
    }

    /// Applies an intent to a parsed `UciDocument` in-place, enforcing all ZWRT Wi-Fi 7 guards.
    pub fn apply_intent_to_doc(
        &self,
        doc: &mut UciDocument,
        intent: &IntentIr,
    ) -> Result<ApplyReport, AgentError> {
        if !is_safe_uci_value(&intent.ssid) || !is_safe_uci_value(&intent.passphrase) {
            return Err(AgentError::InvalidArgument(
                "SSID or passphrase contains unsafe control characters".into(),
            ));
        }

        let mut report = ApplyReport::default();
        let (enc, ieee80211w, needs_key) = akm_to_uci_security(intent.akm_mask);
        if needs_key && intent.passphrase.len() < 8 {
            return Err(AgentError::InvalidArgument(
                "WPA2/WPA3 passphrase must be at least 8 characters".into(),
            ));
        }

        let managed_mlo = has_managed_mlo(doc);
        let mut device_bands: BTreeMap<String, Band> = BTreeMap::new();

        // 1. Update wifi-device sections (channel, htmode, txpower, CN EHT160 radar guard)
        for sec in &mut doc.sections {
            if sec.sec_type != "wifi-device" {
                continue;
            }
            let before_sec = sec.clone();
            let band = parse_uci_band(sec);
            device_bands.insert(sec.name.clone(), band);

            let band_selected = intent.band_mask == 0 || (intent.band_mask & band.mask_bit()) != 0;
            if band_selected {
                let target_ch = match band {
                    Band::Band2G => intent.channel_2g,
                    Band::Band5G => intent.channel_5g,
                    Band::Band6G => 0,
                };
                if target_ch != 0 {
                    if band == Band::Band5G
                        && self.reserved_uplink_channel != 0
                        && target_ch != self.reserved_uplink_channel
                    {
                        report.notes.push(format!(
                            "kept 5G radio {} on reserved backhaul channel {}",
                            sec.name, self.reserved_uplink_channel
                        ));
                        sec.set_opt("channel", self.reserved_uplink_channel.to_string());
                    } else {
                        sec.set_opt("channel", target_ch.to_string());
                    }
                }

                let target_htmode = match band {
                    Band::Band2G => intent.htmode_2g.as_deref(),
                    Band::Band5G => intent.htmode_5g.as_deref(),
                    Band::Band6G => None,
                };
                if let Some(hm) = target_htmode {
                    if is_safe_uci_value(hm) {
                        sec.set_opt("htmode", hm);
                    }
                }

                for rcfg in &intent.radio_cfgs {
                    if rcfg.band != band {
                        continue;
                    }
                    if let Some(ch) = rcfg.channel {
                        if ch == 0 {
                            sec.set_opt("channel", "auto");
                        } else if !(band == Band::Band5G
                            && self.reserved_uplink_channel != 0
                            && ch != self.reserved_uplink_channel)
                        {
                            sec.set_opt("channel", ch.to_string());
                        }
                    }
                    if let Some(hm) = &rcfg.htmode {
                        if is_safe_uci_value(hm) {
                            sec.set_opt("htmode", hm.clone());
                        }
                    }
                    if let Some(txp) = rcfg.txpower_dbm {
                        if txp > 0 {
                            sec.set_opt("txpower", txp.to_string());
                        }
                    }
                    if let Some(dis) = rcfg.disabled {
                        sec.set_opt("disabled", if dis { "1" } else { "0" });
                    }
                }
            }

            // Hard Guard: CN EHT160 MUST enforce background_radar='0'
            if enforce_cn_eht160_radar_guard(sec) {
                report.background_radar_disabled = true;
                report.notes.push(format!(
                    "enforced background_radar=0 on {} (CN EHT160 safety)",
                    sec.name
                ));
            }
            if *sec != before_sec {
                report.changed_sections += 1;
            }
        }

        // 2. Update LAN fronthaul wifi-iface sections
        let mdid_hex = format!("{:04x}", intent.mdid);
        for sec in &mut doc.sections {
            if !is_lan_fronthaul_ap(sec) {
                continue;
            }
            let iface_is_mlo = is_mlo_iface(sec);
            let iface_band = sec
                .opt("device")
                .and_then(|d| device_bands.get(d).copied())
                .unwrap_or(Band::Band5G);
            let band_selected = iface_is_mlo
                || intent.band_mask == 0
                || (intent.band_mask & iface_band.mask_bit()) != 0;
            if !band_selected {
                continue;
            }

            let before_sec = sec.clone();
            if !intent.ssid.is_empty() {
                sec.set_opt("ssid", intent.ssid.clone());
            }

            // Hard Guard: on `mlo='1'` enforce `sae-mixed`/`sae`/`owe` (`sae-compat` allowed)
            // and never leave `none` or `psk2*`.
            let (eff_enc, eff_w, eff_needs_key) = if iface_is_mlo {
                match enc {
                    "sae-mixed" | "sae" | "sae-compat" | "owe" => (enc, ieee80211w, needs_key),
                    "none" => ("owe", Some("2"), false),
                    _ => ("sae-mixed", Some("1"), true),
                }
            } else {
                (enc, ieee80211w, needs_key)
            };
            sec.set_opt("encryption", eff_enc);
            if eff_needs_key {
                sec.set_opt("key", intent.passphrase.clone());
            } else {
                sec.del_opt("key");
            }
            if let Some(w) = eff_w {
                sec.set_opt("ieee80211w", w);
            } else {
                sec.del_opt("ieee80211w");
            }

            // 802.11k / 802.11v
            sec.set_opt("ieee80211k", if intent.roam_11k { "1" } else { "0" });
            sec.set_opt("bss_transition", if intent.roam_11v { "1" } else { "0" });

            // Hard Guard: MLO / 802.11r (FT) mutual exclusion
            let want_ft = intent.roam_11r && eff_needs_key && !managed_mlo && !iface_is_mlo;
            if intent.roam_11r && (managed_mlo || iface_is_mlo) {
                report.ft_11r_suppressed_by_mlo = true;
                report.notes.push(format!(
                    "suppressed 802.11r FT on {} due to active MLO",
                    sec.name
                ));
            }
            if want_ft {
                let eff_ssid = sec.opt("ssid").unwrap_or(&intent.ssid).to_string();
                let is_sae = matches!(eff_enc, "sae" | "sae-mixed" | "sae-compat");
                sec.set_opt("ieee80211r", "1");
                sec.set_opt("mobility_domain", mdid_hex.clone());
                sec.set_opt("ft_over_ds", "0");
                if is_sae {
                    let kh_key = derive_ft_kh_key(&intent.passphrase, Some(&mdid_hex), &eff_ssid);
                    sec.set_opt("ft_psk_generate_local", "0");
                    sec.lists
                        .insert("r0kh".into(), vec![format!("ff:ff:ff:ff:ff:ff,*,{kh_key}")]);
                    sec.lists.insert(
                        "r1kh".into(),
                        vec![format!("00:00:00:00:00:00,00:00:00:00:00:00,{kh_key}")],
                    );
                } else {
                    sec.set_opt("ft_psk_generate_local", "1");
                    sec.del_opt("r0kh");
                    sec.lists.remove("r0kh");
                    sec.del_opt("r1kh");
                    sec.lists.remove("r1kh");
                }
            } else {
                sec.set_opt("ieee80211r", "0");
                for opt in ["mobility_domain", "ft_over_ds", "ft_psk_generate_local", "r0kh", "r1kh"]
                {
                    sec.del_opt(opt);
                    sec.lists.remove(opt);
                }
            }

            if *sec != before_sec {
                report.changed_sections += 1;
            }
        }

        Ok(report)
    }

    fn resolve_mlo_link_status(
        &mut self,
        base_ifname: &str,
        band: Band,
        sec: &UciSection,
        ap_sec: &UciSection,
    ) -> (String, Option<BTreeMap<String, String>>) {
        let mut devs: Vec<String> = Vec::new();
        if let Some(d) = ap_sec.opt("device") {
            for tok in d.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                if !tok.is_empty() {
                    devs.push(tok.to_string());
                }
            }
        }
        if devs.is_empty() {
            if let Some(list) = ap_sec.lists.get("device") {
                for item in list {
                    for tok in item.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                        if !tok.is_empty() {
                            devs.push(tok.to_string());
                        }
                    }
                }
            }
        }
        let preferred_id = sec
            .opt("radio")
            .and_then(|v| v.trim().parse::<u8>().ok())
            .or_else(|| {
                devs.iter()
                    .position(|d| d == &sec.name)
                    .map(|p| p as u8)
            })
            .unwrap_or(match band {
                Band::Band2G => 0,
                Band::Band5G => 1,
                Band::Band6G => 2,
            });

        let primary_sock = format!("{base_ifname}_link{preferred_id}");
        if is_safe_token(&primary_sock) {
            if let Ok(raw) = self.hostapd.request(&primary_sock, "STATUS") {
                let kv = parse_kv_lines(&raw);
                if status_kv_matches_band(&kv, band, true) {
                    return (primary_sock, Some(kv));
                }
            }
        }

        for link_id in 0..4u8 {
            if link_id == preferred_id {
                continue;
            }
            let cand = format!("{base_ifname}_link{link_id}");
            if !is_safe_token(&cand) {
                continue;
            }
            if let Ok(raw) = self.hostapd.request(&cand, "STATUS") {
                let kv = parse_kv_lines(&raw);
                if status_kv_matches_band(&kv, band, false) {
                    return (cand, Some(kv));
                }
            }
        }

        // Only fall back to bare parent `base_ifname` if no `_linkN` answered and its own STATUS
        // explicitly reports a frequency/channel belonging to `band`.
        if is_safe_token(base_ifname) {
            if let Ok(raw) = self.hostapd.request(base_ifname, "STATUS") {
                let kv = parse_kv_lines(&raw);
                if status_kv_matches_band(&kv, band, false) {
                    return (base_ifname.to_string(), Some(kv));
                }
            }
        }

        (primary_sock, None)
    }
}

fn status_kv_matches_band(
    kv: &BTreeMap<String, String>,
    band: Band,
    allow_if_unspecified: bool,
) -> bool {
    if let Some(freq) = kv.get("freq").and_then(|s| s.parse::<u32>().ok()).filter(|&f| f > 0) {
        return match band {
            Band::Band2G => (2400..=2500).contains(&freq),
            Band::Band5G => (5150..=5895).contains(&freq),
            Band::Band6G => freq >= 5925,
        };
    }
    if let Some(ch) = kv.get("channel").and_then(|s| s.parse::<u8>().ok()).filter(|&c| c > 0) {
        return match band {
            Band::Band2G => (1..=14).contains(&ch),
            Band::Band5G => (36..=180).contains(&ch),
            Band::Band6G => true,
        };
    }
    allow_if_unspecified
}

impl<H: HostapdCtrl> AgentBackend for ZwrtBackend<H> {
    fn id(&self) -> &str {
        "zwrt"
    }

    fn probe_radios(&mut self) -> Result<Vec<RadioInfo>, AgentError> {
        let doc = self.load_wireless()?;
        let mut radios = Vec::new();
        for (idx, sec) in doc.sections.iter().enumerate() {
            if sec.sec_type != "wifi-device" {
                continue;
            }
            let band = parse_uci_band(sec);
            let mut channel = sec
                .opt("channel")
                .and_then(|v| v.parse::<u8>().ok())
                .unwrap_or(if band == Band::Band5G { 36 } else { 1 });
            let htmode = sec.opt("htmode").unwrap_or("EHT80").to_string();
            let bw_mhz = if htmode.contains("320") {
                320
            } else if htmode.contains("160") {
                160
            } else if htmode.contains("80") {
                80
            } else if htmode.contains("40") {
                40
            } else {
                20
            };
            let first_ap = doc
                .sections
                .iter()
                .filter(|s| {
                    s.sec_type == "wifi-iface"
                        && !s.opt_bool("disabled")
                        && s.opt("mode").unwrap_or("ap") == "ap"
                        && iface_matches_device(s, &sec.name)
                })
                .max_by_key(|s| {
                    (
                        u8::from(s.opt("ifname").is_some_and(|v| !v.trim().is_empty())),
                        u8::from(is_lan_fronthaul_ap(s)),
                        u8::from(!is_mlo_iface(s)),
                    )
                });
            let ap_is_mlo = first_ap.is_some_and(is_mlo_iface);
            let base_ifname = first_ap
                .and_then(|s| s.opt("ifname"))
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    if ap_is_mlo {
                        "zte-mld0".to_string()
                    } else {
                        format!("phy{}-ap0", idx)
                    }
                });
            let mut ssid = first_ap
                .and_then(|s| s.opt("ssid"))
                .unwrap_or("")
                .to_string();
            let disabled = sec.opt_bool("disabled");
            let mut up = !disabled;
            let mut bssid = [0u8; 6];

            let (ifname, status_kv) = if !disabled && ap_is_mlo {
                let ap_sec = first_ap.unwrap();
                self.resolve_mlo_link_status(&base_ifname, band, sec, ap_sec)
            } else if !disabled && !base_ifname.is_empty() && is_safe_token(&base_ifname) {
                let kv = self
                    .hostapd
                    .request(&base_ifname, "STATUS")
                    .ok()
                    .map(|raw| parse_kv_lines(&raw));
                (base_ifname, kv)
            } else {
                (base_ifname, None)
            };

            if let Some(kv) = status_kv {
                if let Some(mac_str) = kv.get("bssid[0]").or_else(|| kv.get("bssid")) {
                    if let Some(mac) = parse_mac(mac_str) {
                        bssid = mac;
                    }
                }
                if let Some(s) = kv.get("ssid[0]").or_else(|| kv.get("ssid")) {
                    if !s.is_empty() {
                        ssid = s.clone();
                    }
                }
                if let Some(ch) = kv.get("channel").and_then(|s| s.parse::<u8>().ok()) {
                    if ch > 0 {
                        channel = ch;
                    }
                }
                if let Some(state) = kv.get("state") {
                    up = state.eq_ignore_ascii_case("ENABLED");
                }
            }

            radios.push(RadioInfo {
                ruid: [0x02, 0x5A, 0x4D, 0x00, band as u8, idx as u8],
                bssid,
                band,
                channel,
                bw_mhz,
                txpower_dbm: sec
                    .opt("txpower")
                    .and_then(|v| v.parse::<i8>().ok())
                    .unwrap_or(20),
                phy_name: sec.name.clone(),
                ifname,
                ssid,
                country: sec.opt("country").unwrap_or("CN").to_string(),
                htmode,
                up,
                disabled,
                util: 0,
                sta_count: 0,
            });
        }
        Ok(radios)
    }

    fn apply_intent(&mut self, intent: &IntentIr) -> Result<ApplyReport, AgentError> {
        let path = self.wireless_path();
        let _lock = if !self.dry_run {
            let lock_path = self.wifi7_lock_path();
            Some(FileLock::lock(&lock_path).map_err(|e| {
                AgentError::Io(format!("lock {}: {}", lock_path.display(), e))
            })?)
        } else {
            None
        };
        let orig_raw = fs::read_to_string(&path).map_err(|e| {
            AgentError::Io(format!("read {}: {}", path.display(), e))
        })?;
        let mut doc = UciDocument::parse(&orig_raw);
        let orig_doc = doc.clone();
        let report = self.apply_intent_to_doc(&mut doc, intent)?;
        let mlo_active = has_managed_mlo(&doc) || doc.sections.iter().any(is_mlo_iface);
        self.snapshot_2pc = Some((intent.tx_id, orig_raw));
        if !self.dry_run && doc != orig_doc {
            atomically_write_file(&path, &doc.render()).map_err(|e| {
                AgentError::Io(format!("write {}: {}", path.display(), e))
            })?;
            self.trigger_wifi_reload(mlo_active)?;
        }
        Ok(report)
    }

    fn confirm_2pc(&mut self, tx_id: u32) -> Result<(), AgentError> {
        if let Some((snap_tx, _)) = &self.snapshot_2pc {
            if *snap_tx == tx_id {
                self.snapshot_2pc = None;
            }
        }
        Ok(())
    }

    fn rollback(&mut self, tx_id: u32) -> Result<(), AgentError> {
        if let Some((snap_tx, orig_raw)) = self.snapshot_2pc.take() {
            if snap_tx == tx_id || tx_id == 0 {
                if !self.dry_run {
                    let lock_path = self.wifi7_lock_path();
                    let _lock = FileLock::lock(&lock_path).map_err(|e| {
                        AgentError::Io(format!("lock {}: {}", lock_path.display(), e))
                    })?;
                    let path = self.wireless_path();
                    let cur_raw = fs::read_to_string(&path).ok();
                    if cur_raw.as_deref() != Some(orig_raw.as_str()) {
                        let cur_mlo = cur_raw
                            .as_deref()
                            .is_some_and(|s| has_managed_mlo(&UciDocument::parse(s)));
                        let orig_mlo = has_managed_mlo(&UciDocument::parse(&orig_raw));
                        atomically_write_file(&path, &orig_raw).map_err(|e| {
                            AgentError::Io(format!("rollback {}: {}", path.display(), e))
                        })?;
                        self.trigger_wifi_reload(cur_mlo || orig_mlo)?;
                    }
                }
            }
        }
        Ok(())
    }

    fn send_btm(&mut self, req: &RoamReqIr) -> Result<(), AgentError> {
        let mut cmd = format!(
            "BSS_TM_REQ {} pref=1 abridged=1 disassoc_imminent={} disassoc_timer={}",
            format_mac(req.sta_mac),
            if req.disassoc_timer > 0 { 1 } else { 0 },
            req.disassoc_timer
        );
        for nr in &req.cand_nr_hex {
            if let Some(formatted) = format_btm_neighbor_from_nr_hex(nr) {
                cmd.push_str(" neighbor=");
                cmd.push_str(&formatted);
            }
        }
        let resp = self.hostapd.request(&req.ifname, &cmd)?;
        if !resp.trim_start().starts_with("OK") {
            return Err(AgentError::BackendFailed(format!(
                "hostapd BTM rejected: {}",
                resp.trim()
            )));
        }
        Ok(())
    }

    fn assoc_ctrl(
        &mut self,
        sta_mac: [u8; 6],
        ifname: &str,
        block: bool,
    ) -> Result<(), AgentError> {
        let cmd = if block {
            format!("DENY_ACL ADD_MAC {}", format_mac(sta_mac))
        } else {
            format!("DENY_ACL DEL_MAC {}", format_mac(sta_mac))
        };
        let resp = self.hostapd.request(ifname, &cmd)?;
        if !resp.trim_start().starts_with("OK") {
            return Err(AgentError::BackendFailed(format!(
                "hostapd ACL failed: {}",
                resp.trim()
            )));
        }
        Ok(())
    }

    fn collect_stas(&mut self) -> Result<Vec<StaMetric>, AgentError> {
        let mut radios = self.probe_radios().unwrap_or_default();
        // Order explicit `_linkN` sockets before any bare parent alias so dedup prefers link sockets.
        radios.sort_by_key(|r| u8::from(!r.ifname.contains("_link")));
        let mut stas = Vec::new();
        let mut seen_sockets = BTreeSet::new();
        let mut seen_link_bssids = BTreeSet::new();

        for r in &radios {
            if r.disabled || r.ifname.is_empty() || !seen_sockets.insert(r.ifname.clone()) {
                continue;
            }
            if r.bssid != [0u8; 6] && !seen_link_bssids.insert(r.bssid) {
                continue;
            }
            let Ok(first_raw) = self.hostapd.request(&r.ifname, "STA-FIRST") else {
                continue;
            };
            let mut next = parse_sta_reply_lines(&first_raw);
            let mut seen_macs = BTreeSet::new();
            for _ in 0..512 {
                let Some((mac_str, mac, kv)) = next.take() else {
                    break;
                };
                if !seen_macs.insert(mac) {
                    break;
                }
                let rssi_dbm = kv
                    .get("signal")
                    .or_else(|| kv.get("rssi"))
                    .and_then(|s| s.parse::<i8>().ok())
                    .filter(|&v| (-126..0).contains(&v))
                    .unwrap_or(-70);
                let rcpi = ((rssi_dbm as i32 + 110).clamp(0, 110) * 2).min(220) as u8;
                let tx_mbps = kv
                    .get("tx_rate_info")
                    .map(|s| parse_rate_info_mbps(s))
                    .or_else(|| kv.get("tx_rate").map(|s| parse_rate_fallback_mbps(s)))
                    .unwrap_or(0);
                let rx_mbps = kv
                    .get("rx_rate_info")
                    .map(|s| parse_rate_info_mbps(s))
                    .or_else(|| kv.get("rx_rate").map(|s| parse_rate_fallback_mbps(s)))
                    .unwrap_or(0);
                stas.push(StaMetric {
                    mac,
                    bssid: r.bssid,
                    ifname: r.ifname.clone(),
                    band: r.band,
                    rssi_dbm,
                    rcpi,
                    tx_mbps,
                    rx_mbps,
                });

                let Ok(next_raw) = self
                    .hostapd
                    .request(&r.ifname, &format!("STA-NEXT {mac_str}"))
                else {
                    break;
                };
                next = parse_sta_reply_lines(&next_raw);
            }
        }
        Ok(stas)
    }

    fn sync_neighbors(&mut self, entries: &[NeighborEntry]) -> Result<(), AgentError> {
        let radios = self.probe_radios().unwrap_or_default();
        for r in &radios {
            for e in entries {
                if e.band != r.band || e.nr_hex.is_empty() {
                    continue;
                }
                let ssid_hex = encode_hex(e.ssid.as_bytes());
                let cmd = format!(
                    "SET_NEIGHBOR {} ssid={} nr={}",
                    format_mac(e.bssid),
                    ssid_hex,
                    e.nr_hex
                );
                let _ = self.hostapd.request(&r.ifname, &cmd);
            }
        }
        Ok(())
    }
}

fn parse_sta_reply_lines(raw: &str) -> Option<(String, [u8; 6], BTreeMap<String, String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.starts_with("FAIL")
        || trimmed.starts_with("UNKNOWN")
        || trimmed == "OK"
    {
        return None;
    }
    let mut lines = trimmed.lines();
    let mac_str = lines.next()?.trim().to_ascii_lowercase();
    let mac = parse_mac(&mac_str)?;
    let mut kv = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Some((mac_str, mac, kv))
}

/// Parses hostapd `tx_rate_info` / `rx_rate_info` (always in 100 kbps units,
/// e.g. `2868` -> `287` Mbps, `12000` -> `1200` Mbps, `28820` -> `2882` Mbps).
fn parse_rate_info_mbps(raw: &str) -> u16 {
    let first = raw.split_whitespace().next().unwrap_or("");
    let Ok(val_100kbps) = first.parse::<u32>() else {
        return 0;
    };
    ((val_100kbps + 5) / 10).min(u16::MAX as u32) as u16
}

/// Fallback rate parser for legacy `tx_rate` / `rx_rate` fields (Mbps or kbps).
fn parse_rate_fallback_mbps(raw: &str) -> u16 {
    let first = raw.split_whitespace().next().unwrap_or("");
    let Ok(val) = first.parse::<u32>() else {
        return 0;
    };
    if val > 65_535 {
        (val / 1000).min(u16::MAX as u32) as u16
    } else {
        val as u16
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct MapHostapd {
        replies: BTreeMap<(String, String), String>,
    }

    impl HostapdCtrl for MapHostapd {
        fn request(&mut self, ifname: &str, cmd: &str) -> Result<String, AgentError> {
            self.replies
                .get(&(ifname.to_string(), cmd.to_string()))
                .cloned()
                .ok_or_else(|| AgentError::Io(format!("no mock socket {ifname} for '{cmd}'")))
        }
    }

    #[test]
    fn zwrt_mlo_probe_collects_both_links_and_parses_100kbps_rate_info() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-zwrt-mlo-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/wireless"),
            r#"config wifi-device 'radio0'
	option band '2g'
	option channel '6'
	option htmode 'EHT20'

config wifi-device 'radio1'
	option band '5g'
	option country 'CN'
	option channel '44'
	option htmode 'EHT160'

config wifi-iface 'zte_wifi7_mlo'
	list device 'radio0'
	list device 'radio1'
	option mode 'ap'
	option network 'lan'
	option mlo '1'
	option ifname 'zte-mld0'
	option ssid 'Home7'
	option encryption 'sae-mixed'
	option key 'password1234'
"#,
        )
        .unwrap();

        let mut replies = BTreeMap::new();
        // Parent alias (2.4G) intentionally responds too, ensuring 5G link1 does NOT inherit it!
        replies.insert(
            ("zte-mld0".into(), "STATUS".into()),
            "state=ENABLED\nbssid[0]=02:11:22:33:44:00\nssid[0]=Home7\nfreq=2437\nchannel=6\n"
                .into(),
        );
        replies.insert(
            ("zte-mld0_link0".into(), "STATUS".into()),
            "state=ENABLED\nbssid[0]=02:11:22:33:44:00\nssid[0]=Home7\nfreq=2437\nchannel=6\n"
                .into(),
        );
        replies.insert(
            ("zte-mld0_link1".into(), "STATUS".into()),
            "state=ENABLED\nbssid[0]=02:11:22:33:44:01\nssid[0]=Home7\nfreq=5220\nchannel=44\n"
                .into(),
        );
        replies.insert(
            ("zte-mld0_link0".into(), "STA-FIRST".into()),
            "aa:bb:cc:dd:ee:01\nsignal=-55\ntx_rate_info=2400 mcs 11\nrx_rate_info=1200 mcs 9\n"
                .into(),
        );
        replies.insert(("zte-mld0_link0".into(), "STA-NEXT aa:bb:cc:dd:ee:01".into()), "".into());
        replies.insert(
            ("zte-mld0_link1".into(), "STA-FIRST".into()),
            "aa:bb:cc:dd:ee:02\nsignal=-49\ntx_rate_info=12000 mcs 11 eht\nrx_rate_info=28820 mcs 13 eht\n"
                .into(),
        );
        replies.insert(("zte-mld0_link1".into(), "STA-NEXT aa:bb:cc:dd:ee:02".into()), "".into());

        let mut be = ZwrtBackend::with_hostapd(&dir, "br-lan", false, MapHostapd { replies });
        let radios = be.probe_radios().unwrap();
        assert_eq!(radios.len(), 2);
        assert_eq!(radios[0].ifname, "zte-mld0_link0");
        assert_eq!(radios[0].bssid, [0x02, 0x11, 0x22, 0x33, 0x44, 0x00]);
        assert_eq!(radios[0].channel, 6);
        assert_eq!(radios[1].ifname, "zte-mld0_link1");
        assert_eq!(radios[1].bssid, [0x02, 0x11, 0x22, 0x33, 0x44, 0x01]);
        assert_eq!(radios[1].channel, 44);

        let stas = be.collect_stas().unwrap();
        assert_eq!(stas.len(), 2, "must collect STAs from BOTH _link0 and _link1");
        let s0 = stas.iter().find(|s| s.mac == [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]).unwrap();
        assert_eq!(s0.ifname, "zte-mld0_link0");
        assert_eq!(s0.tx_mbps, 240);
        assert_eq!(s0.rx_mbps, 120);
        let s1 = stas.iter().find(|s| s.mac == [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x02]).unwrap();
        assert_eq!(s1.ifname, "zte-mld0_link1");
        assert_eq!(s1.tx_mbps, 1200, "12000 in 100kbps units MUST equal 1200 Mbps");
        assert_eq!(s1.rx_mbps, 2882);

        // Idempotent second apply_intent MUST NOT trigger reload!
        let intent = IntentIr {
            tx_id: 700,
            ssid: "Home7".into(),
            passphrase: "password1234".into(),
            akm_mask: crate::agent::core::AKM_PSK2_SAE,
            channel_2g: 6,
            channel_5g: 44,
            htmode_2g: Some("EHT20".into()),
            htmode_5g: Some("EHT160".into()),
            roam_11k: true,
            roam_11v: true,
            roam_11r: false,
            ..IntentIr::default()
        };
        let r1 = be.apply_intent(&intent).unwrap();
        assert!(r1.changed_sections > 0);
        assert_eq!(be.reload_count, 1);

        let r2 = be.apply_intent(&intent).unwrap();
        assert_eq!(r2.changed_sections, 0);
        assert_eq!(be.reload_count, 1, "no-op intent must NOT reload Wi-Fi");

        let _ = fs::remove_dir_all(&dir);
    }
}
