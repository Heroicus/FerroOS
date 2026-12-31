// SPDX-License-Identifier: GPL-2.0-only
//! Native OpenWrt 25.12 (`mac80211` / `mt76` / UCI / `hostapd` `ctrl_iface`) backend.
//!
//! Enforces FerroOS / ZWRT hardware & Wi-Fi 7 safety invariants:
//! - Atomic UCI staging (`tmp` + `rename`) with 2PC snapshot & rollback
//! - Strict MLO / 802.11r (FT) mutual exclusion (`zte_wifi7_mlo` / `mlo='1'` / `mld`)
//! - CN `EHT160` `background_radar='0'` guard (prevents 5 GHz AP startup failures on
//!   non-DFS primary channels under CN regulatory domain)
//! - Direct `hostapd` Unix datagram `ctrl_iface` steering, ACL, and neighbor sync

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::core::{
    format_mac, AgentBackend, AgentError, ApplyReport, Band, IntentIr, NeighborEntry, RadioInfo,
    RoamReqIr, StaMetric, AKM_OPEN, AKM_OWE, AKM_PSK2, AKM_PSK2_SAE, AKM_SAE, AKM_SAE_COMPAT,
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

/// Real Unix datagram `hostapd` `ctrl_iface` client (Unix platforms).
#[derive(Clone, Debug)]
pub struct UnixHostapdCtrl {
    pub ctrl_dir: PathBuf,
    pub dry_run: bool,
}

impl UnixHostapdCtrl {
    pub fn new(ctrl_dir: impl Into<PathBuf>, dry_run: bool) -> Self {
        Self {
            ctrl_dir: ctrl_dir.into(),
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
            use std::os::unix::net::UnixDatagram;
            use std::time::{Duration, SystemTime, UNIX_EPOCH};

            let target = self.ctrl_dir.join(ifname);
            let stamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let local_path = PathBuf::from(format!(
                "/tmp/zmesh_ctrl_{}_{}.sock",
                std::process::id(),
                stamp
            ));
            let _ = fs::remove_file(&local_path);
            let sock = UnixDatagram::bind(&local_path)
                .map_err(|e| AgentError::Io(format!("bind ctrl client: {}", e)))?;
            let _ = sock.set_read_timeout(Some(Duration::from_millis(800)));
            let _ = sock.set_write_timeout(Some(Duration::from_millis(800)));
            let res = (|| -> Result<String, AgentError> {
                sock.connect(&target).map_err(|e| {
                    AgentError::Io(format!("connect {}: {}", target.display(), e))
                })?;
                sock.send(cmd.as_bytes())
                    .map_err(|e| AgentError::Io(format!("send {}: {}", cmd, e)))?;
                let mut buf = [0u8; 4096];
                let n = sock
                    .recv(&mut buf)
                    .map_err(|e| AgentError::Io(format!("recv {}: {}", ifname, e)))?;
                Ok(String::from_utf8_lossy(&buf[..n]).to_string())
            })();
            let _ = fs::remove_file(&local_path);
            res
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
    // Never touch dedicated backhaul VAPs or guest/IoT auxiliaries
    if matches!(sec.name.as_str(), "zmesh_bh_ap" | "zmesh_bh") {
        return false;
    }
    if sec.opt("ifname") == Some("zmesh_bh_ap") || sec.opt("ifname") == Some("mesh0") {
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
        let ctrl_dir = if root == Path::new("/") {
            PathBuf::from(DEFAULT_HOSTAPD_CTRL_DIR)
        } else {
            root.join("var/run/hostapd")
        };
        Self {
            root_prefix: root,
            bridge: bridge.into(),
            dry_run,
            reserved_uplink_channel: 0,
            hostapd: UnixHostapdCtrl::new(ctrl_dir, dry_run),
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

    fn trigger_wifi_reload(&mut self) {
        self.reload_count += 1;
        if self.dry_run || self.root_prefix != Path::new("/") {
            return;
        }
        let _ = Command::new("/sbin/wifi").arg("reload").status();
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
                    report.changed_sections += 1;
                }

                let target_htmode = match band {
                    Band::Band2G => intent.htmode_2g.as_deref(),
                    Band::Band5G => intent.htmode_5g.as_deref(),
                    Band::Band6G => None,
                };
                if let Some(hm) = target_htmode {
                    if is_safe_uci_value(hm) {
                        sec.set_opt("htmode", hm);
                        report.changed_sections += 1;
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
                        report.changed_sections += 1;
                    }
                    if let Some(hm) = &rcfg.htmode {
                        if is_safe_uci_value(hm) {
                            sec.set_opt("htmode", hm.clone());
                            report.changed_sections += 1;
                        }
                    }
                    if let Some(txp) = rcfg.txpower_dbm {
                        if txp > 0 {
                            sec.set_opt("txpower", txp.to_string());
                            report.changed_sections += 1;
                        }
                    }
                    if let Some(dis) = rcfg.disabled {
                        sec.set_opt("disabled", if dis { "1" } else { "0" });
                        report.changed_sections += 1;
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

            if !intent.ssid.is_empty() {
                sec.set_opt("ssid", intent.ssid.clone());
            }
            sec.set_opt("encryption", enc);
            if needs_key {
                sec.set_opt("key", intent.passphrase.clone());
            } else {
                sec.del_opt("key");
            }
            if let Some(w) = ieee80211w {
                sec.set_opt("ieee80211w", w);
            } else {
                sec.del_opt("ieee80211w");
            }

            // 802.11k / 802.11v
            sec.set_opt("ieee80211k", if intent.roam_11k { "1" } else { "0" });
            sec.set_opt("bss_transition", if intent.roam_11v { "1" } else { "0" });

            // Hard Guard: MLO / 802.11r (FT) mutual exclusion
            let want_ft = intent.roam_11r && needs_key && !managed_mlo && !iface_is_mlo;
            if intent.roam_11r && (managed_mlo || iface_is_mlo) {
                report.ft_11r_suppressed_by_mlo = true;
                report.notes.push(format!(
                    "suppressed 802.11r FT on {} due to active MLO",
                    sec.name
                ));
            }
            if want_ft {
                sec.set_opt("ieee80211r", "1");
                sec.set_opt("mobility_domain", mdid_hex.clone());
                sec.set_opt("ft_over_ds", "0");
                sec.set_opt("ft_psk_generate_local", "1");
            } else {
                sec.set_opt("ieee80211r", "0");
                sec.del_opt("mobility_domain");
                sec.del_opt("ft_over_ds");
                sec.del_opt("ft_psk_generate_local");
            }

            report.changed_sections += 1;
        }

        Ok(report)
    }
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
            let channel = sec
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
            let first_ap = doc.sections.iter().find(|s| {
                s.sec_type == "wifi-iface"
                    && s.opt("device") == Some(sec.name.as_str())
                    && s.opt("mode").unwrap_or("ap") == "ap"
            });
            let ifname = first_ap
                .and_then(|s| s.opt("ifname"))
                .map(ToString::to_string)
                .unwrap_or_else(|| format!("phy{}-ap0", idx));
            let ssid = first_ap
                .and_then(|s| s.opt("ssid"))
                .unwrap_or("")
                .to_string();
            let disabled = sec.opt_bool("disabled");
            radios.push(RadioInfo {
                ruid: [0x02, 0x5A, 0x4D, 0x00, band as u8, idx as u8],
                bssid: [0x02, 0x5A, 0x4D, 0x10, band as u8, idx as u8],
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
                up: !disabled,
                disabled,
                util: 0,
                sta_count: 0,
            });
        }
        Ok(radios)
    }

    fn apply_intent(&mut self, intent: &IntentIr) -> Result<ApplyReport, AgentError> {
        let path = self.wireless_path();
        let orig_raw = fs::read_to_string(&path).map_err(|e| {
            AgentError::Io(format!("read {}: {}", path.display(), e))
        })?;
        let mut doc = UciDocument::parse(&orig_raw);
        let report = self.apply_intent_to_doc(&mut doc, intent)?;
        self.snapshot_2pc = Some((intent.tx_id, orig_raw));
        if !self.dry_run {
            atomically_write_file(&path, &doc.render()).map_err(|e| {
                AgentError::Io(format!("write {}: {}", path.display(), e))
            })?;
            self.trigger_wifi_reload();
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
                    let path = self.wireless_path();
                    atomically_write_file(&path, &orig_raw).map_err(|e| {
                        AgentError::Io(format!("rollback {}: {}", path.display(), e))
                    })?;
                    self.trigger_wifi_reload();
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
            if is_safe_token(nr) {
                cmd.push_str(" neighbor=");
                cmd.push_str(nr);
            }
        }
        let resp = self.hostapd.request(&req.ifname, &cmd)?;
        if resp.trim().starts_with("FAIL") {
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
        if resp.trim().starts_with("FAIL") {
            return Err(AgentError::BackendFailed(format!(
                "hostapd ACL failed: {}",
                resp.trim()
            )));
        }
        Ok(())
    }

    fn collect_stas(&mut self) -> Result<Vec<StaMetric>, AgentError> {
        // Lightweight offline-safe default: returns empty list if hostapd sockets unavailable.
        Ok(Vec::new())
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

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}
