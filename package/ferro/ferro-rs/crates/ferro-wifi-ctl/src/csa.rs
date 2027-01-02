// SPDX-License-Identifier: GPL-2.0-only
//! W5 Channel & Spectrum Optimizer with CN non-DFS preference, DFS-after-CSA safety,
//! and strict `AGENTS.md` #6 (`background_radar=0` under CN `EHT160`) enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use ferro_common::json::JsonValue;
use ferro_common::uci::{UciPackage, UciSection};
use ferro_sys::json::JsonWriter;
use ferro_netd::netlink::{
    parse_mac, GenlSocket, Nl80211Interface, Nl80211Survey, NL80211_IFTYPE_AP,
};

use crate::guard::{enforce_cn_160_background_radar, is_valid_cn_5g_combo, validate_wireless_uci_pkg};
use crate::hapd_ctrl::HapdCtrlClient;
use crate::ubus_wire::UbusClient;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsaPolicy {
    pub country: String,
    pub allow_dfs_fallback: bool,
    pub dfs_penalty: u32,
    pub switch_hysteresis_score: u32,
    pub cs_count: u8,
}

impl Default for CsaPolicy {
    fn default() -> Self {
        Self {
            country: "CN".into(),
            allow_dfs_fallback: true,
            dfs_penalty: 25,
            switch_hysteresis_score: 12,
            cs_count: 5,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadioSpec {
    pub radio: String,
    pub ifname: String,
    pub band: String,
    pub htmode: String,
    pub current_channel: u16,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CsaDecision {
    pub radio: String,
    pub ifname: String,
    pub band: String,
    pub htmode: String,
    pub current_channel: u16,
    pub target_channel: u16,
    pub target_freq_mhz: u32,
    pub center_freq1_mhz: u32,
    pub width_mhz: u32,
    pub background_radar: u8,
    pub should_switch: bool,
    pub reason: String,
}

impl CsaDecision {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        w.kv_str("radio", &self.radio);
        w.kv_str("ifname", &self.ifname);
        w.kv_str("band", &self.band);
        w.kv_str("htmode", &self.htmode);
        w.kv_u64("current_channel", self.current_channel as u64);
        w.kv_u64("target_channel", self.target_channel as u64);
        w.kv_u64("target_freq_mhz", self.target_freq_mhz as u64);
        w.kv_u64("center_freq1_mhz", self.center_freq1_mhz as u64);
        w.kv_u64("width_mhz", self.width_mhz as u64);
        w.kv_u64("background_radar", self.background_radar as u64);
        w.kv_bool("should_switch", self.should_switch);
        w.kv_str("reason", &self.reason);
        w.end_obj();
        w.into_string()
    }
}

pub fn channel_to_freq_mhz(band: &str, ch: u16) -> Option<u32> {
    match band.to_ascii_lowercase().as_str() {
        "2g" => match ch {
            1..=13 => Some(2407 + 5 * ch as u32),
            14 => Some(2484),
            _ => None,
        },
        "5g" => (1..=180).contains(&ch).then_some(5000 + 5 * ch as u32),
        "6g" => match ch {
            2 => Some(5935),
            1..=233 => Some(5950 + 5 * ch as u32),
            _ => None,
        },
        _ => None,
    }
}

pub fn htmode_width_mhz(htmode: &str) -> u32 {
    let up = htmode.trim().to_ascii_uppercase();
    if up.ends_with("320") {
        320
    } else if up.ends_with("160") {
        160
    } else if up.ends_with("80") {
        80
    } else if up.ends_with("40") || up.ends_with("40+") || up.ends_with("40-") {
        40
    } else {
        20
    }
}

pub fn is_dfs_channel_5g(ch: u16) -> bool {
    (52..=144).contains(&ch)
}

pub fn center_freq1_mhz(band: &str, ch: u16, width_mhz: u32) -> u32 {
    let freq = channel_to_freq_mhz(band, ch).unwrap_or(0);
    if band.eq_ignore_ascii_case("5g") {
        match width_mhz {
            160 => match ch {
                36..=64 => 5250,
                100..=128 => 5570,
                _ => freq,
            },
            80 => match ch {
                36..=48 => 5210,
                52..=64 => 5290,
                100..=112 => 5530,
                116..=128 => 5610,
                132..=144 => 5690,
                149..=161 => 5775,
                _ => freq,
            },
            40 => match ch {
                36 | 40 => 5190,
                44 | 48 => 5230,
                52 | 56 => 5270,
                60 | 64 => 5310,
                149 | 153 => 5755,
                157 | 161 => 5795,
                _ => freq,
            },
            _ => freq,
        }
    } else {
        freq
    }
}

fn candidate_channels(band: &str, htmode: &str, policy: &CsaPolicy) -> Vec<u16> {
    match band.to_ascii_lowercase().as_str() {
        "2g" => vec![1, 6, 11],
        "5g" => {
            let width = htmode_width_mhz(htmode);
            let raw: &[u16] = if policy.country == "CN" {
                if width >= 160 {
                    if policy.allow_dfs_fallback {
                        &[36, 40, 44, 48, 52, 56, 60, 64]
                    } else {
                        &[36, 40, 44, 48]
                    }
                } else if width >= 40 {
                    if policy.allow_dfs_fallback {
                        &[36, 40, 44, 48, 149, 153, 157, 161, 52, 56, 60, 64]
                    } else {
                        &[36, 40, 44, 48, 149, 153, 157, 161]
                    }
                } else if policy.allow_dfs_fallback {
                    &[36, 40, 44, 48, 149, 153, 157, 161, 165, 52, 56, 60, 64]
                } else {
                    &[36, 40, 44, 48, 149, 153, 157, 161, 165]
                }
            } else {
                &[36, 40, 44, 48, 149, 153, 157, 161]
            };
            raw.iter()
                .copied()
                .filter(|&c| policy.country != "CN" || is_valid_cn_5g_combo(c, htmode))
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Lower score = cleaner channel.
fn score_channel(band: &str, ch: u16, survey: Option<&Nl80211Survey>, policy: &CsaPolicy) -> u32 {
    let busy = survey.and_then(|s| s.busy_pct).unwrap_or(15) as u32;
    let noise_penalty = survey
        .and_then(|s| s.noise_dbm)
        .map(|n| (n as i32 + 95).clamp(0, 40) as u32)
        .unwrap_or(0);
    let dfs_pen = if band.eq_ignore_ascii_case("5g") && is_dfs_channel_5g(ch) {
        policy.dfs_penalty
    } else {
        0
    };
    busy.saturating_add(noise_penalty).saturating_add(dfs_pen)
}

/// Pure deterministic channel optimizer producing a [`CsaDecision`] for one radio.
pub fn plan_channel_optimization(
    radio: &RadioSpec,
    surveys: &[Nl80211Survey],
    policy: &CsaPolicy,
) -> CsaDecision {
    let width = htmode_width_mhz(&radio.htmode);
    let cands = candidate_channels(&radio.band, &radio.htmode, policy);
    let by_freq: BTreeMap<u32, &Nl80211Survey> = surveys.iter().map(|s| (s.freq_mhz, s)).collect();

    let cur_ch = if radio.current_channel > 0 {
        radio.current_channel
    } else if radio.band.eq_ignore_ascii_case("5g") {
        36
    } else {
        6
    };
    let cur_freq = channel_to_freq_mhz(&radio.band, cur_ch).unwrap_or(0);
    let cur_score = score_channel(&radio.band, cur_ch, by_freq.get(&cur_freq).copied(), policy);

    let mut best_ch = cur_ch;
    let mut best_score = cur_score;
    for &ch in &cands {
        let Some(f) = channel_to_freq_mhz(&radio.band, ch) else {
            continue;
        };
        let sc = score_channel(&radio.band, ch, by_freq.get(&f).copied(), policy);
        if sc < best_score {
            best_score = sc;
            best_ch = ch;
        }
    }

    let cur_valid = cands.is_empty() || cands.contains(&cur_ch);
    let should_switch = if !cur_valid && !cands.is_empty() {
        best_ch = cands[0];
        true
    } else {
        best_ch != cur_ch && cur_score.saturating_sub(best_score) >= policy.switch_hysteresis_score
    };

    let final_ch = if should_switch { best_ch } else { cur_ch };
    let target_freq = channel_to_freq_mhz(&radio.band, final_ch).unwrap_or(cur_freq);
    let cf1 = center_freq1_mhz(&radio.band, final_ch, width);
    let reason = if !cur_valid {
        format!("current channel {cur_ch} invalid for {} {}, switching to {final_ch}", policy.country, radio.htmode)
    } else if should_switch {
        format!("score improved {cur_score} -> {best_score} (ch {cur_ch} -> {final_ch})")
    } else {
        format!("current channel {cur_ch} within hysteresis margin (score {cur_score} vs best {best_score})")
    };

    CsaDecision {
        radio: radio.radio.clone(),
        ifname: radio.ifname.clone(),
        band: radio.band.clone(),
        htmode: radio.htmode.clone(),
        current_channel: cur_ch,
        target_channel: final_ch,
        target_freq_mhz: target_freq,
        center_freq1_mhz: cf1,
        width_mhz: width,
        background_radar: 0,
        should_switch,
        reason,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LiveApTarget {
    pub radio: String,
    pub ifname: String,
    pub link_id: Option<u8>,
    pub ifindex: u32,
}

impl LiveApTarget {
    pub fn ubus_object(&self) -> String {
        match self.link_id {
            Some(id) if id > 0 => format!("hostapd.{}.link{id}", self.ifname),
            _ => format!("hostapd.{}", self.ifname),
        }
    }

    /// Primary hostapd `ctrl_iface` socket name (`<ifname>_link<N>` for MLO links).
    /// Strictly separate from ubus object names (`hostapd.<ifname>.link<N>`).
    pub fn ctrl_iface_name(&self) -> String {
        match self.link_id {
            Some(id) => format!("{}_link{id}", self.ifname),
            None => self.ifname.clone(),
        }
    }

    /// Candidate hostapd `ctrl_iface` socket names in probe order.
    /// For link > 0 (e.g., 5 GHz link1), NEVER fall back to bare `<ifname>` so we never hit link 0.
    pub fn ctrl_iface_candidates(&self) -> Vec<String> {
        match self.link_id {
            Some(0) => vec![format!("{}_link0", self.ifname), self.ifname.clone()],
            Some(id) => vec![format!("{}_link{id}", self.ifname)],
            None => vec![self.ifname.clone()],
        }
    }
}

fn sec_has_device(sec: &UciSection, dev: &str) -> bool {
    let devs = sec.get_list("device");
    if !devs.is_empty() {
        return devs
            .iter()
            .any(|d| d.split(|c: char| c.is_ascii_whitespace() || c == ',').any(|t| t == dev));
    }
    sec.get("device").is_some_and(|d| {
        d.split(|c: char| c.is_ascii_whitespace() || c == ',')
            .any(|t| t == dev)
    })
}

fn freq_matches_band(freq_mhz: u32, band: &str) -> bool {
    match band.to_ascii_lowercase().as_str() {
        "2g" => (2400..=2500).contains(&freq_mhz),
        "5g" => (5150..=5895).contains(&freq_mhz),
        "6g" => freq_mhz >= 5925,
        _ => false,
    }
}

fn parse_phy_subradio(ifname: &str) -> Option<(u32, Option<u32>)> {
    let rest = ifname.strip_prefix("phy")?;
    let head = rest.split('-').next()?;
    if let Some((w_s, r_s)) = head.split_once('.') {
        let w = w_s.parse::<u32>().ok()?;
        let r = r_s.parse::<u32>().ok()?;
        Some((w, Some(r)))
    } else {
        let w = head.parse::<u32>().ok()?;
        Some((w, None))
    }
}

fn sysfs_phy_path(root: &Path, phy_name: &str) -> Option<String> {
    let dev_link = root.join("sys/class/ieee80211").join(phy_name).join("device");
    let real = fs::canonicalize(&dev_link).ok()?;
    let mut p = real.to_string_lossy().into_owned();
    if let Ok(sys_pfx) = fs::canonicalize(root.join("sys/devices")) {
        let s = sys_pfx.to_string_lossy();
        p = p
            .strip_prefix(s.as_ref())
            .unwrap_or(&p)
            .trim_start_matches('/')
            .to_string();
    } else if let Some(rest) = p.strip_prefix("/sys/devices/") {
        p = rest.to_string();
    }
    if p.starts_with("platform/") && p.contains("/pci") {
        p = p.strip_prefix("platform/").unwrap_or(&p).to_string();
    }
    let mut siblings: Vec<(u32, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(dev_link.join("ieee80211")) {
        for ent in rd.flatten() {
            let n = ent.file_name().to_string_lossy().into_owned();
            let idx = fs::read_to_string(root.join("sys/class/ieee80211").join(&n).join("index"))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            siblings.push((idx, n));
        }
    }
    siblings.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let ofs = siblings.iter().position(|(_, n)| n == phy_name).unwrap_or(0);
    if ofs > 0 {
        Some(format!("{p}+{ofs}"))
    } else {
        Some(p)
    }
}

fn resolve_device_wiphy(root: Option<&Path>, dev_sec: &UciSection) -> Result<Option<u32>, ()> {
    if let Some(phy) = dev_sec.get("phy").map(str::trim).filter(|s| !s.is_empty()) {
        return phy
            .strip_prefix("phy")
            .and_then(|s| s.parse::<u32>().ok())
            .map(Some)
            .ok_or(());
    }
    let Some(want_path) = dev_sec.get("path").map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let Some(root) = root else {
        return Ok(None);
    };
    let ieee_dir = root.join("sys/class/ieee80211");
    if !ieee_dir.is_dir() {
        return Ok(None);
    }
    let rd = fs::read_dir(&ieee_dir).map_err(|_| ())?;
    for ent in rd.flatten() {
        let phy_name = ent.file_name().to_string_lossy().into_owned();
        if sysfs_phy_path(root, &phy_name).as_deref() == Some(want_path) {
            if let Ok(idx_raw) = fs::read_to_string(ent.path().join("index")) {
                if let Ok(idx) = idx_raw.trim().parse::<u32>() {
                    return Ok(Some(idx));
                }
            }
            if let Some(idx) = phy_name.strip_prefix("phy").and_then(|s| s.parse::<u32>().ok()) {
                return Ok(Some(idx));
            }
        }
    }
    Err(())
}

fn resolve_mlo_link_id(
    iface: &Nl80211Interface,
    band: &str,
    dev_freq: Option<u32>,
) -> Result<Option<u8>, ()> {
    if iface.mlo_links.is_empty() {
        return Ok(match band.to_ascii_lowercase().as_str() {
            "2g" => Some(0),
            "5g" => Some(1),
            _ => None,
        });
    }
    let band_links: Vec<&ferro_netd::netlink::Nl80211MloLink> = iface
        .mlo_links
        .iter()
        .filter(|l| l.freq_mhz.is_some_and(|f| freq_matches_band(f, band)))
        .collect();
    if band_links.len() == 1 {
        return Ok(Some(band_links[0].link_id));
    }
    if band_links.len() > 1 {
        if let Some(df) = dev_freq {
            let exact: Vec<_> = band_links
                .iter()
                .copied()
                .filter(|l| l.freq_mhz == Some(df))
                .collect();
            if exact.len() == 1 {
                return Ok(Some(exact[0].link_id));
            }
        }
        return Err(());
    }
    Err(())
}

/// Resolve the live hostapd AP interface (and MLO link ID when MLO is active) for a `wifi-device`.
pub fn resolve_live_ap_target(
    pkg: &UciPackage,
    radio: &str,
    band: &str,
    nl_ifaces: &[Nl80211Interface],
) -> LiveApTarget {
    resolve_live_ap_target_in(None, pkg, radio, band, nl_ifaces)
}

pub fn resolve_live_ap_target_in(
    root: Option<&Path>,
    pkg: &UciPackage,
    radio: &str,
    band: &str,
    nl_ifaces: &[Nl80211Interface],
) -> LiveApTarget {
    let empty_target = || LiveApTarget {
        radio: radio.to_string(),
        ifname: String::new(),
        link_id: None,
        ifindex: 0,
    };
    let is_disabled = |s: &UciSection| matches!(s.get("disabled"), Some("1" | "true" | "yes" | "on"));
    let is_mlo = |s: &UciSection| matches!(s.get("mlo"), Some("1" | "true" | "yes" | "on"));

    let dev_sec = pkg.section_by_name(radio);
    let dev_wiphy = match dev_sec {
        Some(s) => match resolve_device_wiphy(root, s) {
            Ok(w) => w,
            Err(()) => return empty_target(),
        },
        None => None,
    };
    let dev_radio_idx = dev_sec
        .and_then(|s| s.get("radio"))
        .and_then(|v| v.trim().parse::<u32>().ok());
    let dev_channel = dev_sec
        .and_then(|s| s.get("channel"))
        .and_then(|v| v.trim().parse::<u16>().ok());
    let dev_freq = dev_channel.and_then(|ch| channel_to_freq_mhz(band, ch));
    let same_band_radios = pkg
        .sections_of_type("wifi-device")
        .into_iter()
        .filter(|d| d.get("band").is_some_and(|b| b.eq_ignore_ascii_case(band)))
        .count();

    // 1. Prefer an active MLO AP binding this radio (e.g. `zte_wifi7_mlo` / `zte-mld0`).
    let mlo_iface = pkg
        .sections_of_type("wifi-iface")
        .into_iter()
        .filter(|s| {
            !is_disabled(s)
                && s.get("mode") == Some("ap")
                && is_mlo(s)
                && sec_has_device(s, radio)
        })
        .max_by_key(|s| u8::from(s.get("network") == Some("lan")));
    if let Some(sec) = mlo_iface {
        if let Some(uci_ifname) = sec.get("ifname").map(str::trim).filter(|s| !s.is_empty()) {
            let nl_match = nl_ifaces.iter().find(|i| i.name == uci_ifname);
            let link_id = match nl_match {
                Some(iface) => match resolve_mlo_link_id(iface, band, dev_freq) {
                    Ok(id) => id,
                    Err(()) => return empty_target(),
                },
                None => match band.to_ascii_lowercase().as_str() {
                    "2g" => Some(0),
                    "5g" => Some(1),
                    _ => None,
                },
            };
            return LiveApTarget {
                radio: radio.to_string(),
                ifname: uci_ifname.to_string(),
                link_id,
                ifindex: nl_match.map(|i| i.ifindex).unwrap_or(0),
            };
        }

        // MLO section without explicit `ifname`: resolve strictly from nl80211 MLO APs.
        let mlo_ssid = sec.get("ssid");
        let mlo_cands: Vec<(&Nl80211Interface, Option<u8>)> = nl_ifaces
            .iter()
            .filter(|i| i.iftype == NL80211_IFTYPE_AP && !i.mlo_links.is_empty())
            .filter(|i| dev_wiphy.is_none_or_legacy(i.wiphy))
            .filter(|i| match (mlo_ssid, i.ssid.as_deref()) {
                (Some(us), Some(ns)) => us == ns,
                _ => true,
            })
            .filter_map(|i| {
                resolve_mlo_link_id(i, band, dev_freq)
                    .ok()
                    .map(|lid| (i, lid))
            })
            .collect();
        if mlo_cands.len() == 1 {
            let (iface, link_id) = mlo_cands[0];
            return LiveApTarget {
                radio: radio.to_string(),
                ifname: iface.name.clone(),
                link_id,
                ifindex: iface.ifindex,
            };
        }
        if nl_ifaces.is_empty() && sec.name() == Some("zte_wifi7_mlo") {
            return LiveApTarget {
                radio: radio.to_string(),
                ifname: "zte-mld0".to_string(),
                link_id: match band.to_ascii_lowercase().as_str() {
                    "2g" => Some(0),
                    "5g" => Some(1),
                    _ => None,
                },
                ifindex: 0,
            };
        }
        return empty_target();
    }

    // 2. Non-MLO AP iface bound to `radio`.
    let ap_secs: Vec<&UciSection> = pkg
        .sections_of_type("wifi-iface")
        .into_iter()
        .filter(|s| {
            !is_disabled(s)
                && s.get("mode") == Some("ap")
                && !is_mlo(s)
                && sec_has_device(s, radio)
        })
        .collect();
    let Some(ap_sec) = ap_secs
        .iter()
        .copied()
        .max_by_key(|s| u8::from(s.get("network") == Some("lan")))
    else {
        return empty_target();
    };

    let uci_ifname = ap_sec.get("ifname").map(str::trim).unwrap_or("");
    if !uci_ifname.is_empty() {
        let nl_match = nl_ifaces.iter().find(|i| i.name == uci_ifname);
        if let (Some(w), Some(iface)) = (dev_wiphy, nl_match) {
            if iface.wiphy != w {
                return empty_target();
            }
        }
        return LiveApTarget {
            radio: radio.to_string(),
            ifname: uci_ifname.to_string(),
            link_id: None,
            ifindex: nl_match.map(|i| i.ifindex).unwrap_or(0),
        };
    }

    // Without explicit `ifname`, resolve strictly by radio/PHY and link identity; reject ambiguous
    // band-only matches instead of blindly picking the first AP on the band.
    let ap_mac = ap_sec
        .get("macaddr")
        .map(str::trim)
        .filter(|s| !matches!(*s, "" | "auto" | "random"))
        .and_then(parse_mac);
    let ap_ssid = ap_sec.get("ssid");
    let any_multi_radio_name_on_wiphy = |w: u32| -> bool {
        nl_ifaces.iter().any(|i| {
            i.wiphy == w && parse_phy_subradio(&i.name).is_some_and(|(_, sr)| sr.is_some())
        })
    };

    let cands: Vec<&Nl80211Interface> = nl_ifaces
        .iter()
        .filter(|i| i.iftype == NL80211_IFTYPE_AP && i.mlo_links.is_empty())
        .filter(|i| i.freq_mhz.is_some_and(|f| freq_matches_band(f, band)))
        .filter(|i| match dev_wiphy {
            Some(w) => i.wiphy == w,
            None => true,
        })
        .filter(|i| match dev_radio_idx {
            Some(r_idx) => match parse_phy_subradio(&i.name) {
                Some((nw, Some(nr))) => nw == i.wiphy && nr == r_idx,
                Some((nw, None)) => nw == i.wiphy && !any_multi_radio_name_on_wiphy(i.wiphy),
                None => !any_multi_radio_name_on_wiphy(i.wiphy),
            },
            None => true,
        })
        .filter(|i| match ap_mac {
            Some(m) => i.mac == Some(m),
            None => true,
        })
        .filter(|i| match (ap_ssid, i.ssid.as_deref()) {
            (Some(us), Some(ns)) => us == ns,
            _ => true,
        })
        .collect();

    if cands.len() != 1 {
        return empty_target();
    }
    let iface = cands[0];

    let has_subradio_match = dev_radio_idx.is_some()
        && parse_phy_subradio(&iface.name)
            .is_some_and(|(nw, sr)| nw == iface.wiphy && sr == dev_radio_idx);
    let has_ssid_match = ap_ssid.is_some() && iface.ssid.as_deref() == ap_ssid;
    let has_identity = dev_wiphy.is_some() || ap_mac.is_some() || has_subradio_match || has_ssid_match;
    if same_band_radios > 1 && !has_identity {
        return empty_target();
    }
    let same_net_ap_count = ap_secs
        .iter()
        .filter(|s| s.get("network") == ap_sec.get("network"))
        .count();
    if same_net_ap_count > 1 && ap_mac.is_none() && iface.ssid.is_none() {
        return empty_target();
    }

    LiveApTarget {
        radio: radio.to_string(),
        ifname: iface.name.clone(),
        link_id: None,
        ifindex: iface.ifindex,
    }
}

trait OptMatchExt<T> {
    fn is_none_or_legacy(&self, v: T) -> bool;
}

impl OptMatchExt<u32> for Option<u32> {
    fn is_none_or_legacy(&self, v: u32) -> bool {
        match self {
            Some(x) => *x == v,
            None => true,
        }
    }
}

fn execute_live_hostapd_csa(
    d: &CsaDecision,
    target: &LiveApTarget,
    policy: &CsaPolicy,
) -> Result<(), String> {
    if target.ifname.is_empty() {
        return Err(format!("no live AP interface resolved for radio '{}'", d.radio));
    }
    let ubus_obj = target.ubus_object();
    let mode_flag = if d.htmode.starts_with("EHT") {
        Some("eht")
    } else if d.htmode.starts_with("HE") {
        Some("he")
    } else if d.htmode.starts_with("VHT") {
        Some("vht")
    } else {
        Some("ht")
    };

    // For hostapd ctrl_iface, MLD links use `<ifname>_link<N>` (distinct from ubus `.link<N>`).
    let mut errors = Vec::new();
    for ctrl_name in target.ctrl_iface_candidates() {
        match HapdCtrlClient::connect_ifname(&ctrl_name).and_then(|mut c| {
            c.chan_switch(
                policy.cs_count,
                d.target_freq_mhz,
                Some(d.width_mhz),
                Some(d.center_freq1_mhz),
                mode_flag,
            )
        }) {
            Ok(()) => return Ok(()),
            Err(e) => errors.push(format!("ctrl_iface({ctrl_name}): {e}")),
        }
    }

    match UbusClient::connect_default() {
        Ok(mut ubus) => {
            let mut args = vec![
                ("freq".into(), JsonValue::Uint(d.target_freq_mhz as u64)),
                ("bcn_count".into(), JsonValue::Uint(policy.cs_count as u64)),
                ("bandwidth".into(), JsonValue::Uint(d.width_mhz as u64)),
                ("center_freq1".into(), JsonValue::Uint(d.center_freq1_mhz as u64)),
            ];
            if d.htmode.starts_with("EHT") {
                args.push(("eht".into(), JsonValue::Bool(true)));
            } else if d.htmode.starts_with("HE") {
                args.push(("he".into(), JsonValue::Bool(true)));
            } else if d.htmode.starts_with("VHT") {
                args.push(("vht".into(), JsonValue::Bool(true)));
            } else {
                args.push(("ht".into(), JsonValue::Bool(true)));
            }
            match ubus.call(&ubus_obj, "switch_chan", &JsonValue::Object(args)) {
                Ok(_) => return Ok(()),
                Err(e) => errors.push(format!("ubus({ubus_obj}): {e}")),
            }
        }
        Err(e) => errors.push(format!("ubus connect: {e}")),
    }

    Err(format!(
        "live hostapd CSA failed for radio '{}': {}",
        d.radio,
        errors.join("; ")
    ))
}

fn preflight_live_target(target: &LiveApTarget) -> Result<(), String> {
    if target.ifname.is_empty() {
        return Err(format!("no live AP interface resolved for radio '{}'", target.radio));
    }
    let mut errors = Vec::new();
    for ctrl_name in target.ctrl_iface_candidates() {
        match HapdCtrlClient::connect_ifname(&ctrl_name).and_then(|mut c| c.status()) {
            Ok(_) => return Ok(()),
            Err(e) => errors.push(format!("ctrl_iface({ctrl_name}): {e}")),
        }
    }
    let ubus_obj = target.ubus_object();
    match UbusClient::connect_default()
        .and_then(|mut ubus| ubus.call(&ubus_obj, "get_status", &JsonValue::Object(Vec::new())))
    {
        Ok(_) => return Ok(()),
        Err(e) => errors.push(format!("ubus({ubus_obj}): {e}")),
    }
    Err(format!(
        "CSA preflight failed for radio '{}': {}",
        target.radio,
        errors.join("; ")
    ))
}

fn build_rollback_decision(d: &CsaDecision, orig_channel: u16, orig_freq: u32) -> CsaDecision {
    let cf1 = center_freq1_mhz(&d.band, orig_channel, d.width_mhz);
    CsaDecision {
        radio: d.radio.clone(),
        ifname: d.ifname.clone(),
        band: d.band.clone(),
        htmode: d.htmode.clone(),
        current_channel: d.target_channel,
        target_channel: orig_channel,
        target_freq_mhz: orig_freq,
        center_freq1_mhz: cf1,
        width_mhz: d.width_mhz,
        background_radar: d.background_radar,
        should_switch: true,
        reason: format!("rollback to original channel {orig_channel}"),
    }
}

/// Core testable CSA applier: validates wireless UCI guard rules AND preflights every switched
/// target FIRST, executes `live_switch_fn` on every switched decision when `live_csa == true`,
/// saves UCI ONLY after all live CSA switches succeed, and rolls back already-switched radios if
/// a later switch or UCI save fails.
pub fn apply_csa_plan_with<F>(
    root: &Path,
    decisions: &[CsaDecision],
    targets: &[LiveApTarget],
    policy: &CsaPolicy,
    live_csa: bool,
    mut live_switch_fn: F,
) -> Result<bool, String>
where
    F: FnMut(&CsaDecision, &LiveApTarget) -> Result<(), String>,
{
    let mut pkg =
        UciPackage::load(root, "wireless").map_err(|e| format!("load wireless failed: {e}"))?;
    let mut changed = false;

    // Preflight all target radios & original channels before mutating or switching any radio.
    let mut orig_channels: Vec<(usize, u16, u32)> = Vec::new();
    for (idx, d) in decisions.iter().enumerate() {
        if d.should_switch {
            if pkg.resolve_section(&d.radio).is_none() {
                return Err(format!("CSA preflight failed: unknown radio '{}'", d.radio));
            }
            if channel_to_freq_mhz(&d.band, d.target_channel).is_none() || d.target_freq_mhz == 0
            {
                return Err(format!(
                    "CSA preflight failed: invalid target channel {} on radio '{}'",
                    d.target_channel, d.radio
                ));
            }
            let orig_ch = if d.current_channel > 0 {
                d.current_channel
            } else {
                pkg.get(&d.radio, "channel")
                    .and_then(|c| c.parse::<u16>().ok())
                    .unwrap_or(0)
            };
            let Some(orig_freq) = channel_to_freq_mhz(&d.band, orig_ch) else {
                return Err(format!(
                    "CSA preflight failed: invalid original channel {} on radio '{}'",
                    orig_ch, d.radio
                ));
            };
            orig_channels.push((idx, orig_ch, orig_freq));
        }
    }

    for d in decisions {
        if d.should_switch {
            changed |= pkg.set(&d.radio, "channel", &d.target_channel.to_string());
        }
        if policy.country == "CN" && d.width_mhz >= 160 {
            changed |= pkg.set(&d.radio, "background_radar", "0");
        }
    }
    changed |= enforce_cn_160_background_radar(&mut pkg);

    let report = validate_wireless_uci_pkg(&pkg);
    if !report.ok {
        let msgs: Vec<String> = report
            .violations
            .iter()
            .map(|v| format!("[{}] {}", v.code, v.message))
            .collect();
        return Err(format!("CSA aborted by wireless guard: {}", msgs.join("; ")));
    }

    let mut switch_plan: Vec<(&CsaDecision, LiveApTarget, u16, u32)> = Vec::new();
    if live_csa {
        for &(idx, orig_ch, orig_freq) in &orig_channels {
            let d = &decisions[idx];
            let target = targets
                .iter()
                .find(|t| t.radio == d.radio)
                .cloned()
                .unwrap_or_else(|| LiveApTarget {
                    radio: d.radio.clone(),
                    ifname: d.ifname.clone(),
                    link_id: match d.band.to_ascii_lowercase().as_str() {
                        "5g" if d.ifname == "zte-mld0" => Some(1),
                        "2g" if d.ifname == "zte-mld0" => Some(0),
                        _ => None,
                    },
                    ifindex: 0,
                });
            if target.ifname.is_empty() {
                return Err(format!(
                    "CSA preflight failed: no live AP interface resolved for radio '{}'",
                    d.radio
                ));
            }
            switch_plan.push((d, target, orig_ch, orig_freq));
        }
    }

    let mut switched: Vec<(&CsaDecision, LiveApTarget, u16, u32)> = Vec::new();
    if live_csa {
        for (d, target, orig_ch, orig_freq) in switch_plan {
            if let Err(err) = live_switch_fn(d, &target) {
                let mut rb_errs = Vec::new();
                for (prev_d, prev_target, prev_orig_ch, prev_orig_freq) in switched.iter().rev() {
                    let rb_dec = build_rollback_decision(prev_d, *prev_orig_ch, *prev_orig_freq);
                    if let Err(rb_e) = live_switch_fn(&rb_dec, prev_target) {
                        rb_errs.push(format!("{}: {rb_e}", prev_d.radio));
                    }
                }
                return if rb_errs.is_empty() {
                    Err(err)
                } else {
                    Err(format!("{err}; rollback errors: {}", rb_errs.join("; ")))
                };
            }
            switched.push((d, target, orig_ch, orig_freq));
        }
    }

    if changed {
        if let Err(save_err) = pkg.save_if_dirty() {
            let mut rb_errs = Vec::new();
            for (prev_d, prev_target, prev_orig_ch, prev_orig_freq) in switched.iter().rev() {
                let rb_dec = build_rollback_decision(prev_d, *prev_orig_ch, *prev_orig_freq);
                if let Err(rb_e) = live_switch_fn(&rb_dec, prev_target) {
                    rb_errs.push(format!("{}: {rb_e}", prev_d.radio));
                }
            }
            return if rb_errs.is_empty() {
                Err(format!("save wireless failed (rolled back live radios): {save_err}"))
            } else {
                Err(format!(
                    "save wireless failed: {save_err}; rollback errors: {}",
                    rb_errs.join("; ")
                ))
            };
        }
    }

    Ok(changed)
}

/// Execute hitless `CHAN_SWITCH` / `ubus switch_chan` on live hostapd (when `live_csa && root == "/"`)
/// BEFORE saving UCI, enforcing `guard::validate_wireless_uci_pkg` & `background_radar=0`.
pub fn apply_csa_plan(
    root: &Path,
    decisions: &[CsaDecision],
    policy: &CsaPolicy,
    live_csa: bool,
) -> Result<bool, String> {
    let run_live = live_csa && root == Path::new("/");
    let targets: Vec<LiveApTarget> = if run_live {
        let pkg = UciPackage::load(root, "wireless")
            .map_err(|e| format!("load wireless failed: {e}"))?;
        let nl_ifaces = GenlSocket::open_nl80211()
            .and_then(|(mut sock, fam)| sock.dump_interfaces(fam))
            .unwrap_or_default();
        decisions
            .iter()
            .map(|d| resolve_live_ap_target_in(Some(root), &pkg, &d.radio, &d.band, &nl_ifaces))
            .collect()
    } else {
        Vec::new()
    };
    if run_live {
        for d in decisions {
            if d.should_switch {
                if let Some(tgt) = targets.iter().find(|t| t.radio == d.radio) {
                    preflight_live_target(tgt)?;
                }
            }
        }
    }
    apply_csa_plan_with(root, decisions, &targets, policy, run_live, |d, tgt| {
        execute_live_hostapd_csa(d, tgt, policy)
    })
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut apply = false;
    let mut json_out = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--apply" => apply = true,
            "--json" => json_out = true,
            "--root" => {
                if let Some(p) = args.get(i + 1) {
                    root = PathBuf::from(p);
                    i += 2;
                    continue;
                }
                eprintln!("optimize-channel: --root requires a path");
                return 2;
            }
            "-h" | "--help" => {
                println!("Usage: ferro-wifi-ctl optimize-channel [--apply] [--json] [--root <dir>]");
                return 0;
            }
            other => {
                eprintln!("optimize-channel: unknown argument '{other}'");
                return 2;
            }
        }
        i += 1;
    }

    let pkg = match UciPackage::load(&root, "wireless") {
        Ok(p) => p,
        Err(e) => {
            eprintln!("optimize-channel: failed to load wireless UCI: {e}");
            return 1;
        }
    };

    let mut nl_ctx = if root == Path::new("/") {
        GenlSocket::open_nl80211().ok()
    } else {
        None
    };
    let nl_ifaces = nl_ctx
        .as_mut()
        .and_then(|(sock, fam)| sock.dump_interfaces(*fam).ok())
        .unwrap_or_default();

    let mut decisions = Vec::new();
    let mut targets = Vec::new();
    let mut policy = CsaPolicy::default();
    for r in pkg.sections_of_type("wifi-device") {
        let Some(name) = r.name() else {
            continue;
        };
        let band = r.get("band").unwrap_or("2g").to_string();
        let country = r.get("country").unwrap_or("CN").to_string();
        policy.country = country;
        let htmode = r
            .get("htmode")
            .unwrap_or(if band == "5g" { "EHT160" } else { "HE20" })
            .to_string();
        let target = resolve_live_ap_target_in(Some(&root), &pkg, name, &band, &nl_ifaces);
        let cur_ch = r
            .get("channel")
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(if band == "5g" { 36 } else { 6 });
        let surveys: Vec<Nl80211Survey> = if target.ifindex > 0 {
            nl_ctx
                .as_mut()
                .and_then(|(sock, fam)| sock.dump_surveys(*fam, target.ifindex).ok())
                .unwrap_or_default()
                .into_iter()
                .filter(|s| freq_matches_band(s.freq_mhz, &band))
                .collect()
        } else {
            Vec::new()
        };
        let spec = RadioSpec {
            radio: name.to_string(),
            ifname: target.ifname.clone(),
            band,
            htmode,
            current_channel: cur_ch,
        };
        decisions.push(plan_channel_optimization(&spec, &surveys, &policy));
        targets.push(target);
    }

    let mut applied = false;
    let mut apply_err: Option<String> = None;
    let mut rc = 0;
    if apply {
        let live = root == Path::new("/");
        let preflight_ok = if live {
            let mut err = None;
            for d in &decisions {
                if d.should_switch {
                    if let Some(tgt) = targets.iter().find(|t| t.radio == d.radio) {
                        if let Err(e) = preflight_live_target(tgt) {
                            err = Some(e);
                            break;
                        }
                    }
                }
            }
            match err {
                Some(e) => {
                    eprintln!("optimize-channel: {e}");
                    apply_err = Some(e);
                    rc = 1;
                    false
                }
                None => true,
            }
        } else {
            true
        };
        if preflight_ok {
            match apply_csa_plan_with(
                &root,
                &decisions,
                &targets,
                &policy,
                live,
                |d, tgt| execute_live_hostapd_csa(d, tgt, &policy),
            ) {
                Ok(ch) => applied = ch,
                Err(e) => {
                    eprintln!("optimize-channel: {e}");
                    apply_err = Some(e);
                    rc = 1;
                }
            }
        }
    }

    if json_out {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("applied", applied);
        if let Some(ref e) = apply_err {
            w.kv_str("error", e);
        }
        w.key_arr("decisions");
        for d in &decisions {
            w.val_raw(&d.to_json());
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else if apply_err.is_none() {
        for d in &decisions {
            println!(
                "{} ({} {}): ch {} -> {} (switch={}, bg_radar={}, {})",
                d.radio,
                d.band,
                d.htmode,
                d.current_channel,
                d.target_channel,
                d.should_switch,
                d.background_radar,
                d.reason
            );
        }
    }
    rc
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn cn_eht160_prefers_non_dfs_primary_and_respects_hysteresis() {
        let policy = CsaPolicy::default();
        let radio = RadioSpec {
            radio: "radio1".into(),
            ifname: "phy0.1-ap0".into(),
            band: "5g".into(),
            htmode: "EHT160".into(),
            current_channel: 36,
        };

        // Mildly noisy ch 36 (busy=20%) vs clean ch 44 (busy=12%): delta=8 < hysteresis 12 -> stay on 36
        let mild = vec![
            Nl80211Survey {
                freq_mhz: 5180,
                busy_pct: Some(20),
                noise_dbm: Some(-95),
                ..Default::default()
            },
            Nl80211Survey {
                freq_mhz: 5220,
                busy_pct: Some(12),
                noise_dbm: Some(-95),
                ..Default::default()
            },
        ];
        let d1 = plan_channel_optimization(&radio, &mild, &policy);
        assert!(!d1.should_switch);
        assert_eq!(d1.target_channel, 36);
        assert_eq!(d1.background_radar, 0);

        // Heavily congested ch 36 (busy=65%) vs clean non-DFS ch 44 (busy=10%) and DFS ch 52 (busy=5%):
        // ch 44 score = 10, ch 52 score = 5 + 25(dfs) = 30 -> MUST pick non-DFS ch 44!
        let busy = vec![
            Nl80211Survey {
                freq_mhz: 5180,
                busy_pct: Some(65),
                noise_dbm: Some(-95),
                ..Default::default()
            },
            Nl80211Survey {
                freq_mhz: 5220,
                busy_pct: Some(10),
                noise_dbm: Some(-95),
                ..Default::default()
            },
            Nl80211Survey {
                freq_mhz: 5260,
                busy_pct: Some(5),
                noise_dbm: Some(-95),
                ..Default::default()
            },
        ];
        let d2 = plan_channel_optimization(&radio, &busy, &policy);
        assert!(d2.should_switch);
        assert_eq!(d2.target_channel, 44);
        assert_eq!(d2.center_freq1_mhz, 5250);
        assert_eq!(d2.background_radar, 0);
    }

    #[test]
    fn apply_csa_updates_uci_and_enforces_background_radar_zero() {
        let root = std::env::temp_dir().join(format!(
            "ferro-csa-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option country 'CN'
	option channel '36'
	option htmode 'EHT160'
	option background_radar '1'
"#,
        )
        .unwrap();

        let policy = CsaPolicy::default();
        let dec = CsaDecision {
            radio: "radio1".into(),
            ifname: "phy0.1-ap0".into(),
            band: "5g".into(),
            htmode: "EHT160".into(),
            current_channel: 36,
            target_channel: 44,
            target_freq_mhz: 5220,
            center_freq1_mhz: 5250,
            width_mhz: 160,
            background_radar: 0,
            should_switch: true,
            reason: "test".into(),
        };
        assert!(apply_csa_plan(&root, &[dec.clone()], &policy, false).unwrap());
        let pkg = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg.get("radio1", "channel"), Some("44"));
        assert_eq!(pkg.get("radio1", "background_radar"), Some("0"));
        assert!(validate_wireless_uci_pkg(&pkg).ok);

        // If hostapd switch fails in live mode, UCI MUST NOT be overwritten and Err is returned!
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel '6'
	option htmode 'EHT20'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option country 'CN'
	option channel '36'
	option htmode 'EHT160'
	option background_radar '0'

config wifi-iface 'zte_wifi7_mlo'
	option mode 'ap'
	option mlo '1'
	option ifname 'zte-mld0'
	list device 'radio0'
	list device 'radio1'
"#,
        )
        .unwrap();
        let pkg_mlo = UciPackage::load(&root, "wireless").unwrap();
        let nl_mlo = vec![Nl80211Interface {
            ifindex: 15,
            wiphy: 0,
            name: "zte-mld0".into(),
            iftype: NL80211_IFTYPE_AP,
            mlo_links: vec![
                ferro_netd::netlink::Nl80211MloLink {
                    link_id: 0,
                    freq_mhz: Some(2437),
                    ..Default::default()
                },
                ferro_netd::netlink::Nl80211MloLink {
                    link_id: 1,
                    freq_mhz: Some(5180),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        let resolved = resolve_live_ap_target(&pkg_mlo, "radio1", "5g", &nl_mlo);
        assert_eq!(resolved.ifname, "zte-mld0");
        assert_eq!(resolved.link_id, Some(1));
        assert_eq!(resolved.ubus_object(), "hostapd.zte-mld0.link1");
        assert_eq!(resolved.ifindex, 15);

        let err = apply_csa_plan_with(&root, &[dec], &[resolved], &policy, true, |_, _| {
            Err("hostapd switch rejected".into())
        })
        .unwrap_err();
        assert!(err.contains("rejected"));
        let pkg_after_fail = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg_after_fail.get("radio1", "channel"), Some("36"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn resolve_target_separates_ctrl_iface_and_ubus_and_rejects_ambiguous_band_match() {
        let root = std::env::temp_dir().join(format!(
            "ferro-csa-res-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();

        // 1. MLO target separates `_linkN` ctrl_iface from `.linkN` ubus object
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio0'
	option band '2g'
	option channel '6'

config wifi-device 'radio1'
	option band '5g'
	option channel '36'

config wifi-iface 'zte_wifi7_mlo'
	option mode 'ap'
	option mlo '1'
	option ifname 'zte-mld0'
	list device 'radio0'
	list device 'radio1'
"#,
        )
        .unwrap();
        let pkg_mlo = UciPackage::load(&root, "wireless").unwrap();
        let nl_mlo = vec![Nl80211Interface {
            ifindex: 15,
            wiphy: 0,
            name: "zte-mld0".into(),
            iftype: NL80211_IFTYPE_AP,
            mlo_links: vec![
                ferro_netd::netlink::Nl80211MloLink {
                    link_id: 0,
                    freq_mhz: Some(2437),
                    ..Default::default()
                },
                ferro_netd::netlink::Nl80211MloLink {
                    link_id: 1,
                    freq_mhz: Some(5180),
                    ..Default::default()
                },
            ],
            ..Default::default()
        }];
        let t2 = resolve_live_ap_target(&pkg_mlo, "radio0", "2g", &nl_mlo);
        assert_eq!(t2.ctrl_iface_name(), "zte-mld0_link0");
        assert_eq!(t2.ctrl_iface_candidates(), vec!["zte-mld0_link0", "zte-mld0"]);
        assert_eq!(t2.ubus_object(), "hostapd.zte-mld0");

        let t5 = resolve_live_ap_target(&pkg_mlo, "radio1", "5g", &nl_mlo);
        assert_eq!(t5.ctrl_iface_name(), "zte-mld0_link1");
        assert_eq!(t5.ctrl_iface_candidates(), vec!["zte-mld0_link1"]);
        assert_eq!(t5.ubus_object(), "hostapd.zte-mld0.link1");

        // 2. Without explicit ifname: reject ambiguous band-only matches & wrong-PHY matches;
        //    resolve strictly by PHY/radio sub-index when unambiguous.
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio1'
	option band '5g'
	option phy 'phy1'
	option radio '1'
	option channel '36'

config wifi-iface 'default_radio1'
	option device 'radio1'
	option mode 'ap'
	option network 'lan'
	option ssid 'Home5G'
"#,
        )
        .unwrap();
        let pkg_nonmlo = UciPackage::load(&root, "wireless").unwrap();

        // Wrong PHY on 5g band must NOT match radio1 (phy1)
        let nl_wrong_phy = vec![Nl80211Interface {
            ifindex: 10,
            wiphy: 0,
            name: "phy0.1-ap0".into(),
            iftype: NL80211_IFTYPE_AP,
            freq_mhz: Some(5180),
            ..Default::default()
        }];
        assert!(resolve_live_ap_target(&pkg_nonmlo, "radio1", "5g", &nl_wrong_phy).ifname.is_empty());

        // Multiple APs on same radio/band with no SSID disambiguation -> ambiguous -> rejected
        let nl_ambig = vec![
            Nl80211Interface {
                ifindex: 11,
                wiphy: 1,
                name: "phy1.1-ap0".into(),
                iftype: NL80211_IFTYPE_AP,
                freq_mhz: Some(5180),
                ..Default::default()
            },
            Nl80211Interface {
                ifindex: 12,
                wiphy: 1,
                name: "phy1.1-ap1".into(),
                iftype: NL80211_IFTYPE_AP,
                freq_mhz: Some(5180),
                ..Default::default()
            },
        ];
        assert!(resolve_live_ap_target(&pkg_nonmlo, "radio1", "5g", &nl_ambig).ifname.is_empty());

        // Unambiguous PHY + radio sub-index + SSID resolves strictly
        let nl_exact = vec![
            Nl80211Interface {
                ifindex: 10,
                wiphy: 1,
                name: "phy1.0-ap0".into(),
                iftype: NL80211_IFTYPE_AP,
                freq_mhz: Some(5180),
                ..Default::default()
            },
            Nl80211Interface {
                ifindex: 11,
                wiphy: 1,
                name: "phy1.1-ap0".into(),
                iftype: NL80211_IFTYPE_AP,
                freq_mhz: Some(5180),
                ssid: Some("Home5G".into()),
                ..Default::default()
            },
        ];
        let ok = resolve_live_ap_target(&pkg_nonmlo, "radio1", "5g", &nl_exact);
        assert_eq!(ok.ifname, "phy1.1-ap0");
        assert_eq!(ok.ifindex, 11);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn multi_radio_csa_preflights_and_rolls_back_on_later_switch_or_save_failure() {
        use std::os::unix::fs::PermissionsExt;

        let root = std::env::temp_dir().join(format!(
            "ferro-csa-rb-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel '6'
	option htmode 'HE20'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option country 'CN'
	option channel '36'
	option htmode 'EHT160'
	option background_radar '0'
"#,
        )
        .unwrap();

        let policy = CsaPolicy::default();
        let d0 = CsaDecision {
            radio: "radio0".into(),
            ifname: "phy0.0-ap0".into(),
            band: "2g".into(),
            htmode: "HE20".into(),
            current_channel: 6,
            target_channel: 11,
            target_freq_mhz: 2462,
            center_freq1_mhz: 2462,
            width_mhz: 20,
            background_radar: 0,
            should_switch: true,
            reason: "test-2g".into(),
        };
        let d1 = CsaDecision {
            radio: "radio1".into(),
            ifname: "phy0.1-ap0".into(),
            band: "5g".into(),
            htmode: "EHT160".into(),
            current_channel: 36,
            target_channel: 44,
            target_freq_mhz: 5220,
            center_freq1_mhz: 5250,
            width_mhz: 160,
            background_radar: 0,
            should_switch: true,
            reason: "test-5g".into(),
        };
        let t0 = LiveApTarget {
            radio: "radio0".into(),
            ifname: "phy0.0-ap0".into(),
            link_id: None,
            ifindex: 10,
        };
        let t1 = LiveApTarget {
            radio: "radio1".into(),
            ifname: "phy0.1-ap0".into(),
            link_id: None,
            ifindex: 11,
        };

        // 1. Preflight rejects unresolved target BEFORE switching radio0
        let unresolved_t1 = LiveApTarget {
            radio: "radio1".into(),
            ifname: String::new(),
            link_id: None,
            ifindex: 0,
        };
        let mut calls_preflight = Vec::new();
        let err_pre = apply_csa_plan_with(
            &root,
            &[d0.clone(), d1.clone()],
            &[t0.clone(), unresolved_t1],
            &policy,
            true,
            |d, _| {
                calls_preflight.push((d.radio.clone(), d.target_channel));
                Ok(())
            },
        )
        .unwrap_err();
        assert!(err_pre.contains("preflight"));
        assert!(calls_preflight.is_empty(), "preflight must abort before touching radio0");

        // 2. If second radio live switch fails, already-switched radio0 MUST roll back to channel 6
        let mut calls_rb = Vec::new();
        let err_mid = apply_csa_plan_with(
            &root,
            &[d0.clone(), d1.clone()],
            &[t0.clone(), t1.clone()],
            &policy,
            true,
            |d, _| {
                calls_rb.push((d.radio.clone(), d.target_channel, d.target_freq_mhz));
                if d.radio == "radio1" {
                    Err("radio1 CSA rejected".into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap_err();
        assert!(err_mid.contains("radio1 CSA rejected"));
        assert_eq!(
            calls_rb,
            vec![
                ("radio0".into(), 11, 2462),
                ("radio1".into(), 44, 5220),
                ("radio0".into(), 6, 2437),
            ]
        );
        let pkg1 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg1.get("radio0", "channel"), Some("6"));
        assert_eq!(pkg1.get("radio1", "channel"), Some("36"));

        // 3. If UCI save fails after both live switches succeed, BOTH radios roll back in reverse order
        let cfg_dir = root.join("etc/config");
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let mut calls_save_fail = Vec::new();
        let err_save = apply_csa_plan_with(
            &root,
            &[d0, d1],
            &[t0, t1],
            &policy,
            true,
            |d, _| {
                calls_save_fail.push((d.radio.clone(), d.target_channel, d.target_freq_mhz));
                Ok(())
            },
        )
        .unwrap_err();
        fs::set_permissions(&cfg_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(err_save.contains("save wireless failed"), "{err_save}");
        assert_eq!(
            calls_save_fail,
            vec![
                ("radio0".into(), 11, 2462),
                ("radio1".into(), 44, 5220),
                ("radio1".into(), 36, 5180),
                ("radio0".into(), 6, 2437),
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }
}
