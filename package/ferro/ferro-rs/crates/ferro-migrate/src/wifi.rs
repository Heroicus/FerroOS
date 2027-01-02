// SPDX-License-Identifier: GPL-2.0-only
//! Wi-Fi migration steps `S12`, `S13`, `S14` (replacing `96-g100s-wifi-mesh` with zero
//! boot-loop and strict one-shot U-APSD semantics).

use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::json;
use ferro_common::sha256::Sha256;
use ferro_common::uci::{format_uci_value, UciPackage, UciSection};

use crate::early::patch_mt7996e_mru;
use crate::env::{is_truthy, run_quiet, Env};

const MU_EDCA_KEYS: [&str; 16] = [
    "he_mu_edca_ac_vo_aifsn",
    "he_mu_edca_ac_vo_ecwmin",
    "he_mu_edca_ac_vo_ecwmax",
    "he_mu_edca_ac_vo_timer",
    "he_mu_edca_ac_vi_aifsn",
    "he_mu_edca_ac_vi_ecwmin",
    "he_mu_edca_ac_vi_ecwmax",
    "he_mu_edca_ac_vi_timer",
    "he_mu_edca_ac_be_aifsn",
    "he_mu_edca_ac_be_ecwmin",
    "he_mu_edca_ac_be_ecwmax",
    "he_mu_edca_ac_be_timer",
    "he_mu_edca_ac_bk_aifsn",
    "he_mu_edca_ac_bk_ecwmin",
    "he_mu_edca_ac_bk_ecwmax",
    "he_mu_edca_ac_bk_timer",
];

fn sys_opt(env: &Env, key: &str) -> Option<String> {
    env.load_uci("system")
        .ok()
        .and_then(|s| s.get("@system[0]", key).map(str::to_string))
}

fn has_committed_wifi_device(env: &Env) -> bool {
    let wpath = env.path("/etc/config/wireless");
    if fs::metadata(&wpath).map(|m| m.len() == 0).unwrap_or(true) {
        return false;
    }
    if fs::metadata(env.path("/tmp/.uci/wireless"))
        .map(|m| m.len() > 0)
        .unwrap_or(false)
    {
        return false;
    }
    if fs::metadata(env.path("/var/run/uci/wireless"))
        .map(|m| m.len() > 0)
        .unwrap_or(false)
    {
        return false;
    }
    env.load_uci("wireless")
        .ok()
        .is_some_and(|w| !w.sections_of_type("wifi-device").is_empty())
}

fn wifi_detect_running(env: &Env) -> bool {
    let Ok(entries) = fs::read_dir(env.path("/proc")) else {
        return false;
    };
    for ent in entries.flatten() {
        let fname = ent.file_name();
        let Some(name) = fname.to_str() else { continue };
        if !name.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(bytes) = fs::read(ent.path().join("cmdline")) else {
            continue;
        };
        let cmdline = String::from_utf8_lossy(&bytes);
        if cmdline.contains("wifi-detect.uc") || cmdline.contains("mac80211.uc") {
            return true;
        }
    }
    false
}

fn wait_for_wireless_if_live(env: &Env) {
    if !env.is_live || !env.has_ieee80211_phy() || has_committed_wifi_device(env) {
        return;
    }
    for _ in 0..5 {
        if has_committed_wifi_device(env) {
            return;
        }
        thread::sleep(Duration::from_secs(1));
    }
    let has_any = env
        .load_uci("wireless")
        .ok()
        .is_some_and(|w| !w.sections_of_type("wifi-device").is_empty());
    if !has_any
        && !wifi_detect_running(env)
        && env.is_executable("/sbin/wifi")
        && env.exists("/etc/board.json")
    {
        let _ = run_quiet("/sbin/wifi", &["config"]);
    }
}

fn wifi_device_band(sec: &UciSection) -> Option<&'static str> {
    if let Some(band) = sec.get("band") {
        match band {
            "5g" | "5G" => return Some("5g"),
            "2g" | "2G" => return Some("2g"),
            "6g" | "6G" => return Some("6g"),
            _ => {}
        }
    }
    if let Some(hw) = sec.get("hwmode") {
        match hw {
            "11a" => return Some("5g"),
            "11g" | "11b" => return Some("2g"),
            _ => {}
        }
    }
    if let Some(ch) = sec.get("channel").and_then(|s| s.parse::<u32>().ok()) {
        if (1..=14).contains(&ch) {
            return Some("2g");
        }
        if ch >= 36 {
            return Some("5g");
        }
    }
    None
}

fn wireless_is_factory_untouched(w: &UciPackage) -> bool {
    let devs = w.sections_of_type("wifi-device");
    let ifaces = w.sections_of_type("wifi-iface");
    if devs.is_empty() || ifaces.is_empty() {
        return false;
    }
    if !w.sections_of_type("wifi-vlan").is_empty() || !w.sections_of_type("wifi-station").is_empty()
    {
        return false;
    }

    for dev in &devs {
        let seeded = dev.get("zte_defaults_seeded") == Some("1");
        let country = dev.get("country").unwrap_or("");
        let disabled = dev.get("disabled").unwrap_or("");
        if seeded {
            if !country.is_empty() && country != "CN" {
                return false;
            }
            if !disabled.is_empty() && disabled != "0" {
                return false;
            }
        } else {
            if !country.is_empty() || !disabled.is_empty() {
                return false;
            }
        }
    }

    for iface in &ifaces {
        let Some(name) = iface.name() else {
            return false;
        };
        if !name.starts_with("default_radio") {
            return false;
        }
        if iface.get("disabled") != Some("1") {
            return false;
        }
        let ssid = iface.get("ssid").unwrap_or("");
        if !ssid.is_empty() && ssid != "OpenWrt" {
            return false;
        }
        if iface.get("key").is_some_and(|k| !k.is_empty()) {
            return false;
        }
        let enc = iface.get("encryption").unwrap_or("");
        if !matches!(enc, "" | "none" | "owe") {
            return false;
        }
        if iface.get("mode") != Some("ap") {
            return false;
        }
        let mlo = iface.get("mlo").unwrap_or("");
        if !mlo.is_empty() && mlo != "0" {
            return false;
        }
        if iface.get("mesh_id").is_some_and(|m| !m.is_empty()) {
            return false;
        }
    }

    true
}

fn factory_eht160(env: &Env, w: &UciPackage, dev_name: &str) -> bool {
    let Some(dev) = w.section_by_name(dev_name) else {
        return false;
    };
    if dev.get("type") != Some("mac80211")
        || dev.get("band") != Some("5g")
        || dev.get("htmode") != Some("EHT80")
    {
        return false;
    }
    let ch = dev.get("channel").unwrap_or("");
    if !matches!(ch, "36" | "40" | "44" | "48" | "52" | "56" | "60" | "64") {
        return false;
    }
    let def_name = format!("default_{dev_name}");
    let Some(def_iface) = w.section_by_name(&def_name) else {
        return false;
    };
    if def_iface.get("device") != Some(dev_name) || def_iface.get("disabled") != Some("1") {
        return false;
    }
    let Some(dev_path) = dev.get("path").filter(|s| !s.is_empty()) else {
        return false;
    };
    let Some(board) = env.read_board_json() else {
        return false;
    };
    let Some(wlan_entries) = board.get_obj("wlan") else {
        return false;
    };
    // Match exact single-PHY capability check from 96-g100s-wifi-mesh
    if wlan_entries.len() != 1 {
        return false;
    }
    let (_, phy_obj) = &wlan_entries[0];
    if phy_obj.get_str("path") != Some(dev_path) {
        return false;
    }
    phy_obj
        .get("info")
        .and_then(|i| i.get("bands"))
        .and_then(|b| b.get("5G"))
        .and_then(|b5| b5.get_array("modes"))
        .is_some_and(|modes| modes.iter().any(|m| m.as_str() == Some("EHT160")))
}

/// Balanced default 5 GHz TX power (dBm) for passively-cooled MT7993 ONUs
/// (G100S / G100P) when operating on high-ceiling channels (e.g. UNII-3 ch149..165,
/// regdb 30–36 dBm -> hardware 28 dBm ≈ 630 mW). Running at 24 dBm (≈ 250 mW)
/// cuts die temperature rise by ~5–12 °C while preserving indoor coverage; users
/// can still explicitly pick 28 dBm (full wall-penetration power) or `auto`.
pub(crate) const BALANCED_5G_TXPOWER_DBM: &str = "24";
const BALANCED_5G_TXPOWER_NUM: u32 = 24;

/// Fresh-install baseline uses the UNII-3 80 MHz primary only when that block is
/// open without DFS/CAC. Keep this list aligned with ferro-apid's high-power policy.
fn prefers_unii3_80(country: &str) -> bool {
    matches!(
        country.trim().to_ascii_uppercase().as_str(),
        "CN" | "HK" | "US" | "AU" | "SG" | "TW"
    )
}

fn is_txpower_unset_or_auto(raw: Option<&str>) -> bool {
    match raw.map(str::trim) {
        None | Some("") => true,
        Some(v) => v.eq_ignore_ascii_case("auto"),
    }
}

/// Real-world MT7993 + `wireless-regdb` maximum 5 GHz TX power (dBm), aligned
/// with `ferro-apid`'s `max_txpower_dbm("5g", ...)` so balanced 24 dBm is ONLY
/// applied when the active country/channel/htmode legally allows > 24 dBm
/// (never exceeding e.g. CN ch36 23 dBm or CN 160 MHz 20 dBm).
fn max_5g_txpower_dbm(country: &str, channel: &str, htmode: &str) -> u32 {
    const HW_CAP_5G: u32 = 28;
    let cc = country.trim().to_ascii_uppercase();
    let is_160 = htmode.trim().to_ascii_uppercase().ends_with("160");
    let Ok(ch) = channel.trim().parse::<u32>() else {
        return 20;
    };
    let sub_cap = |c: u32| -> u32 {
        match cc.as_str() {
            "CN" => match c {
                36..=48 => 23,
                52..=64 => 20,
                149..=165 => 33,
                _ => 20,
            },
            "HK" => match c {
                36..=64 => 23,
                100..=144 => 27,
                149..=165 => 36,
                _ => 23,
            },
            "US" => match c {
                36..=48 => 23,
                52..=144 => 24,
                149..=165 => 30,
                _ => 23,
            },
            "JP" => match c {
                36..=64 => 20,
                100..=144 => 23,
                _ => 20,
            },
            "DE" => match c {
                36..=48 => 23,
                52..=64 => 20,
                100..=140 => 27,
                149..=165 => 14,
                _ => 20,
            },
            "GB" => match c {
                36..=48 => 23,
                52..=64 => 20,
                100..=144 => 27,
                149..=165 => 23,
                _ => 20,
            },
            "SG" => match c {
                36..=48 => 23,
                52..=64 => 20,
                100..=144 => 27,
                149..=165 => 30,
                _ => 20,
            },
            "TW" => match c {
                36..=144 => 23,
                149..=165 => 30,
                _ => 23,
            },
            "AU" => match c {
                36..=48 => 23,
                52..=64 => 20,
                100..=144 => 27,
                149..=165 => 36,
                _ => 20,
            },
            "PA" => match c {
                36..=48 | 149..=165 => 36,
                52..=140 => 30,
                _ => 30,
            },
            "BO" => 30,
            _ => 20,
        }
    };
    let reg_cap = if is_160 && (36..=64).contains(&ch) {
        sub_cap(36).min(sub_cap(52))
    } else {
        sub_cap(ch)
    };
    HW_CAP_5G.min(reg_cap)
}

fn passive_5g_needs_balanced_txpower(country: &str, channel: &str, htmode: &str) -> bool {
    max_5g_txpower_dbm(country, channel, htmode) > BALANCED_5G_TXPOWER_NUM
}

fn apply_usteer_rom_defaults(env: &Env) {
    if !env.exists("/etc/config/usteer")
        || !env.exists("/rom/etc/config/usteer")
        || !env.files_identical("/etc/config/usteer", "/rom/etc/config/usteer")
    {
        return;
    }
    if fs::metadata(env.path("/tmp/.uci/usteer"))
        .map(|m| m.len() > 0)
        .unwrap_or(false)
        || fs::metadata(env.path("/var/run/uci/usteer"))
            .map(|m| m.len() > 0)
            .unwrap_or(false)
    {
        return;
    }
    let Ok(mut u) = env.load_uci("usteer") else {
        return;
    };
    if u.resolve_section("@usteer[0]").is_none() {
        return;
    }
    const DEFAULTS: &[(&str, &str)] = &[
        ("enabled", "1"),
        ("network", "lan"),
        ("syslog", "1"),
        ("debug_level", "1"),
        ("local_mode", "0"),
        ("ipv6", "0"),
        ("assoc_steering", "0"),
        ("probe_steering", "0"),
        ("min_connect_snr", "0"),
        ("min_snr", "0"),
        ("roam_scan_snr", "0"),
        ("roam_trigger_snr", "0"),
        ("load_kick_enabled", "0"),
        ("load_balancing_threshold", "0"),
        ("band_steering_interval", "120000"),
        ("band_steering_min_snr", "-60"),
    ];
    for &(k, v) in DEFAULTS {
        u.set("@usteer[0]", k, v);
    }
    let _ = u.save_if_dirty();
}

/// S12 — `wifi_mru_and_fresh_baseline`:
/// Patches `mt7996e zte_mru=1` (ONLY on MT7996/MT7993 boards), applies passive usteer ROM
/// defaults if untouched, and sets fresh-only `FerroOS` open Wi-Fi + `CN` + 802.11k/v.
/// An 80 MHz-class radio in CN/HK/US/TW/AU/SG stays EHT80 on preferred primary 149
/// (Apple AWDL social channel); existing/factory 160 MHz remains on the 36/44 family.
/// If no Wi-Fi PHY is present, skips cleanly without boot-looping!
pub fn step_s12_wifi_mru_and_fresh_baseline(env: &Env, is_upgrade: bool) -> Result<(), String> {
    if !env.is_ferro_onu_board() || env.is_wired_only_taurus_board() {
        return Ok(());
    }

    if env.has_mt7996_wifi7() && sys_opt(env, "g100s_mt7996e_mru_init").as_deref() != Some("1") {
        patch_mt7996e_mru(env)?;
    }

    let mesh_init_done = sys_opt(env, "g100s_wifi_mesh_init").as_deref() == Some("1");
    if !mesh_init_done {
        apply_usteer_rom_defaults(env);
    }

    if !env.has_ieee80211_phy() {
        // Zero boot-loop when no Wi-Fi PHY is probed!
        return Ok(());
    }

    wait_for_wireless_if_live(env);

    if is_upgrade || mesh_init_done {
        return Ok(());
    }

    if !has_committed_wifi_device(env) {
        return Err(
            "S12 deferred: IEEE80211 PHY present but /etc/config/wireless not yet committed"
                .to_string(),
        );
    }

    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("S12 load wireless failed: {e}"))?;
    if !wireless_is_factory_untouched(&w) {
        return Ok(());
    }

    let dev_names: Vec<String> = w
        .sections_of_type("wifi-device")
        .iter()
        .filter_map(|s| s.name().map(str::to_string))
        .collect();
    let iface_names: Vec<String> = w
        .sections_of_type("wifi-iface")
        .iter()
        .filter_map(|s| s.name().map(str::to_string))
        .collect();

    for dev in &dev_names {
        if w.get(dev, "country").map(str::is_empty).unwrap_or(true) {
            w.set(dev, "country", "CN");
        }
        let country = w.get(dev, "country").unwrap_or("").to_string();
        let band = w.section_by_name(dev).and_then(wifi_device_band);
        let ht = w.get(dev, "htmode").unwrap_or("").to_ascii_uppercase();
        let prefer_awdl_80 = env.has_mt7996_wifi7()
            && band == Some("5g")
            && prefers_unii3_80(&country)
            && !ht.ends_with("160")
            && ht.ends_with("80");
        if (env.has_mt7996_wifi7() || env.is_g7715v5())
            && !prefer_awdl_80
            && factory_eht160(env, &w, dev)
        {
            w.set(dev, "htmode", "EHT160");
        }
        if prefer_awdl_80 {
            w.set(dev, "channel", "149");
        }
        let final_ch = w.get(dev, "channel").unwrap_or("").to_string();
        let final_ht = w.get(dev, "htmode").unwrap_or("").to_string();
        if env.has_mt7996_wifi7()
            && band == Some("5g")
            && is_txpower_unset_or_auto(w.get(dev, "txpower"))
            && passive_5g_needs_balanced_txpower(&country, &final_ch, &final_ht)
        {
            w.set(dev, "txpower", BALANCED_5G_TXPOWER_DBM);
        }
    }

    for iface in &iface_names {
        let dev = w.get(iface, "device").unwrap_or("").to_string();
        let band = w.section_by_name(&dev).and_then(wifi_device_band);
        if band != Some("6g") {
            w.set(iface, "ssid", "FerroOS");
            w.set(iface, "encryption", "none");
            w.set(iface, "disabled", "0");
        }
        if w.get(iface, "ieee80211k")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            w.set(iface, "ieee80211k", "1");
        }
        if w.get(iface, "bss_transition")
            .map(str::is_empty)
            .unwrap_or(true)
        {
            w.set(iface, "bss_transition", "1");
        }
    }

    w.save_if_dirty()
        .map_err(|e| format!("S12 commit wireless failed: {e}"))?;
    Ok(())
}

fn mu_edca_matches_legacy_preset(sec: &UciSection) -> bool {
    let mut sig = String::new();
    for k in MU_EDCA_KEYS {
        if let Some(v) = sec.get(k) {
            sig.push_str(v);
        }
        sig.push('/');
    }
    matches!(
        sig.as_str(),
        // S13 v2.1.3..v6.0.1 preset
        "2/3/4/2/3/4/5/2/3/4/7/2/15/6/9/8/"
            // Earlier FerroOS / OpenWrt presets
            | "5/5/7/8/5/5/7/8/8/4/10/8/15/5/10/8/"
            | "5/5/7/255/5/5/7/255/8/9/10/255/15/9/10/255/"
            | "2/3/4/4/3/4/5/4/6/5/7/8/15/6/9/8/"
    )
}

enum LegacyHostapdOpt {
    Keep,
    Twt(&'static str),
    Strip,
}

fn classify_legacy_hostapd_opt(raw: &str) -> LegacyHostapdOpt {
    let clean = raw.trim().trim_matches(['\'', '"']).trim();
    let Some((k, v)) = clean.split_once('=') else {
        return LegacyHostapdOpt::Keep;
    };
    match k.trim() {
        "he_twt_responder" => match v.trim() {
            "0" => LegacyHostapdOpt::Twt("0"),
            "1" => LegacyHostapdOpt::Twt("1"),
            _ => LegacyHostapdOpt::Keep,
        },
        "he_mu_beamformer" | "eht_mu_beamformer" | "eht_oper_chwidth" => LegacyHostapdOpt::Strip,
        _ => LegacyHostapdOpt::Keep,
    }
}

/// Migrate one MT7993 (`mt7996e`) `wifi-device` radio section to canonical UCI hygiene:
/// - Strips redundant `'he_twt_responder=0|1'` and legacy `'he_mu_beamformer=...'`,
///   `'eht_mu_beamformer=...'`, `'eht_oper_chwidth=...'` entries from `hostapd_options`
///   (`list` or legacy `option`) while preserving any unrelated raw hostapd options;
/// - Sets canonical `option he_twt_responder` (`'1'` OEM-aligned default, or extracted legacy value);
/// - Aligns VHT/HE/EHT MU-Beamformer flags (`mu_beamformer='0'`, `he_mu_beamformer='0'`,
///   `eht_mu_beamformer='0'`) with G100S OEM `MuMimoDlEnable=0` (`zte_oem_mu_mimo=0`).
fn migrate_radio_twt_and_mu_bf(w: &mut UciPackage, dev: &str) -> bool {
    let mut changed = false;

    let (kept_opts, extracted_twt, had_stripped_raw) = match w.resolve_section(dev) {
        Some(idx) => {
            let sec = &w.sections()[idx];
            let mut kept: Vec<String> = Vec::new();
            let mut twt_val: Option<&'static str> = None;
            let mut stripped = false;
            let mut process_item = |tok: &str| match classify_legacy_hostapd_opt(tok) {
                LegacyHostapdOpt::Twt(v) => {
                    twt_val = Some(v);
                    stripped = true;
                }
                LegacyHostapdOpt::Strip => {
                    stripped = true;
                }
                LegacyHostapdOpt::Keep => {
                    kept.push(tok.to_string());
                }
            };
            if let Some(scalar) = sec.get("hostapd_options") {
                for tok in scalar.split_whitespace() {
                    process_item(tok);
                }
            }
            for item in sec.get_list("hostapd_options") {
                process_item(item);
            }
            (kept, twt_val, stripped)
        }
        None => return false,
    };

    if had_stripped_raw {
        if kept_opts.is_empty() {
            changed |= w.delete_option(dev, "hostapd_options");
        } else {
            let refs: Vec<&str> = kept_opts.iter().map(String::as_str).collect();
            changed |= w.set_list(dev, "hostapd_options", &refs);
        }
    }

    if w.get(dev, "he_twt_responder")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        let target = extracted_twt.unwrap_or("1");
        changed |= w.set(dev, "he_twt_responder", target);
    }

    for key in ["mu_beamformer", "he_mu_beamformer", "eht_mu_beamformer"] {
        if w.get(dev, key) != Some("0") {
            changed |= w.set(dev, key, "0");
        }
    }

    changed
}

fn align_mt7993_radio_hygiene_bands(
    w: &mut UciPackage,
    migrate_2g: bool,
    migrate_5g: bool,
) -> bool {
    let (devs_2g, devs_5g) = collect_radio_bands(w);
    let mut dev_specs = Vec::new();
    if migrate_2g {
        dev_specs.extend(devs_2g);
    }
    if migrate_5g {
        dev_specs.extend(devs_5g);
    }
    let mut changed = false;
    for spec in dev_specs {
        changed |= migrate_radio_twt_and_mu_bf(w, &spec);
    }
    changed
}

fn peer_dtim_conflicts_with_one(sec: &UciSection) -> bool {
    sec.get("dtim_period")
        .is_some_and(|v| !v.is_empty() && v != "1")
}

fn peer_uapsd_conflicts_with_one(sec: &UciSection) -> bool {
    for opt in ["uapsd", "uapsd_advertisement_enabled"] {
        if let Some(v) = sec.get(opt) {
            if !matches!(v, "" | "1" | "on" | "true" | "yes") {
                return true;
            }
        }
    }
    false
}

/// Collect section specs (`name` or `@wifi-device[idx]`) for all `wifi-device` sections by band.
fn collect_radio_bands(w: &UciPackage) -> (Vec<String>, Vec<String>) {
    let mut devs_2g = Vec::new();
    let mut devs_5g = Vec::new();
    for (idx, sec) in w.sections_of_type("wifi-device").iter().enumerate() {
        let spec = sec
            .name()
            .map(str::to_string)
            .unwrap_or_else(|| format!("@wifi-device[{idx}]"));
        match wifi_device_band(sec) {
            Some("2g") => devs_2g.push(spec),
            Some("5g") => devs_5g.push(spec),
            _ => {}
        }
    }
    (devs_2g, devs_5g)
}

fn collect_iface_specs(w: &UciPackage) -> Vec<String> {
    w.sections_of_type("wifi-iface")
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            s.name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("@wifi-iface[{idx}]"))
        })
        .collect()
}

fn is_single_band_5g_ap(w: &UciPackage, spec: &str, devs_5g: &[String]) -> bool {
    if spec == "zte_wifi7_mlo" {
        return false;
    }
    let mode = w.get(spec, "mode").unwrap_or("");
    if !mode.is_empty() && mode != "ap" {
        return false;
    }
    if is_truthy(w.get(spec, "mlo")) {
        return false;
    }
    let dev_list = w.get_list(spec, "device");
    if dev_list.len() > 1 {
        return false;
    }
    let dev_str = if dev_list.len() == 1 {
        dev_list[0]
    } else {
        w.get(spec, "device").unwrap_or("")
    };
    if dev_str.contains(char::is_whitespace) || dev_str.is_empty() {
        return false;
    }
    devs_5g.iter().any(|d| d == dev_str)
}

fn has_2g_peer_conflicts(
    w: &UciPackage,
    iface_spec: &str,
    all_ifaces: &[String],
    devs_2g: &[String],
) -> (bool, bool) {
    let if_ssid = w.get(iface_spec, "ssid").unwrap_or("");
    let if_net = w
        .get(iface_spec, "network")
        .filter(|s| !s.is_empty())
        .unwrap_or("lan");
    let mut skip_dtim = false;
    let mut skip_uapsd = false;

    for peer in all_ifaces {
        if peer == iface_spec {
            continue;
        }
        let p_mode = w.get(peer, "mode").unwrap_or("");
        if !p_mode.is_empty() && p_mode != "ap" {
            continue;
        }
        let p_dev = w.get(peer, "device").unwrap_or("");
        if !devs_2g.iter().any(|d| d == p_dev) {
            continue;
        }
        let p_ssid = w.get(peer, "ssid").unwrap_or("");
        let p_net = w
            .get(peer, "network")
            .filter(|s| !s.is_empty())
            .unwrap_or("lan");
        if p_net == if_net && p_ssid == if_ssid {
            if let Some(idx) = w.resolve_section(peer) {
                let sec = &w.sections()[idx];
                if peer_dtim_conflicts_with_one(sec) {
                    skip_dtim = true;
                }
                if peer_uapsd_conflicts_with_one(sec) {
                    skip_uapsd = true;
                }
            }
        }
    }
    (skip_dtim, skip_uapsd)
}

/// S13 — `wifi_lowlat_radio_and_ap`:
/// Applies canonical `he_twt_responder='1'` OEM default (stripping legacy `hostapd_options` duplicates),
/// aligns MU-Beamformer capabilities with OEM `MuMimoDlEnable=0` on MT7993 2.4G/5G radios,
/// and enables single-band 5G AP `uapsd=1` (peer-safe; never touches `zte_wifi7_mlo`,
/// `tx_burst`, `vht_txop_ps`, `MU_EDCA`, or `dtim_period`).
pub fn step_s13_wifi_lowlat_radio_and_ap(env: &Env) -> Result<(), String> {
    if !env.has_mt7996_wifi7() {
        return Ok(());
    }
    if sys_opt(env, "g100s_wifi_lowlat_v213").as_deref() == Some("1") {
        return Ok(());
    }
    if !env.has_ieee80211_phy() {
        return Ok(());
    }
    wait_for_wireless_if_live(env);
    if !has_committed_wifi_device(env) {
        return Err(
            "S13 deferred: IEEE80211 PHY present but /etc/config/wireless not yet committed"
                .to_string(),
        );
    }

    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("S13 load wireless failed: {e}"))?;
    let (devs_2g, devs_5g) = collect_radio_bands(&w);

    for dev in devs_2g.iter().chain(devs_5g.iter()) {
        migrate_radio_twt_and_mu_bf(&mut w, dev);
    }

    let ifaces = collect_iface_specs(&w);
    for iface in &ifaces {
        if !is_single_band_5g_ap(&w, iface, &devs_5g) {
            continue;
        }
        let (_skip_dtim, skip_uapsd) = has_2g_peer_conflicts(&w, iface, &ifaces, &devs_2g);
        if !skip_uapsd
            && w.get(iface, "uapsd").map(str::is_empty).unwrap_or(true)
            && w.get(iface, "uapsd_advertisement_enabled")
                .map(str::is_empty)
                .unwrap_or(true)
        {
            w.set(iface, "uapsd", "1");
        }
    }

    w.save_if_dirty()
        .map_err(|e| format!("S13 commit wireless failed: {e}"))?;
    Ok(())
}

fn invoke_zte_wifi7_migrate_lowlat(env: &Env) -> Result<(), String> {
    let bin = if env.is_live {
        if env.is_executable("/usr/sbin/zte-wifi7") {
            env.path("/usr/sbin/zte-wifi7")
        } else {
            std::path::PathBuf::from("zte-wifi7")
        }
    } else {
        let mock = env.path("/usr/sbin/zte-wifi7");
        if !env.is_executable("/usr/sbin/zte-wifi7") {
            return Err("zte-wifi7 helper not present in root".to_string());
        }
        mock
    };

    let mut cmd = Command::new(&bin);
    cmd.arg("migrate-lowlat")
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped());
    if !env.is_live {
        cmd.env("FERRO_SYSROOT", &env.root)
            .env("ZTE_SYSROOT", &env.root);
    }

    let out = cmd
        .output()
        .map_err(|e| format!("failed spawning zte-wifi7 migrate-lowlat: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() {
        return Err(format!(
            "zte-wifi7 migrate-lowlat exited non-zero: {}",
            stdout.trim()
        ));
    }
    let parsed = json::parse(stdout.trim())
        .map_err(|e| format!("invalid JSON from zte-wifi7 migrate-lowlat: {e}"))?;
    if parsed.get_bool("ok") == Some(true) {
        Ok(())
    } else {
        let msg = parsed
            .get_str("error")
            .or_else(|| parsed.get_str("msg"))
            .unwrap_or("ok != true");
        Err(format!("zte-wifi7 migrate-lowlat rejected: {msg}"))
    }
}

/// S14 — `wifi_uapsd_v507_once` (STRICT ONE-SHOT):
/// - If `!is_upgrade` OR `g100s_wifi_uapsd_v507 == '1'`: NO-OP (advances straight to schema 14,
///   so future user-set `uapsd='0'` on `zte_wifi7_mlo` or any AP is NEVER reverted!).
/// - On pre-v5.0.7 upgrade: upgrades single-band 5G AP `uapsd='0'->'1'` (peer-safe) and
///   invokes `zte-wifi7 migrate-lowlat` if `wireless.zte_wifi7_mlo.zte_owner == 'zte-wifi7-v2'`.
///   On MLO backup digest mismatch, logs a warning and STILL succeeds/advances S14 (zero boot loop!).
pub fn step_s14_wifi_uapsd_v507_once(
    env: &Env,
    is_upgrade: bool,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    if !env.has_mt7996_wifi7() {
        return Ok(());
    }
    if !is_upgrade || sys_opt(env, "g100s_wifi_uapsd_v507").as_deref() == Some("1") {
        return Ok(());
    }
    if !env.exists("/etc/config/wireless") {
        return Ok(());
    }

    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("S14 load wireless failed: {e}"))?;
    if w.sections_of_type("wifi-device").is_empty() {
        return Ok(());
    }

    let (devs_2g, devs_5g) = collect_radio_bands(&w);
    let ifaces = collect_iface_specs(&w);

    for iface in &ifaces {
        if !is_single_band_5g_ap(&w, iface, &devs_5g) {
            continue;
        }
        if w.get(iface, "uapsd") != Some("0") {
            continue;
        }
        if w.get(iface, "uapsd_advertisement_enabled")
            .is_some_and(|s| !s.is_empty())
        {
            continue;
        }
        let (_, skip_uapsd) = has_2g_peer_conflicts(&w, iface, &ifaces, &devs_2g);
        if !skip_uapsd {
            w.set(iface, "uapsd", "1");
        }
    }

    let has_managed_mlo = w.get("zte_wifi7_mlo", "zte_owner") == Some("zte-wifi7-v2");
    w.save_if_dirty()
        .map_err(|e| format!("S14 commit wireless failed: {e}"))?;

    if has_managed_mlo {
        if let Err(err) = invoke_zte_wifi7_migrate_lowlat(env) {
            // Never loop forever on backup digest mismatch: record warning & advance S14.
            let msg = format!("S14 warning: {err} (advancing schema without boot-loop)");
            eprintln!("ferro-migrate: {msg}");
            warnings.push(msg);
        }
    }

    Ok(())
}

pub(crate) fn sha256_hex_bytes(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize_hex()
}

fn clean_wireless_package_v602(w: &mut UciPackage) -> bool {
    let mut changed = false;
    let dev_specs: Vec<(String, Option<&'static str>, bool)> = w
        .sections_of_type("wifi-device")
        .iter()
        .enumerate()
        .map(|(idx, s)| {
            let spec = s
                .name()
                .map(str::to_string)
                .unwrap_or_else(|| format!("@wifi-device[{idx}]"));
            let band = wifi_device_band(s);
            let clean_mu = mu_edca_matches_legacy_preset(s);
            (spec, band, clean_mu)
        })
        .collect();

    for (spec, band, clean_mu) in dev_specs {
        if w.get(&spec, "tx_burst") == Some("0") {
            changed |= w.delete_option(&spec, "tx_burst");
        }
        if w.get(&spec, "vht_txop_ps") == Some("0") {
            changed |= w.delete_option(&spec, "vht_txop_ps");
        }
        if clean_mu {
            for k in MU_EDCA_KEYS {
                changed |= w.delete_option(&spec, k);
            }
        }
        if band == Some("2g") {
            let next_ht = match w.get(&spec, "htmode") {
                Some(ht) if ht.eq_ignore_ascii_case("EHT40") => Some("EHT20"),
                Some(ht) if ht.eq_ignore_ascii_case("HE40") => Some("HE20"),
                _ => None,
            };
            if let Some(target_ht) = next_ht {
                changed |= w.set(&spec, "htmode", target_ht);
            }
        }
    }

    let iface_specs = collect_iface_specs(w);
    for spec in iface_specs {
        if w.get(&spec, "dtim_period") == Some("1") {
            changed |= w.set(&spec, "dtim_period", "2");
        }
    }
    changed
}

/// Compute `zte-wifi7` `owner` digest (`sha256` of `uci -q -s -X show snapshot.zte_wifi7_mlo`).
pub(crate) fn compute_mlo_owner_digest(w: &UciPackage) -> Option<String> {
    let sec = w.section_by_name("zte_wifi7_mlo")?;
    if sec.stype() != "wifi-iface" {
        return None;
    }
    // Parse raw rendered section lines in first-seen entry order matching `UciDoc::show_section`.
    enum Val {
        Opt(String),
        Lst(Vec<String>),
    }
    let mut entries: Vec<(String, Val)> = Vec::new();
    let rendered = w.render();
    let single_pkg = UciPackage::parse(&rendered);
    let target = single_pkg.section_by_name("zte_wifi7_mlo")?;

    // Reconstruct ordered keys from rendered text of `zte_wifi7_mlo` section.
    let mut in_mlo = false;
    for raw in rendered.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with("config ") || line.starts_with("config\t") {
            if in_mlo {
                break;
            }
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() >= 3
                && toks[1].trim_matches(['\'', '"']) == "wifi-iface"
                && toks[2].trim_matches(['\'', '"']) == "zte_wifi7_mlo"
            {
                in_mlo = true;
            }
            continue;
        }
        if !in_mlo {
            continue;
        }
        let mut toks = line.split_ascii_whitespace();
        let kw = toks.next().unwrap_or("");
        let Some(key_raw) = toks.next() else { continue };
        let key = key_raw.trim_matches(['\'', '"']);
        if kw == "option" {
            if let Some(val) = target.get(key) {
                if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| k == key) {
                    *slot = Val::Opt(val.to_string());
                } else {
                    entries.push((key.to_string(), Val::Opt(val.to_string())));
                }
            }
        } else if kw == "list" {
            let vals: Vec<String> = target.get_list(key).into_iter().map(str::to_string).collect();
            if !vals.is_empty() {
                if let Some((_, slot)) = entries.iter_mut().find(|(k, _)| k == key) {
                    *slot = Val::Lst(vals);
                } else {
                    entries.push((key.to_string(), Val::Lst(vals)));
                }
            }
        }
    }

    let mut shown = String::from("snapshot.zte_wifi7_mlo=wifi-iface\n");
    for (k, v) in &entries {
        shown.push_str("snapshot.zte_wifi7_mlo.");
        shown.push_str(k);
        shown.push('=');
        match v {
            Val::Opt(s) => shown.push_str(&format_uci_value(s)),
            Val::Lst(items) => {
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        shown.push(' ');
                    }
                    shown.push_str(&format_uci_value(item));
                }
            }
        }
        shown.push('\n');
    }
    Some(sha256_hex_bytes(shown.as_bytes()))
}

fn sync_mlo_backup_snapshot<F>(
    env: &Env,
    live_w: &UciPackage,
    old_owner_digest: Option<&str>,
    old_live_bytes: &[u8],
    new_live_bytes: &[u8],
    live_changed: bool,
    mut clean_fn: F,
) where
    F: FnMut(&mut UciPackage) -> bool,
{
    let backup = env.path("/etc/config/.zte-wifi7-original");
    if !fs::symlink_metadata(&backup)
        .is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        || backup.join("migrate-lowlat.undo").exists()
    {
        return;
    }
    for req in ["original", "aps", "enabled", "owner", "manifest"] {
        if !fs::symlink_metadata(backup.join(req))
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink())
        {
            return;
        }
    }
    let Ok(orig_text) = fs::read_to_string(backup.join("original")) else {
        return;
    };
    let Ok(aps_text) = fs::read_to_string(backup.join("aps")) else {
        return;
    };
    let Ok(old_manifest) = fs::read_to_string(backup.join("manifest")) else {
        return;
    };
    let Ok(old_enabled) = fs::read(backup.join("enabled")) else {
        return;
    };
    let Ok(old_owner) = fs::read(backup.join("owner")) else {
        return;
    };

    let mut orig_pkg = UciPackage::parse(&orig_text);
    let orig_changed = clean_fn(&mut orig_pkg);
    let new_orig_bytes = if orig_changed {
        orig_pkg.render().into_bytes()
    } else {
        orig_text.into_bytes()
    };

    let mut aps_pkg = UciPackage::parse(&aps_text);
    let aps_changed = clean_fn(&mut aps_pkg);
    let new_aps_bytes = if aps_changed {
        aps_pkg.render().into_bytes()
    } else {
        aps_text.into_bytes()
    };

    if !live_changed && !orig_changed && !aps_changed {
        return;
    }

    let is_managed_mlo = live_w.get("zte_wifi7_mlo", "zte_owner") == Some("zte-wifi7-v2");
    let new_enabled = if live_changed
        && is_managed_mlo
        && String::from_utf8_lossy(&old_enabled).trim() == sha256_hex_bytes(old_live_bytes)
    {
        format!("{}\n", sha256_hex_bytes(new_live_bytes)).into_bytes()
    } else {
        old_enabled
    };
    let new_owner = if live_changed
        && is_managed_mlo
        && old_owner_digest.is_some_and(|d| String::from_utf8_lossy(&old_owner).trim() == d)
    {
        if let Some(digest) = compute_mlo_owner_digest(live_w) {
            format!("{digest}\n").into_bytes()
        } else {
            old_owner
        }
    } else {
        old_owner
    };

    let has_merged = old_manifest
        .lines()
        .any(|line| line.ends_with("  merged_creds"))
        && fs::symlink_metadata(backup.join("merged_creds"))
            .is_ok_and(|m| m.is_file() && !m.file_type().is_symlink());
    let merged_bytes = if has_merged {
        fs::read(backup.join("merged_creds")).ok()
    } else {
        None
    };

    let mut manifest = String::new();
    for (name, bytes) in [
        ("original", new_orig_bytes.as_slice()),
        ("aps", new_aps_bytes.as_slice()),
        ("enabled", new_enabled.as_slice()),
        ("owner", new_owner.as_slice()),
    ] {
        manifest.push_str(&sha256_hex_bytes(bytes));
        manifest.push_str("  ");
        manifest.push_str(name);
        manifest.push('\n');
    }
    if let Some(ref mb) = merged_bytes {
        manifest.push_str(&sha256_hex_bytes(mb));
        manifest.push_str("  merged_creds\n");
    }

    let _ = atomic_io::write_atomic(&backup.join("original"), &new_orig_bytes, 0o600);
    let _ = atomic_io::write_atomic(&backup.join("aps"), &new_aps_bytes, 0o600);
    let _ = atomic_io::write_atomic(&backup.join("enabled"), &new_enabled, 0o600);
    let _ = atomic_io::write_atomic(&backup.join("owner"), &new_owner, 0o600);
    let _ = atomic_io::write_atomic(&backup.join("manifest"), manifest.as_bytes(), 0o600);
}

/// Idempotent v6.0.2 wireless negative-optimization cleanup (`system.@system[0].g100s_wifi_clean_v602 = '1'`):
/// - Preserves user SSID, password, encryption, channel, country, and MLO toggle untouched;
/// - Deletes legacy `tx_burst='0'`, `vht_txop_ps='0'`, and all 16 `he_mu_edca_*` (ONLY when
///   matching legacy S13 / OpenWrt presets, preserving user-customized MU-EDCA);
/// - Normalizes `dtim_period='1'` -> `'2'`;
/// - Normalizes 2.4G `EHT40`/`HE40` -> `EHT20`/`HE20`;
/// - Synchronizes `/etc/config/.zte-wifi7-original` backup snapshot if present so toggling
///   MLO OFF after firmware upgrade never resurrects stale negative parameters.
pub fn step_wifi_clean_v602(env: &Env) -> Result<bool, String> {
    if !env.has_mt7996_wifi7() {
        return Ok(false);
    }
    if sys_opt(env, "g100s_wifi_clean_v602").as_deref() == Some("1") {
        return Ok(false);
    }
    if !has_committed_wifi_device(env) {
        return Ok(false);
    }

    let old_live_bytes = fs::read(env.path("/etc/config/wireless")).unwrap_or_default();
    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("v602 wifi clean load wireless failed: {e}"))?;
    let old_owner_digest = compute_mlo_owner_digest(&w);
    let changed = clean_wireless_package_v602(&mut w);
    w.save_if_dirty()
        .map_err(|e| format!("v602 wifi clean commit wireless failed: {e}"))?;

    if let Ok(live_bytes) = fs::read(env.path("/etc/config/wireless")) {
        sync_mlo_backup_snapshot(
            env,
            &w,
            old_owner_digest.as_deref(),
            &old_live_bytes,
            &live_bytes,
            changed,
            clean_wireless_package_v602,
        );
    }

    let mut sys = env
        .load_uci_or_empty("system")
        .map_err(|e| format!("v602 wifi clean load system failed: {e}"))?;
    if sys.resolve_section("@system[0]").is_none() {
        sys.add_unnamed_section("system");
    }
    sys.set("@system[0]", "g100s_wifi_clean_v602", "1");
    sys.save_if_dirty()
        .map_err(|e| format!("v602 wifi clean commit system failed: {e}"))?;

    Ok(changed)
}

fn clean_wireless_package_mlo_sec_v615(w: &mut UciPackage) -> bool {
    let mut changed = false;
    let iface_specs = collect_iface_specs(w);
    for spec in iface_specs {
        let is_target = spec == "zte_wifi7_mlo"
            || is_truthy(w.get(&spec, "mlo"))
            || matches!(
                w.get(&spec, "encryption"),
                Some(
                    "sae"
                        | "sae-mixed"
                        | "sae-compat"
                        | "owe"
                        | "sae+ccmp"
                        | "sae-mixed+ccmp"
                        | "psk3"
                        | "psk3-mixed"
                )
            );
        if !is_target {
            continue;
        }
        for opt in ["gcmp256", "sae_ext_key", "beacon_prot"] {
            if w.get(&spec, opt) == Some("1") {
                changed |= w.delete_option(&spec, opt);
            }
        }
    }
    changed
}

/// Strict one-shot v6.1.5 MLO security auto-heal (`system.@system[0].g100s_wifi_mlo_sec_v615 = '1'`):
/// - Runs on Wi-Fi 7 boards when `/etc/config/wireless` has a committed `wifi-device` (before `netifd`);
/// - Deletes stale `gcmp256='1'`, `sae_ext_key='1'`, and `beacon_prot='1'` on `zte_wifi7_mlo`,
///   any `mlo='1'` iface, and any `sae`/`sae-mixed`/`sae-compat`/`owe` iface while preserving
///   `ssid`, `key`, `encryption`, `ieee80211w`, `channel`, and MLO state untouched;
/// - Atomically syncs `/etc/config/.zte-wifi7-original/{original,aps,enabled,owner,manifest}`
///   so `zte-wifi7 status` preserves `valid_backup=true` and `intact_snapshot=true`;
/// - Writes `g100s_wifi_mlo_sec_v615='1'` so future manual user opt-ins are never overridden.
pub fn step_wifi_mlo_sec_v615(env: &Env) -> Result<bool, String> {
    if !(env.has_mt7996_wifi7()
        || env.is_g7715v5()
        || env.is_bpi_r4_board()
        || env.is_filogic_wifi7_board())
    {
        return Ok(false);
    }
    if sys_opt(env, "g100s_wifi_mlo_sec_v615").as_deref() == Some("1") {
        return Ok(false);
    }
    if !has_committed_wifi_device(env) {
        return Ok(false);
    }

    let old_live_bytes = fs::read(env.path("/etc/config/wireless")).unwrap_or_default();
    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("v615 wifi mlo sec load wireless failed: {e}"))?;
    let old_owner_digest = compute_mlo_owner_digest(&w);
    let changed = clean_wireless_package_mlo_sec_v615(&mut w);
    w.save_if_dirty()
        .map_err(|e| format!("v615 wifi mlo sec commit wireless failed: {e}"))?;

    if let Ok(live_bytes) = fs::read(env.path("/etc/config/wireless")) {
        sync_mlo_backup_snapshot(
            env,
            &w,
            old_owner_digest.as_deref(),
            &old_live_bytes,
            &live_bytes,
            changed,
            clean_wireless_package_mlo_sec_v615,
        );
    }

    let mut sys = env
        .load_uci_or_empty("system")
        .map_err(|e| format!("v615 wifi mlo sec load system failed: {e}"))?;
    if sys.resolve_section("@system[0]").is_none() {
        sys.add_unnamed_section("system");
    }
    sys.set("@system[0]", "g100s_wifi_mlo_sec_v615", "1");
    sys.save_if_dirty()
        .map_err(|e| format!("v615 wifi mlo sec commit system failed: {e}"))?;

    Ok(changed)
}

fn migrate_wireless_package_mlo_sae_mixed_v620(w: &mut UciPackage) -> bool {
    let mut changed = false;
    let iface_specs = collect_iface_specs(w);
    for spec in iface_specs {
        let is_mlo = is_truthy(w.get(&spec, "mlo"));
        if !is_mlo {
            continue;
        }
        if w.get(&spec, "encryption") == Some("sae-compat") {
            changed |= w.set(&spec, "encryption", "sae-mixed");
            if w.get(&spec, "ieee80211w") != Some("1") {
                changed |= w.set(&spec, "ieee80211w", "1");
            }
        }
    }
    changed
}

/// Strict one-shot MT7993 (`mt7996e`) hostapd hygiene & OEM MU-MIMO alignment
/// (`system.@system[0].g100s_wifi_mt7993_hygiene_v651 = '1'`):
/// - Strictly gated on `env.has_mt7996_wifi7()` (never touches ath12k/MT7916/Taurus/BPI-R4);
/// - Migrates legacy `hostapd_options` (`he_twt_responder=0|1`, `he_mu_beamformer=...`,
///   `eht_mu_beamformer=...`, `eht_oper_chwidth=...`) to canonical UCI `option he_twt_responder`
///   and strips the duplicate raw entries (preserving unrelated custom `hostapd_options`);
/// - Aligns `mu_beamformer='0'`, `he_mu_beamformer='0'`, `eht_mu_beamformer='0'` with G100S OEM
///   `MuMimoDlEnable=0` (`zte_oem_mu_mimo=0`);
/// - Tracks per-band completion (`_2g` and `_5g`) so late-probed radios are never skipped,
///   leaves migration uncompleted when 0 expected radios exist, and stamps system-wide
///   `g100s_wifi_mt7993_hygiene_v651='1'` only once both 2.4G and 5G bands have migrated;
/// - Atomically syncs `/etc/config/.zte-wifi7-original/` backup snapshot digests.
pub fn step_wifi_mt7993_hygiene_v651(env: &Env) -> Result<bool, String> {
    if !env.has_mt7996_wifi7() {
        return Ok(false);
    }
    if sys_opt(env, "g100s_wifi_mt7993_hygiene_v651").as_deref() == Some("1") {
        return Ok(false);
    }
    if !has_committed_wifi_device(env) {
        return Ok(false);
    }

    let old_live_bytes = fs::read(env.path("/etc/config/wireless")).unwrap_or_default();
    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("v651 mt7993 wifi hygiene load wireless failed: {e}"))?;
    let (devs_2g, devs_5g) = collect_radio_bands(&w);
    let has_2g = !devs_2g.is_empty();
    let has_5g = !devs_5g.is_empty();
    if !has_2g && !has_5g {
        // Never stamp completion when 0 2.4G/5G radios exist (retry-safe for late PHY discovery).
        return Ok(false);
    }

    let done_2g_prev = sys_opt(env, "g100s_wifi_mt7993_hygiene_v651_2g").as_deref() == Some("1");
    let done_5g_prev = sys_opt(env, "g100s_wifi_mt7993_hygiene_v651_5g").as_deref() == Some("1");
    let migrate_2g = has_2g && !done_2g_prev;
    let migrate_5g = has_5g && !done_5g_prev;
    if !migrate_2g && !migrate_5g {
        return Ok(false);
    }

    let old_owner_digest = compute_mlo_owner_digest(&w);
    let changed = align_mt7993_radio_hygiene_bands(&mut w, migrate_2g, migrate_5g);
    w.save_if_dirty()
        .map_err(|e| format!("v651 mt7993 wifi hygiene commit wireless failed: {e}"))?;

    if let Ok(live_bytes) = fs::read(env.path("/etc/config/wireless")) {
        sync_mlo_backup_snapshot(
            env,
            &w,
            old_owner_digest.as_deref(),
            &old_live_bytes,
            &live_bytes,
            changed,
            |pkg| align_mt7993_radio_hygiene_bands(pkg, migrate_2g, migrate_5g),
        );
    }

    let mut sys = env
        .load_uci_or_empty("system")
        .map_err(|e| format!("v651 mt7993 wifi hygiene load system failed: {e}"))?;
    if sys.resolve_section("@system[0]").is_none() {
        sys.add_unnamed_section("system");
    }
    let done_2g_now = done_2g_prev || has_2g;
    let done_5g_now = done_5g_prev || has_5g;
    if migrate_2g {
        sys.set("@system[0]", "g100s_wifi_mt7993_hygiene_v651_2g", "1");
    }
    if migrate_5g {
        sys.set("@system[0]", "g100s_wifi_mt7993_hygiene_v651_5g", "1");
    }
    if done_2g_now && done_5g_now {
        sys.set("@system[0]", "g100s_wifi_mt7993_hygiene_v651", "1");
    }
    sys.save_if_dirty()
        .map_err(|e| format!("v651 mt7993 wifi hygiene commit system failed: {e}"))?;

    Ok(changed)
}

/// Strict one-shot v6.2.0 MLO encryption upgrade (`system.@system[0].g100s_wifi_mlo_sae_mixed_v620 = '1'`):
/// - Migrates legacy `mlo='1'` interfaces still carrying `encryption='sae-compat'` (which omits RSNO2
///   and causes Qualcomm FastConnect 7900 Wi-Fi 7 phones to downgrade to single-link Wi-Fi 6 HE)
///   to OEM-aligned `encryption='sae-mixed'` + `ieee80211w='1'` (WPA3-SAE-Transition), preserving
///   `ssid`, `key`, `channel`, and non-MLO `sae-compat` BSSes untouched;
/// - Atomically syncs `/etc/config/.zte-wifi7-original/` manifest digests;
/// - Sets `g100s_wifi_mlo_sae_mixed_v620='1'` so any subsequent explicit user opt-in is never overridden;
/// - Also runs strict one-shot MT7993 hostapd TWT/MU-Beamformer hygiene (`v651`) on `mt7996e` boards.
pub fn step_wifi_mlo_sae_mixed_v620(env: &Env) -> Result<bool, String> {
    let mut changed = false;
    if (env.has_mt7996_wifi7()
        || env.is_g7715v5()
        || env.is_bpi_r4_board()
        || env.is_filogic_wifi7_board())
        && sys_opt(env, "g100s_wifi_mlo_sae_mixed_v620").as_deref() != Some("1")
        && has_committed_wifi_device(env)
    {
        let old_live_bytes = fs::read(env.path("/etc/config/wireless")).unwrap_or_default();
        let mut w = env
            .load_uci("wireless")
            .map_err(|e| format!("v620 wifi mlo sae-mixed load wireless failed: {e}"))?;
        let old_owner_digest = compute_mlo_owner_digest(&w);
        changed = migrate_wireless_package_mlo_sae_mixed_v620(&mut w);
        w.save_if_dirty()
            .map_err(|e| format!("v620 wifi mlo sae-mixed commit wireless failed: {e}"))?;

        if let Ok(live_bytes) = fs::read(env.path("/etc/config/wireless")) {
            sync_mlo_backup_snapshot(
                env,
                &w,
                old_owner_digest.as_deref(),
                &old_live_bytes,
                &live_bytes,
                changed,
                migrate_wireless_package_mlo_sae_mixed_v620,
            );
        }

        let mut sys = env
            .load_uci_or_empty("system")
            .map_err(|e| format!("v620 wifi mlo sae-mixed load system failed: {e}"))?;
        if sys.resolve_section("@system[0]").is_none() {
            sys.add_unnamed_section("system");
        }
        sys.set("@system[0]", "g100s_wifi_mlo_sae_mixed_v620", "1");
        sys.save_if_dirty()
            .map_err(|e| format!("v620 wifi mlo sae-mixed commit system failed: {e}"))?;
    }

    changed |= step_wifi_mt7993_hygiene_v651(env)?;
    Ok(changed)
}

fn migrate_wireless_package_mlo_uapsd_v701(w: &mut UciPackage) -> bool {
    let mut changed = false;
    let iface_specs = collect_iface_specs(w);
    for spec in iface_specs {
        let is_mlo = spec == "zte_wifi7_mlo" || is_truthy(w.get(&spec, "mlo"));
        if !is_mlo {
            continue;
        }
        if w.get(&spec, "uapsd_advertisement_enabled")
            .is_some_and(|s| !s.trim().is_empty())
        {
            continue;
        }
        if w.get(&spec, "uapsd") == Some("1") {
            changed |= w.set(&spec, "uapsd", "0");
        }
    }
    changed
}

fn migrate_wireless_package_txpower_balance_v710(w: &mut UciPackage) -> bool {
    let (_, devs_5g) = collect_radio_bands(w);
    let mut changed = false;
    for spec in devs_5g {
        if !is_txpower_unset_or_auto(w.get(&spec, "txpower")) {
            // Respect explicit user-configured txpower (e.g. 28 dBm wall-penetration or custom dBm).
            continue;
        }
        let country = w.get(&spec, "country").unwrap_or("").to_string();
        let channel = w.get(&spec, "channel").unwrap_or("").to_string();
        let htmode = w.get(&spec, "htmode").unwrap_or("").to_string();
        if passive_5g_needs_balanced_txpower(&country, &channel, &htmode) {
            changed |= w.set(&spec, "txpower", BALANCED_5G_TXPOWER_DBM);
        }
    }
    changed
}

/// Strict one-shot v7.1.0 thermal-balanced 5 GHz TX power default
/// (`system.@system[0].g100s_wifi_txpower_balance_v710 = '1'`):
/// - Strictly gated on passively-cooled MT7993 ONUs (`env.has_mt7996_wifi7()`, G100S / G100P);
///   never touches actively-cooled / non-MT7993 boards (G7715V5, BPI-R4, Filogic, Taurus);
/// - For 5 GHz radios on high-ceiling channels (e.g. UNII-3 ch149..165 where regdb ceiling > 24 dBm)
///   that have NO explicit numeric `txpower` configured (unset or `'auto'`), sets `txpower='24'`
///   (≈250 mW thermal/coverage balance instead of wide-open 28 dBm ≈630 mW);
/// - Strictly preserves any user-explicit `txpower` (e.g. `'28'`, `'20'`, `'17'`);
/// - Atomically syncs `/etc/config/.zte-wifi7-original/` backup snapshot digests;
/// - Stamps `g100s_wifi_txpower_balance_v710='1'` once a 5 GHz radio has been evaluated so
///   subsequent manual switches to `'28'` or `'auto'` are NEVER overridden on future upgrades.
pub fn step_wifi_txpower_balance_v710(env: &Env) -> Result<bool, String> {
    if !env.has_mt7996_wifi7() {
        return Ok(false);
    }
    if sys_opt(env, "g100s_wifi_txpower_balance_v710").as_deref() == Some("1") {
        return Ok(false);
    }
    if !has_committed_wifi_device(env) {
        return Ok(false);
    }

    let old_live_bytes = fs::read(env.path("/etc/config/wireless")).unwrap_or_default();
    let mut w = env
        .load_uci("wireless")
        .map_err(|e| format!("v710 wifi txpower balance load wireless failed: {e}"))?;
    let (_, devs_5g) = collect_radio_bands(&w);
    if devs_5g.is_empty() {
        // Defer stamping sentinel until a 5 GHz radio is committed (retry-safe for late PHY discovery).
        return Ok(false);
    }

    let old_owner_digest = compute_mlo_owner_digest(&w);
    let changed = migrate_wireless_package_txpower_balance_v710(&mut w);
    w.save_if_dirty()
        .map_err(|e| format!("v710 wifi txpower balance commit wireless failed: {e}"))?;

    if let Ok(live_bytes) = fs::read(env.path("/etc/config/wireless")) {
        sync_mlo_backup_snapshot(
            env,
            &w,
            old_owner_digest.as_deref(),
            &old_live_bytes,
            &live_bytes,
            changed,
            migrate_wireless_package_txpower_balance_v710,
        );
    }

    let mut sys = env
        .load_uci_or_empty("system")
        .map_err(|e| format!("v710 wifi txpower balance load system failed: {e}"))?;
    if sys.resolve_section("@system[0]").is_none() {
        sys.add_unnamed_section("system");
    }
    sys.set("@system[0]", "g100s_wifi_txpower_balance_v710", "1");
    sys.save_if_dirty()
        .map_err(|e| format!("v710 wifi txpower balance commit system failed: {e}"))?;

    Ok(changed)
}

/// Strict one-shot v7.0.1 MLO U-APSD OEM parity restoration
/// (`system.@system[0].g100s_wifi_mlo_uapsd_v701_oem0 = '1'`):
/// - Triple-decompiled ZTE OEM G100S (`cspd` + `hostapd` + `mt_wifi.ko::CFG80211_SyncBssUAPSDCap`)
///   broadcasts `U-APSD = 0` over the air (`uapsd=1` kept iPad/Xiaomi locked in `LWTBL.PSM=1` Trigger mode);
/// - Fresh installs and `v7.0.0` (`uapsd='0'`) / `v5.0.x..v6.x` upgrades without `g100s_wifi_mlo_uapsd_v701='1'`
///   are untouched no-ops;
/// - Only when upgrading from an intermediate build carrying `g100s_wifi_mlo_uapsd_v701='1'`
///   (which forced MLO `uapsd` `'0' -> '1'`), restores `uapsd='1' -> '0'` on `zte_wifi7_mlo` / `mlo='1'`
///   once (unless `uapsd_advertisement_enabled` is explicitly set), syncs `/etc/config/.zte-wifi7-original/`,
///   and stamps `g100s_wifi_mlo_uapsd_v701_oem0='1'` so subsequent manual `uapsd='1'` edits are preserved;
/// - Also runs strict one-shot v7.1.0 thermal-balanced 5 GHz TX power migration on passively-cooled MT7993 ONUs.
pub fn step_wifi_mlo_uapsd_v701(env: &Env) -> Result<bool, String> {
    let mut changed = false;
    if (env.has_mt7996_wifi7()
        || env.is_g7715v5()
        || env.is_bpi_r4_board()
        || env.is_filogic_wifi7_board())
        && sys_opt(env, "g100s_wifi_mlo_uapsd_v701").as_deref() == Some("1")
        && sys_opt(env, "g100s_wifi_mlo_uapsd_v701_oem0").as_deref() != Some("1")
        && has_committed_wifi_device(env)
    {
        let old_live_bytes = fs::read(env.path("/etc/config/wireless")).unwrap_or_default();
        let mut w = env
            .load_uci("wireless")
            .map_err(|e| format!("v701 wifi mlo uapsd load wireless failed: {e}"))?;
        let old_owner_digest = compute_mlo_owner_digest(&w);
        changed = migrate_wireless_package_mlo_uapsd_v701(&mut w);
        w.save_if_dirty()
            .map_err(|e| format!("v701 wifi mlo uapsd commit wireless failed: {e}"))?;

        if let Ok(live_bytes) = fs::read(env.path("/etc/config/wireless")) {
            sync_mlo_backup_snapshot(
                env,
                &w,
                old_owner_digest.as_deref(),
                &old_live_bytes,
                &live_bytes,
                changed,
                migrate_wireless_package_mlo_uapsd_v701,
            );
        }

        let mut sys = env
            .load_uci_or_empty("system")
            .map_err(|e| format!("v701 wifi mlo uapsd load system failed: {e}"))?;
        if sys.resolve_section("@system[0]").is_none() {
            sys.add_unnamed_section("system");
        }
        sys.set("@system[0]", "g100s_wifi_mlo_uapsd_v701_oem0", "1");
        sys.save_if_dirty()
            .map_err(|e| format!("v701 wifi mlo uapsd commit system failed: {e}"))?;
    }

    changed |= step_wifi_txpower_balance_v710(env)?;
    Ok(changed)
}
