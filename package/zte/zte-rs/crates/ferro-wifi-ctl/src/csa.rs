// SPDX-License-Identifier: GPL-2.0-only
//! W5 Channel & Spectrum Optimizer with CN non-DFS preference, DFS-after-CSA safety,
//! and strict `AGENTS.md` #6 (`background_radar=0` under CN `EHT160`) enforcement.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;
use zte_sys::json::JsonWriter;
use zwrt_netd::netlink::Nl80211Survey;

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

/// Apply CSA plan to UCI (enforcing `guard::validate_wireless_uci_pkg` & `background_radar=0`)
/// and optionally issue hitless `CHAN_SWITCH` to live hostapd.
pub fn apply_csa_plan(
    root: &Path,
    decisions: &[CsaDecision],
    policy: &CsaPolicy,
    live_csa: bool,
) -> Result<bool, String> {
    let mut pkg =
        UciPackage::load(root, "wireless").map_err(|e| format!("load wireless failed: {e}"))?;
    let mut changed = false;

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

    if changed {
        pkg.save_if_dirty()
            .map_err(|e| format!("save wireless failed: {e}"))?;
    }

    if live_csa && root == Path::new("/") {
        for d in decisions {
            if !d.should_switch || d.ifname.is_empty() {
                continue;
            }
            let mode_flag = if d.htmode.starts_with("EHT") {
                Some("eht")
            } else if d.htmode.starts_with("HE") {
                Some("he")
            } else if d.htmode.starts_with("VHT") {
                Some("vht")
            } else {
                Some("ht")
            };
            let hapd_ok = HapdCtrlClient::connect_ifname(&d.ifname)
                .and_then(|mut c| {
                    c.chan_switch(
                        policy.cs_count,
                        d.target_freq_mhz,
                        Some(d.width_mhz),
                        Some(d.center_freq1_mhz),
                        mode_flag,
                    )
                })
                .is_ok();
            if !hapd_ok {
                if let Ok(mut ubus) = UbusClient::connect_default() {
                    let obj = format!("hostapd.{}", d.ifname);
                    let args = JsonValue::Object(vec![
                        ("freq".into(), JsonValue::Uint(d.target_freq_mhz as u64)),
                        ("bcn_count".into(), JsonValue::Uint(policy.cs_count as u64)),
                        ("bandwidth".into(), JsonValue::Uint(d.width_mhz as u64)),
                        ("center_freq1".into(), JsonValue::Uint(d.center_freq1_mhz as u64)),
                    ]);
                    let _ = ubus.call(&obj, "switch_chan", &args);
                }
            }
        }
    }

    Ok(changed)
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

    let mut decisions = Vec::new();
    let mut policy = CsaPolicy::default();
    for (idx, r) in pkg.sections_of_type("wifi-device").into_iter().enumerate() {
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
        let cur_ch = r
            .get("channel")
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(if band == "5g" { 36 } else { 6 });
        let spec = RadioSpec {
            radio: name.to_string(),
            ifname: format!("phy0.{idx}-ap0"),
            band,
            htmode,
            current_channel: cur_ch,
        };
        decisions.push(plan_channel_optimization(&spec, &[], &policy));
    }

    let mut applied = false;
    if apply {
        match apply_csa_plan(&root, &decisions, &policy, root == Path::new("/")) {
            Ok(ch) => applied = ch,
            Err(e) => {
                eprintln!("optimize-channel: {e}");
                return 1;
            }
        }
    }

    if json_out {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("applied", applied);
        w.key_arr("decisions");
        for d in &decisions {
            w.val_raw(&d.to_json());
        }
        w.end_arr();
        w.end_obj();
        println!("{}", w.into_string());
    } else {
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
    0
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
        assert!(apply_csa_plan(&root, &[dec], &policy, false).unwrap());
        let pkg = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg.get("radio1", "channel"), Some("44"));
        assert_eq!(pkg.get("radio1", "background_radar"), Some("0"));
        assert!(validate_wireless_uci_pkg(&pkg).ok);
        let _ = fs::remove_dir_all(&root);
    }
}
