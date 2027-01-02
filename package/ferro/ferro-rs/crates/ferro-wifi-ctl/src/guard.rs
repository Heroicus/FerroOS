// SPDX-License-Identifier: GPL-2.0-only
//! Authoritative FerroOS Wi-Fi radio & interface policy validator.
//!
//! Enforces:
//! - `AGENTS.md` #6: `background_radar` MUST be `0` (or unset) under CN `EHT160` / 160 MHz.
//! - MLO <-> 802.11r mutual exclusion, MLO requires `EHT*` htmode and fixed channel (not `auto`).
//! - Zero illegal `ieee80211v` UCI option keys.
//! - Valid CN / regulatory 2.4 GHz & 5 GHz channel / HTmode combinations and TX power bounds.

use std::io;
use std::path::Path;

use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;
use ferro_sys::json::JsonWriter;

pub const ALLOWED_HTMODES: &[&str] = &[
    "NOHT", "HT20", "HT40", "HT40+", "HT40-", "VHT20", "VHT40", "VHT80", "VHT160", "HE20", "HE40",
    "HE80", "HE160", "EHT20", "EHT40", "EHT80", "EHT160", "EHT320",
];

pub const VALID_5G_CN_CHANNELS: &[u16] = &[36, 40, 44, 48, 52, 56, 60, 64, 149, 153, 157, 161, 165];

pub const VALID_5G_ALL_CHANNELS: &[u16] = &[
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144,
    149, 153, 157, 161, 165,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardViolation {
    pub code: &'static str,
    pub section: String,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardReport {
    pub ok: bool,
    pub radios_checked: usize,
    pub ifaces_checked: usize,
    pub violations: Vec<GuardViolation>,
}

impl GuardReport {
    pub fn to_json(&self) -> String {
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        w.kv_bool("ok", self.ok);
        w.kv_u64("radios_checked", self.radios_checked as u64);
        w.kv_u64("ifaces_checked", self.ifaces_checked as u64);
        w.key_arr("violations");
        for v in &self.violations {
            w.begin_obj();
            w.kv_str("code", v.code);
            w.kv_str("section", &v.section);
            w.kv_str("message", &v.message);
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
        w.into_string()
    }
}

pub fn is_truthy(val: Option<&str>) -> bool {
    matches!(
        val.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "true" | "yes" | "on")
    )
}

pub fn is_valid_cn_5g_combo(channel: u16, htmode: &str) -> bool {
    validate_radio_params("5g", "CN", Some(&channel.to_string()), htmode, None, None).is_ok()
}

/// Core single-radio parameter validator shared between UCI and JSON validation entry points.
pub fn validate_radio_params(
    band: &str,
    country: &str,
    channel: Option<&str>,
    htmode: &str,
    txpower: Option<&str>,
    background_radar: Option<&str>,
) -> Result<(), (&'static str, String)> {
    let band_lc = band.trim().to_ascii_lowercase();
    let country_up = if country.trim().is_empty() {
        "CN".to_string()
    } else {
        country.trim().to_string()
    };

    if country_up.len() != 2 || !country_up.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err((
            "INVALID_COUNTRY",
            format!("invalid country code '{country_up}' (expected 2 uppercase ASCII letters)"),
        ));
    }

    let ht_trimmed = htmode.trim();
    let ht_up = ht_trimmed.to_ascii_uppercase();
    if !ht_trimmed.is_empty() {
        if !ALLOWED_HTMODES.contains(&ht_trimmed) {
            return Err((
                "INVALID_HTMODE",
                format!("unsupported htmode '{ht_trimmed}'"),
            ));
        }
        if band_lc == "2g" && (ht_up.ends_with("80") || ht_up.ends_with("160") || ht_up.ends_with("320")) {
            return Err((
                "INVALID_2G_WIDTH",
                format!("2.4G band does not support wide htmode '{ht_trimmed}'"),
            ));
        }
        if band_lc == "5g" && ht_up.ends_with("320") {
            return Err((
                "INVALID_5G_WIDTH",
                format!("5G band does not support 320 MHz htmode '{ht_trimmed}'"),
            ));
        }
    }

    // AGENTS.md #6: CN 160 MHz (EHT160/HE160/VHT160) must keep background_radar disabled
    if country_up == "CN" && ht_up.ends_with("160") && is_truthy(background_radar) {
        return Err((
            "CN_160_BG_RADAR_FORBIDDEN",
            format!("background_radar=1 is forbidden under CN {ht_trimmed} (causes 5 GHz AP startup failure)"),
        ));
    }

    if let Some(pwr) = txpower.map(str::trim).filter(|s| !s.is_empty()) {
        if !pwr.eq_ignore_ascii_case("auto") {
            let pnum: u32 = pwr
                .parse()
                .map_err(|_| ("INVALID_TXPOWER", format!("invalid txpower '{pwr}'")))?;
            let hw_max = if band_lc == "2g" { 26 } else { 28 };
            if !(1..=hw_max).contains(&pnum) {
                return Err((
                    "TXPOWER_OUT_OF_RANGE",
                    format!("txpower {pnum} dBm exceeds safe hardware bounds 1..={hw_max} dBm"),
                ));
            }
        }
    }

    if let Some(ch_raw) = channel.map(str::trim).filter(|s| !s.is_empty()) {
        if !ch_raw.eq_ignore_ascii_case("auto") && ch_raw != "0" {
            let ch_num: u16 = ch_raw
                .parse()
                .map_err(|_| ("INVALID_CHANNEL", format!("invalid channel '{ch_raw}'")))?;
            let is_160 = ht_up.ends_with("160");
            let is_80 = ht_up.ends_with("80");
            let is_20 = ht_up.ends_with("20") || ht_up == "NOHT";

            if band_lc == "2g" {
                let max_ch = if matches!(country_up.as_str(), "US" | "TW") {
                    11
                } else {
                    13
                };
                if !(1..=max_ch).contains(&ch_num) {
                    return Err((
                        "INVALID_2G_CHANNEL",
                        format!("2.4G channel {ch_num} outside allowed range 1..={max_ch} for {country_up}"),
                    ));
                }
            } else if band_lc == "5g" {
                let allowed = if country_up == "CN" {
                    VALID_5G_CN_CHANNELS
                } else {
                    VALID_5G_ALL_CHANNELS
                };
                if !allowed.contains(&ch_num)
                    || (country_up == "JP" && ch_num >= 149)
                    || (country_up == "AU" && matches!(ch_num, 120 | 124 | 128))
                    || (matches!(country_up.as_str(), "DE" | "PA") && ch_num == 144)
                    || (country_up == "BO"
                        && !((52..=64).contains(&ch_num) || (149..=161).contains(&ch_num)))
                {
                    return Err((
                        "INVALID_5G_CHANNEL",
                        format!("5G channel {ch_num} not allowed under country {country_up}"),
                    ));
                }
                if !ht_up.is_empty() {
                    if ch_num == 165 && !is_20 {
                        return Err((
                            "CHANNEL_WIDTH_MISMATCH",
                            format!("5G channel 165 only supports 20 MHz, incompatible with '{ht_trimmed}'"),
                        ));
                    }
                    if country_up == "AU" && ch_num == 116 && !is_20 {
                        return Err((
                            "CHANNEL_WIDTH_MISMATCH",
                            format!("AU 5G channel 116 only supports 20 MHz, incompatible with '{ht_trimmed}'"),
                        ));
                    }
                    if matches!(country_up.as_str(), "DE" | "PA") && ch_num == 140 && !is_20 {
                        return Err((
                            "CHANNEL_WIDTH_MISMATCH",
                            format!("{country_up} 5G channel 140 only supports 20 MHz"),
                        ));
                    }
                    if matches!(country_up.as_str(), "DE" | "PA")
                        && matches!(ch_num, 132 | 136)
                        && (is_80 || is_160)
                    {
                        return Err((
                            "CHANNEL_WIDTH_MISMATCH",
                            format!("{country_up} 5G channel {ch_num} does not support 80/160 MHz"),
                        ));
                    }
                    if is_160
                        && (country_up == "BO"
                            || (country_up == "AU" && ch_num >= 100)
                            || ch_num >= 149
                            || (132..=144).contains(&ch_num))
                    {
                        return Err((
                            "CHANNEL_WIDTH_MISMATCH",
                            format!("{country_up} 160 MHz does not support 5G channel {ch_num}"),
                        ));
                    }
                }
            } else if band_lc == "6g" {
                if !(1..=233).contains(&ch_num) || (ch_num - 1) % 4 != 0 {
                    return Err((
                        "INVALID_6G_CHANNEL",
                        format!("6G channel {ch_num} is not a valid 20 MHz PSC/6 GHz channel"),
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Validate an entire parsed `/etc/config/wireless` [`UciPackage`].
pub fn validate_wireless_uci_pkg(pkg: &UciPackage) -> GuardReport {
    let mut violations = Vec::new();
    let radios = pkg.sections_of_type("wifi-device");
    let ifaces = pkg.sections_of_type("wifi-iface");

    if radios.is_empty() {
        violations.push(GuardViolation {
            code: "MISSING_WIFI_DEVICE",
            section: "wireless".into(),
            message: "wireless UCI has no wifi-device sections".into(),
        });
    }

    let mut auto_radios: Vec<String> = Vec::new();
    for r in &radios {
        let rname = r.name().unwrap_or("unnamed").to_string();
        let band = r.get("band").unwrap_or("");
        let country = r.get("country").unwrap_or("CN");
        let htmode = r.get("htmode").unwrap_or("");
        let channel = r.get("channel");
        let txpower = r.get("txpower");
        let bg_radar = r.get("background_radar");

        if let Some(ch) = channel {
            if ch.eq_ignore_ascii_case("auto") || ch == "0" {
                auto_radios.push(rname.clone());
            }
        }
        if let Err((code, msg)) =
            validate_radio_params(band, country, channel, htmode, txpower, bg_radar)
        {
            violations.push(GuardViolation {
                code,
                section: rname,
                message: msg,
            });
        }
    }

    let mut any_mlo = false;
    let mut any_11r = false;
    for iface in &ifaces {
        let iname = iface.name().unwrap_or("unnamed").to_string();
        if iface.get("ieee80211v").is_some() || !iface.get_list("ieee80211v").is_empty() {
            violations.push(GuardViolation {
                code: "ILLEGAL_IEEE80211V_KEY",
                section: iname.clone(),
                message: "illegal option 'ieee80211v' (use bss_transition / wnm_sleep_mode)".into(),
            });
        }

        if let Some(enc) = iface.get("encryption") {
            let needs_key = enc.starts_with("psk") || enc.starts_with("sae");
            if needs_key {
                let key = iface.get("key").unwrap_or("");
                let len = key.len();
                let is_64_hex = len == 64 && key.bytes().all(|b| b.is_ascii_hexdigit());
                if !((8..=63).contains(&len) || (enc.starts_with("psk") && is_64_hex)) {
                    violations.push(GuardViolation {
                        code: "INVALID_KEY_LENGTH",
                        section: iname.clone(),
                        message: "WPA/SAE passphrase must be 8..=63 bytes (or 64 hex for PSK)".into(),
                    });
                }
            }
        }

        let is_disabled = is_truthy(iface.get("disabled"));
        let is_mlo =
            !is_disabled && (is_truthy(iface.get("mlo")) || iface.name() == Some("zte_wifi7_mlo"));
        let is_11r = !is_disabled && is_truthy(iface.get("ieee80211r"));

        if is_mlo {
            any_mlo = true;
            if is_11r {
                violations.push(GuardViolation {
                    code: "MLO_11R_CONFLICT",
                    section: iname.clone(),
                    message: "Wi-Fi 7 MLO and 802.11r are mutually exclusive".into(),
                });
            }
            let mut devs: Vec<&str> = iface.get_list("device");
            if let Some(d) = iface.get("device") {
                if !devs.contains(&d) {
                    devs.push(d);
                }
            }
            for dev in devs {
                if let Some(radio) = pkg.section_by_name(dev) {
                    let ht = radio.get("htmode").unwrap_or("");
                    if !ht.starts_with("EHT") {
                        violations.push(GuardViolation {
                            code: "MLO_REQUIRES_EHT",
                            section: dev.to_string(),
                            message: format!(
                                "MLO-bound radio '{dev}' must use EHT* htmode, found '{ht}'"
                            ),
                        });
                    }
                }
            }
        }
        if is_11r {
            any_11r = true;
        }
    }

    if any_mlo && any_11r {
        violations.push(GuardViolation {
            code: "MLO_11R_CONFLICT",
            section: "wireless".into(),
            message: "cannot enable 802.11r while Wi-Fi 7 MLO is active".into(),
        });
    }
    if any_mlo && !auto_radios.is_empty() {
        violations.push(GuardViolation {
            code: "MLO_AUTO_CHANNEL_FORBIDDEN",
            section: auto_radios[0].clone(),
            message: "MLO requires fixed channels (channel=auto is forbidden)".into(),
        });
    }

    GuardReport {
        ok: violations.is_empty(),
        radios_checked: radios.len(),
        ifaces_checked: ifaces.len(),
        violations,
    }
}

/// Validate a JSON radio patch/config object (e.g. from API / RPC payloads).
pub fn validate_radio_json(val: &JsonValue) -> Result<(), Vec<GuardViolation>> {
    let mut violations = Vec::new();
    let Some(_) = val.as_obj() else {
        return Err(vec![GuardViolation {
            code: "INVALID_JSON",
            section: "radio".into(),
            message: "radio config must be a JSON object".into(),
        }]);
    };

    if val.get("ieee80211v").is_some() {
        violations.push(GuardViolation {
            code: "ILLEGAL_IEEE80211V_KEY",
            section: "radio".into(),
            message: "illegal key 'ieee80211v'".into(),
        });
    }

    let name = val.get_str("radio").unwrap_or("radio").to_string();
    let band = val.get_str("band").unwrap_or("5g");
    let country = val.get_str("country").unwrap_or("CN");
    let htmode = val.get_str("htmode").unwrap_or("");
    let channel_owned = val.get("channel").and_then(|v| match v {
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Int(n) => Some(n.to_string()),
        JsonValue::Uint(n) => Some(n.to_string()),
        _ => None,
    });
    let txpower_owned = val.get("txpower").and_then(|v| match v {
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Int(n) => Some(n.to_string()),
        JsonValue::Uint(n) => Some(n.to_string()),
        _ => None,
    });
    let bg_radar_owned = val.get("background_radar").and_then(|v| match v {
        JsonValue::Bool(b) => Some(if *b { "1".to_string() } else { "0".to_string() }),
        JsonValue::Str(s) => Some(s.clone()),
        JsonValue::Int(n) => Some(n.to_string()),
        JsonValue::Uint(n) => Some(n.to_string()),
        _ => None,
    });

    if let Err((code, msg)) = validate_radio_params(
        band,
        country,
        channel_owned.as_deref(),
        htmode,
        txpower_owned.as_deref(),
        bg_radar_owned.as_deref(),
    ) {
        violations.push(GuardViolation {
            code,
            section: name.clone(),
            message: msg,
        });
    }

    let mlo = val.get_bool("mlo").unwrap_or(false);
    let r11r = val.get_bool("ieee80211r").unwrap_or(false);
    if mlo && r11r {
        violations.push(GuardViolation {
            code: "MLO_11R_CONFLICT",
            section: name,
            message: "MLO and 802.11r are mutually exclusive".into(),
        });
    }

    if violations.is_empty() {
        Ok(())
    } else {
        Err(violations)
    }
}

/// Enforce `background_radar='0'` on every CN 160 MHz radio in `pkg`. Returns `true` if mutated.
pub fn enforce_cn_160_background_radar(pkg: &mut UciPackage) -> bool {
    let targets: Vec<String> = pkg
        .sections_of_type("wifi-device")
        .into_iter()
        .filter_map(|r| {
            let name = r.name()?;
            let country = r.get("country").unwrap_or("CN");
            let ht = r.get("htmode").unwrap_or("").to_ascii_uppercase();
            if country == "CN" && ht.ends_with("160") {
                Some(name.to_string())
            } else {
                None
            }
        })
        .collect();
    let mut changed = false;
    for sec in targets {
        if pkg.get(&sec, "background_radar") != Some("0") {
            changed |= pkg.set(&sec, "background_radar", "0");
        }
    }
    changed
}

/// Load `<root>/etc/config/wireless` and run full guard validation.
pub fn validate_wireless_root(root: &Path) -> io::Result<GuardReport> {
    let pkg = UciPackage::load(root, "wireless")?;
    Ok(validate_wireless_uci_pkg(&pkg))
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = Path::new("/").to_path_buf();
    let mut json_out = false;
    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--root" => {
                if let Some(p) = args.get(i + 1) {
                    root = Path::new(p).to_path_buf();
                    i += 2;
                    continue;
                }
                eprintln!("validate-radio: --root requires a path");
                return 2;
            }
            "--json" => json_out = true,
            "-h" | "--help" => {
                println!("Usage: ferro-wifi-ctl validate-radio [--root <dir>] [--json]");
                return 0;
            }
            other => {
                eprintln!("validate-radio: unknown argument '{other}'");
                return 2;
            }
        }
        i += 1;
    }

    match validate_wireless_root(&root) {
        Ok(rep) => {
            if json_out {
                println!("{}", rep.to_json());
            } else if rep.ok {
                println!(
                    "OK: {} radios, {} interfaces validated",
                    rep.radios_checked, rep.ifaces_checked
                );
            } else {
                for v in &rep.violations {
                    eprintln!("[{}] {}: {}", v.code, v.section, v.message);
                }
            }
            if rep.ok { 0 } else { 1 }
        }
        Err(e) => {
            eprintln!("validate-radio: failed to load wireless UCI: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD_MLO_UCI: &str = r#"
config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option country 'CN'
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
	option mlo '1'
	list device 'radio0'
	list device 'radio1'
	option mode 'ap'
	option network 'lan'
	option ssid 'Ferro7'
	option encryption 'sae-mixed'
	option key '12345678'
"#;

    #[test]
    fn valid_cn_eht160_mlo_passes_and_bg_radar_1_fails() {
        let pkg = UciPackage::parse(GOOD_MLO_UCI);
        let rep = validate_wireless_uci_pkg(&pkg);
        assert!(rep.ok, "unexpected violations: {:?}", rep.violations);

        let bad_bg = GOOD_MLO_UCI.replace("option background_radar '0'", "option background_radar '1'");
        let rep2 = validate_wireless_uci_pkg(&UciPackage::parse(&bad_bg));
        assert!(!rep2.ok);
        assert!(rep2
            .violations
            .iter()
            .any(|v| v.code == "CN_160_BG_RADAR_FORBIDDEN"));

        let mut fixed = UciPackage::parse(&bad_bg);
        assert!(enforce_cn_160_background_radar(&mut fixed));
        assert!(validate_wireless_uci_pkg(&fixed).ok);
    }

    #[test]
    fn mlo_11r_and_illegal_ieee80211v_and_cn_channels_enforced() {
        let with_11r = format!("{GOOD_MLO_UCI}\toption ieee80211r '1'\n");
        let rep = validate_wireless_uci_pkg(&UciPackage::parse(&with_11r));
        assert!(rep.violations.iter().any(|v| v.code == "MLO_11R_CONFLICT"));

        let with_11v = format!("{GOOD_MLO_UCI}\toption ieee80211v '1'\n");
        let rep_v = validate_wireless_uci_pkg(&UciPackage::parse(&with_11v));
        assert!(rep_v
            .violations
            .iter()
            .any(|v| v.code == "ILLEGAL_IEEE80211V_KEY"));

        assert!(is_valid_cn_5g_combo(36, "EHT160"));
        assert!(!is_valid_cn_5g_combo(149, "EHT160"));
        assert!(!is_valid_cn_5g_combo(165, "HE80"));
        assert!(is_valid_cn_5g_combo(165, "HE20"));
        assert!(!is_valid_cn_5g_combo(100, "EHT80"));
    }

    #[test]
    fn radio_json_validation_works() {
        let bad = JsonValue::parse(
            r#"{"radio":"radio1","band":"5g","country":"CN","channel":36,"htmode":"EHT160","background_radar":true}"#,
        )
        .unwrap();
        let errs = validate_radio_json(&bad).unwrap_err();
        assert_eq!(errs[0].code, "CN_160_BG_RADAR_FORBIDDEN");

        let good = JsonValue::parse(
            r#"{"radio":"radio1","band":"5g","country":"CN","channel":36,"htmode":"EHT160","background_radar":false}"#,
        )
        .unwrap();
        assert!(validate_radio_json(&good).is_ok());
    }
}
