// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust replacement for `target/linux/zte/base-files/etc/rc.button/rfkill`.
//!
//! - 2-second anti-mistouch guard (`pressed` -> exit 2, `timeout` -> blink `green:wlan`,
//!   `released` with `SEEN < 2` -> restore LED & ignore).
//! - MLO-aware toggle: toggles `wireless.zte_wifi7_mlo.disabled` and clears stale
//!   radio-level `disabled='1'` on bound radios when re-enabling.
//! - Non-MLO mode: toggles all `wifi-device` radios uniformly (supporting both pushbutton
//!   and `TYPE="switch"`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;

use crate::ubus_wire::UbusClient;

const WLAN_LED_REL: &str = "sys/class/leds/green:wlan";

#[derive(Clone, Debug)]
pub struct RfkillOptions {
    pub action: String,
    pub seen: u64,
    pub btn_type: String,
    pub board: String,
    pub root: PathBuf,
    pub no_reload: bool,
}

impl RfkillOptions {
    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        let mut action = env::var("ACTION").unwrap_or_default();
        let mut seen: u64 = env::var("SEEN")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        let mut btn_type = env::var("TYPE").unwrap_or_default();
        let mut board = env::var("BOARD").unwrap_or_default();
        let mut root = PathBuf::from("/");
        let mut no_reload = false;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--action" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--action requires a value".to_string());
                    };
                    action = v.clone();
                    i += 2;
                    continue;
                }
                "--seen" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--seen requires a value".to_string());
                    };
                    seen = if v.trim().is_empty() {
                        0
                    } else {
                        v.trim()
                            .parse::<u64>()
                            .map_err(|_| format!("invalid --seen value '{v}'"))?
                    };
                    i += 2;
                    continue;
                }
                "--type" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--type requires a value".to_string());
                    };
                    btn_type = v.clone();
                    i += 2;
                    continue;
                }
                "--board" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--board requires a value".to_string());
                    };
                    board = v.clone();
                    i += 2;
                    continue;
                }
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--root requires a path".to_string());
                    };
                    root = PathBuf::from(v);
                    no_reload = true;
                    i += 2;
                    continue;
                }
                "--no-reload" => no_reload = true,
                other => return Err(format!("unknown argument '{other}'")),
            }
            i += 1;
        }

        if board.is_empty() {
            board = fs::read_to_string(root.join("tmp/sysinfo/board_name"))
                .unwrap_or_default()
                .trim()
                .to_string();
        }

        Ok(Self {
            action,
            seen,
            btn_type,
            board,
            root,
            no_reload,
        })
    }
}

fn blink_wlan_led(root: &Path) {
    let led = root.join(WLAN_LED_REL);
    let trig = led.join("trigger");
    if trig.exists() {
        let _ = fs::write(&trig, "timer\n");
        let on = led.join("delay_on");
        let off = led.join("delay_off");
        if on.exists() {
            let _ = fs::write(&on, "100\n");
        }
        if off.exists() {
            let _ = fs::write(&off, "100\n");
        }
    }
}

fn restore_wlan_led(root: &Path) {
    let trig = root.join(WLAN_LED_REL).join("trigger");
    if !trig.exists() {
        return;
    }
    let avail = fs::read_to_string(&trig).unwrap_or_default();
    let has_phy0radio = avail
        .split_ascii_whitespace()
        .any(|tok| tok.trim_matches(['[', ']']) == "phy0radio");
    if has_phy0radio {
        let _ = fs::write(&trig, "phy0radio\n");
    } else {
        let _ = fs::write(&trig, "none\n");
    }
}

fn trigger_wifi_reload(opts: &RfkillOptions) {
    if opts.no_reload || opts.root != Path::new("/") {
        return;
    }
    if let Ok(mut cli) = UbusClient::connect_default() {
        if cli
            .call("network", "reload", &JsonValue::Object(Vec::new()))
            .is_ok()
        {
            return;
        }
    }
    let _ = Command::new("/sbin/wifi").arg("reload").status();
}

/// Execute the rfkill button/switch action, returning the exact rc.button exit code (`0` or `2`).
pub fn execute(opts: &RfkillOptions) -> Result<i32, String> {
    if opts.board == "zte,g100-vid121" {
        if opts.action != "released" {
            return Ok(0);
        }
        if opts.root == Path::new("/") && Path::new("/usr/sbin/ferro-apid").exists() {
            let _ = Command::new("/usr/sbin/ferro-apid")
                .args(["--vid121-panel", "rfkill"])
                .status();
        }
        return Ok(0);
    }

    if opts.btn_type.is_empty() {
        match opts.action.as_str() {
            "pressed" => return Ok(2),
            "timeout" => {
                blink_wlan_led(&opts.root);
                return Ok(0);
            }
            "released" => {
                restore_wlan_led(&opts.root);
                if opts.seen < 2 {
                    return Ok(0);
                }
            }
            _ => return Ok(0),
        }
    } else if opts.action != "released" && opts.action != "pressed" {
        return Ok(0);
    }

    let mut pkg = UciPackage::load(&opts.root, "wireless")
        .map_err(|e| format!("failed to load wireless UCI: {e}"))?;

    let mlo_mode = pkg.get("zte_wifi7_mlo", "mlo") == Some("1");
    if mlo_mode && opts.btn_type.is_empty() {
        let mlo_dis = pkg.get("zte_wifi7_mlo", "disabled") == Some("1");
        let mut bound_devs: Vec<String> = pkg
            .get_list("zte_wifi7_mlo", "device")
            .into_iter()
            .map(str::to_string)
            .collect();
        if bound_devs.is_empty() {
            if let Some(d) = pkg.get("zte_wifi7_mlo", "device") {
                for tok in d.split(|c: char| c.is_ascii_whitespace() || c == ',') {
                    if !tok.is_empty() {
                        bound_devs.push(tok.to_string());
                    }
                }
            }
        }
        if bound_devs.is_empty() {
            bound_devs = vec!["radio0".into(), "radio1".into()];
        }

        let any_radio_dis = bound_devs
            .iter()
            .any(|dev| pkg.get(dev, "disabled") == Some("1"));

        if mlo_dis || any_radio_dis {
            pkg.set("zte_wifi7_mlo", "disabled", "0");
            for dev in &bound_devs {
                pkg.delete_option(dev, "disabled");
            }
        } else {
            pkg.set("zte_wifi7_mlo", "disabled", "1");
        }
        pkg.save_if_dirty()
            .map_err(|e| format!("failed to save wireless UCI: {e}"))?;
        trigger_wifi_reload(opts);
        return Ok(0);
    }

    let radio_names: Vec<String> = pkg
        .sections_of_type("wifi-device")
        .into_iter()
        .filter_map(|s| s.name().map(str::to_string))
        .collect();

    let next_disabled = if opts.btn_type == "switch" {
        if opts.action == "released" { "1" } else { "0" }
    } else {
        let any_enabled = radio_names
            .iter()
            .any(|r| pkg.get(r, "disabled") != Some("1"));
        if any_enabled { "1" } else { "0" }
    };

    for r in &radio_names {
        pkg.set(r, "disabled", next_disabled);
    }
    pkg.save_if_dirty()
        .map_err(|e| format!("failed to save wireless UCI: {e}"))?;
    trigger_wifi_reload(opts);
    Ok(0)
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: ferro-wifi-ctl rfkill [--action <pressed|timeout|released>] [--seen <u64>] [--type <\"\"|switch>] [--root <dir>]"
        );
        return 0;
    }
    let opts = match RfkillOptions::from_env_and_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rfkill: {e}");
            return 2;
        }
    };
    match execute(&opts) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("rfkill: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferro-rfkill-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join(WLAN_LED_REL)).unwrap();
        fs::write(
            dir.join(WLAN_LED_REL).join("trigger"),
            "none timer [phy0radio]\n",
        )
        .unwrap();
        fs::write(dir.join(WLAN_LED_REL).join("delay_on"), "0\n").unwrap();
        fs::write(dir.join(WLAN_LED_REL).join("delay_off"), "0\n").unwrap();
        dir
    }

    #[test]
    fn anti_mistouch_led_and_mlo_toggle_clears_stale_radio_disabled() {
        let root = temp_root("mlo");
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio0'
	option band '2g'
	option disabled '1'

config wifi-device 'radio1'
	option band '5g'

config wifi-iface 'zte_wifi7_mlo'
	option mlo '1'
	list device 'radio0'
	list device 'radio1'
	option disabled '0'
"#,
        )
        .unwrap();

        let mk = |action: &str, seen: &str, ty: &str| {
            let args: Vec<String> = [
                "--action",
                action,
                "--seen",
                seen,
                "--type",
                ty,
                "--root",
                root.to_str().unwrap(),
            ]
            .iter()
            .map(|s| s.to_string())
            .collect();
            RfkillOptions::from_env_and_args(&args).unwrap()
        };

        // 1. pressed -> exit 2
        assert_eq!(execute(&mk("pressed", "0", "")).unwrap(), 2);
        // 2. timeout -> blink LED
        assert_eq!(execute(&mk("timeout", "2", "")).unwrap(), 0);
        assert_eq!(
            fs::read_to_string(root.join(WLAN_LED_REL).join("trigger")).unwrap(),
            "timer\n"
        );
        assert_eq!(
            fs::read_to_string(root.join(WLAN_LED_REL).join("delay_on")).unwrap(),
            "100\n"
        );
        // Restore available trigger list so restore_wlan_led sees phy0radio
        fs::write(
            root.join(WLAN_LED_REL).join("trigger"),
            "none [timer] phy0radio\n",
        )
        .unwrap();

        // 3. released with seen=1 -> anti-mistouch guard restores LED and does NOT touch UCI
        assert_eq!(execute(&mk("released", "1", "")).unwrap(), 0);
        assert_eq!(
            fs::read_to_string(root.join(WLAN_LED_REL).join("trigger")).unwrap(),
            "phy0radio\n"
        );
        let p0 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(p0.get("radio0", "disabled"), Some("1"));

        // 4. released with seen=2 -> since radio0 was stale disabled='1', re-enables MLO & deletes radio0.disabled
        assert_eq!(execute(&mk("released", "2", "")).unwrap(), 0);
        let p1 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(p1.get("zte_wifi7_mlo", "disabled"), Some("0"));
        assert!(p1.get("radio0", "disabled").is_none());

        // 5. released again with seen=3 -> pauses MLO (disabled='1')
        assert_eq!(execute(&mk("released", "3", "")).unwrap(), 0);
        let p2 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(p2.get("zte_wifi7_mlo", "disabled"), Some("1"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn non_mlo_pushbutton_and_switch_toggle_all_radios() {
        let root = temp_root("nonmlo");
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio0'
	option band '2g'
	option disabled '0'

config wifi-device 'radio1'
	option band '5g'
	option disabled '0'
"#,
        )
        .unwrap();

        let sw_off = RfkillOptions {
            action: "released".into(),
            seen: 0,
            btn_type: "switch".into(),
            board: String::new(),
            root: root.clone(),
            no_reload: true,
        };
        assert_eq!(execute(&sw_off).unwrap(), 0);
        let p1 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(p1.get("radio0", "disabled"), Some("1"));
        assert_eq!(p1.get("radio1", "disabled"), Some("1"));

        let sw_on = RfkillOptions {
            action: "pressed".into(),
            seen: 0,
            btn_type: "switch".into(),
            board: String::new(),
            root: root.clone(),
            no_reload: true,
        };
        assert_eq!(execute(&sw_on).unwrap(), 0);
        let p2 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(p2.get("radio0", "disabled"), Some("0"));
        assert_eq!(p2.get("radio1", "disabled"), Some("0"));

        let _ = fs::remove_dir_all(&root);
    }
}
