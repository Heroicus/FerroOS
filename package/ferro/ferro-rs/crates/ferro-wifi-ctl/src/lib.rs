// SPDX-License-Identifier: GPL-2.0-only
//! `ferro-wifi-ctl`: Shared FerroOS Pure-Rust Wi-Fi Transport & Control Plane.
//!
//! Provides:
//! - [`ubus_wire`]: Zero-`libubus` pure-Rust `/var/run/ubus/ubus.sock` client & object server
//! - [`hapd_ctrl`]: Non-blocking `AF_UNIX SOCK_DGRAM` `hostapd` control client
//! - [`guard`]: Authoritative Wi-Fi radio & interface validator (CN EHT160 `background_radar=0`, MLO/11r)
//! - [`sync_local_wifi`]: Pure-Rust `sync-local-wifi` replacement (`ZMESH-FT-KH-v1`, `--restore`)
//! - [`hotplug_mac`]: Pure-Rust `09-zte-mt76-mac` & `09-zte-ath12k-mac` replacement
//! - [`rfkill`]: Pure-Rust MLO-aware `rc.button/rfkill` handler
//! - [`telemetry`]: In-process per-link MLO telemetry aggregator
//! - [`csa`]: W5 Channel & Spectrum Optimizer
//! - [`wifi7_status`]: Cross-platform Wi-Fi 7 MLO live status & UCI/hostapd/nl80211 engine

pub mod csa;
pub mod guard;
pub mod hapd_ctrl;
pub mod hotplug_mac;
pub mod rfkill;
pub mod sync_local_wifi;
pub mod telemetry;
pub mod ubus_wire;
pub mod wifi7_status;

const USAGE: &str = "\
Usage: ferro-wifi-ctl <command> [options]

Commands:
  sync-local-wifi [--restore] [--force] [--no-reload]
                                Sync /etc/config/zmesh -> /etc/config/wireless (FT-SAE & MLO-safe)
  hotplug-mac [--driver <mt76|ath12k|auto>] [--action <str>] [--devpath <str>] [--devicename <str>]
                                Seed LA macaddr_base, CN defaults, and purge phantom HIF2/mtwifi
  rfkill [--action <str>] [--seen <u64>] [--type <str>]
                                MLO-aware WLAN button / switch handler with 2s anti-mistouch guard
  validate-radio [--root <dir>] [--json]
                                Validate wireless UCI against CN EHT160 / MLO / 11r / 11v guards
  telemetry [--json]            Aggregate live nl80211 + hostapd + ubus per-link MLO telemetry
  optimize-channel [--apply] [--json] [--root <dir>]
                                Plan/apply W5 CN non-DFS channel & background_radar=0 CSA
  -h, --help                    Show this help message
";

fn basename(path: &str) -> &str {
    match path.rsplit('/').next() {
        Some(name) if !name.is_empty() => name,
        _ => path,
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    if let Some(arg0) = args.first() {
        if basename(arg0) == "sync-local-wifi" {
            return sync_local_wifi::run_cli(&args[1..]);
        }
    }

    let Some(sub) = args.get(1).map(String::as_str) else {
        print!("{USAGE}");
        return 0;
    };

    match sub {
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            0
        }
        "sync-local-wifi" => sync_local_wifi::run_cli(&args[2..]),
        "hotplug-mac" => hotplug_mac::run_cli(&args[2..]),
        "rfkill" => rfkill::run_cli(&args[2..]),
        "validate-radio" => guard::run_cli(&args[2..]),
        "telemetry" => telemetry::run_cli(&args[2..]),
        "optimize-channel" => csa::run_cli(&args[2..]),
        other => {
            eprintln!("ferro-wifi-ctl: unknown subcommand '{other}'\n{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn cli_help_and_argv0_sync_local_wifi_routing() {
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "sync-local-wifi", "--help"])), 0);
        assert_eq!(run_cli(&s(&["/usr/libexec/zmesh/sync-local-wifi", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "hotplug-mac", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "rfkill", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "validate-radio", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "telemetry", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "optimize-channel", "--help"])), 0);
        assert_eq!(run_cli(&s(&["ferro-wifi-ctl", "bogus"])), 2);
    }
}
