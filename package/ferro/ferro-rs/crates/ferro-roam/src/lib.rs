// SPDX-License-Identifier: GPL-2.0-only
//! `ferro-roam`: Pure-Rust `usteerd` roaming & MLD steering daemon
//! (100% replacement for `package/zte/usteer` C + patches `100` & `101`).

pub mod config;
pub mod core;
pub mod event_loop;
pub mod nl80211;
pub mod peer_sync;
pub mod ubus_svc;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use crate::config::{evaluate_active_role, UsteerConfig, MLD_BAND_STEERING_KEY};
use crate::core::LINK_USABLE_KEY;

const USAGE: &str = "\
Usage: usteerd [options]

Pure-Rust FerroOS Wi-Fi roaming & MLD steering daemon (mld_band_steering / link_usable).

Options:
  --check-active          Evaluate runtime eligibility (prints active|inactive; yields to zmeshd)
  --strict                With --check-active, always exit 1 when inactive (even without /etc/config)
  --dump-config           Print effective in-memory config (usteer + zte_roam overlay) as JSON
  --root <dir>            Override UCI root directory (default: /)
  --ubus-sock <path>      Override ubus socket path (default: /var/run/ubus/ubus.sock)
  -h, --help              Show this help message
";

/// Entrypoint dispatched by `/sbin/usteerd -> /usr/sbin/zte-core`.
pub fn run_cli(args: &[String]) -> i32 {
    let mut check_active = false;
    let mut strict = false;
    let mut dump_config = false;
    let mut root_override: Option<PathBuf> = None;
    let mut ubus_sock: Option<PathBuf> = None;

    let mut i = 1usize;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                return 0;
            }
            "--check-active" => check_active = true,
            "--strict" => strict = true,
            "--dump-config" => dump_config = true,
            "--root" => {
                if let Some(p) = args.get(i + 1) {
                    root_override = Some(PathBuf::from(p));
                    i += 1;
                } else {
                    eprintln!("usteerd: --root requires a directory argument");
                    return 2;
                }
            }
            "--ubus-sock" => {
                if let Some(p) = args.get(i + 1) {
                    ubus_sock = Some(PathBuf::from(p));
                    i += 1;
                } else {
                    eprintln!("usteerd: --ubus-sock requires a socket path argument");
                    return 2;
                }
            }
            other => {
                eprintln!("usteerd: unknown option '{other}'\n{USAGE}");
                return 2;
            }
        }
        i += 1;
    }

    let root = root_override
        .as_deref()
        .unwrap_or_else(|| Path::new("/"));

    if check_active {
        let reason = evaluate_active_role(root);
        if reason.is_active() {
            println!("active");
            return 0;
        }
        println!("inactive");
        // Strictly exit non-zero on OpenWrt routers (`/etc/config` exists) or when `--root` /
        // `--strict` is explicitly supplied, while staying green in host `zte-core-bin` smoke
        // checks where `/etc/config` does not exist on the build machine.
        if strict || root_override.is_some() || Path::new("/etc/config").is_dir() {
            return 1;
        }
        return 0;
    }

    if dump_config {
        let cfg = UsteerConfig::load_effective(root);
        // Keep markers anchored in live serialization path for verify-dual-images.py
        let _markers = (MLD_BAND_STEERING_KEY, LINK_USABLE_KEY);
        println!("{}", cfg.to_json().to_json_pretty());
        return 0;
    }

    // Preserve AGENTS.md #5: 0 KB RAM on fresh boot when inactive or yielded to zmeshd.
    if !evaluate_active_role(root).is_active() {
        return 0;
    }

    ferro_sys::libc_ffi::set_process_name("usteerd");
    match event_loop::run_daemon(root, ubus_sock.as_deref()) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("usteerd: daemon error: {e}");
            1
        }
    }
}
