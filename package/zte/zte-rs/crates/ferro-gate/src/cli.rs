// SPDX-License-Identifier: GPL-2.0-only
//! CLI dispatcher for the `ferro-gate` applet (`daemon`, `acme`, `stun`, `sec`, `validate`, `needs-daemon`).

use std::path::Path;

use crate::{acme, config::GateConfig, daemon, nft_sec, stun};

pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.get(1).map(String::as_str).unwrap_or("help");
    match sub {
        "needs-daemon" => match GateConfig::load(None) {
            Ok(cfg) if cfg.needs_daemon() => 0,
            _ => 1,
        },
        "validate" => match GateConfig::load(None).and_then(|c| c.validate()) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("ferro-gate validate failed: {e}");
                1
            }
        },
        "daemon" => daemon::run_daemon(None),
        "sec" => nft_sec::run_sec_cli(&args[2..], None),
        "acme" => acme::run_acme_cli(&args[2..], None),
        "stun" => stun::run_stun_cli(&args[2..], None),
        _ => {
            eprintln!("Usage: ferro-gate <daemon|acme|stun|sec|validate|needs-daemon>");
            2
        }
    }
}

pub fn check_needs_daemon(sysroot: Option<&Path>) -> bool {
    GateConfig::load(sysroot)
        .map(|c| c.needs_daemon())
        .unwrap_or(false)
}
