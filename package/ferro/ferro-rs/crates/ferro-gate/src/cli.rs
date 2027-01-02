// SPDX-License-Identifier: GPL-2.0-only
//! CLI dispatcher for the `ferro-gate` applet (`daemon`, `acme`, `stun`, `sec`, `validate`, `needs-daemon`).

use std::path::Path;

use crate::{acme, config::GateConfig, daemon, nft_sec, stun};

pub fn needs_daemon_exit_code(sysroot: Option<&Path>) -> i32 {
    match GateConfig::load(sysroot).and_then(|c| c.validate().map(|()| c)) {
        Ok(cfg) if cfg.needs_daemon() => 0,
        Ok(_) => 1,
        Err(e) => {
            eprintln!("ferro-gate config error: {e}");
            2
        }
    }
}

pub fn run_cli(args: &[String]) -> i32 {
    let sub = args.get(1).map(String::as_str).unwrap_or("help");
    match sub {
        "needs-daemon" => needs_daemon_exit_code(None),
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
    needs_daemon_exit_code(sysroot) == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{GateConfig, ListenerConfig};
    use ferro_common::tx::resolve_sysroot_path;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn needs_daemon_distinguishes_explicit_disable_from_config_error() {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("fg_cli_test_{}_{id}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("etc/config")).unwrap();

        // Missing file -> disabled (exit 1)
        assert_eq!(needs_daemon_exit_code(Some(&root)), 1);

        // Explicitly disabled valid config -> exit 1
        let mut cfg = GateConfig::default();
        cfg.global.enabled = false;
        cfg.save(Some(&root)).unwrap();
        assert_eq!(needs_daemon_exit_code(Some(&root)), 1);

        // Enabled with active listener -> exit 0
        cfg.global.enabled = true;
        cfg.listeners.push(ListenerConfig {
            id: "l1".to_string(),
            port: 8443,
            enabled: true,
            ..ListenerConfig::default()
        });
        cfg.save(Some(&root)).unwrap();
        assert_eq!(needs_daemon_exit_code(Some(&root)), 0);

        // Corrupted/duplicate global UCI -> exit 2 (keeps running daemon alive in init.d!)
        let uci_path = resolve_sysroot_path(Some(&root), crate::config::FERRO_GATE_UCI_PATH);
        fs::write(&uci_path, "config global 'a'\n\nconfig global 'b'\n").unwrap();
        assert_eq!(needs_daemon_exit_code(Some(&root)), 2);

        // Verify init.d & hotplug scripts implement clean rc=2 handling, ferro_sec flush, and procd.sh
        let init_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../ferro-core/files/etc/init.d/ferro-gate");
        let init_sh = fs::read_to_string(init_path).unwrap();
        assert!(init_sh.contains("stop_service()"));
        assert!(init_sh.contains("table inet ferro_sec"));
        assert!(init_sh.contains("\"$rc\" -eq 1"));

        let hp_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../ferro-core/files/etc/hotplug.d/iface/96-ferro-gate");
        let hp_sh = fs::read_to_string(hp_path).unwrap();
        assert!(hp_sh.contains("/lib/functions/procd.sh"));

        let _ = fs::remove_dir_all(&root);
    }
}
