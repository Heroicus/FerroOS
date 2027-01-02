// SPDX-License-Identifier: GPL-2.0-only
//! Unified FerroOS Pure-Rust multi-call binary (`/usr/sbin/ferro-core`,
//! legacy aliases `/usr/sbin/zte-core`, `/sbin/zwrt-core`).

mod dispatch;

use dispatch::{Action, Applet, ENGINE_BANNER};
use std::io::{self, Write};
use ferro_sys as _;

static APPLETS: &[Applet] = include!(concat!(env!("OUT_DIR"), "/applets.rs"));

fn run(raw_args: &[String]) -> i32 {
    match dispatch::resolve(APPLETS, raw_args) {
        Action::Run { applet_index, argv } => {
            #[cfg(feature = "platform-zte")]
            if APPLETS[applet_index].name == "zte-pond" {
                zte_pon_omci::shm::home::register_apps(zte_sqm_ctl::home_snapshot::collect);
            }
            (APPLETS[applet_index].entry)(&argv)
        }
        Action::List => {
            let _ = io::stdout().write_all(dispatch::format_list(APPLETS).as_bytes());
            0
        }
        Action::Version => {
            let mut out = String::with_capacity(ENGINE_BANNER.len() + 1);
            out.push_str(ENGINE_BANNER);
            out.push('\n');
            let _ = io::stdout().write_all(out.as_bytes());
            0
        }
        Action::Help { exit_code, unknown } => {
            let msg = dispatch::format_usage(APPLETS, unknown.as_deref());
            if exit_code == 0 {
                let _ = io::stdout().write_all(msg.as_bytes());
            } else {
                let _ = io::stderr().write_all(msg.as_bytes());
            }
            exit_code
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let code = run(&args);
    std::process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;

    const CORE_PRODUCTION_COUNT: usize = 17;
    const FERRO_API_COUNT: usize = if cfg!(feature = "ferro-api") { 1 } else { 0 };
    const PLATFORM_ZTE_COUNT: usize = if cfg!(feature = "platform-zte") { 22 } else { 0 };

    #[test]
    fn feature_matrix_registers_expected_applets_and_excludes_forbidden_ones() {
        let expected = CORE_PRODUCTION_COUNT + FERRO_API_COUNT + PLATFORM_ZTE_COUNT;
        assert_eq!(APPLETS.len(), expected);

        for forbidden in [
            "init",
            "sysupgrade",
            "zwrt-netd",
            "zte-agentd",
            "zte-mcp",
            "zwrt-cockpit",
        ] {
            assert!(
                dispatch::find_applet(APPLETS, forbidden).is_none(),
                "ferro-core must never register {forbidden}"
            );
        }

        // Core production applets and aliases are always present
        for core_applet in [
            "ferro-upgrade",
            "ferro-migrate",
            "ferro-pkg-restore",
            "ferro-ipsec",
            "ipsec-gw-ctl",
            "ferro-npu-proxy",
            "ferro-gate",
            "ferro-ops",
            "ferro-wifi-ctl",
            "sync-local-wifi",
            "usteerd",
            "zmeshd",
            "zmesh-agent",
            "zmesh-ctl",
            "zmesh-upgrade",
            "ferro-ota",
            "zte-ota",
            "zte-iptv-omcproxy",
            "zte-iptv-msd",
            "zte-iptv-ctl",
        ] {
            assert!(
                dispatch::find_applet(APPLETS, core_applet).is_some(),
                "missing core applet/alias {core_applet}"
            );
        }

        assert_eq!(
            dispatch::find_applet(APPLETS, "ferro-apid").is_some(),
            cfg!(feature = "ferro-api")
        );

        for zte_applet in [
            "zte-fttrd",
            "zwrt-olt",
            "npu-qos",
            "client-limits",
            "zx279133-wan-ports",
            "cpupin",
            "zte-lowlat",
            "sqm-npu-ctl",
            "sqm-npu-autorate",
            "zte-pon-calibrate",
            "zte-pond",
            "zte-pondctl",
            "pondctl",
            "zte-ponctl",
            "zte-pon-mgr",
            "zte-npu-status",
            "zte-mru",
            "zte-wifi7",
            "zte-diag",
            "zte-fwslot",
            "zte-wlan-caldata",
            "zx-sec-ctl",
        ] {
            assert_eq!(
                dispatch::find_applet(APPLETS, zte_applet).is_some(),
                cfg!(feature = "platform-zte"),
                "unexpected registration state for ZTE applet {zte_applet}"
            );
        }

        #[cfg(feature = "ferro-api")]
        {
            assert_eq!(run(&["/usr/sbin/ferro-apid".into(), "--help".into()]), 0);
            assert_eq!(run(&["/usr/sbin/ferro-apid".into(), "--version".into()]), 0);
            assert_eq!(
                run(&[
                    "/usr/sbin/ferro-core".into(),
                    "ferro-apid".into(),
                    "--check-config".into()
                ]),
                0
            );
        }
    }

    #[test]
    fn master_dispatch_accepts_ferro_core_zwrt_core_and_zte_core() {
        for master in ["ferro-core", "zwrt-core", "zte-core"] {
            assert_eq!(run(&[master.into(), "--version".into()]), 0);
            assert_eq!(run(&[master.into(), "--list".into()]), 0);
        }
        assert_eq!(run(&["/usr/sbin/ferro-ota".into(), "--help".into()]), 0);
        assert_eq!(run(&["/usr/sbin/zte-ota".into(), "--help".into()]), 0);
        #[cfg(feature = "platform-zte")]
        assert_eq!(run(&["/usr/sbin/zwrt-olt".into(), "--help".into()]), 0);
    }

    #[test]
    fn multicall_argv0_regression_all_safe_cli_applets() {
        let core_help_applets: &[&str] = &[
            "ferro-ipsec",
            "ipsec-gw-ctl",
            "ferro-ops",
            "ferro-wifi-ctl",
            "sync-local-wifi",
            "usteerd",
            "zmeshd",
            "zmesh-agent",
            "zmesh-ctl",
            "zmesh-upgrade",
            "ferro-upgrade",
            "ferro-migrate",
            "ferro-pkg-restore",
            "ferro-ota",
            "zte-ota",
        ];

        assert_eq!(run(&["/sbin/usteerd".into(), "--check-active".into()]), 0);

        for &applet in core_help_applets {
            assert_eq!(
                run(&[format!("/usr/sbin/{applet}"), "--help".into()]),
                0,
                "symlink invocation '/usr/sbin/{applet} --help' must return 0"
            );
            assert_eq!(
                run(&[
                    "/usr/sbin/ferro-core".into(),
                    applet.into(),
                    "--help".into()
                ]),
                0,
                "multicall invocation '/usr/sbin/ferro-core {applet} --help' must return 0"
            );
        }

        #[cfg(feature = "ferro-api")]
        {
            assert_eq!(run(&["/usr/sbin/ferro-apid".into(), "--help".into()]), 0);
            assert_eq!(
                run(&[
                    "/usr/sbin/ferro-core".into(),
                    "ferro-apid".into(),
                    "--help".into()
                ]),
                0
            );
        }

        #[cfg(feature = "platform-zte")]
        {
            let zte_help_applets: &[&str] = &[
                "zte-fttrd",
                "zwrt-olt",
                "zte-ponctl",
                "npu-qos",
                "client-limits",
                "cpupin",
                "zte-lowlat",
                "zte-diag",
                "zte-pon-calibrate",
            ];
            for &applet in zte_help_applets {
                assert_eq!(
                    run(&[format!("/usr/sbin/{applet}"), "--help".into()]),
                    0,
                    "symlink invocation '/usr/sbin/{applet} --help' must return 0"
                );
                assert_eq!(
                    run(&[
                        "/usr/sbin/ferro-core".into(),
                        applet.into(),
                        "--help".into()
                    ]),
                    0,
                    "multicall invocation '/usr/sbin/ferro-core {applet} --help' must return 0"
                );
            }
            for &(applet, subcmd) in &[
                ("zte-pon-mgr", "capabilities"),
                ("sqm-npu-ctl", "status"),
            ] {
                assert_eq!(
                    run(&[format!("/usr/sbin/{applet}"), subcmd.into()]),
                    0,
                    "symlink invocation '/usr/sbin/{applet} {subcmd}' must return 0"
                );
                assert_eq!(
                    run(&[
                        "/usr/sbin/ferro-core".into(),
                        applet.into(),
                        subcmd.into()
                    ]),
                    0,
                    "multicall invocation '/usr/sbin/ferro-core {applet} {subcmd}' must return 0"
                );
            }
        }

        // Core read-only CLI applet
        assert_eq!(
            run(&["/usr/sbin/zte-iptv-ctl".into(), "preview-opt60".into()]),
            0
        );
        assert_eq!(
            run(&[
                "/usr/sbin/ferro-core".into(),
                "zte-iptv-ctl".into(),
                "preview-opt60".into()
            ]),
            0
        );

        // Lock in ferro-ipsec d882b0ef for actual subcommand dispatch (not just `--help`).
        let root = std::env::temp_dir().join(format!(
            "ferro-core-bin-ipsec-argv0-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let root_s = root.to_string_lossy().into_owned();
        assert_eq!(
            run(&[
                "/usr/sbin/ferro-ipsec".into(),
                "status".into(),
                "--root".into(),
                root_s.clone(),
                "--json".into(),
            ]),
            0
        );
        assert_eq!(
            run(&[
                "/usr/sbin/ferro-core".into(),
                "ferro-ipsec".into(),
                "status".into(),
                "--root".into(),
                root_s,
                "--json".into(),
            ]),
            0
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
