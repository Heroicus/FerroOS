// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust per-SSID & per-LAN-port netdev hotplug `tc` rate-limit applicator
//! (`ferro-ops iface-limits`).
//!
//! Replaces `/etc/hotplug.d/net/95-ferro-iface-limits` shell/UCI parsing with direct
//! `ferro_common::uci::UciPackage` reads and deterministic, non-destructive `tc`
//! invocation on managed egress handle `7f00:` and ingress `clsact` pref `49150`
//! handle `0x7f01`.

use std::env;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ferro_common::uci::UciPackage;

use crate::resolve_root;

pub const MAX_LIMIT_MBPS: u64 = 2_500;
pub const TC_EGRESS_HANDLE: &str = "7f00:";
pub const TC_INGRESS_PREF: &str = "49150";
pub const TC_INGRESS_HANDLE: &str = "0x7f01";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceLimitRule {
    pub ifname: String,
    pub enabled: bool,
    pub up_mbps: u64,
    pub down_mbps: u64,
}

/// Injectable `tc` execution seam for deterministic offline unit tests.
pub trait TcRunner {
    fn qdisc_show(&self, dev: &str) -> Option<String>;
    fn exec_tc(&self, args: &[String]);
}

#[derive(Debug, Default, Clone, Copy)]
pub struct SystemTcRunner;

impl SystemTcRunner {
    fn resolve_bin() -> Option<&'static str> {
        if Path::new("/sbin/tc").exists() {
            Some("/sbin/tc")
        } else if Path::new("/usr/sbin/tc").exists() {
            Some("/usr/sbin/tc")
        } else {
            Some("tc")
        }
    }
}

impl TcRunner for SystemTcRunner {
    fn qdisc_show(&self, dev: &str) -> Option<String> {
        let bin = Self::resolve_bin()?;
        let out = Command::new(bin)
            .args(["qdisc", "show", "dev", dev])
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        out.status
            .success()
            .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    }

    fn exec_tc(&self, args: &[String]) {
        let Some(bin) = Self::resolve_bin() else {
            return;
        };
        let _ = Command::new(bin)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

/// Accepted netdev hotplug actions.
pub fn is_supported_action(action: &str) -> bool {
    matches!(action, "add" | "move" | "online")
}

/// Strict Linux netdev name validation matching `95-ferro-iface-limits` (<= 15 chars,
/// no leading `-`/`.`, no `..`, ASCII `[A-Za-z0-9._-]`).
pub fn is_valid_ifname(name: &str) -> bool {
    if name.is_empty() || name.len() > 15 {
        return false;
    }
    if name.starts_with('-') || name.starts_with('.') || name.contains("..") {
        return false;
    }
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Safe `tbf` / `police` burst size in KiB (`clamp(mbps * 2, 32, 8192)`).
pub fn calc_burst_kib(mbps: u64) -> u64 {
    mbps.saturating_mul(2).clamp(32, 8_192)
}

/// Check whether `tc qdisc show dev <dev>` contains our managed `7f00:` root qdisc.
pub fn tc_output_has_managed_egress(stdout: &str) -> bool {
    for line in stdout.lines() {
        let mut has_handle = false;
        let mut is_root = false;
        for tok in line.split_ascii_whitespace() {
            if tok == TC_EGRESS_HANDLE {
                has_handle = true;
            } else if tok == "root" {
                is_root = true;
            }
        }
        if has_handle && is_root {
            return true;
        }
    }
    false
}

fn parse_uci_bool(raw: Option<&str>) -> bool {
    matches!(
        raw.map(str::trim).unwrap_or("").to_ascii_lowercase().as_str(),
        "1" | "true" | "yes" | "on" | "enabled"
    )
}

fn parse_uci_mbps(raw: Option<&str>) -> u64 {
    let s = raw.map(str::trim).unwrap_or("");
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return 0;
    }
    s.parse::<u64>().unwrap_or(0).min(MAX_LIMIT_MBPS)
}

/// Load all matching `config iface_limit` sections for `dev` from `<root>/etc/config/ferro_iface_limits`.
pub fn load_rules_for_dev(root: &Path, dev: &str) -> io::Result<Vec<IfaceLimitRule>> {
    let pkg = match UciPackage::load(root, "ferro_iface_limits") {
        Ok(p) => p,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut rules = Vec::new();
    for sec in pkg.sections_of_type("iface_limit") {
        let Some(ifname) = sec.get("ifname").map(str::trim) else {
            continue;
        };
        if ifname != dev {
            continue;
        }
        rules.push(IfaceLimitRule {
            ifname: ifname.to_string(),
            enabled: parse_uci_bool(sec.get("enabled")),
            up_mbps: parse_uci_mbps(sec.get("up_mbps")),
            down_mbps: parse_uci_mbps(sec.get("down_mbps")),
        });
    }
    Ok(rules)
}

/// Plan exact, non-destructive `tc` argument vectors for one `iface_limit` rule.
pub fn plan_tc_commands(rule: &IfaceLimitRule, has_managed_egress: bool) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let dev = rule.ifname.as_str();

    // Egress (client download limit) on managed root handle 7f00:
    if rule.enabled && rule.down_mbps > 0 {
        let burst = calc_burst_kib(rule.down_mbps);
        cmds.push(vec![
            "qdisc".into(),
            "replace".into(),
            "dev".into(),
            dev.into(),
            "root".into(),
            "handle".into(),
            TC_EGRESS_HANDLE.into(),
            "tbf".into(),
            "rate".into(),
            format!("{}mbit", rule.down_mbps),
            "burst".into(),
            format!("{burst}k"),
            "latency".into(),
            "50ms".into(),
        ]);
    } else if has_managed_egress {
        cmds.push(vec![
            "qdisc".into(),
            "del".into(),
            "dev".into(),
            dev.into(),
            "root".into(),
            "handle".into(),
            TC_EGRESS_HANDLE.into(),
        ]);
    }

    // Ingress (client upload limit) on clsact pref 49150 handle 0x7f01
    if rule.enabled && rule.up_mbps > 0 {
        let burst = calc_burst_kib(rule.up_mbps);
        cmds.push(vec![
            "qdisc".into(),
            "add".into(),
            "dev".into(),
            dev.into(),
            "clsact".into(),
        ]);
        cmds.push(vec![
            "filter".into(),
            "del".into(),
            "dev".into(),
            dev.into(),
            "ingress".into(),
            "pref".into(),
            TC_INGRESS_PREF.into(),
        ]);
        cmds.push(vec![
            "filter".into(),
            "replace".into(),
            "dev".into(),
            dev.into(),
            "ingress".into(),
            "pref".into(),
            TC_INGRESS_PREF.into(),
            "handle".into(),
            TC_INGRESS_HANDLE.into(),
            "protocol".into(),
            "all".into(),
            "matchall".into(),
            "action".into(),
            "police".into(),
            "rate".into(),
            format!("{}mbit", rule.up_mbps),
            "burst".into(),
            format!("{burst}k"),
            "drop".into(),
        ]);
    } else {
        cmds.push(vec![
            "filter".into(),
            "del".into(),
            "dev".into(),
            dev.into(),
            "ingress".into(),
            "pref".into(),
            TC_INGRESS_PREF.into(),
        ]);
    }

    cmds
}

/// Apply persisted `ferro_iface_limits` UCI rules for `dev` on hotplug `action`.
/// Returns the number of matching `iface_limit` sections processed.
pub fn apply_iface_limits(
    root: &Path,
    dev: &str,
    action: &str,
    tc: &dyn TcRunner,
) -> Result<usize, String> {
    if !is_supported_action(action) {
        return Ok(0);
    }
    if !is_valid_ifname(dev) {
        return Ok(0);
    }
    let sys_dev = resolve_root(root, "/sys/class/net").join(dev);
    if !sys_dev.is_dir() {
        return Ok(0);
    }

    let rules = load_rules_for_dev(root, dev)
        .map_err(|e| format!("failed reading /etc/config/ferro_iface_limits: {e}"))?;
    if rules.is_empty() {
        return Ok(0);
    }

    for rule in &rules {
        let has_egress = if rule.enabled && rule.down_mbps > 0 {
            false
        } else {
            tc.qdisc_show(dev)
                .is_some_and(|out| tc_output_has_managed_egress(&out))
        };
        for cmd in plan_tc_commands(rule, has_egress) {
            tc.exec_tc(&cmd);
        }
    }
    Ok(rules.len())
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut dev = String::new();
    let mut action = String::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a.strip_prefix("--dev=") {
            dev = v.to_string();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--action=") {
            action = v.to_string();
            i += 1;
        } else if let Some(v) = a.strip_prefix("--root=") {
            root = PathBuf::from(v);
            i += 1;
        } else {
            match a {
                "--dev" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops iface-limits: --dev requires an interface name");
                        return 2;
                    };
                    dev = v.clone();
                    i += 2;
                }
                "--action" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops iface-limits: --action requires an action");
                        return 2;
                    };
                    action = v.clone();
                    i += 2;
                }
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops iface-limits: --root requires a path");
                        return 2;
                    };
                    root = PathBuf::from(v);
                    i += 2;
                }
                "-h" | "--help" => {
                    println!(
                        "Usage: ferro-ops iface-limits --dev <ifname> --action <act> [--root <dir>]"
                    );
                    return 0;
                }
                other => {
                    eprintln!("ferro-ops iface-limits: unknown argument '{other}'");
                    return 2;
                }
            }
        }
    }

    // OpenWrt net hotplug may supply DEVICENAME when INTERFACE is empty.
    if dev.is_empty() {
        dev = env::var("INTERFACE")
            .ok()
            .filter(|s| !s.is_empty())
            .or_else(|| env::var("DEVICENAME").ok())
            .unwrap_or_default();
    }
    if action.is_empty() {
        action = env::var("ACTION").unwrap_or_default();
    }

    match apply_iface_limits(&root, &dev, &action, &SystemTcRunner) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("ferro-ops iface-limits: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "ferro-ops-iface-limits-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    struct MockTc {
        qdisc_output: Option<String>,
        calls: RefCell<Vec<Vec<String>>>,
    }

    impl MockTc {
        fn new(qdisc_output: Option<&str>) -> Self {
            Self {
                qdisc_output: qdisc_output.map(String::from),
                calls: RefCell::new(Vec::new()),
            }
        }
    }

    impl TcRunner for MockTc {
        fn qdisc_show(&self, _dev: &str) -> Option<String> {
            self.qdisc_output.clone()
        }

        fn exec_tc(&self, args: &[String]) {
            self.calls.borrow_mut().push(args.to_vec());
        }
    }

    #[test]
    fn validates_ifnames_burst_and_managed_egress_detection() {
        assert!(is_valid_ifname("lan2"));
        assert!(is_valid_ifname("phy0.1-ap0"));
        assert!(is_valid_ifname("zte-mld0"));
        for bad in ["", "-lan1", ".hidden", "a..b", "lan1;id", "abcdefghijklmnop"] {
            assert!(!is_valid_ifname(bad), "must reject '{bad}'");
        }

        assert_eq!(calc_burst_kib(1), 32);
        assert_eq!(calc_burst_kib(10), 32);
        assert_eq!(calc_burst_kib(100), 200);
        assert_eq!(calc_burst_kib(2500), 5000);
        assert_eq!(calc_burst_kib(9999), 8192);

        assert!(tc_output_has_managed_egress(
            "qdisc tbf 7f00: root refcnt 2 rate 100Mbit burst 200Kb lat 50ms\n"
        ));
        assert!(tc_output_has_managed_egress(
            "qdisc root 7f00: tbf rate 50Mbit\n"
        ));
        assert!(!tc_output_has_managed_egress(
            "qdisc fq_codel 0: root refcnt 2 limit 10240p\n"
        ));
    }

    #[test]
    fn applies_egress_and_ingress_from_uci_and_clamps_2500mbps() {
        let root = temp_root("apply");
        fs::create_dir_all(resolve_root(&root, "/sys/class/net/phy0-ap1")).unwrap();
        fs::create_dir_all(resolve_root(&root, "/etc/config")).unwrap();
        fs::write(
            resolve_root(&root, "/etc/config/ferro_iface_limits"),
            "\
config globals 'main'
\toption enabled '1'

config iface_limit 'phy0_ap1'
\toption kind 'ssid'
\toption ifname 'phy0-ap1'
\toption enabled '1'
\toption down_mbps '100'
\toption up_mbps '5000'

config iface_limit 'lan2'
\toption kind 'lan_port'
\toption ifname 'lan2'
\toption enabled '1'
\toption down_mbps '50'
\toption up_mbps '20'
",
        )
        .unwrap();

        let tc = MockTc::new(None);
        let applied = apply_iface_limits(&root, "phy0-ap1", "add", &tc).unwrap();
        assert_eq!(applied, 1);

        let calls = tc.calls.borrow();
        assert_eq!(calls.len(), 4);
        assert_eq!(
            calls[0],
            vec![
                "qdisc", "replace", "dev", "phy0-ap1", "root", "handle", "7f00:", "tbf",
                "rate", "100mbit", "burst", "200k", "latency", "50ms"
            ]
        );
        assert_eq!(calls[1], vec!["qdisc", "add", "dev", "phy0-ap1", "clsact"]);
        assert_eq!(
            calls[2],
            vec!["filter", "del", "dev", "phy0-ap1", "ingress", "pref", "49150"]
        );
        // up_mbps=5000 clamped to 2500 -> burst=5000k
        assert_eq!(
            calls[3],
            vec![
                "filter", "replace", "dev", "phy0-ap1", "ingress", "pref", "49150",
                "handle", "0x7f01", "protocol", "all", "matchall", "action", "police",
                "rate", "2500mbit", "burst", "5000k", "drop"
            ]
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn disabled_rule_cleans_only_managed_7f00_and_never_touches_foreign_qdisc() {
        let root = temp_root("disabled");
        fs::create_dir_all(resolve_root(&root, "/sys/class/net/lan2")).unwrap();
        fs::create_dir_all(resolve_root(&root, "/etc/config")).unwrap();
        fs::write(
            resolve_root(&root, "/etc/config/ferro_iface_limits"),
            "\
config iface_limit 'lan2'
\toption ifname 'lan2'
\toption enabled '0'
\toption down_mbps '100'
\toption up_mbps '50'
",
        )
        .unwrap();

        // 1. Foreign root qdisc (fq_codel 0:): MUST NOT delete root qdisc, only ingress pref 49150
        let tc_foreign = MockTc::new(Some("qdisc fq_codel 0: root refcnt 2\n"));
        assert_eq!(apply_iface_limits(&root, "lan2", "online", &tc_foreign).unwrap(), 1);
        assert_eq!(
            *tc_foreign.calls.borrow(),
            vec![vec!["filter", "del", "dev", "lan2", "ingress", "pref", "49150"]]
        );

        // 2. Managed 7f00: root qdisc: deletes BOTH 7f00: root and ingress pref 49150
        let tc_managed = MockTc::new(Some("qdisc tbf 7f00: root refcnt 2 rate 100Mbit\n"));
        assert_eq!(apply_iface_limits(&root, "lan2", "move", &tc_managed).unwrap(), 1);
        assert_eq!(
            *tc_managed.calls.borrow(),
            vec![
                vec!["qdisc", "del", "dev", "lan2", "root", "handle", "7f00:"],
                vec!["filter", "del", "dev", "lan2", "ingress", "pref", "49150"],
            ]
        );

        // 3. Unsupported action (`remove`) or missing netdev or bad ifname -> zero tc calls
        let tc_skip = MockTc::new(None);
        assert_eq!(apply_iface_limits(&root, "lan2", "remove", &tc_skip).unwrap(), 0);
        assert_eq!(apply_iface_limits(&root, "lan3", "add", &tc_skip).unwrap(), 0);
        assert_eq!(apply_iface_limits(&root, "../etc", "add", &tc_skip).unwrap(), 0);
        assert!(tc_skip.calls.borrow().is_empty());

        assert!(parse_uci_bool(Some("enabled")));
        assert!(parse_uci_bool(Some("ENABLED")));
        assert!(!parse_uci_bool(Some("disabled")));

        let _ = fs::remove_dir_all(&root);
    }
}
