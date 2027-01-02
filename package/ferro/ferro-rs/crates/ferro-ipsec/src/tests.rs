// SPDX-License-Identifier: GPL-2.0-only
//! Host unit and fault-injection test suite covering all 5 required test groups:
//! 1. Input / Injection Hardening (awk RCE, swanctl injection, remote feed poisoning, floors)
//! 2. Swanctl & Custom Conf Preservation (vps.conf, multi-conn IPv6, stale-cred delete, pubkey, child SA)
//! 3. DNS Pre-State & Anti-Lockout (commit-last rollback, 7 keys, applied_overseas_dns, legacy parser, global mode)
//! 4. Cross-Process Lock & Proxy/NPU Coexistence (flock contention, lock order, TPROXY 409, NPU disarm, rc.local)
//! 5. Daemon State Machine & Fault Injection (750ms debounce, CONNECTING guard, backoff, dual-stack, redaction, nft -t)

use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{mpsc, Mutex};
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::locks::{resolve_path, FERRO_IPSEC_LOCK};
use ferro_common::uci::UciPackage;

use crate::config::*;
use crate::daemon::*;
use crate::dataplane::*;
use crate::dns::*;
use crate::lists::*;
use crate::lock::*;
use crate::status::*;
use crate::sys::*;
use crate::*;

static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempSysroot {
    dir: PathBuf,
}

impl TempSysroot {
    fn new(tag: &str) -> Self {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-ipsec-test-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("etc/ipsec-gw/dnsmasq.d")).unwrap();
        fs::create_dir_all(dir.join("etc/swanctl/conf.d")).unwrap();
        fs::create_dir_all(dir.join("usr/share/ferro-ipsec-gw")).unwrap();
        fs::create_dir_all(dir.join("var/run/ferro")).unwrap();
        fs::create_dir_all(dir.join("var/lock")).unwrap();
        Self { dir }
    }

    fn path(&self) -> &Path {
        &self.dir
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.dir.join(rel.trim_start_matches('/'));
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn read(&self, rel: &str) -> String {
        fs::read_to_string(self.dir.join(rel.trim_start_matches('/'))).unwrap()
    }

    fn exists(&self, rel: &str) -> bool {
        self.dir.join(rel.trim_start_matches('/')).exists()
    }

    fn write_valid_compact_list(&self, count: usize) {
        let mut s = String::from("# test compact list\n");
        for i in 0..count {
            s.push_str(&format!("site{i}.com\n"));
        }
        self.write("/usr/share/ferro-ipsec-gw/cn-domains-compact.list", &s);
    }
}

impl Drop for TempSysroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

/// Configurable mock `CmdRunner` recording every invoked command + timeout and supporting fault injection.
#[derive(Default)]
struct MockCmdRunner {
    calls: Mutex<Vec<(String, Vec<String>, u64)>>,
    fail_on: Mutex<Vec<(String, i32, String)>>,
    outputs: Mutex<HashMap<String, CmdOutput>>,
    fetch_payloads: Mutex<HashMap<String, String>>,
    captured_nft: Mutex<Vec<String>>,
}

impl MockCmdRunner {
    fn new() -> Self {
        Self::default()
    }

    fn set_output(&self, match_substr: &str, out: CmdOutput) {
        self.outputs
            .lock()
            .unwrap()
            .insert(match_substr.to_string(), out);
    }

    fn fail_matching(&self, match_substr: &str, code: i32, stderr: &str) {
        self.fail_on
            .lock()
            .unwrap()
            .push((match_substr.to_string(), code, stderr.to_string()));
    }

    fn set_fetch_payload(&self, url_substr: &str, payload: &str) {
        self.fetch_payloads
            .lock()
            .unwrap()
            .insert(url_substr.to_string(), payload.to_string());
    }

    fn calls(&self) -> Vec<(String, Vec<String>, u64)> {
        self.calls.lock().unwrap().clone()
    }

    fn called(&self, substr: &str) -> bool {
        self.calls().iter().any(|(bin, args, _)| {
            let full = format!("{bin} {}", args.join(" "));
            full.contains(substr)
        })
    }

    fn call_count(&self, substr: &str) -> usize {
        self.calls()
            .iter()
            .filter(|(bin, args, _)| {
                let full = format!("{bin} {}", args.join(" "));
                full.contains(substr)
            })
            .count()
    }

    fn last_nft(&self) -> Option<String> {
        self.captured_nft.lock().unwrap().last().cloned()
    }
}

impl CmdRunner for MockCmdRunner {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String> {
        let arg_vec: Vec<String> = args.iter().map(|s| (*s).to_string()).collect();
        let full = format!("{bin} {}", arg_vec.join(" "));
        self.calls
            .lock()
            .unwrap()
            .push((bin.to_string(), arg_vec.clone(), timeout_ms));

        // Capture nft file contents when nft -f / nft -c -f runs
        if bin == "nft" {
            if let Some(pos) = args.iter().position(|a| *a == "-f") {
                if let Some(f) = args.get(pos + 1) {
                    if let Ok(text) = fs::read_to_string(f) {
                        self.captured_nft.lock().unwrap().push(text);
                    }
                }
            }
        }

        // Mock uclient-fetch writing configured payload to `-O <dest>`
        if bin == "uclient-fetch" {
            if let (Some(o_pos), Some(url)) =
                (args.iter().position(|a| *a == "-O"), args.last().copied())
            {
                if let Some(dest) = args.get(o_pos + 1) {
                    let payloads = self.fetch_payloads.lock().unwrap();
                    for (needle, body) in payloads.iter() {
                        if url.contains(needle) {
                            fs::write(dest, body).unwrap();
                            return Ok(CmdOutput::default());
                        }
                    }
                }
            }
        }

        // Check injected failures first
        for (needle, code, stderr) in self.fail_on.lock().unwrap().iter() {
            if full.contains(needle) {
                return Ok(CmdOutput {
                    code: *code,
                    stdout: String::new(),
                    stderr: stderr.clone(),
                });
            }
        }

        // Check exact/substring stubbed outputs
        let outputs = self.outputs.lock().unwrap();
        for (needle, out) in outputs.iter() {
            if full.contains(needle) {
                return Ok(out.clone());
            }
        }

        // Default: `nft list table inet ferro_tproxy` returns 1 (inactive) unless stubbed
        if full == "nft list table inet ferro_tproxy" {
            return Ok(CmdOutput {
                code: 1,
                stdout: String::new(),
                stderr: "No such file or directory".to_string(),
            });
        }
        // Default: `ip -d link show dev xfrm0` returns 1 (not yet created) unless stubbed
        if full == "ip -d link show dev xfrm0" {
            return Ok(CmdOutput {
                code: 1,
                stdout: String::new(),
                stderr: "Device xfrm0 does not exist".to_string(),
            });
        }

        Ok(CmdOutput::default())
    }
}

struct MockNpuCtl {
    fail_msg: Option<String>,
    calls: Mutex<usize>,
}

impl MockNpuCtl {
    fn ok() -> Self {
        Self {
            fail_msg: None,
            calls: Mutex::new(0),
        }
    }

    fn failing(msg: &str) -> Self {
        Self {
            fail_msg: Some(msg.to_string()),
            calls: Mutex::new(0),
        }
    }

    fn call_count(&self) -> usize {
        *self.calls.lock().unwrap()
    }
}

impl NpuCtl for MockNpuCtl {
    fn disarm_tun(&self, root: &Path) -> Result<(), String> {
        *self.calls.lock().unwrap() += 1;
        if let Some(ref msg) = self.fail_msg {
            return Err(msg.clone());
        }
        let _ = fs::remove_file(resolve_root(root, NPU_TUN_OWNER_FILE));
        Ok(())
    }
}

// ============================================================================
// GROUP 1: Input / Injection Hardening
// ============================================================================

#[test]
fn group1_rejects_awk_backslash_rce_and_dns_injection() {
    let root = TempSysroot::new("g1_dns_rce");
    let mut cfg = IpsecGwConfig::default();

    // Literal two-char `\n` (`0x5c 0x6e`) that bypassed old `has_control_chars` and triggered awk -v RCE!
    cfg.cn_dns = vec![r"223.5.5.5\ndhcp-script=/tmp/x".to_string()];
    assert!(validate_config(&cfg).is_err());
    assert!(save_config(root.path(), &cfg).is_err());
    assert!(!root.exists("/etc/config/ipsec_gw"));

    // Real newline injection
    cfg.cn_dns = vec!["223.5.5.5".to_string(), "dhcp-script=/tmp/x".to_string()];
    assert!(validate_config(&cfg).is_err());
    cfg.cn_dns = vec!["223.5.5.5\ndhcp-script=/tmp/x".to_string()];
    assert!(validate_config(&cfg).is_err());

    // Malicious overseas_dns with globs, commas, backslash, non-IP
    cfg.cn_dns = vec!["223.5.5.5".to_string()];
    for bad in [
        "1.1.1.1 *",
        "8.8.8.8\\ndhcp-script=/tmp/pwn",
        "1.1.1.1\n8.8.8.8",
        "not-an-ip",
        "0.0.0.0",
        "",
    ] {
        assert!(
            parse_and_validate_ip_list(bad).is_err(),
            "should reject '{bad}'"
        );
    }

    // Valid space/comma list parses cleanly and deduplicates
    let ok = parse_and_validate_ip_list("1.1.1.1, 8.8.8.8 1.1.1.1 2606:4700:4700::1111").unwrap();
    assert_eq!(ok.len(), 3);
    assert_eq!(ok[0], IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)));

    cfg.overseas_dns = vec!["1.1.1.1 *".to_string()];
    assert!(validate_config(&cfg).is_err());
    cfg.overseas_dns = vec!["1.1.1.1,8.8.8.8".to_string()];
    assert!(validate_config(&cfg).is_err());
}

#[test]
fn group1_rejects_swanctl_directive_injection_and_invalid_numeric_fields() {
    let root = TempSysroot::new("g1_swanctl_inj");

    for bad_id in [
        "",
        "gw { evil = 1 }",
        "gw;exec",
        "gw#comment",
        "gw\nsecret = \"x\"",
        "gw\"quote",
        "gw/slash",
        "gw space",
    ] {
        assert!(
            !is_valid_id_token(bad_id),
            "should reject id token '{bad_id}'"
        );
    }
    assert!(is_valid_id_token("ferro-router@gw_01.example:2026"));

    let mut cfg = IpsecGwConfig::default();
    cfg.local_id = "bad { directive }".to_string();
    assert!(validate_config(&cfg).is_err());

    cfg.local_id = "good-id".to_string();
    cfg.remote_id = "bad;\nremote".to_string();
    assert!(validate_config(&cfg).is_err());

    cfg.remote_id = "peer-1".to_string();
    cfg.server_v4 = Some("203.0.113.1\nencap = no".to_string());
    assert!(validate_config(&cfg).is_err());

    cfg.server_v4 = Some("203.0.113.1".to_string());
    cfg.if_id = 0;
    assert!(validate_config(&cfg).is_err());

    // Reserved fwmarks (0x00, 0x01 for TPROXY, 0xff) rejected
    cfg.if_id = 42;
    for bad_mark in [0x00, 0x01, 0xff] {
        cfg.fwmark = bad_mark;
        assert!(validate_config(&cfg).is_err());
    }
    cfg.fwmark = 0x42;

    // Non-numeric if_id in UCI rejected by load_config
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\toption if_id '42; rm -rf /'\n",
    );
    assert!(load_config(root.path()).is_err());
}

#[test]
fn group1_rejects_poisoned_or_truncated_remote_feeds_without_mutating_live_files() {
    let root = TempSysroot::new("g1_feeds");
    root.write_valid_compact_list(80);
    root.write("/etc/ipsec-gw/geoip_cn.nft", "# LIVE_V4_SENTINEL\n");
    root.write("/etc/ipsec-gw/geoip6_cn.nft", "# LIVE_V6_SENTINEL\n");
    root.write(
        "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf",
        "# LIVE_DNS_SENTINEL\n",
    );

    // 1. Direct unit checks: injected nft syntax in GeoIP v4 & APNIC v6 feeds
    let mut poisoned_v4 = String::new();
    for i in 0..1050 {
        poisoned_v4.push_str(&format!("1.{}.{}.0/24\n", (i / 256) % 256, i % 256));
    }
    poisoned_v4.push_str("1.2.3.0/24 }; delete table inet fw4; #\n");
    assert!(build_geoip_v4_nft(&poisoned_v4, MIN_GEOIP_V4_COUNT).is_err());

    // Empty & truncated v4 feed (< 1000)
    assert!(build_geoip_v4_nft("", MIN_GEOIP_V4_COUNT).is_err());
    assert!(build_geoip_v4_nft("1.0.1.0/24\n1.0.2.0/24\n", MIN_GEOIP_V4_COUNT).is_err());

    // Poisoned APNIC v6 feed
    let mut poisoned_v6 = String::new();
    for i in 0..120 {
        poisoned_v6.push_str(&format!("apnic|CN|ipv6|2400:{i:x}::|32|20200101|allocated\n"));
    }
    poisoned_v6.push_str("apnic|CN|ipv6|2400:ffff::|32}; flush ruleset;|20200101|allocated\n");
    assert!(build_geoip_v6_nft(&poisoned_v6, MIN_GEOIP_V6_COUNT).is_err());
    assert!(build_geoip_v6_nft("# empty\n", MIN_GEOIP_V6_COUNT).is_err());

    // Poisoned full domain feed (injected dhcp-script directive)
    let mut poisoned_domains = String::new();
    for i in 0..1050 {
        poisoned_domains.push_str(&format!("server=/d{i}.example.com/114.114.114.114\n"));
    }
    poisoned_domains.push_str("dhcp-script=/tmp/evil.sh\n");
    assert!(build_full_cn_domains(
        &poisoned_domains,
        &[IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
        MIN_DOMAINS_FULL_COUNT
    )
    .is_err());

    // Compact list below floor (50)
    assert!(build_compact_cn_domains(
        "a.com\nb.com\n",
        &[IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
        MIN_DOMAINS_COMPACT_COUNT
    )
    .is_err());

    // 2. End-to-end update_lists_with: poisoned feed leaves ALL live files intact
    let runner = MockCmdRunner::new();
    runner.set_fetch_payload("china_ip_list.txt", &poisoned_v4);
    assert!(update_lists_with(root.path(), false, true, false, &runner).is_err());
    assert_eq!(root.read("/etc/ipsec-gw/geoip_cn.nft"), "# LIVE_V4_SENTINEL\n");
    assert_eq!(root.read("/etc/ipsec-gw/geoip6_cn.nft"), "# LIVE_V6_SENTINEL\n");
    assert_eq!(
        root.read("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"),
        "# LIVE_DNS_SENTINEL\n"
    );

    // 3. Valid feeds, but `nft -c -f` dry-run fails -> live files STILL untouched!
    let mut good_v4 = String::new();
    for i in 0..1050 {
        good_v4.push_str(&format!("1.{}.{}.0/24\n", (i / 256) % 256, i % 256));
    }
    let mut good_v6 = String::new();
    for i in 0..120 {
        good_v6.push_str(&format!("apnic|CN|ipv6|2400:{i:x}::|32|20200101|allocated\n"));
    }
    let runner_dryfail = MockCmdRunner::new();
    runner_dryfail.set_fetch_payload("china_ip_list.txt", &good_v4);
    runner_dryfail.set_fetch_payload("delegated-apnic-latest", &good_v6);
    runner_dryfail.fail_matching("nft -c -f", 1, "syntax error");
    assert!(update_lists_with(root.path(), false, true, false, &runner_dryfail).is_err());
    assert_eq!(root.read("/etc/ipsec-gw/geoip_cn.nft"), "# LIVE_V4_SENTINEL\n");
    assert_eq!(root.read("/etc/ipsec-gw/geoip6_cn.nft"), "# LIVE_V6_SENTINEL\n");

    // 4. Valid feeds + passing `nft -c -f` -> atomically updates all 3 files + dns_applied.json
    let runner_ok = MockCmdRunner::new();
    runner_ok.set_fetch_payload("china_ip_list.txt", &good_v4);
    runner_ok.set_fetch_payload("delegated-apnic-latest", &good_v6);
    let msg = update_lists_with(root.path(), false, true, false, &runner_ok).unwrap();
    assert!(msg.contains("geoip_v4=1050"));
    assert!(msg.contains("geoip_v6=120"));
    assert_eq!(runner_ok.call_count("nft -c -f"), 2);
    assert!(root.read("/etc/ipsec-gw/geoip_cn.nft").contains("1.0.0.0/24"));
    assert!(root.read("/etc/ipsec-gw/geoip6_cn.nft").contains("2400::/32"));
    assert!(root
        .read("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf")
        .contains("server=/site0.com/223.5.5.5"));
    let meta = load_dns_applied_meta(root.path()).unwrap();
    assert_eq!(meta.cn_dns, "223.5.5.5");
    assert_eq!(meta.dns_mode, "compact");
}

// ============================================================================
// GROUP 2: Swanctl & Custom Conf Preservation
// ============================================================================

#[test]
fn group2_custom_vps_conf_preserved_and_multi_conn_local_addrs_atomic_0600() {
    let root = TempSysroot::new("g2_swanctl");
    let multi_conf = "\
# hand-tuned multi-connection vps.conf
connections {
    vps_v6_only {
        version = 2
        local_addrs = 240e:390:aaaa::1
        remote_addrs = 2606:4700::1
        children {
            tun_v6 {
                if_id_in = 42
            }
        }
    }
    vps_v4_main {
        version = 2
        local_addrs = %any
        remote_addrs = 198.51.100.10
        children {
            tun_v4 {
                if_id_in = 42
            }
        }
    }
    vps_dual_stale {
        version = 2
        local_addrs = 192.0.2.5, 240e:390:dead::9
        remote_addrs = 198.51.100.20, 2606:4700::2
        children {
            tun_dual {
                if_id_in = 42
            }
        }
    }
}
";
    root.write("/etc/swanctl/conf.d/vps.conf", multi_conf);

    // Parse discovers ALL 3 connections, ALL custom child SA names, and ALL remotes!
    let cfg = IpsecGwConfig::default();
    let (conns, r4, r6) = discover_profile_endpoints(root.path(), &cfg);
    assert_eq!(conns.len(), 3);
    assert!(conns[0].is_ipv6_only());
    assert!(!conns[1].is_ipv6_only());
    assert!(!conns[2].is_ipv6_only());
    assert_eq!(conns[0].children, vec!["tun_v6"]);
    assert_eq!(conns[1].children, vec!["tun_v4"]);
    assert_eq!(conns[2].children, vec!["tun_dual"]);
    assert_eq!(r4.len(), 2);
    assert_eq!(r6.len(), 2);

    // Align per-connection local_addrs atomically with 0600 permissions
    let live_wan_v6: Ipv6Addr = "240e:390:beef::88".parse().unwrap();
    let modified = align_all_swanctl_confs(root.path(), Some(live_wan_v6), &[live_wan_v6]).unwrap();
    assert_eq!(modified.len(), 1);
    let updated = root.read("/etc/swanctl/conf.d/vps.conf");
    assert!(updated.contains("local_addrs = 240e:390:beef::88"));
    assert!(updated.contains("local_addrs = %any")); // IPv4 conn untouched!
    assert!(updated.contains("local_addrs = 192.0.2.5")); // Stale IPv6 pruned, IPv4 kept!
    assert!(!updated.contains("240e:390:dead::9"));
    assert_eq!(
        atomic_io::file_mode(&root.path().join("etc/swanctl/conf.d/vps.conf")),
        Some(0o600)
    );

    // Custom child SAs initiated on up, all custom IKEs terminated on down, vps.conf preserved across save/clear_psk
    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    cmd_up_with(root.path(), &runner, &npu).unwrap();
    assert!(runner.called("swanctl --initiate --child tun_v6"));
    assert!(runner.called("swanctl --initiate --child tun_v4"));
    assert!(runner.called("swanctl --initiate --child tun_dual"));
    assert!(!runner.called("swanctl --initiate --child xfrm0"));

    // save_config with empty psk never touches vps.conf
    let mut cleared = load_config(root.path()).unwrap();
    cleared.psk.clear();
    save_config(root.path(), &cleared).unwrap();
    assert_eq!(root.read("/etc/swanctl/conf.d/vps.conf"), updated);

    cmd_down_with(root.path(), &runner).unwrap();
    assert!(runner.called("swanctl --terminate --ike vps_v6_only"));
    assert!(runner.called("swanctl --terminate --ike vps_v4_main"));
    assert!(runner.called("swanctl --terminate --ike vps_dual_stale"));
    assert_eq!(root.read("/etc/swanctl/conf.d/vps.conf"), updated);
}

#[test]
fn group2_stale_managed_conf_removed_on_clear_and_pubkey_mode_works() {
    let root = TempSysroot::new("g2_managed_pubkey");

    // 1. Configure PSK managed tunnel -> writes 0600 ferro-ipsec-gw.conf
    let mut cfg = IpsecGwConfig::default();
    cfg.server_v4 = Some("198.51.100.77".to_string());
    cfg.local_id = "ferro-g100".to_string();
    cfg.remote_id = "peer-gw".to_string();
    cfg.auth_mode = "psk".to_string();
    cfg.psk = "My\"Secret\\Pass#1".to_string();
    save_config(root.path(), &cfg).unwrap();
    assert!(sync_managed_swanctl(root.path(), &cfg).unwrap());
    let managed = root.path().join("etc/swanctl/conf.d/ferro-ipsec-gw.conf");
    assert_eq!(atomic_io::file_mode(&managed), Some(0o600));
    let txt = fs::read_to_string(&managed).unwrap();
    assert!(txt.contains("auth = psk"));
    assert!(txt.contains(r#"secret = "My\"Secret\\Pass#1""#));

    // 2. Clear PSK (without custom conf) -> removes stale managed conf immediately; up rejects!
    cfg.psk.clear();
    save_config(root.path(), &cfg).unwrap();
    assert!(!managed.exists(), "stale managed conf must be deleted when PSK cleared");
    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    assert!(cmd_up_with(root.path(), &runner, &npu).is_err());

    // 3. Switch to auth_mode = "pubkey" (no PSK required!) -> succeeds cleanly
    cfg.auth_mode = "pubkey".to_string();
    save_config(root.path(), &cfg).unwrap();
    cmd_up_with(root.path(), &runner, &npu).unwrap();
    let pk_txt = fs::read_to_string(&managed).unwrap();
    assert!(pk_txt.contains("auth = pubkey"));
    assert!(!pk_txt.contains("secrets {"));
    assert_eq!(atomic_io::file_mode(&managed), Some(0o600));

    // 4. Clear server_v4 too -> removes stale managed conf
    cfg.server_v4 = None;
    save_config(root.path(), &cfg).unwrap();
    assert!(!managed.exists());
}

// ============================================================================
// GROUP 3: DNS Pre-State & Anti-Lockout
// ============================================================================

#[test]
fn group3_commit_last_rollback_on_xfrm_routes_nft_and_swanctl_failures() {
    let orig_dhcp = "\
config dnsmasq
\toption domainneeded '1'
\toption cachesize '500'
\tlist server '223.5.5.5'

config host
\toption name 'nas'
\toption ip '192.168.1.50'
";
    let custom_conf = "connections {\n    gw {\n        remote_addrs = 198.51.100.1\n        children { xfrm0 { if_id_in = 42 } }\n    }\n}\n";

    for (label, fail_pattern) in [
        ("xfrm0", "ip link add xfrm0"),
        ("routes", "ip rule add pref 1000"),
        ("nft", "nft -c -f"),
        ("swanctl", "swanctl --load-all"),
    ] {
        let root = TempSysroot::new(&format!("g3_fail_{label}"));
        root.write("/etc/config/dhcp", orig_dhcp);
        root.write("/etc/swanctl/conf.d/vps.conf", custom_conf);
        let runner = MockCmdRunner::new();
        runner.fail_matching(fail_pattern, 1, "injected failure");
        let npu = MockNpuCtl::ok();

        let res = cmd_up_with(root.path(), &runner, &npu);
        assert!(res.is_err(), "expected failure for {label}");

        // Commit-last: /etc/config/dhcp MUST remain byte-for-byte untouched!
        assert_eq!(
            root.read("/etc/config/dhcp"),
            orig_dhcp,
            "dhcp mutated despite failure at {label}"
        );
        assert!(!root.exists("/etc/ipsec-gw/enabled"));
        assert!(
            runner.called("ip link del xfrm0"),
            "rollback must delete xfrm0 on {label} failure"
        );
        assert!(runner.called("nft delete table inet ipsec_gw"));
        if label == "swanctl" {
            assert!(runner.called("/etc/init.d/swanctl stop"));
        }
    }
}

#[test]
fn group3_applied_overseas_dns_all_7_keys_restored_and_anti_lockout_and_legacy_parser() {
    let root = TempSysroot::new("g3_dns_7keys");
    let orig_dhcp = "\
config dnsmasq
\toption noresolv '0'
\tlist server '119.29.29.29'
\toption confdir '/etc/dnsmasq.custom.d'
\toption dns_redirect '0'
\toption cachesize '512'
\toption min_cache_ttl '15'
\toption use_stale_cache '60'
\toption nonegcache '1'
\toption allservers '0'

config host
\toption name 'printer'
\toption ip '192.168.1.99'
";
    root.write("/etc/config/dhcp", orig_dhcp);
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections { gw { remote_addrs = 198.51.100.5 children { xfrm0 { if_id_in = 42 } } } }\n",
    );

    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();

    // 1. Bring up with initial overseas_dns = [1.1.1.1, 8.8.8.8]
    cmd_up_with(root.path(), &runner, &npu).unwrap();
    assert_eq!(
        atomic_io::file_mode(&root.path().join("etc/ipsec-gw/dns.pre.json")),
        Some(0o600)
    );
    let dhcp_up = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "noresolv"), Some("1"));
    assert_eq!(
        dhcp_up.get_list("@dnsmasq[0]", "server"),
        vec!["1.1.1.1", "8.8.8.8"]
    );
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "cachesize"), Some("2000"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "min_cache_ttl"), Some("60"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "use_stale_cache"), Some("300"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "nonegcache"), Some("0"));
    assert_eq!(dhcp_up.get("@dnsmasq[0]", "allservers"), Some("1"));

    // 2. User changes overseas_dns while running to [9.9.9.9], then runs down!
    let mut cfg = load_config(root.path()).unwrap();
    cfg.overseas_dns = vec!["9.9.9.9".to_string()];
    save_config(root.path(), &cfg).unwrap();

    cmd_down_with(root.path(), &runner).unwrap();
    let dhcp_down = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "noresolv"), Some("0"));
    assert_eq!(
        dhcp_down.get_list("@dnsmasq[0]", "server"),
        vec!["119.29.29.29"]
    );
    assert_eq!(
        dhcp_down.get("@dnsmasq[0]", "confdir"),
        Some("/etc/dnsmasq.custom.d")
    );
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "dns_redirect"), Some("0"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "cachesize"), Some("512"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "min_cache_ttl"), Some("15"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "use_stale_cache"), Some("60"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "nonegcache"), Some("1"));
    assert_eq!(dhcp_down.get("@dnsmasq[0]", "allservers"), Some("0"));
    assert_eq!(dhcp_down.get("@host[0]", "name"), Some("printer")); // static lease survived!
    assert!(!root.exists("/etc/ipsec-gw/dns.pre.json"));

    // 3. Anti-lockout when dns.pre.json is missing AND domain-scoped server=/x/1.2.3.4 exists
    let root2 = TempSysroot::new("g3_antilockout");
    root2.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\tlist server '/corp.local/10.0.0.53'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n",
    );
    restore_dhcp_dns_state(root2.path(), &IpsecGwConfig::default(), &runner).unwrap();
    let d2 = UciPackage::load(root2.path(), "dhcp").unwrap();
    assert_eq!(
        d2.get("@dnsmasq[0]", "noresolv"),
        None,
        "noresolv must be cleared when only domain-scoped servers remain!"
    );
    assert_eq!(
        d2.get_list("@dnsmasq[0]", "server"),
        vec!["/corp.local/10.0.0.53"]
    );

    // 4. Legacy dns.pre.state parsed purely as data (shell metacharacters NEVER executed!)
    let sentinel = root2.path().join("pwned_marker");
    let malicious_state = format!(
        "prev_noresolv='0'\n\
         prev_servers='114.114.114.114 $(touch {})'\n\
         prev_dns_redirect='1'; touch {}\n\
         prev_confdir='/etc/safe.d'\n",
        sentinel.display(),
        sentinel.display()
    );
    let parsed = parse_legacy_dns_pre_state(&malicious_state);
    assert!(!sentinel.exists(), "shell command must NEVER be executed");
    assert_eq!(parsed.noresolv.as_deref(), Some("0"));
    assert_eq!(parsed.servers, vec!["114.114.114.114"]);
    assert_eq!(parsed.dns_redirect, None); // rejected injected trailing `; touch ...`
    assert_eq!(parsed.confdir.as_deref(), Some("/etc/safe.d"));
}

#[test]
fn group3_global_mode_never_loops_cn_dns_and_dynamic_nft_honors_all_uci_options() {
    let root = TempSysroot::new("g3_global_nft");
    root.write_valid_compact_list(60);
    root.write(
        "/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf",
        "server=/cn/223.5.5.5\n",
    );
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections { gw { remote_addrs = 198.51.100.42 children { xfrm0 { if_id_in = 42 } } } }\n",
    );

    let mut cfg = IpsecGwConfig::default();
    cfg.route_mode = "global".to_string();
    cfg.fwmark = 0x55;
    cfg.mss = 1200;
    cfg.block_dot = false;
    cfg.force_overseas_ipv4 = false;
    cfg.cn_dns = vec!["223.6.6.6".to_string()];
    save_config(root.path(), &cfg).unwrap();

    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    cmd_up_with(root.path(), &runner, &npu).unwrap();

    // 10-cn-domains.conf removed in global mode so CN DNS isn't routed into xfrm0
    assert!(!root.exists("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"));

    // Rendered nft ruleset honors fwmark=0x55, mss=1200, block_dot=false, force_overseas_ipv4=false,
    // global mode (no @china_ip, exempts cn_dns 223.6.6.6 in output), and ZERO fw-hook.sh / skip_ft_xfrm0!
    let nft = runner.last_nft().expect("nft ruleset captured");
    assert!(nft.contains("meta mark & 0xffffff00 | 0x55 counter"), "{nft}");
    assert!(nft.contains("maxseg size set 1200"), "{nft}");
    assert!(!nft.contains("th dport 853"), "block_dot=false must omit DoT reject");
    assert!(
        !nft.contains("lan-overseas-force-ipv4"),
        "force_overseas_ipv4=false must omit ipv6 reject"
    );
    assert!(!nft.contains("@china_ip"), "global mode must omit @china_ip");
    assert!(
        nft.contains("ip daddr 223.6.6.6 return"),
        "global mode must exempt cn_dns in output chain"
    );
    assert!(nft.contains("ip daddr 198.51.100.42 return"));
    assert!(!runner.called("fw-hook.sh"));
    assert!(!runner.called("skip_ft_xfrm0"));

    // Custom ipsec_gw.nft without `@reserved_v6` anchor still gets remote IP bypasses cleanly!
    let custom_nft = "\
table inet ipsec_gw {
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        meta mark set meta mark & 0xffffff00 | 0x42 counter
    }
    chain output {
        type route hook output priority mangle; policy accept;
        meta mark set meta mark & 0xffffff00 | 0x42 counter
    }
}
";
    let transformed = render_custom_nft_ruleset(
        custom_nft,
        &cfg,
        &["198.51.100.42".parse().unwrap()],
        &["2606:4700::1".parse().unwrap()],
    );
    assert_eq!(transformed.matches("ip daddr 198.51.100.42 return").count(), 2);
    assert_eq!(transformed.matches("ip6 daddr 2606:4700::1 return").count(), 2);
    assert!(transformed.contains("ip daddr 223.6.6.6 return"));

    // P1-1: When force_overseas_ipv4=true, `chain output` (type route) MUST emit
    // `meta nfproto ipv6 return` (allowing local router IPv6 OTA/APK), while `chain forward`
    // retains `meta nfproto ipv6 reject` (after DoT 853) for LAN clients!
    let mut cfg_v4 = cfg.clone();
    cfg_v4.route_mode = "split".to_string();
    cfg_v4.block_dot = true;
    cfg_v4.force_overseas_ipv4 = true;
    let split_nft = crate::dataplane::render_managed_nft_ruleset(
        root.path(),
        &cfg_v4,
        &["198.51.100.42".parse().unwrap()],
        &[],
    );
    let out_start = split_nft.find("chain output {").unwrap();
    let fwd_start = split_nft.find("chain forward {").unwrap();
    let post_start = split_nft.find("chain postrouting {").unwrap();
    let out_block = &split_nft[out_start..fwd_start];
    let fwd_block = &split_nft[fwd_start..post_start];
    assert!(
        out_block.contains("meta nfproto ipv6 return") && !out_block.contains("reject"),
        "chain output must use ipv6 return, never reject: {out_block}"
    );
    let dot_pos = fwd_block.find("th dport 853 counter reject").unwrap();
    let v6_tcp_rst_pos = fwd_block
        .find("meta nfproto ipv6 meta l4proto tcp reject with tcp reset comment \"lan-overseas-force-ipv4-tcp\"")
        .expect("chain forward must emit IPv6 TCP reset before icmpx admin-prohibited");
    let v6_rej_pos = fwd_block
        .find("meta nfproto ipv6 reject with icmpx type admin-prohibited comment \"lan-overseas-force-ipv4\"")
        .unwrap();
    assert!(
        dot_pos < v6_tcp_rst_pos && v6_tcp_rst_pos < v6_rej_pos,
        "DoT 853 -> IPv6 TCP reset -> IPv6 icmpx admin-prohibited ordering violated:\n{fwd_block}"
    );

    // Runtime `/var/ipsec/strongswan.conf` generation (`threads = 6` + missing plugin `load = no`)
    root.write("/usr/lib/ipsec/plugins/libstrongswan-openssl.so", "ELF");
    assert!(crate::swanctl::sync_runtime_strongswan_conf(root.path()).unwrap());
    let ss_conf = root.read("/var/ipsec/strongswan.conf");
    assert!(ss_conf.contains("threads = 6"));
    assert!(ss_conf.contains("constraints {\n            load = no"));
    assert!(ss_conf.contains("drbg {\n            load = no"));
    assert!(ss_conf.contains("resolve {\n            load = no"));
    assert!(!ss_conf.contains("openssl"), "installed .so must not be disabled");
    assert!(
        !crate::swanctl::sync_runtime_strongswan_conf(root.path()).unwrap(),
        "second sync must be a zero-write no-op"
    );

    // Boot DNS idempotent convergence clears stale `2606:4700:4700::1111` once, then zero-write/zero-restart
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n\toption dns_redirect '1'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n\tlist server '2606:4700:4700::1111'\n",
    );
    let dns_runner = MockCmdRunner::new();
    assert!(
        crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg_v4, &dns_runner).unwrap(),
        "stale IPv6 server must be cleaned on boot convergence"
    );
    let converged_dhcp = UciPackage::load(root.path(), "dhcp").unwrap();
    assert!(!root.read("/etc/config/dhcp").contains("2606:4700:4700::1111"));
    assert_eq!(converged_dhcp.get("@dnsmasq[0]", "nonegcache"), Some("0"));
    assert_eq!(converged_dhcp.get("@dnsmasq[0]", "allservers"), Some("1"));
    let dns_runner_second = MockCmdRunner::new();
    assert!(
        !crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg_v4, &dns_runner_second).unwrap(),
        "converged dhcp config must perform zero writes and zero dnsmasq restarts"
    );
    assert!(!dns_runner_second.called("/etc/init.d/dnsmasq"));

    // Zero-thread `poll` RealCmdRunner captures large stdout+stderr without deadlock
    let real_out = crate::sys::RealCmdRunner
        .run(
            "/bin/sh",
            &["-c", "printf 'OUT-%04096d' 7; printf 'ERR-%04096d' 9 >&2"],
            3_000,
        )
        .unwrap();
    assert_eq!(real_out.code, 0);
    assert!(real_out.stdout.starts_with("OUT-") && real_out.stdout.len() >= 4100);
    assert!(real_out.stderr.starts_with("ERR-") && real_out.stderr.len() >= 4100);
}

// ============================================================================
// GROUP 4: Cross-Process Lock & Proxy/NPU Coexistence
// ============================================================================

#[test]
fn group4_locks_serialize_threads_and_flocks_and_enforce_order() {
    let root = TempSysroot::new("g4_locks");

    // 1. Same-thread re-entrancy works without self-deadlock
    {
        let _g1 = acquire_ipsec_lock(root.path()).unwrap();
        let _g2 = acquire_ipsec_lock(root.path()).unwrap();
        let _p1 = acquire_proxy_ctl_lock(root.path()).unwrap();
        let _p2 = acquire_proxy_ctl_lock(root.path()).unwrap();
    }

    // 2. Reverse order (proxy -> ipsec) strictly rejected!
    {
        let _p = acquire_proxy_ctl_lock(root.path()).unwrap();
        let err = acquire_ipsec_lock(root.path()).err().expect("must reject wrong order");
        assert!(err.contains("lock order violation"), "{err}");
    }

    // 3. Cross-thread mutual exclusion
    let guard = acquire_ipsec_and_proxy_locks(root.path()).unwrap();
    let root_p = root.path().to_path_buf();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        // Non-blocking try_acquire fails while main thread holds lock
        assert!(try_acquire_ipsec_lock(&root_p).unwrap().is_none());
        let _g = acquire_ipsec_and_proxy_locks(&root_p).unwrap();
        tx.send(()).unwrap();
    });
    assert!(rx.recv_timeout(Duration::from_millis(80)).is_err());
    drop(guard);
    rx.recv_timeout(Duration::from_secs(2))
        .expect("waiter thread must acquire after drop");
    handle.join().unwrap();

    // 4. Cross-process / external FileLock contention on canonical FERRO_IPSEC_LOCK
    let raw_lock_path = resolve_path(root.path(), FERRO_IPSEC_LOCK);
    let external = FileLock::lock(&raw_lock_path).unwrap();
    assert!(try_acquire_ipsec_lock(root.path()).unwrap().is_none());
    drop(external);
    assert!(try_acquire_ipsec_lock(root.path()).unwrap().is_some());
}

#[test]
fn group4_tproxy_conflict_npu_disarm_and_rc_local_protection() {
    let root = TempSysroot::new("g4_coexist");
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections { gw { remote_addrs = 198.51.100.1 children { xfrm0 { if_id_in = 42 } } } }\n",
    );
    root.write("/var/run/ferro/npu_tun.owner", "mihomo\nMeta\n");
    root.write("/etc/rc.local", "#!/bin/sh\n# modern FerroOS 6.0 rc.local\nexit 0\n");
    root.write("/etc/ipsec-gw/rc.local.pre.bak", "#!/bin/sh\n# STALE V4 RC.LOCAL\n");

    let runner = MockCmdRunner::new();
    let npu_ok = MockNpuCtl::ok();

    // 1. Active TPROXY via owner file -> Err("CONFLICT: ...")
    root.write(TPROXY_OWNER_FILE, "mihomo\n");
    let err1 = cmd_up_with(root.path(), &runner, &npu_ok).unwrap_err();
    assert!(err1.starts_with("CONFLICT:"), "{err1}");
    assert_eq!(npu_ok.call_count(), 0);
    assert!(!root.exists("/etc/ipsec-gw/enabled"));
    fs::remove_file(resolve_root(root.path(), TPROXY_OWNER_FILE)).unwrap();

    // 2. Active TPROXY via live nft table inet ferro_tproxy -> Err("CONFLICT: ...")
    let runner_tp = MockCmdRunner::new();
    runner_tp.set_output(
        "nft list table inet ferro_tproxy",
        CmdOutput {
            code: 0,
            stdout: "table inet ferro_tproxy {}".to_string(),
            stderr: String::new(),
        },
    );
    let err2 = cmd_up_with(root.path(), &runner_tp, &npu_ok).unwrap_err();
    assert!(err2.starts_with("CONFLICT:"), "{err2}");
    assert!(!root.exists("/etc/ipsec-gw/enabled"));

    // 3. NPU TUN disarm failure aborts cmd_up cleanly!
    let npu_fail = MockNpuCtl::failing("ioctl EIO");
    let err3 = cmd_up_with(root.path(), &runner, &npu_fail).unwrap_err();
    assert!(err3.contains("ioctl EIO"), "{err3}");
    assert!(!root.exists("/etc/ipsec-gw/enabled"));
    assert!(root.exists(NPU_TUN_OWNER_FILE));

    // 4. NPU TUN disarm succeeds -> clears npu_tun.owner, up succeeds
    cmd_up_with(root.path(), &runner, &npu_ok).unwrap();
    assert!(!root.exists(NPU_TUN_OWNER_FILE));
    assert!(root.exists("/etc/ipsec-gw/enabled"));

    // 5. cmd_restart runs under single lock with single dnsmasq restart
    let runner_rst = MockCmdRunner::new();
    cmd_restart_with(root.path(), &runner_rst, &npu_ok).unwrap();
    assert_eq!(runner_rst.call_count("/etc/init.d/dnsmasq restart"), 1);

    // 6. cmd_down NEVER clobbers /etc/rc.local even when rc.local.pre.bak exists!
    cmd_down_with(root.path(), &runner).unwrap();
    assert_eq!(
        root.read("/etc/rc.local"),
        "#!/bin/sh\n# modern FerroOS 6.0 rc.local\nexit 0\n"
    );

    // 7. cmd_reload_nft when disabled skips without resurrecting table inet ipsec_gw
    let runner_rel = MockCmdRunner::new();
    let msg = reload_nft_locked(root.path(), &runner_rel).unwrap();
    assert!(msg.contains("disabled"));
    assert!(!runner_rel.called("nft -f"));
}

#[test]
fn group4_xfrm0_recreates_on_if_id_drift_and_flushes_stale_addrs() {
    let runner = MockCmdRunner::new();
    runner.set_output(
        "ip -d link show dev xfrm0",
        CmdOutput {
            code: 0,
            stdout: "23: xfrm0@pppoe-wan: <NOARP,UP> mtu 1360\n    xfrm if_id 0x2a\n".to_string(),
            stderr: String::new(),
        },
    );
    let mut cfg = IpsecGwConfig::default();
    cfg.if_id = 99; // drifted from 0x2a (42)!
    let wan = WanDevs {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: None,
    };
    setup_xfrm_dev(&cfg, &wan, &runner).unwrap();
    assert!(runner.called("ip link del xfrm0"));
    assert!(runner.called("ip link add xfrm0 type xfrm if_id 99"));
    assert!(!runner.called("dev pppoe-wan if_id"));
    assert!(runner.called("ip -4 addr flush dev xfrm0 scope global"));
    assert!(runner.called("ip -6 addr flush dev xfrm0 scope global"));
}

// ============================================================================
// GROUP 5: Daemon State Machine & Fault Injection
// ============================================================================

struct MockWatchOps {
    probe: ReconcileProbe,
    dataplane_result: Result<(), String>,
    initiate_result: Result<SaProbe, String>,
    enter_bypass_result: Result<(), String>,
    dataplane_calls: usize,
    initiate_calls: Vec<bool>, // records terminate_first flag
    enter_bypass_calls: Vec<TunnelAlertState>,
    exit_bypass_calls: Vec<TunnelAlertState>,
    probe_bidirectional: bool,
    wall_sec: u64,
    transitions: Vec<(WatchState, WatchState, String)>,
}

impl MockWatchOps {
    fn new(probe: ReconcileProbe) -> Self {
        Self {
            probe,
            dataplane_result: Ok(()),
            initiate_result: Ok(SaProbe::Established { local_v6: None }),
            enter_bypass_result: Ok(()),
            dataplane_calls: 0,
            initiate_calls: Vec::new(),
            enter_bypass_calls: Vec::new(),
            exit_bypass_calls: Vec::new(),
            probe_bidirectional: true,
            wall_sec: 1_798_310_000,
            transitions: Vec::new(),
        }
    }
}

impl WatchOps for MockWatchOps {
    fn probe(&mut self) -> ReconcileProbe {
        self.probe.clone()
    }

    fn ensure_dataplane(&mut self) -> Result<(), String> {
        self.dataplane_calls += 1;
        self.dataplane_result.clone()
    }

    fn initiate_tunnel(&mut self, terminate_first: bool) -> Result<SaProbe, String> {
        self.initiate_calls.push(terminate_first);
        self.initiate_result.clone()
    }

    fn enter_degraded_bypass(&mut self, alert: &TunnelAlertState) -> Result<(), String> {
        self.enter_bypass_calls.push(alert.clone());
        self.enter_bypass_result.clone()
    }

    fn exit_degraded_bypass(&mut self, recovered: &TunnelAlertState) -> Result<(), String> {
        self.exit_bypass_calls.push(recovered.clone());
        Ok(())
    }

    fn probe_tunnel_bidirectional(&mut self) -> bool {
        self.probe_bidirectional
    }

    fn wall_now_sec(&self) -> u64 {
        self.wall_sec
    }

    fn log_transition(&mut self, from: WatchState, to: WatchState, reason: &str) {
        self.transitions.push((from, to, reason.to_string()));
    }
}

#[test]
fn group5_daemon_flap_storm_debounce_connecting_guard_and_bounded_backoff() {
    let ip_v6_a: Ipv6Addr = "240e:390:1111::1".parse().unwrap();
    let ip_v6_b: Ipv6Addr = "240e:390:2222::2".parse().unwrap();

    // 1. Rapid 10-event WAN/IPv6 flap storm coalesced into 1 reconcile after 750ms debounce
    let mut machine = WatchMachine::new();
    let mut ops = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: true,
        wan_ready: true,
        wan_v6: Some(ip_v6_a),
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Down,
        dataplane_ok: true,
        encap_mode: "udp",
        in_packets: 0,
        out_packets: 0,
    });
    ops.initiate_result = Ok(SaProbe::Connecting {
        local_v6: Some(ip_v6_a),
        age_secs: 0,
    });

    for i in 0..10u64 {
        let t = i * 50; // 0..=450ms
        machine.on_net_event(t);
        if i == 9 {
            // Trailing IPv6 arrives on event #10!
            ops.probe.wan_v6 = Some(ip_v6_a);
        }
        assert!(!machine.step(t, &mut ops));
    }
    // Before 450 + 750 = 1200ms: ZERO reconciles!
    assert!(!machine.step(1_199, &mut ops));
    assert_eq!(machine.reconcile_count(), 0);
    // At 1200ms: EXACTLY 1 reconcile fires with trailing IPv6!
    assert!(machine.step(1_200, &mut ops));
    assert_eq!(machine.reconcile_count(), 1);
    assert_eq!(machine.state(), WatchState::Handshaking);
    assert_eq!(ops.initiate_calls, vec![false]);

    // 2. Unrelated ifupdate while CONNECTING (same WAN IP, < 15s): MUST NOT terminate SA!
    ops.probe.sa = SaProbe::Connecting {
        local_v6: Some(ip_v6_a),
        age_secs: 3,
    };
    machine.on_net_event(4_000);
    assert!(machine.step(4_750, &mut ops));
    assert_eq!(machine.state(), WatchState::Handshaking);
    assert_eq!(
        ops.initiate_calls.len(),
        1,
        "CONNECTING SA must NOT be prematurely killed on unrelated ifupdate"
    );

    // 3. Handshake timeout (> 15s since t=1200 -> at t=16_200): terminates & re-initiates once,
    //    and on failure enters seamless DegradedBypass on bounded backoff!
    ops.probe.sa = SaProbe::Connecting {
        local_v6: Some(ip_v6_a),
        age_secs: 16,
    };
    ops.initiate_result = Err("IKE timeout".to_string());
    assert!(machine.step(16_200, &mut ops));
    assert_eq!(ops.initiate_calls, vec![false, true]);
    assert_eq!(machine.state(), WatchState::DegradedBypass);
    assert_eq!(ops.enter_bypass_calls.len(), 1);

    // 4. Repeated IKE failures follow exact bounded 2->4->8->16->32->60->60s schedule with SINGLE log!
    let mut now = 16_200u64;
    ops.probe.sa = SaProbe::Down;
    let logs_before = ops.transitions.len();
    let expected_delays = [2_000u64, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000];
    // Note: first failure at 16_200 already scheduled 2_000ms (step 0 -> 1)
    assert_eq!(machine.next_deadline_ms(), Some(now + expected_delays[0]));
    now += expected_delays[0];

    for &delay in &expected_delays[1..] {
        assert!(machine.step(now, &mut ops));
        assert_eq!(machine.state(), WatchState::DegradedBypass);
        assert_eq!(machine.next_deadline_ms(), Some(now + delay));
        now += delay;
    }
    assert_eq!(
        ops.transitions.len(),
        logs_before,
        "repeated DegradedBypass retries must emit ZERO extra transition logs"
    );

    // 5. WAN IPv6 rotation resets backoff, verifies bidirectional tunnel, exits bypass -> Established;
    //    subsequent harmless RA renewal does not flush nft!
    ops.probe.wan_v6 = Some(ip_v6_b);
    ops.initiate_result = Ok(SaProbe::Established {
        local_v6: Some(ip_v6_b),
    });
    machine.on_net_event(now);
    assert_eq!(machine.backoff_step(), 0);
    now += DEBOUNCE_MS;
    assert!(machine.step(now, &mut ops));
    assert_eq!(machine.state(), WatchState::Established);
    assert_eq!(ops.exit_bypass_calls.len(), 1);

    // Harmless RA renewal while Established + dataplane_ok=true -> ZERO ensure_dataplane calls!
    let dp_before = ops.dataplane_calls;
    ops.probe.sa = SaProbe::Established {
        local_v6: Some(ip_v6_b),
    };
    ops.probe.dataplane_ok = true;
    machine.on_net_event(now + 1000);
    assert!(machine.step(now + 1000 + DEBOUNCE_MS, &mut ops));
    assert_eq!(
        ops.dataplane_calls, dp_before,
        "harmless RA renewal must not flush nft/zero counters"
    );
}

#[test]
fn group5_dual_stack_multiwan_discovery_redaction_and_terse_nft_status() {
    // 1. Dual-stack separate IPv4/IPv6 WAN devs + Multi-WAN lowest-metric selection
    let runner = MockCmdRunner::new();
    runner.set_output(
        "ip -4 route show default",
        CmdOutput {
            code: 0,
            stdout: "default via 100.64.0.1 dev wan1 metric 20\ndefault via 198.51.100.1 dev wan2 metric 10\n"
                .to_string(),
            stderr: String::new(),
        },
    );
    runner.set_output(
        "ip -6 route show default",
        CmdOutput {
            code: 0,
            stdout: "default via fe80::1 dev eth0.2 proto ra metric 128\n".to_string(),
            stderr: String::new(),
        },
    );
    runner.set_output(
        "ip -6 -o addr show dev eth0.2 scope global",
        CmdOutput {
            code: 0,
            stdout: "\
5: eth0.2    inet6 240e:390:1111::1/64 scope global deprecated
5: eth0.2    inet6 240e:390:2222::2/64 scope global tentative
5: eth0.2    inet6 fd00:1234::1/64 scope global
5: eth0.2    inet6 240e:390:cafe::99/64 scope global dynamic
"
            .to_string(),
            stderr: String::new(),
        },
    );

    let cfg = IpsecGwConfig::default();
    let wan = discover_wan_devs(&cfg, &runner);
    assert_eq!(wan.v4_dev.as_deref(), Some("wan2")); // Multi-WAN lowest metric!
    assert_eq!(wan.v6_dev.as_deref(), Some("eth0.2")); // Independent IPv6 WAN dev!
    let wv6 = discover_wan_global_v6(&wan, &runner);
    assert_eq!(wv6, Some("240e:390:cafe::99".parse().unwrap()));

    // Hotplug filter keeps Multi-WAN (`wan2`, `wwan0`, `wan_6`) and ignores `lo`/`lan*`/`zte_iptv*`
    assert!(!is_ignored_hotplug_iface("wan2"));
    assert!(!is_ignored_hotplug_iface("wan_6"));
    assert!(!is_ignored_hotplug_iface("wwan0"));
    assert!(is_ignored_hotplug_iface("lo"));
    assert!(is_ignored_hotplug_iface("lan"));
    assert!(is_ignored_hotplug_iface("lan2"));
    assert!(is_ignored_hotplug_iface("zte_iptv"));

    // 2. Quote-stripping public IPv4/IPv6 redaction (P2-11 fix!)
    let line_v4 = "remote '203.0.113.88' @ 203.0.113.88[4500]";
    let redacted_v4 = redact_public_ips_in_line(line_v4);
    assert_eq!(redacted_v4, "remote '203.0.*.*' @ 203.0.*.*[4500]");
    assert!(!redacted_v4.contains("203.0.113.88"));

    let line_v6 = "remote '240e:390:1234:5678::1' @ 240e:390:1234:5678::1[4500]";
    let redacted_v6 = redact_public_ips_in_line(line_v6);
    assert_eq!(redacted_v6, "remote '240e:****' @ 240e:****[4500]");
    assert!(!redacted_v6.contains("1234:5678"));

    assert_eq!(
        redact_public_ips_in_line("tunnel 10.250.0.2/30 fd25::2/126 0.0.0.0/0 ::/0"),
        "tunnel 10.250.0.2/30 fd25::2/126 0.0.0.0/0 ::/0"
    );

    // 3. `status_json_with` uses `nft -t` (terse!) with 3s timeout and parses terse counters
    let root = TempSysroot::new("g5_status");
    root.write("/etc/ipsec-gw/enabled", "");
    root.write("/usr/sbin/ferro-ipsec", "");
    let runner_st = MockCmdRunner::new();
    runner_st.set_output(
        "nft -t list table inet ipsec_gw",
        CmdOutput {
            code: 0,
            stdout: "\
table inet ipsec_gw {
\tset china_ip {
\t\ttype ipv4_addr
\t\tflags interval
\t}
\tchain prerouting {
\t\tmeta mark set meta mark & 0xffffff00 | 0x00000042 counter packets 12345 bytes 6789000
\t}
\tchain output {
\t\tmeta mark set meta mark & 0xffffff00 | 0x00000042 counter packets 55 bytes 4400
\t}
}
"
            .to_string(),
            stderr: String::new(),
        },
    );
    runner_st.set_output(
        "swanctl --list-sas",
        CmdOutput {
            code: 0,
            stdout: "\
ferro_gw: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  remote '203.0.113.88' @ 203.0.113.88[4500]
  xfrm0: #2, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
"
            .to_string(),
            stderr: String::new(),
        },
    );
    let st = status_json_with(root.path(), &runner_st).unwrap();
    assert_eq!(st.get_bool("tunnel_up"), Some(true));
    assert_eq!(st.get_u64("routed_packets"), Some(12_400));
    assert_eq!(st.get_u64("routed_bytes"), Some(6_793_400));
    let summary = st.get_str("sa_summary").unwrap();
    assert!(!summary.contains("203.0.113.88"), "quoted IP leaked: {summary}");
    assert!(summary.contains("'203.0.*.*'"), "{summary}");

    // Confirm nft was invoked with `-t` and timeout == 3000ms
    let nft_call = runner_st
        .calls()
        .into_iter()
        .find(|(bin, _, _)| bin == "nft")
        .expect("nft probe invoked");
    assert_eq!(nft_call.1, vec!["-t", "list", "table", "inet", "ipsec_gw"]);
    assert_eq!(nft_call.2, STATUS_PROBE_TIMEOUT_MS);
}

#[test]
fn group5_cli_root_dispatch_watch_disabled_exit_and_real_runner_timeout() {
    let root = TempSysroot::new("g5_cli_timeout");
    let root_s = root.path().to_string_lossy().into_owned();

    // 1. `watch` exits 0 immediately when /etc/ipsec-gw/enabled is absent
    assert_eq!(
        run_cli(&["watch".into(), "--root".into(), root_s.clone()]),
        0
    );

    // 2. `event` ignores disabled / lo / lan* / zte_iptv*
    assert_eq!(
        run_cli(&[
            "event".into(),
            "--action".into(),
            "ifup".into(),
            "--iface".into(),
            "lo".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );

    // 3. `status --json` returns 0, unknown subcommand returns 1
    assert_eq!(
        run_cli(&[
            "status".into(),
            "--json".into(),
            "--root".into(),
            root_s.clone()
        ]),
        0
    );
    assert_eq!(
        run_cli(&["nonexistent".into(), "--root".into(), root_s]),
        1
    );

    // 4. `RealCmdRunner` enforces bounded timeouts (kills hung subprocess cleanly!)
    let started = std::time::Instant::now();
    let err = RealCmdRunner
        .run("/bin/sh", &["-c", "sleep 5"], 120)
        .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "timeout must kill subprocess promptly, took {:?}",
        started.elapsed()
    );
}

#[test]
fn group5_dataplane_err_backs_off_when_sa_established_or_connecting_and_childless_ike_reconciles() {
    let ip_v6: Ipv6Addr = "240e:390:1111::1".parse().unwrap();

    // 1. Boot continuity: charon already ESTABLISHED on matching IPv6, but dataplane_ok=false
    //    and ensure_dataplane() hits transient fw4/nft contention -> MUST enter Backoff (2s -> 4s),
    //    MUST NOT terminate the healthy SA, and recovers cleanly once ensure_dataplane() succeeds!
    let mut machine = WatchMachine::new();
    let mut ops = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: true,
        wan_ready: true,
        wan_v6: Some(ip_v6),
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Established {
            local_v6: Some(ip_v6),
        },
        dataplane_ok: false,
        encap_mode: "udp",
        in_packets: 10,
        out_packets: 10,
    });
    ops.dataplane_result = Err("nft busy during fw4 reload".to_string());

    machine.schedule_immediate(1_000);
    assert!(machine.step(1_000, &mut ops));
    assert_eq!(machine.state(), WatchState::Backoff);
    assert_eq!(machine.next_deadline_ms(), Some(3_000)); // 2s backoff
    assert_eq!(ops.dataplane_calls, 1);
    assert!(ops.initiate_calls.is_empty(), "must not kill healthy SA on boot");

    // Retry 2 (at 3_000): still failing -> backs off 4s (to 7_000), does not reset to 2s!
    assert!(machine.step(3_000, &mut ops));
    assert_eq!(machine.state(), WatchState::Backoff);
    assert_eq!(machine.next_deadline_ms(), Some(7_000)); // 4s backoff
    assert_eq!(ops.dataplane_calls, 2);

    // Retry 3 (at 7_000): ensure_dataplane() succeeds -> transitions cleanly to Established!
    ops.dataplane_result = Ok(());
    assert!(machine.step(7_000, &mut ops));
    assert_eq!(machine.state(), WatchState::Established);
    assert_eq!(ops.dataplane_calls, 3);
    assert!(ops.initiate_calls.is_empty());

    // 2. Multi-WAN failover (wan_dev changed) while Established: ensure_dataplane() Err -> Backoff!
    ops.probe.wan_v4_dev = Some("wan2".to_string());
    ops.probe.dataplane_ok = true;
    ops.dataplane_result = Err("route update failed".to_string());
    machine.on_net_event(10_000);
    assert!(machine.step(10_750, &mut ops));
    assert_eq!(machine.state(), WatchState::Backoff);
    assert_eq!(machine.next_deadline_ms(), Some(12_750));

    // 3. Same guarantee for SaProbe::Connecting when ensure_dataplane() fails!
    let mut m_conn = WatchMachine::new();
    let mut ops_conn = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Connecting {
            local_v6: None,
            age_secs: 2,
        },
        dataplane_ok: false,
        encap_mode: "unknown",
        in_packets: 0,
        out_packets: 0,
    });
    ops_conn.dataplane_result = Err("xfrm0 busy".to_string());
    m_conn.schedule_immediate(500);
    assert!(m_conn.step(500, &mut ops_conn));
    assert_eq!(m_conn.state(), WatchState::Backoff);
    assert_eq!(m_conn.next_deadline_ms(), Some(2_500));

    // 4. `parse_sa_probe`: childless IKE_SA must be Down (NOT Established); INSTALLING/REKEYING -> Connecting;
    //    INSTALLED ESP/TUNNEL -> Established!
    let childless_sas = "\
vps: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1111::1[4500]
  remote 'vps' @ 203.0.113.88[4500]
  established 30s ago
";
    assert_eq!(parse_sa_probe(childless_sas), SaProbe::Down);

    let installing_sas = "\
vps: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1111::1[4500]
  established 5s ago
  xfrm0: #2, reqid 1, INSTALLING, TUNNEL-in-UDP
";
    assert_eq!(
        parse_sa_probe(installing_sas),
        SaProbe::Connecting {
            local_v6: Some(ip_v6),
            age_secs: 5
        }
    );

    let installed_sas = "\
vps: #1, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1111::1[4500]
  established 120s ago
  xfrm0: #3, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
";
    assert_eq!(
        parse_sa_probe(installed_sas),
        SaProbe::Established {
            local_v6: Some(ip_v6)
        }
    );

    // 5. Childless IKE_SA state machine: attempt 1 initiates child WITHOUT terminate (false);
    //    if wedged (still Down), retry step >= 1 terminates + reinitiates (true)!
    let mut m_child = WatchMachine::new();
    let mut ops_child = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: parse_sa_probe(childless_sas),
        dataplane_ok: true,
        encap_mode: "unknown",
        in_packets: 0,
        out_packets: 0,
    });
    ops_child.initiate_result = Ok(SaProbe::Down);
    m_child.schedule_immediate(1_000);
    assert!(m_child.step(1_000, &mut ops_child));
    assert_eq!(ops_child.initiate_calls, vec![false]);
    assert_eq!(m_child.state(), WatchState::Backoff);

    // Retry after 2s backoff -> backoff_step == 1 -> terminates wedged childless IKE_SA (true)!
    ops_child.initiate_result = Ok(SaProbe::Established { local_v6: None });
    assert!(m_child.step(3_000, &mut ops_child));
    assert_eq!(ops_child.initiate_calls, vec![false, true]);
    assert_eq!(m_child.state(), WatchState::Established);
}

#[test]
fn group5_dot_853_ordered_after_china_bypasses_ipv6_dns_filtered_and_compact_cnames_present() {
    let root = TempSysroot::new("g5_dot_v6dns_cnames");
    let mut cfg = IpsecGwConfig::default();
    cfg.route_mode = "china".to_string();
    cfg.block_dot = true;
    cfg.force_overseas_ipv4 = true;
    cfg.overseas_dns = vec![
        "1.1.1.1".to_string(),
        "2606:4700:4700::1111".to_string(),
        "8.8.8.8".to_string(),
        "2001:4860:4860::8888".to_string(),
    ];

    // 1. In chain forward, th dport 853 reject MUST come AFTER @reserved_v4/@reserved_v6,
    //    remote bypasses, and @china_ip/@china_ip6 returns so domestic DoT (dot.pub / dns.alidns.com) works!
    let nft = render_managed_nft_ruleset(
        root.path(),
        &cfg,
        &["198.51.100.10".parse().unwrap()],
        &["2606:4700::99".parse().unwrap()],
    );
    let fwd_start = nft.find("chain forward {").expect("chain forward");
    let fwd_end = nft[fwd_start..].find("chain postrouting {").unwrap() + fwd_start;
    let fwd = &nft[fwd_start..fwd_end];
    let pos_res4 = fwd.find("ip daddr @reserved_v4 return").unwrap();
    let pos_res6 = fwd.find("ip6 daddr @reserved_v6 return").unwrap();
    let pos_rem4 = fwd.find("ip daddr 198.51.100.10 return").unwrap();
    let pos_rem6 = fwd.find("ip6 daddr 2606:4700::99 return").unwrap();
    let pos_cn4 = fwd.find("ip daddr @china_ip return").unwrap();
    let pos_cn6 = fwd.find("ip6 daddr @china_ip6 return").unwrap();
    let pos_dot = fwd.find("th dport 853 counter reject").unwrap();
    assert!(
        pos_dot > pos_res4
            && pos_dot > pos_res6
            && pos_dot > pos_rem4
            && pos_dot > pos_rem6
            && pos_dot > pos_cn4
            && pos_dot > pos_cn6,
        "DoT 853 reject must appear after all domestic/reserved/remote returns:\n{fwd}"
    );

    // 2. force_overseas_ipv4=true filters IPv6 servers out of dnsmasq server list,
    //    while all-IPv6 list falls back cleanly and force_overseas_ipv4=false keeps IPv6.
    let runner = MockCmdRunner::new();
    apply_dhcp_dns_state(root.path(), &cfg, &runner).unwrap();
    let dhcp1 = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(
        dhcp1.get_list("@dnsmasq[0]", "server"),
        vec!["1.1.1.1", "8.8.8.8"]
    );

    let mut cfg_all_v6 = cfg.clone();
    cfg_all_v6.overseas_dns = vec!["2606:4700:4700::1111".to_string()];
    apply_dhcp_dns_state(root.path(), &cfg_all_v6, &runner).unwrap();
    let dhcp2 = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(
        dhcp2.get_list("@dnsmasq[0]", "server"),
        vec!["2606:4700:4700::1111"]
    );

    let mut cfg_dual = cfg.clone();
    cfg_dual.force_overseas_ipv4 = false;
    apply_dhcp_dns_state(root.path(), &cfg_dual, &runner).unwrap();
    let dhcp3 = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(
        dhcp3.get_list("@dnsmasq[0]", "server"),
        vec![
            "1.1.1.1",
            "2606:4700:4700::1111",
            "8.8.8.8",
            "2001:4860:4860::8888"
        ]
    );

    // 3. Shipped cn-domains-compact.list contains required CDN CNAME roots without duplicates
    let list_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ferro-ipsec-gw/files/cn-domains-compact.list");
    let raw_list = fs::read_to_string(&list_path).expect("read cn-domains-compact.list");
    let entries: Vec<&str> = raw_list
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    for required in [
        "cdnbuild.net",
        "tdnsvod1.cn",
        "huoshanstatic.com",
        "xhslink.com",
        "xhscdn.com",
        "bdurl.net",
    ] {
        assert_eq!(
            entries.iter().filter(|&&d| d == required).count(),
            1,
            "expected exactly 1 occurrence of {required} in cn-domains-compact.list"
        );
    }
    let (rendered_conf, count) = build_compact_cn_domains(
        &raw_list,
        &[IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))],
        MIN_DOMAINS_COMPACT_COUNT,
    )
    .expect("shipped cn-domains-compact.list must build cleanly");
    assert!(count >= 700);
    assert!(rendered_conf.contains("server=/cn/223.5.5.5\n"));
    for non_cn in [
        "cdnbuild.net",
        "huoshanstatic.com",
        "xhslink.com",
        "xhscdn.com",
        "bdurl.net",
    ] {
        assert!(
            rendered_conf.contains(&format!("server=/{non_cn}/223.5.5.5\n")),
            "missing {non_cn} in rendered 10-cn-domains.conf"
        );
    }
}

#[test]
fn group6_v603_wan_speed_defaults_ipv6_tcp_rst_dropin_repair_and_encap_option() {
    let root = TempSysroot::new("g6_wan_speed_opt");

    // 1. Default MTU=1408 / MSS=1348 / encap=true (UDP 4500 prevents ISP ESP proto-50 blackhole)
    let def = IpsecGwConfig::default();
    assert_eq!(def.mtu, 1408);
    assert_eq!(def.mss, 1348);
    assert!(def.encap);

    // Managed nft ruleset emits input ESP accept (scoped to peer), MSS 1348, and IPv6 TCP reset before icmpx
    let r4: Ipv4Addr = "203.0.113.10".parse().unwrap();
    let r6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
    let nft = render_managed_nft_ruleset(root.path(), &def, &[r4], &[r6]);
    assert!(nft.contains("chain input {"), "{nft}");
    assert!(
        nft.contains("ip saddr 203.0.113.10 ip protocol esp counter accept comment \"ipsec-gw-esp\""),
        "{nft}"
    );
    assert!(
        nft.contains("ip6 saddr 2001:db8:1::10 ip6 nexthdr esp counter accept comment \"ipsec-gw-esp\""),
        "{nft}"
    );
    assert!(nft.contains("maxseg size set 1348"), "{nft}");
    let rst_pos = nft
        .find("meta nfproto ipv6 meta l4proto tcp reject with tcp reset comment \"lan-overseas-force-ipv4-tcp\"")
        .expect("missing IPv6 TCP reset rule");
    let icmp_pos = nft
        .find("meta nfproto ipv6 reject with icmpx type admin-prohibited comment \"lan-overseas-force-ipv4\"")
        .expect("missing IPv6 icmpx rule");
    assert!(rst_pos < icmp_pos);

    // 2. Managed swanctl defaults to encap=yes, unique=replace, replay_window=1024;
    //    explicit UCI `option encap '0'` toggles encap=no and persists explicitly.
    let mut cfg = def.clone();
    cfg.server_v6 = Some("2001:db8:1::10".to_string());
    cfg.psk = "test-secret-value".to_string();
    save_config(root.path(), &cfg).unwrap();
    assert!(
        root.read("/etc/config/ipsec_gw").contains("option encap '1'"),
        "save_config must explicitly persist option encap '1'"
    );
    assert!(sync_managed_swanctl(root.path(), &cfg).unwrap());
    let sc_default = root.read("/etc/swanctl/conf.d/ferro-ipsec-gw.conf");
    assert!(sc_default.contains("encap = yes\n"), "{sc_default}");
    assert!(sc_default.contains("unique = replace\n"), "{sc_default}");
    assert!(sc_default.contains("replay_window = 1024\n"), "{sc_default}");

    cfg.encap = false;
    save_config(root.path(), &cfg).unwrap();
    assert!(
        root.read("/etc/config/ipsec_gw").contains("option encap '0'"),
        "save_config must explicitly persist option encap '0'"
    );
    let reloaded = load_config(root.path()).unwrap();
    assert!(!reloaded.encap);
    assert!(sync_managed_swanctl(root.path(), &reloaded).unwrap());
    assert!(root
        .read("/etc/swanctl/conf.d/ferro-ipsec-gw.conf")
        .contains("encap = no\n"));

    // Unset encap in legacy UCI defaults safely to true (UDP 4500)
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\toption enabled '0'\n\toption route_mode 'split'\n",
    );
    assert!(load_config(root.path()).unwrap().encap);

    // 3. apply_fw_zone adds xfrm0 + ipsec_gw_esp rule for fw4 input_wan; remove_fw_zone removes both
    root.write(
        "/etc/config/firewall",
        "config zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    let fw_r = MockCmdRunner::new();
    assert!(crate::dataplane::apply_fw_zone(root.path(), &fw_r).unwrap());
    let fw_up = root.read("/etc/config/firewall");
    assert!(fw_up.contains("list device 'xfrm0'"), "{fw_up}");
    assert!(fw_up.contains("config rule 'ipsec_gw_esp'"), "{fw_up}");
    assert!(fw_up.contains("option proto 'esp'"), "{fw_up}");
    // Pass 2 strictly idempotent
    let fw_r2 = MockCmdRunner::new();
    assert!(!crate::dataplane::apply_fw_zone(root.path(), &fw_r2).unwrap());
    assert!(crate::dataplane::remove_fw_zone(root.path(), &fw_r2).unwrap());
    let fw_down = root.read("/etc/config/firewall");
    assert!(!fw_down.contains("ipsec_gw_esp"), "{fw_down}");

    // 4. Legacy 1-upstream or 2-upstream 00-*.conf drop-in expands to all configured overseas upstreams
    //    (e.g. 3-way 10.250.0.1 + 1.1.1.1 + 8.8.8.8), leaving custom internal resolvers untouched & idempotent.
    let mut cfg3 = def.clone();
    cfg3.overseas_dns = vec![
        "10.250.0.1".to_string(),
        "1.1.1.1".to_string(),
        "8.8.8.8".to_string(),
    ];
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n\toption dns_redirect '1'\n\toption nonegcache '0'\n\toption allservers '1'\n\tlist server '10.250.0.1'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n",
    );
    root.write(
        "/etc/ipsec-gw/dnsmasq.d/00-overseas-pinned.conf",
        "# Pinned overseas domains\n\
         server=/example.com/1.1.1.1\n\
         server=/example.org/1.1.1.1\n\
         server=/example.org/8.8.8.8\n\
         server=/corp.internal/10.0.0.53\n",
    );
    let r1 = MockCmdRunner::new();
    assert!(
        crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg3, &r1).unwrap(),
        "under-expanded 00-*.conf drop-in must trigger repair and dnsmasq restart"
    );
    assert!(r1.called("/etc/init.d/dnsmasq restart"));
    let repaired = root.read("/etc/ipsec-gw/dnsmasq.d/00-overseas-pinned.conf");
    assert!(repaired.contains("server=/example.com/10.250.0.1\n"));
    assert!(repaired.contains("server=/example.com/1.1.1.1\n"));
    assert!(repaired.contains("server=/example.com/8.8.8.8\n"));
    assert!(repaired.contains("server=/example.org/10.250.0.1\n"));
    assert!(repaired.contains("server=/corp.internal/10.0.0.53\n"));
    assert!(!repaired.contains("server=/corp.internal/10.250.0.1"));

    // Pass 2: strictly idempotent (zero writes, zero restarts)
    let r2 = MockCmdRunner::new();
    assert!(
        !crate::dns::ensure_dhcp_dns_converged(root.path(), &cfg3, &r2).unwrap(),
        "already-repaired drop-in must not restart dnsmasq on pass 2"
    );
    assert!(!r2.called("/etc/init.d/dnsmasq"));
}

#[test]
fn group7_swanctl_encap_counters_blackhole_failopen_and_auto_recovery() {
    // 1. Parse TUNNEL-in-UDP vs native TUNNEL (ESP) and CHILD_SA packet counters
    let sas_udp = "\
vps: #2, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'g100s' @ 240e:390:1234::1[4500]
  remote '203.0.113.88' @ 203.0.113.88[4500]
  xfrm0: #6, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
    in  ce2f01fd (-|0x0000002a), 19955435 bytes, 141219 packets, 0s ago
    out c09a7e97 (-|0x0000002a), 396900879 bytes, 330873 packets, 0s ago
";
    let d_udp = parse_swanctl_sas_detail(sas_udp);
    assert!(d_udp.tunnel_up);
    assert_eq!(d_udp.encap_mode, "udp");
    assert_eq!(d_udp.in_packets, 141_219);
    assert_eq!(d_udp.out_packets, 330_873);

    let sas_esp_bh = "\
vps: #3, ESTABLISHED, IKEv2, cccc_i* dddd_r
  xfrm0: #7, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-128
    in  11223344 (-|0x0000002a),      0 bytes,      0 packets
    out 55667788 (-|0x0000002a), 204800 bytes,   2584 packets, 1s ago
";
    let d_esp = parse_swanctl_sas_detail(sas_esp_bh);
    assert!(d_esp.tunnel_up);
    assert_eq!(d_esp.encap_mode, "esp");
    assert_eq!(d_esp.in_packets, 0);
    assert_eq!(d_esp.out_packets, 2_584);

    let d_down = parse_swanctl_sas_detail("");
    assert!(!d_down.tunnel_up);
    assert_eq!(d_down.encap_mode, "unknown");
    assert_eq!(d_down.in_packets, 0);
    assert_eq!(d_down.out_packets, 0);

    // 2. Idle tunnel with 0 TX growth MUST NEVER false-trigger blackhole or fail-open!
    let mut m_idle = WatchMachine::new();
    let mut ops_idle = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Established { local_v6: None },
        dataplane_ok: true,
        encap_mode: "esp",
        in_packets: 0,
        out_packets: 0,
    });
    let mut now = 1_000u64;
    m_idle.schedule_immediate(now);
    for _ in 0..10 {
        assert!(m_idle.step(now, &mut ops_idle));
        assert_eq!(m_idle.state(), WatchState::Established);
        assert!(!m_idle.is_bypass_active());
        assert!(ops_idle.initiate_calls.is_empty());
        assert!(ops_idle.enter_bypass_calls.is_empty());
        now = m_idle.next_deadline_ms().expect("health check scheduled");
    }

    // 3. ESP proto-50 blackhole: out_packets grows >= 15 across 2 probes while in_packets == 0
    //    -> 1 fast SA re-negotiation -> still blackholed -> seamless DegradedBypass
    //    -> stays bypassed while probe fails -> auto-recovers once bidirectional!
    let mut m_bh = WatchMachine::new();
    let mut ops_bh = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Established { local_v6: None },
        dataplane_ok: true,
        encap_mode: "esp",
        in_packets: 0,
        out_packets: 0,
    });
    ops_bh.probe_bidirectional = false;
    let mut t = 1_000u64;
    m_bh.schedule_immediate(t);
    assert!(m_bh.step(t, &mut ops_bh)); // baseline (0, 0)
    assert_eq!(m_bh.state(), WatchState::Established);

    // Probe 1: out grows to 10, in=0 -> strike 1 (fast confirm in 5s, no trigger yet)
    t = m_bh.next_deadline_ms().unwrap();
    ops_bh.probe.out_packets = 10;
    assert!(m_bh.step(t, &mut ops_bh));
    assert_eq!(m_bh.state(), WatchState::Established);
    assert!(ops_bh.initiate_calls.is_empty());
    assert_eq!(m_bh.next_deadline_ms(), Some(t + BLACKHOLE_CONFIRM_INTERVAL_MS));

    // Probe 2: out grows to 25 (delta total = 25 >= 15 across 2 probes, in=0) -> 1 fast SA re-negotiation!
    t = m_bh.next_deadline_ms().unwrap();
    ops_bh.probe.out_packets = 25;
    ops_bh.initiate_result = Ok(SaProbe::Established { local_v6: None });
    assert!(m_bh.step(t, &mut ops_bh));
    assert_eq!(ops_bh.initiate_calls, vec![true]);
    assert_eq!(m_bh.state(), WatchState::Established);
    assert!(ops_bh.enter_bypass_calls.is_empty());

    // After fast re-negotiation: new SA still blackholed (probe 1: out=10, probe 2: out=20, in=0) -> DegradedBypass!
    t = m_bh.next_deadline_ms().unwrap();
    ops_bh.probe.out_packets = 10;
    assert!(m_bh.step(t, &mut ops_bh));
    assert_eq!(m_bh.state(), WatchState::Established);

    t = m_bh.next_deadline_ms().unwrap();
    ops_bh.probe.out_packets = 20;
    assert!(m_bh.step(t, &mut ops_bh));
    assert_eq!(m_bh.state(), WatchState::DegradedBypass);
    assert!(m_bh.is_bypass_active());
    assert_eq!(ops_bh.enter_bypass_calls.len(), 1);
    assert_eq!(ops_bh.enter_bypass_calls[0].reason_code, "esp_blackhole");
    assert_eq!(ops_bh.enter_bypass_calls[0].tunnel_encap, "esp");

    // While probe_bidirectional == false and in_packets == 0, stays in DegradedBypass (zero flapping!)
    t = m_bh.next_deadline_ms().unwrap();
    assert!(m_bh.step(t, &mut ops_bh));
    assert_eq!(m_bh.state(), WatchState::DegradedBypass);
    assert!(ops_bh.exit_bypass_calls.is_empty());

    // Tunnel recovers (UDP 4500 enabled / bidirectional traffic arrives!) -> seamless auto-restore!
    t = m_bh.next_deadline_ms().unwrap();
    ops_bh.wall_sec += 35;
    ops_bh.probe.encap_mode = "udp";
    ops_bh.probe.in_packets = 12;
    ops_bh.probe.out_packets = 25;
    ops_bh.probe_bidirectional = true;
    assert!(m_bh.step(t, &mut ops_bh));
    assert_eq!(m_bh.state(), WatchState::Established);
    assert!(!m_bh.is_bypass_active());
    assert_eq!(ops_bh.exit_bypass_calls.len(), 1);
    assert_eq!(ops_bh.exit_bypass_calls[0].state, "recovered");
    assert_eq!(ops_bh.exit_bypass_calls[0].severity, "resolved");

    // 4. Policy rule withdraw/restore & DNS fail-open/restore never break saved UCI or dns.pre.json!
    let root = TempSysroot::new("g7_failopen_ops");
    let mut cfg = IpsecGwConfig::default();
    cfg.cn_dns = vec!["223.5.5.5".to_string()];
    cfg.overseas_dns = vec!["10.250.0.1".to_string(), "1.1.1.1".to_string()];
    assert_eq!(tunnel_peer_v4(&cfg), Some(Ipv4Addr::new(10, 250, 0, 1)));
    assert!(is_tunnel_subnet_ip("10.250.0.1", &cfg));
    assert!(!is_tunnel_subnet_ip("223.5.5.5", &cfg));

    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption local '/lan/'\n\toption domain 'lan'\n",
    );
    let r = MockCmdRunner::new();
    apply_dhcp_dns_state(root.path(), &cfg, &r).unwrap();
    let dhcp_tunnel = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_tunnel.get("@dnsmasq[0]", "noresolv"), Some("1"));
    assert_eq!(
        dhcp_tunnel.get_list("@dnsmasq[0]", "server"),
        vec!["10.250.0.1", "1.1.1.1"]
    );
    assert!(root.exists("/etc/ipsec-gw/dns.pre.json"));

    // Fail-open DNS: drops tunnel IP 10.250.0.1 & confdir, sets noresolv=0 + cn_dns, preserves dns.pre.json!
    assert!(apply_failopen_dns_state(root.path(), &cfg, &r).unwrap());
    let dhcp_fo = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_fo.get("@dnsmasq[0]", "noresolv"), Some("0"));
    assert_eq!(dhcp_fo.get("@dnsmasq[0]", "confdir"), None);
    assert_eq!(dhcp_fo.get_list("@dnsmasq[0]", "server"), vec!["223.5.5.5"]);
    assert!(root.exists("/etc/ipsec-gw/dns.pre.json"));

    // Idempotent second call -> false
    assert!(!apply_failopen_dns_state(root.path(), &cfg, &r).unwrap());

    // Auto-restore DNS -> restores normal tunnel DNS cleanly without losing original pre-state!
    apply_dhcp_dns_state(root.path(), &cfg, &r).unwrap();
    let dhcp_restored = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_restored.get("@dnsmasq[0]", "noresolv"), Some("1"));
    assert_eq!(
        dhcp_restored.get("@dnsmasq[0]", "confdir"),
        Some(DNSMASQ_CONFDIR)
    );
    assert_eq!(
        dhcp_restored.get_list("@dnsmasq[0]", "server"),
        vec!["10.250.0.1", "1.1.1.1"]
    );

    // Full teardown (`restore_dhcp_dns_state`) still restores exact original pre-IPsec dhcp!
    restore_dhcp_dns_state(root.path(), &cfg, &r).unwrap();
    let dhcp_orig = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp_orig.get("@dnsmasq[0]", "noresolv"), None);
    assert_eq!(dhcp_orig.get_list("@dnsmasq[0]", "server"), Vec::<&str>::new());

    // Withdraw & restore bypass policy rules target ONLY pref 1000 fwmark rules
    let r_pol = MockCmdRunner::new();
    withdraw_bypass_policy_rules(&cfg, &r_pol);
    assert!(r_pol.called("ip rule del pref 1000 fwmark 0x42/0xff lookup 42"));
    assert!(r_pol.called("ip -6 rule del pref 1000 fwmark 0x42/0xff lookup 42"));
    restore_bypass_policy_rules(&cfg, &r_pol).unwrap();
    assert!(r_pol.called("ip rule add pref 1000 fwmark 0x42/0xff lookup 42"));
    assert!(r_pol.called("ip -6 rule add pref 1000 fwmark 0x42/0xff lookup 42"));

    // Alert file persistence (0644) & status_json_with contract fields
    root.write("/etc/ipsec-gw/enabled", "");
    let alert = TunnelAlertState::degraded_blackhole(1_798_310_000, "esp", 0, 2_584);
    save_tunnel_alert(root.path(), &alert).unwrap();
    let loaded = load_tunnel_alert(root.path()).expect("tunnel-alert.json loaded");
    assert_eq!(loaded.id, "ipsec-blackhole-1798310000");
    assert!(loaded.is_blackhole());
    let st_runner = MockCmdRunner::new();
    st_runner.set_output(
        "swanctl --list-sas",
        CmdOutput {
            code: 0,
            stdout: sas_esp_bh.to_string(),
            stderr: String::new(),
        },
    );
    let st = status_json_with(root.path(), &st_runner).unwrap();
    assert_eq!(st.get_bool("encap"), Some(true));
    assert_eq!(st.get_str("tunnel_encap_mode"), Some("esp"));
    assert_eq!(st.get_u64("sa_in_packets"), Some(0));
    assert_eq!(st.get_u64("sa_out_packets"), Some(2_584));
    assert_eq!(st.get_bool("dataplane_blackhole"), Some(true));
    // 5. Regression tests for QA review fixes:
    //    (a) Transient enter_degraded_bypass Err keeps bypass_active=false in Backoff and retries until Ok.
    //    (b) WAN/PPPoE bounce during DegradedBypass reconciles ensure_dataplane (xfrm0/table42) before probing.
    //    (c) setup_routes_with_policy(..., false) installs table 42 & pref 500 WITHOUT pref 1000 fwmark hijack.
    let mut m_err = WatchMachine::new();
    let mut ops_err = MockWatchOps::new(ReconcileProbe {
        enabled: true,
        ipv6_only: false,
        wan_ready: true,
        wan_v6: None,
        wan_v4_dev: Some("pppoe-wan".to_string()),
        sa: SaProbe::Established { local_v6: None },
        dataplane_ok: true,
        encap_mode: "esp",
        in_packets: 0,
        out_packets: 0,
    });
    ops_err.probe_bidirectional = false;
    ops_err.enter_bypass_result = Err("lock busy".to_string());
    let mut te = 1_000u64;
    m_err.schedule_immediate(te);
    assert!(m_err.step(te, &mut ops_err)); // baseline (0,0)
    // Trigger 2 probes -> 1 fast reneg
    te = m_err.next_deadline_ms().unwrap();
    ops_err.probe.out_packets = 10;
    assert!(m_err.step(te, &mut ops_err));
    te = m_err.next_deadline_ms().unwrap();
    ops_err.probe.out_packets = 20;
    ops_err.initiate_result = Ok(SaProbe::Down);
    // enter_degraded_bypass returns Err("lock busy"): MUST NOT flip bypass_active=true!
    assert!(m_err.step(te, &mut ops_err));
    assert_eq!(m_err.state(), WatchState::Backoff);
    assert!(!m_err.is_bypass_active());
    assert_eq!(ops_err.enter_bypass_calls.len(), 1);

    // Retry on next backoff tick with enter_bypass_result = Ok(()) -> now enters DegradedBypass cleanly!
    ops_err.enter_bypass_result = Ok(());
    te = m_err.next_deadline_ms().unwrap();
    assert!(m_err.step(te, &mut ops_err));
    assert_eq!(m_err.state(), WatchState::DegradedBypass);
    assert!(m_err.is_bypass_active());
    assert_eq!(ops_err.enter_bypass_calls.len(), 2);

    // Simulate WAN/PPPoE bounce during DegradedBypass (dataplane_ok=false & wan_v4_dev changed):
    // MUST call ensure_dataplane() to rebuild xfrm0/table42 even while bypassed!
    let dp_before = ops_err.dataplane_calls;
    ops_err.probe.dataplane_ok = false;
    ops_err.probe.wan_v4_dev = Some("pppoe-wan2".to_string());
    ops_err.probe.sa = SaProbe::Established { local_v6: None };
    te = m_err.next_deadline_ms().unwrap();
    assert!(m_err.step(te, &mut ops_err));
    assert!(
        ops_err.dataplane_calls > dp_before,
        "WAN/PPPoE bounce during bypass must call ensure_dataplane to keep xfrm0/table42 alive"
    );
    assert_eq!(m_err.state(), WatchState::DegradedBypass);

    // Verify setup_routes_with_policy(..., false) installs table 42 + pref 500 without pref 1000 fwmark rule
    let r_bypass_routes = MockCmdRunner::new();
    let rem4: Ipv4Addr = "203.0.113.88".parse().unwrap();
    setup_routes_with_policy(root.path(), &cfg, &[rem4], &[], &r_bypass_routes, false).unwrap();
    assert!(r_bypass_routes.called("ip route replace default dev xfrm0 table 42"));
    assert!(r_bypass_routes.called("ip rule add pref 500 to 203.0.113.88/32 lookup main"));
    assert!(!r_bypass_routes.called("rule add pref 1000 fwmark"));

    assert_eq!(st.get_bool("failover_active"), Some(true));
    assert!(st.get_str("failover_reason").is_some_and(|s| !s.is_empty()));
}

#[test]
fn group7_realtek_taurus_armv8_ce_and_pe_ipsec_status_without_zte_sec() {
    let root = TempSysroot::new("taurus-ipsec");
    let mut cfg = IpsecGwConfig::default();
    cfg.enabled = true;
    cfg.server_v4 = Some("203.0.113.10".to_string());
    cfg.psk = "taurus-secret".to_string();
    save_config(root.path(), &cfg).unwrap();

    // Zero /dev/zx279133-sec, zero /sys/kernel/debug/zx279133-ipsec/stats
    assert!(!root.exists("/dev/zx279133-sec"));
    assert!(!root.exists("/sys/kernel/debug/zx279133-ipsec/stats"));

    // 1. ARMv8 CE backend (standard Cortex-A55 AES-GCM CE in /proc/crypto)
    root.write(
        "/proc/crypto",
        "name         : gcm(aes)\ndriver       : gcm-aes-ce\npriority     : 300\n",
    );
    assert_eq!(detect_crypto_backend(root.path()), "armv8_ce");

    let runner = MockCmdRunner::new();
    runner.set_output(
        "swanctl --list-sas",
        CmdOutput {
            code: 0,
            stdout: "\
ferro-ipsec-gw: #1, ESTABLISHED, IKEv2, aaaa_i bbbb_r*
  local  '198.51.100.2[4500]'
  remote '203.0.113.10[4500]'
  ferro-ipsec-gw: #2, reqid 1, INSTALLED, TUNNEL, ESP:AES_GCM_16-256
    installed 120s ago, rekeying in 3000s
    in  c1234567, 1048576 bytes, 1024 packets
    out c7654321, 524288 bytes, 512 packets
"
            .to_string(),
            stderr: String::new(),
        },
    );
    let st_ce = status_json_with(root.path(), &runner).unwrap();
    assert_eq!(st_ce.get_str("crypto_backend"), Some("armv8_ce"));
    assert_eq!(st_ce.get_bool("hw_enabled"), Some(true));
    assert_eq!(st_ce.get_u64("hw_packets"), Some(1536));
    assert_eq!(st_ce.get_u64("hw_bytes"), Some(1_572_864));
    assert_eq!(st_ce.get_bool("tunnel_up"), Some(true));
    // Public IPs still redacted
    let summary_ce = st_ce.get_str("sa_summary").unwrap_or("");
    assert!(!summary_ce.contains("203.0.113.10"), "{summary_ce}");
    assert!(summary_ce.contains("203.0.*.*"), "{summary_ce}");

    // 2. Realtek Taurus PE IPsec offload armed (`crypto_owned=1` / `crypto_armed=1`)
    root.write(
        "/sys/kernel/rtl9617c_pe/pe0/stats",
        "state=running\ncrypto_owned=1\ncrypto_armed=1\ncrypto_ops=88420\ncrypto_errs=3\n",
    );
    assert_eq!(detect_crypto_backend(root.path()), "rtl9617c_pe_ipsec");
    let st_pe = status_json_with(root.path(), &runner).unwrap();
    assert_eq!(st_pe.get_str("crypto_backend"), Some("rtl9617c_pe_ipsec"));
    assert_eq!(st_pe.get_bool("hw_enabled"), Some(true));
    assert_eq!(st_pe.get_u64("hw_packets"), Some(88_420));
    assert_eq!(st_pe.get_u64("hw_errors"), Some(3));
}

#[test]
fn group8_flow_offloading_xfrm_and_stateless_natt_fw4_wiring() {
    // 1. flow_offloading='1' + flow_offloading_hw='1' -> apply_fw_zone enables flow_offloading_xfrm='1',
    //    adds xfrm0 to wan zone, and installs BOTH Allow-IPsec-ESP-Input and Allow-IPsec-NAT-T-Input
    //    so fw4 input_wan statelessly accepts `ct state untracked` outer ESP & UDP-4500 packets.
    let root = TempSysroot::new("g8_fw_xfrm_on");
    root.write(
        "/etc/config/firewall",
        "config defaults\n\
         \toption input 'REJECT'\n\
         \toption output 'ACCEPT'\n\
         \toption forward 'REJECT'\n\
         \toption flow_offloading '1'\n\
         \toption flow_offloading_hw '1'\n\n\
         config zone\n\
         \toption name 'wan'\n\
         \tlist network 'wan'\n\
         \tlist network 'wan6'\n\
         \toption input 'REJECT'\n",
    );
    let r1 = MockCmdRunner::new();
    assert!(apply_fw_zone(root.path(), &r1).unwrap());
    assert_eq!(r1.call_count("/etc/init.d/firewall reload"), 1);

    let fw_up = UciPackage::load(root.path(), "firewall").unwrap();
    assert_eq!(fw_up.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw_up.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert_eq!(
        fw_up.get("@defaults[0]", "flow_offloading_xfrm"),
        Some("1"),
        "apply_fw_zone must enable flow_offloading_xfrm='1' when flow_offloading='1'"
    );
    assert!(fw_up.get_list("@zone[0]", "device").contains(&"xfrm0"));
    assert_eq!(fw_up.get("ipsec_gw_esp", "src"), Some("wan"));
    assert_eq!(fw_up.get("ipsec_gw_esp", "proto"), Some("esp"));
    assert_eq!(fw_up.get("ipsec_gw_esp", "target"), Some("ACCEPT"));
    assert_eq!(
        fw_up.get("ipsec_gw_natt", "name"),
        Some("Allow-IPsec-NAT-T-Input")
    );
    assert_eq!(fw_up.get("ipsec_gw_natt", "src"), Some("wan"));
    assert_eq!(fw_up.get("ipsec_gw_natt", "proto"), Some("udp"));
    assert_eq!(fw_up.get("ipsec_gw_natt", "src_port"), None);
    assert_eq!(fw_up.get("ipsec_gw_natt", "dest_port"), Some("4500"));
    assert_eq!(fw_up.get("ipsec_gw_natt", "target"), Some("ACCEPT"));

    // Pass 2 strictly idempotent (zero writes, zero reload)
    let r2 = MockCmdRunner::new();
    assert!(!apply_fw_zone(root.path(), &r2).unwrap());
    assert_eq!(r2.call_count("/etc/init.d/firewall reload"), 0);

    // Teardown removes xfrm0, ipsec_gw_esp, ipsec_gw_natt, and flow_offloading_xfrm while preserving base flow_offloading
    let r3 = MockCmdRunner::new();
    assert!(remove_fw_zone(root.path(), &r3).unwrap());
    assert_eq!(r3.call_count("/etc/init.d/firewall reload"), 1);
    let fw_down = UciPackage::load(root.path(), "firewall").unwrap();
    assert_eq!(fw_down.get("@defaults[0]", "flow_offloading"), Some("1"));
    assert_eq!(fw_down.get("@defaults[0]", "flow_offloading_hw"), Some("1"));
    assert_eq!(fw_down.get("@defaults[0]", "flow_offloading_xfrm"), None);
    assert!(!fw_down.get_list("@zone[0]", "device").contains(&"xfrm0"));
    assert!(fw_down.section_by_name("ipsec_gw_esp").is_none());
    assert!(fw_down.section_by_name("ipsec_gw_natt").is_none());
    let r4 = MockCmdRunner::new();
    assert!(!remove_fw_zone(root.path(), &r4).unwrap());
    assert_eq!(r4.call_count("/etc/init.d/firewall reload"), 0);

    // 2. flow_offloading='0' (and no flow_offloading_hw='1') -> must NOT set flow_offloading_xfrm
    let root_off = TempSysroot::new("g8_fw_xfrm_off");
    root_off.write(
        "/etc/config/firewall",
        "config defaults\n\toption flow_offloading '0'\n\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    let r_off = MockCmdRunner::new();
    assert!(apply_fw_zone(root_off.path(), &r_off).unwrap());
    let fw_off = UciPackage::load(root_off.path(), "firewall").unwrap();
    assert_eq!(fw_off.get("@defaults[0]", "flow_offloading_xfrm"), None);
    assert_eq!(fw_off.get("ipsec_gw_natt", "dest_port"), Some("4500"));

    // 3. flow_offloading_hw='1' alone -> still enables flow_offloading_xfrm='1'
    let root_hw = TempSysroot::new("g8_fw_xfrm_hw");
    root_hw.write(
        "/etc/config/firewall",
        "config defaults\n\toption flow_offloading_hw '1'\n\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    let r_hw = MockCmdRunner::new();
    assert!(apply_fw_zone(root_hw.path(), &r_hw).unwrap());
    let fw_hw = UciPackage::load(root_hw.path(), "firewall").unwrap();
    assert_eq!(fw_hw.get("@defaults[0]", "flow_offloading_xfrm"), Some("1"));

    // 4. Explicit flow_offloading_tunnels='0' opt-out -> must NOT force flow_offloading_xfrm='1'
    let root_notun = TempSysroot::new("g8_fw_xfrm_notun");
    root_notun.write(
        "/etc/config/firewall",
        "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_tunnels '0'\n\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n",
    );
    let r_notun = MockCmdRunner::new();
    assert!(apply_fw_zone(root_notun.path(), &r_notun).unwrap());
    let fw_notun = UciPackage::load(root_notun.path(), "firewall").unwrap();
    assert_eq!(fw_notun.get("@defaults[0]", "flow_offloading_xfrm"), None);

    // 5. ensure_xfrm_flowtable_member reloads fw4 only when live @ft exists without xfrm0
    let r_ft_miss = MockCmdRunner::new();
    r_ft_miss.set_output(
        "nft list flowtable inet fw4 ft",
        CmdOutput {
            code: 0,
            stdout: "table inet fw4 {\n\tflowtable ft {\n\t\thook ingress priority filter\n\t\tdevices = { br-lan, eth0.2 }\n\t}\n}\n".to_string(),
            stderr: String::new(),
        },
    );
    assert!(ensure_xfrm_flowtable_member(root_hw.path(), &r_ft_miss));
    assert_eq!(r_ft_miss.call_count("/etc/init.d/firewall reload"), 1);

    let r_ft_ok = MockCmdRunner::new();
    r_ft_ok.set_output(
        "nft list flowtable inet fw4 ft",
        CmdOutput {
            code: 0,
            stdout: "table inet fw4 {\n\tflowtable ft {\n\t\thook ingress priority filter\n\t\tdevices = { br-lan, eth0.2, xfrm0 }\n\t}\n}\n".to_string(),
            stderr: String::new(),
        },
    );
    assert!(!ensure_xfrm_flowtable_member(root_hw.path(), &r_ft_ok));
    assert_eq!(r_ft_ok.call_count("/etc/init.d/firewall reload"), 0);
}

#[test]
fn group8_scoped_outer_esp_natt_notrack_dual_stack_and_nft_syntax() {
    let root = TempSysroot::new("g8_notrack_nft");
    let cfg = IpsecGwConfig::default();
    let r4: Ipv4Addr = "203.0.113.10".parse().unwrap();
    let r6: Ipv6Addr = "2001:db8:cafe::10".parse().unwrap();

    // 1. Dual-stack IPv4 + IPv6 peers: scoped raw_prerouting + raw_output notrack + input stateless accept
    let nft = render_managed_nft_ruleset(root.path(), &cfg, &[r4], &[r6]);

    // Balanced braces & core table structure
    assert_eq!(
        nft.matches('{').count(),
        nft.matches('}').count(),
        "unbalanced braces in rendered nft:\n{nft}"
    );
    let raw_pre_pos = nft.find("chain raw_prerouting {").expect("missing raw_prerouting");
    let raw_out_pos = nft.find("chain raw_output {").expect("missing raw_output");
    let input_pos = nft.find("chain input {").expect("missing chain input");
    let mangle_pre_pos = nft.find("chain prerouting {").expect("missing chain prerouting");
    let mangle_out_pos = nft.find("chain output {").expect("missing chain output");
    let fwd_pos = nft.find("chain forward {").expect("missing chain forward");
    assert!(raw_pre_pos < raw_out_pos && raw_out_pos < input_pos && input_pos < mangle_pre_pos);

    let raw_pre = &nft[raw_pre_pos..raw_out_pos];
    let raw_out = &nft[raw_out_pos..input_pos];
    let input_blk = &nft[input_pos..mangle_pre_pos];
    let mangle_out = &nft[mangle_out_pos..fwd_pos];

    assert!(
        raw_pre.contains("type filter hook prerouting priority raw; policy accept;"),
        "{raw_pre}"
    );
    assert!(
        raw_pre.contains("iifname { \"lo\", \"br-lan\", \"xfrm0\" } return"),
        "{raw_pre}"
    );
    assert!(
        raw_pre.contains("ip saddr 203.0.113.10 udp dport 4500 counter notrack accept comment \"ipsec-gw-natt-notrack\""),
        "{raw_pre}"
    );
    assert!(
        raw_pre.contains("ip saddr 203.0.113.10 ip protocol esp counter notrack accept comment \"ipsec-gw-esp-notrack\""),
        "{raw_pre}"
    );
    assert!(
        raw_pre.contains("ip6 saddr 2001:db8:cafe::10 udp dport 4500 counter notrack accept comment \"ipsec-gw-natt-notrack\""),
        "{raw_pre}"
    );
    assert!(
        raw_pre.contains("ip6 saddr 2001:db8:cafe::10 ip6 nexthdr esp counter notrack accept comment \"ipsec-gw-esp-notrack\""),
        "{raw_pre}"
    );

    assert!(
        raw_out.contains("type filter hook output priority raw; policy accept;"),
        "{raw_out}"
    );
    assert!(
        raw_out.contains("oifname { \"lo\", \"br-lan\", \"xfrm0\" } return"),
        "{raw_out}"
    );
    assert!(
        raw_out.contains("ip daddr 203.0.113.10 udp sport 4500 counter notrack accept comment \"ipsec-gw-natt-notrack\""),
        "{raw_out}"
    );
    assert!(
        raw_out.contains("ip daddr 203.0.113.10 ip protocol esp counter notrack accept comment \"ipsec-gw-esp-notrack\""),
        "{raw_out}"
    );
    assert!(
        raw_out.contains("ip6 daddr 2001:db8:cafe::10 udp sport 4500 counter notrack accept comment \"ipsec-gw-natt-notrack\""),
        "{raw_out}"
    );
    assert!(
        raw_out.contains("ip6 daddr 2001:db8:cafe::10 ip6 nexthdr esp counter notrack accept comment \"ipsec-gw-esp-notrack\""),
        "{raw_out}"
    );

    // chain input also explicitly accepts peer ESP + NAT-T (RFC 7296 floated source port)
    assert!(
        input_blk.contains("ip saddr 203.0.113.10 ip protocol esp counter accept comment \"ipsec-gw-esp\""),
        "{input_blk}"
    );
    assert!(
        input_blk.contains("ip saddr 203.0.113.10 udp dport 4500 counter accept comment \"ipsec-gw-natt\""),
        "{input_blk}"
    );
    assert!(
        input_blk.contains("ip6 saddr 2001:db8:cafe::10 ip6 nexthdr esp counter accept comment \"ipsec-gw-esp\""),
        "{input_blk}"
    );
    assert!(
        input_blk.contains("ip6 saddr 2001:db8:cafe::10 udp dport 4500 counter accept comment \"ipsec-gw-natt\""),
        "{input_blk}"
    );

    // Mangle output still exempts outer peer ESP/UDP-4500 before fwmark 0x42 (never routes outer packets to table 42!)
    let mark_pos = mangle_out.find("meta mark set").unwrap();
    assert!(mangle_out.find("meta l4proto esp return").unwrap() < mark_pos);
    assert!(mangle_out.find("udp dport { 500, 4500 } return").unwrap() < mark_pos);
    assert!(mangle_out.find("ip daddr 203.0.113.10 return").unwrap() < mark_pos);
    assert!(mangle_out.find("ip6 daddr 2001:db8:cafe::10 return").unwrap() < mark_pos);

    // 2. IPv6-only peer (typical live NAT-T router): scoped IPv6 notrack only, zero IPv4 peer rules
    let nft_v6 = render_managed_nft_ruleset(root.path(), &cfg, &[], &[r6]);
    assert!(nft_v6.contains("ip6 saddr 2001:db8:cafe::10 udp dport 4500 counter notrack accept"));
    assert!(nft_v6.contains("ip6 daddr 2001:db8:cafe::10 udp sport 4500 counter notrack accept"));
    assert!(!nft_v6.contains("ip saddr "));

    // 3. Empty remotes: NEVER emit unscoped notrack (protects LAN IPsec VPN clients!), still keep input accept
    let nft_empty = render_managed_nft_ruleset(root.path(), &cfg, &[], &[]);
    let empty_table = &nft_empty[nft_empty.find("table inet ipsec_gw {").unwrap()..];
    assert!(
        !empty_table.contains("notrack") && !empty_table.contains("raw_prerouting"),
        "empty remotes must not emit unscoped notrack:\n{empty_table}"
    );
    assert!(empty_table.contains("meta l4proto esp counter accept comment \"ipsec-gw-esp\""));
    assert!(empty_table.contains("udp dport 4500 counter accept comment \"ipsec-gw-natt\""));

    // 3b. Custom ruleset with raw_prerouting / raw_output chains also gets peer-scoped notrack injected
    let custom_with_raw = "\
table inet ipsec_gw {
    chain raw_prerouting {
        type filter hook prerouting priority raw; policy accept;
    }
    chain raw_output {
        type filter hook output priority raw; policy accept;
    }
    chain prerouting {
        type filter hook prerouting priority mangle; policy accept;
        meta mark set meta mark & 0xffffff00 | 0x42 counter
    }
}
";
    let custom_rendered = render_custom_nft_ruleset(custom_with_raw, &cfg, &[r4], &[r6]);
    assert!(custom_rendered.contains("ip saddr 203.0.113.10 udp dport 4500 counter notrack accept"));
    assert!(custom_rendered.contains("ip daddr 203.0.113.10 udp sport 4500 counter notrack accept"));
    assert!(custom_rendered.contains("ip6 daddr 2001:db8:cafe::10 ip6 nexthdr esp counter notrack accept"));

    // 3c. Status counter parser ignores raw_prerouting/raw_output/input counters (only sums meta mark set)
    let sample_terse = "\
table inet ipsec_gw {
\tchain raw_prerouting {
\t\tip6 saddr 2001:db8:cafe::10 udp dport 4500 counter packets 99999 bytes 9999999 notrack accept
\t}
\tchain prerouting {
\t\tmeta mark set meta mark & 0xffffff00 | 0x00000042 counter packets 100 bytes 50000
\t}
}
";
    assert_eq!(parse_nft_ipsec_gw_counters(sample_terse), (100, 50_000));

    // 4. Stock shipped ipsec_gw.nft template stays in sync, valid syntax, and has zero hardcoded peer IPs
    let tpl_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ferro-ipsec-gw/files/ipsec_gw.nft");
    let tpl = fs::read_to_string(&tpl_path).expect("read shipped ipsec_gw.nft");
    assert_eq!(tpl.matches('{').count(), tpl.matches('}').count());
    assert!(tpl.contains("chain raw_prerouting {"));
    assert!(tpl.contains("type filter hook prerouting priority raw; policy accept;"));
    assert!(tpl.contains("chain raw_output {"));
    assert!(tpl.contains("type filter hook output priority raw; policy accept;"));
    assert!(tpl.contains("udp dport 4500 counter accept comment \"ipsec-gw-natt\""));
    assert!(!tpl.contains("udp sport 4500 udp dport 4500"));
    assert!(
        !tpl.lines()
            .filter(|l| !l.trim_start().starts_with('#'))
            .any(|l| l.contains("notrack")),
        "static template must not emit unscoped notrack rules"
    );

    // 5. End-to-end cmd_up_with orders apply_fw_zone (flow_offloading_xfrm='1' + ipsec_gw_natt) BEFORE nft -f notrack
    root.write(
        "/etc/config/firewall",
        "config defaults\n\toption flow_offloading '1'\n\toption flow_offloading_hw '1'\n\nconfig zone\n\toption name 'wan'\n\tlist network 'wan'\n\tlist network 'wan6'\n",
    );
    root.write(
        "/etc/swanctl/conf.d/vps.conf",
        "connections {\n    vps {\n        remote_addrs = 2001:db8:cafe::10\n        children { xfrm0 { if_id_in = 42 } }\n    }\n}\n",
    );
    let runner = MockCmdRunner::new();
    let npu = MockNpuCtl::ok();
    cmd_up_with(root.path(), &runner, &npu).unwrap();

    let calls = runner.calls();
    let fw_reload_idx = calls
        .iter()
        .position(|(b, a, _)| b == "/etc/init.d/firewall" && a == &["reload"])
        .expect("firewall reload must run");
    let nft_apply_idx = calls
        .iter()
        .position(|(b, a, _)| b == "nft" && a.first().map(String::as_str) == Some("-f"))
        .expect("nft -f must run");
    assert!(
        fw_reload_idx < nft_apply_idx,
        "fw4 stateless NAT-T accept & flow_offloading_xfrm must reload BEFORE notrack nft apply!"
    );
    let loaded_nft = runner.last_nft().expect("captured nft");
    assert!(loaded_nft.contains("ip6 saddr 2001:db8:cafe::10 udp dport 4500 counter notrack accept"));
    assert!(loaded_nft.contains("ip6 daddr 2001:db8:cafe::10 udp sport 4500 counter notrack accept"));
    let fw_live = UciPackage::load(root.path(), "firewall").unwrap();
    assert_eq!(fw_live.get("@defaults[0]", "flow_offloading_xfrm"), Some("1"));
    assert_eq!(fw_live.get("ipsec_gw_natt", "src_port"), None);
    assert_eq!(fw_live.get("ipsec_gw_natt", "dest_port"), Some("4500"));
}

// ============================================================================
// GROUP 9: P0/P1/P2 Audit Regression Tests
// ============================================================================

#[test]
fn group9_p0_xfrm0_unbound_creation_and_recreation_from_none_or_bound_parent() {
    let cfg = IpsecGwConfig::default();
    let wan = WanDevs {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: Some("wan6".to_string()),
    };

    // 1. Fresh creation omits `dev <parent>` (unbound routing-mode XFRM interface)
    let r_new = MockCmdRunner::new();
    r_new.fail_matching("ip -d link show dev xfrm0", 1, "does not exist");
    assert!(setup_xfrm_dev_tracked(&cfg, &wan, &r_new).unwrap());
    assert!(r_new.called("ip link add xfrm0 type xfrm if_id 42"));
    assert!(!r_new.called("dev pppoe-wan if_id"));

    // 2. Direct parser check + existing unbound `xfrm0` / `xfrm0@NONE` (Linux 7.3 + iproute2 6.18.0) idempotency
    assert_eq!(
        parse_xfrm0_detail("23: xfrm0: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n"),
        (None, Some(42))
    );
    assert_eq!(
        parse_xfrm0_detail("23: xfrm0@NONE: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n"),
        (None, Some(42))
    );
    assert_eq!(
        parse_xfrm0_detail("23: xfrm0@if17: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n"),
        (Some("if17".to_string()), Some(42))
    );
    assert_eq!(
        parse_xfrm0_detail("23: xfrm0@lo: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n"),
        (Some("lo".to_string()), Some(42))
    );
    assert_eq!(
        parse_xfrm0_detail("23: xfrm0@pppoe-wan: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n"),
        (Some("pppoe-wan".to_string()), Some(42))
    );

    for unbound_detail in [
        "23: xfrm0: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n",
        "23: xfrm0@NONE: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n",
    ] {
        let r_unbound = MockCmdRunner::new();
        r_unbound.set_output(
            "ip -d link show dev xfrm0",
            CmdOutput {
                code: 0,
                stdout: unbound_detail.to_string(),
                stderr: String::new(),
            },
        );
        assert!(
            !setup_xfrm_dev_tracked(&cfg, &wan, &r_unbound).unwrap(),
            "must NOT recreate canonical unbound xfrm0: {unbound_detail}"
        );
        assert!(!r_unbound.called("ip link del xfrm0"));
        assert!(!r_unbound.called("ip link add xfrm0"));
    }

    // 3. Orphaned `@if17` and bound parents (`@lo`, `@pppoe-wan`) all trigger unbound recreation
    for detail_line in [
        "23: xfrm0@if17: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n",
        "23: xfrm0@lo: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n",
        "23: xfrm0@pppoe-wan: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n",
    ] {
        let r_re = MockCmdRunner::new();
        r_re.set_output(
            "ip -d link show dev xfrm0",
            CmdOutput {
                code: 0,
                stdout: detail_line.to_string(),
                stderr: String::new(),
            },
        );
        assert!(
            setup_xfrm_dev_tracked(&cfg, &wan, &r_re).unwrap(),
            "must recreate for: {detail_line}"
        );
        assert!(r_re.called("ip link del xfrm0"));
        assert!(r_re.called("ip link add xfrm0 type xfrm if_id 42"));
    }

    // 4. Stale src_port='4500' in firewall UCI is cleared by apply_fw_zone (RFC 7296 port float)
    let root = TempSysroot::new("g9_fw_natt_upgrade");
    root.write(
        "/etc/config/firewall",
        "config zone\n\toption name 'wan'\n\tlist network 'wan'\n\nconfig rule 'ipsec_gw_natt'\n\toption src 'wan'\n\toption proto 'udp'\n\toption src_port '4500'\n\toption dest_port '4500'\n\toption target 'ACCEPT'\n",
    );
    let r_fw = MockCmdRunner::new();
    assert!(apply_fw_zone(root.path(), &r_fw).unwrap());
    let fw = UciPackage::load(root.path(), "firewall").unwrap();
    assert_eq!(fw.get("ipsec_gw_natt", "src_port"), None);
    assert_eq!(fw.get("ipsec_gw_natt", "dest_port"), Some("4500"));
}

#[test]
fn group9_p1_split_and_global_dns_convergence_across_all_paths() {
    let root = TempSysroot::new("g9_dns_conv_all");
    root.write("/etc/ipsec-gw/enabled", "1\n");
    root.write_valid_compact_list(150);
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '1'\n\toption confdir '/etc/ipsec-gw/dnsmasq.d'\n\tlist server '1.1.1.1'\n\tlist server '8.8.8.8'\n",
    );
    let mut cfg = IpsecGwConfig::default();
    cfg.enabled = true;
    save_config(root.path(), &cfg).unwrap();

    // 1. Split mode: ensure_dhcp_dns_converged ensures BOTH 10-cn-domains.conf AND 05-google-play-overseas.conf
    let r1 = MockCmdRunner::new();
    assert!(ensure_dhcp_dns_converged(root.path(), &cfg, &r1).unwrap());
    assert!(root.exists(CN_DOMAINS_CONF));
    assert!(root.exists(GOOGLE_PLAY_OVERSEAS_CONF));
    assert_eq!(r1.call_count("/etc/init.d/dnsmasq restart"), 1);

    // Delete ONLY 05-google-play-overseas.conf -> reload_nft_locked must restore it & restart dnsmasq!
    fs::remove_file(resolve_root(root.path(), GOOGLE_PLAY_OVERSEAS_CONF)).unwrap();
    let r2 = MockCmdRunner::new();
    let _ = reload_nft_locked(root.path(), &r2).unwrap();
    assert!(root.exists(GOOGLE_PLAY_OVERSEAS_CONF));
    assert_eq!(r2.call_count("/etc/init.d/dnsmasq restart"), 1);

    // 2. Switch UCI to global mode: update --dns-only removes BOTH drop-ins and restarts dnsmasq
    cfg.route_mode = "global".to_string();
    save_config(root.path(), &cfg).unwrap();
    let r3 = MockCmdRunner::new();
    let _ = update_lists_locked_with(root.path(), true, false, true, &r3).unwrap();
    assert!(!root.exists(CN_DOMAINS_CONF));
    assert!(!root.exists(GOOGLE_PLAY_OVERSEAS_CONF));
    assert!(!root.exists(DNS_APPLIED_JSON));
    assert_eq!(r3.call_count("/etc/init.d/dnsmasq restart"), 1);

    // Re-create ONLY 05-google-play-overseas.conf manually in global mode -> ensure_dhcp_dns_converged
    // and reload_nft_locked must BOTH clean it and restart dnsmasq!
    root.write(GOOGLE_PLAY_OVERSEAS_CONF, "server=/play.google.com/1.1.1.1\n");
    let r4 = MockCmdRunner::new();
    assert!(ensure_dhcp_dns_converged(root.path(), &cfg, &r4).unwrap());
    assert!(!root.exists(GOOGLE_PLAY_OVERSEAS_CONF));
    assert_eq!(r4.call_count("/etc/init.d/dnsmasq restart"), 1);

    root.write(GOOGLE_PLAY_OVERSEAS_CONF, "server=/play.google.com/1.1.1.1\n");
    let r5 = MockCmdRunner::new();
    let _ = reload_nft_locked(root.path(), &r5).unwrap();
    assert!(!root.exists(GOOGLE_PLAY_OVERSEAS_CONF));
    assert_eq!(r5.call_count("/etc/init.d/dnsmasq restart"), 1);

    // Switch back to split mode with missing 05-google-play -> update --dns-only creates both!
    cfg.route_mode = "split".to_string();
    save_config(root.path(), &cfg).unwrap();
    let r6 = MockCmdRunner::new();
    let _ = update_lists_locked_with(root.path(), true, false, true, &r6).unwrap();
    assert!(root.exists(CN_DOMAINS_CONF));
    assert!(root.exists(GOOGLE_PLAY_OVERSEAS_CONF));
    assert_eq!(r6.call_count("/etc/init.d/dnsmasq restart"), 1);
}

#[test]
fn group9_p1_npu_dns_conflict_rollback_and_dnsmasq_exit_check() {
    let root = TempSysroot::new("g9_dns_lock_rollback");
    root.write(
        "/etc/config/dhcp",
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    );
    root.write_valid_compact_list(150);
    let mut cfg = IpsecGwConfig::default();
    cfg.server_v4 = Some("203.0.113.10".to_string());
    cfg.psk = "StrongPSK123".to_string();
    save_config(root.path(), &cfg).unwrap();
    let npu = MockNpuCtl::ok();

    // 1. Symmetric NPU DNS ownership check rejects cmd_up_with and cmd_restart_with
    root.write(NPU_PROXY_ENABLED_FLAG, "1\n");
    let r_conflict = MockCmdRunner::new();
    let err = cmd_up_with(root.path(), &r_conflict, &npu).unwrap_err();
    assert!(err.starts_with("CONFLICT:"), "{err}");
    fs::remove_file(resolve_root(root.path(), NPU_PROXY_ENABLED_FLAG)).unwrap();

    root.write(NPU_PROXY_DNS_PRE_FILE, "{}\n");
    let err2 = cmd_restart_with(root.path(), &r_conflict, &npu).unwrap_err();
    assert!(err2.starts_with("CONFLICT:"), "{err2}");
    fs::remove_file(resolve_root(root.path(), NPU_PROXY_DNS_PRE_FILE)).unwrap();

    // 2. Shared DNS owner lock cannot be acquired ahead of FERRO_IPSEC_LOCK in same thread,
    //    and succeeds when acquired after FERRO_IPSEC_LOCK.
    {
        let _d = acquire_dns_owner_lock(root.path()).unwrap();
        assert!(acquire_ipsec_lock(root.path()).is_err());
    }
    {
        let _i = acquire_ipsec_lock(root.path()).unwrap();
        let _d = acquire_dns_owner_lock(root.path()).unwrap();
    }

    // 3. dnsmasq restart failure returns Err, does NOT write dns_applied.json, sets restart_pending,
    //    and subsequent ensure_dhcp_dns_converged retries and clears pending on exit 0!
    let r_fail = MockCmdRunner::new();
    r_fail.fail_matching("/etc/init.d/dnsmasq restart", 1, "dnsmasq config error");
    let dns_err = apply_dhcp_dns_state(root.path(), &cfg, &r_fail).unwrap_err();
    assert!(dns_err.contains("dnsmasq"), "{dns_err}");
    assert!(!root.exists(DNS_APPLIED_JSON));
    assert!(root.exists(DNS_PENDING_RESTART_FLAG));

    let r_retry_ok = MockCmdRunner::new();
    assert!(ensure_dhcp_dns_converged(root.path(), &cfg, &r_retry_ok).unwrap());
    assert_eq!(r_retry_ok.call_count("/etc/init.d/dnsmasq restart"), 1);
    assert!(!root.exists(DNS_PENDING_RESTART_FLAG));
    assert!(root.exists(DNS_APPLIED_JSON));

    // Clean state for restart rollback check
    let _ = restore_dhcp_dns_state(root.path(), &cfg, &MockCmdRunner::new());

    // 4. cmd_restart_with failure during swanctl --load-all rolls back BOTH xfrm0/enabled AND DNS!
    let r_up_ok = MockCmdRunner::new();
    cmd_up_with(root.path(), &r_up_ok, &npu).unwrap();
    assert!(root.exists("/etc/ipsec-gw/enabled"));
    assert!(root.exists(DNS_APPLIED_JSON));
    assert!(root.read("/etc/config/dhcp").contains("dnsmasq.d"));

    let r_rst_fail = MockCmdRunner::new();
    r_rst_fail.fail_matching("swanctl --load-all", 1, "invalid config");
    let rst_err = cmd_restart_with(root.path(), &r_rst_fail, &npu).unwrap_err();
    assert!(rst_err.contains("swanctl --load-all"), "{rst_err}");
    assert!(!root.exists("/etc/ipsec-gw/enabled"));
    assert!(!root.exists(DNS_APPLIED_JSON));
    assert!(!root.exists(DNS_PRE_JSON));
    assert!(!root.read("/etc/config/dhcp").contains("dnsmasq.d"));
    assert!(root.read("/etc/config/dhcp").contains("option noresolv '0'"));
}

#[derive(Default)]
struct FakeClock {
    now: AtomicU64,
}

impl FakeClock {
    fn set(&self, ms: u64) {
        self.now.store(ms, Ordering::Relaxed);
    }
}

impl Clock for FakeClock {
    fn now_ms(&self) -> u64 {
        self.now.load(Ordering::Relaxed)
    }
}

struct TwoPhaseRunner {
    inner: MockCmdRunner,
    reprobe_recover_target: Mutex<Option<(String, String)>>,
    calls_to_target: AtomicU64,
}

impl TwoPhaseRunner {
    fn new(recover_ike: &str, recovered_stdout: &str) -> Self {
        Self {
            inner: MockCmdRunner::new(),
            reprobe_recover_target: Mutex::new(Some((
                recover_ike.to_string(),
                recovered_stdout.to_string(),
            ))),
            calls_to_target: AtomicU64::new(0),
        }
    }
}

impl CmdRunner for TwoPhaseRunner {
    fn run(&self, bin: &str, args: &[&str], timeout_ms: u64) -> Result<CmdOutput, String> {
        if bin == "swanctl" && args.len() >= 3 && args[0] == "--list-sas" && args[1] == "--ike" {
            let mut target = self.reprobe_recover_target.lock().unwrap();
            if let Some((ref ike, ref out)) = *target {
                if args[2] == ike {
                    let c = self.calls_to_target.fetch_add(1, Ordering::Relaxed);
                    // Call #0 happens in probe(); call #1 happens under lock in initiate_tunnel()!
                    if c >= 1 {
                        self.inner.calls.lock().unwrap().push((
                            bin.to_string(),
                            args.iter().map(|s| (*s).to_string()).collect(),
                            timeout_ms,
                        ));
                        let res = CmdOutput {
                            code: 0,
                            stdout: out.clone(),
                            stderr: String::new(),
                        };
                        let _ = &mut *target;
                        return Ok(res);
                    }
                }
            }
        }
        self.inner.run(bin, args, timeout_ms)
    }
}

#[test]
fn group9_p1_watchdog_email_id_per_conn_reprobe_routes_and_netlink_filter() {
    // 1. parse_sa_probe handles email IKE local ID like 'router@example.org' before final ' @ '
    let email_sas = "\
vps: #2, ESTABLISHED, IKEv2, aaaa_i* bbbb_r
  local  'router@example.org' @ 240e:390:1234::5[4500]
  remote 'vpn@example.org' @ 2001:db8:cafe::10[4500]
  xfrm0: #6, reqid 1, INSTALLED, TUNNEL-in-UDP, ESP:AES_GCM_16-128
";
    assert_eq!(
        parse_sa_probe(email_sas),
        SaProbe::Established {
            local_v6: Some("240e:390:1234::5".parse().unwrap())
        }
    );

    // 2. Multi-conn partial failure: conn_a healthy Established, conn_b Down ->
    //    probe() stays Established, reconcile_affected_conns terminates ONLY conn_b (never conn_a)
    //    and advances ONLY conn_b retry_step while honoring per-conn backoff!
    let root = TempSysroot::new("g9_live_watch_ops");
    root.write("/etc/ipsec-gw/enabled", "1\n");
    root.write(
        "/etc/swanctl/conf.d/multi.conf",
        "connections {\n\
            conn_a {\n\
                remote_addrs = 203.0.113.10\n\
                children { ch_a { if_id_in = 42 } }\n\
            }\n\
            conn_b {\n\
                remote_addrs = 203.0.113.20\n\
                children { ch_b { if_id_in = 42 } }\n\
            }\n\
        }\n",
    );
    let r_multi = MockCmdRunner::new();
    r_multi.set_output("pidof charon", CmdOutput { code: 0, stdout: "1234\n".into(), stderr: "".into() });
    r_multi.set_output(
        "ip -d link show dev xfrm0",
        CmdOutput { code: 0, stdout: "23: xfrm0: <NOARP,UP> mtu 1408\n    xfrm if_id 0x2a\n".into(), stderr: "".into() },
    );
    r_multi.set_output("ip -4 route show default", CmdOutput { code: 0, stdout: "default dev pppoe-wan\n".into(), stderr: "".into() });
    r_multi.set_output("nft -t list table inet ipsec_gw", CmdOutput { code: 0, stdout: "table inet ipsec_gw {}\n".into(), stderr: "".into() });
    r_multi.set_output("ip -4 route show table 42", CmdOutput { code: 0, stdout: "default dev xfrm0 scope link\n".into(), stderr: "".into() });
    r_multi.set_output("ip -6 route show table 42", CmdOutput { code: 0, stdout: "default dev xfrm0 metric 1024\n".into(), stderr: "".into() });
    r_multi.set_output(
        "ip -4 rule show",
        CmdOutput {
            code: 0,
            stdout: "500:\tfrom all to 203.0.113.10 lookup main\n500:\tfrom all to 203.0.113.20 lookup main\n1000:\tfrom all fwmark 0x42/0xff lookup 42\n".into(),
            stderr: "".into(),
        },
    );
    r_multi.set_output(
        "ip -6 rule show",
        CmdOutput { code: 0, stdout: "1000:\tfrom all fwmark 0x42/0xff lookup 42\n".into(), stderr: "".into() },
    );
    r_multi.set_output(
        "swanctl --list-sas --ike conn_a",
        CmdOutput {
            code: 0,
            stdout: "conn_a: #1, ESTABLISHED, IKEv2\n  ch_a: #1, reqid 1, INSTALLED, TUNNEL\n    in 11, 100 bytes, 5 packets\n    out 22, 100 bytes, 5 packets\n".into(),
            stderr: "".into(),
        },
    );
    r_multi.set_output("swanctl --list-sas --ike conn_b", CmdOutput { code: 0, stdout: "".into(), stderr: "".into() });

    let clock = FakeClock::default();
    clock.set(1_000);
    let npu = MockNpuCtl::ok();
    let mut ops = LiveWatchOps::new_with_clock(root.path(), &r_multi, &npu, &clock);
    let p = ops.probe();
    assert!(matches!(p.sa, SaProbe::Established { .. }));
    assert!(p.dataplane_ok);

    // Attempt 1 on conn_b (retry_step 0 -> 1, schedules retry at +2000ms = 3000ms)
    ops.reconcile_affected_conns(1_000);
    assert!(r_multi.called("swanctl --initiate --child ch_b"));
    assert!(!r_multi.called("swanctl --initiate --child ch_a"));
    assert!(!r_multi.called("swanctl --terminate --ike conn_a"));
    assert_eq!(ops.conn_retry_step("conn_b"), Some(1));
    assert_eq!(ops.conn_retry_step("conn_a"), Some(0));

    // Before backoff deadline (2_000ms < 3_000ms): conn_b is NOT retried!
    let calls_before = r_multi.call_count("swanctl --initiate --child ch_b");
    ops.reconcile_affected_conns(2_000);
    assert_eq!(r_multi.call_count("swanctl --initiate --child ch_b"), calls_before);

    // At 3_000ms (retry_step > 0): terminates ONLY conn_b before initiating ch_b!
    ops.reconcile_affected_conns(3_000);
    assert!(r_multi.called("swanctl --terminate --ike conn_b"));
    assert!(!r_multi.called("swanctl --terminate --ike conn_a"));
    assert_eq!(ops.conn_retry_step("conn_b"), Some(2));

    // 3. Policy routes check fails when table 42 default or fwmark rule missing, and honors degraded bypass mode
    r_multi.set_output("ip -4 route show table 42", CmdOutput { code: 0, stdout: "".into(), stderr: "".into() });
    assert!(!ops.probe().dataplane_ok);
    r_multi.set_output("ip -4 route show table 42", CmdOutput { code: 0, stdout: "default dev xfrm0\n".into(), stderr: "".into() });
    r_multi.set_output("ip -4 rule show", CmdOutput { code: 0, stdout: "500:\tfrom all to 203.0.113.10 lookup main\n500:\tfrom all to 203.0.113.20 lookup main\n".into(), stderr: "".into() });
    assert!(!ops.probe().dataplane_ok, "missing fwmark rule must fail dataplane_ok when not degraded");

    // In degraded bypass mode: withdrawn fwmark rules -> dataplane_ok == true; lingering fwmark -> false!
    ops.enter_degraded_bypass(&TunnelAlertState::degraded_down(100, "down", "esp", 0, 0)).unwrap();
    r_multi.set_output("ip -6 rule show", CmdOutput { code: 0, stdout: "".into(), stderr: "".into() });
    assert!(ops.probe().dataplane_ok);
    r_multi.set_output("ip -4 rule show", CmdOutput { code: 0, stdout: "1000:\tfrom all fwmark 0x42/0xff lookup 42\n".into(), stderr: "".into() });
    assert!(!ops.probe().dataplane_ok, "stale fwmark rule in bypass must fail dataplane_ok");

    // 4. Under-lock re-probe skips --terminate and --initiate if SA recovered before lock!
    let root2 = TempSysroot::new("g9_under_lock_reprobe");
    root2.write("/etc/ipsec-gw/enabled", "1\n");
    root2.write(
        "/etc/swanctl/conf.d/single.conf",
        "connections {\n    ferro_gw {\n        remote_addrs = 203.0.113.10\n        children { xfrm0 { if_id_in = 42 } }\n    }\n}\n",
    );
    let recovered_sa = "ferro_gw: #2, ESTABLISHED, IKEv2\n  xfrm0: #6, reqid 1, INSTALLED, TUNNEL\n";
    let two_phase = TwoPhaseRunner::new("ferro_gw", recovered_sa);
    two_phase.inner.set_output("pidof charon", CmdOutput { code: 0, stdout: "1234\n".into(), stderr: "".into() });
    two_phase.inner.set_output("ip -4 route show default", CmdOutput { code: 0, stdout: "default dev pppoe-wan\n".into(), stderr: "".into() });
    two_phase.inner.set_output("swanctl --list-sas --ike ferro_gw", CmdOutput { code: 0, stdout: "".into(), stderr: "".into() });
    let mut ops2 = LiveWatchOps::new_with_clock(root2.path(), &two_phase, &npu, &clock);
    assert_eq!(ops2.probe().sa, SaProbe::Down);
    let res_sa = ops2.initiate_tunnel(true).unwrap();
    assert!(matches!(res_sa, SaProbe::Established { .. }));
    assert!(!two_phase.inner.called("swanctl --terminate"), "must skip teardown when SA already recovered under lock!");
    assert!(!two_phase.inner.called("swanctl --initiate"));

    // 5. NetlinkEventFilter ignores xfrm0 link/addr & table 42 routes, accepts external WAN events
    fn nl_msg(nl_type: u16, payload: &[u8]) -> Vec<u8> {
        let len = (16 + payload.len()) as u32;
        let aligned = (len as usize + 3) & !3;
        let mut out = Vec::with_capacity(aligned);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&nl_type.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(payload);
        out.resize(aligned, 0);
        out
    }
    fn nl_attr(rta_type: u16, val: &[u8]) -> Vec<u8> {
        let len = (4 + val.len()) as u16;
        let aligned = (len as usize + 3) & !3;
        let mut out = Vec::with_capacity(aligned);
        out.extend_from_slice(&len.to_ne_bytes());
        out.extend_from_slice(&rta_type.to_ne_bytes());
        out.extend_from_slice(val);
        out.resize(aligned, 0);
        out
    }
    fn nl_link(nl_type: u16, ifindex: i32, ifname: &str) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        let mut name = ifname.as_bytes().to_vec();
        name.push(0);
        p.extend_from_slice(&nl_attr(3 /* IFLA_IFNAME */, &name));
        nl_msg(nl_type, &p)
    }
    fn nl_addr(nl_type: u16, ifindex: u32) -> Vec<u8> {
        let mut p = vec![0u8; 8];
        p[4..8].copy_from_slice(&ifindex.to_ne_bytes());
        nl_msg(nl_type, &p)
    }
    fn nl_route(nl_type: u16, table: u32, oif: Option<u32>) -> Vec<u8> {
        let mut p = vec![0u8; 12];
        p[4] = if table < 256 { table as u8 } else { 0 };
        p.extend_from_slice(&nl_attr(15 /* RTA_TABLE */, &table.to_ne_bytes()));
        if let Some(o) = oif {
            p.extend_from_slice(&nl_attr(4 /* RTA_OIF */, &o.to_ne_bytes()));
        }
        nl_msg(nl_type, &p)
    }

    let mut filter = NetlinkEventFilter::new(42, None);
    let mut own_batch = Vec::new();
    own_batch.extend_from_slice(&nl_link(16, 77, "xfrm0"));
    own_batch.extend_from_slice(&nl_addr(20, 77));
    own_batch.extend_from_slice(&nl_route(24, 42, Some(77)));
    assert!(
        !filter.batch_has_external_event(&own_batch),
        "xfrm0 link+addr+table42 batch must be filtered"
    );
    assert_eq!(filter.xfrm0_ifindex(), Some(77));

    // Gateway-owned deletion clears xfrm0_ifindex without triggering wakeup
    assert!(!filter.batch_has_external_event(&nl_link(17, 77, "xfrm0")));
    assert_eq!(filter.xfrm0_ifindex(), None);

    // External pppoe-wan link & main-table route DO wake up watch daemon!
    assert!(filter.batch_has_external_event(&nl_link(16, 12, "pppoe-wan")));
    assert!(filter.batch_has_external_event(&nl_route(24, 254, Some(12))));
}

#[test]
fn pr23_multi_ip_cn_dns_dual_stack_lists_global_nft_and_failopen() {
    let root = TempSysroot::new("pr23_multi_cndns");

    // 1. UCI scalar (space + comma separated IPv4 + IPv6) & UCI list form both load cleanly
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\
         \toption enabled '0'\n\
         \toption route_mode 'global'\n\
         \toption cn_dns '223.5.5.5, 119.29.29.29 2400:3200::1'\n\
         \toption overseas_dns '1.1.1.1 8.8.8.8'\n",
    );
    let loaded = load_config(root.path()).unwrap();
    assert_eq!(
        loaded.cn_dns,
        vec![
            "223.5.5.5".to_string(),
            "119.29.29.29".to_string(),
            "2400:3200::1".to_string(),
        ]
    );
    assert!(validate_config(&loaded).is_ok());

    // UCI `list cn_dns` form also parses and splits comma/space items
    root.write(
        "/etc/config/ipsec_gw",
        "config ipsec_gw 'main'\n\
         \tlist cn_dns '223.5.5.5'\n\
         \tlist cn_dns '119.29.29.29,2400:3200::1'\n",
    );
    let from_list = load_config(root.path()).unwrap();
    assert_eq!(from_list.cn_dns, loaded.cn_dns);

    // Empty / missing cn_dns falls back to DEFAULT_CN_DNS
    root.write("/etc/config/ipsec_gw", "config ipsec_gw 'main'\n\toption cn_dns ''\n");
    let def_loaded = load_config(root.path()).unwrap();
    assert_eq!(def_loaded.cn_dns, vec!["223.5.5.5".to_string()]);

    // Validation rejects empty Vec, >8 entries, and injection payloads
    let mut bad_empty = IpsecGwConfig::default();
    bad_empty.cn_dns = Vec::new();
    assert!(validate_config(&bad_empty).is_err());

    let mut bad_many = IpsecGwConfig::default();
    bad_many.cn_dns = (1..=9).map(|i| format!("223.5.5.{i}")).collect();
    assert!(validate_config(&bad_many).is_err());

    let mut bad_inj = IpsecGwConfig::default();
    bad_inj.cn_dns = vec!["223.5.5.5".to_string(), "119.29.29.29;id".to_string()];
    assert!(validate_config(&bad_inj).is_err());

    // 2. Compact & full CN domain builders emit server=/ lines for EVERY cn_dns IP and reject empty slice
    let dnss = vec![
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)),
        IpAddr::V6("2400:3200::1".parse().unwrap()),
    ];
    let (compact, cnt) = build_compact_cn_domains("baidu.com\nqq.com\n", &dnss, 2).unwrap();
    assert_eq!(cnt, 2);
    for expected in [
        "server=/cn/223.5.5.5\n",
        "server=/cn/119.29.29.29\n",
        "server=/cn/2400:3200::1\n",
        "server=/baidu.com/223.5.5.5\n",
        "server=/baidu.com/119.29.29.29\n",
        "server=/baidu.com/2400:3200::1\n",
        "server=/qq.com/2400:3200::1\n",
    ] {
        assert!(compact.contains(expected), "missing {expected} in:\n{compact}");
    }
    assert!(build_compact_cn_domains("baidu.com\n", &[], 1).is_err());

    let (full, fcnt) = build_full_cn_domains(
        "server=/taobao.com/114.114.114.114\nserver=/jd.com/114.114.114.114\n",
        &dnss,
        2,
    )
    .unwrap();
    assert_eq!(fcnt, 2);
    assert!(full.contains("server=/taobao.com/223.5.5.5\n"));
    assert!(full.contains("server=/taobao.com/2400:3200::1\n"));
    assert!(build_full_cn_domains("server=/taobao.com/114.114.114.114\n", &[], 1).is_err());

    // 3. Global mode managed & custom nft rulesets exempt ALL IPv4 & IPv6 cn_dns in output chain
    let managed = render_managed_nft_ruleset(root.path(), &loaded, &[], &[]);
    assert!(managed.contains("ip daddr 223.5.5.5 return"), "{managed}");
    assert!(managed.contains("ip daddr 119.29.29.29 return"), "{managed}");
    assert!(managed.contains("ip6 daddr 2400:3200::1 return"), "{managed}");

    let custom_tpl = "table inet ipsec_gw {\n    chain output {\n        type route hook output priority mangle; policy accept;\n    }\n}\n";
    let custom = render_custom_nft_ruleset(custom_tpl, &loaded, &[], &[]);
    assert!(custom.contains("ip daddr 223.5.5.5 return"), "{custom}");
    assert!(custom.contains("ip daddr 119.29.29.29 return"), "{custom}");
    assert!(custom.contains("ip6 daddr 2400:3200::1 return"), "{custom}");

    // 4. Fail-open DNS writes all non-tunnel cn_dns servers and drops tunnel-subnet IPs
    root.write("/etc/config/dhcp", "config dnsmasq\n\toption noresolv '1'\n");
    let mut fo_cfg = loaded.clone();
    fo_cfg.cn_dns = vec![
        "10.250.0.1".to_string(),
        "223.5.5.5".to_string(),
        "2400:3200::1".to_string(),
    ];
    let r = MockCmdRunner::new();
    apply_failopen_dns_state(root.path(), &fo_cfg, &r).unwrap();
    let dhcp = UciPackage::load(root.path(), "dhcp").unwrap();
    assert_eq!(dhcp.get("@dnsmasq[0]", "noresolv"), Some("0"));
    assert_eq!(
        dhcp.get_list("@dnsmasq[0]", "server"),
        vec!["223.5.5.5", "2400:3200::1"]
    );

    // 5. Status JSON serializes space-joined cn_dns
    save_config(root.path(), &loaded).unwrap();
    let st = status_json_with(root.path(), &r).unwrap();
    assert_eq!(
        st.get_str("cn_dns"),
        Some("223.5.5.5 119.29.29.29 2400:3200::1")
    );
}

#[test]
fn issue25_geoip_only_updates_nft_sets_without_touching_dnsmasq_or_requiring_ipsec_enabled() {
    let root = TempSysroot::new("issue25_geoip_only");
    // No /etc/config/ipsec_gw and no /etc/ipsec-gw/enabled — pure mihomo/direct_offload user!
    root.write("/etc/ipsec-gw/geoip_cn.nft", "# EMPTY_PLACEHOLDER\n");
    root.write("/etc/ipsec-gw/geoip6_cn.nft", "# EMPTY_PLACEHOLDER6\n");
    root.write("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf", "# UNTOUCHED_DNS\n");

    let mut good_v4 = String::new();
    for i in 0..1050u32 {
        good_v4.push_str(&format!("1.{}.{}.0/24\n", i / 256, i % 256));
    }
    let mut good_v6 = String::new();
    for i in 0..250u32 {
        good_v6.push_str(&format!(
            "apnic|CN|ipv6|2400:{:x}::|32|20240101|allocated\n",
            i + 1
        ));
    }
    let runner = MockCmdRunner::new();
    runner.set_fetch_payload("china_ip_list.txt", &good_v4);
    runner.set_fetch_payload("delegated-apnic-latest", &good_v6);

    let msg = lists::update_geoip_only_with(root.path(), true, false, &runner).unwrap();
    assert!(msg.contains("geoip_v4=1050"), "{msg}");
    assert!(msg.contains("geoip_v6=250"), "{msg}");
    assert!(root.read("/etc/ipsec-gw/geoip_cn.nft").contains("1.0.0.0/24"));
    assert!(root.read("/etc/ipsec-gw/geoip6_cn.nft").contains("2400:1::/32"));
    assert_eq!(
        root.read("/etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"),
        "# UNTOUCHED_DNS\n"
    );
    assert!(
        !runner.called("dnsmasq"),
        "geoip-only must NEVER restart or touch dnsmasq"
    );

    // Reject conflicting --dns-only + --geoip-only CLI flags
    let rc = run_cli(&[
        "ferro-ipsec".into(),
        "update".into(),
        "--dns-only".into(),
        "--geoip-only".into(),
        "--root".into(),
        root.path().to_string_lossy().into_owned(),
    ]);
    assert_ne!(rc, 0);
}
