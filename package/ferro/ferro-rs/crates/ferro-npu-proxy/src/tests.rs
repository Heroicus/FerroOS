// SPDX-License-Identifier: GPL-2.0-only
//! Comprehensive host unit tests for `ferro-npu-proxy`.

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use ferro_fw::metadata::{
    MarkPlane, MetadataOwner, PolicyMetadataContract, META_PROXY_NPU_VPS, META_PROXY_TUN_BYPASS,
};

use crate::clash::{compile_clash_rules, parse_mihomo_dns_port, parse_mihomo_proxies_json, RuleTarget};
use crate::config::{
    is_valid_npu_dev_name, load_config, save_config, tunnel_peer_v4, validate_config,
    validate_for_bringup, CarrierMode, NpuProxyConfig, DEFAULT_MSS_SEC_UDP_V4,
    DEFAULT_MSS_SEC_UDP_V6, DEFAULT_MTU_SEC_UDP_V4, DEFAULT_MTU_SEC_UDP_V6,
};
use crate::daemon::{cmd_event, WanProbe, WatchMachine, WatchOps, WatchState};
use crate::dataplane::{
    apply_fw_zone, clear_sec_udp_sa, derive_sec_udp_keys, hkdf_sha256_expand,
    hkdf_sha256_extract, program_sec_udp_sa, remove_fw_zone, render_nft_incremental_update,
    render_nft_ruleset, render_sec_udp_install_cmd, resolve_effective_carrier, rotate_sec_udp_sa,
    sec_udp_kernel_available, setup_tunnel_dev, teardown_tunnel_dev, vps_dns_external_cidr,
    withdraw_policy_rule, WanInfo, SEC_UDP_CTL_PATH,
};
use crate::dns::{apply_failopen_dns_state, render_split_brain_dnsmasq_conf, restore_dhcp_dns_state};
use crate::heartbeat::{
    hmac_sha256, send_heartbeat_udp, unix_now_sec, HeartbeatAck, HeartbeatPacket,
    ANTI_REPLAY_WINDOW_SEC, FLAG_USE_OBS_PORT, OP_ACK_OK, OP_PING, OP_UPDATE, WIRE_LEN,
};
use crate::status::{
    parse_nft_counters, parse_npu_hw_tunnel_stats, status_json_with, RuntimeHeartbeatState,
};
use crate::sys::OfflineSysrootRunner;
use crate::uri::{apply_import_uri, encode_import_uri};
use crate::{
    cmd_down_locked_with, cmd_sync_clash_locked_with, cmd_up_locked_with, compute_sync_fingerprint,
    execute_watch_heartbeat_with,
};

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn make_temp_root(tag: &str) -> PathBuf {
    let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "ferro-npu-proxy-test-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("etc/config")).unwrap();
    fs::create_dir_all(dir.join("etc/ipsec-gw")).unwrap();
    fs::create_dir_all(dir.join("etc/mihomo")).unwrap();
    fs::create_dir_all(dir.join("var/run/ferro")).unwrap();
    fs::create_dir_all(dir.join("var/lock")).unwrap();
    dir
}

#[test]
fn config_validation_enforces_p004_mark_and_carrier_invariants() {
    let mut cfg = NpuProxyConfig::default();
    assert_eq!(cfg.fwmark, META_PROXY_NPU_VPS);
    assert_eq!(tunnel_peer_v4(&cfg), Some(Ipv4Addr::new(10, 251, 0, 1)));
    assert!(validate_config(&cfg).is_ok());
    // Bringup fails without server_v4 for FOU
    assert!(validate_for_bringup(&cfg).is_err());

    // Contract proof: 0x0300 validates under zwrt-fw PolicyMetadataContract ProxyBypass owner
    let contract = PolicyMetadataContract::ferro_v4(1);
    assert!(contract
        .validate_meta_value(&MetadataOwner::ProxyBypass, cfg.fwmark)
        .is_ok());
    let merged = contract
        .apply_meta_mark(0x0000_0005, &MetadataOwner::ProxyBypass, cfg.fwmark)
        .unwrap();
    assert_eq!(merged, 0x0000_0305);
    assert_eq!(
        contract.mask_for(&MetadataOwner::ProxyBypass, MarkPlane::MetaMark),
        Some(0x0000_ff00)
    );

    // Reject colliding fwmark (0x0100 TUN bypass or outside ProxyBypass plane)
    cfg.fwmark = META_PROXY_TUN_BYPASS;
    assert!(validate_config(&cfg).is_err());
    cfg.fwmark = 0x0001_0000;
    assert!(validate_config(&cfg).is_err());
    cfg.fwmark = META_PROXY_NPU_VPS;

    // Reject non-npu[0-9]{1,2} dev names (P2-2 strict whitelist)
    for bad_dev in ["xfrm0", "wg0", "tun0", "br-lan", "pon", "eth0", "npu", "npu100", "npu0a"] {
        assert!(!is_valid_npu_dev_name(bad_dev));
        cfg.dev_name = bad_dev.to_string();
        assert!(validate_config(&cfg).is_err(), "must reject {bad_dev}");
    }
    assert!(is_valid_npu_dev_name("npu0"));
    assert!(is_valid_npu_dev_name("npu12"));
    cfg.dev_name = "npu0".to_string();

    // Carrier-specific endpoint requirements
    cfg.server_v4 = Some("203.0.113.10".to_string());
    assert!(validate_for_bringup(&cfg).is_ok());
    cfg.carrier = CarrierMode::Ip6Tnl;
    assert!(validate_for_bringup(&cfg).is_err());
    cfg.server_v6 = Some("2001:db8::10".to_string());
    assert!(validate_for_bringup(&cfg).is_ok());
}

#[test]
fn uci_and_ferro_npu_uri_round_trip() {
    let root = make_temp_root("uri");
    let mut cfg = NpuProxyConfig::default();
    cfg.name = "Tokyo-NPU-01".to_string();
    cfg.carrier = CarrierMode::Gue;
    cfg.server_v4 = Some("198.51.100.7".to_string());
    cfg.server_v6 = Some("2001:db8:cafe::7".to_string());
    cfg.udp_port = 51822;
    cfg.local_udp_port = 51822;
    cfg.ctrl_port = 51823;
    cfg.psk = "super-secret-hmac-key-0123456789".to_string();
    cfg.tunnel_id = 42;
    cfg.extra_vps_domains = vec!["openai.com".to_string(), "youtube.com".to_string()];
    cfg.extra_airport_domains = vec!["netflix.com".to_string()];

    save_config(&root, &cfg).expect("save UCI");
    let loaded = load_config(&root).expect("load UCI");
    assert_eq!(loaded, cfg);

    let uri = encode_import_uri(&cfg).expect("encode uri");
    assert!(uri.starts_with("ferro-npu://"));
    let imported = apply_import_uri(&NpuProxyConfig::default(), &uri).expect("decode uri");
    assert_eq!(imported.name, "Tokyo-NPU-01");
    assert_eq!(imported.carrier, CarrierMode::Gue);
    assert_eq!(imported.server_v4.as_deref(), Some("198.51.100.7"));
    assert_eq!(imported.server_v6.as_deref(), Some("2001:db8:cafe::7"));
    assert_eq!(imported.udp_port, 51822);
    assert_eq!(imported.ctrl_port, 51823);
    assert_eq!(imported.psk, cfg.psk);
    assert_eq!(imported.tunnel_id, 42);

    assert!(apply_import_uri(&NpuProxyConfig::default(), "http://bad").is_err());
    assert!(apply_import_uri(&NpuProxyConfig::default(), "ferro-npu://!!!").is_err());
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn heartbeat_hmac_anti_replay_and_live_udp_loopback() {
    // RFC 4231 Test Case 2 vector verification
    let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
    let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    );

    let psk = b"test-vps-psk-key";
    let now = unix_now_sec();
    let pkt = HeartbeatPacket {
        op: OP_UPDATE,
        carrier: CarrierMode::Ip6Tnl,
        flags: 0,
        tunnel_id: 7,
        data_port: 0,
        timestamp_sec: now,
        nonce: 0xdead_beef_cafe_0001,
        client_ip: Some(IpAddr::V6("240e:3b0::1234".parse::<Ipv6Addr>().unwrap())),
    };
    let mut wire = pkt.encode_signed(psk);
    assert_eq!(wire.len(), WIRE_LEN);

    let decoded =
        HeartbeatPacket::decode_verified(&wire, psk, now, ANTI_REPLAY_WINDOW_SEC).unwrap();
    assert_eq!(decoded.tunnel_id, 7);
    assert_eq!(decoded.client_ip, pkt.client_ip);

    // Reject expired timestamp (> 60s skew)
    assert!(HeartbeatPacket::decode_verified(&wire, psk, now + 120, ANTI_REPLAY_WINDOW_SEC).is_err());
    // Reject tampered byte
    wire[10] ^= 0x01;
    assert!(HeartbeatPacket::decode_verified(&wire, psk, now, ANTI_REPLAY_WINDOW_SEC).is_err());

    // Live localhost UDP round-trip
    let srv = UdpSocket::bind("127.0.0.1:0").expect("bind mock vps");
    let srv_port = srv.local_addr().unwrap().port();
    let srv_psk = psk.to_vec();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 128];
        let (n, peer) = srv.recv_from(&mut buf).unwrap();
        let req = HeartbeatPacket::decode_verified(
            &buf[..n],
            &srv_psk,
            unix_now_sec(),
            ANTI_REPLAY_WINDOW_SEC,
        )
        .unwrap();
        assert_eq!(req.op, OP_PING);
        assert!(
            req.data_port == 51820 || (req.data_port == 0 && (req.flags & FLAG_USE_OBS_PORT) != 0),
            "unexpected data_port={} flags={}",
            req.data_port,
            req.flags
        );
        let ack = HeartbeatPacket {
            op: OP_ACK_OK,
            carrier: req.carrier,
            flags: 0,
            tunnel_id: req.tunnel_id,
            data_port: peer.port(),
            timestamp_sec: unix_now_sec(),
            nonce: req.nonce,
            client_ip: Some(peer.ip()),
        };
        let out = ack.encode_signed(&srv_psk);
        srv.send_to(&out, peer).unwrap();
    });

    let mut cfg = NpuProxyConfig::default();
    cfg.server_v4 = Some("127.0.0.1".to_string());
    cfg.ctrl_port = srv_port;
    cfg.psk = String::from_utf8(psk.to_vec()).unwrap();
    let ack = send_heartbeat_udp(&cfg, OP_PING, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)), 2_000)
        .expect("live udp heartbeat round-trip");
    assert_eq!(ack.observed_ip, Some(IpAddr::V4(Ipv4Addr::LOCALHOST)));
    assert!(ack.observed_port > 0);
    handle.join().unwrap();
}

#[test]
fn clash_split_brain_compiler_resolves_transitive_groups_and_emits_dnsmasq_nftset() {
    let yaml = r#"
mode: rule
rules:
  - DOMAIN-SUFFIX,openai.com,AI
  - DOMAIN-SUFFIX,youtube.com,Media
  - DOMAIN,netflix.com,Streaming
  - DOMAIN-SUFFIX,bilibili.com,DIRECT
  - IP-CIDR,1.1.1.0/24,NPU-VPS,no-resolve
  - IP-CIDR,8.8.4.0/24,Streaming,no-resolve
  - IP-CIDR,223.5.5.0/24,DIRECT,no-resolve
  - MATCH,NPU-VPS
"#;
    let proxies_json = r#"{
      "proxies": {
        "AI": { "type": "Selector", "now": "Proxy" },
        "Proxy": { "type": "Selector", "now": "NPU-VPS" },
        "Media": { "type": "Selector", "now": "NPU-VPS" },
        "Streaming": { "type": "Selector", "now": "Airport-JP-01" }
      }
    }"#;
    let selectors = parse_mihomo_proxies_json(proxies_json);
    assert_eq!(selectors.get("AI").map(String::as_str), Some("Proxy"));

    let mut cfg = NpuProxyConfig::default();
    cfg.extra_vps_domains = vec!["github.com".to_string()];
    let plan = compile_clash_rules(yaml, &cfg, &selectors, true);

    assert!(plan.vps_domains.contains(&"openai.com".to_string()));
    assert!(plan.vps_domains.contains(&"youtube.com".to_string()));
    assert!(plan.vps_domains.contains(&"github.com".to_string()));
    assert!(plan.airport_domains.contains(&"netflix.com".to_string()));
    assert!(plan.direct_domains.contains(&"bilibili.com".to_string()));
    assert!(plan.vps_cidrs_v4.contains(&"1.1.1.0/24".to_string()));
    assert!(plan.airport_cidrs_v4.contains(&"8.8.4.0/24".to_string()));
    assert!(plan.direct_cidrs_v4.contains(&"223.5.5.0/24".to_string()));
    assert_eq!(plan.default_match, Some(RuleTarget::NpuVps));

    let dns_conf = render_split_brain_dnsmasq_conf(&cfg, &plan);
    assert!(dns_conf.contains("server=/openai.com/10.251.0.1"));
    assert!(dns_conf.contains("nftset=/openai.com/4#inet#ferro_npu_proxy#vps_dyn_v4"));
    assert!(dns_conf.contains("server=/netflix.com/127.0.0.1#1053"));
    assert!(dns_conf.contains("server=/bilibili.com/223.5.5.5"));

    // Verify switching AI group in Mihomo UI from NPU-VPS -> Airport-US dynamically flips steering!
    let mut switched: BTreeMap<String, String> = selectors.clone();
    switched.insert("AI".to_string(), "Airport-US-02".to_string());
    let plan2 = compile_clash_rules(yaml, &cfg, &switched, true);
    assert!(plan2.airport_domains.contains(&"openai.com".to_string()));
    assert!(!plan2.vps_domains.contains(&"openai.com".to_string()));
}

#[test]
fn dataplane_carriers_nft_coexistence_and_full_sysroot_lifecycle() {
    let root = make_temp_root("lifecycle");
    fs::write(
        root.join("etc/config/firewall"),
        "config zone 'wan'\n\toption name 'wan'\n\toption masq '1'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/ipsec-gw/geoip_cn.nft"),
        "table inet ipsec_gw { set china_ip { elements = { 1.0.1.0/24, 114.114.114.0/24 } } }\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/mihomo/config.yaml"),
        "rules:\n  - DOMAIN-SUFFIX,openai.com,NPU-VPS\n  - DOMAIN-SUFFIX,netflix.com,Airport-JP\n",
    )
    .unwrap();
    // Simulate Mihomo TPROXY actively running simultaneously — MUST NOT conflict!
    fs::write(root.join("var/run/ferro-tproxy-owner"), "mihomo\n").unwrap();

    // 1. Test FOU carrier bringup + nftables + fw4 + commit-last DNS + teardown
    let mut cfg = NpuProxyConfig::default();
    cfg.carrier = CarrierMode::Fou;
    cfg.server_v4 = Some("203.0.113.99".to_string());
    cfg.udp_port = 51820;
    cfg.local_udp_port = 51820;
    cfg.psk = "secret-key".to_string();
    save_config(&root, &cfg).unwrap();

    let runner = OfflineSysrootRunner::new(&root);
    let msg = cmd_up_locked_with(&root, &runner, false).expect("up succeeds alongside TPROXY");
    assert!(msg.contains("carrier=fou"));

    let cmds = runner.commands();
    assert!(cmds.iter().any(|(b, a)| b == "ip"
        && a.contains(&"fou".to_string())
        && a.contains(&"ipproto".to_string())));
    assert!(cmds.iter().any(|(b, a)| b == "ip"
        && a.contains(&"encap".to_string())
        && a.contains(&"encap-nocsum".to_string())));
    assert!(cmds.iter().any(|(b, a)| b == "ip"
        && a.contains(&"0x0300/0xff00".to_string())
        && a.contains(&"43".to_string())));

    // Firewall wan zone got npu0 (for fw4 patch 007 flowtable membership)
    let fw_after = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(fw_after.contains("npu0"));

    // DNS split-brain file written & dhcp mutated commit-last
    let dns_drop = fs::read_to_string(root.join("etc/npu-proxy/dnsmasq.d/20-npu-split-brain.conf"))
        .unwrap();
    assert!(dns_drop.contains("nftset=/openai.com/4#inet#ferro_npu_proxy#vps_dyn_v4"));
    assert!(dns_drop.contains("server=/netflix.com/127.0.0.1#1053"));

    // Verify rendered nft ruleset respects priority -151, Fake-IP coexistence, and zero ct mark writes!
    let plan = crate::clash::build_split_brain_plan(&root, &cfg, false);
    let nft = render_nft_ruleset(&root, &cfg, &plan);
    assert!(nft.contains("priority -151;"));
    assert!(nft.contains("ip daddr 198.18.0.0/15 return"));
    assert!(nft.contains("meta mark & 0xffff00ff | 0x00000300"));
    assert!(nft.contains("meta mark & 0xffff00ff | 0x00000200"));
    assert!(!nft.contains("ct mark set"), "must NEVER touch Patch 317 SQM ct mark");

    // Verify status JSON never leaks plaintext PSK and reports TPROXY coexistence
    let st = status_json_with(&root, &runner).unwrap();
    let st_s = st.to_json_string();
    assert!(!st_s.contains("secret-key"));
    assert_eq!(st.get_bool("has_psk"), Some(true));
    assert_eq!(st.get_bool("tproxy_coexist"), Some(true));

    // Verify sync-clash & fail-open DNS + restore
    cmd_sync_clash_locked_with(&root, &runner, false).unwrap();
    assert!(apply_failopen_dns_state(&root, &cfg, &runner).unwrap());
    restore_dhcp_dns_state(&root, &cfg, &runner).unwrap();

    // Down cleans up firewall, routes, enabled flag
    cmd_down_locked_with(&root, &runner).unwrap();
    assert!(!root.join("etc/npu-proxy/enabled").exists());
    let fw_clean = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(!fw_clean.contains("npu0"));

    // 2. Test IPv6 4in6 carrier exact `encaplimit none` command (Patch 285/319/380 HW offload!)
    let mut cfg6 = NpuProxyConfig::default();
    cfg6.carrier = CarrierMode::Ip6Tnl;
    cfg6.server_v6 = Some("2001:db8::99".to_string());
    let wan = WanInfo {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: Some("pppoe-wan".to_string()),
        local_v4: Some(Ipv4Addr::new(100, 64, 1, 2)),
        local_v6: Some("240e:3b0::2".parse().unwrap()),
    };
    let r6 = OfflineSysrootRunner::new(&root);
    setup_tunnel_dev(&root, &cfg6, &wan, &r6).unwrap();
    let cmds6 = r6.commands();
    assert!(cmds6.iter().any(|(b, a)| b == "ip"
        && a.contains(&"ipip6".to_string())
        && a.contains(&"encaplimit".to_string())
        && a.contains(&"none".to_string())));

    // P0-4: apply_fw_zone writes managed UCI rule for ip6tnl proto 4 and removes it cleanly
    apply_fw_zone(&root, &cfg6, &r6, false).unwrap();
    let fw6 = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(fw6.contains("config rule 'npu_proxy_in'"));
    assert!(fw6.contains("option proto '4'"));
    assert!(fw6.contains("option src_ip '2001:db8::99'"));
    remove_fw_zone(&root, "npu0", &r6).unwrap();
    let fw6_clean = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(!fw6_clean.contains("npu_proxy_in"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p0_p1_p2_regression_audit_fixes() {
    let root = make_temp_root("audit_regressions");
    fs::write(
        root.join("etc/config/firewall"),
        "config zone 'wan'\n\toption name 'wan'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    )
    .unwrap();

    // P1-1: Clash YAML dns.listen port + /proc/net/udp active check + plan.default_match
    let yaml_airport_match = "\
dns:
  enable: true
  listen: 127.0.0.1:5353
rules:
  - DOMAIN-SUFFIX,openai.com,NPU-VPS
  - DOMAIN-SUFFIX,netflix.com,Airport-JP
  - MATCH,Airport-JP
";
    assert_eq!(parse_mihomo_dns_port(yaml_airport_match), Some(5353));
    fs::write(root.join("etc/mihomo/config.yaml"), yaml_airport_match).unwrap();
    // Simulate stopped Mihomo: empty /proc/net/udp -> mihomo_dns_ready == false -> NO 127.0.0.1#5353!
    fs::create_dir_all(root.join("proc/net")).unwrap();
    fs::write(root.join("proc/net/udp"), "  sl  local_address rem_address st\n").unwrap();
    let mut cfg = NpuProxyConfig::default();
    cfg.server_v4 = Some("203.0.113.88".to_string());
    cfg.vps_dns = "1.1.1.1".to_string(); // External DNS outside 10.251.0.0/30 (P1-4)
    cfg.psk = "audit-secret".to_string();
    save_config(&root, &cfg).unwrap();

    let plan_stopped = crate::clash::build_split_brain_plan(&root, &cfg, false);
    assert!(!plan_stopped.mihomo_dns_ready);
    let dns_stopped = render_split_brain_dnsmasq_conf(&cfg, &plan_stopped);
    assert!(!dns_stopped.contains("127.0.0.1#5353"), "stopped Mihomo must not cause SERVFAIL");

    // Simulate active Mihomo listening on UDP port 5353 (0x14E9)
    fs::write(
        root.join("proc/net/udp"),
        "  sl  local_address rem_address st\n   0: 0100007F:14E9 00000000:0000 07\n",
    )
    .unwrap();
    let plan_live = crate::clash::build_split_brain_plan(&root, &cfg, false);
    assert!(plan_live.mihomo_dns_ready);
    assert_eq!(plan_live.effective_mihomo_dns_port, 5353);
    let dns_live = render_split_brain_dnsmasq_conf(&cfg, &plan_live);
    assert!(dns_live.contains("server=/netflix.com/127.0.0.1#5353"));

    // P1-1: MATCH,Airport leaves unmatched IPv4 unmarked (`ferro-npu:match-airport`)
    let nft_full = render_nft_ruleset(&root, &cfg, &plan_live);
    assert!(nft_full.contains("ferro-npu:match-airport"));
    assert!(!nft_full.contains("ferro-npu:vps-default"));

    // P0-3: Incremental nft update preserves @vps_dyn_v4 and NEVER deletes table inet ferro_npu_proxy!
    let nft_inc = render_nft_incremental_update(&root, &cfg, &plan_live);
    assert!(!nft_inc.contains("delete table inet ferro_npu_proxy"));
    assert!(!nft_inc.contains("flush set inet ferro_npu_proxy vps_dyn_v4"));
    assert!(nft_inc.contains("flush chain inet ferro_npu_proxy prerouting"));
    let fp1 = compute_sync_fingerprint(&root, &cfg, &plan_live, false);
    let fp2 = compute_sync_fingerprint(&root, &cfg, &plan_live, false);
    assert_eq!(fp1, fp2);

    // P1-4: Mutual exclusion against ferro-ipsec-gw
    fs::write(root.join("etc/ipsec-gw/enabled"), "").unwrap();
    let runner = OfflineSysrootRunner::new(&root);
    let conflict = cmd_up_locked_with(&root, &runner, false).unwrap_err();
    assert!(conflict.starts_with("CONFLICT:"), "got {conflict}");
    fs::remove_file(root.join("etc/ipsec-gw/enabled")).unwrap();

    // P1-4: External vps_dns=1.1.1.1 installs pref 940 to 1.1.1.1/32 lookup 43 and withdraws on failopen!
    assert_eq!(vps_dns_external_cidr(&cfg).as_deref(), Some("1.1.1.1/32"));
    cmd_up_locked_with(&root, &runner, false).unwrap();
    let cmds = runner.commands();
    assert!(cmds.iter().any(|(b, a)| b == "ip"
        && a.contains(&"940".to_string())
        && a.contains(&"1.1.1.1/32".to_string())
        && a.contains(&"43".to_string())));
    // P1-3: fou del port runs BEFORE fou add port
    let del_pos = cmds
        .iter()
        .position(|(b, a)| b == "ip" && a.get(0).map(String::as_str) == Some("fou") && a.get(1).map(String::as_str) == Some("del"))
        .expect("ip fou del port must run before add");
    let add_pos = cmds
        .iter()
        .position(|(b, a)| b == "ip" && a.get(0).map(String::as_str) == Some("fou") && a.get(1).map(String::as_str) == Some("add"))
        .expect("ip fou add port");
    assert!(del_pos < add_pos, "ip fou del must precede ip fou add for fou<->gue switch");

    // P0-1: cmd_event records event stamp when enabled
    let ev = cmd_event(&root, "ifupdate", "wan").unwrap();
    assert!(ev.contains("ifupdate"));
    assert!(root.join("var/run/ferro-npu-proxy.event").exists());

    // P1-4: sync_clash does NOT overwrite fail-open DNS while failover_active == true
    let mut rt = RuntimeHeartbeatState::load(&root);
    rt.failover_active = true;
    rt.save(&root).unwrap();
    let r_sync = OfflineSysrootRunner::new(&root);
    cmd_sync_clash_locked_with(&root, &r_sync, false).unwrap();
    assert!(
        !r_sync.commands().iter().any(|(b, _)| b.contains("dnsmasq")),
        "sync_clash must not reload dnsmasq while failover_active"
    );
    withdraw_policy_rule(&cfg, &r_sync);
    assert!(r_sync
        .commands()
        .iter()
        .any(|(b, a)| b == "ip" && a.contains(&"940".to_string()) && a.contains(&"del".to_string())));

    // P2-1: hw_bytes stays 0 when hw_flows == 0 even if netdev rx_bytes/tx_bytes > 0!
    fs::create_dir_all(root.join("sys/class/net/npu0/statistics")).unwrap();
    fs::write(root.join("sys/class/net/npu0/operstate"), "up\n").unwrap();
    fs::write(root.join("sys/class/net/npu0/statistics/rx_bytes"), "999999\n").unwrap();
    fs::write(root.join("sys/class/net/npu0/statistics/tx_bytes"), "888888\n").unwrap();
    let st = status_json_with(&root, &runner).unwrap();
    assert_eq!(st.get_u64("hw_flows"), Some(0));
    assert_eq!(st.get_u64("hw_bytes"), Some(0), "must not inflate hw_bytes with CPU netdev bytes");
    assert_eq!(st.get_u64("rx_bytes"), Some(999_999));

    // P1-3: teardown cleans persisted FOU port even after config switched to ip6tnl!
    cfg.carrier = CarrierMode::Ip6Tnl;
    let r_td = OfflineSysrootRunner::new(&root);
    teardown_tunnel_dev(&root, &cfg, &r_td);
    assert!(r_td
        .commands()
        .iter()
        .any(|(b, a)| b == "ip" && a.get(0).map(String::as_str) == Some("fou") && a.get(1).map(String::as_str) == Some("del")));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn npu_hw_stats_and_watchdog_failover_recovery() {
    let summary = "version=1 generation=9 ready=1 zcam_used=128 zcam_capacity=5120 error=0\n";
    // P1-B: Multiple concurrent tunnel flows sharing `stat 7` MUST count `hw_tunnel_flows` = all
    // flows while accumulating `stat 7` packets/bytes ONCE (and ungrouped lines still accumulate).
    let flows = "\
00112233445566778899aabbccddeeff up full wanid 1 pppoe 12 tun_udp 1 stat 7 packets 42000 bytes 58000000\n\
2233445566778899aabbccddeeff0011 up full wanid 1 pppoe 12 tun_udp 1 stat 7 packets 42000 bytes 58000000\n\
33445566778899aabbccddeeff001122 up full wanid 1 pppoe 12 tun_udp 1 stat 7 packets 42000 bytes 58000000\n\
ffeeddccbbaa99887766554433221100 down full wanid 2 pppoe 12 tun4in6 2 stat 8 packets 85000 bytes 112000000\n\
445566778899aabbccddeeff00112233 down full wanid 2 pppoe 12 tun4in6 2 pkts 500 bytes 600000\n\
aabbccddeeff00112233445566778899 up full wanid 3 pppoe 12 tun4in6 0 stat 9 packets 999 bytes 100000\n\
11223344556677889900aabbccddeeff up refused pppoe tun4in6 1\n\
udp_tun_stats encap_flows=3 decap_flows=2\n";
    let hw = parse_npu_hw_tunnel_stats(summary, flows);
    assert!(hw.zcam_ready);
    assert_eq!(hw.zcam_total_used, 128);
    assert_eq!(hw.hw_tunnel_flows, 5, "all 5 active tunnel flows must be counted");
    assert_eq!(
        hw.hw_tunnel_packets, 127_500,
        "stat 7 counted once (42000) + stat 8 (85000) + ungrouped (500)"
    );
    assert_eq!(
        hw.hw_tunnel_bytes, 170_600_000,
        "stat 7 counted once (58M) + stat 8 (112M) + ungrouped (600K)"
    );

    let nft_out = "ip daddr @vps_dyn_v4 meta mark set ... counter packets 500 bytes 40000 accept comment \"ferro-npu:vps-dyn\"\n\
                   ip daddr @china_ip meta mark set ... counter packets 900 bytes 90000 accept comment \"ferro-npu:cn-direct\"\n";
    assert_eq!(parse_nft_counters(nft_out), (500, 40_000, 900));

    struct MockOps {
        hb_ok: bool,
        wan_v4: Ipv4Addr,
        tunnel_present: bool,
        updates: u32,
        hb_calls: Vec<(bool, bool)>,
        call_order: Vec<&'static str>,
        entered_bypass: u32,
        exited_bypass: u32,
    }
    impl WatchOps for MockOps {
        fn check_wan(&mut self) -> WanProbe {
            WanProbe {
                enabled: true,
                wan_ready: true,
                wan_v4: Some(self.wan_v4),
                wan_v6: None,
                tunnel_present: self.tunnel_present,
            }
        }
        fn update_tunnel_endpoint(&mut self) -> Result<(), String> {
            self.updates += 1;
            self.tunnel_present = true;
            self.call_order.push("update_tunnel");
            Ok(())
        }
        fn send_heartbeat(&mut self, force_update: bool, refresh_cgnat_port: bool) -> Option<u64> {
            self.hb_calls.push((force_update, refresh_cgnat_port));
            self.call_order.push("send_heartbeat");
            self.hb_ok.then_some(18)
        }
        fn enter_degraded_bypass(&mut self, _reason: &str) -> Result<(), String> {
            self.entered_bypass += 1;
            Ok(())
        }
        fn exit_degraded_bypass(&mut self) -> Result<(), String> {
            self.exited_bypass += 1;
            Ok(())
        }
        fn sync_clash_if_changed(&mut self) {}
    }

    // P1-A (a): Cold boot (`!tunnel_present`) MUST probe OP_UPDATE (refresh_cgnat_port=true)
    // BEFORE `update_tunnel_endpoint()` binds kernel FOU, AND still bring up tunnel if probe fails!
    let mut cold_ops = MockOps {
        hb_ok: false,
        wan_v4: Ipv4Addr::new(100, 64, 1, 2),
        tunnel_present: false,
        updates: 0,
        hb_calls: Vec::new(),
        call_order: Vec::new(),
        entered_bypass: 0,
        exited_bypass: 0,
    };
    let mut wm_cold = WatchMachine::new();
    wm_cold.tick(0, &mut cold_ops);
    assert_eq!(
        cold_ops.call_order,
        vec!["send_heartbeat", "update_tunnel"],
        "cold boot must probe BEFORE binding FOU and still bring up tunnel on probe failure"
    );
    assert_eq!(cold_ops.hb_calls, vec![(true, true)]);
    assert!(cold_ops.tunnel_present);

    // P0-2 Bug A: Seeded WatchMachine does ZERO tunnel rebuilds on Tick #1 (preserves @ft!)
    let mut ops = MockOps {
        hb_ok: true,
        wan_v4: Ipv4Addr::new(100, 64, 1, 2),
        tunnel_present: true,
        updates: 0,
        hb_calls: Vec::new(),
        call_order: Vec::new(),
        entered_bypass: 0,
        exited_bypass: 0,
    };
    let mut wm = WatchMachine::new_seeded(Some(Ipv4Addr::new(100, 64, 1, 2)), None, true);
    wm.tick(0, &mut ops);
    assert_eq!(wm.state(), WatchState::Active);
    assert_eq!(ops.updates, 0, "Tick #1 must NOT rebuild already-matching npu0");
    assert_eq!(ops.hb_calls, vec![(false, false)], "steady-state Tick #1 sends OP_PING without FOU cycle");

    // P0-2 Bug B + P1-A: Periodic PPPoE WAN IP redial WITHOUT hotplug MUST send OP_UPDATE
    // with `refresh_cgnat_port=true` and MUST NOT latch last_wan_v4 if OP_UPDATE fails!
    ops.wan_v4 = Ipv4Addr::new(100, 64, 8, 8);
    ops.hb_ok = false;
    wm.tick(30_000, &mut ops);
    assert_eq!(ops.updates, 1);
    assert_eq!(
        ops.hb_calls.last(),
        Some(&(true, true)),
        "periodic WAN redial MUST send OP_UPDATE with CGNAT port refresh"
    );
    assert_eq!(
        wm.last_wan_v4(),
        Some(Ipv4Addr::new(100, 64, 1, 2)),
        "must NOT latch new WAN IP before OP_UPDATE succeeds"
    );

    // Retry succeeds -> latches new WAN IP
    ops.hb_ok = true;
    wm.tick(35_000, &mut ops);
    assert_eq!(ops.hb_calls.last(), Some(&(true, true)));
    assert_eq!(wm.last_wan_v4(), Some(Ipv4Addr::new(100, 64, 8, 8)));

    // 3 consecutive heartbeat misses -> automatic DegradedBypass fail-open!
    ops.hb_ok = false;
    wm.tick(65_000, &mut ops);
    assert_eq!(wm.state(), WatchState::Active);
    wm.tick(70_000, &mut ops);
    assert_eq!(wm.state(), WatchState::Active);
    wm.tick(80_000, &mut ops);
    assert_eq!(wm.state(), WatchState::DegradedBypass);
    assert_eq!(ops.entered_bypass, 1);

    // WAN PPPoE IP change + heartbeat recovers -> updates tunnel, sends OP_UPDATE + CGNAT refresh, exits DegradedBypass!
    ops.wan_v4 = Ipv4Addr::new(100, 64, 9, 9);
    ops.hb_ok = true;
    wm.on_net_event(85_000);
    wm.tick(85_500, &mut ops); // still inside 750ms debounce
    assert_eq!(wm.state(), WatchState::DegradedBypass);
    wm.tick(85_800, &mut ops);
    assert_eq!(wm.state(), WatchState::Active);
    assert_eq!(ops.hb_calls.last(), Some(&(true, true)));
    assert_eq!(ops.exited_bypass, 1);
}

#[test]
fn cgnat_watch_heartbeat_clears_stale_port_cycles_fou_and_restores_on_failure() {
    let root = make_temp_root("cgnat_watch_probe");
    let mut cfg = NpuProxyConfig::default();
    cfg.carrier = CarrierMode::Fou;
    cfg.server_v4 = Some("203.0.113.77".to_string());
    cfg.local_udp_port = 51820;
    cfg.psk = "cgnat-secret".to_string();
    let wan = WanInfo {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: None,
        local_v4: Some(Ipv4Addr::new(100, 64, 5, 6)),
        local_v6: None,
    };

    // Seed stale pre-redial CGNAT external port 41111
    let mut rt = RuntimeHeartbeatState::default();
    rt.observed_port = 41111;
    rt.save(&root).unwrap();

    // 1. Redial with `refresh_cgnat_port=true` and `rebind_fou_after=true`:
    //    MUST clear stale 41111, unbind FOU, pass cached_port=None to probe,
    //    rebind FOU, and persist newly observed port 49876!
    let r_ok = OfflineSysrootRunner::new(&root);
    let mut seen_cached = Some(9999u16);
    let rtt = execute_watch_heartbeat_with(
        &root,
        &cfg,
        &wan,
        &r_ok,
        true,
        true,
        true,
        |_c, op, _lip, cached, _to| {
            assert_eq!(op, OP_UPDATE);
            seen_cached = cached;
            Ok(HeartbeatAck {
                rtt_ms: 19,
                observed_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))),
                observed_port: 49876,
                timestamp_sec: unix_now_sec(),
            })
        },
    );
    assert_eq!(rtt, Some(19));
    assert_eq!(seen_cached, None, "stale pre-redial port must NEVER be passed");
    assert_eq!(RuntimeHeartbeatState::load(&root).observed_port, 49876);

    let cmds = r_ok.commands();
    let del_idx = cmds
        .iter()
        .position(|(b, a)| b == "ip" && a == &["fou", "del", "port", "51820"])
        .expect("must unbind FOU before probe");
    let add_idx = cmds
        .iter()
        .rposition(|(b, a)| b == "ip" && a == &["fou", "add", "port", "51820", "ipproto", "4"])
        .expect("must rebind FOU after probe");
    assert!(del_idx < add_idx);

    // 2. If the probe FAILS/times out during redial:
    //    MUST still clear stale 49876 -> 0 AND unconditionally restore `ip fou add`!
    let r_fail = OfflineSysrootRunner::new(&root);
    let rtt_fail = execute_watch_heartbeat_with(
        &root,
        &cfg,
        &wan,
        &r_fail,
        true,
        true,
        true,
        |_c, _op, _lip, cached, _to| {
            assert_eq!(cached, None);
            Err("timeout".to_string())
        },
    );
    assert_eq!(rtt_fail, None);
    assert_eq!(
        RuntimeHeartbeatState::load(&root).observed_port,
        0,
        "stale port must stay cleared when probe fails"
    );
    assert!(
        r_fail
            .commands()
            .iter()
            .any(|(b, a)| b == "ip" && a == &["fou", "add", "port", "51820", "ipproto", "4"]),
        "kernel FOU receive socket MUST be restored even when heartbeat probe fails"
    );

    // 3. Steady-state `refresh_cgnat_port=false`: must NOT cycle FOU socket at all!
    let r_steady = OfflineSysrootRunner::new(&root);
    let _ = execute_watch_heartbeat_with(
        &root,
        &cfg,
        &wan,
        &r_steady,
        false,
        false,
        true,
        |_c, op, _lip, _cached, _to| {
            assert_eq!(op, OP_PING);
            Ok(HeartbeatAck {
                rtt_ms: 15,
                observed_ip: None,
                observed_port: 0,
                timestamp_sec: unix_now_sec(),
            })
        },
    );
    assert!(
        r_steady.commands().is_empty(),
        "steady-state OP_PING must not touch FOU socket"
    );

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sec_udp_carrier_config_mtu_mss_and_uri_roundtrip() {
    assert_eq!(CarrierMode::parse("sec-udp"), Some(CarrierMode::SecUdp));
    assert_eq!(CarrierMode::parse("secudp"), Some(CarrierMode::SecUdp));
    assert_eq!(CarrierMode::parse("SEC_UDP"), Some(CarrierMode::SecUdp));
    assert_eq!(CarrierMode::SecUdp.as_str(), "sec-udp");
    assert_eq!(CarrierMode::SecUdp.wire_code(), 4);
    assert_eq!(CarrierMode::from_wire_code(4), Some(CarrierMode::SecUdp));

    // Existing carriers unchanged
    assert_eq!(CarrierMode::Fou.wire_code(), 1);
    assert_eq!(CarrierMode::Gue.wire_code(), 2);
    assert_eq!(CarrierMode::Ip6Tnl.wire_code(), 3);

    // Outer IPv4: MTU 1432 / MSS 1372; Outer IPv6: MTU 1412 / MSS 1352
    assert_eq!(
        CarrierMode::SecUdp.default_mtu_mss_for_outer(false),
        (DEFAULT_MTU_SEC_UDP_V4, DEFAULT_MSS_SEC_UDP_V4)
    );
    assert_eq!(
        CarrierMode::SecUdp.default_mtu_mss_for_outer(true),
        (DEFAULT_MTU_SEC_UDP_V6, DEFAULT_MSS_SEC_UDP_V6)
    );
    assert_eq!((DEFAULT_MTU_SEC_UDP_V4, DEFAULT_MSS_SEC_UDP_V4), (1432, 1372));
    assert_eq!((DEFAULT_MTU_SEC_UDP_V6, DEFAULT_MSS_SEC_UDP_V6), (1412, 1352));

    let mut cfg = NpuProxyConfig::default();
    cfg.carrier = CarrierMode::SecUdp;
    assert!(validate_for_bringup(&cfg).is_err());

    // IPv4 outer bringup validation requires non-empty PSK (fail-closed)
    cfg.server_v4 = Some("203.0.113.55".to_string());
    cfg.mtu = DEFAULT_MTU_SEC_UDP_V4;
    cfg.mss = DEFAULT_MSS_SEC_UDP_V4;
    assert!(
        validate_for_bringup(&cfg).is_err(),
        "SecUDP with empty PSK MUST fail bringup validation"
    );
    cfg.psk = "phase2-bringup-psk".to_string();
    assert!(validate_for_bringup(&cfg).is_ok());

    // UCI auto-selects IPv6 outer MTU/MSS (1412/1352) when server_v6-only without explicit mtu/mss
    let root = make_temp_root("sec_udp_uci");
    fs::write(
        root.join("etc/config/npu_proxy"),
        "config npu_proxy 'main'\n\
\toption carrier 'sec-udp'\n\
\toption server_v6 '2001:db8:42::1'\n\
\toption udp_port '443'\n\
\toption psk 'phase2-psk-0123456789'\n",
    )
    .unwrap();
    let loaded_v6 = load_config(&root).unwrap();
    assert_eq!(loaded_v6.carrier, CarrierMode::SecUdp);
    assert_eq!(loaded_v6.mtu, 1412);
    assert_eq!(loaded_v6.mss, 1352);
    assert!(validate_for_bringup(&loaded_v6).is_ok());

    // URI roundtrip preserves CarrierMode::SecUdp
    let uri = encode_import_uri(&loaded_v6).unwrap();
    let imported = apply_import_uri(&NpuProxyConfig::default(), &uri).unwrap();
    assert_eq!(imported.carrier, CarrierMode::SecUdp);
    assert_eq!(imported.udp_port, 443);

    // Heartbeat wire codec carries wire_code 4 cleanly
    let now = unix_now_sec();
    let pkt = HeartbeatPacket {
        op: OP_UPDATE,
        carrier: CarrierMode::SecUdp,
        flags: 0,
        tunnel_id: 9,
        data_port: 443,
        timestamp_sec: now,
        nonce: 0x1234_5678_9abc_def0,
        client_ip: Some(IpAddr::V4(Ipv4Addr::new(100, 64, 9, 9))),
    };
    let wire = pkt.encode_signed(b"phase2-psk");
    assert_eq!(wire[6], 4);
    let dec = HeartbeatPacket::decode_verified(&wire, b"phase2-psk", now, ANTI_REPLAY_WINDOW_SEC)
        .unwrap();
    assert_eq!(dec.carrier, CarrierMode::SecUdp);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn sec_udp_hkdf_rfc5869_kat_and_direction_key_separation() {
    // RFC 5869 Test Case 1 (SHA-256)
    let ikm = [0x0bu8; 22];
    let salt: [u8; 13] = [
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
    ];
    let info: [u8; 10] = [0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9];
    let prk = hkdf_sha256_extract(&salt, &ikm);
    let prk_hex: String = prk.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        prk_hex,
        "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    );
    let mut okm = [0u8; 42];
    hkdf_sha256_expand(&prk, &info, &mut okm).unwrap();
    let okm_hex: String = okm.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        okm_hex,
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );

    // Direction-separated SecUDP key derivation invariants
    assert!(derive_sec_udp_keys(b"", 1, 0, 0).is_err());
    assert!(derive_sec_udp_keys(b"secret", 1, 0, 2).is_err());

    let k0 = derive_sec_udp_keys(b"super-secret-psk", 7, 1, 0).unwrap();
    let k0_same = derive_sec_udp_keys(b"super-secret-psk", 7, 1, 0).unwrap();
    let k1 = derive_sec_udp_keys(b"super-secret-psk", 7, 2, 1).unwrap();
    let k_other_tun = derive_sec_udp_keys(b"super-secret-psk", 8, 1, 0).unwrap();

    assert_eq!(k0, k0_same);
    assert_ne!(k0.tx_key, k0.rx_key, "TX and RX GCM keys MUST be distinct");
    assert_ne!(k0.tx_salt, k0.rx_salt, "TX and RX GCM salts MUST be distinct");
    assert_ne!(k0.hdr_mask_key, k0.tx_key);
    assert_ne!(k0.hdr_mask_key, k0.rx_key);
    assert_ne!(k0.spi, 0);
    assert_ne!(k0.tx_key, k1.tx_key, "epoch rotation MUST derive fresh keys");
    assert_ne!(k0.hdr_mask_key, k1.hdr_mask_key);
    assert_ne!(k0.tx_key, k_other_tun.tx_key);

    // Redacted Debug must NEVER leak secret bytes
    let dbg = format!("{k0:?}");
    assert!(dbg.contains("[REDACTED]"));
    let tx_hex: String = k0.tx_key.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!dbg.contains(&tx_hex));
}

#[test]
fn sec_udp_kernel_ctl_programming_rotation_and_clean_fallback() {
    let root = make_temp_root("sec_udp_ctl");
    fs::write(
        root.join("etc/config/firewall"),
        "config zone 'wan'\n\toption name 'wan'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    )
    .unwrap();

    let mut cfg = NpuProxyConfig::default();
    cfg.carrier = CarrierMode::SecUdp;
    cfg.server_v4 = Some("203.0.113.44".to_string());
    cfg.udp_port = 443;
    cfg.local_udp_port = 443;
    cfg.mtu = DEFAULT_MTU_SEC_UDP_V4;
    cfg.mss = DEFAULT_MSS_SEC_UDP_V4;
    cfg.psk = "phase2-live-psk".to_string();
    let wan_v4 = WanInfo {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: None,
        local_v4: Some(Ipv4Addr::new(100, 64, 1, 2)),
        local_v6: None,
    };

    // 1. Kernel debugfs interface ABSENT -> automatic clean fallback to Fou (v4) / Ip6Tnl (v6)
    assert!(!sec_udp_kernel_available(&root));
    assert_eq!(resolve_effective_carrier(&root, &cfg, &wan_v4), CarrierMode::Fou);
    let k0 = derive_sec_udp_keys(cfg.psk.as_bytes(), cfg.tunnel_id, 0, 0).unwrap();
    assert_eq!(program_sec_udp_sa(&root, &cfg, &k0, &wan_v4, true).unwrap(), false);
    assert_eq!(clear_sec_udp_sa(&root).unwrap(), false);

    let r_fb = OfflineSysrootRunner::new(&root);
    setup_tunnel_dev(&root, &cfg, &wan_v4, &r_fb).unwrap();
    assert!(
        r_fb.commands()
            .iter()
            .any(|(b, a)| b == "ip" && a.contains(&"fou".to_string())),
        "absent SecUDP kernel interface must cleanly fall back to FOU"
    );

    // IPv6-only SecUDP falls back to Ip6Tnl when kernel debugfs is absent or direct_avail=0
    // AND both nft ruleset and fw4 zone emit IPv6 proto 4 (NOT UDP)!
    let mut cfg6 = cfg.clone();
    cfg6.server_v4 = None;
    cfg6.server_v6 = Some("2001:db8::44".to_string());
    let wan_v6 = WanInfo {
        v4_dev: None,
        v6_dev: Some("pppoe-wan".to_string()),
        local_v4: None,
        local_v6: Some("240e:3b0::44".parse().unwrap()),
    };
    assert_eq!(resolve_effective_carrier(&root, &cfg6, &wan_v6), CarrierMode::Ip6Tnl);
    let plan6 = crate::clash::build_split_brain_plan(&root, &cfg6, false);
    let nft6_fb = render_nft_ruleset(&root, &cfg6, &plan6);
    assert!(
        nft6_fb.contains("meta l4proto 4") && nft6_fb.contains("ferro-npu-ip6tnl-rx"),
        "IPv6-only SecUDP fallback MUST emit IPv6 proto 4 nft input rule"
    );
    assert!(!nft6_fb.contains("ferro-npu-secudp-rx"));
    apply_fw_zone(&root, &cfg6, &r_fb, false).unwrap();
    let fw6_fb = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(fw6_fb.contains("Allow-NPU-Proxy-IP6TNL-Input"));
    assert!(fw6_fb.contains("option proto '4'"));
    assert!(!fw6_fb.contains("Allow-NPU-Proxy-SecUDP-Input"));

    // 2. Kernel debugfs ctl exists, but status missing OR direct_avail=0 -> STILL falls back!
    let ctl_path = root.join(SEC_UDP_CTL_PATH.trim_start_matches('/'));
    let status_path = root.join(crate::dataplane::SEC_UDP_STATUS_PATH.trim_start_matches('/'));
    fs::create_dir_all(ctl_path.parent().unwrap()).unwrap();
    fs::write(&ctl_path, "").unwrap();
    assert!(
        !sec_udp_kernel_available(&root),
        "ctl without status direct_avail=1 must NOT report available"
    );
    fs::write(
        &status_path,
        "enabled=0 active_kid=0 direct_avail=0 link_ops=0 db_batch_ok=0\n",
    )
    .unwrap();
    assert!(
        !sec_udp_kernel_available(&root),
        "direct_avail=0 must cleanly fall back"
    );
    assert_eq!(resolve_effective_carrier(&root, &cfg, &wan_v4), CarrierMode::Fou);
    assert_eq!(resolve_effective_carrier(&root, &cfg6, &wan_v6), CarrierMode::Ip6Tnl);

    // 3. Kernel debugfs ctl + status direct_avail=1 -> SecUDP active with zx_sec_udp netdev!
    fs::write(
        &status_path,
        "enabled=0 active_kid=0 direct_avail=1 link_ops=1 db_batch_ok=1\n",
    )
    .unwrap();
    assert!(sec_udp_kernel_available(&root));
    assert_eq!(resolve_effective_carrier(&root, &cfg, &wan_v4), CarrierMode::SecUdp);

    let cmd = render_sec_udp_install_cmd(&cfg, &k0, &wan_v4, true).unwrap();
    assert!(cmd.starts_with("install key_id=0 spi=0x"));
    assert!(cmd.contains("local_port=443 remote_port=443 outer=v4 remote_ip=203.0.113.44 dev=npu0 activate=1 local_ip=100.64.1.2"));

    assert_eq!(program_sec_udp_sa(&root, &cfg, &k0, &wan_v4, true).unwrap(), true);
    let written_install = fs::read_to_string(&ctl_path).unwrap();
    assert_eq!(written_install, cmd);

    let k1 = derive_sec_udp_keys(cfg.psk.as_bytes(), cfg.tunnel_id, 1, 1).unwrap();
    assert_eq!(rotate_sec_udp_sa(&root, &cfg, &k1, &wan_v4, Some(0)).unwrap(), true);
    let after_retire = fs::read_to_string(&ctl_path).unwrap();
    assert_eq!(after_retire, "retire key_id=0\n");

    // 4. Full bringup creates `ip link add npu0 type zx_sec_udp` (ZERO `ip fou add`!),
    //    programs ctl, installs SecUDP firewall/nft rules, and clears ctl on teardown.
    save_config(&root, &cfg).unwrap();
    let r_live = OfflineSysrootRunner::new(&root);
    let up_msg = cmd_up_locked_with(&root, &r_live, false).unwrap();
    assert!(up_msg.contains("carrier=sec-udp"));
    let live_cmds = r_live.commands();
    assert!(
        live_cmds.iter().any(|(b, a)| {
            b == "ip"
                && a == &[
                    "link".to_string(),
                    "add".to_string(),
                    "npu0".to_string(),
                    "type".to_string(),
                    "zx_sec_udp".to_string(),
                ]
        }),
        "active SecUDP MUST create `npu0 type zx_sec_udp`"
    );
    assert!(
        !live_cmds
            .iter()
            .any(|(b, a)| b == "ip" && a.first().map(String::as_str) == Some("fou") && a.get(1).map(String::as_str) == Some("add")),
        "active SecUDP MUST NOT register a kernel FOU port (avoids EADDRINUSE & plaintext encap)"
    );
    let ctl_after_up = fs::read_to_string(&ctl_path).unwrap();
    assert!(ctl_after_up.starts_with("install key_id=0 spi=0x"));
    assert!(ctl_after_up.contains("local_ip=100.64.10.2"));

    let fw = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(fw.contains("Allow-NPU-Proxy-SecUDP-Input"));
    assert!(fw.contains("option dest_port '443'"));

    let plan = crate::clash::build_split_brain_plan(&root, &cfg, false);
    let nft = render_nft_ruleset(&root, &cfg, &plan);
    assert!(nft.contains("ferro-npu-secudp-rx"));

    // 5. In-place WAN IP change on `zx_sec_udp` re-programs ctl with new local_ip=
    //    WITHOUT recreating npu0 (zero NETDEV_UNREGISTER)!
    struct SecUdpMockRunner {
        cmds: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    }
    impl crate::sys::CmdRunner for SecUdpMockRunner {
        fn run(
            &self,
            bin: &str,
            args: &[&str],
            _timeout_ms: u64,
        ) -> Result<crate::sys::CmdOutput, String> {
            self.cmds
                .lock()
                .unwrap()
                .push((bin.to_string(), args.iter().map(|s| (*s).to_string()).collect()));
            if bin == "ip" && args == ["-d", "link", "show", "dev", "npu0"] {
                return Ok(crate::sys::CmdOutput {
                    code: 0,
                    stdout: "12: npu0: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1432\n    link/none\n    zx_sec_udp\n"
                        .to_string(),
                    stderr: String::new(),
                });
            }
            if bin == "ip" && args == ["-d", "link", "show", "dev", "eth0"] {
                return Ok(crate::sys::CmdOutput {
                    code: 0,
                    stdout: "2: eth0: <BROADCAST,MULTICAST,UP> mtu 1500\n    link/ether aa:bb:cc:dd:ee:01 brd ff:ff:ff:ff:ff:ff\n"
                        .to_string(),
                    stderr: String::new(),
                });
            }
            if bin == "ip" && args == ["-4", "route", "show", "default", "dev", "eth0"] {
                return Ok(crate::sys::CmdOutput {
                    code: 0,
                    stdout: "default via 198.51.100.1 dev eth0 proto dhcp\n".to_string(),
                    stderr: String::new(),
                });
            }
            if bin == "ip" && args == ["-4", "neigh", "show", "198.51.100.1", "dev", "eth0"] {
                return Ok(crate::sys::CmdOutput {
                    code: 0,
                    stdout: "198.51.100.1 lladdr 00:11:22:33:44:55 REACHABLE\n".to_string(),
                    stderr: String::new(),
                });
            }
            Ok(crate::sys::CmdOutput {
                code: 0,
                stdout: String::new(),
                stderr: String::new(),
            })
        }
    }
    let mock_r = SecUdpMockRunner {
        cmds: std::sync::Mutex::new(Vec::new()),
    };
    let wan_ipoe_new = WanInfo {
        v4_dev: Some("eth0".to_string()),
        v6_dev: None,
        local_v4: Some(Ipv4Addr::new(198, 51, 100, 77)),
        local_v6: None,
    };
    let recreated =
        crate::dataplane::update_tunnel_local_inplace(&root, &cfg, &wan_ipoe_new, &mock_r).unwrap();
    assert!(!recreated, "zx_sec_udp endpoint update must happen in-place");
    let ctl_after_roam = fs::read_to_string(&ctl_path).unwrap();
    assert!(ctl_after_roam.contains("local_ip=198.51.100.77"));
    assert!(
        !ctl_after_roam.contains("dmac=") && !ctl_after_roam.contains("smac="),
        "netdev zx_sec_udp mode must NOT pin static dmac/smac (prevents multi-port/DSA blackhole)"
    );
    assert!(
        !mock_r
            .cmds
            .lock()
            .unwrap()
            .iter()
            .any(|(b, a)| b == "ip" && a.get(1).map(String::as_str) == Some("del")),
        "in-place SecUDP roam must not delete npu0"
    );

    // 6. P1 #3 + P2-3: Dual-stack SecUDP fallback on IPv6-only WAN selects Ip6Tnl,
    //    stamps wire_code=3 (Ip6Tnl) + local_v6 into FNPU heartbeat, and emits IPv6 proto 4 rules!
    let fb_root = make_temp_root("sec_udp_dualstack_v6only_fb");
    fs::write(
        fb_root.join("etc/config/firewall"),
        "config zone 'wan'\n\toption name 'wan'\n",
    )
    .unwrap();
    let mut cfg_dual = cfg.clone();
    cfg_dual.server_v4 = Some("203.0.113.44".to_string());
    cfg_dual.server_v6 = Some("2001:db8::44".to_string());
    let wan_v6_only = WanInfo {
        v4_dev: None,
        v6_dev: Some("pppoe-wan".to_string()),
        local_v4: None,
        local_v6: Some("240e:3b0::77".parse().unwrap()),
    };
    assert_eq!(
        resolve_effective_carrier(&fb_root, &cfg_dual, &wan_v6_only),
        CarrierMode::Ip6Tnl
    );
    let r_dual = OfflineSysrootRunner::new(&fb_root);
    let mut observed_hb_carrier = None;
    let mut observed_hb_lip = None;
    let rtt = crate::execute_watch_heartbeat_with(
        &fb_root,
        &cfg_dual,
        &wan_v6_only,
        &r_dual,
        true,
        true,
        true,
        |hb_cfg, _op, lip, _cached, _to| {
            observed_hb_carrier = Some(hb_cfg.carrier);
            observed_hb_lip = lip;
            Ok(crate::heartbeat::HeartbeatAck {
                rtt_ms: 9,
                observed_ip: lip,
                observed_port: 0,
                timestamp_sec: unix_now_sec(),
            })
        },
    );
    assert_eq!(rtt, Some(9));
    assert_eq!(
        observed_hb_carrier,
        Some(CarrierMode::Ip6Tnl),
        "fallback heartbeat MUST stamp effective carrier Ip6Tnl (wire_code=3), not SecUdp (4)"
    );
    assert_eq!(
        observed_hb_lip,
        Some(IpAddr::V6("240e:3b0::77".parse().unwrap())),
        "dual-stack SecUdp->Ip6Tnl fallback MUST pass local_v6 to heartbeat"
    );
    let plan_dual = crate::clash::build_split_brain_plan(&fb_root, &cfg_dual, false);
    let nft_dual =
        crate::dataplane::render_nft_ruleset_with_wan(&fb_root, &cfg_dual, &wan_v6_only, &plan_dual);
    assert!(nft_dual.contains("meta l4proto 4") && nft_dual.contains("ferro-npu-ip6tnl-rx"));
    crate::dataplane::apply_fw_zone_with_wan(&fb_root, &cfg_dual, &wan_v6_only, &r_dual, false)
        .unwrap();
    let fw_dual = fs::read_to_string(fb_root.join("etc/config/firewall")).unwrap();
    assert!(fw_dual.contains("Allow-NPU-Proxy-IP6TNL-Input"));
    assert!(fw_dual.contains("option proto '4'"));

    // Also verify IPv4 SecUDP -> Fou fallback stamps CarrierMode::Fou (wire_code=1) in heartbeat
    let mut observed_v4_carrier = None;
    let _ = crate::execute_watch_heartbeat_with(
        &fb_root,
        &cfg,
        &wan_v4,
        &r_dual,
        true,
        false,
        true,
        |hb_cfg, _op, _lip, _cached, _to| {
            observed_v4_carrier = Some(hb_cfg.carrier);
            Ok(crate::heartbeat::HeartbeatAck {
                rtt_ms: 7,
                observed_ip: Some(IpAddr::V4(Ipv4Addr::new(100, 64, 1, 2))),
                observed_port: 443,
                timestamp_sec: unix_now_sec(),
            })
        },
    );
    assert_eq!(observed_v4_carrier, Some(CarrierMode::Fou));
    let _ = fs::remove_dir_all(&fb_root);

    // 7. Fail-closed test: if ctl write fails (e.g. ctl is a directory), setup_tunnel_dev
    //    deletes npu0 and returns Err (NEVER leaves an unencrypted device up!).
    cmd_down_locked_with(&root, &r_live).unwrap();
    assert_eq!(fs::read_to_string(&ctl_path).unwrap(), "clear\n");

    let fail_root = make_temp_root("sec_udp_fail_closed");
    let fail_ctl = fail_root.join(SEC_UDP_CTL_PATH.trim_start_matches('/'));
    let fail_status = fail_root.join(crate::dataplane::SEC_UDP_STATUS_PATH.trim_start_matches('/'));
    fs::create_dir_all(&fail_ctl).unwrap(); // directory -> exists() is true, fs::write() fails!
    fs::write(
        &fail_status,
        "enabled=0 active_kid=0 direct_avail=1 link_ops=1 db_batch_ok=1\n",
    )
    .unwrap();
    let r_fail = OfflineSysrootRunner::new(&fail_root);
    assert!(
        setup_tunnel_dev(&fail_root, &cfg, &wan_v4, &r_fail).is_err(),
        "SecUDP SA install failure MUST fail closed"
    );
    assert!(
        r_fail
            .commands()
            .iter()
            .filter(|(b, a)| b == "ip" && a == &["link".to_string(), "del".to_string(), "npu0".to_string()])
            .count()
            >= 2,
        "fail-closed teardown must delete npu0 after failed SA install"
    );

    let _ = fs::remove_dir_all(&fail_root);
    let _ = fs::remove_dir_all(&root);
}

struct MockRunnerWithRules {
    commands: std::sync::Mutex<Vec<(String, Vec<String>)>>,
    outputs: std::sync::Mutex<Vec<(String, crate::sys::CmdOutput)>>,
    fail_on: std::sync::Mutex<Vec<(String, i32, String)>>,
}

impl MockRunnerWithRules {
    fn new() -> Self {
        Self {
            commands: std::sync::Mutex::new(Vec::new()),
            outputs: std::sync::Mutex::new(Vec::new()),
            fail_on: std::sync::Mutex::new(Vec::new()),
        }
    }

    fn set_output(&self, substr: &str, code: i32, stdout: &str, stderr: &str) {
        let mut guard = self.outputs.lock().unwrap();
        guard.retain(|(k, _)| k != substr);
        guard.push((
            substr.to_string(),
            crate::sys::CmdOutput {
                code,
                stdout: stdout.to_string(),
                stderr: stderr.to_string(),
            },
        ));
    }

    fn set_fail(&self, substr: &str, code: i32, stderr: &str) {
        self.fail_on
            .lock()
            .unwrap()
            .push((substr.to_string(), code, stderr.to_string()));
    }

    fn clear_fail(&self, substr: &str) {
        self.fail_on.lock().unwrap().retain(|(k, _, _)| k != substr);
    }

    fn commands(&self) -> Vec<(String, Vec<String>)> {
        self.commands.lock().unwrap().clone()
    }
}

impl crate::sys::CmdRunner for MockRunnerWithRules {
    fn run(&self, bin: &str, args: &[&str], _timeout_ms: u64) -> Result<crate::sys::CmdOutput, String> {
        let full = format!("{bin} {}", args.join(" "));
        self.commands
            .lock()
            .unwrap()
            .push((bin.to_string(), args.iter().map(|s| (*s).to_string()).collect()));
        for (needle, code, err) in self.fail_on.lock().unwrap().iter() {
            if full.contains(needle) {
                return Ok(crate::sys::CmdOutput {
                    code: *code,
                    stdout: String::new(),
                    stderr: err.clone(),
                });
            }
        }
        for (needle, out) in self.outputs.lock().unwrap().iter() {
            if full.contains(needle) {
                return Ok(out.clone());
            }
        }
        Ok(crate::sys::CmdOutput {
            code: 0,
            stdout: String::new(),
            stderr: String::new(),
        })
    }
}

#[test]
fn p1_reload_reconciles_remote_endpoint_and_udp_ports() {
    let root = make_temp_root("reload_endpoint_ports");
    fs::create_dir_all(root.join("etc/npu-proxy")).unwrap();
    fs::write(root.join("etc/npu-proxy/enabled"), "").unwrap();
    fs::write(
        root.join("etc/config/firewall"),
        "config zone 'wan'\n\toption name 'wan'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    )
    .unwrap();

    let mut cfg = NpuProxyConfig::default();
    cfg.carrier = CarrierMode::Fou;
    cfg.server_v4 = Some("203.0.113.99".to_string());
    cfg.local_udp_port = 51900;
    cfg.udp_port = 52000;
    cfg.psk = "reload-psk".to_string();
    save_config(&root, &cfg).unwrap();

    crate::dataplane::TunnelState {
        dev_name: "npu0".to_string(),
        carrier: "fou".to_string(),
        fou_port: Some(51820),
        remote_ip: Some("203.0.113.10".to_string()),
        local_port: Some(51820),
        remote_port: Some(51820),
    }
    .save(&root)
    .unwrap();

    // Live kernel npu0 still points at OLD remote 203.0.113.10 & OLD ports 51820/51820
    // with the SAME local WAN IP 100.64.1.2!
    let r = MockRunnerWithRules::new();
    r.set_output("ip -4 route show default", 0, "default dev pppoe-wan\n", "");
    r.set_output(
        "ip -4 -o addr show dev pppoe-wan",
        0,
        "7: pppoe-wan    inet 100.64.1.2 peer 100.64.0.1/32 scope global pppoe-wan\n",
        "",
    );
    r.set_output(
        "ip -d link show dev npu0",
        0,
        "9: npu0@NONE: <POINTOPOINT,NOARP,UP> mtu 1400\n    ipip remote 203.0.113.10 local 100.64.1.2 ttl 64 encap fou encap-sport 51820 encap-dport 51820 no-encap-csum\n",
        "",
    );

    crate::cmd_reload_locked_with(&root, &r, false).unwrap();
    let cmds = r.commands();
    assert!(cmds.iter().any(|(b, a)| b == "ip"
        && a.contains(&"set".to_string())
        && a.contains(&"203.0.113.99".to_string())
        && a.contains(&"51900".to_string())
        && a.contains(&"52000".to_string())));
    assert!(cmds
        .iter()
        .any(|(b, a)| b == "ip" && a == &["fou", "add", "port", "51900", "ipproto", "4"]));
    assert!(cmds
        .iter()
        .any(|(b, a)| b == "ip" && a == &["fou", "del", "port", "51820"]));

    let fw = fs::read_to_string(root.join("etc/config/firewall")).unwrap();
    assert!(fw.contains("option src_ip '203.0.113.99'"), "{fw}");
    assert!(fw.contains("option dest_port '51900'"), "{fw}");

    // Also verify ip6tnl remote_v6 drift updates in-place with same local_v6
    let mut cfg6 = NpuProxyConfig::default();
    cfg6.carrier = CarrierMode::Ip6Tnl;
    cfg6.server_v6 = Some("2001:db8::99".to_string());
    let wan6 = WanInfo {
        v4_dev: None,
        v6_dev: Some("wan6".to_string()),
        local_v4: None,
        local_v6: Some("240e:3b0::1".parse().unwrap()),
    };
    let r6 = MockRunnerWithRules::new();
    r6.set_output(
        "ip -d link show dev npu0",
        0,
        "9: npu0@NONE: <POINTOPOINT,NOARP,UP> mtu 1420\n    ipip6 remote 2001:db8::1 local 240e:3b0::1 encaplimit none hoplimit 64\n",
        "",
    );
    let rec = crate::dataplane::update_tunnel_local_inplace(&root, &cfg6, &wan6, &r6).unwrap();
    assert!(!rec);
    assert!(r6.commands().iter().any(|(b, a)| b == "ip"
        && a.contains(&"change".to_string())
        && a.contains(&"2001:db8::99".to_string())));

    // Shipped init script calls `/usr/sbin/ferro-npu-proxy reload`
    let init_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../ferro-core/files/etc/init.d/ferro-npu-proxy");
    let init_sh = fs::read_to_string(init_path).unwrap();
    assert!(init_sh.contains("/usr/sbin/ferro-npu-proxy reload"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p1_seeded_failover_resumes_degraded_bypass_and_clears_only_after_dns_restore() {
    let root = make_temp_root("seeded_failover");
    fs::create_dir_all(root.join("etc/npu-proxy")).unwrap();
    fs::write(root.join("etc/npu-proxy/enabled"), "").unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    )
    .unwrap();
    let mut cfg = NpuProxyConfig::default();
    cfg.server_v4 = Some("203.0.113.10".to_string());
    cfg.psk = "psk".to_string();
    save_config(&root, &cfg).unwrap();

    let mut rt = RuntimeHeartbeatState::default();
    rt.failover_active = true;
    rt.failover_reason = "3 misses".to_string();
    rt.save(&root).unwrap();

    let r = MockRunnerWithRules::new();
    r.set_output("ip -4 route show default", 0, "default dev pppoe-wan\n", "");
    r.set_output(
        "ip -4 -o addr show dev pppoe-wan",
        0,
        "7: pppoe-wan inet 100.64.1.2/32 scope global\n",
        "",
    );
    r.set_output(
        "ip -d link show dev npu0",
        0,
        "9: npu0: <POINTOPOINT,UP> mtu 1400\n    ipip remote 203.0.113.10 local 100.64.1.2 encap fou encap-sport 51820 encap-dport 51820\n",
        "",
    );

    // Watcher restart while failover_active=true MUST resume in DegradedBypass!
    let wm = crate::build_seeded_watch_machine(&root, &r);
    assert_eq!(wm.state(), WatchState::DegradedBypass);

    // When exit_degraded_bypass fails (e.g. dnsmasq restart error), WatchMachine MUST remain in
    // DegradedBypass and schedule retry backoff!
    struct FailExitOps;
    impl WatchOps for FailExitOps {
        fn check_wan(&mut self) -> WanProbe {
            WanProbe {
                enabled: true,
                wan_ready: true,
                wan_v4: Some(Ipv4Addr::new(100, 64, 1, 2)),
                wan_v6: None,
                tunnel_present: true,
            }
        }
        fn update_tunnel_endpoint(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn send_heartbeat(&mut self, _: bool, _: bool) -> Option<u64> {
            Some(10)
        }
        fn enter_degraded_bypass(&mut self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn exit_degraded_bypass(&mut self) -> Result<(), String> {
            Err("dnsmasq restart failed".to_string())
        }
        fn sync_clash_if_changed(&mut self) {}
    }
    let mut wm_stay = WatchMachine::new_seeded_with_failover(
        Some(Ipv4Addr::new(100, 64, 1, 2)),
        None,
        true,
        true,
    );
    wm_stay.tick(0, &mut FailExitOps);
    assert_eq!(wm_stay.state(), WatchState::DegradedBypass);
    assert!(wm_stay.next_wait_ms(0) <= 2_000);

    // Verify dnsmasq restart failure in apply_dhcp_dns_state leaves DNS pending and propagates Err
    let r_dns_fail = MockRunnerWithRules::new();
    r_dns_fail.set_fail("/etc/init.d/dnsmasq restart", 1, "bad config");
    let plan = crate::clash::build_split_brain_plan(&root, &cfg, false);
    assert!(crate::dns::apply_dhcp_dns_state(&root, &cfg, &plan, &r_dns_fail).is_err());
    assert!(crate::dns::is_dns_restart_pending(&root));
    assert!(RuntimeHeartbeatState::load(&root).failover_active);

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p1_fou_rebind_failure_is_dataplane_failure_and_same_ip_redial_refreshes_port() {
    let root = make_temp_root("fou_rebind_and_same_ip");
    let mut cfg = NpuProxyConfig::default();
    cfg.carrier = CarrierMode::Fou;
    cfg.server_v4 = Some("203.0.113.77".to_string());
    cfg.local_udp_port = 51820;
    cfg.psk = "fou-rebind-secret".to_string();
    let wan = WanInfo {
        v4_dev: Some("pppoe-wan".to_string()),
        v6_dev: None,
        local_v4: Some(Ipv4Addr::new(100, 64, 5, 6)),
        local_v6: None,
    };

    // 1. FOU rebind fails during CGNAT heartbeat cycle -> probe ACK must NOT mark healthy!
    let r_fail = MockRunnerWithRules::new();
    r_fail.set_fail("ip fou add", 1, "EADDRINUSE");
    let rtt = execute_watch_heartbeat_with(
        &root,
        &cfg,
        &wan,
        &r_fail,
        true,
        true,
        true,
        |_c, _op, _lip, _cached, _to| {
            Ok(HeartbeatAck {
                rtt_ms: 11,
                observed_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))),
                observed_port: 49999,
                timestamp_sec: unix_now_sec(),
            })
        },
    );
    assert_eq!(rtt, None, "FOU rebind failure must NOT mark heartbeat healthy");
    assert_eq!(RuntimeHeartbeatState::load(&root).last_ok_ts, 0);
    assert_eq!(
        r_fail
            .commands()
            .iter()
            .filter(|(b, a)| b == "ip" && a.first().map(String::as_str) == Some("fou") && a.get(1).map(String::as_str) == Some("add"))
            .count(),
        2,
        "rebind failure must attempt retry"
    );

    // Next tick retries rebind via pending flag even when refresh_cgnat_port=false; once fixed it recovers!
    r_fail.clear_fail("ip fou add");
    let rtt_ok = execute_watch_heartbeat_with(
        &root,
        &cfg,
        &wan,
        &r_fail,
        true,
        false,
        true,
        |_c, _op, _lip, _cached, _to| {
            Ok(HeartbeatAck {
                rtt_ms: 12,
                observed_ip: Some(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 22))),
                observed_port: 50001,
                timestamp_sec: unix_now_sec(),
            })
        },
    );
    assert_eq!(rtt_ok, Some(12));
    assert_eq!(RuntimeHeartbeatState::load(&root).observed_port, 50001);

    // 2. Same-IP PPPoE redial: on_net_event AND wan_session_tag change both refresh CGNAT port!
    struct SameIpOps {
        wan_v4: Ipv4Addr,
        session_tag: String,
        hb_ok: bool,
        hb_calls: Vec<(bool, bool)>,
    }
    impl WatchOps for SameIpOps {
        fn check_wan(&mut self) -> WanProbe {
            WanProbe {
                enabled: true,
                wan_ready: true,
                wan_v4: Some(self.wan_v4),
                wan_v6: None,
                tunnel_present: true,
            }
        }
        fn update_tunnel_endpoint(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn send_heartbeat(&mut self, force: bool, refresh: bool) -> Option<u64> {
            self.hb_calls.push((force, refresh));
            self.hb_ok.then_some(10)
        }
        fn enter_degraded_bypass(&mut self, _: &str) -> Result<(), String> {
            Ok(())
        }
        fn exit_degraded_bypass(&mut self) -> Result<(), String> {
            Ok(())
        }
        fn sync_clash_if_changed(&mut self) {}
        fn wan_session_tag(&mut self) -> Option<String> {
            Some(self.session_tag.clone())
        }
    }

    let same_ip = Ipv4Addr::new(100, 64, 5, 6);
    let mut ops = SameIpOps {
        wan_v4: same_ip,
        session_tag: "pppoe-wan#14|-".to_string(),
        hb_ok: true,
        hb_calls: Vec::new(),
    };
    let mut wm = WatchMachine::new_seeded(Some(same_ip), None, true);
    wm.tick(0, &mut ops);
    assert_eq!(ops.hb_calls, vec![(false, false)]);

    // Hotplug redial with SAME IP -> refresh=true, persists across timer retry when first attempt fails!
    ops.hb_ok = false;
    wm.on_net_event(10_000);
    wm.tick(10_800, &mut ops);
    assert_eq!(ops.hb_calls.last(), Some(&(true, true)));
    ops.hb_ok = true;
    wm.tick(13_000, &mut ops);
    assert_eq!(ops.hb_calls.last(), Some(&(true, true)));

    // Quiet same-IP PPPoE redial without hotplug (ifindex 14 -> 15) -> ALSO refreshes CGNAT port!
    ops.session_tag = "pppoe-wan#15|-".to_string();
    wm.tick(40_000, &mut ops);
    assert_eq!(ops.hb_calls.last(), Some(&(true, true)));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn p1_p2_clash_sync_dnsmasq_restart_ipv6_vps_dns_cdn_overlap_and_direct_nftset() {
    // 1. Reject IPv6 vps_dns
    let mut cfg = NpuProxyConfig::default();
    cfg.vps_dns = "2001:4860:4860::8888".to_string();
    let v6_err = validate_config(&cfg).unwrap_err();
    assert!(v6_err.contains("IPv6"), "{v6_err}");
    cfg.vps_dns = "10.251.0.1".to_string();
    assert!(validate_config(&cfg).is_ok());

    let root = make_temp_root("clash_direct_and_cdn");
    fs::create_dir_all(root.join("etc/npu-proxy")).unwrap();
    fs::create_dir_all(root.join("etc/ipsec-gw/dnsmasq.d")).unwrap();
    fs::write(root.join("etc/npu-proxy/enabled"), "").unwrap();
    fs::write(
        root.join("etc/config/dhcp"),
        "config dnsmasq\n\toption noresolv '0'\n\tlist server '223.5.5.5'\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"),
        "server=/baidu.com/223.5.5.5\n\
         server=/openai.com/223.5.5.5\n\
         server=/api.openai.com/223.5.5.5\n\
         server=/fastly.net/223.5.5.5\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/mihomo/config.yaml"),
        "rules:\n\
         \x20 - DOMAIN-SUFFIX,openai.com,NPU-VPS\n\
         \x20 - DOMAIN-SUFFIX,fastly.net,Airport-JP\n\
         \x20 - DOMAIN-SUFFIX,steamserver.net,DIRECT\n\
         \x20 - MATCH,NPU-VPS\n",
    )
    .unwrap();
    save_config(&root, &cfg).unwrap();

    // Conflict check catches /etc/ipsec-gw/dns.pre.json
    fs::write(root.join("etc/ipsec-gw/dns.pre.json"), "{}").unwrap();
    assert!(crate::check_ipsec_gw_conflict(&root).unwrap_err().starts_with("CONFLICT:"));
    fs::remove_file(root.join("etc/ipsec-gw/dns.pre.json")).unwrap();

    // 2. Clash hot-sync: restarts dnsmasq (NEVER reload), checks exit code, and skips restart when unchanged!
    let r_fail = MockRunnerWithRules::new();
    r_fail.set_fail("/etc/init.d/dnsmasq restart", 1, "syntax error");
    assert!(cmd_sync_clash_locked_with(&root, &r_fail, false).is_err());
    assert!(crate::dns::is_dns_restart_pending(&root));
    assert!(!r_fail.commands().iter().any(|(_, a)| a.contains(&"reload".to_string())));

    // Retry with succeeding dnsmasq restart recovers pending restart cleanly
    let r_ok = MockRunnerWithRules::new();
    cmd_sync_clash_locked_with(&root, &r_ok, false).unwrap();
    assert!(!crate::dns::is_dns_restart_pending(&root));
    assert!(r_ok
        .commands()
        .iter()
        .any(|(b, a)| b == "/etc/init.d/dnsmasq" && a == &["restart"]));

    // Unchanged Clash config on next sync does ZERO dnsmasq restarts!
    let r_noop = MockRunnerWithRules::new();
    cmd_sync_clash_locked_with(&root, &r_noop, false).unwrap();
    assert!(!r_noop.commands().iter().any(|(b, _)| b.contains("dnsmasq")));

    // 3. P2: Domestic CDN overlap filtered from 10-cn-domains.conf AND DIRECT domain populates @direct_dyn_v4
    let cn_out = fs::read_to_string(root.join("etc/npu-proxy/dnsmasq.d/10-cn-domains.conf")).unwrap();
    assert!(cn_out.contains("server=/baidu.com/223.5.5.5"));
    assert!(!cn_out.contains("server=/openai.com/"));
    assert!(!cn_out.contains("server=/api.openai.com/"));
    assert!(!cn_out.contains("server=/fastly.net/"));

    let split_out = fs::read_to_string(root.join("etc/npu-proxy/dnsmasq.d/20-npu-split-brain.conf")).unwrap();
    assert!(split_out.contains("server=/steamserver.net/223.5.5.5\n"));
    assert!(split_out.contains("nftset=/steamserver.net/4#inet#ferro_npu_proxy#direct_dyn_v4\n"));

    let plan = crate::clash::build_split_brain_plan(&root, &cfg, false);
    let nft = render_nft_ruleset(&root, &cfg, &plan);
    assert!(nft.contains("set direct_dyn_v4 {"));
    let dyn_direct_pos = nft.find("ip daddr @direct_dyn_v4").unwrap();
    let default_pos = nft.find("ferro-npu:vps-default").unwrap();
    assert!(dyn_direct_pos < default_pos);

    let nft_inc = render_nft_incremental_update(&root, &cfg, &plan);
    assert!(!nft_inc.contains("flush set inet ferro_npu_proxy direct_dyn_v4"));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn pr23_npu_proxy_multi_ip_cn_dns_uci_dnsmasq_failopen_and_validation() {
    let root = make_temp_root("pr23_npu_cndns");
    fs::create_dir_all(root.join("etc/config")).unwrap();
    fs::create_dir_all(root.join("etc/ipsec-gw/dnsmasq.d")).unwrap();
    fs::create_dir_all(root.join("etc/mihomo")).unwrap();

    // 1. Comma/space scalar UCI & list UCI both load into Vec<String>
    fs::write(
        root.join("etc/config/npu_proxy"),
        "config npu_proxy 'main'\n\
         \toption carrier 'fou'\n\
         \toption server_v4 '203.0.113.20'\n\
         \toption cn_dns '223.5.5.5, 119.29.29.29 2400:3200::1'\n",
    )
    .unwrap();
    let cfg = load_config(&root).unwrap();
    assert_eq!(
        cfg.cn_dns,
        vec![
            "223.5.5.5".to_string(),
            "119.29.29.29".to_string(),
            "2400:3200::1".to_string(),
        ]
    );
    assert!(validate_config(&cfg).is_ok());

    fs::write(
        root.join("etc/config/npu_proxy"),
        "config npu_proxy 'main'\n\
         \tlist cn_dns '223.5.5.5'\n\
         \tlist cn_dns '119.29.29.29,2400:3200::1'\n",
    )
    .unwrap();
    assert_eq!(load_config(&root).unwrap().cn_dns, cfg.cn_dns);

    // 2. Reject empty, >8, unspecified 0.0.0.0, and injection entries
    let mut bad = cfg.clone();
    bad.cn_dns = Vec::new();
    assert!(validate_config(&bad).is_err());
    bad.cn_dns = (1..=9).map(|i| format!("223.5.5.{i}")).collect();
    assert!(validate_config(&bad).is_err());
    bad.cn_dns = vec!["0.0.0.0".to_string()];
    assert!(validate_config(&bad).is_err());
    bad.cn_dns = vec!["223.5.5.5\ndhcp-script=/tmp/x".to_string()];
    assert!(validate_config(&bad).is_err());

    // 3. Split-brain drop-ins emit server=/ for EVERY cn_dns entry
    fs::write(
        root.join("etc/ipsec-gw/dnsmasq.d/10-cn-domains.conf"),
        "server=/baidu.com/223.5.5.5\n",
    )
    .unwrap();
    fs::write(
        root.join("etc/mihomo/config.yaml"),
        "rules:\n  - DOMAIN-SUFFIX,steamserver.net,DIRECT\n  - MATCH,NPU-VPS\n",
    )
    .unwrap();
    let plan = crate::clash::build_split_brain_plan(&root, &cfg, false);
    crate::dns::write_split_brain_dns_files(&root, &cfg, &plan).unwrap();

    let cn_conf = fs::read_to_string(root.join("etc/npu-proxy/dnsmasq.d/10-cn-domains.conf")).unwrap();
    for expected in [
        "server=/cn/223.5.5.5\n",
        "server=/cn/119.29.29.29\n",
        "server=/cn/2400:3200::1\n",
        "server=/baidu.com/223.5.5.5\n",
        "server=/baidu.com/119.29.29.29\n",
        "server=/baidu.com/2400:3200::1\n",
    ] {
        assert!(cn_conf.contains(expected), "missing {expected} in:\n{cn_conf}");
    }
    let sb_conf = fs::read_to_string(root.join("etc/npu-proxy/dnsmasq.d/20-npu-split-brain.conf")).unwrap();
    assert!(sb_conf.contains("server=/steamserver.net/223.5.5.5\n"));
    assert!(sb_conf.contains("server=/steamserver.net/119.29.29.29\n"));
    assert!(sb_conf.contains("server=/steamserver.net/2400:3200::1\n"));

    // 4. Fail-open writes all cn_dns entries to dhcp.@dnsmasq[0].server
    fs::write(root.join("etc/config/dhcp"), "config dnsmasq\n\toption noresolv '1'\n").unwrap();
    let runner = MockRunnerWithRules::new();
    crate::dns::apply_failopen_dns_state(&root, &cfg, &runner).unwrap();
    let dhcp = ferro_common::uci::UciPackage::load(&root, "dhcp").unwrap();
    assert_eq!(dhcp.get("@dnsmasq[0]", "noresolv"), Some("0"));
    assert_eq!(
        dhcp.get_list("@dnsmasq[0]", "server"),
        vec!["223.5.5.5", "119.29.29.29", "2400:3200::1"]
    );

    // 5. Status JSON serializes space-separated cn_dns
    save_config(&root, &cfg).unwrap();
    let st = crate::status::status_json_with(&root, &runner).unwrap();
    assert_eq!(
        st.get_str("cn_dns"),
        Some("223.5.5.5 119.29.29.29 2400:3200::1")
    );

    let _ = fs::remove_dir_all(&root);
}
