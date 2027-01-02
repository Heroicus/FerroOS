// SPDX-License-Identifier: GPL-2.0-only
//! Live status, ZX279133 NPU ZCAM hardware offload telemetry, runtime heartbeat state,
//! and unified failover alerts for `ferro-npu-proxy`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ferro_common::atomic_io;
use ferro_common::json::JsonValue;

use crate::clash::build_split_brain_plan;
use crate::config::{load_config, NpuProxyConfig};
use crate::heartbeat::unix_now_sec;
use crate::sys::{resolve_root, CmdRunner};

pub const ENABLED_FLAG: &str = "/etc/npu-proxy/enabled";
pub const RUNTIME_STATE_JSON: &str = "/var/run/ferro/npu-proxy-rt.json";
pub const NPU_FLOW_DBG_PATH: &str = "/sys/kernel/debug/zx279133-flows-19000000.ethernet";
pub const NPU_SUMMARY_PATH: &str = "/sys/devices/platform/19000000.ethernet/offload_summary";
pub const NPU_SUMMARY_SOC_PATH: &str = "/sys/devices/platform/soc/19000000.ethernet/offload_summary";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NpuHwTunnelStats {
    pub zcam_ready: bool,
    pub zcam_total_used: u64,
    pub zcam_capacity: u64,
    pub hw_tunnel_flows: u64,
    pub hw_tunnel_packets: u64,
    pub hw_tunnel_bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeHeartbeatState {
    pub last_ok_ts: u64,
    pub last_rtt_ms: Option<u64>,
    pub observed_ip: String,
    pub observed_port: u16,
    pub failover_active: bool,
    pub failover_reason: String,
    pub clash_vps_domains: u64,
    pub clash_airport_domains: u64,
    pub clash_direct_domains: u64,
    pub clash_api_synced: bool,
}

impl RuntimeHeartbeatState {
    pub fn load(root: &Path) -> Self {
        let Ok(raw) = fs::read_to_string(resolve_root(root, RUNTIME_STATE_JSON)) else {
            return Self::default();
        };
        let Ok(val) = JsonValue::parse(&raw) else {
            return Self::default();
        };
        Self {
            last_ok_ts: val.get_u64("last_ok_ts").unwrap_or(0),
            last_rtt_ms: val.get_u64("last_rtt_ms"),
            observed_ip: val.get_str("observed_ip").unwrap_or("").to_string(),
            observed_port: val.get_u64("observed_port").unwrap_or(0) as u16,
            failover_active: val.get_bool("failover_active").unwrap_or(false),
            failover_reason: val.get_str("failover_reason").unwrap_or("").to_string(),
            clash_vps_domains: val.get_u64("clash_vps_domains").unwrap_or(0),
            clash_airport_domains: val.get_u64("clash_airport_domains").unwrap_or(0),
            clash_direct_domains: val.get_u64("clash_direct_domains").unwrap_or(0),
            clash_api_synced: val.get_bool("clash_api_synced").unwrap_or(false),
        }
    }

    pub fn save(&self, root: &Path) -> Result<(), String> {
        let mut pairs = vec![
            ("last_ok_ts".to_string(), JsonValue::Uint(self.last_ok_ts)),
            (
                "observed_ip".to_string(),
                JsonValue::Str(self.observed_ip.clone()),
            ),
            (
                "observed_port".to_string(),
                JsonValue::Uint(self.observed_port as u64),
            ),
            (
                "failover_active".to_string(),
                JsonValue::Bool(self.failover_active),
            ),
            (
                "failover_reason".to_string(),
                JsonValue::Str(self.failover_reason.clone()),
            ),
            (
                "clash_vps_domains".to_string(),
                JsonValue::Uint(self.clash_vps_domains),
            ),
            (
                "clash_airport_domains".to_string(),
                JsonValue::Uint(self.clash_airport_domains),
            ),
            (
                "clash_direct_domains".to_string(),
                JsonValue::Uint(self.clash_direct_domains),
            ),
            (
                "clash_api_synced".to_string(),
                JsonValue::Bool(self.clash_api_synced),
            ),
        ];
        if let Some(rtt) = self.last_rtt_ms {
            pairs.push(("last_rtt_ms".to_string(), JsonValue::Uint(rtt)));
        }
        let path = resolve_root(root, RUNTIME_STATE_JSON);
        atomic_io::write_atomic_str(
            &path,
            &(JsonValue::Object(pairs).to_json_string() + "\n"),
            0o600,
        )
        .map_err(|e| format!("failed saving {}: {e}", path.display()))
    }
}

/// Parse ZX279133 `offload_summary` (`ready=1 zcam_used=42 zcam_capacity=5120`) and
/// `zx279133-flows-*` debugfs lines (`tun4in6 1`/`tun4in6 2`/`tun_udp 1`/`fou 1` + `pkts`/`bytes`).
pub fn parse_npu_hw_tunnel_stats(summary_text: &str, flows_text: &str) -> NpuHwTunnelStats {
    let mut st = NpuHwTunnelStats::default();
    for tok in summary_text.split_ascii_whitespace() {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "ready" => st.zcam_ready = v == "1",
                "zcam_used" => st.zcam_total_used = v.parse::<u64>().unwrap_or(0),
                "zcam_capacity" => st.zcam_capacity = v.parse::<u64>().unwrap_or(0),
                _ => {}
            }
        }
    }

    let mut seen_stats: BTreeSet<u64> = BTreeSet::new();
    for line in flows_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.contains("refused") {
            continue;
        }
        let toks: Vec<&str> = trimmed.split_ascii_whitespace().collect();
        let mut is_tunnel = false;
        let mut stat_id: Option<u64> = None;
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        for w in toks.windows(2) {
            match w[0] {
                "tun4in6" | "tun_udp" | "fou" | "gue" => {
                    if w[1].parse::<u64>().is_ok_and(|n| n > 0) {
                        is_tunnel = true;
                    }
                }
                "stat" => {
                    stat_id = w[1].parse::<u64>().ok();
                }
                "pkts" | "packets" => {
                    pkts = w[1].parse::<u64>().unwrap_or(0);
                }
                "bytes" => {
                    bytes = w[1].parse::<u64>().unwrap_or(0);
                }
                _ => {}
            }
        }
        if is_tunnel {
            st.hw_tunnel_flows += 1;
            // Multiple flows sharing one `zx279133_stat_group` (`stat <id>`) print the same
            // hardware counter totals; accumulate once per unique `stat <id>` (always count
            // lines without a `stat` token).
            if stat_id.map_or(true, |id| seen_stats.insert(id)) {
                st.hw_tunnel_packets = st.hw_tunnel_packets.saturating_add(pkts);
                st.hw_tunnel_bytes = st.hw_tunnel_bytes.saturating_add(bytes);
            }
        }
    }
    st
}

/// Parse nftables counters from `nft -t list table inet ferro_npu_proxy`.
pub fn parse_nft_counters(text: &str) -> (u64, u64, u64) {
    let mut vps_pkts = 0u64;
    let mut vps_bytes = 0u64;
    let mut direct_pkts = 0u64;
    for line in text.lines() {
        let is_vps = line.contains("ferro-npu:vps-");
        let is_direct = line.contains("ferro-npu:cn-direct") || line.contains("ferro-npu:direct-");
        if !is_vps && !is_direct {
            continue;
        }
        let toks: Vec<&str> = line.split_ascii_whitespace().collect();
        let mut pkts = 0u64;
        let mut bytes = 0u64;
        for w in toks.windows(2) {
            if w[0] == "packets" {
                pkts = w[1].parse::<u64>().unwrap_or(0);
            } else if w[0] == "bytes" {
                bytes = w[1].parse::<u64>().unwrap_or(0);
            }
        }
        if is_vps {
            vps_pkts = vps_pkts.saturating_add(pkts);
            vps_bytes = vps_bytes.saturating_add(bytes);
        } else if is_direct {
            direct_pkts = direct_pkts.saturating_add(pkts);
        }
    }
    (vps_pkts, vps_bytes, direct_pkts)
}

/// Read live Linux `/sys/class/net/<dev>/statistics/{rx,tx}_{packets,bytes}` (zero-fork).
fn read_netdev_counters(root: &Path, dev: &str) -> (bool, u64, u64, u64, u64) {
    let base = resolve_root(root, &format!("/sys/class/net/{dev}"));
    if !base.exists() {
        return (false, 0, 0, 0, 0);
    }
    let read_u64 = |name: &str| {
        fs::read_to_string(base.join("statistics").join(name))
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(0)
    };
    let oper = fs::read_to_string(base.join("operstate")).unwrap_or_default();
    let flags_up = fs::read_to_string(base.join("flags"))
        .ok()
        .and_then(|s| u32::from_str_radix(s.trim().trim_start_matches("0x"), 16).ok())
        .is_some_and(|f| (f & 1) != 0);
    let up = flags_up || matches!(oper.trim(), "up" | "unknown");
    (
        up,
        read_u64("rx_packets"),
        read_u64("tx_packets"),
        read_u64("rx_bytes"),
        read_u64("tx_bytes"),
    )
}

pub fn collect_hw_stats(root: &Path) -> NpuHwTunnelStats {
    let summary = fs::read_to_string(resolve_root(root, NPU_SUMMARY_PATH))
        .or_else(|_| fs::read_to_string(resolve_root(root, NPU_SUMMARY_SOC_PATH)))
        .unwrap_or_default();
    let flows = fs::read_to_string(resolve_root(root, NPU_FLOW_DBG_PATH)).unwrap_or_default();
    parse_npu_hw_tunnel_stats(&summary, &flows)
}

/// Collect complete JSON status payload (never echoes plaintext PSK!).
pub fn status_json_with(root: &Path, runner: &dyn CmdRunner) -> Result<JsonValue, String> {
    let cfg = load_config(root).unwrap_or_default();
    let enabled = resolve_root(root, ENABLED_FLAG).exists() || cfg.enabled;
    let (dev_up, rx_pkts, tx_pkts, rx_bytes, tx_bytes) = read_netdev_counters(root, &cfg.dev_name);
    let hw = collect_hw_stats(root);
    let rt = RuntimeHeartbeatState::load(root);

    let nft_out = runner
        .run("nft", &["-t", "list", "table", "inet", "ferro_npu_proxy"], 3_000)
        .ok()
        .filter(|o| o.code == 0)
        .map(|o| o.stdout)
        .unwrap_or_default();
    let (routed_pkts, routed_bytes, direct_pkts) = parse_nft_counters(&nft_out);

    let plan = build_split_brain_plan(root, &cfg, false);
    let vps_doms = if rt.clash_vps_domains > 0 {
        rt.clash_vps_domains
    } else {
        plan.vps_domains.len() as u64
    };
    let airport_doms = if rt.clash_airport_domains > 0 {
        rt.clash_airport_domains
    } else {
        plan.airport_domains.len() as u64
    };
    let direct_doms = if rt.clash_direct_domains > 0 {
        rt.clash_direct_domains
    } else {
        plan.direct_domains.len() as u64
    };

    let tproxy_coexist = resolve_root(root, "/var/run/ferro-tproxy-owner").exists();
    let tunnel_up = enabled && dev_up && !rt.failover_active;
    // Report genuine ZCAM hardware-offloaded bytes only (never inflate with CPU netdev bytes!).
    let total_hw_bytes = hw.hw_tunnel_bytes;

    Ok(JsonValue::Object(vec![
        ("installed".to_string(), JsonValue::Bool(true)),
        ("enabled".to_string(), JsonValue::Bool(enabled)),
        ("tunnel_up".to_string(), JsonValue::Bool(tunnel_up)),
        ("name".to_string(), JsonValue::Str(cfg.name.clone())),
        (
            "carrier".to_string(),
            JsonValue::Str(cfg.carrier.as_str().to_string()),
        ),
        (
            "server_v4".to_string(),
            JsonValue::Str(cfg.server_v4.clone().unwrap_or_default()),
        ),
        (
            "server_v6".to_string(),
            JsonValue::Str(cfg.server_v6.clone().unwrap_or_default()),
        ),
        ("udp_port".to_string(), JsonValue::Uint(cfg.udp_port as u64)),
        (
            "local_udp_port".to_string(),
            JsonValue::Uint(cfg.local_udp_port as u64),
        ),
        (
            "ctrl_port".to_string(),
            JsonValue::Uint(cfg.ctrl_port as u64),
        ),
        ("has_psk".to_string(), JsonValue::Bool(!cfg.psk.is_empty())),
        ("tunnel_id".to_string(), JsonValue::Uint(cfg.tunnel_id as u64)),
        ("tunnel_v4".to_string(), JsonValue::Str(cfg.tunnel_v4.clone())),
        ("dev_name".to_string(), JsonValue::Str(cfg.dev_name.clone())),
        (
            "fwmark".to_string(),
            JsonValue::Str(format!("0x{:04x}", cfg.fwmark)),
        ),
        (
            "route_table".to_string(),
            JsonValue::Uint(cfg.route_table as u64),
        ),
        ("mtu".to_string(), JsonValue::Uint(cfg.mtu as u64)),
        ("mss".to_string(), JsonValue::Uint(cfg.mss as u64)),
        (
            "route_mode".to_string(),
            JsonValue::Str(cfg.route_mode.clone()),
        ),
        (
            "clash_split_brain".to_string(),
            JsonValue::Bool(cfg.clash_split_brain),
        ),
        (
            "clash_vps_group".to_string(),
            JsonValue::Str(cfg.clash_vps_group.clone()),
        ),
        (
            "clash_api_url".to_string(),
            JsonValue::Str(cfg.clash_api_url.clone()),
        ),
        (
            "mihomo_dns_port".to_string(),
            JsonValue::Uint(cfg.mihomo_dns_port as u64),
        ),
        ("cn_dns".to_string(), JsonValue::Str(cfg.cn_dns.join(" "))),
        ("vps_dns".to_string(), JsonValue::Str(cfg.vps_dns.clone())),
        (
            "force_overseas_ipv4".to_string(),
            JsonValue::Bool(cfg.force_overseas_ipv4),
        ),
        ("block_dot".to_string(), JsonValue::Bool(cfg.block_dot)),
        (
            "fallback_mode".to_string(),
            JsonValue::Str(cfg.fallback_mode.clone()),
        ),
        ("zcam_ready".to_string(), JsonValue::Bool(hw.zcam_ready)),
        (
            "zcam_total_used".to_string(),
            JsonValue::Uint(hw.zcam_total_used),
        ),
        (
            "zcam_capacity".to_string(),
            JsonValue::Uint(hw.zcam_capacity),
        ),
        (
            "hw_flows".to_string(),
            JsonValue::Uint(hw.hw_tunnel_flows),
        ),
        (
            "hw_packets".to_string(),
            JsonValue::Uint(hw.hw_tunnel_packets),
        ),
        ("hw_bytes".to_string(), JsonValue::Uint(total_hw_bytes)),
        ("rx_packets".to_string(), JsonValue::Uint(rx_pkts)),
        ("tx_packets".to_string(), JsonValue::Uint(tx_pkts)),
        ("rx_bytes".to_string(), JsonValue::Uint(rx_bytes)),
        ("tx_bytes".to_string(), JsonValue::Uint(tx_bytes)),
        ("routed_packets".to_string(), JsonValue::Uint(routed_pkts)),
        ("routed_bytes".to_string(), JsonValue::Uint(routed_bytes)),
        ("direct_packets".to_string(), JsonValue::Uint(direct_pkts)),
        ("clash_vps_domains".to_string(), JsonValue::Uint(vps_doms)),
        (
            "clash_airport_domains".to_string(),
            JsonValue::Uint(airport_doms),
        ),
        (
            "clash_direct_domains".to_string(),
            JsonValue::Uint(direct_doms),
        ),
        (
            "clash_api_synced".to_string(),
            JsonValue::Bool(rt.clash_api_synced),
        ),
        (
            "tproxy_coexist".to_string(),
            JsonValue::Bool(tproxy_coexist),
        ),
        ("heartbeat_last_ok_ts".to_string(), JsonValue::Uint(rt.last_ok_ts)),
        (
            "heartbeat_rtt_ms".to_string(),
            match rt.last_rtt_ms {
                Some(ms) => JsonValue::Uint(ms),
                None => JsonValue::Null,
            },
        ),
        (
            "observed_ip".to_string(),
            JsonValue::Str(rt.observed_ip),
        ),
        (
            "observed_port".to_string(),
            JsonValue::Uint(rt.observed_port as u64),
        ),
        (
            "failover_active".to_string(),
            JsonValue::Bool(rt.failover_active),
        ),
        (
            "failover_reason".to_string(),
            JsonValue::Str(rt.failover_reason),
        ),
    ]))
}

/// Build an optional unified `network_alerts` JSON entry if `ferro-npu-proxy` is in failover.
pub fn collect_alert_json(root: &Path) -> Option<JsonValue> {
    if !resolve_root(root, ENABLED_FLAG).exists() {
        return None;
    }
    let rt = RuntimeHeartbeatState::load(root);
    if !rt.failover_active {
        return None;
    }
    let ts = if rt.last_ok_ts > 0 {
        rt.last_ok_ts
    } else {
        unix_now_sec()
    };
    Some(JsonValue::Object(vec![
        (
            "id".to_string(),
            JsonValue::Str(format!("npu-proxy-failover-{ts}")),
        ),
        ("source".to_string(), JsonValue::Str("npu_proxy".to_string())),
        ("severity".to_string(), JsonValue::Str("warn".to_string())),
        ("state".to_string(), JsonValue::Str("degraded".to_string())),
        (
            "title".to_string(),
            JsonValue::Str("NPU 硬件隧道故障旁路中".to_string()),
        ),
        (
            "message".to_string(),
            JsonValue::Str(if rt.failover_reason.is_empty() {
                "VPS 心跳超时，已自动撤回隧道劫持改走直连，隧道恢复后将自动接管。".to_string()
            } else {
                rt.failover_reason
            }),
        ),
        (
            "action_label".to_string(),
            JsonValue::Str("查看 NPU 隧道".to_string()),
        ),
        (
            "action_route".to_string(),
            JsonValue::Str("#security/npu-proxy".to_string()),
        ),
        ("can_retry".to_string(), JsonValue::Bool(true)),
        ("since_ts".to_string(), JsonValue::Uint(ts)),
    ]))
}

pub fn format_status_text(cfg: &NpuProxyConfig, status: &JsonValue) -> String {
    let up = status.get_bool("tunnel_up").unwrap_or(false);
    let hw_flows = status.get_u64("hw_flows").unwrap_or(0);
    let hw_bytes = status.get_u64("hw_bytes").unwrap_or(0);
    format!(
        "ferro-npu-proxy: {} | carrier={} dev={} fwmark=0x{:04x} hw_flows={} hw_bytes={}\n",
        if up { "UP" } else { "DOWN" },
        cfg.carrier.as_str(),
        cfg.dev_name,
        cfg.fwmark,
        hw_flows,
        hw_bytes
    )
}
