// SPDX-License-Identifier: GPL-2.0-only
//! FerroOS 3-Second Full-Link Smart Network Doctor & Transactional One-Click Auto-Fix Engine
//! (`GET/POST /api/ops/doctor`, `POST /api/ops/doctor/fix`).
//!
//! Zero external crates, strictly bounded timeouts (total <= 3s, zero hanging forks),
//! pure/injectable [`DoctorOps`] trait for deterministic offline unit tests, and
//! transactional one-click fixes reusing existing `ferro-apid` handlers.

use std::collections::BTreeMap;
use std::fs;
use std::net::{SocketAddr, UdpSocket};
use std::path::Path;
use std::time::{Duration, Instant};

use ferro_common::json::JsonValue;
use ferro_ipsec::config::{DEFAULT_MSS, DEFAULT_MTU};
use ferro_ipsec::status::{load_tunnel_alert, parse_swanctl_sas_detail, TunnelAlertState};
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::monotonic_ms;

use super::services::handle_services_dns_post;
use super::shared::{read_sys_str, resolve_tx_target};
use crate::domains_net::{
    build_read_receipt, build_write_receipt, has_pon_hardware_node, load_tsv_map, parse_uci_file,
    write_board_header,
};
use crate::http::{HttpRequest, HttpResponse};
use crate::ipsec_gw::handle_security_ipsec_gw_post;
use crate::live_hw::{fetch_pon_detail, read_flowtable_summary_with_fallback};
use crate::receipt::HwProgrammed;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const SWANCTL_TIMEOUT_MS: u64 = 800;
const IW_TIMEOUT_MS: u64 = 400;
const DNS_TIMEOUT_MS: u64 = 700;
const RX_DBM_RANGE: std::ops::RangeInclusive<f64> = -27.0..=-8.0;
const DNS_SLOW_MS: u64 = 200;
const MEM_WARN_KIB: u64 = 64 * 1024;
const MEM_FAIL_KIB: u64 = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

impl CheckStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }

    fn rank(self) -> u8 {
        match self {
            Self::Fail => 0,
            Self::Warn => 1,
            Self::Ok => 2,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DiagnosticCard {
    pub id: &'static str,
    pub category: &'static str,
    pub status: CheckStatus,
    pub title: String,
    pub detail: String,
    pub fix_id: Option<&'static str>,
    pub fix_label: Option<&'static str>,
    pub points: u8,
}

impl DiagnosticCard {
    fn new(
        id: &'static str,
        category: &'static str,
        status: CheckStatus,
        points: u8,
        title: impl Into<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id,
            category,
            status,
            title: title.into(),
            detail: detail.into(),
            fix_id: None,
            fix_label: None,
            points,
        }
    }

    fn with_fix(mut self, id: &'static str, label: &'static str) -> Self {
        self.fix_id = Some(id);
        self.fix_label = Some(label);
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DoctorReport {
    pub score: u8,
    pub grade: &'static str,
    pub duration_ms: u64,
    pub cards: Vec<DiagnosticCard>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OpticalWanFact {
    pub has_pon: bool,
    pub o_state: String,
    pub los: Option<bool>,
    pub rx_dbm: Option<f64>,
    pub wan_iface: Option<String>,
    pub wan_up: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct IpsecFact {
    pub enabled: bool,
    pub encap_configured: bool,
    pub tunnel_up: bool,
    pub live_encap: String,
    pub in_packets: u64,
    pub out_packets: u64,
    pub failover_active: bool,
    pub failover_reason: Option<String>,
    pub cfg_mtu: u16,
    pub cfg_mss: u16,
    pub xfrm0_mtu: Option<u16>,
    pub df_probe_ok: Option<bool>,
    pub overseas_dns: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct DnsFact {
    pub optimistic_cache: bool,
    pub cachesize: u64,
    pub upstreams: Vec<String>,
    pub overseas_latency_ms: Option<u64>,
    pub overseas_probe_failed: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct OffloadMloFact {
    pub fw_hw_offload_cfg: Option<bool>,
    pub flowtable_present: bool,
    pub flowtable_hw: u64,
    pub flowtable_total: u64,
    pub zte_mlo_fl: Option<bool>,
    pub wifi_tx_packets: u64,
    pub wifi_tx_failed: u64,
    pub mem_available_kib: Option<u64>,
    pub zombie_count: u32,
}

/// Pure/injectable diagnostic telemetry backend (zero network dependency in unit tests).
pub(crate) trait DoctorOps {
    fn probe_optical_wan(&self) -> OpticalWanFact;
    fn probe_ipsec(&self) -> IpsecFact;
    fn probe_dns(&self) -> DnsFact;
    fn probe_offload_mlo(&self) -> OffloadMloFact;
}

/// Run all 6 deterministic checks, compute `0..=100` score, and prioritize fail -> warn -> ok.
#[cfg(test)]
pub(crate) fn run_doctor(ops: &dyn DoctorOps) -> DoctorReport {
    run_doctor_with_board(ops, None)
}

pub(crate) fn run_doctor_with_board(
    ops: &dyn DoctorOps,
    board: Option<&BoardCapabilities>,
) -> DoctorReport {
    let t0 = monotonic_ms();
    let optical = ops.probe_optical_wan();
    let ipsec = ops.probe_ipsec();
    let dns = ops.probe_dns();
    let hw = ops.probe_offload_mlo();

    let mut cards = vec![
        eval_optical_wan(&optical),
        eval_ipsec_encap(&ipsec),
        eval_pmtu_mss(&ipsec),
        eval_dns_cache(&dns, &ipsec),
        eval_offload_mlo(&hw, board),
        eval_system_health(&hw),
    ];
    let score: u8 = cards.iter().map(|c| c.points).sum::<u8>().min(100);
    let grade = if cards.iter().any(|c| c.status == CheckStatus::Fail) || score < 60 {
        "critical"
    } else if score < 90 || cards.iter().any(|c| c.status == CheckStatus::Warn) {
        "degraded"
    } else {
        "healthy"
    };
    cards.sort_by_key(|c| c.status.rank());
    DoctorReport {
        score,
        grade,
        duration_ms: monotonic_ms().saturating_sub(t0),
        cards,
    }
}

fn eval_optical_wan(f: &OpticalWanFact) -> DiagnosticCard {
    let wan = f.wan_iface.as_deref().unwrap_or("wan");
    if !f.has_pon {
        return if f.wan_up {
            DiagnosticCard::new(
                "optical_wan", "光路与 WAN", CheckStatus::Ok, 25,
                "以太网 WAN 链路正常（非 PON 主板已跳过光路检测）",
                format!("检测到非光猫主板，已跳过 PON 光路检测；以太网 WAN 接口 {wan} 在线"),
            )
        } else {
            DiagnosticCard::new(
                "optical_wan", "光路与 WAN", CheckStatus::Fail, 0,
                "以太网 WAN 链路未上线",
                format!("非 PON 主板未检测到在线以太网 WAN 接口（{wan}），请检查网线与拨号状态"),
            )
        };
    }

    let st = f.o_state.trim().to_ascii_uppercase();
    let st_label = if st.is_empty() { "O5" } else { st.as_str() };
    if f.los == Some(true) || matches!(st.as_str(), "O1" | "O2" | "O3" | "O4" | "O6" | "O7") {
        let state_txt = if st.is_empty() { "未知" } else { st.as_str() };
        let los = if f.los == Some(true) { "，检测到 LOS 光信号丢失" } else { "" };
        let rx = f.rx_dbm.map(|v| format!("，收光 {v:.2} dBm")).unwrap_or_default();
        return DiagnosticCard::new(
            "optical_wan", "光路与 WAN", CheckStatus::Fail, 0,
            format!("光路异常（PON 停留在 {state_txt}）"),
            format!("PON 未完成 O5 注册（状态 {state_txt}{los}{rx}），请检查光纤接头、光衰或 OLT 认证"),
        );
    }
    if let Some(rx) = f.rx_dbm.filter(|v| !RX_DBM_RANGE.contains(v)) {
        return DiagnosticCard::new(
            "optical_wan", "光路与 WAN", CheckStatus::Warn, 15,
            "光功率偏离正常接收区间",
            format!("PON 状态 {st_label}，但收光功率 {rx:.2} dBm 超出建议范围（-27 ~ -8 dBm），易引发误码"),
        );
    }
    if !f.wan_up {
        return DiagnosticCard::new(
            "optical_wan", "光路与 WAN", CheckStatus::Warn, 15,
            "光路正常但 WAN 拨号未连接",
            format!("PON 物理链路已就绪（{st_label}），但 WAN 接口 {wan} 未上线，请检查 PPPoE/DHCP 拨号"),
        );
    }
    let rx = f.rx_dbm.map(|v| format!("，收光 {v:.2} dBm")).unwrap_or_default();
    DiagnosticCard::new(
        "optical_wan", "光路与 WAN", CheckStatus::Ok, 25,
        "光路与 WAN 链路健康",
        format!("PON 状态 {st_label}{rx}，WAN 接口 {wan} 运行正常"),
    )
}

fn eval_ipsec_encap(f: &IpsecFact) -> DiagnosticCard {
    if !f.enabled {
        return DiagnosticCard::new(
            "ipsec_encap", "IPsec 隧道", CheckStatus::Ok, 25,
            "IPsec 隧道未启用",
            "当前未开启硬件加速 IPsec 分流网关，已跳过封装与黑洞检测",
        );
    }
    let raw_esp = f.live_encap == "esp";
    let one_way = f.tunnel_up && f.out_packets > 0 && f.in_packets == 0;
    if (one_way && raw_esp) || (f.failover_active && (raw_esp || !f.encap_configured)) {
        let fo = if f.failover_active { "，已触发直连绕行保护" } else { "" };
        return DiagnosticCard::new(
            "ipsec_encap", "IPsec 隧道", CheckStatus::Fail, 0,
            "ESP 协议 50 疑似被运营商拦截导致数据面黑洞",
            format!("隧道采用原生 ESP 协议 50（发出 {} 包、回包 {} 包{fo}），建议立即开启 UDP 4500 封装绕过拦截", f.out_packets, f.in_packets),
        ).with_fix("enable_ipsec_udp4500", "开启 UDP 4500 封装");
    }
    if f.failover_active || one_way || !f.tunnel_up {
        let (fix_id, fix_lbl) = if !f.encap_configured {
            ("enable_ipsec_udp4500", "开启 UDP 4500 封装")
        } else {
            ("retry_ipsec_tunnel", "重连 IPsec 隧道")
        };
        let title = if f.failover_active || one_way {
            "IPsec 数据面黑洞或已切换直连绕行"
        } else {
            "IPsec 隧道未建立（SA 离线）"
        };
        let reason = f.failover_reason.as_deref().filter(|s| !s.is_empty()).unwrap_or("SA 离线或无回包");
        return DiagnosticCard::new(
            "ipsec_encap", "IPsec 隧道", CheckStatus::Fail, 5, title,
            format!("封装={}，out={}，in={}（{reason}），建议一键修复或重连隧道",
                if f.live_encap.is_empty() { "unknown" } else { f.live_encap.as_str() },
                f.out_packets, f.in_packets),
        ).with_fix(fix_id, fix_lbl);
    }
    if raw_esp || !f.encap_configured {
        return DiagnosticCard::new(
            "ipsec_encap", "IPsec 隧道", CheckStatus::Warn, 18,
            "IPsec 当前使用原生 ESP 协议 50（建议开启 UDP 4500）",
            format!("当前隧道可收发（out={}，in={}），未开启 UDP 4500 在部分宽带易触发协议 50 丢包", f.out_packets, f.in_packets),
        ).with_fix("enable_ipsec_udp4500", "开启 UDP 4500 封装");
    }
    DiagnosticCard::new(
        "ipsec_encap", "IPsec 隧道", CheckStatus::Ok, 25,
        "IPsec 隧道与 UDP 4500 封装健康",
        format!("IKEv2/CHILD_SA 双向通畅（封装={}，out={}，in={}），无黑洞",
            if f.live_encap.is_empty() { "udp" } else { f.live_encap.as_str() },
            f.out_packets, f.in_packets),
    )
}

fn eval_pmtu_mss(f: &IpsecFact) -> DiagnosticCard {
    if !f.enabled && f.xfrm0_mtu.is_none() {
        return DiagnosticCard::new(
            "pmtu_mss", "PMTU 与 MSS", CheckStatus::Ok, 15,
            "隧道 PMTU / MSS 无需钳制",
            "未启用 xfrm0 隧道，当前链路按标准接口 MTU 运行",
        );
    }
    let cfg_mtu = if f.cfg_mtu == 0 { DEFAULT_MTU } else { f.cfg_mtu };
    let cfg_mss = if f.cfg_mss == 0 { DEFAULT_MSS } else { f.cfg_mss };
    let live_mtu = f.xfrm0_mtu.unwrap_or(cfg_mtu);
    if f.df_probe_ok == Some(false) {
        return DiagnosticCard::new(
            "pmtu_mss", "PMTU 与 MSS", CheckStatus::Fail, 0,
            "隧道 PMTU DF 探测失败，存在分片黑洞风险",
            format!("DF 不分片探测失败（xfrm0 MTU={live_mtu}，配置 {cfg_mtu}/{cfg_mss}），建议钳制为 1408/1348"),
        ).with_fix("clamp_tunnel_mss", "钳制隧道 MTU/MSS");
    }
    if live_mtu > DEFAULT_MTU || cfg_mtu > DEFAULT_MTU || cfg_mss > DEFAULT_MSS || cfg_mss.saturating_add(40) > live_mtu {
        return DiagnosticCard::new(
            "pmtu_mss", "PMTU 与 MSS", CheckStatus::Warn, 5,
            "隧道 MTU/MSS 偏大，可能导致海外网页与 TLS 握手卡顿",
            format!("xfrm0 MTU={live_mtu}（配置 MTU={cfg_mtu}、MSS={cfg_mss}），超出安全阈值（<=1408 / <=1348）"),
        ).with_fix("clamp_tunnel_mss", "钳制隧道 MTU/MSS");
    }
    let df = if f.df_probe_ok == Some(true) { "，DF 探测通过" } else { "" };
    DiagnosticCard::new(
        "pmtu_mss", "PMTU 与 MSS", CheckStatus::Ok, 15,
        "隧道 PMTU 与 TCP MSS 钳制合理",
        format!("xfrm0 MTU={live_mtu}、TCP MSS={cfg_mss}（满足 <=1408 / <=1348{df}）"),
    )
}

fn eval_dns_cache(dns: &DnsFact, ipsec: &IpsecFact) -> DiagnosticCard {
    let tunnel_broken = ipsec.enabled && (!ipsec.tunnel_up || (ipsec.out_packets > 0 && ipsec.in_packets == 0));
    if (tunnel_broken && !ipsec.overseas_dns.is_empty() && !ipsec.failover_active) || dns.overseas_probe_failed {
        let targets = if !ipsec.overseas_dns.is_empty() {
            ipsec.overseas_dns.join(", ")
        } else if !dns.upstreams.is_empty() {
            dns.upstreams.join(", ")
        } else {
            "默认上游".to_string()
        };
        let mut card = DiagnosticCard::new(
            "dns_cache", "DNS 解析", CheckStatus::Fail, 0,
            "海外 DNS 上游解析超时或指向异常隧道",
            format!("海外 DNS（{targets}）无法响应或所经 IPsec 隧道不可达，将导致海外网页长时间转圈"),
        );
        if !dns.optimistic_cache {
            card = card.with_fix("enable_dns_optimistic_cache", "开启 DNS 极速缓存");
        } else if ipsec.enabled {
            card = card.with_fix("retry_ipsec_tunnel", "重连 IPsec 隧道");
        }
        return card;
    }
    let slow = dns.overseas_latency_ms.is_some_and(|ms| ms >= DNS_SLOW_MS);
    if !dns.optimistic_cache || dns.cachesize == 0 {
        let lat = dns.overseas_latency_ms.map(|ms| format!("，海外冷解析 {ms} ms")).unwrap_or_default();
        return DiagnosticCard::new(
            "dns_cache", "DNS 解析", CheckStatus::Warn, if slow { 6 } else { 9 },
            if slow { "海外 DNS 冷解析偏慢且未开启极速缓存" } else { "DNS 极速乐观缓存未启用" },
            format!("dnsmasq optimistic_cache 未开启（缓存={} 条{lat}），建议开启极速缓存降低冷解析耗时", dns.cachesize),
        ).with_fix("enable_dns_optimistic_cache", "开启 DNS 极速缓存");
    }
    if slow {
        let ms = dns.overseas_latency_ms.unwrap_or(0);
        return DiagnosticCard::new(
            "dns_cache", "DNS 解析", CheckStatus::Warn, 10,
            "海外 DNS 冷解析延迟偏高",
            format!("已开启 optimistic_cache（缓存={} 条），但冷解析达 {ms} ms（>= {DNS_SLOW_MS} ms）", dns.cachesize),
        );
    }
    let lat = dns.overseas_latency_ms.map(|ms| format!("，冷解析 {ms} ms")).unwrap_or_default();
    DiagnosticCard::new(
        "dns_cache", "DNS 解析", CheckStatus::Ok, 15,
        "DNS 极速缓存与解析延迟健康",
        format!("dnsmasq optimistic_cache 已开启（缓存={} 条{lat}）", dns.cachesize),
    )
}

fn eval_offload_mlo(f: &OffloadMloFact, board: Option<&BoardCapabilities>) -> DiagnosticCard {
    let has_npu = board.map_or(true, BoardCapabilities::has_npu);
    let has_wifi = board.map_or(true, |b| b.has_wifi);
    let is_zte = board.map_or(true, BoardCapabilities::is_zte);
    let has_mlo = board.map_or(true, |b| b.has_wifi && b.wifi_mlo_supported);

    if !has_npu && !has_wifi {
        let label = if board.is_some_and(BoardCapabilities::has_flow_offload) {
            "Linux Flowtable 软件流表已启用"
        } else {
            "纯有线软件路由转发"
        };
        let ft = if f.flowtable_present {
            format!("nf_flowtable={} 条（无硬件 NPU，无无线射频）", f.flowtable_total)
        } else {
            "当前主板无硬件 NPU 与无线模块，转发状态正常".to_string()
        };
        return DiagnosticCard::new(
            "offload_mlo",
            "流表卸载与转发",
            CheckStatus::Ok,
            10,
            label,
            ft,
        );
    }

    let mut notes = Vec::new();
    let mut fail = false;
    if has_npu {
        if f.fw_hw_offload_cfg == Some(false) {
            notes.push("防火墙硬件流表卸载未启用".to_string());
        } else if f.flowtable_present && f.flowtable_total >= 10 && f.flowtable_hw == 0 {
            notes.push(format!("nf_flowtable_hw=0（总流表 {} 条未命中硬件卸载）", f.flowtable_total));
        }
    }
    if is_zte && f.zte_mlo_fl == Some(true) {
        notes.push("mt7996e zte_mlo_fl=Y（强制主机 TXWI，建议保持 N 原生固件 MLO）".to_string());
    }
    let pct = if has_wifi && f.wifi_tx_packets >= 100 {
        f.wifi_tx_failed.saturating_mul(100) / f.wifi_tx_packets
    } else {
        0
    };
    if has_wifi {
        if pct >= 15 {
            fail = true;
            notes.push(format!("Wi-Fi TX 失败率高达 {pct}%（{}/{}）", f.wifi_tx_failed, f.wifi_tx_packets));
        } else if pct >= 5 {
            notes.push(format!("Wi-Fi TX 失败率偏高 {pct}%（{}/{}）", f.wifi_tx_failed, f.wifi_tx_packets));
        }
    }
    let cat = if has_mlo {
        "硬件卸载与 Wi-Fi 7 MLO"
    } else if has_wifi {
        "流表卸载与无线状态"
    } else {
        "硬件流表卸载"
    };
    if fail {
        return DiagnosticCard::new(
            "offload_mlo", cat, CheckStatus::Fail, 0,
            "无线发送异常或高丢包", notes.join("；"),
        );
    }
    if !notes.is_empty() {
        return DiagnosticCard::new(
            "offload_mlo", cat, CheckStatus::Warn, 5,
            "流表卸载或无线参数存在优化项", notes.join("；"),
        );
    }
    let ft = if !has_npu {
        format!("nf_flowtable 软件加速 {} 条", f.flowtable_total)
    } else if f.flowtable_present {
        format!("nf_flowtable_hw={}/{}", f.flowtable_hw, f.flowtable_total)
    } else {
        "硬件流表配置正常".to_string()
    };
    if !has_wifi {
        return DiagnosticCard::new(
            "offload_mlo", cat, CheckStatus::Ok, 10,
            "硬件流表卸载健康（无无线模块）",
            ft,
        );
    }
    let mlo = if is_zte && f.zte_mlo_fl == Some(false) {
        "zte_mlo_fl=N（原生固件 MLO）"
    } else {
        "无线驱动参数正常"
    };
    DiagnosticCard::new(
        "offload_mlo", cat, CheckStatus::Ok, 10,
        if has_mlo { "硬件流表卸载与 Wi-Fi 7 MLO 健康" } else { "流表卸载与无线状态健康" },
        format!("{ft}，{mlo}，Wi-Fi TX 失败率 {pct}%"),
    )
}

fn eval_system_health(f: &OffloadMloFact) -> DiagnosticCard {
    let mem = f.mem_available_kib
        .map(|kb| format!("可用内存 {:.1} MiB", kb as f64 / 1024.0))
        .unwrap_or_else(|| "内存指标未采集".to_string());
    if f.mem_available_kib.is_some_and(|kb| kb < MEM_FAIL_KIB) || f.zombie_count >= 5 {
        DiagnosticCard::new(
            "system_health", "系统内存与进程", CheckStatus::Fail, 0,
            "系统内存紧张或存在大量僵尸进程",
            format!("{mem}，僵尸进程数={}，建议排查高占用服务", f.zombie_count),
        )
    } else if f.mem_available_kib.is_some_and(|kb| kb < MEM_WARN_KIB) || f.zombie_count > 0 {
        DiagnosticCard::new(
            "system_health", "系统内存与进程", CheckStatus::Warn, 5,
            "系统内存余量偏紧或存在僵尸进程",
            format!("{mem}，僵尸进程数={}", f.zombie_count),
        )
    } else {
        DiagnosticCard::new(
            "system_health", "系统内存与进程", CheckStatus::Ok, 10,
            "系统内存余量充足且零僵尸进程",
            format!("{mem}，僵尸进程数=0"),
        )
    }
}

/// Parse `iw dev <if> station dump` into `(tx_packets, tx_failed)` sums.
/// Ignores indented per-link (`MLD link N:` / `link N:`) subsections when
/// station-level totals are present so MLO per-link dumps are never double-counted.
pub(crate) fn parse_iw_station_tx_stats(text: &str) -> (u64, u64) {
    let (mut pkts, mut failed) = (0u64, 0u64);
    let mut in_link_sub = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with("Station ") {
            in_link_sub = false;
            continue;
        }
        if line.starts_with("MLD link ") || line.starts_with("link ") || line.starts_with("Link ") {
            in_link_sub = true;
            continue;
        }
        if in_link_sub {
            continue;
        }
        if let Some(v) = line.strip_prefix("tx packets:")
            .and_then(|r| r.split_ascii_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok())
        {
            pkts = pkts.saturating_add(v);
        } else if let Some(v) = line.strip_prefix("tx failed:")
            .and_then(|r| r.split_ascii_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok())
        {
            failed = failed.saturating_add(v);
        }
    }
    (pkts, failed)
}

/// Pure-Rust zero-fork single-packet UDP DNS A-query probe bounded to `timeout_ms`.
fn probe_dns_udp_once(server_ip: &str, timeout_ms: u64) -> Result<u64, ()> {
    let addr: SocketAddr = format!("{server_ip}:53").parse().map_err(|_| ())?;
    let sock = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).map_err(|_| ())?;
    let dur = Duration::from_millis(timeout_ms);
    sock.set_read_timeout(Some(dur)).map_err(|_| ())?;
    sock.set_write_timeout(Some(dur)).map_err(|_| ())?;
    const QUERY: &[u8] = &[
        0x46, 0x44, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 10, b'c', b'l',
        b'o', b'u', b'd', b'f', b'l', b'a', b'r', b'e', 3, b'c', b'o', b'm', 0x00, 0x00, 0x01,
        0x00, 0x01,
    ];
    let started = Instant::now();
    sock.send_to(QUERY, addr).map_err(|_| ())?;
    let mut buf = [0u8; 512];
    let (n, _) = sock.recv_from(&mut buf).map_err(|_| ())?;
    if n < 12 || buf[0] != 0x46 || buf[1] != 0x44 || (buf[2] & 0x80) == 0 || (buf[3] & 0x0f) != 0 {
        return Err(());
    }
    Ok(started.elapsed().as_millis().min(u64::MAX as u128) as u64)
}

fn netdev_link_up(sysroot: Option<&Path>, dev: &str) -> bool {
    let base = format!("/sys/class/net/{dev}");
    if !resolve_in_sysroot(sysroot, &base).exists() {
        return false;
    }
    if let Some(op) = read_sys_str(&resolve_in_sysroot(sysroot, &format!("{base}/operstate"))) {
        match op.to_ascii_lowercase().as_str() {
            "up" => return true,
            "down" | "lowerlayerdown" | "notpresent" => return false,
            _ => {}
        }
    }
    if let Some(car) = read_sys_str(&resolve_in_sysroot(sysroot, &format!("{base}/carrier"))) {
        return car == "1";
    }
    read_sys_str(&resolve_in_sysroot(sysroot, &format!("{base}/flags")))
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .is_some_and(|bits| (bits & 0x41) == 0x41)
}

fn discover_primary_wan(sysroot: Option<&Path>) -> (Option<String>, bool) {
    if let Ok(rt) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/net/route")) {
        for line in rt.lines().skip(1) {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() >= 4 && cols[1] == "00000000" && !matches!(cols[0], "xfrm0" | "lo") {
                let up = netdev_link_up(sysroot, cols[0])
                    || u32::from_str_radix(cols[3], 16).is_ok_and(|f| (f & 0x1) != 0);
                return (Some(cols[0].to_string()), up);
            }
        }
    }
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    if let Some(wan) = net_uci.iter().find(|s| s.stype == "interface" && matches!(s.name.as_str(), "wan" | "wan6")) {
        let dev = wan.opt("device").or_else(|| wan.opt("ifname")).unwrap_or("wan");
        return (Some(dev.to_string()), netdev_link_up(sysroot, "pppoe-wan") || netdev_link_up(sysroot, dev));
    }
    for cand in ["pppoe-wan", "wan", "eth1", "eth0", "enp1s0", "lan1"] {
        if resolve_in_sysroot(sysroot, &format!("/sys/class/net/{cand}")).exists() {
            return (Some(cand.to_string()), netdev_link_up(sysroot, cand));
        }
    }
    (None, false)
}

fn read_mem_and_zombies(sysroot: Option<&Path>) -> (Option<u64>, u32) {
    let mem = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/meminfo")).ok().and_then(|raw| {
        raw.lines().find_map(|l| l.strip_prefix("MemAvailable:"))
            .and_then(|r| r.split_ascii_whitespace().next())
            .and_then(|s| s.parse::<u64>().ok())
    });
    let mut zombies = 0u32;
    if let Ok(rd) = fs::read_dir(resolve_in_sysroot(sysroot, "/proc")) {
        for ent in rd.flatten().filter(|e| e.file_name().to_str().is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()))).take(512) {
            if let Ok(st) = fs::read_to_string(ent.path().join("status")) {
                if st.lines().find_map(|l| l.strip_prefix("State:")).is_some_and(|v| v.trim_start().starts_with('Z')) {
                    zombies = zombies.saturating_add(1);
                }
            }
        }
    }
    (mem, zombies)
}

struct LiveDoctorOps<'a> {
    sysroot: Option<&'a Path>,
    tx_state_dir: &'a Path,
    board: &'a BoardCapabilities,
}

impl LiveDoctorOps<'_> {
    fn is_live(&self) -> bool {
        self.sysroot.is_none() && !cfg!(test)
    }
}

impl DoctorOps for LiveDoctorOps<'_> {
    fn probe_optical_wan(&self) -> OpticalWanFact {
        let has_pon = self.board.has_pon && has_pon_hardware_node(self.sysroot);
        let (wan_iface, wan_up) = discover_primary_wan(self.sysroot);
        let mut fact = OpticalWanFact { has_pon, wan_iface, wan_up, ..Default::default() };
        if has_pon {
            if let Some(pon) = fetch_pon_detail(self.sysroot) {
                fact.o_state = pon.o_state;
                fact.los = pon.los;
                fact.rx_dbm = pon.rx_dbm;
            }
        }
        fact
    }

    fn probe_ipsec(&self) -> IpsecFact {
        let root = self.sysroot.unwrap_or_else(|| Path::new("/"));
        let cfg = ferro_ipsec::load_config(root).unwrap_or_default();
        let enabled = resolve_in_sysroot(self.sysroot, "/etc/ipsec-gw/enabled").exists() || cfg.enabled;
        let xfrm0_mtu = read_sys_str(&resolve_in_sysroot(self.sysroot, "/sys/class/net/xfrm0/mtu"))
            .and_then(|s| s.parse::<u16>().ok());
        let alert = enabled.then(|| load_tunnel_alert(root)).flatten();
        let mut fact = IpsecFact {
            enabled,
            encap_configured: cfg.encap,
            cfg_mtu: cfg.mtu,
            cfg_mss: cfg.mss,
            xfrm0_mtu,
            overseas_dns: cfg.overseas_dns,
            failover_active: alert.as_ref().is_some_and(|a| a.active),
            failover_reason: alert.as_ref().filter(|a| a.active).map(|a| a.reason.clone()),
            ..Default::default()
        };
        if let Some(ref a) = alert.as_ref().filter(|a| a.active) {
            fact.live_encap = a.tunnel_encap.clone();
            fact.in_packets = a.in_packets;
            fact.out_packets = a.out_packets;
        }
        if enabled && self.is_live() {
            if let Ok((0, out, _)) = crate::live_hw::run_cmd_capture_timeout("swanctl", &["--list-sas"], SWANCTL_TIMEOUT_MS) {
                let sa = parse_swanctl_sas_detail(&out);
                fact.tunnel_up = sa.tunnel_up;
                if sa.encap_mode != "unknown" || fact.live_encap.is_empty() {
                    fact.live_encap = sa.encap_mode.to_string();
                }
                if sa.tunnel_up || sa.out_packets > 0 || sa.in_packets > 0 {
                    fact.in_packets = sa.in_packets;
                    fact.out_packets = sa.out_packets;
                }
            }
        } else if enabled && alert.as_ref().is_some_and(TunnelAlertState::is_blackhole) {
            fact.tunnel_up = true;
        }
        fact
    }

    fn probe_dns(&self) -> DnsFact {
        let uci = parse_uci_file(&resolve_in_sysroot(self.sysroot, "/etc/config/dhcp"));
        let dm = uci.iter().find(|s| s.stype == "dnsmasq");
        let staged = load_tsv_map(&self.tx_state_dir.join("dns_settings.tsv"));
        let optimistic_cache = staged.get("optimistic_cache").map(|v| v == "1")
            .unwrap_or_else(|| dm.is_some_and(|d| d.opt_bool("optimistic_cache", false)));
        let cachesize = staged.get("cachesize").map(String::as_str)
            .or_else(|| dm.and_then(|d| d.opt("cachesize")))
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(150);
        let upstreams = dm.and_then(|d| d.lists.get("server")).cloned().unwrap_or_default();
        let (overseas_latency_ms, overseas_probe_failed) = if self.is_live() {
            match probe_dns_udp_once("127.0.0.1", DNS_TIMEOUT_MS) {
                Ok(ms) => (Some(ms), false),
                Err(()) => (None, true),
            }
        } else {
            (None, false)
        };
        DnsFact { optimistic_cache, cachesize, upstreams, overseas_latency_ms, overseas_probe_failed }
    }

    fn probe_offload_mlo(&self) -> OffloadMloFact {
        let fw = parse_uci_file(&resolve_in_sysroot(self.sysroot, "/etc/config/firewall"));
        let fw_hw_offload_cfg = fw.iter().find(|s| s.stype == "defaults")
            .map(|d| d.opt_bool("flow_offloading", false) && d.opt_bool("flow_offloading_hw", false));
        let ft = read_flowtable_summary_with_fallback(self.sysroot, None);
        let zte_mlo_fl = read_sys_str(&resolve_in_sysroot(self.sysroot, "/sys/module/mt7996e/parameters/zte_mlo_fl"))
            .and_then(|v| match v.trim().to_ascii_uppercase().as_str() {
                "Y" | "1" | "TRUE" => Some(true),
                "N" | "0" | "FALSE" => Some(false),
                _ => None,
            });
        let (mut tx_pkts, mut tx_fail) = (0u64, 0u64);
        let net_dir = resolve_in_sysroot(self.sysroot, "/sys/class/net");
        let mut ap_devs: Vec<String> = fs::read_dir(&net_dir).ok().into_iter().flatten().flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("phy") || n.starts_with("zte-mld") || n.starts_with("wlan"))
            .collect();
        ap_devs.sort();
        if self.is_live() {
            for dev in ap_devs.iter().take(2) {
                if let Ok((0, out, _)) = crate::live_hw::run_cmd_capture_timeout("iw", &["dev", dev, "station", "dump"], IW_TIMEOUT_MS) {
                    let (p, f) = parse_iw_station_tx_stats(&out);
                    tx_pkts = tx_pkts.saturating_add(p);
                    tx_fail = tx_fail.saturating_add(f);
                }
            }
        } else {
            for dev in &ap_devs {
                let st = net_dir.join(dev).join("statistics");
                let r = |k: &str| read_sys_str(&st.join(k)).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                tx_pkts = tx_pkts.saturating_add(r("tx_packets"));
                tx_fail = tx_fail.saturating_add(r("tx_dropped")).saturating_add(r("tx_errors"));
            }
        }
        let (mem_available_kib, zombie_count) = read_mem_and_zombies(self.sysroot);
        OffloadMloFact {
            fw_hw_offload_cfg,
            flowtable_present: ft.present,
            flowtable_hw: ft.flowtable_hw,
            flowtable_total: ft.flowtable_total,
            zte_mlo_fl,
            wifi_tx_packets: tx_pkts,
            wifi_tx_failed: tx_fail,
            mem_available_kib,
            zombie_count,
        }
    }
}

fn serialize_doctor_report(report: &DoctorReport, board: &BoardCapabilities) -> String {
    let count = |st: CheckStatus| report.cards.iter().filter(|c| c.status == st).count() as u64;
    let fixable = report.cards.iter().filter(|c| c.fix_id.is_some()).count() as u64;
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    write_board_header(&mut w, board);
    w.kv_u64("score", u64::from(report.score));
    w.kv_str("grade", report.grade);
    w.kv_u64("duration_ms", report.duration_ms);
    w.key_obj("summary");
    w.kv_u64("total", report.cards.len() as u64);
    w.kv_u64("ok", count(CheckStatus::Ok));
    w.kv_u64("warn", count(CheckStatus::Warn));
    w.kv_u64("fail", count(CheckStatus::Fail));
    w.kv_u64("fixable", fixable);
    w.end_obj();
    w.key_arr("cards");
    for c in &report.cards {
        w.begin_obj();
        w.kv_str("id", c.id);
        w.kv_str("category", c.category);
        w.kv_str("status", c.status.as_str());
        w.kv_str("title", &c.title);
        w.kv_str("detail", &c.detail);
        match c.fix_id { Some(id) => w.kv_str("fix_id", id), None => w.kv_null("fix_id") }
        match c.fix_label { Some(lbl) => w.kv_str("fix_label", lbl), None => w.kv_null("fix_label") }
        w.kv_u64("points", u64::from(c.points));
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    build_read_receipt(board, true, HwProgrammed::NotApplicable, "FerroOS 3-second full-link network doctor")
        .write_json(&mut w);
    w.end_obj();
    w.into_string()
}

fn synthetic_post(path: &str, body: &str) -> HttpRequest {
    HttpRequest {
        method: "POST".into(), target: path.into(), path: path.into(),
        query: String::new(), headers: BTreeMap::new(), body: body.as_bytes().to_vec(),
    }
}

fn has_ipsec_profile(sysroot: Option<&Path>) -> bool {
    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    !ferro_ipsec::swanctl::list_custom_swanctl_files(root).is_empty()
        || ferro_ipsec::load_config(root).is_ok_and(|c| {
            (c.server_v4.as_deref().is_some_and(|s| !s.is_empty())
                || c.server_v6.as_deref().is_some_and(|s| !s.is_empty()))
                && (c.auth_mode != "psk" || !c.psk.is_empty())
        })
}

fn build_fix_response(
    board: &BoardCapabilities,
    fix_id: &str,
    applied_live: bool,
    restarted: bool,
    message: &str,
    inner_body: &str,
) -> HttpResponse {
    let inner = JsonValue::parse(inner_body).ok();
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    write_board_header(&mut w, board);
    w.kv_str("fix_id", fix_id);
    w.kv_bool("applied", true);
    w.kv_bool("applied_live", applied_live);
    w.kv_bool("restarted", restarted);
    w.kv_str("message", message);
    if let Some(ref j) = inner {
        if let Some(tx_id) = j.get_str("tx_id") { w.kv_str("tx_id", tx_id); }
        if let Some(cr) = j.get_bool("confirm_required") { w.kv_bool("confirm_required", cr); }
    }
    let mut receipt = build_write_receipt(board, HwProgrammed::NotApplicable, format!("ferro-doctor fix: {fix_id}"));
    receipt.runtime_applied = applied_live;
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn apply_ipsec_save_fix(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
    fix_id: &str,
    save_json: &str,
    msg_restarted: &str,
    msg_saved: &str,
) -> HttpResponse {
    let save_resp = handle_security_ipsec_gw_post(&synthetic_post("/api/security/ipsec-gw", save_json), sysroot, board, request_id);
    if save_resp.status != 200 {
        return save_resp;
    }
    let mut restarted = false;
    let mut final_body = String::from_utf8_lossy(&save_resp.body).into_owned();
    if resolve_in_sysroot(sysroot, "/etc/ipsec-gw/enabled").exists() && has_ipsec_profile(sysroot) {
        let r_resp = handle_security_ipsec_gw_post(&synthetic_post("/api/security/ipsec-gw", r#"{"action":"restart"}"#), sysroot, board, request_id);
        if r_resp.status != 200 {
            return r_resp;
        }
        restarted = true;
        final_body = String::from_utf8_lossy(&r_resp.body).into_owned();
    }
    let is_live = sysroot.is_none() && !cfg!(test);
    build_fix_response(board, fix_id, is_live, restarted, if restarted { msg_restarted } else { msg_saved }, &final_body)
}

/// `GET /api/ops/doctor` — run 6-check full-link network diagnosis.
pub fn handle_ops_doctor_get(
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
) -> HttpResponse {
    let report = run_doctor_with_board(&LiveDoctorOps { sysroot, tx_state_dir, board }, Some(board));
    HttpResponse::json(200, serialize_doctor_report(&report, board))
}

/// `POST /api/ops/doctor` — trigger fresh diagnosis (or dispatch `fix_id` if provided).
pub fn handle_ops_doctor_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("").trim();
    if !body.is_empty() && JsonValue::parse(body).ok().and_then(|v| v.get_str("fix_id").map(str::to_owned)).is_some() {
        return handle_ops_doctor_fix(req, sysroot, tx_state_dir, board, request_id);
    }
    handle_ops_doctor_get(sysroot, tx_state_dir, board)
}

/// `POST /api/ops/doctor/fix` — execute a safe, transactional one-click auto-fix.
pub fn handle_ops_doctor_fix(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    tx_state_dir: &Path,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = String::from_utf8_lossy(&req.body);
    let Ok(parsed) = JsonValue::parse(&body) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "请求体必须为有效 JSON 对象并包含 fix_id", request_id);
    };
    let Some(fix_id) = parsed.as_obj().and_then(|_| parsed.get_str("fix_id")).map(str::trim).filter(|s| !s.is_empty()) else {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "缺少有效的 fix_id 参数", request_id);
    };
    let is_live = sysroot.is_none() && !cfg!(test);
    match fix_id {
        "enable_ipsec_udp4500" => apply_ipsec_save_fix(
            sysroot, board, request_id, fix_id,
            r#"{"action":"save","encap":true}"#,
            "已开启 IPsec UDP 4500 封装（encap=1）并重连隧道",
            "已开启 IPsec UDP 4500 封装（encap=1），启用或重连隧道后生效",
        ),
        "clamp_tunnel_mss" => apply_ipsec_save_fix(
            sysroot, board, request_id, fix_id,
            &format!(r#"{{"action":"save","mtu":{DEFAULT_MTU},"mss":{DEFAULT_MSS}}}"#),
            "已将隧道 MTU/MSS 钳制为 1408/1348 并重连生效",
            "已保存隧道 MTU 1408 / MSS 1348 钳制参数",
        ),
        "enable_dns_optimistic_cache" => {
            let target = resolve_tx_target(tx_state_dir);
            let cur_cache: u64 = if target.is_uci_backed() {
                parse_uci_file(&resolve_in_sysroot(sysroot.or_else(|| target.sysroot_opt()), "/etc/config/dhcp"))
                    .iter().find(|s| s.stype == "dnsmasq")
                    .and_then(|d| d.opt("cachesize")).and_then(|s| s.parse().ok()).unwrap_or(150)
            } else {
                load_tsv_map(&tx_state_dir.join("dns_settings.tsv"))
                    .get("cachesize").and_then(|s| s.parse().ok()).unwrap_or(0)
            };
            let payload = if cur_cache == 0 {
                r#"{"action":"update_dns","optimistic_cache":true,"cachesize":"2000"}"#
            } else {
                r#"{"action":"update_dns","optimistic_cache":true}"#
            };
            let resp = handle_services_dns_post(&synthetic_post("/api/services/dns", payload), tx_state_dir, board, request_id);
            if resp.status != 200 { return resp; }
            build_fix_response(board, fix_id, is_live, false, "已开启 dnsmasq DNS 极速乐观缓存（optimistic_cache=1）", &String::from_utf8_lossy(&resp.body))
        }
        "retry_ipsec_tunnel" => {
            let resp = handle_security_ipsec_gw_post(&synthetic_post("/api/security/ipsec-gw", r#"{"action":"restart"}"#), sysroot, board, request_id);
            if resp.status != 200 { return resp; }
            build_fix_response(board, fix_id, is_live, true, "已触发 IPsec 隧道事务性重连", &String::from_utf8_lossy(&resp.body))
        }
        _ => HttpResponse::error_json(
            400, "VALIDATION_ERROR",
            "不支持的 fix_id（支持：enable_ipsec_udp4500, clamp_tunnel_mss, enable_dns_optimistic_cache, retry_ipsec_tunnel）",
            request_id,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::AuthConfig;
    use crate::domains_ops::shared::{make_post, resp_body, tmp_dir};
    use crate::server::{ApidConfig, ApidServer};
    use std::io::{Read, Write};
    use std::os::unix::net::UnixStream;

    struct MockDoctorOps {
        optical: OpticalWanFact,
        ipsec: IpsecFact,
        dns: DnsFact,
        hw: OffloadMloFact,
    }

    impl MockDoctorOps {
        fn healthy_pon() -> Self {
            Self {
                optical: OpticalWanFact {
                    has_pon: true,
                    o_state: "O5".into(),
                    los: Some(false),
                    rx_dbm: Some(-16.4),
                    wan_iface: Some("pppoe-wan".into()),
                    wan_up: true,
                },
                ipsec: IpsecFact {
                    enabled: true,
                    encap_configured: true,
                    tunnel_up: true,
                    live_encap: "udp".into(),
                    in_packets: 141_219,
                    out_packets: 330_873,
                    failover_active: false,
                    failover_reason: None,
                    cfg_mtu: 1408,
                    cfg_mss: 1348,
                    xfrm0_mtu: Some(1408),
                    df_probe_ok: Some(true),
                    overseas_dns: vec!["1.1.1.1".into(), "8.8.8.8".into()],
                },
                dns: DnsFact {
                    optimistic_cache: true,
                    cachesize: 2000,
                    upstreams: vec!["1.1.1.1".into()],
                    overseas_latency_ms: Some(42),
                    overseas_probe_failed: false,
                },
                hw: OffloadMloFact {
                    fw_hw_offload_cfg: Some(true),
                    flowtable_present: true,
                    flowtable_hw: 32,
                    flowtable_total: 36,
                    zte_mlo_fl: Some(false),
                    wifi_tx_packets: 50_000,
                    wifi_tx_failed: 120,
                    mem_available_kib: Some(240 * 1024),
                    zombie_count: 0,
                },
            }
        }
    }

    impl DoctorOps for MockDoctorOps {
        fn probe_optical_wan(&self) -> OpticalWanFact { self.optical.clone() }
        fn probe_ipsec(&self) -> IpsecFact { self.ipsec.clone() }
        fn probe_dns(&self) -> DnsFact { self.dns.clone() }
        fn probe_offload_mlo(&self) -> OffloadMloFact { self.hw.clone() }
    }

    #[test]
    fn all_healthy_scores_100_with_six_ok_cards() {
        let report = run_doctor(&MockDoctorOps::healthy_pon());
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "healthy");
        assert_eq!(report.cards.len(), 6);
        assert!(report.cards.iter().all(|c| c.status == CheckStatus::Ok && c.fix_id.is_none()));

        let parsed = JsonValue::parse(&serialize_doctor_report(&report, &BoardCapabilities::g100s_17n3())).unwrap();
        assert_eq!(parsed.get_bool("ok"), Some(true));
        assert_eq!(parsed.get_u64("score"), Some(100));
        assert_eq!(parsed.get_str("grade"), Some("healthy"));
        assert_eq!(parsed.get("summary").unwrap().get_u64("ok"), Some(6));
        assert_eq!(parsed.get_array("cards").unwrap().len(), 6);
    }

    #[test]
    fn esp_proto50_blackhole_detection_and_one_click_udp4500_fix() {
        let mut ops = MockDoctorOps::healthy_pon();
        ops.ipsec.encap_configured = false;
        ops.ipsec.live_encap = "esp".into();
        ops.ipsec.out_packets = 2584;
        ops.ipsec.in_packets = 0;

        let report = run_doctor(&ops);
        assert_eq!(report.grade, "critical");
        assert_eq!(report.cards[0].id, "ipsec_encap");
        assert_eq!(report.cards[0].status, CheckStatus::Fail);
        assert_eq!(report.cards[0].title, "ESP 协议 50 疑似被运营商拦截导致数据面黑洞");
        assert_eq!(report.cards[0].fix_id, Some("enable_ipsec_udp4500"));

        // Failover-active raw ESP variant also emits exact proto-50 diagnosis
        let mut ops_fo = MockDoctorOps::healthy_pon();
        ops_fo.ipsec.encap_configured = false;
        ops_fo.ipsec.live_encap = "esp".into();
        ops_fo.ipsec.failover_active = true;
        ops_fo.ipsec.tunnel_up = false;
        let fo_card = run_doctor(&ops_fo).cards.into_iter().find(|c| c.id == "ipsec_encap").unwrap();
        assert_eq!(fo_card.status, CheckStatus::Fail);
        assert_eq!(fo_card.title, "ESP 协议 50 疑似被运营商拦截导致数据面黑洞");
        assert_eq!(fo_card.fix_id, Some("enable_ipsec_udp4500"));

        // Execute transactional one-click fix `enable_ipsec_udp4500` in offline sysroot
        let root = tmp_dir("doctor_udp4500");
        for d in ["etc/config", "etc/ipsec-gw", "etc/swanctl/conf.d", "run/zwrt/tx", "tmp"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(
            root.join("etc/config/ipsec_gw"),
            "config ipsec_gw 'main'\n\
             \toption enabled '1'\n\
             \toption server_v4 '203.0.113.88'\n\
             \toption auth_mode 'psk'\n\
             \toption psk 'test-secret-psk-1234'\n\
             \toption encap '0'\n\
             \toption mtu '1408'\n\
             \toption mss '1348'\n",
        ).unwrap();
        fs::write(root.join("etc/ipsec-gw/enabled"), "").unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_ops_doctor_fix(
            &make_post("/api/ops/doctor/fix", r#"{"fix_id":"enable_ipsec_udp4500"}"#),
            Some(&root), &root.join("run/zwrt/tx"), &board, "doc1",
        );
        assert_eq!(resp.status, 200, "{}", resp_body(&resp));
        let j = JsonValue::parse(&resp_body(&resp)).unwrap();
        assert_eq!(j.get_str("fix_id"), Some("enable_ipsec_udp4500"));
        assert_eq!(j.get_bool("applied"), Some(true));
        assert_eq!(j.get_bool("restarted"), Some(true));
        assert!(fs::read_to_string(root.join("etc/config/ipsec_gw")).unwrap().contains("option encap '1'"));
        assert!(fs::read_to_string(root.join("etc/swanctl/conf.d/ferro-ipsec-gw.conf")).unwrap().contains("encap = yes"));

        // retry_ipsec_tunnel also executes cleanly through handle_security_ipsec_gw_post
        let retry = handle_ops_doctor_fix(
            &make_post("/api/ops/doctor/fix", r#"{"fix_id":"retry_ipsec_tunnel"}"#),
            Some(&root), &root.join("run/zwrt/tx"), &board, "doc1b",
        );
        assert_eq!(retry.status, 200, "{}", resp_body(&retry));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn slow_dns_and_disabled_optimistic_cache_recommendation_and_fix() {
        let mut ops = MockDoctorOps::healthy_pon();
        ops.dns.optimistic_cache = false;
        ops.dns.overseas_latency_ms = Some(380);
        let report = run_doctor(&ops);
        assert_eq!(report.grade, "degraded");
        assert_eq!(report.score, 91);
        assert_eq!(report.cards[0].id, "dns_cache");
        assert_eq!(report.cards[0].status, CheckStatus::Warn);
        assert_eq!(report.cards[0].fix_id, Some("enable_dns_optimistic_cache"));

        let root = tmp_dir("doctor_dns_fix");
        for d in ["etc/config", "run/zwrt/tx", "tmp"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(
            root.join("etc/config/dhcp"),
            "config dnsmasq\n\toption cachesize '0'\n\toption optimistic_cache '0'\n",
        ).unwrap();
        let board = BoardCapabilities::g100s_17n3();
        let resp = handle_ops_doctor_fix(
            &make_post("/api/ops/doctor/fix", r#"{"fix_id":"enable_dns_optimistic_cache"}"#),
            Some(&root), &root.join("run/zwrt/tx"), &board, "doc2",
        );
        assert_eq!(resp.status, 200, "{}", resp_body(&resp));
        let saved = fs::read_to_string(root.join("etc/config/dhcp")).unwrap();
        assert!(saved.contains("option optimistic_cache '1'"), "{saved}");
        assert!(saved.contains("option cachesize '2000'"), "{saved}");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn optical_los_o2_fault_and_out_of_range_rx_power() {
        let mut ops = MockDoctorOps::healthy_pon();
        ops.optical.o_state = "O2".into();
        ops.optical.los = Some(true);
        ops.optical.rx_dbm = Some(-40.0);
        let report = run_doctor(&ops);
        assert_eq!(report.grade, "critical");
        assert_eq!(report.score, 75);
        assert_eq!(report.cards[0].id, "optical_wan");
        assert_eq!(report.cards[0].status, CheckStatus::Fail);
        assert!(report.cards[0].title.contains("O2"));
        assert!(report.cards[0].detail.contains("LOS"));

        ops.optical.o_state = "O5".into();
        ops.optical.los = Some(false);
        ops.optical.rx_dbm = Some(-29.5);
        let rx_rep = run_doctor(&ops);
        assert_eq!(rx_rep.score, 90);
        assert_eq!(rx_rep.grade, "degraded");
        assert_eq!(rx_rep.cards[0].status, CheckStatus::Warn);
    }

    #[test]
    fn non_pon_board_gracefully_skips_optical_and_checks_ethernet_wan() {
        let mut ops = MockDoctorOps::healthy_pon();
        ops.optical = OpticalWanFact {
            has_pon: false,
            wan_iface: Some("eth1".into()),
            wan_up: true,
            ..Default::default()
        };
        let report = run_doctor(&ops);
        assert_eq!(report.score, 100);
        assert_eq!(report.grade, "healthy");
        let wan = report.cards.iter().find(|c| c.id == "optical_wan").unwrap();
        assert_eq!(wan.status, CheckStatus::Ok);
        assert!(wan.title.contains("非 PON"));
        assert!(wan.detail.contains("eth1"));

        ops.optical.wan_up = false;
        let down = run_doctor(&ops);
        assert_eq!(down.score, 75);
        assert_eq!(down.cards[0].id, "optical_wan");
        assert_eq!(down.cards[0].status, CheckStatus::Fail);
    }

    #[test]
    fn pmtu_mss_offload_mlo_zombies_and_uds_route_integration() {
        let mut ops = MockDoctorOps::healthy_pon();
        ops.ipsec.cfg_mtu = 1480;
        ops.ipsec.cfg_mss = 1420;
        ops.ipsec.xfrm0_mtu = Some(1480);
        ops.hw.zte_mlo_fl = Some(true);
        ops.hw.wifi_tx_packets = 1000;
        ops.hw.wifi_tx_failed = 80;
        ops.hw.zombie_count = 2;

        let report = run_doctor(&ops);
        assert_eq!(report.grade, "degraded");
        assert_eq!(report.cards.iter().find(|c| c.id == "pmtu_mss").unwrap().fix_id, Some("clamp_tunnel_mss"));
        assert!(report.cards.iter().find(|c| c.id == "offload_mlo").unwrap().detail.contains("zte_mlo_fl=Y"));
        assert_eq!(report.cards.iter().find(|c| c.id == "system_health").unwrap().status, CheckStatus::Warn);
        assert_eq!(parse_iw_station_tx_stats("Station aa:bb\n\ttx packets:\t12000\n\ttx failed:\t45\n"), (12000, 45));
        assert_eq!(
            parse_iw_station_tx_stats(
                "Station 32:5a:17:4a:a1:6a (on zte-mld0)\n\
                 \ttx packets:\t10000\n\
                 \ttx failed:\t7\n\
                 \tMLD link 0:\n\
                 \t\ttx packets:\t1000\n\
                 \t\ttx failed:\t5\n\
                 \tMLD link 1:\n\
                 \t\ttx packets:\t9000\n\
                 \t\ttx failed:\t2\n"
            ),
            (10000, 7)
        );

        // End-to-end UDS server integration verifying GET/POST /api/ops/doctor & POST /api/ops/doctor/fix
        let dir = tmp_dir("doctor_uds");
        let sys = dir.join("sys");
        for d in ["etc/config", "proc/device-tree", "proc/sys/kernel/random", "sys/class/net/eth1", "tmp"] {
            fs::create_dir_all(sys.join(d)).unwrap();
        }
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-doctor-uds\n").unwrap();
        fs::write(sys.join("proc/meminfo"), "MemTotal: 409600 kB\nMemAvailable: 262144 kB\n").unwrap();
        fs::write(sys.join("sys/class/net/eth1/operstate"), "up\n").unwrap();
        fs::write(sys.join("etc/config/dhcp"), "config dnsmasq\n\toption cachesize '150'\n\toption optimistic_cache '0'\n").unwrap();
        fs::write(sys.join("etc/config/ipsec_gw"), "config ipsec_gw 'main'\n\toption enabled '0'\n\toption mtu '1480'\n\toption mss '1420'\n").unwrap();

        let sock = dir.join("apid.sock");
        let srv = ApidServer::start(ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sys.clone()),
            auth: AuthConfig::for_test_only("root", "DoctorPass123!"),
            ..ApidConfig::default()
        }).expect("start server");

        let send = |raw: String| -> String {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            out
        };
        let login_body = r#"{"username":"root","password":"DoctorPass123!"}"#;
        let lresp = send(format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(), login_body
        ));
        let cookie = lresp.lines().find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap().split_once(':').unwrap().1.trim().split(';').next().unwrap().to_string();
        let ljson = JsonValue::parse(lresp.split_once("\r\n\r\n").unwrap().1).unwrap();
        let csrf = ljson.get_str("csrf_token").unwrap().to_string();

        // 1. GET /api/ops/doctor -> warns about disabled optimistic_cache
        let g = send(format!("GET /api/ops/doctor HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"));
        assert!(g.starts_with("HTTP/1.1 200 OK"), "{g}");
        let gj = JsonValue::parse(g.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(gj.get_u64("score"), Some(94));

        // 2. POST /api/ops/doctor/fix enable_dns_optimistic_cache -> 200 & next GET hits 100/100!
        let fbody = r#"{"fix_id":"enable_dns_optimistic_cache"}"#;
        let f = send(format!(
            "POST /api/ops/doctor/fix HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            fbody.len(), fbody
        ));
        assert!(f.starts_with("HTTP/1.1 200 OK"), "{f}");

        // 3. POST /api/ops/doctor re-diagnoses -> now 100/100 healthy!
        let p = send(format!(
            "POST /api/ops/doctor HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: 2\r\n\r\n{{}}"
        ));
        assert!(p.starts_with("HTTP/1.1 200 OK"), "{p}");
        let pj = JsonValue::parse(p.split_once("\r\n\r\n").unwrap().1).unwrap();
        assert_eq!(pj.get_u64("score"), Some(100));

        // 4. POST /api/ops/doctor/fix clamp_tunnel_mss -> 200 & unknown fix_id -> 400
        let cbody = r#"{"fix_id":"clamp_tunnel_mss"}"#;
        let c = send(format!(
            "POST /api/ops/doctor/fix HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            cbody.len(), cbody
        ));
        assert!(c.starts_with("HTTP/1.1 200 OK"), "{c}");
        assert!(fs::read_to_string(sys.join("etc/config/ipsec_gw")).unwrap().contains("option mtu '1408'"));

        let bbody = r#"{"fix_id":"invalid_fix"}"#;
        let b = send(format!(
            "POST /api/ops/doctor/fix HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            bbody.len(), bbody
        ));
        assert!(b.starts_with("HTTP/1.1 400"), "{b}");

        srv.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
