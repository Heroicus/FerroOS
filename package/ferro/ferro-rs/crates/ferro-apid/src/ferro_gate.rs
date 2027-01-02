// SPDX-License-Identifier: GPL-2.0-only
//! FerroGate v6.5 control-plane REST handlers (`/api/gate/*`) for `ferro-apid`.
//!
//! Strict zero-bloat & security invariants:
//! - Default-OFF (`/etc/config/ferro_gate` `main.enabled=0`): 0 daemon processes, 0 B RAM.
//! - Redacts all API & webhook secrets on GET/POST responses (`has_api_id`, `has_api_secret`, `has_webhook`).
//! - Zero shell-interpreter spawns; all UCI mutations use validated atomic writes with rollback
//!   and direct binary argv invocations when running on a live OpenWrt sysroot.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;

use ferro_common::atomic_io::write_atomic;
use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::tx::resolve_sysroot_path;
use ferro_gate::acme::{issue_cert, test_dns_for_acme};
use ferro_gate::config::{
    validate_uci_id, AcmeCa, AcmeConfig, DefaultAction, GateConfig, ListenerConfig, ListenerProto,
    SiteConfig, SiteMode, StunConfig, StunProto, FERRO_GATE_UCI_PATH, MAX_CONNS_CEILING,
};
use ferro_gate::dns_providers::{list_reusable_ddns_sections, DdnsReuseCandidate};
use ferro_gate::metrics::query_daemon_metrics_json;
use ferro_gate::nft_sec::{
    apply_nft_sec, ban_ip, query_live_status, unban_ip, validate_ban_target_ip,
    validate_unban_target_ip, NftEntry, SecLiveStatus,
};
use ferro_gate::stun::{
    probe_once, read_stun_runtime_state, remove_fw4_stun_redirect, GATE_UCI_LOCK_PATH,
};
use ferro_gate::tls_dyn::{probe_tls_capabilities, read_cert_expiry_epoch, TlsCapabilities};
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::realtime_sec;

use crate::domains_net::{parse_uci_file, UciSection};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::sys::is_live_openwrt_sysroot;
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

const RELOAD_TIMEOUT_MS: u64 = 15_000;

/// Serializes all mutating `/api/gate/*` requests so UCI snapshots, atomic writes,
/// nft pre-checks, reload hooks, and rollbacks never interleave.
static GATE_CFG_LOCK: Mutex<()> = Mutex::new(());

/// Acquire cross-process advisory `flock(2)` on `<sysroot>/run/ferro/.ferro-gate-uci.lock`
/// so `ferro-apid` and `ferro-gate` CLI/daemon never clobber `/etc/config/ferro_gate` concurrently.
fn acquire_gate_uci_lock(sysroot: Option<&Path>) -> Option<FileLock> {
    let lock_path = resolve_sysroot_path(sysroot, GATE_UCI_LOCK_PATH);
    if let Some(parent) = lock_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    FileLock::lock(&lock_path).ok()
}

/// Overlay volatile tmpfs STUN runtime probe results (`/run/ferro/gate-stun-state.json`)
/// onto an in-memory `GateConfig` for read responses (never persisted back to flash UCI).
fn merge_stun_runtime_state(cfg: &mut GateConfig, sysroot: Option<&Path>) {
    let runtime = read_stun_runtime_state(sysroot);
    if runtime.is_empty() {
        return;
    }
    for st in &mut cfg.stuns {
        if let Some(rt) = runtime.get(&st.id) {
            if rt.last_probe_at >= st.last_probe_at {
                st.mapped_ip = rt.mapped_ip.clone();
                st.mapped_port = rt.mapped_port;
                st.last_probe_at = rt.last_probe_at;
                st.last_error = rt.last_error.clone();
            }
        }
    }
}

// ============================================================================
// Runtime probes & live reload helpers (ZERO shell-interpreter spawns)
// ============================================================================

fn probe_nft_available(sysroot: Option<&Path>) -> bool {
    resolve_in_sysroot(sysroot, "/usr/sbin/nft").exists()
        || resolve_in_sysroot(sysroot, "/sbin/nft").exists()
        || resolve_in_sysroot(sysroot, "/etc/nftables.d").is_dir()
}

/// Detect whether the resident `ferro-gate daemon` process is currently running under `<sysroot>/proc`
/// (strictly ignores zombies and one-shot `ferro-gate sec|acme|stun` invocations).
fn is_gate_daemon_running(sysroot: Option<&Path>, metrics_alive: bool) -> bool {
    if metrics_alive {
        return true;
    }
    let proc_root = resolve_in_sysroot(sysroot, "/proc");
    let Ok(rd) = fs::read_dir(&proc_root) else {
        return false;
    };
    for ent in rd.flatten() {
        let fname = ent.file_name();
        let Some(s) = fname.to_str() else { continue };
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let pdir = ent.path();
        if let Ok(stat) = fs::read_to_string(pdir.join("stat")) {
            if let Some(rp) = stat.rfind(')') {
                if matches!(
                    stat[rp + 1..].trim_start().as_bytes().first(),
                    Some(b'Z' | b'X' | b'x')
                ) {
                    continue;
                }
            }
        }
        if let Ok(cmdline) = fs::read(pdir.join("cmdline")) {
            let argv: Vec<String> = cmdline
                .split(|&b| b == 0)
                .filter(|p| !p.is_empty())
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect();
            if argv.len() >= 2 {
                let base0 = argv[0].rsplit('/').next().unwrap_or(&argv[0]);
                if base0 == "ferro-gate" && argv[1] == "daemon" {
                    return true;
                }
                if matches!(base0, "ferro-core" | "zte-core" | "zwrt-core")
                    && argv.get(1).map(String::as_str) == Some("ferro-gate")
                    && argv.get(2).map(String::as_str) == Some("daemon")
                {
                    return true;
                }
            }
        }
    }
    false
}

fn reload_ferro_gate_live(sysroot: Option<&Path>, apply_sec_cli: bool) -> Result<(), String> {
    if !is_live_openwrt_sysroot(sysroot) {
        return Ok(());
    }
    if apply_sec_cli && Path::new("/usr/sbin/ferro-gate").exists() {
        let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
            "/usr/sbin/ferro-gate",
            &["sec", "apply"],
            RELOAD_TIMEOUT_MS,
        )?;
        if code != 0 {
            return Err(format!(
                "/usr/sbin/ferro-gate sec apply exited {code}: {}",
                stderr.trim()
            ));
        }
    }
    if Path::new("/etc/init.d/ferro-gate").exists() {
        let (code, _, stderr) = crate::live_hw::run_cmd_capture_timeout(
            "/etc/init.d/ferro-gate",
            &["reload"],
            RELOAD_TIMEOUT_MS,
        )?;
        if code != 0 {
            return Err(format!(
                "/etc/init.d/ferro-gate reload exited {code}: {}",
                stderr.trim()
            ));
        }
    }
    Ok(())
}

fn snapshot_gate_uci(sysroot: Option<&Path>) -> Option<Vec<u8>> {
    let p = resolve_in_sysroot(sysroot, FERRO_GATE_UCI_PATH);
    fs::read(&p).ok()
}

fn restore_gate_uci(sysroot: Option<&Path>, prev: Option<Vec<u8>>) {
    let p = resolve_in_sysroot(sysroot, FERRO_GATE_UCI_PATH);
    match prev {
        Some(bytes) => {
            let _ = write_atomic(&p, &bytes, 0o600);
        }
        None => {
            let _ = fs::remove_file(&p);
        }
    }
}

// ============================================================================
// Daemon metrics ingestion (graceful zeroed fallback when daemon is stopped)
// ============================================================================

#[derive(Debug, Clone, Default)]
struct ListenerLiveMetrics {
    in_flight: u64,
    total_reqs: u64,
    qps_10s: f64,
    rx_bps: u64,
    tx_bps: u64,
    waf_blocked: u64,
}

#[derive(Debug, Clone, Default)]
struct SiteLiveMetrics {
    in_flight: u64,
    total_reqs: u64,
    qps_10s: f64,
    rx_bps: u64,
    tx_bps: u64,
    upstream_health_raw: String,
}

#[derive(Debug, Clone, Default)]
struct VisitorLiveRow {
    ip: String,
    in_flight: u64,
    last_seen_sec: u64,
    reqs_60s: u64,
    bytes_60s: u64,
}

#[derive(Debug, Clone, Default)]
struct GateMetricsSnapshot {
    daemon_responded: bool,
    qps: u64,
    in_flight: u64,
    total_requests: u64,
    rx_bps: u64,
    tx_bps: u64,
    status_2xx_60s: u64,
    status_4xx_60s: u64,
    status_5xx_60s: u64,
    waf_blocked_60s: u64,
    waf_blocked_total: u64,
    active_ip_count: u64,
    sparkline_qps_60s: Vec<u64>,
    sparkline_rx_bps_60s: Vec<u64>,
    sparkline_tx_bps_60s: Vec<u64>,
    listeners: BTreeMap<String, ListenerLiveMetrics>,
    sites: BTreeMap<String, SiteLiveMetrics>,
    visitors: Vec<VisitorLiveRow>,
}

fn parse_u64_array(val: Option<&JsonValue>) -> Vec<u64> {
    let Some(arr) = val.and_then(JsonValue::as_array) else {
        return Vec::new();
    };
    arr.iter()
        .map(|v| {
            v.as_u64()
                .or_else(|| v.as_f64().filter(|f| f.is_finite() && *f >= 0.0).map(|f| f as u64))
                .unwrap_or(0)
        })
        .collect()
}

fn parse_gate_metrics_json(raw: &str) -> Option<GateMetricsSnapshot> {
    let val = JsonValue::parse(raw).ok()?;
    let mut snap = GateMetricsSnapshot {
        daemon_responded: true,
        ..GateMetricsSnapshot::default()
    };

    snap.qps = val
        .get_u64("qps")
        .or_else(|| val.get_f64("qps").filter(|f| *f >= 0.0).map(|f| f as u64))
        .unwrap_or(0);
    snap.in_flight = val.get_u64("in_flight").unwrap_or(0);
    snap.total_requests = val.get_u64("total_requests").unwrap_or(0);
    snap.rx_bps = val.get_u64("rx_bps").unwrap_or(0);
    snap.tx_bps = val.get_u64("tx_bps").unwrap_or(0);
    snap.status_2xx_60s = val.get_u64("status_2xx_60s").unwrap_or(0);
    snap.status_4xx_60s = val.get_u64("status_4xx_60s").unwrap_or(0);
    snap.status_5xx_60s = val.get_u64("status_5xx_60s").unwrap_or(0);
    snap.waf_blocked_60s = val.get_u64("waf_blocked_60s").unwrap_or(0);
    snap.waf_blocked_total = val.get_u64("waf_blocked_total").unwrap_or(0);
    snap.sparkline_qps_60s = parse_u64_array(
        val.get("sparkline_qps_60s")
            .or_else(|| val.get("sparkline_60s")),
    );
    snap.sparkline_rx_bps_60s = parse_u64_array(val.get("sparkline_rx_bps_60s"));
    snap.sparkline_tx_bps_60s = parse_u64_array(val.get("sparkline_tx_bps_60s"));

    if let Some(pairs) = val.get_obj("listeners") {
        for (id, lv) in pairs {
            snap.listeners.insert(
                id.clone(),
                ListenerLiveMetrics {
                    in_flight: lv.get_u64("in_flight").unwrap_or(0),
                    total_reqs: lv.get_u64("total_reqs").unwrap_or(0),
                    qps_10s: lv.get_f64("qps_10s").unwrap_or(0.0),
                    rx_bps: lv.get_u64("rx_bps").unwrap_or(0),
                    tx_bps: lv.get_u64("tx_bps").unwrap_or(0),
                    waf_blocked: lv.get_u64("waf_blocked").unwrap_or(0),
                },
            );
        }
    }

    if let Some(pairs) = val.get_obj("sites") {
        for (id, sv) in pairs {
            let uh = sv
                .get("upstream_health")
                .filter(|v| v.as_obj().is_some())
                .map(JsonValue::to_json_string)
                .unwrap_or_else(|| "{}".to_string());
            snap.sites.insert(
                id.clone(),
                SiteLiveMetrics {
                    in_flight: sv.get_u64("in_flight").unwrap_or(0),
                    total_reqs: sv.get_u64("total_reqs").unwrap_or(0),
                    qps_10s: sv.get_f64("qps_10s").unwrap_or(0.0),
                    rx_bps: sv.get_u64("rx_bps").unwrap_or(0),
                    tx_bps: sv.get_u64("tx_bps").unwrap_or(0),
                    upstream_health_raw: uh,
                },
            );
        }
    }

    if let Some(vis) = val.get("visitors").or_else(|| val.get("active_visitors")) {
        if let Some(arr) = vis.as_array() {
            for row in arr {
                let Some(ip) = row.get_str("ip") else {
                    continue;
                };
                snap.visitors.push(VisitorLiveRow {
                    ip: ip.to_string(),
                    in_flight: row.get_u64("in_flight").unwrap_or(0),
                    last_seen_sec: row.get_u64("last_seen_sec").unwrap_or(0),
                    reqs_60s: row
                        .get_u64("reqs_60s")
                        .or_else(|| row.get_u64("requests"))
                        .unwrap_or(0),
                    bytes_60s: row
                        .get_u64("bytes_60s")
                        .or_else(|| row.get_u64("bytes"))
                        .unwrap_or(0),
                });
            }
            snap.active_ip_count = val
                .get_u64("active_ip_count")
                .unwrap_or(snap.visitors.len() as u64);
        }
    } else {
        snap.active_ip_count = val.get_u64("active_ip_count").unwrap_or(0);
    }

    Some(snap)
}

fn fetch_gate_metrics(cfg: &GateConfig, sysroot: Option<&Path>) -> GateMetricsSnapshot {
    let sock_path = resolve_in_sysroot(sysroot, &cfg.global.metrics_sock);
    if sock_path.exists() {
        if let Some(raw) = query_daemon_metrics_json(&sock_path) {
            if let Some(parsed) = parse_gate_metrics_json(&raw) {
                return parsed;
            }
        }
    }
    GateMetricsSnapshot::default()
}

fn write_visitors_arr(
    w: &mut JsonWriter,
    visitors: &[VisitorLiveRow],
    banned_ips: &BTreeSet<String>,
    now_sec: u64,
) {
    w.begin_arr();
    for v in visitors {
        let ago = if v.last_seen_sec > 0 {
            now_sec.saturating_sub(v.last_seen_sec)
        } else {
            0
        };
        w.begin_obj();
        w.kv_str("ip", &v.ip);
        w.kv_u64("in_flight", v.in_flight);
        w.kv_u64("last_seen_sec", v.last_seen_sec);
        w.kv_u64("last_seen_ago_sec", ago);
        w.kv_u64("reqs_60s", v.reqs_60s);
        w.kv_u64("requests", v.reqs_60s);
        w.kv_u64("bytes_60s", v.bytes_60s);
        w.kv_u64("bytes", v.bytes_60s);
        w.kv_bool("banned", banned_ips.contains(&v.ip));
        w.end_obj();
    }
    w.end_arr();
}

fn write_u64_arr(w: &mut JsonWriter, key: &str, items: &[u64]) {
    w.key_arr(key);
    for &v in items {
        w.val_u64(v);
    }
    w.end_arr();
}

fn write_str_arr(w: &mut JsonWriter, key: &str, items: &[String]) {
    w.key_arr(key);
    for s in items {
        w.val_str(s);
    }
    w.end_arr();
}

fn write_u16_arr(w: &mut JsonWriter, key: &str, items: &[u16]) {
    w.key_arr(key);
    for &p in items {
        w.val_u64(p as u64);
    }
    w.end_arr();
}

fn write_metrics_obj(
    w: &mut JsonWriter,
    m: &GateMetricsSnapshot,
    banned_ips: &BTreeSet<String>,
    now_sec: u64,
) {
    w.begin_obj();
    w.kv_u64("qps", m.qps);
    w.kv_u64("in_flight", m.in_flight);
    w.kv_u64("total_requests", m.total_requests);
    w.kv_u64("rx_bps", m.rx_bps);
    w.kv_u64("tx_bps", m.tx_bps);
    w.kv_u64("status_2xx_60s", m.status_2xx_60s);
    w.kv_u64("status_4xx_60s", m.status_4xx_60s);
    w.kv_u64("status_5xx_60s", m.status_5xx_60s);
    w.kv_u64("waf_blocked_60s", m.waf_blocked_60s);
    w.kv_u64("waf_blocked_total", m.waf_blocked_total);
    w.kv_u64("active_ip_count", m.active_ip_count);
    write_u64_arr(w, "sparkline_qps_60s", &m.sparkline_qps_60s);
    write_u64_arr(w, "sparkline_rx_bps_60s", &m.sparkline_rx_bps_60s);
    write_u64_arr(w, "sparkline_tx_bps_60s", &m.sparkline_tx_bps_60s);
    w.key("visitors");
    write_visitors_arr(w, &m.visitors, banned_ips, now_sec);
    w.end_obj();
}

// ============================================================================
// Shared sanitized JSON writers (NEVER emit raw secrets!)
// ============================================================================

fn write_global_obj(w: &mut JsonWriter, cfg: &GateConfig) {
    w.begin_obj();
    w.kv_bool("enabled", cfg.global.enabled);
    w.kv_u64("max_conns", cfg.global.max_conns as u64);
    w.kv_str("metrics_sock", &cfg.global.metrics_sock);
    w.kv_str("certs_dir", &cfg.global.certs_dir);
    w.kv_bool("acme_auto_renew", cfg.global.acme_auto_renew);
    w.kv_bool("needs_daemon", cfg.needs_daemon());
    w.kv_bool("needs_nft_sec", cfg.needs_nft_sec());
    w.end_obj();
}

fn write_capabilities_obj(w: &mut JsonWriter, tls: &TlsCapabilities, nft_available: bool) {
    w.begin_obj();
    w.kv_bool("libssl_available", tls.libssl_available);
    w.kv_bool("libcrypto_available", tls.libcrypto_available);
    w.kv_bool("ktls_supported", tls.ktls_supported);
    w.kv_bool("nft_available", nft_available);
    w.end_obj();
}

fn write_listeners_arr(
    w: &mut JsonWriter,
    cfg: &GateConfig,
    metrics: Option<&GateMetricsSnapshot>,
) {
    w.begin_arr();
    for l in &cfg.listeners {
        let site_count = cfg.sites.iter().filter(|s| s.listener_id == l.id).count() as u64;
        let lm = metrics.and_then(|m| m.listeners.get(&l.id));
        w.begin_obj();
        w.kv_str("id", &l.id);
        w.kv_str("name", &l.name);
        w.kv_bool("enabled", l.enabled);
        w.kv_str("listen_addr", &l.listen_addr);
        w.kv_u64("port", l.port as u64);
        w.kv_str("protocol", l.protocol.as_str());
        w.kv_str("default_action", l.default_action.as_str());
        w.kv_str("mux_ssh_target", &l.mux_ssh_target);
        w.kv_str("mux_fallback_target", &l.mux_fallback_target);
        w.kv_str("tls_cert_id", &l.tls_cert_id);
        w.kv_bool("waf_enabled", l.waf_enabled);
        w.kv_u64("waf_rps", l.waf_rps as u64);
        w.kv_u64("waf_burst", l.waf_burst as u64);
        write_str_arr(w, "waf_block_ua", &l.waf_block_ua);
        w.kv_bool("waf_escalate_ips", l.waf_escalate_ips);
        w.kv_u64("site_count", site_count);
        w.kv_u64("in_flight", lm.map(|v| v.in_flight).unwrap_or(0));
        w.kv_u64("total_reqs", lm.map(|v| v.total_reqs).unwrap_or(0));
        w.kv_f64("qps", lm.map(|v| v.qps_10s).unwrap_or(0.0), 2);
        w.kv_f64("qps_10s", lm.map(|v| v.qps_10s).unwrap_or(0.0), 2);
        w.kv_u64("rx_bps", lm.map(|v| v.rx_bps).unwrap_or(0));
        w.kv_u64("tx_bps", lm.map(|v| v.tx_bps).unwrap_or(0));
        w.kv_u64("waf_blocked", lm.map(|v| v.waf_blocked).unwrap_or(0));
        w.end_obj();
    }
    w.end_arr();
}

fn write_sites_arr(
    w: &mut JsonWriter,
    sites: &[SiteConfig],
    metrics: Option<&GateMetricsSnapshot>,
) {
    w.begin_arr();
    for s in sites {
        let sm = metrics.and_then(|m| m.sites.get(&s.id));
        let healthy = sm
            .map(|v| {
                let raw = v.upstream_health_raw.as_str();
                if raw == "{}" {
                    true
                } else {
                    raw.contains(":true")
                }
            })
            .unwrap_or(true);
        w.begin_obj();
        w.kv_str("id", &s.id);
        w.kv_str("name", &s.name);
        w.kv_bool("enabled", s.enabled);
        w.kv_str("listener_id", &s.listener_id);
        write_str_arr(w, "domains", &s.domains);
        w.kv_str("path_prefix", &s.path_prefix);
        w.kv_str("mode", s.mode.as_str());
        write_str_arr(w, "upstreams", &s.upstreams);
        write_str_arr(w, "backup_upstreams", &s.backup_upstreams);
        w.kv_str("static_root", &s.static_root);
        w.kv_str("redirect_url", &s.redirect_url);
        w.kv_u64("fixed_status", s.fixed_status as u64);
        w.kv_str("fixed_body", &s.fixed_body);
        w.kv_str("tls_cert_id", &s.tls_cert_id);
        w.kv_str("health_path", &s.health_path);
        w.kv_bool("strip_prefix", s.strip_prefix);
        w.kv_bool("preserve_host", s.preserve_host);
        w.kv_str("group", &s.group);
        w.kv_bool("healthy", healthy);
        w.kv_u64("in_flight", sm.map(|v| v.in_flight).unwrap_or(0));
        w.kv_u64("total_reqs", sm.map(|v| v.total_reqs).unwrap_or(0));
        w.kv_f64("qps", sm.map(|v| v.qps_10s).unwrap_or(0.0), 2);
        w.kv_f64("qps_10s", sm.map(|v| v.qps_10s).unwrap_or(0.0), 2);
        w.kv_u64("rx_bps", sm.map(|v| v.rx_bps).unwrap_or(0));
        w.kv_u64("tx_bps", sm.map(|v| v.tx_bps).unwrap_or(0));
        w.kv_raw(
            "upstream_health",
            sm.map(|v| v.upstream_health_raw.as_str()).unwrap_or("{}"),
        );
        w.end_obj();
    }
    w.end_arr();
}

fn write_acme_arr(w: &mut JsonWriter, cfg: &GateConfig, sysroot: Option<&Path>) {
    w.begin_arr();
    for a in &cfg.acme {
        let cert_rel = format!("{}/{}/fullchain.pem", cfg.global.certs_dir, a.id);
        let cert_path = resolve_in_sysroot(sysroot, &cert_rel);
        let cert_present = cert_path.is_file();
        let expires_at = if a.expires_at > 0 {
            a.expires_at
        } else if cert_present {
            read_cert_expiry_epoch(&cert_path).unwrap_or(0)
        } else {
            0
        };

        w.begin_obj();
        w.kv_str("id", &a.id);
        w.kv_str("name", &a.name);
        w.kv_bool("enabled", a.enabled);
        write_str_arr(w, "domains", &a.domains);
        w.kv_str("ca", a.ca.as_str());
        w.kv_str("email", &a.email);
        w.kv_str("dns_provider", &a.dns_provider);
        w.kv_str("ddns_section", &a.ddns_section);
        // Secrets strictly redacted — NEVER emit raw api_id / api_secret!
        w.kv_bool("has_api_id", !a.api_id.is_empty());
        w.kv_bool("has_api_secret", !a.api_secret.is_empty());
        w.kv_str("zone", &a.zone);
        w.kv_bool("apply_to_uhttpd", a.apply_to_uhttpd);
        w.kv_u64("renew_before_days", a.renew_before_days as u64);
        w.kv_bool("cert_present", cert_present);
        w.kv_u64("last_issued_at", a.last_issued_at);
        w.kv_u64("expires_at", expires_at);
        w.kv_str("last_error", &a.last_error);
        w.end_obj();
    }
    w.end_arr();
}

fn write_stuns_arr(w: &mut JsonWriter, stuns: &[StunConfig]) {
    w.begin_arr();
    for st in stuns {
        w.begin_obj();
        w.kv_str("id", &st.id);
        w.kv_str("name", &st.name);
        w.kv_bool("enabled", st.enabled);
        w.kv_str("protocol", st.protocol.as_str());
        w.kv_u64("listen_port", st.listen_port as u64);
        w.kv_str("target_addr", &st.target_addr);
        w.kv_u64("target_port", st.target_port as u64);
        w.kv_str("stun_server", &st.stun_server);
        w.kv_u64("keepalive_sec", st.keepalive_sec as u64);
        w.kv_bool("sync_fw4", st.sync_fw4);
        w.kv_str("sync_dns_provider", &st.sync_dns_provider);
        w.kv_str("sync_ddns_section", &st.sync_ddns_section);
        w.kv_str("sync_dns_domain", &st.sync_dns_domain);
        w.kv_str("sync_dns_record_type", &st.sync_dns_record_type);
        // Redact webhook URL (may embed bearer/hook tokens)
        w.kv_bool("has_webhook", !st.sync_webhook_url.is_empty());
        w.kv_str("mapped_ip", &st.mapped_ip);
        w.kv_u64("mapped_port", st.mapped_port as u64);
        w.kv_u64("last_probe_at", st.last_probe_at);
        w.kv_str("last_error", &st.last_error);
        w.end_obj();
    }
    w.end_arr();
}

fn write_ddns_candidates_arr(w: &mut JsonWriter, items: &[DdnsReuseCandidate]) {
    w.begin_arr();
    for c in items {
        w.begin_obj();
        w.kv_str("section", &c.section);
        w.kv_str("provider", &c.provider);
        w.kv_str("domain", &c.domain);
        w.kv_bool("has_credentials", c.has_credentials);
        w.end_obj();
    }
    w.end_arr();
}

fn write_sec_config_obj(w: &mut JsonWriter, cfg: &GateConfig) {
    w.begin_obj();
    w.kv_bool("ips_enabled", cfg.sec.ips_enabled);
    w.kv_u64("ban_ttl_sec", cfg.sec.ban_ttl_sec as u64);
    w.kv_u64("ssh_bruteforce_limit", cfg.sec.ssh_bruteforce_limit as u64);
    w.kv_u64("web_bruteforce_limit", cfg.sec.web_bruteforce_limit as u64);
    w.kv_u64("port_scan_limit", cfg.sec.port_scan_limit as u64);
    write_u16_arr(w, "protected_ports", &cfg.sec.protected_ports);
    write_str_arr(w, "allowlist", &cfg.sec.allowlist);
    w.kv_bool("knock_enabled", cfg.sec.knock_enabled);
    write_u16_arr(w, "knock_sequence", &cfg.sec.knock_sequence);
    w.kv_u64("knock_stage_ttl_sec", cfg.sec.knock_stage_ttl_sec as u64);
    w.kv_u64("knock_open_ttl_sec", cfg.sec.knock_open_ttl_sec as u64);
    write_u16_arr(w, "knock_target_ports", &cfg.sec.knock_target_ports);
    w.end_obj();
}

fn write_nft_entries_arr(w: &mut JsonWriter, entries: &[NftEntry], default_reason: &str) {
    w.begin_arr();
    for e in entries {
        w.begin_obj();
        w.kv_str("ip", &e.ip);
        w.kv_str("family", &e.family);
        w.kv_u64("expires_sec", e.expires_sec);
        w.kv_u64("ttl_sec", e.expires_sec);
        w.kv_u64("packets", e.packets);
        w.kv_u64("bytes", e.bytes);
        w.kv_str("reason", default_reason);
        w.end_obj();
    }
    w.end_arr();
}

fn write_sec_live_obj(w: &mut JsonWriter, live: &SecLiveStatus) {
    w.begin_obj();
    w.kv_bool("ips_active", live.ips_active);
    w.kv_bool("knock_active", live.knock_active);
    w.kv_u64("banned_count", live.banned.len() as u64);
    w.kv_u64("knocked_count", live.knocked.len() as u64);
    w.key("banned");
    write_nft_entries_arr(w, &live.banned, "ips");
    w.key("knocked");
    write_nft_entries_arr(w, &live.knocked, "knocked");
    w.end_obj();
}

// ============================================================================
// JSON request field parsers (strict types + friendly coercion)
// ============================================================================

fn parse_req_json(req: &HttpRequest, req_id: &str) -> Result<JsonValue, HttpResponse> {
    let body_str = std::str::from_utf8(&req.body).map_err(|_| {
        HttpResponse::error_json(400, "VALIDATION_ERROR", "request body must be UTF-8 JSON", req_id)
    })?;
    let val = JsonValue::parse(body_str.trim()).map_err(|e| {
        HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("invalid JSON body: {e}"),
            req_id,
        )
    })?;
    if val.as_obj().is_none() {
        return Err(HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "request body must be a JSON object",
            req_id,
        ));
    }
    Ok(val)
}

fn jv_bool(obj: &JsonValue, key: &str) -> Result<Option<bool>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if let Some(b) = v.as_bool() {
        return Ok(Some(b));
    }
    if let Some(n) = v.as_u64() {
        return Ok(Some(n != 0));
    }
    if let Some(s) = v.as_str() {
        return match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(Some(true)),
            "0" | "false" | "no" | "off" => Ok(Some(false)),
            _ => Err(format!("field '{key}' must be a boolean")),
        };
    }
    Err(format!("field '{key}' must be a boolean"))
}

fn jv_u16(obj: &JsonValue, key: &str) -> Result<Option<u16>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if let Some(n) = v.as_u64() {
        return u16::try_from(n)
            .map(Some)
            .map_err(|_| format!("field '{key}' out of u16 range (0..=65535)"));
    }
    if let Some(s) = v.as_str() {
        return s
            .trim()
            .parse::<u16>()
            .map(Some)
            .map_err(|_| format!("field '{key}' must be a valid port/u16 integer"));
    }
    Err(format!("field '{key}' must be an integer"))
}

fn jv_u32(obj: &JsonValue, key: &str) -> Result<Option<u32>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if let Some(n) = v.as_u64() {
        return u32::try_from(n)
            .map(Some)
            .map_err(|_| format!("field '{key}' out of u32 range"));
    }
    if let Some(s) = v.as_str() {
        return s
            .trim()
            .parse::<u32>()
            .map(Some)
            .map_err(|_| format!("field '{key}' must be a valid non-negative integer"));
    }
    Err(format!("field '{key}' must be a non-negative integer"))
}

fn jv_str(obj: &JsonValue, key: &str) -> Option<String> {
    obj.get_str(key).map(|s| s.trim().to_string())
}

fn jv_str_list(obj: &JsonValue, key: &str) -> Result<Option<Vec<String>>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(Some(Vec::new()));
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let Some(s) = item.as_str() else {
                return Err(format!("field '{key}' elements must be strings"));
            };
            let t = s.trim();
            if !t.is_empty() {
                out.push(t.to_string());
            }
        }
        return Ok(Some(out));
    }
    if let Some(s) = v.as_str() {
        let out = s
            .split(|c: char| c == ',' || c.is_ascii_whitespace())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();
        return Ok(Some(out));
    }
    Err(format!("field '{key}' must be an array of strings"))
}

fn jv_u16_list(obj: &JsonValue, key: &str) -> Result<Option<Vec<u16>>, String> {
    let Some(v) = obj.get(key) else {
        return Ok(None);
    };
    if v.is_null() {
        return Ok(Some(Vec::new()));
    }
    if let Some(arr) = v.as_array() {
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            let port = if let Some(n) = item.as_u64() {
                u16::try_from(n).map_err(|_| format!("invalid port in '{key}'"))?
            } else if let Some(s) = item.as_str() {
                s.trim()
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port '{s}' in '{key}'"))?
            } else {
                return Err(format!("field '{key}' elements must be port numbers"));
            };
            out.push(port);
        }
        return Ok(Some(out));
    }
    if let Some(s) = v.as_str() {
        let mut out = Vec::new();
        for tok in s.split(|c: char| c == ',' || c.is_ascii_whitespace()) {
            let t = tok.trim();
            if t.is_empty() {
                continue;
            }
            let port = t
                .parse::<u16>()
                .map_err(|_| format!("invalid port '{t}' in '{key}'"))?;
            out.push(port);
        }
        return Ok(Some(out));
    }
    Err(format!("field '{key}' must be an array of port numbers"))
}

fn parse_listener_from_json(
    obj: &JsonValue,
    existing: Option<&ListenerConfig>,
) -> Result<ListenerConfig, String> {
    let mut l = existing.cloned().unwrap_or_default();
    if let Some(id) = jv_str(obj, "id") {
        l.id = id;
    }
    validate_uci_id(&l.id, "listener.id")?;
    if let Some(name) = jv_str(obj, "name") {
        l.name = if name.is_empty() { l.id.clone() } else { name };
    } else if l.name.is_empty() {
        l.name = l.id.clone();
    }
    if let Some(v) = jv_bool(obj, "enabled")? {
        l.enabled = v;
    }
    if let Some(v) = jv_str(obj, "listen_addr") {
        if !v.is_empty() {
            l.listen_addr = v;
        }
    }
    if let Some(v) = jv_u16(obj, "port")? {
        l.port = v;
    }
    if let Some(v) = jv_str(obj, "protocol") {
        l.protocol = ListenerProto::parse(&v);
    }
    if let Some(v) = jv_str(obj, "default_action") {
        l.default_action = DefaultAction::parse(&v);
    }
    if obj.get("mux_ssh_target").is_some() {
        l.mux_ssh_target = jv_str(obj, "mux_ssh_target").unwrap_or_default();
    }
    if obj.get("mux_fallback_target").is_some() {
        l.mux_fallback_target = jv_str(obj, "mux_fallback_target").unwrap_or_default();
    }
    if obj.get("tls_cert_id").is_some() {
        l.tls_cert_id = jv_str(obj, "tls_cert_id").unwrap_or_default();
    }
    if let Some(v) = jv_bool(obj, "waf_enabled")? {
        l.waf_enabled = v;
    }
    if let Some(v) = jv_u32(obj, "waf_rps")? {
        l.waf_rps = v.min(100_000);
    }
    if let Some(v) = jv_u32(obj, "waf_burst")? {
        l.waf_burst = v.min(100_000);
    }
    if let Some(v) = jv_str_list(obj, "waf_block_ua")? {
        l.waf_block_ua = v;
    }
    if let Some(v) = jv_bool(obj, "waf_escalate_ips")? {
        l.waf_escalate_ips = v;
    }
    Ok(l)
}

fn parse_site_from_json(
    obj: &JsonValue,
    existing: Option<&SiteConfig>,
) -> Result<SiteConfig, String> {
    let mut s = existing.cloned().unwrap_or_default();
    if let Some(id) = jv_str(obj, "id") {
        s.id = id;
    }
    validate_uci_id(&s.id, "site.id")?;
    if let Some(name) = jv_str(obj, "name") {
        s.name = if name.is_empty() { s.id.clone() } else { name };
    } else if s.name.is_empty() {
        s.name = s.id.clone();
    }
    if let Some(v) = jv_bool(obj, "enabled")? {
        s.enabled = v;
    }
    if obj.get("listener_id").is_some() {
        s.listener_id = jv_str(obj, "listener_id").unwrap_or_default();
    }
    if let Some(v) = jv_str_list(obj, "domains")? {
        s.domains = v;
    }
    if let Some(v) = jv_str(obj, "path_prefix") {
        s.path_prefix = if v.is_empty() { "/".to_string() } else { v };
    }
    if let Some(v) = jv_str(obj, "mode") {
        s.mode = SiteMode::parse(&v);
    }
    if let Some(v) = jv_str_list(obj, "upstreams")? {
        s.upstreams = v;
    }
    if let Some(v) = jv_str_list(obj, "backup_upstreams")? {
        s.backup_upstreams = v;
    }
    if obj.get("static_root").is_some() {
        s.static_root = jv_str(obj, "static_root").unwrap_or_default();
    }
    if obj.get("redirect_url").is_some() {
        s.redirect_url = jv_str(obj, "redirect_url").unwrap_or_default();
    }
    if let Some(v) = jv_u16(obj, "fixed_status")? {
        s.fixed_status = v;
    }
    if obj.get("fixed_body").is_some() {
        s.fixed_body = jv_str(obj, "fixed_body").unwrap_or_default();
    }
    if obj.get("tls_cert_id").is_some() {
        s.tls_cert_id = jv_str(obj, "tls_cert_id").unwrap_or_default();
    }
    if obj.get("health_path").is_some() {
        s.health_path = jv_str(obj, "health_path").unwrap_or_default();
    }
    if let Some(v) = jv_bool(obj, "strip_prefix")? {
        s.strip_prefix = v;
    }
    if let Some(v) = jv_bool(obj, "preserve_host")? {
        s.preserve_host = v;
    }
    if obj.get("group").is_some() {
        s.group = jv_str(obj, "group").unwrap_or_default();
    }
    Ok(s)
}

fn parse_acme_from_json(
    obj: &JsonValue,
    existing: Option<&AcmeConfig>,
    clear_secret: bool,
) -> Result<AcmeConfig, String> {
    let mut a = existing.cloned().unwrap_or_default();
    if let Some(id) = jv_str(obj, "id") {
        a.id = id;
    }
    validate_uci_id(&a.id, "acme.id")?;
    if let Some(name) = jv_str(obj, "name") {
        a.name = if name.is_empty() { a.id.clone() } else { name };
    } else if a.name.is_empty() {
        a.name = a.id.clone();
    }
    if let Some(v) = jv_bool(obj, "enabled")? {
        a.enabled = v;
    }
    if let Some(v) = jv_str_list(obj, "domains")? {
        a.domains = v;
    }
    if let Some(v) = jv_str(obj, "ca") {
        a.ca = AcmeCa::parse(&v);
    }
    if obj.get("email").is_some() {
        a.email = jv_str(obj, "email").unwrap_or_default();
    }
    if let Some(v) = jv_str(obj, "dns_provider") {
        if !v.is_empty() {
            a.dns_provider = v.to_ascii_lowercase();
        }
    }
    if obj.get("ddns_section").is_some() {
        a.ddns_section = jv_str(obj, "ddns_section").unwrap_or_default();
    }
    if clear_secret {
        a.api_id.clear();
        a.api_secret.clear();
    } else {
        // Preserve existing credentials when omitted or empty on update.
        if let Some(v) = jv_str(obj, "api_id") {
            if !v.is_empty() {
                a.api_id = v;
            }
        }
        if let Some(v) = jv_str(obj, "api_secret") {
            if !v.is_empty() {
                a.api_secret = v;
            }
        }
    }
    if obj.get("zone").is_some() {
        a.zone = jv_str(obj, "zone").unwrap_or_default();
    }
    if let Some(v) = jv_bool(obj, "apply_to_uhttpd")? {
        a.apply_to_uhttpd = v;
    }
    if let Some(v) = jv_u32(obj, "renew_before_days")? {
        a.renew_before_days = v.clamp(1, 60);
    }
    Ok(a)
}

fn parse_stun_from_json(
    obj: &JsonValue,
    existing: Option<&StunConfig>,
    clear_webhook: bool,
) -> Result<StunConfig, String> {
    let mut st = existing.cloned().unwrap_or_default();
    if let Some(id) = jv_str(obj, "id") {
        st.id = id;
    }
    validate_uci_id(&st.id, "stun.id")?;
    if let Some(name) = jv_str(obj, "name") {
        st.name = if name.is_empty() { st.id.clone() } else { name };
    } else if st.name.is_empty() {
        st.name = st.id.clone();
    }
    if let Some(v) = jv_bool(obj, "enabled")? {
        st.enabled = v;
    }
    if let Some(v) = jv_str(obj, "protocol") {
        st.protocol = StunProto::parse(&v);
    }
    if let Some(v) = jv_u16(obj, "listen_port")? {
        st.listen_port = v;
    }
    if let Some(v) = jv_str(obj, "target_addr") {
        if !v.is_empty() {
            st.target_addr = v;
        }
    }
    if let Some(v) = jv_u16(obj, "target_port")? {
        st.target_port = v;
    }
    if let Some(v) = jv_str(obj, "stun_server") {
        if !v.is_empty() {
            st.stun_server = v;
        }
    }
    if let Some(v) = jv_u32(obj, "keepalive_sec")? {
        st.keepalive_sec = v.clamp(5, 300);
    }
    if let Some(v) = jv_bool(obj, "sync_fw4")? {
        st.sync_fw4 = v;
    }
    if obj.get("sync_dns_provider").is_some() {
        st.sync_dns_provider = jv_str(obj, "sync_dns_provider").unwrap_or_default();
    }
    if obj.get("sync_ddns_section").is_some() {
        st.sync_ddns_section = jv_str(obj, "sync_ddns_section").unwrap_or_default();
    }
    if obj.get("sync_dns_domain").is_some() {
        st.sync_dns_domain = jv_str(obj, "sync_dns_domain").unwrap_or_default();
    }
    if let Some(v) = jv_str(obj, "sync_dns_record_type") {
        if !v.is_empty() {
            st.sync_dns_record_type = v.to_ascii_uppercase();
        }
    }
    if clear_webhook {
        st.sync_webhook_url.clear();
    } else if let Some(v) = jv_str(obj, "sync_webhook_url") {
        // Preserve existing webhook secret URL when omitted or empty on update.
        if !v.is_empty() {
            st.sync_webhook_url = v;
        }
    }
    Ok(st)
}

// ============================================================================
// Hardware topology collector for `GET /api/gate/topology` & SSE `gate.delta`
// ============================================================================

fn read_netdev_link_state(sysroot: Option<&Path>, dev: &str) -> (bool, u64) {
    let base = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{dev}"));
    let carrier = fs::read_to_string(base.join("carrier"))
        .ok()
        .map(|s| s.trim() == "1");
    let oper = fs::read_to_string(base.join("operstate"))
        .ok()
        .map(|s| s.trim().to_ascii_lowercase());
    let up = match carrier {
        Some(c) => c,
        None => matches!(oper.as_deref(), Some("up")),
    };
    let speed = if up {
        fs::read_to_string(base.join("speed"))
            .ok()
            .and_then(|s| s.trim().parse::<i64>().ok())
            .filter(|&v| v > 0)
            .map(|v| v as u64)
            .unwrap_or(0)
    } else {
        0
    };
    (up, speed)
}

struct TopologyClientSummary {
    ip: String,
    mac: String,
    hostname: String,
    interface: String,
    wireless: bool,
}

fn is_multicast_or_zero_mac(mac: &str) -> bool {
    let clean = mac.trim();
    let mut parts = clean.split(':');
    let Some(first_hex) = parts.next() else {
        return true;
    };
    if parts.count() != 5 || clean.eq_ignore_ascii_case("00:00:00:00:00:00") {
        return true;
    }
    match u8::from_str_radix(first_hex, 16) {
        Ok(b) => (b & 0x01) != 0,
        Err(_) => true,
    }
}

fn strip_ip_suffix(ip: &str) -> &str {
    let s = ip.trim();
    let s = s.split('%').next().unwrap_or(s);
    s.split('/').next().unwrap_or(s)
}

fn is_link_local_ipv6(ip: &str) -> bool {
    match strip_ip_suffix(ip).parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => (v6.segments()[0] & 0xffc0) == 0xfe80,
        _ => false,
    }
}

fn is_non_client_ip(ip: &str) -> bool {
    let clean = strip_ip_suffix(ip);
    let Ok(addr) = clean.parse::<IpAddr>() else {
        return true;
    };
    match addr {
        IpAddr::V4(v4) => {
            v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_link_local()
                || v4.octets()[0] >= 240
        }
        IpAddr::V6(v6) => {
            v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn is_lan_client_device(dev: &str) -> bool {
    let d = dev.trim().to_ascii_lowercase();
    d.is_empty()
        || d == "br-lan"
        || d.starts_with("lan")
        || d.starts_with("wlan")
        || d.starts_with("wl")
        || d.starts_with("phy")
        || d.starts_with("zte-mld")
        || d.starts_with("fttr")
        || d.starts_with("mesh")
}

fn is_valid_topology_neighbor(ip: &str, mac: &str, state: &str, device: &str) -> bool {
    if is_multicast_or_zero_mac(mac) || is_non_client_ip(ip) || !is_lan_client_device(device) {
        return false;
    }
    matches!(
        state.trim().to_ascii_uppercase().as_str(),
        "REACHABLE" | "STALE" | "DELAY" | "PROBE"
    )
}

fn resolve_wan_l3_device(s: &UciSection, all_sections: &[UciSection]) -> String {
    let dev = s.opt("device").or_else(|| s.opt("ifname")).unwrap_or("").trim();
    let proto = s.opt("proto").unwrap_or("none").trim();
    if let Some(parent_name) = dev.strip_prefix('@') {
        if let Some(parent) = all_sections
            .iter()
            .find(|p| p.stype == "interface" && p.name == parent_name)
        {
            let p_proto = parent.opt("proto").unwrap_or("none").trim();
            if p_proto.eq_ignore_ascii_case("pppoe") {
                return format!("pppoe-{parent_name}");
            }
            if let Some(p_dev) = parent.opt("device").or_else(|| parent.opt("ifname")) {
                let trimmed = p_dev.trim();
                if !trimmed.is_empty() && !trimmed.starts_with('@') {
                    return trimmed.to_string();
                }
            }
        }
        return format!("pppoe-{parent_name}");
    }
    if proto.eq_ignore_ascii_case("pppoe") {
        return format!("pppoe-{}", s.name);
    }
    dev.to_string()
}

struct WanTopologyRow {
    name: String,
    proto: String,
    device: String,
    up: bool,
    speed_mbps: u64,
    ipv4: String,
    ipv6: String,
    gateway: String,
}

fn resolve_wan_topology_entry(
    s: &UciSection,
    all_sections: &[UciSection],
    iface_addrs: &BTreeMap<String, crate::live_hw::LiveIfaceAddr>,
    sysroot: Option<&Path>,
) -> WanTopologyRow {
    let dev = s.opt("device").or_else(|| s.opt("ifname")).unwrap_or("").trim();
    let proto = s.opt("proto").unwrap_or("none").trim();
    let l3_dev = resolve_wan_l3_device(s, all_sections);
    let addr_info = if !l3_dev.is_empty() {
        iface_addrs.get(&l3_dev).or_else(|| iface_addrs.get(&s.name))
    } else {
        iface_addrs.get(dev).or_else(|| iface_addrs.get(&s.name))
    };
    let (l3_up, l3_speed) = if !l3_dev.is_empty() {
        read_netdev_link_state(sysroot, &l3_dev)
    } else {
        (false, 0)
    };
    let (phys_up, phys_speed) = if !dev.is_empty() && !dev.starts_with('@') {
        read_netdev_link_state(sysroot, dev)
    } else {
        (false, 0)
    };
    let is_v6_only = proto.eq_ignore_ascii_case("dhcpv6") || s.name.ends_with('6');
    let ipv4 = if is_v6_only {
        String::new()
    } else {
        addr_info.map(|a| a.ipv4.clone()).unwrap_or_default()
    };
    let ipv6 = addr_info
        .map(|a| a.ipv6.as_str())
        .filter(|v| !v.is_empty() && !is_link_local_ipv6(v))
        .unwrap_or("")
        .to_string();
    let up = if is_v6_only {
        !ipv6.is_empty()
    } else if proto.eq_ignore_ascii_case("pppoe") {
        !ipv4.is_empty() || !ipv6.is_empty() || l3_up
    } else {
        !ipv4.is_empty() || !ipv6.is_empty() || l3_up || phys_up
    };
    let speed_mbps = if l3_speed > 0 { l3_speed } else { phys_speed };
    let gateway = addr_info
        .map(|a| a.gateway.as_str())
        .filter(|g| !is_v6_only || g.contains(':'))
        .unwrap_or("")
        .to_string();
    WanTopologyRow {
        name: s.name.clone(),
        proto: proto.to_string(),
        device: if !l3_dev.is_empty() { l3_dev } else { dev.to_string() },
        up,
        speed_mbps,
        ipv4,
        ipv6,
        gateway,
    }
}

fn is_pon_online(p: &crate::live_hw::LivePonDetail) -> bool {
    let st = p.o_state.trim().to_ascii_uppercase();
    if st == "O5"
        || st.starts_with("O5 ")
        || st.starts_with("O5(")
        || st == "EPON_LINK_UP"
        || st == "LINK_UP"
        || st == "REGISTERED"
        || st == "AUTHENTICATED"
    {
        return true;
    }
    (st.is_empty() || st == "UNKNOWN") && p.los == Some(false)
}

fn write_pon_topology_obj(
    w: &mut JsonWriter,
    board: &BoardCapabilities,
    pon_detail: Option<&crate::live_hw::LivePonDetail>,
) {
    w.key_obj("pon");
    w.kv_bool("supported", board.has_pon);
    if let Some(p) = pon_detail {
        let online = is_pon_online(p);
        w.kv_str("mode", &p.mode);
        w.kv_str("state", &p.o_state);
        w.kv_str("o_state", &p.o_state);
        w.kv_str("o_state_label", &p.o_state_label);
        w.kv_bool("registered", online);
        match p.rx_dbm {
            Some(v) => {
                w.kv_f64("rx_dbm", v, 2);
                w.kv_f64("rx_power_dbm", v, 2);
            }
            None => {
                w.kv_null("rx_dbm");
                w.kv_null("rx_power_dbm");
            }
        }
        match p.tx_dbm {
            Some(v) => {
                w.kv_f64("tx_dbm", v, 2);
                w.kv_f64("tx_power_dbm", v, 2);
            }
            None => {
                w.kv_null("tx_dbm");
                w.kv_null("tx_power_dbm");
            }
        }
        match p.temp_c {
            Some(v) => w.kv_f64("temp_c", v, 1),
            None => w.kv_null("temp_c"),
        }
        w.kv_bool("online", online);
    } else {
        w.kv_str("mode", if board.has_pon { "unknown" } else { "none" });
        w.kv_str("state", "unknown");
        w.kv_str("o_state", "unknown");
        w.kv_str("o_state_label", "");
        w.kv_bool("registered", false);
        w.kv_null("rx_dbm");
        w.kv_null("rx_power_dbm");
        w.kv_null("tx_dbm");
        w.kv_null("tx_power_dbm");
        w.kv_null("temp_c");
        w.kv_bool("online", false);
    }
    w.end_obj();
}

fn is_lan_switch_port(p: &crate::snapshot::BoardPortInfo) -> bool {
    !p.role.eq_ignore_ascii_case("wan")
        && !p.role.eq_ignore_ascii_case("pon")
        && !p.role.eq_ignore_ascii_case("mini_olt")
        && !p.role.eq_ignore_ascii_case("conduit")
        && !p.kind.eq_ignore_ascii_case("pon")
        && !p.kind.eq_ignore_ascii_case("fttr")
        && !p.id.eq_ignore_ascii_case("pon")
}

fn select_top_topology_clients(mut rows: Vec<TopologyClientSummary>) -> Vec<TopologyClientSummary> {
    rows.sort_by(|a, b| {
        let score = |c: &TopologyClientSummary| -> u8 {
            let has_name = u8::from(!c.hostname.is_empty()) * 4;
            let has_v4 = u8::from(!c.ip.is_empty() && !c.ip.contains(':')) * 2;
            let has_ip = u8::from(!c.ip.is_empty());
            has_name + has_v4 + has_ip
        };
        score(b).cmp(&score(a)).then_with(|| a.mac.cmp(&b.mac))
    });
    if rows.len() <= 16 {
        return rows;
    }
    let (wifi, wired): (Vec<_>, Vec<_>) = rows.into_iter().partition(|c| c.wireless);
    let wifi_take = wifi.len().min(8.max(16usize.saturating_sub(wired.len())));
    let wired_take = wired.len().min(16 - wifi_take);
    wifi.into_iter()
        .take(wifi_take)
        .chain(wired.into_iter().take(wired_take))
        .collect()
}

fn collect_topology_clients(
    sysroot: Option<&Path>,
    wifi_map: &BTreeMap<String, crate::live_hw::WifiClientInfo>,
) -> (usize, Vec<TopologyClientSummary>) {
    let mut by_mac: BTreeMap<String, TopologyClientSummary> = BTreeMap::new();

    // 1. DHCPv4 leases (`/tmp/dhcp.leases`)
    if let Ok(raw) = fs::read_to_string(resolve_in_sysroot(sysroot, "/tmp/dhcp.leases")) {
        for line in raw.lines() {
            let toks: Vec<&str> = line.split_ascii_whitespace().collect();
            if toks.len() >= 4 {
                let mac = toks[1].trim().to_ascii_lowercase();
                let ip = toks[2].trim().to_string();
                if is_multicast_or_zero_mac(&mac) || is_non_client_ip(&ip) {
                    continue;
                }
                let host = if toks[3] == "*" || toks[3] == "-" {
                    String::new()
                } else {
                    toks[3].to_string()
                };
                by_mac.entry(mac.clone()).or_insert(TopologyClientSummary {
                    ip,
                    mac,
                    hostname: host,
                    interface: "br-lan".to_string(),
                    wireless: false,
                });
            }
        }
    }

    // 2. Live RTNETLINK neighbors (when live) or `/proc/net/arp` fallback
    let neighbors = crate::live_hw::fetch_ip_neighbors(sysroot);
    if !neighbors.is_empty() {
        for n in neighbors {
            if !is_valid_topology_neighbor(&n.ip, &n.mac, &n.state, &n.device) {
                continue;
            }
            let mac = n.mac.trim().to_ascii_lowercase();
            let ent = by_mac.entry(mac.clone()).or_insert(TopologyClientSummary {
                ip: n.ip.clone(),
                mac,
                hostname: String::new(),
                interface: n.device.clone(),
                wireless: false,
            });
            if ent.ip.is_empty() || (ent.ip.contains(':') && !n.ip.contains(':')) {
                ent.ip = n.ip;
            }
            if !n.device.is_empty() {
                ent.interface = n.device;
            }
        }
    } else if let Ok(arp) = fs::read_to_string(resolve_in_sysroot(sysroot, "/proc/net/arp")) {
        for line in arp.lines().skip(1) {
            let cols: Vec<&str> = line.split_ascii_whitespace().collect();
            if cols.len() >= 6
                && cols[2] != "0x0"
                && is_valid_topology_neighbor(cols[0], cols[3], "REACHABLE", cols[5])
            {
                let mac = cols[3].trim().to_ascii_lowercase();
                let ent = by_mac.entry(mac.clone()).or_insert(TopologyClientSummary {
                    ip: cols[0].to_string(),
                    mac,
                    hostname: String::new(),
                    interface: cols[5].to_string(),
                    wireless: false,
                });
                if ent.ip.is_empty() || (ent.ip.contains(':') && !cols[0].contains(':')) {
                    ent.ip = cols[0].to_string();
                }
                ent.interface = cols[5].to_string();
            }
        }
    }

    // 3. Tag Wi-Fi clients from live nl80211 map (zero-cost empty on sysroot)
    for (mac_raw, info) in wifi_map.iter() {
        if !info.is_wireless {
            continue;
        }
        let mac = mac_raw.trim().to_ascii_lowercase();
        if is_multicast_or_zero_mac(&mac) {
            continue;
        }
        if !info.associated {
            if let Some(ent) = by_mac.get_mut(&mac) {
                if ent.interface.is_empty() || ent.interface == "br-lan" {
                    ent.wireless = true;
                    if !info.ifname.is_empty() {
                        ent.interface = info.ifname.clone();
                    }
                }
            }
            continue;
        }
        let iface = if info.ifname.is_empty() {
            "wlan".to_string()
        } else {
            info.ifname.clone()
        };
        let ent = by_mac.entry(mac.clone()).or_insert(TopologyClientSummary {
            ip: String::new(),
            mac,
            hostname: String::new(),
            interface: iface.clone(),
            wireless: true,
        });
        ent.wireless = true;
        if !info.ifname.is_empty() {
            ent.interface = iface;
        }
    }

    let total = by_mac.len();
    let top = select_top_topology_clients(by_mac.into_values().collect());
    (total, top)
}

struct FttrSubOntRow {
    onu_id: u64,
    sn: String,
    alias: String,
    model: String,
    online: bool,
    state: String,
    onu_rx_dbm: Option<f64>,
    onu_tx_dbm: Option<f64>,
}

fn parse_fttr_topology_json(raw: &str) -> (u64, u64, Vec<FttrSubOntRow>) {
    let Ok(v) = JsonValue::parse(raw.trim()) else {
        return (0, 0, Vec::new());
    };
    let mut sub_onts = Vec::new();
    let arr_opt = v.get_array("onus").or_else(|| v.get_array("sub_onts"));
    if let Some(arr) = arr_opt {
        for item in arr {
            let onu_id = item
                .get_u64("onu_id")
                .or_else(|| item.get_u64("id"))
                .unwrap_or(0);
            let sn = item.get_str("sn").unwrap_or("").trim().to_string();
            let alias = item
                .get_str("alias")
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(&sn)
                .to_string();
            let model = item.get_str("model").unwrap_or("").trim().to_string();
            let state = item.get_str("state").unwrap_or("").trim().to_string();
            let online = item.get_bool("online").unwrap_or_else(|| {
                matches!(
                    state.to_ascii_lowercase().as_str(),
                    "online" | "o5" | "active" | "up" | "working"
                )
            });
            let onu_rx_dbm = item
                .get_f64("onu_rx_dbm")
                .or_else(|| item.get_f64("rx_dbm"));
            let onu_tx_dbm = item
                .get_f64("onu_tx_dbm")
                .or_else(|| item.get_f64("tx_dbm"));
            sub_onts.push(FttrSubOntRow {
                onu_id,
                sn,
                alias,
                model,
                online,
                state,
                onu_rx_dbm,
                onu_tx_dbm,
            });
        }
    }
    let online_from_rows = sub_onts.iter().filter(|r| r.online).count() as u64;
    let total_from_rows = sub_onts.len() as u64;
    let online = v
        .get_u64("online_count")
        .or_else(|| v.get_u64("online_onus"))
        .unwrap_or(online_from_rows);
    let total = v
        .get_u64("total_count")
        .or_else(|| v.get_u64("total_onus"))
        .unwrap_or_else(|| total_from_rows.max(online));
    (online, total, sub_onts)
}

fn collect_fttr_topology_status(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> (u64, u64, Vec<FttrSubOntRow>) {
    if is_live_openwrt_sysroot(sysroot) && board.has_fttr {
        if let Ok(stdout) = crate::backend::call_fttr_rpc("status", None, 1200) {
            if !stdout.trim().is_empty() {
                return parse_fttr_topology_json(&stdout);
            }
        }
    }
    if let Some(root) = sysroot {
        if let Ok(raw) = fs::read_to_string(root.join("tmp/zte_fttr_status.json")) {
            if !raw.trim().is_empty() {
                return parse_fttr_topology_json(&raw);
            }
        }
    }
    if let Some(raw) = crate::live_hw::fetch_fttr_olt_json(sysroot) {
        return parse_fttr_topology_json(&raw);
    }
    (0, 0, Vec::new())
}

fn write_hardware_topology_obj(
    w: &mut JsonWriter,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) {
    let pon_detail = crate::live_hw::fetch_pon_detail(sysroot);
    let iface_addrs = crate::live_hw::fetch_live_iface_addrs(sysroot);
    let net_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/network"));
    let (rx_kbps, tx_kbps) = if sysroot.is_none() {
        crate::live_hw::latest_wan_rate_kbps().unwrap_or((0, 0))
    } else {
        (0, 0)
    };
    let npu_offload = crate::live_hw::fetch_npu_offload_summary(sysroot);
    let ft_summary = crate::live_hw::read_flowtable_summary_with_fallback(sysroot, None);
    let conntrack_total = crate::live_hw::read_conntrack_total(sysroot, None).unwrap_or(0);
    let sqm_live = crate::live_hw::fetch_sqm_status_json(sysroot);
    let sqm_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/sqm"));
    let sqm_enabled = sqm_live
        .as_deref()
        .is_some_and(|s| s.contains("\"enabled\":true"))
        || sqm_uci
            .iter()
            .any(|s| s.stype == "queue" && s.opt_bool("enabled", false));

    let wifi_bands = crate::live_hw::fetch_live_wifi_bands(sysroot);
    let wifi_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let wifi_map = crate::live_hw::fetch_wifi_clients_map(sysroot);
    let wifi_clients_count = wifi_map
        .values()
        .filter(|w| w.is_wireless && w.associated)
        .count();

    let (fttr_online, fttr_total, fttr_sub_onts) = collect_fttr_topology_status(sysroot, board);

    let mwan_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/ferro_mwan"));
    let wan_sections: Vec<_> = net_uci
        .iter()
        .filter(|s| {
            s.stype == "interface"
                && (s.name == "wan" || s.name == "wan6" || s.name.starts_with("wan_"))
        })
        .collect();
    let multiwan_enabled = mwan_uci
        .iter()
        .any(|s| s.stype == "global" && s.opt_bool("enabled", false))
        || wan_sections
            .iter()
            .filter(|s| s.name != "wan6")
            .count()
            >= 2;

    let (online_clients, top_clients) = collect_topology_clients(sysroot, &wifi_map);

    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_str("model", &board.model);
    w.kv_str("soc_model", board.soc_model);

    // PON summary
    write_pon_topology_obj(w, board, pon_detail.as_ref());

    // WAN interfaces / rates / Multi-WAN (emit both `wan` object and flat `wans` array for UI)
    let wan_rx_bps = (rx_kbps as u64).saturating_mul(1000);
    let wan_tx_bps = (tx_kbps as u64).saturating_mul(1000);
    let wan_rows: Vec<WanTopologyRow> = wan_sections
        .iter()
        .map(|s| resolve_wan_topology_entry(s, &net_uci, &iface_addrs, sysroot))
        .collect();
    let write_wan_list = |w: &mut JsonWriter| {
        for (idx, row) in wan_rows.iter().enumerate() {
            w.begin_obj();
            w.kv_str("name", &row.name);
            w.kv_str("proto", &row.proto);
            w.kv_str("device", &row.device);
            w.kv_bool("up", row.up);
            w.kv_u64("speed_mbps", row.speed_mbps);
            w.kv_str("ipv4", &row.ipv4);
            w.kv_str("ipv6", &row.ipv6);
            w.kv_str("gateway", &row.gateway);
            w.kv_u64("rx_bps", if idx == 0 { wan_rx_bps } else { 0 });
            w.kv_u64("tx_bps", if idx == 0 { wan_tx_bps } else { 0 });
            w.end_obj();
        }
    };
    w.key_obj("wan");
    w.kv_bool("multiwan_enabled", multiwan_enabled);
    w.kv_u64("rx_kbps", rx_kbps as u64);
    w.kv_u64("tx_kbps", tx_kbps as u64);
    w.key_arr("interfaces");
    write_wan_list(w);
    w.end_arr();
    w.end_obj();
    w.key_arr("wans");
    write_wan_list(w);
    w.end_arr();

    // Hardware acceleration: NPU / SQM / Flowtable / BTTL SEC (emit both `accel` and `npu`)
    w.key_obj("accel");
    w.kv_str("npu_backend", board.npu_backend);
    match npu_offload.and_then(|(ready, _, _)| ready) {
        Some(v) => w.kv_bool("npu_ready", v),
        None => w.kv_null("npu_ready"),
    }
    match npu_offload.and_then(|(_, used, _)| used) {
        Some(v) => w.kv_u64("zcam_used", v as u64),
        None => w.kv_null("zcam_used"),
    }
    w.kv_u64(
        "zcam_capacity",
        npu_offload.map(|(_, _, cap)| cap as u64).unwrap_or(0),
    );
    w.kv_u64("flowtable_total", ft_summary.flowtable_total);
    w.kv_u64("flowtable_hw", ft_summary.flowtable_hw);
    w.kv_u64("flowtable_sw", ft_summary.flowtable_sw);
    w.kv_u64("flowtable_hw_pct", ft_summary.flowtable_hw_pct as u64);
    w.kv_u64("conntrack_total", conntrack_total);
    w.kv_bool("sqm_enabled", sqm_enabled);
    w.kv_str("crypto_backend", board.crypto_backend);
    w.end_obj();

    w.key_obj("npu");
    w.kv_u64("hw_offload_pct", ft_summary.flowtable_hw_pct as u64);
    w.kv_u64("ct_hw_offload", ft_summary.flowtable_hw);
    match npu_offload.and_then(|(_, used, _)| used) {
        Some(v) => w.kv_u64("zcam_used", v as u64),
        None => w.kv_null("zcam_used"),
    }
    w.end_obj();

    // Wireless / Wi-Fi 7 / MLO (emit both `wireless` and `wifi` summary)
    let primary_ssid = wifi_uci
        .iter()
        .find(|s| s.stype == "wifi-iface" && !s.opt_bool("disabled", false))
        .and_then(|s| s.opt("ssid"))
        .unwrap_or("");
    w.key_obj("wireless");
    w.kv_bool("supported", board.has_wifi);
    w.kv_str("standard", board.wifi_standard);
    w.kv_bool("mlo_supported", board.wifi_mlo_supported);
    let mut mlo_active = false;
    let mut any_radio_up = false;
    let radio_count: usize;
    w.key_arr("radios");
    if !wifi_bands.is_empty() {
        radio_count = wifi_bands.len();
        for (idx, b) in wifi_bands.iter().enumerate() {
            if b.mld {
                mlo_active = true;
            }
            if b.enabled {
                any_radio_up = true;
            }
            w.begin_obj();
            w.kv_str("name", &format!("radio{idx}"));
            w.kv_bool("enabled", b.enabled);
            w.kv_u64("channel", b.channel);
            w.kv_u64("width_mhz", b.width_mhz);
            w.kv_bool("mld", b.mld);
            w.end_obj();
        }
    } else {
        let uci_radios: Vec<_> = wifi_uci.iter().filter(|s| s.stype == "wifi-device").collect();
        radio_count = uci_radios.len();
        for r in uci_radios {
            let disabled = r.opt_bool("disabled", false);
            if !disabled {
                any_radio_up = true;
            }
            let ch = r.opt("channel").and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
            w.begin_obj();
            w.kv_str("name", &r.name);
            w.kv_str("band", r.opt("band").unwrap_or(""));
            w.kv_bool("enabled", !disabled);
            w.kv_u64("channel", ch);
            w.kv_u64("width_mhz", 0);
            w.kv_bool("mld", false);
            w.end_obj();
        }
    }
    w.end_arr();
    w.kv_u64("radio_count", radio_count as u64);
    w.kv_bool("mlo_active", mlo_active);
    w.kv_u64("wifi_client_count", wifi_clients_count as u64);
    w.end_obj();

    w.key_obj("wifi");
    w.kv_bool("enabled", board.has_wifi && (any_radio_up || radio_count == 0));
    w.kv_bool("mlo", mlo_active);
    w.kv_u64("stas", wifi_clients_count as u64);
    w.kv_str("ssid", primary_ssid);
    w.end_obj();

    // FTTR summary (including live `sub_onts` array from `ubus call zte.fttr status`)
    w.key_obj("fttr");
    w.kv_bool("supported", board.has_fttr);
    w.kv_u64("online_onus", fttr_online);
    w.kv_u64("total_onus", fttr_total);
    w.key_arr("sub_onts");
    for onu in &fttr_sub_onts {
        w.begin_obj();
        w.kv_u64("onu_id", onu.onu_id);
        w.kv_str("sn", &onu.sn);
        w.kv_str("alias", &onu.alias);
        w.kv_str("model", &onu.model);
        w.kv_bool("online", onu.online);
        w.kv_str("state", &onu.state);
        match onu.onu_rx_dbm {
            Some(v) => w.kv_f64("onu_rx_dbm", v, 2),
            None => w.kv_null("onu_rx_dbm"),
        }
        match onu.onu_tx_dbm {
            Some(v) => w.kv_f64("onu_tx_dbm", v, 2),
            None => w.kv_null("onu_tx_dbm"),
        }
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    // LAN physical ports (exclude WAN/PON/FTTR uplink ports from LAN switch backplane)
    let write_ports_list = |w: &mut JsonWriter| {
        let mut seen_ports = BTreeSet::new();
        for p in &board.ports {
            if !is_lan_switch_port(p) {
                continue;
            }
            if !seen_ports.insert(p.id.clone()) {
                continue;
            }
            let (up, speed_mbps) = read_netdev_link_state(sysroot, &p.id);
            w.begin_obj();
            w.kv_str("id", &p.id);
            w.kv_str("name", &p.id);
            w.kv_str("label", &p.label);
            w.kv_str("role", p.role);
            w.kv_str("kind", p.kind);
            w.kv_str("speed_label", p.speed_label);
            w.kv_bool("up", up);
            w.kv_u64("speed_mbps", speed_mbps);
            w.end_obj();
        }
    };
    w.key_obj("lan");
    w.key_arr("ports");
    write_ports_list(w);
    w.end_arr();
    w.end_obj();
    w.key_arr("lan_ports");
    write_ports_list(w);
    w.end_arr();

    // Clients summary (emit both `clients` object and `clients_online`/`top_clients` fields)
    let write_clients_list = |w: &mut JsonWriter| {
        for c in &top_clients {
            w.begin_obj();
            w.kv_str("ip", &c.ip);
            w.kv_str("mac", &c.mac);
            w.kv_str("hostname", &c.hostname);
            w.kv_str("interface", &c.interface);
            w.kv_bool("wireless", c.wireless);
            w.kv_str("access_type", if c.wireless { "wifi" } else { "wired" });
            w.end_obj();
        }
    };
    w.key_obj("clients");
    w.kv_u64("online_count", online_clients as u64);
    w.key_arr("top_clients");
    write_clients_list(w);
    w.end_arr();
    w.end_obj();
    w.kv_u64("clients_online", online_clients as u64);
    w.key_arr("top_clients");
    write_clients_list(w);
    w.end_arr();

    w.end_obj();
}

// ============================================================================
// REST Handlers (13 endpoints wired in `server.rs`)
// ============================================================================

pub fn handle_gate_overview_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let mut cfg = GateConfig::load(sysroot).unwrap_or_default();
    merge_stun_runtime_state(&mut cfg, sysroot);
    let tls_caps = probe_tls_capabilities();
    let nft_avail = probe_nft_available(sysroot);
    let sec_live = query_live_status(&cfg, sysroot);
    let metrics = fetch_gate_metrics(&cfg, sysroot);
    let daemon_running = is_gate_daemon_running(sysroot, metrics.daemon_responded);

    let listeners_enabled = cfg.listeners.iter().filter(|l| l.enabled).count() as u64;
    let sites_enabled = cfg.sites.iter().filter(|s| s.enabled).count() as u64;
    let acme_enabled = cfg.acme.iter().filter(|a| a.enabled).count() as u64;
    let stun_enabled = cfg.stuns.iter().filter(|s| s.enabled).count() as u64;
    let stun_active = cfg
        .stuns
        .iter()
        .filter(|s| s.enabled && s.mapped_port > 0)
        .count() as u64;

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.key("global");
    write_global_obj(&mut w, &cfg);
    w.key("capabilities");
    write_capabilities_obj(&mut w, &tls_caps, nft_avail);
    w.key_obj("counts");
    w.kv_u64("listeners_total", cfg.listeners.len() as u64);
    w.kv_u64("listeners_enabled", listeners_enabled);
    w.kv_u64("sites_total", cfg.sites.len() as u64);
    w.kv_u64("sites_enabled", sites_enabled);
    w.kv_u64("acme_total", cfg.acme.len() as u64);
    w.kv_u64("acme_enabled", acme_enabled);
    w.kv_u64("stun_total", cfg.stuns.len() as u64);
    w.kv_u64("stun_enabled", stun_enabled);
    w.kv_u64("stun_active", stun_active);
    w.kv_u64("ips_banned", sec_live.banned.len() as u64);
    w.kv_u64("knock_active", sec_live.knocked.len() as u64);
    w.end_obj();
    let banned_ips: BTreeSet<String> = sec_live.banned.iter().map(|e| e.ip.clone()).collect();
    let now_sec = realtime_sec();
    w.kv_bool("daemon_running", daemon_running);
    w.key("metrics");
    write_metrics_obj(&mut w, &metrics, &banned_ips, now_sec);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_topology_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let mut cfg = GateConfig::load(sysroot).unwrap_or_default();
    merge_stun_runtime_state(&mut cfg, sysroot);
    let sec_live = query_live_status(&cfg, sysroot);
    let metrics = fetch_gate_metrics(&cfg, sysroot);
    let daemon_running = is_gate_daemon_running(sysroot, metrics.daemon_responded);
    let now_sec = realtime_sec();
    let banned_ips: BTreeSet<String> = sec_live.banned.iter().map(|e| e.ip.clone()).collect();

    let mut w = JsonWriter::with_capacity(4096);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
    w.kv_u64("ts_sec", now_sec);

    w.key("hardware");
    write_hardware_topology_obj(&mut w, sysroot, board);

    w.key_obj("web");
    w.kv_bool("enabled", cfg.global.enabled);
    w.kv_bool("daemon_running", daemon_running);
    w.kv_u64("qps", metrics.qps);
    w.kv_u64("in_flight", metrics.in_flight);
    w.kv_u64("total_requests", metrics.total_requests);
    w.kv_u64("rx_bps", metrics.rx_bps);
    w.kv_u64("tx_bps", metrics.tx_bps);
    w.kv_u64("active_ip_count", metrics.active_ip_count);
    write_u64_arr(&mut w, "sparkline_qps_60s", &metrics.sparkline_qps_60s);
    write_u64_arr(&mut w, "sparkline_rx_bps_60s", &metrics.sparkline_rx_bps_60s);
    write_u64_arr(&mut w, "sparkline_tx_bps_60s", &metrics.sparkline_tx_bps_60s);
    w.key("listeners");
    write_listeners_arr(&mut w, &cfg, Some(&metrics));
    w.key("sites");
    write_sites_arr(&mut w, &cfg.sites, Some(&metrics));
    w.key("stuns");
    write_stuns_arr(&mut w, &cfg.stuns);
    w.key("acme");
    write_acme_arr(&mut w, &cfg, sysroot);
    w.key_obj("sec");
    w.kv_bool("ips_enabled", cfg.sec.ips_enabled);
    w.kv_bool("ips_active", sec_live.ips_active);
    w.kv_bool("knock_enabled", cfg.sec.knock_enabled);
    w.kv_bool("knock_active", sec_live.knock_active);
    w.kv_u64("banned_count", sec_live.banned.len() as u64);
    w.kv_u64("knocked_count", sec_live.knocked.len() as u64);
    w.key("banned");
    write_nft_entries_arr(&mut w, &sec_live.banned, "ips");
    w.key("knocked");
    write_nft_entries_arr(&mut w, &sec_live.knocked, "knocked");
    w.end_obj();
    w.key("visitors");
    write_visitors_arr(&mut w, &metrics.visitors, &banned_ips, now_sec);
    w.end_obj();

    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_proxy_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cfg = GateConfig::load(sysroot).unwrap_or_default();
    let tls_caps = probe_tls_capabilities();
    let nft_avail = probe_nft_available(sysroot);
    let sec_live = query_live_status(&cfg, sysroot);
    let banned_ips: BTreeSet<String> = sec_live.banned.iter().map(|e| e.ip.clone()).collect();
    let metrics = fetch_gate_metrics(&cfg, sysroot);
    let daemon_running = is_gate_daemon_running(sysroot, metrics.daemon_responded);
    let acme_ids: Vec<String> = cfg.acme.iter().map(|a| a.id.clone()).collect();

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.key("global");
    write_global_obj(&mut w, &cfg);
    w.key("listeners");
    write_listeners_arr(&mut w, &cfg, Some(&metrics));
    w.key("sites");
    write_sites_arr(&mut w, &cfg.sites, Some(&metrics));
    write_str_arr(&mut w, "acme_ids", &acme_ids);
    w.key("capabilities");
    write_capabilities_obj(&mut w, &tls_caps, nft_avail);
    w.kv_bool("daemon_running", daemon_running);
    w.key("metrics");
    write_metrics_obj(&mut w, &metrics, &banned_ips, realtime_sec());
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_proxy_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let _guard = GATE_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _flock = acquire_gate_uci_lock(sysroot);
    let mut cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_LOAD_FAILED", &e, req_id),
    };

    let action = body
        .get_str("action")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("save_all");

    let mutate_res: Result<(), (u16, &'static str, String)> = match action {
        "save_global" => {
            let src = body.get("global").unwrap_or(&body);
            (|| -> Result<(), String> {
                if let Some(v) = jv_bool(src, "enabled")? {
                    cfg.global.enabled = v;
                }
                if let Some(v) = jv_u32(src, "max_conns")? {
                    if v < 16 || v > MAX_CONNS_CEILING {
                        return Err(format!("max_conns must be 16..={MAX_CONNS_CEILING}"));
                    }
                    cfg.global.max_conns = v;
                }
                if let Some(v) = jv_bool(src, "acme_auto_renew")? {
                    cfg.global.acme_auto_renew = v;
                }
                Ok(())
            })()
            .map_err(|e| (400, "VALIDATION_ERROR", e))
        }
        "upsert_listener" => {
            let src = body.get("listener").unwrap_or(&body);
            let id = jv_str(src, "id").unwrap_or_default();
            let existing = cfg.listeners.iter().find(|l| l.id == id);
            match parse_listener_from_json(src, existing) {
                Ok(parsed) => {
                    if let Some(slot) = cfg.listeners.iter_mut().find(|l| l.id == parsed.id) {
                        *slot = parsed;
                    } else {
                        cfg.listeners.push(parsed);
                    }
                    Ok(())
                }
                Err(e) => Err((400, "VALIDATION_ERROR", e)),
            }
        }
        "delete_listener" => {
            let id = jv_str(&body, "id")
                .or_else(|| body.get("listener").and_then(|v| jv_str(v, "id")))
                .unwrap_or_default();
            if let Err(e) = validate_uci_id(&id, "listener.id") {
                Err((400, "VALIDATION_ERROR", e))
            } else if let Some(pos) = cfg.listeners.iter().position(|l| l.id == id) {
                cfg.listeners.remove(pos);
                Ok(())
            } else {
                Err((404, "NOT_FOUND", format!("listener '{id}' not found")))
            }
        }
        "upsert_site" => {
            let src = body.get("site").unwrap_or(&body);
            let id = jv_str(src, "id").unwrap_or_default();
            let existing = cfg.sites.iter().find(|s| s.id == id);
            match parse_site_from_json(src, existing) {
                Ok(parsed) => {
                    if let Some(slot) = cfg.sites.iter_mut().find(|s| s.id == parsed.id) {
                        *slot = parsed;
                    } else {
                        cfg.sites.push(parsed);
                    }
                    Ok(())
                }
                Err(e) => Err((400, "VALIDATION_ERROR", e)),
            }
        }
        "delete_site" => {
            let id = jv_str(&body, "id")
                .or_else(|| body.get("site").and_then(|v| jv_str(v, "id")))
                .unwrap_or_default();
            if let Err(e) = validate_uci_id(&id, "site.id") {
                Err((400, "VALIDATION_ERROR", e))
            } else if let Some(pos) = cfg.sites.iter().position(|s| s.id == id) {
                cfg.sites.remove(pos);
                Ok(())
            } else {
                Err((404, "NOT_FOUND", format!("site '{id}' not found")))
            }
        }
        "save_all" => (|| -> Result<(), String> {
            if let Some(g) = body.get("global") {
                if let Some(v) = jv_bool(g, "enabled")? {
                    cfg.global.enabled = v;
                }
                if let Some(v) = jv_u32(g, "max_conns")? {
                    if v < 16 || v > MAX_CONNS_CEILING {
                        return Err(format!("max_conns must be 16..={MAX_CONNS_CEILING}"));
                    }
                    cfg.global.max_conns = v;
                }
                if let Some(v) = jv_bool(g, "acme_auto_renew")? {
                    cfg.global.acme_auto_renew = v;
                }
            }
            if let Some(arr) = body.get_array("listeners") {
                let mut next = Vec::with_capacity(arr.len());
                for item in arr {
                    next.push(parse_listener_from_json(item, None)?);
                }
                cfg.listeners = next;
            }
            if let Some(arr) = body.get_array("sites") {
                let mut next = Vec::with_capacity(arr.len());
                for item in arr {
                    next.push(parse_site_from_json(item, None)?);
                }
                cfg.sites = next;
            }
            Ok(())
        })()
        .map_err(|e| (400, "VALIDATION_ERROR", e)),
        other => Err((
            400,
            "VALIDATION_ERROR",
            format!("unsupported proxy action '{other}'"),
        )),
    };

    if let Err((status, code, msg)) = mutate_res {
        return HttpResponse::error_json(status, code, &msg, req_id);
    }
    if let Err(e) = cfg.validate() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }

    let snap = snapshot_gate_uci(sysroot);
    if let Err(e) = cfg.save(sysroot) {
        return HttpResponse::error_json(500, "CONFIG_SAVE_FAILED", &e, req_id);
    }

    if let Err(e) = reload_ferro_gate_live(sysroot, cfg.needs_nft_sec()) {
        restore_gate_uci(sysroot, snap);
        return HttpResponse::error_json(500, "RELOAD_FAILED", &e, req_id);
    }

    let metrics = fetch_gate_metrics(&cfg, sysroot);
    let daemon_running = is_gate_daemon_running(sysroot, metrics.daemon_responded);
    let acme_ids: Vec<String> = cfg.acme.iter().map(|a| a.id.clone()).collect();

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("action", action);
    w.key("global");
    write_global_obj(&mut w, &cfg);
    w.key("listeners");
    write_listeners_arr(&mut w, &cfg, Some(&metrics));
    w.key("sites");
    write_sites_arr(&mut w, &cfg.sites, Some(&metrics));
    write_str_arr(&mut w, "acme_ids", &acme_ids);
    w.kv_bool("daemon_running", daemon_running);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_acme_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cfg = GateConfig::load(sysroot).unwrap_or_default();
    let ddns_candidates = list_reusable_ddns_sections(sysroot);

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("certs_dir", &cfg.global.certs_dir);
    w.kv_bool("acme_auto_renew", cfg.global.acme_auto_renew);
    w.key("acme");
    write_acme_arr(&mut w, &cfg, sysroot);
    w.key("ddns_candidates");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.key("reusable_ddns");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_acme_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let _guard = GATE_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _flock = acquire_gate_uci_lock(sysroot);
    let mut cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_LOAD_FAILED", &e, req_id),
    };

    let action = body
        .get_str("action")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("upsert_acme");

    let mutate_res: Result<(), (u16, &'static str, String)> = match action {
        "upsert_acme" => {
            let src = body.get("acme").unwrap_or(&body);
            let clear_secret = jv_bool(src, "clear_secret")
                .unwrap_or(None)
                .or_else(|| jv_bool(&body, "clear_secret").unwrap_or(None))
                .or_else(|| jv_bool(src, "clear_api_secret").unwrap_or(None))
                .or_else(|| jv_bool(&body, "clear_api_secret").unwrap_or(None))
                .unwrap_or(false);
            let id = jv_str(src, "id").unwrap_or_default();
            let existing = cfg.acme.iter().find(|a| a.id == id);
            match parse_acme_from_json(src, existing, clear_secret) {
                Ok(parsed) => {
                    if let Some(slot) = cfg.acme.iter_mut().find(|a| a.id == parsed.id) {
                        *slot = parsed;
                    } else {
                        cfg.acme.push(parsed);
                    }
                    Ok(())
                }
                Err(e) => Err((400, "VALIDATION_ERROR", e)),
            }
        }
        "delete_acme" => {
            let id = jv_str(&body, "id")
                .or_else(|| body.get("acme").and_then(|v| jv_str(v, "id")))
                .unwrap_or_default();
            if let Err(e) = validate_uci_id(&id, "acme.id") {
                Err((400, "VALIDATION_ERROR", e))
            } else if let Some(pos) = cfg.acme.iter().position(|a| a.id == id) {
                cfg.acme.remove(pos);
                Ok(())
            } else {
                Err((404, "NOT_FOUND", format!("acme profile '{id}' not found")))
            }
        }
        other => Err((
            400,
            "VALIDATION_ERROR",
            format!("unsupported acme action '{other}'"),
        )),
    };

    if let Err((status, code, msg)) = mutate_res {
        return HttpResponse::error_json(status, code, &msg, req_id);
    }
    if let Err(e) = cfg.validate() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }
    if let Err(e) = cfg.save(sysroot) {
        return HttpResponse::error_json(500, "CONFIG_SAVE_FAILED", &e, req_id);
    }

    let ddns_candidates = list_reusable_ddns_sections(sysroot);
    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("action", action);
    w.kv_str("certs_dir", &cfg.global.certs_dir);
    w.key("acme");
    write_acme_arr(&mut w, &cfg, sysroot);
    w.key("ddns_candidates");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.key("reusable_ddns");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_acme_issue_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let id = jv_str(&body, "id").unwrap_or_default();
    if let Err(e) = validate_uci_id(&id, "acme.id") {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }
    let action = body
        .get_str("action")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("issue");
    if !matches!(action, "issue" | "renew" | "test_dns") {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "action must be 'issue', 'renew', or 'test_dns'",
            req_id,
        );
    }

    let cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_LOAD_FAILED", &e, req_id),
    };
    let Some(profile) = cfg.acme.iter().find(|a| a.id == id) else {
        return HttpResponse::error_json(
            404,
            "NOT_FOUND",
            &format!("acme profile '{id}' not found"),
            req_id,
        );
    };

    if action == "test_dns" {
        return match test_dns_for_acme(&id, sysroot) {
            Ok(msg) => {
                let mut w = JsonWriter::with_capacity(256);
                w.begin_obj();
                w.kv_bool("ok", true);
                w.kv_str("board_id", &board.board_id);
                w.kv_str("action", action);
                w.kv_str("id", &id);
                w.kv_str("dns_provider", &profile.dns_provider);
                w.kv_str("message", &msg);
                w.end_obj();
                HttpResponse::json(200, w.into_string())
            }
            Err(msg) => HttpResponse::error_json(502, "ACME_DNS_TEST_FAILED", &msg, req_id),
        };
    }

    match issue_cert(&id, sysroot) {
        Ok(report) => {
            let mut w = JsonWriter::with_capacity(384);
            w.begin_obj();
            w.kv_bool("ok", report.ok);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("action", action);
            w.kv_str("id", &report.id);
            w.kv_u64("expires_at", report.expires_at);
            w.kv_str("message", &report.message);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(msg) => HttpResponse::error_json(502, "ACME_ISSUE_FAILED", &msg, req_id),
    }
}

pub fn handle_gate_stun_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let mut cfg = GateConfig::load(sysroot).unwrap_or_default();
    merge_stun_runtime_state(&mut cfg, sysroot);
    let ddns_candidates = list_reusable_ddns_sections(sysroot);
    let metrics = fetch_gate_metrics(&cfg, sysroot);
    let daemon_running = is_gate_daemon_running(sysroot, metrics.daemon_responded);

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.key("stuns");
    write_stuns_arr(&mut w, &cfg.stuns);
    w.key("ddns_candidates");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.key("reusable_ddns");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.kv_bool("daemon_running", daemon_running);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_stun_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let _guard = GATE_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _flock = acquire_gate_uci_lock(sysroot);
    let mut cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_LOAD_FAILED", &e, req_id),
    };

    let action = body
        .get_str("action")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("upsert_stun");

    let mut fw4_cleanup_id: Option<String> = None;
    let mutate_res: Result<(), (u16, &'static str, String)> = match action {
        "upsert_stun" => {
            let src = body.get("stun").unwrap_or(&body);
            let clear_webhook = jv_bool(src, "clear_webhook")
                .unwrap_or(None)
                .or_else(|| jv_bool(&body, "clear_webhook").unwrap_or(None))
                .or_else(|| jv_bool(src, "clear_secret").unwrap_or(None))
                .or_else(|| jv_bool(&body, "clear_secret").unwrap_or(None))
                .unwrap_or(false);
            let id = jv_str(src, "id").unwrap_or_default();
            let existing = cfg.stuns.iter().find(|s| s.id == id);
            match parse_stun_from_json(src, existing, clear_webhook) {
                Ok(parsed) => {
                    if !parsed.enabled || !parsed.sync_fw4 {
                        fw4_cleanup_id = Some(parsed.id.clone());
                    }
                    if let Some(slot) = cfg.stuns.iter_mut().find(|s| s.id == parsed.id) {
                        *slot = parsed;
                    } else {
                        cfg.stuns.push(parsed);
                    }
                    Ok(())
                }
                Err(e) => Err((400, "VALIDATION_ERROR", e)),
            }
        }
        "delete_stun" => {
            let id = jv_str(&body, "id")
                .or_else(|| body.get("stun").and_then(|v| jv_str(v, "id")))
                .unwrap_or_default();
            if let Err(e) = validate_uci_id(&id, "stun.id") {
                Err((400, "VALIDATION_ERROR", e))
            } else if let Some(pos) = cfg.stuns.iter().position(|s| s.id == id) {
                cfg.stuns.remove(pos);
                fw4_cleanup_id = Some(id);
                Ok(())
            } else {
                Err((404, "NOT_FOUND", format!("stun rule '{id}' not found")))
            }
        }
        other => Err((
            400,
            "VALIDATION_ERROR",
            format!("unsupported stun action '{other}'"),
        )),
    };

    if let Err((status, code, msg)) = mutate_res {
        return HttpResponse::error_json(status, code, &msg, req_id);
    }
    if let Err(e) = cfg.validate() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }

    let snap = snapshot_gate_uci(sysroot);
    if let Err(e) = cfg.save(sysroot) {
        return HttpResponse::error_json(500, "CONFIG_SAVE_FAILED", &e, req_id);
    }
    if let Some(ref cleanup_id) = fw4_cleanup_id {
        if let Err(e) = remove_fw4_stun_redirect(cleanup_id, sysroot) {
            restore_gate_uci(sysroot, snap);
            return HttpResponse::error_json(500, "FW4_CLEANUP_FAILED", &e, req_id);
        }
    }
    if let Err(e) = reload_ferro_gate_live(sysroot, false) {
        restore_gate_uci(sysroot, snap);
        return HttpResponse::error_json(500, "RELOAD_FAILED", &e, req_id);
    }

    merge_stun_runtime_state(&mut cfg, sysroot);
    let ddns_candidates = list_reusable_ddns_sections(sysroot);
    let metrics = fetch_gate_metrics(&cfg, sysroot);
    let daemon_running = is_gate_daemon_running(sysroot, metrics.daemon_responded);

    let mut w = JsonWriter::with_capacity(1536);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("action", action);
    w.key("stuns");
    write_stuns_arr(&mut w, &cfg.stuns);
    w.key("ddns_candidates");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.key("reusable_ddns");
    write_ddns_candidates_arr(&mut w, &ddns_candidates);
    w.kv_bool("daemon_running", daemon_running);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_stun_probe_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let id = jv_str(&body, "id").unwrap_or_default();
    if let Err(e) = validate_uci_id(&id, "stun.id") {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }

    let cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_LOAD_FAILED", &e, req_id),
    };
    if !cfg.stuns.iter().any(|s| s.id == id) {
        return HttpResponse::error_json(
            404,
            "NOT_FOUND",
            &format!("stun rule '{id}' not found"),
            req_id,
        );
    }

    match probe_once(&id, sysroot) {
        Ok(res) => {
            let mut w = JsonWriter::with_capacity(384);
            w.begin_obj();
            w.kv_bool("ok", res.ok);
            w.kv_str("board_id", &board.board_id);
            w.kv_str("id", &res.id);
            w.kv_str("mapped_ip", &res.mapped_ip);
            w.kv_u64("mapped_port", res.mapped_port as u64);
            w.kv_str("nat_hint", &res.nat_hint);
            w.kv_str("error", &res.error);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        Err(msg) => HttpResponse::error_json(502, "STUN_PROBE_FAILED", &msg, req_id),
    }
}

pub fn handle_gate_sec_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let cfg = GateConfig::load(sysroot).unwrap_or_default();
    let live = query_live_status(&cfg, sysroot);

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.key("sec");
    write_sec_config_obj(&mut w, &cfg);
    w.key("live");
    write_sec_live_obj(&mut w, &live);
    w.key("banned");
    write_nft_entries_arr(&mut w, &live.banned, "ips");
    w.key("knocked");
    write_nft_entries_arr(&mut w, &live.knocked, "knocked");
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_sec_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let _guard = GATE_CFG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _flock = acquire_gate_uci_lock(sysroot);
    let mut cfg = match GateConfig::load(sysroot) {
        Ok(c) => c,
        Err(e) => return HttpResponse::error_json(500, "CONFIG_LOAD_FAILED", &e, req_id),
    };

    let src = body.get("sec").unwrap_or(&body);
    let parse_res: Result<(), String> = (|| {
        if let Some(v) = jv_bool(src, "ips_enabled")? {
            cfg.sec.ips_enabled = v;
        }
        if let Some(v) = jv_u32(src, "ban_ttl_sec")? {
            if !(60..=86_400 * 7).contains(&v) {
                return Err("ban_ttl_sec must be 60..=604800".to_string());
            }
            cfg.sec.ban_ttl_sec = v;
        }
        if let Some(v) = jv_u32(src, "ssh_bruteforce_limit")? {
            if v > 1000 {
                return Err("ssh_bruteforce_limit must be 0..=1000".to_string());
            }
            cfg.sec.ssh_bruteforce_limit = v;
        }
        if let Some(v) = jv_u32(src, "web_bruteforce_limit")? {
            if v > 10_000 {
                return Err("web_bruteforce_limit must be 0..=10000".to_string());
            }
            cfg.sec.web_bruteforce_limit = v;
        }
        if let Some(v) = jv_u32(src, "port_scan_limit")? {
            if v > 5000 {
                return Err("port_scan_limit must be 0..=5000".to_string());
            }
            cfg.sec.port_scan_limit = v;
        }
        if let Some(v) = jv_u16_list(src, "protected_ports")? {
            if v.iter().any(|&p| p == 0) {
                return Err("protected_ports entries must be 1..=65535".to_string());
            }
            cfg.sec.protected_ports = v;
        }
        if let Some(v) = jv_str_list(src, "allowlist")? {
            cfg.sec.allowlist = v;
        }
        if let Some(v) = jv_bool(src, "knock_enabled")? {
            cfg.sec.knock_enabled = v;
        }
        if let Some(v) = jv_u16_list(src, "knock_sequence")? {
            cfg.sec.knock_sequence = v;
        }
        if let Some(v) = jv_u32(src, "knock_stage_ttl_sec")? {
            if !(3..=120).contains(&v) {
                return Err("knock_stage_ttl_sec must be 3..=120".to_string());
            }
            cfg.sec.knock_stage_ttl_sec = v;
        }
        if let Some(v) = jv_u32(src, "knock_open_ttl_sec")? {
            if !(30..=86_400).contains(&v) {
                return Err("knock_open_ttl_sec must be 30..=86400".to_string());
            }
            cfg.sec.knock_open_ttl_sec = v;
        }
        if let Some(v) = jv_u16_list(src, "knock_target_ports")? {
            cfg.sec.knock_target_ports = v;
        }
        Ok(())
    })();

    if let Err(e) = parse_res {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }
    if let Err(e) = cfg.validate() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id);
    }

    let snap = snapshot_gate_uci(sysroot);
    if let Err(e) = cfg.save(sysroot) {
        return HttpResponse::error_json(500, "CONFIG_SAVE_FAILED", &e, req_id);
    }

    if let Err(e) = apply_nft_sec(&cfg, sysroot) {
        restore_gate_uci(sysroot, snap);
        return HttpResponse::error_json(500, "NFT_SEC_APPLY_FAILED", &e, req_id);
    }

    let live = query_live_status(&cfg, sysroot);
    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.key("sec");
    write_sec_config_obj(&mut w, &cfg);
    w.key("live");
    write_sec_live_obj(&mut w, &live);
    w.key("banned");
    write_nft_entries_arr(&mut w, &live.banned, "ips");
    w.key("knocked");
    write_nft_entries_arr(&mut w, &live.knocked, "knocked");
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

pub fn handle_gate_sec_ban_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    req_id: &str,
) -> HttpResponse {
    let body = match parse_req_json(req, req_id) {
        Ok(v) => v,
        Err(resp) => return resp,
    };

    let action = body
        .get_str("action")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("ban");
    let ip = jv_str(&body, "ip").unwrap_or_default();
    if ip.is_empty() {
        return HttpResponse::error_json(400, "VALIDATION_ERROR", "ip is required", req_id);
    }

    let cfg = GateConfig::load(sysroot).unwrap_or_default();
    let ttl_sec = match jv_u32(&body, "ttl_sec") {
        Ok(Some(v)) => v,
        Ok(None) => cfg.sec.ban_ttl_sec,
        Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
    };

    let canonical_ip = match action {
        "ban" => {
            let (_, _, canon) = match validate_ban_target_ip(&ip) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            if let Err(e) = ban_ip(&canon, ttl_sec, sysroot) {
                return HttpResponse::error_json(500, "NFT_BAN_FAILED", &e, req_id);
            }
            canon
        }
        "unban" => {
            let (_, _, canon) = match validate_unban_target_ip(&ip) {
                Ok(v) => v,
                Err(e) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &e, req_id),
            };
            if let Err(e) = unban_ip(&canon, sysroot) {
                return HttpResponse::error_json(500, "NFT_UNBAN_FAILED", &e, req_id);
            }
            canon
        }
        other => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                &format!("unsupported sec ban action '{other}' (expected ban|unban)"),
                req_id,
            );
        }
    };

    let live = query_live_status(&cfg, sysroot);
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_str("action", action);
    w.kv_str("ip", &canonical_ip);
    w.kv_u64("ttl_sec", ttl_sec as u64);
    w.key("live");
    write_sec_live_obj(&mut w, &live);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use ferro_gate::nft_sec::{NFT_FORWARD_WAN_SNIPPET_PATH, NFT_INPUT_WAN_SNIPPET_PATH, NFT_SETS_SNIPPET_PATH};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_sysroot(tag: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "fa4_ferro_gate_{tag}_{}_{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn post_req(path: &str, json: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".to_string(),
            target: path.to_string(),
            path: path.to_string(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: json.as_bytes().to_vec(),
        }
    }

    fn resp_json(resp: &HttpResponse) -> JsonValue {
        let s = String::from_utf8(resp.body.clone()).expect("UTF-8 response body");
        JsonValue::parse(&s).unwrap_or_else(|e| panic!("invalid JSON response ({e}): {s}"))
    }

    #[test]
    fn overview_and_topology_reflect_default_off_and_sysroot_hardware() {
        let root = temp_sysroot("overview_topo");
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::create_dir_all(root.join("usr/sbin")).unwrap();
        fs::write(root.join("usr/sbin/nft"), b"").unwrap();
        fs::write(
            root.join("etc/config/network"),
            "config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'eth0'\n",
        )
        .unwrap();
        fs::write(
            root.join("tmp/dhcp.leases"),
            "1735689600 aa:bb:cc:dd:ee:01 192.168.10.20 nas-box *\n",
        )
        .unwrap();

        let board = BoardCapabilities::g100s_17n3();
        let ov_resp = handle_gate_overview_get(Some(&root), &board);
        assert_eq!(ov_resp.status, 200);
        let ov = resp_json(&ov_resp);
        assert_eq!(ov.get_bool("ok"), Some(true));
        assert_eq!(ov.get_bool("daemon_running"), Some(false));
        assert_eq!(ov.get("global").and_then(|g| g.get_bool("enabled")), Some(false));
        assert_eq!(
            ov.get("capabilities")
                .and_then(|c| c.get_bool("nft_available")),
            Some(true)
        );
        assert_eq!(
            ov.get("counts").and_then(|c| c.get_u64("listeners_total")),
            Some(0)
        );

        let topo_resp = handle_gate_topology_get(Some(&root), &board);
        assert_eq!(topo_resp.status, 200);
        let topo = resp_json(&topo_resp);
        assert_eq!(topo.get_bool("ok"), Some(true));
        assert_eq!(
            topo.get("hardware")
                .and_then(|h| h.get("clients"))
                .and_then(|c| c.get_u64("online_count")),
            Some(1)
        );
        assert_eq!(
            topo.get("hardware")
                .and_then(|h| h.get("wan"))
                .and_then(|w| w.get_array("interfaces"))
                .map(|a| a.len()),
            Some(1)
        );
        assert_eq!(
            topo.get("web").and_then(|w| w.get_bool("enabled")),
            Some(false)
        );
        assert_eq!(topo.get("web").and_then(|w| w.get_u64("qps")), Some(0));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn proxy_crud_roundtrip_validates_and_persists_atomically() {
        let root = temp_sysroot("proxy_crud");
        let board = BoardCapabilities::g100s_17n3();

        // 1. Toggle global enabled + max_conns
        let r1 = handle_gate_proxy_post(
            &post_req(
                "/api/gate/proxy",
                r#"{"action":"save_global","enabled":true,"max_conns":512,"acme_auto_renew":false}"#,
            ),
            Some(&root),
            &board,
            "req-1",
        );
        assert_eq!(r1.status, 200);
        let j1 = resp_json(&r1);
        assert_eq!(j1.get("global").and_then(|g| g.get_bool("enabled")), Some(true));
        assert_eq!(j1.get("global").and_then(|g| g.get_u64("max_conns")), Some(512));

        // 2. Upsert listener
        let r2 = handle_gate_proxy_post(
            &post_req(
                "/api/gate/proxy",
                r#"{"action":"upsert_listener","listener":{"id":"mux_main","name":"Main Mux","enabled":true,"listen_addr":"::","port":8443,"protocol":"mux","mux_ssh_target":"127.0.0.1:22","waf_rps":50,"waf_block_ua":["sqlmap","nikto"]}}"#,
            ),
            Some(&root),
            &board,
            "req-2",
        );
        assert_eq!(r2.status, 200);

        // 3. Upsert site referencing listener
        let r3 = handle_gate_proxy_post(
            &post_req(
                "/api/gate/proxy",
                r#"{"action":"upsert_site","site":{"id":"nas","name":"NAS","enabled":true,"listener_id":"mux_main","domains":["nas.example.com"],"mode":"proxy","upstreams":["http://192.168.10.50:5000"]}}"#,
            ),
            Some(&root),
            &board,
            "req-3",
        );
        assert_eq!(r3.status, 200);

        // 4. Reject deleting listener while site still references it
        let r_bad_del = handle_gate_proxy_post(
            &post_req("/api/gate/proxy", r#"{"action":"delete_listener","id":"mux_main"}"#),
            Some(&root),
            &board,
            "req-4",
        );
        assert_eq!(r_bad_del.status, 400);

        // 5. GET verifies persisted state
        let g = handle_gate_proxy_get(Some(&root), &board);
        assert_eq!(g.status, 200);
        let gj = resp_json(&g);
        assert_eq!(gj.get_array("listeners").map(|a| a.len()), Some(1));
        assert_eq!(gj.get_array("sites").map(|a| a.len()), Some(1));

        // 6. Delete site then delete listener cleanly
        let r_ds = handle_gate_proxy_post(
            &post_req("/api/gate/proxy", r#"{"action":"delete_site","id":"nas"}"#),
            Some(&root),
            &board,
            "req-5",
        );
        assert_eq!(r_ds.status, 200);
        let r_dl = handle_gate_proxy_post(
            &post_req("/api/gate/proxy", r#"{"action":"delete_listener","id":"mux_main"}"#),
            Some(&root),
            &board,
            "req-6",
        );
        assert_eq!(r_dl.status, 200);
        let g2 = resp_json(&handle_gate_proxy_get(Some(&root), &board));
        assert_eq!(g2.get_array("listeners").map(|a| a.len()), Some(0));
        assert_eq!(g2.get_array("sites").map(|a| a.len()), Some(0));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn acme_and_stun_redact_secrets_on_get_and_preserve_on_omitted_update() {
        let root = temp_sysroot("secrets");
        let board = BoardCapabilities::g100s_17n3();

        // Create ACME with secret credentials
        let r1 = handle_gate_acme_post(
            &post_req(
                "/api/gate/acme",
                r#"{"action":"upsert_acme","acme":{"id":"cert_main","name":"Wildcard","domains":["*.example.com"],"dns_provider":"alidns","api_id":"LTAI_SECRET_ID","api_secret":"SUPER_SECRET_KEY_999"}}"#,
            ),
            Some(&root),
            &board,
            "req-a1",
        );
        assert_eq!(r1.status, 200);
        let body1 = String::from_utf8(r1.body.clone()).unwrap();
        assert!(!body1.contains("LTAI_SECRET_ID"), "api_id must NEVER leak in response");
        assert!(!body1.contains("SUPER_SECRET_KEY_999"), "api_secret must NEVER leak in response");
        let j1 = resp_json(&r1);
        let first_acme = &j1.get_array("acme").unwrap()[0];
        assert_eq!(first_acme.get_bool("has_api_id"), Some(true));
        assert_eq!(first_acme.get_bool("has_api_secret"), Some(true));

        // Update ACME omitting api_id & api_secret -> must preserve stored secrets!
        let r2 = handle_gate_acme_post(
            &post_req(
                "/api/gate/acme",
                r#"{"action":"upsert_acme","acme":{"id":"cert_main","name":"Wildcard Renamed","domains":["*.example.com","example.com"],"dns_provider":"alidns","api_id":"","api_secret":""}}"#,
            ),
            Some(&root),
            &board,
            "req-a2",
        );
        assert_eq!(r2.status, 200);
        let saved = GateConfig::load(Some(&root)).unwrap();
        assert_eq!(saved.acme[0].name, "Wildcard Renamed");
        assert_eq!(saved.acme[0].api_id, "LTAI_SECRET_ID");
        assert_eq!(saved.acme[0].api_secret, "SUPER_SECRET_KEY_999");

        // GET must also redact secrets
        let g_acme = handle_gate_acme_get(Some(&root), &board);
        let g_acme_s = String::from_utf8(g_acme.body.clone()).unwrap();
        assert!(!g_acme_s.contains("LTAI_SECRET_ID"));
        assert!(!g_acme_s.contains("SUPER_SECRET_KEY_999"));

        // Explicit clear_secret: true must clear them
        let r3 = handle_gate_acme_post(
            &post_req(
                "/api/gate/acme",
                r#"{"action":"upsert_acme","clear_secret":true,"acme":{"id":"cert_main","domains":["example.com"],"dns_provider":"alidns"}}"#,
            ),
            Some(&root),
            &board,
            "req-a3",
        );
        assert_eq!(r3.status, 200);
        let saved2 = GateConfig::load(Some(&root)).unwrap();
        assert!(saved2.acme[0].api_id.is_empty());
        assert!(saved2.acme[0].api_secret.is_empty());

        // STUN webhook secret redaction & preservation
        let s1 = handle_gate_stun_post(
            &post_req(
                "/api/gate/stun",
                r#"{"action":"upsert_stun","stun":{"id":"stun_ssh","name":"SSH NAT1","listen_port":18022,"target_addr":"127.0.0.1","target_port":22,"sync_webhook_url":"https://hook.example.com/notify?token=WEBHOOK_TOKEN_777"}}"#,
            ),
            Some(&root),
            &board,
            "req-s1",
        );
        assert_eq!(s1.status, 200);
        let s1_str = String::from_utf8(s1.body.clone()).unwrap();
        assert!(!s1_str.contains("WEBHOOK_TOKEN_777"), "webhook secret must NEVER leak");
        let s1_j = resp_json(&s1);
        assert_eq!(
            s1_j.get_array("stuns").unwrap()[0].get_bool("has_webhook"),
            Some(true)
        );

        // Update STUN without webhook -> preserves stored webhook
        let s2 = handle_gate_stun_post(
            &post_req(
                "/api/gate/stun",
                r#"{"action":"upsert_stun","stun":{"id":"stun_ssh","name":"SSH NAT1 Updated","listen_port":18022,"target_addr":"127.0.0.1","target_port":22}}"#,
            ),
            Some(&root),
            &board,
            "req-s2",
        );
        assert_eq!(s2.status, 200);
        let saved_stun = GateConfig::load(Some(&root)).unwrap();
        assert_eq!(
            saved_stun.stuns[0].sync_webhook_url,
            "https://hook.example.com/notify?token=WEBHOOK_TOKEN_777"
        );

        // GET STUN also redacts webhook
        let gs = handle_gate_stun_get(Some(&root), &board);
        let gs_str = String::from_utf8(gs.body.clone()).unwrap();
        assert!(!gs_str.contains("WEBHOOK_TOKEN_777"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sec_post_writes_nft_snippets_and_ban_enforces_loopback_guard() {
        let root = temp_sysroot("sec_crud");
        let board = BoardCapabilities::g100s_17n3();

        // Enable IPS + 3-stage Knock
        let r1 = handle_gate_sec_post(
            &post_req(
                "/api/gate/sec",
                r#"{"ips_enabled":true,"ban_ttl_sec":1800,"ssh_bruteforce_limit":5,"web_bruteforce_limit":25,"port_scan_limit":10,"protected_ports":[22,80,443],"allowlist":["203.0.113.1"],"knock_enabled":true,"knock_sequence":[12345,23456,34567],"knock_stage_ttl_sec":10,"knock_open_ttl_sec":300,"knock_target_ports":[22]}"#,
            ),
            Some(&root),
            &board,
            "req-sec1",
        );
        assert_eq!(r1.status, 200);
        let j1 = resp_json(&r1);
        assert_eq!(j1.get("live").and_then(|l| l.get_bool("ips_active")), Some(true));
        assert_eq!(j1.get("live").and_then(|l| l.get_bool("knock_active")), Some(true));
        assert!(resolve_in_sysroot(Some(&root), NFT_SETS_SNIPPET_PATH).is_file());
        assert!(resolve_in_sysroot(Some(&root), NFT_INPUT_WAN_SNIPPET_PATH).is_file());
        assert!(resolve_in_sysroot(Some(&root), NFT_FORWARD_WAN_SNIPPET_PATH).is_file());

        // Manual ban rejects loopback and invalid IPs with 400
        let b_loop = handle_gate_sec_ban_post(
            &post_req("/api/gate/sec/ban", r#"{"action":"ban","ip":"127.0.0.1","ttl_sec":600}"#),
            Some(&root),
            &board,
            "req-b1",
        );
        assert_eq!(b_loop.status, 400);
        let b_bad = handle_gate_sec_ban_post(
            &post_req("/api/gate/sec/ban", r#"{"action":"ban","ip":"not_an_ip"}"#),
            Some(&root),
            &board,
            "req-b2",
        );
        assert_eq!(b_bad.status, 400);

        // Valid external IP ban & unban succeed
        let b_ok = handle_gate_sec_ban_post(
            &post_req("/api/gate/sec/ban", r#"{"action":"ban","ip":"198.51.100.44","ttl_sec":900}"#),
            Some(&root),
            &board,
            "req-b3",
        );
        assert_eq!(b_ok.status, 200);
        let ub_ok = handle_gate_sec_ban_post(
            &post_req("/api/gate/sec/ban", r#"{"action":"unban","ip":"198.51.100.44"}"#),
            Some(&root),
            &board,
            "req-b4",
        );
        assert_eq!(ub_ok.status, 200);

        // Invalid knock sequence (duplicate ports) returns 400 and preserves previous config
        let r_bad = handle_gate_sec_post(
            &post_req("/api/gate/sec", r#"{"knock_enabled":true,"knock_sequence":[11111,11111]}"#),
            Some(&root),
            &board,
            "req-sec2",
        );
        assert_eq!(r_bad.status, 400);
        let still_valid = GateConfig::load(Some(&root)).unwrap();
        assert_eq!(still_valid.sec.knock_sequence, vec![12345, 23456, 34567]);

        // Disabling both IPS and Knock removes all 3 nft files
        let r_off = handle_gate_sec_post(
            &post_req("/api/gate/sec", r#"{"ips_enabled":false,"knock_enabled":false}"#),
            Some(&root),
            &board,
            "req-sec3",
        );
        assert_eq!(r_off.status, 200);
        assert!(!resolve_in_sysroot(Some(&root), NFT_SETS_SNIPPET_PATH).exists());
        assert!(!resolve_in_sysroot(Some(&root), NFT_INPUT_WAN_SNIPPET_PATH).exists());
        assert!(!resolve_in_sysroot(Some(&root), NFT_FORWARD_WAN_SNIPPET_PATH).exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn daemon_proc_detection_matches_only_live_daemon_and_ignores_zombies() {
        let root = temp_sysroot("proc_det");
        fs::create_dir_all(root.join("proc/101")).unwrap();
        fs::write(root.join("proc/101/cmdline"), b"/usr/sbin/ferro-gate\0sec\0status\0").unwrap();
        fs::write(root.join("proc/101/stat"), "101 (ferro-gate) S 1\n").unwrap();
        assert!(!is_gate_daemon_running(Some(&root), false));

        fs::create_dir_all(root.join("proc/102")).unwrap();
        fs::write(root.join("proc/102/cmdline"), b"/usr/sbin/ferro-gate\0daemon\0").unwrap();
        fs::write(root.join("proc/102/stat"), "102 (ferro-gate) Z 1\n").unwrap();
        assert!(!is_gate_daemon_running(Some(&root), false));

        fs::create_dir_all(root.join("proc/103")).unwrap();
        fs::write(root.join("proc/103/cmdline"), b"/usr/sbin/ferro-gate\0daemon\0").unwrap();
        fs::write(root.join("proc/103/stat"), "103 (ferro-gate) S 1\n").unwrap();
        assert!(is_gate_daemon_running(Some(&root), false));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn metrics_snapshot_parses_per_listener_site_and_visitors_cleanly() {
        let raw = r#"{
            "qps": 12,
            "in_flight": 3,
            "total_requests": 420,
            "rx_bps": 128000,
            "tx_bps": 512000,
            "status_2xx_60s": 400,
            "status_4xx_60s": 15,
            "status_5xx_60s": 5,
            "waf_blocked_60s": 7,
            "waf_blocked_total": 19,
            "active_ip_count": 2,
            "sparkline_qps_60s": [0, 1, 12],
            "sparkline_rx_bps_60s": [0, 1000, 128000],
            "sparkline_tx_bps_60s": [0, 2000, 512000],
            "listeners": {
                "mux_main": {"in_flight": 2, "total_reqs": 300, "qps_10s": 9.5, "rx_bps": 100000, "tx_bps": 400000, "waf_blocked": 7}
            },
            "sites": {
                "nas": {"in_flight": 1, "total_reqs": 250, "qps_10s": 8.0, "rx_bps": 90000, "tx_bps": 350000, "upstream_health": {"http://192.168.10.50:5000": true}}
            },
            "visitors": [
                {"ip": "203.0.113.10", "in_flight": 1, "last_seen_sec": 1735689600, "reqs_60s": 25, "bytes_60s": 4096}
            ]
        }"#;
        let parsed = parse_gate_metrics_json(raw).expect("valid metrics json");
        assert!(parsed.daemon_responded);
        assert_eq!(parsed.qps, 12);
        assert_eq!(parsed.total_requests, 420);
        assert_eq!(parsed.waf_blocked_total, 19);
        assert_eq!(parsed.listeners.get("mux_main").unwrap().waf_blocked, 7);
        assert!(parsed
            .sites
            .get("nas")
            .unwrap()
            .upstream_health_raw
            .contains("192.168.10.50:5000"));
        assert_eq!(parsed.visitors.len(), 1);
        assert_eq!(parsed.visitors[0].ip, "203.0.113.10");
        assert_eq!(parsed.visitors[0].reqs_60s, 25);
    }

    #[test]
    fn acme_issue_and_stun_probe_validate_missing_profiles() {
        let root = temp_sysroot("issue_probe");
        let board = BoardCapabilities::g100s_17n3();

        // Unknown ACME id returns 404
        let r1 = handle_gate_acme_issue_post(
            &post_req("/api/gate/acme/issue", r#"{"id":"missing","action":"issue"}"#),
            Some(&root),
            &board,
            "req-i1",
        );
        assert_eq!(r1.status, 404);

        // Invalid action returns 400
        let r2 = handle_gate_acme_issue_post(
            &post_req("/api/gate/acme/issue", r#"{"id":"missing","action":"bogus"}"#),
            Some(&root),
            &board,
            "req-i2",
        );
        assert_eq!(r2.status, 400);

        // Unknown STUN id returns 404
        let r3 = handle_gate_stun_probe_post(
            &post_req("/api/gate/stun/probe", r#"{"id":"missing_stun"}"#),
            Some(&root),
            &board,
            "req-p1",
        );
        assert_eq!(r3.status, 404);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn proxy_save_all_and_ddns_reuse_discovery_work_end_to_end() {
        let root = temp_sysroot("save_all_ddns");
        let board = BoardCapabilities::g100s_17n3();
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/ddns"),
            "config service 'my_cf'\n\toption service_name 'cloudflare.com-v4'\n\toption domain 'home.example.com'\n\toption username 'Bearer'\n\toption password 'cf_tok_secret'\n",
        )
        .unwrap();

        let acme_get = resp_json(&handle_gate_acme_get(Some(&root), &board));
        let cands = acme_get.get_array("ddns_candidates").unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].get_str("section"), Some("my_cf"));
        assert_eq!(cands[0].get_bool("has_credentials"), Some(true));
        // Ensure DDNS secret never leaks in GET response
        let acme_raw = acme_get.to_json_string();
        assert!(!acme_raw.contains("cf_tok_secret"));

        // save_all replaces global, listeners, and sites atomically
        let r_all = handle_gate_proxy_post(
            &post_req(
                "/api/gate/proxy",
                r#"{
                    "action": "save_all",
                    "global": {"enabled": true, "max_conns": 128, "acme_auto_renew": true},
                    "listeners": [{"id": "https_edge", "name": "Edge", "port": 9443, "protocol": "https"}],
                    "sites": [{"id": "web1", "listener_id": "https_edge", "domains": ["app.example.com"], "mode": "fixed", "fixed_status": 200, "fixed_body": "hello"}]
                }"#,
            ),
            Some(&root),
            &board,
            "req-all",
        );
        assert_eq!(r_all.status, 200);
        let loaded = GateConfig::load(Some(&root)).unwrap();
        assert!(loaded.global.enabled);
        assert_eq!(loaded.global.max_conns, 128);
        assert_eq!(loaded.listeners.len(), 1);
        assert_eq!(loaded.sites.len(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stun_post_delete_and_disable_clean_up_fw4_redirect_and_acquire_uci_lock() {
        let root = temp_sysroot("stun_fw4_cleanup");
        let board = BoardCapabilities::g100s_17n3();
        let fw_path = resolve_in_sysroot(Some(&root), "/etc/config/firewall");

        // 1. Create enabled STUN rule with sync_fw4=true
        let r_create = handle_gate_stun_post(
            &post_req(
                "/api/gate/stun",
                r#"{"action":"upsert_stun","stun":{"id":"nas_nat1","name":"NAS NAT1","enabled":true,"protocol":"tcp","listen_port":18443,"target_addr":"192.168.10.50","target_port":5000,"sync_fw4":true}}"#,
            ),
            Some(&root),
            &board,
            "req-st1",
        );
        assert_eq!(r_create.status, 200);
        // Verify cross-process UCI lock file was created
        assert!(resolve_sysroot_path(Some(&root), GATE_UCI_LOCK_PATH).exists());

        // Seed fw4 redirect section (as probe_once/sync_fw4_stun_redirect does)
        let saved = GateConfig::load(Some(&root)).unwrap();
        ferro_gate::stun::sync_fw4_stun_redirect(&saved.stuns[0], "203.0.113.5", 44123, Some(&root))
            .unwrap();
        let fw_before = fs::read_to_string(&fw_path).unwrap();
        assert!(fw_before.contains("config redirect 'ferro_stun_nas_nat1'"));

        // 2. Disabling rule removes `ferro_stun_nas_nat1` from /etc/config/firewall
        let r_disable = handle_gate_stun_post(
            &post_req(
                "/api/gate/stun",
                r#"{"action":"upsert_stun","stun":{"id":"nas_nat1","enabled":false,"sync_fw4":true,"listen_port":18443,"target_addr":"192.168.10.50","target_port":5000}}"#,
            ),
            Some(&root),
            &board,
            "req-st2",
        );
        assert_eq!(r_disable.status, 200);
        let fw_after_dis = fs::read_to_string(&fw_path).unwrap();
        assert!(
            !fw_after_dis.contains("ferro_stun_nas_nat1"),
            "disabling STUN rule must remove stale fw4 redirect"
        );

        // 3. Re-seed redirect, then disable sync_fw4 -> removes `ferro_stun_nas_nat1`
        ferro_gate::stun::sync_fw4_stun_redirect(&saved.stuns[0], "203.0.113.5", 44123, Some(&root))
            .unwrap();
        assert!(fs::read_to_string(&fw_path).unwrap().contains("ferro_stun_nas_nat1"));
        let r_nosync = handle_gate_stun_post(
            &post_req(
                "/api/gate/stun",
                r#"{"action":"upsert_stun","stun":{"id":"nas_nat1","enabled":true,"sync_fw4":false,"listen_port":18443,"target_addr":"192.168.10.50","target_port":5000}}"#,
            ),
            Some(&root),
            &board,
            "req-st3",
        );
        assert_eq!(r_nosync.status, 200);
        assert!(
            !fs::read_to_string(&fw_path).unwrap().contains("ferro_stun_nas_nat1"),
            "setting sync_fw4=false must remove stale fw4 redirect"
        );

        // 4. Re-seed redirect, then delete_stun -> removes `ferro_stun_nas_nat1`
        ferro_gate::stun::sync_fw4_stun_redirect(&saved.stuns[0], "203.0.113.5", 44123, Some(&root))
            .unwrap();
        assert!(fs::read_to_string(&fw_path).unwrap().contains("ferro_stun_nas_nat1"));
        let r_del = handle_gate_stun_post(
            &post_req("/api/gate/stun", r#"{"action":"delete_stun","id":"nas_nat1"}"#),
            Some(&root),
            &board,
            "req-st4",
        );
        assert_eq!(r_del.status, 200);
        assert!(
            !fs::read_to_string(&fw_path).unwrap().contains("ferro_stun_nas_nat1"),
            "deleting STUN rule must remove stale fw4 redirect"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn stun_get_overview_and_topology_merge_tmpfs_runtime_state_without_flash_writes() {
        let root = temp_sysroot("stun_tmpfs_merge");
        let board = BoardCapabilities::g100s_17n3();

        let r_add = handle_gate_stun_post(
            &post_req(
                "/api/gate/stun",
                r#"{"action":"upsert_stun","stun":{"id":"edge_nat1","name":"Edge NAT1","enabled":true,"protocol":"tcp","listen_port":18443,"target_addr":"127.0.0.1","target_port":8443}}"#,
            ),
            Some(&root),
            &board,
            "req-tm1",
        );
        assert_eq!(r_add.status, 200);

        // Populate tmpfs runtime state (`/run/ferro/gate-stun-state.json`)
        let rt_path = resolve_sysroot_path(Some(&root), ferro_gate::stun::STUN_RUNTIME_STATE_PATH);
        fs::create_dir_all(rt_path.parent().unwrap()).unwrap();
        fs::write(
            &rt_path,
            r#"{"edge_nat1":{"id":"edge_nat1","mapped_ip":"203.0.113.88","mapped_port":45123,"last_probe_at":1735690123,"last_error":""}}"#,
        )
        .unwrap();

        let stun_resp = resp_json(&handle_gate_stun_get(Some(&root), &board));
        let stuns = stun_resp.get_array("stuns").unwrap();
        assert_eq!(stuns.len(), 1);
        assert_eq!(stuns[0].get_str("mapped_ip"), Some("203.0.113.88"));
        assert_eq!(stuns[0].get_u64("mapped_port"), Some(45123));
        assert_eq!(stuns[0].get_u64("last_probe_at"), Some(1735690123));

        let topo_resp = resp_json(&handle_gate_topology_get(Some(&root), &board));
        let web_stuns = topo_resp
            .get("web")
            .and_then(|w| w.get_array("stuns"))
            .unwrap();
        assert_eq!(web_stuns[0].get_str("mapped_ip"), Some("203.0.113.88"));
        assert_eq!(web_stuns[0].get_u64("mapped_port"), Some(45123));

        let ov_resp = resp_json(&handle_gate_overview_get(Some(&root), &board));
        assert_eq!(ov_resp.get("counts").and_then(|c| c.get_u64("stun_total")), Some(1));
        assert_eq!(ov_resp.get("counts").and_then(|c| c.get_u64("stun_active")), Some(1));

        // Verify UCI file on flash was NOT polluted with volatile tmpfs state
        let uci_raw = fs::read_to_string(resolve_in_sysroot(Some(&root), FERRO_GATE_UCI_PATH)).unwrap();
        assert!(!uci_raw.contains("203.0.113.88"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn topology_emits_hardware_fttr_sub_onts_array() {
        let root = temp_sysroot("topo_fttr");
        let board = BoardCapabilities::g100s_17n3();

        // Offline / empty sysroot -> empty `sub_onts` array
        let t0 = resp_json(&handle_gate_topology_get(Some(&root), &board));
        let fttr0 = t0.get("hardware").and_then(|h| h.get("fttr")).unwrap();
        assert_eq!(fttr0.get_array("sub_onts").map(|a| a.len()), Some(0));
        assert_eq!(fttr0.get_u64("online_onus"), Some(0));
        assert_eq!(fttr0.get_u64("total_onus"), Some(0));

        // Populated FTTR status fixture -> renders structured `sub_onts` entries
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::write(
            root.join("tmp/zte_fttr_status.json"),
            r#"{
                "hw_ready": true,
                "online_count": 1,
                "onus": [
                    {"onu_id": 1, "sn": "ZTEG11223344", "alias": "LivingRoom", "model": "F7005MV3", "online": true, "state": "O5", "onu_rx_dbm": -18.4, "onu_tx_dbm": 2.1},
                    {"onu_id": 2, "sn": "ZTEG55667788", "alias": "", "model": "F7005MV3", "online": false, "state": "offline", "onu_rx_dbm": null, "onu_tx_dbm": null}
                ]
            }"#,
        )
        .unwrap();

        let t1 = resp_json(&handle_gate_topology_get(Some(&root), &board));
        let fttr1 = t1.get("hardware").and_then(|h| h.get("fttr")).unwrap();
        assert_eq!(fttr1.get_bool("supported"), Some(true));
        assert_eq!(fttr1.get_u64("online_onus"), Some(1));
        assert_eq!(fttr1.get_u64("total_onus"), Some(2));
        let sub_onts = fttr1.get_array("sub_onts").unwrap();
        assert_eq!(sub_onts.len(), 2);
        assert_eq!(sub_onts[0].get_u64("onu_id"), Some(1));
        assert_eq!(sub_onts[0].get_str("sn"), Some("ZTEG11223344"));
        assert_eq!(sub_onts[0].get_str("alias"), Some("LivingRoom"));
        assert_eq!(sub_onts[0].get_str("model"), Some("F7005MV3"));
        assert_eq!(sub_onts[0].get_bool("online"), Some(true));
        assert_eq!(sub_onts[0].get_str("state"), Some("O5"));
        assert_eq!(sub_onts[0].get_f64("onu_rx_dbm"), Some(-18.4));
        assert_eq!(sub_onts[0].get_f64("onu_tx_dbm"), Some(2.1));
        assert_eq!(sub_onts[1].get_str("alias"), Some("ZTEG55667788"));
        assert_eq!(sub_onts[1].get_bool("online"), Some(false));
        assert!(sub_onts[1].get("onu_rx_dbm").unwrap().is_null());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn topology_wan6_l3_device_and_status_resolution_covers_pppoe_dhcp_and_static() {
        let uci_pppoe = crate::domains_net::parse_uci_str(
            "config interface 'wan'\n\toption proto 'pppoe'\n\toption device 'pon.41'\n\n\
             config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption device '@wan'\n",
        );
        let wan = uci_pppoe.iter().find(|s| s.name == "wan").unwrap();
        let wan6 = uci_pppoe.iter().find(|s| s.name == "wan6").unwrap();
        assert_eq!(resolve_wan_l3_device(wan, &uci_pppoe), "pppoe-wan");
        assert_eq!(resolve_wan_l3_device(wan6, &uci_pppoe), "pppoe-wan");

        // Global IPv6 on pppoe-wan -> WAN6 is online with global IPv6 and empty IPv4
        let mut addrs = BTreeMap::new();
        addrs.insert(
            "pppoe-wan".to_string(),
            crate::live_hw::LiveIfaceAddr {
                ipv4: "116.228.142.87/32".to_string(),
                ipv6: "240e:390:1234:5678::1/64".to_string(),
                gateway: "116.228.142.1".to_string(),
            },
        );
        let r_v6 = resolve_wan_topology_entry(wan6, &uci_pppoe, &addrs, None);
        assert!(r_v6.up, "WAN6 on pppoe-wan with global IPv6 must be up");
        assert_eq!(r_v6.device, "pppoe-wan");
        assert_eq!(r_v6.ipv6, "240e:390:1234:5678::1/64");
        assert!(r_v6.ipv4.is_empty());

        // Link-local fe80:: must NEVER leak into WAN6 or mark it online
        let mut ll_addrs = BTreeMap::new();
        ll_addrs.insert(
            "pppoe-wan".to_string(),
            crate::live_hw::LiveIfaceAddr {
                ipv4: "116.228.142.87/32".to_string(),
                ipv6: "fe80::1/64".to_string(),
                gateway: "116.228.142.1".to_string(),
            },
        );
        let r_ll = resolve_wan_topology_entry(wan6, &uci_pppoe, &ll_addrs, None);
        assert!(!r_ll.up, "WAN6 with only fe80:: link-local must not be up");
        assert!(r_ll.ipv6.is_empty());

        // DHCP parent on eth1 + static parent on pon.41 + direct static WAN6
        let uci_dhcp = crate::domains_net::parse_uci_str(
            "config interface 'wan'\n\toption proto 'dhcp'\n\toption device 'eth1'\n\n\
             config interface 'wan6'\n\toption proto 'dhcpv6'\n\toption device '@wan'\n",
        );
        let wan6_dhcp = uci_dhcp.iter().find(|s| s.name == "wan6").unwrap();
        assert_eq!(resolve_wan_l3_device(wan6_dhcp, &uci_dhcp), "eth1");
        let mut eth1_addrs = BTreeMap::new();
        eth1_addrs.insert(
            "eth1".to_string(),
            crate::live_hw::LiveIfaceAddr {
                ipv4: "100.64.0.10/24".to_string(),
                ipv6: "240e:abcd::2/64".to_string(),
                gateway: "100.64.0.1".to_string(),
            },
        );
        let r_dhcp_v6 = resolve_wan_topology_entry(wan6_dhcp, &uci_dhcp, &eth1_addrs, None);
        assert!(r_dhcp_v6.up);
        assert_eq!(r_dhcp_v6.device, "eth1");
        assert_eq!(r_dhcp_v6.ipv6, "240e:abcd::2/64");

        let uci_static = crate::domains_net::parse_uci_str(
            "config interface 'wan'\n\toption proto 'static'\n\toption device 'pon.41'\n\n\
             config interface 'wan6'\n\toption proto 'static'\n\toption device '@wan'\n",
        );
        let wan6_st = uci_static.iter().find(|s| s.name == "wan6").unwrap();
        assert_eq!(resolve_wan_l3_device(wan6_st, &uci_static), "pon.41");
    }

    #[test]
    fn topology_neighbor_filter_rejects_multicast_linklocal_noarp_and_wan() {
        // Rejected multicast / broadcast / zero MAC / link-local / bad NUD / WAN devices
        assert!(!is_valid_topology_neighbor("ff02::1", "33:33:00:00:00:01", "NOARP", "br-lan"));
        assert!(!is_valid_topology_neighbor("ff02::16", "33:33:00:00:00:16", "NOARP", "br-lan"));
        assert!(!is_valid_topology_neighbor("ff02::1:ff00:1", "33:33:ff:00:00:01", "REACHABLE", "br-lan"));
        assert!(!is_valid_topology_neighbor("224.0.0.251", "01:00:5e:00:00:fb", "REACHABLE", "br-lan"));
        assert!(!is_valid_topology_neighbor("255.255.255.255", "ff:ff:ff:ff:ff:ff", "REACHABLE", "br-lan"));
        assert!(!is_valid_topology_neighbor("fe80::1", "00:e0:4c:76:11:16", "REACHABLE", "br-lan"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "NOARP", "br-lan"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "FAILED", "br-lan"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "INCOMPLETE", "br-lan"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "PERMANENT", "br-lan"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "REACHABLE", "pon.41"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "REACHABLE", "pppoe-wan"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "REACHABLE", "xfrm0"));
        assert!(!is_valid_topology_neighbor("192.168.10.147", "00:00:00:00:00:00", "REACHABLE", "br-lan"));

        // Accepted real LAN / Wi-Fi unicast neighbors
        assert!(is_valid_topology_neighbor("192.168.10.147", "00:e0:4c:76:11:16", "REACHABLE", "br-lan"));
        assert!(is_valid_topology_neighbor("240e:390:1::5", "a2:11:22:33:44:55", "STALE", "zte-mld0"));
        assert!(is_valid_topology_neighbor("192.168.10.50", "00:e0:4c:76:11:16", "DELAY", "lan1"));
        assert!(is_valid_topology_neighbor("192.168.10.51", "00:e0:4c:76:11:16", "PROBE", "wlan0"));
    }

    #[test]
    fn topology_lan_ports_exclude_pon_and_pon_emits_state_and_registered() {
        let root = temp_sysroot("topo_lan_pon");
        let board = BoardCapabilities::g100s_17n3();

        // 1. `lan_ports` and `lan.ports` exclude `pon` (and any `role == "wan"`), keeping LAN1..LAN5
        let topo = resp_json(&handle_gate_topology_get(Some(&root), &board));
        let lan_ports = topo
            .get("hardware")
            .and_then(|h| h.get_array("lan_ports"))
            .unwrap();
        let ids: Vec<&str> = lan_ports
            .iter()
            .filter_map(|p| p.get_str("id"))
            .collect();
        assert_eq!(ids, vec!["lan1", "lan2", "lan3", "lan4", "lan5"]);
        assert!(!ids.contains(&"pon"));

        // 2. PON O5 detail emits `state: "O5"`, `o_state: "O5"`, `registered: true`, `online: true`
        let o5 = crate::live_hw::LivePonDetail {
            mode: "xgpon".to_string(),
            o_state: "O5".to_string(),
            o_state_label: "O5 (Operation)".to_string(),
            los: Some(false),
            rx_dbm: Some(-18.2),
            tx_dbm: Some(2.1),
            temp_c: Some(45.5),
            ..Default::default()
        };
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        write_pon_topology_obj(&mut w, &board, Some(&o5));
        w.end_obj();
        let pon_json = JsonValue::parse(&w.into_string()).unwrap();
        let pon = pon_json.get("pon").unwrap();
        assert_eq!(pon.get_str("state"), Some("O5"));
        assert_eq!(pon.get_str("o_state"), Some("O5"));
        assert_eq!(pon.get_bool("registered"), Some(true));
        assert_eq!(pon.get_bool("online"), Some(true));

        // 3. O2 with fiber plugged in (los=false) must NOT falsely report registered/online
        let o2 = crate::live_hw::LivePonDetail {
            mode: "xgpon".to_string(),
            o_state: "O2".to_string(),
            los: Some(false),
            ..Default::default()
        };
        let mut w2 = JsonWriter::with_capacity(256);
        w2.begin_obj();
        write_pon_topology_obj(&mut w2, &board, Some(&o2));
        w2.end_obj();
        let pon_o2 = JsonValue::parse(&w2.into_string()).unwrap();
        assert_eq!(pon_o2.get("pon").and_then(|p| p.get_bool("registered")), Some(false));
        assert_eq!(pon_o2.get("pon").and_then(|p| p.get_bool("online")), Some(false));

        // 4. `collect_topology_clients` filters multicast, tags Wi-Fi STAs, and balances >16 clients
        fs::create_dir_all(root.join("tmp")).unwrap();
        fs::write(
            root.join("tmp/dhcp.leases"),
            "1735700000 00:e0:4c:76:11:16 192.168.10.147 MacStudio *\n\
             1735700000 a2:bb:cc:dd:ee:01 192.168.10.101 iPhone16 *\n\
             1735700000 33:33:00:00:00:01 ff02::1 bad-mcast *\n",
        )
        .unwrap();
        let mut wifi_map = BTreeMap::new();
        wifi_map.insert(
            "a2:bb:cc:dd:ee:01".to_string(),
            crate::live_hw::WifiClientInfo {
                is_wireless: true,
                associated: true,
                ifname: "zte-mld0".to_string(),
                ..Default::default()
            },
        );
        let (total, top) = collect_topology_clients(Some(&root), &wifi_map);
        assert_eq!(total, 2, "multicast lease must be rejected");
        let iphone = top.iter().find(|c| c.mac == "a2:bb:cc:dd:ee:01").unwrap();
        assert!(iphone.wireless, "associated nl80211 STA must be tagged wireless=true");
        assert_eq!(iphone.ip, "192.168.10.101");
        assert_eq!(iphone.interface, "zte-mld0");

        let _ = fs::remove_dir_all(&root);
    }
}
