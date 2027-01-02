// SPDX-License-Identifier: GPL-2.0-only
//! OEM Parity Track 2: Runtime Port Mirroring Capture (`tc clsact + matchall + mirred`)
//! and On-Router Local Speedtest (`HTTP/HTTPS` download + latency probe & `iperf3` client).
//!
//! Security & Architecture Invariants:
//! - Zero shell interpolation (`sh -c` is NEVER used); every external tool (`tc`, `curl`, `iperf3`)
//!   is invoked strictly via explicit argv slices with `LD_PRELOAD` stripped and hard timeouts.
//! - Port mirroring uses dedicated `pref 49152` on `clsact` and tears down ONLY `pref 49152`,
//!   never wiping unrelated SQM / QoS / eBPF filters, and stores runtime state solely under
//!   `/run/ferro/` (tmpfs — automatically cleared on reboot, matching OEM safety semantics).
//! - HTTP/HTTPS speedtest enforces strict URL scheme (`http://`/`https://`), rejects userinfo,
//!   control characters, and SSRF targets (private/loopback/link-local/metadata/multicast/ULA)
//!   unless `allow_lan` is explicitly requested (and even with `allow_lan`, loopback, unspecified,
//!   link-local/metadata, and multicast remain strictly blocked). Resolved IPs are validated and
//!   pinned (`TcpStream::connect_timeout` / `curl --resolve --max-redirs 0`) to eliminate DNS
//!   rebinding and redirect-based SSRF.
//! - Strict bounded concurrency for speedtests via atomic lock (`409 SPEEDTEST_BUSY`).
//! - Full `sysroot` isolation for deterministic offline testing.

use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::{monotonic_ms, realtime_sec};

use crate::http::{extract_json_string, HttpRequest, HttpResponse};
use crate::infra::json::{
    extract_json_bool_flex, extract_json_u64_flex, extract_json_value_raw, find_json_object_raw,
};
use crate::infra::sys::{has_control_chars, is_live_openwrt_sysroot, read_sys_str, write_atomic_0644};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

/// Dedicated `tc` filter preference reserved for runtime port mirroring so disable/replace
/// never touches unrelated QoS / SQM / eBPF filters attached to `clsact`.
pub const MIRROR_FILTER_PREF: u32 = 49152;

const MIRROR_STATE_PATH: &str = "/run/ferro/port-mirror.state";
const MIRROR_MOCK_LOG_PATH: &str = "/run/ferro/tc-mock.log";
const SPEEDTEST_HISTORY_PATH: &str = "/run/ferro/speedtest-history.tsv";
const SPEEDTEST_MOCK_IPERF3_PATH: &str = "/run/ferro/mock_iperf3.json";
const SPEEDTEST_MOCK_HTTP_PATH: &str = "/run/ferro/mock_http.json";

const SPEEDTEST_MIN_DURATION_S: u64 = 3;
const SPEEDTEST_MAX_DURATION_S: u64 = 15;
const SPEEDTEST_DEFAULT_HTTP_DURATION_S: u64 = 8;
const SPEEDTEST_DEFAULT_IPERF_DURATION_S: u64 = 5;
const SPEEDTEST_MAX_STREAMS: u64 = 4;
const SPEEDTEST_MAX_BYTES_CAP: u64 = 256 * 1024 * 1024; // 256 MiB hard download cap
const SPEEDTEST_MAX_HISTORY: usize = 10;
const HTTP_CONNECT_TIMEOUT_MS: u64 = 5_000;
const HTTP_MAX_HEADER_BYTES: usize = 16 * 1024;
const SPEEDTEST_WORKER_STACK: usize = 64 * 1024;
const TC_CMD_TIMEOUT_MS: u64 = 5_000;

static MIRROR_LOCK: Mutex<()> = Mutex::new(());
static SPEEDTEST_RUNNING: AtomicBool = AtomicBool::new(false);
static HISTORY_LOCK: Mutex<()> = Mutex::new(());

struct SpeedtestLockGuard;

impl SpeedtestLockGuard {
    fn try_acquire() -> Option<Self> {
        SPEEDTEST_RUNNING
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| Self)
    }
}

impl Drop for SpeedtestLockGuard {
    fn drop(&mut self) {
        SPEEDTEST_RUNNING.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug)]
struct SpeedtestPreset {
    id: &'static str,
    label: &'static str,
    url: &'static str,
    description: &'static str,
}

const SPEEDTEST_PRESETS: &[SpeedtestPreset] = &[
    SpeedtestPreset {
        id: "cf_25m",
        label: "Cloudflare 测速 (25 MB)",
        url: "https://speed.cloudflare.com/__down?bytes=25000000",
        description: "Cloudflare 全球就近节点 HTTPS 下行测速",
    },
    SpeedtestPreset {
        id: "cf_100m",
        label: "Cloudflare 高速测速 (100 MB)",
        url: "https://speed.cloudflare.com/__down?bytes=100000000",
        description: "适用于千兆 / 2.5G 宽带持续下行吞吐测试",
    },
    SpeedtestPreset {
        id: "cachefly_100m",
        label: "CacheFly CDN (100 MB)",
        url: "https://cachefly.cachefly.net/100mb.test",
        description: "多节点国际 CDN 大文件下载测试",
    },
];

// ============================================================================
// Shared Validators & Receipt Helpers
// ============================================================================

/// Strictly validate a Linux kernel network interface name (`IFNAMSIZ - 1 = 15`,
/// ASCII alphanumeric + `_` / `-` / `.`, never leading `-` or path traversal).
pub fn is_valid_netdev_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.starts_with('-')
        && s != "."
        && s != ".."
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

/// True iff `name` is an eligible real interface for port mirroring (`wan*`, `pon*`,
/// `eth*`, `lan*`, `br-lan`, `pppoe-*`, or wireless `wlan*`/`phy*`/`ra*`), excluding
/// loopback and pure virtual tunnel/container/dummy devices.
pub fn is_eligible_mirror_iface(name: &str) -> bool {
    if !is_valid_netdev_name(name) {
        return false;
    }
    if name == "lo"
        || name.starts_with("ifb")
        || name.starts_with("veth")
        || name.starts_with("docker")
        || name.starts_with("dummy")
        || name.starts_with("sit")
        || name.starts_with("gre")
        || name.starts_with("ip6tnl")
        || name.starts_with("tun")
        || name.starts_with("tap")
        || name.starts_with("wg")
        || name.starts_with("xfrm")
        || name.starts_with("miireg")
        || name.starts_with("teql")
        || name.starts_with("erspan")
        || name.starts_with("ip_vti")
        || name.starts_with("ip6_vti")
    {
        return false;
    }
    name == "wan"
        || name == "br-lan"
        || name == "pon"
        || name.starts_with("wan")
        || name.starts_with("pon")
        || name.starts_with("eth")
        || name.starts_with("lan")
        || name.starts_with("pppoe-")
        || is_mirror_wireless(name)
}

fn is_mirror_wireless(name: &str) -> bool {
    name.starts_with("wlan") || name.starts_with("phy") || name.starts_with("ra") || name.starts_with("zte-mld")
}

fn mirror_iface_kind(name: &str) -> &'static str {
    if name == "wan" || name.starts_with("wan") || name.starts_with("pon") || name.starts_with("pppoe-") {
        "wan"
    } else if is_mirror_wireless(name) {
        "wlan"
    } else {
        "lan"
    }
}

fn mirror_iface_sort_rank(name: &str) -> u8 {
    if name == "pon0" || name == "pon" || name.starts_with("pon") {
        0
    } else if name == "wan" || name.starts_with("wan") || name.starts_with("pppoe-") {
        1
    } else if name.starts_with("lan") {
        2
    } else if name.starts_with("eth") {
        3
    } else if name == "br-lan" {
        4
    } else {
        5
    }
}

/// Strict hostname or IP literal validator (zero shell/argument injection).
pub fn is_valid_speedtest_host(s: &str) -> bool {
    let t = s.trim();
    if t.is_empty() || t.len() > 253 || t.starts_with('-') || has_control_chars(t) {
        return false;
    }
    if t.parse::<Ipv4Addr>().is_ok() || t.parse::<Ipv6Addr>().is_ok() {
        return true;
    }
    if t.ends_with('.') || t.starts_with('.') || t.contains("..") {
        return false;
    }
    let labels: Vec<&str> = t.split('.').collect();
    if labels.is_empty() {
        return false;
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        let bytes = label.as_bytes();
        if !bytes[0].is_ascii_alphanumeric() || !bytes[bytes.len() - 1].is_ascii_alphanumeric() {
            return false;
        }
        if !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return false;
        }
    }
    // Reject all-numeric multi-label strings like "999.999.999.999" that failed IPv4 parsing
    if labels
        .last()
        .is_some_and(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    true
}

fn build_receipt(
    ok: bool,
    hw: HwProgrammed,
    evidence: EvidenceLevel,
    summary: impl Into<String>,
) -> Receipt5D {
    Receipt5D {
        config_saved: true,
        runtime_applied: ok,
        hw_programmed: hw,
        evidence_verified: evidence,
        rollback_ready: true,
        stage: if ok {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Requested
        },
        health: if ok {
            HealthStatus::Healthy
        } else {
            HealthStatus::Failed
        },
        evidence,
        freshness: Freshness::Fresh,
        support: SupportLevel::Supported,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 5_000,
        summary: summary.into(),
    }
}

fn write_board_header(w: &mut JsonWriter, board: &BoardCapabilities) {
    w.kv_str("board_id", &board.board_id);
    w.kv_str("compatible", &board.compatible);
}

fn find_bin(sysroot: Option<&Path>, candidates: &[&str]) -> Option<String> {
    for &p in candidates {
        if resolve_in_sysroot(sysroot, p).exists() {
            return Some(p.to_string());
        }
    }
    None
}

fn find_tc_bin(sysroot: Option<&Path>) -> Option<String> {
    find_bin(
        sysroot,
        &[
            "/sbin/tc",
            "/usr/sbin/tc",
            "/bin/tc",
            "/usr/bin/tc",
            "/usr/libexec/tc-tiny",
            "/usr/libexec/tc-bpf",
            "/usr/libexec/tc-full",
        ],
    )
}

fn find_curl_bin(sysroot: Option<&Path>) -> Option<String> {
    find_bin(sysroot, &["/usr/bin/curl", "/bin/curl", "/usr/local/bin/curl"])
}

fn find_iperf3_bin(sysroot: Option<&Path>) -> Option<String> {
    find_bin(
        sysroot,
        &[
            "/usr/bin/iperf3",
            "/usr/sbin/iperf3",
            "/bin/iperf3",
            "/usr/local/bin/iperf3",
        ],
    )
}

// ============================================================================
// Part 1: Port Mirroring (`GET/POST /api/services/port-mirror`)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MirrorDirection {
    Both,
    Ingress,
    Egress,
}

impl MirrorDirection {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "both" | "" => Some(Self::Both),
            "ingress" | "rx" => Some(Self::Ingress),
            "egress" | "tx" => Some(Self::Egress),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Both => "both",
            Self::Ingress => "ingress",
            Self::Egress => "egress",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct MirrorState {
    source_dev: String,
    dest_dev: String,
    direction: MirrorDirection,
    started_at_sec: u64,
}

#[derive(Clone, Debug)]
struct MirrorIfaceInfo {
    name: String,
    operstate: String,
    speed: String,
    address: String,
    mtu: String,
    kind: &'static str,
    dest_recommended: bool,
}

fn sanitize_speed(raw: Option<String>) -> String {
    match raw {
        Some(s) => {
            if let Ok(n) = s.trim().parse::<i64>() {
                if n > 0 && n < 1_000_000 {
                    return n.to_string();
                }
            }
            String::new()
        }
        None => String::new(),
    }
}

fn collect_mirror_interfaces(sysroot: Option<&Path>) -> Vec<MirrorIfaceInfo> {
    let net_dir = resolve_in_sysroot(sysroot, "/sys/class/net");
    let Ok(rd) = fs::read_dir(&net_dir) else {
        return Vec::new();
    };
    let mut list = Vec::new();
    for ent in rd.flatten() {
        let Some(name) = ent.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_eligible_mirror_iface(&name) {
            continue;
        }
        let dir = net_dir.join(&name);
        let kind = mirror_iface_kind(&name);
        let dest_recommended =
            name.starts_with("lan") || name.starts_with("eth") || name == "br-lan";
        list.push(MirrorIfaceInfo {
            operstate: read_sys_str(&dir.join("operstate")).unwrap_or_else(|| "unknown".into()),
            speed: sanitize_speed(read_sys_str(&dir.join("speed"))),
            address: read_sys_str(&dir.join("address")).unwrap_or_default(),
            mtu: read_sys_str(&dir.join("mtu")).unwrap_or_default(),
            kind,
            dest_recommended,
            name,
        });
    }
    list.sort_by(|a, b| {
        mirror_iface_sort_rank(&a.name)
            .cmp(&mirror_iface_sort_rank(&b.name))
            .then_with(|| a.name.cmp(&b.name))
    });
    list
}

fn netdev_exists(sysroot: Option<&Path>, dev: &str) -> bool {
    is_valid_netdev_name(dev) && resolve_in_sysroot(sysroot, "/sys/class/net").join(dev).exists()
}

fn load_mirror_state(sysroot: Option<&Path>) -> Option<MirrorState> {
    let path = resolve_in_sysroot(sysroot, MIRROR_STATE_PATH);
    let raw = fs::read_to_string(&path).ok()?;
    let mut source_dev = String::new();
    let mut dest_dev = String::new();
    let mut direction = MirrorDirection::Both;
    let mut started_at_sec = 0u64;
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k.trim() {
                "source_dev" => source_dev = v.trim().to_string(),
                "dest_dev" => dest_dev = v.trim().to_string(),
                "direction" => {
                    if let Some(d) = MirrorDirection::parse(v) {
                        direction = d;
                    }
                }
                "started_at_sec" => started_at_sec = v.trim().parse::<u64>().unwrap_or(0),
                _ => {}
            }
        }
    }
    if is_valid_netdev_name(&source_dev)
        && is_valid_netdev_name(&dest_dev)
        && source_dev != dest_dev
    {
        Some(MirrorState {
            source_dev,
            dest_dev,
            direction,
            started_at_sec,
        })
    } else {
        None
    }
}

fn save_mirror_state(sysroot: Option<&Path>, st: &MirrorState) -> Result<(), String> {
    let path = resolve_in_sysroot(sysroot, MIRROR_STATE_PATH);
    let body = format!(
        "source_dev={}\ndest_dev={}\ndirection={}\nstarted_at_sec={}\n",
        st.source_dev,
        st.dest_dev,
        st.direction.as_str(),
        st.started_at_sec
    );
    write_atomic_0644(&path, &body)
}

fn clear_mirror_state(sysroot: Option<&Path>) {
    let path = resolve_in_sysroot(sysroot, MIRROR_STATE_PATH);
    let _ = fs::remove_file(path);
}

/// Build the exact `tc` argv sequences to enable runtime mirroring on `source_dev -> dest_dev`
/// using `clsact` + `pref 49152 matchall action mirred egress mirror`.
/// Returns `(required_cmds, optional_cleanup_cmds)` so switching direction cleanly strips
/// stale opposite-direction `pref 49152` filters without touching any other QoS/SQM pref.
pub fn build_tc_enable_commands(
    source_dev: &str,
    dest_dev: &str,
    direction: MirrorDirection,
) -> (Vec<Vec<String>>, Vec<Vec<String>>) {
    let pref = MIRROR_FILTER_PREF.to_string();
    let mut required = Vec::new();
    let mut cleanup = Vec::new();

    required.push(vec![
        "qdisc".into(),
        "replace".into(),
        "dev".into(),
        source_dev.into(),
        "clsact".into(),
    ]);

    let make_filter = |hook: &str| -> Vec<String> {
        vec![
            "filter".into(),
            "replace".into(),
            "dev".into(),
            source_dev.into(),
            hook.into(),
            "pref".into(),
            pref.clone(),
            "matchall".into(),
            "action".into(),
            "mirred".into(),
            "egress".into(),
            "mirror".into(),
            "dev".into(),
            dest_dev.into(),
        ]
    };

    let make_del = |hook: &str| -> Vec<String> {
        vec![
            "filter".into(),
            "del".into(),
            "dev".into(),
            source_dev.into(),
            hook.into(),
            "pref".into(),
            pref.clone(),
        ]
    };

    match direction {
        MirrorDirection::Both => {
            required.push(make_filter("ingress"));
            required.push(make_filter("egress"));
        }
        MirrorDirection::Ingress => {
            required.push(make_filter("ingress"));
            cleanup.push(make_del("egress"));
        }
        MirrorDirection::Egress => {
            required.push(make_filter("egress"));
            cleanup.push(make_del("ingress"));
        }
    }

    (required, cleanup)
}

/// Build the exact `tc` argv sequences to tear down ONLY `pref 49152` mirror filters on
/// `source_dev`, preserving `clsact` and any unrelated QoS / SQM / eBPF filters.
pub fn build_tc_disable_commands(source_dev: &str) -> Vec<Vec<String>> {
    let pref = MIRROR_FILTER_PREF.to_string();
    vec![
        vec![
            "filter".into(),
            "del".into(),
            "dev".into(),
            source_dev.into(),
            "ingress".into(),
            "pref".into(),
            pref.clone(),
        ],
        vec![
            "filter".into(),
            "del".into(),
            "dev".into(),
            source_dev.into(),
            "egress".into(),
            "pref".into(),
            pref,
        ],
    ]
}

fn append_mock_tc_log(sysroot: Option<&Path>, tc_bin: &str, args: &[String]) {
    let path = resolve_in_sysroot(sysroot, MIRROR_MOCK_LOG_PATH);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut line = String::from(tc_bin);
    for a in args {
        line.push(' ');
        line.push_str(a);
    }
    line.push('\n');
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn run_tc_cmd(
    sysroot: Option<&Path>,
    tc_bin: &str,
    args: &[String],
    ignore_error: bool,
) -> Result<(), String> {
    if !is_live_openwrt_sysroot(sysroot) {
        append_mock_tc_log(sysroot, tc_bin, args);
        return Ok(());
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match crate::live_hw::run_cmd_capture_timeout(tc_bin, &arg_refs, TC_CMD_TIMEOUT_MS) {
        Ok((0, _, _)) => Ok(()),
        Ok((code, stdout, stderr)) => {
            if ignore_error {
                return Ok(());
            }
            let detail = if !stderr.trim().is_empty() {
                stderr.trim().to_string()
            } else if !stdout.trim().is_empty() {
                stdout.trim().to_string()
            } else {
                format!("exit code {code}")
            };
            Err(format!("tc {} failed: {detail}", args.join(" ")))
        }
        Err(e) => {
            if ignore_error {
                Ok(())
            } else {
                Err(e)
            }
        }
    }
}

fn mirror_hook_active(
    result: Result<(i32, String, String), String>,
    dest: Option<&str>,
) -> Option<bool> {
    let (0, out, _) = result.ok()? else { return None };
    if out.trim().is_empty() {
        return Some(false);
    }
    // The query is restricted to our pref. Unexpected output is not proof of absence.
    if !out.contains("mirred") || dest.is_some_and(|d| !out.split([' ', '\t', '\n', ')']).any(|s| s == d)) {
        return None;
    }
    Some(true)
}

fn verify_live_tc_mirror_active(
    tc_bin: &str,
    source: &str,
    direction: MirrorDirection,
    dest: Option<&str>,
) -> Option<bool> {
    let pref = MIRROR_FILTER_PREF.to_string();
    let check = |hook: &str| {
        let args = ["filter", "show", "dev", source, hook, "pref", &pref];
        mirror_hook_active(crate::live_hw::run_cmd_capture_timeout(tc_bin, &args, 2_000), dest)
    };
    match direction {
        MirrorDirection::Both => {
            let ingress = check("ingress")?;
            let egress = check("egress")?;
            // A partially installed two-way mirror must not be reported as stopped.
            (ingress == egress).then_some(ingress)
        }
        MirrorDirection::Ingress => check("ingress"),
        MirrorDirection::Egress => check("egress"),
    }
}

fn mirror_verification(active: Option<bool>) -> &'static str {
    match active {
        Some(true) => "active",
        Some(false) => "inactive",
        None => "unknown",
    }
}

fn write_mirror_state_obj(w: &mut JsonWriter, active: Option<&MirrorState>) {
    w.key_obj("mirror");
    match active {
        Some(st) => {
            w.kv_bool("active", true);
            w.kv_str("source_dev", &st.source_dev);
            w.kv_str("dest_dev", &st.dest_dev);
            w.kv_str("direction", st.direction.as_str());
            w.kv_u64("started_at_sec", st.started_at_sec);
        }
        None => {
            w.kv_bool("active", false);
            w.kv_str("source_dev", "");
            w.kv_str("dest_dev", "");
            w.kv_str("direction", "both");
            w.kv_u64("started_at_sec", 0);
        }
    }
    w.end_obj();
}

/// `GET /api/services/port-mirror`
pub fn handle_port_mirror_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    let _guard = MIRROR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let interfaces = collect_mirror_interfaces(sysroot);
    let tc_bin = find_tc_bin(sysroot);
    let tc_available = tc_bin.is_some();

    let mut active_state = load_mirror_state(sysroot);
    let verified = match &active_state {
        None => Some(false),
        Some(st) if !tc_available || !netdev_exists(sysroot, &st.source_dev)
            || !netdev_exists(sysroot, &st.dest_dev) => None,
        Some(st) if is_live_openwrt_sysroot(sysroot) => tc_bin.as_deref().and_then(|bin| {
            verify_live_tc_mirror_active(bin, &st.source_dev, st.direction, Some(&st.dest_dev))
        }),
        Some(_) => Some(true), // sysroot simulation
    };
    if verified == Some(false) && active_state.is_some() {
        clear_mirror_state(sysroot);
        active_state = None;
    }

    let (hw, evidence) = match verified {
        Some(true) => (HwProgrammed::True, EvidenceLevel::Direct),
        Some(false) => (HwProgrammed::NotApplicable, EvidenceLevel::Direct),
        None => (HwProgrammed::Unknown, EvidenceLevel::Unknown),
    };
    let mut receipt = build_receipt(
        verified.is_some(),
        hw,
        evidence,
        if verified.is_none() {
            "镜像状态待核实，已保留上次记录".to_string()
        } else if let Some(ref st) = active_state {
            format!(
                "port mirror active: {} ({}) -> {} (pref {})",
                st.source_dev,
                st.direction.as_str(),
                st.dest_dev,
                MIRROR_FILTER_PREF
            )
        } else {
            "port mirror idle (runtime-only; clears on reboot)".to_string()
        },
    );

    if verified.is_none() {
        receipt.health = HealthStatus::Degraded;
        receipt.stage = ExecutionStage::Observed;
    }
    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("tc_available", tc_available);
    w.kv_bool("runtime_only", true);
    w.kv_bool("reboot_clears", true);
    w.kv_u64("filter_pref", MIRROR_FILTER_PREF as u64);
    // Legacy active fields retain the last known state when verification is unavailable.
    w.kv_str("verification", mirror_verification(verified));
    w.kv_bool("active", active_state.is_some());
    write_mirror_state_obj(&mut w, active_state.as_ref());
    w.key_arr("interfaces");
    for iface in &interfaces {
        w.begin_obj();
        w.kv_str("name", &iface.name);
        w.kv_str("operstate", &iface.operstate);
        w.kv_str("speed", &iface.speed);
        w.kv_str("address", &iface.address);
        w.kv_str("mtu", &iface.mtu);
        w.kv_str("kind", iface.kind);
        w.kv_bool("dest_recommended", iface.dest_recommended);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/services/port-mirror`
pub fn handle_port_mirror_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action_raw = extract_json_string(body, "action").unwrap_or_default();
    let enabled_opt = extract_json_bool_flex(body, "enabled");

    let enable = match action_raw.trim().to_ascii_lowercase().as_str() {
        "enable" | "start" => true,
        "disable" | "stop" | "clear" => false,
        "" => match enabled_opt {
            Some(v) => v,
            None => {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "请指定 action (enable/disable) 或 enabled 布尔值",
                    request_id,
                );
            }
        },
        _ => {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "不支持的操作（仅允许 enable / disable）",
                request_id,
            );
        }
    };

    let _guard = MIRROR_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prev_state = load_mirror_state(sysroot);

    if !enable {
        let mut applied_cmds = Vec::new();
        let requested = extract_json_string(body, "source_dev");
        let source = prev_state.as_ref().map(|st| st.source_dev.as_str())
            .or_else(|| requested.as_deref().map(str::trim));
        if source.is_some_and(|s| !is_eligible_mirror_iface(s)) {
            return HttpResponse::error_json(400, "VALIDATION_ERROR", "源端口接口名无效", request_id);
        }
        let mut errors = Vec::new();
        let mut verified = Some(false);
        if let Some(src) = source {
            if let Some(bin) = find_tc_bin(sysroot) {
                for cmd in build_tc_disable_commands(src) {
                    match run_tc_cmd(sysroot, &bin, &cmd, false) {
                        Ok(()) => applied_cmds.push(format!("tc {}", cmd.join(" "))),
                        Err(e) => errors.push(e),
                    }
                }
                if is_live_openwrt_sysroot(sysroot) {
                    verified = verify_live_tc_mirror_active(&bin, src, MirrorDirection::Both, None);
                }
            } else {
                errors.push("系统未安装 tc 工具".to_string());
                verified = None;
            }
        }
        if verified != Some(false) {
            let mut details = JsonWriter::with_capacity(256);
            details.begin_obj();
            details.kv_str("verification", mirror_verification(verified));
            if prev_state.is_some() {
                write_mirror_state_obj(&mut details, prev_state.as_ref());
            }
            details.end_obj();
            let msg = if errors.is_empty() {
                "未能确认镜像规则已移除，已保留上次记录".to_string()
            } else {
                errors.join("; ")
            };
            return HttpResponse::error_json_with_details(
                500, "PORT_MIRROR_STOP_FAILED", &msg, request_id, &details.into_string(),
            );
        }
        clear_mirror_state(sysroot);

        let receipt = build_receipt(
            true,
            HwProgrammed::NotApplicable,
            EvidenceLevel::Direct,
            "port mirror disabled (pref 49152 removed)",
        );
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_bool("active", false);
        w.kv_str("verification", "inactive");
        w.key_arr("warnings");
        for e in &errors {
            w.val_str(e);
        }
        w.end_arr();
        w.kv_bool("runtime_only", true);
        w.kv_bool("reboot_clears", true);
        w.kv_u64("filter_pref", MIRROR_FILTER_PREF as u64);
        w.kv_str("message", "已停止端口镜像抓包");
        write_mirror_state_obj(&mut w, None);
        w.key_arr("commands");
        for c in &applied_cmds {
            w.val_str(c);
        }
        w.end_arr();
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    // Enable path: strict validation
    let source_dev = extract_json_string(body, "source_dev")
        .unwrap_or_default()
        .trim()
        .to_string();
    let dest_dev = extract_json_string(body, "dest_dev")
        .unwrap_or_default()
        .trim()
        .to_string();
    let dir_raw = extract_json_string(body, "direction").unwrap_or_else(|| "both".into());

    if !is_valid_netdev_name(&source_dev) || !is_eligible_mirror_iface(&source_dev) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "源端口接口名无效或不允许镜像",
            request_id,
        );
    }
    if !is_valid_netdev_name(&dest_dev) || !is_eligible_mirror_iface(&dest_dev) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "目标镜像端口接口名无效或不允许作为输出口",
            request_id,
        );
    }
    if source_dev == dest_dev {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "源端口与目标端口不能相同（会导致镜像环路）",
            request_id,
        );
    }
    let Some(direction) = MirrorDirection::parse(&dir_raw) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "镜像方向无效（仅允许 both / ingress / egress）",
            request_id,
        );
    };
    if !netdev_exists(sysroot, &source_dev) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("源端口 {source_dev} 在当前系统中不存在"),
            request_id,
        );
    }
    if !netdev_exists(sysroot, &dest_dev) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            &format!("目标端口 {dest_dev} 在当前系统中不存在"),
            request_id,
        );
    }
    let Some(tc_bin) = find_tc_bin(sysroot) else {
        return HttpResponse::error_json(
            503,
            "TC_UNAVAILABLE",
            "系统未安装 tc 工具（需要 tc-tiny），无法启用端口镜像",
            request_id,
        );
    };

    // Tear down any prior mirror on a different source interface, AND unconditionally clear
    // existing pref 49152 filters on `source_dev` BEFORE installing `matchall` filters:
    // Linux `net/sched/cls_matchall.c` (`mall_change`) returns `-EEXIST` on in-place
    // `tc filter replace` when a matchall filter already exists at the same `(dev, hook, pref)`.
    if let Some(ref prev) = prev_state {
        if prev.source_dev != source_dev {
            for cmd in build_tc_disable_commands(&prev.source_dev) {
                let _ = run_tc_cmd(sysroot, &tc_bin, &cmd, true);
            }
        }
    }
    for cmd in build_tc_disable_commands(&source_dev) {
        let _ = run_tc_cmd(sysroot, &tc_bin, &cmd, true);
    }

    let (required_cmds, cleanup_cmds) = build_tc_enable_commands(&source_dev, &dest_dev, direction);
    let mut applied_cmds = Vec::new();
    for cmd in &required_cmds {
        if let Err(err) = run_tc_cmd(sysroot, &tc_bin, cmd, false) {
            // Roll back partial filter installation cleanly
            for rb in build_tc_disable_commands(&source_dev) {
                let _ = run_tc_cmd(sysroot, &tc_bin, &rb, true);
            }
            clear_mirror_state(sysroot);
            return HttpResponse::error_json(
                500,
                "PORT_MIRROR_APPLY_FAILED",
                &format!("下发端口镜像规则失败：{err}"),
                request_id,
            );
        }
        applied_cmds.push(format!("tc {}", cmd.join(" ")));
    }
    for cmd in &cleanup_cmds {
        let _ = run_tc_cmd(sysroot, &tc_bin, cmd, true);
    }

    let new_state = MirrorState {
        source_dev: source_dev.clone(),
        dest_dev: dest_dev.clone(),
        direction,
        started_at_sec: realtime_sec(),
    };
    if let Err(err) = save_mirror_state(sysroot, &new_state) {
        for rb in build_tc_disable_commands(&source_dev) {
            let _ = run_tc_cmd(sysroot, &tc_bin, &rb, true);
        }
        return HttpResponse::error_json(
            500,
            "PORT_MIRROR_STATE_ERROR",
            &format!("保存运行时镜像状态失败：{err}"),
            request_id,
        );
    }

    let receipt = build_receipt(
        true,
        HwProgrammed::True,
        EvidenceLevel::Direct,
        format!(
            "port mirror enabled: {} ({}) -> {} (pref {})",
            source_dev,
            direction.as_str(),
            dest_dev,
            MIRROR_FILTER_PREF
        ),
    );
    let mut w = JsonWriter::with_capacity(768);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("active", true);
    w.kv_bool("runtime_only", true);
    w.kv_bool("reboot_clears", true);
    w.kv_u64("filter_pref", MIRROR_FILTER_PREF as u64);
    w.kv_str(
        "message",
        &format!(
            "已开启端口镜像：{} ({}) → {}（重启自动清除）",
            source_dev,
            direction.as_str(),
            dest_dev
        ),
    );
    write_mirror_state_obj(&mut w, Some(&new_state));
    w.key_arr("commands");
    for c in &applied_cmds {
        w.val_str(c);
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// Part 2: On-Router Local Speedtest (`GET/POST /api/services/speedtest`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path_and_query: String,
    pub original: String,
}

/// Returns `true` if `ip` is loopback, unspecified, link-local (including cloud metadata
/// `169.254.169.254`), multicast, broadcast, or reserved (ALWAYS forbidden for HTTP speedtest).
pub fn is_always_blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || o[0] == 0
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_always_blocked_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // discard
        }
    }
}

/// Returns `true` if `ip` is private LAN / CGNAT / ULA (blocked unless `allow_lan == true`).
pub fn is_private_lan_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_lan_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 ULA
        }
    }
}

/// Enforce SSRF IP policy:
/// - Always blocks loopback, unspecified, link-local/metadata, multicast, and reserved ranges.
/// - Blocks RFC 1918 / CGNAT / ULA unless `allow_lan == true`.
pub fn check_ip_allowed(ip: IpAddr, allow_lan: bool) -> Result<(), &'static str> {
    if is_always_blocked_ip(ip) {
        return Err("目标地址属于环回、链路本地或保留网段，已拦截（SSRF 防护）");
    }
    if !allow_lan && is_private_lan_ip(ip) {
        return Err("目标地址属于内网私有网段，如需测试局域网节点请勾选「允许局域网测速节点」");
    }
    Ok(())
}

fn is_restricted_local_hostname(host_lower: &str) -> bool {
    host_lower == "localhost"
        || host_lower == "ip6-localhost"
        || host_lower == "ip6-loopback"
        || host_lower == "metadata.google.internal"
        || host_lower.ends_with(".localhost")
}

fn is_lan_suffix_hostname(host_lower: &str) -> bool {
    host_lower.ends_with(".local")
        || host_lower.ends_with(".lan")
        || host_lower.ends_with(".internal")
        || host_lower.ends_with(".home.arpa")
}

/// Parse and strictly validate an HTTP/HTTPS speedtest URL, rejecting non-HTTP(S) schemes,
/// userinfo (`@`), control/shell metacharacters, invalid host/port, and SSRF targets.
pub fn parse_and_validate_http_url(raw: &str, allow_lan: bool) -> Result<ParsedHttpUrl, String> {
    let url = raw.trim();
    if url.is_empty() || url.len() > 512 {
        return Err("测速 URL 不能为空且长度不得超过 512 字节".into());
    }
    if has_control_chars(url)
        || url.bytes().any(|b| {
            b.is_ascii_whitespace()
                || matches!(b, b'\'' | b'"' | b'`' | b'$' | b';' | b'|' | b'<' | b'>' | b'\\')
        })
    {
        return Err("测速 URL 包含非法字符或空白字符".into());
    }
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return Err("仅支持 http:// 或 https:// 协议的测速地址".into());
    };
    if rest.is_empty() {
        return Err("测速 URL 缺少主机名".into());
    }
    let (authority, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => match rest.find('?') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, "/"),
        },
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("测速 URL 主机段无效（禁止包含认证信息 @）".into());
    }
    let default_port: u16 = if scheme == "https" { 443 } else { 80 };
    let (host_raw, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some(close_idx) = after_open.find(']') else {
            return Err("IPv6 URL 主机缺少右括号 ]".into());
        };
        let ip_part = &after_open[..close_idx];
        let trailing = &after_open[close_idx + 1..];
        let port = if trailing.is_empty() {
            default_port
        } else if let Some(p_str) = trailing.strip_prefix(':') {
            parse_valid_port(p_str)?
        } else {
            return Err("IPv6 URL 端口格式无效".into());
        };
        if ip_part.parse::<Ipv6Addr>().is_err() {
            return Err("IPv6 地址格式无效".into());
        }
        (ip_part.to_ascii_lowercase(), port)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err("IPv6 地址须使用方括号 [::] 括起".into());
        }
        (h.to_ascii_lowercase(), parse_valid_port(p_str)?)
    } else {
        (authority.to_ascii_lowercase(), default_port)
    };

    if !is_valid_speedtest_host(&host_raw) {
        return Err("测速目标主机名或 IP 地址格式无效".into());
    }
    if is_restricted_local_hostname(&host_raw) {
        return Err("禁止请求本机回环或元数据主机名（SSRF 防护）".into());
    }
    if !allow_lan && is_lan_suffix_hostname(&host_raw) {
        return Err("内网本地域名需勾选「允许局域网测速节点」后才可测速".into());
    }
    if let Ok(ip) = host_raw.parse::<IpAddr>() {
        check_ip_allowed(ip, allow_lan).map_err(str::to_string)?;
    }

    let normalized_path = if path_and_query.starts_with('/') {
        path_and_query.to_string()
    } else {
        format!("/{path_and_query}")
    };

    Ok(ParsedHttpUrl {
        scheme: scheme.to_string(),
        host: host_raw,
        port,
        path_and_query: normalized_path,
        original: url.to_string(),
    })
}

fn parse_valid_port(s: &str) -> Result<u16, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("端口号须为 1–65535 的整数".into());
    }
    let p = s
        .parse::<u16>()
        .map_err(|_| "端口号须为 1–65535 的整数".to_string())?;
    if p == 0 {
        return Err("端口号须为 1–65535 的整数".into());
    }
    Ok(p)
}

fn resolve_and_validate_addr(parsed: &ParsedHttpUrl, allow_lan: bool) -> Result<SocketAddr, String> {
    if let Ok(ip) = parsed.host.parse::<IpAddr>() {
        check_ip_allowed(ip, allow_lan).map_err(str::to_string)?;
        return Ok(SocketAddr::new(ip, parsed.port));
    }
    let addrs: Vec<SocketAddr> = (parsed.host.as_str(), parsed.port)
        .to_socket_addrs()
        .map_err(|e| format!("解析测速节点域名 {} 失败：{e}", parsed.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("测速节点域名 {} 未解析到有效 IP 地址", parsed.host));
    }
    for addr in &addrs {
        check_ip_allowed(addr.ip(), allow_lan).map_err(str::to_string)?;
    }
    Ok(addrs[0])
}

#[derive(Clone, Debug)]
pub struct HttpProbeResult {
    pub download_mbps: f64,
    pub ttfb_ms: f64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub http_code: u16,
    pub streams: u64,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4)
}

fn parse_http_status_code(header_bytes: &[u8]) -> Option<u16> {
    let line_end = header_bytes
        .windows(2)
        .position(|w| w == b"\r\n")
        .unwrap_or(header_bytes.len());
    let line = std::str::from_utf8(&header_bytes[..line_end]).ok()?;
    let mut parts = line.split_ascii_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/") {
        return None;
    }
    parts.next()?.parse::<u16>().ok()
}

/// Built-in zero-external-dep multi-stream timed HTTP/1.1 download & TTFB probe against a
/// pre-validated `SocketAddr`. Streams body into a fixed 32 KiB scratch buffer (zero RAM bloat).
pub fn run_builtin_http_probe(
    addr: SocketAddr,
    parsed: &ParsedHttpUrl,
    duration_s: u64,
    streams: u64,
    max_bytes: u64,
) -> Result<HttpProbeResult, String> {
    let streams = streams.clamp(1, SPEEDTEST_MAX_STREAMS);
    let dur = Duration::from_secs(duration_s.clamp(1, SPEEDTEST_MAX_DURATION_S));
    let max_bytes = max_bytes.min(SPEEDTEST_MAX_BYTES_CAP).max(1);

    let host_header = if parsed.host.contains(':') {
        if parsed.port == 80 {
            format!("[{}]", parsed.host)
        } else {
            format!("[{}]:{}", parsed.host, parsed.port)
        }
    } else if parsed.port == 80 {
        parsed.host.clone()
    } else {
        format!("{}:{}", parsed.host, parsed.port)
    };
    let req_bytes = Arc::new(
        format!(
            "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: FerroOS-Speedtest/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n",
            parsed.path_and_query, host_header
        )
        .into_bytes(),
    );

    let total_bytes = Arc::new(AtomicU64::new(0));
    let min_ttfb_us = Arc::new(AtomicU64::new(u64::MAX));
    let first_http_code = Arc::new(AtomicU64::new(0));
    let stop_flag = Arc::new(AtomicBool::new(false));
    let last_err: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    let started = Instant::now();
    let deadline = started + dur;

    let mut handles = Vec::with_capacity(streams as usize);
    for idx in 0..streams {
        let req_b = Arc::clone(&req_bytes);
        let tb = Arc::clone(&total_bytes);
        let ttfb = Arc::clone(&min_ttfb_us);
        let code_slot = Arc::clone(&first_http_code);
        let stop = Arc::clone(&stop_flag);
        let err_slot = Arc::clone(&last_err);

        let builder = thread::Builder::new()
            .name(format!("ferro-spd-{idx}"))
            .stack_size(SPEEDTEST_WORKER_STACK);
        let handle = builder
            .spawn(move || {
                let connect_to = Duration::from_millis(HTTP_CONNECT_TIMEOUT_MS)
                    .min(deadline.saturating_duration_since(Instant::now()));
                if connect_to.is_zero() {
                    return;
                }
                let mut stream = match TcpStream::connect_timeout(&addr, connect_to) {
                    Ok(s) => s,
                    Err(e) => {
                        let mut g = err_slot.lock().unwrap_or_else(|x| x.into_inner());
                        if g.is_none() {
                            *g = Some(format!("连接测速节点失败：{e}"));
                        }
                        return;
                    }
                };
                let _ = stream.set_nodelay(true);
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));

                let req_sent = Instant::now();
                if let Err(e) = stream.write_all(&req_b) {
                    let mut g = err_slot.lock().unwrap_or_else(|x| x.into_inner());
                    if g.is_none() {
                        *g = Some(format!("发送测速请求失败：{e}"));
                    }
                    return;
                }

                let mut hdr_buf = Vec::with_capacity(1024);
                let mut scratch = [0u8; 32 * 1024];
                let mut headers_done = false;
                let mut recorded_ttfb = false;

                while !stop.load(Ordering::Acquire) {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    let rem = deadline
                        .saturating_duration_since(now)
                        .min(Duration::from_millis(500));
                    let _ = stream.set_read_timeout(Some(rem));

                    match stream.read(&mut scratch) {
                        Ok(0) => break,
                        Ok(n) => {
                            if !recorded_ttfb {
                                recorded_ttfb = true;
                                let us = req_sent.elapsed().as_micros().min(u64::MAX as u128) as u64;
                                ttfb.fetch_min(us, Ordering::AcqRel);
                            }
                            if !headers_done {
                                hdr_buf.extend_from_slice(&scratch[..n]);
                                if let Some(body_off) = find_header_end(&hdr_buf) {
                                    let status = parse_http_status_code(&hdr_buf[..body_off]).unwrap_or(0);
                                    let _ = code_slot.compare_exchange(
                                        0,
                                        status as u64,
                                        Ordering::AcqRel,
                                        Ordering::Relaxed,
                                    );
                                    if status != 200 && status != 206 {
                                        let mut g = err_slot.lock().unwrap_or_else(|x| x.into_inner());
                                        if g.is_none() {
                                            *g = Some(format!("测速服务器返回非 200 状态码：HTTP {status}"));
                                        }
                                        return;
                                    }
                                    headers_done = true;
                                    let initial_body = (hdr_buf.len() - body_off) as u64;
                                    hdr_buf.clear();
                                    hdr_buf.shrink_to_fit();
                                    if initial_body > 0 {
                                        let prev = tb.fetch_add(initial_body, Ordering::AcqRel);
                                        if prev.saturating_add(initial_body) >= max_bytes {
                                            stop.store(true, Ordering::Release);
                                            break;
                                        }
                                    }
                                } else if hdr_buf.len() > HTTP_MAX_HEADER_BYTES {
                                    let mut g = err_slot.lock().unwrap_or_else(|x| x.into_inner());
                                    if g.is_none() {
                                        *g = Some("测速服务器 HTTP 响应头超过 16 KiB 上限".into());
                                    }
                                    return;
                                }
                            } else {
                                let prev = tb.fetch_add(n as u64, Ordering::AcqRel);
                                if prev.saturating_add(n as u64) >= max_bytes {
                                    stop.store(true, Ordering::Release);
                                    break;
                                }
                            }
                        }
                        Err(ref e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) =>
                        {
                            continue;
                        }
                        Err(e) => {
                            let mut g = err_slot.lock().unwrap_or_else(|x| x.into_inner());
                            if g.is_none() {
                                *g = Some(format!("读取测速数据流异常：{e}"));
                            }
                            break;
                        }
                    }
                }
            })
            .map_err(|e| format!("启动测速线程失败：{e}"))?;
        handles.push(handle);
    }

    for h in handles {
        let _ = h.join();
    }

    let elapsed_ms = started.elapsed().as_millis().max(1) as u64;
    let bytes = total_bytes.load(Ordering::Acquire).min(max_bytes);
    let http_code = first_http_code.load(Ordering::Acquire) as u16;
    if bytes == 0 {
        let detail = last_err
            .lock()
            .unwrap_or_else(|x| x.into_inner())
            .clone()
            .unwrap_or_else(|| "未接收到任何有效测速数据".into());
        return Err(detail);
    }
    let ttfb_raw = min_ttfb_us.load(Ordering::Acquire);
    let ttfb_ms = if ttfb_raw == u64::MAX {
        0.0
    } else {
        ttfb_raw as f64 / 1000.0
    };
    let download_mbps = (bytes as f64 * 8.0) / (elapsed_ms as f64 / 1000.0) / 1_000_000.0;

    Ok(HttpProbeResult {
        download_mbps,
        ttfb_ms,
        bytes,
        elapsed_ms,
        http_code: if http_code == 0 { 200 } else { http_code },
        streams,
    })
}

fn parse_curl_writeout(out: &str) -> Result<HttpProbeResult, String> {
    let mut http_code = 0u16;
    let mut size_download = 0u64;
    let mut time_starttransfer = 0.0f64;
    let mut time_total = 0.0f64;
    let mut speed_download = 0.0f64;

    for line in out.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let vt = v.trim();
        match k.trim() {
            "http_code" => http_code = vt.parse::<u16>().unwrap_or(0),
            "size_download" => {
                size_download = vt
                    .parse::<u64>()
                    .or_else(|_| vt.parse::<f64>().map(|f| f.max(0.0) as u64))
                    .unwrap_or(0);
            }
            "time_starttransfer" => time_starttransfer = vt.parse::<f64>().unwrap_or(0.0),
            "time_total" => time_total = vt.parse::<f64>().unwrap_or(0.0),
            "speed_download" => speed_download = vt.parse::<f64>().unwrap_or(0.0),
            _ => {}
        }
    }
    if http_code != 200 && http_code != 206 {
        return Err(format!("HTTPS 测速服务器返回异常状态码：HTTP {http_code}"));
    }
    if size_download == 0 {
        return Err("HTTPS 测速未下载到任何有效字节".into());
    }
    let elapsed_ms = ((time_total * 1000.0).round() as u64).max(1);
    let download_mbps = if time_total > 0.001 {
        (size_download as f64 * 8.0) / time_total / 1_000_000.0
    } else {
        (speed_download * 8.0) / 1_000_000.0
    };
    Ok(HttpProbeResult {
        download_mbps,
        ttfb_ms: (time_starttransfer * 1000.0).max(0.0),
        bytes: size_download,
        elapsed_ms,
        http_code,
        streams: 1,
    })
}

fn run_curl_https_probe(
    curl_bin: &str,
    addr: SocketAddr,
    parsed: &ParsedHttpUrl,
    duration_s: u64,
    max_bytes: u64,
) -> Result<HttpProbeResult, String> {
    let ip_str = match addr.ip() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => format!("[{v6}]"),
    };
    let resolve_arg = format!("{}:{}:{}", parsed.host, parsed.port, ip_str);
    let dur_str = duration_s.to_string();
    let range_arg = format!("0-{}", max_bytes.saturating_sub(1));
    let fmt = "http_code=%{http_code}\nsize_download=%{size_download}\ntime_starttransfer=%{time_starttransfer}\ntime_total=%{time_total}\nspeed_download=%{speed_download}\n";
    let mut args: Vec<&str> = vec![
        "-sS",
        "-o",
        "/dev/null",
        "--proto",
        "=https",
        "--max-redirs",
        "0",
        "--connect-timeout",
        "5",
        "--max-time",
        &dur_str,
        "--range",
        &range_arg,
    ];
    if parsed.host.parse::<IpAddr>().is_err() {
        args.push("--resolve");
        args.push(&resolve_arg);
    }
    args.push("-w");
    args.push(fmt);
    args.push("--");
    args.push(parsed.original.as_str());
    let timeout_ms = (duration_s + 5) * 1000;
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout(curl_bin, &args, timeout_ms)?;
    // Exit 28 = CURLE_OPERATION_TIMEDOUT (expected when --max-time ends a large stream cleanly)
    if code != 0 && code != 28 {
        let err = stderr.trim();
        return Err(if err.is_empty() {
            format!("curl HTTPS 测速失败（退出码 {code}）")
        } else {
            format!("curl HTTPS 测速失败：{err}")
        });
    }
    parse_curl_writeout(&stdout)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Iperf3Result {
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub throughput_mbps: f64,
    pub bytes: u64,
    pub elapsed_ms: u64,
    pub retransmits: Option<u64>,
    pub jitter_ms: Option<f64>,
    pub lost_percent: Option<f64>,
    pub reverse: bool,
}

fn extract_json_f64(json: &str, key: &str) -> Option<f64> {
    let raw = extract_json_value_raw(json, key)?;
    raw.parse::<f64>().ok().filter(|v| v.is_finite())
}

/// Pure-Rust zero-dependency parser for `iperf3 -J` JSON output (supports TCP forward/reverse,
/// UDP jitter/loss, and structured `"error"` reporting).
pub fn parse_iperf3_json(raw: &str, reverse: bool) -> Result<Iperf3Result, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("iperf3 未返回有效 JSON 输出".into());
    }
    if let Some(err_msg) = extract_json_string(trimmed, "error") {
        let clean = err_msg.trim();
        if !clean.is_empty() {
            return Err(format!("iperf3 错误：{clean}"));
        }
    }
    let Some(end_obj) = find_json_object_raw(trimmed, "end") else {
        return Err("iperf3 输出缺少 end 汇总段".into());
    };
    let sum_sent = find_json_object_raw(end_obj, "sum_sent");
    let sum_recv = find_json_object_raw(end_obj, "sum_received");
    let sum_udp = find_json_object_raw(end_obj, "sum");

    let sent_bps = sum_sent.and_then(|o| extract_json_f64(o, "bits_per_second"));
    let recv_bps = sum_recv.and_then(|o| extract_json_f64(o, "bits_per_second"));
    let udp_bps = sum_udp.and_then(|o| extract_json_f64(o, "bits_per_second"));

    let primary_obj = if reverse {
        sum_recv.or(sum_udp).or(sum_sent)
    } else {
        sum_sent.or(sum_udp).or(sum_recv)
    };
    let Some(pobj) = primary_obj else {
        return Err("iperf3 end 段缺少吞吐统计字段".into());
    };

    let bytes = extract_json_u64_flex(pobj, "bytes")
        .or_else(|| extract_json_f64(pobj, "bytes").map(|f| f.max(0.0) as u64))
        .unwrap_or(0);
    let seconds = extract_json_f64(pobj, "seconds").unwrap_or(0.0);
    let elapsed_ms = ((seconds * 1000.0).round() as u64).max(1);

    let retransmits = sum_sent.and_then(|o| extract_json_u64_flex(o, "retransmits"));
    let jitter_ms = sum_udp.and_then(|o| extract_json_f64(o, "jitter_ms"));
    let lost_percent = sum_udp.and_then(|o| extract_json_f64(o, "lost_percent"));

    let (download_mbps, upload_mbps, throughput_mbps) = if reverse {
        let dl = recv_bps
            .or(udp_bps)
            .or(sent_bps)
            .map(|b| (b / 1_000_000.0).max(0.0))
            .unwrap_or(0.0);
        (Some(dl), None, dl)
    } else {
        let ul = sent_bps
            .or(udp_bps)
            .or(recv_bps)
            .map(|b| (b / 1_000_000.0).max(0.0))
            .unwrap_or(0.0);
        (None, Some(ul), ul)
    };

    Ok(Iperf3Result {
        download_mbps,
        upload_mbps,
        throughput_mbps,
        bytes,
        elapsed_ms,
        retransmits,
        jitter_ms,
        lost_percent,
        reverse,
    })
}

// ============================================================================
// Runtime Speedtest History (tmpfs-only, zero NAND flash wear)
// ============================================================================

#[derive(Clone, Debug)]
struct SpeedtestHistoryItem {
    ts_sec: u64,
    mode: String,
    direction: String,
    server_label: String,
    download_mbps: Option<f64>,
    upload_mbps: Option<f64>,
    ttfb_ms: Option<f64>,
    bytes: u64,
    elapsed_ms: u64,
    retransmits: Option<u64>,
    jitter_ms: Option<f64>,
}

fn sanitize_tsv_cell(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c })
        .take(128)
        .collect()
}

fn fmt_opt_f64(v: Option<f64>) -> String {
    match v {
        Some(f) if f.is_finite() => format!("{f:.2}"),
        _ => String::new(),
    }
}

fn parse_opt_f64(s: &str) -> Option<f64> {
    if s.is_empty() {
        None
    } else {
        s.parse::<f64>().ok().filter(|v| v.is_finite())
    }
}

fn load_speedtest_history(sysroot: Option<&Path>) -> Vec<SpeedtestHistoryItem> {
    let _g = HISTORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = resolve_in_sysroot(sysroot, SPEEDTEST_HISTORY_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 11 {
            continue;
        }
        out.push(SpeedtestHistoryItem {
            ts_sec: cols[0].parse().unwrap_or(0),
            mode: cols[1].to_string(),
            direction: cols[2].to_string(),
            server_label: cols[3].to_string(),
            download_mbps: parse_opt_f64(cols[4]),
            upload_mbps: parse_opt_f64(cols[5]),
            ttfb_ms: parse_opt_f64(cols[6]),
            bytes: cols[7].parse().unwrap_or(0),
            elapsed_ms: cols[8].parse().unwrap_or(0),
            retransmits: if cols[9].is_empty() { None } else { cols[9].parse().ok() },
            jitter_ms: parse_opt_f64(cols[10]),
        });
    }
    out
}

fn append_speedtest_history(sysroot: Option<&Path>, item: SpeedtestHistoryItem) {
    let _g = HISTORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = resolve_in_sysroot(sysroot, SPEEDTEST_HISTORY_PATH);
    let mut items = Vec::new();
    if let Ok(raw) = fs::read_to_string(&path) {
        for line in raw.lines() {
            if !line.trim().is_empty() {
                items.push(line.to_string());
            }
        }
    }
    let row = format!(
        "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        item.ts_sec,
        sanitize_tsv_cell(&item.mode),
        sanitize_tsv_cell(&item.direction),
        sanitize_tsv_cell(&item.server_label),
        fmt_opt_f64(item.download_mbps),
        fmt_opt_f64(item.upload_mbps),
        fmt_opt_f64(item.ttfb_ms),
        item.bytes,
        item.elapsed_ms,
        item.retransmits.map(|v| v.to_string()).unwrap_or_default(),
        fmt_opt_f64(item.jitter_ms),
    );
    items.push(row);
    if items.len() > SPEEDTEST_MAX_HISTORY {
        let drop_n = items.len() - SPEEDTEST_MAX_HISTORY;
        items.drain(0..drop_n);
    }
    let body = items.join("\n") + "\n";
    let _ = write_atomic_0644(&path, &body);
}

fn clear_speedtest_history(sysroot: Option<&Path>) {
    let _g = HISTORY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let path = resolve_in_sysroot(sysroot, SPEEDTEST_HISTORY_PATH);
    let _ = fs::remove_file(path);
}

fn write_opt_f64(w: &mut JsonWriter, k: &str, v: Option<f64>) {
    match v {
        Some(f) if f.is_finite() => w.kv_f64(k, f, 2),
        _ => w.kv_null(k),
    }
}

fn write_opt_u64(w: &mut JsonWriter, k: &str, v: Option<u64>) {
    match v {
        Some(n) => w.kv_u64(k, n),
        None => w.kv_null(k),
    }
}

/// `GET /api/services/speedtest`
pub fn handle_speedtest_get(sysroot: Option<&Path>, board: &BoardCapabilities) -> HttpResponse {
    let curl_bin = find_curl_bin(sysroot);
    let iperf3_bin = find_iperf3_bin(sysroot);
    let busy = SPEEDTEST_RUNNING.load(Ordering::Acquire);
    let history = load_speedtest_history(sysroot);

    let receipt = build_receipt(
        true,
        HwProgrammed::NotApplicable,
        EvidenceLevel::Direct,
        "on-router HTTP/HTTPS & iperf3 speedtest capabilities and runtime history",
    );

    let mut w = JsonWriter::with_capacity(2048);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("busy", busy);
    w.kv_bool("curl_available", curl_bin.is_some());
    w.key_obj("iperf3");
    w.kv_bool("available", iperf3_bin.is_some());
    w.kv_opt_str("binary", iperf3_bin.as_deref());
    w.end_obj();
    w.key_obj("limits");
    w.kv_u64("min_duration_s", SPEEDTEST_MIN_DURATION_S);
    w.kv_u64("max_duration_s", SPEEDTEST_MAX_DURATION_S);
    w.kv_u64("max_streams", SPEEDTEST_MAX_STREAMS);
    w.kv_u64("https_max_streams", 1);
    w.kv_u64("max_bytes", SPEEDTEST_MAX_BYTES_CAP);
    w.end_obj();
    w.key_arr("presets");
    for p in SPEEDTEST_PRESETS {
        w.begin_obj();
        w.kv_str("id", p.id);
        w.kv_str("label", p.label);
        w.kv_str("url", p.url);
        w.kv_str("description", p.description);
        w.end_obj();
    }
    w.end_arr();
    w.key_arr("history");
    for h in history.iter().rev() {
        w.begin_obj();
        w.kv_u64("ts_sec", h.ts_sec);
        w.kv_str("mode", &h.mode);
        w.kv_str("direction", &h.direction);
        w.kv_str("server_label", &h.server_label);
        write_opt_f64(&mut w, "download_mbps", h.download_mbps);
        write_opt_f64(&mut w, "upload_mbps", h.upload_mbps);
        write_opt_f64(&mut w, "ttfb_ms", h.ttfb_ms);
        w.kv_u64("bytes", h.bytes);
        w.kv_u64("elapsed_ms", h.elapsed_ms);
        write_opt_u64(&mut w, "retransmits", h.retransmits);
        write_opt_f64(&mut w, "jitter_ms", h.jitter_ms);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// `POST /api/services/speedtest`
pub fn handle_speedtest_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let body = std::str::from_utf8(&req.body).unwrap_or("");
    let action = extract_json_string(body, "action")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if action == "clear_history" {
        clear_speedtest_history(sysroot);
        let receipt = build_receipt(
            true,
            HwProgrammed::NotApplicable,
            EvidenceLevel::Direct,
            "speedtest runtime history cleared",
        );
        let mut w = JsonWriter::with_capacity(256);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", true);
        w.kv_str("message", "已清空测速历史记录");
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }

    let mode = extract_json_string(body, "mode")
        .unwrap_or_else(|| "http".into())
        .trim()
        .to_ascii_lowercase();
    if mode != "http" && mode != "iperf3" {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "不支持的测速模式（仅允许 http / iperf3）",
            request_id,
        );
    }

    let Some(_lock) = SpeedtestLockGuard::try_acquire() else {
        return HttpResponse::error_json(
            409,
            "SPEEDTEST_BUSY",
            "已有测速任务正在运行，请等待当前测速完成",
            request_id,
        );
    };

    if mode == "http" {
        run_speedtest_http(body, sysroot, board, request_id)
    } else {
        run_speedtest_iperf3(body, sysroot, board, request_id)
    }
}

fn run_speedtest_http(
    body: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let preset_id = extract_json_string(body, "preset").unwrap_or_default();
    let raw_url = extract_json_string(body, "url").unwrap_or_default();
    let allow_lan = extract_json_bool_flex(body, "allow_lan").unwrap_or(false);

    let (target_url, server_label) = if !raw_url.trim().is_empty() {
        let lbl = extract_json_string(body, "server_label")
            .filter(|s| !s.trim().is_empty() && !has_control_chars(s))
            .unwrap_or_else(|| raw_url.trim().to_string());
        (raw_url.trim().to_string(), lbl)
    } else if let Some(preset) = SPEEDTEST_PRESETS.iter().find(|p| p.id == preset_id.trim()) {
        (preset.url.to_string(), preset.label.to_string())
    } else if preset_id.trim().is_empty() {
        (
            SPEEDTEST_PRESETS[0].url.to_string(),
            SPEEDTEST_PRESETS[0].label.to_string(),
        )
    } else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "无效的测速预设 ID 或未提供自定义 URL",
            request_id,
        );
    };

    let parsed = match parse_and_validate_http_url(&target_url, allow_lan) {
        Ok(p) => p,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
    };

    let duration_s = extract_json_u64_flex(body, "duration_s")
        .unwrap_or(SPEEDTEST_DEFAULT_HTTP_DURATION_S);
    if !(SPEEDTEST_MIN_DURATION_S..=SPEEDTEST_MAX_DURATION_S).contains(&duration_s) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "测速时长须为 3–15 秒",
            request_id,
        );
    }

    let streams = extract_json_u64_flex(body, "streams").unwrap_or(2);
    if !(1..=SPEEDTEST_MAX_STREAMS).contains(&streams) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "并发连接数须为 1–4",
            request_id,
        );
    }

    // HTTPS runs a single curl transfer, including in the deterministic fixture.
    let streams = if parsed.scheme == "https" { 1 } else { streams };
    let max_bytes = extract_json_u64_flex(body, "max_bytes")
        .unwrap_or(SPEEDTEST_MAX_BYTES_CAP)
        .clamp(64 * 1024, SPEEDTEST_MAX_BYTES_CAP);

    let probe_res = if !is_live_openwrt_sysroot(sysroot) && sysroot.is_some() {
        // Deterministic sysroot mock mode (never reaches out to public internet in unit tests)
        let mock_path = resolve_in_sysroot(sysroot, SPEEDTEST_MOCK_HTTP_PATH);
        if let Ok(mock_raw) = fs::read_to_string(&mock_path) {
            parse_curl_writeout(&mock_raw)
        } else {
            let simulated_bytes = (duration_s * 12_500_000).min(max_bytes);
            let elapsed_ms = duration_s * 1000;
            Ok(HttpProbeResult {
                download_mbps: (simulated_bytes as f64 * 8.0) / (elapsed_ms as f64 / 1000.0) / 1_000_000.0,
                ttfb_ms: 18.4,
                bytes: simulated_bytes,
                elapsed_ms,
                http_code: 200,
                streams,
            })
        }
    } else {
        let addr = match resolve_and_validate_addr(&parsed, allow_lan) {
            Ok(a) => a,
            Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
        };
        if parsed.scheme == "http" {
            run_builtin_http_probe(addr, &parsed, duration_s, streams, max_bytes)
        } else {
            let Some(curl_bin) = find_curl_bin(sysroot) else {
                return HttpResponse::error_json(
                    503,
                    "CURL_UNAVAILABLE",
                    "系统未安装 curl，无法执行 HTTPS 测速（可改用 http:// 节点或安装 curl）",
                    request_id,
                );
            };
            run_curl_https_probe(&curl_bin, addr, &parsed, duration_s, max_bytes)
        }
    };

    let res = match probe_res {
        Ok(r) => r,
        Err(msg) => {
            return HttpResponse::error_json(502, "SPEEDTEST_FAILED", &msg, request_id);
        }
    };

    let label = if server_label.len() > 96 {
        format!("{}:{}", parsed.host, parsed.port)
    } else {
        server_label
    };
    append_speedtest_history(
        sysroot,
        SpeedtestHistoryItem {
            ts_sec: realtime_sec(),
            mode: "http".into(),
            direction: "download".into(),
            server_label: label.clone(),
            download_mbps: Some(res.download_mbps),
            upload_mbps: None,
            ttfb_ms: Some(res.ttfb_ms),
            bytes: res.bytes,
            elapsed_ms: res.elapsed_ms,
            retransmits: None,
            jitter_ms: None,
        },
    );

    let receipt = build_receipt(
        true,
        HwProgrammed::NotApplicable,
        EvidenceLevel::Direct,
        format!(
            "HTTP speedtest completed: {:.2} Mbps, TTFB {:.1} ms ({} bytes in {} ms)",
            res.download_mbps, res.ttfb_ms, res.bytes, res.elapsed_ms
        ),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("available", true);
    w.kv_str("mode", "http");
    w.kv_str("scheme", &parsed.scheme);
    w.kv_str("server_label", &label);
    w.kv_f64("download_mbps", res.download_mbps, 2);
    w.kv_null("upload_mbps");
    w.kv_f64("ttfb_ms", res.ttfb_ms, 2);
    w.kv_u64("bytes", res.bytes);
    w.kv_u64("elapsed_ms", res.elapsed_ms);
    w.kv_u64("http_code", res.http_code as u64);
    w.kv_u64("streams", res.streams);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

fn run_speedtest_iperf3(
    body: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let Some(iperf3_bin) = find_iperf3_bin(sysroot) else {
        let receipt = build_receipt(
            false,
            HwProgrammed::NotApplicable,
            EvidenceLevel::Direct,
            "iperf3 binary not installed",
        );
        let mut w = JsonWriter::with_capacity(384);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("ok", false);
        w.kv_bool("available", false);
        w.kv_str("mode", "iperf3");
        w.kv_str("code", "IPERF3_NOT_INSTALLED");
        w.kv_str("message", "未安装 iperf3 客户端，请前往软件商店一键安装 iperf3");
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    };

    let host = extract_json_string(body, "host")
        .unwrap_or_default()
        .trim()
        .to_string();
    if !is_valid_speedtest_host(&host) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "iperf3 服务器主机名或 IP 地址无效",
            request_id,
        );
    }

    let port = extract_json_u64_flex(body, "port").unwrap_or(5201);
    if !(1..=65535).contains(&port) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "iperf3 端口须为 1–65535 的整数",
            request_id,
        );
    }

    let duration_s = extract_json_u64_flex(body, "duration_s")
        .unwrap_or(SPEEDTEST_DEFAULT_IPERF_DURATION_S);
    if !(SPEEDTEST_MIN_DURATION_S..=SPEEDTEST_MAX_DURATION_S).contains(&duration_s) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "iperf3 测速时长须为 3–15 秒",
            request_id,
        );
    }

    let reverse = extract_json_bool_flex(body, "reverse").unwrap_or(false);
    let parallel = extract_json_u64_flex(body, "parallel").unwrap_or(1);
    if !(1..=SPEEDTEST_MAX_STREAMS).contains(&parallel) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "iperf3 并发流数须为 1–4",
            request_id,
        );
    }

    let parsed_res = if !is_live_openwrt_sysroot(sysroot) && sysroot.is_some() {
        let mock_path = resolve_in_sysroot(sysroot, SPEEDTEST_MOCK_IPERF3_PATH);
        if let Ok(raw_json) = fs::read_to_string(&mock_path) {
            parse_iperf3_json(&raw_json, reverse)
        } else {
            let default_mock = format!(
                r#"{{"end":{{"sum_sent":{{"seconds":{duration_s}.0,"bytes":587202560,"bits_per_second":939524096.0,"retransmits":2}},"sum_received":{{"seconds":{duration_s}.0,"bytes":586000000,"bits_per_second":937600000.0}}}}}}"#
            );
            parse_iperf3_json(&default_mock, reverse)
        }
    } else {
        let port_str = port.to_string();
        let dur_str = duration_s.to_string();
        let par_str = parallel.to_string();
        let mut args: Vec<&str> = vec![
            "-c",
            &host,
            "-p",
            &port_str,
            "-t",
            &dur_str,
            "-J",
            "--connect-timeout",
            "5000",
        ];
        if reverse {
            args.push("-R");
        }
        if parallel > 1 {
            args.push("-P");
            args.push(&par_str);
        }
        let timeout_ms = (duration_s + 10) * 1000;
        match crate::live_hw::run_cmd_capture_timeout(&iperf3_bin, &args, timeout_ms) {
            Ok((code, stdout, stderr)) => {
                // iperf3 -J outputs structured {"error": "..."} on stdout even on non-zero exit
                match parse_iperf3_json(&stdout, reverse) {
                    Ok(r) if code == 0 => Ok(r),
                    Err(e) => Err(e),
                    Ok(_) => {
                        let err = stderr.trim();
                        Err(if err.is_empty() {
                            format!("iperf3 异常退出（退出码 {code}）")
                        } else {
                            format!("iperf3 执行失败：{err}")
                        })
                    }
                }
            }
            Err(e) => Err(e),
        }
    };

    let res = match parsed_res {
        Ok(r) => r,
        Err(msg) => {
            return HttpResponse::error_json(502, "SPEEDTEST_FAILED", &msg, request_id);
        }
    };

    let server_label = format!("{host}:{port}");
    let direction = if reverse { "download" } else { "upload" };
    append_speedtest_history(
        sysroot,
        SpeedtestHistoryItem {
            ts_sec: realtime_sec(),
            mode: "iperf3".into(),
            direction: direction.into(),
            server_label: server_label.clone(),
            download_mbps: res.download_mbps,
            upload_mbps: res.upload_mbps,
            ttfb_ms: None,
            bytes: res.bytes,
            elapsed_ms: res.elapsed_ms,
            retransmits: res.retransmits,
            jitter_ms: res.jitter_ms,
        },
    );

    let receipt = build_receipt(
        true,
        HwProgrammed::NotApplicable,
        EvidenceLevel::Direct,
        format!(
            "iperf3 ({direction}) -> {server_label}: {:.2} Mbps ({} bytes in {} ms)",
            res.throughput_mbps, res.bytes, res.elapsed_ms
        ),
    );
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("ok", true);
    w.kv_bool("available", true);
    w.kv_str("mode", "iperf3");
    w.kv_str("direction", direction);
    w.kv_bool("reverse", reverse);
    w.kv_str("server_label", &server_label);
    w.kv_f64("throughput_mbps", res.throughput_mbps, 2);
    write_opt_f64(&mut w, "download_mbps", res.download_mbps);
    write_opt_f64(&mut w, "upload_mbps", res.upload_mbps);
    w.kv_null("ttfb_ms");
    w.kv_u64("bytes", res.bytes);
    w.kv_u64("elapsed_ms", res.elapsed_ms);
    write_opt_u64(&mut w, "retransmits", res.retransmits);
    write_opt_f64(&mut w, "jitter_ms", res.jitter_ms);
    write_opt_f64(&mut w, "lost_percent", res.lost_percent);
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::path::PathBuf;

    fn make_sysroot(tag: &str) -> PathBuf {
        let p = PathBuf::from(format!("/tmp/fa4_pms_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(p.join("sys/class/net")).unwrap();
        fs::create_dir_all(p.join("sbin")).unwrap();
        fs::create_dir_all(p.join("usr/bin")).unwrap();
        p
    }

    fn add_netdev(root: &Path, name: &str, operstate: &str, speed: &str, mac: &str) {
        let d = root.join("sys/class/net").join(name);
        fs::create_dir_all(&d).unwrap();
        fs::write(d.join("operstate"), format!("{operstate}\n")).unwrap();
        fs::write(d.join("speed"), format!("{speed}\n")).unwrap();
        fs::write(d.join("address"), format!("{mac}\n")).unwrap();
        fs::write(d.join("mtu"), "1500\n").unwrap();
    }

    fn make_post(path: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: "POST".into(),
            target: path.into(),
            path: path.into(),
            query: String::new(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn resp_str(r: &HttpResponse) -> String {
        String::from_utf8_lossy(&r.body).into_owned()
    }

    #[test]
    fn netdev_and_mirror_iface_validation_blocks_injection_and_virtual_noise() {
        for ok in ["pon0", "wan", "eth0", "eth0.41", "lan1", "lan5", "br-lan", "wlan0"] {
            assert!(is_valid_netdev_name(ok), "should accept {ok}");
            assert!(is_eligible_mirror_iface(ok), "should be eligible {ok}");
        }
        for bad in [
            "",
            "-eth0",
            "../etc/passwd",
            "eth0;rm -rf /",
            "eth0 && id",
            "eth0$(id)",
            "eth0`id`",
            "eth0\nfoo",
            "too_long_interface_name_16",
            "lan1/foo",
            "..",
            ".",
        ] {
            assert!(!is_valid_netdev_name(bad), "must reject {bad:?}");
            assert!(!is_eligible_mirror_iface(bad), "must reject {bad:?}");
        }
        // Valid kernel names that are NOT eligible mirror targets
        for excluded in ["lo", "ifb0", "docker0", "veth1234", "wg0", "tun0", "dummy0"] {
            assert!(is_valid_netdev_name(excluded));
            assert!(!is_eligible_mirror_iface(excluded));
        }
    }

    #[test]
    fn tc_commands_use_dedicated_pref_49152_and_never_delete_clsact() {
        let (req_both, clean_both) =
            build_tc_enable_commands("pon0", "lan1", MirrorDirection::Both);
        assert_eq!(req_both.len(), 3);
        assert_eq!(req_both[0], vec!["qdisc", "replace", "dev", "pon0", "clsact"]);
        assert_eq!(
            req_both[1],
            vec![
                "filter", "replace", "dev", "pon0", "ingress", "pref", "49152", "matchall",
                "action", "mirred", "egress", "mirror", "dev", "lan1"
            ]
        );
        assert_eq!(
            req_both[2],
            vec![
                "filter", "replace", "dev", "pon0", "egress", "pref", "49152", "matchall",
                "action", "mirred", "egress", "mirror", "dev", "lan1"
            ]
        );
        assert!(clean_both.is_empty());

        let (req_in, clean_in) =
            build_tc_enable_commands("pon0", "lan2", MirrorDirection::Ingress);
        assert_eq!(req_in.len(), 2);
        assert_eq!(clean_in.len(), 1);
        assert_eq!(
            clean_in[0],
            vec!["filter", "del", "dev", "pon0", "egress", "pref", "49152"]
        );

        let dis = build_tc_disable_commands("pon0");
        assert_eq!(dis.len(), 2);
        for cmd in &dis {
            assert_eq!(cmd[0], "filter");
            assert_eq!(cmd[1], "del");
            assert!(cmd.contains(&"49152".to_string()));
            assert!(!cmd.contains(&"qdisc".to_string()));
            assert!(!cmd.contains(&"clsact".to_string()));
        }
    }

    #[test]
    fn mirror_verification_distinguishes_empty_nonzero_and_timeout() {
        let check = |res| mirror_verification(mirror_hook_active(res, Some("lan1")));
        let active = "pref 49152 mirred (Egress Mirror to device lan1)";
        assert_eq!(check(Ok((0, active.into(), String::new()))), "active");
        assert_eq!(check(Ok((0, String::new(), String::new()))), "inactive");
        assert_eq!(check(Ok((1, String::new(), "failed".into()))), "unknown");
        assert_eq!(check(Err("timeout".into())), "unknown");
    }

    #[test]
    fn port_mirror_sysroot_lifecycle_and_validation_guards() {
        let root = make_sysroot("mirror_life");
        add_netdev(&root, "zte-mld0", "up", "-1", "aa:bb:cc:00:00:05");
        assert_eq!(mirror_iface_kind("zte-mld0"), "wlan");
        add_netdev(&root, "pon0", "up", "10000", "aa:bb:cc:00:00:01");
        add_netdev(&root, "lan1", "up", "2500", "aa:bb:cc:00:00:02");
        add_netdev(&root, "lan2", "down", "-1", "aa:bb:cc:00:00:03");
        add_netdev(&root, "br-lan", "up", "-1", "aa:bb:cc:00:00:04");
        add_netdev(&root, "lo", "unknown", "-1", "00:00:00:00:00:00");
        add_netdev(&root, "docker0", "down", "-1", "02:42:00:00:00:01");
        fs::write(root.join("sbin/tc"), b"").unwrap();

        let board = BoardCapabilities::detect(Some(&root));

        // 1. GET lists eligible real interfaces (excludes lo & docker0) and reports idle
        let g0 = handle_port_mirror_get(Some(&root), &board);
        assert_eq!(g0.status, 200);
        let b0 = resp_str(&g0);
        assert!(b0.contains(r#""active":false"#), "{b0}");
        assert!(b0.contains(r#""tc_available":true"#), "{b0}");
        assert!(b0.contains(r#""reboot_clears":true"#), "{b0}");
        assert!(b0.contains(r#""name":"pon0""#), "{b0}");
        assert!(b0.contains(r#""name":"zte-mld0""#));
        assert!(b0.contains(r#""name":"lan1""#), "{b0}");
        assert!(!b0.contains(r#""name":"lo""#), "{b0}");
        assert!(!b0.contains(r#""name":"docker0""#), "{b0}");

        // 2. Reject source == dest
        let same = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"lan1","dest_dev":"lan1","direction":"both"}"#,
            ),
            Some(&root),
            &board,
            "req-1",
        );
        assert_eq!(same.status, 400);

        // 3. Reject non-existent interface & injection string
        let missing = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"eth9","dest_dev":"lan1","direction":"both"}"#,
            ),
            Some(&root),
            &board,
            "req-2",
        );
        assert_eq!(missing.status, 400);

        let inject = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"pon0;id","dest_dev":"lan1","direction":"both"}"#,
            ),
            Some(&root),
            &board,
            "req-3",
        );
        assert_eq!(inject.status, 400);

        // 4. Reject invalid direction
        let bad_dir = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"pon0","dest_dev":"lan1","direction":"sideways"}"#,
            ),
            Some(&root),
            &board,
            "req-4",
        );
        assert_eq!(bad_dir.status, 400);

        // 5. Enable mirroring pon0 -> lan1 (both)
        let en = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"pon0","dest_dev":"lan1","direction":"both"}"#,
            ),
            Some(&root),
            &board,
            "req-5",
        );
        assert_eq!(en.status, 200);
        let en_b = resp_str(&en);
        assert!(en_b.contains(r#""active":true"#), "{en_b}");
        assert!(en_b.contains(r#""source_dev":"pon0""#), "{en_b}");
        assert!(en_b.contains(r#""dest_dev":"lan1""#), "{en_b}");

        let g1 = handle_port_mirror_get(Some(&root), &board);
        let b1 = resp_str(&g1);
        assert!(b1.contains(r#""active":true"#), "{b1}");
        assert!(b1.contains(r#""source_dev":"pon0""#), "{b1}");

        fs::remove_file(root.join("sbin/tc")).unwrap();
        let unknown = resp_str(&handle_port_mirror_get(Some(&root), &board));
        assert!(unknown.contains(r#""verification":"unknown""#) && unknown.contains(r#""source_dev":"pon0""#));
        let stop = handle_port_mirror_post(
            &make_post("/api/services/port-mirror", r#"{"action":"disable"}"#),
            Some(&root), &board, "stop",
        );
        assert_eq!(stop.status, 500);
        assert!(resp_str(&stop).contains(r#""verification":"unknown""#));
        assert!(load_mirror_state(Some(&root)).is_some());
        fs::write(root.join("sbin/tc"), b"").unwrap();

        // 6. Switch to ingress-only: verify egress pref 49152 cleanup logged
        let en2 = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"pon0","dest_dev":"lan2","direction":"ingress"}"#,
            ),
            Some(&root),
            &board,
            "req-6",
        );
        assert_eq!(en2.status, 200);
        assert!(resp_str(&en2).contains(r#""direction":"ingress""#));

        // 7. Disable mirroring cleanly removes pref 49152 and clears state file
        let dis = handle_port_mirror_post(
            &make_post("/api/services/port-mirror", r#"{"action":"disable"}"#),
            Some(&root),
            &board,
            "req-7",
        );
        assert_eq!(dis.status, 200);
        assert!(resp_str(&dis).contains(r#""active":false"#));
        assert!(!resolve_in_sysroot(Some(&root), MIRROR_STATE_PATH).exists());

        let log = fs::read_to_string(resolve_in_sysroot(Some(&root), MIRROR_MOCK_LOG_PATH)).unwrap();
        assert!(log.contains("qdisc replace dev pon0 clsact"), "{log}");
        assert!(log.contains("filter replace dev pon0 ingress pref 49152 matchall action mirred egress mirror dev lan1"), "{log}");
        assert!(log.contains("filter del dev pon0 egress pref 49152"), "{log}");
        assert!(log.contains("filter del dev pon0 ingress pref 49152"), "{log}");
        assert!(!log.contains("qdisc del"), "must never wipe clsact qdisc: {log}");

        // Simulate real Linux `cls_matchall` (`mall_change`: `if (head) return -EEXIST;`) across
        // the entire emitted command sequence (enable -> same-source update -> disable):
        // every `filter replace ... matchall` MUST find its `(dev, hook, pref 49152)` slot empty!
        let mut active_matchall: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for line in log.lines() {
            let toks: Vec<&str> = line.split_whitespace().collect();
            if toks.len() >= 7 && toks[1] == "filter" && toks[2] == "del" && toks[3] == "dev" {
                let key = (toks[4].to_string(), toks[5].to_string());
                active_matchall.remove(&key);
            } else if toks.len() >= 8
                && toks[1] == "filter"
                && toks[2] == "replace"
                && toks[3] == "dev"
                && toks.contains(&"matchall")
            {
                let key = (toks[4].to_string(), toks[5].to_string());
                assert!(
                    active_matchall.insert(key.clone()),
                    "cls_matchall -EEXIST regression: duplicate matchall on {key:?} without prior filter del!\nfull log:\n{log}"
                );
            }
        }
        assert!(
            active_matchall.is_empty(),
            "all matchall filters must be cleared after disable: {active_matchall:?}"
        );

        // 8. Missing tc binary returns 503 TC_UNAVAILABLE
        let _ = fs::remove_file(root.join("sbin/tc"));
        let no_tc = handle_port_mirror_post(
            &make_post(
                "/api/services/port-mirror",
                r#"{"action":"enable","source_dev":"pon0","dest_dev":"lan1","direction":"both"}"#,
            ),
            Some(&root),
            &board,
            "req-8",
        );
        assert_eq!(no_tc.status, 503);
        assert!(resp_str(&no_tc).contains("TC_UNAVAILABLE"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn http_url_parser_enforces_scheme_and_ssrf_guards() {
        // Valid public HTTP & HTTPS URLs
        let u1 = parse_and_validate_http_url(
            "https://speed.cloudflare.com/__down?bytes=25000000",
            false,
        )
        .expect("public https ok");
        assert_eq!(u1.scheme, "https");
        assert_eq!(u1.host, "speed.cloudflare.com");
        assert_eq!(u1.port, 443);
        assert_eq!(u1.path_and_query, "/__down?bytes=25000000");

        let u2 = parse_and_validate_http_url("http://1.1.1.1:8080/test.bin", false)
            .expect("public ipv4 ok");
        assert_eq!(u2.port, 8080);

        // Forbidden schemes, userinfo, and metacharacters
        for bad in [
            "file:///etc/shadow",
            "ftp://example.com/a",
            "gopher://1.1.1.1/1",
            "http://user:pass@example.com/",
            "https://example.com/a;rm -rf /",
            "https://example.com/a\r\nX-Injected: 1",
            "http://example.com:0/a",
            "http://example.com:70000/a",
        ] {
            assert!(
                parse_and_validate_http_url(bad, false).is_err(),
                "must reject {bad:?}"
            );
        }

        // SSRF private/loopback/metadata blocked when allow_lan=false
        for ssrf in [
            "http://127.0.0.1/admin",
            "http://[::1]/admin",
            "http://[::ffff:127.0.0.1]/admin",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/file.bin",
            "http://172.16.5.2/file.bin",
            "http://192.168.10.50:8080/test.bin",
            "http://100.64.0.1/test.bin",
            "http://[fd00::1]/test.bin",
            "http://[fe80::1]/test.bin",
            "http://localhost:8080/test.bin",
            "http://nas.lan/test.bin",
        ] {
            assert!(
                parse_and_validate_http_url(ssrf, false).is_err(),
                "SSRF guard must block {ssrf} when allow_lan=false"
            );
        }

        // With allow_lan=true: RFC1918 & .lan allowed, loopback & metadata STILL blocked!
        assert!(parse_and_validate_http_url("http://192.168.10.50:8080/test.bin", true).is_ok());
        assert!(parse_and_validate_http_url("http://10.0.0.5/100m.bin", true).is_ok());
        assert!(parse_and_validate_http_url("http://nas.lan:5000/test.bin", true).is_ok());
        assert!(parse_and_validate_http_url("http://127.0.0.1/admin", true).is_err());
        assert!(parse_and_validate_http_url("http://[::1]/admin", true).is_err());
        assert!(parse_and_validate_http_url("http://169.254.169.254/meta", true).is_err());
        assert!(parse_and_validate_http_url("http://localhost/admin", true).is_err());
    }

    #[test]
    fn builtin_http_download_probe_measures_real_local_tcp_server() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback test server");
        let addr = listener.local_addr().unwrap();
        let payload = vec![b'Z'; 512 * 1024]; // 512 KiB per stream
        let payload_len = payload.len();

        let srv = thread::spawn(move || {
            for _ in 0..2 {
                if let Ok((mut s, _)) = listener.accept() {
                    let mut req_buf = [0u8; 1024];
                    let _ = s.read(&mut req_buf);
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {payload_len}\r\nConnection: close\r\n\r\n"
                    );
                    let _ = s.write_all(hdr.as_bytes());
                    let _ = s.write_all(&payload);
                    let _ = s.flush();
                }
            }
        });

        let parsed = ParsedHttpUrl {
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: addr.port(),
            path_and_query: "/512k.bin".into(),
            original: format!("http://127.0.0.1:{}/512k.bin", addr.port()),
        };

        let res = run_builtin_http_probe(addr, &parsed, 5, 2, 10 * 1024 * 1024)
            .expect("built-in HTTP probe must succeed against local TCP server");
        srv.join().unwrap();

        assert_eq!(res.http_code, 200);
        assert_eq!(res.bytes, (2 * payload_len) as u64);
        assert!(res.download_mbps > 0.0);
        assert!(res.elapsed_ms >= 1);
        assert_eq!(res.streams, 2);
    }

    #[test]
    fn parse_iperf3_json_handles_tcp_forward_reverse_udp_and_errors() {
        let tcp_json = r#"{
            "start": {"connected": [{"socket": 5}]},
            "end": {
                "sum_sent": {"seconds": 5.001, "bytes": 625000000, "bits_per_second": 999800000.0, "retransmits": 4},
                "sum_received": {"seconds": 5.004, "bytes": 624500000, "bits_per_second": 998400000.0}
            }
        }"#;
        let ul = parse_iperf3_json(tcp_json, false).expect("tcp upload");
        assert!(ul.download_mbps.is_none());
        assert!((ul.upload_mbps.unwrap() - 999.8).abs() < 0.05);
        assert_eq!(ul.retransmits, Some(4));
        assert_eq!(ul.bytes, 625_000_000);

        let dl = parse_iperf3_json(tcp_json, true).expect("tcp reverse download");
        assert!(dl.upload_mbps.is_none());
        assert!((dl.download_mbps.unwrap() - 998.4).abs() < 0.05);
        assert_eq!(dl.bytes, 624_500_000);

        let udp_json = r#"{
            "end": {
                "sum": {"seconds": 3.0, "bytes": 37500000, "bits_per_second": 100000000.0, "jitter_ms": 0.37, "lost_percent": 0.12}
            }
        }"#;
        let udp = parse_iperf3_json(udp_json, true).expect("udp reverse");
        assert!((udp.download_mbps.unwrap() - 100.0).abs() < 0.01);
        assert!((udp.jitter_ms.unwrap() - 0.37).abs() < 0.001);
        assert!((udp.lost_percent.unwrap() - 0.12).abs() < 0.001);

        let err_json = r#"{"error": "unable to connect to server: Connection refused"}"#;
        let err = parse_iperf3_json(err_json, false).unwrap_err();
        assert!(err.contains("Connection refused"), "{err}");
    }

    #[test]
    fn speedtest_endpoints_enforce_iperf3_availability_busy_lock_and_history() {
        let root = make_sysroot("speed_api");
        let board = BoardCapabilities::detect(Some(&root));

        // 1. GET when iperf3 absent -> available: false
        let g0 = handle_speedtest_get(Some(&root), &board);
        assert_eq!(g0.status, 200);
        let b0 = resp_str(&g0);
        assert!(b0.contains(r#""available":false"#), "{b0}");
        assert!(b0.contains(r#""cf_25m""#), "{b0}");

        // 2. POST iperf3 when binary missing -> cleanly returns available: false
        let missing_iperf = handle_speedtest_post(
            &make_post(
                "/api/services/speedtest",
                r#"{"mode":"iperf3","host":"192.168.10.2","port":5201,"duration_s":5}"#,
            ),
            Some(&root),
            &board,
            "req-i0",
        );
        assert_eq!(missing_iperf.status, 200);
        let mi_b = resp_str(&missing_iperf);
        assert!(mi_b.contains(r#""available":false"#), "{mi_b}");
        assert!(mi_b.contains(r#""IPERF3_NOT_INSTALLED""#), "{mi_b}");

        // 3. Install mock iperf3 binary & test strict validation + mock JSON parsing
        fs::write(root.join("usr/bin/iperf3"), b"").unwrap();
        let bad_host = handle_speedtest_post(
            &make_post(
                "/api/services/speedtest",
                r#"{"mode":"iperf3","host":"192.168.10.2;id","port":5201,"duration_s":5}"#,
            ),
            Some(&root),
            &board,
            "req-i1",
        );
        assert_eq!(bad_host.status, 400);

        let bad_dur = handle_speedtest_post(
            &make_post(
                "/api/services/speedtest",
                r#"{"mode":"iperf3","host":"192.168.10.2","port":5201,"duration_s":20}"#,
            ),
            Some(&root),
            &board,
            "req-i2",
        );
        assert_eq!(bad_dur.status, 400);

        let ok_iperf = handle_speedtest_post(
            &make_post(
                "/api/services/speedtest",
                r#"{"mode":"iperf3","host":"192.168.10.2","port":5201,"duration_s":5,"reverse":true}"#,
            ),
            Some(&root),
            &board,
            "req-i3",
        );
        assert_eq!(ok_iperf.status, 200);
        let ip_b = resp_str(&ok_iperf);
        assert!(ip_b.contains(r#""ok":true"#), "{ip_b}");
        assert!(ip_b.contains(r#""download_mbps":937.60"#), "{ip_b}");
        assert!(ip_b.contains(r#""retransmits":2"#), "{ip_b}");

        // 4. HTTP preset speedtest records history
        let ok_http = handle_speedtest_post(
            &make_post(
                "/api/services/speedtest",
                r#"{"mode":"http","preset":"cf_25m","duration_s":5,"streams":2}"#,
            ),
            Some(&root),
            &board,
            "req-h1",
        );
        assert_eq!(ok_http.status, 200);
        let hb = resp_str(&ok_http);
        assert!(hb.contains(r#""ok":true"#), "{hb}");
        assert!(hb.contains(r#""download_mbps":"#), "{hb}");
        assert!(hb.contains(r#""ttfb_ms":18.40"#), "{hb}");
        assert!(hb.contains(r#""streams":1"#), "{hb}");
        let plain = run_speedtest_http(
            r#"{"url":"http://example.com/file","streams":4}"#, Some(&root), &board, "plain",
        );
        assert!(resp_str(&plain).contains(r#""streams":4"#));

        let g1 = handle_speedtest_get(Some(&root), &board);
        let b1 = resp_str(&g1);
        assert!(b1.contains("192.168.10.2:5201"), "{b1}");
        assert!(b1.contains("Cloudflare"), "{b1}");

        // 5. Concurrent speedtest guard returns 409 SPEEDTEST_BUSY
        {
            let _held = SpeedtestLockGuard::try_acquire().expect("acquire lock");
            let busy = handle_speedtest_post(
                &make_post("/api/services/speedtest", r#"{"mode":"http","preset":"cf_25m"}"#),
                Some(&root),
                &board,
                "req-busy",
            );
            assert_eq!(busy.status, 409);
            assert!(resp_str(&busy).contains("SPEEDTEST_BUSY"));
        }

        // 6. Clear history works cleanly
        let clr = handle_speedtest_post(
            &make_post("/api/services/speedtest", r#"{"action":"clear_history"}"#),
            Some(&root),
            &board,
            "req-clr",
        );
        assert_eq!(clr.status, 200);
        assert!(load_speedtest_history(Some(&root)).is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_curl_writeout_handles_200_206_and_rejects_errors() {
        let ok200 = "http_code=200\nsize_download=25000000\ntime_starttransfer=0.0254\ntime_total=2.000\nspeed_download=12500000\n";
        let r = parse_curl_writeout(ok200).expect("200 ok");
        assert_eq!(r.http_code, 200);
        assert_eq!(r.bytes, 25_000_000);
        assert!((r.download_mbps - 100.0).abs() < 0.01);
        assert!((r.ttfb_ms - 25.4).abs() < 0.01);

        let ok206 = "http_code=206\nsize_download=12500000\ntime_starttransfer=0.010\ntime_total=0.500\nspeed_download=25000000\n";
        let r2 = parse_curl_writeout(ok206).expect("206 partial ok");
        assert_eq!(r2.http_code, 206);
        assert!((r2.download_mbps - 200.0).abs() < 0.01);

        let err404 = "http_code=404\nsize_download=128\ntime_starttransfer=0.01\ntime_total=0.02\nspeed_download=6400\n";
        assert!(parse_curl_writeout(err404).is_err());

        let empty = "http_code=200\nsize_download=0\ntime_starttransfer=0.01\ntime_total=0.02\nspeed_download=0\n";
        assert!(parse_curl_writeout(empty).is_err());
    }

    #[test]
    fn uds_routes_wire_port_mirror_and_speedtest_with_auth_and_csrf_guards() {
        use std::os::unix::net::UnixStream;
        use crate::auth::AuthConfig;
        use crate::server::{ApidConfig, ApidServer};

        let dir = PathBuf::from(format!("/tmp/fa4_pms_uds_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let sys = dir.join("sys");
        fs::create_dir_all(sys.join("proc/device-tree")).unwrap();
        fs::create_dir_all(sys.join("proc/sys/kernel/random")).unwrap();
        fs::create_dir_all(sys.join("sbin")).unwrap();
        fs::write(sys.join("proc/device-tree/compatible"), b"zte,g100s-17n3\0").unwrap();
        fs::write(sys.join("proc/sys/kernel/random/boot_id"), "boot-pms-uds\n").unwrap();
        fs::write(sys.join("sbin/tc"), b"").unwrap();
        add_netdev(&sys, "pon0", "up", "10000", "aa:bb:cc:00:00:01");
        add_netdev(&sys, "lan1", "up", "2500", "aa:bb:cc:00:00:02");

        let sock = dir.join("apid.sock");
        let cfg = ApidConfig {
            socket_path: sock.clone(),
            sysroot: Some(sys.clone()),
            auth: AuthConfig::for_test_only("root", "MirrorPass#2"),
            blackbox_interval_ms: 200,
            ..ApidConfig::default()
        };
        let handle = ApidServer::start(cfg).expect("start apid");

        let send = |raw: &str| -> String {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
            s.write_all(raw.as_bytes()).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };

        // Unauthenticated GET must return 401
        let unauth = send("GET /api/services/port-mirror HTTP/1.1\r\nHost: 192.168.10.1\r\n\r\n");
        assert!(unauth.starts_with("HTTP/1.1 401"), "{unauth}");

        // Login
        let login_body = r#"{"username":"root","password":"MirrorPass#2"}"#;
        let login = send(&format!(
            "POST /api/auth/login HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nContent-Length: {}\r\n\r\n{}",
            login_body.len(),
            login_body
        ));
        assert!(login.starts_with("HTTP/1.1 200 OK"), "{login}");
        let cookie = login
            .lines()
            .find(|l| l.to_ascii_lowercase().starts_with("set-cookie:"))
            .unwrap()
            .split_once(':')
            .unwrap()
            .1
            .trim()
            .split(';')
            .next()
            .unwrap()
            .trim()
            .to_string();
        let csrf = extract_json_string(&login, "csrf_token").unwrap();

        // Authenticated GET both routes
        let gm = send(&format!(
            "GET /api/services/port-mirror HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(gm.starts_with("HTTP/1.1 200 OK"), "{gm}");
        assert!(gm.contains(r#""name":"pon0""#), "{gm}");
        assert!(gm.contains(r#""is_green":true"#), "{gm}");

        let gs = send(&format!(
            "GET /api/services/speedtest HTTP/1.1\r\nHost: 192.168.10.1\r\nCookie: {cookie}\r\n\r\n"
        ));
        assert!(gs.starts_with("HTTP/1.1 200 OK"), "{gs}");
        assert!(gs.contains(r#""cf_25m""#), "{gs}");

        // Replay mode POST must be blocked with 409 REPLAY_READ_ONLY
        let body = r#"{"action":"enable","source_dev":"pon0","dest_dev":"lan1","direction":"both"}"#;
        let replay = send(&format!(
            "POST /api/services/port-mirror HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nX-Ferro-View-Mode: replay\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ));
        assert!(replay.starts_with("HTTP/1.1 409"), "{replay}");

        // Live POST enable -> 200 OK
        let pm = send(&format!(
            "POST /api/services/port-mirror HTTP/1.1\r\nHost: 192.168.10.1\r\nOrigin: https://192.168.10.1\r\nX-Forwarded-Proto: https\r\nCookie: {cookie}\r\nX-Ferro-CSRF: {csrf}\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        ));
        assert!(pm.starts_with("HTTP/1.1 200 OK"), "{pm}");
        assert!(pm.contains(r#""active":true"#), "{pm}");

        handle.stop();
        let _ = fs::remove_dir_all(&dir);
    }
}
