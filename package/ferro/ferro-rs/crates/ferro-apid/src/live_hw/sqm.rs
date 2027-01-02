// SPDX-License-Identifier: GPL-2.0-only
//! Low-latency/SQM telemetry and 20-second sliding-window active app tracker.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::monotonic_ms;

use crate::snapshot::resolve_in_sysroot;

use super::cache::{
    cached_string, extract_json_value_raw, is_valid_json_obj, CACHE_LOWLAT_STATUS,
    CACHE_SQM_STATUS, TTL_LOWLAT_STATUS_MS, TTL_SQM_STATUS_MS,
};

const AUTORATE_STATE_PATH: &str = "/var/run/sqm-npu-autorate.state";
const PLCR4095_TELEMETRY_CANDIDATES: &[(&str, bool)] = &[
    ("/sys/kernel/debug/zx279133_npu/plcr4095", false),
    ("/sys/kernel/debug/zx279133-npu/plcr4095", false),
    ("/sys/kernel/debug/npu/plcr4095", false),
    ("/sys/devices/platform/19000000.ethernet/plcr4095", false),
    ("/sys/devices/platform/19000000.ethernet/sqm_plcr4095", false),
    ("/sys/devices/platform/19000000.ethernet/offload_summary", true),
    ("/proc/net/nf_sqm_learn", true),
];

/// Downlink SQM v2 live telemetry (`autorate v2` ceiling memory + kernel `PLCR 4095` counters).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SqmDownlinkTelemetry {
    pub autorate_ceiling_mem_kbps: u64,
    pub plcr4095_cbs_bytes: Option<u64>,
    pub plcr4095_yellow_ecn_pkts: Option<u64>,
    pub plcr4095_red_drop_pkts: Option<u64>,
}

fn parse_u64_token(raw: &str) -> Option<u64> {
    let t = raw.trim().trim_end_matches([',', ';']);
    if t.is_empty() {
        return None;
    }
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

/// Parse `PLCR 4095` CBS bytes, yellow-ECN marked packets, and red-drop packets from kernel
/// debugfs/sysfs key-value text. When `prefixed_only` is true (shared stats files), only
/// explicit `plcr4095_*` keys are matched.
pub fn parse_plcr4095_telemetry_text(
    text: &str,
    prefixed_only: bool,
) -> (Option<u64>, Option<u64>, Option<u64>) {
    let mut cbs: Option<u64> = None;
    let mut yellow_ecn: Option<u64> = None;
    let mut red_drop: Option<u64> = None;

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        // Handle `key: value` single-pair lines as well as space-separated `key=value` tokens.
        if let Some((lhs, rhs)) = trimmed.split_once(':') {
            let k = lhs.trim().to_ascii_lowercase();
            let v_tok = rhs.split_whitespace().next().unwrap_or("");
            if let Some(val) = parse_u64_token(v_tok) {
                match k.as_str() {
                    "plcr4095_cbs_bytes" => cbs = Some(val),
                    "plcr4095_yellow_ecn_pkts" => yellow_ecn = Some(val),
                    "plcr4095_red_drop_pkts" => red_drop = Some(val),
                    "cbs_bytes" | "cbs" if !prefixed_only => cbs = Some(val),
                    "yellow_ecn_pkts" | "yellow_ecn" | "ecn_ce_pkts" if !prefixed_only => {
                        yellow_ecn = Some(val);
                    }
                    "red_drop_pkts" | "red_drop" | "drop_pkts" if !prefixed_only => {
                        red_drop = Some(val);
                    }
                    _ => {}
                }
            }
        }
        for tok in trimmed.split_whitespace() {
            let Some((raw_k, raw_v)) = tok.split_once('=') else {
                continue;
            };
            let k = raw_k.trim().to_ascii_lowercase();
            let Some(val) = parse_u64_token(raw_v) else {
                continue;
            };
            match k.as_str() {
                "plcr4095_cbs_bytes" => cbs = Some(val),
                "plcr4095_yellow_ecn_pkts" => yellow_ecn = Some(val),
                "plcr4095_red_drop_pkts" => red_drop = Some(val),
                "cbs_bytes" | "cbs" if !prefixed_only => cbs = Some(val),
                "yellow_ecn_pkts" | "yellow_ecn" | "ecn_ce_pkts" if !prefixed_only => {
                    yellow_ecn = Some(val);
                }
                "red_drop_pkts" | "red_drop" | "drop_pkts" if !prefixed_only => {
                    red_drop = Some(val);
                }
                _ => {}
            }
        }
    }

    (cbs, yellow_ecn, red_drop)
}

fn read_single_u64_file(sysroot: Option<&Path>, rel: &str) -> Option<u64> {
    let raw = fs::read_to_string(resolve_in_sysroot(sysroot, rel)).ok()?;
    parse_u64_token(raw.trim())
}

/// Read live SQM downlink telemetry (`autorate_ceiling_mem_kbps` + `plcr4095_*`) cleanly
/// from `/var/run/sqm-npu-autorate.state` and kernel debugfs/sysfs without erroring when absent.
pub fn read_sqm_downlink_telemetry(sysroot: Option<&Path>) -> SqmDownlinkTelemetry {
    let mut out = SqmDownlinkTelemetry::default();

    if let Ok(state_text) = fs::read_to_string(resolve_in_sysroot(sysroot, AUTORATE_STATE_PATH)) {
        let ar = ferro_common::sqm_types::parse_autorate_state(&state_text);
        out.autorate_ceiling_mem_kbps = u64::from(ar.ceiling_mem_kbps);
    }

    for &(rel, prefixed_only) in PLCR4095_TELEMETRY_CANDIDATES {
        let Ok(text) = fs::read_to_string(resolve_in_sysroot(sysroot, rel)) else {
            continue;
        };
        let (cbs, yellow, red) = parse_plcr4095_telemetry_text(&text, prefixed_only);
        if out.plcr4095_cbs_bytes.is_none() {
            out.plcr4095_cbs_bytes = cbs;
        }
        if out.plcr4095_yellow_ecn_pkts.is_none() {
            out.plcr4095_yellow_ecn_pkts = yellow;
        }
        if out.plcr4095_red_drop_pkts.is_none() {
            out.plcr4095_red_drop_pkts = red;
        }
        if out.plcr4095_cbs_bytes.is_some()
            && out.plcr4095_yellow_ecn_pkts.is_some()
            && out.plcr4095_red_drop_pkts.is_some()
        {
            break;
        }
    }

    // Also allow discrete single-counter sysfs/debugfs attributes if exposed by kernel.
    if out.plcr4095_cbs_bytes.is_none() {
        out.plcr4095_cbs_bytes = read_single_u64_file(
            sysroot,
            "/sys/kernel/debug/zx279133_npu/plcr4095_cbs_bytes",
        )
        .or_else(|| {
            read_single_u64_file(
                sysroot,
                "/sys/devices/platform/19000000.ethernet/plcr4095_cbs_bytes",
            )
        });
    }
    if out.plcr4095_yellow_ecn_pkts.is_none() {
        out.plcr4095_yellow_ecn_pkts = read_single_u64_file(
            sysroot,
            "/sys/kernel/debug/zx279133_npu/plcr4095_yellow_ecn_pkts",
        )
        .or_else(|| {
            read_single_u64_file(
                sysroot,
                "/sys/devices/platform/19000000.ethernet/plcr4095_yellow_ecn_pkts",
            )
        });
    }
    if out.plcr4095_red_drop_pkts.is_none() {
        out.plcr4095_red_drop_pkts = read_single_u64_file(
            sysroot,
            "/sys/kernel/debug/zx279133_npu/plcr4095_red_drop_pkts",
        )
        .or_else(|| {
            read_single_u64_file(
                sysroot,
                "/sys/devices/platform/19000000.ethernet/plcr4095_red_drop_pkts",
            )
        });
    }

    out
}

fn enrich_sqm_live_json_with_telemetry(raw: &str, tel: &SqmDownlinkTelemetry) -> String {
    let trimmed = raw.trim();
    let Some(prefix) = trimmed.strip_suffix('}') else {
        return raw.to_string();
    };
    let mut ext = JsonWriter::with_capacity(192);
    ext.begin_obj();
    if !trimmed.contains("\"autorate_ceiling_mem_kbps\"") {
        ext.kv_u64("autorate_ceiling_mem_kbps", tel.autorate_ceiling_mem_kbps);
    }
    if !trimmed.contains("\"plcr4095_cbs_bytes\"") {
        match tel.plcr4095_cbs_bytes {
            Some(v) => ext.kv_u64("plcr4095_cbs_bytes", v),
            None => ext.kv_null("plcr4095_cbs_bytes"),
        }
    }
    if !trimmed.contains("\"plcr4095_yellow_ecn_pkts\"") {
        match tel.plcr4095_yellow_ecn_pkts {
            Some(v) => ext.kv_u64("plcr4095_yellow_ecn_pkts", v),
            None => ext.kv_null("plcr4095_yellow_ecn_pkts"),
        }
    }
    if !trimmed.contains("\"plcr4095_red_drop_pkts\"") {
        match tel.plcr4095_red_drop_pkts {
            Some(v) => ext.kv_u64("plcr4095_red_drop_pkts", v),
            None => ext.kv_null("plcr4095_red_drop_pkts"),
        }
    }
    ext.end_obj();
    let ext_s = ext.into_string();
    let inner = ext_s
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .unwrap_or("");
    if inner.is_empty() {
        return trimmed.to_string();
    }
    let sep = if prefix.trim_end().ends_with('{') { "" } else { "," };
    format!("{prefix}{sep}{inner}}}")
}

/// Zero-fork in-process `zte-lowlat status` JSON (AQL effective mode, active game flows, CPU/IRQ isolation).
pub fn fetch_lowlat_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_LOWLAT_STATUS, TTL_LOWLAT_STATUS_MS, || {
        let s = crate::platform_zte::live_lowlat_status_json()?;
        is_valid_json_obj(&s).then_some(s)
    })
}

/// Zero-fork in-process `sqm-npu-ctl status` JSON (42+ real SNI/DPI app hits, `active_apps`
/// per-device attribution via `ZTE_NPU_CTL_IOC_SQM_MAC_SNAP`, 8-queue counters, autorate RTT).
///
/// Piggybacks the in-memory 20s sliding-window `LiveAppsTracker` on each fresh hardware sample
/// (zero extra forks, zero extra ioctls, zero sampling when 0 viewers are connected).
pub fn fetch_sqm_status_json(sysroot: Option<&Path>) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    cached_string(&CACHE_SQM_STATUS, TTL_SQM_STATUS_MS, || {
        let s = crate::platform_zte::live_sqm_status_json()?;
        if !is_valid_json_obj(&s) {
            return None;
        }
        let now_ms = monotonic_ms();
        let mut tracker = live_apps_tracker().lock().unwrap_or_else(|e| e.into_inner());
        tracker.ingest_sqm_json(&s, now_ms);
        let tel = read_sqm_downlink_telemetry(None);
        Some(enrich_sqm_live_json_with_telemetry(&s, &tel))
    })
}

/// Real-time active app sliding window TTL (20 seconds with zero delta -> immediately evicted).
pub const LIVE_APP_TTL_MS: u64 = 20_000;
/// Gap above which a reconnect is treated as a fresh baseline (`live_apps_warming=true`).
pub const LIVE_APP_RESYNC_GAP_MS: u64 = 60_000;
const MAX_LIVE_APPS: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct AppCounterBaseline {
    bytes: u64,
    hits: u64,
    active_sec: u64,
}

#[derive(Clone, Debug)]
struct LiveDeviceState {
    name: String,
    ip: String,
    mac: String,
    baseline: AppCounterBaseline,
    last_live_ms: u64,
    live_bps: u64,
    delta_bytes: u64,
    delta_hits: u64,
}

#[derive(Clone, Debug)]
struct LiveAppState {
    app_id: u16,
    cat_id: u64,
    app_name: String,
    name: String,
    queue: u64,
    baseline: AppCounterBaseline,
    last_live_ms: u64,
    live_bps: u64,
    delta_bytes: u64,
    delta_hits: u64,
    devices: BTreeMap<String, LiveDeviceState>,
}

#[derive(Clone, Debug)]
struct ParsedSqmDev {
    name: String,
    ip: String,
    mac: String,
    bytes: u64,
    hits: u64,
    active_sec: u64,
}

#[derive(Clone, Debug)]
struct ParsedSqmApp {
    app_id: u16,
    cat_id: u64,
    app_name: String,
    name: String,
    queue: u64,
    bytes: u64,
    hits: u64,
    active_sec: u64,
    devices: Vec<ParsedSqmDev>,
}

fn unescape_json_quoted(raw: &str) -> String {
    let trimmed = raw.trim();
    let inner = match trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        Some(s) => s,
        None => return trimmed.to_string(),
    };
    if !inner.contains('\\') {
        return inner.to_string();
    }
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('"') => out.push('"'),
            Some('\\') => out.push('\\'),
            Some('/') => out.push('/'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('t') => out.push('\t'),
            Some('b') => out.push('\u{0008}'),
            Some('f') => out.push('\u{000C}'),
            Some('u') => {
                let mut hex = String::with_capacity(4);
                for _ in 0..4 {
                    if let Some(h) = chars.next() {
                        hex.push(h);
                    }
                }
                if let Ok(cp) = u32::from_str_radix(&hex, 16) {
                    if let Some(ch) = char::from_u32(cp) {
                        out.push(ch);
                    }
                }
            }
            Some(other) => out.push(other),
            None => break,
        }
    }
    out
}

fn json_field_str(obj: &str, key: &str) -> String {
    extract_json_value_raw(obj, key)
        .map(unescape_json_quoted)
        .unwrap_or_default()
}

fn json_field_u64(obj: &str, key: &str) -> u64 {
    extract_json_value_raw(obj, key)
        .and_then(|raw| raw.trim().trim_matches('"').parse::<u64>().ok())
        .unwrap_or(0)
}

fn iter_json_array_objects(arr_json: &str) -> Vec<&str> {
    let bytes = arr_json.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    let mut arr_depth = 0usize;
    let mut obj_depth = 0usize;
    let mut obj_start: Option<usize> = None;
    let mut in_str = false;
    let mut esc = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'"' => in_str = true,
            b'[' => arr_depth += 1,
            b']' => {
                arr_depth = arr_depth.saturating_sub(1);
                if arr_depth == 0 {
                    break;
                }
            }
            b'{' => {
                if arr_depth == 1 && obj_depth == 0 {
                    obj_start = Some(i);
                }
                obj_depth += 1;
            }
            b'}' => {
                obj_depth = obj_depth.saturating_sub(1);
                if arr_depth == 1 && obj_depth == 0 {
                    if let Some(s) = obj_start.take() {
                        out.push(&arr_json[s..=i]);
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    out
}

fn parse_sqm_active_apps(sqm_json: &str) -> Vec<ParsedSqmApp> {
    let Some(arr_raw) = extract_json_value_raw(sqm_json, "active_apps") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for obj in iter_json_array_objects(arr_raw) {
        let app_id_u64 = json_field_u64(obj, "app_id");
        if app_id_u64 == 0 || app_id_u64 > u16::MAX as u64 {
            continue;
        }
        let mut devices = Vec::new();
        if let Some(devs_raw) = extract_json_value_raw(obj, "devices") {
            for dobj in iter_json_array_objects(devs_raw) {
                devices.push(ParsedSqmDev {
                    name: json_field_str(dobj, "name"),
                    ip: json_field_str(dobj, "ip"),
                    mac: json_field_str(dobj, "mac"),
                    bytes: json_field_u64(dobj, "bytes"),
                    hits: json_field_u64(dobj, "hits"),
                    active_sec: json_field_u64(dobj, "active_sec"),
                });
            }
        }
        out.push(ParsedSqmApp {
            app_id: app_id_u64 as u16,
            cat_id: json_field_u64(obj, "cat_id"),
            app_name: json_field_str(obj, "app_name"),
            name: json_field_str(obj, "name"),
            queue: json_field_u64(obj, "queue"),
            bytes: json_field_u64(obj, "bytes"),
            hits: json_field_u64(obj, "hits"),
            active_sec: json_field_u64(obj, "active_sec"),
            devices,
        });
    }
    out
}

fn device_tracker_key(dev: &ParsedSqmDev) -> String {
    let mac = dev.mac.trim();
    if !mac.is_empty() {
        return mac.to_ascii_lowercase();
    }
    let ip = dev.ip.trim();
    if !ip.is_empty() {
        return format!("ip:{ip}");
    }
    format!("name:{}", dev.name.trim())
}

struct LiveAppsTracker {
    last_sample_ms: u64,
    warming: bool,
    apps: BTreeMap<u16, LiveAppState>,
}

impl LiveAppsTracker {
    fn new() -> Self {
        Self {
            last_sample_ms: 0,
            warming: true,
            apps: BTreeMap::new(),
        }
    }

    fn ingest_sqm_json(&mut self, sqm_json: &str, now_ms: u64) {
        let parsed = parse_sqm_active_apps(sqm_json);
        let is_cold_or_gap = self.last_sample_ms == 0
            || now_ms < self.last_sample_ms
            || now_ms.saturating_sub(self.last_sample_ms) > LIVE_APP_RESYNC_GAP_MS;

        if is_cold_or_gap {
            // Cold start or reconnect after >60s idle: capture cumulative baseline ONLY,
            // never surface historical apps from hours ago!
            self.apps.clear();
            self.last_sample_ms = now_ms;
            self.warming = true;
            for app in parsed {
                let mut devs = BTreeMap::new();
                for d in app.devices {
                    let key = device_tracker_key(&d);
                    devs.insert(
                        key,
                        LiveDeviceState {
                            name: d.name,
                            ip: d.ip,
                            mac: d.mac,
                            baseline: AppCounterBaseline {
                                bytes: d.bytes,
                                hits: d.hits,
                                active_sec: d.active_sec,
                            },
                            last_live_ms: 0,
                            live_bps: 0,
                            delta_bytes: 0,
                            delta_hits: 0,
                        },
                    );
                }
                self.apps.insert(
                    app.app_id,
                    LiveAppState {
                        app_id: app.app_id,
                        cat_id: app.cat_id,
                        app_name: app.app_name,
                        name: app.name,
                        queue: app.queue,
                        baseline: AppCounterBaseline {
                            bytes: app.bytes,
                            hits: app.hits,
                            active_sec: app.active_sec,
                        },
                        last_live_ms: 0,
                        live_bps: 0,
                        delta_bytes: 0,
                        delta_hits: 0,
                        devices: devs,
                    },
                );
            }
            return;
        }

        let dt_ms = now_ms.saturating_sub(self.last_sample_ms);
        if dt_ms == 0 {
            return;
        }
        self.last_sample_ms = now_ms;
        self.warming = false;

        let mut seen_app_ids = Vec::with_capacity(parsed.len());
        for app in parsed {
            seen_app_ids.push(app.app_id);
            let cur_base = AppCounterBaseline {
                bytes: app.bytes,
                hits: app.hits,
                active_sec: app.active_sec,
            };

            if let Some(entry) = self.apps.get_mut(&app.app_id) {
                entry.cat_id = app.cat_id;
                if !app.app_name.is_empty() {
                    entry.app_name = app.app_name;
                }
                if !app.name.is_empty() {
                    entry.name = app.name;
                }
                entry.queue = app.queue;

                // Update per-device deltas first so active devices remain exact even if
                // an unrelated MAC aged out of the kernel table.
                let mut sum_dev_d_bytes: u64 = 0;
                let mut sum_dev_d_hits: u64 = 0;
                let mut any_dev_active = false;

                for d in app.devices {
                    let key = device_tracker_key(&d);
                    let d_cur = AppCounterBaseline {
                        bytes: d.bytes,
                        hits: d.hits,
                        active_sec: d.active_sec,
                    };
                    if let Some(dst) = entry.devices.get_mut(&key) {
                        if !d.name.is_empty() {
                            dst.name = d.name;
                        }
                        if !d.ip.is_empty() {
                            dst.ip = d.ip;
                        }
                        if !d.mac.is_empty() {
                            dst.mac = d.mac;
                        }
                        let wrapped = d_cur.bytes < dst.baseline.bytes
                            || d_cur.hits < dst.baseline.hits
                            || d_cur.active_sec < dst.baseline.active_sec;
                        if wrapped {
                            dst.baseline = d_cur;
                        } else {
                            let db = d_cur.bytes - dst.baseline.bytes;
                            let dh = d_cur.hits - dst.baseline.hits;
                            let da = d_cur.active_sec - dst.baseline.active_sec;
                            dst.baseline = d_cur;
                            if db > 0 || dh > 0 || da > 0 {
                                dst.last_live_ms = now_ms;
                                dst.live_bps = db.saturating_mul(8_000) / dt_ms;
                                dst.delta_bytes = db;
                                dst.delta_hits = dh;
                                sum_dev_d_bytes = sum_dev_d_bytes.saturating_add(db);
                                sum_dev_d_hits = sum_dev_d_hits.saturating_add(dh);
                                any_dev_active = true;
                            }
                        }
                    } else {
                        let is_live = d_cur.bytes > 0 || d_cur.hits > 0 || d_cur.active_sec > 0;
                        let bps = if is_live {
                            d_cur.bytes.saturating_mul(8_000) / dt_ms
                        } else {
                            0
                        };
                        if is_live {
                            sum_dev_d_bytes = sum_dev_d_bytes.saturating_add(d_cur.bytes);
                            sum_dev_d_hits = sum_dev_d_hits.saturating_add(d_cur.hits);
                            any_dev_active = true;
                        }
                        entry.devices.insert(
                            key,
                            LiveDeviceState {
                                name: d.name,
                                ip: d.ip,
                                mac: d.mac,
                                baseline: d_cur,
                                last_live_ms: if is_live { now_ms } else { 0 },
                                live_bps: bps,
                                delta_bytes: if is_live { d_cur.bytes } else { 0 },
                                delta_hits: if is_live { d_cur.hits } else { 0 },
                            },
                        );
                    }
                }

                let app_wrapped = cur_base.bytes < entry.baseline.bytes
                    || cur_base.hits < entry.baseline.hits
                    || cur_base.active_sec < entry.baseline.active_sec;
                if app_wrapped {
                    entry.baseline = cur_base;
                    if any_dev_active {
                        entry.last_live_ms = now_ms;
                        entry.live_bps = sum_dev_d_bytes.saturating_mul(8_000) / dt_ms;
                        entry.delta_bytes = sum_dev_d_bytes;
                        entry.delta_hits = sum_dev_d_hits;
                    }
                } else {
                    let db = cur_base.bytes - entry.baseline.bytes;
                    let dh = cur_base.hits - entry.baseline.hits;
                    let da = cur_base.active_sec - entry.baseline.active_sec;
                    entry.baseline = cur_base;
                    if db > 0 || dh > 0 || da > 0 || any_dev_active {
                        let eff_db = db.max(sum_dev_d_bytes);
                        let eff_dh = dh.max(sum_dev_d_hits);
                        entry.last_live_ms = now_ms;
                        entry.live_bps = eff_db.saturating_mul(8_000) / dt_ms;
                        entry.delta_bytes = eff_db;
                        entry.delta_hits = eff_dh;
                    }
                }
            } else {
                // Brand-new app appearing after baseline was established -> live immediately!
                let mut devs = BTreeMap::new();
                for d in app.devices {
                    let key = device_tracker_key(&d);
                    let d_live = d.bytes > 0 || d.hits > 0 || d.active_sec > 0;
                    devs.insert(
                        key,
                        LiveDeviceState {
                            name: d.name,
                            ip: d.ip,
                            mac: d.mac,
                            baseline: AppCounterBaseline {
                                bytes: d.bytes,
                                hits: d.hits,
                                active_sec: d.active_sec,
                            },
                            last_live_ms: if d_live { now_ms } else { 0 },
                            live_bps: if d_live {
                                d.bytes.saturating_mul(8_000) / dt_ms
                            } else {
                                0
                            },
                            delta_bytes: if d_live { d.bytes } else { 0 },
                            delta_hits: if d_live { d.hits } else { 0 },
                        },
                    );
                }
                let is_live = cur_base.bytes > 0 || cur_base.hits > 0 || cur_base.active_sec > 0;
                self.apps.insert(
                    app.app_id,
                    LiveAppState {
                        app_id: app.app_id,
                        cat_id: app.cat_id,
                        app_name: app.app_name,
                        name: app.name,
                        queue: app.queue,
                        baseline: cur_base,
                        last_live_ms: if is_live { now_ms } else { 0 },
                        live_bps: if is_live {
                            cur_base.bytes.saturating_mul(8_000) / dt_ms
                        } else {
                            0
                        },
                        delta_bytes: if is_live { cur_base.bytes } else { 0 },
                        delta_hits: if is_live { cur_base.hits } else { 0 },
                        devices: devs,
                    },
                );
            }
        }

        // Bound memory: prune apps absent from the current snapshot and expired >60s.
        self.apps.retain(|id, st| {
            seen_app_ids.contains(id)
                || (st.last_live_ms > 0
                    && now_ms.saturating_sub(st.last_live_ms) <= LIVE_APP_RESYNC_GAP_MS)
        });
    }

    fn export_json(&self, now_ms: u64) -> (String, bool) {
        if self.warming || self.last_sample_ms == 0 {
            return ("[]".to_string(), true);
        }
        let eff_now = now_ms.max(self.last_sample_ms);
        let mut active: Vec<&LiveAppState> = self
            .apps
            .values()
            .filter(|a| a.last_live_ms > 0 && eff_now.saturating_sub(a.last_live_ms) <= LIVE_APP_TTL_MS)
            .collect();
        active.sort_by(|a, b| {
            b.live_bps
                .cmp(&a.live_bps)
                .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
                .then_with(|| b.delta_hits.cmp(&a.delta_hits))
                .then_with(|| b.last_live_ms.cmp(&a.last_live_ms))
                .then_with(|| a.app_id.cmp(&b.app_id))
        });

        let mut w = JsonWriter::with_capacity(1024);
        w.begin_arr();
        for app in active.into_iter().take(MAX_LIVE_APPS) {
            let mut devs: Vec<&LiveDeviceState> = app
                .devices
                .values()
                .filter(|d| {
                    d.last_live_ms > 0 && eff_now.saturating_sub(d.last_live_ms) <= LIVE_APP_TTL_MS
                })
                .collect();
            devs.sort_by(|a, b| {
                b.live_bps
                    .cmp(&a.live_bps)
                    .then_with(|| b.delta_bytes.cmp(&a.delta_bytes))
                    .then_with(|| b.delta_hits.cmp(&a.delta_hits))
                    .then_with(|| b.last_live_ms.cmp(&a.last_live_ms))
                    .then_with(|| a.name.cmp(&b.name))
            });
            let primary = devs.first().map(|d| d.name.as_str()).unwrap_or("");
            w.begin_obj();
            w.kv_u64("app_id", app.app_id as u64);
            w.kv_u64("cat_id", app.cat_id);
            w.kv_str("app_name", &app.app_name);
            w.kv_str("name", &app.name);
            w.kv_u64("queue", app.queue);
            w.kv_u64("live_bps", app.live_bps);
            w.kv_u64("delta_bytes", app.delta_bytes);
            w.kv_u64("delta_hits", app.delta_hits);
            w.kv_str("primary_device", primary);
            w.kv_u64("device_count", devs.len() as u64);
            w.key_arr("devices");
            for d in &devs {
                w.begin_obj();
                w.kv_str("name", &d.name);
                w.kv_str("ip", &d.ip);
                w.kv_str("mac", &d.mac);
                w.kv_u64("live_bps", d.live_bps);
                w.kv_u64("delta_bytes", d.delta_bytes);
                w.kv_u64("delta_hits", d.delta_hits);
                w.end_obj();
            }
            w.end_arr();
            w.end_obj();
        }
        w.end_arr();
        (w.into_string(), false)
    }
}

fn live_apps_tracker() -> &'static Mutex<LiveAppsTracker> {
    static TRACKER: OnceLock<Mutex<LiveAppsTracker>> = OnceLock::new();
    TRACKER.get_or_init(|| Mutex::new(LiveAppsTracker::new()))
}

/// Export the current 20-second sliding-window live active apps JSON array and warming flag
/// (`(live_apps_json, live_apps_warming)`). Pure in-memory read — zero forks, zero ioctls.
pub fn export_live_apps_json(sysroot: Option<&Path>, now_ms: u64) -> (String, bool) {
    if sysroot.is_some() {
        return ("[]".to_string(), true);
    }
    let tracker = live_apps_tracker().lock().unwrap_or_else(|e| e.into_inner());
    tracker.export_json(now_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_apps_sliding_window_filters_stale_history_devices_ttl_and_counter_wraps() {
        let mut tracker = LiveAppsTracker::new();

        // Snapshot 1 (t = 10_000 ms): historical cumulative traffic from hours ago (AppStore + YouTube + Global NTP)
        let snap1 = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 1001, "cat_id": 2, "app_name": "App Store", "name": "应用下载 · App Store",
                    "queue": 5, "hits": 800, "bytes": 500000000, "active_sec": 900,
                    "primary_device": "iPhone", "device_count": 1,
                    "devices": [
                        {"name": "iPhone", "ip": "192.168.10.21", "mac": "aa:bb:cc:00:00:01", "bytes": 500000000, "hits": 800, "active_sec": 900}
                    ]
                },
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 120, "bytes": 10000000, "active_sec": 60,
                    "primary_device": "MacBook", "device_count": 2,
                    "devices": [
                        {"name": "MacBook", "ip": "192.168.10.20", "mac": "aa:bb:cc:00:00:02", "bytes": 8000000, "hits": 90, "active_sec": 45},
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 2000000, "hits": 30, "active_sec": 15}
                    ]
                },
                {
                    "app_id": 3003, "cat_id": 1, "app_name": "NTP", "name": "系统服务 · NTP",
                    "queue": 1, "hits": 50, "bytes": 0, "active_sec": 0,
                    "primary_device": "", "device_count": 0, "devices": []
                }
            ]
        }"#;

        // 1. Cold start: MUST record baseline ONLY (`live_apps_warming=true`, `live_apps=[]`), zero historical zombies!
        tracker.ingest_sqm_json(snap1, 10_000);
        let (j1, w1) = tracker.export_json(10_000);
        assert!(w1, "first sample must report warming=true");
        assert_eq!(j1, "[]", "first sample must not leak historical apps: {j1}");

        // 2. Snapshot 2 (t = 15_000 ms, dt = 5_000 ms):
        //    - App Store (1001): unchanged (historical zombie) -> MUST be filtered out!
        //    - YouTube (2002): ONLY MacBook grew (+1_000_000 bytes, +20 hits, +5 sec); iPad unchanged -> ONLY MacBook in devices!
        //    - NTP (3003): global-only +2 hits -> included!
        let snap2 = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 1001, "cat_id": 2, "app_name": "App Store", "name": "应用下载 · App Store",
                    "queue": 5, "hits": 800, "bytes": 500000000, "active_sec": 900,
                    "primary_device": "iPhone", "device_count": 1,
                    "devices": [
                        {"name": "iPhone", "ip": "192.168.10.21", "mac": "aa:bb:cc:00:00:01", "bytes": 500000000, "hits": 800, "active_sec": 900}
                    ]
                },
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 140, "bytes": 11000000, "active_sec": 65,
                    "primary_device": "MacBook", "device_count": 2,
                    "devices": [
                        {"name": "MacBook", "ip": "192.168.10.20", "mac": "aa:bb:cc:00:00:02", "bytes": 9000000, "hits": 110, "active_sec": 50},
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 2000000, "hits": 30, "active_sec": 15}
                    ]
                },
                {
                    "app_id": 3003, "cat_id": 1, "app_name": "NTP", "name": "系统服务 · NTP",
                    "queue": 1, "hits": 52, "bytes": 0, "active_sec": 0,
                    "primary_device": "", "device_count": 0, "devices": []
                }
            ]
        }"#;
        tracker.ingest_sqm_json(snap2, 15_000);
        let (j2, w2) = tracker.export_json(15_000);
        assert!(!w2, "second sample must finish warming");
        assert!(!j2.contains("App Store"), "stale historical app must be excluded: {j2}");
        assert!(j2.contains("YouTube"), "active YouTube must appear: {j2}");
        assert!(j2.contains("\"live_bps\":1600000"), "1MB / 5s = 1.6Mbps: {j2}");
        assert!(j2.contains("\"delta_bytes\":1000000"), "{j2}");
        assert!(j2.contains("\"delta_hits\":20"), "{j2}");
        assert!(j2.contains("\"primary_device\":\"MacBook\""), "{j2}");
        assert!(j2.contains("\"device_count\":1"), "only active MacBook should be counted: {j2}");
        assert!(!j2.contains("iPad"), "idle iPad must be excluded from YouTube devices: {j2}");
        assert!(j2.contains("\"app_id\":3003"), "global-only incrementing app must appear: {j2}");
        // YouTube (live_bps 1.6M) MUST rank before NTP (live_bps 0)
        assert!(j2.find("2002").unwrap() < j2.find("3003").unwrap(), "sort order mismatch: {j2}");

        // 3. Snapshot 3 (t = 25_000 ms): iPad starts watching YouTube (+250_000 B), MacBook stops (+0),
        //    NTP stops (+0). At t = 25s both MacBook (10s idle) and iPad (0s idle) are within 20s TTL.
        let snap3 = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 145, "bytes": 11250000, "active_sec": 68,
                    "primary_device": "MacBook", "device_count": 2,
                    "devices": [
                        {"name": "MacBook", "ip": "192.168.10.20", "mac": "aa:bb:cc:00:00:02", "bytes": 9000000, "hits": 110, "active_sec": 50},
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 2250000, "hits": 35, "active_sec": 18}
                    ]
                },
                {
                    "app_id": 3003, "cat_id": 1, "app_name": "NTP", "name": "系统服务 · NTP",
                    "queue": 1, "hits": 52, "bytes": 0, "active_sec": 0,
                    "primary_device": "", "device_count": 0, "devices": []
                }
            ]
        }"#;
        tracker.ingest_sqm_json(snap3, 25_000);
        let (j3, _) = tracker.export_json(25_000);
        assert!(j3.contains("MacBook") && j3.contains("iPad"), "both within 20s TTL: {j3}");

        // At t = 36_000 ms (MacBook & NTP idle 21s > 20s; iPad idle 11s <= 20s):
        // MacBook and NTP MUST be evicted, ONLY YouTube with iPad remains!
        tracker.ingest_sqm_json(snap3, 36_000);
        let (j4, _) = tracker.export_json(36_000);
        assert!(!j4.contains("MacBook"), "MacBook stopped >20s must be evicted: {j4}");
        assert!(!j4.contains("3003"), "NTP stopped >20s must be evicted: {j4}");
        assert!(j4.contains("YouTube") && j4.contains("iPad"), "iPad still inside 20s TTL: {j4}");
        assert!(j4.contains("\"primary_device\":\"iPad\""), "{j4}");
        assert!(j4.contains("\"device_count\":1"), "{j4}");

        // At t = 46_000 ms (iPad also stopped 21s > 20s): ALL apps evicted -> []
        tracker.ingest_sqm_json(snap3, 46_000);
        let (j5, w5) = tracker.export_json(46_000);
        assert!(!w5);
        assert_eq!(j5, "[]", "all apps stopped >20s must expire cleanly: {j5}");

        // 4. Counter wrap/reset (e.g. sqm-npu reload drops bytes from 11_250_000 -> 500): MUST NOT falsely mark active!
        let snap_wrap = r#"{
            "enabled": true,
            "active_apps": [
                {
                    "app_id": 2002, "cat_id": 3, "app_name": "YouTube", "name": "视频流媒体 · YouTube",
                    "queue": 3, "hits": 2, "bytes": 500, "active_sec": 1,
                    "primary_device": "iPad", "device_count": 1,
                    "devices": [
                        {"name": "iPad", "ip": "192.168.10.22", "mac": "aa:bb:cc:00:00:03", "bytes": 500, "hits": 2, "active_sec": 1}
                    ]
                }
            ]
        }"#;
        tracker.ingest_sqm_json(snap_wrap, 51_000);
        let (j_wrap, w_wrap) = tracker.export_json(51_000);
        assert!(!w_wrap);
        assert_eq!(j_wrap, "[]", "counter reset/wrap must only update baseline, never false-positive: {j_wrap}");

        // 5. Long idle reconnect (>60s gap, t = 200_000 ms): MUST re-enter warming=true and return []!
        tracker.ingest_sqm_json(snap2, 200_000);
        let (j_gap, w_gap) = tracker.export_json(200_000);
        assert!(w_gap, ">60s gap must re-enter warming baseline");
        assert_eq!(j_gap, "[]", ">60s gap must not flash historical apps: {j_gap}");
    }

    #[test]
    fn sqm_downlink_telemetry_parses_autorate_ceiling_and_plcr4095_with_absent_fallback() {
        let dir = std::env::temp_dir().join(format!(
            "ferro-sqm-dl-tel-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Absent files default cleanly to 0 / None with zero errors
        let empty = read_sqm_downlink_telemetry(Some(&dir));
        assert_eq!(empty.autorate_ceiling_mem_kbps, 0);
        assert_eq!(empty.plcr4095_cbs_bytes, None);
        assert_eq!(empty.plcr4095_yellow_ecn_pkts, None);
        assert_eq!(empty.plcr4095_red_drop_pkts, None);

        // 2. Populated autorate state + kernel debugfs plcr4095
        fs::create_dir_all(dir.join("var/run")).unwrap();
        fs::write(
            dir.join("var/run/sqm-npu-autorate.state"),
            "running=1 state=holding load_pct=82 ul_load_pct=15 dl_load_pct=82 ach_kbps=348000 ul_kbps=40000 dl_kbps=345000 ceiling_mem_kbps=356000 rtt_ms=6.4 base_ms=5.8 delta_ms=0.6 ul_qlen=0 dl_qlen=1 seddr=1\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("sys/kernel/debug/zx279133_npu")).unwrap();
        fs::write(
            dir.join("sys/kernel/debug/zx279133_npu/plcr4095"),
            "plcr4095_cbs_bytes=524288 plcr4095_yellow_ecn_pkts=4123 plcr4095_red_drop_pkts=2\n",
        )
        .unwrap();

        let live = read_sqm_downlink_telemetry(Some(&dir));
        assert_eq!(live.autorate_ceiling_mem_kbps, 356_000);
        assert_eq!(live.plcr4095_cbs_bytes, Some(524_288));
        assert_eq!(live.plcr4095_yellow_ecn_pkts, Some(4_123));
        assert_eq!(live.plcr4095_red_drop_pkts, Some(2));

        let enriched = enrich_sqm_live_json_with_telemetry(r#"{"available":true}"#, &live);
        assert!(is_valid_json_obj(&enriched), "{enriched}");
        assert!(enriched.contains(r#""autorate_ceiling_mem_kbps":356000"#), "{enriched}");
        assert!(enriched.contains(r#""plcr4095_cbs_bytes":524288"#), "{enriched}");
        assert!(enriched.contains(r#""plcr4095_yellow_ecn_pkts":4123"#), "{enriched}");
        assert!(enriched.contains(r#""plcr4095_red_drop_pkts":2"#), "{enriched}");

        let _ = fs::remove_dir_all(&dir);
    }
}
