// SPDX-License-Identifier: GPL-2.0-only
//! FTTR Sub-ONT OEM Parity Control Plane (`led_control`, `poe_control`, `iptv_bind`, `batch_action`).
//!
//! Design guarantees:
//! - Zero external crates, zero shell interpolation (strict `JsonWriter` + discrete argv / UDS JSON-RPC).
//! - Honest capability receipts: NEVER fakes success when a sub-ONT lacks ITU-T G.988 ME 349
//!   (`Power over Ethernet control`) or an LED control path (EasyMesh 1905.1 / vendor OMCI ME).
//! - Reuses real `zwrt_olt::omci` ITU-T G.988 helpers (ME 349, ME 171, ME 84, ME 11) and
//!   real `ubus call zte.fttr action` / `zmeshd` UDS JSON-RPC transport.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use zte_npu_ctl::fttr::FttrSupportTier;
use zte_sys::json::JsonWriter;
use zwrt_olt::omci::{
    build_iptv_ext_vlan_rules, build_vlan_tagging_filter_payload, me_class, parse_poe_me349_attrs,
    PoeDetectionStatus, PoePowerClass,
};

use crate::domains_net::{find_json_array_body, split_json_array_objects};
use crate::http::{HttpRequest, HttpResponse};
use crate::infra::json::{
    extract_json_bool_flex, extract_json_value_raw, find_json_object_raw,
};
use crate::infra::sys::{is_live_openwrt_sysroot, is_valid_mac_colon, write_file_atomic};
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D, SupportLevel,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};
use crate::zmesh::{
    append_primary_creds_to_json, prepare_creds_for_wireless_sync, zmesh_rpc_call,
    PrimaryWifiCreds, ZMESH_SOCK_PATH,
};

const OEM_STATE_REL_PATH: &str = "/tmp/fttr-oem-state.json";
const MAX_ONU_ID: u64 = 63;
const MAX_BATCH_ONUS: usize = 64;
const MIN_POE_POWER_MW: u64 = 1_000;
const MAX_POE_POWER_MW: u64 = 90_000;

fn now_mono_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Strict top-level JSON parsers (zero external crates, zero type-coercion bugs)
// ---------------------------------------------------------------------------

fn unescape_json_str(raw: &str) -> Option<String> {
    if raw.len() < 2 || !raw.starts_with('"') || !raw.ends_with('"') {
        return None;
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000C}'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        hex.push(chars.next()?);
                    }
                    let code = u32::from_str_radix(&hex, 16).ok()?;
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn json_str_strict(obj: &str, key: &str) -> Option<String> {
    let raw = extract_json_value_raw(obj, key)?;
    unescape_json_str(raw)
}

fn json_bool_strict(obj: &str, key: &str) -> Option<bool> {
    match extract_json_value_raw(obj, key)? {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

fn json_u64_strict(obj: &str, key: &str) -> Option<u64> {
    let raw = extract_json_value_raw(obj, key)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

fn json_u64_or_hex(obj: &str, key: &str) -> Option<u64> {
    let raw = extract_json_value_raw(obj, key)?;
    if raw.starts_with('"') {
        let s = unescape_json_str(raw)?;
        let t = s.trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16).ok();
        }
        return t.parse::<u64>().ok();
    }
    if raw.bytes().all(|b| b.is_ascii_digit()) {
        return raw.parse::<u64>().ok();
    }
    None
}

fn parse_u64_array_strict(obj: &str, key: &str) -> Result<Vec<u64>, String> {
    let Some(raw) = extract_json_value_raw(obj, key) else {
        return Err(format!("{key} is required and must be a JSON array"));
    };
    if !raw.starts_with('[') || !raw.ends_with(']') {
        return Err(format!("{key} must be a JSON array of integers"));
    }
    let inner = raw[1..raw.len() - 1].trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for tok in inner.split(',') {
        let t = tok.trim();
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("{key} contains non-integer element '{t}'"));
        }
        let v = t
            .parse::<u64>()
            .map_err(|_| format!("{key} integer overflow '{t}'"))?;
        out.push(v);
    }
    Ok(out)
}

fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let cleaned: Vec<u8> = hex
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .collect();
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let mut i = 0usize;
    while i + 1 < cleaned.len() {
        let pair = [cleaned[i], cleaned[i + 1]];
        if let Ok(s) = std::str::from_utf8(&pair) {
            if let Ok(byte) = u8::from_str_radix(s, 16) {
                out.push(byte);
            }
        }
        i += 2;
    }
    out
}

fn norm_mac(s: &str) -> String {
    s.trim().replace('-', ":").to_ascii_lowercase()
}

fn norm_sn(s: &str) -> String {
    s.trim().to_ascii_uppercase()
}

// ---------------------------------------------------------------------------
// Persisted per-ONU OEM state cache (`/tmp/fttr-oem-state.json` in sysroot/live)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct PersistedIptvBind {
    port: u64,
    enabled: bool,
    vlan_id: u64,
    multicast_vlan: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct PersistedPoePort {
    port: u64,
    enabled: bool,
    max_power_mw: Option<u64>,
}

#[derive(Debug, Clone, Default)]
struct PersistedOnuOemState {
    led_enabled: Option<bool>,
    led_transport: String,
    iptv: BTreeMap<u64, PersistedIptvBind>,
    poe: BTreeMap<u64, PersistedPoePort>,
}

fn load_oem_state(sysroot: Option<&Path>) -> BTreeMap<u64, PersistedOnuOemState> {
    let path = resolve_in_sysroot(sysroot, OEM_STATE_REL_PATH);
    let Ok(raw) = fs::read_to_string(&path) else {
        return BTreeMap::new();
    };
    let mut map: BTreeMap<u64, PersistedOnuOemState> = BTreeMap::new();
    let Some(arr_body) = find_json_array_body(raw.trim(), "onus") else {
        return map;
    };
    for obj in split_json_array_objects(arr_body) {
        let Some(onu_id) = json_u64_strict(obj, "onu_id") else {
            continue;
        };
        let mut st = PersistedOnuOemState {
            led_enabled: json_bool_strict(obj, "led_enabled"),
            led_transport: json_str_strict(obj, "led_transport").unwrap_or_default(),
            iptv: BTreeMap::new(),
            poe: BTreeMap::new(),
        };
        if let Some(iptv_arr) = find_json_array_body(obj, "iptv") {
            for b in split_json_array_objects(iptv_arr) {
                if let Some(port) = json_u64_strict(b, "port") {
                    let enabled = json_bool_strict(b, "enabled").unwrap_or(false);
                    let vlan_id = json_u64_strict(b, "vlan_id").unwrap_or(0);
                    let multicast_vlan = json_u64_strict(b, "multicast_vlan").filter(|&v| v > 0);
                    st.iptv.insert(
                        port,
                        PersistedIptvBind {
                            port,
                            enabled,
                            vlan_id,
                            multicast_vlan,
                        },
                    );
                }
            }
        }
        if let Some(poe_arr) = find_json_array_body(obj, "poe") {
            for p in split_json_array_objects(poe_arr) {
                if let Some(port) = json_u64_strict(p, "port") {
                    let enabled = json_bool_strict(p, "enabled").unwrap_or(false);
                    let max_power_mw = json_u64_strict(p, "max_power_mw").filter(|&v| v > 0);
                    st.poe.insert(
                        port,
                        PersistedPoePort {
                            port,
                            enabled,
                            max_power_mw,
                        },
                    );
                }
            }
        }
        map.insert(onu_id, st);
    }
    map
}

fn save_oem_state(sysroot: Option<&Path>, map: &BTreeMap<u64, PersistedOnuOemState>) {
    let path = resolve_in_sysroot(sysroot, OEM_STATE_REL_PATH);
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut w = JsonWriter::with_capacity(512);
    w.begin_obj();
    w.key_arr("onus");
    for (&onu_id, st) in map {
        w.begin_obj();
        w.kv_u64("onu_id", onu_id);
        match st.led_enabled {
            Some(v) => w.kv_bool("led_enabled", v),
            None => w.kv_null("led_enabled"),
        }
        w.kv_str("led_transport", &st.led_transport);
        w.key_arr("iptv");
        for b in st.iptv.values() {
            w.begin_obj();
            w.kv_u64("port", b.port);
            w.kv_bool("enabled", b.enabled);
            w.kv_u64("vlan_id", b.vlan_id);
            match b.multicast_vlan {
                Some(mv) => w.kv_u64("multicast_vlan", mv),
                None => w.kv_null("multicast_vlan"),
            }
            w.end_obj();
        }
        w.end_arr();
        w.key_arr("poe");
        for p in st.poe.values() {
            w.begin_obj();
            w.kv_u64("port", p.port);
            w.kv_bool("enabled", p.enabled);
            match p.max_power_mw {
                Some(mw) => w.kv_u64("max_power_mw", mw),
                None => w.kv_null("max_power_mw"),
            }
            w.end_obj();
        }
        w.end_arr();
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();
    let _ = write_file_atomic(&path, &w.into_string());
}

// ---------------------------------------------------------------------------
// Real Telemetry / MIB / Mesh Node Probing (Sysroot-testable, zero fake data)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct FttrOnuMeta {
    onu_id: u64,
    sn: String,
    model: String,
    al_mac: String,
    online: bool,
    uni_vlans: Vec<(u64, u64)>,
    raw_poe_ports: Vec<PoePortRecord>,
}

#[derive(Debug, Clone)]
struct MeshNodeMatch {
    al_mac: String,
    led_supported: bool,
    led_state: Option<bool>,
}

#[derive(Debug, Clone)]
struct PoePortRecord {
    port: u64,
    me_inst: u16,
    enabled: bool,
    detection_status: String,
    power_class: String,
    power_class_label: String,
    power_priority: u8,
    current_power_mw: Option<u64>,
    max_power_mw: Option<u64>,
}

fn fetch_fttr_status_raw(sysroot: Option<&Path>) -> Option<String> {
    if let Some(root) = sysroot {
        let raw = fs::read_to_string(root.join("tmp/zte_fttr_status.json")).ok()?;
        let t = raw.trim();
        return (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string());
    }
    let stdout = crate::backend::call_fttr_rpc("status", None, 2500).ok()?;
    let t = stdout.trim();
    (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string())
}

fn load_fttr_onus_meta(sysroot: Option<&Path>) -> Vec<FttrOnuMeta> {
    let Some(raw) = fetch_fttr_status_raw(sysroot) else {
        return Vec::new();
    };
    let Some(arr) = find_json_array_body(&raw, "onus") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for obj in split_json_array_objects(arr) {
        let onu_id = json_u64_strict(obj, "onu_id").unwrap_or(0);
        let sn = json_str_strict(obj, "sn").unwrap_or_default();
        let model = json_str_strict(obj, "model").unwrap_or_default();
        let al_mac = json_str_strict(obj, "al_mac")
            .or_else(|| json_str_strict(obj, "mac"))
            .unwrap_or_default();
        let online = extract_json_bool_flex(obj, "online").unwrap_or(false);

        let mut uni_vlans = Vec::new();
        if let Some(u_arr) = find_json_array_body(obj, "unis") {
            for (idx, u) in split_json_array_objects(u_arr).into_iter().enumerate() {
                let port = json_u64_strict(u, "port").unwrap_or((idx + 1) as u64);
                let vlan_id = json_u64_strict(u, "vlan_id").unwrap_or(0);
                uni_vlans.push((port, vlan_id));
            }
        }

        let mut raw_poe_ports = Vec::new();
        if let Some(p_arr) = find_json_array_body(obj, "poe_ports") {
            for (idx, p) in split_json_array_objects(p_arr).into_iter().enumerate() {
                let port = json_u64_strict(p, "port").unwrap_or((idx + 1) as u64);
                let me_inst = json_u64_or_hex(p, "me_inst")
                    .map(|v| v as u16)
                    .unwrap_or(0x0100u16.saturating_add(port as u16));
                let enabled = extract_json_bool_flex(p, "enabled").unwrap_or(false);
                let detection_status = json_str_strict(p, "detection_status")
                    .unwrap_or_else(|| if enabled { "delivering_power" } else { "disabled" }.to_string());
                let power_class = json_str_strict(p, "power_class").unwrap_or_else(|| "Class 0".to_string());
                let power_class_label = json_str_strict(p, "power_class_label")
                    .unwrap_or_else(|| power_class.clone());
                let power_priority = json_u64_strict(p, "power_priority").unwrap_or(3) as u8;
                let current_power_mw = json_u64_strict(p, "current_power_mw");
                let max_power_mw = json_u64_strict(p, "max_power_mw");
                raw_poe_ports.push(PoePortRecord {
                    port,
                    me_inst,
                    enabled,
                    detection_status,
                    power_class,
                    power_class_label,
                    power_priority,
                    current_power_mw,
                    max_power_mw,
                });
            }
        }

        out.push(FttrOnuMeta {
            onu_id,
            sn,
            model,
            al_mac,
            online,
            uni_vlans,
            raw_poe_ports,
        });
    }
    out
}

fn fetch_onu_mib_raw(sysroot: Option<&Path>, onu_id: u64) -> Option<String> {
    let live = is_live_openwrt_sysroot(sysroot);
    if live {
        let mut arg_w = JsonWriter::with_capacity(32);
        arg_w.begin_obj();
        arg_w.kv_u64("onu_id", onu_id);
        arg_w.end_obj();
        let arg_json = arg_w.into_string();
        if let Ok(stdout) = crate::backend::call_fttr_rpc("mib_dump", Some(&arg_json), 4000) {
            let trimmed = stdout.trim();
            if trimmed.starts_with('{')
                && trimmed.ends_with('}')
                && extract_json_bool_flex(trimmed, "ok") != Some(false)
                && (find_json_array_body(trimmed, "entries").is_some()
                    || find_json_array_body(trimmed, "mib").is_some())
            {
                return Some(trimmed.to_string());
            }
        }
    }
    let mib_file = resolve_in_sysroot(sysroot, &format!("/tmp/fttr-mib-onu{onu_id}.json"));
    let raw = fs::read_to_string(&mib_file).ok()?;
    let trimmed = raw.trim();
    (trimmed.starts_with('{') && trimmed.ends_with('}')).then(|| trimmed.to_string())
}

struct MibOemCapabilities {
    mib_present: bool,
    poe_ports: Vec<PoePortRecord>,
    has_vendor_led_me: bool,
    vendor_led_inst: Option<u16>,
}

fn inspect_onu_mib_capabilities(
    sysroot: Option<&Path>,
    onu_id: u64,
    onu_meta: Option<&FttrOnuMeta>,
    persisted: Option<&PersistedOnuOemState>,
) -> MibOemCapabilities {
    let mut poe_ports: Vec<PoePortRecord> = Vec::new();
    let mut has_vendor_led_me = false;
    let mut vendor_led_inst: Option<u16> = None;
    let mut mib_present = false;

    if let Some(raw_mib) = fetch_onu_mib_raw(sysroot, onu_id) {
        mib_present = true;
        let arr_body = find_json_array_body(&raw_mib, "entries")
            .or_else(|| find_json_array_body(&raw_mib, "mib"));
        if let Some(body) = arr_body {
            let mut poe_idx = 0u64;
            for entry in split_json_array_objects(body) {
                let me_class_id = json_u64_or_hex(entry, "me_class")
                    .or_else(|| json_u64_or_hex(entry, "class"))
                    .unwrap_or(0);
                let me_inst = json_u64_or_hex(entry, "me_inst")
                    .or_else(|| json_u64_or_hex(entry, "inst"))
                    .or_else(|| json_u64_or_hex(entry, "instance"))
                    .unwrap_or(0) as u16;
                if me_class_id == u64::from(me_class::POWER_OVER_ETHERNET_CONTROL) {
                    poe_idx += 1;
                    // Derive 1-based port index from low byte of PPTP UNI instance (`0x0101` -> 1)
                    // when in 1..=8, otherwise sequential discovery order.
                    let low_byte = u64::from(me_inst & 0x00FF);
                    let port = if (1..=8).contains(&low_byte) {
                        low_byte
                    } else {
                        poe_idx
                    };
                    let attr_mask = json_u64_or_hex(entry, "attr_mask")
                        .or_else(|| json_u64_or_hex(entry, "mask"))
                        .unwrap_or(0xFC00) as u16;
                    let hex_payload = json_str_strict(entry, "payload_hex")
                        .or_else(|| json_str_strict(entry, "attrs_hex"))
                        .or_else(|| json_str_strict(entry, "data_hex"))
                        .unwrap_or_default();
                    let decoded = if !hex_payload.is_empty() {
                        let bytes = decode_hex_bytes(&hex_payload);
                        parse_poe_me349_attrs(me_inst, attr_mask, &bytes)
                    } else {
                        parse_poe_me349_attrs(me_inst, 0, &[])
                    };
                    let enabled = extract_json_bool_flex(entry, "enabled")
                        .unwrap_or(decoded.operational_enabled);
                    let current_power_mw = json_u64_strict(entry, "current_power_mw")
                        .or_else(|| decoded.current_power_mw.map(u64::from));
                    let max_power_mw = json_u64_strict(entry, "max_power_mw")
                        .or_else(|| decoded.max_power_mw.map(u64::from));
                    let detection_status = json_str_strict(entry, "detection_status")
                        .unwrap_or_else(|| {
                            if hex_payload.is_empty() {
                                if enabled {
                                    PoeDetectionStatus::DeliveringPower.as_str().to_string()
                                } else {
                                    PoeDetectionStatus::Disabled.as_str().to_string()
                                }
                            } else {
                                decoded.detection_status.as_str().to_string()
                            }
                        });
                    let power_class_enum = if hex_payload.is_empty() {
                        PoePowerClass::Class0
                    } else {
                        decoded.power_class
                    };
                    poe_ports.push(PoePortRecord {
                        port,
                        me_inst,
                        enabled,
                        detection_status,
                        power_class: format!("{power_class_enum:?}"),
                        power_class_label: power_class_enum.label().to_string(),
                        power_priority: decoded.power_priority,
                        current_power_mw,
                        max_power_mw,
                    });
                } else if me_class_id == u64::from(me_class::ZTE_VENDOR_LED_CONTROL) {
                    has_vendor_led_me = true;
                    if vendor_led_inst.is_none() {
                        vendor_led_inst = Some(me_inst);
                    }
                }
            }
        }
    }

    // Merge daemon-reported `poe_ports` if MIB had none (e.g. daemon already polled ME 349).
    if poe_ports.is_empty() {
        if let Some(meta) = onu_meta {
            poe_ports = meta.raw_poe_ports.clone();
        }
    }

    // Overlay last-applied persisted PoE admin/ceiling settings onto discovered real PoE ports ONLY.
    if let Some(st) = persisted {
        for p in &mut poe_ports {
            if let Some(ov) = st.poe.get(&p.port) {
                p.enabled = ov.enabled;
                if !ov.enabled {
                    p.detection_status = "disabled".to_string();
                    if p.current_power_mw.is_some() {
                        p.current_power_mw = Some(0);
                    }
                }
                if let Some(mw) = ov.max_power_mw {
                    p.max_power_mw = Some(mw);
                }
            }
        }
    }

    poe_ports.sort_by_key(|p| p.port);

    MibOemCapabilities {
        mib_present,
        poe_ports,
        has_vendor_led_me,
        vendor_led_inst,
    }
}

fn fetch_zmesh_nodes_raw(sysroot: Option<&Path>) -> Option<String> {
    if let Ok(res) = zmesh_rpc_call(sysroot, "zmesh.nodes.list", None, 2000) {
        return Some(res);
    }
    let root = sysroot?;
    let raw = fs::read_to_string(root.join("tmp/zmesh_nodes.json")).ok()?;
    let t = raw.trim();
    (t.starts_with('{') && t.ends_with('}')).then(|| t.to_string())
}

fn resolve_mesh_node_for_onu(
    sysroot: Option<&Path>,
    onu_id: u64,
    explicit_al_mac: Option<&str>,
    onu_meta: Option<&FttrOnuMeta>,
    total_fttr_onus: usize,
) -> Option<MeshNodeMatch> {
    let raw_nodes = fetch_zmesh_nodes_raw(sysroot)?;
    let arr_body = find_json_array_body(&raw_nodes, "nodes")?;
    let node_objs = split_json_array_objects(arr_body);

    let parse_match = |obj: &str| -> Option<MeshNodeMatch> {
        let mac = json_str_strict(obj, "al_mac")
            .or_else(|| json_str_strict(obj, "mac"))
            .unwrap_or_default();
        if !is_valid_mac_colon(mac.trim()) {
            return None;
        }
        let led_cap = find_json_object_raw(obj, "capabilities")
            .and_then(|c| extract_json_bool_flex(c, "led"))
            .unwrap_or(false);
        let led_state = extract_json_bool_flex(obj, "led_on")
            .or_else(|| extract_json_bool_flex(obj, "led_enabled"))
            .or_else(|| {
                json_str_strict(obj, "led_state").and_then(|s| match s.to_ascii_lowercase().as_str() {
                    "on" | "1" | "true" => Some(true),
                    "off" | "0" | "false" => Some(false),
                    _ => None,
                })
            });
        Some(MeshNodeMatch {
            al_mac: norm_mac(&mac),
            led_supported: led_cap,
            led_state,
        })
    };

    // 1. Explicit al_mac match
    if let Some(req_mac) = explicit_al_mac.filter(|s| !s.is_empty()) {
        let target = norm_mac(req_mac);
        for obj in &node_objs {
            if let Some(m) = parse_match(obj) {
                if m.al_mac == target {
                    return Some(m);
                }
            }
        }
    }

    // 2. Direct onu_id field on node
    for obj in &node_objs {
        if json_u64_strict(obj, "onu_id") == Some(onu_id) {
            if let Some(m) = parse_match(obj) {
                return Some(m);
            }
        }
    }

    // 3. Match via ONU metadata SN or AL MAC
    if let Some(meta) = onu_meta {
        let meta_sn = norm_sn(&meta.sn);
        let meta_mac = norm_mac(&meta.al_mac);
        for obj in &node_objs {
            let n_mac = norm_mac(
                &json_str_strict(obj, "al_mac")
                    .or_else(|| json_str_strict(obj, "mac"))
                    .unwrap_or_default(),
            );
            let n_sn = norm_sn(
                &json_str_strict(obj, "gpon_sn")
                    .or_else(|| json_str_strict(obj, "serial_number"))
                    .or_else(|| json_str_strict(obj, "sn"))
                    .unwrap_or_default(),
            );
            let sn_hit = !meta_sn.is_empty()
                && !n_sn.is_empty()
                && (n_sn == meta_sn || n_sn.ends_with(&meta_sn) || meta_sn.ends_with(&n_sn));
            let mac_hit = !meta_mac.is_empty() && n_mac == meta_mac;
            if sn_hit || mac_hit {
                if let Some(m) = parse_match(obj) {
                    return Some(m);
                }
            }
        }
    }

    // 4. Unambiguous single FTTR node <-> single FTTR ONU fallback
    if total_fttr_onus == 1 {
        let fttr_nodes: Vec<MeshNodeMatch> = node_objs
            .iter()
            .filter(|obj| {
                let bh = json_str_strict(obj, "backhaul_type").unwrap_or_default();
                let proto = json_str_strict(obj, "proto_id").unwrap_or_default();
                let port = json_str_strict(obj, "backhaul_port").unwrap_or_default();
                bh.eq_ignore_ascii_case("fttr")
                    || proto.eq_ignore_ascii_case("zte_oem")
                    || port.to_ascii_lowercase().starts_with("fttr")
            })
            .filter_map(|obj| parse_match(obj))
            .collect();
        if fttr_nodes.len() == 1 {
            return fttr_nodes.into_iter().next();
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Transport dispatchers (ubus zte.fttr + zmesh JSON-RPC, sysroot-testable)
// ---------------------------------------------------------------------------

enum FttrUbusOutcome {
    Ok(String),
    Rejected(String),
    TransportError(String),
}

fn dispatch_fttr_ubus_action(sysroot: Option<&Path>, ubus_payload: &str) -> FttrUbusOutcome {
    let live = is_live_openwrt_sysroot(sysroot);
    if live {
        match crate::backend::call_fttr_rpc("action", Some(ubus_payload), 10_000) {
            Ok(stdout) => {
                let trimmed = stdout.trim();
                if trimmed.starts_with('{') && trimmed.ends_with('}') {
                    if extract_json_bool_flex(trimmed, "ok") == Some(false) {
                        let err = json_str_strict(trimmed, "error")
                            .unwrap_or_else(|| format!("zte.fttr rejected action: {trimmed}"));
                        return FttrUbusOutcome::Rejected(err);
                    }
                    FttrUbusOutcome::Ok(trimmed.to_string())
                } else {
                    FttrUbusOutcome::Ok(r#"{"ok":true}"#.to_string())
                }
            }
            Err(e) => FttrUbusOutcome::TransportError(e.message().to_string()),
        }
    } else if let Some(root) = sysroot {
        let tmp_dir = root.join("tmp");
        let _ = fs::create_dir_all(&tmp_dir);
        let _ = write_file_atomic(&tmp_dir.join("zte_fttr_last_action.json"), ubus_payload);
        // Append to action log so batch tests can inspect every dispatched ubus payload in order.
        let log_path = tmp_dir.join("zte_fttr_actions.log");
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{ubus_payload}");
        }
        let mock_resp_path = tmp_dir.join("zte_fttr_action_resp.json");
        if let Ok(mock_raw) = fs::read_to_string(&mock_resp_path) {
            let m = mock_raw.trim();
            if m.starts_with('{') && m.ends_with('}') {
                if extract_json_bool_flex(m, "ok") == Some(false) {
                    let err = json_str_strict(m, "error")
                        .unwrap_or_else(|| "zte.fttr action rejected".to_string());
                    return FttrUbusOutcome::Rejected(err);
                }
                return FttrUbusOutcome::Ok(m.to_string());
            }
        }
        FttrUbusOutcome::Ok(r#"{"ok":true,"code":0,"mock":true}"#.to_string())
    } else {
        FttrUbusOutcome::Ok(r#"{"ok":true,"code":0,"mock":true}"#.to_string())
    }
}

fn dispatch_zmesh_node_action_with_creds(
    sysroot: Option<&Path>,
    al_mac: &str,
    action: &str,
    preloaded_ws_creds: Option<&PrimaryWifiCreds>,
) -> Result<String, String> {
    let owned_ws_creds = if action == "wireless_sync" && preloaded_ws_creds.is_none() {
        prepare_creds_for_wireless_sync(sysroot, is_live_openwrt_sysroot(sysroot))?
    } else {
        None
    };
    let effective_ws_creds = preloaded_ws_creds.or(owned_ws_creds.as_ref());

    let mut pw = JsonWriter::with_capacity(256);
    pw.begin_obj();
    pw.kv_str("al_mac", al_mac);
    pw.kv_str("action", action);
    if action == "wireless_sync" {
        if let Some(c) = effective_ws_creds {
            append_primary_creds_to_json(&mut pw, c);
        }
    }
    pw.end_obj();
    let payload = pw.into_string();

    let sock_path = resolve_in_sysroot(sysroot, ZMESH_SOCK_PATH);
    if sock_path.exists() || is_live_openwrt_sysroot(sysroot) {
        let res = zmesh_rpc_call(sysroot, "zmesh.node.action", Some(&payload), 5000)?;
        if crate::http::extract_json_bool(&res, "ok") == Some(false) {
            let err = crate::http::extract_json_string(&res, "error")
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "zmesh.node.action rejected".to_string());
            return Err(err);
        }
        return Ok(res);
    }

    // Sysroot fixture mode (no live UDS listener running): record exact JSON-RPC payload for test verification.
    if let Some(root) = sysroot {
        let tmp_dir = root.join("tmp");
        let _ = fs::create_dir_all(&tmp_dir);
        let _ = write_file_atomic(&tmp_dir.join("zte_fttr_last_mesh_action.json"), &payload);
        let log_path = tmp_dir.join("zte_fttr_mesh_actions.log");
        if let Ok(mut f) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{payload}");
        }
    }
    Ok(format!(
        r#"{{"ok":true,"al_mac":"{al_mac}","action":"{action}","mock":true}}"#
    ))
}

fn dispatch_zmesh_node_action(
    sysroot: Option<&Path>,
    al_mac: &str,
    action: &str,
) -> Result<String, String> {
    dispatch_zmesh_node_action_with_creds(sysroot, al_mac, action, None)
}

// ---------------------------------------------------------------------------
// Core Operations (reused by both single-ONU endpoints and batch_action)
// ---------------------------------------------------------------------------

struct OpOutcome {
    onu_id: u64,
    ok: bool,
    supported: bool,
    applied: bool,
    transport: String,
    reason: String,
    ubus_payload: Option<String>,
    ubus_result: Option<String>,
    poe_port: Option<PoePortRecord>,
    ext_vlan_rule_count: Option<usize>,
    multicast_vlan_note: Option<String>,
}

fn execute_led_control(
    sysroot: Option<&Path>,
    onu_id: u64,
    enabled: bool,
    explicit_al_mac: Option<&str>,
) -> OpOutcome {
    let onus = load_fttr_onus_meta(sysroot);
    let onu_meta = onus.iter().find(|o| o.onu_id == onu_id);
    let state_map = load_oem_state(sysroot);
    let persisted = state_map.get(&onu_id);

    // 1. Prefer EasyMesh 1905.1 / ZTE OEM 0x0B when node advertises `capabilities.led == true`
    if let Some(mesh_node) =
        resolve_mesh_node_for_onu(sysroot, onu_id, explicit_al_mac, onu_meta, onus.len())
    {
        if mesh_node.led_supported {
            let rpc_act = if enabled { "led_on" } else { "led_off" };
            match dispatch_zmesh_node_action(sysroot, &mesh_node.al_mac, rpc_act) {
                Ok(rpc_res) => {
                    let mut next_state = state_map;
                    let entry = next_state.entry(onu_id).or_default();
                    entry.led_enabled = Some(enabled);
                    entry.led_transport = "easymesh_1905".to_string();
                    save_oem_state(sysroot, &next_state);
                    return OpOutcome {
                        onu_id,
                        ok: true,
                        supported: true,
                        applied: true,
                        transport: "easymesh_1905".to_string(),
                        reason: String::new(),
                        ubus_payload: None,
                        ubus_result: Some(rpc_res),
                        poe_port: None,
                        ext_vlan_rule_count: None,
                        multicast_vlan_note: None,
                    };
                }
                Err(err) => {
                    return OpOutcome {
                        onu_id,
                        ok: false,
                        supported: true,
                        applied: false,
                        transport: "easymesh_1905".to_string(),
                        reason: format!("EasyMesh 1905.1 LED 指令下发失败: {err}"),
                        ubus_payload: None,
                        ubus_result: None,
                        poe_port: None,
                        ext_vlan_rule_count: None,
                        multicast_vlan_note: None,
                    };
                }
            }
        }
    }

    // 2. Fallback: OMCI Vendor LED ME (only if discovered in ONU's MIB dump)
    let mib_cap = inspect_onu_mib_capabilities(sysroot, onu_id, onu_meta, persisted);
    if mib_cap.has_vendor_led_me {
        let mut pw = JsonWriter::with_capacity(128);
        pw.begin_obj();
        pw.kv_str("cmd", "led_control");
        pw.kv_u64("onu_id", onu_id);
        pw.kv_bool("enabled", enabled);
        pw.kv_u64("me_class", u64::from(me_class::ZTE_VENDOR_LED_CONTROL));
        if let Some(inst) = mib_cap.vendor_led_inst {
            pw.kv_u64("me_inst", u64::from(inst));
        }
        pw.end_obj();
        let payload = pw.into_string();
        return match dispatch_fttr_ubus_action(sysroot, &payload) {
            FttrUbusOutcome::Ok(res) => {
                let mut next_state = state_map;
                let entry = next_state.entry(onu_id).or_default();
                entry.led_enabled = Some(enabled);
                entry.led_transport = "omci_vendor".to_string();
                save_oem_state(sysroot, &next_state);
                OpOutcome {
                    onu_id,
                    ok: true,
                    supported: true,
                    applied: true,
                    transport: "omci_vendor".to_string(),
                    reason: String::new(),
                    ubus_payload: Some(payload),
                    ubus_result: Some(res),
                    poe_port: None,
                    ext_vlan_rule_count: None,
                    multicast_vlan_note: None,
                }
            }
            FttrUbusOutcome::Rejected(err) => OpOutcome {
                onu_id,
                ok: false,
                supported: false,
                applied: false,
                transport: "omci_vendor".to_string(),
                reason: format!("底层 FTTR 守护进程拒绝 OMCI LED 控制: {err}"),
                ubus_payload: Some(payload),
                ubus_result: None,
                poe_port: None,
                ext_vlan_rule_count: None,
                multicast_vlan_note: None,
            },
            FttrUbusOutcome::TransportError(err) => OpOutcome {
                onu_id,
                ok: false,
                supported: true,
                applied: false,
                transport: "omci_vendor".to_string(),
                reason: err,
                ubus_payload: Some(payload),
                ubus_result: None,
                poe_port: None,
                ext_vlan_rule_count: None,
                multicast_vlan_note: None,
            },
        };
    }

    // 3. Honest unsupported outcome — never fake success!
    OpOutcome {
        onu_id,
        ok: false,
        supported: false,
        applied: false,
        transport: "none".to_string(),
        reason: "该从光猫未关联支持指示灯控制的 EasyMesh 节点，且 OMCI MIB 中未暴露 LED 控制管理实体 (ME 65322)".to_string(),
        ubus_payload: None,
        ubus_result: None,
        poe_port: None,
        ext_vlan_rule_count: None,
        multicast_vlan_note: None,
    }
}

fn execute_poe_control(
    sysroot: Option<&Path>,
    onu_id: u64,
    port: u64,
    enabled: bool,
    max_power_mw: Option<u64>,
) -> OpOutcome {
    let onus = load_fttr_onus_meta(sysroot);
    let onu_meta = onus.iter().find(|o| o.onu_id == onu_id);
    let state_map = load_oem_state(sysroot);
    let persisted = state_map.get(&onu_id);
    let mib_cap = inspect_onu_mib_capabilities(sysroot, onu_id, onu_meta, persisted);

    if mib_cap.poe_ports.is_empty() {
        return OpOutcome {
            onu_id,
            ok: false,
            supported: false,
            applied: false,
            transport: "omci_me349".to_string(),
            reason: "该从光猫 OMCI MIB 未暴露 ITU-T G.988 ME 349 (Power over Ethernet Control)，判定为非 PoE 硬件从猫，不支持端口供电控制".to_string(),
            ubus_payload: None,
            ubus_result: None,
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        };
    }

    let Some(mut port_rec) = mib_cap
        .poe_ports
        .iter()
        .find(|p| p.port == port)
        .cloned()
    else {
        return OpOutcome {
            onu_id,
            ok: false,
            supported: false,
            applied: false,
            transport: "omci_me349".to_string(),
            reason: format!(
                "该从光猫 LAN{port} 未暴露 ME 349 (Power over Ethernet Control) 实体，仅支持 PoE 的端口为: {}",
                mib_cap
                    .poe_ports
                    .iter()
                    .map(|p| format!("LAN{}", p.port))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            ubus_payload: None,
            ubus_result: None,
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        };
    };

    let mut pw = JsonWriter::with_capacity(192);
    pw.begin_obj();
    pw.kv_str("cmd", "poe_control");
    pw.kv_u64("onu_id", onu_id);
    pw.kv_u64("port", port);
    pw.kv_u64("me_class", u64::from(me_class::POWER_OVER_ETHERNET_CONTROL));
    pw.kv_u64("me_inst", u64::from(port_rec.me_inst));
    pw.kv_bool("enabled", enabled);
    if let Some(mw) = max_power_mw {
        pw.kv_u64("max_power_mw", mw);
    }
    pw.end_obj();
    let payload = pw.into_string();

    match dispatch_fttr_ubus_action(sysroot, &payload) {
        FttrUbusOutcome::Ok(res) => {
            port_rec.enabled = enabled;
            if !enabled {
                port_rec.detection_status = "disabled".to_string();
                if port_rec.current_power_mw.is_some() {
                    port_rec.current_power_mw = Some(0);
                }
            } else if port_rec.detection_status == "disabled" {
                port_rec.detection_status = "searching".to_string();
            }
            if let Some(mw) = max_power_mw {
                port_rec.max_power_mw = Some(mw);
            }

            let mut next_state = state_map;
            let entry = next_state.entry(onu_id).or_default();
            entry.poe.insert(
                port,
                PersistedPoePort {
                    port,
                    enabled,
                    max_power_mw: max_power_mw.or(port_rec.max_power_mw),
                },
            );
            save_oem_state(sysroot, &next_state);

            OpOutcome {
                onu_id,
                ok: true,
                supported: true,
                applied: true,
                transport: "omci_me349".to_string(),
                reason: String::new(),
                ubus_payload: Some(payload),
                ubus_result: Some(res),
                poe_port: Some(port_rec),
                ext_vlan_rule_count: None,
                multicast_vlan_note: None,
            }
        }
        FttrUbusOutcome::Rejected(err) => OpOutcome {
            onu_id,
            ok: false,
            supported: false,
            applied: false,
            transport: "omci_me349".to_string(),
            reason: format!("底层 FTTR 守护进程不支持或拒绝 PoE 控制: {err}"),
            ubus_payload: Some(payload),
            ubus_result: None,
            poe_port: Some(port_rec),
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        },
        FttrUbusOutcome::TransportError(err) => OpOutcome {
            onu_id,
            ok: false,
            supported: true,
            applied: false,
            transport: "omci_me349".to_string(),
            reason: err,
            ubus_payload: Some(payload),
            ubus_result: None,
            poe_port: Some(port_rec),
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        },
    }
}

fn execute_iptv_bind(
    sysroot: Option<&Path>,
    onu_id: u64,
    port: u64,
    enabled: bool,
    vlan_id: u64,
    multicast_vlan: Option<u64>,
) -> OpOutcome {
    // Validate & construct exact ITU-T G.988 OMCI ME 171 / ME 84 rules via zwrt-olt.
    let mut rule_count = 0usize;
    let mut multicast_note: Option<String> = None;
    if enabled {
        let rules = build_iptv_ext_vlan_rules(
            vlan_id as u16,
            4,
            multicast_vlan.map(|v| v as u16),
        );
        rule_count = rules.len();
        let mut vids = vec![vlan_id as u16];
        if let Some(mv) = multicast_vlan {
            if mv != vlan_id {
                vids.push(mv as u16);
                multicast_note = Some(format!(
                    "已下发 IPTV VLAN {vlan_id} 至 UNI 端口 (ME 84/ME 11)；独立组播 VLAN {mv} 规则已生成 ({rule_count} 条 ME 171 规则模板)"
                ));
            }
        }
        if let Err(e) = build_vlan_tagging_filter_payload(&vids) {
            return OpOutcome {
                onu_id,
                ok: false,
                supported: true,
                applied: false,
                transport: "omci_uni_vlan".to_string(),
                reason: format!("IPTV VLAN OMCI 编码校验失败: {e}"),
                ubus_payload: None,
                ubus_result: None,
                poe_port: None,
                ext_vlan_rule_count: None,
                multicast_vlan_note: None,
            };
        }
    }

    // Reuse real UNI/VLAN provisioning (`uni_config` on `zte.fttr`: vlan_id=V binds ME 84; vlan_id=0 unbinds).
    let effective_vlan = if enabled { vlan_id } else { 0 };
    let mut pw = JsonWriter::with_capacity(160);
    pw.begin_obj();
    pw.kv_str("cmd", "uni_config");
    pw.kv_u64("onu_id", onu_id);
    pw.kv_u64("port", port);
    pw.kv_u64("vlan_id", effective_vlan);
    pw.end_obj();
    let payload = pw.into_string();

    match dispatch_fttr_ubus_action(sysroot, &payload) {
        FttrUbusOutcome::Ok(res) => {
            let mut state_map = load_oem_state(sysroot);
            let entry = state_map.entry(onu_id).or_default();
            if enabled {
                entry.iptv.insert(
                    port,
                    PersistedIptvBind {
                        port,
                        enabled: true,
                        vlan_id,
                        multicast_vlan,
                    },
                );
            } else {
                entry.iptv.remove(&port);
            }
            save_oem_state(sysroot, &state_map);

            OpOutcome {
                onu_id,
                ok: true,
                supported: true,
                applied: true,
                transport: "omci_uni_vlan".to_string(),
                reason: String::new(),
                ubus_payload: Some(payload),
                ubus_result: Some(res),
                poe_port: None,
                ext_vlan_rule_count: Some(rule_count),
                multicast_vlan_note: multicast_note,
            }
        }
        FttrUbusOutcome::Rejected(err) | FttrUbusOutcome::TransportError(err) => OpOutcome {
            onu_id,
            ok: false,
            supported: true,
            applied: false,
            transport: "omci_uni_vlan".to_string(),
            reason: err,
            ubus_payload: Some(payload),
            ubus_result: None,
            poe_port: None,
            ext_vlan_rule_count: Some(rule_count),
            multicast_vlan_note: multicast_note,
        },
    }
}

fn execute_batch_reboot(sysroot: Option<&Path>, onu_id: u64) -> OpOutcome {
    let mut pw = JsonWriter::with_capacity(64);
    pw.begin_obj();
    pw.kv_str("cmd", "omci_reboot");
    pw.kv_u64("onu_id", onu_id);
    pw.end_obj();
    let payload = pw.into_string();

    match dispatch_fttr_ubus_action(sysroot, &payload) {
        FttrUbusOutcome::Ok(res) => OpOutcome {
            onu_id,
            ok: true,
            supported: true,
            applied: true,
            transport: "omci_me256".to_string(),
            reason: String::new(),
            ubus_payload: Some(payload),
            ubus_result: Some(res),
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        },
        FttrUbusOutcome::Rejected(err) | FttrUbusOutcome::TransportError(err) => OpOutcome {
            onu_id,
            ok: false,
            supported: true,
            applied: false,
            transport: "omci_me256".to_string(),
            reason: err,
            ubus_payload: Some(payload),
            ubus_result: None,
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        },
    }
}

fn execute_batch_wireless_sync(
    sysroot: Option<&Path>,
    onu_id: u64,
    preloaded_ws_creds: Option<&PrimaryWifiCreds>,
) -> OpOutcome {
    let onus = load_fttr_onus_meta(sysroot);
    let onu_meta = onus.iter().find(|o| o.onu_id == onu_id);
    let Some(mesh_node) = resolve_mesh_node_for_onu(sysroot, onu_id, None, onu_meta, onus.len())
    else {
        return OpOutcome {
            onu_id,
            ok: false,
            supported: false,
            applied: false,
            transport: "none".to_string(),
            reason: "未匹配到该从光猫关联的 EasyMesh 1905.1 节点，无法下发无线配置同步".to_string(),
            ubus_payload: None,
            ubus_result: None,
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        };
    };

    match dispatch_zmesh_node_action_with_creds(
        sysroot,
        &mesh_node.al_mac,
        "wireless_sync",
        preloaded_ws_creds,
    ) {
        Ok(res) => OpOutcome {
            onu_id,
            ok: true,
            supported: true,
            applied: true,
            transport: "easymesh_1905".to_string(),
            reason: String::new(),
            ubus_payload: None,
            ubus_result: Some(res),
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        },
        Err(err) => OpOutcome {
            onu_id,
            ok: false,
            supported: true,
            applied: false,
            transport: "easymesh_1905".to_string(),
            reason: format!("无线同步指令下发失败: {err}"),
            ubus_payload: None,
            ubus_result: None,
            poe_port: None,
            ext_vlan_rule_count: None,
            multicast_vlan_note: None,
        },
    }
}

// ---------------------------------------------------------------------------
// JSON Writers
// ---------------------------------------------------------------------------

fn write_poe_port_json(w: &mut JsonWriter, p: &PoePortRecord) {
    w.begin_obj();
    w.kv_u64("port", p.port);
    w.kv_u64("me_inst", u64::from(p.me_inst));
    w.kv_bool("supported", true);
    w.kv_bool("enabled", p.enabled);
    w.kv_str("detection_status", &p.detection_status);
    w.kv_str("power_class", &p.power_class);
    w.kv_str("power_class_label", &p.power_class_label);
    w.kv_u64("power_priority", u64::from(p.power_priority));
    match p.current_power_mw {
        Some(mw) => {
            w.kv_u64("current_power_mw", mw);
            w.kv_f64("current_power_w", (mw as f64) / 1000.0, 2);
        }
        None => {
            w.kv_null("current_power_mw");
            w.kv_null("current_power_w");
        }
    }
    match p.max_power_mw {
        Some(mw) => {
            w.kv_u64("max_power_mw", mw);
            w.kv_f64("max_power_w", (mw as f64) / 1000.0, 1);
        }
        None => {
            w.kv_null("max_power_mw");
            w.kv_null("max_power_w");
        }
    }
    w.end_obj();
}

fn build_oem_receipt(
    board: &BoardCapabilities,
    live: bool,
    supported: bool,
    applied: bool,
    health: HealthStatus,
    summary: String,
) -> Receipt5D {
    Receipt5D {
        config_saved: supported && applied,
        runtime_applied: supported && applied,
        hw_programmed: if !supported {
            HwProgrammed::NotApplicable
        } else if !applied {
            HwProgrammed::False
        } else if live {
            HwProgrammed::True
        } else {
            HwProgrammed::Unknown
        },
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: if !supported {
            ExecutionStage::Observed
        } else if applied && live {
            ExecutionStage::Proven
        } else if applied {
            ExecutionStage::Accepted
        } else {
            ExecutionStage::Requested
        },
        health,
        evidence: EvidenceLevel::Direct,
        freshness: Freshness::Fresh,
        support: if supported {
            board.fttr_uni56
        } else {
            SupportLevel::Unsupported
        },
        sampled_mono_ms: now_mono_ms(),
        ttl_ms: 2000,
        summary,
    }
}

// ---------------------------------------------------------------------------
// Public HTTP Handlers
// ---------------------------------------------------------------------------

/// `GET /api/wireless/fttr/oem?onu_id=<N>`: unified honest OEM capability & telemetry readout
/// (LED control capability, ME 349 PoE status/watts, and IPTV port bindings).
pub fn handle_fttr_oem_status_get(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if board.fttr_matrix.support_tier == FttrSupportTier::Unsupported {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            &board.fttr_matrix.user_facing_note,
            request_id,
            "fttr_unsupported_on_board",
        );
    }

    let onu_id: u64 = match req.query_param("onu_id") {
        None => 0,
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "onu_id query param must be an integer in 0..=63",
                    request_id,
                );
            }
            match raw.parse::<u64>() {
                Ok(v) if v <= MAX_ONU_ID => v,
                _ => {
                    return HttpResponse::error_json(
                        400,
                        "VALIDATION_ERROR",
                        "onu_id query param must be in range 0..=63",
                        request_id,
                    );
                }
            }
        }
    };

    let onus = load_fttr_onus_meta(sysroot);
    let onu_meta = onus.iter().find(|o| o.onu_id == onu_id);
    let state_map = load_oem_state(sysroot);
    let persisted = state_map.get(&onu_id);
    let mib_cap = inspect_onu_mib_capabilities(sysroot, onu_id, onu_meta, persisted);
    let mesh_node = resolve_mesh_node_for_onu(sysroot, onu_id, None, onu_meta, onus.len());

    // LED capability & state
    let (led_supported, led_transport, led_enabled, led_al_mac, led_reason) =
        if let Some(ref mn) = mesh_node {
            if mn.led_supported {
                let en = persisted.and_then(|s| s.led_enabled).or(mn.led_state);
                (true, "easymesh_1905", en, mn.al_mac.as_str(), "")
            } else if mib_cap.has_vendor_led_me {
                (
                    true,
                    "omci_vendor",
                    persisted.and_then(|s| s.led_enabled),
                    mn.al_mac.as_str(),
                    "",
                )
            } else {
                (
                    false,
                    "none",
                    None,
                    mn.al_mac.as_str(),
                    "关联的 EasyMesh 节点未声明指示灯控制能力，且 OMCI MIB 无 LED 控制 ME",
                )
            }
        } else if mib_cap.has_vendor_led_me {
            (
                true,
                "omci_vendor",
                persisted.and_then(|s| s.led_enabled),
                "",
                "",
            )
        } else {
            (
                false,
                "none",
                None,
                "",
                "未关联支持指示灯控制的 EasyMesh 节点，且 OMCI MIB 中未暴露 LED 控制管理实体",
            )
        };

    // PoE capability & total watts
    let poe_supported = !mib_cap.poe_ports.is_empty();
    let poe_reason = if poe_supported {
        ""
    } else if mib_cap.mib_present {
        "该从光猫 OMCI MIB 未暴露 ME 349 (Power over Ethernet Control)，判定为非 PoE 硬件从猫"
    } else {
        "尚未采集到该从光猫的 ME 349 (PoE Control) 能力（非 PoE 从猫或尚未完成 MIB Upload）"
    };
    let mut total_power_mw: Option<u64> = None;
    for p in &mib_cap.poe_ports {
        if let Some(mw) = p.current_power_mw {
            total_power_mw = Some(total_power_mw.unwrap_or(0).saturating_add(mw));
        }
    }

    // IPTV port bindings (combine persisted IPTV bindings + live UNI VLANs)
    let mut iptv_bindings: BTreeMap<u64, PersistedIptvBind> = BTreeMap::new();
    if let Some(meta) = onu_meta {
        for &(port, vid) in &meta.uni_vlans {
            if vid > 0 {
                iptv_bindings.insert(
                    port,
                    PersistedIptvBind {
                        port,
                        enabled: true,
                        vlan_id: vid,
                        multicast_vlan: None,
                    },
                );
            }
        }
    }
    if let Some(st) = persisted {
        for (&port, b) in &st.iptv {
            if b.enabled {
                iptv_bindings.insert(port, b.clone());
            } else {
                iptv_bindings.remove(&port);
            }
        }
    }

    let receipt = Receipt5D {
        config_saved: true,
        runtime_applied: true,
        hw_programmed: HwProgrammed::NotApplicable,
        evidence_verified: EvidenceLevel::Direct,
        rollback_ready: true,
        stage: ExecutionStage::Observed,
        health: HealthStatus::Healthy,
        evidence: EvidenceLevel::Direct,
        freshness: if mib_cap.mib_present || onu_meta.is_some() {
            Freshness::Fresh
        } else {
            Freshness::Missing
        },
        support: board.fttr_uni56,
        sampled_mono_ms: now_mono_ms(),
        ttl_ms: 4000,
        summary: format!(
            "FTTR ONU #{onu_id} OEM capabilities (led={led_supported}, poe={poe_supported}, iptv_bindings={})",
            iptv_bindings.len()
        ),
    };

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_bool("ok", true);
    w.kv_str("board_id", &board.board_id);
    w.kv_u64("onu_id", onu_id);
    if let Some(meta) = onu_meta {
        w.kv_str("sn", &meta.sn);
        w.kv_str("model", &meta.model);
        w.kv_bool("online", meta.online);
    }

    w.key_obj("led");
    w.kv_bool("supported", led_supported);
    w.kv_bool("unsupported", !led_supported);
    w.kv_str("transport", led_transport);
    match led_enabled {
        Some(v) => w.kv_bool("enabled", v),
        None => w.kv_null("enabled"),
    }
    w.kv_str("al_mac", led_al_mac);
    w.kv_str("reason", led_reason);
    w.end_obj();

    w.key_obj("poe");
    w.kv_bool("supported", poe_supported);
    w.kv_bool("unsupported", !poe_supported);
    w.kv_u64("me_class", u64::from(me_class::POWER_OVER_ETHERNET_CONTROL));
    w.kv_str("reason", poe_reason);
    match total_power_mw {
        Some(mw) => {
            w.kv_u64("total_power_mw", mw);
            w.kv_f64("total_power_w", (mw as f64) / 1000.0, 2);
        }
        None => {
            w.kv_null("total_power_mw");
            w.kv_null("total_power_w");
        }
    }
    w.key_arr("ports");
    for p in &mib_cap.poe_ports {
        write_poe_port_json(&mut w, p);
    }
    w.end_arr();
    w.end_obj();

    w.key_obj("iptv");
    w.kv_bool("supported", true);
    w.key_arr("bindings");
    for b in iptv_bindings.values() {
        w.begin_obj();
        w.kv_u64("port", b.port);
        w.kv_bool("enabled", b.enabled);
        w.kv_u64("vlan_id", b.vlan_id);
        match b.multicast_vlan {
            Some(mv) => w.kv_u64("multicast_vlan", mv),
            None => w.kv_null("multicast_vlan"),
        }
        w.end_obj();
    }
    w.end_arr();
    w.end_obj();

    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

/// Dedicated `POST /api/wireless/fttr/batch` endpoint delegating to `batch_action`.
pub fn handle_fttr_batch_post(
    req: &HttpRequest,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if board.fttr_matrix.support_tier == FttrSupportTier::Unsupported {
        return HttpResponse::error_json_reason(
            409,
            "BOARD_CAPABILITY_UNSUPPORTED",
            &board.fttr_matrix.user_facing_note,
            request_id,
            "fttr_unsupported_on_board",
        );
    }
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "request body must be valid UTF-8 JSON",
            request_id,
        );
    };
    let body = body_str.trim();
    if !body.starts_with('{') || !body.ends_with('}') {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "request body must be a JSON object",
            request_id,
        );
    }
    handle_batch_action(body, sysroot, board, request_id)
}

/// Dispatch OEM FTTR actions invoked via `POST /api/wireless/fttr/onu`:
/// `led_control`, `poe_control`, `poe_status`, `iptv_bind`, `batch_action`.
pub fn handle_fttr_oem_action(
    action: &str,
    body: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    if action == "batch_action" {
        return handle_batch_action(body, sysroot, board, request_id);
    }

    let Some(onu_id) = json_u64_strict(body, "onu_id") else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "onu_id is required and must be an integer in 0..=63",
            request_id,
        );
    };
    if onu_id > MAX_ONU_ID {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "onu_id must be in range 0..=63",
            request_id,
        );
    }

    let live = is_live_openwrt_sysroot(sysroot);

    match action {
        "led_control" => {
            let Some(enabled) = json_bool_strict(body, "enabled") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "led_control requires strict boolean enabled",
                    request_id,
                );
            };
            let explicit_al_mac = match extract_json_value_raw(body, "al_mac") {
                None | Some("null") => None,
                Some(raw) => match unescape_json_str(raw) {
                    Some(s) if s.trim().is_empty() => None,
                    Some(s) if is_valid_mac_colon(s.trim()) => Some(norm_mac(&s)),
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "al_mac must be a valid colon-separated MAC address",
                            request_id,
                        );
                    }
                },
            };

            let outcome =
                execute_led_control(sysroot, onu_id, enabled, explicit_al_mac.as_deref());
            let receipt = build_oem_receipt(
                board,
                live,
                outcome.supported,
                outcome.applied,
                if outcome.ok {
                    HealthStatus::Healthy
                } else if !outcome.supported {
                    HealthStatus::Degraded
                } else {
                    HealthStatus::Failed
                },
                if outcome.ok {
                    format!(
                        "FTTR ONU #{onu_id} LED set to {} via {}",
                        if enabled { "on" } else { "off" },
                        outcome.transport
                    )
                } else {
                    outcome.reason.clone()
                },
            );

            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("board_id", &board.board_id);
            w.kv_bool("ok", outcome.ok || !outcome.supported);
            w.kv_bool("supported", outcome.supported);
            w.kv_bool("unsupported", !outcome.supported);
            w.kv_bool("applied", outcome.applied);
            w.kv_u64("onu_id", onu_id);
            w.kv_str("action", "led_control");
            w.kv_bool("enabled", enabled);
            w.kv_str("transport", &outcome.transport);
            w.kv_str("reason", &outcome.reason);
            if let Some(ref p) = outcome.ubus_payload {
                w.kv_raw("ubus_payload", p);
            }
            if let Some(ref r) = outcome.ubus_result {
                if r.starts_with('{') && r.ends_with('}') {
                    w.kv_raw("result", r);
                }
            }
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();

            if !outcome.ok && outcome.supported {
                return HttpResponse::error_json(502, "FTTR_ACTION_FAILED", &outcome.reason, request_id);
            }
            HttpResponse::json(200, w.into_string())
        }
        "poe_status" => {
            let opt_port = match extract_json_value_raw(body, "port") {
                None | Some("null") => None,
                Some(_) => match json_u64_strict(body, "port") {
                    Some(p) if (1..=8).contains(&p) => Some(p),
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "port must be an integer in range 1..=8",
                            request_id,
                        );
                    }
                },
            };
            let onus = load_fttr_onus_meta(sysroot);
            let onu_meta = onus.iter().find(|o| o.onu_id == onu_id);
            let state_map = load_oem_state(sysroot);
            let mib_cap = inspect_onu_mib_capabilities(sysroot, onu_id, onu_meta, state_map.get(&onu_id));
            let ports: Vec<PoePortRecord> = match opt_port {
                Some(p) => mib_cap.poe_ports.into_iter().filter(|r| r.port == p).collect(),
                None => mib_cap.poe_ports,
            };
            let supported = !ports.is_empty();
            let reason = if supported {
                ""
            } else {
                "该从光猫 OMCI MIB 未暴露 ITU-T G.988 ME 349 (Power over Ethernet Control)，判定为非 PoE 硬件从猫"
            };
            let receipt = build_oem_receipt(
                board,
                live,
                supported,
                supported,
                if supported {
                    HealthStatus::Healthy
                } else {
                    HealthStatus::Degraded
                },
                format!("FTTR ONU #{onu_id} PoE status probe (supported={supported})"),
            );
            let mut w = JsonWriter::with_capacity(512);
            w.begin_obj();
            w.kv_str("board_id", &board.board_id);
            w.kv_bool("ok", true);
            w.kv_bool("supported", supported);
            w.kv_bool("unsupported", !supported);
            w.kv_u64("onu_id", onu_id);
            w.kv_str("action", "poe_status");
            w.kv_u64("me_class", u64::from(me_class::POWER_OVER_ETHERNET_CONTROL));
            w.kv_str("reason", reason);
            w.key_arr("ports");
            for p in &ports {
                write_poe_port_json(&mut w, p);
            }
            w.end_arr();
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "poe_control" => {
            let Some(port) = json_u64_strict(body, "port") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "poe_control requires integer port in 1..=8",
                    request_id,
                );
            };
            if !(1..=8).contains(&port) {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "port must be in range 1..=8",
                    request_id,
                );
            }
            let Some(enabled) = json_bool_strict(body, "enabled") else {
                return HttpResponse::error_json(
                    400,
                    "VALIDATION_ERROR",
                    "poe_control requires strict boolean enabled",
                    request_id,
                );
            };
            let max_power_mw = match extract_json_value_raw(body, "max_power_mw") {
                None | Some("null") => None,
                Some(_) => match json_u64_strict(body, "max_power_mw") {
                    Some(mw) if (MIN_POE_POWER_MW..=MAX_POE_POWER_MW).contains(&mw) => Some(mw),
                    _ => {
                        return HttpResponse::error_json(
                            400,
                            "VALIDATION_ERROR",
                            "max_power_mw must be an integer in 1000..=90000 (1W..90W)",
                            request_id,
                        );
                    }
                },
            };

            let outcome = execute_poe_control(sysroot, onu_id, port, enabled, max_power_mw);
            if !outcome.ok && outcome.supported {
                return HttpResponse::error_json(502, "FTTR_ACTION_FAILED", &outcome.reason, request_id);
            }
            let receipt = build_oem_receipt(
                board,
                live,
                outcome.supported,
                outcome.applied,
                if outcome.ok {
                    HealthStatus::Healthy
                } else {
                    HealthStatus::Degraded
                },
                if outcome.ok {
                    format!(
                        "FTTR ONU #{onu_id} LAN{port} PoE set to {}",
                        if enabled { "enabled" } else { "disabled" }
                    )
                } else {
                    outcome.reason.clone()
                },
            );

            let mut w = JsonWriter::with_capacity(640);
            w.begin_obj();
            w.kv_str("board_id", &board.board_id);
            w.kv_bool("ok", true);
            w.kv_bool("supported", outcome.supported);
            w.kv_bool("unsupported", !outcome.supported);
            w.kv_bool("applied", outcome.applied);
            w.kv_u64("onu_id", onu_id);
            w.kv_u64("port", port);
            w.kv_str("action", "poe_control");
            w.kv_bool("enabled", enabled);
            if let Some(mw) = max_power_mw {
                w.kv_u64("max_power_mw", mw);
            }
            w.kv_u64("me_class", u64::from(me_class::POWER_OVER_ETHERNET_CONTROL));
            w.kv_str("reason", &outcome.reason);
            if let Some(ref ps) = outcome.poe_port {
                w.key("port_status");
                write_poe_port_json(&mut w, ps);
            }
            if let Some(ref p) = outcome.ubus_payload {
                w.kv_raw("ubus_payload", p);
            }
            if let Some(ref r) = outcome.ubus_result {
                w.kv_raw("ubus_result", r);
            }
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        "iptv_bind" => {
            let (port, enabled, vlan_id, multicast_vlan) = match parse_iptv_bind_params(body) {
                Ok(v) => v,
                Err(msg) => {
                    return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
                }
            };
            let outcome =
                execute_iptv_bind(sysroot, onu_id, port, enabled, vlan_id, multicast_vlan);
            if !outcome.ok {
                return HttpResponse::error_json(502, "FTTR_ACTION_FAILED", &outcome.reason, request_id);
            }
            let receipt = build_oem_receipt(
                board,
                live,
                true,
                true,
                HealthStatus::Healthy,
                if enabled {
                    format!("FTTR ONU #{onu_id} LAN{port} bound to IPTV VLAN {vlan_id}")
                } else {
                    format!("FTTR ONU #{onu_id} LAN{port} unbound from IPTV")
                },
            );

            let mut w = JsonWriter::with_capacity(640);
            w.begin_obj();
            w.kv_str("board_id", &board.board_id);
            w.kv_bool("ok", true);
            w.kv_bool("supported", true);
            w.kv_bool("unsupported", false);
            w.kv_bool("applied", true);
            w.kv_u64("onu_id", onu_id);
            w.kv_u64("port", port);
            w.kv_str("action", "iptv_bind");
            w.kv_bool("enabled", enabled);
            w.kv_u64("vlan_id", if enabled { vlan_id } else { 0 });
            match multicast_vlan {
                Some(mv) if enabled => w.kv_u64("multicast_vlan", mv),
                _ => w.kv_null("multicast_vlan"),
            }
            w.key_arr("omci_me_classes");
            w.val_u64(u64::from(me_class::PPTP_ETHERNET_UNI));
            w.val_u64(u64::from(me_class::VLAN_TAGGING_FILTER_DATA));
            w.val_u64(u64::from(me_class::EXT_VLAN_TAGGING_OP_CONFIG_DATA));
            w.end_arr();
            if let Some(rc) = outcome.ext_vlan_rule_count {
                w.kv_u64("ext_vlan_rule_count", rc as u64);
            }
            if let Some(ref note) = outcome.multicast_vlan_note {
                w.kv_str("multicast_vlan_note", note);
            }
            if let Some(ref p) = outcome.ubus_payload {
                w.kv_raw("ubus_payload", p);
            }
            if let Some(ref r) = outcome.ubus_result {
                w.kv_raw("ubus_result", r);
            }
            w.key("receipt");
            receipt.write_json(&mut w);
            w.end_obj();
            HttpResponse::json(200, w.into_string())
        }
        _ => HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported FTTR OEM action",
            request_id,
        ),
    }
}

fn parse_iptv_bind_params(src: &str) -> Result<(u64, bool, u64, Option<u64>), String> {
    let Some(port) = json_u64_strict(src, "port") else {
        return Err("iptv_bind requires integer port in 1..=8".to_string());
    };
    if !(1..=8).contains(&port) {
        return Err("port must be in range 1..=8".to_string());
    }
    let Some(enabled) = json_bool_strict(src, "enabled") else {
        return Err("iptv_bind requires strict boolean enabled".to_string());
    };
    let vlan_id = if enabled {
        let Some(v) = json_u64_strict(src, "vlan_id") else {
            return Err("iptv_bind with enabled: true requires integer vlan_id in 1..=4094".to_string());
        };
        if !(1..=4094).contains(&v) {
            return Err("vlan_id must be in range 1..=4094".to_string());
        }
        v
    } else {
        match extract_json_value_raw(src, "vlan_id") {
            None | Some("null") => 0,
            Some(_) => match json_u64_strict(src, "vlan_id") {
                Some(v) if v <= 4094 => v,
                _ => return Err("vlan_id must be an integer in 0..=4094".to_string()),
            },
        }
    };
    let multicast_vlan = match extract_json_value_raw(src, "multicast_vlan") {
        None | Some("null") => None,
        Some(_) => match json_u64_strict(src, "multicast_vlan") {
            Some(mv) if (1..=4094).contains(&mv) => Some(mv),
            Some(0) if !enabled => None,
            _ => return Err("multicast_vlan must be an integer in 1..=4094".to_string()),
        },
    };
    Ok((port, enabled, vlan_id, multicast_vlan))
}

fn handle_batch_action(
    body: &str,
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
    request_id: &str,
) -> HttpResponse {
    let raw_ids = match parse_u64_array_strict(body, "onu_ids") {
        Ok(v) => v,
        Err(msg) => return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id),
    };
    if raw_ids.is_empty() {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "onu_ids must contain at least one ONU ID in 0..=63",
            request_id,
        );
    }
    if raw_ids.len() > MAX_BATCH_ONUS {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "onu_ids exceeds maximum batch size of 64",
            request_id,
        );
    }
    let mut onu_ids = Vec::with_capacity(raw_ids.len());
    for id in raw_ids {
        if id > MAX_ONU_ID {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "each onu_id in onu_ids must be in range 0..=63",
                request_id,
            );
        }
        if !onu_ids.contains(&id) {
            onu_ids.push(id);
        }
    }

    let Some(op) = json_str_strict(body, "op") else {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "op is required and must be one of led_on, led_off, reboot, wireless_sync, iptv_bind",
            request_id,
        );
    };
    if !matches!(
        op.as_str(),
        "led_on" | "led_off" | "reboot" | "wireless_sync" | "iptv_bind"
    ) {
        return HttpResponse::error_json(
            400,
            "VALIDATION_ERROR",
            "unsupported batch op (expected led_on, led_off, reboot, wireless_sync, or iptv_bind)",
            request_id,
        );
    }

    // Params may live inside nested `"params": {...}` or directly at top-level.
    let params_obj = find_json_object_raw(body, "params").unwrap_or(body);

    if op == "reboot" {
        let confirmed = json_bool_strict(body, "confirm") == Some(true)
            || json_bool_strict(params_obj, "confirm") == Some(true);
        if !confirmed {
            return HttpResponse::error_json(
                400,
                "VALIDATION_ERROR",
                "batch op 'reboot' is disruptive and requires confirm: true",
                request_id,
            );
        }
    }

    let iptv_params = if op == "iptv_bind" {
        let parsed = parse_iptv_bind_params(params_obj).or_else(|_| parse_iptv_bind_params(body));
        match parsed {
            Ok(v) => Some(v),
            Err(msg) => {
                return HttpResponse::error_json(400, "VALIDATION_ERROR", &msg, request_id);
            }
        }
    } else {
        None
    };

    // Prepare primary router Wi-Fi credentials & ensure zmeshd socket once before the per-ONU loop.
    let preloaded_ws_creds = if op == "wireless_sync" {
        match prepare_creds_for_wireless_sync(sysroot, is_live_openwrt_sysroot(sysroot)) {
            Ok(c) => c,
            Err(e) => {
                if let Some(msg) = e.strip_prefix("WIFI_BUSY:") {
                    return HttpResponse::error_json(409, "WIFI_BUSY", msg.trim(), request_id);
                }
                if let Some(msg) = e.strip_prefix("PRPLMESH_PROTECTED:") {
                    return HttpResponse::error_json(
                        409,
                        "ENGINE_ACTION_UNSUPPORTED",
                        msg.trim(),
                        request_id,
                    );
                }
                return HttpResponse::error_json(500, "ZMESH_SYNC_PREP_ERROR", &e, request_id);
            }
        }
    } else {
        None
    };

    let mut results = Vec::with_capacity(onu_ids.len());
    let mut succeeded = 0u64;
    let mut unsupported = 0u64;
    let mut failed = 0u64;

    for onu_id in onu_ids {
        let outcome = match op.as_str() {
            "led_on" => execute_led_control(sysroot, onu_id, true, None),
            "led_off" => execute_led_control(sysroot, onu_id, false, None),
            "reboot" => execute_batch_reboot(sysroot, onu_id),
            "wireless_sync" => execute_batch_wireless_sync(
                sysroot,
                onu_id,
                preloaded_ws_creds.as_ref(),
            ),
            "iptv_bind" => {
                let (port, enabled, vlan_id, multicast_vlan) = iptv_params.unwrap();
                execute_iptv_bind(sysroot, onu_id, port, enabled, vlan_id, multicast_vlan)
            }
            _ => unreachable!(),
        };
        if outcome.ok {
            succeeded += 1;
        } else if !outcome.supported {
            unsupported += 1;
        } else {
            failed += 1;
        }
        results.push(outcome);
    }

    let total = results.len() as u64;
    let all_succeeded = succeeded == total;
    let live = is_live_openwrt_sysroot(sysroot);
    let health = if all_succeeded {
        HealthStatus::Healthy
    } else if succeeded > 0 {
        HealthStatus::Degraded
    } else {
        HealthStatus::Failed
    };
    let receipt = build_oem_receipt(
        board,
        live,
        succeeded > 0 || failed > 0,
        succeeded > 0,
        health,
        format!(
            "FTTR batch '{op}': {succeeded}/{total} succeeded, {unsupported} unsupported, {failed} failed"
        ),
    );

    let mut w = JsonWriter::with_capacity(1024);
    w.begin_obj();
    w.kv_str("board_id", &board.board_id);
    w.kv_bool("ok", true);
    w.kv_bool("all_succeeded", all_succeeded);
    w.kv_str("action", "batch_action");
    w.kv_str("op", &op);
    w.kv_u64("total", total);
    w.kv_u64("succeeded", succeeded);
    w.kv_u64("unsupported", unsupported);
    w.kv_u64("failed", failed);
    w.key_arr("results");
    for r in &results {
        w.begin_obj();
        w.kv_u64("onu_id", r.onu_id);
        w.kv_bool("ok", r.ok);
        w.kv_bool("supported", r.supported);
        w.kv_bool("unsupported", !r.supported);
        w.kv_bool("applied", r.applied);
        w.kv_str(
            "status",
            if r.ok {
                "ok"
            } else if !r.supported {
                "unsupported"
            } else {
                "failed"
            },
        );
        w.kv_str("transport", &r.transport);
        w.kv_str("reason", &r.reason);
        w.end_obj();
    }
    w.end_arr();
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

// ---------------------------------------------------------------------------
// Comprehensive Unit Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::handle_fttr_onu_action;
    use std::path::PathBuf;

    fn make_req(method: &str, path: &str, query: &str, body: &str) -> HttpRequest {
        HttpRequest {
            method: method.to_string(),
            target: if query.is_empty() {
                path.to_string()
            } else {
                format!("{path}?{query}")
            },
            path: path.to_string(),
            query: query.to_string(),
            headers: BTreeMap::new(),
            body: body.as_bytes().to_vec(),
        }
    }

    fn make_test_dir(tag: &str) -> PathBuf {
        let dir = PathBuf::from(format!("/tmp/fa4_fttr_oem_{}_{}", std::process::id(), tag));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("tmp")).unwrap();
        dir
    }

    fn write_sample_fttr_and_mesh(dir: &Path) {
        fs::write(
            dir.join("tmp/zte_fttr_status.json"),
            r#"{
              "hw_ready": true,
              "laser_on": true,
              "onus": [
                {"onu_id": 1, "sn": "ZTEG00001111", "model": "G1612-PoE", "online": true, "unis": [{"port": 1, "vlan_id": 0}, {"port": 4, "vlan_id": 0}]},
                {"onu_id": 2, "sn": "ZTEG00002222", "model": "G1612-Std", "online": true, "unis": [{"port": 1, "vlan_id": 0}]},
                {"onu_id": 3, "sn": "HWTC00003333", "model": "HG8145V5", "online": true, "unis": [{"port": 1, "vlan_id": 0}]}
              ]
            }"#,
        )
        .unwrap();
        fs::write(
            dir.join("tmp/zmesh_nodes.json"),
            r#"{
              "nodes": [
                {"al_mac": "02:00:00:00:11:11", "gpon_sn": "ZTEG00001111", "proto_id": "zte_oem", "backhaul_type": "fttr", "capabilities": {"led": true}},
                {"al_mac": "02:00:00:00:22:22", "gpon_sn": "ZTEG00002222", "proto_id": "zte_oem", "backhaul_type": "fttr", "capabilities": {"led": false}}
              ]
            }"#,
        )
        .unwrap();
        // ONU #1 exposes ITU-T G.988 ME 349 PoE Control on LAN1 (0x0101):
        // mask 0xFC00 -> capabilities=0x0001, pinout=1, oper=0(enabled), detect=3(delivering), class=5(Class4), prio=2
        fs::write(
            dir.join("tmp/fttr-mib-onu1.json"),
            r#"{
              "onu_id": 1,
              "entries": [
                {"me_class": 11, "me_inst": 257},
                {"me_class": 349, "me_inst": 257, "attr_mask": "0xFC00", "payload_hex": "00010100030502", "current_power_mw": 11800}
              ]
            }"#,
        )
        .unwrap();
        // ONU #2 is a non-PoE sub-ONT (no ME 349, no vendor LED ME)
        fs::write(
            dir.join("tmp/fttr-mib-onu2.json"),
            r#"{
              "onu_id": 2,
              "entries": [
                {"me_class": 11, "me_inst": 257},
                {"me_class": 256, "me_inst": 0}
              ]
            }"#,
        )
        .unwrap();
        // ONU #3 has no EasyMesh node, but exposes ZTE vendor LED ME 65322
        fs::write(
            dir.join("tmp/fttr-mib-onu3.json"),
            r#"{
              "onu_id": 3,
              "entries": [
                {"me_class": 11, "me_inst": 257},
                {"me_class": 65322, "me_inst": 0}
              ]
            }"#,
        )
        .unwrap();
    }

    #[test]
    fn led_control_uses_easymesh_or_omci_me_and_reports_honest_unsupported() {
        let dir = make_test_dir("led");
        write_sample_fttr_and_mesh(&dir);
        let board = BoardCapabilities::g100s_17n3();

        // ONU #1: EasyMesh capabilities.led == true -> dispatches led_off over EasyMesh
        let r1 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"led_control","enabled":false}"#,
            ),
            Some(&dir),
            &board,
            "led-1",
        );
        assert_eq!(r1.status, 200);
        let b1 = String::from_utf8_lossy(&r1.body);
        assert!(b1.contains(r#""supported":true"#), "{b1}");
        assert!(b1.contains(r#""applied":true"#), "{b1}");
        assert!(b1.contains(r#""transport":"easymesh_1905""#), "{b1}");
        let mesh_act = fs::read_to_string(dir.join("tmp/zte_fttr_last_mesh_action.json")).unwrap();
        assert_eq!(mesh_act, r#"{"al_mac":"02:00:00:00:11:11","action":"led_off"}"#);

        // ONU #2: capabilities.led == false AND no ME 65322 -> honest unsupported (never fake success!)
        let r2 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":2,"action":"led_control","enabled":false}"#,
            ),
            Some(&dir),
            &board,
            "led-2",
        );
        assert_eq!(r2.status, 200);
        let b2 = String::from_utf8_lossy(&r2.body);
        assert!(b2.contains(r#""supported":false"#), "{b2}");
        assert!(b2.contains(r#""unsupported":true"#), "{b2}");
        assert!(b2.contains(r#""applied":false"#), "{b2}");
        assert!(b2.contains(r#""hw_programmed":"not_applicable""#), "{b2}");
        assert!(b2.contains(r#""top_status":"Unsupported""#), "{b2}");
        assert!(b2.contains(r#""is_green":false"#), "{b2}");

        // ONU #3: no EasyMesh node, but ME 65322 present in MIB -> OMCI vendor path
        let r3 = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":3,"action":"led_control","enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "led-3",
        );
        assert_eq!(r3.status, 200);
        let b3 = String::from_utf8_lossy(&r3.body);
        assert!(b3.contains(r#""supported":true"#), "{b3}");
        assert!(b3.contains(r#""transport":"omci_vendor""#), "{b3}");

        // Validation: missing/non-bool enabled or invalid al_mac rejected 400
        for bad in [
            r#"{"onu_id":1,"action":"led_control"}"#,
            r#"{"onu_id":1,"action":"led_control","enabled":"false"}"#,
            r#"{"onu_id":1,"action":"led_control","enabled":true,"al_mac":"not-a-mac"}"#,
        ] {
            let r = handle_fttr_onu_action(
                &make_req("POST", "/api/wireless/fttr/onu", "", bad),
                Some(&dir),
                &board,
                "led-bad",
            );
            assert_eq!(r.status, 400, "payload {bad} expected 400");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn poe_control_enforces_me349_honesty_and_validates_bounds() {
        let dir = make_test_dir("poe");
        write_sample_fttr_and_mesh(&dir);
        let board = BoardCapabilities::g100s_17n3();

        // ONU #2 (no ME 349): returns honest unsupported instead of faking success
        let r_non_poe = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":2,"action":"poe_control","port":1,"enabled":true,"max_power_mw":15400}"#,
            ),
            Some(&dir),
            &board,
            "poe-unsup",
        );
        assert_eq!(r_non_poe.status, 200);
        let b_non_poe = String::from_utf8_lossy(&r_non_poe.body);
        assert!(b_non_poe.contains(r#""supported":false"#), "{b_non_poe}");
        assert!(b_non_poe.contains(r#""unsupported":true"#), "{b_non_poe}");
        assert!(b_non_poe.contains(r#""me_class":349"#), "{b_non_poe}");

        // ONU #1 LAN2 has no ME 349 (only LAN1 does) -> honest unsupported
        let r_wrong_port = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"poe_control","port":2,"enabled":true}"#,
            ),
            Some(&dir),
            &board,
            "poe-p2",
        );
        assert_eq!(r_wrong_port.status, 200);
        assert!(String::from_utf8_lossy(&r_wrong_port.body).contains(r#""supported":false"#));

        // ONU #1 LAN1 has ME 349 -> toggles power & persists ceiling
        let r_ok = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"poe_control","port":1,"enabled":false,"max_power_mw":25000}"#,
            ),
            Some(&dir),
            &board,
            "poe-ok",
        );
        assert_eq!(r_ok.status, 200);
        let b_ok = String::from_utf8_lossy(&r_ok.body);
        assert!(b_ok.contains(r#""supported":true"#), "{b_ok}");
        assert!(b_ok.contains(r#""applied":true"#), "{b_ok}");
        assert!(b_ok.contains(r#""max_power_mw":25000"#), "{b_ok}");
        assert!(b_ok.contains(r#""current_power_mw":0"#), "{b_ok}");
        assert_eq!(
            fs::read_to_string(dir.join("tmp/zte_fttr_last_action.json")).unwrap(),
            r#"{"cmd":"poe_control","onu_id":1,"port":1,"me_class":349,"me_inst":257,"enabled":false,"max_power_mw":25000}"#
        );

        // Validation errors (400)
        for bad in [
            r#"{"onu_id":1,"action":"poe_control","port":0,"enabled":true}"#,
            r#"{"onu_id":1,"action":"poe_control","port":9,"enabled":true}"#,
            r#"{"onu_id":1,"action":"poe_control","port":1}"#,
            r#"{"onu_id":1,"action":"poe_control","port":1,"enabled":true,"max_power_mw":500}"#,
            r#"{"onu_id":1,"action":"poe_control","port":1,"enabled":true,"max_power_mw":95000}"#,
        ] {
            let r = handle_fttr_onu_action(
                &make_req("POST", "/api/wireless/fttr/onu", "", bad),
                Some(&dir),
                &board,
                "poe-bad",
            );
            assert_eq!(r.status, 400, "payload {bad} expected 400");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn iptv_bind_reuses_real_uni_vlan_and_reflects_in_oem_status_get() {
        let dir = make_test_dir("iptv");
        write_sample_fttr_and_mesh(&dir);
        let board = BoardCapabilities::g100s_17n3();

        // Bind LAN4 to IPTV VLAN 43 + multicast VLAN 45
        let r_bind = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"iptv_bind","port":4,"enabled":true,"vlan_id":43,"multicast_vlan":45}"#,
            ),
            Some(&dir),
            &board,
            "iptv-bind",
        );
        assert_eq!(r_bind.status, 200);
        let b_bind = String::from_utf8_lossy(&r_bind.body);
        assert!(b_bind.contains(r#""applied":true"#), "{b_bind}");
        assert!(b_bind.contains(r#""vlan_id":43"#), "{b_bind}");
        assert!(b_bind.contains(r#""multicast_vlan":45"#), "{b_bind}");
        assert!(b_bind.contains(r#""ext_vlan_rule_count":3"#), "{b_bind}");
        assert_eq!(
            fs::read_to_string(dir.join("tmp/zte_fttr_last_action.json")).unwrap(),
            r#"{"cmd":"uni_config","onu_id":1,"port":4,"vlan_id":43}"#
        );

        // GET /api/wireless/fttr/oem?onu_id=1 reflects LED supported, PoE ME 349 watts, and IPTV binding
        let r_get = handle_fttr_oem_status_get(
            &make_req("GET", "/api/wireless/fttr/oem", "onu_id=1", ""),
            Some(&dir),
            &board,
            "oem-get",
        );
        assert_eq!(r_get.status, 200);
        let b_get = String::from_utf8_lossy(&r_get.body);
        assert!(b_get.contains(r#""led":{"supported":true"#), "{b_get}");
        assert!(b_get.contains(r#""poe":{"supported":true"#), "{b_get}");
        assert!(b_get.contains(r#""current_power_mw":11800"#), "{b_get}");
        assert!(b_get.contains(r#""port":4,"enabled":true,"vlan_id":43,"multicast_vlan":45"#), "{b_get}");

        // Unbind LAN4 -> dispatches uni_config vlan_id=0
        let r_unbind = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"onu_id":1,"action":"iptv_bind","port":4,"enabled":false}"#,
            ),
            Some(&dir),
            &board,
            "iptv-unbind",
        );
        assert_eq!(r_unbind.status, 200);
        assert_eq!(
            fs::read_to_string(dir.join("tmp/zte_fttr_last_action.json")).unwrap(),
            r#"{"cmd":"uni_config","onu_id":1,"port":4,"vlan_id":0}"#
        );

        // Validation guards
        for bad in [
            r#"{"onu_id":1,"action":"iptv_bind","port":0,"enabled":true,"vlan_id":43}"#,
            r#"{"onu_id":1,"action":"iptv_bind","port":4,"enabled":true,"vlan_id":0}"#,
            r#"{"onu_id":1,"action":"iptv_bind","port":4,"enabled":true,"vlan_id":4095}"#,
            r#"{"onu_id":1,"action":"iptv_bind","port":4,"enabled":true,"vlan_id":43,"multicast_vlan":4095}"#,
            r#"{"onu_id":1,"action":"iptv_bind","port":4,"vlan_id":43}"#,
        ] {
            let r = handle_fttr_onu_action(
                &make_req("POST", "/api/wireless/fttr/onu", "", bad),
                Some(&dir),
                &board,
                "iptv-bad",
            );
            assert_eq!(r.status, 400, "payload {bad} expected 400");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn batch_action_executes_per_onu_breakdown_and_validates_strictly() {
        let dir = make_test_dir("batch");
        write_sample_fttr_and_mesh(&dir);
        let board = BoardCapabilities::g100s_17n3();

        // 1. Batch led_off across [1, 2, 3, 1 (dup)]:
        //    ONU #1 succeeds (EasyMesh), ONU #2 unsupported (honest!), ONU #3 succeeds (OMCI ME 65322)
        let r_led = handle_fttr_onu_action(
            &make_req(
                "POST",
                "/api/wireless/fttr/onu",
                "",
                r#"{"action":"batch_action","onu_ids":[1,2,3,1],"op":"led_off"}"#,
            ),
            Some(&dir),
            &board,
            "batch-led",
        );
        assert_eq!(r_led.status, 200);
        let b_led = String::from_utf8_lossy(&r_led.body);
        assert!(b_led.contains(r#""total":3"#), "{b_led}");
        assert!(b_led.contains(r#""succeeded":2"#), "{b_led}");
        assert!(b_led.contains(r#""unsupported":1"#), "{b_led}");
        assert!(b_led.contains(r#""failed":0"#), "{b_led}");
        assert!(b_led.contains(r#""all_succeeded":false"#), "{b_led}");

        // 2. Batch wireless_sync across [1, 3]: ONU #1 succeeds, ONU #3 has no Mesh node -> unsupported
        let r_sync = handle_fttr_batch_post(
            &make_req(
                "POST",
                "/api/wireless/fttr/batch",
                "",
                r#"{"onu_ids":[1,3],"op":"wireless_sync"}"#,
            ),
            Some(&dir),
            &board,
            "batch-sync",
        );
        assert_eq!(r_sync.status, 200);
        let b_sync = String::from_utf8_lossy(&r_sync.body);
        assert!(b_sync.contains(r#""total":2"#), "{b_sync}");
        assert!(b_sync.contains(r#""succeeded":1"#), "{b_sync}");
        assert!(b_sync.contains(r#""unsupported":1"#), "{b_sync}");

        // 3. Batch iptv_bind across [1, 2] using nested params
        let r_iptv = handle_fttr_batch_post(
            &make_req(
                "POST",
                "/api/wireless/fttr/batch",
                "",
                r#"{"onu_ids":[1,2],"op":"iptv_bind","params":{"port":4,"enabled":true,"vlan_id":43}}"#,
            ),
            Some(&dir),
            &board,
            "batch-iptv",
        );
        assert_eq!(r_iptv.status, 200);
        let b_iptv = String::from_utf8_lossy(&r_iptv.body);
        assert!(b_iptv.contains(r#""all_succeeded":true"#), "{b_iptv}");
        assert!(b_iptv.contains(r#""succeeded":2"#), "{b_iptv}");

        // 4. Batch reboot requires confirm: true
        let r_reb_no = handle_fttr_batch_post(
            &make_req(
                "POST",
                "/api/wireless/fttr/batch",
                "",
                r#"{"onu_ids":[1,2],"op":"reboot"}"#,
            ),
            Some(&dir),
            &board,
            "batch-reb-no",
        );
        assert_eq!(r_reb_no.status, 400);

        let r_reb_ok = handle_fttr_batch_post(
            &make_req(
                "POST",
                "/api/wireless/fttr/batch",
                "",
                r#"{"onu_ids":[1,2],"op":"reboot","confirm":true}"#,
            ),
            Some(&dir),
            &board,
            "batch-reb-ok",
        );
        assert_eq!(r_reb_ok.status, 200);
        assert!(String::from_utf8_lossy(&r_reb_ok.body).contains(r#""all_succeeded":true"#));

        // 5. Validation errors (400)
        for bad in [
            r#"{"onu_ids":[],"op":"led_off"}"#,
            r#"{"onu_ids":[64],"op":"led_off"}"#,
            r#"{"onu_ids":[-1],"op":"led_off"}"#,
            r#"{"onu_ids":[1],"op":"shell;rm -rf /"}"#,
            r#"{"onu_ids":[1],"op":"iptv_bind","params":{"port":4,"enabled":true,"vlan_id":0}}"#,
        ] {
            let r = handle_fttr_batch_post(
                &make_req("POST", "/api/wireless/fttr/batch", "", bad),
                Some(&dir),
                &board,
                "batch-bad",
            );
            assert_eq!(r.status, 400, "payload {bad} expected 400");
        }

        // 6. Unsupported board rejected 409
        let r_unsup = handle_fttr_batch_post(
            &make_req(
                "POST",
                "/api/wireless/fttr/batch",
                "",
                r#"{"onu_ids":[1],"op":"led_off"}"#,
            ),
            Some(&dir),
            &BoardCapabilities::unknown_board(),
            "batch-board-unsup",
        );
        assert_eq!(r_unsup.status, 409);

        // 7. Batch wireless_sync injects live primary Wi-Fi creds and surfaces not-admitted error
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::write(
            dir.join("etc/config/wireless"),
            concat!(
                "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n",
                "config wifi-iface 'zte_wifi7_mlo'\n\toption zte_owner 'zte-wifi7-v2'\n\toption ifname 'zte-mld0'\n\toption device 'radio0'\n\toption mode 'ap'\n",
                "\toption network 'lan'\n\toption mlo '1'\n\toption ssid 'BatchMLO-7'\n\toption encryption 'sae-mixed'\n",
                "\toption key 'BatchMLOPass77'\n",
            ),
        )
        .unwrap();
        let sock_dir = dir.join("var/run/zmesh");
        fs::create_dir_all(&sock_dir).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(sock_dir.join("zmeshd.sock")).unwrap();
        let cap: std::sync::Arc<std::sync::Mutex<Vec<String>>> =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let cap2 = std::sync::Arc::clone(&cap);
        let srv = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let mut action_idx = 0usize;
            while action_idx < 2 {
                let (mut s, _) = listener.accept().unwrap();
                let mut r = BufReader::new(s.try_clone().unwrap());
                let mut line = String::new();
                r.read_line(&mut line).unwrap();
                let resp = if line.contains("zmesh.nodes.list") {
                    "{\"jsonrpc\":\"2.0\",\"result\":{\"nodes\":[{\"al_mac\":\"02:00:00:00:11:11\",\"gpon_sn\":\"ZTEG00001111\",\"proto_id\":\"zte_oem\",\"backhaul_type\":\"fttr\"},{\"al_mac\":\"02:00:00:00:22:22\",\"gpon_sn\":\"ZTEG00002222\",\"proto_id\":\"zte_oem\",\"backhaul_type\":\"fttr\"}]}}\n"
                } else {
                    cap2.lock().unwrap().push(line);
                    action_idx += 1;
                    if action_idx == 1 {
                        "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":true,\"action\":\"wireless_sync\",\"error\":\"\"}}\n"
                    } else {
                        "{\"jsonrpc\":\"2.0\",\"result\":{\"ok\":false,\"action\":\"wireless_sync\",\"error\":\"node is not admitted\"}}\n"
                    }
                };
                s.write_all(resp.as_bytes()).unwrap();
            }
        });
        let r_batch_live = handle_fttr_batch_post(
            &make_req(
                "POST",
                "/api/wireless/fttr/batch",
                "",
                r#"{"onu_ids":[1,2],"op":"wireless_sync"}"#,
            ),
            Some(&dir),
            &board,
            "batch-ws-live",
        );
        srv.join().unwrap();
        assert_eq!(r_batch_live.status, 200);
        let b_live = String::from_utf8_lossy(&r_batch_live.body);
        assert!(b_live.contains(r#""succeeded":1"#), "{b_live}");
        assert!(b_live.contains(r#""failed":1"#), "{b_live}");
        assert!(b_live.contains("node is not admitted"), "{b_live}");
        let sent = cap.lock().unwrap();
        assert_eq!(sent.len(), 2);
        assert!(sent[0].contains(r#""ssid":"BatchMLO-7""#), "{}", sent[0]);
        assert!(sent[0].contains(r#""passphrase":"BatchMLOPass77""#), "{}", sent[0]);

        let _ = fs::remove_dir_all(&dir);
    }
}
