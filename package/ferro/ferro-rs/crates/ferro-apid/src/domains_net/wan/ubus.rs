// SPDX-License-Identifier: GPL-2.0-only
//! Firewall zone mapping and `ubus network.interface` parsing and live queries.

use std::collections::BTreeMap;
use std::path::Path;

use crate::http::{extract_json_bool, extract_json_string, extract_json_u64};
use crate::snapshot::resolve_in_sysroot;

use super::super::shared::{
    extract_json_string_array, find_json_array_body, is_valid_uci_section, parse_uci_file,
    split_json_array_objects,
};

/// Collect firewall `interface -> zone` mapping and ordered zone list from `/etc/config/firewall`.
pub(crate) fn parse_firewall_zone_map(sysroot: Option<&Path>) -> (BTreeMap<String, String>, Vec<String>) {
    let fw_uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/firewall"));
    let mut map = BTreeMap::new();
    let mut zones = Vec::new();
    for sec in fw_uci.iter().filter(|s| s.stype == "zone") {
        let zname = sec.opt("name").unwrap_or(&sec.name).to_string();
        if !zname.is_empty() && !zones.contains(&zname) {
            zones.push(zname.clone());
        }
        if let Some(nets) = sec.lists.get("network") {
            for n in nets {
                for tok in n.split_ascii_whitespace() {
                    map.entry(tok.to_string()).or_insert_with(|| zname.clone());
                }
            }
        }
        if let Some(net_opt) = sec.opt("network") {
            for tok in net_opt.split_ascii_whitespace() {
                map.entry(tok.to_string()).or_insert_with(|| zname.clone());
            }
        }
    }
    (map, zones)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UbusIfaceError {
    pub subsystem: String,
    pub code: String,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct UbusIfaceStatus {
    pub up: bool,
    pub pending: bool,
    pub uptime: Option<u64>,
    pub proto: String,
    pub device: String,
    pub l3_device: String,
    pub metric: Option<u64>,
    pub ipv4_addresses: Vec<String>,
    pub ipv6_addresses: Vec<String>,
    pub ipv6_pd: Vec<String>,
    pub gateway: String,
    pub dns_servers: Vec<String>,
    pub errors: Vec<UbusIfaceError>,
}

fn parse_ubus_addr_list(obj: &str, key: &str) -> Vec<String> {
    let mut out = Vec::new();
    let Some(arr) = find_json_array_body(obj, key) else {
        return out;
    };
    for item in split_json_array_objects(arr) {
        if let Some(addr) = extract_json_string(item, "address") {
            if addr.is_empty() {
                continue;
            }
            if let Some(mask) = extract_json_u64(item, "mask") {
                out.push(format!("{addr}/{mask}"));
            } else {
                out.push(addr);
            }
        }
    }
    out
}

fn parse_ubus_errors_list(obj: &str) -> Vec<UbusIfaceError> {
    let mut out = Vec::new();
    let Some(arr) = find_json_array_body(obj, "errors") else {
        return out;
    };
    for item in split_json_array_objects(arr) {
        let subsystem = extract_json_string(item, "subsystem").unwrap_or_default();
        let code = extract_json_string(item, "code").unwrap_or_default();
        if !subsystem.is_empty() || !code.is_empty() {
            out.push(UbusIfaceError { subsystem, code });
        }
    }
    out
}

pub(crate) fn parse_ubus_single_status(obj: &str) -> UbusIfaceStatus {
    let up = extract_json_bool(obj, "up").unwrap_or(false);
    let pending = extract_json_bool(obj, "pending").unwrap_or(false);
    let uptime = extract_json_u64(obj, "uptime");
    let proto = extract_json_string(obj, "proto").unwrap_or_default();
    let device = extract_json_string(obj, "device").unwrap_or_default();
    let l3_device = extract_json_string(obj, "l3_device").unwrap_or_default();
    let metric = extract_json_u64(obj, "metric");
    let ipv4_addresses = parse_ubus_addr_list(obj, "ipv4-address");
    let ipv6_addresses = parse_ubus_addr_list(obj, "ipv6-address");
    let mut ipv6_pd = parse_ubus_addr_list(obj, "ipv6-prefix");
    if ipv6_pd.is_empty() {
        ipv6_pd = parse_ubus_addr_list(obj, "ipv6-prefix-assignment");
    }
    let mut gateway = String::new();
    if let Some(routes_body) = find_json_array_body(obj, "route") {
        for r in split_json_array_objects(routes_body) {
            let target = extract_json_string(r, "target").unwrap_or_default();
            let mask = extract_json_u64(r, "mask").unwrap_or(99);
            if target == "0.0.0.0" && mask == 0 {
                if let Some(nh) = extract_json_string(r, "nexthop") {
                    if !nh.is_empty() && nh != "0.0.0.0" {
                        gateway = nh;
                        break;
                    }
                }
            }
        }
    }
    let dns_servers = extract_json_string_array(obj, "dns-server").unwrap_or_default();
    let errors = parse_ubus_errors_list(obj);
    UbusIfaceStatus {
        up,
        pending,
        uptime,
        proto,
        device,
        l3_device,
        metric,
        ipv4_addresses,
        ipv6_addresses,
        ipv6_pd,
        gateway,
        dns_servers,
        errors,
    }
}

pub(crate) fn parse_ubus_interface_dump(raw: &str) -> BTreeMap<String, UbusIfaceStatus> {
    let mut map = BTreeMap::new();
    let Some(arr_body) = find_json_array_body(raw, "interface") else {
        return map;
    };
    for obj in split_json_array_objects(arr_body) {
        let Some(name) = extract_json_string(obj, "interface") else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        map.insert(name, parse_ubus_single_status(obj));
    }
    map
}

pub(crate) fn fetch_live_ubus_interfaces(
    sysroot: Option<&Path>,
) -> BTreeMap<String, UbusIfaceStatus> {
    if sysroot.is_some() {
        return BTreeMap::new();
    }
    let Ok((code, stdout, _)) = crate::live_hw::run_cmd_capture_timeout(
        "ubus",
        &["call", "network.interface", "dump"],
        3000,
    ) else {
        return BTreeMap::new();
    };
    if code != 0 || stdout.trim().is_empty() {
        return BTreeMap::new();
    }
    parse_ubus_interface_dump(&stdout)
}

pub(crate) fn fetch_live_ubus_interface_status(name: &str) -> Option<UbusIfaceStatus> {
    if !is_valid_uci_section(name) {
        return None;
    }
    let obj_name = format!("network.interface.{name}");
    let (code, stdout, _) =
        crate::live_hw::run_cmd_capture_timeout("ubus", &["call", &obj_name, "status"], 2000)
            .ok()?;
    if code != 0 || stdout.trim().is_empty() {
        return None;
    }
    Some(parse_ubus_single_status(&stdout))
}

/// Strip CIDR `/mask` suffix and trim an IPv6 literal for prefix classification.
fn ipv6_addr_core(raw: &str) -> &str {
    raw.trim().split('/').next().unwrap_or("").trim()
}

/// Returns true for IPv6 link-local (`fe80::/10`), loopback (`::1`), or unspecified (`::`).
pub(crate) fn is_link_local_or_special_ipv6(raw: &str) -> bool {
    let core = ipv6_addr_core(raw);
    if !core.contains(':') {
        return true;
    }
    let lc = core.to_ascii_lowercase();
    if lc == "::" || lc == "::1" || lc.starts_with("::ffff:") {
        return true;
    }
    let first = lc.split(':').next().unwrap_or("");
    if first.len() == 4 {
        if let Ok(seg) = u16::from_str_radix(first, 16) {
            if (seg & 0xffc0) == 0xfe80 {
                return true;
            }
        }
    }
    false
}

/// Returns true for Unique Local Addresses (`fc00::/7`).
pub(crate) fn is_ula_ipv6(raw: &str) -> bool {
    let core = ipv6_addr_core(raw);
    if !core.contains(':') {
        return false;
    }
    let first = core.split(':').next().unwrap_or("");
    if first.len() == 4 {
        if let Ok(seg) = u16::from_str_radix(first, 16) {
            return (seg & 0xfe00) == 0xfc00;
        }
    }
    false
}

/// Returns true for globally routable unicast IPv6 addresses/prefixes (excluding link-local & ULA).
pub(crate) fn is_global_ipv6(raw: &str) -> bool {
    !is_link_local_or_special_ipv6(raw) && !is_ula_ipv6(raw)
}

/// Pick the highest-priority IPv6 address from `candidates`:
/// 1. Global unicast (`2000::/3`, etc.)
/// 2. Non-link-local ULA (`fc00::/7`)
/// 3. Link-local (`fe80::/10`) only when `allow_link_local` is true.
/// Prevents `ubus` link-local `fe80::/128` on PPPoE `wan` from shadowing a global RA address.
pub(crate) fn pick_preferred_ipv6<'a, I>(candidates: I, allow_link_local: bool) -> String
where
    I: IntoIterator<Item = &'a str>,
{
    let mut ula: Option<&str> = None;
    let mut ll: Option<&str> = None;
    for raw in candidates {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.contains(':') {
            continue;
        }
        if is_global_ipv6(trimmed) {
            return trimmed.to_string();
        }
        if !is_link_local_or_special_ipv6(trimmed) {
            if ula.is_none() {
                ula = Some(trimmed);
            }
        } else if allow_link_local && ll.is_none() {
            ll = Some(trimmed);
        }
    }
    if let Some(u) = ula {
        return u.to_string();
    }
    if allow_link_local {
        if let Some(l) = ll {
            return l.to_string();
        }
    }
    String::new()
}

/// Deduplicate IPv6 PD prefixes, excluding link-local and ordering global prefixes before ULA.
pub(crate) fn collect_preferred_ipv6_prefixes<'a, I>(candidates: I) -> Vec<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut global = Vec::new();
    let mut ula = Vec::new();
    for raw in candidates {
        let trimmed = raw.trim();
        if trimmed.is_empty() || is_link_local_or_special_ipv6(trimmed) {
            continue;
        }
        if is_global_ipv6(trimmed) {
            if !global.iter().any(|p| p == trimmed) {
                global.push(trimmed.to_string());
            }
        } else if !ula.iter().any(|p| p == trimmed) {
            ula.push(trimmed.to_string());
        }
    }
    global.extend(ula);
    global
}

/// Returns true when `/etc/config/network` contains an enabled static `dhcpv6` companion
/// interface bound to `@{iface_name}` (e.g. `config interface 'wan6'` with `device '@wan'`).
pub(crate) fn has_active_static_dhcpv6_companion(
    doc: &crate::wan_mode::UciDocument,
    iface_name: &str,
) -> bool {
    let target = format!("@{iface_name}");
    doc.sections.iter().any(|s| {
        if s.stype != "interface" || s.name.as_deref() == Some(iface_name) {
            return false;
        }
        if s.get_option("proto") != Some("dhcpv6") {
            return false;
        }
        if matches!(
            s.get_option("disabled").map(str::trim),
            Some("1" | "true" | "yes" | "on")
        ) || matches!(
            s.get_option("auto").map(str::trim),
            Some("0" | "false" | "no" | "off")
        ) {
            return false;
        }
        s.get_option("device")
            .or_else(|| s.get_option("ifname"))
            .map(str::trim)
            == Some(target.as_str())
    })
}

/// Returns an actionable Chinese warning when a PPPoE interface's `option ipv6` setting
/// mismatches the presence of a static `@{iface_name}` `dhcpv6` companion:
/// - `ipv6='1'` without companion: OpenWrt `/lib/netifd/proto/ppp.sh` does NOT set `AUTOIPV6=1`
///   and will NOT spawn `<iface>_6` / `odhcp6c`, breaking DHCPv6-PD delegation.
/// - `ipv6='auto'` (or empty) with active companion: risks dual `odhcp6c` conflict.
pub(crate) fn pppoe_ipv6_mode_warning(
    proto: &str,
    ipv6_opt: &str,
    has_companion: bool,
    iface_name: &str,
) -> String {
    if !proto.eq_ignore_ascii_case("pppoe") {
        return String::new();
    }
    let v = ipv6_opt.trim();
    if v == "1" && !has_companion {
        return format!(
            "接口 {iface_name} 当前配置为 ipv6='1'，但未检测到启用的静态 @{iface_name} dhcpv6 伴生接口（如 wan6）。OpenWrt ppp.sh 在 ipv6='1' 时不会自动创建 {iface_name}_6 子接口与 odhcp6c，会导致无法获取 DHCPv6-PD 前缀；请将 IPv6 改为「auto（自动创建 _6 获取 PD）」或新建绑定 @{iface_name} 的 dhcpv6 接口。"
        );
    }
    if (v.is_empty() || v.eq_ignore_ascii_case("auto")) && has_companion {
        return format!(
            "接口 {iface_name} 已有启用的静态 @{iface_name} dhcpv6 伴生接口，若保持 ipv6='auto' 将派生 {iface_name}_6 引发双 odhcp6c 冲突，建议改为「1（仅基础 IPv6，配合独立 wan6）」。"
        );
    }
    String::new()
}
