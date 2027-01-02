// SPDX-License-Identifier: GPL-2.0-only
//! Pure, zero-hardware-dependency MAC, WAN-binding, and cross-platform physical
//! WAN port topology helpers shared across FerroOS core crates and platform adapters.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::uci::{UciPackage, UciSection};

#[inline]
pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(10 + (b - b'a')),
        b'A'..=b'F' => Some(10 + (b - b'A')),
        _ => None,
    }
}

/// Strictly parse a 17-byte colon-separated unicast non-zero MAC address (`xx:xx:xx:xx:xx:xx`).
/// Rejects multicast/broadcast (bit 0 of first octet) and all-zero MACs.
pub fn parse_mac_colon(s: &str) -> Option<[u8; 6]> {
    let bytes = s.trim().as_bytes();
    if bytes.len() != 17 {
        return None;
    }
    let mut out = [0u8; 6];
    for i in 0..6 {
        let pos = i * 3;
        if i < 5 && bytes[pos + 2] != b':' {
            return None;
        }
        let hi = hex_nibble(bytes[pos])?;
        let lo = hex_nibble(bytes[pos + 1])?;
        out[i] = (hi << 4) | lo;
    }
    if (out[0] & 0x01) != 0 || out == [0; 6] {
        return None;
    }
    Some(out)
}

/// Parse a unicast non-zero MAC address accepting `xx:xx:xx:xx:xx:xx`, `xx-xx-xx-xx-xx-xx`,
/// or 12 raw hex digits (`xxxxxxxxxxxx`). Rejects multicast/broadcast and all-zero MACs.
pub fn parse_mac_flexible(s: &str) -> Option<[u8; 6]> {
    let bytes = s.trim().as_bytes();
    let mut clean = [0u8; 12];

    if bytes.len() == 17 && (bytes[2] == b':' || bytes[2] == b'-') {
        let sep = bytes[2];
        for i in 0..6usize {
            let pos = i * 3;
            if i < 5 && bytes[pos + 2] != sep {
                return None;
            }
            clean[i * 2] = bytes[pos];
            clean[i * 2 + 1] = bytes[pos + 1];
        }
    } else if bytes.len() == 12 {
        clean.copy_from_slice(bytes);
    } else {
        return None;
    }

    let mut mac = [0u8; 6];
    for i in 0..6 {
        let hi = hex_nibble(clean[i * 2])?;
        let lo = hex_nibble(clean[i * 2 + 1])?;
        mac[i] = (hi << 4) | lo;
    }
    if (mac[0] & 0x01) != 0 || mac == [0; 6] {
        return None;
    }
    Some(mac)
}

/// Format a 6-byte MAC address as lowercase colon-separated hex (`xx:xx:xx:xx:xx:xx`).
pub fn format_mac_colon(mac: &[u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Increment only the 24-bit NIC part of a MAC address. Carry never alters the OUI prefix.
pub fn mac_add_offset(base: &[u8; 6], offset: u32) -> [u8; 6] {
    let nic = (((base[3] as u32) << 16) | ((base[4] as u32) << 8) | (base[5] as u32))
        .wrapping_add(offset)
        & 0x00ff_ffff;
    [
        base[0],
        base[1],
        base[2],
        ((nic >> 16) & 0xff) as u8,
        ((nic >> 8) & 0xff) as u8,
        (nic & 0xff) as u8,
    ]
}

/// Canonical PON label MAC (`factory_base_mac + 8` on the 24-bit NIC suffix).
pub fn pon_label(base: [u8; 6]) -> [u8; 6] {
    mac_add_offset(&base, 8)
}

/// Format `pon_label` from a factory MAC string, returning empty string if invalid.
pub fn pon_label_text(factory: &str) -> String {
    parse_mac_flexible(factory)
        .map(pon_label)
        .map(|m| format_mac_colon(&m))
        .unwrap_or_default()
}

/// Split a Linux interface / VLAN sub-interface name (`"pon"`, `"pon.41"`, `"eth0.100"`)
/// into `(base_device, vlan_id)` where `vlan_id == 0` means untagged.
pub fn wan_binding_device(name: &str) -> Option<(&str, u16)> {
    if name.is_empty()
        || name.len() >= 16
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
    {
        return None;
    }
    match name.split_once('.') {
        Some((base, tag)) if !base.is_empty() => {
            let vid = tag.parse::<u16>().ok()?;
            (1..=4094).contains(&vid).then_some((base, vid))
        }
        Some(_) => None,
        None => Some((name, 0)),
    }
}

const WAN_STR_SET_MAX_ITEMS: usize = 32;
const WAN_STR_SET_MAX_LEN: usize = 32;

#[derive(Clone, Debug, Default)]
struct WanStrSet {
    items: Vec<String>,
}

impl WanStrSet {
    fn add(&mut self, val: &str) {
        if val.is_empty() || val.len() >= WAN_STR_SET_MAX_LEN {
            return;
        }
        if self.items.iter().any(|existing| existing == val) {
            return;
        }
        if self.items.len() < WAN_STR_SET_MAX_ITEMS {
            self.items.push(val.to_string());
        }
    }

    fn add_words(&mut self, words: &str) {
        if words.is_empty() {
            return;
        }
        let mut end = words.len().min(255);
        while end > 0 && !words.is_char_boundary(end) {
            end -= 1;
        }
        for tok in words[..end].split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
            if !tok.is_empty() {
                self.add(tok);
            }
        }
    }

    fn len(&self) -> usize {
        self.items.len()
    }

    fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    fn as_slice(&self) -> &[String] {
        &self.items
    }
}

/// Strip `@link` and `.vlan` suffixes from a Linux interface name.
pub fn strip_vlan_or_link(input: &str) -> &str {
    let s = match input.find('@') {
        Some(idx) => &input[..idx],
        None => input,
    };
    match s.find('.') {
        Some(idx) => &s[..idx],
        None => s,
    }
}

fn resolve_topo_path(sysroot: Option<&Path>, abs_path: &str) -> PathBuf {
    match sysroot {
        Some(root) if !root.as_os_str().is_empty() && root != Path::new("/") => {
            root.join(abs_path.trim_start_matches('/'))
        }
        _ => PathBuf::from(abs_path),
    }
}

fn topo_exists(sysroot: Option<&Path>, abs_path: &str) -> bool {
    fs::metadata(resolve_topo_path(sysroot, abs_path)).is_ok()
}

fn topo_read_link(sysroot: Option<&Path>, abs_path: &str) -> Option<String> {
    let target = fs::read_link(resolve_topo_path(sysroot, abs_path)).ok()?;
    Some(target.to_string_lossy().into_owned())
}

fn topo_read_dir_names(sysroot: Option<&Path>, abs_path: &str) -> Option<Vec<String>> {
    let rd = fs::read_dir(resolve_topo_path(sysroot, abs_path)).ok()?;
    let mut names = Vec::new();
    for entry in rd.flatten() {
        if let Some(s) = entry.file_name().to_str() {
            names.push(s.to_string());
        }
    }
    names.sort();
    Some(names)
}

fn topo_driver_basename(sysroot: Option<&Path>, ifname: &str) -> Option<String> {
    let link = topo_read_link(sysroot, &format!("/sys/class/net/{ifname}/device/driver"))?;
    if link.is_empty() {
        return None;
    }
    let base = match link.rfind('/') {
        Some(idx) => &link[idx + 1..],
        None => link.as_str(),
    };
    Some(base.to_string())
}

fn topo_extract_json_str(json: &str, key: &str, out: &mut WanStrSet) {
    if json.is_empty() {
        return;
    }
    let pat = format!("\"{key}\"");
    let Some(pos) = json.find(&pat) else {
        return;
    };
    let rest = &json[pos + pat.len()..];
    let rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == ':');
    let Some(rest) = rest.strip_prefix('"') else {
        return;
    };
    let val_bytes = rest.as_bytes();
    let end = val_bytes
        .iter()
        .position(|&b| b == b'"')
        .unwrap_or(val_bytes.len())
        .min(31);
    if end > 0 {
        if let Ok(val) = std::str::from_utf8(&val_bytes[..end]) {
            out.add(val);
        }
    }
}

fn topo_ubus_network_status(sysroot: Option<&Path>, net_name: &str) -> Option<String> {
    if sysroot.is_some() {
        return None;
    }
    let ubus = Path::new("/bin/ubus");
    let meta = fs::metadata(ubus).ok()?;
    if (meta.permissions().mode() & 0o111) == 0 {
        return None;
    }
    let obj = format!("network.interface.{net_name}");
    let output = Command::new(ubus)
        .env_remove("LD_PRELOAD")
        .args(["call", &obj, "status"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&output.stdout).into_owned())
}

fn uci_sec_first<'a>(sec: &'a UciSection, key: &str) -> Option<&'a str> {
    sec.get(key)
        .or_else(|| sec.get_list(key).into_iter().next())
}

fn uci_sec_bool(sec: &UciSection, key: &str, defval: bool) -> bool {
    let Some(v) = uci_sec_first(sec, key) else {
        return defval;
    };
    if v.is_empty() {
        return defval;
    }
    if v == "1"
        || v.eq_ignore_ascii_case("true")
        || v.eq_ignore_ascii_case("yes")
        || v.eq_ignore_ascii_case("on")
        || v.eq_ignore_ascii_case("enabled")
    {
        return true;
    }
    if v == "0"
        || v.eq_ignore_ascii_case("false")
        || v.eq_ignore_ascii_case("no")
        || v.eq_ignore_ascii_case("off")
        || v.eq_ignore_ascii_case("disabled")
    {
        return false;
    }
    defval
}

fn uci_sec_for_each<F: FnMut(&str)>(sec: &UciSection, key: &str, mut f: F) {
    if let Some(v) = sec.get(key) {
        f(v);
    }
    for v in sec.get_list(key) {
        f(v);
    }
}

fn is_virtual_wan_name(ifname: &str) -> bool {
    if ifname.is_empty()
        || ifname == "lo"
        || ifname == "mini-olt"
        || ifname == "fttr0"
        || ifname.starts_with('@')
    {
        return true;
    }
    const VIRTUAL_PREFIXES: &[&str] = &[
        "br-",
        "pppoe-",
        "ppp",
        "tun",
        "tap",
        "wg",
        "sit",
        "gre",
        "ip6tnl",
        "veth",
        "docker",
        "ifb",
        "dummy",
        "xfrm",
        "teql",
        "mihomo",
        "sing",
        "utun",
    ];
    VIRTUAL_PREFIXES.iter().any(|p| ifname.starts_with(p))
}

fn is_pon_port_generic(sysroot: Option<&Path>, ifname: &str) -> bool {
    if ifname.is_empty() {
        return false;
    }
    if topo_driver_basename(sysroot, ifname).as_deref() == Some("zx279133-pon") {
        return true;
    }
    ifname == "pon"
        && (topo_exists(sysroot, "/proc/device-tree/soc/pon@17000000")
            || topo_exists(sysroot, "/proc/device-tree/soc/ethernet@19000000/pon")
            || topo_exists(sysroot, "/proc/device-tree/soc/pon"))
}

fn is_eligible_generic_wan_port(sysroot: Option<&Path>, ifname: &str) -> bool {
    if is_virtual_wan_name(ifname) || ifname.contains('.') || ifname.contains('@') {
        return false;
    }
    let net_p = format!("/sys/class/net/{ifname}");
    if !topo_exists(sysroot, &net_p) {
        return false;
    }
    if topo_exists(sysroot, &format!("{net_p}/bridge"))
        || topo_exists(sysroot, &format!("{net_p}/brport"))
        || topo_exists(sysroot, &format!("{net_p}/dsa"))
    {
        return false;
    }
    if topo_driver_basename(sysroot, ifname).as_deref() == Some("zx279133-lan-conduit") {
        return false;
    }
    if let Some(target) = topo_read_link(sysroot, &net_p) {
        if target.contains("/virtual/") {
            return false;
        }
    }
    if topo_exists(sysroot, &format!("{net_p}/phys_switch_id")) {
        return true;
    }
    // Check `lower_*` symlinks: DSA user ports point to a DSA conduit (`dsa` dir or conduit driver)
    // and are physical ports themselves; other stacked interfaces (VLAN/macvlan/etc.) should
    // keep recursing to their underlying physical netdev.
    if let Some(entries) = topo_read_dir_names(sysroot, &net_p) {
        let mut has_lower = false;
        for name in entries {
            if let Some(lower) = name.strip_prefix("lower_") {
                if !lower.is_empty() {
                    has_lower = true;
                    if topo_exists(sysroot, &format!("/sys/class/net/{lower}/dsa"))
                        || topo_driver_basename(sysroot, lower).as_deref()
                            == Some("zx279133-lan-conduit")
                    {
                        return true;
                    }
                }
            }
        }
        if has_lower {
            return false;
        }
    }
    true
}

fn resolve_generic_phys_recursive(
    sysroot: Option<&Path>,
    dev: &str,
    via_bridge: bool,
    depth: u32,
    out: &mut WanStrSet,
) {
    if dev.is_empty() || depth > 6 {
        return;
    }

    let is_br = topo_exists(sysroot, &format!("/sys/class/net/{dev}/bridge"));
    let is_brport = topo_exists(sysroot, &format!("/sys/class/net/{dev}/brport"));

    if via_bridge || is_brport {
        let base = strip_vlan_or_link(dev);
        if is_pon_port_generic(sysroot, base) {
            out.add(base);
            return;
        }
        if !is_br {
            return;
        }
    }

    if !via_bridge && !is_br && !is_brport {
        if is_eligible_generic_wan_port(sysroot, dev) {
            out.add(dev);
            return;
        }
        let base = strip_vlan_or_link(dev);
        if is_pon_port_generic(sysroot, base) {
            out.add(base);
            return;
        }
        if base != dev && is_eligible_generic_wan_port(sysroot, base) {
            out.add(base);
            return;
        }
    }

    if let Some(entries) = topo_read_dir_names(sysroot, &format!("/sys/class/net/{dev}")) {
        for name in entries {
            if let Some(lower) = name.strip_prefix("lower_") {
                if !lower.is_empty() {
                    resolve_generic_phys_recursive(
                        sysroot,
                        lower,
                        via_bridge || is_br,
                        depth + 1,
                        out,
                    );
                }
            }
        }
    }

    if !via_bridge && !is_br && !is_brport {
        let base = strip_vlan_or_link(dev);
        if base != dev {
            resolve_generic_phys_recursive(sysroot, base, false, depth + 1, out);
        }
    }
}

fn load_uci_doc(sysroot: Option<&Path>, abs_path: &str) -> Option<UciPackage> {
    let text = fs::read_to_string(resolve_topo_path(sysroot, abs_path)).ok()?;
    Some(UciPackage::parse(&text))
}

fn collect_wan_networks_generic(sysroot: Option<&Path>, cand_devs: &mut WanStrSet) -> WanStrSet {
    let mut wan_nets = WanStrSet::default();
    if let Some(fw_doc) = load_uci_doc(sysroot, "/etc/config/firewall") {
        for s in fw_doc.sections_of_type("zone") {
            let zname = uci_sec_first(s, "name").unwrap_or("");
            let masq = uci_sec_bool(s, "masq", false);
            if zname != "wan" && !masq {
                continue;
            }
            uci_sec_for_each(s, "network", |v| wan_nets.add_words(v));
            uci_sec_for_each(s, "device", |v| cand_devs.add_words(v));
        }
    }
    if wan_nets.is_empty() {
        wan_nets.add("wan");
        wan_nets.add("wan6");
    }
    wan_nets
}

fn collect_uci_net_devs_generic(
    sysroot: Option<&Path>,
    net_doc: &UciPackage,
    net_name: &str,
    cand_devs: &mut WanStrSet,
) {
    let ifc = net_doc
        .sections_of_type("interface")
        .into_iter()
        .find(|s| s.name() == Some(net_name));
    let start_cnt = cand_devs.len();

    if let Some(ifc) = ifc {
        let proto = uci_sec_first(ifc, "proto").unwrap_or("");
        if uci_sec_bool(ifc, "disabled", false)
            || !uci_sec_bool(ifc, "auto", true)
            || proto == "none"
        {
            return;
        }
        uci_sec_for_each(ifc, "device", |v| cand_devs.add_words(v));
        uci_sec_for_each(ifc, "ifname", |v| cand_devs.add_words(v));
    }

    let end_cnt = cand_devs.len();
    let collected: Vec<String> = cand_devs.as_slice()[start_cnt..end_cnt].to_vec();
    for dname in &collected {
        let dbase = strip_vlan_or_link(dname);
        for s in net_doc.sections_of_type("device") {
            let nm = uci_sec_first(s, "name").or_else(|| s.name());
            let Some(nm) = nm else {
                continue;
            };
            if nm != dname && nm != dbase {
                continue;
            }
            let dtype = uci_sec_first(s, "type").unwrap_or("");
            let dev_is_br = dtype == "bridge" || nm.starts_with("br-");

            uci_sec_for_each(s, "ifname", |v| cand_devs.add_words(v));
            if !dev_is_br {
                uci_sec_for_each(s, "ports", |v| cand_devs.add_words(v));
            } else {
                uci_sec_for_each(s, "ports", |v| {
                    for tok in v.split(|c: char| matches!(c, ' ' | '\t' | ',' | '\r' | '\n')) {
                        if tok.is_empty() {
                            continue;
                        }
                        let before_colon = tok.split(':').next().unwrap_or("");
                        let tbase = strip_vlan_or_link(before_colon);
                        if is_pon_port_generic(sysroot, tbase) {
                            cand_devs.add(tbase);
                        }
                    }
                });
            }
        }
    }

    if let Some(json) = topo_ubus_network_status(sysroot, net_name) {
        topo_extract_json_str(&json, "device", cand_devs);
        topo_extract_json_str(&json, "l3_device", cand_devs);
    }
}

/// Pure-generic physical WAN port collector reading `/etc/config/firewall`,
/// `/etc/config/network`, and `/sys/class/net` with zero vendor ioctl dependencies.
///
/// Works identically across x86_64, MediaTek Filogic (BPI-R4 / BT8 / GL-MT3600BE),
/// Rockchip (NanoPi R6S/R6C), Realtek Taurus, and ZTE boards.
pub fn collect_wan_phys_ports(sysroot: Option<&Path>) -> Vec<String> {
    let mut cand_devs = WanStrSet::default();
    let mut phys_ports = WanStrSet::default();

    let wan_nets = collect_wan_networks_generic(sysroot, &mut cand_devs);
    if let Some(net_doc) = load_uci_doc(sysroot, "/etc/config/network") {
        for net_name in wan_nets.as_slice() {
            collect_uci_net_devs_generic(sysroot, &net_doc, net_name, &mut cand_devs);
        }
    }

    for dev in cand_devs.as_slice() {
        resolve_generic_phys_recursive(sysroot, dev, false, 0, &mut phys_ports);
    }

    let mut ordered = Vec::with_capacity(phys_ports.len());
    for pass in 0..2 {
        for item in phys_ports.as_slice() {
            let is_pon = item == "pon";
            if (pass == 0) != is_pon {
                continue;
            }
            ordered.push(item.clone());
        }
    }
    ordered
}

/// Pure-generic `(ifindex, vlan_id)` resolver for a logical UCI WAN interface
/// reading `/etc/config/network` and `/sys/class/net/<base>/ifindex`.
pub fn resolve_generic_wan_binding(sysroot: Option<&Path>, logical_wan: &str) -> Option<(u32, u16)> {
    let net_doc = load_uci_doc(sysroot, "/etc/config/network")?;
    let ifc = net_doc
        .sections_of_type("interface")
        .into_iter()
        .find(|s| s.name() == Some(logical_wan))?;
    let raw_dev = uci_sec_first(ifc, "device").or_else(|| uci_sec_first(ifc, "ifname"))?;
    let dev_tok = raw_dev.split_ascii_whitespace().next()?;
    let (base, vlan_id) = wan_binding_device(dev_tok)?;
    let ifindex = fs::read_to_string(resolve_topo_path(
        sysroot,
        &format!("/sys/class/net/{base}/ifindex"),
    ))
    .ok()
    .and_then(|s| s.trim().parse::<u32>().ok())
    .unwrap_or(0);
    Some((ifindex, vlan_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mac_parsers_and_pon_label() {
        assert_eq!(
            parse_mac_colon("aa:bb:cc:dd:ee:ff"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(parse_mac_colon("aa-bb-cc-dd-ee-ff"), None);
        assert_eq!(parse_mac_colon("01:00:5e:00:00:01"), None);
        assert_eq!(parse_mac_colon("00:00:00:00:00:00"), None);

        assert_eq!(
            parse_mac_flexible("AA-BB-CC-DD-EE-FF"),
            Some([0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff])
        );
        assert_eq!(
            parse_mac_flexible("02010203fffa"),
            Some([0x02, 0x01, 0x02, 0x03, 0xff, 0xfa])
        );
        assert_eq!(parse_mac_flexible("ff:ff:ff:ff:ff:ff"), None);
        assert_eq!(parse_mac_flexible("000000000000"), None);

        let base = [0x02, 1, 2, 3, 0xff, 0xfa];
        assert_eq!(pon_label(base), [0x02, 1, 2, 4, 0, 2]);
        assert_eq!(pon_label_text("02:01:02:03:FF:FA"), "02:01:02:04:00:02");
        assert_eq!(format_mac_colon(&[0x02, 1, 2, 4, 0, 2]), "02:01:02:04:00:02");
    }

    #[test]
    fn wan_binding_device_parses_tagged_and_untagged() {
        assert_eq!(wan_binding_device("pon"), Some(("pon", 0)));
        assert_eq!(wan_binding_device("pon.41"), Some(("pon", 41)));
        assert_eq!(wan_binding_device("eth0.4094"), Some(("eth0", 4094)));
        assert_eq!(wan_binding_device("pon.0"), None);
        assert_eq!(wan_binding_device("pon.4095"), None);
        assert_eq!(wan_binding_device(".41"), None);
        assert_eq!(wan_binding_device(""), None);
    }

    #[test]
    fn collect_wan_phys_ports_resolves_non_zte_topologies_and_rejects_bridge_slaves() {
        let dir = std::env::temp_dir().join(format!(
            "ferro_common_wan_topo_{}_{}",
            std::process::id(),
            crate::tx::monotonic_ms()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth1")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/eth0/dsa")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/wan")).unwrap();
        fs::write(dir.join("sys/class/net/wan/phys_switch_id"), "00112233\n").unwrap();
        fs::create_dir_all(dir.join("sys/class/net/lan1/brport")).unwrap();
        fs::create_dir_all(dir.join("sys/class/net/br-lan/bridge")).unwrap();
        fs::write(dir.join("sys/class/net/eth1/ifindex"), "3\n").unwrap();

        fs::write(
            dir.join("etc/config/firewall"),
            "config zone\n\
             \toption name 'wan'\n\
             \tlist network 'wan'\n\
             \tlist network 'wan2'\n\
             \tlist network 'wan_br'\n\
             \toption masq '1'\n",
        )
        .unwrap();
        fs::write(
            dir.join("etc/config/network"),
            "config interface 'wan'\n\
             \toption proto 'pppoe'\n\
             \toption device 'eth1.41'\n\n\
             config interface 'wan2'\n\
             \toption proto 'dhcp'\n\
             \toption device 'wan'\n\n\
             config interface 'wan_br'\n\
             \toption proto 'dhcp'\n\
             \toption device 'lan1'\n",
        )
        .unwrap();

        let ports = collect_wan_phys_ports(Some(&dir));
        assert_eq!(ports, vec!["eth1".to_string(), "wan".to_string()]);
        assert_eq!(resolve_generic_wan_binding(Some(&dir), "wan"), Some((3, 41)));

        let _ = fs::remove_dir_all(&dir);
    }
}
