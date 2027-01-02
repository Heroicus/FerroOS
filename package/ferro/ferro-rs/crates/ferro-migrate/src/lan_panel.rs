// SPDX-License-Identifier: GPL-2.0-only
//! G100S-17N3: preserve the physical jack across the direct-GE label change.
//! The inverse of this permutation is not itself, so never cascade text replaces.

use std::{fs, io, path::PathBuf};

use ferro_common::atomic_io;
use ferro_common::sha256::sha256_hex;
use ferro_common::uci::{validate_uci_strict, UciPackage, UciSection};

use crate::env::Env;

const LAYOUT: &str = "g100s_port_layout";
const PENDING: &str = "g100s_port_pending";
const PANEL: &str = "panel-v1";
const PACKAGES: &[&str] = &[
    "network",
    "zte_iptv",
    "iptv",
    "pon",
    "ferro_uplink",
    "ferro_sec_guard",
    "ferro_iface_limits",
    "firewall",
];

pub(crate) fn active(env: &Env) -> bool {
    // Live U-Boot /chosen/bootargs vid= is authoritative on unified 17N3 images:
    // NEVER permute a G100P-17N3 (vid=10) or any non-G100S-17N3 board's UCI config,
    // even if a stale /zte,lan-panel-v1 marker exists. When vid= is absent (e.g.
    // host unit fixtures), fall back to the DT marker + board name.
    if let Some(vid) = env.chosen_bootargs_vid() {
        if vid != 14 {
            return false;
        }
    }
    (env.is_regular_file("/proc/device-tree/zte,lan-panel-v1")
        || env.is_regular_file("/sys/firmware/devicetree/base/zte,lan-panel-v1"))
        && matches!(
            env.board_name().as_str(),
            "zte,g100s-17n3" | "zte,zxen-g100s-17n3"
        )
}

fn rename(base: &str) -> &str {
    match base {
        "lan5" => "lan2", // SMAC0, PHY 0x0a
        "lan2" => "lan3",
        "lan3" => "lan4",
        "lan4" => "lan5",
        _ => base,
    }
}

fn fields(pkg: &str, sec: &UciSection) -> &'static [&'static str] {
    match (pkg, sec.stype()) {
        ("network", "device") => &["name", "ifname", "ports"],
        ("network", "bridge-vlan") => &["device", "ports"],
        ("network", "interface") => &["device", "ifname", "ferro_bridge_port"],
        ("network", "bridge-port") | ("firewall", "zone" | "rule") => &["device"],
        ("zte_iptv" | "iptv", _) if sec.name() == Some("main") || sec.stype() == "iptv" => &[
            "lan_ports",
            "_pulled_ports",
            "_pulled_port_specs",
            "wan_dev",
        ],
        ("pon", _) if sec.name() == Some("main") => &[
            "_l2br_pulled_ports",
            "_l2br_pulled_specs",
            "_l2br_pulled_bvlan",
        ],
        ("ferro_uplink", "uplink") => &["lan_port", "saved_pon_device"],
        ("ferro_sec_guard", "guard") => &["trusted_port", "trusted_ports"],
        ("ferro_iface_limits", "iface_limit") if sec.get("kind") != Some("ssid") => &["ifname"],
        _ => &[],
    }
}

// Only a complete netdev name, optionally with a numeric VLAN or DSA flags,
// may be remapped. A bridge-vlan snapshot stores "logical-section|port:flags".
fn rewrite_value(out: &mut String, value: &str, snapshot: bool) {
    const DELIMS: [char; 7] = [' ', '\t', '\r', '\n', ',', '\'', '"'];
    for word in value.split_inclusive(DELIMS) {
        let spec = word.trim_end_matches(DELIMS);
        let port = if snapshot {
            spec.split_once('|').map_or("", |(_, p)| p)
        } else {
            spec.strip_prefix('!').unwrap_or(spec)
        };
        let dev = port.split(':').next().unwrap_or_default();
        let base = match dev.split_once('.') {
            Some((name, vlan)) if vlan.parse::<u16>().is_ok() => name,
            _ => dev,
        };
        let prefix = spec.len() - port.len();
        out.push_str(&word[..prefix]);
        out.push_str(rename(base));
        out.push_str(&word[prefix + base.len()..]);
    }
}

// UciPackage::set_list replaces the entire list, losing its inline comments.
// Use the parsed section to select keys but edit just the raw value in place.
pub(crate) fn rewrite(pkg: &str, text: &str) -> String {
    let doc = UciPackage::parse(text);
    let mut sections = doc.sections().iter();
    let mut allowed: &[&str] = &[];
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        let body = line.split('#').next().unwrap_or_default();
        let (kind, rest) = body
            .trim_start()
            .split_once(char::is_whitespace)
            .unwrap_or(("", ""));
        if kind == "config" {
            allowed = sections.next().map_or(&[], |s| fields(pkg, s));
        } else if matches!(kind, "option" | "list") {
            if let Some((key, value)) = rest.trim_start().split_once(char::is_whitespace) {
                let key = key.trim_matches(['\'', '"']);
                if allowed.contains(&key) {
                    out.push_str(&body[..body.len() - value.len()]);
                    rewrite_value(&mut out, value, key == "_l2br_pulled_bvlan");
                    out.push_str(&line[body.len()..]);
                    continue;
                }
            }
        }
        out.push_str(line);
    }
    out
}

struct Change {
    path: PathBuf,
    mode: u32,
    old: String,
    new: String,
}

impl Change {
    fn record(&self, pkg: &str) -> String {
        format!(
            "{pkg} {} {}",
            sha256_hex(self.old.as_bytes()),
            sha256_hex(self.new.as_bytes())
        )
    }

    fn save(&self, from: &str, to: &str) -> Result<(), String> {
        if fs::read_to_string(&self.path).as_deref().ok() != Some(from) {
            return Err("LAN panel: configuration changed during migration".into());
        }
        atomic_io::write_atomic_str(&self.path, to, self.mode)
            .map_err(|e| format!("LAN panel: write failed: {e}"))?;
        if fs::read_to_string(&self.path).as_deref().ok() != Some(to) {
            return Err("LAN panel: readback failed".into());
        }
        Ok(())
    }
}

// Prepare the entire change set before touching any file. Persist only digests
// in the existing migration package, not a second copy of credentials. On a
// power cut a file is either the original or the atomically replaced version.
fn plan(env: &Env, pending: &[&str]) -> Result<(Vec<Change>, Vec<String>), String> {
    let mut changes = Vec::new();
    let mut records = Vec::new();
    let mut matched = 0;
    for &pkg in PACKAGES {
        let record = pending
            .iter()
            .find(|s| s.split_once(' ').is_some_and(|p| p.0 == pkg));
        if !pending.is_empty() && record.is_none() {
            continue;
        }
        let path = env.path(&format!("/etc/config/{pkg}"));
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound && record.is_none() => continue,
            _ => return Err(format!("LAN panel: unavailable or non-regular {pkg}")),
        }
        let old = fs::read_to_string(&path).map_err(|e| format!("LAN panel: read {pkg}: {e}"))?;
        if let Some(record) = record {
            matched += 1;
            if record.split_whitespace().nth(2) == Some(sha256_hex(old.as_bytes()).as_str()) {
                continue;
            }
        }
        let new = rewrite(pkg, &old);
        if old == new && record.is_none() {
            continue;
        }
        validate_uci_strict(&new).map_err(|_| format!("LAN panel: invalid UCI in {pkg}"))?;
        let mode = atomic_io::file_mode(&path).unwrap_or(0o600) & 0o777;
        let change = Change {
            path,
            mode,
            old,
            new,
        };
        let expected = change.record(pkg);
        if record.is_some_and(|r| *r != expected) {
            return Err(format!("LAN panel: conflicting edits in {pkg}"));
        }
        records.push(expected);
        changes.push(change);
    }
    if matched != pending.len() {
        return Err("LAN panel: invalid migration journal".into());
    }
    Ok((changes, records))
}

pub(crate) fn migrate(env: &Env, upgrade: bool) -> Result<(), String> {
    if !active(env) {
        return Ok(());
    }
    let mut state = env
        .load_uci_or_empty("ferroos")
        .map_err(|e| e.to_string())?;
    if state.get("migration", LAYOUT).is_some() {
        return Ok(());
    }
    state.ensure_named_section("migration", "migration");
    let pending = state.get_list("migration", PENDING);
    // Some interrupted old installs retain bootstrap_mode=fresh. Prefer
    // positive restore evidence over that stale phase tag, never over a
    // completed layout marker (same-version upgrade and repeated boots).
    let restored = env.read_trimmed("/tmp/zwrt-config-restored").as_deref() == Some("ok")
        || env
            .read_to_string("/overlay/.zwrt/config-restored.json")
            .is_some_and(|s| {
                ferro_common::manifest::ConfigRestoredMarker::parse(&s).is_ok_and(|m| m.is_ok())
            });
    if upgrade || restored || !pending.is_empty() {
        let (changes, records) = plan(env, &pending)?;
        if pending.is_empty() && !changes.is_empty() {
            let refs: Vec<_> = records.iter().map(String::as_str).collect();
            state.set_list("migration", PENDING, &refs);
            state
                .save_if_dirty()
                .map_err(|e| format!("LAN panel: journal: {e}"))?;
        }
        for (idx, change) in changes.iter().enumerate() {
            if let Err(e) = change.save(&change.old, &change.new) {
                // Roll back only writes matching our exact postimage. The
                // journal survives any failed rollback for the next boot.
                for prior in changes[..=idx].iter().rev() {
                    let _ = prior.save(&prior.new, &prior.old);
                }
                return Err(e);
            }
        }
    }
    state.delete_option("migration", PENDING);
    state.set("migration", LAYOUT, PANEL);
    state
        .save_if_dirty()
        .map_err(|e| format!("LAN panel: commit: {e}"))?;
    Ok(())
}
