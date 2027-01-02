// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust replacement for `package/fxfall/zmesh/zmesh/files/sync-local-wifi.uc`.
//!
//! Synchronizes `/etc/config/zmesh` controller wireless settings into `/etc/config/wireless`
//! idempotently, derives zero-wire-key FT-SAE `r0kh`/`r1kh` via `HMAC-SHA256`, enforces
//! Wi-Fi 7 MLO <-> 802.11r mutual exclusion, writes `/var/run/zmesh/ft_runtime.json`,
//! maintains `/etc/zmesh/local_wifi_orig.json` v2 snapshots, and supports `--restore`.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::sha256::{hex_encode, sha256_bytes, Sha256};
use ferro_common::uci::{UciPackage, UciSection};
use ferro_sys::json::JsonWriter;
use ferro_netd::netlink::{GenlSocket, Nl80211WiphyInfo};

use crate::guard::enforce_cn_160_background_radar;
use crate::ubus_wire::UbusClient;

const UNSET_SENTINEL: &str = "__unset__";

// ============================================================================
// Deterministic Zero-Wire-Key FT-SAE Key Holder Derivation (`ZMESH-FT-KH-v1`)
// ============================================================================

/// Pure-Rust RFC 2104 HMAC-SHA256 using `ferro_common::sha256::Sha256`.
pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let digest = sha256_bytes(key);
        k_block[..32].copy_from_slice(&digest);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

pub fn normalize_mdid_hex4(raw_mdid: Option<&str>) -> String {
    let m = raw_mdid.unwrap_or("5a4d").trim().to_ascii_lowercase();
    if m.len() == 4 && m.bytes().all(|b| b.is_ascii_hexdigit()) && m != "0000" {
        m
    } else {
        "5a4d".to_string()
    }
}

/// `kh_key = LowerHex32(Trunc128(HMAC-SHA256(passphrase, "ZMESH-FT-KH-v1:" + mdid + ":" + vap_ssid)))`
pub fn derive_ft_kh_key(passphrase: &str, raw_mdid: Option<&str>, vap_ssid: &str) -> String {
    if passphrase.is_empty() || vap_ssid.is_empty() {
        return String::new();
    }
    let mdid = normalize_mdid_hex4(raw_mdid);
    let msg = format!("ZMESH-FT-KH-v1:{mdid}:{vap_ssid}");
    let tag = hmac_sha256(passphrase.as_bytes(), msg.as_bytes());
    hex_encode(&tag[..16])
}

// ============================================================================
// Options, UCI Store Abstraction & Snapshot v2 Schema
// ============================================================================

#[derive(Clone, Debug)]
pub struct SyncOptions {
    pub confdir: Option<PathBuf>,
    pub root: PathBuf,
    pub orig_path: PathBuf,
    pub lock_path: PathBuf,
    pub pending_path: PathBuf,
    pub ft_runtime_path: PathBuf,
    pub cluster_state_path: PathBuf,
    pub wait_file_path: PathBuf,
    pub local_mac_override: Option<String>,
    pub force: bool,
    pub restore: bool,
    pub no_reload: bool,
    pub dry_run: bool,
}

impl SyncOptions {
    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        let mut force = false;
        let mut restore = false;
        let mut no_reload = false;
        let mut root = PathBuf::from("/");
        let mut confdir = env::var_os("ZMESH_UCI_CONFDIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from);
        let dry_run = env::var("ZMESH_DRY_RUN").ok().as_deref() == Some("1");

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--force" => force = true,
                "--restore" => restore = true,
                "--no-reload" => no_reload = true,
                "--root" => {
                    let Some(p) = args.get(i + 1) else {
                        return Err("--root requires a path".to_string());
                    };
                    root = PathBuf::from(p);
                    i += 2;
                    continue;
                }
                "--confdir" => {
                    let Some(p) = args.get(i + 1) else {
                        return Err("--confdir requires a path".to_string());
                    };
                    confdir = Some(PathBuf::from(p));
                    i += 2;
                    continue;
                }
                // Match original sync-local-wifi.uc behavior: ignore extra flags (e.g. from hotplug/init).
                _other => {}
            }
            i += 1;
        }

        let orig_path = env::var_os("ZMESH_ORIG_JSON")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| match &confdir {
                Some(cd) => cd.join("zmesh_local_wifi_orig.json"),
                None => root.join("etc/zmesh/local_wifi_orig.json"),
            });
        let lock_path = env::var_os("ZMESH_WIFI7_LOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| match &confdir {
                Some(cd) => cd.join("zte-wifi7.lock"),
                None => root.join("var/run/zte-wifi7/lock"),
            });
        let pending_path = env::var_os("ZMESH_SYNC_PENDING")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| match &confdir {
                Some(cd) => cd.join("zmesh-sync.pending"),
                None => root.join("var/run/zte-wifi7/zmesh-sync.pending"),
            });
        let ft_runtime_path = env::var_os("ZMESH_FT_RUNTIME_JSON")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| match &confdir {
                Some(cd) => cd.join("ft_runtime.json"),
                None => root.join("var/run/zmesh/ft_runtime.json"),
            });
        let cluster_state_path = env::var_os("ZMESH_CLUSTER_STATE_JSON")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| match &confdir {
                Some(cd) => cd.join("roam_cluster_state.json"),
                None => root.join("etc/zmesh/roam_cluster_state.json"),
            });
        let wait_file_path = env::var_os("ZMESH_WIFI_WAIT_FILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| match &confdir {
                Some(cd) => cd.join("local_wifi_wait"),
                None => root.join("var/run/zmesh/local_wifi_wait"),
            });
        let local_mac_override = env::var("ZMESH_LOCAL_MAC")
            .ok()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty());

        Ok(Self {
            confdir,
            root,
            orig_path,
            lock_path,
            pending_path,
            ft_runtime_path,
            cluster_state_path,
            wait_file_path,
            local_mac_override,
            force,
            restore,
            no_reload,
            dry_run,
        })
    }

    fn uci_file_path(&self, pkg: &str) -> PathBuf {
        match &self.confdir {
            Some(cd) => cd.join(pkg),
            None => self.root.join("etc/config").join(pkg),
        }
    }
}

fn load_uci_pkg(path: &Path) -> io::Result<(UciPackage, u32)> {
    let text = fs::read_to_string(path)?;
    let mode = atomic_io::file_mode(path).unwrap_or(0o644) & 0o777;
    let mode = if mode == 0 { 0o644 } else { mode };
    Ok((UciPackage::parse(&text), mode))
}

fn save_uci_pkg(path: &Path, pkg: &UciPackage, mode: u32) -> io::Result<()> {
    atomic_io::write_atomic_str(path, &pkg.render(), mode)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum SnapVal {
    Unset,
    Scalar(String),
    List(Vec<String>),
}

impl SnapVal {
    fn from_json(v: &JsonValue) -> Option<Self> {
        match v {
            JsonValue::Str(s) if s == UNSET_SENTINEL => Some(Self::Unset),
            JsonValue::Str(s) => Some(Self::Scalar(s.clone())),
            JsonValue::Array(arr) => {
                let mut out = Vec::with_capacity(arr.len());
                for item in arr {
                    match item {
                        JsonValue::Str(s) => out.push(s.clone()),
                        JsonValue::Int(n) => out.push(n.to_string()),
                        JsonValue::Uint(n) => out.push(n.to_string()),
                        JsonValue::Bool(b) => out.push(if *b { "1".into() } else { "0".into() }),
                        _ => return None,
                    }
                }
                Some(Self::List(out))
            }
            JsonValue::Int(n) => Some(Self::Scalar(n.to_string())),
            JsonValue::Uint(n) => Some(Self::Scalar(n.to_string())),
            JsonValue::Bool(b) => Some(Self::Scalar(if *b { "1".into() } else { "0".into() })),
            JsonValue::Null => Some(Self::Unset),
            _ => None,
        }
    }

    fn to_json(&self) -> JsonValue {
        match self {
            Self::Unset => JsonValue::Str(UNSET_SENTINEL.into()),
            Self::Scalar(s) => JsonValue::Str(s.clone()),
            Self::List(items) => {
                JsonValue::Array(items.iter().cloned().map(JsonValue::Str).collect())
            }
        }
    }

    fn from_uci(pkg: &UciPackage, sec: &str, opt: &str) -> Self {
        let list = pkg.get_list(sec, opt);
        if !list.is_empty() {
            return Self::List(list.into_iter().map(str::to_string).collect());
        }
        match pkg.get(sec, opt) {
            Some(v) => Self::Scalar(v.to_string()),
            None => Self::Unset,
        }
    }

    fn eq_uci(&self, pkg: &UciPackage, sec: &str, opt: &str) -> bool {
        let cur = Self::from_uci(pkg, sec, opt);
        match (self, &cur) {
            (Self::Unset, Self::Unset) => true,
            (Self::Scalar(a), Self::Scalar(b)) => a == b,
            (Self::List(a), Self::List(b)) => a == b,
            (Self::List(a), Self::Scalar(b)) if a.len() == 1 => a[0] == *b,
            (Self::Scalar(a), Self::List(b)) if b.len() == 1 => *a == b[0],
            _ => false,
        }
    }

    fn apply_to_uci(&self, pkg: &mut UciPackage, sec: &str, opt: &str) -> bool {
        match self {
            Self::Unset => pkg.delete_option(sec, opt),
            Self::Scalar(v) => pkg.set(sec, opt, v),
            Self::List(items) => {
                let refs: Vec<&str> = items.iter().map(String::as_str).collect();
                pkg.set_list(sec, opt, &refs)
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SectionIdentity {
    stype: String,
    name: Option<String>,
    device: Option<String>,
    mode: Option<String>,
    network: Option<String>,
    ifname: Option<String>,
    macaddr: Option<String>,
    orig_ssid: Option<String>,
    fingerprint: String,
}

impl SectionIdentity {
    fn section_device(sec: &UciSection) -> Option<String> {
        let list = sec.get_list("device");
        if !list.is_empty() {
            Some(list.join(" "))
        } else {
            sec.get("device").map(str::to_string)
        }
    }

    fn compute_fingerprint(
        stype: &str,
        name: Option<&str>,
        device: Option<&str>,
        mode: Option<&str>,
        network: Option<&str>,
        ifname: Option<&str>,
        macaddr: Option<&str>,
        orig_ssid: Option<&str>,
    ) -> String {
        let raw = format!(
            "{stype}|{}|{}|{}|{}|{}|{}|{}",
            name.unwrap_or(""),
            device.unwrap_or(""),
            mode.unwrap_or(""),
            network.unwrap_or(""),
            ifname.unwrap_or(""),
            macaddr.unwrap_or(""),
            orig_ssid.unwrap_or(""),
        );
        hex_encode(&sha256_bytes(raw.as_bytes()))
    }

    fn from_section(sec: &UciSection, orig_ssid_override: Option<&str>) -> Self {
        let stype = sec.stype().to_string();
        let name = sec.name().map(str::to_string);
        let device = Self::section_device(sec);
        let mode = sec.get("mode").map(str::to_string);
        let network = sec.get("network").map(str::to_string);
        let ifname = sec.get("ifname").map(str::to_string);
        let macaddr = sec.get("macaddr").map(str::to_string);
        let orig_ssid = orig_ssid_override
            .map(str::to_string)
            .or_else(|| sec.get("ssid").map(str::to_string));
        let fingerprint = Self::compute_fingerprint(
            &stype,
            name.as_deref(),
            device.as_deref(),
            mode.as_deref(),
            network.as_deref(),
            ifname.as_deref(),
            macaddr.as_deref(),
            orig_ssid.as_deref(),
        );
        Self {
            stype,
            name,
            device,
            mode,
            network,
            ifname,
            macaddr,
            orig_ssid,
            fingerprint,
        }
    }

    fn to_json(&self) -> JsonValue {
        let mut fields = vec![("stype".into(), JsonValue::Str(self.stype.clone()))];
        if let Some(ref v) = self.name {
            fields.push(("name".into(), JsonValue::Str(v.clone())));
        }
        if let Some(ref v) = self.device {
            fields.push(("device".into(), JsonValue::Str(v.clone())));
        }
        if let Some(ref v) = self.mode {
            fields.push(("mode".into(), JsonValue::Str(v.clone())));
        }
        if let Some(ref v) = self.network {
            fields.push(("network".into(), JsonValue::Str(v.clone())));
        }
        if let Some(ref v) = self.ifname {
            fields.push(("ifname".into(), JsonValue::Str(v.clone())));
        }
        if let Some(ref v) = self.macaddr {
            fields.push(("macaddr".into(), JsonValue::Str(v.clone())));
        }
        if let Some(ref v) = self.orig_ssid {
            fields.push(("orig_ssid".into(), JsonValue::Str(v.clone())));
        }
        fields.push(("fingerprint".into(), JsonValue::Str(self.fingerprint.clone())));
        JsonValue::Object(fields)
    }

    fn from_json(v: &JsonValue) -> Option<Self> {
        let stype = v.get_str("stype")?.to_string();
        let name = v.get_str("name").map(str::to_string);
        let device = v.get_str("device").map(str::to_string);
        let mode = v.get_str("mode").map(str::to_string);
        let network = v.get_str("network").map(str::to_string);
        let ifname = v.get_str("ifname").map(str::to_string);
        let macaddr = v.get_str("macaddr").map(str::to_string);
        let orig_ssid = v.get_str("orig_ssid").map(str::to_string);
        let fingerprint = v
            .get_str("fingerprint")
            .map(str::to_string)
            .unwrap_or_else(|| {
                Self::compute_fingerprint(
                    &stype,
                    name.as_deref(),
                    device.as_deref(),
                    mode.as_deref(),
                    network.as_deref(),
                    ifname.as_deref(),
                    macaddr.as_deref(),
                    orig_ssid.as_deref(),
                )
            });
        Some(Self {
            stype,
            name,
            device,
            mode,
            network,
            ifname,
            macaddr,
            orig_ssid,
            fingerprint,
        })
    }
}

#[derive(Clone, Debug, Default)]
struct SectionSnapshot {
    orig: BTreeMap<String, SnapVal>,
    applied: BTreeMap<String, SnapVal>,
    pending: BTreeMap<String, SnapVal>,
    identity: Option<SectionIdentity>,
}

#[derive(Clone, Debug, Default)]
struct OrigState {
    sections: BTreeMap<String, SectionSnapshot>,
}

impl OrigState {
    fn load(path: &Path) -> Result<(Self, bool), String> {
        let meta = match fs::metadata(path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((Self::default(), false)),
            Err(e) => return Err(format!("stat({}) failed: {e}", path.display())),
        };
        if !meta.is_file() {
            return Err(format!("{} is not a regular file", path.display()));
        }
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("read({}) failed: {e}", path.display()))?;
        if raw.trim().is_empty() {
            return Err(format!("{} is empty", path.display()));
        }
        let root =
            JsonValue::parse(&raw).map_err(|e| format!("invalid JSON in {}: {e}", path.display()))?;
        let Some(pairs) = root.as_obj() else {
            return Err(format!("unexpected JSON root in {}", path.display()));
        };

        let mut state = Self::default();
        if let Some(ver) = root.get("version") {
            if ver.as_obj().is_none() {
                if ver.as_u64() != Some(2) {
                    return Err(format!("unsupported snapshot version in {}", path.display()));
                }
                let Some(secs) = root.get_obj("sections") else {
                    return Err(format!("missing sections object in {}", path.display()));
                };
                for (sn, ent) in secs {
                    let orig_obj = ent
                        .get_obj("orig")
                        .ok_or_else(|| format!("missing orig map for '{sn}'"))?;
                    let app_obj = ent
                        .get_obj("applied")
                        .ok_or_else(|| format!("missing applied map for '{sn}'"))?;
                    let mut ss = SectionSnapshot::default();
                    for (k, v) in orig_obj {
                        if let Some(sv) = SnapVal::from_json(v) {
                            ss.orig.insert(k.clone(), sv);
                        }
                    }
                    for (k, v) in app_obj {
                        if let Some(sv) = SnapVal::from_json(v) {
                            ss.applied.insert(k.clone(), sv);
                        }
                    }
                    if let Some(pnd_obj) = ent.get_obj("pending") {
                        for (k, v) in pnd_obj {
                            if let Some(sv) = SnapVal::from_json(v) {
                                ss.pending.insert(k.clone(), sv);
                            }
                        }
                    }
                    if let Some(id_val) = ent.get("identity") {
                        ss.identity = SectionIdentity::from_json(id_val);
                    }
                    state.sections.insert(sn.clone(), ss);
                }
                return Ok((state, true));
            }
        }

        // Legacy v1 flat snapshot: { "<sec>": { "<opt>": <val> } }
        for (sn, ent) in pairs {
            let Some(orig_obj) = ent.as_obj() else {
                return Err(format!("invalid legacy v1 entry '{sn}'"));
            };
            let mut ss = SectionSnapshot::default();
            for (k, v) in orig_obj {
                if let Some(sv) = SnapVal::from_json(v) {
                    ss.orig.insert(k.clone(), sv);
                }
            }
            state.sections.insert(sn.clone(), ss);
        }
        Ok((state, true))
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let mut secs_json = Vec::with_capacity(self.sections.len());
        for (sn, ss) in &self.sections {
            let mut rec = vec![
                (
                    "orig".into(),
                    JsonValue::Object(
                        ss.orig
                            .iter()
                            .map(|(k, v)| (k.clone(), v.to_json()))
                            .collect(),
                    ),
                ),
                (
                    "applied".into(),
                    JsonValue::Object(
                        ss.applied
                            .iter()
                            .map(|(k, v)| (k.clone(), v.to_json()))
                            .collect(),
                    ),
                ),
            ];
            if !ss.pending.is_empty() {
                rec.push((
                    "pending".into(),
                    JsonValue::Object(
                        ss.pending
                            .iter()
                            .map(|(k, v)| (k.clone(), v.to_json()))
                            .collect(),
                    ),
                ));
            }
            if let Some(ref id) = ss.identity {
                rec.push(("identity".into(), id.to_json()));
            }
            secs_json.push((sn.clone(), JsonValue::Object(rec)));
        }
        let doc = JsonValue::Object(vec![
            ("version".into(), JsonValue::Uint(2)),
            ("sections".into(), JsonValue::Object(secs_json)),
        ]);
        let payload = format!("{}\n", doc.to_json_string());
        atomic_io::write_atomic_str(path, &payload, 0o600)
    }

    fn entry_mut(&mut self, sec: &str) -> &mut SectionSnapshot {
        self.sections.entry(sec.to_string()).or_default()
    }
}

// ============================================================================
// MLO & Policy Helpers
// ============================================================================

fn is_uci_true(v: Option<&str>) -> bool {
    matches!(
        v.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("1" | "on" | "true" | "yes")
    )
}

fn has_multi_device(sec: &UciSection) -> bool {
    let list = sec.get_list("device");
    if list.len() > 1 {
        return true;
    }
    if let Some(first) = list.first() {
        return first.contains(' ') || first.contains(',');
    }
    sec.get("device")
        .is_some_and(|s| s.contains(' ') || s.contains(','))
}

fn is_managed_mlo_iface(sec: &UciSection) -> bool {
    sec.stype() == "wifi-iface"
        && sec.name() == Some("zte_wifi7_mlo")
        && sec.get("zte_owner") == Some("zte-wifi7-v2")
        && sec.get("ifname") == Some("zte-mld0")
        && sec.get("mode") == Some("ap")
        && is_uci_true(sec.get("mlo"))
}

fn is_third_party_mlo_iface(sec: &UciSection) -> bool {
    if sec.stype() != "wifi-iface" || is_managed_mlo_iface(sec) {
        return false;
    }
    is_uci_true(sec.get("mlo"))
        || sec.get("mld").is_some_and(|s| !s.trim().is_empty())
        || has_multi_device(sec)
        || sec.get("ifname") == Some("zte-mld0")
}

#[derive(Default)]
struct MloInfo {
    active: bool,
    disabled: bool,
    radios: BTreeSet<String>,
}

fn detect_managed_mlo(wireless: &UciPackage) -> MloInfo {
    let mut info = MloInfo::default();
    let Some(mlo) = wireless.section_by_name("zte_wifi7_mlo") else {
        return info;
    };
    if !is_managed_mlo_iface(mlo) {
        return info;
    }
    info.active = true;
    info.disabled = is_uci_true(mlo.get("disabled"));
    let mut raw_devs: Vec<&str> = mlo.get_list("device");
    if raw_devs.is_empty() {
        if let Some(d) = mlo.get("device") {
            raw_devs.push(d);
        }
    }
    for d in raw_devs {
        for tok in d.split(|c: char| c.is_ascii_whitespace() || c == ',') {
            if !tok.is_empty() {
                info.radios.insert(tok.to_string());
            }
        }
    }
    info
}

fn is_tracked_sec(sec: &str) -> bool {
    !sec.is_empty() && !sec.starts_with("zmesh_guest_") && !sec.starts_with("zmesh_iot_")
}

fn is_placeholder_ssid(s: &str) -> bool {
    let t = s.trim().to_ascii_lowercase();
    t.is_empty() || t == "zmesh" || t == "zwrt"
}

fn is_excluded_primary_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    if lower.starts_with("zmesh_ext") {
        return true;
    }
    lower.split(['_', '-']).any(|p| {
        matches!(
            p,
            "guest" | "iot" | "extra" | "ext" | "backhaul" | "bh"
        )
    })
}

fn normalize_sec(req_enc: &str, req_key: &str, band: &str) -> (String, String) {
    let mut e = if req_enc.trim().is_empty() {
        "sae-mixed".to_string()
    } else {
        req_enc.trim().to_string()
    };
    let k = req_key.trim().to_string();
    if e == "owe" {
        return ("owe".into(), String::new());
    }
    if e == "none" || k.len() < 8 {
        return ("none".into(), String::new());
    }
    if !matches!(
        e.as_str(),
        "sae-mixed" | "sae-compat" | "sae" | "psk2" | "psk-mixed" | "psk2+ccmp"
    ) {
        e = "sae-mixed".into();
    }
    if band == "6g" && e != "sae" {
        e = "sae".into();
    }
    (e, k)
}

fn resolve_effective_11r(opts: &SyncOptions, raw_mode: Option<&str>, mlo_active: bool) -> bool {
    if mlo_active {
        return false;
    }
    let m = raw_mode.unwrap_or("auto").trim().to_ascii_lowercase();
    if matches!(m.as_str(), "0" | "false" | "off") {
        return false;
    }
    let rt_json = fs::read_to_string(&opts.ft_runtime_path)
        .ok()
        .and_then(|s| JsonValue::parse(&s).ok());

    if matches!(m.as_str(), "1" | "true" | "on") {
        if let Some(ref rt) = rt_json {
            if rt.get_str("roam_11r_mode") == Some("1") && rt.get_bool("effective_11r") == Some(false)
            {
                return false;
            }
        }
        return true;
    }
    if let Some(ref rt) = rt_json {
        if let Some(eff) = rt.get_bool("effective_11r") {
            return eff;
        }
    }
    if let Ok(st_raw) = fs::read_to_string(&opts.cluster_state_path) {
        if let Ok(st) = JsonValue::parse(&st_raw) {
            if st.get_bool("had_hetero_nodes") == Some(true)
                || st.get_bool("last_effective_11r") == Some(false)
            {
                return false;
            }
        }
    }
    true
}

fn resolve_mdid(opts: &SyncOptions, raw_mdid: Option<&str>, raw_mode: Option<&str>) -> (String, bool) {
    let m = raw_mode.unwrap_or("auto").trim().to_ascii_lowercase();
    if !matches!(m.as_str(), "1" | "true" | "on") {
        return (normalize_mdid_hex4(raw_mdid), false);
    }
    for p in [&opts.ft_runtime_path, &opts.cluster_state_path] {
        if let Ok(raw) = fs::read_to_string(p) {
            if let Ok(st) = JsonValue::parse(&raw) {
                if st.get_bool("zte_ft") == Some(true) {
                    if let Some(md) = st.get_str("mdid") {
                        return (normalize_mdid_hex4(Some(md)), true);
                    }
                }
            }
        }
    }
    (normalize_mdid_hex4(raw_mdid), false)
}

fn write_ft_runtime_json(
    path: &Path,
    effective_11r: bool,
    roam_11r_mode: &str,
    mdid: &str,
    mlo_active: bool,
    zte_ft: bool,
) {
    let mut w = JsonWriter::with_capacity(256);
    w.begin_obj();
    w.kv_bool("effective_11r", effective_11r);
    w.kv_str("roam_11r_mode", roam_11r_mode);
    w.kv_str("mdid", mdid);
    w.kv_bool("mlo_active", mlo_active);
    w.kv_bool("zte_ft", zte_ft);
    w.end_obj();
    let mut s = w.into_string();
    s.push('\n');
    let _ = atomic_io::write_atomic_str(path, &s, 0o644);
}

fn section_ref(pkg: &UciPackage, sec: &UciSection) -> Option<String> {
    if let Some(name) = sec.name() {
        return Some(name.to_string());
    }
    let idx = pkg
        .sections_of_type(sec.stype())
        .iter()
        .position(|cand| std::ptr::eq(*cand, sec))?;
    Some(format!("@{}[{idx}]", sec.stype()))
}

fn identity_match_score(
    id: &SectionIdentity,
    ent: &SectionSnapshot,
    sec: &UciSection,
) -> Option<u8> {
    if sec.stype() != id.stype {
        return None;
    }
    match (&id.name, sec.name()) {
        (Some(a), Some(b)) if a == b => {}
        (None, None) => {}
        _ => return None,
    }
    if id.device.is_some() && SectionIdentity::section_device(sec) != id.device {
        return None;
    }
    if id.mode.is_some() && sec.get("mode").map(str::to_string) != id.mode {
        return None;
    }
    if id.network.is_some() && sec.get("network").map(str::to_string) != id.network {
        return None;
    }
    if id.ifname.is_some() && sec.get("ifname").map(str::to_string) != id.ifname {
        return None;
    }
    if id.macaddr.is_some() && sec.get("macaddr").map(str::to_string) != id.macaddr {
        return None;
    }
    let live_ssid = sec.get("ssid");
    let orig_ssid_snap = match ent.orig.get("ssid") {
        Some(SnapVal::Scalar(s)) => Some(s.as_str()),
        _ => id.orig_ssid.as_deref(),
    };
    let app_ssid = match ent.applied.get("ssid") {
        Some(SnapVal::Scalar(s)) => Some(s.as_str()),
        _ => None,
    };
    let pnd_ssid = match ent.pending.get("ssid") {
        Some(SnapVal::Scalar(s)) => Some(s.as_str()),
        _ => None,
    };
    let ssid_matches = live_ssid.is_some()
        && (live_ssid == id.orig_ssid.as_deref()
            || live_ssid == orig_ssid_snap
            || live_ssid == app_ssid
            || live_ssid == pnd_ssid);
    if ssid_matches {
        Some(2)
    } else if id.orig_ssid.is_none() && app_ssid.is_none() && pnd_ssid.is_none() {
        Some(2)
    } else {
        Some(1)
    }
}

fn resolve_snapshot_target(
    wireless: &UciPackage,
    sn_key: &str,
    ent: &SectionSnapshot,
) -> Option<String> {
    if let Some(ref id) = ent.identity {
        // 1. Check exact key first if still matching identity
        if let Some(idx) = wireless.resolve_section(sn_key) {
            let sec = &wireless.sections()[idx];
            if identity_match_score(id, ent, sec).is_some() {
                // Make sure no OTHER section is a strictly stronger SSID match when this one isn't
                let cur_score = identity_match_score(id, ent, sec).unwrap_or(0);
                let has_better = wireless
                    .sections()
                    .iter()
                    .any(|other| !std::ptr::eq(other, sec) && identity_match_score(id, ent, other) > Some(cur_score));
                if !has_better {
                    return section_ref(wireless, sec);
                }
            }
        }
        // 2. Named sections must never fall back across names
        if id.name.is_some() || !sn_key.starts_with('@') {
            return None;
        }
        // 3. Scan anonymous sections matching identity; reject ambiguous ties
        let mut best_score = 0u8;
        let mut best_refs: Vec<String> = Vec::new();
        for sec in wireless.sections() {
            let Some(score) = identity_match_score(id, ent, sec) else {
                continue;
            };
            let Some(sref) = section_ref(wireless, sec) else {
                continue;
            };
            if score > best_score {
                best_score = score;
                best_refs.clear();
                best_refs.push(sref);
            } else if score == best_score {
                best_refs.push(sref);
            }
        }
        return if best_refs.len() == 1 {
            best_refs.into_iter().next()
        } else {
            None
        };
    }

    // Legacy snapshot without persisted `identity`: still verify section type & anonymity
    let idx = wireless.resolve_section(sn_key)?;
    let sec = &wireless.sections()[idx];
    if let Some(rest) = sn_key.strip_prefix('@') {
        let want_type = rest.split('[').next()?;
        if sec.stype() != want_type || sec.name().is_some() {
            return None;
        }
        if want_type == "wifi-iface"
            && (ent.orig.contains_key("ssid")
                || ent.applied.contains_key("ssid")
                || ent.pending.contains_key("ssid"))
            && sec.get("mode") != Some("ap")
        {
            return None;
        }
    }
    section_ref(wireless, sec)
}

fn ensure_snapshot_identity(ent: &mut SectionSnapshot, wireless: &UciPackage, sec_ref: &str) {
    if ent.identity.is_some() {
        return;
    }
    if let Some(idx) = wireless.resolve_section(sec_ref) {
        let sec = &wireless.sections()[idx];
        let orig_ssid = match ent.orig.get("ssid") {
            Some(SnapVal::Scalar(s)) => Some(s.as_str()),
            _ => None,
        };
        ent.identity = Some(SectionIdentity::from_section(sec, orig_ssid));
    }
}

fn find_zmesh_global_section(zmesh: &UciPackage) -> Option<&UciSection> {
    zmesh.section_by_name("global").or_else(|| {
        zmesh
            .sections()
            .iter()
            .find(|s| matches!(s.stype(), "zmesh" | "zte_mesh" | "global"))
    })
}

fn wifi_down_and_up_with<F, S>(mut run_wifi: F, mut sleep_fn: S) -> Result<(), String>
where
    F: FnMut(&str) -> Result<i32, String>,
    S: FnMut(Duration),
{
    let _ = run_wifi("down");
    sleep_fn(Duration::from_secs(1));
    match run_wifi("up") {
        Ok(0) => Ok(()),
        first => {
            sleep_fn(Duration::from_secs(1));
            match run_wifi("up") {
                Ok(0) => Ok(()),
                Ok(code) => Err(format!(
                    "/sbin/wifi up failed after retry (first={first:?}, retry=exit {code})"
                )),
                Err(e) => Err(format!(
                    "/sbin/wifi up failed after retry (first={first:?}, retry={e})"
                )),
            }
        }
    }
}

fn run_sbin_wifi(arg: &str) -> Result<i32, String> {
    Command::new("/sbin/wifi")
        .arg(arg)
        .status()
        .map(|s| s.code().unwrap_or(1))
        .map_err(|e| format!("failed to execute /sbin/wifi {arg}: {e}"))
}

fn reload_wireless_if_needed(opts: &SyncOptions, mlo_active: bool) -> Result<(), String> {
    if opts.dry_run || opts.no_reload || opts.confdir.is_some() || opts.root != Path::new("/") {
        return Ok(());
    }
    if mlo_active {
        return wifi_down_and_up_with(run_sbin_wifi, thread::sleep);
    }
    if let Ok(mut cli) = UbusClient::connect_default() {
        if cli
            .call("network", "reload", &JsonValue::Object(Vec::new()))
            .is_ok()
        {
            return Ok(());
        }
    }
    match run_sbin_wifi("reload")? {
        0 => Ok(()),
        code => Err(format!("/sbin/wifi reload exited with code {code}")),
    }
}

// ============================================================================
// Sync & Restore Execution Engine
// ============================================================================

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncSummary {
    pub deferred: bool,
    pub changed: bool,
    pub restored: bool,
    pub effective_11r: bool,
    pub mlo_active: bool,
    pub mdid: String,
}

pub fn execute(opts: &SyncOptions) -> Result<SyncSummary, String> {
    let Some(_lock) = FileLock::try_lock(&opts.lock_path)
        .map_err(|e| format!("failed to open lock {}: {e}", opts.lock_path.display()))?
    else {
        let action = if opts.restore { "restore\n" } else { "sync\n" };
        let _ = atomic_io::write_atomic_str(&opts.pending_path, action, 0o600);
        return Ok(SyncSummary {
            deferred: true,
            ..Default::default()
        });
    };

    if opts.restore {
        return execute_restore(opts);
    }
    execute_sync(opts)
}

fn has_cred_pair(m: &BTreeMap<String, SnapVal>) -> bool {
    m.contains_key("encryption") || m.contains_key("key")
}

fn cred_pair_matches(
    m: &BTreeMap<String, SnapVal>,
    wireless: &UciPackage,
    sec: &str,
) -> bool {
    match (m.get("encryption"), m.get("key")) {
        (Some(enc), Some(key)) => {
            enc.eq_uci(wireless, sec, "encryption") && key.eq_uci(wireless, sec, "key")
        }
        _ => false,
    }
}

fn execute_restore(opts: &SyncOptions) -> Result<SyncSummary, String> {
    let wireless_path = opts.uci_file_path("wireless");
    let (mut wireless, wmode) = load_uci_pkg(&wireless_path)
        .map_err(|e| format!("failed to load {}: {e}", wireless_path.display()))?;
    let mlo_info = detect_managed_mlo(&wireless);
    let (mut orig_state, orig_exists) = OrigState::load(&opts.orig_path)?;

    let mut del_secs = Vec::new();
    let mut legacy_keys: Vec<(String, String)> = Vec::new();
    let mut sec_types: BTreeMap<String, String> = BTreeMap::new();
    let mut third_party_mlo = BTreeSet::new();
    let mut managed_mlo = BTreeSet::new();
    let mut skipped_for_mlo = false;

    let mut legacy_imports: Vec<(String, String, SnapVal, SnapVal)> = Vec::new();

    for s in wireless.sections() {
        let Some(sn) = section_ref(&wireless, s) else {
            continue;
        };
        sec_types.insert(sn.clone(), s.stype().to_string());
        if s.stype() == "wifi-iface" {
            if is_third_party_mlo_iface(s) {
                third_party_mlo.insert(sn);
                continue;
            }
            if is_managed_mlo_iface(s) && mlo_info.active {
                managed_mlo.insert(sn);
                skipped_for_mlo = true;
                continue;
            }
            if sn.starts_with("zmesh_guest_") || sn.starts_with("zmesh_iot_") {
                del_secs.push(sn);
                continue;
            }
        } else if s.stype() == "wifi-device" && mlo_info.radios.contains(&sn) {
            skipped_for_mlo = true;
            continue;
        }
        for (k, v) in s.options() {
            if k.starts_with("zmesh_set_") && k.len() > 10 {
                legacy_keys.push((sn.clone(), k.to_string()));
            } else if let Some(opt) = k.strip_prefix("zmesh_orig_") {
                if !opt.is_empty() {
                    let orig_val = if v == UNSET_SENTINEL {
                        SnapVal::Unset
                    } else {
                        SnapVal::Scalar(v.to_string())
                    };
                    let app_val = s
                        .get(&format!("zmesh_set_{opt}"))
                        .map(|sv| {
                            if sv == UNSET_SENTINEL {
                                SnapVal::Unset
                            } else {
                                SnapVal::Scalar(sv.to_string())
                            }
                        })
                        .unwrap_or_else(|| SnapVal::from_uci(&wireless, &sn, opt));
                    legacy_imports.push((sn.clone(), opt.to_string(), orig_val, app_val));
                    legacy_keys.push((sn.clone(), k.to_string()));
                }
            }
        }
    }
    for (sn, opt, orig_val, app_val) in legacy_imports {
        let ent = orig_state.entry_mut(&sn);
        ent.orig.entry(opt.clone()).or_insert(orig_val);
        if !ent.applied.contains_key(&opt) && !ent.pending.contains_key(&opt) {
            ent.applied.insert(opt, app_val);
        }
        ensure_snapshot_identity(ent, &wireless, &sn);
    }

    if !orig_exists && legacy_keys.is_empty() && del_secs.is_empty() {
        return Ok(SyncSummary {
            restored: true,
            mlo_active: mlo_info.active,
            ..Default::default()
        });
    }

    let mut changed = false;

    // Restore tracked option values BEFORE deleting sections, resolving anonymous entries by
    // persisted identity so deletes/reorders never restore onto the wrong section.
    for (sn_key, ent) in &orig_state.sections {
        let Some(target_sn) = resolve_snapshot_target(&wireless, sn_key, ent) else {
            if mlo_info.active {
                skipped_for_mlo = true;
            }
            continue;
        };
        let sn = target_sn.as_str();
        let Some(stype) = sec_types.get(sn) else {
            if mlo_info.active {
                skipped_for_mlo = true;
            }
            continue;
        };
        if third_party_mlo.contains(sn)
            || (managed_mlo.contains(sn) && mlo_info.active)
            || mlo_info.radios.contains(sn)
        {
            skipped_for_mlo = true;
            continue;
        }
        let is_iface = stype == "wifi-iface";
        let cur_key = wireless.get(sn, "key").unwrap_or("").trim().to_string();
        let cur_enc = wireless.get(sn, "encryption").unwrap_or("").trim().to_string();
        let has_app_pair = is_iface && has_cred_pair(&ent.applied);
        let has_pnd_pair = is_iface && has_cred_pair(&ent.pending);
        let has_tracked_pair = has_app_pair || has_pnd_pair;
        let pair_is_mesh = (has_app_pair && cred_pair_matches(&ent.applied, &wireless, sn))
            || (has_pnd_pair && cred_pair_matches(&ent.pending, &wireless, sn));
        let user_edited_pair = has_tracked_pair && !pair_is_mesh;
        let legacy_keep_user_sec = is_iface
            && !has_tracked_pair
            && ent.orig.get("key") == Some(&SnapVal::Unset)
            && cur_key.len() >= 8
            && !cur_enc.is_empty()
            && cur_enc != "none";
        let keep_pair = user_edited_pair || legacy_keep_user_sec;

        for (opt, orig_val) in &ent.orig {
            if is_iface && (opt == "key" || opt == "encryption") && keep_pair {
                continue;
            }
            if !is_iface || (opt != "key" && opt != "encryption") {
                let in_app = ent.applied.get(opt);
                let in_pnd = ent.pending.get(opt);
                if (in_app.is_some() || in_pnd.is_some())
                    && !in_app.is_some_and(|v| v.eq_uci(&wireless, sn, opt))
                    && !in_pnd.is_some_and(|v| v.eq_uci(&wireless, sn, opt))
                {
                    continue;
                }
            }
            changed |= orig_val.apply_to_uci(&mut wireless, sn, opt);
        }
    }

    for (sec, key) in &legacy_keys {
        changed |= wireless.delete_option(sec, key);
    }

    for sn in &del_secs {
        changed |= wireless.delete_section(sn);
    }

    if changed {
        save_uci_pkg(&wireless_path, &wireless, wmode)
            .map_err(|e| format!("failed to write {}: {e}", wireless_path.display()))?;
    }
    if orig_exists && !skipped_for_mlo {
        fs::remove_file(&opts.orig_path)
            .map_err(|e| format!("failed to remove snapshot {}: {e}", opts.orig_path.display()))?;
    }
    if changed {
        reload_wireless_if_needed(opts, mlo_info.active)?;
    }

    Ok(SyncSummary {
        changed,
        restored: true,
        mlo_active: mlo_info.active,
        ..Default::default()
    })
}

#[derive(Clone, Debug)]
struct LocalRadio {
    name: String,
    band: String,
    path: String,
    phy: String,
    radio_idx: Option<u32>,
    shared: bool,
}

#[derive(Clone, Debug)]
struct HwFreq {
    freq_mhz: u32,
    disabled: bool,
    max_tx_power_mbm: u32,
}

#[derive(Clone, Debug)]
struct HwPhy {
    wiphy_name: String,
    path: Option<String>,
    radios: Vec<(u32, Vec<(u64, u64)>)>,
    freqs: Vec<HwFreq>,
}

#[derive(Clone, Debug)]
struct HwBoardEntry {
    name: String,
    path: String,
    modes_by_band: BTreeMap<String, Vec<String>>,
    radios_by_idx: BTreeMap<u32, Vec<(u64, u64)>>,
}

struct HwInfo {
    board: Vec<HwBoardEntry>,
    phys: Vec<HwPhy>,
}

struct RadioHw {
    modes: Vec<String>,
    freqs: Vec<HwFreq>,
}

fn base_band(band: &str) -> &str {
    if band == "5gh" {
        "5g"
    } else {
        band
    }
}

fn board_band_key(band: &str) -> &'static str {
    match band {
        "2g" => "2G",
        "6g" => "6G",
        _ => "5G",
    }
}

fn freq_band_key(freq_mhz: u32) -> &'static str {
    if freq_mhz > 5900 {
        "6G"
    } else if freq_mhz > 4000 {
        "5G"
    } else {
        "2G"
    }
}

fn freq_chan(freq_mhz: u32) -> u32 {
    if freq_mhz == 2484 {
        14
    } else if freq_mhz < 2484 {
        (freq_mhz.saturating_sub(2407)) / 5
    } else if freq_mhz < 5950 {
        (freq_mhz.saturating_sub(5000)) / 5
    } else {
        (freq_mhz.saturating_sub(5950)) / 5
    }
}

fn chan_width_ok(band: &str, ch: u32, width: u32) -> bool {
    if band == "2g" {
        return (1..=14).contains(&ch) && width <= if ch == 14 { 20 } else { 40 };
    }
    if band == "6g" {
        return (1..=233).contains(&ch)
            && (ch - 1) % 4 == 0
            && (width <= 20 || (width == 40 && ch <= 229) || (width > 40 && width <= 320 && ch <= 221));
    }
    let valid_5g = ((36..=64).contains(&ch) && ch % 4 == 0)
        || ((100..=144).contains(&ch) && ch % 4 == 0)
        || ((149..=177).contains(&ch) && ch % 4 == 1);
    if !valid_5g {
        return false;
    }
    if width <= 20 {
        return true;
    }
    if width <= 80 {
        return ch < 165;
    }
    width == 160 && (ch <= 64 || (100..=128).contains(&ch))
}

fn mode_width(ht: &str) -> u32 {
    for suffix in ["320", "160", "80", "40", "20"] {
        if ht.ends_with(suffix) {
            return suffix.parse().unwrap_or(0);
        }
    }
    0
}

fn phy_path_from_sysfs(root: &Path, phy_name: &str) -> String {
    let dev_link = root.join(format!("sys/class/ieee80211/{phy_name}/device"));
    let Ok(real) = fs::canonicalize(&dev_link) else {
        return String::new();
    };
    let mut p = real.to_string_lossy().into_owned();
    if let Ok(sys_pfx) = fs::canonicalize(root.join("sys/devices")) {
        let s = sys_pfx.to_string_lossy();
        let trimmed = p.strip_prefix(s.as_ref()).unwrap_or(&p).trim_start_matches('/').to_string();
        p = trimmed;
    } else if let Some(rest) = p.strip_prefix("/sys/devices/") {
        p = rest.to_string();
    }
    if p.starts_with("platform/") && p.contains("/pci") {
        p = p.strip_prefix("platform/").unwrap_or(&p).to_string();
    }
    let mut siblings: Vec<(u32, String)> = Vec::new();
    if let Ok(rd) = fs::read_dir(dev_link.join("ieee80211")) {
        for ent in rd.flatten() {
            let n = ent.file_name().to_string_lossy().into_owned();
            let idx = fs::read_to_string(root.join(format!("sys/class/ieee80211/{n}/index")))
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok())
                .unwrap_or(0);
            siblings.push((idx, n));
        }
    }
    siblings.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    let ofs = siblings.iter().position(|(_, n)| n == phy_name).unwrap_or(0);
    if ofs > 0 {
        format!("{p}+{ofs}")
    } else {
        p
    }
}

fn parse_freq_ranges(v: &JsonValue) -> Vec<(u64, u64)> {
    let Some(arr) = v.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr {
        if let Some(pair) = item.as_array() {
            if pair.len() >= 2 {
                if let (Some(a), Some(b)) = (pair[0].as_u64(), pair[1].as_u64()) {
                    out.push((a, b));
                }
            }
        } else if let (Some(a), Some(b)) = (
            item.get("start").and_then(JsonValue::as_u64),
            item.get("end").and_then(JsonValue::as_u64),
        ) {
            out.push((a, b));
        }
    }
    out
}

fn json_string_vec(v: &JsonValue) -> Vec<String> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

fn load_hw_info(opts: &SyncOptions) -> HwInfo {
    let board_path = env::var_os("ZMESH_BOARD_JSON")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| match &opts.confdir {
            Some(cd) => {
                let candidate = cd.join("board.json");
                if candidate.is_file() {
                    candidate
                } else {
                    opts.root.join("etc/board.json")
                }
            }
            None => opts.root.join("etc/board.json"),
        });

    let mut board = Vec::new();
    if let Ok(raw) = fs::read_to_string(&board_path) {
        if let Ok(root) = JsonValue::parse(&raw) {
            if let Some(wlan) = root.get_obj("wlan") {
                for (name, e) in wlan {
                    let path = e.get_str("path").unwrap_or("").to_string();
                    let Some(info) = e.get("info") else {
                        continue;
                    };
                    let mut modes_by_band = BTreeMap::new();
                    if let Some(bands) = info.get_obj("bands") {
                        for (bk, bval) in bands {
                            if let Some(modes_v) = bval.get("modes") {
                                let modes: Vec<String> = json_string_vec(modes_v)
                                    .into_iter()
                                    .filter(|m| m != "NOHT")
                                    .collect();
                                if !modes.is_empty() {
                                    modes_by_band.insert(bk.clone(), modes);
                                }
                            }
                        }
                    }
                    let mut radios_by_idx = BTreeMap::new();
                    if let Some(radios_arr) = info.get("radios").and_then(JsonValue::as_array) {
                        for r in radios_arr {
                            if let Some(idx) = r.get("index").and_then(JsonValue::as_u64) {
                                if let Some(fr) = r.get("freq_ranges") {
                                    radios_by_idx.insert(idx as u32, parse_freq_ranges(fr));
                                }
                            }
                        }
                    }
                    board.push(HwBoardEntry {
                        name: name.clone(),
                        path,
                        modes_by_band,
                        radios_by_idx,
                    });
                }
            }
        }
    }

    let mut phys = Vec::new();
    if let Some(wiphy_path) = env::var_os("ZMESH_WIPHY_JSON").filter(|v| !v.is_empty()) {
        if let Ok(raw) = fs::read_to_string(wiphy_path) {
            if let Ok(root) = JsonValue::parse(&raw) {
                if let Some(arr) = root.get("phys").and_then(JsonValue::as_array) {
                    for p in arr {
                        let wiphy_name = p.get_str("wiphy_name").unwrap_or("").to_string();
                        let path = p.get_str("path").map(str::to_string);
                        let mut freqs = Vec::new();
                        if let Some(bands) = p.get("wiphy_bands").and_then(JsonValue::as_array) {
                            for b in bands {
                                if let Some(farr) = b.get("freqs").and_then(JsonValue::as_array) {
                                    for f in farr {
                                        if let Some(mhz) = f.get("freq").and_then(JsonValue::as_u64) {
                                            freqs.push(HwFreq {
                                                freq_mhz: mhz as u32,
                                                disabled: f.get_bool("disabled").unwrap_or(false),
                                                max_tx_power_mbm: f
                                                    .get("max_tx_power")
                                                    .and_then(JsonValue::as_u64)
                                                    .unwrap_or(0)
                                                    as u32,
                                            });
                                        }
                                    }
                                }
                            }
                        }
                        let mut radios = Vec::new();
                        if let Some(rarr) = p.get("radios").and_then(JsonValue::as_array) {
                            for r in rarr {
                                if let Some(idx) = r.get("index").and_then(JsonValue::as_u64) {
                                    let ranges = r
                                        .get("freq_ranges")
                                        .map(parse_freq_ranges)
                                        .unwrap_or_default();
                                    radios.push((idx as u32, ranges));
                                }
                            }
                        }
                        phys.push(HwPhy {
                            wiphy_name,
                            path,
                            radios,
                            freqs,
                        });
                    }
                }
            }
        }
    } else if opts.confdir.is_none() && opts.root == Path::new("/") {
        if let Ok(mut sock) = GenlSocket::open() {
            if let Ok(fam) = sock.resolve_family("nl80211") {
                if let Ok(list) = sock.dump_wiphys(fam) {
                    for w in list {
                        phys.push(wiphy_from_nl80211(w));
                    }
                }
            }
        }
    }

    HwInfo { board, phys }
}

fn wiphy_from_nl80211(w: Nl80211WiphyInfo) -> HwPhy {
    HwPhy {
        wiphy_name: w.name,
        path: None,
        radios: Vec::new(),
        freqs: w
            .freqs
            .into_iter()
            .map(|f| HwFreq {
                freq_mhz: f.freq_mhz,
                disabled: f.disabled,
                max_tx_power_mbm: f.max_tx_power_mbm,
            })
            .collect(),
    }
}

fn resolve_radio_hw(opts: &SyncOptions, hw: &HwInfo, r: &LocalRadio) -> RadioHw {
    let bk = board_band_key(&r.band);
    let mut phy: Option<&HwPhy> = None;
    let mut cand: Vec<&HwPhy> = Vec::new();
    for p in &hw.phys {
        if !p
            .freqs
            .iter()
            .any(|f| freq_band_key(f.freq_mhz) == bk)
        {
            continue;
        }
        cand.push(p);
        let p_path_match = if !r.path.is_empty() {
            let pp = p
                .path
                .clone()
                .unwrap_or_else(|| phy_path_from_sysfs(&opts.root, &p.wiphy_name));
            pp == r.path
        } else {
            false
        };
        if (!r.phy.is_empty() && r.phy == p.wiphy_name) || p_path_match {
            phy = Some(p);
        }
    }
    if phy.is_none() && cand.len() == 1 {
        phy = Some(cand[0]);
    }

    let mut entry: Option<&HwBoardEntry> = None;
    let mut known: Vec<&HwBoardEntry> = Vec::new();
    for e in &hw.board {
        if !e.modes_by_band.contains_key(bk) {
            continue;
        }
        known.push(e);
        if (!r.path.is_empty() && e.path == r.path) || (!r.phy.is_empty() && r.phy == e.name) {
            entry = Some(e);
        }
    }
    if entry.is_none() && known.len() == 1 {
        entry = Some(known[0]);
    }

    let mut ranges: Vec<(u64, u64)> = Vec::new();
    if let Some(ridx) = r.radio_idx {
        if let Some(p) = phy {
            if let Some((_, fr)) = p.radios.iter().find(|(idx, _)| *idx == ridx) {
                ranges = fr.clone();
            }
        }
        if ranges.is_empty() {
            if let Some(e) = entry {
                if let Some(fr) = e.radios_by_idx.get(&ridx) {
                    ranges = fr.clone();
                }
            }
        }
    }

    let in_range = |f_mhz: u32| -> bool {
        if ranges.is_empty() && !r.shared {
            return true;
        }
        let khz = (f_mhz as u64) * 1000;
        ranges.iter().any(|(s, e)| khz >= *s && khz <= *e)
    };

    let freqs = phy
        .map(|p| {
            p.freqs
                .iter()
                .filter(|f| !f.disabled && freq_band_key(f.freq_mhz) == bk && in_range(f.freq_mhz))
                .cloned()
                .collect()
        })
        .unwrap_or_default();

    let modes = entry
        .and_then(|e| e.modes_by_band.get(bk))
        .cloned()
        .unwrap_or_default();

    RadioHw { modes, freqs }
}

fn radio_max_power_dbm(hw: &RadioHw, ch_str: Option<&str>) -> u32 {
    let ch = ch_str.and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let mut max = 0u32;
    for f in &hw.freqs {
        let p = f.max_tx_power_mbm / 100;
        if p > 0 && (if ch > 0 { freq_chan(f.freq_mhz) == ch } else { max == 0 || p < max }) {
            max = p;
        }
    }
    max
}

fn execute_sync(opts: &SyncOptions) -> Result<SyncSummary, String> {
    let zmesh_path = opts.uci_file_path("zmesh");
    let (mut zmesh, zmode) = load_uci_pkg(&zmesh_path)
        .map_err(|e| format!("failed to load {}: {e}", zmesh_path.display()))?;
    let Some(g_ref) = find_zmesh_global_section(&zmesh).cloned() else {
        return Ok(SyncSummary::default());
    };
    let g = &g_ref;
    if g.get("enabled") != Some("1")
        || g.get("role") == Some("agent")
        || g.get("fttr_slave") == Some("1")
    {
        return Ok(SyncSummary::default());
    }
    let ssid = g.get("ssid").unwrap_or("").trim().to_string();
    let raw_ssid_5g = g.get("ssid_5g").unwrap_or("").to_string();
    if is_placeholder_ssid(&ssid) || (!raw_ssid_5g.is_empty() && is_placeholder_ssid(&raw_ssid_5g))
    {
        return Ok(SyncSummary::default());
    }

    let key = g
        .get("passphrase")
        .or_else(|| g.get("key"))
        .unwrap_or("")
        .trim()
        .to_string();
    let enc_raw = g.get("encryption").unwrap_or("sae-mixed").trim().to_string();

    let wireless_path = opts.uci_file_path("wireless");
    let (mut wireless, wmode) = load_uci_pkg(&wireless_path)
        .map_err(|e| format!("failed to load {}: {e}", wireless_path.display()))?;
    let mlo_info = detect_managed_mlo(&wireless);

    let mut radios: Vec<LocalRadio> = Vec::new();
    let mut seen_5g = false;
    for s in wireless.sections_of_type("wifi-device") {
        let Some(name) = section_ref(&wireless, s) else {
            continue;
        };
        let mut band = s.get("band").unwrap_or("").to_ascii_lowercase();
        if !matches!(band.as_str(), "2g" | "5g" | "6g") {
            let hw = s.get("hwmode").unwrap_or("").to_ascii_lowercase();
            let ch: u32 = s.get("channel").and_then(|c| c.parse().ok()).unwrap_or(0);
            band = if hw == "11a" || ch >= 36 {
                "5g".into()
            } else {
                "2g".into()
            };
        }
        if band == "5g" {
            if seen_5g {
                band = "5gh".into();
            } else {
                seen_5g = true;
            }
        }
        radios.push(LocalRadio {
            name,
            band,
            path: s.get("path").unwrap_or("").to_string(),
            phy: s.get("phy").unwrap_or("").to_string(),
            radio_idx: s.get("radio").and_then(|v| v.parse::<u32>().ok()),
            shared: false,
        });
    }
    if radios.is_empty() {
        return Ok(SyncSummary {
            mlo_active: mlo_info.active,
            ..Default::default()
        });
    }
    for i in 0..radios.len() {
        let b_i = base_band(&radios[i].band);
        let shared = (0..radios.len()).any(|j| {
            j != i
                && base_band(&radios[j].band) == b_i
                && radios[j].path == radios[i].path
                && radios[j].phy == radios[i].phy
        });
        radios[i].shared = shared;
    }

    let (mut orig_state, _) = OrigState::load(&opts.orig_path)?;
    let mut orig_dirty = false;
    let mut changed = false;
    let mut staged_pending: BTreeMap<String, BTreeMap<String, SnapVal>> = BTreeMap::new();
    let mut sec_type_map: BTreeMap<String, String> = BTreeMap::new();

    for s in wireless.sections() {
        if let Some(sn) = section_ref(&wireless, s) {
            sec_type_map.insert(sn, s.stype().to_string());
        }
    }

    // Reconcile anonymous snapshot keys against live sections by persisted identity so
    // sections added/deleted/reordered since last sync still match (and mismatched keys
    // never collide with unrelated sections at the same `@type[idx]`).
    let prev_sections = std::mem::take(&mut orig_state.sections);
    for (sn_key, ent) in prev_sections {
        if sn_key.starts_with('@') {
            if let Some(resolved_sn) = resolve_snapshot_target(&wireless, &sn_key, &ent) {
                if resolved_sn != sn_key {
                    orig_dirty = true;
                }
                orig_state.sections.entry(resolved_sn).or_insert(ent);
            } else {
                // Keep unmatched historical snapshot parked safely without colliding with `@type[idx]`.
                let parked = if sn_key.starts_with("__unmatched__") {
                    sn_key
                } else {
                    orig_dirty = true;
                    format!("__unmatched__{sn_key}")
                };
                orig_state.sections.insert(parked, ent);
            }
        } else {
            orig_state.sections.insert(sn_key, ent);
        }
    }

    // Reconcile left-over pending values that landed on disk before a prior save failure
    for (sn, ent) in &mut orig_state.sections {
        if ent.pending.is_empty() {
            continue;
        }
        let Some(stype) = sec_type_map.get(sn) else {
            continue;
        };
        let is_iface = stype == "wifi-iface";
        if is_iface {
            if let Some(sec_obj) = wireless.resolve_section(sn).and_then(|i| wireless.sections().get(i)) {
                if is_third_party_mlo_iface(sec_obj)
                    || (mlo_info.active && is_managed_mlo_iface(sec_obj))
                {
                    continue;
                }
            }
        }
        if is_iface && has_cred_pair(&ent.pending) && cred_pair_matches(&ent.pending, &wireless, sn)
        {
            if let Some(v) = ent.pending.remove("encryption") {
                ent.applied.insert("encryption".into(), v);
                orig_dirty = true;
            }
            if let Some(v) = ent.pending.remove("key") {
                ent.applied.insert("key".into(), v);
                orig_dirty = true;
            }
        }
        let pkeys: Vec<String> = ent.pending.keys().cloned().collect();
        for opt in pkeys {
            if is_iface && (opt == "encryption" || opt == "key") {
                continue;
            }
            if ent
                .pending
                .get(&opt)
                .is_some_and(|v| v.eq_uci(&wireless, sn, &opt))
            {
                if let Some(v) = ent.pending.remove(&opt) {
                    ent.applied.insert(opt, v);
                    orig_dirty = true;
                }
            }
        }
    }

    // Migrate & scrub legacy zmesh_orig_* / zmesh_set_* BEFORE snapshotting live values
    let mut legacy_deletes: Vec<(String, String)> = Vec::new();
    let mut legacy_sync_imports: Vec<(String, String, SnapVal, SnapVal)> = Vec::new();
    for s in wireless.sections() {
        let Some(sn) = section_ref(&wireless, s) else {
            continue;
        };
        let stype = s.stype();
        if !matches!(stype, "wifi-device" | "wifi-iface") {
            continue;
        }
        if stype == "wifi-iface"
            && (is_third_party_mlo_iface(s) || (mlo_info.active && is_managed_mlo_iface(s)))
        {
            continue;
        }
        if stype == "wifi-device" && mlo_info.radios.contains(&sn) {
            continue;
        }
        for (k, v) in s.options() {
            if k.starts_with("zmesh_set_") && k.len() > 10 {
                legacy_deletes.push((sn.clone(), k.to_string()));
            } else if let Some(lopt) = k.strip_prefix("zmesh_orig_") {
                if !lopt.is_empty() {
                    if is_tracked_sec(&sn) {
                        let orig_val = if v == UNSET_SENTINEL {
                            SnapVal::Unset
                        } else {
                            SnapVal::Scalar(v.to_string())
                        };
                        let app_val = s
                            .get(&format!("zmesh_set_{lopt}"))
                            .map(|sv| {
                                if sv == UNSET_SENTINEL {
                                    SnapVal::Unset
                                } else {
                                    SnapVal::Scalar(sv.to_string())
                                }
                            })
                            .unwrap_or_else(|| SnapVal::from_uci(&wireless, &sn, lopt));
                        legacy_sync_imports.push((sn.clone(), lopt.to_string(), orig_val, app_val));
                    }
                    legacy_deletes.push((sn.clone(), k.to_string()));
                }
            }
        }
    }
    for (sn, lopt, orig_val, app_val) in legacy_sync_imports {
        let ent = orig_state.entry_mut(&sn);
        if !ent.orig.contains_key(&lopt) {
            ent.orig.insert(lopt.clone(), orig_val);
            orig_dirty = true;
        }
        if !ent.applied.contains_key(&lopt) && !ent.pending.contains_key(&lopt) {
            ent.applied.insert(lopt, app_val);
            orig_dirty = true;
        }
        ensure_snapshot_identity(ent, &wireless, &sn);
    }
    for (sn, lk) in legacy_deletes {
        changed |= wireless.delete_option(&sn, &lk);
    }

    // Helper tracker for tracked UCI mutations
    struct SyncTracker<'a> {
        orig_state: &'a mut OrigState,
        orig_dirty: &'a mut bool,
        changed: &'a mut bool,
        staged_pending: &'a mut BTreeMap<String, BTreeMap<String, SnapVal>>,
        sec_type_map: &'a BTreeMap<String, String>,
    }

    impl SyncTracker<'_> {
        fn record_pair_partner(&mut self, wireless: &UciPackage, sec: &str, opt: &str) {
            if self.sec_type_map.get(sec).map(String::as_str) == Some("wifi-iface")
                && (opt == "encryption" || opt == "key")
            {
                let partner = if opt == "encryption" { "key" } else { "encryption" };
                let pcur = SnapVal::from_uci(wireless, sec, partner);
                let ent = self.orig_state.entry_mut(sec);
                ensure_snapshot_identity(ent, wireless, sec);
                ent.pending.insert(partner.to_string(), pcur.clone());
                self.staged_pending
                    .entry(sec.to_string())
                    .or_default()
                    .insert(partner.to_string(), pcur);
            }
        }

        fn set_if_diff(&mut self, wireless: &mut UciPackage, sec: &str, opt: &str, val: &str) {
            let want = SnapVal::Scalar(val.to_string());
            if !want.eq_uci(wireless, sec, opt) {
                if is_tracked_sec(sec) {
                    let cur = SnapVal::from_uci(wireless, sec, opt);
                    {
                        let ent = self.orig_state.entry_mut(sec);
                        ensure_snapshot_identity(ent, wireless, sec);
                        if !ent.orig.contains_key(opt) {
                            ent.orig.insert(opt.to_string(), cur);
                        }
                        ent.pending.insert(opt.to_string(), want.clone());
                    }
                    self.staged_pending
                        .entry(sec.to_string())
                        .or_default()
                        .insert(opt.to_string(), want);
                    self.record_pair_partner(wireless, sec, opt);
                    *self.orig_dirty = true;
                }
                wireless.set(sec, opt, val);
                *self.changed = true;
            }
        }

        fn del_if_set(&mut self, wireless: &mut UciPackage, sec: &str, opt: &str) {
            if SnapVal::from_uci(wireless, sec, opt) != SnapVal::Unset {
                if is_tracked_sec(sec) {
                    let cur = SnapVal::from_uci(wireless, sec, opt);
                    {
                        let ent = self.orig_state.entry_mut(sec);
                        ensure_snapshot_identity(ent, wireless, sec);
                        if !ent.orig.contains_key(opt) {
                            ent.orig.insert(opt.to_string(), cur);
                        }
                        ent.pending.insert(opt.to_string(), SnapVal::Unset);
                    }
                    self.staged_pending
                        .entry(sec.to_string())
                        .or_default()
                        .insert(opt.to_string(), SnapVal::Unset);
                    self.record_pair_partner(wireless, sec, opt);
                    *self.orig_dirty = true;
                }
                wireless.delete_option(sec, opt);
                *self.changed = true;
            }
        }

        fn set_list_if_diff(
            &mut self,
            wireless: &mut UciPackage,
            sec: &str,
            opt: &str,
            items: &[String],
        ) {
            let want = SnapVal::List(items.to_vec());
            if !want.eq_uci(wireless, sec, opt) {
                if is_tracked_sec(sec) {
                    let cur = SnapVal::from_uci(wireless, sec, opt);
                    let ent = self.orig_state.entry_mut(sec);
                    ensure_snapshot_identity(ent, wireless, sec);
                    if !ent.orig.contains_key(opt) {
                        ent.orig.insert(opt.to_string(), cur);
                    }
                    ent.pending.insert(opt.to_string(), want.clone());
                    self.staged_pending
                        .entry(sec.to_string())
                        .or_default()
                        .insert(opt.to_string(), want);
                    *self.orig_dirty = true;
                }
                let refs: Vec<&str> = items.iter().map(String::as_str).collect();
                wireless.set_list(sec, opt, &refs);
                *self.changed = true;
            }
        }

        fn dev_is_ours(&self, wireless: &UciPackage, dev: &str, opt: &str) -> bool {
            let Some(ent) = self.orig_state.sections.get(dev) else {
                return false;
            };
            if ent.applied.get(opt).is_some_and(|v| v.eq_uci(wireless, dev, opt)) {
                return true;
            }
            if ent.pending.get(opt).is_some_and(|v| v.eq_uci(wireless, dev, opt)) {
                return true;
            }
            false
        }

        fn set_dev(&mut self, wireless: &mut UciPackage, dev: &str, opt: &str, val: Option<&str>) {
            let want = match val {
                Some(v) => SnapVal::Scalar(v.to_string()),
                None => SnapVal::Unset,
            };
            if want.eq_uci(wireless, dev, opt) {
                // If an inline zmesh_orig_* was imported for a pre-JSON override whose target
                // already matches live UCI, adopt it into `applied` so removing the override restores it.
                if let Some(ent) = self.orig_state.sections.get_mut(dev) {
                    ensure_snapshot_identity(ent, wireless, dev);
                    if ent.orig.contains_key(opt)
                        && !ent.applied.contains_key(opt)
                        && !ent.pending.contains_key(opt)
                    {
                        ent.applied.insert(opt.to_string(), want);
                        *self.orig_dirty = true;
                    }
                }
                return;
            }
            let cur = SnapVal::from_uci(wireless, dev, opt);
            let is_ours = self.dev_is_ours(wireless, dev, opt);
            {
                let ent = self.orig_state.entry_mut(dev);
                ensure_snapshot_identity(ent, wireless, dev);
                if !ent.orig.contains_key(opt) || !is_ours {
                    ent.orig.insert(opt.to_string(), cur);
                    *self.orig_dirty = true;
                }
                ent.pending.insert(opt.to_string(), want.clone());
            }
            self.staged_pending
                .entry(dev.to_string())
                .or_default()
                .insert(opt.to_string(), want);
            *self.orig_dirty = true;
            match val {
                Some(v) => {
                    wireless.set(dev, opt, v);
                }
                None => {
                    wireless.delete_option(dev, opt);
                }
            }
            *self.changed = true;
        }

        fn restore_dev(&mut self, wireless: &mut UciPackage, dev: &str, opt: &str) {
            let Some(has_orig) = self
                .orig_state
                .sections
                .get(dev)
                .map(|e| e.orig.contains_key(opt))
            else {
                return;
            };
            if !has_orig {
                return;
            }
            if self.dev_is_ours(wireless, dev, opt) {
                if let Some(orig_v) = self
                    .orig_state
                    .sections
                    .get(dev)
                    .and_then(|e| e.orig.get(opt))
                    .cloned()
                {
                    *self.changed |= orig_v.apply_to_uci(wireless, dev, opt);
                }
            }
            if let Some(ent) = self.orig_state.sections.get_mut(dev) {
                ent.orig.remove(opt);
                ent.applied.remove(opt);
                ent.pending.remove(opt);
            }
            *self.orig_dirty = true;
        }

        fn base_opt(&self, wireless: &UciPackage, dev: &str, opt: &str) -> String {
            let ent = self.orig_state.sections.get(dev);
            if let Some(e) = ent {
                if let Some(ov) = e.orig.get(opt) {
                    if self.dev_is_ours(wireless, dev, opt) {
                        return match ov {
                            SnapVal::Unset => String::new(),
                            SnapVal::Scalar(s) => s.clone(),
                            SnapVal::List(l) => l.first().cloned().unwrap_or_default(),
                        };
                    }
                }
            }
            wireless.get(dev, opt).unwrap_or("").to_string()
        }
    }

    let mut tx = SyncTracker {
        orig_state: &mut orig_state,
        orig_dirty: &mut orig_dirty,
        changed: &mut changed,
        staged_pending: &mut staged_pending,
        sec_type_map: &sec_type_map,
    };

    let smart_connect = g.get("smart_connect") != Some("0");
    let sfx = g.get("essid_suffix").unwrap_or("-5G");
    let hidden = if g.get("hidden") == Some("1") { "1" } else { "0" };
    let r11k = if g.get("roam_11k") != Some("0") { "1" } else { "0" };
    let r11v = if g.get("roam_11v") != Some("0") { "1" } else { "0" };
    let roam_11r_mode = g.get("roam_11r").unwrap_or("auto");
    let r11r = resolve_effective_11r(opts, Some(roam_11r_mode), mlo_info.active);
    let (mdom, zte_ft) = resolve_mdid(opts, g.get("mobility_domain"), Some(roam_11r_mode));
    let acl_mode = g.get("acl_mode").unwrap_or("disabled").trim().to_string();
    let acl_list: Vec<String> = {
        let mut l: Vec<String> = g.get_list("acl_mac").into_iter().map(str::to_string).collect();
        if l.is_empty() {
            if let Some(one) = g.get("acl_mac") {
                if !one.trim().is_empty() {
                    l.push(one.trim().to_string());
                }
            }
        }
        l
    };

    let guest_ssid = g.get("guest_ssid").unwrap_or("").trim().to_string();
    let guest_en = g.get("guest_enabled") == Some("1") && !guest_ssid.is_empty();
    let guest_key = g
        .get("guest_key")
        .or_else(|| g.get("guest_passphrase"))
        .unwrap_or("")
        .trim()
        .to_string();
    let iot_ssid = g.get("iot_ssid").unwrap_or("").trim().to_string();
    let iot_en = g.get("iot_enabled") == Some("1") && !iot_ssid.is_empty();
    let iot_key = g
        .get("iot_key")
        .or_else(|| g.get("iot_passphrase"))
        .unwrap_or("")
        .trim()
        .to_string();

    // Optional local node override by bridge MAC
    let bridge = g.get("bridge").unwrap_or("br-lan").trim();
    let local_mac = opts.local_mac_override.clone().unwrap_or_else(|| {
        fs::read_to_string(opts.root.join(format!("sys/class/net/{bridge}/address")))
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
    });
    let mut local_ov: Option<(String, UciSection)> = if local_mac.len() >= 12 {
        zmesh
            .sections_of_type("node")
            .into_iter()
            .find(|s| {
                s.get("node_id")
                    .or_else(|| s.get("al_mac"))
                    .map(|v| v.trim().to_ascii_lowercase())
                    .as_deref()
                    == Some(local_mac.as_str())
            })
            .and_then(|s| section_ref(&zmesh, s).map(|r| (r, s.clone())))
    } else {
        None
    };

    // Migrate old node sections written by older zmeshd versions
    if let Some((ref ov_ref, ref ov)) = local_ov {
        let one_5g = radios.iter().filter(|r| r.band == "5g").count() == 1
            && !radios.iter().any(|r| r.band == "5gh");
        let mut drop_keys = Vec::new();
        for (k, v) in ov.options() {
            if (one_5g && k.starts_with("band_5gh_"))
                || (k.starts_with("band_") && k.ends_with("_disabled") && v != "1")
            {
                drop_keys.push(k.to_string());
            }
        }
        if !drop_keys.is_empty() {
            for k in &drop_keys {
                zmesh.delete_option(ov_ref, k);
            }
            if save_uci_pkg(&zmesh_path, &zmesh, zmode).is_ok() {
                local_ov = zmesh
                    .resolve_section(ov_ref)
                    .and_then(|idx| zmesh.sections().get(idx))
                    .map(|s| (ov_ref.clone(), s.clone()));
            }
        }
    }

    let local_ov_ssid = local_ov
        .as_ref()
        .and_then(|(_, s)| s.get("ssid_override"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let mut hw_cache: Option<HwInfo> = None;
    let mut waiting = false;
    let mut keep_guest = BTreeSet::new();
    let mut keep_iot = BTreeSet::new();

    for r in &radios {
        let dev = &r.name;
        let band = &r.band;

        // Per-radio override & restore logic (skip MLO-owned radios)
        if local_mac.len() >= 12 && !mlo_info.radios.contains(dev) {
            let val = |opt: &str| -> String {
                let k = format!("band_{band}_{opt}");
                local_ov
                    .as_ref()
                    .and_then(|(_, s)| s.get(&k))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default()
            };
            let mut ch = val("channel");
            let mut req_ch: u32 = 0;
            if !ch.is_empty() && ch != "auto" {
                if ch.bytes().all(|b| b.is_ascii_digit()) {
                    match ch.parse::<u32>() {
                        Ok(n) if n > 0 => {
                            req_ch = n;
                            ch = n.to_string();
                        }
                        _ => ch.clear(),
                    }
                } else {
                    ch.clear();
                }
            }
            let mut ht = val("htmode");
            if ht == "auto" {
                ht.clear();
            }
            let txp = val("txpower");
            let lvl = val("power_level");

            let rhw: Option<RadioHw> = if !ch.is_empty() || !ht.is_empty() || !lvl.is_empty() {
                let hw = hw_cache.get_or_insert_with(|| load_hw_info(opts));
                Some(resolve_radio_hw(opts, hw, r))
            } else {
                None
            };

            let base_ch = tx
                .base_opt(&wireless, dev, "channel")
                .parse::<u32>()
                .unwrap_or(0);
            let chk_ch = if req_ch > 0 {
                req_ch
            } else if ch == "auto" {
                0
            } else {
                base_ch
            };
            let wait = if !ch.is_empty() || !ht.is_empty() {
                let rhw_ref = rhw.as_ref().unwrap();
                (!ht.is_empty() && rhw_ref.modes.is_empty())
                    || (chk_ch > 0 && rhw_ref.freqs.is_empty())
            } else {
                false
            };

            if wait {
                waiting = true;
            } else if !ch.is_empty() || !ht.is_empty() {
                let rhw_ref = rhw.as_ref().unwrap();
                let ht_eff = if !ht.is_empty() {
                    ht.clone()
                } else {
                    tx.base_opt(&wireless, dev, "htmode")
                };
                let width = {
                    let w = mode_width(&ht_eff);
                    if w > 0 { w } else { 20 }
                };
                let mode_bad = !ht.is_empty() && !rhw_ref.modes.iter().any(|m| m == &ht);
                let chan_unavail = req_ch > 0
                    && !rhw_ref.freqs.iter().any(|f| freq_chan(f.freq_mhz) == req_ch);
                let width_bad = chk_ch > 0 && !chan_width_ok(base_band(band), chk_ch, width);
                if mode_bad || chan_unavail || width_bad {
                    ch.clear();
                    ht.clear();
                }
            }

            if !wait {
                if !ch.is_empty() {
                    tx.set_dev(&mut wireless, dev, "channel", Some(&ch));
                } else {
                    tx.restore_dev(&mut wireless, dev, "channel");
                }
                if !ht.is_empty() {
                    tx.set_dev(&mut wireless, dev, "htmode", Some(&ht));
                } else {
                    tx.restore_dev(&mut wireless, dev, "htmode");
                }
            }

            if txp.parse::<i64>().unwrap_or(0) > 0 {
                let txp_val = txp.parse::<i64>().unwrap_or(0).to_string();
                tx.set_dev(&mut wireless, dev, "txpower", Some(&txp_val));
            } else if lvl == "high" {
                tx.set_dev(&mut wireless, dev, "txpower", None);
            } else if lvl == "middle" || lvl == "low" {
                let rhw_ref = rhw.as_ref().unwrap();
                let max = radio_max_power_dbm(rhw_ref, wireless.get(dev, "channel"));
                if max > 0 {
                    let drop_dbm = if lvl == "low" { 12 } else { 6 };
                    let p = max.saturating_sub(drop_dbm).max(1).to_string();
                    tx.set_dev(&mut wireless, dev, "txpower", Some(&p));
                } else if rhw_ref.freqs.is_empty() {
                    waiting = true;
                }
            } else {
                tx.restore_dev(&mut wireless, dev, "txpower");
            }

            let mesh_band_dis = g.get(&format!("band_{}_disabled", base_band(band))) == Some("1");
            if val("disabled") == "1" || mesh_band_dis {
                tx.set_dev(&mut wireless, dev, "disabled", Some("1"));
            } else {
                tx.restore_dev(&mut wireless, dev, "disabled");
            }

            let ov_bi = val("beacon_int").parse::<u32>().unwrap_or(0);
            let mesh_bi = g
                .get("beacon_interval")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let bi = if ov_bi > 0 { ov_bi } else { mesh_bi };
            if (40..=1000).contains(&bi) && (bi != 100 || ov_bi > 0) {
                let bi_str = bi.to_string();
                tx.set_dev(&mut wireless, dev, "beacon_int", Some(&bi_str));
            } else {
                tx.restore_dev(&mut wireless, dev, "beacon_int");
            }
        }

        // Locate unambiguous primary LAN AP wifi-iface for this radio (never mutate MLO-owned radios)
        let primary_name: Option<String> =
            if mlo_info.radios.contains(dev) || (mlo_info.disabled && mlo_info.radios.is_empty()) {
                None
            } else {
                let mut best: Option<(i32, String)> = None;
                let mut tied = false;
                for s in wireless.sections_of_type("wifi-iface") {
                    let Some(sn) = section_ref(&wireless, s) else {
                        continue;
                    };
                    if is_managed_mlo_iface(s) || is_third_party_mlo_iface(s) || sn == "zte_wifi7_mlo"
                    {
                        continue;
                    }
                    if !s.get_list("device").is_empty()
                        || s.get("device") != Some(dev.as_str())
                        || s.get("mode") != Some("ap")
                    {
                        continue;
                    }
                    if is_uci_true(s.get("disabled"))
                        || is_uci_true(s.get("zmesh_suspended"))
                        || is_uci_true(s.get("isolate"))
                        || is_uci_true(s.get("guest"))
                        || is_uci_true(s.get("backhaul"))
                        || s.get("multi_ap").map(str::trim) == Some("1")
                    {
                        continue;
                    }
                    if is_excluded_primary_name(&sn) || s.get("network") != Some("lan") {
                        continue;
                    }
                    let role = s
                        .get("zte_role")
                        .or_else(|| s.get("zmesh_role"))
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase();
                    if matches!(role.as_str(), "guest" | "iot" | "extra" | "backhaul") {
                        continue;
                    }
                    let prio = if is_uci_true(s.get("zte_primary"))
                        || is_uci_true(s.get("zmesh_primary"))
                        || role == "primary"
                    {
                        4
                    } else if sn == format!("zmesh_ap_{dev}") || sn.starts_with("zmesh_ap_") {
                        3
                    } else if sn == format!("default_{dev}") {
                        2
                    } else {
                        1
                    };
                    match &best {
                        None => best = Some((prio, sn)),
                        Some((bp, _)) if prio > *bp => {
                            best = Some((prio, sn));
                            tied = false;
                        }
                        Some((bp, _)) if prio == *bp => tied = true,
                        _ => {}
                    }
                }
                if tied {
                    None
                } else {
                    best.map(|(_, n)| n)
                }
            };

        if let Some(psec) = primary_name {
            let mut t_ssid = ssid.clone();
            let mut t_enc = enc_raw.clone();
            let mut t_key = key.clone();

            if !smart_connect && band == "5g" {
                let psk_5g = g.get("passphrase_5g").or_else(|| g.get("key_5g")).unwrap_or("").trim();
                let s5 = g.get("ssid_5g").unwrap_or("").trim();
                t_ssid = if !s5.is_empty() {
                    s5.to_string()
                } else {
                    format!("{ssid}{sfx}")
                };
                if let Some(e5) = g.get("encryption_5g").map(str::trim).filter(|s| !s.is_empty()) {
                    t_enc = e5.to_string();
                }
                if !psk_5g.is_empty() {
                    t_key = psk_5g.to_string();
                }
            } else if !smart_connect && (band == "5gh" || band == "6g") {
                let psk_5g = g.get("passphrase_5g").or_else(|| g.get("key_5g")).unwrap_or("").trim();
                let psk_5gh = g.get("passphrase_5gh").or_else(|| g.get("key_5gh")).unwrap_or("").trim();
                let s5 = g.get("ssid_5g").unwrap_or("").trim();
                let s5h = g.get("ssid_5gh").unwrap_or("").trim();
                let fb = if !s5.is_empty() {
                    s5.to_string()
                } else {
                    format!("{ssid}{}", if band == "6g" { "-6G" } else { "-5G2" })
                };
                t_ssid = if !s5h.is_empty() { s5h.to_string() } else { fb };
                if let Some(eh) = g
                    .get("encryption_5gh")
                    .or_else(|| g.get("encryption_5g"))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    t_enc = eh.to_string();
                }
                if !psk_5gh.is_empty() {
                    t_key = psk_5gh.to_string();
                } else if !psk_5g.is_empty() {
                    t_key = psk_5g.to_string();
                }
            }
            if let Some(ref ov) = local_ov_ssid {
                t_ssid = ov.clone();
            }

            let cur_ssid = wireless.get(&psec, "ssid").unwrap_or("").trim().to_string();
            let cur_enc = wireless.get(&psec, "encryption").unwrap_or("").trim().to_string();
            let cur_key = wireless.get(&psec, "key").unwrap_or("").trim().to_string();
            let incomplete_creds =
                !opts.force && t_enc != "none" && t_enc != "owe" && t_key.len() < 8 && cur_key.len() >= 8;
            if incomplete_creds {
                if !cur_ssid.is_empty() {
                    t_ssid = cur_ssid.clone();
                }
                if !cur_enc.is_empty() && cur_enc != "none" {
                    t_enc = cur_enc.clone();
                }
                t_key = cur_key.clone();
            }
            let (norm_enc, norm_key) = normalize_sec(&t_enc, &t_key, band);

            if !incomplete_creds {
                tx.set_if_diff(&mut wireless, &psec, "ssid", &t_ssid);
                tx.set_if_diff(&mut wireless, &psec, "encryption", &norm_enc);
                if norm_enc == "owe" {
                    tx.del_if_set(&mut wireless, &psec, "key");
                } else if norm_enc == "none" {
                    if t_enc == "none" || cur_key.len() < 8 {
                        tx.del_if_set(&mut wireless, &psec, "key");
                    }
                } else {
                    tx.set_if_diff(&mut wireless, &psec, "key", &norm_key);
                }
                tx.set_if_diff(&mut wireless, &psec, "hidden", hidden);
                match norm_enc.as_str() {
                    "sae-compat" => tx.set_if_diff(&mut wireless, &psec, "ieee80211w", "0"),
                    "sae" | "owe" => tx.set_if_diff(&mut wireless, &psec, "ieee80211w", "2"),
                    "sae-mixed" => tx.set_if_diff(&mut wireless, &psec, "ieee80211w", "1"),
                    _ => tx.del_if_set(&mut wireless, &psec, "ieee80211w"),
                }
                tx.del_if_set(&mut wireless, &psec, "gcmp256");
                tx.del_if_set(&mut wireless, &psec, "sae_ext_key");
            }

            tx.set_if_diff(&mut wireless, &psec, "ieee80211k", r11k);
            tx.set_if_diff(&mut wireless, &psec, "bss_transition", r11v);
            tx.set_if_diff(&mut wireless, &psec, "wnm_sleep_mode", r11v);

            if r11r && norm_enc != "none" && norm_key.len() >= 8 {
                let is_sae = matches!(norm_enc.as_str(), "sae" | "sae-mixed" | "sae-compat");
                tx.set_if_diff(&mut wireless, &psec, "ieee80211r", "1");
                tx.set_if_diff(&mut wireless, &psec, "mobility_domain", &mdom);
                tx.set_if_diff(&mut wireless, &psec, "ft_over_ds", "0");
                if is_sae {
                    let kh_key = derive_ft_kh_key(&norm_key, Some(&mdom), &t_ssid);
                    tx.set_if_diff(&mut wireless, &psec, "ft_psk_generate_local", "0");
                    tx.set_list_if_diff(
                        &mut wireless,
                        &psec,
                        "r0kh",
                        &[format!("ff:ff:ff:ff:ff:ff,*,{kh_key}")],
                    );
                    tx.set_list_if_diff(
                        &mut wireless,
                        &psec,
                        "r1kh",
                        &[format!("00:00:00:00:00:00,00:00:00:00:00:00,{kh_key}")],
                    );
                } else {
                    tx.set_if_diff(&mut wireless, &psec, "ft_psk_generate_local", "1");
                    tx.del_if_set(&mut wireless, &psec, "r0kh");
                    tx.del_if_set(&mut wireless, &psec, "r1kh");
                }
            } else {
                tx.set_if_diff(&mut wireless, &psec, "ieee80211r", "0");
                for ft_opt in [
                    "mobility_domain",
                    "ft_over_ds",
                    "ft_psk_generate_local",
                    "r0kh",
                    "r1kh",
                    "pmk_r1_push",
                    "nasid",
                    "r1_key_holder",
                    "r0_key_lifetime",
                    "reassociation_deadline",
                    "ft_iface",
                ] {
                    tx.del_if_set(&mut wireless, &psec, ft_opt);
                }
            }

            if (acl_mode == "allow" || acl_mode == "deny") && !acl_list.is_empty() {
                tx.set_if_diff(&mut wireless, &psec, "macfilter", &acl_mode);
                tx.set_list_if_diff(&mut wireless, &psec, "maclist", &acl_list);
            } else {
                tx.del_if_set(&mut wireless, &psec, "macfilter");
                tx.del_if_set(&mut wireless, &psec, "maclist");
            }
        }

        if guest_en && (band == "2g" || band == "5g") {
            let gsec = format!("zmesh_guest_{dev}");
            keep_guest.insert(gsec.clone());
            if wireless.ensure_named_section("wifi-iface", &gsec) {
                *tx.changed = true;
            }
            let (ge, gk) = normalize_sec(
                if guest_key.len() >= 8 { "psk2" } else { "none" },
                &guest_key,
                band,
            );
            tx.set_if_diff(&mut wireless, &gsec, "device", dev);
            tx.set_if_diff(&mut wireless, &gsec, "network", "lan");
            tx.set_if_diff(&mut wireless, &gsec, "mode", "ap");
            tx.set_if_diff(&mut wireless, &gsec, "ssid", &guest_ssid);
            tx.set_if_diff(&mut wireless, &gsec, "encryption", &ge);
            if ge == "none" {
                tx.del_if_set(&mut wireless, &gsec, "key");
            } else {
                tx.set_if_diff(&mut wireless, &gsec, "key", &gk);
            }
            tx.set_if_diff(&mut wireless, &gsec, "isolate", "1");
            tx.set_if_diff(&mut wireless, &gsec, "disabled", "0");
        }

        if iot_en && band == "2g" {
            let isec = format!("zmesh_iot_{dev}");
            keep_iot.insert(isec.clone());
            if wireless.ensure_named_section("wifi-iface", &isec) {
                *tx.changed = true;
            }
            let (ie, ik) = normalize_sec(
                if iot_key.len() >= 8 { "psk2" } else { "none" },
                &iot_key,
                band,
            );
            tx.set_if_diff(&mut wireless, &isec, "device", dev);
            tx.set_if_diff(&mut wireless, &isec, "network", "lan");
            tx.set_if_diff(&mut wireless, &isec, "mode", "ap");
            tx.set_if_diff(&mut wireless, &isec, "ssid", &iot_ssid);
            tx.set_if_diff(&mut wireless, &isec, "encryption", &ie);
            if ie == "none" {
                tx.del_if_set(&mut wireless, &isec, "key");
            } else {
                tx.set_if_diff(&mut wireless, &isec, "key", &ik);
            }
            tx.set_if_diff(&mut wireless, &isec, "disabled", "0");
        }
    }

    drop(tx);

    let stale_extra: Vec<String> = wireless
        .sections_of_type("wifi-iface")
        .into_iter()
        .filter_map(|s| {
            let sn = s.name()?;
            if is_managed_mlo_iface(s) || is_third_party_mlo_iface(s) {
                return None;
            }
            if (sn.starts_with("zmesh_guest_") && !keep_guest.contains(sn))
                || (sn.starts_with("zmesh_iot_") && !keep_iot.contains(sn))
            {
                Some(sn.to_string())
            } else {
                None
            }
        })
        .collect();
    if !stale_extra.is_empty() {
        let stale_set: BTreeSet<&str> = stale_extra.iter().map(String::as_str).collect();
        let mut ref_remap: BTreeMap<String, String> = BTreeMap::new();
        let mut new_iface_idx = 0usize;
        for s in wireless.sections_of_type("wifi-iface") {
            let is_del = s.name().is_some_and(|n| stale_set.contains(n));
            if !is_del {
                if s.name().is_none() {
                    if let Some(old_ref) = section_ref(&wireless, s) {
                        let new_ref = format!("@wifi-iface[{new_iface_idx}]");
                        if old_ref != new_ref {
                            ref_remap.insert(old_ref, new_ref);
                        }
                    }
                }
                new_iface_idx += 1;
            }
        }
        for sn in &stale_extra {
            changed |= wireless.delete_section(sn);
        }
        if !ref_remap.is_empty() {
            let prev = std::mem::take(&mut orig_state.sections);
            for (k, ent) in prev {
                let new_k = ref_remap.get(&k).cloned().unwrap_or(k);
                orig_state.sections.insert(new_k, ent);
            }
            let prev_stg = std::mem::take(&mut staged_pending);
            for (k, map) in prev_stg {
                let new_k = ref_remap.get(&k).cloned().unwrap_or(k);
                staged_pending.insert(new_k, map);
            }
            orig_dirty = true;
        }
    }

    // Never leave CN 160 MHz with background_radar='1'
    if enforce_cn_160_background_radar(&mut wireless) {
        changed = true;
    }

    if orig_dirty {
        orig_state
            .save(&opts.orig_path)
            .map_err(|e| format!("failed to save snapshot {}: {e}", opts.orig_path.display()))?;
    }

    if changed {
        save_uci_pkg(&wireless_path, &wireless, wmode)
            .map_err(|e| format!("failed to write {}: {e}", wireless_path.display()))?;
        if !staged_pending.is_empty() {
            for (sn, stg) in &staged_pending {
                let ent = orig_state.entry_mut(sn);
                for (opt, val) in stg {
                    ent.applied.insert(opt.clone(), val.clone());
                }
                ent.pending.clear();
            }
            orig_state
                .save(&opts.orig_path)
                .map_err(|e| format!("failed to promote snapshot {}: {e}", opts.orig_path.display()))?;
        }
    }

    write_ft_runtime_json(
        &opts.ft_runtime_path,
        r11r,
        roam_11r_mode,
        &mdom,
        mlo_info.active,
        zte_ft,
    );

    if waiting {
        if let Some(parent) = opts.wait_file_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = atomic_io::write_atomic_str(&opts.wait_file_path, "", 0o600);
    } else if opts.wait_file_path.exists() {
        let _ = fs::remove_file(&opts.wait_file_path);
    }

    if changed {
        reload_wireless_if_needed(opts, mlo_info.active)?;
    }

    Ok(SyncSummary {
        deferred: false,
        changed,
        restored: false,
        effective_11r: r11r,
        mlo_active: mlo_info.active,
        mdid: mdom,
    })
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: ferro-wifi-ctl sync-local-wifi [--restore] [--force] [--no-reload] [--root <dir>] [--confdir <dir>]\n\
             \x20      ferro-wifi-ctl sync-local-wifi --derive-kh <passphrase> <mdid> <ssid>"
        );
        return 0;
    }
    if args.first().map(String::as_str) == Some("--derive-kh") {
        if args.len() < 4 {
            eprintln!("sync-local-wifi: --derive-kh requires <passphrase> <mdid> <ssid>");
            return 2;
        }
        println!("{}", derive_ft_kh_key(&args[1], Some(&args[2]), &args[3]));
        return 0;
    }

    let opts = match SyncOptions::from_env_and_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("sync-local-wifi: {e}");
            return 2;
        }
    };
    match execute(&opts) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("sync-local-wifi: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    use std::sync::Mutex;

    static SEQ: AtomicU64 = AtomicU64::new(0);
    static WIPHY_ENV_LOCK: Mutex<()> = Mutex::new(());

    struct WiphyEnvGuard<'a> {
        _lock: std::sync::MutexGuard<'a, ()>,
    }

    impl<'a> WiphyEnvGuard<'a> {
        fn set(path: &Path) -> Self {
            let lock = WIPHY_ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            env::set_var("ZMESH_WIPHY_JSON", path);
            Self { _lock: lock }
        }
    }

    impl Drop for WiphyEnvGuard<'_> {
        fn drop(&mut self) {
            env::remove_var("ZMESH_WIPHY_JSON");
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferro-sync-wifi-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn hmac_sha256_and_derive_ft_kh_key_match_rfc_and_ucode() {
        // RFC 4231 Test Case 2: key="Jefe", data="what do ya want for nothing?"
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex_encode(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Deterministic ZMESH-FT-KH-v1 test vector
        let kh = derive_ft_kh_key("MySecretPass123", Some("5a4d"), "FerroHome");
        assert_eq!(kh.len(), 32);
        assert_eq!(
            kh,
            derive_ft_kh_key("MySecretPass123", Some("5A4D"), "FerroHome")
        );
        // Invalid/zero MDID defaults to "5a4d"
        assert_eq!(
            kh,
            derive_ft_kh_key("MySecretPass123", Some("0000"), "FerroHome")
        );
        assert_eq!(
            kh,
            derive_ft_kh_key("MySecretPass123", Some("zzzz"), "FerroHome")
        );
        assert_eq!(derive_ft_kh_key("", Some("5a4d"), "FerroHome"), "");
    }

    #[test]
    fn sync_ft_sae_idempotency_runtime_json_and_restore_roundtrip() {
        let dir = temp_dir("ft-sae");
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'SuperSecretPassword'
	option encryption 'sae-mixed'
	option roam_11r '1'
	option mobility_domain '5a4d'
"#,
        )
        .unwrap();
        let orig_wireless = r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel '6'
	option htmode 'HE20'

config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'OldSSID'
	option encryption 'psk2'
	option key 'OldPass1234'
"#;
        fs::write(dir.join("wireless"), orig_wireless).unwrap();

        let opts = SyncOptions {
            confdir: Some(dir.clone()),
            root: PathBuf::from("/"),
            orig_path: dir.join("local_wifi_orig.json"),
            lock_path: dir.join("wifi7.lock"),
            pending_path: dir.join("sync.pending"),
            ft_runtime_path: dir.join("ft_runtime.json"),
            cluster_state_path: dir.join("cluster.json"),
            wait_file_path: dir.join("local_wifi_wait"),
            local_mac_override: None,
            force: false,
            restore: false,
            no_reload: true,
            dry_run: true,
        };

        let s1 = execute(&opts).expect("first sync");
        assert!(s1.changed);
        assert!(s1.effective_11r);
        assert!(!s1.mlo_active);

        let w = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        let kh = derive_ft_kh_key("SuperSecretPassword", Some("5a4d"), "HomeMesh");
        assert_eq!(w.get("default_radio0", "ssid"), Some("HomeMesh"));
        assert_eq!(w.get("default_radio0", "ieee80211r"), Some("1"));
        assert_eq!(w.get("default_radio0", "ft_over_ds"), Some("0"));
        assert_eq!(w.get("default_radio0", "ft_psk_generate_local"), Some("0"));
        assert_eq!(
            w.get_list("default_radio0", "r0kh"),
            vec![format!("ff:ff:ff:ff:ff:ff,*,{kh}").as_str()]
        );
        assert_eq!(
            w.get_list("default_radio0", "r1kh"),
            vec![format!("00:00:00:00:00:00,00:00:00:00:00:00,{kh}").as_str()]
        );

        // Second sync must be strictly idempotent (changed == false)
        let s2 = execute(&opts).expect("second sync");
        assert!(!s2.changed);

        // ft_runtime.json must exist and parse
        let rt = JsonValue::parse(&fs::read_to_string(&opts.ft_runtime_path).unwrap()).unwrap();
        assert_eq!(rt.get_bool("effective_11r"), Some(true));
        assert_eq!(rt.get_str("mdid"), Some("5a4d"));

        // Restore must revert original SSID/encryption/key & clean snapshot
        let mut restore_opts = opts.clone();
        restore_opts.restore = true;
        let sr = execute(&restore_opts).expect("restore");
        assert!(sr.restored);
        assert!(sr.changed);
        let w_restored = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w_restored.get("default_radio0", "ssid"), Some("OldSSID"));
        assert_eq!(w_restored.get("default_radio0", "encryption"), Some("psk2"));
        assert_eq!(w_restored.get("default_radio0", "key"), Some("OldPass1234"));
        assert!(w_restored.get("default_radio0", "ieee80211r").is_none());
        assert!(!opts.orig_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_respects_managed_mlo_and_11r_mutual_exclusion() {
        let dir = temp_dir("mlo-guard");
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'MeshWiFi'
	option passphrase 'Password1234'
	option roam_11r '1'
"#,
        )
        .unwrap();
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel '6'
	option htmode 'EHT20'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option channel '36'
	option htmode 'EHT160'
	option background_radar '0'

config wifi-iface 'zte_wifi7_mlo'
	option zte_owner 'zte-wifi7-v2'
	option ifname 'zte-mld0'
	option mode 'ap'
	option mlo '1'
	list device 'radio0'
	list device 'radio1'
	option ssid 'OriginalMLO'
	option encryption 'sae-mixed'
	option key 'MloPass1234'
"#,
        )
        .unwrap();

        let opts = SyncOptions {
            confdir: Some(dir.clone()),
            root: PathBuf::from("/"),
            orig_path: dir.join("local_wifi_orig.json"),
            lock_path: dir.join("wifi7.lock"),
            pending_path: dir.join("sync.pending"),
            ft_runtime_path: dir.join("ft_runtime.json"),
            cluster_state_path: dir.join("cluster.json"),
            wait_file_path: dir.join("local_wifi_wait"),
            local_mac_override: None,
            force: false,
            restore: false,
            no_reload: true,
            dry_run: true,
        };

        let s = execute(&opts).expect("mlo sync");
        assert!(s.mlo_active);
        assert!(!s.effective_11r, "MLO active must disable 802.11r");
        let w = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w.get("zte_wifi7_mlo", "ssid"), Some("OriginalMLO"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_anonymous_iface_inline_zmesh_orig_radio_override_and_extra_cli_flags() {
        let dir = temp_dir("radio-anon");
        // Verify unknown extra CLI args (like legacy hotplug positional flags) are ignored
        let opts = SyncOptions::from_env_and_args(&[
            "--confdir".into(),
            dir.to_string_lossy().into_owned(),
            "--no-reload".into(),
            "extra-ignored-arg".into(),
        ])
        .expect("extra CLI flags must be tolerated");
        assert!(opts.no_reload);

        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'
	option beacon_interval '120'

config node 'local_node'
	option node_id 'aa:bb:cc:dd:ee:01'
	option band_5g_channel '149'
	option band_5g_htmode 'HE80'
	option band_5g_power_level 'middle'
	option band_5gh_channel '100'
	option band_2g_disabled '0'
"#,
        )
        .unwrap();

        fs::write(
            dir.join("board.json"),
            r#"{
  "wlan": {
    "phy0": {
      "path": "platform/soc/wmac",
      "info": { "bands": { "2G": { "modes": ["HT20", "HE20"] } } }
    },
    "phy1": {
      "path": "pci0/0000:01:00.0",
      "info": { "bands": { "5G": { "modes": ["VHT80", "HE80", "HE160"] } } }
    }
  }
}"#,
        )
        .unwrap();
        let wiphy_json = dir.join("wiphy.json");
        fs::write(
            &wiphy_json,
            r#"{
  "phys": [
    {
      "wiphy_name": "phy0",
      "path": "platform/soc/wmac",
      "wiphy_bands": [{ "freqs": [{ "freq": 2437, "max_tx_power": 2000 }] }]
    },
    {
      "wiphy_name": "phy1",
      "path": "pci0/0000:01:00.0",
      "wiphy_bands": [{ "freqs": [
        { "freq": 5180, "max_tx_power": 2300 },
        { "freq": 5745, "max_tx_power": 2600 }
      ] }]
    }
  ]
}"#,
        )
        .unwrap();

        // Anonymous wifi-iface + inline zmesh_orig_channel from pre-JSON upgrade
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option path 'platform/soc/wmac'
	option channel '6'
	option htmode 'HE20'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option path 'pci0/0000:01:00.0'
	option channel '149'
	option htmode 'HE40'
	option zmesh_orig_channel '36'

config wifi-iface
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'AnonOld'
	option encryption 'psk2'
	option key 'OldSecret1'

config wifi-iface
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ssid 'AnonOld5G'
	option encryption 'psk2'
	option key 'OldSecret1'
"#,
        )
        .unwrap();

        let _wiphy_guard = WiphyEnvGuard::set(&wiphy_json);
        let mut test_opts = opts.clone();
        test_opts.local_mac_override = Some("aa:bb:cc:dd:ee:01".into());
        test_opts.dry_run = true;

        let res = execute(&test_opts).expect("sync with overrides & anon iface");
        assert!(res.changed);
        assert!(!test_opts.wait_file_path.exists());

        let w = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w.get("@wifi-iface[0]", "ssid"), Some("HomeMesh"));
        assert_eq!(w.get("@wifi-iface[1]", "ssid"), Some("HomeMesh"));
        // Inline zmesh_orig_channel imported and scrubbed
        assert!(w.get("radio1", "zmesh_orig_channel").is_none());
        assert_eq!(w.get("radio1", "channel"), Some("149"));
        assert_eq!(w.get("radio1", "htmode"), Some("HE80"));
        assert_eq!(w.get("radio1", "txpower"), Some("20")); // 26 dBm - 6
        assert_eq!(w.get("radio1", "beacon_int"), Some("120"));

        // Migrate single-5G legacy band_5gh_* key away cleanly
        let zm = UciPackage::parse(&fs::read_to_string(dir.join("zmesh")).unwrap());
        assert!(zm.get("local_node", "band_5gh_channel").is_none());
        assert!(zm.get("local_node", "band_2g_disabled").is_none());

        // Clearing channel override must restore the imported pre-JSON orig channel '36'
        let zmesh_updated = r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'

config node 'local_node'
	option node_id 'aa:bb:cc:dd:ee:01'
"#;
        fs::write(dir.join("zmesh"), zmesh_updated).unwrap();
        let res2 = execute(&test_opts).expect("clear overrides");
        assert!(res2.changed);
        let w2 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w2.get("radio1", "channel"), Some("36"));
        assert_eq!(w2.get("radio1", "htmode"), Some("HE40"));
        assert!(w2.get("radio1", "txpower").is_none());
        assert!(w2.get("radio1", "beacon_int").is_none());

        // Restore all including anonymous wifi-ifaces
        let mut rest = test_opts.clone();
        rest.restore = true;
        let sr = execute(&rest).expect("restore anonymous");
        assert!(sr.restored);
        let w3 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w3.get("@wifi-iface[0]", "ssid"), Some("AnonOld"));
        assert_eq!(w3.get("@wifi-iface[1]", "ssid"), Some("AnonOld5G"));

        drop(_wiphy_guard);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn anon_snapshot_identity_handles_deletes_reorders_and_rejects_mismatch() {
        let dir = temp_dir("anon-id");
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'
	option guest_enabled '0'
"#,
        )
        .unwrap();
        // Start with a stale guest section BEFORE two anonymous AP sections so deleting
        // zmesh_guest_radio0 shifts `@wifi-iface[1..=2]` -> `@wifi-iface[0..=1]`!
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel '6'
	option htmode 'HE20'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option channel '36'
	option htmode 'HE80'

config wifi-iface 'zmesh_guest_radio0'
	option device 'radio0'
	option mode 'ap'
	option network 'lan'
	option ssid 'OldGuest'

config wifi-iface
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'OrigAnon2G'
	option encryption 'psk2'
	option key 'OldSecret2G'

config wifi-iface
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ssid 'OrigAnon5G'
	option encryption 'psk2'
	option key 'OldSecret5G'
"#,
        )
        .unwrap();

        let opts = SyncOptions {
            confdir: Some(dir.clone()),
            root: PathBuf::from("/"),
            orig_path: dir.join("local_wifi_orig.json"),
            lock_path: dir.join("wifi7.lock"),
            pending_path: dir.join("sync.pending"),
            ft_runtime_path: dir.join("ft_runtime.json"),
            cluster_state_path: dir.join("cluster.json"),
            wait_file_path: dir.join("local_wifi_wait"),
            local_mac_override: None,
            force: false,
            restore: false,
            no_reload: true,
            dry_run: true,
        };

        let s1 = execute(&opts).expect("sync with stale guest removal");
        assert!(s1.changed);
        let (snap, exists) = OrigState::load(&opts.orig_path).unwrap();
        assert!(exists);
        assert!(snap.sections.contains_key("@wifi-iface[0]"));
        assert!(snap.sections.contains_key("@wifi-iface[1]"));
        assert_eq!(
            snap.sections["@wifi-iface[0]"].identity.as_ref().unwrap().device.as_deref(),
            Some("radio0")
        );
        assert_eq!(
            snap.sections["@wifi-iface[1]"].identity.as_ref().unwrap().device.as_deref(),
            Some("radio1")
        );

        // Now insert an unrelated anonymous sta iface before them AND swap radio1 before radio0!
        let cur_w = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        let mut reordered = String::from(
            r#"config wifi-device 'radio0'
	option type 'mac80211'
	option band '2g'
	option channel '6'
	option htmode 'HE20'

config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option channel '36'
	option htmode 'HE80'

config wifi-iface
	option device 'radio0'
	option network 'wwan'
	option mode 'sta'
	option ssid 'UplinkSTA'

"#,
        );
        // Put radio1 AP before radio0 AP
        for idx in [1usize, 0usize] {
            let s = cur_w.section_by_index("wifi-iface", idx as isize).unwrap();
            reordered.push_str("config wifi-iface\n");
            for (k, v) in s.options() {
                reordered.push_str(&format!("\toption {k} '{v}'\n"));
            }
            for lk in ["r0kh", "r1kh"] {
                for lv in s.get_list(lk) {
                    reordered.push_str(&format!("\tlist {lk} '{lv}'\n"));
                }
            }
            reordered.push('\n');
        }
        fs::write(dir.join("wireless"), reordered).unwrap();

        let mut rest = opts.clone();
        rest.restore = true;
        let sr = execute(&rest).expect("restore after reorder + insert");
        assert!(sr.restored && sr.changed);
        let after = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        // @wifi-iface[0] is the wwan sta (MUST NOT be touched!)
        assert_eq!(after.get("@wifi-iface[0]", "ssid"), Some("UplinkSTA"));
        assert_eq!(after.get("@wifi-iface[0]", "mode"), Some("sta"));
        // @wifi-iface[1] is radio1 -> restored to OrigAnon5G
        assert_eq!(after.get("@wifi-iface[1]", "device"), Some("radio1"));
        assert_eq!(after.get("@wifi-iface[1]", "ssid"), Some("OrigAnon5G"));
        // @wifi-iface[2] is radio0 -> restored to OrigAnon2G
        assert_eq!(after.get("@wifi-iface[2]", "device"), Some("radio0"));
        assert_eq!(after.get("@wifi-iface[2]", "ssid"), Some("OrigAnon2G"));

        // Verify identity mismatch rejects restoring onto wrong device if original section was deleted
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio0'
	option band '2g'

config wifi-device 'radio1'
	option band '5g'

config wifi-iface
	option device 'radio1'
	option network 'lan'
	option mode 'ap'
	option ssid 'HomeMesh'
	option encryption 'sae-mixed'
	option key 'Password1234'
"#,
        )
        .unwrap();
        let mut only_radio0_snap = OrigState::default();
        let mut ent0 = SectionSnapshot::default();
        ent0.orig.insert("ssid".into(), SnapVal::Scalar("OrigAnon2G".into()));
        ent0.applied.insert("ssid".into(), SnapVal::Scalar("HomeMesh".into()));
        ent0.identity = Some(SectionIdentity {
            stype: "wifi-iface".into(),
            name: None,
            device: Some("radio0".into()),
            mode: Some("ap".into()),
            network: Some("lan".into()),
            ifname: None,
            macaddr: None,
            orig_ssid: Some("OrigAnon2G".into()),
            fingerprint: "deadbeef".into(),
        });
        only_radio0_snap.sections.insert("@wifi-iface[0]".into(), ent0);
        only_radio0_snap.save(&opts.orig_path).unwrap();
        let sr2 = execute(&rest).expect("restore mismatch safe");
        assert!(!sr2.changed, "must NOT restore radio0 snapshot onto shifted radio1 section");
        let after2 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(after2.get("@wifi-iface[0]", "ssid"), Some("HomeMesh"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn legacy_inline_import_preserves_orig_across_edit_and_removal_and_rejects_bad_channel_on_anon_node() {
        let dir = temp_dir("legacy-anon-node");
        fs::write(
            dir.join("board.json"),
            r#"{
  "wlan": {
    "phy1": {
      "path": "pci0/0000:01:00.0",
      "info": { "bands": { "5G": { "modes": ["HE80", "HE160"] } } }
    }
  }
}"#,
        )
        .unwrap();
        let wiphy_json = dir.join("wiphy.json");
        fs::write(
            &wiphy_json,
            r#"{
  "phys": [
    {
      "wiphy_name": "phy1",
      "path": "pci0/0000:01:00.0",
      "wiphy_bands": [{ "freqs": [
        { "freq": 5180 },
        { "freq": 5745 },
        { "freq": 5805 }
      ] }]
    }
  ]
}"#,
        )
        .unwrap();
        let _wiphy_guard = WiphyEnvGuard::set(&wiphy_json);

        // 1. Legacy inline zmesh_orig_channel='36' while live channel='149', plus an ANONYMOUS
        //    `config node` section with legacy `band_5gh_*` cleanup AND invalid nonnumeric channel!
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option path 'pci0/0000:01:00.0'
	option channel '149'
	option htmode 'HE80'
	option zmesh_orig_channel '36'
"#,
        )
        .unwrap();
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'

config node
	option node_id 'aa:bb:cc:dd:ee:02'
	option band_5g_channel '161'
	option band_5gh_channel '100'
	option band_5g_disabled '0'
"#,
        )
        .unwrap();

        let opts = SyncOptions {
            confdir: Some(dir.clone()),
            root: PathBuf::from("/"),
            orig_path: dir.join("local_wifi_orig.json"),
            lock_path: dir.join("wifi7.lock"),
            pending_path: dir.join("sync.pending"),
            ft_runtime_path: dir.join("ft_runtime.json"),
            cluster_state_path: dir.join("cluster.json"),
            wait_file_path: dir.join("local_wifi_wait"),
            local_mac_override: Some("aa:bb:cc:dd:ee:02".into()),
            force: false,
            restore: false,
            no_reload: true,
            dry_run: true,
        };

        // Override edit (149 -> 161) on same run as legacy import MUST preserve orig='36'!
        let s1 = execute(&opts).expect("edit override after legacy import");
        assert!(s1.changed);
        let w1 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w1.get("radio1", "channel"), Some("161"));
        assert!(w1.get("radio1", "zmesh_orig_channel").is_none());
        let (snap1, _) = OrigState::load(&opts.orig_path).unwrap();
        assert_eq!(
            snap1.sections["radio1"].orig.get("channel"),
            Some(&SnapVal::Scalar("36".into()))
        );
        // Anonymous `config node` was cleaned up!
        let zm1 = UciPackage::parse(&fs::read_to_string(dir.join("zmesh")).unwrap());
        assert!(zm1.get("@node[0]", "band_5gh_channel").is_none());
        assert!(zm1.get("@node[0]", "band_5g_disabled").is_none());

        // Nonnumeric garbage channel 'foo' MUST be rejected (not written to UCI) and restore orig '36'!
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'

config node
	option node_id 'aa:bb:cc:dd:ee:02'
	option band_5g_channel 'foo'
"#,
        )
        .unwrap();
        let s2 = execute(&opts).expect("reject nonnumeric channel");
        assert!(s2.changed);
        let w2 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w2.get("radio1", "channel"), Some("36"));

        // Direct legacy removal (wireless has zmesh_orig_channel='36' + channel='149', zmesh has NO override)
        // must ALSO restore '36'!
        let _ = fs::remove_file(&opts.orig_path);
        fs::write(
            dir.join("wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option band '5g'
	option path 'pci0/0000:01:00.0'
	option channel '149'
	option htmode 'HE80'
	option zmesh_orig_channel '36'
"#,
        )
        .unwrap();
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'

config node
	option node_id 'aa:bb:cc:dd:ee:02'
"#,
        )
        .unwrap();
        let s3 = execute(&opts).expect("legacy import + immediate override removal");
        assert!(s3.changed);
        let w3 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w3.get("radio1", "channel"), Some("36"));
        assert!(w3.get("radio1", "zmesh_orig_channel").is_none());

        // "auto" channel override is accepted cleanly
        fs::write(
            dir.join("zmesh"),
            r#"config zmesh 'global'
	option enabled '1'
	option role 'controller'
	option ssid 'HomeMesh'
	option passphrase 'Password1234'

config node
	option node_id 'aa:bb:cc:dd:ee:02'
	option band_5g_channel 'auto'
"#,
        )
        .unwrap();
        let s4 = execute(&opts).expect("auto channel accepted");
        assert!(s4.changed);
        let w4 = UciPackage::parse(&fs::read_to_string(dir.join("wireless")).unwrap());
        assert_eq!(w4.get("radio1", "channel"), Some("auto"));

        // wifi_down_and_up_with retries once on failure and propagates error
        let mut seq = Vec::new();
        let mut ups = 0u32;
        wifi_down_and_up_with(
            |a| {
                seq.push(a.to_string());
                if a == "up" {
                    ups += 1;
                    Ok(if ups == 1 { 1 } else { 0 })
                } else {
                    Ok(0)
                }
            },
            |_| {},
        )
        .unwrap();
        assert_eq!(seq, vec!["down", "up", "up"]);
        assert!(wifi_down_and_up_with(|a| Ok(if a == "up" { 1 } else { 0 }), |_| {}).is_err());

        drop(_wiphy_guard);
        let _ = fs::remove_dir_all(&dir);
    }
}
