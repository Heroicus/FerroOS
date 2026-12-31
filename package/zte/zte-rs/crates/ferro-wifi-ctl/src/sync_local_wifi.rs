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

use ferro_common::atomic_io;
use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::sha256::{hex_encode, sha256_bytes, Sha256};
use ferro_common::uci::{UciPackage, UciSection};
use zte_sys::json::JsonWriter;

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
                other => return Err(format!("unknown argument '{other}'")),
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

#[derive(Clone, Debug, Default)]
struct SectionSnapshot {
    orig: BTreeMap<String, SnapVal>,
    applied: BTreeMap<String, SnapVal>,
    pending: BTreeMap<String, SnapVal>,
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

fn reload_wireless_if_needed(opts: &SyncOptions) {
    if opts.dry_run || opts.no_reload || opts.confdir.is_some() || opts.root != Path::new("/") {
        return;
    }
    if let Ok(mut cli) = UbusClient::connect_default() {
        if cli
            .call("network", "reload", &JsonValue::Object(Vec::new()))
            .is_ok()
        {
            return;
        }
    }
    let _ = Command::new("/sbin/wifi").arg("reload").status();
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

    for s in wireless.sections() {
        let Some(sn) = s.name() else {
            continue;
        };
        sec_types.insert(sn.to_string(), s.stype().to_string());
        if s.stype() == "wifi-iface" {
            if is_third_party_mlo_iface(s) {
                third_party_mlo.insert(sn.to_string());
                continue;
            }
            if is_managed_mlo_iface(s) && mlo_info.active {
                managed_mlo.insert(sn.to_string());
                skipped_for_mlo = true;
                continue;
            }
            if sn.starts_with("zmesh_guest_") || sn.starts_with("zmesh_iot_") {
                del_secs.push(sn.to_string());
                continue;
            }
        } else if s.stype() == "wifi-device" && mlo_info.radios.contains(sn) {
            skipped_for_mlo = true;
            continue;
        }
        for (k, v) in s.options() {
            if k.starts_with("zmesh_set_") && k.len() > 10 {
                legacy_keys.push((sn.to_string(), k.to_string()));
            } else if let Some(opt) = k.strip_prefix("zmesh_orig_") {
                if !opt.is_empty() {
                    let ent = orig_state.entry_mut(sn);
                    ent.orig
                        .entry(opt.to_string())
                        .or_insert_with(|| SnapVal::Scalar(v.to_string()));
                    legacy_keys.push((sn.to_string(), k.to_string()));
                }
            }
        }
    }

    if !orig_exists && legacy_keys.is_empty() && del_secs.is_empty() {
        return Ok(SyncSummary {
            restored: true,
            mlo_active: mlo_info.active,
            ..Default::default()
        });
    }

    let mut changed = false;
    for sn in &del_secs {
        changed |= wireless.delete_section(sn);
    }

    for (sn, ent) in &orig_state.sections {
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

    if changed {
        save_uci_pkg(&wireless_path, &wireless, wmode)
            .map_err(|e| format!("failed to write {}: {e}", wireless_path.display()))?;
    }
    if orig_exists && !skipped_for_mlo {
        fs::remove_file(&opts.orig_path)
            .map_err(|e| format!("failed to remove snapshot {}: {e}", opts.orig_path.display()))?;
    }
    if changed {
        reload_wireless_if_needed(opts);
    }

    Ok(SyncSummary {
        changed,
        restored: true,
        mlo_active: mlo_info.active,
        ..Default::default()
    })
}

fn execute_sync(opts: &SyncOptions) -> Result<SyncSummary, String> {
    let zmesh_path = opts.uci_file_path("zmesh");
    let (zmesh, _) = load_uci_pkg(&zmesh_path)
        .map_err(|e| format!("failed to load {}: {e}", zmesh_path.display()))?;
    let Some(g) = zmesh.section_by_name("global") else {
        return Ok(SyncSummary::default());
    };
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

    let mut radios: Vec<(String, String)> = Vec::new();
    let mut seen_5g = false;
    for s in wireless.sections_of_type("wifi-device") {
        let Some(name) = s.name() else {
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
        radios.push((name.to_string(), band));
    }
    if radios.is_empty() {
        return Ok(SyncSummary {
            mlo_active: mlo_info.active,
            ..Default::default()
        });
    }

    let (mut orig_state, _) = OrigState::load(&opts.orig_path)?;
    let mut orig_dirty = false;
    let mut changed = false;
    let mut staged_pending: BTreeMap<String, BTreeMap<String, SnapVal>> = BTreeMap::new();
    let mut sec_type_map: BTreeMap<String, String> = BTreeMap::new();

    for s in wireless.sections() {
        if let Some(sn) = s.name() {
            sec_type_map.insert(sn.to_string(), s.stype().to_string());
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
            if let Some(sec_obj) = wireless.section_by_name(sn) {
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
    let local_ov_ssid = if local_mac.len() >= 12 {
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
            .and_then(|s| s.get("ssid_override"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };

    let mut keep_guest = BTreeSet::new();
    let mut keep_iot = BTreeSet::new();

    for (dev, band) in &radios {
        // Locate unambiguous primary LAN AP wifi-iface for this radio (never mutate MLO-owned radios)
        let primary_name: Option<String> =
            if mlo_info.radios.contains(dev) || (mlo_info.disabled && mlo_info.radios.is_empty()) {
                None
            } else {
                let mut best: Option<(i32, String)> = None;
                let mut tied = false;
                for s in wireless.sections_of_type("wifi-iface") {
                    let Some(sn) = s.name() else {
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
                    if is_excluded_primary_name(sn) || s.get("network") != Some("lan") {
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
                        None => best = Some((prio, sn.to_string())),
                        Some((bp, _)) if prio > *bp => {
                            best = Some((prio, sn.to_string()));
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
    for sn in stale_extra {
        changed |= wireless.delete_section(&sn);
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

    if changed {
        reload_wireless_if_needed(opts);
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

    static SEQ: AtomicU64 = AtomicU64::new(0);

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
}
