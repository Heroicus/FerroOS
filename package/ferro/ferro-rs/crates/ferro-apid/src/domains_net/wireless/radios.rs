// SPDX-License-Identifier: GPL-2.0-only
//! Wireless radio discovery, `GET /api/wireless/radios`, MRU control,
//! radio patch validation, and unified MLO constraints.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use ferro_common::uci::UciPackage;
use ferro_sys::json::JsonWriter;
use ferro_sys::libc_ffi::monotonic_ms;

use crate::http::{extract_json_bool, extract_json_string, HttpResponse};
use crate::infra::tx::{
    apply_sync_bundle, commit_timed_tx, ReloadHook, TxBundle, TxCommitResult, TxFileChange,
    DEFAULT_MIN_CONFIRM_MS,
};
use crate::infra::tx_schema::validate_wireless_uci;
use crate::receipt::{
    EvidenceLevel, ExecutionStage, Freshness, HealthStatus, HwProgrammed, Receipt5D,
};
use crate::snapshot::{resolve_in_sysroot, BoardCapabilities};

use super::super::shared::{
    canonical_uci_ref, is_valid_netdev_name, is_valid_uci_section, parse_uci_file, read_sys_str,
    write_board_header, UciSection,
};
use super::lock::{spawn_full_wifi_restart, try_lock_wifi_write, WIFI7_LOCK_PATH};
use super::mlo::{
    is_managed_mlo_active_in_uci, is_managed_mlo_iface, is_valid_eht_htmode, is_valid_mlo_key,
    is_valid_mlo_ssid,
};
use super::ssids::{apply_planned_ssid_mutation, parse_and_validate_ssid_mutation_from_json};

// ============================================================================
// M5 Wireless (`/api/wireless/*` — with real Issue #24 hostapd AP-ENABLED check!)
// ============================================================================

fn probe_hostapd_status_via_ubus_with<F>(
    ubus_sock: &Path,
    obj: &str,
    timeout_ms: u64,
    cli_fallback: F,
) -> Option<String>
where
    F: FnOnce(&str, u64) -> Option<String>,
{
    if let Ok(mut cli) = ferro_wifi_ctl::ubus_wire::UbusClient::connect(ubus_sock) {
        let dur = std::time::Duration::from_millis(timeout_ms.clamp(100, 5_000));
        let _ = cli.set_timeout(Some(dur));
        let empty = ferro_common::json::JsonValue::Object(Vec::new());
        match cli.call(obj, "get_status", &empty) {
            Ok(val) => return Some(val.to_json_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => {}
        }
    }
    cli_fallback(obj, timeout_ms)
}

/// Probe real `hostapd` `AP-ENABLED` readiness for a wireless interface (Issue #24 + #27-2).
pub fn probe_hostapd_ap_enabled(sysroot: Option<&Path>, ifname: &str, disabled: bool) -> (bool, &'static str) {
    if disabled {
        return (false, "DISABLED");
    }
    if ifname.is_empty() || !is_valid_netdev_name(ifname) {
        return (false, "DEGRADED_NOT_ENABLED");
    }
    for rel in [
        format!("/var/run/hostapd-{ifname}.state"),
        format!("/tmp/run/hostapd-{ifname}.state"),
        format!("/run/hostapd-{ifname}.state"),
    ] {
        let p = resolve_in_sysroot(sysroot, &rel);
        if let Ok(raw) = fs::read_to_string(&p) {
            if raw.contains("AP-ENABLED") {
                return (true, "AP-ENABLED");
            }
            return (false, "DEGRADED_NOT_ENABLED");
        }
    }
    let has_ctrl_sock = [
        format!("/var/run/hostapd/{ifname}"),
        format!("/tmp/run/hostapd/{ifname}"),
        format!("/run/hostapd/{ifname}"),
    ]
    .iter()
    .any(|rel| resolve_in_sysroot(sysroot, rel).exists());
    let net_dir = resolve_in_sysroot(sysroot, &format!("/sys/class/net/{ifname}"));
    let oper = read_sys_str(&net_dir.join("operstate"));
    let carrier_up = read_sys_str(&net_dir.join("carrier")).as_deref() == Some("1");
    let link_up = oper.as_deref() == Some("up")
        || (oper.as_deref() == Some("unknown") && carrier_up);
    if has_ctrl_sock && link_up {
        return (true, "AP-ENABLED");
    }
    if sysroot.is_none() && (has_ctrl_sock || net_dir.exists()) {
        let obj = format!("hostapd.{ifname}");
        if let Some(stdout) = probe_hostapd_status_via_ubus_with(
            Path::new(ferro_wifi_ctl::ubus_wire::DEFAULT_UBUS_SOCK),
            &obj,
            1500,
            |o, tmo| {
                let (code, out, _) =
                    crate::live_hw::run_cmd_capture_timeout("ubus", &["call", o, "get_status"], tmo)
                        .ok()?;
                (code == 0).then_some(out)
            },
        ) {
            if let Some(st) = extract_json_string(&stdout, "status")
                .or_else(|| extract_json_string(&stdout, "state"))
            {
                if st.eq_ignore_ascii_case("ENABLED") || st.eq_ignore_ascii_case("AP-ENABLED") {
                    return (true, "AP-ENABLED");
                }
            }
        }
    }
    (false, "DEGRADED_NOT_ENABLED")
}

/// Discover actual wireless AP interface names from `/var/run/hostapd/` and `/sys/class/net/`
/// (supports OpenWrt 25.12 `mt7996e` single-phy multi-band `phy0.0-ap0`/`phy0.1-ap0` and `zte-mld0`).
pub(super) fn discover_wireless_ap_ifnames(sysroot: Option<&Path>) -> Vec<String> {
    let mut set = BTreeSet::new();
    for dir in ["/var/run/hostapd", "/tmp/run/hostapd", "/run/hostapd"] {
        let p = resolve_in_sysroot(sysroot, dir);
        if let Ok(rd) = fs::read_dir(&p) {
            for ent in rd.flatten() {
                let name = ent.file_name().to_string_lossy().to_string();
                if !name.is_empty()
                    && name != "global"
                    && !name.ends_with(".pid")
                    && is_valid_netdev_name(&name)
                {
                    set.insert(name);
                }
            }
        }
    }
    let net_root = resolve_in_sysroot(sysroot, "/sys/class/net");
    if let Ok(rd) = fs::read_dir(&net_root) {
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            let p = ent.path();
            let is_wifi = p.join("wireless").exists()
                || p.join("phy80211").exists()
                || name.contains("-ap")
                || name.starts_with("zte-mld")
                || name.starts_with("wlan");
            if is_wifi && is_valid_netdev_name(&name) {
                set.insert(name);
            }
        }
    }
    set.into_iter().collect()
}

pub(super) fn radio_band_ordinal(radio_name: &str, band: Option<&str>, fallback_idx: usize) -> usize {
    if let Some(b) = band {
        match b.to_ascii_lowercase().as_str() {
            "2g" | "2.4g" => return 0,
            "5g" => return 1,
            "6g" => return 2,
            _ => {}
        }
    }
    if let Some(rest) = radio_name.strip_prefix("radio") {
        if let Ok(n) = rest.parse::<usize>() {
            return n;
        }
    }
    fallback_idx
}

pub(super) fn push_unique_ifname(cands: &mut Vec<String>, name: String) {
    if !name.is_empty() && !cands.iter().any(|x| x == &name) {
        cands.push(name);
    }
}

pub(super) fn resolve_radio_candidate_ifnames(
    radio_name: &str,
    band: Option<&str>,
    radio_idx: usize,
    ap_ord: usize,
    matched_iface: Option<&UciSection>,
    discovered: &[String],
) -> Vec<String> {
    let mut cands = Vec::new();
    if let Some(iface) = matched_iface {
        if let Some(ifn) = iface.opt("ifname").filter(|s| !s.is_empty()) {
            push_unique_ifname(&mut cands, ifn.to_string());
        }
        if let Some(mld) = iface.opt("mld").filter(|s| !s.is_empty()) {
            push_unique_ifname(&mut cands, mld.to_string());
        }
        if iface.opt_bool("mlo", false) {
            push_unique_ifname(&mut cands, "zte-mld0".to_string());
        }
    }
    let band_idx = radio_band_ordinal(radio_name, band, radio_idx);
    // OpenWrt 25.12 single-wiphy multi-band (`mt7996e` -> `phy0.0-ap0`, `phy0.1-ap0`)
    push_unique_ifname(&mut cands, format!("phy0.{band_idx}-ap{ap_ord}"));
    if ap_ord != 0 {
        push_unique_ifname(&mut cands, format!("phy0.{band_idx}-ap0"));
    }
    // Classic multi-phy (`phy0-ap0`, `phy1-ap0`) and `phy{idx}.{band_idx}-ap{ord}`
    push_unique_ifname(&mut cands, format!("phy{radio_idx}-ap{ap_ord}"));
    if radio_idx != band_idx {
        push_unique_ifname(&mut cands, format!("phy{band_idx}-ap{ap_ord}"));
    }
    push_unique_ifname(&mut cands, format!("phy{radio_idx}.{band_idx}-ap{ap_ord}"));
    // Also match any discovered runtime hostapd/netdev matching this band prefix
    let pfx_single = format!("phy0.{band_idx}-ap");
    let pfx_multi = format!("phy{radio_idx}-ap");
    for d in discovered {
        if d.starts_with(&pfx_single) || d.starts_with(&pfx_multi) {
            push_unique_ifname(&mut cands, d.clone());
        }
    }
    // When MLO interface `zte-mld0` is present on system and this radio has an MLO/dual-band iface
    if discovered.iter().any(|d| d == "zte-mld0") {
        let is_mlo = matched_iface.is_some_and(|i| {
            i.opt_bool("mlo", false)
                || i.opt("mld").is_some_and(|s| !s.is_empty())
                || i.lists.get("device").is_some_and(|l| l.len() > 1)
        });
        if is_mlo {
            push_unique_ifname(&mut cands, "zte-mld0".to_string());
        }
    }
    cands
}

pub(super) fn probe_hostapd_candidates(
    sysroot: Option<&Path>,
    candidates: &[String],
    disabled: bool,
) -> (String, bool, &'static str) {
    let default_name = candidates.first().cloned().unwrap_or_default();
    if disabled {
        return (default_name, false, "DISABLED");
    }
    let mut first_existing: Option<String> = None;
    for cand in candidates {
        let (ok, state) = probe_hostapd_ap_enabled(sysroot, cand, false);
        if ok {
            return (cand.clone(), true, state);
        }
        if first_existing.is_none()
            && (resolve_in_sysroot(sysroot, &format!("/sys/class/net/{cand}")).exists()
                || resolve_in_sysroot(sysroot, &format!("/var/run/hostapd/{cand}")).exists())
        {
            first_existing = Some(cand.clone());
        }
    }
    (
        first_existing.unwrap_or(default_name),
        false,
        "DEGRADED_NOT_ENABLED",
    )
}

pub(super) fn fetch_mru_status_json(sysroot: Option<&Path>) -> Option<String> {
    crate::live_hw::fetch_mru_status_json(sysroot)
}

fn patch_mt7996e_mru_line(raw: &str, enabled: bool) -> String {
    let want = if enabled { "1" } else { "0" };
    let mut lines: Vec<String> = Vec::new();
    let mut patched = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if !patched && (trimmed == "mt7996e" || trimmed.starts_with("mt7996e ")) {
            let (code, comment) = match line.find('#') {
                Some(pos) => (line[..pos].trim_end(), &line[pos..]),
                None => (line.trim_end(), ""),
            };
            let mut toks: Vec<String> = code
                .split_ascii_whitespace()
                .map(str::to_string)
                .collect();
            let mut replaced = false;
            for tok in &mut toks {
                if tok.starts_with("zte_mru=") {
                    *tok = format!("zte_mru={want}");
                    replaced = true;
                }
            }
            if !replaced {
                toks.push(format!("zte_mru={want}"));
            }
            let joined = toks.join(" ");
            if comment.is_empty() {
                lines.push(joined);
            } else {
                lines.push(format!("{joined} {comment}"));
            }
            patched = true;
        } else {
            lines.push(line.to_string());
        }
    }
    if !patched {
        lines.push(format!("mt7996e zte_mru={want}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    out
}

/// Class B atomic sync bundle for Wi-Fi 7 MRU (`set_mru`) — zero 90s confirm banner.
pub(super) fn apply_wireless_mru_sync(
    enabled: bool,
    sysroot: Option<&Path>,
    live: bool,
) -> Result<(bool, Option<String>), (u16, &'static str, String)> {
    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock =
        try_lock_wifi_write(&lock_path, 250).map_err(|e| (409, "WIFI_BUSY", e))?;
    let mut bundle = TxBundle::new("wireless_core");
    let mod_path = resolve_in_sysroot(sysroot, "/etc/modules.d/mt7996e");
    if !live && mod_path.exists() {
        let raw = fs::read_to_string(&mod_path).unwrap_or_default();
        let next = patch_mt7996e_mru_line(&raw, enabled);
        bundle = bundle.with_file(TxFileChange::file(
            "/etc/modules.d/mt7996e",
            next.into_bytes(),
            0o644,
        ));
    }
    let mut mru_json = None;
    let mut applied_live = false;
    apply_sync_bundle(sysroot, &bundle, |_| Ok(()), || {
        if live {
            mru_json = apply_live_wireless_mru(enabled)?;
            applied_live = true;
        }
        Ok(())
    })
    .map_err(|e| e.into_tuple())?;
    Ok((applied_live, mru_json))
}

pub(super) fn apply_live_wireless_mru(enabled: bool) -> Result<Option<String>, String> {
    if !Path::new("/usr/sbin/zte-mru").exists() {
        return Err("MRU hardware control is not supported on this platform".to_string());
    }
    let arg = if enabled { "1" } else { "0" };
    let (code, stdout, stderr) =
        crate::live_hw::run_cmd_capture_timeout("/usr/sbin/zte-mru", &["set", arg], 5000)?;
    let out_trim = stdout.trim();
    if code != 0 {
        let detail = extract_json_string(out_trim, "error")
            .filter(|s| !s.is_empty())
            .or_else(|| (!stderr.trim().is_empty()).then(|| stderr.trim().to_string()))
            .or_else(|| (!out_trim.is_empty()).then(|| out_trim.to_string()))
            .unwrap_or_else(|| format!("zte-mru set {arg} exited {code}"));
        return Err(detail);
    }
    crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    if out_trim.starts_with('{') && out_trim.ends_with('}') {
        Ok(Some(out_trim.to_string()))
    } else {
        Ok(fetch_mru_status_json(None))
    }
}

pub(super) fn match_live_band<'a>(
    live_bands: &'a [crate::live_hw::LiveWifiBand],
    band_opt: Option<&str>,
    idx: usize,
) -> Option<&'a crate::live_hw::LiveWifiBand> {
    if let Some(band) = band_opt {
        let bl = band.to_ascii_lowercase();
        let want_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
        let want_5g = bl == "5g" || bl.contains('5');
        if let Some(found) = live_bands.iter().find(|lb| {
            (want_2g && lb.channel >= 1 && lb.channel <= 14) || (want_5g && lb.channel >= 36)
        }) {
            return Some(found);
        }
    }
    live_bands.get(idx)
}

/// Balanced default 5 GHz TX power (dBm) for passively-cooled MT7993 ONUs
/// (G100S / G100P) on high-ceiling channels (e.g. UNII-3 ch149..165): 24 dBm
/// (≈250 mW) balances thermal stability and indoor coverage while leaving
/// 28 dBm (≈630 mW) wall-penetration mode and `auto` explicitly selectable.
pub(crate) const BALANCED_5G_TXPOWER_DBM: u32 = 24;

pub(crate) fn is_passive_high_power_5g_board(board: &BoardCapabilities) -> bool {
    board.has_wifi && board.is_zte() && board.supports_mt7996_wifi7()
}

pub(crate) fn recommended_txpower_dbm(
    board: &BoardCapabilities,
    band: &str,
    max_pwr: u32,
) -> Option<u32> {
    if !is_2g_band(band)
        && is_passive_high_power_5g_board(board)
        && max_pwr > BALANCED_5G_TXPOWER_DBM
    {
        Some(BALANCED_5G_TXPOWER_DBM)
    } else {
        None
    }
}

/// Real-world hardware + Linux `wireless-regdb` maximum effective TX power (dBm)
/// for MT7993 / ZX279133 (`2.4G <= 26 dBm`, `5G <= 28 dBm`), aligned with
/// `/lib/firmware/regulatory.db` so users can never push invalid 30+ dBm limits.
pub(crate) fn max_txpower_dbm(band: &str, country: &str, channel: Option<u32>, htmode: &str) -> u32 {
    let is_2g = is_2g_band(band);
    let hw_cap: u32 = if is_2g { 26 } else { 28 };
    let cc = country.trim().to_ascii_uppercase();
    let is_160 = htmode.trim().to_ascii_uppercase().ends_with("160");

    let reg_cap: u32 = if is_2g {
        match cc.as_str() {
            "CN" | "JP" | "DE" | "GB" | "BO" => 20,
            "SG" => 23,
            "US" | "TW" => 30,
            "HK" | "AU" | "PA" => 36,
            _ => hw_cap,
        }
    } else {
        let ch = channel.unwrap_or(if is_160 { 36 } else { 149 });
        let sub_cap = |c: u32| -> u32 {
            match cc.as_str() {
                "CN" => match c {
                    36..=48 => 23,
                    52..=64 => 20,
                    149..=165 => 33,
                    _ => 20,
                },
                "HK" => match c {
                    36..=64 => 23,
                    100..=144 => 27,
                    149..=165 => 36,
                    _ => 23,
                },
                "US" => match c {
                    36..=48 => 23,
                    52..=144 => 24,
                    149..=165 => 30,
                    _ => 23,
                },
                "JP" => match c {
                    36..=64 => 20,
                    100..=144 => 23,
                    _ => 20,
                },
                "DE" => match c {
                    36..=48 => 23,
                    52..=64 => 20,
                    100..=140 => 27,
                    149..=165 => 14,
                    _ => 20,
                },
                "GB" => match c {
                    36..=48 => 23,
                    52..=64 => 20,
                    100..=144 => 27,
                    149..=165 => 23,
                    _ => 20,
                },
                "SG" => match c {
                    36..=48 => 23,
                    52..=64 => 20,
                    100..=144 => 27,
                    149..=165 => 30,
                    _ => 20,
                },
                "TW" => match c {
                    36..=144 => 23,
                    149..=165 => 30,
                    _ => 23,
                },
                "AU" => match c {
                    36..=48 => 23,
                    52..=64 => 20,
                    100..=144 => 27,
                    149..=165 => 36,
                    _ => 20,
                },
                "PA" => match c {
                    36..=48 | 149..=165 => 36,
                    52..=140 => 30,
                    _ => 30,
                },
                "BO" => 30,
                _ => hw_cap,
            }
        };
        if is_160 && (36..=64).contains(&ch) {
            sub_cap(36).min(sub_cap(52))
        } else {
            sub_cap(ch)
        }
    };

    hw_cap.min(reg_cap)
}

/// Validate that `htmode` is physically legal for `band` (no 80/160/320 MHz on 2.4G,
/// no 320 MHz on 5G without 6 GHz hardware).
pub(crate) fn validate_band_htmode(band: &str, htmode: &str) -> Result<(), String> {
    let ht = htmode.trim();
    if ht.is_empty() {
        return Ok(());
    }
    let up = ht.to_ascii_uppercase();
    if is_2g_band(band) {
        const VALID_2G: &[&str] = &[
            "NOHT", "HT20", "HT40", "HT40+", "HT40-", "VHT20", "VHT40", "HE20", "HE40", "EHT20",
            "EHT40",
        ];
        if !VALID_2G.contains(&up.as_str()) {
            return Err(format!(
                "2.4G 频段不支持频宽模式 '{ht}'（仅支持 20/40 MHz）"
            ));
        }
        return Ok(());
    }
    const VALID_5G: &[&str] = &[
        "NOHT", "HT20", "HT40", "HT40+", "HT40-", "VHT20", "VHT40", "VHT80", "VHT160", "HE20",
        "HE40", "HE80", "HE160", "EHT20", "EHT40", "EHT80", "EHT160",
    ];
    if !VALID_5G.contains(&up.as_str()) {
        return Err(format!(
            "5G 频段不支持频宽模式 '{ht}'（仅支持 20/40/80/160 MHz，不支持 320 MHz）"
        ));
    }
    Ok(())
}

/// Validate and clamp TX power to real hardware + regulatory bounds.
/// Rejects `0`, negative, non-integer, or `> 30`; clamps `1..=30` down to
/// `max_txpower_dbm(band, country, channel, htmode)` so over-spec values never break `mac80211`.
pub(crate) fn sanitize_and_validate_txpower(
    rname: &str,
    band: &str,
    country: &str,
    channel: Option<u32>,
    htmode: &str,
    raw: &str,
) -> Result<String, String> {
    let p = raw.trim();
    if p.is_empty() || p.eq_ignore_ascii_case("auto") {
        return Ok("auto".to_string());
    }
    if !p.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("射频 '{rname}' 发射功率 '{p}' 无效（仅支持 auto 或整数 dBm）"));
    }
    let val: u32 = p
        .parse()
        .map_err(|_| format!("射频 '{rname}' 发射功率 '{p}' 无效"))?;
    let max_dbm = max_txpower_dbm(band, country, channel, htmode);
    if val == 0 || val > 30 {
        return Err(format!(
            "射频 '{rname}' 发射功率 {val} dBm 超出有效范围（当前地区/频段支持 1–{max_dbm} dBm 或 auto）"
        ));
    }
    Ok(val.min(max_dbm).to_string())
}

/// P0 MT7993 `channel="auto"` kill fix & real `regulatory.db` channel/htmode/country validator:
/// NEVER allow writing `option channel 'auto'` to UCI; resolve `"auto"` / `""` / `"0"` to a
/// safe fixed channel, and strictly enforce per-country / per-width channel legality
/// (`CN`, `JP`, `AU`, `DE`, `PA`, `BO`, `US`, `TW`, `HK`, `GB`, `SG`).
pub(crate) fn resolve_and_validate_radio_channel(
    band: &str,
    htmode: &str,
    country: &str,
    raw_channel: &str,
) -> Result<String, String> {
    let bl = band.trim().to_ascii_lowercase();
    let is_2g = bl == "2g" || bl == "2.4g" || bl.contains("2.4");
    let is_5g = !is_2g && (bl == "5g" || bl.contains('5'));
    let ht_up = htmode.trim().to_ascii_uppercase();
    let is_160 = ht_up.ends_with("160");
    let is_80 = ht_up.ends_with("80");
    let is_20 = ht_up.ends_with("20") || ht_up == "NOHT";
    let cc = country.trim().to_ascii_uppercase();
    let t = raw_channel.trim();

    if t.is_empty() || t.eq_ignore_ascii_case("auto") || t == "0" {
        if is_2g {
            return Ok("6".to_string());
        }
        if cc == "BO" {
            return Ok("149".to_string());
        }
        if is_160 || matches!(cc.as_str(), "JP" | "DE" | "GB" | "FR" | "EU") {
            return Ok("36".to_string());
        }
        return Ok("149".to_string());
    }

    let ch = t
        .parse::<u32>()
        .map_err(|_| format!("无效无线信道 '{t}'（当前射频不支持非法或非数字信道）"))?;

    if is_2g {
        if !(1..=13).contains(&ch) {
            return Err(format!("2.4G 频段信道必须在 1–13 之间，收到 {ch}"));
        }
        if matches!(cc.as_str(), "US" | "TW") && ch > 11 {
            return Err(format!(
                "当前国家码 {cc} 不支持 2.4G 信道 {ch}，请改用 1–11 信道"
            ));
        }
        return Ok(ch.to_string());
    }

    if is_5g {
        const VALID_5G: &[u32] = &[
            36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136,
            140, 144, 149, 153, 157, 161, 165,
        ];
        if !VALID_5G.contains(&ch) {
            return Err(format!("5G 频段不支持信道 {ch}"));
        }
        if cc == "CN" && (100..=144).contains(&ch) {
            return Err(format!(
                "当前国家码 CN 不支持 5G 信道 {ch}，请改用 36–64 或 149–165 信道"
            ));
        }
        if cc == "JP" && ch >= 149 {
            return Err(format!(
                "当前国家码 JP 不支持 5G 信道 {ch}，请改用 36–144 信道"
            ));
        }
        if cc == "AU" && matches!(ch, 120 | 124 | 128) {
            return Err(format!(
                "当前国家码 AU 禁用气象雷达信道 {ch}，请改用 36–64、100–116、132–144 或 149–165"
            ));
        }
        if matches!(cc.as_str(), "DE" | "PA") && ch == 144 {
            return Err(format!(
                "当前国家码 {cc} 不支持 5G 信道 144（频段上限 5725 MHz），请改用其他信道"
            ));
        }
        if cc == "BO" && !((52..=64).contains(&ch) || (149..=161).contains(&ch)) {
            return Err(format!(
                "当前国家码 BO 仅支持 5G 信道 52–64 与 149–161，不支持信道 {ch}"
            ));
        }
        if ch == 165 && !is_20 && !ht_up.is_empty() {
            return Err(
                "5G 信道 165 仅支持 20MHz 频宽，不能搭配 40/80/160MHz（请改用 36/44/149 等信道）"
                    .to_string(),
            );
        }
        if cc == "AU" && ch == 116 && !is_20 && !ht_up.is_empty() {
            return Err(
                "当前国家码 AU 的 5G 信道 116 仅支持 20MHz 频宽，请改用 36–64、100–112 或 149–161"
                    .to_string(),
            );
        }
        if matches!(cc.as_str(), "DE" | "PA") && ch == 140 && !is_20 && !ht_up.is_empty() {
            return Err(format!(
                "当前国家码 {cc} 的 5G 信道 140 无上邻信道 144，仅支持 20MHz 频宽"
            ));
        }
        if matches!(cc.as_str(), "DE" | "PA") && matches!(ch, 132 | 136) && (is_80 || is_160) {
            return Err(format!(
                "当前国家码 {cc} 的 5G 信道 {ch} 无法组成 80/160MHz（缺少信道 144），请降为 40MHz 或改用 36–64 / 100–128 / 149–161"
            ));
        }
        if is_160 {
            if cc == "BO" {
                return Err("当前国家码 BO 不支持 160MHz 频宽，请降为 80MHz 或切换国家码".to_string());
            }
            if cc == "AU" && ch >= 100 {
                return Err(format!(
                    "当前国家码 AU 的 5G 160MHz 仅支持 36–64 信道，不支持信道 {ch}"
                ));
            }
            if ch >= 149 || (132..=144).contains(&ch) {
                return Err(format!(
                    "5G 160MHz 频宽不支持信道 {ch}（无连续 160MHz 频谱），请改用 36–64 信道或降为 80MHz"
                ));
            }
        }
        return Ok(ch.to_string());
    }

    Ok(ch.to_string())
}

fn infer_radio_band_from_name<'a>(radio_name: &str, band_opt: Option<&'a str>) -> &'a str {
    if let Some(b) = band_opt.filter(|s| !s.trim().is_empty()) {
        return b;
    }
    if radio_name.ends_with('0') || radio_name.contains("2g") {
        "2g"
    } else {
        "5g"
    }
}

pub(super) fn effective_mru_supported(board: &BoardCapabilities, sysroot: Option<&Path>) -> bool {
    if board.wifi_mru_supported {
        return true;
    }
    board.board_id == "unknown" && resolve_in_sysroot(sysroot, "/etc/modules.d/mt7996e").exists()
}

pub fn handle_wireless_radios_get(
    sysroot: Option<&Path>,
    board: &BoardCapabilities,
) -> HttpResponse {
    if !board.has_wifi {
        let receipt = Receipt5D {
            config_saved: true,
            runtime_applied: true,
            hw_programmed: HwProgrammed::NotApplicable,
            evidence_verified: EvidenceLevel::Direct,
            rollback_ready: true,
            stage: ExecutionStage::Observed,
            health: HealthStatus::Healthy,
            evidence: EvidenceLevel::Direct,
            freshness: Freshness::Fresh,
            support: crate::receipt::SupportLevel::Unsupported,
            sampled_mono_ms: monotonic_ms(),
            ttl_ms: 5000,
            summary: format!(
                "wired-only board '{}' has no Wi-Fi hardware (has_wifi=false)",
                board.board_id
            ),
        };
        let mut w = JsonWriter::with_capacity(512);
        w.begin_obj();
        write_board_header(&mut w, board);
        w.kv_bool("has_wifi", false);
        w.kv_bool("supported", false);
        w.kv_bool("wifi_mlo_supported", board.wifi_mlo_supported);
        w.key_arr("radios");
        w.end_arr();
        w.kv_bool("mlo_enabled", false);
        w.key_arr("mld_groups");
        w.end_arr();
        w.kv_u64("enabled_radios", 0);
        w.kv_u64("ap_enabled_count", 0);
        w.key("receipt");
        receipt.write_json(&mut w);
        w.end_obj();
        return HttpResponse::json(200, w.into_string());
    }
    let uci = parse_uci_file(&resolve_in_sysroot(sysroot, "/etc/config/wireless"));
    let radios: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-device").collect();
    let ifaces: Vec<&UciSection> = uci.iter().filter(|s| s.stype == "wifi-iface").collect();
    let live_bands = if board.is_realtek_taurus() {
        Vec::new()
    } else {
        crate::live_hw::fetch_live_wifi_bands(sysroot)
    };
    let wifi7_json = (board.wifi_mlo_supported && board.supports_mt7996_wifi7())
        .then(|| crate::live_hw::fetch_wifi7_status_json(sysroot))
        .flatten();
    if wifi7_json
        .as_deref()
        .is_some_and(crate::live_hw::wifi7_status_is_transient)
    {
        crate::live_hw::invalidate_live_caches_for_pkg("wireless");
    }
    let mru_supported = effective_mru_supported(board, sysroot);
    let mru_json = if mru_supported && board.supports_mt7996_wifi7() {
        fetch_mru_status_json(sysroot)
    } else {
        Some(format!(
            r#"{{"ok":true,"mru":{{"supported":false,"configured":false,"active":null,"pending":false,"policy":"unsupported","reason":"当前无线芯片 ({} / {}) 不使用 MT7993 前导码打孔接口。"}}}}"#,
            board.wifi_chipset, board.wifi_driver
        ))
    };
    let taurus_wfo = if board.is_realtek_taurus() {
        Some(crate::live_hw::taurus::read_taurus_wfo_status(sysroot))
    } else {
        None
    };
    let discovered_aps = discover_wireless_ap_ifnames(sysroot);

    let mut any_degraded = false;
    let mut enabled_radios = 0usize;
    let mut ready_aps = 0usize;

    let mut w = JsonWriter::with_capacity(2560);
    w.begin_obj();
    write_board_header(&mut w, board);
    w.kv_bool("has_wifi", board.has_wifi);
    w.kv_str("wifi_driver", board.wifi_driver);
    w.kv_str("wifi_chipset", board.wifi_chipset);
    w.kv_str("wifi_offload", board.wifi_offload);
    w.kv_bool("wifi_mlo_supported", board.wifi_mlo_supported);
    w.kv_bool("wifi_mru_supported", mru_supported);
    if let Some(ref wfo) = taurus_wfo {
        w.key("wfo");
        crate::live_hw::taurus::write_taurus_wfo_json(&mut w, wfo);
    }
    w.key_arr("radios");
    for (idx, r) in radios.iter().enumerate() {
        let disabled = r.opt_bool("disabled", false);
        let matched_iface = ifaces.iter().find(|i| {
            !i.opt_bool("disabled", false)
                && (i.opt("device") == Some(r.name.as_str())
                    || i.lists
                        .get("device")
                        .map(|l| l.iter().any(|d| d == &r.name))
                        .unwrap_or(false))
        })
        .or_else(|| {
            ifaces.iter().find(|i| {
                i.opt("device") == Some(r.name.as_str())
                    || i.lists
                        .get("device")
                        .map(|l| l.iter().any(|d| d == &r.name))
                        .unwrap_or(false)
            })
        });
        let cands = resolve_radio_candidate_ifnames(
            &r.name,
            r.opt("band"),
            idx,
            0,
            matched_iface.copied(),
            &discovered_aps,
        );
        let live_band = match_live_band(&live_bands, r.opt("band"), idx);
        let (ifname, mut ap_enabled, mut ready_state) =
            probe_hostapd_candidates(sysroot, &cands, disabled);
        if !disabled && !ap_enabled {
            if let Some(lb) = live_band {
                if lb.ap_state == "ENABLED" {
                    ap_enabled = true;
                    ready_state = "AP-ENABLED";
                }
            }
        }
        if !disabled {
            enabled_radios += 1;
            if ap_enabled {
                ready_aps += 1;
            } else {
                any_degraded = true;
            }
        }
        let cfg_channel = r.opt("channel").unwrap_or("auto");
        let active_channel = live_band
            .filter(|lb| lb.channel > 0)
            .map(|lb| lb.channel.to_string())
            .unwrap_or_else(|| cfg_channel.to_string());
        let active_width = live_band.filter(|lb| lb.width_mhz > 0).map(|lb| lb.width_mhz);

        let band_str = r.opt("band").unwrap_or("2g");
        let default_htmode = if board.wifi_mlo_supported {
            if band_str.eq_ignore_ascii_case("2g") || band_str.contains("2.4") {
                "EHT20"
            } else {
                "EHT80"
            }
        } else if band_str.eq_ignore_ascii_case("2g") || band_str.contains("2.4") {
            "HE20"
        } else {
            "HE80"
        };
        let eff_ht = r.opt("htmode").unwrap_or(default_htmode);
        let eff_cc = r.opt("country").unwrap_or("CN");
        let eff_ch_num = active_channel
            .parse::<u32>()
            .ok()
            .or_else(|| cfg_channel.parse::<u32>().ok());
        let max_pwr = max_txpower_dbm(band_str, eff_cc, eff_ch_num, eff_ht);
        let rec_pwr = recommended_txpower_dbm(board, band_str, max_pwr);
        w.begin_obj();
        w.kv_str("name", &r.name);
        w.kv_str("band", band_str);
        w.kv_str("channel", cfg_channel);
        w.kv_str("active_channel", &active_channel);
        match active_width {
            Some(wm) => w.kv_u64("active_width_mhz", wm),
            None => w.kv_null("active_width_mhz"),
        }
        w.kv_str("htmode", eff_ht);
        w.kv_str("country", eff_cc);
        w.kv_str("txpower", r.opt("txpower").unwrap_or("auto"));
        w.kv_u64("max_txpower_dbm", u64::from(max_pwr));
        match rec_pwr {
            Some(rec) => {
                w.kv_u64("recommended_txpower_dbm", u64::from(rec));
                w.kv_str("txpower_policy", "thermal_balanced");
            }
            None => {
                w.kv_null("recommended_txpower_dbm");
                w.kv_str("txpower_policy", "regulatory_auto");
            }
        }
        w.kv_bool("disabled", disabled);
        w.kv_str("primary_ifname", &ifname);
        w.kv_bool("ap_enabled", ap_enabled);
        w.kv_str("ready_state", ready_state);
        w.kv_bool(
            "mlo_capable",
            board.wifi_mlo_supported
                && r.opt("htmode").map(|m| m.starts_with("EHT")).unwrap_or(true),
        );
        if let Some(lb) = live_band {
            w.kv_u64("woe_hw_free", lb.hw_free);
            w.kv_u64("woe_batches", lb.batches);
        }
        w.end_obj();
    }
    w.end_arr();

    let mut mlo_groups: BTreeSet<String> = ifaces
        .iter()
        .filter_map(|i| i.opt("mld").map(|s| s.to_string()))
        .collect();
    for i in &ifaces {
        if i.opt_bool("mlo", false) {
            mlo_groups.insert(i.opt("ifname").unwrap_or(&i.name).to_string());
        }
    }
    w.kv_bool("mlo_enabled", !mlo_groups.is_empty());
    w.key_arr("mld_groups");
    for g in &mlo_groups {
        w.val_str(g);
    }
    w.end_arr();
    if let Some(ref w7) = wifi7_json {
        w.kv_raw("wifi7_live", w7);
    }
    if let Some(ref mj) = mru_json {
        w.kv_raw("mru_live", mj);
    }
    w.kv_u64("enabled_radios", enabled_radios as u64);
    w.kv_u64("ap_enabled_count", ready_aps as u64);

    let receipt = Receipt5D {
        config_saved: !uci.is_empty(),
        runtime_applied: !any_degraded && enabled_radios > 0,
        hw_programmed: if ready_aps > 0 {
            HwProgrammed::True
        } else if enabled_radios == 0 {
            HwProgrammed::NotApplicable
        } else {
            HwProgrammed::False
        },
        evidence_verified: if !uci.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        rollback_ready: true,
        stage: if any_degraded {
            ExecutionStage::Observed
        } else if ready_aps > 0 {
            ExecutionStage::Proven
        } else {
            ExecutionStage::Observed
        },
        health: if any_degraded {
            HealthStatus::Degraded
        } else {
            HealthStatus::Healthy
        },
        evidence: if !uci.is_empty() {
            EvidenceLevel::Direct
        } else {
            EvidenceLevel::Unknown
        },
        freshness: Freshness::Fresh,
        support: board.board_maturity,
        sampled_mono_ms: monotonic_ms(),
        ttl_ms: 2000,
        summary: if any_degraded {
            "one or more enabled radios lack hostapd AP-ENABLED confirmation (Issue #24 guard)"
                .to_string()
        } else {
            "all enabled radios confirmed hostapd AP-ENABLED".to_string()
        },
    };
    w.key("receipt");
    receipt.write_json(&mut w);
    w.end_obj();
    HttpResponse::json(200, w.into_string())
}

#[derive(Clone, Debug)]
pub(super) struct ParsedRadioPatch {
    pub(super) name: String,
    pub(super) band: String,
    pub(super) channel: Option<String>,
    pub(super) htmode: Option<String>,
    pub(super) txpower: Option<String>,
    country: Option<String>,
    background_radar: Option<String>,
    disabled: Option<bool>,
}

fn is_2g_band(band: &str) -> bool {
    let b = band.trim().to_ascii_lowercase();
    b == "2g" || b == "2.4g" || b.contains("2.4")
}

fn is_valid_htmode_token(ht: &str) -> bool {
    matches!(ht, "HT40+" | "HT40-") || is_valid_uci_section(ht)
}

fn json_obj_str_flex(val: &ferro_ota::json::JsonValue, key: &str) -> Option<String> {
    match val.get(key)? {
        ferro_ota::json::JsonValue::Str(s) => Some(s.clone()),
        ferro_ota::json::JsonValue::Integer(n) => Some(n.to_string()),
        ferro_ota::json::JsonValue::Number(f) => Some(f.to_string()),
        _ => None,
    }
}

/// Strictly parse a non-empty JSON body as a JSON object (`Ok(None)` only for empty/whitespace).
/// Rejects malformed JSON or non-object payloads with `400 VALIDATION_ERROR` so nested fields
/// (e.g. `ssid_patch`) can never be silently dropped or cross-contaminate radio fields.
pub(super) fn parse_strict_json_object(
    body: &str,
) -> Result<Option<ferro_ota::json::JsonValue>, (u16, &'static str, String)> {
    if body.trim().is_empty() {
        return Ok(None);
    }
    let val = ferro_ota::json::parse_json(body)
        .map_err(|e| (400, "VALIDATION_ERROR", format!("无效的 JSON 请求体: {e}")))?;
    if val.as_object().is_none() {
        return Err((
            400,
            "VALIDATION_ERROR",
            "请求体必须是 JSON 对象".to_string(),
        ));
    }
    Ok(Some(val))
}

/// Extract & strictly validate single or dual-radio payloads (including `save_band` with nested
/// `ssid_patch`, `save_mlo_unified`, `radios: {...}`, and `radios: [...]`).
#[cfg_attr(not(test), allow(dead_code))]
pub(super) fn parse_and_validate_radio_patches(
    body: &str,
    existing_uci: Option<&[UciSection]>,
) -> Result<Vec<ParsedRadioPatch>, (u16, &'static str, String)> {
    parse_and_validate_radio_patches_for_board(body, existing_uci, true)
}

pub(super) fn parse_and_validate_radio_patches_for_board(
    body: &str,
    existing_uci: Option<&[UciSection]>,
    mlo_supported: bool,
) -> Result<Vec<ParsedRadioPatch>, (u16, &'static str, String)> {
    let Some(root_json) = parse_strict_json_object(body)? else {
        return Ok(Vec::new());
    };
    let global_country = root_json
        .get_str("country")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));

    // Distinguish multi-radio (`radios: {...}` / `radios: [...]`) from top-level single-radio
    // (`save` / `save_band` — which may carry a nested `ssid_patch` with overlapping field names!).
    let mut raw_entries: Vec<(String, &ferro_ota::json::JsonValue)> = Vec::new();
    if let Some(radios_val) = root_json.get("radios").filter(|v| !v.is_null()) {
        if let Some(map) = radios_val.as_object() {
            for (k, v) in map {
                if v.as_object().is_none() {
                    return Err((
                        400,
                        "VALIDATION_ERROR",
                        format!("radios.{k} 必须是 JSON 对象"),
                    ));
                }
                raw_entries.push((k.clone(), v));
            }
        } else if let Some(arr) = radios_val.as_array() {
            for item in arr {
                if item.as_object().is_none() {
                    return Err((
                        400,
                        "VALIDATION_ERROR",
                        "radios 数组元素必须是 JSON 对象".to_string(),
                    ));
                }
                let rname = item
                    .get_str("name")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .or_else(|| item.get_str("device").map(str::trim).filter(|s| !s.is_empty()))
                    .unwrap_or_default()
                    .to_string();
                raw_entries.push((rname, item));
            }
        } else {
            return Err((
                400,
                "VALIDATION_ERROR",
                "radios 必须是 JSON 对象或数组".to_string(),
            ));
        }
    } else {
        let rname = root_json
            .get_str("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                root_json
                    .get_str("device")
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or_default()
            .to_string();
        if !rname.is_empty() {
            raw_entries.push((rname, &root_json));
        }
    }

    let mut out = Vec::with_capacity(raw_entries.len());
    for (rname, obj) in raw_entries {
        let get_str = |key: &str| -> Option<String> { obj.get_str(key).map(str::to_string) };
        let get_str_flex = |key: &str| -> Option<String> { json_obj_str_flex(obj, key) };
        let get_bool = |key: &str| -> Option<bool> { obj.get_bool(key) };

        if !is_valid_uci_section(&rname) {
            return Err((
                400,
                "INVALID_RADIO",
                format!("invalid radio section name: '{rname}'"),
            ));
        }
        let uci_sec = if let Some(u) = existing_uci {
            if u.iter().any(|s| s.name == rname && s.stype != "wifi-device") {
                return Err((
                    400,
                    "INVALID_RADIO",
                    format!(
                        "'{rname}' 不是有效的 wifi-device 射频配置节（禁止修改 wifi-iface 或 MLD 接口）"
                    ),
                ));
            }
            let Some(dev) = u
                .iter()
                .find(|s| s.stype == "wifi-device" && s.name == rname)
            else {
                return Err((
                    404,
                    "RADIO_NOT_FOUND",
                    format!("未找到射频设备 '{rname}'"),
                ));
            };
            Some(dev)
        } else {
            None
        };
        let band_str = get_str("band")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| uci_sec.and_then(|s| s.opt("band").map(str::to_string)))
            .unwrap_or_else(|| infer_radio_band_from_name(&rname, None).to_string());
        let htmode_opt = get_str("htmode")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty());
        if let Some(ref ht) = htmode_opt {
            if !is_valid_htmode_token(ht) {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("invalid htmode '{ht}' for {rname}"),
                ));
            }
            if let Err(e) = validate_band_htmode(&band_str, ht) {
                return Err((400, "VALIDATION_ERROR", e));
            }
            if !mlo_supported && ht.to_ascii_uppercase().starts_with("EHT") {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("当前硬件（Wi-Fi 6）不支持 EHT 模式 '{ht}'，请改用 HE/VHT/HT 频宽"),
                ));
            }
        }
        let default_ht = if mlo_supported {
            if band_str.contains('2') { "EHT20" } else { "EHT80" }
        } else if band_str.contains('2') {
            "HE20"
        } else {
            "HE80"
        };
        let eff_htmode = htmode_opt
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("htmode")))
            .unwrap_or(default_ht);
        let country_opt = get_str("country")
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()))
            .or_else(|| global_country.clone());
        let eff_country = country_opt
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("country")))
            .unwrap_or("CN");

        // Resolve & validate channel if channel OR htmode OR country changed; NEVER allow "auto"!
        let ch_in = get_str_flex("channel");
        let resolved_ch = if let Some(ref raw_ch) = ch_in {
            Some(
                resolve_and_validate_radio_channel(&band_str, eff_htmode, eff_country, raw_ch)
                    .map_err(|e| (400, "VALIDATION_ERROR", e))?,
            )
        } else if htmode_opt.is_some() || country_opt.is_some() {
            if let Some(cur_ch) = uci_sec.and_then(|s| s.opt("channel")) {
                Some(
                    resolve_and_validate_radio_channel(&band_str, eff_htmode, eff_country, cur_ch)
                        .map_err(|e| (400, "VALIDATION_ERROR", e))?,
                )
            } else {
                None
            }
        } else {
            None
        };

        let eff_ch_num = resolved_ch
            .as_deref()
            .or_else(|| uci_sec.and_then(|s| s.opt("channel")))
            .and_then(|s| s.trim().parse::<u32>().ok());
        let txpower = match get_str_flex("txpower") {
            Some(raw_pwr) => Some(
                sanitize_and_validate_txpower(
                    &rname,
                    &band_str,
                    eff_country,
                    eff_ch_num,
                    eff_htmode,
                    &raw_pwr,
                )
                .map_err(|e| (400, "VALIDATION_ERROR", e))?,
            ),
            None => {
                // If country/channel/htmode changed while existing fixed txpower exceeds new ceiling,
                // clamp it safely instead of leaving an out-of-range value in UCI.
                if (country_opt.is_some() || htmode_opt.is_some() || resolved_ch.is_some())
                    && uci_sec
                        .and_then(|s| s.opt("txpower"))
                        .and_then(|p| p.trim().parse::<u32>().ok())
                        .is_some_and(|cur_p| cur_p > max_txpower_dbm(&band_str, eff_country, eff_ch_num, eff_htmode))
                {
                    Some(max_txpower_dbm(&band_str, eff_country, eff_ch_num, eff_htmode).to_string())
                } else {
                    None
                }
            }
        };
        let disabled = get_bool("disabled").or_else(|| get_bool("enabled").map(|en| !en));
        let background_radar = match obj.get("background_radar") {
            None | Some(ferro_ota::json::JsonValue::Null) => None,
            Some(ferro_ota::json::JsonValue::Bool(b)) => {
                Some(if *b { "1".to_string() } else { "0".to_string() })
            }
            Some(ferro_ota::json::JsonValue::Integer(0)) => Some("0".to_string()),
            Some(ferro_ota::json::JsonValue::Integer(1)) => Some("1".to_string()),
            Some(ferro_ota::json::JsonValue::Str(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "" => None,
                "0" | "false" | "no" | "off" => Some("0".to_string()),
                "1" | "true" | "yes" | "on" => Some("1".to_string()),
                _ => {
                    return Err((
                        400,
                        "VALIDATION_ERROR",
                        format!("射频 '{rname}' background_radar 值无效: '{s}'"),
                    ));
                }
            },
            _ => {
                return Err((
                    400,
                    "VALIDATION_ERROR",
                    format!("射频 '{rname}' background_radar 必须是布尔值或 0/1"),
                ));
            }
        };
        if let Err((code, msg)) = ferro_wifi_ctl::guard::validate_radio_params(
            &band_str,
            eff_country,
            resolved_ch.as_deref(),
            eff_htmode,
            txpower.as_deref(),
            background_radar.as_deref(),
        ) {
            if code == "CN_160_BG_RADAR_FORBIDDEN" {
                return Err((400, "VALIDATION_ERROR", msg));
            }
        }

        out.push(ParsedRadioPatch {
            name: rname,
            band: band_str,
            channel: resolved_ch,
            htmode: htmode_opt,
            txpower,
            country: country_opt,
            background_radar,
            disabled,
        });
    }
    Ok(out)
}

/// Reject radio mutations that would downgrade any managed-MLO radio off EHT
/// or individually disable a radio bound to the managed MLD (409 MLO_CONFLICT).
pub(super) fn check_mlo_radio_patch_conflicts(
    w_uci: &[UciSection],
    patches: &[ParsedRadioPatch],
) -> Result<(), (u16, &'static str, String)> {
    if !is_managed_mlo_active_in_uci(w_uci) {
        return Ok(());
    }
    let mut mlo_radios: BTreeSet<String> = BTreeSet::new();
    for sec in w_uci.iter().filter(|s| is_managed_mlo_iface(s)) {
        if let Some(d) = sec.opt("device") {
            for tok in d.split_ascii_whitespace() {
                mlo_radios.insert(tok.to_string());
            }
        }
        if let Some(list) = sec.lists.get("device") {
            for d in list {
                for tok in d.split_ascii_whitespace() {
                    mlo_radios.insert(tok.to_string());
                }
            }
        }
    }
    for p in patches {
        if !mlo_radios.contains(&p.name) {
            continue;
        }
        if let Some(ref ht) = p.htmode {
            if !is_valid_eht_htmode(ht) {
                return Err((
                    409,
                    "MLO_CONFLICT",
                    format!(
                        "当前已开启 Wi-Fi 7 MLO，射频 '{}' 必须保持 802.11be (EHT) 工作模式（EHT20/EHT40/EHT80/EHT160），禁止切换为 '{ht}'；请先关闭 MLO 再切换工作模式",
                        p.name
                    ),
                ));
            }
        }
        if p.disabled == Some(true) {
            return Err((
                409,
                "MLO_CONFLICT",
                format!(
                    "当前已开启 Wi-Fi 7 MLO，禁止单独禁用关联射频 '{}'；如需暂停广播请统一关闭 MLD 热点的 disabled",
                    p.name
                ),
            ));
        }
    }
    Ok(())
}

pub(super) fn validate_mlo_unified_constraints(
    body: &str,
    patches: &[ParsedRadioPatch],
    existing_uci: Option<&[UciSection]>,
) -> Result<(), String> {
    let enc_opt = extract_json_string(body, "encryption");
    if let Some(ref enc) = enc_opt {
        if !matches!(enc.as_str(), "sae" | "sae-mixed" | "sae-compat" | "owe") {
            return Err(
                "Wi-Fi 7 MLO 网络仅支持 WPA2/WPA3 混合 (sae-mixed)、WPA3-SAE (sae)、兼容模式 (sae-compat) 或 OWE 增强开放 (owe)，不支持 WPA2-PSK (psk2) 或开放模式 (none)"
                    .to_string(),
            );
        }
    }
    if let Some(ssid) = extract_json_string(body, "ssid") {
        if !is_valid_mlo_ssid(&ssid) {
            return Err(
                "Wi-Fi 名称（SSID）去除首尾空白后长度必须为 1 至 32 字节且不能包含控制字符"
                    .to_string(),
            );
        }
    }
    if let Some(key) = extract_json_string(body, "key") {
        if enc_opt.as_deref() != Some("owe") && !key.is_empty() && !is_valid_mlo_key(&key) {
            return Err("Wi-Fi 密码长度必须为 8 至 63 字节且不能包含控制字符".to_string());
        }
    }
    let mut checked: BTreeSet<String> = BTreeSet::new();
    for p in patches {
        let eff_ht = p.htmode.as_deref().or_else(|| {
            existing_uci.and_then(|u| {
                u.iter()
                    .find(|s| s.stype == "wifi-device" && s.name == p.name)
                    .and_then(|s| s.opt("htmode"))
            })
        });
        if let Some(ht) = eff_ht {
            if !is_valid_eht_htmode(ht) {
                return Err(format!(
                    "Wi-Fi 7 MLO 要求射频 '{}' 使用 802.11be (EHT) 工作模式（EHT20/EHT40/EHT80/EHT160），拒绝 '{ht}'；请先关闭 MLO 再切换工作模式",
                    p.name
                ));
            }
        }
        checked.insert(p.name.clone());
    }
    if let Some(u) = existing_uci {
        for sec in u.iter().filter(|s| is_managed_mlo_iface(s)) {
            let mut devs: Vec<String> = Vec::new();
            if let Some(list) = sec.lists.get("device") {
                devs.extend(list.iter().cloned());
            } else if let Some(d) = sec.opt("device") {
                devs.extend(d.split_ascii_whitespace().map(str::to_string));
            }
            for rname in devs {
                if checked.contains(&rname) {
                    continue;
                }
                if let Some(rsec) = u.iter().find(|s| s.stype == "wifi-device" && s.name == rname) {
                    let ht = rsec.opt("htmode").unwrap_or("");
                    if !is_valid_eht_htmode(ht) {
                        return Err(format!(
                            "受管 MLO 射频 '{rname}' 当前 htmode '{ht}' 不是有效的 EHT 模式，请先切换为 EHT 模式"
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn apply_wireless_radios_tx(
    body: &str,
    sysroot: Option<&Path>,
    live: bool,
    mlo_supported: bool,
) -> Result<(bool, Option<TxCommitResult>), (u16, &'static str, String)> {
    apply_wireless_radios_tx_with_mru(body, sysroot, live, mlo_supported, mlo_supported)
}

pub(super) fn apply_wireless_radios_tx_with_mru(
    body: &str,
    sysroot: Option<&Path>,
    live: bool,
    mlo_supported: bool,
    mru_supported: bool,
) -> Result<(bool, Option<TxCommitResult>), (u16, &'static str, String)> {
    let lock_path = resolve_in_sysroot(sysroot, WIFI7_LOCK_PATH);
    let _wifi_lock =
        try_lock_wifi_write(&lock_path, 250).map_err(|e| (409, "WIFI_BUSY", e))?;
    let root_json = parse_strict_json_object(body)?;
    let action = root_json
        .as_ref()
        .and_then(|v| v.get_str("action").map(str::to_string))
        .unwrap_or_default();
    if action == "reload" {
        if live {
            spawn_full_wifi_restart();
        }
        return Ok((live, None));
    }

    let wireless_path = resolve_in_sysroot(sysroot, "/etc/config/wireless");
    let w_uci = parse_uci_file(&wireless_path);
    let patches =
        parse_and_validate_radio_patches_for_board(body, Some(&w_uci), mlo_supported)?;
    if action == "save_band" && patches.len() != 1 {
        return Err((
            400,
            "VALIDATION_ERROR",
            "save_band 必须指定唯一的射频设备 name/device".to_string(),
        ));
    }
    check_mlo_radio_patch_conflicts(&w_uci, &patches)?;
    let is_unified = action == "save_mlo_unified"
        || action == "save_all"
        || root_json
            .as_ref()
            .and_then(|v| v.get("radios"))
            .is_some_and(|v| !v.is_null());

    let ssid_patch_val = root_json
        .as_ref()
        .and_then(|v| v.get("ssid_patch"))
        .filter(|v| !v.is_null());
    if is_unified && ssid_patch_val.is_some() {
        return Err((
            400,
            "VALIDATION_ERROR",
            "MLO 统一保存不支持附加 ssid_patch".to_string(),
        ));
    }
    let planned_ssid = if let Some(sp) = ssid_patch_val {
        let default_radio = patches.first().map(|p| p.name.as_str());
        Some(parse_and_validate_ssid_mutation_from_json(
            sp,
            &w_uci,
            "save",
            default_radio,
        )?)
    } else {
        None
    };

    if patches.is_empty() && !is_unified && planned_ssid.is_none() {
        if live {
            spawn_full_wifi_restart();
        }
        return Ok((live, None));
    }

    // Validate unified MLO target, dual-band EHT, SSID (1..=32B), encryption, and key (8..=63B)
    // BEFORE mutating any UCI option!
    let unified_ssid = is_unified.then(|| extract_json_string(body, "ssid")).flatten();
    let unified_key = is_unified.then(|| extract_json_string(body, "key")).flatten();
    let unified_hidden = is_unified.then(|| extract_json_bool(body, "hidden")).flatten();
    let unified_enc = is_unified
        .then(|| extract_json_string(body, "encryption"))
        .flatten();
    // Parse top-level broadcast toggle strictly from root JSON object so nested `radios[]` cannot collide.
    let unified_disabled = if is_unified {
        ferro_ota::json::parse_json(body)
            .ok()
            .and_then(|v| v.get_bool("disabled").or_else(|| v.get_bool("enabled").map(|en| !en)))
    } else {
        None
    };
    let has_unified_cred = unified_ssid.is_some()
        || unified_key.is_some()
        || unified_hidden.is_some()
        || unified_enc.is_some()
        || unified_disabled.is_some();
    if is_unified && (action == "save_mlo_unified" || action == "save_all" || has_unified_cred) {
        validate_mlo_unified_constraints(body, &patches, Some(&w_uci))
            .map_err(|e| (400, "VALIDATION_ERROR", e))?;
    }
    let target_ifaces: Vec<(String, bool, bool)> = if has_unified_cred {
        let mlo_targets: Vec<(String, bool, bool)> = w_uci
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                s.stype == "wifi-iface"
                    && s.opt("mode").unwrap_or("ap") == "ap"
                    && is_managed_mlo_iface(s)
            })
            .map(|(i, s)| {
                let is_mld =
                    is_managed_mlo_iface(s) || s.opt("mld").is_some_and(|m| !m.is_empty());
                (
                    canonical_uci_ref(&w_uci, i),
                    s.opt("key").is_some_and(|k| !k.is_empty()),
                    is_mld,
                )
            })
            .collect();
        if mlo_targets.is_empty() {
            return Err((
                409,
                "MLO_TARGET_MISSING",
                "未找到受管的 Wi-Fi 7 MLO 接口 (zte_wifi7_mlo)，请先开启 MLO；禁止回退修改普通 AP".to_string(),
            ));
        }
        if unified_enc.as_deref().is_some_and(|e| e != "owe")
            && mlo_targets.iter().any(|(_, has_key, _)| !has_key)
            && unified_key.as_deref().is_none_or(str::is_empty)
        {
            return Err((400, "VALIDATION_ERROR", "启用加密时必须填写至少 8 位 Wi-Fi 密码".to_string()));
        }
        mlo_targets
    } else {
        Vec::new()
    };

    let root = sysroot.unwrap_or_else(|| Path::new("/"));
    let mut pkg = UciPackage::load(root, "wireless")
        .map_err(|e| (500, "UCI_READ_ERROR", format!("读取 /etc/config/wireless 失败: {e}")))?;

    for p in &patches {
        if let Some(ref ch) = p.channel {
            pkg.set(&p.name, "channel", ch);
        }
        if let Some(ref ht) = p.htmode {
            pkg.set(&p.name, "htmode", ht);
            let is_2g = pkg
                .get(&p.name, "band")
                .map(is_2g_band)
                .unwrap_or_else(|| is_2g_band(&p.band));
            if is_2g {
                match ht.trim().to_ascii_uppercase().as_str() {
                    "HT40" | "HT40+" | "HT40-" | "VHT40" | "HE40" | "EHT40" => {
                        pkg.set(&p.name, "noscan", "1");
                    }
                    "HT20" | "VHT20" | "HE20" | "EHT20" | "NOHT" => {
                        pkg.delete_option(&p.name, "noscan");
                    }
                    _ => {}
                }
            }
        }
        if let Some(ref pwr) = p.txpower {
            if pwr.is_empty() || pwr.eq_ignore_ascii_case("auto") {
                pkg.delete_option(&p.name, "txpower");
            } else {
                pkg.set(&p.name, "txpower", pwr);
            }
        }
        if let Some(ref cc) = p.country {
            pkg.set(&p.name, "country", cc);
        }
        if let Some(ref bg) = p.background_radar {
            pkg.set(&p.name, "background_radar", bg);
        }
        if let Some(dis) = p.disabled {
            pkg.set(&p.name, "disabled", if dis { "1" } else { "0" });
        }
    }
    // Enforce AGENTS.md #6: any CN 160 MHz radio in wireless UCI MUST keep background_radar='0'.
    ferro_wifi_ctl::guard::enforce_cn_160_background_radar(&mut pkg);

    // Single-wiphy regulatory coherence guard: cfg80211 country is chip-global.
    // Whenever any radio updates `country`, synchronize untouched sibling radios to the same
    // country and auto-heal any sibling channel/htmode/txpower that becomes illegal under the new country.
    if let Some(new_cc) = patches.iter().rev().find_map(|p| p.country.as_deref()) {
        let patched_names: BTreeSet<&str> = patches.iter().map(|p| p.name.as_str()).collect();
        let sibling_radios: Vec<(String, String, String, String, Option<String>)> = pkg
            .sections_of_type("wifi-device")
            .into_iter()
            .filter_map(|s| {
                let name = s.name()?.to_string();
                if patched_names.contains(name.as_str()) {
                    return None;
                }
                let band = s
                    .get("band")
                    .map(str::to_string)
                    .unwrap_or_else(|| infer_radio_band_from_name(&name, None).to_string());
                let ht = s.get("htmode").unwrap_or("").to_string();
                let ch = s.get("channel").unwrap_or("").to_string();
                let pwr = s.get("txpower").map(str::to_string);
                Some((name, band, ht, ch, pwr))
            })
            .collect();

        for (sname, sband, mut sht, sch, spwr) in sibling_radios {
            pkg.set(&sname, "country", new_cc);
            let ch_is_auto = sch.is_empty() || sch.eq_ignore_ascii_case("auto") || sch == "0";
            let mut eff_ch_num = sch.trim().parse::<u32>().ok();
            if !ch_is_auto {
                // If BO disallows 160MHz on 5G, downgrade sibling htmode cleanly before resolving channel.
                if !is_2g_band(&sband) && new_cc == "BO" && sht.to_ascii_uppercase().ends_with("160") {
                    let downgraded = if sht.to_ascii_uppercase().starts_with("EHT") {
                        "EHT80"
                    } else if sht.to_ascii_uppercase().starts_with("HE") {
                        "HE80"
                    } else {
                        "VHT80"
                    };
                    pkg.set(&sname, "htmode", downgraded);
                    sht = downgraded.to_string();
                }
                if resolve_and_validate_radio_channel(&sband, &sht, new_cc, &sch).is_err() {
                    if let Ok(safe_ch) = resolve_and_validate_radio_channel(&sband, &sht, new_cc, "auto") {
                        eff_ch_num = safe_ch.parse::<u32>().ok();
                        pkg.set(&sname, "channel", &safe_ch);
                    }
                }
            }
            if let Some(raw_p) = spwr {
                if let Ok(cur_p) = raw_p.trim().parse::<u32>() {
                    let cap = max_txpower_dbm(&sband, new_cc, eff_ch_num, &sht);
                    if cur_p == 0 || cur_p > cap {
                        pkg.set(&sname, "txpower", &cap.to_string());
                    }
                }
            }
        }
    }

    if let Some(ref sp_plan) = planned_ssid {
        apply_planned_ssid_mutation(&mut pkg, sp_plan);
    }

    if has_unified_cred {
        for (uref, _, _) in &target_ifaces {
            // Only remove legacy cipher flags when actually present, avoiding redundant writes.
            if pkg.get(uref, "gcmp256").is_some() {
                pkg.delete_option(uref, "gcmp256");
            }
            if pkg.get(uref, "sae_ext_key").is_some() {
                pkg.delete_option(uref, "sae_ext_key");
            }
            if let Some(ref enc) = unified_enc {
                if matches!(enc.as_str(), "sae" | "sae-mixed" | "sae-compat" | "owe") {
                    let enc_changed = pkg.get(uref, "encryption") != Some(enc.as_str());
                    if enc_changed {
                        pkg.set(uref, "encryption", enc);
                    }
                    let pmf = match enc.as_str() {
                        "sae" | "owe" => "2",
                        "sae-mixed" => "1",
                        "sae-compat" => "0",
                        _ => "1",
                    };
                    if enc_changed || pkg.get(uref, "ieee80211w").is_some_and(|cur| cur != pmf) {
                        if pkg.get(uref, "ieee80211w") != Some(pmf) {
                            pkg.set(uref, "ieee80211w", pmf);
                        }
                    }
                    if enc == "owe" && pkg.get(uref, "key").is_some() {
                        pkg.delete_option(uref, "key");
                    }
                }
            }
            let is_eff_owe = unified_enc
                .as_deref()
                .or_else(|| pkg.get(uref, "encryption"))
                == Some("owe");
            if is_eff_owe && pkg.get(uref, "key").is_some() {
                pkg.delete_option(uref, "key");
            }
            if let Some(ref s) = unified_ssid {
                let next_ssid = s.trim();
                if pkg.get(uref, "ssid") != Some(next_ssid) {
                    pkg.set(uref, "ssid", next_ssid);
                }
            }
            if !is_eff_owe {
                if let Some(ref k) = unified_key {
                    if !k.is_empty() && pkg.get(uref, "key") != Some(k.as_str()) {
                        pkg.set(uref, "key", k);
                    }
                }
            }
            if let Some(hid) = unified_hidden {
                let cur_hid = matches!(pkg.get(uref, "hidden"), Some("1" | "true"));
                if cur_hid != hid {
                    pkg.set(uref, "hidden", if hid { "1" } else { "0" });
                }
            }
            if let Some(dis) = unified_disabled {
                let cur_dis = matches!(pkg.get(uref, "disabled"), Some("1" | "true"));
                if cur_dis != dis {
                    pkg.set(uref, "disabled", if dis { "1" } else { "0" });
                }
            }
            // Self-heal stale radio-level `disabled='1'` (e.g. from legacy rfkill/UCI edits)
            // whenever the managed MLD AP is saved enabled so Web UI can always restore Wi-Fi.
            let mld_effectively_enabled = pkg.get(uref, "disabled") != Some("1");
            if mld_effectively_enabled {
                let bound_devs: Vec<String> = pkg
                    .section_by_name(uref)
                    .map(|sec| {
                        let mut out: Vec<String> =
                            sec.get_list("device").into_iter().map(str::to_string).collect();
                        if out.is_empty() {
                            if let Some(d) = sec.get("device") {
                                for tok in d.split_ascii_whitespace() {
                                    if !tok.is_empty() {
                                        out.push(tok.to_string());
                                    }
                                }
                            }
                        }
                        out
                    })
                    .unwrap_or_default();
                for dev in bound_devs {
                    if pkg
                        .section_by_name(&dev)
                        .is_some_and(|r| r.stype == "wifi-device" && r.get("disabled") == Some("1"))
                    {
                        pkg.delete_option(&dev, "disabled");
                    }
                }
            }
        }
    }

    let new_raw = pkg.render();
    let bundle = TxBundle::new("wireless_core")
        .with_file(TxFileChange::uci("wireless", "/etc/config/wireless", new_raw, 0))
        .with_hook(ReloadHook::Wireless)
        .with_min_confirm_ms(if live { DEFAULT_MIN_CONFIRM_MS } else { 0 });

    let mutated_radios: Vec<String> = patches.iter().map(|p| p.name.clone()).collect();
    let mru_opt = (is_unified && mru_supported)
        .then(|| extract_json_bool(body, "mru"))
        .flatten();
    let tx_res = commit_timed_tx(
        sysroot,
        &bundle,
        |files| {
            validate_wireless_uci(files)?;
            // Enforce non-`auto` fixed channel on every mutated radio while still permitting
            // untouched sibling radios with legacy `channel='auto'`.
            if let Some(change) = files
                .iter()
                .find(|f| f.path.to_string_lossy().ends_with("/etc/config/wireless"))
            {
                if let Some(raw) = change
                    .content
                    .as_deref()
                    .and_then(|b| std::str::from_utf8(b).ok())
                {
                    let staged_pkg = UciPackage::parse(raw);
                    for rname in &mutated_radios {
                        if let Some(radio) = staged_pkg.section_by_name(rname) {
                            if let Some(ch) = radio.get("channel") {
                                if ch.eq_ignore_ascii_case("auto") || ch == "0" {
                                    return Err(crate::infra::tx::TxError::validation(format!(
                                        "射频 '{rname}' 禁止使用 channel=auto，请指定固定信道"
                                    )));
                                }
                            }
                        }
                    }
                }
            }
            Ok(())
        },
        || {
            if live {
                crate::live_hw::invalidate_live_caches_for_pkg("wireless");
                if let Some(mru_en) = mru_opt {
                    let _ = apply_live_wireless_mru(mru_en);
                }
                spawn_full_wifi_restart();
            }
            Ok(())
        },
    )
    .map_err(|e| e.into_tuple())?;

    Ok((false, Some(tx_res)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static RADIO_TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_radio_sysroot(tag: &str) -> PathBuf {
        let id = RADIO_TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-radio-p1-3-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc/config")).unwrap();
        dir
    }

    #[test]
    fn p1_3_radios_allows_untouched_sibling_auto_channel_while_rejecting_mutated_auto_channel() {
        let root = temp_radio_sysroot("sibling-auto");
        let wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'HT40+'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel 'auto'
\toption htmode 'NOHT'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro-2G'
\toption encryption 'psk2'
\toption key 'SuperSecretPass1'
";
        fs::write(root.join("etc/config/wireless"), wireless).unwrap();

        // Editing radio0 while untouched sibling radio1 has channel='auto' + htmode='NOHT' -> PASS
        let (_, tx_ok) = apply_wireless_radios_tx(
            r#"{"name":"radio0","channel":"11","txpower":"20"}"#,
            Some(&root),
            false,
            true,
        )
        .expect("sibling legacy auto/NOHT must not block editing radio0");
        let tx = tx_ok.expect("tx commit");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx.tx_id), None).unwrap();

        // Mutating radio1's txpower alone while radio1 itself still has channel='auto' -> REJECTED (400)
        let err = apply_wireless_radios_tx(
            r#"{"name":"radio1","txpower":"20"}"#,
            Some(&root),
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(err.0, 400, "mutated radio with channel=auto must be rejected: {err:?}");

        // On Wi-Fi 6 boards (mlo_supported = false), EHT htmode must be rejected while HE80 succeeds
        let eht_err = apply_wireless_radios_tx(
            r#"{"name":"radio1","channel":"36","htmode":"EHT80"}"#,
            Some(&root),
            false,
            false,
        )
        .unwrap_err();
        assert_eq!(eht_err.0, 400);
        let (_, tx_he) = apply_wireless_radios_tx(
            r#"{"name":"radio1","channel":"36","htmode":"HE80"}"#,
            Some(&root),
            false,
            false,
        )
        .expect("Wi-Fi 6 HE80 must succeed when mlo_supported=false");
        let tx_he = tx_he.expect("tx commit");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx_he.tx_id), None).unwrap();

        // GET /api/wireless/radios on G7615 (Wi-Fi 6 MT7916) defaults to HE20/HE80 and mlo_capable=false
        fs::write(
            root.join("etc/config/wireless"),
            "config wifi-device 'radio0'\n\toption type 'mac80211'\n\toption band '2g'\n\toption channel '6'\n\n\
             config wifi-device 'radio1'\n\toption type 'mac80211'\n\toption band '5g'\n\toption channel '36'\n",
        )
        .unwrap();
        let g7615 = BoardCapabilities::g7615_132();
        let resp = handle_wireless_radios_get(Some(&root), &g7615);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8(resp.body).unwrap();
        assert!(body.contains("\"htmode\":\"HE20\""), "{body}");
        assert!(body.contains("\"htmode\":\"HE80\""), "{body}");
        assert!(body.contains("\"mlo_capable\":false"), "{body}");
        assert!(!body.contains("\"htmode\":\"EHT80\""), "{body}");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn g7715v5_ath12k_radios_work_without_mt7996e_woe_and_reject_mru_mutation() {
        let root = temp_radio_sysroot("g7715v5-ath12k");
        let tx_dir = root.join("var/run/ferro-tx");
        fs::create_dir_all(&tx_dir).unwrap();
        fs::create_dir_all(root.join("var/run/hostapd")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/phy0.0-ap0")).unwrap();
        fs::create_dir_all(root.join("sys/class/net/phy0.1-ap0")).unwrap();
        fs::write(root.join("var/run/hostapd-phy0.0-ap0.state"), "AP-ENABLED\n").unwrap();
        fs::write(root.join("var/run/hostapd-phy0.1-ap0.state"), "AP-ENABLED\n").unwrap();

        let wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'G7715V5-2G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'G7715V5-5G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'
";
        fs::write(root.join("etc/config/wireless"), wireless).unwrap();

        // Notice NO /etc/modules.d/mt7996e and NO /sys/kernel/debug/ieee80211/phy0/mt76/*
        let board = BoardCapabilities::g7715v5();
        let resp = handle_wireless_radios_get(Some(&root), &board);
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"board_id\":\"g7715v5\""), "{body}");
        assert!(body.contains("\"wifi_driver\":\"ath12k\""), "{body}");
        assert!(body.contains("\"wifi_chipset\":\"QCN9224\""), "{body}");
        assert!(body.contains("\"wifi_mru_supported\":false"), "{body}");
        assert!(body.contains("\"ap_enabled_count\":2"), "{body}");
        assert!(body.contains("\"policy\":\"unsupported\""), "{body}");
        assert!(body.contains("\"health\":\"Healthy\""), "{body}");

        // Attempting set_mru on G7715V5 must return 400 UNSUPPORTED without creating mt7996e file
        let req = crate::http::HttpRequest {
            method: "POST".to_string(),
            target: "/api/wireless/radios".to_string(),
            path: "/api/wireless/radios".to_string(),
            query: String::new(),
            headers: std::collections::BTreeMap::new(),
            body: br#"{"action":"set_mru","enabled":true}"#.to_vec(),
        };
        let mru_resp = super::super::handle_wireless_state_post_with_sysroot(
            "radios",
            &req,
            Some(&root),
            &tx_dir,
            &board,
            "req-g7715v5-mru",
        );
        assert_eq!(mru_resp.status, 400);
        let mru_body = String::from_utf8_lossy(&mru_resp.body);
        assert!(mru_body.contains("\"UNSUPPORTED\""), "{mru_body}");
        assert!(!root.join("etc/modules.d/mt7996e").exists());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn regdb_txpower_clamping_channel_width_guards_and_sibling_country_sync() {
        let root = temp_radio_sysroot("regdb-guards");
        let wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '13'
\toption htmode 'EHT20'
\toption txpower '20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '149'
\toption htmode 'EHT80'
\toption txpower '28'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'FerroOS-2G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'FerroOS-5G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'
";
        fs::write(root.join("etc/config/wireless"), wireless).unwrap();

        // 1. Over-spec txpower=30 on CN 2.4G clamps safely to 20 dBm (never writes 30); 0 and 35 are rejected (400)
        let (_, tx1) = apply_wireless_radios_tx(
            r#"{"action":"save_band","name":"radio0","band":"2g","channel":"13","htmode":"EHT20","txpower":"30","country":"CN"}"#,
            Some(&root),
            false,
            true,
        )
        .expect("txpower=30 should clamp to CN 2.4G max 20 dBm");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx1.unwrap().tx_id), None).unwrap();
        let raw1 = fs::read_to_string(root.join("etc/config/wireless")).unwrap();
        assert!(raw1.contains("option txpower '20'"), "CN 2.4G must clamp 30 -> 20:\n{raw1}");
        assert!(!raw1.contains("option txpower '30'"), "must never persist 30 dBm:\n{raw1}");

        for bad_pwr in ["0", "31", "99", "-5", "abc"] {
            let err = apply_wireless_radios_tx(
                &format!(r#"{{"action":"save_band","name":"radio0","band":"2g","channel":"6","htmode":"EHT20","txpower":"{bad_pwr}","country":"CN"}}"#),
                Some(&root),
                false,
                true,
            )
            .unwrap_err();
            assert_eq!(err.0, 400, "txpower={bad_pwr} must be rejected: {err:?}");
        }

        // 2. Illegal band/htmode/country/channel combinations must be rejected (400)
        for bad_body in [
            r#"{"action":"save_band","name":"radio0","band":"2g","channel":"6","htmode":"EHT80","country":"CN"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT320","country":"PA"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"120","htmode":"EHT80","country":"AU"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"100","htmode":"EHT160","country":"AU"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"144","htmode":"EHT80","country":"DE"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"144","htmode":"EHT80","country":"PA"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"132","htmode":"EHT80","country":"PA"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"140","htmode":"EHT40","country":"DE"}"#,
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"149","htmode":"EHT160","country":"CN"}"#,
        ] {
            let err = apply_wireless_radios_tx(bad_body, Some(&root), false, true).unwrap_err();
            assert_eq!(err.0, 400, "illegal combo must fail: {bad_body} -> {err:?}");
        }

        // 3. Single-wiphy sibling country sync: switching radio1 to US auto-syncs radio0 to US AND heals radio0 ch13 -> ch6!
        let (_, tx2) = apply_wireless_radios_tx(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT80","txpower":"30","country":"US"}"#,
            Some(&root),
            false,
            true,
        )
        .expect("switching radio1 to US must auto-sync and heal sibling radio0 ch13");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx2.unwrap().tx_id), None).unwrap();
        let pkg = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg.get("radio0", "country"), Some("US"));
        assert_eq!(pkg.get("radio0", "channel"), Some("6"), "radio0 ch13 must auto-heal under US");
        assert_eq!(pkg.get("radio1", "country"), Some("US"));
        assert_eq!(pkg.get("radio1", "txpower"), Some("23"), "US 5G CH36 must clamp 30 -> 23 dBm");

        // 4. PA 5G CH44@EHT160 clamps 30 -> 28 dBm (hardware ceiling) and syncs sibling to PA
        let (_, tx3) = apply_wireless_radios_tx(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"44","htmode":"EHT160","txpower":"30","country":"PA"}"#,
            Some(&root),
            false,
            true,
        )
        .expect("PA 5G CH44@EHT160 must succeed with hw cap 28 dBm");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx3.unwrap().tx_id), None).unwrap();
        let pkg3 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg3.get("radio0", "country"), Some("PA"));
        assert_eq!(pkg3.get("radio1", "txpower"), Some("28"));

        // 5. GET /api/wireless/radios exposes real max_txpower_dbm
        let resp = handle_wireless_radios_get(Some(&root), &BoardCapabilities::g100s_17n3());
        assert_eq!(resp.status, 200);
        let body = String::from_utf8_lossy(&resp.body);
        assert!(body.contains("\"max_txpower_dbm\":26"), "{body}");
        assert!(body.contains("\"max_txpower_dbm\":28"), "{body}");

        // 6. ferro_wifi_ctl::guard CN EHT160 background_radar=0 enforcement:
        //    Explicit background_radar=true under CN EHT160 -> 400; valid CN EHT160 forces background_radar='0'.
        let bg_err = apply_wireless_radios_tx(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT160","country":"CN","background_radar":true}"#,
            Some(&root),
            false,
            true,
        )
        .unwrap_err();
        assert_eq!(bg_err.0, 400, "CN EHT160 background_radar=true must be rejected: {bg_err:?}");

        let (_, tx_cn160) = apply_wireless_radios_tx(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"EHT160","country":"CN"}"#,
            Some(&root),
            false,
            true,
        )
        .expect("CN EHT160 with safe background_radar must succeed");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx_cn160.unwrap().tx_id), None).unwrap();
        let pkg_cn160 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg_cn160.get("radio1", "background_radar"), Some("0"));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn hostapd_get_status_uses_ubus_wire_in_process_with_cli_fallback() {
        use std::os::unix::net::UnixListener;
        use std::thread;

        let dir = temp_radio_sysroot("ubus-wire-status");
        let sock = dir.join("ubus.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let srv = thread::spawn(move || {
            use ferro_wifi_ctl::ubus_wire::*;
            let (mut conn, _) = listener.accept().unwrap();
            UbusFrame::new(UBUS_MSG_HELLO, 0, 0x0010_0001, Vec::new())
                .write_to(&mut conn)
                .unwrap();
            while let Ok(frame) = UbusFrame::read_from(&mut conn) {
                match frame.hdr.msg_type {
                    UBUS_MSG_LOOKUP => {
                        let mut d = BlobBuf::new();
                        d.put_str(UBUS_ATTR_OBJPATH, "hostapd.phy0.1-ap0");
                        d.put_u32(UBUS_ATTR_OBJID, 0x3333);
                        d.put_u32(UBUS_ATTR_OBJTYPE, 0x4444);
                        UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                    }
                    UBUS_MSG_INVOKE => {
                        let resp = ferro_common::json::JsonValue::Object(vec![
                            ("state".into(), ferro_common::json::JsonValue::Str("ENABLED".into())),
                            ("freq".into(), ferro_common::json::JsonValue::Int(5180)),
                        ]);
                        let mut d = BlobBuf::new();
                        d.put_u32(UBUS_ATTR_OBJID, 0x3333);
                        d.put_raw(UBUS_ATTR_DATA, &encode_blobmsg_from_json(&resp));
                        UbusFrame::new(UBUS_MSG_DATA, frame.hdr.seq, 0, d.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        let mut s = BlobBuf::new();
                        s.put_u32(UBUS_ATTR_STATUS, UBUS_STATUS_OK);
                        UbusFrame::new(UBUS_MSG_STATUS, frame.hdr.seq, 0, s.into_bytes())
                            .write_to(&mut conn)
                            .unwrap();
                        break;
                    }
                    _ => break,
                }
            }
        });

        let mut cli_hits = 0usize;
        let out = probe_hostapd_status_via_ubus_with(
            &sock,
            "hostapd.phy0.1-ap0",
            1500,
            |_, _| {
                cli_hits += 1;
                None
            },
        )
        .expect("ubus_wire get_status");
        assert!(out.contains(r#""state":"ENABLED""#), "{out}");
        assert_eq!(cli_hits, 0, "in-process ubus_wire must not fork CLI");
        srv.join().unwrap();

        // Missing socket cleanly invokes CLI fallback
        let fb = probe_hostapd_status_via_ubus_with(
            &dir.join("absent.sock"),
            "hostapd.phy0.1-ap0",
            1500,
            |_, _| {
                cli_hits += 1;
                Some(r#"{"status":"ENABLED"}"#.to_string())
            },
        )
        .expect("CLI fallback");
        assert!(fb.contains("ENABLED"), "{fb}");
        assert_eq!(cli_hits, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oem_work_mode_and_bandwidth_save_band_matrix_and_mlo_guard() {
        let root = temp_radio_sysroot("oem-work-mode-matrix");
        let wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'
\toption background_radar '0'

config wifi-iface 'default_radio0'
\toption device 'radio0'
\toption mode 'ap'
\toption ssid 'Ferro-2G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'

config wifi-iface 'default_radio1'
\toption device 'radio1'
\toption mode 'ap'
\toption ssid 'Ferro-5G'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'
";
        fs::write(root.join("etc/config/wireless"), wireless).unwrap();

        // 1. All 14 OEM 5 GHz work-mode + bandwidth htmodes succeed end-to-end via save_band
        for ht in [
            "EHT20", "EHT40", "EHT80", "EHT160",
            "HE20", "HE40", "HE80", "HE160",
            "VHT20", "VHT40", "VHT80", "VHT160",
            "HT20", "HT40",
        ] {
            let body = format!(
                r#"{{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"{ht}","country":"CN"}}"#
            );
            let (_, tx) = apply_wireless_radios_tx(&body, Some(&root), false, true)
                .unwrap_or_else(|e| panic!("5G save_band {ht} failed: {e:?}"));
            crate::infra::tx::confirm_tx(Some(&root), Some(&tx.unwrap().tx_id), None).unwrap();
            let pkg = UciPackage::load(&root, "wireless").unwrap();
            assert_eq!(pkg.get("radio1", "htmode"), Some(ht));
            if ht.ends_with("160") {
                assert_eq!(pkg.get("radio1", "background_radar"), Some("0"));
            }
        }

        // 2. All 6 OEM 2.4 GHz work-mode + bandwidth htmodes succeed (and 40MHz toggles noscan='1')
        for ht in ["EHT20", "EHT40", "HE20", "HE40", "HT20", "HT40"] {
            let body = format!(
                r#"{{"action":"save_band","name":"radio0","band":"2g","channel":"6","htmode":"{ht}","country":"CN"}}"#
            );
            let (_, tx) = apply_wireless_radios_tx(&body, Some(&root), false, true)
                .unwrap_or_else(|e| panic!("2.4G save_band {ht} failed: {e:?}"));
            crate::infra::tx::confirm_tx(Some(&root), Some(&tx.unwrap().tx_id), None).unwrap();
            let pkg = UciPackage::load(&root, "wireless").unwrap();
            assert_eq!(pkg.get("radio0", "htmode"), Some(ht));
            if ht.ends_with("40") {
                assert_eq!(pkg.get("radio0", "noscan"), Some("1"));
            } else {
                assert_eq!(pkg.get("radio0", "noscan"), None);
            }
        }

        // 3. Lowercase input is normalized to uppercase UCI htmode cleanly
        let (_, tx_lc) = apply_wireless_radios_tx(
            r#"{"action":"save_band","name":"radio1","band":"5g","channel":"36","htmode":"vht80","country":"CN"}"#,
            Some(&root),
            false,
            true,
        )
        .expect("lowercase vht80 must normalize to VHT80");
        crate::infra::tx::confirm_tx(Some(&root), Some(&tx_lc.unwrap().tx_id), None).unwrap();
        assert_eq!(
            UciPackage::load(&root, "wireless").unwrap().get("radio1", "htmode"),
            Some("VHT80")
        );

        // 4. With managed MLO active, attempting non-EHT work mode returns clear 409 MLO_CONFLICT
        let mlo_wireless = "\
config wifi-device 'radio0'
\toption type 'mac80211'
\toption band '2g'
\toption country 'CN'
\toption channel '6'
\toption htmode 'EHT20'

config wifi-device 'radio1'
\toption type 'mac80211'
\toption band '5g'
\toption country 'CN'
\toption channel '36'
\toption htmode 'EHT160'
\toption background_radar '0'

config wifi-iface 'zte_wifi7_mlo'
\toption zte_owner 'zte-wifi7-v2'
\toption ifname 'zte-mld0'
\tlist device 'radio0'
\tlist device 'radio1'
\toption mode 'ap'
\toption network 'lan'
\toption mlo '1'
\toption ssid 'Ferro7'
\toption encryption 'sae-mixed'
\toption key 'SuperSecretPass1'
";
        fs::write(root.join("etc/config/wireless"), mlo_wireless).unwrap();
        for (name, band, ch, ht) in [
            ("radio1", "5g", "36", "HE80"),
            ("radio1", "5g", "36", "VHT80"),
            ("radio1", "5g", "36", "HT40"),
            ("radio0", "2g", "6", "HE20"),
            ("radio0", "2g", "6", "HT40"),
        ] {
            let body = format!(
                r#"{{"action":"save_band","name":"{name}","band":"{band}","channel":"{ch}","htmode":"{ht}","country":"CN"}}"#
            );
            let err = apply_wireless_radios_tx(&body, Some(&root), false, true).unwrap_err();
            assert_eq!(err.0, 409, "MLO + {ht} must return 409: {err:?}");
            assert_eq!(err.1, "MLO_CONFLICT");
            assert!(
                err.2.contains("802.11be") && err.2.contains("关闭 MLO"),
                "expected clear MLO guidance for {ht}, got: {}",
                err.2
            );
        }

        let _ = fs::remove_dir_all(&root);
    }
}
