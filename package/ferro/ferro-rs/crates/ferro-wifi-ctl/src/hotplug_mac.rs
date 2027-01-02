// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust replacement for `09-zte-mt76-mac` and `09-zte-ath12k-mac`.
//!
//! `flock`-locked UCI seeding:
//! - Removes legacy `type='mtwifi'` and phantom HIF2-slave (`0x14c3`/`0x790a` without `ieee80211/`)
//!   sections before `/sbin/wifi config`.
//! - Derives unicast locally-administered `macaddr_base` (`+16` 2G, `+32` 5G, `+48` 6G).
//! - Seeds `country='CN'`, `2g` `HE20` ch 6, `5g` `EHT160` (or `HE160` on Wi-Fi 6) ch 36,
//!   `background_radar='0'`, `disabled='0'`, and `zte_defaults_seeded='1'`.

use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use ferro_common::flock::FileLock;
use ferro_common::json::JsonValue;
use ferro_common::uci::UciPackage;
use ferro_netd::netlink::{format_mac, parse_mac};

const MT76_VENDOR_ID: &str = "0x14c3";
const MT76_SUPPORTED_DEVICES: &[&str] =
    &["0x7906", "0x7915", "0x7990", "0x7991", "0x7992", "0x7993"];
const MT76_PHANTOM_HIF2_DEVICE: &str = "0x790a";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HotplugDriver {
    Auto,
    Mt76,
    Ath12k,
}

#[derive(Clone, Debug)]
pub struct HotplugMacOptions {
    pub driver: HotplugDriver,
    pub action: String,
    pub devpath: String,
    pub devicename: String,
    pub root: PathBuf,
    pub factory_mac_override: Option<String>,
    pub skip_wifi_config: bool,
}

impl HotplugMacOptions {
    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        let mut driver = HotplugDriver::Auto;
        let mut action = env::var("ACTION").unwrap_or_default();
        let mut devpath = env::var("DEVPATH").unwrap_or_default();
        let mut devicename = env::var("DEVICENAME").unwrap_or_default();
        let mut root = PathBuf::from("/");
        let mut factory_mac_override = None;
        let mut skip_wifi_config = false;

        let mut i = 0;
        while i < args.len() {
            match args[i].as_str() {
                "--driver" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--driver requires mt76|ath12k|auto".to_string());
                    };
                    driver = match v.to_ascii_lowercase().as_str() {
                        "mt76" => HotplugDriver::Mt76,
                        "ath12k" => HotplugDriver::Ath12k,
                        "auto" | "" => HotplugDriver::Auto,
                        other => return Err(format!("unsupported driver '{other}'")),
                    };
                    i += 2;
                    continue;
                }
                "--action" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--action requires a value".to_string());
                    };
                    action = v.clone();
                    i += 2;
                    continue;
                }
                "--devpath" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--devpath requires a value".to_string());
                    };
                    devpath = v.clone();
                    i += 2;
                    continue;
                }
                "--devicename" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--devicename requires a value".to_string());
                    };
                    devicename = v.clone();
                    i += 2;
                    continue;
                }
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--root requires a path".to_string());
                    };
                    root = PathBuf::from(v);
                    skip_wifi_config = true;
                    i += 2;
                    continue;
                }
                "--factory-mac" => {
                    let Some(v) = args.get(i + 1) else {
                        return Err("--factory-mac requires a MAC address".to_string());
                    };
                    factory_mac_override = Some(v.clone());
                    i += 2;
                    continue;
                }
                "--skip-wifi-config" => skip_wifi_config = true,
                other => return Err(format!("unknown argument '{other}'")),
            }
            i += 1;
        }

        Ok(Self {
            driver,
            action,
            devpath,
            devicename,
            root,
            factory_mac_override,
            skip_wifi_config,
        })
    }
}

/// Add `offset` to the lower 24-bit NIC portion (matching OpenWrt `macaddr_add`) and
/// set the Locally Administered unicast bit (`mac[0] = (mac[0] | 0x02) & !0x01`).
pub fn derive_la_band_mac(factory_mac: &str, band: &str) -> Option<String> {
    let offset: u32 = match band.to_ascii_lowercase().as_str() {
        "2g" => 16,
        "5g" => 32,
        "6g" => 48,
        _ => return None,
    };
    let mut mac = parse_mac(factory_mac.trim())?;
    if mac == [0u8; 6] {
        return None;
    }
    let nic = ((mac[3] as u32) << 16) | ((mac[4] as u32) << 8) | (mac[5] as u32);
    let next = nic.wrapping_add(offset) & 0x00ff_ffff;
    mac[3] = ((next >> 16) & 0xff) as u8;
    mac[4] = ((next >> 8) & 0xff) as u8;
    mac[5] = (next & 0xff) as u8;
    mac[0] = (mac[0] | 0x02) & !0x01;
    Some(format_mac(&mac))
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn resolve_sys_device(root: &Path, devpath: &str) -> PathBuf {
    let rel = devpath.trim_start_matches('/');
    let raw = root.join("sys").join(rel).join("device");
    fs::canonicalize(&raw).unwrap_or(raw)
}

fn parse_5g_band_caps(entry: &JsonValue) -> (bool, bool) {
    let mut supports_160 = false;
    let mut supports_eht = false;
    if let Some(b5) = entry
        .get("info")
        .and_then(|i| i.get("bands"))
        .and_then(|b| b.get("5G"))
    {
        if b5.get_u64("max_width").unwrap_or(0) >= 160 {
            supports_160 = true;
        }
        if let Some(modes) = b5.get_array("modes") {
            for m in modes {
                if let Some(ms) = m.as_str() {
                    if ms.ends_with("160") {
                        supports_160 = true;
                    }
                    if ms.starts_with("EHT") {
                        supports_eht = true;
                    }
                }
            }
        }
    }
    (supports_160, supports_eht)
}

fn infer_target_phy<'a>(opts: &'a HotplugMacOptions) -> Option<&'a str> {
    if !opts.devicename.is_empty() {
        return Some(opts.devicename.as_str());
    }
    if let Some(last) = opts.devpath.trim_end_matches('/').rsplit('/').next() {
        if last.starts_with("phy") && last.len() > 3 && last[3..].bytes().all(|b| b.is_ascii_digit())
        {
            return Some(last);
        }
    }
    None
}

fn probe_iw_phy_5g_caps(root: &Path, phy: &str) -> (bool, bool) {
    if phy.is_empty() {
        return (false, false);
    }
    let iw_bin = if root == Path::new("/") {
        Some(PathBuf::from("iw"))
    } else {
        ["usr/sbin/iw", "usr/bin/iw", "sbin/iw"]
            .iter()
            .map(|rel| root.join(rel))
            .find(|p| p.is_file())
    };
    let Some(bin) = iw_bin else {
        return (false, false);
    };
    let Ok(out) = Command::new(bin).args(["phy", phy, "info"]).output() else {
        return (false, false);
    };
    if !out.status.success() {
        return (false, false);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let s160 = text.contains("160 MHz") || text.contains("Supported Channel Width: 160");
    let eht = text.contains("EHT IEs") || text.contains("EHT capabilities");
    (s160, eht)
}

fn detect_phy_5g_caps(
    root: &Path,
    target_phy: Option<&str>,
    bdf: &str,
    allow_plus_suffix: bool,
) -> (bool, bool) {
    // Returns (supports_160mhz, supports_eht); fail closed to (false, false) when
    // board.json is absent/invalid and never pool capabilities across unrelated PHYs.
    let mut supports_160 = false;
    let mut supports_eht = false;
    let mut matched_board = false;

    let board_path = root.join("etc/board.json");
    if let Ok(raw) = fs::read_to_string(board_path) {
        if let Ok(doc) = JsonValue::parse(&raw) {
            if let Some(wlans) = doc.get_obj("wlan") {
                if let Some(phy) = target_phy {
                    if let Some((_, entry)) = wlans.iter().find(|(k, _)| k == phy) {
                        (supports_160, supports_eht) = parse_5g_band_caps(entry);
                        matched_board = true;
                    }
                }
                if !matched_board && !bdf.is_empty() {
                    for (_phy, entry) in wlans {
                        if let Some(p) = entry.get_str("path") {
                            if path_matches_bdf(p, bdf, allow_plus_suffix) {
                                let (c160, ceht) = parse_5g_band_caps(entry);
                                supports_160 |= c160;
                                supports_eht |= ceht;
                            }
                        }
                    }
                }
            }
        }
    }

    if !supports_160 {
        if let Some(phy) = target_phy {
            let (iw_160, iw_eht) = probe_iw_phy_5g_caps(root, phy);
            supports_160 |= iw_160;
            supports_eht |= iw_eht;
        }
    }

    (supports_160, supports_eht)
}

fn resolve_factory_mac(opts: &HotplugMacOptions) -> Option<String> {
    if let Some(ref ov) = opts.factory_mac_override {
        let m = ov.trim().to_ascii_lowercase();
        if !m.is_empty() && m != "00:00:00:00:00:00" && parse_mac(&m).is_some() {
            return Some(m);
        }
    }
    if opts.root == Path::new("/") && Path::new("/usr/sbin/zte-ponctl").exists() {
        if let Ok(out) = Command::new("/usr/sbin/zte-ponctl").arg("factory").output() {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some(rest) = line.strip_prefix("mac=") {
                        let m = rest.trim().to_ascii_lowercase();
                        if !m.is_empty() && m != "00:00:00:00:00:00" && parse_mac(&m).is_some() {
                            return Some(m);
                        }
                    }
                }
            }
        }
    }
    for rel in [
        "sys/class/net/br-lan/address",
        "sys/class/net/pon/address",
        "sys/class/net/lan1/address",
    ] {
        if let Some(mac) = read_trimmed(&opts.root.join(rel)) {
            let m = mac.to_ascii_lowercase();
            if m != "00:00:00:00:00:00" && parse_mac(&m).is_some() {
                return Some(m);
            }
        }
    }
    None
}

fn purge_stale_mtwifi_and_hif2(root: &Path, pkg: &mut UciPackage) -> bool {
    let mut purge_devs = BTreeSet::new();
    for dev in pkg.sections_of_type("wifi-device") {
        let Some(sec) = dev.name() else {
            continue;
        };
        if dev.get("type") == Some("mtwifi") {
            purge_devs.insert(sec.to_string());
            continue;
        }
        if let Some(raw_path) = dev.get("path") {
            let wpath = raw_path.split('+').next().unwrap_or(raw_path);
            for prefix in [
                "sys/devices",
                "sys/devices/platform",
                "sys/devices/platform/soc",
            ] {
                let sysdev = root.join(prefix).join(wpath);
                let vendor = read_trimmed(&sysdev.join("vendor"));
                let device = read_trimmed(&sysdev.join("device"));
                if let (Some(v), Some(d)) = (vendor, device) {
                    if v.eq_ignore_ascii_case(MT76_VENDOR_ID)
                        && d.eq_ignore_ascii_case(MT76_PHANTOM_HIF2_DEVICE)
                        && !sysdev.join("ieee80211").is_dir()
                    {
                        purge_devs.insert(sec.to_string());
                    }
                    break;
                }
            }
        }
    }

    if purge_devs.is_empty() {
        return false;
    }

    let purge_ifaces: Vec<String> = pkg
        .sections_of_type("wifi-iface")
        .into_iter()
        .filter_map(|i| {
            let sec = i.name()?;
            let dev = i.get("device")?;
            purge_devs.contains(dev).then(|| sec.to_string())
        })
        .collect();

    let mut changed = false;
    for isec in purge_ifaces {
        changed |= pkg.delete_section(&isec);
    }
    for dsec in purge_devs {
        changed |= pkg.delete_section(&dsec);
    }
    changed
}

fn path_matches_bdf(path: &str, bdf: &str, allow_plus_suffix: bool) -> bool {
    if path.ends_with(bdf) {
        return true;
    }
    if allow_plus_suffix {
        if let Some((head, tail)) = path.rsplit_once('+') {
            return head.ends_with(bdf)
                && !tail.is_empty()
                && tail.bytes().all(|b| b.is_ascii_digit());
        }
    }
    false
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HotplugMacReport {
    pub matched_driver: Option<HotplugDriver>,
    pub purged_stale: bool,
    pub changed: bool,
    pub radios_seeded: usize,
}

pub fn execute(opts: &HotplugMacOptions) -> Result<HotplugMacReport, String> {
    if opts.action != "add" || opts.devpath.is_empty() {
        return Ok(HotplugMacReport::default());
    }

    let dev_sys = resolve_sys_device(&opts.root, &opts.devpath);
    let vendor = read_trimmed(&dev_sys.join("vendor"));
    let device = read_trimmed(&dev_sys.join("device"));
    let is_mt76_hw = matches!(
        (vendor.as_deref(), device.as_deref()),
        (Some(v), Some(d))
            if v.eq_ignore_ascii_case(MT76_VENDOR_ID)
                && MT76_SUPPORTED_DEVICES
                    .iter()
                    .any(|sd| d.eq_ignore_ascii_case(sd))
    );
    let of_dir = dev_sys.join("of_node");
    let is_ath12k_hw = of_dir.join("qcom,ath12k-dualmac-fallback").exists()
        || of_dir.join("qcom,dual-mac-fallback").exists();

    let effective_driver = match opts.driver {
        HotplugDriver::Mt76 => {
            if !is_mt76_hw {
                return Ok(HotplugMacReport::default());
            }
            HotplugDriver::Mt76
        }
        HotplugDriver::Ath12k => {
            if !is_ath12k_hw {
                return Ok(HotplugMacReport::default());
            }
            HotplugDriver::Ath12k
        }
        HotplugDriver::Auto => {
            if is_mt76_hw {
                HotplugDriver::Mt76
            } else if is_ath12k_hw {
                HotplugDriver::Ath12k
            } else {
                return Ok(HotplugMacReport::default());
            }
        }
    };

    let lock_path = opts.root.join("tmp/zte-wifi-mac.lock");
    let _lock = FileLock::lock(&lock_path)
        .map_err(|e| format!("failed to acquire lock {}: {e}", lock_path.display()))?;

    let mut purged_stale = false;
    if effective_driver == HotplugDriver::Mt76 && opts.root.join("etc/config/wireless").is_file() {
        let mut pkg = UciPackage::load(&opts.root, "wireless")
            .map_err(|e| format!("load wireless failed: {e}"))?;
        if purge_stale_mtwifi_and_hif2(&opts.root, &mut pkg) {
            pkg.save_if_dirty()
                .map_err(|e| format!("save wireless after purge failed: {e}"))?;
            purged_stale = true;
        }
    }

    if !opts.skip_wifi_config
        && opts.root == Path::new("/")
        && Path::new("/etc/board.json").is_file()
        && Path::new("/sbin/wifi").is_file()
    {
        let _ = Command::new("/sbin/wifi").arg("config").status();
    }

    if !opts.root.join("etc/config/wireless").is_file() {
        return Ok(HotplugMacReport {
            matched_driver: Some(effective_driver),
            purged_stale,
            changed: false,
            radios_seeded: 0,
        });
    }

    let bdf = dev_sys
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_string();
    if bdf.is_empty() {
        return Ok(HotplugMacReport {
            matched_driver: Some(effective_driver),
            purged_stale,
            changed: false,
            radios_seeded: 0,
        });
    }

    let factory_mac = resolve_factory_mac(opts);
    let target_phy = infer_target_phy(opts);
    let (supports_160, supports_eht) = detect_phy_5g_caps(
        &opts.root,
        target_phy,
        &bdf,
        effective_driver == HotplugDriver::Mt76,
    );
    let dev_lower = device.as_deref().map(|s| s.to_ascii_lowercase());
    let is_wifi7_device = if effective_driver == HotplugDriver::Ath12k {
        true
    } else if matches!(dev_lower.as_deref(), Some("0x7906" | "0x7915")) {
        // MT7916 / MT7915 are strictly Wi-Fi 6; never promote to EHT even if another PHY is Wi-Fi 7.
        false
    } else {
        supports_eht || matches!(dev_lower.as_deref(), Some("0x7990" | "0x7991" | "0x7992" | "0x7993"))
    };

    let mut pkg = UciPackage::load(&opts.root, "wireless")
        .map_err(|e| format!("load wireless failed: {e}"))?;

    let matching_radios: Vec<(String, String)> = pkg
        .sections_of_type("wifi-device")
        .into_iter()
        .filter_map(|r| {
            let sec = r.name()?;
            let matched = if let Some(path) = r.get("path") {
                path_matches_bdf(path, &bdf, effective_driver == HotplugDriver::Mt76)
            } else if let Some(phy) = r.get("phy") {
                let rpath = fs::canonicalize(
                    opts.root
                        .join("sys/class/ieee80211")
                        .join(phy)
                        .join("device"),
                )
                .ok();
                rpath.as_deref() == Some(dev_sys.as_path())
            } else {
                false
            };
            if matched {
                let band = r.get("band").unwrap_or("").to_ascii_lowercase();
                Some((sec.to_string(), band))
            } else {
                None
            }
        })
        .collect();

    let mut changed = false;
    let mut radios_seeded = 0usize;

    for (sec, band) in matching_radios {
        let existing_mac = pkg.get(&sec, "macaddr_base").unwrap_or("").trim();
        if existing_mac.is_empty() {
            if let Some(ref fmac) = factory_mac {
                if let Some(derived) = derive_la_band_mac(fmac, &band) {
                    changed |= pkg.set(&sec, "macaddr_base", &derived);
                }
            }
        }

        if pkg.get(&sec, "zte_defaults_seeded") != Some("1") {
            let cur_country = pkg.get(&sec, "country").unwrap_or("").trim();
            if cur_country.is_empty() || cur_country == "00" {
                changed |= pkg.set(&sec, "country", "CN");
            }
            let cur_ht = pkg.get(&sec, "htmode").unwrap_or("").trim().to_string();
            let cur_ch = pkg.get(&sec, "channel").unwrap_or("").trim().to_string();

            if band == "2g" {
                if cur_ht.is_empty() {
                    changed |= pkg.set(&sec, "htmode", "HE20");
                }
                if cur_ch.is_empty() || cur_ch.eq_ignore_ascii_case("auto") {
                    changed |= pkg.set(&sec, "channel", "6");
                }
                if effective_driver == HotplugDriver::Mt76 {
                    changed |= pkg.set(&sec, "disabled", "0");
                }
            } else if band == "5g" {
                if supports_160 {
                    if is_wifi7_device {
                        if cur_ht.is_empty() || cur_ht == "HE80" || cur_ht == "EHT80" {
                            changed |= pkg.set(&sec, "htmode", "EHT160");
                        }
                    } else if cur_ht.is_empty() || cur_ht == "HE80" {
                        changed |= pkg.set(&sec, "htmode", "HE160");
                    }
                }
                if cur_ch.is_empty() || cur_ch.eq_ignore_ascii_case("auto") {
                    changed |= pkg.set(&sec, "channel", "36");
                }
                // AGENTS.md #6: keep background_radar disabled on CN 160 MHz
                changed |= pkg.set(&sec, "background_radar", "0");
                if effective_driver == HotplugDriver::Mt76 {
                    changed |= pkg.set(&sec, "disabled", "0");
                }
            }

            changed |= pkg.set(&sec, "zte_defaults_seeded", "1");
            radios_seeded += 1;
        }
    }

    if changed {
        pkg.save_if_dirty()
            .map_err(|e| format!("save wireless failed: {e}"))?;
    }

    Ok(HotplugMacReport {
        matched_driver: Some(effective_driver),
        purged_stale,
        changed,
        radios_seeded,
    })
}

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!(
            "Usage: ferro-wifi-ctl hotplug-mac [--driver <mt76|ath12k|auto>] [--action <str>] [--devpath <str>] [--devicename <str>] [--root <dir>]"
        );
        return 0;
    }
    let opts = match HotplugMacOptions::from_env_and_args(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("hotplug-mac: {e}");
            return 2;
        }
    };
    match execute(&opts) {
        Ok(_) => 0,
        Err(e) => {
            eprintln!("hotplug-mac: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ferro-hotplug-mac-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn la_mac_derivation_matches_openwrt_offsets() {
        assert_eq!(
            derive_la_band_mac("34:e9:11:00:10:00", "2g").as_deref(),
            Some("36:e9:11:00:10:10")
        );
        assert_eq!(
            derive_la_band_mac("34:e9:11:00:10:00", "5g").as_deref(),
            Some("36:e9:11:00:10:20")
        );
        assert_eq!(
            derive_la_band_mac("34:e9:11:00:10:00", "6g").as_deref(),
            Some("36:e9:11:00:10:30")
        );
        assert_eq!(derive_la_band_mac("00:00:00:00:00:00", "5g"), None);
    }

    #[test]
    fn mt76_purges_hif2_and_mtwifi_and_seeds_cn_eht160_bg_radar_0() {
        let root = temp_root("mt76");
        let pcie_dev = root.join("sys/devices/platform/soc/pci0000:00/0000:00:00.0/0000:01:00.0");
        fs::create_dir_all(&pcie_dev).unwrap();
        fs::write(pcie_dev.join("vendor"), "0x14c3\n").unwrap();
        fs::write(pcie_dev.join("device"), "0x7993\n").unwrap();
        // Phantom HIF2 slave without ieee80211 dir
        let hif2 = root.join("sys/devices/platform/soc/pci0000:00/0000:00:01.0/0000:02:00.0");
        fs::create_dir_all(&hif2).unwrap();
        fs::write(hif2.join("vendor"), "0x14c3\n").unwrap();
        fs::write(hif2.join("device"), "0x790a\n").unwrap();
        // Device node for DEVPATH
        let ieee = root.join("sys/class/ieee80211/phy0");
        fs::create_dir_all(&ieee).unwrap();
        std::os::unix::fs::symlink(&pcie_dev, ieee.join("device")).unwrap();
        // br-lan factory MAC
        fs::create_dir_all(root.join("sys/class/net/br-lan")).unwrap();
        fs::write(root.join("sys/class/net/br-lan/address"), "34:e9:11:aa:bb:00\n").unwrap();
        // board.json advertising EHT160
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/board.json"),
            r#"{"wlan":{"phy0":{"info":{"bands":{"5G":{"max_width":160,"modes":["HE80","EHT160"]}}}}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'legacy0'
	option type 'mtwifi'

config wifi-iface 'legacy_ap'
	option device 'legacy0'
	option mode 'ap'

config wifi-device 'phantom_hif2'
	option type 'mac80211'
	option path 'pci0000:00/0000:00:01.0/0000:02:00.0'

config wifi-device 'radio0'
	option type 'mac80211'
	option path 'pci0000:00/0000:00:00.0/0000:01:00.0'
	option band '2g'

config wifi-device 'radio1'
	option type 'mac80211'
	option path 'pci0000:00/0000:00:00.0/0000:01:00.0+1'
	option band '5g'
	option htmode 'EHT80'
"#,
        )
        .unwrap();

        let args: Vec<String> = [
            "--driver",
            "mt76",
            "--action",
            "add",
            "--devpath",
            "/class/ieee80211/phy0",
            "--devicename",
            "",
            "--root",
            root.to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let opts = HotplugMacOptions::from_env_and_args(&args).unwrap();
        let rep = execute(&opts).unwrap();
        assert_eq!(rep.matched_driver, Some(HotplugDriver::Mt76));
        assert!(rep.purged_stale);
        assert!(rep.changed);
        assert_eq!(rep.radios_seeded, 2);

        let pkg = UciPackage::load(&root, "wireless").unwrap();
        assert!(pkg.section_by_name("legacy0").is_none());
        assert!(pkg.section_by_name("legacy_ap").is_none());
        assert!(pkg.section_by_name("phantom_hif2").is_none());
        assert_eq!(pkg.get("radio0", "macaddr_base"), Some("36:e9:11:aa:bb:10"));
        assert_eq!(pkg.get("radio0", "country"), Some("CN"));
        assert_eq!(pkg.get("radio0", "htmode"), Some("HE20"));
        assert_eq!(pkg.get("radio0", "zte_defaults_seeded"), Some("1"));
        assert_eq!(pkg.get("radio1", "macaddr_base"), Some("36:e9:11:aa:bb:20"));
        assert_eq!(pkg.get("radio1", "htmode"), Some("EHT160"));
        assert_eq!(pkg.get("radio1", "background_radar"), Some("0"));
        assert_eq!(pkg.get("radio1", "zte_defaults_seeded"), Some("1"));

        // Second run must be idempotent
        let rep2 = execute(&opts).unwrap();
        assert!(!rep2.changed);
        assert_eq!(rep2.radios_seeded, 0);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn ath12k_dt_gated_seeding_works() {
        let root = temp_root("ath12k");
        let pcie_dev = root.join("sys/devices/platform/soc/pci0000:00/0000:01:00.0");
        fs::create_dir_all(pcie_dev.join("of_node")).unwrap();
        fs::write(pcie_dev.join("of_node/qcom,ath12k-dualmac-fallback"), b"").unwrap();
        let ieee = root.join("sys/class/ieee80211/phy0");
        fs::create_dir_all(&ieee).unwrap();
        std::os::unix::fs::symlink(&pcie_dev, ieee.join("device")).unwrap();
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option path 'pci0000:00/0000:01:00.0'
	option band '5g'
	option htmode 'EHT80'
"#,
        )
        .unwrap();

        let opts = HotplugMacOptions {
            driver: HotplugDriver::Ath12k,
            action: "add".into(),
            devpath: "/class/ieee80211/phy0".into(),
            devicename: String::new(),
            root: root.clone(),
            factory_mac_override: Some("00:11:22:33:44:00".into()),
            skip_wifi_config: true,
        };
        let rep = execute(&opts).unwrap();
        assert_eq!(rep.matched_driver, Some(HotplugDriver::Ath12k));
        assert!(rep.changed);
        let pkg = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg.get("radio1", "macaddr_base"), Some("02:11:22:33:44:20"));
        // Missing board.json defaults to (false, false) so EHT80 is NOT blindly promoted.
        assert_eq!(pkg.get("radio1", "htmode"), Some("EHT80"));
        assert_eq!(pkg.get("radio1", "background_radar"), Some("0"));
        assert_eq!(pkg.get("radio1", "zte_defaults_seeded"), Some("1"));

        // With board.json advertising EHT160 for phy0, fresh seeding promotes EHT80 -> EHT160.
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(
            root.join("etc/board.json"),
            r#"{"wlan":{"phy0":{"path":"pci0000:00/0000:01:00.0","info":{"bands":{"5G":{"max_width":160,"modes":["EHT80","EHT160"]}}}}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option path 'pci0000:00/0000:01:00.0'
	option band '5g'
	option htmode 'EHT80'
"#,
        )
        .unwrap();
        let rep2 = execute(&opts).unwrap();
        assert!(rep2.changed);
        let pkg2 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg2.get("radio1", "htmode"), Some("EHT160"));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mt7916_keeps_he80_when_board_json_has_other_wifi7_phy() {
        let root = temp_root("mt7916_scoped");
        let pcie_7916 = root.join("sys/devices/platform/soc/pci0000:00/0000:02:00.0");
        fs::create_dir_all(&pcie_7916).unwrap();
        fs::write(pcie_7916.join("vendor"), "0x14c3\n").unwrap();
        fs::write(pcie_7916.join("device"), "0x7906\n").unwrap();
        let ieee1 = root.join("sys/class/ieee80211/phy1");
        fs::create_dir_all(&ieee1).unwrap();
        std::os::unix::fs::symlink(&pcie_7916, ieee1.join("device")).unwrap();

        fs::create_dir_all(root.join("etc/config")).unwrap();
        // board.json has Wi-Fi 7 EHT160 on phy0, but phy1 (MT7916) only supports HE80.
        fs::write(
            root.join("etc/board.json"),
            r#"{"wlan":{"phy0":{"path":"pci0000:00/0000:01:00.0","info":{"bands":{"5G":{"max_width":160,"modes":["EHT160"]}}}},"phy1":{"path":"pci0000:00/0000:02:00.0","info":{"bands":{"5G":{"max_width":80,"modes":["HE80"]}}}}}}"#,
        )
        .unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option path 'pci0000:00/0000:02:00.0'
	option band '5g'
	option htmode 'HE80'
"#,
        )
        .unwrap();

        let opts = HotplugMacOptions {
            driver: HotplugDriver::Mt76,
            action: "add".into(),
            devpath: "/class/ieee80211/phy1".into(),
            devicename: "phy1".into(),
            root: root.clone(),
            factory_mac_override: Some("00:11:22:33:44:00".into()),
            skip_wifi_config: true,
        };
        let rep = execute(&opts).unwrap();
        assert!(rep.changed);
        let pkg = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg.get("radio1", "htmode"), Some("HE80"));

        // Even if board.json mistakenly omits modes or reports missing, MT7916 (0x7906) NEVER gets EHT160.
        fs::write(root.join("etc/board.json"), "{invalid json").unwrap();
        fs::write(
            root.join("etc/config/wireless"),
            r#"config wifi-device 'radio1'
	option type 'mac80211'
	option path 'pci0000:00/0000:02:00.0'
	option band '5g'
	option htmode 'HE80'
"#,
        )
        .unwrap();
        assert!(execute(&opts).unwrap().changed);
        let pkg2 = UciPackage::load(&root, "wireless").unwrap();
        assert_eq!(pkg2.get("radio1", "htmode"), Some("HE80"));
        let _ = fs::remove_dir_all(&root);
    }
}
