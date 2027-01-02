// SPDX-License-Identifier: GPL-2.0-only
//! System identity, OS release, overlay statvfs, CPU delta sampling,
//! memory/zRAM info, and USB mount collectors.

use std::fs;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use ferro_common::json::JsonValue;
use ferro_sys::libc_ffi::cstr_from_buf;
use crate::platform_zte::PonShmSnapshot;

use super::cache::pct_u64;
#[cfg(test)]
use super::cache::extract_json_value_raw;

pub(super) fn read_device_compat_and_model_in(sysroot: Option<&Path>) -> (String, String) {
    let dt_path = crate::snapshot::resolve_in_sysroot(sysroot, "/proc/device-tree/compatible");
    let mut compat = fs::read(&dt_path)
        .ok()
        .map(|b| cstr_from_buf(&b).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    if compat.is_empty() {
        let board_path = crate::snapshot::resolve_in_sysroot(sysroot, "/tmp/sysinfo/board_name");
        compat = fs::read_to_string(&board_path)
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
            .filter(|s| !s.is_empty())
            .unwrap_or_default();
    }
    let dt_entries: Vec<String> = if compat.is_empty() {
        Vec::new()
    } else if dt_path.exists() {
        vec![compat.clone()]
    } else {
        Vec::new()
    };
    let lc = compat.to_ascii_lowercase();
    let model = if lc.contains("g100s-17n3") {
        "G100S-17N3".to_string()
    } else if lc.contains("g100p-17n3") {
        "G100P-17N3".to_string()
    } else if lc.contains("g100p-17n6") {
        "G100P-17N6".to_string()
    } else if lc.contains("g7715v5") {
        "G7715V5".to_string()
    } else if lc.contains("f7015tv3") {
        "F7015TV3".to_string()
    } else if lc.contains("f7015tv5") {
        "F7015TV5".to_string()
    } else if lc.contains("f7715tv3") {
        "F7715TV3".to_string()
    } else if lc.contains("g7615v2") {
        "G7615V2".to_string()
    } else if lc.contains("g7615a") {
        "G7615A".to_string()
    } else if lc.contains("g7615") {
        "G7615".to_string()
    } else if lc.contains("bpi-r4-poe") || lc.contains("bpi-r4-2g5") {
        "Banana Pi BPI-R4 PoE".to_string()
    } else if lc.contains("bpi-r4") {
        "Banana Pi BPI-R4".to_string()
    } else if lc.contains("gl-mt6000") {
        "GL-MT6000".to_string()
    } else if lc.contains("redmi-router-ax6000") {
        "Redmi AX6000".to_string()
    } else if lc.contains("zenwifi-bt8-ubootmod") {
        "ZenWiFi BT8 (U-Boot mod)".to_string()
    } else if lc.contains("zenwifi-bt8") {
        "ZenWiFi BT8".to_string()
    } else if lc.contains("gl-mt3600be") {
        "GL-MT3600BE".to_string()
    } else if lc.contains("nanopi-r6s") {
        "NanoPi R6S".to_string()
    } else if lc.contains("nanopi-r6c") {
        "NanoPi R6C".to_string()
    } else if lc.contains("nanopi-r5s") {
        "NanoPi R5S".to_string()
    } else if lc.contains("tyfza1-2p5g-asic") || lc.contains("tyfza1_2p5g_asic") {
        "TYFZA1-2.5G-ASIC".to_string()
    } else if lc.contains("tyfza1-2p5g") || lc.contains("tyfza1_2p5g") {
        "TYFZA1-2.5G".to_string()
    } else if lc.contains("tyfza1-4ge-asic") || lc.contains("tyfza1_4ge_asic") {
        "TYFZA1-4GE-ASIC".to_string()
    } else if lc.contains("tyfza1-4ge") || lc.contains("tyfza1_4ge") {
        "TYFZA1-4GE".to_string()
    } else if lc.contains("tyfza1") {
        "TYFZA1-2.5G".to_string()
    } else if lc.contains("tyfca1") {
        "TYFCA1-2.5G".to_string()
    } else if lc.contains("pt1500-h10") {
        "PT1500-H10".to_string()
    } else if lc.contains("pt1500-h01") {
        "PT1500-H01".to_string()
    } else if lc.contains("pt1570-h10-ct") {
        "PT1570-H10-CT".to_string()
    } else if lc.contains("pt1570-h10-cu") {
        "PT1570-H10-CU".to_string()
    } else if lc.contains("pt1570-r10") {
        "PT1570-R10".to_string()
    } else if lc.contains("rtl9617c") || lc.contains("taurus") {
        "RTL9617C-Taurus".to_string()
    } else if ferro_ota::board::is_x86_64_sysroot(sysroot, &dt_entries, &compat) {
        if compat.is_empty() {
            compat = "x86,generic".to_string();
        }
        ferro_ota::board::read_dmi_model_string(sysroot)
            .unwrap_or_else(|| "Generic x86_64".to_string())
    } else {
        read_generic_model_label_in(sysroot).unwrap_or_else(|| {
            if compat.is_empty() {
                compat = "linux,generic".to_string();
                "Generic Linux".to_string()
            } else {
                compat.clone()
            }
        })
    };
    (compat, model)
}

fn read_generic_model_label_in(sysroot: Option<&Path>) -> Option<String> {
    for rel in ["/tmp/sysinfo/model", "/proc/device-tree/model"] {
        let p = crate::snapshot::resolve_in_sysroot(sysroot, rel);
        if let Ok(bytes) = fs::read(&p) {
            let s = String::from_utf8_lossy(&bytes)
                .trim_matches(|c: char| c == '\0' || c.is_whitespace())
                .to_string();
            if !s.is_empty() && !s.eq_ignore_ascii_case("unknown") {
                return Some(s);
            }
        }
    }
    let bj = crate::snapshot::resolve_in_sysroot(sysroot, "/etc/board.json");
    if let Ok(raw) = fs::read_to_string(&bj) {
        if let Ok(root) = JsonValue::parse(&raw) {
            if let Some(name) = root
                .get("model")
                .and_then(|v| v.get_str("name"))
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                return Some(name.to_string());
            }
        }
    }
    if let Some(dmi) = ferro_ota::board::read_dmi_model_string(sysroot) {
        return Some(dmi);
    }
    if let Ok(cpuinfo) = fs::read_to_string(crate::snapshot::resolve_in_sysroot(sysroot, "/proc/cpuinfo")) {
        for key in ["Model", "Hardware", "model name"] {
            for line in cpuinfo.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case(key) {
                        let val = v.trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
        }
    }
    None
}

pub(super) fn read_cpu_model_name_in(sysroot: Option<&Path>) -> Option<String> {
    let raw = fs::read_to_string(crate::snapshot::resolve_in_sysroot(sysroot, "/proc/cpuinfo")).ok()?;
    for key in ["model name", "Model", "Processor", "Hardware", "cpu model"] {
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case(key) {
                    let s = v.trim();
                    if !s.is_empty() {
                        return Some(s.to_string());
                    }
                }
            }
        }
    }
    None
}

fn read_u64_trimmed_in(sysroot: Option<&Path>, rel: &str) -> u64 {
    fs::read_to_string(crate::snapshot::resolve_in_sysroot(sysroot, rel))
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
}

fn read_proc_cpuinfo_mhz_in(sysroot: Option<&Path>) -> Vec<u64> {
    let Ok(raw) = fs::read_to_string(crate::snapshot::resolve_in_sysroot(sysroot, "/proc/cpuinfo")) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("cpu MHz") {
                if let Ok(mhz) = v.trim().parse::<f64>() {
                    if mhz.is_finite() && mhz > 0.0 {
                        out.push((mhz * 1000.0).round() as u64);
                    }
                }
            }
        }
    }
    out
}

pub(super) struct CpuFreqTelemetry {
    pub cur_khz: u64,
    pub min_khz: u64,
    pub max_khz: u64,
    pub per_core_khz: Vec<u64>,
    pub governor: String,
    pub model_name: String,
}

pub(super) fn read_cpu_freq_telemetry_in(
    sysroot: Option<&Path>,
    core_count: usize,
    shm_cur_khz: u64,
    shm_max_khz: u64,
    shm_gov: &str,
) -> CpuFreqTelemetry {
    let proc_khz = read_proc_cpuinfo_mhz_in(sysroot);
    let read_core_cur = |idx: usize| -> u64 {
        for leaf in ["scaling_cur_freq", "cpuinfo_cur_freq"] {
            let v = read_u64_trimmed_in(
                sysroot,
                &format!("/sys/devices/system/cpu/cpu{idx}/cpufreq/{leaf}"),
            );
            if v > 0 {
                return v;
            }
        }
        proc_khz.get(idx).copied().unwrap_or(0)
    };

    let mut cur0 = read_core_cur(0);
    if cur0 == 0 {
        for rel in [
            "/sys/devices/system/cpu/cpufreq/policy0/scaling_cur_freq",
            "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_cur_freq",
        ] {
            let v = read_u64_trimmed_in(sysroot, rel);
            if v > 0 {
                cur0 = v;
                break;
            }
        }
    }
    if cur0 == 0 {
        cur0 = proc_khz.first().copied().unwrap_or(shm_cur_khz);
    }

    let mut min_khz = 0u64;
    for rel in [
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_min_freq",
        "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_min_freq",
        "/sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq",
        "/sys/devices/system/cpu/cpufreq/policy0/cpuinfo_min_freq",
    ] {
        let v = read_u64_trimmed_in(sysroot, rel);
        if v > 0 {
            min_khz = v;
            break;
        }
    }

    let mut max_khz = 0u64;
    let policy_root = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/devices/system/cpu/cpufreq");
    if let Ok(rd) = fs::read_dir(&policy_root) {
        for ent in rd.flatten() {
            for leaf in ["cpuinfo_max_freq", "scaling_max_freq"] {
                if let Ok(raw) = fs::read_to_string(ent.path().join(leaf)) {
                    if let Ok(khz) = raw.trim().parse::<u64>() {
                        max_khz = max_khz.max(khz);
                    }
                }
            }
        }
    }
    if max_khz == 0 {
        for idx in 0..core_count.max(1) {
            for leaf in ["cpuinfo_max_freq", "scaling_max_freq"] {
                let khz = read_u64_trimmed_in(
                    sysroot,
                    &format!("/sys/devices/system/cpu/cpu{idx}/cpufreq/{leaf}"),
                );
                max_khz = max_khz.max(khz);
            }
        }
    }
    if max_khz == 0 {
        max_khz = proc_khz.iter().copied().max().unwrap_or(0).max(shm_max_khz);
    }

    let mut per_core_khz = Vec::with_capacity(core_count);
    for idx in 0..core_count {
        let c = read_core_cur(idx);
        per_core_khz.push(if c > 0 { c } else { cur0 });
    }

    let governor = [
        "/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
        "/sys/devices/system/cpu/cpufreq/policy0/scaling_governor",
    ]
    .into_iter()
    .find_map(|rel| {
        fs::read_to_string(crate::snapshot::resolve_in_sysroot(sysroot, rel))
            .ok()
            .and_then(|s| s.lines().next().map(|l| l.trim().to_string()))
            .filter(|s| !s.is_empty())
    })
    .unwrap_or_else(|| shm_gov.to_string());

    let model_name = read_cpu_model_name_in(sysroot).unwrap_or_default();
    CpuFreqTelemetry {
        cur_khz: cur0,
        min_khz,
        max_khz,
        per_core_khz,
        governor,
        model_name,
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ThermalSensorReading {
    pub id: String,
    pub kind: String,
    pub label: String,
    pub temp_c: f64,
    pub precision: u8,
    pub warn_c: f64,
    pub crit_c: f64,
    pub source: String,
}

fn round_temp_c(mdeg: i64, precision: u8) -> f64 {
    if precision >= 2 {
        let hundredths = if mdeg >= 0 { (mdeg + 5) / 10 } else { (mdeg - 5) / 10 };
        hundredths as f64 / 100.0
    } else {
        let tenths = if mdeg >= 0 { (mdeg + 50) / 100 } else { (mdeg - 50) / 100 };
        tenths as f64 / 10.0
    }
}

pub(crate) fn collect_thermal_sensors_in(
    sysroot: Option<&Path>,
    shm_soc_c: Option<f64>,
    shm_wifi5_c: Option<f64>,
    shm_wifi24_c: Option<f64>,
    shm_optical_c: Option<f64>,
) -> Vec<ThermalSensorReading> {
    collect_thermal_sensors_with(
        sysroot,
        shm_soc_c,
        shm_wifi5_c,
        shm_wifi24_c,
        shm_optical_c,
        |p| fs::read_to_string(p),
    )
}

fn collect_thermal_sensors_with<F>(
    sysroot: Option<&Path>,
    shm_soc_c: Option<f64>,
    shm_wifi5_c: Option<f64>,
    shm_wifi24_c: Option<f64>,
    shm_optical_c: Option<f64>,
    mut read_str: F,
) -> Vec<ThermalSensorReading>
where
    F: FnMut(&Path) -> std::io::Result<String>,
{
    let mut out: Vec<ThermalSensorReading> = Vec::new();
    let mut has_cpu = false;
    let mut wifi_count = 0u32;

    if let Some(t) = shm_soc_c {
        has_cpu = true;
        out.push(ThermalSensorReading {
            id: "soc".to_string(),
            kind: "soc".to_string(),
            label: "SoC".to_string(),
            temp_c: t,
            precision: 1,
            warn_c: 75.0,
            crit_c: 90.0,
            source: "shm".to_string(),
        });
    }
    if let Some(t) = shm_wifi5_c {
        wifi_count += 1;
        out.push(ThermalSensorReading {
            id: "wifi5".to_string(),
            kind: "wifi".to_string(),
            label: "5G".to_string(),
            temp_c: t,
            precision: 1,
            warn_c: 80.0,
            crit_c: 95.0,
            source: "shm".to_string(),
        });
    }
    if let Some(t) = shm_wifi24_c {
        wifi_count += 1;
        out.push(ThermalSensorReading {
            id: "wifi24".to_string(),
            kind: "wifi".to_string(),
            label: "2.4G".to_string(),
            temp_c: t,
            precision: 1,
            warn_c: 80.0,
            crit_c: 95.0,
            source: "shm".to_string(),
        });
    }
    if let Some(t) = shm_optical_c {
        out.push(ThermalSensorReading {
            id: "optical".to_string(),
            kind: "optical".to_string(),
            label: "光模块".to_string(),
            temp_c: t,
            precision: 2,
            warn_c: 65.0,
            crit_c: 75.0,
            source: "ddm".to_string(),
        });
    }

    enum HwmonTarget {
        Cpu,
        Nvme,
        Wifi {
            id: String,
            fixed_label: Option<&'static str>,
        },
        Optical,
    }

    let hwmon_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/hwmon");
    if let Ok(rd) = fs::read_dir(&hwmon_dir) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let dir_name = ent.file_name().to_string_lossy().to_string();
            let drv_name = read_str(&p.join("name"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if drv_name.is_empty() {
                continue;
            }

            // Classify by static driver name & check SHM deduplication BEFORE reading `temp1_input`
            // so already-populated SHM sensors (and unrecognized hwmon drivers like `zx279133_pvt`)
            // never trigger synchronous MT7993 MCU thermal queries or redundant PVT conversions.
            let target = if matches!(
                drv_name.as_str(),
                "k10temp" | "coretemp" | "zenpower" | "x86_pkg_temp" | "acpitz"
            ) {
                if has_cpu {
                    continue;
                }
                HwmonTarget::Cpu
            } else if drv_name == "nvme" {
                HwmonTarget::Nvme
            } else if drv_name.starts_with("mt7996")
                || drv_name.starts_with("mt7915")
                || drv_name.starts_with("ath12k")
                || drv_name.starts_with("ath11k")
                || drv_name.starts_with("iwlwifi")
            {
                let (id, fixed_label) = if drv_name == "mt7996_phy0.0" {
                    ("wifi24".to_string(), Some("2.4G"))
                } else if drv_name == "mt7996_phy0.1" {
                    ("wifi5".to_string(), Some("5G"))
                } else if wifi_count == 0 {
                    ("wifi0".to_string(), None)
                } else {
                    (format!("wifi{wifi_count}"), None)
                };
                if out.iter().any(|s| s.id == id) {
                    continue;
                }
                HwmonTarget::Wifi { id, fixed_label }
            } else if drv_name.starts_with("sfp") {
                if out.iter().any(|s| s.kind == "optical") {
                    continue;
                }
                HwmonTarget::Optical
            } else {
                continue;
            };

            let Ok(temp_raw) = read_str(&p.join("temp1_input")) else {
                continue;
            };
            let Ok(mdeg) = temp_raw.trim().parse::<i64>() else {
                continue;
            };
            if mdeg <= -100_000 || mdeg >= 200_000 {
                continue;
            }
            let crit_c = read_str(&p.join("temp1_crit"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|&v| v > 20_000 && v < 150_000)
                .map(|v| round_temp_c(v, 1));
            let need_label = matches!(
                target,
                HwmonTarget::Cpu
                    | HwmonTarget::Nvme
                    | HwmonTarget::Wifi {
                        fixed_label: None,
                        ..
                    }
            );
            let label_hint = if need_label {
                read_str(&p.join("temp1_label"))
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            } else {
                None
            };

            match target {
                HwmonTarget::Cpu => {
                    has_cpu = true;
                    out.push(ThermalSensorReading {
                        id: format!("hwmon_{drv_name}"),
                        kind: "soc".to_string(),
                        label: label_hint.unwrap_or_else(|| "CPU".to_string()),
                        temp_c: round_temp_c(mdeg, 1),
                        precision: 1,
                        warn_c: 75.0,
                        crit_c: crit_c.unwrap_or(95.0),
                        source: format!("hwmon:{dir_name}/{drv_name}"),
                    });
                }
                HwmonTarget::Nvme => {
                    let idx = out.iter().filter(|s| s.kind == "nvme").count();
                    out.push(ThermalSensorReading {
                        id: if idx == 0 {
                            "nvme".to_string()
                        } else {
                            format!("nvme{idx}")
                        },
                        kind: "nvme".to_string(),
                        label: label_hint.unwrap_or_else(|| "NVMe".to_string()),
                        temp_c: round_temp_c(mdeg, 1),
                        precision: 1,
                        warn_c: 70.0,
                        crit_c: crit_c.unwrap_or(82.0),
                        source: format!("hwmon:{dir_name}/{drv_name}"),
                    });
                }
                HwmonTarget::Wifi { id, fixed_label } => {
                    let lbl = match fixed_label {
                        Some(s) => s.to_string(),
                        None if wifi_count == 0 => {
                            label_hint.unwrap_or_else(|| "Wi-Fi".to_string())
                        }
                        None => label_hint.unwrap_or_else(|| format!("Wi-Fi{}", wifi_count + 1)),
                    };
                    wifi_count += 1;
                    out.push(ThermalSensorReading {
                        id,
                        kind: "wifi".to_string(),
                        label: lbl,
                        temp_c: round_temp_c(mdeg, 1),
                        precision: 1,
                        warn_c: 80.0,
                        crit_c: crit_c.unwrap_or(95.0),
                        source: format!("hwmon:{dir_name}/{drv_name}"),
                    });
                }
                HwmonTarget::Optical => {
                    out.push(ThermalSensorReading {
                        id: "optical".to_string(),
                        kind: "optical".to_string(),
                        label: "光模块".to_string(),
                        temp_c: round_temp_c(mdeg, 2),
                        precision: 2,
                        warn_c: 65.0,
                        crit_c: crit_c.unwrap_or(75.0),
                        source: format!("hwmon:{dir_name}/{drv_name}"),
                    });
                }
            }
        }
    }

    let thermal_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/thermal");
    if let Ok(rd) = fs::read_dir(&thermal_dir) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            if out.len() >= 8 {
                break;
            }
            let ns = ent.file_name().to_string_lossy().to_string();
            if !ns.starts_with("thermal_zone") {
                continue;
            }
            // Read static `type` first so CPU thermal zones are skipped without touching `temp`
            // whenever `has_cpu` is already satisfied by SHM or hwmon.
            let ztype = read_str(&ent.path().join("type"))
                .ok()
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| ns.clone());
            let lc = ztype.to_ascii_lowercase();
            let is_cpu_zone = lc.contains("soc")
                || lc.contains("cpu")
                || lc.contains("pkg")
                || lc.contains("bigcore")
                || lc == ns;
            let want_cpu = is_cpu_zone && !has_cpu;
            let want_nvme = !want_cpu && lc.contains("nvme") && !out.iter().any(|s| s.kind == "nvme");
            if !want_cpu && !want_nvme {
                continue;
            }
            let Ok(mdeg) = read_str(&ent.path().join("temp"))
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .ok_or(())
            else {
                continue;
            };
            if mdeg <= -100_000 || mdeg >= 200_000 {
                continue;
            }
            if want_cpu {
                has_cpu = true;
                out.push(ThermalSensorReading {
                    id: "soc".to_string(),
                    kind: "soc".to_string(),
                    label: "CPU".to_string(),
                    temp_c: round_temp_c(mdeg, 1),
                    precision: 1,
                    warn_c: 75.0,
                    crit_c: 95.0,
                    source: format!("thermal:{ns}/{ztype}"),
                });
            } else {
                out.push(ThermalSensorReading {
                    id: "nvme".to_string(),
                    kind: "nvme".to_string(),
                    label: "NVMe".to_string(),
                    temp_c: round_temp_c(mdeg, 1),
                    precision: 1,
                    warn_c: 70.0,
                    crit_c: 82.0,
                    source: format!("thermal:{ns}/{ztype}"),
                });
            }
        }
    }
    if out.is_empty() {
        if let Some(t) = read_soc_temp_c_in(sysroot) {
            out.push(ThermalSensorReading {
                id: "soc".to_string(),
                kind: "soc".to_string(),
                label: "SoC".to_string(),
                temp_c: t,
                precision: 1,
                warn_c: 75.0,
                crit_c: 95.0,
                source: "sysfs".to_string(),
            });
        }
    }
    out
}

pub(super) fn read_device_compat_and_model() -> (String, String) {
    read_device_compat_and_model_in(None)
}

/// Read SoC temperature in millidegrees Celsius across Rockchip (`soc-thermal`,
/// `bigcore0-thermal`, `littlecore-thermal`, `cpu-thermal`), generic `thermal_zone0`,
/// or x86 hwmon (`coretemp`/`k10temp`).
pub(crate) fn read_soc_temp_millic_in(sysroot: Option<&Path>) -> Option<i64> {
    let thermal_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/thermal");
    if let Ok(rd) = fs::read_dir(&thermal_dir) {
        let mut fallback: Option<i64> = None;
        let mut best_prio = 0u8;
        let mut best_temp: Option<i64> = None;
        for ent in rd.flatten() {
            let name = ent.file_name();
            let Some(ns) = name.to_str() else {
                continue;
            };
            if !ns.starts_with("thermal_zone") {
                continue;
            }
            let p = ent.path();
            let Ok(raw_t) = fs::read_to_string(p.join("temp")) else {
                continue;
            };
            let Ok(mdeg) = raw_t.trim().parse::<i64>() else {
                continue;
            };
            if mdeg <= -100_000 || mdeg >= 200_000 {
                continue;
            }
            if ns == "thermal_zone0" && fallback.is_none() {
                fallback = Some(mdeg);
            }
            let ztype = fs::read_to_string(p.join("type"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            let prio = if ztype.contains("soc-thermal") || ztype == "cpu-thermal" {
                4
            } else if ztype.contains("bigcore0") || ztype.contains("package") {
                3
            } else if ztype.contains("littlecore") || ztype.contains("cpu") {
                2
            } else {
                1
            };
            if prio > best_prio || (prio == best_prio && best_temp.is_none()) {
                best_prio = prio;
                best_temp = Some(mdeg);
            }
        }
        if let Some(t) = best_temp {
            return Some(t);
        }
        if let Some(t) = fallback {
            return Some(t);
        }
    }
    if let Ok(raw) = fs::read_to_string(crate::snapshot::resolve_in_sysroot(
        sysroot,
        "/sys/class/thermal/thermal_zone0/temp",
    )) {
        if let Ok(mdeg) = raw.trim().parse::<i64>() {
            if mdeg > -100_000 && mdeg < 200_000 {
                return Some(mdeg);
            }
        }
    }
    let hwmon_dir = crate::snapshot::resolve_in_sysroot(sysroot, "/sys/class/hwmon");
    if let Ok(rd) = fs::read_dir(&hwmon_dir) {
        let mut entries: Vec<_> = rd.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let name = fs::read_to_string(ent.path().join("name"))
                .ok()
                .map(|s| s.trim().to_ascii_lowercase())
                .unwrap_or_default();
            if matches!(
                name.as_str(),
                "coretemp" | "k10temp" | "zenpower" | "acpitz" | "x86_pkg_temp"
            ) {
                if let Ok(raw) = fs::read_to_string(ent.path().join("temp1_input")) {
                    if let Ok(mdeg) = raw.trim().parse::<i64>() {
                        if mdeg > -100_000 && mdeg < 200_000 {
                            return Some(mdeg);
                        }
                    }
                }
            }
        }
    }
    None
}

/// Read SoC / CPU package temperature in °C from thermal zones or x86 hwmon (`coretemp`/`k10temp`).
pub(crate) fn read_soc_temp_c_in(sysroot: Option<&Path>) -> Option<f64> {
    let mdeg = read_soc_temp_millic_in(sysroot)?;
    let tenths = if mdeg >= 0 {
        (mdeg + 50) / 100
    } else {
        (mdeg - 50) / 100
    };
    Some(tenths as f64 / 10.0)
}

pub(super) fn read_os_desc_in(sysroot: Option<&Path>) -> String {
    let rel_path = crate::snapshot::resolve_in_sysroot(sysroot, "/etc/openwrt_release");
    if let Ok(text) = fs::read_to_string(&rel_path) {
        for raw in text.lines() {
            let line = raw.trim();
            if let Some(val) = line.strip_prefix("DISTRIB_DESCRIPTION=") {
                let cleaned = val.trim().trim_matches(|c| c == '\'' || c == '"');
                if !cleaned.is_empty() {
                    return cleaned.to_string();
                }
            }
        }
    }
    for ver_path in ["/etc/zwrt_version", "/rom/etc/zwrt_version"] {
        let p = crate::snapshot::resolve_in_sysroot(sysroot, ver_path);
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Some(ver) = raw.lines().next().map(str::trim).filter(|s| !s.is_empty()) {
                return if ver.starts_with("FerroOS") {
                    ver.to_string()
                } else {
                    format!("FerroOS {ver}")
                };
            }
        }
    }
    "FerroOS".to_string()
}

pub(super) fn read_os_desc() -> String {
    read_os_desc_in(None)
}

/// Query available bytes on the filesystem containing `path` via Linux `statvfs` (zero fork).
#[cfg(target_os = "linux")]
pub fn fs_avail_bytes(path: &Path) -> Option<u64> {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};
    use std::os::unix::ffi::OsStrExt;

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    let cpath = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
    if unsafe { statvfs(cpath.as_ptr(), &mut sv) } != 0 || sv.f_blocks == 0 {
        return None;
    }
    let bsize = if sv.f_frsize != 0 {
        sv.f_frsize as u64
    } else {
        sv.f_bsize as u64
    };
    Some(sv.f_bavail.saturating_mul(bsize))
}

#[cfg(not(target_os = "linux"))]
pub fn fs_avail_bytes(_path: &Path) -> Option<u64> {
    None
}

#[cfg(target_os = "linux")]
pub(super) fn read_overlay_kb() -> (u64, u64) {
    use std::ffi::CString;
    use std::os::raw::{c_char, c_int, c_ulong};

    #[allow(dead_code)]
    #[repr(C)]
    struct LinuxStatvfs {
        f_bsize: c_ulong,
        f_frsize: c_ulong,
        f_blocks: u64,
        f_bfree: u64,
        f_bavail: u64,
        f_files: u64,
        f_ffree: u64,
        f_favail: u64,
        f_fsid: c_ulong,
        f_flag: c_ulong,
        f_namemax: c_ulong,
        __reserved: [c_int; 10],
    }
    extern "C" {
        fn statvfs(path: *const c_char, buf: *mut LinuxStatvfs) -> c_int;
    }

    for path in ["/overlay", "/"] {
        let Ok(cpath) = CString::new(path) else {
            continue;
        };
        let mut sv: LinuxStatvfs = unsafe { std::mem::zeroed() };
        if unsafe { statvfs(cpath.as_ptr(), &mut sv) } == 0 && sv.f_blocks > 0 {
            let bsize = if sv.f_frsize != 0 {
                sv.f_frsize as u64
            } else {
                sv.f_bsize as u64
            };
            if bsize >= 1024 && bsize % 1024 == 0 {
                let kpb = bsize / 1024;
                return (
                    sv.f_bavail.saturating_mul(kpb),
                    sv.f_blocks.saturating_mul(kpb),
                );
            }
            return (
                sv.f_bavail.saturating_mul(bsize) / 1024,
                sv.f_blocks.saturating_mul(bsize) / 1024,
            );
        }
    }
    (0, 0)
}

#[cfg(not(target_os = "linux"))]
pub(super) fn read_overlay_kb() -> (u64, u64) {
    (0, 0)
}

#[derive(Clone, Copy, Default)]
struct CpuTicks {
    user: u64,
    nice: u64,
    system: u64,
    idle: u64,
    iowait: u64,
    irq: u64,
    softirq: u64,
    steal: u64,
    valid: bool,
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub(super) struct CpuPct {
    pub(super) cpu0_pct: u32,
    pub(super) cpu1_pct: u32,
    pub(super) core_count: u32,
    pub(super) per_core_pct: Vec<u32>,
    pub(super) total_pct: u32,
    pub(super) sirq_pct: u32,
    pub(super) irq_pct: u32,
    pub(super) usr_pct: u32,
    pub(super) sys_pct: u32,
}

fn parse_cpu_ticks(rest: &str) -> Option<CpuTicks> {
    let mut it = rest
        .split_ascii_whitespace()
        .filter_map(|t| t.parse::<u64>().ok());
    let user = it.next()?;
    let nice = it.next()?;
    let system = it.next()?;
    let idle = it.next()?;
    let iowait = it.next().unwrap_or(0);
    let irq = it.next().unwrap_or(0);
    let softirq = it.next().unwrap_or(0);
    let steal = it.next().unwrap_or(0);
    Some(CpuTicks {
        user,
        nice,
        system,
        idle,
        iowait,
        irq,
        softirq,
        steal,
        valid: true,
    })
}

fn calc_busy_pct(prev: &CpuTicks, cur: &CpuTicks) -> u32 {
    if !prev.valid || !cur.valid {
        return 0;
    }
    let d_usr = cur.user.saturating_sub(prev.user) + cur.nice.saturating_sub(prev.nice);
    let d_sys = cur.system.saturating_sub(prev.system) + cur.steal.saturating_sub(prev.steal);
    let d_idle = cur.idle.saturating_sub(prev.idle) + cur.iowait.saturating_sub(prev.iowait);
    let d_irq = cur.irq.saturating_sub(prev.irq);
    let d_sirq = cur.softirq.saturating_sub(prev.softirq);
    let d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
    pct_u64(d_tot.saturating_sub(d_idle), d_tot)
}

#[derive(Default)]
struct CpuSampleState {
    prev_all: CpuTicks,
    prev_cores: Vec<CpuTicks>,
    prev_ms: u64,
    last_pct: CpuPct,
    have_pct: bool,
}

impl CpuSampleState {
    fn update_from_stat(&mut self, stat_text: &str, now_ms: u64) -> CpuPct {
        if self.prev_all.valid && self.have_pct && now_ms.saturating_sub(self.prev_ms) < 250 {
            return self.last_pct.clone();
        }
        let mut cur_all = CpuTicks::default();
        let mut cur_cores: Vec<CpuTicks> = Vec::new();
        for line in stat_text.lines() {
            if let Some(r) = line.strip_prefix("cpu ") {
                if let Some(t) = parse_cpu_ticks(r) {
                    cur_all = t;
                }
            } else if let Some(after_cpu) = line.strip_prefix("cpu") {
                let mut parts = after_cpu.splitn(2, char::is_whitespace);
                let idx_s = parts.next().unwrap_or("");
                let rest = parts.next().unwrap_or("");
                if !idx_s.is_empty() && idx_s.bytes().all(|b| b.is_ascii_digit()) {
                    if let (Ok(idx), Some(t)) = (idx_s.parse::<usize>(), parse_cpu_ticks(rest)) {
                        if idx < 128 {
                            if cur_cores.len() <= idx {
                                cur_cores.resize(idx + 1, CpuTicks::default());
                            }
                            cur_cores[idx] = t;
                        }
                    }
                }
            } else if !line.starts_with("cpu") {
                break;
            }
        }
        if !cur_all.valid {
            return if self.have_pct {
                self.last_pct.clone()
            } else {
                CpuPct::default()
            };
        }
        if !self.prev_all.valid {
            self.prev_all = cur_all;
            self.prev_cores = cur_cores;
            self.prev_ms = now_ms;
            return CpuPct {
                core_count: self.prev_cores.len() as u32,
                per_core_pct: vec![0; self.prev_cores.len()],
                ..CpuPct::default()
            };
        }
        let d_usr = cur_all.user.saturating_sub(self.prev_all.user)
            + cur_all.nice.saturating_sub(self.prev_all.nice);
        let d_sys = cur_all.system.saturating_sub(self.prev_all.system)
            + cur_all.steal.saturating_sub(self.prev_all.steal);
        let d_idle = cur_all.idle.saturating_sub(self.prev_all.idle)
            + cur_all.iowait.saturating_sub(self.prev_all.iowait);
        let d_irq = cur_all.irq.saturating_sub(self.prev_all.irq);
        let d_sirq = cur_all.softirq.saturating_sub(self.prev_all.softirq);
        let d_tot = d_usr + d_sys + d_idle + d_irq + d_sirq;
        if d_tot > 0 {
            let mut per_core_pct = Vec::with_capacity(cur_cores.len());
            for (idx, cur) in cur_cores.iter().enumerate() {
                let prev = self.prev_cores.get(idx).copied().unwrap_or_default();
                per_core_pct.push(calc_busy_pct(&prev, cur));
            }
            let cpu0_pct = per_core_pct.first().copied().unwrap_or(0);
            let cpu1_pct = per_core_pct.get(1).copied().unwrap_or(0);
            let core_count = cur_cores.len() as u32;
            self.last_pct = CpuPct {
                total_pct: pct_u64(d_tot.saturating_sub(d_idle), d_tot),
                usr_pct: pct_u64(d_usr, d_tot),
                sys_pct: pct_u64(d_sys, d_tot),
                irq_pct: pct_u64(d_irq, d_tot),
                sirq_pct: pct_u64(d_sirq, d_tot),
                cpu0_pct,
                cpu1_pct,
                core_count,
                per_core_pct,
            };
            self.have_pct = true;
            self.prev_all = cur_all;
            self.prev_cores = cur_cores;
            self.prev_ms = now_ms;
        }
        if self.have_pct {
            self.last_pct.clone()
        } else {
            CpuPct {
                core_count: self.prev_cores.len() as u32,
                per_core_pct: vec![0; self.prev_cores.len()],
                ..CpuPct::default()
            }
        }
    }
}

pub(super) fn sample_cpu_pct(now_ms: u64) -> CpuPct {
    static STATE: OnceLock<Mutex<CpuSampleState>> = OnceLock::new();
    let mtx = STATE.get_or_init(|| Mutex::new(CpuSampleState::default()));
    let mut g = mtx.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(text) = fs::read_to_string("/proc/stat") else {
        return if g.have_pct {
            g.last_pct.clone()
        } else {
            CpuPct::default()
        };
    };
    g.update_from_stat(&text, now_ms)
}

pub(super) fn parse_zram_mm_stat(line: &str) -> Option<(u64, u64, u64, u64, u64)> {
    let mut vals = [0u64; 5];
    let mut it = line.split_ascii_whitespace();
    for slot in &mut vals {
        *slot = it.next()?.parse::<u64>().ok()?;
    }
    let original = vals[0];
    let compressed = vals[1];
    let physical = vals[2];
    let peak = vals[4];
    let saved = original.saturating_sub(physical);
    Some((original, compressed, physical, peak, saved))
}

// Active pages and cached pages can overlap. Do not infer Active from the
// other counters; collect it during the existing meminfo pass.
fn active_kb(line: &str) -> Option<u32> {
    line.strip_prefix("Active:")?.split_ascii_whitespace().next()?.parse().ok()
}

pub(super) fn read_memory_info(snap: Option<&PonShmSnapshot>) -> (u32, u32, u32, u32, u32, u32, u32, u32, u32, u32, Option<u32>) {
    let mut active = None;
    let (mut total, mut free, mut avail, mut buffers, mut cached, mut slab) = (0u32, 0u32, 0u32, 0u32, 0u32, 0u32);
    let mut got_avail = false;
    if let Ok(text) = fs::read_to_string("/proc/meminfo") {
        for line in text.lines() {
            let parse_first = |rest: &str| -> u32 {
                rest.split_ascii_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(0)
            };
            if let Some(r) = line.strip_prefix("MemTotal:") {
                total = parse_first(r);
            } else if let Some(r) = line.strip_prefix("MemFree:") {
                free = parse_first(r);
            } else if let Some(r) = line.strip_prefix("MemAvailable:") {
                avail = parse_first(r);
                got_avail = true;
            } else if let Some(r) = line.strip_prefix("Buffers:") {
                buffers = parse_first(r);
            } else if let Some(r) = line.strip_prefix("Cached:") {
                cached = parse_first(r);
            } else if let Some(r) = line.strip_prefix("Slab:") {
                slab = parse_first(r);
            } else if let Some(kb) = active_kb(line) {
                active = Some(kb);
            }
        }
    }
    let used = if total == 0 {
        if let Some(s) = snap {
            total = s.sys_mem_total_kb;
            avail = s.sys_mem_avail_kb;
            s.sys_mem_used_kb
        } else {
            0
        }
    } else {
        if !got_avail {
            let est = free as u64 + buffers as u64 + cached as u64;
            avail = est.min(total as u64) as u32;
        }
        total.saturating_sub(avail)
    };
    let used_pct = pct_u64(used as u64, total as u64);

    let (mut ztot, mut zused) = (0u32, 0u32);
    if let Ok(swaps) = fs::read_to_string("/proc/swaps") {
        for line in swaps.lines() {
            if line.contains("zram") {
                let toks: Vec<&str> = line.split_ascii_whitespace().collect();
                if toks.len() >= 4 {
                    ztot = ztot.saturating_add(toks[2].parse::<u32>().unwrap_or(0));
                    zused = zused.saturating_add(toks[3].parse::<u32>().unwrap_or(0));
                }
            }
        }
    } else if let Some(s) = snap {
        ztot = s.sys_zram_total_kb;
        zused = s.sys_zram_used_kb;
    }

    (total, avail, used, free, buffers, cached, slab, used_pct, ztot, zused, active)
}

fn unescape_mount_path(src: &str) -> String {
    let b = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && (b'0'..=b'3').contains(&b[i + 1])
            && (b'0'..=b'7').contains(&b[i + 2])
            && (b'0'..=b'7').contains(&b[i + 3])
        {
            let ch = ((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0');
            out.push(ch as char);
            i += 4;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

pub(super) fn read_usb_mount() -> (bool, String, String) {
    let Ok(text) = fs::read_to_string("/proc/mounts") else {
        return (false, String::new(), String::new());
    };
    let mut best_prio = -1i32;
    let mut best = (false, String::new(), String::new());
    for line in text.lines() {
        let mut it = line.split_ascii_whitespace();
        let (Some(src), Some(mp_raw)) = (it.next(), it.next()) else {
            continue;
        };
        if !src.starts_with("/dev/sd")
            && !src.starts_with("/dev/nvme")
            && !src.starts_with("/dev/mmcblk")
        {
            continue;
        }
        let mp = unescape_mount_path(mp_raw);
        if src.starts_with("/dev/mmcblk") && !mp.starts_with("/mnt/") {
            continue;
        }
        let prio = if mp.starts_with("/mnt/") {
            2
        } else if mp != "/" && mp != "/overlay" {
            1
        } else {
            0
        };
        if prio > best_prio {
            best_prio = prio;
            best = (true, src[5..].to_string(), mp);
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_kernel_active_counter_is_a_total() {
        assert_eq!(active_kb("Active:         64008 kB"), Some(64008));
        assert_eq!(active_kb("Active: 0 kB"), Some(0));
        assert_eq!(active_kb("Active(file): 123 kB"), None);
        assert_eq!(active_kb("Inactive: 123 kB"), None);
        assert_eq!(active_kb("Active: unknown"), None);
    }

    #[test]
    fn home_cpu_delta_zram_and_balanced_json_extractor() {
        let mut st = CpuSampleState::default();
        let s1 = "cpu  100 0 50 850 0 0 0 0\ncpu0 50 0 25 425 0 0 0 0\ncpu1 50 0 25 425 0 0 0 0\n";
        let s2 = "cpu  120 0 60 910 0 5 5 0\ncpu0 65 0 30 450 0 5 0 0\ncpu1 55 0 30 460 0 0 5 0\n";
        assert_eq!(st.update_from_stat(s1, 1000).total_pct, 0);
        let p = st.update_from_stat(s2, 2000);
        // total delta = 20 + 10 + 60 + 5 + 5 = 100 -> busy 40%, usr 20%, sys 10%, irq 5%, sirq 5%
        assert_eq!(p.total_pct, 40);
        assert_eq!(p.usr_pct, 20);
        assert_eq!(p.sys_pct, 10);
        assert_eq!(p.irq_pct, 5);
        assert_eq!(p.sirq_pct, 5);
        assert_eq!(p.core_count, 2);
        assert_eq!(p.per_core_pct[0], p.cpu0_pct);
        assert_eq!(p.per_core_pct[1], p.cpu1_pct);

        // Quad-core ZX279132 (cpu0..cpu3) sampling
        let mut st4 = CpuSampleState::default();
        let q1 = "cpu  400 0 0 1600 0 0 0 0\n\
                  cpu0 100 0 0 400 0 0 0 0\n\
                  cpu1 100 0 0 400 0 0 0 0\n\
                  cpu2 100 0 0 400 0 0 0 0\n\
                  cpu3 100 0 0 400 0 0 0 0\n";
        let q2 = "cpu  500 0 0 1900 0 0 0 0\n\
                  cpu0 110 0 0 490 0 0 0 0\n\
                  cpu1 120 0 0 480 0 0 0 0\n\
                  cpu2 130 0 0 470 0 0 0 0\n\
                  cpu3 140 0 0 460 0 0 0 0\n";
        assert_eq!(st4.update_from_stat(q1, 1000).core_count, 4);
        let p4 = st4.update_from_stat(q2, 2000);
        assert_eq!(p4.core_count, 4);
        assert_eq!(p4.per_core_pct[..4], [10, 20, 30, 40]);

        assert_eq!(
            parse_zram_mm_stat("8192000 2048000 4194304 0 5000000 0 0"),
            Some((8192000, 2048000, 4194304, 5000000, 3997696))
        );

        let stats = r#"{"schema":1,"sample_mono_ms":5000,"conntrack":{"total":10,"hw":4,"sw":3,"normal":3,"complete":true},"rtt_ms":6.4,"apps":{"available":true,"apps":[{"name":"抖音"}]}}"#;
        assert_eq!(extract_json_value_raw(stats, "schema"), Some("1"));
        assert_eq!(extract_json_value_raw(stats, "rtt_ms"), Some("6.4"));
        assert_eq!(
            extract_json_value_raw(stats, "apps"),
            Some(r#"{"available":true,"apps":[{"name":"抖音"}]}"#)
        );
    }

    #[test]
    fn quad_core_mt7988a_cpu_delta_tracks_all_four_cores() {
        let mut st = CpuSampleState::default();
        let s1 = "\
cpu  400 0 200 3400 0 0 0 0
cpu0 100 0 50 850 0 0 0 0
cpu1 100 0 50 850 0 0 0 0
cpu2 100 0 50 850 0 0 0 0
cpu3 100 0 50 850 0 0 0 0
";
        let s2 = "\
cpu  500 0 260 3640 0 0 0 0
cpu0 110 0 60 930 0 0 0 0
cpu1 120 0 60 920 0 0 0 0
cpu2 130 0 70 900 0 0 0 0
cpu3 140 0 70 890 0 0 0 0
";
        let first = st.update_from_stat(s1, 1000);
        assert_eq!(first.core_count, 4);
        assert_eq!(first.per_core_pct, vec![0, 0, 0, 0]);
        let p = st.update_from_stat(s2, 2000);
        assert_eq!(p.core_count, 4);
        assert_eq!(p.per_core_pct, vec![20, 30, 50, 60]);
        assert_eq!(p.cpu0_pct, 20);
        assert_eq!(p.cpu1_pct, 30);
        assert_eq!(p.total_pct, 40);
    }

    #[test]
    fn x86_64_ncore_cpu_delta_coretemp_hwmon_and_dmi_model() {
        let mut st = CpuSampleState::default();
        let s1 = "\
cpu  400 0 200 3400 0 0 0 0
cpu0 100 0 50 850 0 0 0 0
cpu1 100 0 50 850 0 0 0 0
cpu2 100 0 50 850 0 0 0 0
cpu3 100 0 50 850 0 0 0 0
";
        let s2 = "\
cpu  500 0 250 3650 0 0 0 0
cpu0 150 0 50 900 0 0 0 0
cpu1 120 0 60 920 0 0 0 0
cpu2 110 0 70 920 0 0 0 0
cpu3 120 0 70 910 0 0 0 0
";
        assert_eq!(st.update_from_stat(s1, 1000).total_pct, 0);
        let p = st.update_from_stat(s2, 2000);
        assert_eq!(p.per_core_pct.len(), 4);
        assert_eq!(p.per_core_pct[0], 50);
        assert_eq!(p.per_core_pct[1], 30);
        assert_eq!(p.per_core_pct[2], 30);
        assert_eq!(p.per_core_pct[3], 40);
        assert_eq!(p.cpu0_pct, 50);
        assert_eq!(p.cpu1_pct, 30);

        let dir = std::env::temp_dir().join(format!("ferro_sys_x86_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/hwmon/hwmon0")).unwrap();
        fs::write(dir.join("sys/class/hwmon/hwmon0/name"), "coretemp\n").unwrap();
        fs::write(dir.join("sys/class/hwmon/hwmon0/temp1_input"), "46500\n").unwrap();
        fs::create_dir_all(dir.join("sys/devices/virtual/dmi/id")).unwrap();
        fs::write(dir.join("sys/devices/virtual/dmi/id/sys_vendor"), "Intel Corporation\n").unwrap();
        fs::write(dir.join("sys/devices/virtual/dmi/id/product_name"), "N100 Mini PC\n").unwrap();

        assert_eq!(read_soc_temp_c_in(Some(&dir)), Some(46.5));
        let (compat, model) = read_device_compat_and_model_in(Some(&dir));
        assert_eq!(compat, "x86,generic");
        assert_eq!(model, "Intel Corporation N100 Mini PC");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn taurus_four_core_cpu_delta_tracks_all_four_a55_cores() {
        let mut st = CpuSampleState::default();
        let s1 = "\
cpu  400 0 200 3400 0 0 0 0
cpu0 100 0 50 850 0 0 0 0
cpu1 100 0 50 850 0 0 0 0
cpu2 100 0 50 850 0 0 0 0
cpu3 100 0 50 850 0 0 0 0
";
        let s2 = "\
cpu  500 0 250 3650 0 0 0 0
cpu0 140 0 60 890 0 0 0 0
cpu1 120 0 60 910 0 0 0 0
cpu2 110 0 60 920 0 0 0 0
cpu3 130 0 70 930 0 0 0 0
";
        let _ = st.update_from_stat(s1, 1000);
        let p = st.update_from_stat(s2, 2000);
        assert_eq!(p.core_count, 4);
        assert_eq!(p.cpu0_pct, p.per_core_pct[0]);
        assert_eq!(p.cpu1_pct, p.per_core_pct[1]);
        assert!(p.per_core_pct[0] > p.per_core_pct[2]);
        assert!(p.per_core_pct[3] > 0);
        assert_eq!(p.total_pct, 38); // 150 / 400 = 37.5 -> rounded 38%
    }

    #[test]
    fn rk3588s_8core_cpu_delta_and_rockchip_thermal_zones() {
        let mut st = CpuSampleState::default();
        let mut s1 = String::from("cpu  800 0 400 6800 0 0 0 0\n");
        let mut s2 = String::from("cpu  960 0 480 7360 0 0 0 0\n");
        for i in 0..8 {
            s1.push_str(&format!("cpu{i} 100 0 50 850 0 0 0 0\n"));
            s2.push_str(&format!("cpu{i} 120 0 60 920 0 0 0 0\n"));
        }
        let first = st.update_from_stat(&s1, 1000);
        assert_eq!(first.core_count, 8);
        let p = st.update_from_stat(&s2, 2000);
        assert_eq!(p.core_count, 8);
        assert_eq!(p.per_core_pct.len(), 8);
        assert!(p.per_core_pct.iter().all(|&c| c == 30));
        assert_eq!(p.total_pct, 30);

        let dir = std::env::temp_dir().join(format!("ferro_sys_rk_therm_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sys/class/thermal/thermal_zone0")).unwrap();
        fs::create_dir_all(dir.join("sys/class/thermal/thermal_zone1")).unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone0/type"), "gpu-thermal\n").unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone0/temp"), "36000\n").unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone1/type"), "soc-thermal\n").unwrap();
        fs::write(dir.join("sys/class/thermal/thermal_zone1/temp"), "45700\n").unwrap();
        assert_eq!(read_soc_temp_millic_in(Some(&dir)), Some(45_700));
        assert_eq!(read_soc_temp_c_in(Some(&dir)), Some(45.7));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn os_desc_prefers_openwrt_release_then_zwrt_version_then_generic_ferroos() {
        let dir = std::env::temp_dir().join(format!("ferro_sys_os_desc_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("etc")).unwrap();

        // 1. Neither file present -> generic "FerroOS" (no hardcoded stale version)
        assert_eq!(read_os_desc_in(Some(&dir)), "FerroOS");

        // 2. /etc/zwrt_version fallback
        fs::write(dir.join("etc/zwrt_version"), "6.2.4\n").unwrap();
        assert_eq!(read_os_desc_in(Some(&dir)), "FerroOS 6.2.4");

        // 3. /etc/openwrt_release DISTRIB_DESCRIPTION takes precedence
        fs::write(
            dir.join("etc/openwrt_release"),
            "DISTRIB_ID='FerroOS'\nDISTRIB_DESCRIPTION='FerroOS 6.2.4-r1'\n",
        )
        .unwrap();
        assert_eq!(read_os_desc_in(Some(&dir)), "FerroOS 6.2.4-r1");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn thermal_sensors_skip_redundant_hwmon_mcu_and_zone_reads_when_shm_populated() {
        use std::cell::RefCell;

        let dir = std::env::temp_dir().join(format!(
            "ferro_sys_thermal_dedup_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);

        let write_hwmon = |idx: u32, name: &str, temp: &str| {
            let d = dir.join(format!("sys/class/hwmon/hwmon{idx}"));
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("name"), format!("{name}\n")).unwrap();
            fs::write(d.join("temp1_input"), format!("{temp}\n")).unwrap();
        };
        write_hwmon(0, "zx279133_pvt", "51000");
        write_hwmon(1, "mt7996_phy0.0", "47000");
        write_hwmon(2, "mt7996_phy0.1", "63000");
        write_hwmon(3, "sfp_ddm", "42500");
        write_hwmon(4, "coretemp", "55000");

        let tz0 = dir.join("sys/class/thermal/thermal_zone0");
        fs::create_dir_all(&tz0).unwrap();
        fs::write(tz0.join("type"), "soc-thermal\n").unwrap();
        fs::write(tz0.join("temp"), "51200\n").unwrap();

        // 1. Full SHM hit: ZERO reads of temp1_input / temp1_crit / temp1_label / thermal_zone0/temp
        let reads_full = RefCell::new(Vec::<String>::new());
        let res_full = collect_thermal_sensors_with(
            Some(&dir),
            Some(52.3),
            Some(61.5),
            Some(46.8),
            Some(41.25),
            |p| {
                reads_full
                    .borrow_mut()
                    .push(p.to_string_lossy().to_string());
                fs::read_to_string(p)
            },
        );
        assert_eq!(res_full.len(), 4);
        assert_eq!(res_full[0].id, "soc");
        assert_eq!(res_full[1].id, "wifi5");
        assert_eq!(res_full[2].id, "wifi24");
        assert_eq!(res_full[3].id, "optical");
        for path in reads_full.borrow().iter() {
            assert!(
                !path.ends_with("/temp1_input")
                    && !path.ends_with("/temp1_crit")
                    && !path.ends_with("/temp1_label")
                    && !path.ends_with("/temp"),
                "SHM-populated collect_thermal_sensors must NOT touch hardware temp sysfs: {path}"
            );
        }

        // 2. Partial SHM hit (soc + wifi5 present, wifi24 + optical missing):
        //    only reads mt7996_phy0.0 & sfp_ddm temp1_input; still skips phy0.1, pvt, coretemp, thermal_zone0/temp
        let reads_partial = RefCell::new(Vec::<String>::new());
        let res_partial = collect_thermal_sensors_with(
            Some(&dir),
            Some(52.3),
            Some(61.5),
            None,
            None,
            |p| {
                reads_partial
                    .borrow_mut()
                    .push(p.to_string_lossy().to_string());
                fs::read_to_string(p)
            },
        );
        assert_eq!(res_partial.len(), 4);
        assert!(res_partial.iter().any(|s| s.id == "wifi24" && s.source.contains("mt7996_phy0.0")));
        assert!(res_partial.iter().any(|s| s.id == "optical" && s.source.contains("sfp_ddm")));
        let rp = reads_partial.borrow();
        assert!(rp.iter().any(|p| p.ends_with("hwmon1/temp1_input")));
        assert!(rp.iter().any(|p| p.ends_with("hwmon3/temp1_input")));
        assert!(!rp.iter().any(|p| p.ends_with("hwmon0/temp1_input")));
        assert!(!rp.iter().any(|p| p.ends_with("hwmon2/temp1_input")));
        assert!(!rp.iter().any(|p| p.ends_with("hwmon4/temp1_input")));
        assert!(!rp.iter().any(|p| p.ends_with("thermal_zone0/temp")));

        // 3. No SHM (generic/non-ZTE fallback): populates wifi24, wifi5, optical, cpu from hwmon
        //    (and skips unrecognized zx279133_pvt & redundant thermal_zone0/temp once coretemp sets has_cpu)
        let reads_fallback = RefCell::new(Vec::<String>::new());
        let res_fallback = collect_thermal_sensors_with(
            Some(&dir),
            None,
            None,
            None,
            None,
            |p| {
                reads_fallback
                    .borrow_mut()
                    .push(p.to_string_lossy().to_string());
                fs::read_to_string(p)
            },
        );
        assert_eq!(res_fallback.len(), 4);
        assert!(res_fallback.iter().any(|s| s.id == "wifi24" && (s.temp_c - 47.0).abs() < 0.01));
        assert!(res_fallback.iter().any(|s| s.id == "wifi5" && (s.temp_c - 63.0).abs() < 0.01));
        assert!(res_fallback.iter().any(|s| s.id == "optical" && (s.temp_c - 42.5).abs() < 0.01));
        assert!(res_fallback.iter().any(|s| s.id == "hwmon_coretemp" && (s.temp_c - 55.0).abs() < 0.01));
        assert!(!reads_fallback.borrow().iter().any(|p| p.ends_with("hwmon0/temp1_input")));
        assert!(!reads_fallback.borrow().iter().any(|p| p.ends_with("thermal_zone0/temp")));

        // 4. Without coretemp hwmon and with no SHM: falls back cleanly to thermal_zone0/temp
        fs::remove_dir_all(dir.join("sys/class/hwmon/hwmon4")).unwrap();
        let res_tz = collect_thermal_sensors_in(Some(&dir), None, None, None, None);
        assert!(res_tz
            .iter()
            .any(|s| s.id == "soc" && s.source == "thermal:thermal_zone0/soc-thermal" && (s.temp_c - 51.2).abs() < 0.01));

        let _ = fs::remove_dir_all(&dir);
    }
}
