// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust boot-time Cortex-A53 64 KiB contpte mTHP activation & ZX279132-only
//! CPUFreq governor + 4-core SMP IRQ affinity tuning (`ferro-ops boot-tune`).
//!
//! Replaces `/etc/init.d/zx279132-cpufreq` shell/awk logic while preserving strict
//! silicon boundaries:
//! - Enables 64 KiB contpte mTHP (`enabled=madvise`, `defrag=madvise`,
//!   `hugepages-64kB/enabled=always`, `hugepages-2048kB/enabled=never`) and restores
//!   `vm.min_free_kbytes` (12288 KiB default / `90-g100s-zram.conf`) to counter
//!   `khugepaged` 2 MiB inflation on every Cortex-A53 boot.
//! - Strictly gates `schedutil` promotion and 4-core SMP IRQ pinning on exact
//!   `zte,zx279132` DT compatible so fixed-rail dual-core ZX279133 boards stay
//!   untouched at their `1200 MHz` ceiling (`MAX_SAFE_FREQ_KHZ = 1_200_000`).

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use ferro_common::uci::UciPackage;

use crate::resolve_root;

pub const DEFAULT_MIN_FREE_KBYTES: u32 = 12_288;
pub const DT_COMPATIBLE_PATH: &str = "/proc/device-tree/compatible";
pub const THP_SYSFS_DIR: &str = "/sys/kernel/mm/transparent_hugepage";
pub const VM_MIN_FREE_KBYTES_PATH: &str = "/proc/sys/vm/min_free_kbytes";
pub const ZRAM_SYSCTL_CONF_PATH: &str = "/etc/sysctl.d/90-g100s-zram.conf";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BootTuneReport {
    pub mthp_writes: u32,
    pub min_free_kbytes_written: Option<u32>,
    pub is_zx279132: bool,
    pub governors_promoted: u32,
    pub irqs_pinned: u32,
}

/// Check exact NUL-delimited `zte,zx279132` entry in `<root>/proc/device-tree/compatible`.
///
/// Fails closed (`false`) if missing or on dual-core `zte,zx279133` hardware so ZX279133
/// fixed-rail 1200 MHz CPUFreq policy and dual-core GICv3 IRQs are never touched.
pub fn is_zx279132_soc(root: &Path) -> bool {
    let Ok(raw) = fs::read(resolve_root(root, DT_COMPATIBLE_PATH)) else {
        return false;
    };
    raw.split(|&b| b == 0).any(|entry| entry == b"zte,zx279132")
}

/// Parse `vm.min_free_kbytes = <N>` from sysctl config text.
pub fn parse_min_free_kbytes_conf(text: &str) -> Option<u32> {
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        if lhs.trim() != "vm.min_free_kbytes" {
            continue;
        }
        let val = rhs.split('#').next().unwrap_or("").trim();
        if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) {
            if let Ok(n) = val.parse::<u32>() {
                if n > 0 {
                    return Some(n);
                }
            }
        }
    }
    None
}

/// Count `^processor\s*:` entries in `/proc/cpuinfo`.
pub fn count_cpuinfo_processors(cpuinfo: &str) -> usize {
    cpuinfo
        .lines()
        .filter(|line| {
            line.strip_prefix("processor")
                .is_some_and(|rest| rest.trim_start().starts_with(':'))
        })
        .count()
}

fn extract_interrupt_desc(line: &str) -> Option<(u32, &str)> {
    let (lhs, rhs) = line.split_once(':')?;
    let irq_str = lhs.trim();
    if irq_str.is_empty() || !irq_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let irq = irq_str.parse::<u32>().ok()?;
    let bytes = rhs.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let start = i;
        while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if !bytes[start..i].iter().all(|b| b.is_ascii_digit()) {
            return Some((irq, rhs[start..].trim_end()));
        }
    }
    None
}

fn desc_ends_with_mt7915e_master(desc: &str) -> bool {
    desc == "mt7915e"
        || desc
            .strip_suffix("mt7915e")
            .is_some_and(|prefix| prefix.ends_with(|c: char| c.is_ascii_whitespace()))
}

/// Plan single-bit ARM64 GICv3 IRQ affinity masks for 4-core ZX279132 hardware:
/// - CPU1 (`0x2`): dual USB 3.0 xHCI (`15008000.usb`, `15010000.usb3`, `xhci-hcd`)
/// - CPU2 (`0x4`): Band 0 Wi-Fi master HIF (`mt7915e`) + WOE0 (`zx-woe0`)
/// - CPU3 (`0x8`): Band 1 5 GHz slave HIF (`mt7915e-hif`/`mt7915e_hif`) + WOE1 (`zx-woe1`)
pub fn plan_zx279132_4core_irqs(interrupts_text: &str) -> Vec<(u32, u8)> {
    let mut plan = Vec::new();
    for line in interrupts_text.lines() {
        let Some((irq, desc)) = extract_interrupt_desc(line) else {
            continue;
        };
        let mask = if desc.contains("15008000.usb")
            || desc.contains("15010000.usb3")
            || desc.contains("xhci-hcd")
        {
            Some(2u8)
        } else if desc.contains("mt7915e-hif")
            || desc.contains("mt7915e_hif")
            || desc.contains("zx-woe1")
        {
            Some(8u8)
        } else if desc_ends_with_mt7915e_master(desc) || desc.contains("zx-woe0") {
            Some(4u8)
        } else {
            None
        };
        if let Some(m) = mask {
            plan.push((irq, m));
        }
    }
    plan
}

fn has_explicit_uci_cpufreq_governor(root: &Path) -> bool {
    let Ok(pkg) = UciPackage::load(root, "cpufreq") else {
        return false;
    };
    let gov = pkg
        .get("@cpufreq[0]", "governor")
        .or_else(|| pkg.get("cpufreq", "governor0"))
        .map(str::trim)
        .unwrap_or("");
    !gov.is_empty()
}

fn resolve_mthp_paths(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let is_live_root = root.as_os_str().is_empty() || root == Path::new("/");
    let env_or = |var: &str, default_abs: &str| -> PathBuf {
        if is_live_root {
            if let Ok(v) = env::var(var) {
                if !v.is_empty() {
                    return PathBuf::from(v);
                }
            }
        }
        resolve_root(root, default_abs)
    };
    (
        env_or("THP_SYSFS_ROOT", THP_SYSFS_DIR),
        env_or("VM_MIN_FREE_KBYTES_PATH", VM_MIN_FREE_KBYTES_PATH),
        env_or("ZRAM_SYSCTL_CONF", ZRAM_SYSCTL_CONF_PATH),
    )
}

fn apply_mthp_tuning(root: &Path, report: &mut BootTuneReport) {
    let (thp_root, min_free_path, zram_sysctl) = resolve_mthp_paths(root);

    let knobs = [
        ("enabled", "madvise\n"),
        ("defrag", "madvise\n"),
        ("hugepages-64kB/enabled", "always\n"),
        ("hugepages-2048kB/enabled", "never\n"),
    ];
    for (rel, val) in knobs {
        let p = thp_root.join(rel);
        if p.exists() && fs::write(&p, val).is_ok() {
            report.mthp_writes += 1;
        }
    }

    // Writing THP `enabled` triggers khugepaged's set_recommended_min_free_kbytes(),
    // inflating vm.min_free_kbytes (12288 -> 18160) as if 2 MiB THP were active.
    // Restore the configured value (default 12288 KiB) for 64 KiB contpte mTHP.
    if min_free_path.exists() {
        let target = fs::read_to_string(&zram_sysctl)
            .ok()
            .and_then(|txt| parse_min_free_kbytes_conf(&txt))
            .unwrap_or(DEFAULT_MIN_FREE_KBYTES);
        if fs::write(&min_free_path, format!("{target}\n")).is_ok() {
            report.min_free_kbytes_written = Some(target);
        }
    }
}

fn apply_zx279132_tuning(root: &Path, report: &mut BootTuneReport) {
    if !is_zx279132_soc(root) {
        return;
    }
    report.is_zx279132 = true;

    if !has_explicit_uci_cpufreq_governor(root) {
        let cpufreq_base = resolve_root(root, "/sys/devices/system/cpu/cpufreq");
        if let Ok(rd) = fs::read_dir(&cpufreq_base) {
            let mut policies: Vec<PathBuf> = rd
                .flatten()
                .filter_map(|e| {
                    let name = e.file_name();
                    let s = name.to_string_lossy();
                    let rest = s.strip_prefix("policy")?;
                    if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) && e.path().is_dir() {
                        Some(e.path())
                    } else {
                        None
                    }
                })
                .collect();
            policies.sort();
            for pol in policies {
                let gov_path = pol.join("scaling_governor");
                let avail_path = pol.join("scaling_available_governors");
                let Ok(gov) = fs::read_to_string(&gov_path) else {
                    continue;
                };
                let Ok(avail) = fs::read_to_string(&avail_path) else {
                    continue;
                };
                if gov.trim() == "userspace"
                    && avail.split_ascii_whitespace().any(|g| g == "schedutil")
                    && fs::write(&gov_path, "schedutil").is_ok()
                {
                    report.governors_promoted += 1;
                }
            }
        }
    }

    let cpuinfo = fs::read_to_string(resolve_root(root, "/proc/cpuinfo")).unwrap_or_default();
    let ncpu = count_cpuinfo_processors(&cpuinfo);
    let cpu3 = resolve_root(root, "/sys/devices/system/cpu/cpu3");
    if ncpu >= 4 && cpu3.is_dir() {
        if let Ok(interrupts) = fs::read_to_string(resolve_root(root, "/proc/interrupts")) {
            let irq_root = resolve_root(root, "/proc/irq");
            for (irq, mask) in plan_zx279132_4core_irqs(&interrupts) {
                let aff = irq_root.join(irq.to_string()).join("smp_affinity");
                if aff.exists() && fs::write(&aff, format!("{mask:x}")).is_ok() {
                    report.irqs_pinned += 1;
                }
            }
        }
    }
}

/// Apply all boot-time mTHP and ZX279132-gated SMP/CPUFreq tuning under `root`.
pub fn apply_boot_tune(root: &Path) -> BootTuneReport {
    let mut report = BootTuneReport::default();
    apply_mthp_tuning(root, &mut report);
    apply_zx279132_tuning(root, &mut report);
    report
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a
            .strip_prefix("--sysfs-root=")
            .or_else(|| a.strip_prefix("--root="))
        {
            root = PathBuf::from(v);
            i += 1;
        } else {
            match a {
                "--sysfs-root" | "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops boot-tune: {a} requires a path");
                        return 2;
                    };
                    root = PathBuf::from(v);
                    i += 2;
                }
                "-h" | "--help" => {
                    println!("Usage: ferro-ops boot-tune [--sysfs-root <dir>]");
                    return 0;
                }
                other => {
                    eprintln!("ferro-ops boot-tune: unknown argument '{other}'");
                    return 2;
                }
            }
        }
    }

    let _ = apply_boot_tune(&root);
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpufreq::MAX_SAFE_FREQ_KHZ;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_root(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!(
            "ferro-ops-boot-tune-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn setup_mthp(root: &Path) {
        let thp = resolve_root(root, THP_SYSFS_DIR);
        fs::create_dir_all(thp.join("hugepages-64kB")).unwrap();
        fs::create_dir_all(thp.join("hugepages-2048kB")).unwrap();
        fs::write(thp.join("enabled"), "always\n").unwrap();
        fs::write(thp.join("defrag"), "always\n").unwrap();
        fs::write(thp.join("hugepages-64kB/enabled"), "inherit\n").unwrap();
        fs::write(thp.join("hugepages-2048kB/enabled"), "always\n").unwrap();

        let min_free = resolve_root(root, VM_MIN_FREE_KBYTES_PATH);
        fs::create_dir_all(min_free.parent().unwrap()).unwrap();
        fs::write(&min_free, "18160\n").unwrap();

        let zram = resolve_root(root, ZRAM_SYSCTL_CONF_PATH);
        fs::create_dir_all(zram.parent().unwrap()).unwrap();
        fs::write(&zram, "# zram\nvm.swappiness=100\nvm.min_free_kbytes=12288\n").unwrap();
    }

    #[test]
    fn zx279133_enables_64k_mthp_restores_min_free_and_preserves_1200mhz_fixed_rail() {
        let root = temp_root("zx279133");
        setup_mthp(&root);

        // Dual-core ZX279133 G100S-17N3 device tree
        let dt = resolve_root(&root, DT_COMPATIBLE_PATH);
        fs::create_dir_all(dt.parent().unwrap()).unwrap();
        fs::write(&dt, b"zte,g100s-17n3\0zte,zx279133\0").unwrap();

        // Fixed-rail 1200 MHz policy0 + fake userspace governor (must NOT be touched on ZX279133!)
        let pol0 = resolve_root(&root, "/sys/devices/system/cpu/cpufreq/policy0");
        fs::create_dir_all(&pol0).unwrap();
        fs::write(pol0.join("scaling_governor"), "userspace\n").unwrap();
        fs::write(
            pol0.join("scaling_available_governors"),
            "userspace performance schedutil\n",
        )
        .unwrap();
        fs::write(
            pol0.join("scaling_max_freq"),
            format!("{MAX_SAFE_FREQ_KHZ}\n"),
        )
        .unwrap();

        // Even if interrupts contain xhci-hcd/zx-woe0, ZX279133 must NOT touch them here.
        let intr = resolve_root(&root, "/proc/interrupts");
        fs::create_dir_all(intr.parent().unwrap()).unwrap();
        fs::write(&intr, " 44: 10 0 GICv3 76 Level zx-woe0-rx\n").unwrap();
        let aff44 = resolve_root(&root, "/proc/irq/44/smp_affinity");
        fs::create_dir_all(aff44.parent().unwrap()).unwrap();
        fs::write(&aff44, "2\n").unwrap();

        assert_eq!(
            run_cli(&[
                "--sysfs-root".into(),
                root.to_string_lossy().into_owned(),
            ]),
            0
        );

        let thp = resolve_root(&root, THP_SYSFS_DIR);
        assert_eq!(fs::read_to_string(thp.join("enabled")).unwrap().trim(), "madvise");
        assert_eq!(fs::read_to_string(thp.join("defrag")).unwrap().trim(), "madvise");
        assert_eq!(
            fs::read_to_string(thp.join("hugepages-64kB/enabled"))
                .unwrap()
                .trim(),
            "always"
        );
        assert_eq!(
            fs::read_to_string(thp.join("hugepages-2048kB/enabled"))
                .unwrap()
                .trim(),
            "never"
        );
        assert_eq!(
            fs::read_to_string(resolve_root(&root, VM_MIN_FREE_KBYTES_PATH))
                .unwrap()
                .trim(),
            "12288"
        );

        // ZX279133 isolation & 1200 MHz fixed-rail invariant strictly preserved!
        assert!(!is_zx279132_soc(&root));
        assert_eq!(
            fs::read_to_string(pol0.join("scaling_governor"))
                .unwrap()
                .trim(),
            "userspace"
        );
        assert_eq!(
            fs::read_to_string(pol0.join("scaling_max_freq"))
                .unwrap()
                .trim(),
            "1200000"
        );
        assert_eq!(fs::read_to_string(&aff44).unwrap().trim(), "2");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn zx279132_promotes_schedutil_and_pins_4core_single_bit_gicv3_irqs() {
        let root = temp_root("zx279132");
        setup_mthp(&root);

        let dt = resolve_root(&root, DT_COMPATIBLE_PATH);
        fs::create_dir_all(dt.parent().unwrap()).unwrap();
        fs::write(&dt, b"zte,zx279132-board\0zte,zx279132\0").unwrap();

        let pol0 = resolve_root(&root, "/sys/devices/system/cpu/cpufreq/policy0");
        fs::create_dir_all(&pol0).unwrap();
        fs::write(pol0.join("scaling_governor"), "userspace\n").unwrap();
        fs::write(
            pol0.join("scaling_available_governors"),
            "conservative userspace performance schedutil\n",
        )
        .unwrap();

        fs::create_dir_all(resolve_root(&root, "/sys/devices/system/cpu/cpu3")).unwrap();
        fs::write(
            resolve_root(&root, "/proc/cpuinfo"),
            "processor\t: 0\nprocessor\t: 1\nprocessor\t: 2\nprocessor\t: 3\n",
        )
        .unwrap();
        fs::write(
            resolve_root(&root, "/proc/interrupts"),
            "\
 20: 10 0 0 0 GICv3 50 Level 19000000.ethernet\n\
 30: 0 5 0 0 GICv3 60 Level 15008000.usb\n\
 31: 0 5 0 0 GICv3 61 Level xhci-hcd:usb1\n\
 40: 0 0 100 0 GICv3 70 Level mt7915e\n\
 41: 0 0 100 0 GICv3 71 Level zx-woe0-rx\n\
 42: 0 0 0 200 GICv3 72 Level mt7915e-hif\n\
 43: 0 0 0 200 GICv3 73 Level zx-woe1-rx\n",
        )
        .unwrap();
        for irq in [20, 30, 31, 40, 41, 42, 43] {
            let aff = resolve_root(&root, &format!("/proc/irq/{irq}/smp_affinity"));
            fs::create_dir_all(aff.parent().unwrap()).unwrap();
            fs::write(&aff, "f\n").unwrap();
        }

        let rep = apply_boot_tune(&root);
        assert!(rep.is_zx279132);
        assert_eq!(rep.mthp_writes, 4);
        assert_eq!(rep.min_free_kbytes_written, Some(12_288));
        assert_eq!(rep.governors_promoted, 1);
        assert_eq!(rep.irqs_pinned, 6);

        assert_eq!(
            fs::read_to_string(pol0.join("scaling_governor"))
                .unwrap()
                .trim(),
            "schedutil"
        );
        assert_eq!(
            fs::read_to_string(resolve_root(&root, "/proc/irq/20/smp_affinity"))
                .unwrap()
                .trim(),
            "f"
        );
        for (irq, expected) in [
            (30, "2"),
            (31, "2"),
            (40, "4"),
            (41, "4"),
            (42, "8"),
            (43, "8"),
        ] {
            let got = fs::read_to_string(resolve_root(&root, &format!("/proc/irq/{irq}/smp_affinity")))
                .unwrap();
            assert_eq!(got.trim(), expected, "irq {irq}");
            let bits = u32::from_str_radix(got.trim(), 16).unwrap();
            assert_eq!(bits.count_ones(), 1, "GICv3 mask must be single-bit");
        }

        // Explicit UCI cpufreq governor prevents overriding userspace -> schedutil
        fs::write(pol0.join("scaling_governor"), "userspace\n").unwrap();
        let uci_dir = resolve_root(&root, "/etc/config");
        fs::create_dir_all(&uci_dir).unwrap();
        fs::write(
            uci_dir.join("cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n",
        )
        .unwrap();
        let rep2 = apply_boot_tune(&root);
        assert_eq!(rep2.governors_promoted, 0);
        assert_eq!(
            fs::read_to_string(pol0.join("scaling_governor"))
                .unwrap()
                .trim(),
            "userspace"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_sysfs_is_nonfatal_and_min_free_falls_back_to_12288() {
        let root = temp_root("missing");
        let rep_empty = apply_boot_tune(&root);
        assert_eq!(rep_empty, BootTuneReport::default());

        // Without 90-g100s-zram.conf, existing min_free_kbytes still restores 12288.
        let min_free = resolve_root(&root, VM_MIN_FREE_KBYTES_PATH);
        fs::create_dir_all(min_free.parent().unwrap()).unwrap();
        fs::write(&min_free, "18160\n").unwrap();
        let rep = apply_boot_tune(&root);
        assert_eq!(rep.min_free_kbytes_written, Some(12_288));
        assert_eq!(fs::read_to_string(&min_free).unwrap().trim(), "12288");

        let _ = fs::remove_dir_all(&root);
    }
}
