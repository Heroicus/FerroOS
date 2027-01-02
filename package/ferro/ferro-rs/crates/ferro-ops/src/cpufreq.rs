// SPDX-License-Identifier: GPL-2.0-only
//! Pure-Rust G100 fixed-rail 1200 MHz capped CPUFreq applicator (`cpufreq-apply`).
//!
//! Reads native UCI `/etc/config/cpufreq` (`config cpufreq` OR `config settings`),
//! enforces the 1200000 kHz rail ceiling, validates against `scaling_available_frequencies`
//! and thermal cooling states `1..=5` (including `2:1000000`), and always writes
//! `scaling_governor` even when thermally capped.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use ferro_common::locks::{self, FERRO_CPUFREQ_LOCK};
use ferro_common::uci::UciPackage;

use crate::resolve_root;

pub const MAX_SAFE_FREQ_KHZ: u64 = 1_200_000;
pub const SCHEDUTIL_UP_RATE_LIMIT_US: u32 = 2_000;
pub const SCHEDUTIL_DOWN_RATE_LIMIT_US: u32 = 200_000;
pub const SCHEDUTIL_RATE_LIMIT_US: u32 = 25_000;

/// DTS `zx279133-zte-g100-thermal.dtsi` cooling state ceilings for `cpufreq-cpu0` (`max_state == 5`).
pub fn thermal_state_ceiling_khz(state: u32) -> Option<u64> {
    match state {
        1 => Some(1_100_000),
        2 => Some(1_000_000),
        3 => Some(900_000),
        4 => Some(688_128),
        5 => Some(500_000),
        _ => None,
    }
}

#[derive(Debug, Clone, Default)]
pub struct CpufreqConfig {
    pub governor: String,
    pub speed: Option<u64>,
    pub minfreq: Option<u64>,
    pub maxfreq: Option<u64>,
}

/// Injectable sysfs backend for offline thermal-clamping fault-injection tests.
pub trait CpufreqSysfs {
    fn list_policies(&self, root: &Path) -> io::Result<Vec<PathBuf>>;
    fn read_to_string(&self, path: &Path) -> io::Result<String>;
    fn write_line(&self, path: &Path, val: &str) -> io::Result<()>;
    fn list_cooling_devices(&self, root: &Path) -> io::Result<Vec<PathBuf>>;
}

#[derive(Debug, Default, Clone, Copy)]
pub struct RealCpufreqSysfs;

impl CpufreqSysfs for RealCpufreqSysfs {
    fn list_policies(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
        let base = resolve_root(root, "/sys/devices/system/cpu/cpufreq");
        let mut out = Vec::new();
        for entry in fs::read_dir(&base)? {
            let entry = entry?;
            let name = entry.file_name();
            let s = name.to_string_lossy();
            if let Some(rest) = s.strip_prefix("policy") {
                if !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()) {
                    let p = entry.path();
                    if p.is_dir() {
                        out.push(p);
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }

    fn read_to_string(&self, path: &Path) -> io::Result<String> {
        fs::read_to_string(path)
    }

    fn write_line(&self, path: &Path, val: &str) -> io::Result<()> {
        fs::write(path, format!("{val}\n"))
    }

    fn list_cooling_devices(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
        let base = resolve_root(root, "/sys/class/thermal");
        let Ok(rd) = fs::read_dir(&base) else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name();
            if name.to_string_lossy().starts_with("cooling_device") {
                out.push(entry.path());
            }
        }
        out.sort();
        Ok(out)
    }
}

fn parse_opt_u64(val: Option<&str>, field: &str) -> Result<Option<u64>, String> {
    let Some(s) = val.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid numeric {field}: '{s}'"));
    }
    s.parse::<u64>()
        .map(Some)
        .map_err(|e| format!("invalid numeric {field} '{s}': {e}"))
}

pub fn load_cpufreq_config(root: &Path) -> Result<CpufreqConfig, String> {
    let pkg = UciPackage::load(root, "cpufreq")
        .map_err(|e| format!("failed loading /etc/config/cpufreq: {e}"))?;
    let mut sections = pkg.sections_of_type("cpufreq");
    if sections.is_empty() {
        sections = pkg.sections_of_type("settings");
    }
    if sections.is_empty() {
        return Err("no 'config cpufreq' or 'config settings' section found".into());
    }
    let mut cfg = CpufreqConfig::default();
    for sec in sections {
        if let Some(g) = sec.get("governor") {
            cfg.governor = g.trim().to_string();
        }
        if let Some(v) = parse_opt_u64(sec.get("speed"), "speed")? {
            cfg.speed = Some(v);
        }
        if let Some(v) = parse_opt_u64(sec.get("minfreq"), "minfreq")? {
            cfg.minfreq = Some(v);
        }
        if let Some(v) = parse_opt_u64(sec.get("maxfreq"), "maxfreq")? {
            cfg.maxfreq = Some(v);
        }
    }
    Ok(cfg)
}

fn matches_thermal_ceiling(root: &Path, sysfs: &dyn CpufreqSysfs, actual: u64) -> bool {
    for cdev in sysfs.list_cooling_devices(root).unwrap_or_default() {
        let Ok(ctype) = sysfs.read_to_string(&cdev.join("type")) else {
            continue;
        };
        if ctype.trim() != "cpufreq-cpu0" {
            continue;
        }
        let Ok(max_st) = sysfs.read_to_string(&cdev.join("max_state")) else {
            continue;
        };
        if max_st.trim() != "5" {
            continue;
        }
        let Ok(cur_st) = sysfs.read_to_string(&cdev.join("cur_state")) else {
            continue;
        };
        if let Ok(state) = cur_st.trim().parse::<u32>() {
            if thermal_state_ceiling_khz(state) == Some(actual) {
                return true;
            }
        }
    }
    false
}

fn verify_freq_readback(
    root: &Path,
    sysfs: &dyn CpufreqSysfs,
    policy: &Path,
    freq_path: &Path,
    expected: u64,
) -> Result<(), String> {
    let is_policy0 = policy.file_name().and_then(|s| s.to_str()) == Some("policy0");
    let mut actual = 0u64;

    // Bounded 10 x 5ms retry waiting for Linux kernel `system_wq` asynchronous
    // `policy->update` work (`store_scaling_min_freq`) to commit (`L08`).
    for attempt in 0..=10 {
        let raw = sysfs
            .read_to_string(freq_path)
            .map_err(|e| format!("failed reading {}: {e}", freq_path.display()))?;
        actual = raw.trim().parse().map_err(|_| {
            format!(
                "non-numeric readback '{}' from {}",
                raw.trim(),
                freq_path.display()
            )
        })?;
        if actual == expected {
            return Ok(());
        }
        if is_policy0 && actual < expected && matches_thermal_ceiling(root, sysfs, actual) {
            return Ok(());
        }
        if attempt < 10 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    if !is_policy0 || actual >= expected {
        return Err(format!(
            "frequency readback mismatch on {}: expected {expected}, got {actual}",
            freq_path.display()
        ));
    }
    Err(format!(
        "frequency readback mismatch on {}: expected {expected}, got {actual} (no matching thermal ceiling)",
        freq_path.display()
    ))
}

fn apply_schedutil_rate_limits(sysfs: &dyn CpufreqSysfs, su_dir: &Path) {
    let up_path = su_dir.join("up_rate_limit_us");
    let down_path = su_dir.join("down_rate_limit_us");
    let has_up = up_path.exists();
    let has_down = down_path.exists();
    if has_up || has_down {
        if has_up {
            let _ = sysfs.write_line(&up_path, &SCHEDUTIL_UP_RATE_LIMIT_US.to_string());
        }
        if has_down {
            let _ = sysfs.write_line(&down_path, &SCHEDUTIL_DOWN_RATE_LIMIT_US.to_string());
        }
    } else {
        let rl_path = su_dir.join("rate_limit_us");
        if rl_path.exists() {
            let _ = sysfs.write_line(&rl_path, &SCHEDUTIL_RATE_LIMIT_US.to_string());
        }
    }
}

fn apply_policy(
    root: &Path,
    sysfs: &dyn CpufreqSysfs,
    policy: &Path,
    cfg: &CpufreqConfig,
) -> Result<(), String> {
    if cfg.governor.is_empty()
        || !cfg
            .governor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("invalid governor '{}'", cfg.governor));
    }

    let avail_gov_raw = sysfs
        .read_to_string(&policy.join("scaling_available_governors"))
        .map_err(|e| format!("failed reading scaling_available_governors: {e}"))?;
    if !avail_gov_raw
        .split_whitespace()
        .any(|g| g == cfg.governor)
    {
        return Err(format!(
            "governor '{}' not in available governors",
            cfg.governor
        ));
    }

    let avail_freqs_raw = sysfs
        .read_to_string(&policy.join("scaling_available_frequencies"))
        .map_err(|e| format!("failed reading scaling_available_frequencies: {e}"))?;
    let avail_freqs: Vec<u64> = avail_freqs_raw
        .split_whitespace()
        .filter_map(|t| t.parse::<u64>().ok())
        .collect();

    let min_path = policy.join("scaling_min_freq");
    let max_path = policy.join("scaling_max_freq");
    let gov_path = policy.join("scaling_governor");

    let cur_gov = sysfs
        .read_to_string(&gov_path)
        .map_err(|e| format!("failed reading scaling_governor: {e}"))?
        .trim()
        .to_string();
    let cur_min: u64 = sysfs
        .read_to_string(&min_path)
        .map_err(|e| format!("failed reading scaling_min_freq: {e}"))?
        .trim()
        .parse()
        .map_err(|_| "invalid scaling_min_freq value".to_string())?;
    let cur_max: u64 = sysfs
        .read_to_string(&max_path)
        .map_err(|e| format!("failed reading scaling_max_freq: {e}"))?
        .trim()
        .parse()
        .map_err(|_| "invalid scaling_max_freq value".to_string())?;

    let mut eff_min = cur_min;
    let mut eff_max = cur_max;

    if let Some(minf) = cfg.minfreq {
        if minf > MAX_SAFE_FREQ_KHZ {
            return Err(format!(
                "minfreq {minf} exceeds safe fixed-rail ceiling {MAX_SAFE_FREQ_KHZ} kHz"
            ));
        }
        if !avail_freqs.contains(&minf) {
            return Err(format!("minfreq {minf} not in scaling_available_frequencies"));
        }
        eff_min = minf;
    }
    if let Some(maxf) = cfg.maxfreq {
        if maxf > MAX_SAFE_FREQ_KHZ {
            return Err(format!(
                "maxfreq {maxf} exceeds safe fixed-rail ceiling {MAX_SAFE_FREQ_KHZ} kHz"
            ));
        }
        if !avail_freqs.contains(&maxf) {
            return Err(format!("maxfreq {maxf} not in scaling_available_frequencies"));
        }
        eff_max = maxf;
    }
    if eff_min > eff_max {
        return Err(format!("effective minfreq {eff_min} > maxfreq {eff_max}"));
    }

    let userspace_speed = if cfg.governor == "userspace" {
        cfg.speed.or(cfg.maxfreq)
    } else {
        None
    };
    if let Some(spd) = userspace_speed {
        if spd > MAX_SAFE_FREQ_KHZ {
            return Err(format!(
                "userspace speed {spd} exceeds safe fixed-rail ceiling {MAX_SAFE_FREQ_KHZ} kHz"
            ));
        }
        if spd < eff_min || spd > eff_max || !avail_freqs.contains(&spd) {
            return Err(format!(
                "userspace speed {spd} out of range [{eff_min}..={eff_max}] or unavailable"
            ));
        }
    }

    // Track sysfs mutations so any write/readback failure cleanly restores previous state
    // without ever exceeding MAX_SAFE_FREQ_KHZ.
    let safe_cur_min = cur_min.min(MAX_SAFE_FREQ_KHZ);
    let safe_cur_max = cur_max.min(MAX_SAFE_FREQ_KHZ);
    let mut min_modified = false;
    let mut max_modified = false;

    let rollback = |min_mod: bool, max_mod: bool| {
        if !cur_gov.is_empty() {
            let _ = sysfs.write_line(&gov_path, &cur_gov);
        }
        if max_mod && safe_cur_max > eff_max {
            let _ = sysfs.write_line(&max_path, &safe_cur_max.to_string());
            if min_mod {
                let _ = sysfs.write_line(&min_path, &safe_cur_min.to_string());
            }
        } else {
            if min_mod {
                let _ = sysfs.write_line(&min_path, &safe_cur_min.to_string());
            }
            if max_mod {
                let _ = sysfs.write_line(&max_path, &safe_cur_max.to_string());
            }
        }
    };

    // Always apply scaling_governor FIRST so thermal capping (e.g. state 5: 500000 kHz < minfreq)
    // can never block governor transitions.
    sysfs
        .write_line(&gov_path, &cfg.governor)
        .map_err(|e| format!("failed writing scaling_governor: {e}"))?;
    let gov_actual = match sysfs.read_to_string(&gov_path) {
        Ok(s) => s,
        Err(e) => {
            rollback(min_modified, max_modified);
            return Err(format!("failed reading scaling_governor: {e}"));
        }
    };
    if gov_actual.trim() != cfg.governor {
        rollback(min_modified, max_modified);
        return Err(format!(
            "scaling_governor readback mismatch: expected '{}', got '{}'",
            cfg.governor,
            gov_actual.trim()
        ));
    }

    let apply_max = |maxf: u64, flag: &mut bool| -> Result<(), String> {
        sysfs
            .write_line(&max_path, &maxf.to_string())
            .map_err(|e| format!("failed writing scaling_max_freq: {e}"))?;
        *flag = true;
        verify_freq_readback(root, sysfs, policy, &max_path, maxf)
    };
    let apply_min = |minf: u64, flag: &mut bool| -> Result<(), String> {
        sysfs
            .write_line(&min_path, &minf.to_string())
            .map_err(|e| format!("failed writing scaling_min_freq: {e}"))?;
        *flag = true;
        verify_freq_readback(root, sysfs, policy, &min_path, minf)
    };

    let limit_res = if let Some(maxf) = cfg.maxfreq {
        if maxf > cur_max {
            apply_max(maxf, &mut max_modified).and_then(|()| {
                if let Some(minf) = cfg.minfreq {
                    apply_min(minf, &mut min_modified)
                } else {
                    Ok(())
                }
            })
        } else {
            let min_res = if let Some(minf) = cfg.minfreq {
                apply_min(minf, &mut min_modified)
            } else {
                Ok(())
            };
            min_res.and_then(|()| apply_max(maxf, &mut max_modified))
        }
    } else if let Some(minf) = cfg.minfreq {
        apply_min(minf, &mut min_modified)
    } else {
        Ok(())
    };
    if let Err(err) = limit_res {
        rollback(min_modified, max_modified);
        return Err(err);
    }

    if let Some(spd) = userspace_speed {
        if let Err(e) = sysfs.write_line(&policy.join("scaling_setspeed"), &spd.to_string()) {
            rollback(min_modified, max_modified);
            return Err(format!("failed writing scaling_setspeed: {e}"));
        }
    }
    if cfg.governor == "schedutil" {
        apply_schedutil_rate_limits(sysfs, &policy.join("schedutil"));
    }
    Ok(())
}

pub fn apply_cpufreq(root: &Path, sysfs: &dyn CpufreqSysfs) -> Result<(), String> {
    let _guard = locks::acquire_under(root, FERRO_CPUFREQ_LOCK)
        .map_err(|e| format!("failed acquiring cpufreq lock: {e}"))?;
    let cfg = load_cpufreq_config(root)?;
    let policies = sysfs
        .list_policies(root)
        .map_err(|e| format!("failed listing cpufreq policies: {e}"))?;
    if policies.is_empty() {
        return Err("no cpufreq policies found".into());
    }
    for policy in &policies {
        apply_policy(root, sysfs, policy, &cfg)?;
    }
    if cfg.governor == "schedutil" {
        apply_schedutil_rate_limits(
            sysfs,
            &resolve_root(root, "/sys/devices/system/cpu/cpufreq/schedutil"),
        );
    }
    Ok(())
}

pub fn run_cli(args: &[String]) -> i32 {
    let mut root = PathBuf::from("/");
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if let Some(v) = a.strip_prefix("--root=") {
            root = PathBuf::from(v);
            i += 1;
        } else {
            match a {
                "--root" => {
                    let Some(v) = args.get(i + 1) else {
                        eprintln!("ferro-ops cpufreq-apply: --root requires a path");
                        return 2;
                    };
                    root = PathBuf::from(v);
                    i += 2;
                }
                "-h" | "--help" => {
                    println!("Usage: ferro-ops cpufreq-apply [--root <dir>]");
                    return 0;
                }
                other => {
                    eprintln!("ferro-ops cpufreq-apply: unknown argument '{other}'");
                    return 2;
                }
            }
        }
    }

    match apply_cpufreq(&root, &RealCpufreqSysfs) {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ferro-ops cpufreq-apply: {e}");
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
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ferro-ops-cpu-{tag}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Simulates Linux kernel cpufreq thermal clamping on `policy0`:
    /// writes to `scaling_{min,max}_freq` are capped at `thermal_ceiling_khz`.
    struct ThermalClampingSysfs {
        ceiling_khz: Option<u64>,
    }

    impl CpufreqSysfs for ThermalClampingSysfs {
        fn list_policies(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
            RealCpufreqSysfs.list_policies(root)
        }
        fn read_to_string(&self, path: &Path) -> io::Result<String> {
            RealCpufreqSysfs.read_to_string(path)
        }
        fn write_line(&self, path: &Path, val: &str) -> io::Result<()> {
            let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if matches!(fname, "scaling_min_freq" | "scaling_max_freq") {
                if let (Some(cap), Ok(req)) = (self.ceiling_khz, val.trim().parse::<u64>()) {
                    let eff = req.min(cap);
                    return fs::write(path, format!("{eff}\n"));
                }
            }
            fs::write(path, format!("{val}\n"))
        }
        fn list_cooling_devices(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
            RealCpufreqSysfs.list_cooling_devices(root)
        }
    }

    fn setup_policy0(root: &Path, cur_min: u64, cur_max: u64, cur_gov: &str, thermal_state: u32) {
        let p0 = root.join("sys/devices/system/cpu/cpufreq/policy0");
        fs::create_dir_all(&p0).unwrap();
        fs::write(
            p0.join("scaling_available_governors"),
            "conservative ondemand userspace powersave performance schedutil\n",
        )
        .unwrap();
        fs::write(
            p0.join("scaling_available_frequencies"),
            "500000 688128 900000 1000000 1100000 1200000 1400000\n",
        )
        .unwrap();
        fs::write(p0.join("scaling_min_freq"), format!("{cur_min}\n")).unwrap();
        fs::write(p0.join("scaling_max_freq"), format!("{cur_max}\n")).unwrap();
        fs::write(p0.join("scaling_governor"), format!("{cur_gov}\n")).unwrap();

        let cdev = root.join("sys/class/thermal/cooling_device0");
        fs::create_dir_all(&cdev).unwrap();
        fs::write(cdev.join("type"), "cpufreq-cpu0\n").unwrap();
        fs::write(cdev.join("max_state"), "5\n").unwrap();
        fs::write(cdev.join("cur_state"), format!("{thermal_state}\n")).unwrap();
    }

    #[test]
    fn accepts_thermal_state_2_and_state_5_and_always_writes_governor() {
        // Thermal state 2 (1000000 kHz) with `config settings`
        let root2 = temp_root("state2");
        setup_policy0(&root2, 688_128, 1_000_000, "schedutil", 2);
        fs::create_dir_all(root2.join("etc/config")).unwrap();
        fs::write(
            root2.join("etc/config/cpufreq"),
            "config settings\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();

        let sysfs2 = ThermalClampingSysfs {
            ceiling_khz: Some(1_000_000),
        };
        apply_cpufreq(&root2, &sysfs2).expect("thermal state 2:1000000 must be accepted");
        assert_eq!(
            fs::read_to_string(
                root2.join("sys/devices/system/cpu/cpufreq/policy0/scaling_governor")
            )
            .unwrap()
            .trim(),
            "performance"
        );
        let _ = fs::remove_dir_all(&root2);

        // Thermal state 5 (500000 kHz < minfreq 688128): must STILL switch governor & accept 500000
        let root5 = temp_root("state5");
        setup_policy0(&root5, 500_000, 500_000, "powersave", 5);
        fs::create_dir_all(root5.join("etc/config")).unwrap();
        fs::write(
            root5.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();

        let sysfs5 = ThermalClampingSysfs {
            ceiling_khz: Some(500_000),
        };
        apply_cpufreq(&root5, &sysfs5).expect("thermal state 5:500000 must succeed");
        assert_eq!(
            fs::read_to_string(
                root5.join("sys/devices/system/cpu/cpufreq/policy0/scaling_governor")
            )
            .unwrap()
            .trim(),
            "performance"
        );
        let _ = fs::remove_dir_all(&root5);
    }

    #[test]
    fn rejects_unsafe_1400000_khz_overclock_ceiling() {
        let root = temp_root("reject-1400");
        setup_policy0(&root, 688_128, 1_200_000, "schedutil", 0);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1400000'\n",
        )
        .unwrap();

        let err = apply_cpufreq(&root, &RealCpufreqSysfs).unwrap_err();
        assert!(err.contains("1200000"), "unexpected error: {err}");
        // Governor must NOT have been switched before validation failed
        assert_eq!(
            fs::read_to_string(root.join("sys/devices/system/cpu/cpufreq/policy0/scaling_governor"))
                .unwrap()
                .trim(),
            "schedutil"
        );

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn tolerates_async_system_wq_scaling_min_freq_readback_lag() {
        use std::cell::Cell;

        struct DelayedMinFreqSysfs {
            pending_min: Cell<Option<u64>>,
            stale_reads_left: Cell<u32>,
        }
        impl CpufreqSysfs for DelayedMinFreqSysfs {
            fn list_policies(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
                RealCpufreqSysfs.list_policies(root)
            }
            fn read_to_string(&self, path: &Path) -> io::Result<String> {
                if path.file_name().and_then(|s| s.to_str()) == Some("scaling_min_freq") {
                    if let Some(target) = self.pending_min.get() {
                        let rem = self.stale_reads_left.get();
                        if rem > 0 {
                            self.stale_reads_left.set(rem - 1);
                            return Ok("500000\n".to_string());
                        }
                        let _ = fs::write(path, format!("{target}\n"));
                        self.pending_min.set(None);
                    }
                }
                RealCpufreqSysfs.read_to_string(path)
            }
            fn write_line(&self, path: &Path, val: &str) -> io::Result<()> {
                if path.file_name().and_then(|s| s.to_str()) == Some("scaling_min_freq") {
                    if let Ok(req) = val.trim().parse::<u64>() {
                        self.pending_min.set(Some(req));
                        return Ok(());
                    }
                }
                RealCpufreqSysfs.write_line(path, val)
            }
            fn list_cooling_devices(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
                RealCpufreqSysfs.list_cooling_devices(root)
            }
        }

        let root = temp_root("async-min");
        setup_policy0(&root, 500_000, 1_200_000, "performance", 0);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '900000'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();

        let delayed = DelayedMinFreqSysfs {
            pending_min: Cell::new(None),
            stale_reads_left: Cell::new(3),
        };
        apply_cpufreq(&root, &delayed).expect("bounded 10x5ms retry must absorb system_wq lag");
        assert_eq!(delayed.stale_reads_left.get(), 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn schedutil_writes_asymmetric_200ms_down_rate_limit_and_falls_back_to_25ms() {
        let root = temp_root("schedutil-rl");
        setup_policy0(&root, 688_128, 1_200_000, "performance", 0);
        let pol0_su = root.join("sys/devices/system/cpu/cpufreq/policy0/schedutil");
        let global_su = root.join("sys/devices/system/cpu/cpufreq/schedutil");
        fs::create_dir_all(&pol0_su).unwrap();
        fs::create_dir_all(&global_su).unwrap();
        fs::write(pol0_su.join("up_rate_limit_us"), "500\n").unwrap();
        fs::write(pol0_su.join("down_rate_limit_us"), "500000\n").unwrap();
        fs::write(pol0_su.join("rate_limit_us"), "300\n").unwrap();
        fs::write(global_su.join("up_rate_limit_us"), "500\n").unwrap();
        fs::write(global_su.join("down_rate_limit_us"), "500000\n").unwrap();
        fs::write(global_su.join("rate_limit_us"), "300\n").unwrap();

        fs::create_dir_all(root.join("etc/config")).unwrap();
        // 1. Non-schedutil governor leaves schedutil rate limits untouched
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '688128'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();
        apply_cpufreq(&root, &RealCpufreqSysfs).unwrap();
        assert_eq!(fs::read_to_string(pol0_su.join("down_rate_limit_us")).unwrap().trim(), "500000");

        // 2. Switching to schedutil writes up=2000, down=200000 to policy0/schedutil and global schedutil
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'schedutil'\n\toption minfreq '500000'\n\toption maxfreq '1200000'\n",
        )
        .unwrap();
        apply_cpufreq(&root, &RealCpufreqSysfs).unwrap();
        assert_eq!(fs::read_to_string(pol0_su.join("up_rate_limit_us")).unwrap().trim(), "2000");
        assert_eq!(fs::read_to_string(pol0_su.join("down_rate_limit_us")).unwrap().trim(), "200000");
        assert_eq!(fs::read_to_string(pol0_su.join("rate_limit_us")).unwrap().trim(), "300");
        assert_eq!(fs::read_to_string(global_su.join("up_rate_limit_us")).unwrap().trim(), "2000");
        assert_eq!(fs::read_to_string(global_su.join("down_rate_limit_us")).unwrap().trim(), "200000");
        assert_eq!(fs::read_to_string(global_su.join("rate_limit_us")).unwrap().trim(), "300");

        // 3. Legacy single-knob layout without up/down falls back to rate_limit_us = 25000
        let _ = fs::remove_file(pol0_su.join("up_rate_limit_us"));
        let _ = fs::remove_file(pol0_su.join("down_rate_limit_us"));
        let _ = fs::remove_file(global_su.join("up_rate_limit_us"));
        let _ = fs::remove_file(global_su.join("down_rate_limit_us"));
        apply_cpufreq(&root, &RealCpufreqSysfs).unwrap();
        assert_eq!(fs::read_to_string(pol0_su.join("rate_limit_us")).unwrap().trim(), "25000");
        assert_eq!(fs::read_to_string(global_su.join("rate_limit_us")).unwrap().trim(), "25000");

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn userspace_orders_min_max_before_setspeed_and_falls_back_to_maxfreq() {
        use std::cell::RefCell;

        /// Strict Linux kernel cpufreq simulator:
        /// - rejects `scaling_min_freq > cur_max` or `scaling_max_freq < cur_min` with EINVAL;
        /// - rejects `scaling_setspeed` unless governor is `userspace` and target in `[cur_min, cur_max]`;
        /// - records every write in order.
        struct StrictUserspaceSysfs {
            writes: RefCell<Vec<(String, String)>>,
        }
        impl StrictUserspaceSysfs {
            fn new() -> Self {
                Self { writes: RefCell::new(Vec::new()) }
            }
            fn take_writes(&self) -> Vec<(String, String)> {
                std::mem::take(&mut *self.writes.borrow_mut())
            }
        }
        impl CpufreqSysfs for StrictUserspaceSysfs {
            fn list_policies(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
                RealCpufreqSysfs.list_policies(root)
            }
            fn read_to_string(&self, path: &Path) -> io::Result<String> {
                RealCpufreqSysfs.read_to_string(path)
            }
            fn write_line(&self, path: &Path, val: &str) -> io::Result<()> {
                let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_string();
                let parent = path.parent().unwrap();
                match fname.as_str() {
                    "scaling_min_freq" => {
                        let req: u64 = val.trim().parse().unwrap();
                        let cur_max: u64 = fs::read_to_string(parent.join("scaling_max_freq"))?.trim().parse().unwrap();
                        if req > cur_max {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "min > max"));
                        }
                    }
                    "scaling_max_freq" => {
                        let req: u64 = val.trim().parse().unwrap();
                        let cur_min: u64 = fs::read_to_string(parent.join("scaling_min_freq"))?.trim().parse().unwrap();
                        if req < cur_min {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "max < min"));
                        }
                    }
                    "scaling_setspeed" => {
                        let gov = fs::read_to_string(parent.join("scaling_governor"))?;
                        if gov.trim() != "userspace" {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "not userspace"));
                        }
                        let req: u64 = val.trim().parse().unwrap();
                        let cur_min: u64 = fs::read_to_string(parent.join("scaling_min_freq"))?.trim().parse().unwrap();
                        let cur_max: u64 = fs::read_to_string(parent.join("scaling_max_freq"))?.trim().parse().unwrap();
                        if req < cur_min || req > cur_max {
                            return Err(io::Error::new(io::ErrorKind::InvalidInput, "setspeed out of [min,max]"));
                        }
                    }
                    _ => {}
                }
                self.writes.borrow_mut().push((fname, val.trim().to_string()));
                RealCpufreqSysfs.write_line(path, val)
            }
            fn list_cooling_devices(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
                RealCpufreqSysfs.list_cooling_devices(root)
            }
        }

        let root = temp_root("userspace-order");
        let sysfs = StrictUserspaceSysfs::new();
        // Start pinned high at 1200 MHz
        setup_policy0(&root, 1_200_000, 1_200_000, "performance", 0);
        fs::create_dir_all(root.join("etc/config")).unwrap();

        // 1. High (1200) -> Low (500) WITHOUT `option speed`: must lower min BEFORE max, then write setspeed = maxfreq (500000)
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'userspace'\n\toption minfreq '500000'\n\toption maxfreq '500000'\n",
        )
        .unwrap();
        apply_cpufreq(&root, &sysfs).expect("1200 -> 500 userspace transition must succeed");
        assert_eq!(
            sysfs.take_writes(),
            vec![
                ("scaling_governor".into(), "userspace".into()),
                ("scaling_min_freq".into(), "500000".into()),
                ("scaling_max_freq".into(), "500000".into()),
                ("scaling_setspeed".into(), "500000".into()),
            ]
        );

        // 2. Low (500) -> High (1200) WITH `option speed`: must raise max BEFORE min, then write setspeed = 1200000
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'userspace'\n\toption minfreq '1200000'\n\toption maxfreq '1200000'\n\toption speed '1200000'\n",
        )
        .unwrap();
        apply_cpufreq(&root, &sysfs).expect("500 -> 1200 userspace transition must succeed");
        assert_eq!(
            sysfs.take_writes(),
            vec![
                ("scaling_governor".into(), "userspace".into()),
                ("scaling_max_freq".into(), "1200000".into()),
                ("scaling_min_freq".into(), "1200000".into()),
                ("scaling_setspeed".into(), "1200000".into()),
            ]
        );

        // 3. Reject unsafe userspace speed > 1200000 kHz even if maxfreq is omitted
        fs::write(
            root.join("sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq"),
            "1400000\n",
        )
        .unwrap();
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'userspace'\n\toption speed '1400000'\n",
        )
        .unwrap();
        let err = apply_cpufreq(&root, &sysfs).unwrap_err();
        assert!(err.contains("1200000"), "unexpected error: {err}");
        assert!(sysfs.take_writes().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn restores_previous_governor_and_min_on_max_write_failure_respecting_1200_cap() {
        use std::cell::Cell;

        struct FailMaxWriteSysfs {
            fail_max: Cell<bool>,
        }
        impl CpufreqSysfs for FailMaxWriteSysfs {
            fn list_policies(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
                RealCpufreqSysfs.list_policies(root)
            }
            fn read_to_string(&self, path: &Path) -> io::Result<String> {
                RealCpufreqSysfs.read_to_string(path)
            }
            fn write_line(&self, path: &Path, val: &str) -> io::Result<()> {
                if self.fail_max.get()
                    && path.file_name().and_then(|s| s.to_str()) == Some("scaling_max_freq")
                {
                    return Err(io::Error::new(io::ErrorKind::PermissionDenied, "injected max failure"));
                }
                RealCpufreqSysfs.write_line(path, val)
            }
            fn list_cooling_devices(&self, root: &Path) -> io::Result<Vec<PathBuf>> {
                RealCpufreqSysfs.list_cooling_devices(root)
            }
        }

        let root = temp_root("rollback-fail");
        setup_policy0(&root, 688_128, 1_100_000, "schedutil", 0);
        fs::create_dir_all(root.join("etc/config")).unwrap();
        fs::write(
            root.join("etc/config/cpufreq"),
            "config cpufreq\n\toption governor 'performance'\n\toption minfreq '500000'\n\toption maxfreq '1000000'\n",
        )
        .unwrap();

        let sysfs = FailMaxWriteSysfs {
            fail_max: Cell::new(true),
        };
        assert!(apply_cpufreq(&root, &sysfs).is_err());
        let p0 = root.join("sys/devices/system/cpu/cpufreq/policy0");
        assert_eq!(fs::read_to_string(p0.join("scaling_governor")).unwrap().trim(), "schedutil");
        assert_eq!(fs::read_to_string(p0.join("scaling_min_freq")).unwrap().trim(), "688128");
        assert_eq!(fs::read_to_string(p0.join("scaling_max_freq")).unwrap().trim(), "1100000");

        let _ = fs::remove_dir_all(&root);
    }
}
